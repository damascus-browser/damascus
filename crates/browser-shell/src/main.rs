//! Production Profile C+ Browser Shell (`browser-shell`) built on official `gpui 0.3.0`.

mod automation;
mod downloads;
mod drm;
mod engine_process;
mod omnibox;
mod storage;
mod tabs;
mod theme;
mod viewport_view;

use automation::{
    BenchTelemetryReport, CaptureScenario, NavTimingEntry, ScenarioStep, ShellCliOptions,
    capture_active_window_png, compute_p95_frame_ms,
};
use browser_core::{
    CompositingPath, CompositingStats, ContainerId, ContainerProfile, ContextMenuActionKind,
    ContextMenuPayload, DownloadState, DrmDetectionInfo, DrmHandoffTarget, DrmTrigger, EngineKind,
    FindInPageQuery, FindInPageResult, InputEvent, MediaCommand, MediaPlaybackState, Modifiers,
    MouseButton as CoreMouseButton, ResolvedTheme, TabGroupColor, TabGroupId, TabId,
    TabLifecycleState, TabRecord, ThemeMode, ViewportSize, normalize_address_input,
};
use browser_ipc::EngineToShell;
use credential_keepassxc::KeePassXcClient;
use downloads::{DownloadManager, default_downloads_dir};
use drm::{DrmLaunchCommand, DrmLauncher, SystemDrmLauncher};
use engine_process::{EngineSelection, EngineSupervisor};
use gpui::{
    AnyWindowHandle, App, ClipboardItem, Context, Entity, KeyBinding, Menu, MenuItem, MouseButton,
    PathPromptOptions, QuitMode, SharedString, Subscription, SystemMenuType, TaskExt as _,
    TitlebarOptions, Window, WindowBackgroundAppearance, WindowBounds, WindowOptions, actions,
    deferred, div, point, prelude::*, px, rgb, size,
};
use omnibox::{OmniboxInput, SuggestionDropdownState, omnibox_key_bindings};
use privacy_broker::PrivacyTier;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use storage::{
    BookmarkEntry, BrowserStore, OpenTabCandidate, SuggestionSource, default_profile_dir,
};
use tabs::{TabManager, TabStripItem};
use theme::{ThemeManager, container_badge_style, window_appearance_to_resolved};
use tracing::{error, info, warn};
use url::Url;
use viewport_view::{ViewportGesture, ViewportSurfaceHost};

actions!(
    browser_shell,
    [
        ToggleCommandPalette,
        DismissOverlays,
        NewTab,
        CloseTab,
        ReloadTab,
        GoBack,
        GoForward,
        FocusOmnibox,
        ToggleTheme,
        ToggleMuteTab,
        NewTabGroup,
        TogglePrivacyShield,
        ToggleFindBar,
        FindNext,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        ToggleBookmark,
        ToggleBookmarksBar,
        ToggleHistoryPanel,
        ToggleDownloadsPopover,
        ToggleContainerPicker,
        OpenHtmlFile,
        SaveSessionFile,
        LoadSessionFile,
        QuitApp,
    ]
);

const TITLEBAR_HEIGHT: f32 = 42.0;
const TOOLBAR_HEIGHT: f32 = 44.0;
const BOOKMARKS_BAR_HEIGHT: f32 = 30.0;
const DRM_BANNER_HEIGHT: f32 = 40.0;
const MAX_FRAME_INTERVAL_SAMPLES: usize = 2048;
const ACTIVE_FRAME_IDLE_GAP_US: u64 = 250_000;

struct BrowserWindow {
    tabs: TabManager,
    theme: ThemeManager,
    omnibox: Entity<OmniboxInput>,
    find_input: Entity<OmniboxInput>,
    supervisor: Option<EngineSupervisor>,
    viewport_host: Option<ViewportSurfaceHost>,
    input_rx: Receiver<InputEvent>,
    gesture_rx: Receiver<ViewportGesture>,
    ctx_menu_rx: Receiver<(f32, f32)>,
    store: Arc<Mutex<BrowserStore>>,
    profile_dir: PathBuf,
    downloads: Arc<DownloadManager>,
    omnibox_dropdown: SuggestionDropdownState,
    drm_banners: HashMap<TabId, DrmDetectionInfo>,
    drm_launcher: Arc<dyn DrmLauncher>,
    compositing_stats: HashMap<TabId, CompositingStats>,
    command_palette_open: bool,
    shield_popover_open: bool,
    find_bar_open: bool,
    find_case_sensitive: bool,
    find_result: FindInPageResult,
    bookmarks_bar_open: bool,
    bookmarks_cache: Vec<BookmarkEntry>,
    history_panel_open: bool,
    downloads_popover_open: bool,
    container_picker_open: bool,
    hovered_link: Option<String>,
    page_context_menu: Option<(TabId, ContextMenuPayload)>,
    tab_context_menu: Option<(TabId, f32)>,
    vsync_frame_pending: bool,
    engine_ready: bool,
    engine_pid: Option<u32>,
    frame_count: u64,
    zero_copy_frames: u64,
    cpu_readback_count: u64,
    dropped_busy_frames: u64,
    measured_fps: f32,
    fps_window_start: Instant,
    fps_window_frames: u32,
    launch_started: Instant,
    first_frame_ms: Option<u64>,
    last_frame_at: Option<Instant>,
    frame_intervals_us: Vec<u64>,
    nav_started_at: HashMap<TabId, Instant>,
    nav_timings: Vec<NavTimingEntry>,
    bench_json_path: Option<PathBuf>,
    last_session_save: Instant,
    last_viewport: ViewportSize,
    mute_all_audio: bool,
    keepassxc_status: String,
    status_note: String,
    _appearance_sub: Subscription,
}

impl BrowserWindow {
    fn new(
        cli: ShellCliOptions,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let launch_started = Instant::now();
        let selection = cli.resolve_engine();
        let initial_url = cli
            .initial_url
            .clone()
            .unwrap_or_else(|| "https://servo.org/".to_owned());
        let initial_os_theme = window_appearance_to_resolved(window.appearance());
        let theme_mgr = ThemeManager::new(initial_os_theme);
        let initial_palette = theme_mgr.palette();

        let profile_dir = cli.profile_dir.clone().unwrap_or_else(default_profile_dir);
        let db_path = profile_dir.join("browser.sqlite");
        let store = match BrowserStore::open(&db_path) {
            Ok(s) => s,
            Err(e) => {
                warn!(?e, path = %db_path.display(), "falling back to in-memory BrowserStore");
                BrowserStore::open_in_memory().expect("in-memory BrowserStore")
            }
        };
        let bookmarks_cache = store.list_bookmarks().unwrap_or_default();

        let restored_tabs = if cli.should_auto_restore() {
            store
                .load_session_snapshot()
                .ok()
                .flatten()
                .filter(|s| !s.tabs.is_empty())
                .map(|snap| TabManager::from_snapshot(snap, selection.as_engine_kind()))
                .or_else(|| {
                    let json_path = profile_dir.join("session.json");
                    TabManager::load_session(&json_path, selection.as_engine_kind())
                        .ok()
                        .filter(|mgr| !mgr.tabs().is_empty())
                })
        } else {
            None
        };

        let mute_all_audio = cli.mute_audio
            || cli.capture_scenario.is_some()
            || cli.bench_json.is_some()
            || cli.smoke_test;

        let mut tabs = restored_tabs
            .unwrap_or_else(|| TabManager::new(selection.as_engine_kind(), initial_url.clone()));
        if mute_all_audio {
            let tab_ids: Vec<TabId> = tabs.tabs().iter().map(|t| t.id).collect();
            for tid in tab_ids {
                tabs.set_muted_tab(tid, true);
            }
        }
        let active_tab_snapshot = tabs.active_tab().clone();
        let initial_tab = active_tab_snapshot.id;
        let initial_container = active_tab_snapshot.container_id.clone();
        let active_initial_url = active_tab_snapshot.nav.url.clone();

        let store = Arc::new(Mutex::new(store));

        let initial_viewport = ViewportSize::new(
            1200,
            (800.0 - TITLEBAR_HEIGHT - TOOLBAR_HEIGHT) as u32,
            window.scale_factor(),
        );

        let (input_tx, input_rx) = mpsc::channel::<InputEvent>();
        let (gesture_tx, gesture_rx) = mpsc::channel::<ViewportGesture>();
        let (ctx_menu_tx, ctx_menu_rx) = mpsc::channel::<(f32, f32)>();

        let viewport_host = match ViewportSurfaceHost::new(window, cx) {
            Ok(host) => {
                host.reserve_action::<ToggleCommandPalette>();
                host.reserve_action::<DismissOverlays>();
                host.reserve_action::<NewTab>();
                host.reserve_action::<CloseTab>();
                host.reserve_action::<ReloadTab>();
                host.reserve_action::<GoBack>();
                host.reserve_action::<GoForward>();
                host.reserve_action::<FocusOmnibox>();
                host.reserve_action::<ToggleTheme>();
                host.reserve_action::<ToggleMuteTab>();
                host.reserve_action::<NewTabGroup>();
                host.reserve_action::<TogglePrivacyShield>();
                host.reserve_action::<ToggleFindBar>();
                host.reserve_action::<FindNext>();
                host.reserve_action::<ZoomIn>();
                host.reserve_action::<ZoomOut>();
                host.reserve_action::<ZoomReset>();
                host.reserve_action::<ToggleBookmark>();
                host.reserve_action::<ToggleBookmarksBar>();
                host.reserve_action::<ToggleHistoryPanel>();
                host.reserve_action::<ToggleDownloadsPopover>();
                host.reserve_action::<ToggleContainerPicker>();
                host.reserve_action::<OpenHtmlFile>();
                host.reserve_action::<SaveSessionFile>();
                host.reserve_action::<LoadSessionFile>();
                host.reserve_action::<QuitApp>();
                Some(host)
            }
            Err(e) => {
                error!(?e, "ViewportSurfaceHost initialization failed");
                None
            }
        };

        let initial_web_theme = theme_mgr.resolved_web_scheme(
            PrivacyTier::Strict,
            Url::parse(&active_initial_url).ok().as_ref(),
        );

        let (mut supervisor, status_note) = match EngineSupervisor::start_with_profile(
            selection,
            initial_tab,
            initial_container,
            initial_viewport,
            initial_web_theme,
            active_initial_url.clone(),
            Some(&profile_dir),
            mute_all_audio,
        ) {
            Ok(mut sup) => {
                // Spawn any additional tabs restored from crash-safe session snapshot.
                for tab in tabs.tabs().iter().filter(|t| t.id != initial_tab) {
                    let wt = theme_mgr.resolved_web_scheme(
                        PrivacyTier::Strict,
                        Url::parse(&tab.nav.url).ok().as_ref(),
                    );
                    let _ = sup.spawn_tab(
                        tab.id,
                        tab.container_id.clone(),
                        wt,
                        tab.nav.url.clone(),
                    );
                    if tab.lifecycle == TabLifecycleState::Parked {
                        sup.set_tab_suspended(tab.id, true);
                    }
                }
                if mute_all_audio {
                    sup.set_mute_audio(true);
                }
                sup.set_active_tab(initial_tab);
                (
                    Some(sup),
                    format!("{:?} connecting…", selection.as_engine_kind()),
                )
            }
            Err(e) => {
                error!(?e, ?selection, "failed to start EngineSupervisor");
                (None, format!("{selection:?} unavailable: {e}"))
            }
        };

        let wake_tx = supervisor.as_ref().map(EngineSupervisor::wake_tx);
        let wake_rx = supervisor.as_mut().and_then(EngineSupervisor::take_wake_rx);
        let proxy_addr = supervisor.as_ref().map(EngineSupervisor::privacy_proxy_addr);

        if let Some(ref host) = viewport_host {
            let wake_in = wake_tx.clone();
            host.set_input_sink(Box::new(move |ev| {
                let _ = input_tx.send(ev);
                if let Some(ref w) = wake_in {
                    w.notify();
                }
            }));
            let wake_g = wake_tx.clone();
            host.set_gesture_sink(Box::new(move |g| {
                let _ = gesture_tx.send(g);
                if let Some(ref w) = wake_g {
                    w.notify();
                }
            }));
            let wake_c = wake_tx.clone();
            host.set_context_menu_sink(Box::new(move |x, y| {
                let _ = ctx_menu_tx.send((x, y));
                if let Some(ref w) = wake_c {
                    w.notify();
                }
            }));
        }

        let downloads_dir = cli
            .downloads_dir
            .clone()
            .unwrap_or_else(default_downloads_dir);
        let downloads = Arc::new(
            DownloadManager::new(
                downloads_dir,
                proxy_addr,
                Arc::clone(&store),
                wake_tx,
            )
            .expect("DownloadManager initialization"),
        );

        let weak_self = cx.entity().downgrade();
        let weak_for_cancel = weak_self.clone();
        let weak_for_change = weak_self.clone();
        let weak_for_arrow = weak_self.clone();
        let viewport_focus_for_submit = viewport_host.as_ref().map(|h| h.focus_handle(cx));
        let viewport_focus_for_cancel = viewport_focus_for_submit.clone();

        let omnibox = cx.new(|cx| {
            let mut input = OmniboxInput::new(
                active_initial_url.clone(),
                initial_palette,
                Arc::new(move |raw_url, window, cx| {
                    if let Some(entity) = weak_self.upgrade() {
                        entity.update(cx, |this, cx| {
                            if this.omnibox_dropdown.open
                                && let Some(selected) = this.omnibox_dropdown.selected().cloned()
                            {
                                this.activate_omnibox_suggestion(selected, window, cx);
                            } else {
                                this.omnibox_dropdown.dismiss();
                                this.navigate_active_tab(&raw_url, window, cx);
                            }
                        });
                    }
                    if let Some(ref handle) = viewport_focus_for_submit {
                        window.focus(handle, cx);
                    }
                }),
                Arc::new(move |window, cx| {
                    if let Some(entity) = weak_for_cancel.upgrade() {
                        entity.update(cx, |this, cx| {
                            if this.omnibox_dropdown.open {
                                this.omnibox_dropdown.dismiss();
                                cx.notify();
                                return;
                            }
                            let current = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |box_input, cx| {
                                box_input.sync_url(&current, true, window, cx);
                            });
                        });
                    }
                    if let Some(ref handle) = viewport_focus_for_cancel {
                        window.focus(handle, cx);
                    }
                }),
                cx,
            );
            input.set_on_change(Arc::new(move |query, _window, cx| {
                if let Some(entity) = weak_for_change.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.refresh_omnibox_suggestions(&query, cx);
                    });
                }
            }));
            input.set_on_arrow(Arc::new(move |delta, _window, cx| {
                if let Some(entity) = weak_for_arrow.upgrade() {
                    entity.update(cx, |this, cx| {
                        if !this.omnibox_dropdown.open && this.omnibox_dropdown.suggestions.is_empty()
                        {
                            let q = this.omnibox.read(cx).text().to_owned();
                            this.refresh_omnibox_suggestions(&q, cx);
                        }
                        let _ = this.omnibox_dropdown.move_selection(delta);
                        cx.notify();
                    });
                }
            }));
            input
        });

        let weak_find_submit = cx.entity().downgrade();
        let weak_find_shift = weak_find_submit.clone();
        let weak_find_cancel = weak_find_submit.clone();
        let weak_find_change = weak_find_submit.clone();
        let viewport_focus_for_find_cancel = viewport_host.as_ref().map(|h| h.focus_handle(cx));

        let find_input = cx.new(|cx| {
            let mut input = OmniboxInput::new(
                "",
                initial_palette,
                Arc::new(move |text, _window, cx| {
                    if let Some(entity) = weak_find_submit.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.dispatch_find_in_page(text, true, true, cx);
                        });
                    }
                }),
                Arc::new(move |window, cx| {
                    if let Some(entity) = weak_find_cancel.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.close_find_bar(cx);
                        });
                    }
                    if let Some(ref handle) = viewport_focus_for_find_cancel {
                        window.focus(handle, cx);
                    }
                }),
                cx,
            );
            input.set_placeholder("Find in page…");
            input.set_on_shift_submit(Arc::new(move |text, _window, cx| {
                if let Some(entity) = weak_find_shift.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.dispatch_find_in_page(text, false, true, cx);
                    });
                }
            }));
            input.set_on_change(Arc::new(move |text, _window, cx| {
                if let Some(entity) = weak_find_change.upgrade() {
                    entity.update(cx, |this, cx| {
                        this.dispatch_find_in_page(text, true, false, cx);
                    });
                }
            }));
            input
        });

        let weak_for_appearance = cx.entity().downgrade();
        let appearance_sub = window.observe_window_appearance(move |window, cx| {
            let appearance = window.appearance();
            if let Some(entity) = weak_for_appearance.upgrade() {
                entity.update(cx, |this, cx| {
                    if this.theme.set_os_appearance(appearance) {
                        this.apply_theme_to_shell_and_tabs(cx);
                    }
                });
            }
        });

        let keepassxc_status = match KeePassXcClient::new().socket_path() {
            Some(p) => format!("KeePassXC socket: {}", p.display()),
            None => "KeePassXC: awaiting desktop daemon".to_owned(),
        };

        // Event-driven CVDisplayLink vsync wakeup via WakeRx + window.on_next_frame() (zero idle polling).
        if let Some(mut wake_rx) = wake_rx {
            let win_handle = window.window_handle();
            cx.spawn(async move |this, cx| {
                while wake_rx.recv().await.is_some() {
                    while wake_rx.try_recv().is_ok() {}
                    let res = win_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |browser, cx| {
                            browser.process_pending_events_and_inputs(cx);
                            browser.schedule_vsync_frame(window, cx);
                        });
                    });
                    if res.is_err() {
                        break;
                    }
                }
            })
            .detach();
        }

        let bench_json_path = cli.bench_json.clone();

        // Optional autonomous smoke-test or capture-scenario driver.
        if cli.smoke_test {
            Self::spawn_smoke_driver(cx);
        } else if let Some(scenario_path) = cli.capture_scenario {
            Self::spawn_scenario_driver(scenario_path, window.window_handle(), cx);
        }

        let mut nav_started_at = HashMap::new();
        nav_started_at.insert(initial_tab, launch_started);

        Self {
            tabs,
            theme: theme_mgr,
            omnibox,
            find_input,
            supervisor,
            viewport_host,
            input_rx,
            gesture_rx,
            ctx_menu_rx,
            store,
            profile_dir,
            downloads,
            omnibox_dropdown: SuggestionDropdownState::default(),
            drm_banners: HashMap::new(),
            drm_launcher: Arc::new(SystemDrmLauncher),
            compositing_stats: HashMap::new(),
            command_palette_open: false,
            shield_popover_open: false,
            find_bar_open: false,
            find_case_sensitive: false,
            find_result: FindInPageResult::default(),
            bookmarks_bar_open: false,
            bookmarks_cache,
            history_panel_open: false,
            downloads_popover_open: false,
            container_picker_open: false,
            hovered_link: None,
            page_context_menu: None,
            tab_context_menu: None,
            vsync_frame_pending: false,
            engine_ready: false,
            engine_pid: None,
            frame_count: 0,
            zero_copy_frames: 0,
            cpu_readback_count: 0,
            dropped_busy_frames: 0,
            measured_fps: 0.0,
            fps_window_start: Instant::now(),
            fps_window_frames: 0,
            launch_started,
            first_frame_ms: None,
            last_frame_at: None,
            frame_intervals_us: Vec::with_capacity(256),
            nav_started_at,
            nav_timings: Vec::new(),
            bench_json_path,
            last_session_save: Instant::now(),
            last_viewport: initial_viewport,
            mute_all_audio,
            keepassxc_status,
            status_note,
            _appearance_sub: appearance_sub,
        }
    }

    fn spawn_smoke_driver(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let started = Instant::now();
            let timeout = Duration::from_secs(20);
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;

                let state = this.update(cx, |browser, _cx| {
                    let ok_frames = browser.frame_count > 0;
                    let ok_zero_copy = if cfg!(target_os = "macos") {
                        browser.zero_copy_frames > 0 && browser.cpu_readback_count == 0
                    } else {
                        true
                    };
                    (
                        browser.engine_ready && ok_frames && ok_zero_copy,
                        browser.engine_ready,
                        browser.frame_count,
                        browser.zero_copy_frames,
                        browser.cpu_readback_count,
                    )
                });

                match state {
                    Ok((true, _, frames, zc, readbacks)) => {
                        let _ = this.update(cx, |browser, _| {
                            browser.write_bench_report();
                        });
                        info!(frames, zc, readbacks, "smoke-test passed");
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                    Ok((false, ready, frames, zc, readbacks)) => {
                        if started.elapsed() >= timeout {
                            error!(
                                ready,
                                frames, zc, readbacks,
                                "smoke-test timed out waiting for zero-copy rendered frame"
                            );
                            std::process::exit(1);
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .detach();
    }

    fn spawn_scenario_driver(
        path: PathBuf,
        window_handle: AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        let scenario = match CaptureScenario::load(&path) {
            Ok(s) => s,
            Err(e) => {
                error!(?e, path = %path.display(), "failed to load capture scenario");
                std::process::exit(2);
            }
        };

        cx.spawn(async move |this, cx| {
            // Brief initial settle for window realization.
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;

            for step in scenario.steps {
                match step {
                    ScenarioStep::WaitMs { ms } => {
                        if ms >= 50 {
                            let _ = this.update(cx, |b, _| {
                                b.last_frame_at = None;
                            });
                        }
                        cx.background_executor()
                            .timer(Duration::from_millis(ms))
                            .await;
                    }
                    ScenarioStep::WaitForFrames {
                        min_frames,
                        timeout_ms,
                    } => {
                        let start = Instant::now();
                        let baseline = this
                            .update(cx, |b, cx| {
                                b.process_pending_events_and_inputs(cx);
                                b.drain_and_present_surfaces(cx);
                                b.frame_count
                            })
                            .unwrap_or(0);
                        loop {
                            let cur = this
                                .update(cx, |b, cx| {
                                    b.process_pending_events_and_inputs(cx);
                                    b.drain_and_present_surfaces(cx);
                                    b.frame_count
                                })
                                .unwrap_or(0);
                            if cur >= baseline + min_frames {
                                break;
                            }
                            if start.elapsed() >= Duration::from_millis(timeout_ms) {
                                warn!(cur, baseline, min_frames, "WaitForFrames timed out");
                                break;
                            }
                            cx.background_executor()
                                .timer(Duration::from_millis(25))
                                .await;
                        }
                    }
                    ScenarioStep::Navigate { url } => {
                        let _ = this.update(cx, |b, cx| {
                            b.navigate_active_tab_no_window(&url, cx);
                        });
                    }
                    ScenarioStep::NewTab { url, container } => {
                        let _ = this.update(cx, |b, cx| {
                            let cid = container
                                .map(ContainerId::new)
                                .unwrap_or_else(ContainerId::default_container);
                            b.open_new_tab_with(cid, &url, cx);
                        });
                    }
                    ScenarioStep::OpenContainerTab { container, url } => {
                        let _ = this.update(cx, |b, cx| {
                            let cid = ContainerId::new(container);
                            b.open_new_tab_with(cid, &url, cx);
                        });
                    }
                    ScenarioStep::SwitchTab { index } => {
                        let _ = this.update(cx, |b, cx| {
                            if let Some(tab) = b.tabs.tabs().get(index).cloned() {
                                b.switch_to_tab(tab.id, cx);
                            }
                        });
                    }
                    ScenarioStep::CreateGroup {
                        title,
                        color,
                        tab_indices,
                    } => {
                        let _ = this.update(cx, |b, cx| {
                            let ids: Vec<TabId> = tab_indices
                                .iter()
                                .filter_map(|&idx| b.tabs.tabs().get(idx).map(|t| t.id))
                                .collect();
                            let _ = b.tabs.create_group(title, color, &ids);
                            cx.notify();
                        });
                    }
                    ScenarioStep::ToggleGroupCollapsed { group_index } => {
                        let _ = this.update(cx, |b, cx| {
                            if let Some(gid) = b.tabs.groups().get(group_index).map(|g| g.id) {
                                let _ = b.tabs.toggle_group_collapsed(gid);
                                cx.notify();
                            }
                        });
                    }
                    ScenarioStep::SetThemeMode { mode } | ScenarioStep::SetTheme { mode } => {
                        let _ = this.update(cx, |b, cx| {
                            b.theme.set_mode(mode);
                            b.apply_theme_to_shell_and_tabs(cx);
                        });
                    }
                    ScenarioStep::SetPrivacyTier { tier } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_global_privacy_tier(tier, cx);
                        });
                    }
                    ScenarioStep::SetShieldPopover { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.shield_popover_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetCommandPalette { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.command_palette_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::ShowDrmBanner { url, key_system } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.drm_banners.insert(
                                tid,
                                DrmDetectionInfo {
                                    tab_id: tid,
                                    url,
                                    key_system,
                                    trigger: DrmTrigger::RequestMediaKeySystemAccess,
                                    recommended_target: DrmHandoffTarget::default_for_current_os(),
                                },
                            );
                            cx.notify();
                        });
                    }
                    ScenarioStep::Scroll {
                        delta_x,
                        delta_y,
                        x,
                        y,
                    } => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::Scroll {
                                        delta_x,
                                        delta_y,
                                        x,
                                        y,
                                    },
                                );
                            }
                        });
                    }
                    ScenarioStep::Click { x, y } => {
                        let _ = this.update(cx, |b, cx| {
                            if b.has_transient_popovers_open() {
                                b.close_transient_popovers();
                                cx.notify();
                            }
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::PointerDown {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                                sup.send_input(
                                    tid,
                                    InputEvent::PointerUp {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                            }
                        });
                    }
                    ScenarioStep::TypeText { text, submit_enter } => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::ImeCommit { text },
                                );
                                if submit_enter {
                                    sup.send_input(
                                        tid,
                                        InputEvent::KeyDown {
                                            key: "Enter".to_owned(),
                                            modifiers: Modifiers::default(),
                                        },
                                    );
                                    sup.send_input(
                                        tid,
                                        InputEvent::KeyUp {
                                            key: "Enter".to_owned(),
                                            modifiers: Modifiers::default(),
                                        },
                                    );
                                }
                            }
                        });
                    }
                    ScenarioStep::KeyPress {
                        key,
                        platform,
                        shift,
                    } => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            let modifiers = Modifiers {
                                shift,
                                platform,
                                ..Modifiers::default()
                            };
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::KeyDown {
                                        key: key.clone(),
                                        modifiers,
                                    },
                                );
                                sup.send_input(tid, InputEvent::KeyUp { key, modifiers });
                            }
                        });
                    }
                    ScenarioStep::FindInPage {
                        text,
                        case_sensitive,
                        forward,
                    } => {
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.find_bar_open = true;
                                b.find_case_sensitive = case_sensitive;
                                b.find_input.update(cx, |input, cx| {
                                    input.set_text(&text, false, window, cx);
                                });
                                b.dispatch_find_in_page(text, forward, false, cx);
                            });
                        });
                    }
                    ScenarioStep::ToggleFindBar { open } => {
                        let _ = this.update(cx, |b, cx| {
                            if open {
                                b.find_bar_open = true;
                                cx.notify();
                            } else {
                                b.close_find_bar(cx);
                            }
                        });
                    }
                    ScenarioStep::SetZoom { zoom_factor } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.apply_zoom(tid, zoom_factor, cx);
                        });
                    }
                    ScenarioStep::GoBack => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.go_back(tid);
                            }
                        });
                    }
                    ScenarioStep::GoForward => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.go_forward(tid);
                            }
                        });
                    }
                    ScenarioStep::OpenOmniboxDropdown { query } => {
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.close_transient_popovers();
                                b.omnibox.update(cx, |input, cx| {
                                    input.set_text(&query, false, window, cx);
                                    input.focus_and_select_all(window, cx);
                                });
                                b.refresh_omnibox_suggestions(&query, cx);
                            });
                        });
                    }
                    ScenarioStep::OpenDownloads { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.downloads_popover_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::ToggleBookmark => {
                        let _ = this.update(cx, |b, cx| {
                            b.toggle_active_bookmark(cx);
                        });
                    }
                    ScenarioStep::SetBookmarksBar { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.bookmarks_bar_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetHistoryPanel { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.history_panel_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::TriggerDownload { url, filename } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            let proxy = b.download_proxy_for_tab(Some(tid));
                            let _ = b.downloads.start_download_with_proxy(
                                Some(tid),
                                url,
                                filename,
                                proxy,
                            );
                            cx.notify();
                        });
                    }
                    ScenarioStep::ShowContextMenu {
                        x,
                        y,
                        link_url,
                        selection_text,
                    } => {
                        let _ = this.update(cx, |b, cx| {
                            let tab = b.tabs.active_tab().clone();
                            b.close_transient_popovers();
                            b.page_context_menu = Some((
                                tab.id,
                                ContextMenuPayload {
                                    x,
                                    y,
                                    link_url,
                                    media_url: None,
                                    selection_text,
                                    editable: false,
                                    can_go_back: tab.nav.can_go_back,
                                    can_go_forward: tab.nav.can_go_forward,
                                },
                            ));
                            cx.notify();
                        });
                    }
                    ScenarioStep::SimulateLinkHover { url } => {
                        let _ = this.update(cx, |b, cx| {
                            b.hovered_link = url;
                            cx.notify();
                        });
                    }
                    ScenarioStep::MuteTab { muted } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.tabs.set_muted_tab(tid, muted);
                            if let Some(sup) = &b.supervisor {
                                sup.set_muted(tid, muted);
                            }
                            cx.notify();
                        });
                    }
                    ScenarioStep::SaveSession => {
                        let _ = this.update(cx, |b, _| {
                            b.maybe_save_session(true);
                        });
                    }
                    ScenarioStep::CaptureWindow { path } => {
                        // Drain any queued engine events/surfaces and force a GPUI frame draw so
                        // `window.render_to_image()` reflects the latest viewport & overlay state.
                        let _ = this.update(cx, |b, cx| {
                            b.process_pending_events_and_inputs(cx);
                            b.drain_and_present_surfaces(cx);
                        });
                        let _ = window_handle.update(cx, |_, window, cx| {
                            window.refresh();
                            window.draw(cx).clear(cx);
                        });
                        cx.background_executor()
                            .timer(Duration::from_millis(80))
                            .await;
                        let capture_res = window_handle.update(cx, |_, window, cx| {
                            window.refresh();
                            window.draw(cx).clear(cx);
                            capture_active_window_png(&path, Some(window))
                        });
                        match capture_res {
                            Ok(Ok(())) => {
                                info!(path = %path.display(), "captured window screenshot");
                            }
                            Ok(Err(e)) | Err(e) => {
                                error!(?e, path = %path.display(), "scenario CaptureWindow failed");
                            }
                        }
                    }
                    ScenarioStep::Quit => {
                        let _ = this.update(cx, |b, _| {
                            b.maybe_save_session(true);
                            b.write_bench_report();
                        });
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                }
            }

            let _ = this.update(cx, |b, _| {
                b.maybe_save_session(true);
                b.write_bench_report();
            });
            cx.update(|cx| cx.quit());
            std::process::exit(0);
        })
        .detach();
    }

    fn process_pending_events_and_inputs(&mut self, cx: &mut Context<Self>) {
        let mut changed = false;

        // 1. Drain native viewport input events and route to active tab.
        let active_tab = self.tabs.active_tab_id();
        while let Ok(ev) = self.input_rx.try_recv() {
            if matches!(ev, InputEvent::PointerDown { .. }) && self.has_transient_popovers_open() {
                self.close_transient_popovers();
                changed = true;
            }
            if let Some(sup) = &self.supervisor {
                sup.send_input(active_tab, ev);
            }
        }

        // 2. Drain trackpad two-finger horizontal swipe gestures.
        while let Ok(gesture) = self.gesture_rx.try_recv() {
            if let Some(sup) = &self.supervisor {
                match gesture {
                    ViewportGesture::SwipeBack => sup.go_back(active_tab),
                    ViewportGesture::SwipeForward => sup.go_forward(active_tab),
                }
            }
        }

        // 3. Drain viewport right-click context menu requests.
        while let Ok((x, y)) = self.ctx_menu_rx.try_recv() {
            if let Some(sup) = &self.supervisor {
                sup.request_context_menu(active_tab, x, y);
            }
        }

        let mut events = Vec::new();
        if let Some(sup) = &self.supervisor {
            sup.drain_processes();
            while let Ok(ev) = sup.event_rx.try_recv() {
                events.push(ev);
            }
        }

        for ev in events {
            changed = true;
            match ev {
                EngineToShell::Ready { engine, pid } => {
                    self.engine_ready = true;
                    self.engine_pid = Some(pid);
                    self.status_note = format!("{engine:?} PID {pid}");
                    info!(pid, ?engine, "renderer ready");
                }
                EngineToShell::NavigationChanged { tab_id, nav } => {
                    let is_active = tab_id == self.tabs.active_tab_id();
                    let nav_url = nav.url.clone();
                    let nav_title = nav.title.clone();
                    let finished_loading = !nav.is_loading;
                    self.tabs.update_navigation(tab_id, nav);

                    if finished_loading {
                        if let Some(started) = self.nav_started_at.remove(&tab_id) {
                            self.nav_timings.push(NavTimingEntry {
                                url: nav_url.clone(),
                                nav_start_to_complete_ms: started.elapsed().as_millis() as u64,
                            });
                        }
                        if let Some(container_id) =
                            self.tabs.tab(tab_id).map(|t| t.container_id.clone())
                        {
                            let store = self
                                .store
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let _ = store.record_visit(&nav_url, &nav_title, &container_id, false);
                        }
                        self.maybe_save_session(false);
                    }

                    if is_active {
                        self.status_note = nav_url.clone();
                        let tier = self.effective_tier_for_url(&nav_url);
                        let web_theme = self
                            .theme
                            .resolved_web_scheme(tier, Url::parse(&nav_url).ok().as_ref());
                        if let Some(sup) = &mut self.supervisor {
                            sup.set_theme(tab_id, web_theme);
                        }
                    }
                }
                EngineToShell::FaviconChanged { .. } => {}
                EngineToShell::MediaStateChanged { tab_id, media } => {
                    self.tabs.update_media(tab_id, media);
                }
                EngineToShell::DrmDetected { info } => {
                    info!(tab = %info.tab_id, key_system = %info.key_system, "EME/DRM detected");
                    self.drm_banners.insert(info.tab_id, info);
                }
                EngineToShell::CompositingTelemetry { tab_id, stats } => {
                    self.cpu_readback_count = self
                        .cpu_readback_count
                        .saturating_add(stats.cpu_readback_count);
                    self.compositing_stats.insert(tab_id, stats);
                }
                EngineToShell::LinkHovered { tab_id, url } => {
                    if tab_id == self.tabs.active_tab_id() {
                        self.hovered_link = url.filter(|s| !s.trim().is_empty());
                    }
                }
                EngineToShell::FindResult { tab_id, result } => {
                    if tab_id == self.tabs.active_tab_id() {
                        self.find_result = result;
                    }
                }
                EngineToShell::ZoomChanged {
                    tab_id,
                    zoom_factor,
                } => {
                    let _ = self.tabs.set_zoom(tab_id, zoom_factor);
                }
                EngineToShell::ContextMenuRequested { tab_id, payload } => {
                    self.close_transient_popovers();
                    self.page_context_menu = Some((tab_id, payload));
                }
                EngineToShell::OpenNewTabRequested {
                    parent_tab_id,
                    child_tab_id,
                    url,
                    background,
                } => {
                    if let Some(aux_id) = child_tab_id {
                        self.adopt_auxiliary_tab(parent_tab_id, aux_id, &url, !background, cx);
                    } else {
                        let cid = self
                            .tabs
                            .tab(parent_tab_id)
                            .map(|t| t.container_id.clone())
                            .unwrap_or_else(ContainerId::default_container);
                        self.open_new_tab_with_focus(cid, &url, !background, cx);
                    }
                }
                EngineToShell::DownloadRequested {
                    tab_id,
                    url,
                    suggested_filename,
                } => {
                    let proxy = self.download_proxy_for_tab(Some(tab_id));
                    let _ = self.downloads.start_download_with_proxy(
                        Some(tab_id),
                        url,
                        Some(suggested_filename),
                        proxy,
                    );
                    self.downloads_popover_open = true;
                }
                EngineToShell::FramePacingTelemetry { tab_id: _, metrics } => {
                    self.dropped_busy_frames = self
                        .dropped_busy_frames
                        .saturating_add(metrics.dropped_busy_frames);
                }
                EngineToShell::FrameReady { frame } => {
                    self.record_frame(frame.frame_id, frame.compositing_path);
                }
                EngineToShell::Error { tab_id, message } => {
                    self.status_note = match tab_id {
                        Some(id) => format!("Tab {id} error: {message}"),
                        None => format!("Engine error: {message}"),
                    };
                }
                EngineToShell::ShutdownAck => {
                    self.status_note = "Engine shut down".to_owned();
                }
            }
        }

        if changed {
            cx.notify();
        }
    }

    fn schedule_vsync_frame(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.vsync_frame_pending {
            return;
        }
        self.vsync_frame_pending = true;
        let weak = cx.entity().downgrade();
        window.on_next_frame(move |_, cx| {
            let _ = weak.update(cx, |browser, cx| {
                browser.vsync_frame_pending = false;
                browser.drain_and_present_surfaces(cx);
            });
        });
    }

    fn drain_and_present_surfaces(&mut self, cx: &mut Context<Self>) {
        #[cfg(target_os = "macos")]
        {
            let mut mac_frames = Vec::new();
            if let Some(sup) = &self.supervisor {
                sup.drain_processes();
                while let Ok(frame) = sup.surface_rx.try_recv() {
                    mac_frames.push(frame);
                }
            }
            let mut latest_frame = None;
            for frame in mac_frames {
                self.record_frame(frame.meta.frame_id, frame.meta.compositing_path);
                latest_frame = Some(frame);
            }
            if let (Some(frame), Some(host)) = (latest_frame, &self.viewport_host) {
                host.present_frame(&frame, cx);
                cx.notify();
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = cx;
        }
    }

    fn record_frame(&mut self, _frame_id: u64, path: CompositingPath) {
        let now = Instant::now();
        if self.first_frame_ms.is_none() {
            self.first_frame_ms = Some(self.launch_started.elapsed().as_millis() as u64);
        }
        if let Some(prev) = self.last_frame_at {
            let interval_us = now.duration_since(prev).as_micros() as u64;
            if interval_us <= ACTIVE_FRAME_IDLE_GAP_US {
                if self.frame_intervals_us.len() >= MAX_FRAME_INTERVAL_SAMPLES {
                    self.frame_intervals_us.remove(0);
                }
                self.frame_intervals_us.push(interval_us);
            }
        }
        self.last_frame_at = Some(now);

        self.frame_count = self.frame_count.saturating_add(1);
        if path.is_zero_copy() {
            self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
        } else if path == CompositingPath::CpuReadbackFallback {
            self.cpu_readback_count = self.cpu_readback_count.saturating_add(1);
        }

        self.fps_window_frames += 1;
        let elapsed = self.fps_window_start.elapsed();
        if elapsed >= Duration::from_millis(500) {
            self.measured_fps = (self.fps_window_frames as f32) / elapsed.as_secs_f32();
            self.fps_window_frames = 0;
            self.fps_window_start = now;
        }
    }

    fn write_bench_report(&self) {
        let Some(ref path) = self.bench_json_path else {
            return;
        };
        let total_elapsed_secs = self.launch_started.elapsed().as_secs_f64().max(0.001);
        let avg_fps = if self.measured_fps > 0.0 {
            f64::from(self.measured_fps)
        } else {
            (self.frame_count as f64) / total_elapsed_secs
        };
        let last_nav_ms = self
            .nav_timings
            .last()
            .map(|n| n.nav_start_to_complete_ms)
            .unwrap_or(0);
        let report = BenchTelemetryReport {
            engine: self
                .supervisor
                .as_ref()
                .map_or_else(|| "servo".to_owned(), |s| format!("{:?}", s.selection())),
            startup_to_first_frame_ms: self.first_frame_ms.unwrap_or(0),
            nav_start_to_complete_ms: last_nav_ms,
            navigations: self.nav_timings.clone(),
            avg_fps,
            p95_frame_ms: compute_p95_frame_ms(&self.frame_intervals_us),
            total_frames: self.frame_count,
            zero_copy_frames: self.zero_copy_frames,
            dropped_busy_frames: self.dropped_busy_frames,
            cpu_readback_count: self.cpu_readback_count,
        };
        if let Err(e) = report.write_to(path) {
            error!(?e, path = %path.display(), "failed to write --bench-json report");
        } else {
            info!(path = %path.display(), "wrote --bench-json telemetry report");
        }
    }

    fn maybe_save_session(&mut self, force: bool) {
        if !force && self.last_session_save.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_session_save = Instant::now();
        let persistable = self.tabs.to_persistable_snapshot();
        {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.save_session_snapshot(&persistable);
        }
        let session_json_path = self.profile_dir.join("session.json");
        if persistable.tabs.is_empty() {
            let _ = std::fs::remove_file(&session_json_path);
        } else {
            let engine_kind = self
                .supervisor
                .as_ref()
                .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
            let clean_mgr = TabManager::from_snapshot(persistable, engine_kind);
            let _ = clean_mgr.save_session(&session_json_path);
        }
    }

    fn download_proxy_for_tab(&self, tab_id: Option<TabId>) -> Option<SocketAddr> {
        let sup = self.supervisor.as_ref()?;
        let cid = tab_id
            .and_then(|id| self.tabs.tab(id))
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let port = sup.container_proxy_port(&cid);
        Some(port.map_or_else(
            || sup.privacy_proxy_addr(),
            |p| SocketAddr::from(([127, 0, 0, 1], p)),
        ))
    }

    fn has_transient_popovers_open(&self) -> bool {
        self.command_palette_open
            || self.shield_popover_open
            || self.history_panel_open
            || self.downloads_popover_open
            || self.container_picker_open
            || self.page_context_menu.is_some()
            || self.tab_context_menu.is_some()
            || self.omnibox_dropdown.open
    }

    fn close_transient_popovers(&mut self) {
        self.command_palette_open = false;
        self.shield_popover_open = false;
        self.history_panel_open = false;
        self.downloads_popover_open = false;
        self.container_picker_open = false;
        self.page_context_menu = None;
        self.tab_context_menu = None;
        self.omnibox_dropdown.dismiss();
    }

    fn refresh_omnibox_suggestions(&mut self, query: &str, cx: &mut Context<Self>) {
        let open_tabs: Vec<OpenTabCandidate> = self
            .tabs
            .tabs()
            .iter()
            .map(|t| OpenTabCandidate {
                tab_id: t.id,
                title: t.nav.title.clone(),
                url: t.nav.url.clone(),
                container_id: t.container_id.clone(),
            })
            .collect();
        let items = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store
                .query_omnibox_suggestions(query, &open_tabs, 8)
                .unwrap_or_default()
        };
        self.omnibox_dropdown.set_suggestions(items);
        cx.notify();
    }

    fn activate_omnibox_suggestion(
        &mut self,
        suggestion: storage::OmniboxSuggestion,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.omnibox_dropdown.dismiss();
        match suggestion.source {
            SuggestionSource::OpenTab => {
                if let Some(tid) = suggestion.tab_id {
                    self.switch_to_tab(tid, cx);
                    let url = self.tabs.active_tab().nav.url.clone();
                    self.omnibox.update(cx, |input, cx| {
                        input.sync_url(&url, true, window, cx);
                    });
                    return;
                }
                self.navigate_active_tab(&suggestion.url, window, cx);
            }
            SuggestionSource::Bookmark | SuggestionSource::History => {
                self.navigate_active_tab(&suggestion.url, window, cx);
            }
        }
    }

    fn toggle_active_bookmark(&mut self, cx: &mut Context<Self>) {
        let active = self.tabs.active_tab().clone();
        let added = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let res = store
                .toggle_bookmark(&active.nav.url, &active.nav.title)
                .unwrap_or(false);
            self.bookmarks_cache = store.list_bookmarks().unwrap_or_default();
            res
        };
        self.status_note = if added {
            format!("Bookmarked {}", active.nav.url)
        } else {
            format!("Removed bookmark {}", active.nav.url)
        };
        cx.notify();
    }

    fn dispatch_find_in_page(
        &mut self,
        text: String,
        forward: bool,
        find_next: bool,
        cx: &mut Context<Self>,
    ) {
        let tid = self.tabs.active_tab_id();
        if text.is_empty() {
            self.find_result = FindInPageResult::default();
            if let Some(sup) = &self.supervisor {
                sup.clear_find_in_page(tid);
            }
            cx.notify();
            return;
        }
        if let Some(sup) = &self.supervisor {
            sup.find_in_page(
                tid,
                FindInPageQuery {
                    text,
                    case_sensitive: self.find_case_sensitive,
                    forward,
                    find_next,
                },
            );
        }
        cx.notify();
    }

    fn close_find_bar(&mut self, cx: &mut Context<Self>) {
        self.find_bar_open = false;
        self.find_result = FindInPageResult::default();
        let tid = self.tabs.active_tab_id();
        if let Some(sup) = &self.supervisor {
            sup.clear_find_in_page(tid);
        }
        cx.notify();
    }

    fn apply_zoom(&mut self, tab_id: TabId, zoom_factor: f32, cx: &mut Context<Self>) {
        if let Some(clamped) = self.tabs.set_zoom(tab_id, zoom_factor) {
            if let Some(sup) = &self.supervisor {
                sup.set_zoom(tab_id, clamped);
            }
            self.status_note = format!("Zoom: {:.0}%", clamped * 100.0);
            cx.notify();
        }
    }

    fn default_privacy_tier(&self) -> PrivacyTier {
        self.privacy_broker()
            .map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .policy()
                    .default_tier
            })
            .unwrap_or(PrivacyTier::Strict)
    }

    fn effective_tier_for_url(&self, raw_url: &str) -> PrivacyTier {
        let host = Url::parse(raw_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        self.privacy_broker()
            .map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .effective_tier(&host)
            })
            .unwrap_or(PrivacyTier::Strict)
    }

    fn privacy_broker(&self) -> Option<&Arc<RwLock<privacy_broker::PrivacyBroker>>> {
        self.supervisor.as_ref().map(EngineSupervisor::privacy_broker)
    }

    fn sanitize_and_normalize(&mut self, raw_input: &str) -> String {
        let Ok(parsed) = normalize_address_input(raw_input) else {
            return raw_input.to_owned();
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return parsed.to_string();
        }
        if let Some(broker_arc) = self.privacy_broker() {
            let sanitized = {
                let guard = broker_arc
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.sanitize_url(&parsed)
            };
            if !sanitized.stripped_params.is_empty() {
                self.status_note = format!(
                    "PrivacyBroker stripped {} param(s)",
                    sanitized.stripped_params.len()
                );
            }
            return sanitized.url.to_string();
        }
        parsed.to_string()
    }

    fn navigate_active_tab(
        &mut self,
        raw_input: &str,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        let tab_id = self.tabs.active_tab_id();
        self.drm_banners.remove(&tab_id);
        self.hovered_link = None;
        self.find_result = FindInPageResult::default();
        self.nav_started_at.insert(tab_id, Instant::now());
        self.last_frame_at = None;
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            tab.nav.url = effective_url.clone();
            tab.nav.is_loading = true;
            let cid = tab.container_id.clone();
            let title = tab.nav.title.clone();
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.record_visit(&effective_url, &title, &cid, true);
        }
        if self.mute_all_audio {
            self.tabs.set_muted_tab(tab_id, true);
        }
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&effective_url, true, window, cx);
        });
        if let Some(sup) = &self.supervisor {
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            sup.navigate(tab_id, effective_url);
        }
        self.close_transient_popovers();
        cx.notify();
    }

    fn navigate_active_tab_no_window(&mut self, raw_input: &str, cx: &mut Context<Self>) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        let tab_id = self.tabs.active_tab_id();
        self.drm_banners.remove(&tab_id);
        self.hovered_link = None;
        self.find_result = FindInPageResult::default();
        self.nav_started_at.insert(tab_id, Instant::now());
        self.last_frame_at = None;
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            tab.nav.url = effective_url.clone();
            tab.nav.is_loading = true;
            let cid = tab.container_id.clone();
            let title = tab.nav.title.clone();
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.record_visit(&effective_url, &title, &cid, true);
        }
        if self.mute_all_audio {
            self.tabs.set_muted_tab(tab_id, true);
        }
        if let Some(sup) = &self.supervisor {
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            sup.navigate(tab_id, effective_url);
        }
        self.close_transient_popovers();
        cx.notify();
    }

    fn open_new_tab_with(
        &mut self,
        container_id: ContainerId,
        raw_url: &str,
        cx: &mut Context<Self>,
    ) {
        self.open_new_tab_with_focus(container_id, raw_url, true, cx);
    }

    fn open_new_tab_with_focus(
        &mut self,
        container_id: ContainerId,
        raw_url: &str,
        make_active: bool,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_url);
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
        let new_id = self.tabs.new_tab(
            container_id.clone(),
            engine_kind,
            effective_url.clone(),
            make_active,
        );
        if self.mute_all_audio {
            self.tabs.set_muted_tab(new_id, true);
        }
        self.nav_started_at.insert(new_id, Instant::now());
        self.last_frame_at = None;
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());

        if let Some(sup) = &mut self.supervisor {
            if let Err(e) = sup.spawn_tab(new_id, container_id, web_theme, effective_url) {
                error!(?e, "failed to spawn new tab");
                self.status_note = format!("Tab spawn error: {e}");
            } else {
                if self.mute_all_audio {
                    sup.set_muted(new_id, true);
                }
                if make_active {
                    sup.set_active_tab(new_id);
                }
            }
        }
        self.close_transient_popovers();
        self.maybe_save_session(false);
        cx.notify();
    }

    fn adopt_auxiliary_tab(
        &mut self,
        parent_tab_id: TabId,
        aux_id: TabId,
        raw_url: &str,
        make_active: bool,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_url);
        let cid = self
            .tabs
            .tab(parent_tab_id)
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());

        if let Some(existing) = self.tabs.tab_mut(aux_id) {
            existing.nav.url = effective_url.clone();
            if self.mute_all_audio {
                existing.muted = true;
                existing.media.muted = true;
            }
            if make_active {
                let _ = self.tabs.switch_tab(aux_id);
            }
        } else {
            let mut record = TabRecord::new(aux_id, cid, engine_kind);
            record.nav.url = effective_url.clone();
            record.nav.title = Url::parse(&effective_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| effective_url.clone());
            if self.mute_all_audio {
                record.muted = true;
                record.media.muted = true;
            }
            let mut snap = self.tabs.to_snapshot();
            snap.tabs.push(record);
            if make_active {
                snap.active_tab_id = Some(aux_id);
            }
            self.tabs = TabManager::from_snapshot(snap, engine_kind);
        }

        self.nav_started_at.insert(aux_id, Instant::now());
        self.last_frame_at = None;
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());

        if let Some(sup) = &mut self.supervisor {
            sup.register_auxiliary_tab(parent_tab_id, aux_id);
            sup.set_theme(aux_id, web_theme);
            if self.mute_all_audio {
                sup.set_muted(aux_id, true);
            }
            if make_active {
                sup.set_active_tab(aux_id);
            }
        }
        self.close_transient_popovers();
        self.maybe_save_session(false);
        cx.notify();
    }

    fn duplicate_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if let Some(dup) = self.tabs.duplicate_tab(tab_id) {
            if self.mute_all_audio {
                self.tabs.set_muted_tab(dup.id, true);
            }
            let tier = self.effective_tier_for_url(&dup.nav.url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&dup.nav.url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor
                && sup
                    .spawn_tab(dup.id, dup.container_id, web_theme, dup.nav.url)
                    .is_ok()
            {
                if self.mute_all_audio {
                    sup.set_muted(dup.id, true);
                }
                sup.set_active_tab(dup.id);
                if (dup.zoom_factor - 1.0).abs() > 0.001 {
                    sup.set_zoom(dup.id, dup.zoom_factor);
                }
            }
            self.close_transient_popovers();
            self.maybe_save_session(false);
            cx.notify();
        }
    }

    fn switch_to_tab(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if self.tabs.switch_tab(tab_id).is_some() {
            self.hovered_link = None;
            self.find_result = FindInPageResult::default();
            self.last_frame_at = None;
            let (tab_url, zoom) = self
                .tabs
                .tab(tab_id)
                .map(|t| (t.nav.url.clone(), t.zoom_factor))
                .unwrap_or_else(|| (String::new(), 1.0));
            let tier = self.effective_tier_for_url(&tab_url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&tab_url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor {
                sup.set_active_tab(tab_id);
                sup.set_theme(tab_id, web_theme);
                if (zoom - 1.0).abs() > 0.001 {
                    sup.set_zoom(tab_id, zoom);
                }
            }
            self.maybe_save_session(false);
            cx.notify();
        }
    }

    fn close_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let Some(outcome) = self.tabs.close_tab(tab_id) else {
            return;
        };
        self.drm_banners.remove(&tab_id);
        self.compositing_stats.remove(&tab_id);
        self.nav_started_at.remove(&tab_id);
        self.hovered_link = None;

        let default_tier = self.default_privacy_tier();
        if let Some(sup) = &mut self.supervisor {
            sup.close_tab(tab_id);
            if let Some((fresh_id, cid, _kind, url)) = outcome.replacement_tab {
                if self.mute_all_audio {
                    self.tabs.set_muted_tab(fresh_id, true);
                }
                let web_theme = self.theme.resolved_web_scheme(default_tier, None);
                let _ = sup.spawn_tab(fresh_id, cid, web_theme, url);
                if self.mute_all_audio {
                    sup.set_muted(fresh_id, true);
                }
            }
            sup.set_active_tab(outcome.new_active_tab_id);
        }
        self.maybe_save_session(false);
        cx.notify();
    }

    fn toggle_mute_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if let Some(muted) = self.tabs.toggle_mute_tab(tab_id) {
            let _ = self.tabs.set_muted_tab(tab_id, muted);
            if let Some(sup) = &self.supervisor {
                sup.set_muted(tab_id, muted);
            }
            cx.notify();
        }
    }

    fn toggle_park_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.tab(tab_id) else {
            return;
        };
        let currently_parked = tab.lifecycle == TabLifecycleState::Parked;
        if currently_parked {
            if self.tabs.wake_tab(tab_id)
                && let Some(sup) = &self.supervisor
            {
                sup.set_tab_suspended(tab_id, false);
            }
        } else if self.tabs.park_tab(tab_id)
            && let Some(sup) = &self.supervisor
        {
            sup.set_tab_suspended(tab_id, true);
        }
        cx.notify();
    }

    fn create_group_from_active_tab(&mut self, cx: &mut Context<Self>) {
        let active = self.tabs.active_tab_id();
        if self.tabs.tab(active).is_some_and(|t| t.pinned) {
            self.status_note = "Unpin tab before adding to a group".to_owned();
            cx.notify();
            return;
        }
        let color_idx = self.tabs.groups().len() % TabGroupColor::ALL.len();
        let color = TabGroupColor::ALL[color_idx];
        let title = format!("Group {}", self.tabs.groups().len() + 1);
        let _ = self.tabs.create_group(title, color, &[active]);
        self.command_palette_open = false;
        cx.notify();
    }

    fn cycle_group_color(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        if let Some(group) = self.tabs.group(group_id) {
            let cur_idx = TabGroupColor::ALL
                .iter()
                .position(|&c| c == group.color)
                .unwrap_or(0);
            let next_color = TabGroupColor::ALL[(cur_idx + 1) % TabGroupColor::ALL.len()];
            self.tabs.set_group_color(group_id, next_color);
            cx.notify();
        }
    }

    fn apply_theme_to_shell_and_tabs(&mut self, cx: &mut Context<Self>) {
        let palette = self.theme.palette();
        self.omnibox.update(cx, |input, cx| {
            input.set_palette(palette);
            cx.notify();
        });
        self.find_input.update(cx, |input, cx| {
            input.set_palette(palette);
            cx.notify();
        });

        let live_tab_themes: Vec<(TabId, browser_core::ResolvedTheme)> = self
            .tabs
            .tabs()
            .iter()
            .filter(|tab| tab.lifecycle != TabLifecycleState::Parked)
            .map(|tab| {
                let tier = self.effective_tier_for_url(&tab.nav.url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&tab.nav.url).ok().as_ref());
                (tab.id, web_theme)
            })
            .collect();

        if let Some(sup) = &mut self.supervisor {
            for (tab_id, web_theme) in live_tab_themes {
                sup.set_theme(tab_id, web_theme);
            }
        }
        cx.notify();
    }

    fn set_global_privacy_tier(&mut self, tier: PrivacyTier, cx: &mut Context<Self>) {
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            {
                let mut guard = broker_arc
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.policy_mut().default_tier = tier;
            }
            self.refresh_active_tab_cosmetics_and_theme(cx);
        }
        cx.notify();
    }

    fn toggle_site_override(&mut self, host: &str, cx: &mut Context<Self>) {
        if host.is_empty() {
            return;
        }
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            {
                let mut guard = broker_arc
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.policy().domain_override_match(host).is_some() {
                    guard.policy_mut().clear_domain_override(host);
                } else {
                    let next = match guard.policy().default_tier {
                        PrivacyTier::Balanced => PrivacyTier::Strict,
                        PrivacyTier::Strict | PrivacyTier::Paranoid => PrivacyTier::Balanced,
                    };
                    guard.policy_mut().set_domain_override(host, next);
                }
            }
            self.refresh_active_tab_cosmetics_and_theme(cx);
        }
        cx.notify();
    }

    fn refresh_active_tab_cosmetics_and_theme(&mut self, cx: &mut Context<Self>) {
        let active_id = self.tabs.active_tab_id();
        let active_url = self.tabs.active_tab().nav.url.clone();
        let parsed = Url::parse(&active_url).ok();
        let tier = self.effective_tier_for_url(&active_url);
        let web_theme = self.theme.resolved_web_scheme(tier, parsed.as_ref());

        let bundle = parsed.as_ref().and_then(|u| {
            self.privacy_broker().map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .cosmetic_for_url(u)
            })
        });

        if let Some(sup) = &mut self.supervisor {
            sup.set_theme(active_id, web_theme);
            if let Some(bundle) = bundle {
                sup.update_cosmetic_rules(active_id, bundle.css, bundle.scriptlets);
            }
        }
        cx.notify();
    }

    fn open_html_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Open Local HTML File")),
        });
        let win_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(path) = paths.into_iter().next()
                && let Ok(file_url) = Url::from_file_path(&path)
            {
                let _ = win_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |browser, cx| {
                        browser.navigate_active_tab(file_url.as_str(), window, cx);
                    });
                });
            }
        })
        .detach();
    }

    fn save_session_dialog(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let initial_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&initial_dir, Some("rust-browser-session.json"));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = rx.await {
                let _ = this.update(cx, |browser, cx| {
                    match browser.tabs.save_session(&path) {
                        Ok(()) => {
                            browser.status_note = format!("Saved session to {}", path.display());
                        }
                        Err(e) => {
                            browser.status_note = format!("Save failed: {e}");
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn load_session_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Load Saved Session JSON")),
        });
        let win_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(path) = paths.into_iter().next()
            {
                let _ = win_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |browser, cx| {
                        let engine_kind = browser
                            .supervisor
                            .as_ref()
                            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
                        match TabManager::load_session(&path, engine_kind) {
                            Ok(restored) => {
                                browser.restore_session_tabs(restored, window, cx);
                                browser.status_note =
                                    format!("Loaded session from {}", path.display());
                            }
                            Err(e) => {
                                browser.status_note = format!("Load failed: {e}");
                            }
                        }
                        cx.notify();
                    });
                });
            }
        })
        .detach();
    }

    fn restore_session_tabs(
        &mut self,
        restored: TabManager,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let old_ids: Vec<TabId> = self.tabs.tabs().iter().map(|t| t.id).collect();
        self.tabs = restored;
        if self.mute_all_audio {
            let ids: Vec<TabId> = self.tabs.tabs().iter().map(|t| t.id).collect();
            for tid in ids {
                self.tabs.set_muted_tab(tid, true);
            }
        }
        self.drm_banners.clear();
        self.compositing_stats.clear();
        self.last_frame_at = None;

        let spawn_specs: Vec<_> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| {
                let tier = self.effective_tier_for_url(&tab.nav.url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&tab.nav.url).ok().as_ref());
                (
                    tab.id,
                    tab.container_id.clone(),
                    web_theme,
                    tab.nav.url.clone(),
                    tab.lifecycle == TabLifecycleState::Parked,
                )
            })
            .collect();
        let active_tab_id = self.tabs.active_tab_id();

        if let Some(sup) = &mut self.supervisor {
            for old_id in old_ids {
                sup.close_tab(old_id);
            }
            for (tid, cid, web_theme, url, parked) in spawn_specs {
                let _ = sup.spawn_tab(tid, cid, web_theme, url);
                if self.mute_all_audio {
                    sup.set_muted(tid, true);
                }
                if parked {
                    sup.set_tab_suspended(tid, true);
                }
            }
            sup.set_active_tab(active_tab_id);
        }

        let active_url = self.tabs.active_tab().nav.url.clone();
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&active_url, true, window, cx);
        });
    }

    fn sync_viewport_size(&mut self, window: &Window) {
        let active_id = self.tabs.active_tab_id();
        let has_drm_banner = self.drm_banners.contains_key(&active_id);
        let chrome_height = TITLEBAR_HEIGHT
            + TOOLBAR_HEIGHT
            + if self.bookmarks_bar_open {
                BOOKMARKS_BAR_HEIGHT
            } else {
                0.0
            }
            + if has_drm_banner {
                DRM_BANNER_HEIGHT
            } else {
                0.0
            };
        let win_bounds = window.viewport_size();
        let width = (f32::from(win_bounds.width)).round().max(1.0) as u32;
        let height = (f32::from(win_bounds.height) - chrome_height)
            .round()
            .max(1.0) as u32;
        let next = ViewportSize::new(width, height, window.scale_factor());
        if next != self.last_viewport {
            self.last_viewport = next;
            if let Some(sup) = &mut self.supervisor {
                sup.resize_active(next);
            }
        }
    }

    fn render_tab_pill(
        &self,
        tab: &browser_core::TabRecord,
        group_color: Option<gpui::Rgba>,
        p: theme::ChromePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let tab_id = tab.id;
        let is_active = tab_id == self.tabs.active_tab_id();
        let is_parked = tab.lifecycle == TabLifecycleState::Parked;
        let has_audio_or_mute =
            tab.muted || tab.media.has_audio || tab.media.playback != MediaPlaybackState::None;
        let container_badge = container_badge_style(&tab.container_id, p.theme);

        let title_text = if tab.nav.title.trim().is_empty() {
            tab.nav.url.clone()
        } else {
            tab.nav.title.clone()
        };
        let label = if tab.pinned {
            format!("📌 {title_text}")
        } else if is_parked {
            format!("💤 {title_text}")
        } else {
            title_text
        };

        let border_col = if is_active {
            group_color.unwrap_or(p.accent)
        } else {
            group_color.unwrap_or(p.border)
        };

        let tab_hash = uuid_element_hash(tab_id.as_bytes());
        let mut pill = div()
            .id(("tab", tab_hash))
            .relative()
            .overflow_hidden()
            .h(px(28.0))
            .max_w(if tab.pinned { px(112.0) } else { px(214.0) })
            .px(px(8.0))
            .rounded(px(7.0))
            .bg(if is_active {
                p.tab_active_bg
            } else {
                p.tab_inactive_bg
            })
            .border_1()
            .border_color(border_col)
            .flex()
            .items_center()
            .gap(px(5.0))
            .text_xs()
            .text_color(if is_parked { p.text_muted } else { p.text_primary })
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.switch_to_tab(tab_id, cx);
                    let url = this.tabs.active_tab().nav.url.clone();
                    this.omnibox.update(cx, |input, cx| {
                        input.sync_url(&url, true, window, cx);
                    });
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.close_transient_popovers();
                    this.tab_context_menu = Some((tab_id, f32::from(ev.position.x)));
                    cx.notify();
                }),
            );

        if let Some((c_color, c_label)) = container_badge {
            pill = pill
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .right_0()
                        .h(px(2.5))
                        .bg(c_color),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(4.0))
                        .py(px(1.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .border_1()
                        .border_color(c_color)
                        .text_color(c_color)
                        .text_xs()
                        .child(c_label),
                );
        }

        pill = pill.child(
            div()
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .child(label),
        );

        if has_audio_or_mute {
            let mute_label = if tab.muted { "🔇" } else { "🔊" };
            pill = pill.child(
                div()
                    .id(("tab-mute", tab_hash))
                    .px(px(3.0))
                    .rounded(px(4.0))
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.toggle_mute_tab_by_id(tab_id, cx);
                        }),
                    )
                    .child(mute_label),
            );
        }

        if !tab.pinned {
            pill = pill.child(
                div()
                    .id(("tab-close", tab_hash))
                    .px(px(4.0))
                    .rounded(px(4.0))
                    .text_color(p.text_muted)
                    .hover(|s| s.bg(p.pill_hover_bg).text_color(p.text_primary))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab_by_id(tab_id, cx);
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                        }),
                    )
                    .child("×"),
            );
        }

        pill
    }
}

impl Render for BrowserWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_viewport_size(window);

        let p = self.theme.palette();
        let active_tab = self.tabs.active_tab().clone();
        let active_id = active_tab.id;
        let active_url = active_tab.nav.url.clone();

        // Keep Omnibox URL synced when not actively edited.
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&active_url, false, window, cx);
        });

        let active_host = Url::parse(&active_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();

        let (shield_tier, has_site_override, privacy_stats, recent_events) =
            if let Some(broker_arc) = self.privacy_broker() {
                let guard = broker_arc
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.effective_tier(&active_host),
                    guard.policy().domain_override_match(&active_host).is_some(),
                    guard.stats(),
                    guard.recent_events(6),
                )
            } else {
                (PrivacyTier::Strict, false, Default::default(), Vec::new())
            };

        let engine_label = match self
            .supervisor
            .as_ref()
            .map(EngineSupervisor::selection)
            .unwrap_or(EngineSelection::Servo)
        {
            EngineSelection::Servo => "Servo",
            EngineSelection::TestRenderer => "Test",
        };
        let pid_suffix = self
            .engine_pid
            .map_or_else(String::new, |pid| format!(" #{pid}"));

        let theme_badge_label = match self.theme.mode {
            ThemeMode::System => format!("Auto ({:?})", p.theme),
            ThemeMode::Light => "Light".to_owned(),
            ThemeMode::Dark => "Dark".to_owned(),
        };

        let strip_items = self.tabs.strip_items();
        let drm_info = self.drm_banners.get(&active_id).cloned();

        let viewport_element = {
            #[cfg(target_os = "macos")]
            {
                if let Some(host) = &self.viewport_host {
                    div().size_full().child(host.native_view()).into_any_element()
                } else {
                    div()
                        .size_full()
                        .bg(p.surface_bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(p.text_muted)
                        .child("NativeView unavailable")
                        .into_any_element()
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                div()
                    .size_full()
                    .bg(p.surface_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(p.text_muted)
                    .child(format!(
                        "Linux Wayland DMA-BUF viewport target — frames: {}",
                        self.frame_count
                    ))
                    .into_any_element()
            }
        };

        let mut root = div()
            .id("browser-root")
            .size_full()
            .flex()
            .flex_col()
            .text_color(p.text_primary)
            .on_action(cx.listener(|this, _: &ToggleCommandPalette, _w, cx| {
                let next = !this.command_palette_open;
                this.close_transient_popovers();
                this.command_palette_open = next;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DismissOverlays, window, cx| {
                let had_overlay = this.command_palette_open
                    || this.shield_popover_open
                    || this.history_panel_open
                    || this.downloads_popover_open
                    || this.container_picker_open
                    || this.page_context_menu.is_some()
                    || this.tab_context_menu.is_some()
                    || this.omnibox_dropdown.open
                    || this.find_bar_open;
                if had_overlay {
                    this.close_transient_popovers();
                    if this.find_bar_open {
                        this.close_find_bar(cx);
                    } else {
                        cx.notify();
                    }
                } else if let Some(host) = &this.viewport_host {
                    window.focus(&host.focus_handle(cx), cx);
                }
            }))
            .on_action(cx.listener(|this, _: &NewTab, window, cx| {
                this.open_new_tab_with(ContainerId::default_container(), "https://servo.org/", cx);
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &CloseTab, window, cx| {
                let tid = this.tabs.active_tab_id();
                this.close_tab_by_id(tid, cx);
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &ReloadTab, _w, _cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(sup) = &this.supervisor {
                    sup.reload(tid);
                }
            }))
            .on_action(cx.listener(|this, _: &GoBack, _w, _cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(sup) = &this.supervisor {
                    sup.go_back(tid);
                }
            }))
            .on_action(cx.listener(|this, _: &GoForward, _w, _cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(sup) = &this.supervisor {
                    sup.go_forward(tid);
                }
            }))
            .on_action(cx.listener(|this, _: &FocusOmnibox, window, cx| {
                this.omnibox.update(cx, |input, cx| {
                    input.focus_and_select_all(window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, _w, cx| {
                let _ = this.theme.toggle_manual();
                this.apply_theme_to_shell_and_tabs(cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleMuteTab, _w, cx| {
                let tid = this.tabs.active_tab_id();
                this.toggle_mute_tab_by_id(tid, cx);
            }))
            .on_action(cx.listener(|this, _: &NewTabGroup, _w, cx| {
                this.create_group_from_active_tab(cx);
            }))
            .on_action(cx.listener(|this, _: &TogglePrivacyShield, _w, cx| {
                let next = !this.shield_popover_open;
                this.close_transient_popovers();
                this.shield_popover_open = next;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleFindBar, window, cx| {
                this.find_bar_open = !this.find_bar_open;
                if this.find_bar_open {
                    this.find_input.update(cx, |input, cx| {
                        input.focus_and_select_all(window, cx);
                    });
                    cx.notify();
                } else {
                    this.close_find_bar(cx);
                    if let Some(host) = &this.viewport_host {
                        window.focus(&host.focus_handle(cx), cx);
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &FindNext, _w, cx| {
                if this.find_bar_open {
                    let q = this.find_input.read(cx).text().to_owned();
                    this.dispatch_find_in_page(q, true, true, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ZoomIn, _w, cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(next) = this.tabs.zoom_in(tid) {
                    this.apply_zoom(tid, next, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ZoomOut, _w, cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(next) = this.tabs.zoom_out(tid) {
                    this.apply_zoom(tid, next, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ZoomReset, _w, cx| {
                let tid = this.tabs.active_tab_id();
                if let Some(next) = this.tabs.reset_zoom(tid) {
                    this.apply_zoom(tid, next, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleBookmark, _w, cx| {
                this.toggle_active_bookmark(cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleBookmarksBar, _w, cx| {
                this.bookmarks_bar_open = !this.bookmarks_bar_open;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleHistoryPanel, _w, cx| {
                let next = !this.history_panel_open;
                this.close_transient_popovers();
                this.history_panel_open = next;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleDownloadsPopover, _w, cx| {
                let next = !this.downloads_popover_open;
                this.close_transient_popovers();
                this.downloads_popover_open = next;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleContainerPicker, _w, cx| {
                let next = !this.container_picker_open;
                this.close_transient_popovers();
                this.container_picker_open = next;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &OpenHtmlFile, window, cx| {
                this.open_html_file_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &SaveSessionFile, window, cx| {
                this.save_session_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &LoadSessionFile, window, cx| {
                this.load_session_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &QuitApp, _w, cx| {
                this.maybe_save_session(true);
                this.write_bench_report();
                cx.quit();
            }));

        // 1. Unified Titlebar + Tab Strip (left inset clears macOS traffic lights)
        let mut strip_row = div()
            .flex_1()
            .min_w(px(120.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .overflow_hidden();

        for item in strip_items {
            match item {
                TabStripItem::Tab(tid) => {
                    if let Some(tab) = self.tabs.tab(tid) {
                        strip_row = strip_row.child(self.render_tab_pill(tab, None, p, cx));
                    }
                }
                TabStripItem::Group { group_id, tab_ids } => {
                    if let Some(group) = self.tabs.group(group_id) {
                        let g_color = rgb(group.color.hex_rgb(p.theme));
                        let chevron = if group.collapsed { "▸" } else { "▾" };
                        let pill_label = if group.collapsed {
                            format!("{} ({}) {chevron}", group.title, tab_ids.len())
                        } else {
                            format!("{} {chevron}", group.title)
                        };

                        let mut group_wrap = div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .px(px(4.0))
                            .py(px(2.0))
                            .rounded(px(8.0))
                            .border_b_2()
                            .border_color(g_color)
                            .child(
                                div()
                                    .id(("group-pill", uuid_element_hash(group_id.as_bytes())))
                                    .h(px(26.0))
                                    .px(px(8.0))
                                    .rounded(px(6.0))
                                    .bg(p.pill_bg)
                                    .border_1()
                                    .border_color(g_color)
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            let _ = this.tabs.toggle_group_collapsed(group_id);
                                            cx.notify();
                                        }),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(move |this, _, _, cx| {
                                            this.cycle_group_color(group_id, cx);
                                        }),
                                    )
                                    .child(div().size(px(8.0)).rounded(px(4.0)).bg(g_color))
                                    .child(div().whitespace_nowrap().child(pill_label)),
                            );

                        if !group.collapsed {
                            for tid in tab_ids {
                                if let Some(tab) = self.tabs.tab(tid) {
                                    group_wrap = group_wrap.child(self.render_tab_pill(
                                        tab,
                                        Some(g_color),
                                        p,
                                        cx,
                                    ));
                                }
                            }
                        }

                        strip_row = strip_row.child(group_wrap);
                    }
                }
            }
        }

        strip_row = strip_row
            .child(
                div()
                    .id("new-tab-btn")
                    .h(px(26.0))
                    .w(px(26.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_sm()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.open_new_tab_with(
                                ContainerId::default_container(),
                                "https://servo.org/",
                                cx,
                            );
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                        }),
                    )
                    .child("+"),
            )
            .child(
                div()
                    .id("container-picker-btn")
                    .h(px(26.0))
                    .px(px(6.0))
                    .rounded(px(6.0))
                    .bg(if self.container_picker_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.container_picker_open;
                            this.close_transient_popovers();
                            this.container_picker_open = next;
                            cx.notify();
                        }),
                    )
                    .child("▾"),
            );

        root = root.child(
            div()
                .h(px(TITLEBAR_HEIGHT))
                .w_full()
                .bg(p.titlebar_bg)
                .border_b_1()
                .border_color(p.border)
                .pl(px(78.0))
                .pr(px(12.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(strip_row)
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .text_xs()
                        .text_color(p.text_muted)
                        .child(
                            div()
                                .whitespace_nowrap()
                                .child(format!(
                                    "{engine_label}{pid_suffix} • {:.0} fps • #{}",
                                    self.measured_fps, self.frame_count
                                )),
                        )
                        .child(
                            div()
                                .id("theme-toggle")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(p.pill_bg)
                                .hover(|s| s.bg(p.pill_hover_bg))
                                .text_color(p.text_primary)
                                .whitespace_nowrap()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        let _ = this.theme.toggle_manual();
                                        this.apply_theme_to_shell_and_tabs(cx);
                                    }),
                                )
                                .child(theme_badge_label),
                        ),
                ),
        );

        // 2. Navigation / Editable Omnibox / Media / Privacy Shield Toolbar
        let show_media_controls = active_tab.media.has_audio
            || active_tab.media.playback != MediaPlaybackState::None
            || active_tab.muted;

        let mut toolbar = div()
            .h(px(TOOLBAR_HEIGHT))
            .w_full()
            .bg(p.toolbar_bg)
            .border_b_1()
            .border_color(p.border)
            .px(px(12.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .child(
                div()
                    .id("back-btn")
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .text_xs()
                    .text_color(if active_tab.nav.can_go_back {
                        p.text_primary
                    } else {
                        p.text_muted
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, _| {
                            let tid = this.tabs.active_tab_id();
                            if let Some(sup) = &this.supervisor {
                                sup.go_back(tid);
                            }
                        }),
                    )
                    .child("←"),
            )
            .child(
                div()
                    .id("forward-btn")
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .text_xs()
                    .text_color(if active_tab.nav.can_go_forward {
                        p.text_primary
                    } else {
                        p.text_muted
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, _| {
                            let tid = this.tabs.active_tab_id();
                            if let Some(sup) = &this.supervisor {
                                sup.go_forward(tid);
                            }
                        }),
                    )
                    .child("→"),
            )
            .child(
                div()
                    .id("reload-btn")
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, _| {
                            let tid = this.tabs.active_tab_id();
                            if let Some(sup) = &this.supervisor {
                                sup.reload(tid);
                            }
                        }),
                    )
                    .child(if active_tab.nav.is_loading { "✕" } else { "↻" }),
            );
        let is_bookmarked = self
            .bookmarks_cache
            .iter()
            .any(|b| b.url == active_url);
        let active_downloads = self.downloads.active_count();
        let zoom_pct = (active_tab.zoom_factor * 100.0).round() as i32;

        toolbar = toolbar
            .child(self.omnibox.clone())
            .child(
                div()
                    .id("bookmark-star-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if is_bookmarked {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .text_color(if is_bookmarked {
                        p.accent
                    } else {
                        p.text_muted
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_active_bookmark(cx);
                        }),
                    )
                    .child(if is_bookmarked { "★" } else { "☆" }),
            );

        if (active_tab.zoom_factor - 1.0).abs() > 0.001 {
            toolbar = toolbar.child(
                div()
                    .id("zoom-reset-pill")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.accent_soft)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .text_xs()
                    .text_color(p.text_primary)
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let tid = this.tabs.active_tab_id();
                            if let Some(next) = this.tabs.reset_zoom(tid) {
                                this.apply_zoom(tid, next, cx);
                            }
                        }),
                    )
                    .child(format!("{zoom_pct}%")),
            );
        }

        if show_media_controls {
            let play_icon = if active_tab.media.playback == MediaPlaybackState::Playing {
                "⏸"
            } else {
                "▶"
            };
            let mute_icon = if active_tab.muted { "🔇" } else { "🔊" };
            toolbar = toolbar.child(
                div()
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .text_xs()
                    .child(
                        div()
                            .id("media-play-btn")
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, _| {
                                    let cmd = if active_tab.media.playback
                                        == MediaPlaybackState::Playing
                                    {
                                        MediaCommand::Pause
                                    } else {
                                        MediaCommand::Play
                                    };
                                    if let Some(sup) = &this.supervisor {
                                        sup.media_action(active_id, cmd);
                                    }
                                }),
                            )
                            .child(play_icon),
                    )
                    .child(
                        div()
                            .id("media-mute-btn")
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.toggle_mute_tab_by_id(active_id, cx);
                                }),
                            )
                            .child(mute_icon),
                    ),
            );
        }

        toolbar = toolbar
            .child(
                div()
                    .id("bookmarks-bar-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(7.0))
                    .rounded(px(6.0))
                    .bg(if self.bookmarks_bar_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.bookmarks_bar_open = !this.bookmarks_bar_open;
                            cx.notify();
                        }),
                    )
                    .child("Bookmarks"),
            )
            .child(
                div()
                    .id("history-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(7.0))
                    .rounded(px(6.0))
                    .bg(if self.history_panel_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.history_panel_open;
                            this.close_transient_popovers();
                            this.history_panel_open = next;
                            cx.notify();
                        }),
                    )
                    .child("History"),
            )
            .child(
                div()
                    .id("downloads-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.downloads_popover_open || active_downloads > 0 {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.downloads_popover_open;
                            this.close_transient_popovers();
                            this.downloads_popover_open = next;
                            cx.notify();
                        }),
                    )
                    .child(if active_downloads > 0 {
                        format!("↓ ({active_downloads})")
                    } else {
                        "↓".to_owned()
                    }),
            )
            .child(
                div()
                    .id("shield-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(if self.shield_popover_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.shield_popover_open;
                            this.close_transient_popovers();
                            this.shield_popover_open = next;
                            cx.notify();
                        }),
                    )
                    .child(format!(
                        "Shield: {shield_tier:?} ({})",
                        privacy_stats.blocked_requests
                    )),
            )
            .child(
                div()
                    .id("cmd-palette-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.command_palette_open;
                            this.close_transient_popovers();
                            this.command_palette_open = next;
                            cx.notify();
                        }),
                    )
                    .child("⌘⇧P"),
            );

        root = root.child(toolbar);

        // 2b. Toggleable Bookmarks Bar
        let bookmarks_bar_offset = if self.bookmarks_bar_open {
            BOOKMARKS_BAR_HEIGHT
        } else {
            0.0
        };
        if self.bookmarks_bar_open {
            let mut bm_bar = div()
                .id("bookmarks-bar")
                .h(px(BOOKMARKS_BAR_HEIGHT))
                .w_full()
                .bg(p.toolbar_bg)
                .border_b_1()
                .border_color(p.border)
                .px(px(12.0))
                .flex()
                .items_center()
                .gap(px(6.0))
                .overflow_hidden();

            if self.bookmarks_cache.is_empty() {
                bm_bar = bm_bar.child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No bookmarks yet — press ⌘D or click ☆ to bookmark this page."),
                );
            } else {
                for (idx, bm) in self.bookmarks_cache.iter().take(12).enumerate() {
                    let bm_url = bm.url.clone();
                    let bm_title = bm.title.clone();
                    bm_bar = bm_bar.child(
                        div()
                            .id(("bm-pill", idx))
                            .h(px(22.0))
                            .max_w(px(220.0))
                            .px(px(8.0))
                            .rounded(px(5.0))
                            .bg(p.pill_bg)
                            .hover(|s| s.bg(p.pill_hover_bg))
                            .flex()
                            .items_center()
                            .text_xs()
                            .text_color(p.text_primary)
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.navigate_active_tab(&bm_url, window, cx);
                                }),
                            )
                            .child(format!("★ {bm_title}")),
                    );
                }
            }
            root = root.child(bm_bar);
        }

        // 3. Non-blocking DRM Handoff Banner (when EME detected on active tab)
        let drm_banner_offset = if drm_info.is_some() {
            DRM_BANNER_HEIGHT
        } else {
            0.0
        };
        if let Some(info) = drm_info {
            let target_label = DrmLaunchCommand::button_label(info.recommended_target);
            let info_for_launch = info.clone();
            let (drm_btn_bg, drm_btn_fg) = match p.theme {
                ResolvedTheme::Dark => (p.accent, rgb(0x0f172a)),
                ResolvedTheme::Light => (rgb(0x0369a1), rgb(0xffffff)),
            };
            root = root.child(
                div()
                    .h(px(DRM_BANNER_HEIGHT))
                    .w_full()
                    .bg(p.warning_bg)
                    .border_b_1()
                    .border_color(p.warning_border)
                    .px(px(14.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .text_xs()
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(format!(
                                "DRM playback requested ({}) — Servo handles open HTML5 media; launch external DRM player?",
                                info.key_system
                            )),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("drm-open-btn")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(drm_btn_bg)
                                    .text_color(drm_btn_fg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            match this.drm_launcher.launch(&info_for_launch) {
                                                Ok(cmd) => {
                                                    this.status_note = format!(
                                                        "Handed off DRM to {} {}",
                                                        cmd.program,
                                                        cmd.args.join(" ")
                                                    );
                                                }
                                                Err(e) => {
                                                    this.status_note = format!("DRM launch error: {e}");
                                                }
                                            }
                                            this.drm_banners.remove(&active_id);
                                            cx.notify();
                                        }),
                                    )
                                    .child(target_label),
                            )
                            .child(
                                div()
                                    .id("drm-dismiss-btn")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(p.pill_bg)
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.drm_banners.remove(&active_id);
                                            cx.notify();
                                        }),
                                    )
                                    .child("Dismiss"),
                            ),
                    ),
            );
        }

        // 4. Out-of-process Zero-Copy Viewport
        root = root.child(
            div()
                .id("viewport-container")
                .relative()
                .flex_1()
                .w_full()
                .child(viewport_element),
        );

        // 5. Privacy Shield Popover (composited cleanly above NativeView)
        if self.shield_popover_open {
            let host_display = if active_host.is_empty() {
                "current page".to_owned()
            } else {
                active_host.clone()
            };
            let host_for_override = active_host.clone();

            let mut popover = div()
                .id("privacy-shield-popover")
                .occlude()
                .absolute()
                .top(px(
                    TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + bookmarks_bar_offset + drm_banner_offset + 6.0,
                ))
                .right(px(14.0))
                .w(px(370.0))
                .p(px(14.0))
                .rounded(px(12.0))
                .bg(p.toolbar_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().child("Privacy Shield"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(p.text_muted)
                                .child(host_display),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .children([
                            (PrivacyTier::Balanced, "Balanced"),
                            (PrivacyTier::Strict, "Strict"),
                            (PrivacyTier::Paranoid, "Paranoid"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(idx, (tier, label))| {
                            let is_sel = shield_tier == tier;
                            div()
                                .id(("tier", idx))
                                .flex_1()
                                .py(px(5.0))
                                .rounded(px(6.0))
                                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                                .border_1()
                                .border_color(if is_sel { p.accent } else { p.border })
                                .flex()
                                .justify_center()
                                .text_xs()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_global_privacy_tier(tier, cx);
                                    }),
                                )
                                .child(label)
                        })),
                )
                .child(
                    div()
                        .id("site-override-btn")
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .border_1()
                        .border_color(p.border)
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.toggle_site_override(&host_for_override, cx);
                            }),
                        )
                        .child(if has_site_override {
                            "Clear per-site Shield override"
                        } else {
                            "Toggle 1-click per-site Shield override"
                        }),
                )
                .child(
                    div()
                        .p(px(8.0))
                        .rounded(px(8.0))
                        .bg(p.pill_bg)
                        .text_xs()
                        .text_color(p.text_muted)
                        .child(format!(
                            "Requests: {}  •  Blocked: {}  •  CNAME: {}  •  LocalCDN: {}  •  Params: {}\nProxy: {}  •  Isolated engine processes: {}",
                            privacy_stats.total_requests,
                            privacy_stats.blocked_requests,
                            privacy_stats.cname_uncloaked_blocks,
                            privacy_stats.localcdn_substitutions,
                            privacy_stats.params_stripped,
                            self.supervisor
                                .as_ref()
                                .map_or_else(|| "off".to_owned(), |s| s.privacy_proxy_addr().to_string()),
                            self.supervisor
                                .as_ref()
                                .map_or(0, EngineSupervisor::container_process_count),
                        )),
                );

            let mut events_box = div().flex().flex_col().gap(px(4.0));
            if recent_events.is_empty() {
                events_box = events_box.child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No recent network filter events yet."),
                );
            } else {
                for ev in recent_events.into_iter().rev() {
                    let rule_txt = ev.rule.unwrap_or_else(|| "allow".to_owned());
                    events_box = events_box.child(
                        div()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(p.tab_inactive_bg)
                            .text_xs()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child(format!("{:?} • {} ({rule_txt})", ev.decision, ev.url)),
                    );
                }
            }
            popover = popover.child(events_box);

            root = root.child(deferred(popover).with_priority(2));
        }

        // 6. Command Palette Popover (composited cleanly above NativeView)
        if self.command_palette_open {
            let active_group_id = active_tab.group_id;
            let active_pinned = active_tab.pinned;
            let active_muted = active_tab.muted;

            let mut palette = div()
                .id("command-palette-overlay")
                .occlude()
                .absolute()
                .top(px(TITLEBAR_HEIGHT + 16.0))
                .left(px(180.0))
                .w(px(540.0))
                .p(px(14.0))
                .rounded(px(12.0))
                .bg(p.toolbar_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().child("Command Palette"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(p.text_muted)
                                .child(self.keepassxc_status.clone()),
                        ),
                )
                .child(palette_action_row(
                    "nav-servo",
                    "Navigate → https://servo.org/?utm_source=clearurls_demo",
                    p.pill_bg,
                    cx.listener(|this, _, window, cx| {
                        this.navigate_active_tab(
                            "https://servo.org/?utm_source=clearurls_demo",
                            window,
                            cx,
                        );
                    }),
                ))
                .child(palette_action_row(
                    "nav-work-tab",
                    "New Isolated Container Tab ('work') → https://example.org/",
                    p.pill_bg,
                    cx.listener(|this, _, window, cx| {
                        this.open_new_tab_with(
                            ContainerId::new("work"),
                            "https://example.org/",
                            cx,
                        );
                        let url = this.tabs.active_tab().nav.url.clone();
                        this.omnibox.update(cx, |input, cx| {
                            input.sync_url(&url, true, window, cx);
                        });
                    }),
                ))
                .child(palette_action_row(
                    "group-create",
                    "Tab Group: Create Group From Active Tab",
                    p.pill_bg,
                    cx.listener(|this, _, _, cx| {
                        this.create_group_from_active_tab(cx);
                    }),
                ))
                .child(palette_action_row(
                    "tab-pin",
                    if active_pinned {
                        "Tab: Unpin Active Tab"
                    } else {
                        "Tab: Pin Active Tab"
                    },
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if active_pinned {
                            this.tabs.unpin_tab(active_id);
                        } else {
                            this.tabs.pin_tab(active_id);
                        }
                        this.command_palette_open = false;
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "tab-mute",
                    if active_muted {
                        "Audio: Unmute Active Tab"
                    } else {
                        "Audio: Mute Active Tab"
                    },
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        this.toggle_mute_tab_by_id(active_id, cx);
                        this.command_palette_open = false;
                    }),
                ))
                .child(palette_action_row(
                    "palette-theme",
                    "View: Toggle Dark / Light Theme",
                    p.pill_bg,
                    cx.listener(|this, _, _, cx| {
                        let _ = this.theme.toggle_manual();
                        this.apply_theme_to_shell_and_tabs(cx);
                        this.command_palette_open = false;
                    }),
                ))
                .child(palette_action_row(
                    "palette-open-html",
                    "File: Open Local HTML File…",
                    p.pill_bg,
                    cx.listener(|this, _, window, cx| {
                        this.command_palette_open = false;
                        this.open_html_file_dialog(window, cx);
                    }),
                ))
                .child(palette_action_row(
                    "palette-save-session",
                    "File: Save Session JSON…",
                    p.pill_bg,
                    cx.listener(|this, _, window, cx| {
                        this.command_palette_open = false;
                        this.save_session_dialog(window, cx);
                    }),
                ));

            if let Some(gid) = active_group_id {
                palette = palette
                    .child(palette_action_row(
                        "group-rename",
                        "Tab Group: Rename Active Group → 'Research'",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            let _ = this.tabs.rename_group(gid, "Research");
                            this.command_palette_open = false;
                            cx.notify();
                        }),
                    ))
                    .child(palette_action_row(
                        "group-color",
                        "Tab Group: Cycle Active Group Color",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            this.cycle_group_color(gid, cx);
                            this.command_palette_open = false;
                        }),
                    ))
                    .child(palette_action_row(
                        "group-ungroup",
                        "Tab Group: Ungroup Active Tab",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            let _ = this.tabs.ungroup_tab(active_id);
                            this.command_palette_open = false;
                            cx.notify();
                        }),
                    ))
                    .child(palette_action_row(
                        "group-close",
                        "Tab Group: Close Entire Group",
                        p.pill_bg,
                        cx.listener(move |this, _, window, cx| {
                            let default_tier = this.default_privacy_tier();
                            let outcomes = this.tabs.close_group(gid);
                            for outcome in &outcomes {
                                this.drm_banners.remove(&outcome.closed_tab_id);
                                this.compositing_stats.remove(&outcome.closed_tab_id);
                                if let Some(sup) = &mut this.supervisor {
                                    sup.close_tab(outcome.closed_tab_id);
                                    if let Some((fresh_id, cid, _kind, url)) =
                                        &outcome.replacement_tab
                                    {
                                        if this.mute_all_audio {
                                            this.tabs.set_muted_tab(*fresh_id, true);
                                        }
                                        let web_theme =
                                            this.theme.resolved_web_scheme(default_tier, None);
                                        let _ = sup.spawn_tab(
                                            *fresh_id,
                                            cid.clone(),
                                            web_theme,
                                            url.clone(),
                                        );
                                        if this.mute_all_audio {
                                            sup.set_muted(*fresh_id, true);
                                        }
                                    }
                                }
                            }
                            if let Some(sup) = &mut this.supervisor {
                                sup.set_active_tab(this.tabs.active_tab_id());
                            }
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                            this.command_palette_open = false;
                            cx.notify();
                        }),
                    ));
            } else if let Some(first_gid) = self.tabs.groups().first().map(|g| g.id) {
                palette = palette.child(palette_action_row(
                    "group-move-into",
                    "Tab Group: Move Active Tab Into First Group",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        let _ = this.tabs.move_tab_to_group(active_id, first_gid);
                        this.command_palette_open = false;
                        cx.notify();
                    }),
                ));
            }

            // Park first non-active background tab if available.
            if let Some(bg_tab) = self
                .tabs
                .tabs()
                .iter()
                .find(|t| t.id != active_id && t.lifecycle != TabLifecycleState::Parked)
            {
                let bg_id = bg_tab.id;
                palette = palette.child(palette_action_row(
                    "tab-park-bg",
                    "Memory: Park Background Tab",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        this.toggle_park_tab_by_id(bg_id, cx);
                        this.command_palette_open = false;
                    }),
                ));
            }

            root = root.child(deferred(palette).with_priority(1));
        }

        // 7. Omnibox Autocomplete Dropdown (Open Tabs, Bookmarks, Frecency-ranked History)
        if self.omnibox_dropdown.open && !self.omnibox_dropdown.suggestions.is_empty() {
            let selected_idx = self.omnibox_dropdown.selected_index;
            let mut dropdown = div()
                .id("omnibox-dropdown")
                .occlude()
                .absolute()
                .top(px(TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + 2.0))
                .left(px(120.0))
                .w(px(620.0))
                .p(px(6.0))
                .rounded(px(10.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(3.0));

            for (idx, item) in self.omnibox_dropdown.suggestions.iter().enumerate() {
                let is_sel = selected_idx == Some(idx);
                let badge_bg = match item.source {
                    SuggestionSource::OpenTab => p.accent_soft,
                    SuggestionSource::Bookmark => p.pill_hover_bg,
                    SuggestionSource::History => p.pill_bg,
                };
                let badge_color = match item.source {
                    SuggestionSource::OpenTab => p.accent,
                    SuggestionSource::Bookmark => p.success,
                    SuggestionSource::History => p.text_muted,
                };
                let item_clone = item.clone();
                dropdown = dropdown.child(
                    div()
                        .id(("omnibox-item", idx))
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(if is_sel {
                            p.accent_soft
                        } else {
                            p.toolbar_bg
                        })
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(if is_sel { p.accent } else { p.border })
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.activate_omnibox_suggestion(item_clone.clone(), window, cx);
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .gap(px(1.0))
                                .child(
                                    div()
                                        .text_color(p.text_primary)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(item.title.clone()),
                                )
                                .child(
                                    div()
                                        .text_color(p.text_muted)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(item.url.clone()),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .bg(badge_bg)
                                .text_color(badge_color)
                                .whitespace_nowrap()
                                .child(item.source.badge_label()),
                        ),
                );
            }

            root = root.child(deferred(dropdown).with_priority(5));
        }

        // 8. Find-in-Page Bar (Cmd+F)
        if self.find_bar_open {
            let match_label = if self.find_result.total_matches == 0 {
                if self.find_input.read(cx).text().is_empty() {
                    String::new()
                } else {
                    "0/0".to_owned()
                }
            } else {
                format!(
                    "{}/{}",
                    self.find_result.active_match, self.find_result.total_matches
                )
            };

            let find_bar = div()
                .id("find-in-page-bar")
                .occlude()
                .absolute()
                .top(px(
                    TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + bookmarks_bar_offset + drm_banner_offset + 8.0,
                ))
                .right(px(16.0))
                .w(px(360.0))
                .p(px(8.0))
                .rounded(px(10.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(div().flex_1().child(self.find_input.clone()))
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .whitespace_nowrap()
                        .child(match_label),
                )
                .child(
                    div()
                        .id("find-prev-btn")
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                let q = this.find_input.read(cx).text().to_owned();
                                this.dispatch_find_in_page(q, false, true, cx);
                            }),
                        )
                        .child("▲"),
                )
                .child(
                    div()
                        .id("find-next-btn")
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                let q = this.find_input.read(cx).text().to_owned();
                                this.dispatch_find_in_page(q, true, true, cx);
                            }),
                        )
                        .child("▼"),
                )
                .child(
                    div()
                        .id("find-case-btn")
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(if self.find_case_sensitive {
                            p.accent_soft
                        } else {
                            p.pill_bg
                        })
                        .border_1()
                        .border_color(if self.find_case_sensitive {
                            p.accent
                        } else {
                            p.border
                        })
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.find_case_sensitive = !this.find_case_sensitive;
                                let q = this.find_input.read(cx).text().to_owned();
                                this.dispatch_find_in_page(q, true, false, cx);
                            }),
                        )
                        .child("Aa"),
                )
                .child(
                    div()
                        .id("find-close-btn")
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                this.close_find_bar(cx);
                            }),
                        )
                        .child("✕"),
                );

            root = root.child(deferred(find_bar).with_priority(4));
        }

        // 9. Downloads Manager Popover (Cmd+Shift+J)
        if self.downloads_popover_open {
            let items = self.downloads.items();
            let mut pop = div()
                .id("downloads-popover")
                .occlude()
                .absolute()
                .top(px(
                    TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + bookmarks_bar_offset + drm_banner_offset + 6.0,
                ))
                .right(px(90.0))
                .w(px(380.0))
                .p(px(12.0))
                .rounded(px(12.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().child("Downloads"))
                        .child(
                            div()
                                .id("dl-clear-btn")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(p.pill_bg)
                                .hover(|s| s.bg(p.pill_hover_bg))
                                .text_xs()
                                .text_color(p.text_muted)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.downloads.clear_finished();
                                        cx.notify();
                                    }),
                                )
                                .child("Clear"),
                        ),
                );

            if items.is_empty() {
                pop = pop.child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No downloads yet. Right-click a link → Save Link As."),
                );
            } else {
                for (idx, item) in items.into_iter().take(6).enumerate() {
                    let dl_id = item.id;
                    let progress_txt = match (item.state, item.total_bytes) {
                        (DownloadState::Completed, _) => {
                            format!("Completed • {} B", item.received_bytes)
                        }
                        (DownloadState::Failed, _) => format!(
                            "Failed: {}",
                            item.error.as_deref().unwrap_or("error")
                        ),
                        (DownloadState::Cancelled, _) => "Cancelled".to_owned(),
                        (_, Some(total)) if total > 0 => {
                            let pct = (item.received_bytes * 100) / total;
                            format!("{pct}% ({} / {} B)", item.received_bytes, total)
                        }
                        _ => format!("{:?} • {} B", item.state, item.received_bytes),
                    };

                    let mut row = div()
                        .id(("dl-row", idx))
                        .p(px(8.0))
                        .rounded(px(8.0))
                        .bg(p.pill_bg)
                        .border_1()
                        .border_color(p.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_primary)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(item.filename.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_muted)
                                        .overflow_hidden()
                                        .whitespace_nowrap()
                                        .child(progress_txt),
                                ),
                        );

                    if matches!(item.state, DownloadState::Queued | DownloadState::InProgress) {
                        row = row.child(
                            div()
                                .id(("dl-cancel", idx))
                                .px(px(6.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(p.tab_inactive_bg)
                                .text_xs()
                                .text_color(p.danger)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.downloads.cancel_download(dl_id);
                                        cx.notify();
                                    }),
                                )
                                .child("Cancel"),
                        );
                    } else if item.state == DownloadState::Completed {
                        row = row
                            .child(
                                div()
                                    .id(("dl-open", idx))
                                    .px(px(6.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(p.tab_inactive_bg)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Err(e) = this.downloads.open_download(dl_id) {
                                                this.status_note = format!("Open error: {e}");
                                                cx.notify();
                                            }
                                        }),
                                    )
                                    .child("Open"),
                            )
                            .child(
                                div()
                                    .id(("dl-reveal", idx))
                                    .px(px(6.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(p.tab_inactive_bg)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            if let Err(e) = this.downloads.reveal_in_finder(dl_id) {
                                                this.status_note = format!("Reveal error: {e}");
                                                cx.notify();
                                            }
                                        }),
                                    )
                                    .child("Finder"),
                            );
                    }
                    pop = pop.child(row);
                }
            }
            root = root.child(deferred(pop).with_priority(4));
        }

        // 10. History Panel (Cmd+Y)
        if self.history_panel_open {
            let entries = {
                let guard = self
                    .store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.recent_history(12).unwrap_or_default()
            };

            let mut hist = div()
                .id("history-popover")
                .occlude()
                .absolute()
                .top(px(
                    TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + bookmarks_bar_offset + drm_banner_offset + 6.0,
                ))
                .right(px(130.0))
                .w(px(400.0))
                .p(px(12.0))
                .rounded(px(12.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(div().text_sm().child("History"))
                        .child(
                            div()
                                .id("hist-clear-btn")
                                .px(px(8.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .bg(p.pill_bg)
                                .hover(|s| s.bg(p.pill_hover_bg))
                                .text_xs()
                                .text_color(p.danger)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        let guard = this
                                            .store
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        let _ = guard.clear_history();
                                        cx.notify();
                                    }),
                                )
                                .child("Clear History"),
                        ),
                );

            if entries.is_empty() {
                hist = hist.child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No non-ephemeral browsing history recorded."),
                );
            } else {
                for (idx, entry) in entries.into_iter().enumerate() {
                    let target_url = entry.url.clone();
                    hist = hist.child(
                        div()
                            .id(("hist-row", idx))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(p.pill_bg)
                            .hover(|s| s.bg(p.pill_hover_bg))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .text_xs()
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.navigate_active_tab(&target_url, window, cx);
                                }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(format!("{} — {}", entry.title, entry.url)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(p.text_muted)
                                    .child(format!("{}x", entry.visit_count)),
                            ),
                    );
                }
            }
            root = root.child(deferred(hist).with_priority(4));
        }

        // 11. Container Tab Picker Popover
        if self.container_picker_open {
            let profiles = ContainerProfile::builtins();
            let mut picker = div()
                .id("container-picker-popover")
                .occlude()
                .absolute()
                .top(px(TITLEBAR_HEIGHT + 4.0))
                .left(px(160.0))
                .w(px(260.0))
                .p(px(10.0))
                .rounded(px(10.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(div().text_xs().text_color(p.text_muted).child("New Tab in Container"));

            for (idx, prof) in profiles.into_iter().enumerate() {
                let cid = prof.id.clone();
                let badge_col = container_badge_style(&cid, p.theme)
                    .map(|(c, _)| c)
                    .unwrap_or(p.accent);
                picker = picker.child(
                    div()
                        .id(("container-opt", idx))
                        .px(px(8.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.open_new_tab_with(cid.clone(), "https://servo.org/", cx);
                                let url = this.tabs.active_tab().nav.url.clone();
                                this.omnibox.update(cx, |input, cx| {
                                    input.sync_url(&url, true, window, cx);
                                });
                            }),
                        )
                        .child(div().size(px(10.0)).rounded(px(5.0)).bg(badge_col))
                        .child(prof.name),
                );
            }
            root = root.child(deferred(picker).with_priority(4));
        }

        // 12. Link-Hover Status Bar (bottom-left floating URL pill)
        if let Some(ref hover_url) = self.hovered_link {
            let pill = div()
                .id("link-hover-pill")
                .absolute()
                .bottom(px(10.0))
                .left(px(12.0))
                .max_w(px(520.0))
                .px(px(10.0))
                .py(px(4.0))
                .rounded(px(6.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.border)
                .shadow_md()
                .text_xs()
                .text_color(p.text_primary)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(hover_url.clone());
            root = root.child(deferred(pill).with_priority(3));
        }

        // 13. Page Right-Click Context Menu Overlay
        if let Some((ctx_tab_id, payload)) = self.page_context_menu.clone() {
            let win_bounds = window.viewport_size();
            let win_w = f32::from(win_bounds.width);
            let win_h = f32::from(win_bounds.height);
            let top_chrome =
                TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + bookmarks_bar_offset + drm_banner_offset;
            let menu_x = (payload.x as f32).clamp(12.0, (win_w - 242.0).max(12.0));
            let menu_y = (payload.y as f32 + top_chrome)
                .clamp(top_chrome, (win_h - 220.0).max(top_chrome));
            let mut menu = div()
                .id("page-context-menu")
                .occlude()
                .absolute()
                .top(px(menu_y))
                .left(px(menu_x))
                .w(px(230.0))
                .p(px(6.0))
                .rounded(px(9.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(3.0));

            menu = menu
                .child(palette_action_row(
                    "ctx-back",
                    "Back",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if let Some(sup) = &this.supervisor {
                            sup.go_back(ctx_tab_id);
                        }
                        this.page_context_menu = None;
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "ctx-forward",
                    "Forward",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if let Some(sup) = &this.supervisor {
                            sup.go_forward(ctx_tab_id);
                        }
                        this.page_context_menu = None;
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "ctx-reload",
                    "Reload",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if let Some(sup) = &this.supervisor {
                            sup.reload(ctx_tab_id);
                        }
                        this.page_context_menu = None;
                        cx.notify();
                    }),
                ));

            if let Some(link) = payload.link_url.clone() {
                let link_new_tab = link.clone();
                let link_copy = link.clone();
                let link_save = link;
                menu = menu
                    .child(palette_action_row(
                        "ctx-open-link",
                        "Open Link in New Tab",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            let cid = this
                                .tabs
                                .tab(ctx_tab_id)
                                .map(|t| t.container_id.clone())
                                .unwrap_or_else(ContainerId::default_container);
                            this.open_new_tab_with(cid, &link_new_tab, cx);
                        }),
                    ))
                    .child(palette_action_row(
                        "ctx-copy-link",
                        "Copy Link Address",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(link_copy.clone()));
                            if let Some(sup) = &this.supervisor {
                                sup.context_menu_action(
                                    ctx_tab_id,
                                    ContextMenuActionKind::CopyLink {
                                        url: link_copy.clone(),
                                    },
                                );
                            }
                            this.page_context_menu = None;
                            cx.notify();
                        }),
                    ))
                    .child(palette_action_row(
                        "ctx-save-link",
                        "Save Link As…",
                        p.pill_bg,
                        cx.listener(move |this, _, _, cx| {
                            let proxy = this.download_proxy_for_tab(Some(ctx_tab_id));
                            let _ = this.downloads.start_download_with_proxy(
                                Some(ctx_tab_id),
                                link_save.clone(),
                                None,
                                proxy,
                            );
                            this.page_context_menu = None;
                            this.downloads_popover_open = true;
                            cx.notify();
                        }),
                    ));
            }

            if let Some(media) = payload.media_url.clone() {
                menu = menu.child(palette_action_row(
                    "ctx-copy-media",
                    "Copy Image / Media URL",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(media.clone()));
                        this.page_context_menu = None;
                        cx.notify();
                    }),
                ));
            }

            if let Some(sel) = payload.selection_text.clone()
                && !sel.trim().is_empty()
            {
                menu = menu.child(palette_action_row(
                    "ctx-copy-sel",
                    "Copy Selection",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(sel.clone()));
                        this.page_context_menu = None;
                        cx.notify();
                    }),
                ));
            }

            root = root.child(deferred(menu).with_priority(6));
        }

        // 14. Tab-Strip Right-Click Context Menu
        if let Some((ctx_tab_id, click_x)) = self.tab_context_menu
            && let Some(target_tab) = self.tabs.tab(ctx_tab_id).cloned()
        {
            let win_bounds = window.viewport_size();
            let win_w = f32::from(win_bounds.width);
            let menu_x = click_x.clamp(80.0, (win_w - 222.0).max(80.0));
            let mut tmenu = div()
                .id("tab-context-menu")
                .occlude()
                .absolute()
                .top(px(TITLEBAR_HEIGHT + 2.0))
                .left(px(menu_x))
                .w(px(210.0))
                .p(px(6.0))
                .rounded(px(9.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .flex()
                .flex_col()
                .gap(px(3.0))
                .child(palette_action_row(
                    "tab-ctx-reload",
                    "Reload Tab",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if let Some(sup) = &this.supervisor {
                            sup.reload(ctx_tab_id);
                        }
                        this.tab_context_menu = None;
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "tab-ctx-dup",
                    "Duplicate Tab",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        this.duplicate_tab_by_id(ctx_tab_id, cx);
                    }),
                ))
                .child(palette_action_row(
                    "tab-ctx-mute",
                    if target_tab.muted {
                        "Unmute Tab"
                    } else {
                        "Mute Tab"
                    },
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        this.toggle_mute_tab_by_id(ctx_tab_id, cx);
                        this.tab_context_menu = None;
                    }),
                ))
                .child(palette_action_row(
                    "tab-ctx-pin",
                    if target_tab.pinned {
                        "Unpin Tab"
                    } else {
                        "Pin Tab"
                    },
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        if target_tab.pinned {
                            this.tabs.unpin_tab(ctx_tab_id);
                        } else {
                            this.tabs.pin_tab(ctx_tab_id);
                        }
                        this.tab_context_menu = None;
                        cx.notify();
                    }),
                ));

            if let Some(first_gid) = self.tabs.groups().first().map(|g| g.id)
                && target_tab.group_id != Some(first_gid)
                && !target_tab.pinned
            {
                tmenu = tmenu.child(palette_action_row(
                    "tab-ctx-group",
                    "Move to Group",
                    p.pill_bg,
                    cx.listener(move |this, _, _, cx| {
                        let _ = this.tabs.move_tab_to_group(ctx_tab_id, first_gid);
                        this.tab_context_menu = None;
                        cx.notify();
                    }),
                ));
            }

            tmenu = tmenu.child(palette_action_row(
                "tab-ctx-close",
                "Close Tab",
                p.pill_bg,
                cx.listener(move |this, _, window, cx| {
                    this.close_tab_by_id(ctx_tab_id, cx);
                    this.tab_context_menu = None;
                    let url = this.tabs.active_tab().nav.url.clone();
                    this.omnibox.update(cx, |input, cx| {
                        input.sync_url(&url, true, window, cx);
                    });
                }),
            ));

            root = root.child(deferred(tmenu).with_priority(6));
        }

        root
    }
}

impl Drop for BrowserWindow {
    fn drop(&mut self) {
        self.maybe_save_session(true);
        self.write_bench_report();
    }
}

fn uuid_element_hash(bytes: &[u8; 16]) -> usize {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
    let hi = u64::from_le_bytes(bytes[8..].try_into().unwrap_or([0; 8]));
    (lo ^ hi) as usize
}

fn palette_action_row(
    id: &'static str,
    label: &'static str,
    bg: gpui::Rgba,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(10.0))
        .py(px(7.0))
        .rounded(px(6.0))
        .bg(bg)
        .text_xs()
        .cursor_pointer()
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

fn install_native_menus(cx: &mut App) {
    cx.set_menus(vec![
        Menu {
            name: SharedString::from("Rust Browser"),
            items: vec![
                MenuItem::os_submenu("Services", SystemMenuType::Services),
                MenuItem::separator(),
                MenuItem::action("Quit Rust Browser", QuitApp),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("File"),
            items: vec![
                MenuItem::action("New Tab", NewTab),
                MenuItem::action("Close Tab", CloseTab),
                MenuItem::separator(),
                MenuItem::action("Open HTML File…", OpenHtmlFile),
                MenuItem::action("Save Session…", SaveSessionFile),
                MenuItem::action("Load Session…", LoadSessionFile),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Edit"),
            items: vec![
                MenuItem::action("Cut", omnibox::OmniboxCut),
                MenuItem::action("Copy", omnibox::OmniboxCopy),
                MenuItem::action("Paste", omnibox::OmniboxPaste),
                MenuItem::action("Select All", omnibox::OmniboxSelectAll),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("View"),
            items: vec![
                MenuItem::action("Back", GoBack),
                MenuItem::action("Forward", GoForward),
                MenuItem::action("Reload Page", ReloadTab),
                MenuItem::separator(),
                MenuItem::action("Find in Page…", ToggleFindBar),
                MenuItem::action("Zoom In", ZoomIn),
                MenuItem::action("Zoom Out", ZoomOut),
                MenuItem::action("Actual Size", ZoomReset),
                MenuItem::separator(),
                MenuItem::action("Focus Address Bar", FocusOmnibox),
                MenuItem::action("Toggle Bookmarks Bar", ToggleBookmarksBar),
                MenuItem::action("Bookmark This Page", ToggleBookmark),
                MenuItem::action("Show History", ToggleHistoryPanel),
                MenuItem::action("Show Downloads", ToggleDownloadsPopover),
                MenuItem::action("Toggle Dark / Light Theme", ToggleTheme),
                MenuItem::action("Command Palette", ToggleCommandPalette),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Tabs"),
            items: vec![
                MenuItem::action("New Tab Group From Active Tab", NewTabGroup),
                MenuItem::action("Toggle Mute Active Tab", ToggleMuteTab),
            ],
            disabled: false,
        },
        Menu {
            name: SharedString::from("Privacy"),
            items: vec![MenuItem::action("Toggle Privacy Shield", TogglePrivacyShield)],
            disabled: false,
        },
    ]);
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = ShellCliOptions::parse_from(std::env::args().skip(1))?;

    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let mut bindings = vec![
                KeyBinding::new("cmd-shift-p", ToggleCommandPalette, None),
                KeyBinding::new("ctrl-shift-p", ToggleCommandPalette, None),
                KeyBinding::new("escape", DismissOverlays, None),
                KeyBinding::new("cmd-t", NewTab, None),
                KeyBinding::new("ctrl-t", NewTab, None),
                KeyBinding::new("cmd-w", CloseTab, None),
                KeyBinding::new("ctrl-w", CloseTab, None),
                KeyBinding::new("cmd-r", ReloadTab, None),
                KeyBinding::new("ctrl-r", ReloadTab, None),
                KeyBinding::new("cmd-[", GoBack, None),
                KeyBinding::new("cmd-]", GoForward, None),
                KeyBinding::new("cmd-l", FocusOmnibox, None),
                KeyBinding::new("ctrl-l", FocusOmnibox, None),
                KeyBinding::new("cmd-shift-d", ToggleTheme, None),
                KeyBinding::new("cmd-m", ToggleMuteTab, None),
                KeyBinding::new("cmd-shift-g", NewTabGroup, None),
                KeyBinding::new("cmd-shift-s", TogglePrivacyShield, None),
                KeyBinding::new("cmd-f", ToggleFindBar, None),
                KeyBinding::new("ctrl-f", ToggleFindBar, None),
                KeyBinding::new("cmd-g", FindNext, None),
                KeyBinding::new("cmd-=", ZoomIn, None),
                KeyBinding::new("cmd-+", ZoomIn, None),
                KeyBinding::new("ctrl-=", ZoomIn, None),
                KeyBinding::new("cmd--", ZoomOut, None),
                KeyBinding::new("ctrl--", ZoomOut, None),
                KeyBinding::new("cmd-0", ZoomReset, None),
                KeyBinding::new("ctrl-0", ZoomReset, None),
                KeyBinding::new("cmd-d", ToggleBookmark, None),
                KeyBinding::new("ctrl-d", ToggleBookmark, None),
                KeyBinding::new("cmd-shift-b", ToggleBookmarksBar, None),
                KeyBinding::new("ctrl-shift-b", ToggleBookmarksBar, None),
                KeyBinding::new("cmd-y", ToggleHistoryPanel, None),
                KeyBinding::new("ctrl-y", ToggleHistoryPanel, None),
                KeyBinding::new("cmd-shift-j", ToggleDownloadsPopover, None),
                KeyBinding::new("ctrl-shift-j", ToggleDownloadsPopover, None),
                KeyBinding::new("cmd-o", OpenHtmlFile, None),
                KeyBinding::new("cmd-s", SaveSessionFile, None),
                KeyBinding::new("cmd-q", QuitApp, None),
            ];
            bindings.extend(omnibox_key_bindings());
            cx.bind_keys(bindings);

            cx.on_action(|_: &QuitApp, cx| cx.quit());
            install_native_menus(cx);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(1200.0), px(800.0)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("Rust Browser")),
                    appears_transparent: true,
                    traffic_light_position: Some(point(px(14.0), px(14.0))),
                }),
                window_background: WindowBackgroundAppearance::Blurred,
                ..WindowOptions::default()
            };

            let cli_for_win = cli.clone();
            cx.open_window(options, move |window, cx| {
                cx.new(|cx| BrowserWindow::new(cli_for_win, window, cx))
            })
            .detach_and_log_err(cx);

            cx.activate(true);
        });

    Ok(())
}
