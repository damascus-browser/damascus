//! Production Profile C+ Browser Shell (`browser-shell`) built on official `gpui 0.3.0`.

mod automation;
mod drm;
mod engine_process;
mod omnibox;
mod tabs;
mod theme;
mod viewport_view;

use automation::{CaptureScenario, ScenarioStep, ShellCliOptions, capture_active_window_png};
use browser_core::{
    CompositingPath, CompositingStats, ContainerId, DrmDetectionInfo, DrmHandoffTarget, DrmTrigger,
    EngineKind, InputEvent, MediaCommand, MediaPlaybackState, TabGroupColor, TabGroupId, TabId,
    TabLifecycleState, ThemeMode, ViewportSize, normalize_address_input,
};
use browser_ipc::EngineToShell;
use credential_keepassxc::KeePassXcClient;
use drm::{DrmLaunchCommand, DrmLauncher, SystemDrmLauncher};
use engine_process::{EngineSelection, EngineSupervisor};
use gpui::{
    AnyWindowHandle, App, Context, Entity, KeyBinding, Menu, MenuItem, MouseButton,
    PathPromptOptions, QuitMode, SharedString, Subscription, SystemMenuType, TaskExt as _,
    TitlebarOptions, Window, WindowBackgroundAppearance, WindowBounds, WindowOptions, actions,
    deferred, div, point, prelude::*, px, rgb, size,
};
use omnibox::{OmniboxInput, omnibox_key_bindings};
use privacy_broker::PrivacyTier;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tabs::{TabManager, TabStripItem};
use theme::{ThemeManager, window_appearance_to_resolved};
use tracing::{error, info, warn};
use url::Url;
use viewport_view::ViewportSurfaceHost;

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
        OpenHtmlFile,
        SaveSessionFile,
        LoadSessionFile,
        QuitApp,
    ]
);

const TITLEBAR_HEIGHT: f32 = 42.0;
const TOOLBAR_HEIGHT: f32 = 44.0;
const DRM_BANNER_HEIGHT: f32 = 40.0;

struct BrowserWindow {
    tabs: TabManager,
    theme: ThemeManager,
    omnibox: Entity<OmniboxInput>,
    supervisor: Option<EngineSupervisor>,
    viewport_host: Option<ViewportSurfaceHost>,
    input_rx: Receiver<InputEvent>,
    drm_banners: HashMap<TabId, DrmDetectionInfo>,
    drm_launcher: Arc<dyn DrmLauncher>,
    compositing_stats: HashMap<TabId, CompositingStats>,
    command_palette_open: bool,
    shield_popover_open: bool,
    engine_ready: bool,
    engine_pid: Option<u32>,
    frame_count: u64,
    zero_copy_frames: u64,
    cpu_readback_count: u64,
    measured_fps: f32,
    fps_window_start: Instant,
    fps_window_frames: u32,
    last_viewport: ViewportSize,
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
        let selection = cli.resolve_engine();
        let initial_url = cli
            .initial_url
            .clone()
            .unwrap_or_else(|| "https://servo.org/".to_owned());
        let initial_os_theme = window_appearance_to_resolved(window.appearance());
        let theme_mgr = ThemeManager::new(initial_os_theme);
        let initial_palette = theme_mgr.palette();

        let tabs = TabManager::new(selection.as_engine_kind(), initial_url.clone());
        let initial_tab = tabs.active_tab_id();
        let initial_container = tabs.active_tab().container_id.clone();

        let initial_viewport = ViewportSize::new(
            1200,
            (800.0 - TITLEBAR_HEIGHT - TOOLBAR_HEIGHT) as u32,
            window.scale_factor(),
        );

        let (input_tx, input_rx) = mpsc::channel::<InputEvent>();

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
                host.reserve_action::<OpenHtmlFile>();
                host.reserve_action::<SaveSessionFile>();
                host.reserve_action::<LoadSessionFile>();
                host.reserve_action::<QuitApp>();
                host.set_input_sink(Box::new(move |ev| {
                    let _ = input_tx.send(ev);
                }));
                Some(host)
            }
            Err(e) => {
                error!(?e, "ViewportSurfaceHost initialization failed");
                None
            }
        };

        let initial_web_theme = theme_mgr.resolved_web_scheme(
            PrivacyTier::Strict,
            Url::parse(&initial_url).ok().as_ref(),
        );

        let (supervisor, status_note) = match EngineSupervisor::start(
            selection,
            initial_tab,
            initial_container,
            initial_viewport,
            initial_web_theme,
            initial_url.clone(),
        ) {
            Ok(sup) => (
                Some(sup),
                format!("{:?} connecting…", selection.as_engine_kind()),
            ),
            Err(e) => {
                error!(?e, ?selection, "failed to start EngineSupervisor");
                (None, format!("{selection:?} unavailable: {e}"))
            }
        };

        let weak_self = cx.entity().downgrade();
        let weak_for_cancel = weak_self.clone();
        let viewport_focus_for_submit = viewport_host.as_ref().map(|h| h.focus_handle(cx));
        let viewport_focus_for_cancel = viewport_focus_for_submit.clone();

        let omnibox = cx.new(|cx| {
            OmniboxInput::new(
                initial_url.clone(),
                initial_palette,
                Arc::new(move |raw_url, window, cx| {
                    if let Some(entity) = weak_self.upgrade() {
                        entity.update(cx, |this, cx| {
                            this.navigate_active_tab(&raw_url, window, cx);
                        });
                    }
                    if let Some(ref handle) = viewport_focus_for_submit {
                        window.focus(handle, cx);
                    }
                }),
                Arc::new(move |window, cx| {
                    if let Some(entity) = weak_for_cancel.upgrade() {
                        entity.update(cx, |this, cx| {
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
            )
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

        // 120Hz IPC & surface drain loop.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(8))
                    .await;
                let keep_going = this
                    .update(cx, |browser, cx| {
                        browser.poll_engine(cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        // Optional autonomous smoke-test or capture-scenario driver.
        if cli.smoke_test {
            Self::spawn_smoke_driver(cx);
        } else if let Some(scenario_path) = cli.capture_scenario {
            Self::spawn_scenario_driver(scenario_path, window.window_handle(), cx);
        }

        Self {
            tabs,
            theme: theme_mgr,
            omnibox,
            supervisor,
            viewport_host,
            input_rx,
            drm_banners: HashMap::new(),
            drm_launcher: Arc::new(SystemDrmLauncher),
            compositing_stats: HashMap::new(),
            command_palette_open: false,
            shield_popover_open: false,
            engine_ready: false,
            engine_pid: None,
            frame_count: 0,
            zero_copy_frames: 0,
            cpu_readback_count: 0,
            measured_fps: 0.0,
            fps_window_start: Instant::now(),
            fps_window_frames: 0,
            last_viewport: initial_viewport,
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
                            .update(cx, |b, _| b.frame_count)
                            .unwrap_or(0);
                        loop {
                            let cur = this
                                .update(cx, |b, _| b.frame_count)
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
                    ScenarioStep::SetThemeMode { mode } => {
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
                            b.shield_popover_open = open;
                            if open {
                                b.command_palette_open = false;
                            }
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetCommandPalette { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.command_palette_open = open;
                            if open {
                                b.shield_popover_open = false;
                            }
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
                    ScenarioStep::CaptureWindow { path } => {
                        // Force a synchronous GPUI frame draw so `window.render_to_image()` reflects
                        // all recent tab/group/theme/popover mutations even if DisplayLink is throttled.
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
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                }
            }

            cx.update(|cx| cx.quit());
            std::process::exit(0);
        })
        .detach();
    }

    fn poll_engine(&mut self, cx: &mut Context<Self>) {
        // Drain native viewport input events and route to the active tab.
        let active_tab = self.tabs.active_tab_id();
        while let Ok(ev) = self.input_rx.try_recv() {
            if let Some(sup) = &self.supervisor {
                sup.send_input(active_tab, ev);
            }
        }

        let mut changed = false;
        let mut events = Vec::new();
        #[cfg(target_os = "macos")]
        let mut mac_frames = Vec::new();

        if let Some(sup) = &self.supervisor {
            sup.drain_processes();
            while let Ok(ev) = sup.event_rx.try_recv() {
                events.push(ev);
            }
            #[cfg(target_os = "macos")]
            while let Ok(frame) = sup.surface_rx.try_recv() {
                mac_frames.push(frame);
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
                    self.tabs.update_navigation(tab_id, nav);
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

        #[cfg(target_os = "macos")]
        {
            let mut latest_frame = None;
            for frame in mac_frames {
                self.record_frame(frame.meta.frame_id, frame.meta.compositing_path);
                latest_frame = Some(frame);
            }
            if let (Some(frame), Some(host)) = (latest_frame, &self.viewport_host) {
                host.present_frame(&frame, cx);
                changed = true;
            }
        }

        if changed {
            cx.notify();
        }
    }

    fn record_frame(&mut self, _frame_id: u64, path: CompositingPath) {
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
            self.fps_window_start = Instant::now();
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
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            tab.nav.url = effective_url.clone();
            tab.nav.is_loading = true;
        }
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&effective_url, true, window, cx);
        });
        if let Some(sup) = &self.supervisor {
            sup.navigate(tab_id, effective_url);
        }
        self.command_palette_open = false;
        self.shield_popover_open = false;
        cx.notify();
    }

    fn navigate_active_tab_no_window(&mut self, raw_input: &str, cx: &mut Context<Self>) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        let tab_id = self.tabs.active_tab_id();
        self.drm_banners.remove(&tab_id);
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            tab.nav.url = effective_url.clone();
            tab.nav.is_loading = true;
        }
        if let Some(sup) = &self.supervisor {
            sup.navigate(tab_id, effective_url);
        }
        self.command_palette_open = false;
        self.shield_popover_open = false;
        cx.notify();
    }

    fn open_new_tab_with(
        &mut self,
        container_id: ContainerId,
        raw_url: &str,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_url);
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
        let new_id = self
            .tabs
            .new_tab(container_id.clone(), engine_kind, effective_url.clone(), true);
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());

        if let Some(sup) = &mut self.supervisor {
            if let Err(e) = sup.spawn_tab(new_id, container_id, web_theme, effective_url) {
                error!(?e, "failed to spawn new tab");
                self.status_note = format!("Tab spawn error: {e}");
            } else {
                sup.set_active_tab(new_id);
            }
        }
        self.command_palette_open = false;
        cx.notify();
    }

    fn switch_to_tab(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if self.tabs.switch_tab(tab_id).is_some() {
            let tab_url = self
                .tabs
                .tab(tab_id)
                .map(|t| t.nav.url.clone())
                .unwrap_or_default();
            let tier = self.effective_tier_for_url(&tab_url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&tab_url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor {
                sup.set_active_tab(tab_id);
                sup.set_theme(tab_id, web_theme);
            }
            cx.notify();
        }
    }

    fn close_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let Some(outcome) = self.tabs.close_tab(tab_id) else {
            return;
        };
        self.drm_banners.remove(&tab_id);
        self.compositing_stats.remove(&tab_id);

        let default_tier = self.default_privacy_tier();
        if let Some(sup) = &mut self.supervisor {
            sup.close_tab(tab_id);
            if let Some((fresh_id, cid, _kind, url)) = outcome.replacement_tab {
                let web_theme = self.theme.resolved_web_scheme(default_tier, None);
                let _ = sup.spawn_tab(fresh_id, cid, web_theme, url);
            }
            sup.set_active_tab(outcome.new_active_tab_id);
        }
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
        self.drm_banners.clear();
        self.compositing_stats.clear();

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
        let chrome_height =
            TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + if has_drm_banner { DRM_BANNER_HEIGHT } else { 0.0 };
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
            .h(px(28.0))
            .max_w(if tab.pinned { px(108.0) } else { px(180.0) })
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
            .child(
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
                this.command_palette_open = !this.command_palette_open;
                if this.command_palette_open {
                    this.shield_popover_open = false;
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &DismissOverlays, window, cx| {
                if this.command_palette_open || this.shield_popover_open {
                    this.command_palette_open = false;
                    this.shield_popover_open = false;
                    cx.notify();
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
                this.shield_popover_open = !this.shield_popover_open;
                if this.shield_popover_open {
                    this.command_palette_open = false;
                }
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
            .on_action(|_: &QuitApp, _w, cx| {
                cx.quit();
            });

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

        strip_row = strip_row.child(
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
            )
            .child(self.omnibox.clone());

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
                            this.shield_popover_open = !this.shield_popover_open;
                            if this.shield_popover_open {
                                this.command_palette_open = false;
                            }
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
                            this.command_palette_open = !this.command_palette_open;
                            if this.command_palette_open {
                                this.shield_popover_open = false;
                            }
                            cx.notify();
                        }),
                    )
                    .child("⌘⇧P"),
            );

        root = root.child(toolbar);

        // 3. Non-blocking DRM Handoff Banner (when EME detected on active tab)
        let drm_banner_offset = if drm_info.is_some() {
            DRM_BANNER_HEIGHT
        } else {
            0.0
        };
        if let Some(info) = drm_info {
            let target_label = DrmLaunchCommand::button_label(info.recommended_target);
            let info_for_launch = info.clone();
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
                                    .bg(p.accent)
                                    .text_color(rgb(0xffffff))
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
                .top(px(TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + drm_banner_offset + 6.0))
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
                                        let web_theme =
                                            this.theme.resolved_web_scheme(default_tier, None);
                                        let _ = sup.spawn_tab(
                                            *fresh_id,
                                            cid.clone(),
                                            web_theme,
                                            url.clone(),
                                        );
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

        root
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
                MenuItem::action("Focus Address Bar", FocusOmnibox),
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
