//! Production Profile C+ Browser Shell (`browser-shell`) built on official `gpui 0.3.0`.

mod agent_ui;
mod autofill_ui;
mod automation;
mod bus_host;
mod devtools_rdp;
mod devtools_ui;
mod downloads;
mod drm;
mod engine_process;
mod forge_ui;
mod ml_ui;
mod omnibox;
mod storage;
mod tabs;
mod theme;
mod userscript_ui;
mod viewport_view;

use agent_control::{
    AgentControlService, BiDiServerConfig, BiDiServerHandle, BusServerHandle,
    InProcessMcpDispatcher, McpMode, SafetyPolicy, default_agent_scopes, resolve_bus_socket_path,
    serve_mcp_streams, start_bidi_server,
};
use agent_ui::{AGENT_BANNER_HEIGHT, ephemeral_agent_badge_style};
use anyhow::Context as _;
use autofill_ui::{AutofillAction, AutofillPopoverState};
use automation::{
    BenchTelemetryReport, CaptureScenario, NavTimingEntry, ScenarioStep, ShellCliOptions,
    capture_active_window_png, compute_input_latency_summary, compute_p95_frame_ms,
};
#[cfg(target_os = "macos")]
use automation::{
    active_macos_window_number, capture_window_fallback_png, run_screencapture_to_png,
};
#[cfg(target_os = "macos")]
use base64::Engine as _;
use browser_core::{
    AgentStatusSnapshot, AutofillFillPayload, AutofillFormEvent, BrowserStatusSnapshot,
    CompositingPath, CompositingStats, ContainerId, ContainerProfile, ContextMenuActionKind,
    ContextMenuPayload, DevtoolsPanelKind, DomainPolicy, DownloadState, DrmDetectionInfo,
    DrmHandoffTarget, DrmTrigger, ElementAction, ElementActionResult, EngineKind, FindInPageQuery,
    FindInPageResult, FingerprintLevel, InputEvent, MediaCommand, MediaPlaybackState, Modifiers,
    MouseButton as CoreMouseButton, NavOp, PrivacyEventSink, PrivacyFilterEvent, PrivacyOp,
    ResolvedTheme, ScreenshotOutput, SetOfMarkLabel, SettledResult, SinkDecision, TabGroupColor,
    TabGroupId, TabId, TabLifecycleState, TabOp, TabRecord, ThemeMode, TrustedFillSummary,
    ViewportSize, WebAuthnCeremonyRequest, WebAuthnCeremonyResponse, WebAuthnKind,
    normalize_address_input,
};
use browser_ipc::{EngineToShell, FingerprintConfig, ShellToEngine, UserscriptsBundle};
use bus_host::{AgentShellUiState, GpuiShellBridge, PendingShellRpcs, ShellCommandEnvelope};
use credential_keepassxc::{
    CredentialProvider as _, KeePassXcClient, LoginSummary, PasskeyCreateRequest,
    PasskeyGetRequest, VaultStatus, WebAuthnRouter, default_platform_uv_gate,
};
use devtools_rdp::{RdpClient, RdpDomNode, RdpSessionInfo, RdpStyleSheet};
use devtools_ui::{DevtoolsCallbacks, DevtoolsDockMode, DevtoolsDrawerState};
use downloads::{DownloadManager, default_downloads_dir};
use drm::{DrmLaunchCommand, DrmLauncher, SystemDrmLauncher};
use engine_process::{EngineSelection, EngineSupervisor, WakeTx, wake_channel};
use gpui::{
    AnyWindowHandle, App, ClipboardItem, Context, Entity, KeyBinding, Menu, MenuItem, MouseButton,
    PathPromptOptions, QuitMode, SharedString, Subscription, SystemMenuType, TaskExt as _,
    TitlebarOptions, Window, WindowBackgroundAppearance, WindowBounds, WindowOptions, actions,
    deferred, div, point, prelude::*, px, rgb, size,
};
use omnibox::{OmniboxInput, SuggestionDropdownState, omnibox_key_bindings};
use privacy_broker::PrivacyTier;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use storage::{
    BookmarkEntry, BrowserStore, HistoryEntry, OpenTabCandidate, SuggestionSource,
    default_profile_dir,
};
use tabs::{TabManager, TabStripItem};
use theme::{ThemeManager, container_badge_style, window_appearance_to_resolved};
use tokio::sync::oneshot;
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
        ToggleDevTools,
        ToggleForgePanel,
        ToggleUserscriptsPanel,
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
const MAX_INPUT_LATENCY_SAMPLES: usize = 2048;
const ACTIVE_FRAME_IDLE_GAP_US: u64 = 250_000;

#[derive(Clone, Debug, Default)]
struct Pass2CliOptions {
    bus_socket: Option<PathBuf>,
    token_file: Option<PathBuf>,
    bidi_port: Option<u16>,
    mcp_stdio: bool,
    mcp_mode: McpMode,
    ctl_json: Option<String>,
}

struct ShellPrivacySink {
    ring_sink: Arc<dyn PrivacyEventSink>,
    devtools_tx: mpsc::Sender<PrivacyFilterEvent>,
    wake_tx: Option<WakeTx>,
}

impl PrivacyEventSink for ShellPrivacySink {
    fn on_privacy_event(&self, event: PrivacyFilterEvent) {
        self.ring_sink.on_privacy_event(event.clone());
        let _ = self.devtools_tx.send(event);
        if let Some(ref w) = self.wake_tx {
            w.notify();
        }
    }
}

enum AutofillAsyncResult {
    KeepassStatusBanner(String),
    FormMatched {
        event: AutofillFormEvent,
        status: VaultStatus,
        entries: Vec<LoginSummary>,
    },
    VaultRefreshed {
        tab_id: TabId,
        origin: String,
        status: VaultStatus,
        entries: Vec<LoginSummary>,
        error: Option<String>,
    },
    FillCredential {
        tab_id: TabId,
        payload: AutofillFillPayload,
    },
    TrustedFillCompleted {
        tab_id: TabId,
        payload: Option<AutofillFillPayload>,
        summary: TrustedFillSummary,
        reply: oneshot::Sender<anyhow::Result<TrustedFillSummary>>,
    },
    WebAuthnResolved {
        tab_id: TabId,
        response: WebAuthnCeremonyResponse,
    },
    ErrorNote(String),
}

enum DevtoolsAsyncResult {
    RdpConnected {
        session: Box<RdpSessionInfo>,
        dom_tree: Option<RdpDomNode>,
        stylesheets: Vec<RdpStyleSheet>,
    },
    RdpConnectFailed(String),
    RdpDomRefreshed {
        dom_tree: Option<RdpDomNode>,
        stylesheets: Vec<RdpStyleSheet>,
        error: Option<String>,
    },
    RdpConsoleEval {
        tab_id: TabId,
        result_text: String,
        is_exception: bool,
    },
    StatusNote(String),
}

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
    history_entries_cache: Vec<HistoryEntry>,
    downloads_popover_open: bool,
    container_picker_open: bool,
    hovered_link: Option<String>,
    page_context_menu: Option<(TabId, ContextMenuPayload)>,
    tab_context_menu: Option<(TabId, f32)>,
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
    pending_viewport_sync: bool,
    pending_omnibox_sync: bool,
    mute_all_audio: bool,
    keepassxc_status: String,
    status_note: String,
    // M1 Instrumentation Bus, MCP, BiDi & Agent UX
    tokio_rt: Arc<tokio::runtime::Runtime>,
    agent_service: Arc<AgentControlService>,
    shell_cmd_rx: tokio::sync::mpsc::Receiver<ShellCommandEnvelope>,
    pending_rpcs: PendingShellRpcs,
    som_pending_requests: HashSet<u64>,
    agent_ui: AgentShellUiState,
    custom_containers: Vec<ContainerProfile>,
    privacy_event_rx: Receiver<PrivacyFilterEvent>,
    _bus_handle: Option<BusServerHandle>,
    _bidi_handle: Option<BiDiServerHandle>,
    // M2 KeePassXC & Passkeys
    keepassxc: Arc<KeePassXcClient>,
    webauthn_router: Arc<Mutex<Option<Arc<WebAuthnRouter>>>>,
    autofill_popover: AutofillPopoverState,
    last_autofill_event: Option<AutofillFormEvent>,
    pending_webauthn_req: Option<WebAuthnCeremonyRequest>,
    autofill_ui_tx: mpsc::Sender<AutofillAsyncResult>,
    autofill_ui_rx: Receiver<AutofillAsyncResult>,
    // M3 Split-Plane DevTools & Servo RDP
    devtools_drawer: DevtoolsDrawerState,
    devtools_callbacks: DevtoolsCallbacks,
    devtools_eval_requests: HashMap<u64, TabId>,
    devtools_storage_requests: HashSet<u64>,
    lock_pick_requests: HashSet<u64>,
    last_hover_pick_sent_at: Option<Instant>,
    hover_pick_in_flight: bool,
    user_cosmetic_rules: HashMap<String, Vec<String>>,
    rdp_client: Arc<Mutex<Option<RdpClient>>>,
    devtools_async_tx: mpsc::Sender<DevtoolsAsyncResult>,
    devtools_async_rx: Receiver<DevtoolsAsyncResult>,
    // Pass 3/4: Trusted Plugin Forge, Native Userscripts & Layered System-1 ML UI
    forge_ui: forge_ui::ForgePanelState,
    userscript_ui: userscript_ui::UserscriptPanelState,
    ml_ui: ml_ui::MlUiState,
    // M4 Performance & Telemetry
    last_fps_notify_at: Instant,
    last_idle_park_check: Instant,
    is_bench_mode: bool,
    pending_input_started_at: Option<Instant>,
    input_latencies_us: Vec<u64>,
    window_handle: AnyWindowHandle,
    _appearance_sub: Subscription,
}

/// Non-UI startup state prewarmed on a background thread in parallel with GPUI Metal/AppKit init.
struct PrewarmedStartup {
    launch_started: Instant,
    profile_dir: PathBuf,
    store: Arc<Mutex<BrowserStore>>,
    bookmarks_cache: Vec<BookmarkEntry>,
    tabs: TabManager,
    mute_all_audio: bool,
    prewarmed_viewport: ViewportSize,
    prewarmed_web_theme: ResolvedTheme,
    supervisor: Option<EngineSupervisor>,
    status_note: String,
    tokio_rt: Arc<tokio::runtime::Runtime>,
}

impl PrewarmedStartup {
    fn spawn(cli: ShellCliOptions) -> std::thread::JoinHandle<Self> {
        std::thread::Builder::new()
            .name("browser-prewarm".to_owned())
            .spawn(move || Self::build(&cli))
            .expect("failed to spawn browser-prewarm thread")
    }

    fn build(cli: &ShellCliOptions) -> Self {
        let launch_started = Instant::now();
        let selection = cli.resolve_engine();
        let initial_url = cli
            .initial_url
            .clone()
            .unwrap_or_else(|| "https://servo.org/".to_owned());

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

        // Prewarm with Retina 2.0 scale and default Strict web theme; BrowserWindow::new reconciles
        // immediately if the created window reports a different scale factor or resolved scheme.
        let prewarmed_viewport = ViewportSize::new(
            1200,
            (800.0 - TITLEBAR_HEIGHT - TOOLBAR_HEIGHT) as u32,
            2.0,
        );
        let default_theme_mgr = ThemeManager::new(ResolvedTheme::Dark);
        let prewarmed_web_theme = default_theme_mgr.resolved_web_scheme(
            PrivacyTier::Strict,
            Url::parse(&active_initial_url).ok().as_ref(),
        );

        let (supervisor, status_note) = match EngineSupervisor::start_with_profile(
            selection,
            initial_tab,
            initial_container,
            prewarmed_viewport,
            prewarmed_web_theme,
            active_initial_url,
            Some(&profile_dir),
            mute_all_audio,
        ) {
            Ok(mut sup) => {
                for tab in tabs.tabs().iter().filter(|t| t.id != initial_tab) {
                    let wt = default_theme_mgr.resolved_web_scheme(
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

        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime for agent-control / keepassxc / rdp"),
        );

        Self {
            launch_started,
            profile_dir,
            store,
            bookmarks_cache,
            tabs,
            mute_all_audio,
            prewarmed_viewport,
            prewarmed_web_theme,
            supervisor,
            status_note,
            tokio_rt,
        }
    }
}

impl BrowserWindow {
    fn new(
        cli: ShellCliOptions,
        pass2_cli: Pass2CliOptions,
        prewarm: Option<std::thread::JoinHandle<PrewarmedStartup>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let initial_os_theme = window_appearance_to_resolved(window.appearance());
        let theme_mgr = ThemeManager::new(initial_os_theme);
        let initial_palette = theme_mgr.palette();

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
                host.reserve_action::<ToggleDevTools>();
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

        let PrewarmedStartup {
            launch_started,
            profile_dir,
            store,
            bookmarks_cache,
            tabs,
            mute_all_audio,
            prewarmed_viewport,
            prewarmed_web_theme,
            mut supervisor,
            status_note,
            tokio_rt,
        } = prewarm
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| PrewarmedStartup::build(&cli));

        let active_tab_snapshot = tabs.active_tab().clone();
        let initial_tab = active_tab_snapshot.id;
        let active_initial_url = active_tab_snapshot.nav.url.clone();

        let initial_web_theme = theme_mgr.resolved_web_scheme(
            PrivacyTier::Strict,
            Url::parse(&active_initial_url).ok().as_ref(),
        );
        if let Some(ref mut sup) = supervisor {
            if initial_viewport != prewarmed_viewport {
                sup.resize_active(initial_viewport);
            }
            if initial_web_theme != prewarmed_web_theme {
                sup.set_theme(initial_tab, initial_web_theme);
            }
        }

        let (fallback_wake_tx, fallback_wake_rx) = wake_channel();
        let wake_tx = supervisor
            .as_ref()
            .map_or(fallback_wake_tx, EngineSupervisor::wake_tx);
        let wake_rx = supervisor
            .as_mut()
            .and_then(EngineSupervisor::take_wake_rx)
            .or(Some(fallback_wake_rx));
        let proxy_addr = supervisor.as_ref().map(EngineSupervisor::privacy_proxy_addr);

        let (shell_bridge, shell_cmd_rx) = GpuiShellBridge::channel(Some(wake_tx.clone()));
        let allow_loopback = std::env::var("RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let agent_service = Arc::new(AgentControlService::new(
            Arc::new(shell_bridge),
            SafetyPolicy {
                allow_loopback_fixtures: allow_loopback,
                ..SafetyPolicy::default()
            },
        ));

        let (privacy_event_tx, privacy_event_rx) = mpsc::channel::<PrivacyFilterEvent>();
        if let Some(ref sup) = supervisor {
            let guard = sup
                .privacy_broker()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_event_sink(Arc::new(ShellPrivacySink {
                ring_sink: agent_service.ring_buffers().privacy_event_sink(),
                devtools_tx: privacy_event_tx,
                wake_tx: Some(wake_tx.clone()),
            }));
        }

        if let Err(err) = agent_service.auth().write_bootstrap_token(
            &profile_dir,
            "local-agent",
            default_agent_scopes(),
        ) {
            warn!(?err, "failed to write 0600 Instrumentation Bus bootstrap token");
        }

        let bus_socket_path =
            resolve_bus_socket_path(pass2_cli.bus_socket.as_deref(), Some(&profile_dir));
        #[cfg(unix)]
        let _bus_handle = match tokio_rt.block_on(agent_control::start_bus_server(
            bus_socket_path.clone(),
            Arc::clone(&agent_service),
        )) {
            Ok(h) => Some(h),
            Err(err) => {
                warn!(?err, socket = %bus_socket_path.display(), "failed to start Instrumentation Bus");
                None
            }
        };
        #[cfg(not(unix))]
        let _bus_handle: Option<BusServerHandle> = {
            let _ = &bus_socket_path;
            None
        };

        let _bidi_handle = pass2_cli.bidi_port.and_then(|port| {
            let cfg = BiDiServerConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
                require_auth_token: true,
            };
            match tokio_rt.block_on(start_bidi_server(cfg, Arc::clone(&agent_service))) {
                Ok(h) => Some(h),
                Err(err) => {
                    warn!(?err, port, "failed to start WebDriver BiDi server");
                    None
                }
            }
        });

        if pass2_cli.mcp_stdio {
            let svc = Arc::clone(&agent_service);
            let claims = svc
                .auth()
                .issue_token("mcp-stdio", default_agent_scopes(), None, None)
                .claims;
            let dispatcher = Arc::new(InProcessMcpDispatcher {
                service: svc,
                claims,
            });
            let mode = pass2_cli.mcp_mode;
            let win_for_mcp = window.window_handle();
            let (mcp_done_tx, mcp_done_rx) = tokio::sync::oneshot::channel::<()>();
            tokio_rt.spawn(async move {
                let stdin = tokio::io::BufReader::new(tokio::io::stdin());
                let stdout = tokio::io::stdout();
                if let Err(err) = serve_mcp_streams(stdin, stdout, mode, dispatcher).await {
                    warn!(?err, "MCP stdio server exited with error");
                }
                let _ = mcp_done_tx.send(());
            });
            cx.spawn(async move |_this, cx| {
                let _ = mcp_done_rx.await;
                let _ = win_for_mcp.update(cx, |_, _, cx| cx.quit());
            })
            .detach();
        }

        if let Some(ref host) = viewport_host {
            let wake_in = wake_tx.clone();
            host.set_input_sink(Box::new(move |ev| {
                let _ = input_tx.send(ev);
                wake_in.notify();
            }));
            let wake_g = wake_tx.clone();
            host.set_gesture_sink(Box::new(move |g| {
                let _ = gesture_tx.send(g);
                wake_g.notify();
            }));
            let wake_c = wake_tx.clone();
            host.set_context_menu_sink(Box::new(move |x, y| {
                let _ = ctx_menu_tx.send((x, y));
                wake_c.notify();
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
                Some(wake_tx.clone()),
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

        let keepassxc = Arc::new(KeePassXcClient::new().with_profile_dir(profile_dir.clone()));
        // Defer USB HID FIDO2 probe + passkey SQLite store off the startup critical path.
        let webauthn_router: Arc<Mutex<Option<Arc<WebAuthnRouter>>>> = Arc::new(Mutex::new(None));
        {
            let router_slot = Arc::clone(&webauthn_router);
            let kpxc_for_webauthn = Arc::clone(&keepassxc);
            let profile_for_webauthn = profile_dir.clone();
            tokio_rt.spawn_blocking(move || {
                let hw_client = credential_keepassxc::Fido2HardwareClient::new()
                    .ok()
                    .map(Arc::new);
                match WebAuthnRouter::new(
                    &profile_for_webauthn,
                    Some(kpxc_for_webauthn),
                    hw_client,
                    default_platform_uv_gate(),
                ) {
                    Ok(router) => {
                        *router_slot
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(Arc::new(router));
                    }
                    Err(err) => {
                        warn!(?err, "failed to initialize WebAuthnRouter platform passkey store");
                    }
                }
            });
        }

        let keepassxc_status = match keepassxc.socket_path() {
            Some(p) => format!("KeePassXC socket: {}", p.display()),
            None => "KeePassXC: awaiting desktop daemon".to_owned(),
        };

        let (autofill_ui_tx, autofill_ui_rx) = mpsc::channel::<AutofillAsyncResult>();
        {
            let kpxc_probe = Arc::clone(&keepassxc);
            let af_tx = autofill_ui_tx.clone();
            let wake_kp = wake_tx.clone();
            tokio_rt.spawn(async move {
                if let Ok(st) = kpxc_probe.status().await {
                    let msg = match st {
                        VaultStatus::Unlocked { vault_name } => format!(
                            "KeePassXC unlocked ({})",
                            vault_name.unwrap_or_else(|| "Vault".to_owned())
                        ),
                        VaultStatus::Locked => "KeePassXC locked".to_owned(),
                        VaultStatus::Unavailable { .. } => {
                            "KeePassXC: awaiting desktop daemon".to_owned()
                        }
                    };
                    let _ = af_tx.send(AutofillAsyncResult::KeepassStatusBanner(msg));
                    wake_kp.notify();
                }
            });
        }

        let (devtools_async_tx, devtools_async_rx) = mpsc::channel::<DevtoolsAsyncResult>();
        let rdp_client = Arc::new(Mutex::new(None));

        let weak_repl = cx.entity().downgrade();
        let viewport_focus_for_repl = viewport_host.as_ref().map(|h| h.focus_handle(cx));
        let console_repl_input = cx.new(|cx| {
            let mut input = OmniboxInput::new(
                "",
                initial_palette,
                Arc::new(move |expr, window, cx| {
                    if !expr.trim().is_empty()
                        && let Some(entity) = weak_repl.upgrade()
                    {
                        entity.update(cx, |this, cx| {
                            this.eval_devtools_console(expr, cx);
                            this.devtools_drawer.console_repl_draft.clear();
                            if let Some(ref ent) = this.devtools_drawer.console_repl_input {
                                ent.update(cx, |inp, cx| inp.set_text("", false, window, cx));
                            }
                        });
                    }
                }),
                Arc::new(move |window, cx| {
                    if let Some(ref handle) = viewport_focus_for_repl {
                        window.focus(handle, cx);
                    }
                }),
                cx,
            );
            input.set_placeholder("Evaluate JS expression (e.g. document.title)…");
            input
        });

        let mut devtools_drawer = DevtoolsDrawerState::with_repl_input(console_repl_input);
        devtools_drawer.current_page_url = active_initial_url.clone();
        devtools_drawer.active_container = active_tab_snapshot.container_id.clone();

        let devtools_callbacks = Self::build_devtools_callbacks(cx.entity().downgrade());

        // Event-driven wakeup via WakeRx: drain events and swap IOSurface immediately on the main thread
        // without deferring `CALayer.setContents` behind `window.on_next_frame()`.
        if let Some(mut wake_rx) = wake_rx {
            let win_handle = window.window_handle();
            cx.spawn(async move |this, cx| {
                while wake_rx.recv().await.is_some() {
                    while wake_rx.try_recv().is_ok() {}
                    let res = win_handle.update(cx, |_, window, cx| {
                        let _ = this.update(cx, |browser, cx| {
                            browser.process_pending_events_and_inputs_with_window(Some(window), cx);
                            browser.drain_and_present_surfaces(cx);
                        });
                    });
                    if res.is_err() {
                        break;
                    }
                }
            })
            .detach();
            // Drain any engine events or frames that arrived during parallel prewarm before the loop attached.
            wake_tx.notify();
        }

        let is_bench_mode = cli.bench_json.is_some();
        if !is_bench_mode {
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_secs(10))
                        .await;
                    let ok = this.update(cx, |browser, cx| {
                        browser.park_idle_tabs_tick(cx);
                    });
                    if ok.is_err() {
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

        let forge_ui = forge_ui::ForgePanelState::new(profile_dir.clone(), cli.safe_mode);
        let userscript_ui =
            userscript_ui::UserscriptPanelState::new(profile_dir.clone(), cli.safe_mode);
        let ml_ui = ml_ui::MlUiState::new(profile_dir.clone());
        let status_note = if cli.safe_mode {
            format!("{status_note} • Safe Mode (plugins & userscripts disabled)")
        } else {
            status_note
        };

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
            history_entries_cache: Vec::new(),
            downloads_popover_open: false,
            container_picker_open: false,
            hovered_link: None,
            page_context_menu: None,
            tab_context_menu: None,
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
            pending_viewport_sync: false,
            pending_omnibox_sync: false,
            mute_all_audio,
            keepassxc_status,
            status_note,
            tokio_rt,
            agent_service,
            shell_cmd_rx,
            pending_rpcs: PendingShellRpcs::new(),
            som_pending_requests: HashSet::new(),
            agent_ui: AgentShellUiState::default(),
            custom_containers: Vec::new(),
            privacy_event_rx,
            _bus_handle,
            _bidi_handle,
            keepassxc,
            webauthn_router,
            autofill_popover: AutofillPopoverState::default(),
            last_autofill_event: None,
            pending_webauthn_req: None,
            autofill_ui_tx,
            autofill_ui_rx,
            devtools_drawer,
            devtools_callbacks,
            devtools_eval_requests: HashMap::new(),
            devtools_storage_requests: HashSet::new(),
            lock_pick_requests: HashSet::new(),
            last_hover_pick_sent_at: None,
            hover_pick_in_flight: false,
            user_cosmetic_rules: HashMap::new(),
            rdp_client,
            devtools_async_tx,
            devtools_async_rx,
            forge_ui,
            userscript_ui,
            ml_ui,
            last_fps_notify_at: Instant::now(),
            last_idle_park_check: Instant::now(),
            is_bench_mode,
            pending_input_started_at: None,
            input_latencies_us: Vec::with_capacity(256),
            window_handle: window.window_handle(),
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
                            browser.shutdown_engines_sync();
                        });
                        info!(frames, zc, readbacks, "smoke-test passed");
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                    Ok((false, ready, frames, zc, readbacks)) => {
                        if started.elapsed() >= timeout {
                            let _ = this.update(cx, |browser, _| {
                                browser.shutdown_engines_sync();
                            });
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
                        let is_ephemeral_agent = container.starts_with("ephemeral-agent-");
                        let _ = this.update(cx, |b, cx| {
                            let cid = ContainerId::new(container);
                            b.open_new_tab_with(cid, &url, cx);
                            if is_ephemeral_agent {
                                let svc = Arc::clone(&b.agent_service);
                                let claims = svc
                                    .auth()
                                    .issue_token("claude-code", default_agent_scopes(), None, None)
                                    .claims;
                                b.tokio_rt.spawn(async move {
                                    let _ = svc
                                        .dispatch(
                                            &claims,
                                            "agent_session",
                                            serde_json::json!({
                                                "op": "start",
                                                "agent_name": "claude-code"
                                            }),
                                        )
                                        .await;
                                });
                            }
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
                            b.set_shield_popover_open(open);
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
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            if key.eq_ignore_ascii_case("F8") {
                                let next_mode = b.devtools_drawer.dock_mode.next();
                                b.devtools_drawer.set_dock_mode(next_mode);
                                b.status_note = format!("DevTools dock: {}", next_mode.label());
                                cx.notify();
                                return;
                            }
                            if key.eq_ignore_ascii_case("F12") {
                                if shift {
                                    b.cycle_devtools_panel(cx);
                                } else {
                                    b.toggle_devtools(cx);
                                }
                                return;
                            }
                            if key.eq_ignore_ascii_case("F9") {
                                let svc = Arc::clone(&b.agent_service);
                                let claims = svc
                                    .auth()
                                    .issue_token("claude-code", default_agent_scopes(), None, None)
                                    .claims;
                                b.tokio_rt.spawn(async move {
                                    let _ = svc
                                        .dispatch(
                                            &claims,
                                            "snapshot",
                                            serde_json::json!({
                                                "tab_id": tid,
                                                "set_of_mark": true
                                            }),
                                        )
                                        .await;
                                });
                                return;
                            }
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
                            b.set_history_panel_open(open);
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
                    ScenarioStep::ShowAutofillDemo { origin, field_rect } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            let event = AutofillFormEvent {
                                tab_id: tid,
                                origin: origin.clone(),
                                action_url: None,
                                focused_field_id: Some("password".to_owned()),
                                fields: vec![browser_core::DetectedFormField {
                                    field_id: "password".to_owned(),
                                    kind: browser_core::FormFieldKind::Password,
                                    name: "password".to_owned(),
                                    autocomplete: "current-password".to_owned(),
                                    rect: field_rect,
                                    has_value: false,
                                }],
                            };
                            let parsed_origin = Url::parse(&origin)
                                .unwrap_or_else(|_| Url::parse("https://github.com/").unwrap());
                            let entries = vec![
                                LoginSummary {
                                    id: credential_keepassxc::EntryId("demo-octocat".to_owned()),
                                    title: "GitHub Personal".to_owned(),
                                    username: "octocat@github.com".to_owned(),
                                    origin: parsed_origin.clone(),
                                    has_totp: true,
                                    has_passkey: true,
                                },
                                LoginSummary {
                                    id: credential_keepassxc::EntryId("demo-work".to_owned()),
                                    title: "GitHub Work Admin".to_owned(),
                                    username: "work-admin@github.com".to_owned(),
                                    origin: parsed_origin,
                                    has_totp: false,
                                    has_passkey: false,
                                },
                            ];
                            b.autofill_popover.open_for_form(
                                &event,
                                VaultStatus::Unlocked {
                                    vault_name: Some("KeePassXC (Personal.kdbx)".to_owned()),
                                },
                                entries,
                            );
                            b.autofill_popover.has_passkey_request = true;
                            cx.notify();
                        });
                    }
                    ScenarioStep::CaptureWindow { path } => {
                        // Drain any queued engine events/surfaces and force a GPUI frame draw so
                        // `window.render_to_image()` reflects the latest viewport & overlay state.
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.process_pending_events_and_inputs_with_window(Some(window), cx);
                                b.drain_and_present_surfaces(cx);
                            });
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
                            b.shutdown_engines_sync();
                        });
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                }
            }

            let _ = this.update(cx, |b, _| {
                b.maybe_save_session(true);
                b.write_bench_report();
                b.shutdown_engines_sync();
            });
            cx.update(|cx| cx.quit());
            std::process::exit(0);
        })
        .detach();
    }

    fn process_pending_events_and_inputs(&mut self, cx: &mut Context<Self>) {
        self.process_pending_events_and_inputs_with_window(None, cx);
    }

    fn process_pending_events_and_inputs_with_window(
        &mut self,
        mut window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;

        if self.pending_omnibox_sync
            && let Some(win) = window.as_deref()
        {
            self.pending_omnibox_sync = false;
            let active_url = self.tabs.active_tab().nav.url.clone();
            self.omnibox.update(cx, |input, cx| {
                input.sync_url(&active_url, false, win, cx);
            });
        }

        // 0. Drain pending ShellBridge commands from Instrumentation Bus / MCP / BiDi.
        while let Ok(cmd) = self.shell_cmd_rx.try_recv() {
            self.handle_shell_command(cmd, window.as_deref_mut(), cx);
            changed = true;
        }

        // 1. Drain native viewport input events and route to active tab (or Element Picker).
        let active_tab = self.tabs.active_tab_id();
        while let Ok(ev) = self.input_rx.try_recv() {
            if self.pending_input_started_at.is_none()
                && matches!(
                    ev,
                    InputEvent::PointerDown { .. }
                        | InputEvent::KeyDown { .. }
                        | InputEvent::Scroll { .. }
                        | InputEvent::ImeCommit { .. }
                )
            {
                self.pending_input_started_at = Some(Instant::now());
            }

            if self.devtools_drawer.picker_active {
                match ev {
                    InputEvent::PointerMove { x, y } => {
                        let due = self
                            .last_hover_pick_sent_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(16));
                        if due
                            && !self.hover_pick_in_flight
                            && let Some(sup) = &self.supervisor
                        {
                            self.last_hover_pick_sent_at = Some(Instant::now());
                            self.hover_pick_in_flight = true;
                            let req_id = self.pending_rpcs.alloc_id();
                            sup.send_to_tab(
                                active_tab,
                                ShellToEngine::PickElementAt {
                                    request_id: req_id,
                                    tab_id: active_tab,
                                    x,
                                    y,
                                },
                            );
                        }
                        continue;
                    }
                    InputEvent::PointerDown {
                        x,
                        y,
                        button: CoreMouseButton::Left,
                        ..
                    } => {
                        if let Some(sup) = &self.supervisor {
                            let req_id = self.pending_rpcs.alloc_id();
                            self.lock_pick_requests.insert(req_id);
                            sup.send_to_tab(
                                active_tab,
                                ShellToEngine::PickElementAt {
                                    request_id: req_id,
                                    tab_id: active_tab,
                                    x,
                                    y,
                                },
                            );
                        }
                        if let Some(hovered) = self.devtools_drawer.hovered_element.clone() {
                            self.devtools_drawer.set_picked_element(Some(hovered), true);
                            changed = true;
                        }
                        continue;
                    }
                    InputEvent::PointerUp {
                        button: CoreMouseButton::Left,
                        ..
                    } => {
                        continue;
                    }
                    _ => {}
                }
            }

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

                    if self.autofill_popover.open
                        && self.autofill_popover.tab_id == Some(tab_id)
                    {
                        let nav_origin = Url::parse(&nav_url)
                            .ok()
                            .map(|u| u.origin().ascii_serialization())
                            .unwrap_or_default();
                        if nav_origin != self.autofill_popover.origin {
                            self.autofill_popover.close();
                        }
                    }

                    if is_active {
                        self.status_note = nav_url.clone();
                        self.devtools_drawer.current_page_url = nav_url.clone();
                        if let Some(win) = window.as_deref() {
                            self.pending_omnibox_sync = false;
                            self.omnibox.update(cx, |input, cx| {
                                input.sync_url(&nav_url, false, win, cx);
                            });
                        } else {
                            self.pending_omnibox_sync = true;
                        }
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
                EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json,
                } => {
                    if self.devtools_eval_requests.remove(&request_id).is_some() {
                        let (level, message, is_exception) = match value_json {
                            Ok(val) => ("log".to_owned(), format!("← {val}"), false),
                            Err(err) => ("error".to_owned(), format!("✖ {err}"), true),
                        };
                        self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
                            timestamp_ms: now_epoch_ms(),
                            tab_id,
                            level,
                            message,
                            source: Some("devtools-repl".to_owned()),
                            line: None,
                            is_exception,
                        });
                    } else {
                        self.pending_rpcs.resolve_eval_js(request_id, value_json);
                    }
                }
                EngineToShell::SnapshotCaptured {
                    request_id,
                    tab_id: _,
                    snapshot,
                } => {
                    if self.som_pending_requests.remove(&request_id) {
                        self.agent_ui.set_of_mark_labels = snapshot
                            .refs
                            .iter()
                            .filter(|r| r.visible)
                            .map(|r| SetOfMarkLabel {
                                ref_id: r.ref_id.clone(),
                                bbox: r.bbox,
                                role: r.role.clone(),
                                label: r.name.clone(),
                            })
                            .collect();
                        self.agent_ui.set_of_mark_visible = true;
                    }
                    self.pending_rpcs.resolve_snapshot(request_id, snapshot);
                }
                EngineToShell::ElementActionResult {
                    request_id,
                    tab_id: _,
                    ok,
                    error,
                } => {
                    self.pending_rpcs.resolve_action(request_id, ok, error);
                }
                EngineToShell::SettledResult {
                    request_id,
                    tab_id: _,
                    settled,
                    inflight_requests,
                    elapsed_ms,
                } => {
                    self.pending_rpcs.resolve_settled(
                        request_id,
                        SettledResult {
                            settled,
                            inflight_requests,
                            elapsed_ms,
                        },
                    );
                }
                EngineToShell::StorageQueried {
                    request_id,
                    tab_id: _,
                    storage,
                } => {
                    if self.devtools_storage_requests.remove(&request_id) {
                        self.devtools_drawer.storage_snapshot = Some(storage);
                    } else {
                        self.pending_rpcs.resolve_storage(request_id, storage);
                    }
                }
                EngineToShell::CookieOpResult {
                    request_id,
                    tab_id,
                    ok,
                    error,
                } => {
                    if self.devtools_storage_requests.remove(&request_id) {
                        if let Some(sup) = &self.supervisor {
                            let refresh_id = self.pending_rpcs.alloc_id();
                            self.devtools_storage_requests.insert(refresh_id);
                            sup.send_to_tab(
                                tab_id,
                                ShellToEngine::QueryStorage {
                                    request_id: refresh_id,
                                    tab_id,
                                },
                            );
                        }
                    } else {
                        self.pending_rpcs.resolve_cookie_op(request_id, ok, error);
                    }
                }
                EngineToShell::ConsoleLogged { entry } => {
                    self.devtools_drawer.push_console_entry(entry.clone());
                    self.agent_service.push_console_entry(entry);
                }
                EngineToShell::NetworkObserved { entry } => {
                    self.devtools_drawer.push_network_entry(entry.clone());
                    self.agent_service.push_network_entry(entry);
                }
                EngineToShell::AutofillFormDetected { event } => {
                    self.handle_autofill_form_detected(event);
                }
                EngineToShell::WebAuthnRequested { request } => {
                    self.handle_webauthn_requested(request);
                }
                EngineToShell::DevtoolsStarted { info } => {
                    self.devtools_drawer.rdp_status =
                        format!("Servo RDP ready on {}:{}", info.host, info.port);
                    self.devtools_drawer.devtools_info = Some(info.clone());
                    if self.devtools_drawer.open
                        && self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
                        && !self.devtools_drawer.rdp_connected
                    {
                        self.connect_devtools_rdp(info);
                    }
                }
                EngineToShell::ElementPicked {
                    request_id,
                    tab_id,
                    info,
                } => {
                    self.hover_pick_in_flight = false;
                    let is_lock =
                        request_id.is_some_and(|id| self.lock_pick_requests.remove(&id));
                    if tab_id == self.tabs.active_tab_id() {
                        self.devtools_drawer.set_picked_element(info, is_lock);
                    }
                }
            }
        }

        // 4. Drain live PrivacyBroker events for DevTools Privacy panel.
        while let Ok(ev) = self.privacy_event_rx.try_recv() {
            self.devtools_drawer.push_privacy_event(ev);
            changed = true;
        }

        // 5. Drain async KeePassXC / WebAuthn results.
        while let Ok(res) = self.autofill_ui_rx.try_recv() {
            self.handle_autofill_async_result(res);
            changed = true;
        }

        // 6. Drain async Servo RDP results.
        while let Ok(res) = self.devtools_async_rx.try_recv() {
            self.handle_devtools_async_result(res);
            changed = true;
        }

        if self.pending_viewport_sync
            && let Some(win) = window.as_deref()
        {
            self.pending_viewport_sync = false;
            self.sync_viewport_size(win);
            changed = true;
        }

        if changed {
            cx.notify();
        }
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
                let bg_changed = host.present_surface_only(&frame);
                if bg_changed {
                    host.present_frame(&frame, cx);
                }
                // Throttle GPUI chrome relayouts (FPS readout) to <= 2 Hz unless background changed.
                if bg_changed || self.last_fps_notify_at.elapsed() >= Duration::from_millis(500) {
                    self.last_fps_notify_at = Instant::now();
                    cx.notify();
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if self.last_fps_notify_at.elapsed() >= Duration::from_millis(500) {
                self.last_fps_notify_at = Instant::now();
                cx.notify();
            }
        }
    }

    fn record_frame(&mut self, _frame_id: u64, path: CompositingPath) {
        let now = Instant::now();
        if let Some(input_started) = self.pending_input_started_at.take() {
            if self.input_latencies_us.len() >= MAX_INPUT_LATENCY_SAMPLES {
                self.input_latencies_us.remove(0);
            }
            self.input_latencies_us
                .push(now.duration_since(input_started).as_micros() as u64);
        }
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
        let avg_fps = if !self.frame_intervals_us.is_empty() {
            let sum_us: u64 = self.frame_intervals_us.iter().copied().sum();
            if sum_us > 0 {
                let mean_us = (sum_us as f64) / (self.frame_intervals_us.len() as f64);
                1_000_000.0 / mean_us
            } else {
                f64::from(self.measured_fps)
            }
        } else if self.measured_fps > 0.0 {
            f64::from(self.measured_fps)
        } else {
            (self.frame_count as f64) / total_elapsed_secs
        };
        let last_nav_ms = self
            .nav_timings
            .last()
            .map(|n| n.nav_start_to_complete_ms)
            .unwrap_or(0);
        let fcp_ms = self.first_frame_ms.map(|ms| ms as f64);
        let lcp_ms = (last_nav_ms > 0)
            .then_some(last_nav_ms as f64)
            .or(fcp_ms);
        let mut rss_pids = self
            .supervisor
            .as_ref()
            .map(EngineSupervisor::active_pids)
            .unwrap_or_default();
        if let Some(pid) = self.engine_pid
            && !rss_pids.contains(&pid)
        {
            rss_pids.push(pid);
        }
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
            fcp_ms,
            lcp_ms,
            memory_rss_bytes: measure_process_tree_rss_bytes(&rss_pids),
            input_latencies_us: compute_input_latency_summary(&self.input_latencies_us),
            speedometer_score: None,
            motionmark_score: None,
        };
        if let Err(e) = report.write_to(path) {
            error!(?e, path = %path.display(), "failed to write --bench-json report");
        } else {
            info!(path = %path.display(), "wrote --bench-json telemetry report");
        }
    }

    fn shutdown_engines_sync(&mut self) {
        if let Some(sup) = &mut self.supervisor {
            sup.shutdown_all_sync();
        }
    }

    fn maybe_save_session(&mut self, force: bool) {
        if !force && self.last_session_save.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_session_save = Instant::now();
        let persistable = self.tabs.to_persistable_snapshot();
        let store = Arc::clone(&self.store);
        let session_json_path = self.profile_dir.join("session.json");
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());

        let persist = move || {
            {
                let guard = store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Err(err) = guard.save_session_snapshot(&persistable) {
                    warn!(?err, "failed to save session snapshot to SQLite");
                }
            }
            if persistable.tabs.is_empty() {
                if let Err(err) = std::fs::remove_file(&session_json_path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    warn!(
                        ?err,
                        path = %session_json_path.display(),
                        "failed to remove empty session.json"
                    );
                }
            } else {
                let clean_mgr = TabManager::from_snapshot(persistable, engine_kind);
                if let Err(err) = clean_mgr.save_session(&session_json_path) {
                    warn!(
                        ?err,
                        path = %session_json_path.display(),
                        "failed to write session.json"
                    );
                }
            }
        };

        if force {
            persist();
        } else {
            self.tokio_rt.spawn_blocking(persist);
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
            || self.forge_ui.open
            || self.userscript_ui.open
            || self.autofill_popover.open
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
        self.forge_ui.open = false;
        self.userscript_ui.open = false;
        self.autofill_popover.close();
    }

    fn refresh_history_cache(&mut self) {
        let guard = self
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.history_entries_cache = guard.recent_history(12).unwrap_or_default();
    }

    fn set_history_panel_open(&mut self, open: bool) {
        self.close_transient_popovers();
        self.history_panel_open = open;
        if open {
            self.refresh_history_cache();
        }
    }

    fn set_shield_popover_open(&mut self, open: bool) {
        self.close_transient_popovers();
        self.shield_popover_open = open;
        if open {
            self.ml_ui.refresh_cached_count();
        }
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
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_url(&effective_url);
        if let Some(sup) = &self.supervisor {
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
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
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_url(&effective_url);
        if let Some(sup) = &self.supervisor {
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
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
        if make_active {
            self.pending_omnibox_sync = true;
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
        if make_active {
            self.pending_omnibox_sync = true;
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
            self.pending_omnibox_sync = true;
            self.close_transient_popovers();
            self.maybe_save_session(false);
            cx.notify();
        }
    }

    fn switch_to_tab(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let was_parked = self
            .tabs
            .tab(tab_id)
            .is_some_and(|t| t.lifecycle == TabLifecycleState::Parked);
        if self.tabs.switch_tab(tab_id).is_some() {
            self.hovered_link = None;
            self.find_result = FindInPageResult::default();
            self.autofill_popover.close();
            self.last_frame_at = None;
            let (tab_url, zoom, cid) = self
                .tabs
                .tab(tab_id)
                .map(|t| (t.nav.url.clone(), t.zoom_factor, t.container_id.clone()))
                .unwrap_or_else(|| (String::new(), 1.0, ContainerId::default_container()));
            self.devtools_drawer.current_page_url = tab_url.clone();
            self.devtools_drawer.active_container = cid;
            let tier = self.effective_tier_for_url(&tab_url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&tab_url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor {
                if was_parked {
                    sup.set_tab_suspended(tab_id, false);
                }
                sup.set_active_tab(tab_id);
                sup.set_theme(tab_id, web_theme);
                if (zoom - 1.0).abs() > 0.001 {
                    sup.set_zoom(tab_id, zoom);
                }
            }
            self.pending_omnibox_sync = true;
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
        self.devtools_eval_requests.retain(|_, tid| *tid != tab_id);
        self.pending_rpcs.prune_stale_or_tab(Some(tab_id));
        if self.autofill_popover.tab_id == Some(tab_id) {
            self.autofill_popover.close();
        }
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
        self.pending_omnibox_sync = true;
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
        if let Some(ref repl_input) = self.devtools_drawer.console_repl_input {
            repl_input.update(cx, |input, cx| {
                input.set_palette(palette);
                cx.notify();
            });
        }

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

    fn set_global_fingerprint_level(&mut self, level: FingerprintLevel, cx: &mut Context<Self>) {
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_fingerprint_level(level);
        }
        self.status_note = format!("Fingerprint Resistance (global): {}", level.label());
        self.sync_all_tabs_fingerprint_config();
        cx.notify();
    }

    fn toggle_site_fingerprint_override(&mut self, host: &str, cx: &mut Context<Self>) {
        if host.is_empty() {
            return;
        }
        let status = if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.policy().fingerprint.domain_override_match(host).is_some() {
                guard.clear_fingerprint_domain_override(host);
                format!("Cleared per-site Fingerprint override for {host}")
            } else {
                let current = guard.effective_fingerprint_level(host);
                let next = if current == FingerprintLevel::Level0Off {
                    FingerprintLevel::Level2BalancedFarbling
                } else {
                    FingerprintLevel::Level0Off
                };
                guard.set_fingerprint_domain_override(host, next);
                format!("Fingerprint override for {host}: {}", next.label())
            }
        } else {
            return;
        };
        self.status_note = status;
        self.sync_all_tabs_fingerprint_config();
        cx.notify();
    }

    fn sync_tab_fingerprint_config(&self, tab_id: TabId, container_id: &ContainerId, url: &str) {
        let site_host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let Some(broker_arc) = self.privacy_broker() else {
            return;
        };
        let (level, farbling_seed, script_js) = {
            let guard = broker_arc
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let level = guard.effective_fingerprint_level(&site_host);
            let seed = guard.farbling_seed_for_context(container_id, &site_host);
            let js = guard.fingerprint_js_for_context(container_id, &site_host);
            (level, seed, js)
        };
        if let Some(sup) = &self.supervisor {
            sup.send_to_tab(
                tab_id,
                ShellToEngine::SetFingerprintConfig(FingerprintConfig {
                    tab_id,
                    level,
                    farbling_seed,
                    script_js,
                }),
            );
        }
    }

    fn sync_active_tab_fingerprint_config(&self) {
        let active = self.tabs.active_tab();
        self.sync_tab_fingerprint_config(active.id, &active.container_id, &active.nav.url);
    }

    fn sync_all_tabs_fingerprint_config(&self) {
        for tab in self.tabs.tabs() {
            self.sync_tab_fingerprint_config(tab.id, &tab.container_id, &tab.nav.url);
        }
    }

    fn sync_all_tabs_userscripts(&mut self) {
        let targets: Vec<(TabId, String)> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| (tab.id, tab.nav.url.clone()))
            .collect();
        for (tab_id, url) in targets {
            let scripts = self.userscript_ui.matched_payloads_for_url(&url);
            if let Some(sup) = &self.supervisor {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle { tab_id, scripts }),
                );
            }
        }
    }

    fn set_ml_power_mode(&mut self, mode: ml_filter::PowerMode, cx: &mut Context<Self>) {
        let filter = match self.ml_ui.ensure_filter() {
            Ok(filter) => filter,
            Err(err) => {
                self.status_note = format!("ML Filter unavailable: {err}");
                cx.notify();
                return;
            }
        };
        let status = self.ml_ui.set_power_mode(mode);
        self.agent_service.safety().set_laya_power_mode(mode);
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.ml_filter().is_none() {
                guard.set_ml_filter(Some(filter));
            } else {
                guard.bump_policy_generation();
            }
        }
        self.status_note = status;
        cx.notify();
    }

    fn wipe_ml_replay_store(&mut self, cx: &mut Context<Self>) {
        let filter = match self.ml_ui.ensure_filter() {
            Ok(filter) => filter,
            Err(err) => {
                self.status_note = format!("ML Replay Store wipe failed: {err}");
                cx.notify();
                return;
            }
        };
        self.status_note = "Wiping encrypted ML Replay Store…".to_owned();
        cx.notify();

        let (tx, rx) = oneshot::channel();
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = filter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.stats().ok().map_or(0, |s| s.replay_entry_count);
            let res = guard
                .wipe_replay_store()
                .map(|()| before)
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });

        cx.spawn(async move |this, cx| {
            let wipe_res = match rx.await {
                Ok(Ok(wiped)) => Ok(wiped),
                Ok(Err(msg)) => Err(anyhow::anyhow!("{msg}")),
                Err(_) => Err(anyhow::anyhow!("ML replay wipe worker dropped")),
            };
            let _ = this.update(cx, |browser, cx| {
                browser.status_note = browser.ml_ui.record_wipe_result(wipe_res);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_global_privacy_tier(&mut self, tier: PrivacyTier, cx: &mut Context<Self>) {
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            {
                let mut guard = broker_arc
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.policy_mut().default_tier = tier;
            }
            self.refresh_all_tabs_cosmetics_and_theme(cx);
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
            self.refresh_all_tabs_cosmetics_and_theme(cx);
        }
        cx.notify();
    }

    fn push_tab_cosmetics_and_theme(&mut self, tab_id: TabId, tab_url: &str) {
        let parsed = Url::parse(tab_url).ok();
        let tier = self.effective_tier_for_url(tab_url);
        let web_theme = self.theme.resolved_web_scheme(tier, parsed.as_ref());

        let bundle = parsed.as_ref().and_then(|u| {
            self.privacy_broker().map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .cosmetic_for_url(u)
            })
        });

        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let mut user_css = String::new();
        for key in ["", host.as_str()] {
            if let Some(sels) = self.user_cosmetic_rules.get(key) {
                for sel in sels {
                    user_css.push_str(sel);
                    user_css.push_str(" { display: none !important; }\n");
                }
            }
        }

        if let Some(sup) = &mut self.supervisor {
            sup.set_theme(tab_id, web_theme);
            if let Some(mut bundle) = bundle {
                if !user_css.is_empty() {
                    bundle.css.push('\n');
                    bundle.css.push_str(&user_css);
                }
                sup.update_cosmetic_rules(tab_id, bundle.css, bundle.scriptlets);
            } else if !user_css.is_empty() {
                sup.update_cosmetic_rules(tab_id, user_css, Vec::new());
            }
        }
    }

    fn refresh_active_tab_cosmetics_and_theme(&mut self, cx: &mut Context<Self>) {
        let active_id = self.tabs.active_tab_id();
        let active_url = self.tabs.active_tab().nav.url.clone();
        self.push_tab_cosmetics_and_theme(active_id, &active_url);
        cx.notify();
    }

    fn refresh_all_tabs_cosmetics_and_theme(&mut self, cx: &mut Context<Self>) {
        let targets: Vec<(TabId, String)> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| (tab.id, tab.nav.url.clone()))
            .collect();
        for (tab_id, tab_url) in targets {
            self.push_tab_cosmetics_and_theme(tab_id, &tab_url);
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
            + if self.agent_ui.banner.active {
                AGENT_BANNER_HEIGHT
            } else {
                0.0
            }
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
        let content_width = f32::from(win_bounds.width).max(1.0);
        let content_height = (f32::from(win_bounds.height) - chrome_height).max(1.0);
        let (dt_right, dt_bottom) = self
            .devtools_drawer
            .viewport_inset(content_width, content_height);
        let width = (content_width - dt_right).round().max(1.0) as u32;
        let height = (content_height - dt_bottom).round().max(1.0) as u32;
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
        let container_badge = ephemeral_agent_badge_style(&tab.container_id, p.theme)
            .map(|(c, lbl)| (c, lbl.to_owned()))
            .or_else(|| container_badge_style(&tab.container_id, p.theme));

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

    fn park_idle_tabs_tick(&mut self, cx: &mut Context<Self>) {
        if self.is_bench_mode || self.last_idle_park_check.elapsed() < Duration::from_secs(10) {
            return;
        }
        self.last_idle_park_check = Instant::now();
        let parked = self.tabs.park_idle_tabs();
        if !parked.is_empty() {
            if let Some(sup) = &self.supervisor {
                for tid in parked {
                    sup.set_tab_suspended(tid, true);
                }
            }
            cx.notify();
        }
    }

    fn navigate_tab_by_id(&mut self, tab_id: TabId, raw_input: &str, cx: &mut Context<Self>) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        self.drm_banners.remove(&tab_id);
        self.autofill_popover.close();
        if tab_id == self.tabs.active_tab_id() {
            self.hovered_link = None;
            self.find_result = FindInPageResult::default();
            self.last_frame_at = None;
        }
        self.nav_started_at.insert(tab_id, Instant::now());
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
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_url(&effective_url);
        if let Some(sup) = &self.supervisor {
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            sup.navigate(tab_id, effective_url);
        }
        cx.notify();
    }

    fn handle_shell_command(
        &mut self,
        cmd: ShellCommandEnvelope,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.pending_rpcs.prune_stale_or_tab(None);
        match cmd {
            ShellCommandEnvelope::Status { reply } => {
                let mut containers = ContainerProfile::builtins();
                for custom in &self.custom_containers {
                    if !containers.iter().any(|c| c.id == custom.id) {
                        containers.push(custom.clone());
                    }
                }
                let privacy = self
                    .privacy_broker()
                    .map(|b| {
                        b.read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .stats()
                    })
                    .unwrap_or_default();
                let ephemeral_tab_count = self
                    .tabs
                    .tabs()
                    .iter()
                    .filter(|t| t.container_id.as_str().starts_with("ephemeral-agent-"))
                    .count();
                let snapshot = BrowserStatusSnapshot {
                    engine: self
                        .supervisor
                        .as_ref()
                        .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind()),
                    active_tab_id: Some(self.tabs.active_tab_id()),
                    tabs: self.tabs.tabs().to_vec(),
                    groups: self.tabs.groups().to_vec(),
                    containers,
                    privacy,
                    agent: AgentStatusSnapshot {
                        connected: self.agent_ui.banner.active,
                        paused: self.agent_ui.banner.paused,
                        agent_name: (!self.agent_ui.banner.agent_name.is_empty())
                            .then(|| self.agent_ui.banner.agent_name.clone()),
                        active_tab_id: self.agent_ui.banner.active_tab_id,
                        ephemeral_tab_count,
                        tainted_tabs: self.agent_service.safety().tainted_tabs(),
                        last_action: (!self.agent_ui.banner.last_action.is_empty())
                            .then(|| self.agent_ui.banner.last_action.clone()),
                    },
                    devtools_open: self.devtools_drawer.open,
                    devtools_info: self.devtools_drawer.devtools_info.clone(),
                };
                let _ = reply.send(Ok(snapshot));
            }
            ShellCommandEnvelope::ManageTab { op, reply } => {
                let res = self.handle_manage_tab_op(op, cx);
                let _ = reply.send(res);
            }
            ShellCommandEnvelope::ManagePrivacy { op, reply } => {
                let res = self.handle_manage_privacy_op(op, cx);
                let _ = reply.send(res);
            }
            ShellCommandEnvelope::Navigate { tab_id, op, reply } => {
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                match op {
                    NavOp::Go { url } => {
                        self.navigate_tab_by_id(tab_id, &url, cx);
                    }
                    NavOp::Reload => {
                        if let Some(sup) = &self.supervisor {
                            sup.reload(tab_id);
                        }
                    }
                    NavOp::Back => {
                        if let Some(sup) = &self.supervisor {
                            sup.go_back(tab_id);
                        }
                    }
                    NavOp::Forward => {
                        if let Some(sup) = &self.supervisor {
                            sup.go_forward(tab_id);
                        }
                    }
                    NavOp::Stop => {}
                }
                let nav = self
                    .tabs
                    .tab(tab_id)
                    .map(|t| t.nav.clone())
                    .unwrap_or_default();
                let _ = reply.send(Ok(nav));
            }
            ShellCommandEnvelope::Snapshot {
                tab_id,
                opts,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetAccessibilityActive {
                        tab_id,
                        active: opts.include_ax,
                    },
                );
                let req_id = self.pending_rpcs.alloc_id();
                if opts.set_of_mark {
                    self.som_pending_requests.insert(req_id);
                }
                self.pending_rpcs.snapshots.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::CaptureSnapshot {
                        request_id: req_id,
                        tab_id,
                        include_dom: opts.include_dom,
                        include_ax: opts.include_ax,
                        prev_snapshot_id: opts.prev_snapshot_id,
                    },
                );
            }
            ShellCommandEnvelope::Act { tab_id, req, reply } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                if let Some(ref_id) = req.ref_id {
                    let req_id = self.pending_rpcs.alloc_id();
                    self.pending_rpcs.actions.insert(req_id, reply);
                    sup.send_to_tab(
                        tab_id,
                        ShellToEngine::ActOnElementRef {
                            request_id: req_id,
                            tab_id,
                            ref_id,
                            frame_path: req.frame_path,
                            action: req.action,
                        },
                    );
                } else if let (Some(x), Some(y)) = (req.x, req.y) {
                    match req.action {
                        ElementAction::Hover => {
                            sup.send_input(tab_id, InputEvent::PointerMove { x, y });
                        }
                        ElementAction::DoubleClick => {
                            for _ in 0..2 {
                                sup.send_input(
                                    tab_id,
                                    InputEvent::PointerDown {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                                sup.send_input(
                                    tab_id,
                                    InputEvent::PointerUp {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                            }
                        }
                        _ => {
                            sup.send_input(
                                tab_id,
                                InputEvent::PointerDown {
                                    x,
                                    y,
                                    button: CoreMouseButton::Left,
                                    modifiers: Modifiers::default(),
                                },
                            );
                            sup.send_input(
                                tab_id,
                                InputEvent::PointerUp {
                                    x,
                                    y,
                                    button: CoreMouseButton::Left,
                                    modifiers: Modifiers::default(),
                                },
                            );
                        }
                    }
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: true,
                        error: None,
                    }));
                } else if let ElementAction::Press { key, modifiers } = req.action {
                    sup.send_input(
                        tab_id,
                        InputEvent::KeyDown {
                            key: key.clone(),
                            modifiers,
                        },
                    );
                    sup.send_input(tab_id, InputEvent::KeyUp { key, modifiers });
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: true,
                        error: None,
                    }));
                } else {
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: false,
                        error: Some("act requires ref_id or viewport (x, y)".to_owned()),
                    }));
                }
            }
            ShellCommandEnvelope::WaitSettled {
                tab_id,
                opts,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.settled.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::WaitSettled {
                        request_id: req_id,
                        tab_id,
                        options: opts,
                    },
                );
            }
            ShellCommandEnvelope::Screenshot {
                tab_id,
                set_of_mark,
                reply,
            } => {
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let tab_changed = tab_id != self.tabs.active_tab_id();
                if tab_changed {
                    self.switch_to_tab(tab_id, cx);
                }
                let prev_som = self.agent_ui.set_of_mark_visible;
                self.agent_ui.set_of_mark_visible = set_of_mark;
                let labels = if set_of_mark {
                    self.agent_ui.set_of_mark_labels.clone()
                } else {
                    Vec::new()
                };
                let win_handle = window
                    .as_ref()
                    .map(|w| w.window_handle())
                    .unwrap_or(self.window_handle);
                let fallback_w = self.last_viewport.width;
                let fallback_h = self.last_viewport.height;
                let fallback_readback = self.cpu_readback_count;
                cx.notify();

                cx.spawn(async move |this, cx| {
                    // Defer capture outside `BrowserWindow`'s mutable borrow so `win.draw(cx)`
                    // never triggers GPUI's re-entrant `double_lease_panic`.
                    let settle_ms = if tab_changed { 48 } else { 16 };
                    cx.background_executor()
                        .timer(Duration::from_millis(settle_ms))
                        .await;

                    let png_base64 = {
                        #[cfg(target_os = "macos")]
                        {
                            struct TempFileGuard(PathBuf);
                            impl Drop for TempFileGuard {
                                fn drop(&mut self) {
                                    let _ = std::fs::remove_file(&self.0);
                                }
                            }

                            let tmp_path = std::env::temp_dir().join(format!(
                                "rust-browser-shot-{}.png",
                                uuid::Uuid::new_v4().simple()
                            ));
                            let _cleanup_guard = TempFileGuard(tmp_path.clone());

                            let window_number = win_handle
                                .update(cx, |_, win, cx| {
                                    win.refresh();
                                    win.draw(cx).clear(cx);
                                    active_macos_window_number()
                                })
                                .ok()
                                .and_then(Result::ok);

                            // Run `screencapture` + PNG read + base64 encoding off the GPUI UI thread.
                            let bg_captured = if let Some(win_num) = window_number {
                                let bg_path = tmp_path.clone();
                                cx.background_executor()
                                    .spawn(async move {
                                        if run_screencapture_to_png(win_num, &bg_path)
                                            .unwrap_or(false)
                                        {
                                            let bytes =
                                                std::fs::read(&bg_path).unwrap_or_default();
                                            Some(
                                                base64::engine::general_purpose::STANDARD
                                                    .encode(bytes),
                                            )
                                        } else {
                                            None
                                        }
                                    })
                                    .await
                            } else {
                                None
                            };

                            if let Some(encoded) = bg_captured {
                                encoded
                            } else {
                                let fallback_ok = win_handle
                                    .update(cx, |_, win, _| {
                                        capture_window_fallback_png(&tmp_path, Some(win)).is_ok()
                                    })
                                    .unwrap_or_else(|_| {
                                        capture_window_fallback_png(&tmp_path, None).is_ok()
                                    });
                                if fallback_ok {
                                    let bg_path = tmp_path.clone();
                                    cx.background_executor()
                                        .spawn(async move {
                                            let bytes =
                                                std::fs::read(&bg_path).unwrap_or_default();
                                            base64::engine::general_purpose::STANDARD
                                                .encode(bytes)
                                        })
                                        .await
                                } else {
                                    String::new()
                                }
                            }
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            let _ = &win_handle;
                            String::new()
                        }
                    };

                    let mut out_w = fallback_w;
                    let mut out_h = fallback_h;
                    let mut out_readback = fallback_readback;
                    let _ = this.update(cx, |browser, cx| {
                        out_w = browser.last_viewport.width;
                        out_h = browser.last_viewport.height;
                        out_readback = browser.cpu_readback_count;
                        browser.agent_ui.set_of_mark_visible = prev_som;
                        if browser.agent_ui.set_of_mark_visible != set_of_mark {
                            cx.notify();
                        }
                    });
                    let _ = reply.send(Ok(ScreenshotOutput {
                        png_base64,
                        width: out_w,
                        height: out_h,
                        set_of_mark_labels: labels,
                        cpu_readback_count: out_readback,
                    }));
                })
                .detach();
            }
            ShellCommandEnvelope::EvalJs {
                tab_id,
                script,
                await_promise,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.eval_js.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::EvalJs {
                        request_id: req_id,
                        tab_id,
                        script,
                        await_promise,
                    },
                );
            }
            ShellCommandEnvelope::QueryStorage { tab_id, reply } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.storage.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::QueryStorage {
                        request_id: req_id,
                        tab_id,
                    },
                );
            }
            ShellCommandEnvelope::SetCookie {
                tab_id,
                url,
                cookie,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.cookies.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetCookie {
                        request_id: req_id,
                        tab_id,
                        url,
                        cookie,
                    },
                );
            }
            ShellCommandEnvelope::DeleteCookies {
                tab_id,
                url,
                name,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.cookies.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::DeleteCookies {
                        request_id: req_id,
                        tab_id,
                        url,
                        name,
                    },
                );
            }
            ShellCommandEnvelope::SetNetworkIntercepts { rules, reply } => {
                if let Some(sup) = &mut self.supervisor {
                    sup.set_network_intercepts(rules);
                }
                let _ = reply.send(Ok(()));
            }
            ShellCommandEnvelope::TrustedCredentialFill {
                tab_id,
                entry_label,
                reply,
            } => {
                let Some(tab_url) = self.tabs.tab(tab_id).map(|t| t.nav.url.clone()) else {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                };
                let Ok(parsed) = Url::parse(&tab_url) else {
                    let _ = reply.send(Ok(TrustedFillSummary {
                        filled: false,
                        origin: tab_url,
                        entry_label,
                        username_masked: None,
                        filled_password: false,
                        filled_totp: false,
                        error: Some("tab URL has no valid origin".to_owned()),
                    }));
                    return;
                };
                let origin = parsed.origin().ascii_serialization();
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    let matches = match kpxc.match_logins(&parsed).await {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: None,
                                summary: TrustedFillSummary {
                                    filled: false,
                                    origin,
                                    entry_label,
                                    username_masked: None,
                                    filled_password: false,
                                    filled_totp: false,
                                    error: Some(e.to_string()),
                                },
                                reply,
                            });
                            if let Some(w) = wake {
                                w.notify();
                            }
                            return;
                        }
                    };
                    let selected = entry_label
                        .as_deref()
                        .and_then(|lbl| {
                            matches.iter().find(|e| {
                                e.title.eq_ignore_ascii_case(lbl)
                                    || e.username.eq_ignore_ascii_case(lbl)
                            })
                        })
                        .or_else(|| matches.first());
                    let Some(entry) = selected.cloned() else {
                        let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                            tab_id,
                            payload: None,
                            summary: TrustedFillSummary {
                                filled: false,
                                origin,
                                entry_label,
                                username_masked: None,
                                filled_password: false,
                                filled_totp: false,
                                error: Some("no matching KeePassXC credentials".to_owned()),
                            },
                            reply,
                        });
                        if let Some(w) = wake {
                            w.notify();
                        }
                        return;
                    };
                    match kpxc.get_secret(&entry.id).await {
                        Ok(secret) => {
                            let masked = mask_username_for_summary(&secret.username);
                            let has_totp = secret.totp_code.is_some();
                            let payload = AutofillFillPayload {
                                tab_id,
                                origin: origin.clone(),
                                username: secret.username,
                                password: secret.password,
                                totp_code: secret.totp_code,
                                submit: false,
                            };
                            let summary = TrustedFillSummary {
                                filled: true,
                                origin,
                                entry_label: Some(entry.title),
                                username_masked: Some(masked),
                                filled_password: true,
                                filled_totp: has_totp,
                                error: None,
                            };
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: Some(payload),
                                summary,
                                reply,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: None,
                                summary: TrustedFillSummary {
                                    filled: false,
                                    origin,
                                    entry_label: Some(entry.title),
                                    username_masked: None,
                                    filled_password: false,
                                    filled_totp: false,
                                    error: Some(e.to_string()),
                                },
                                reply,
                            });
                        }
                    }
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            ShellCommandEnvelope::RequestSinkApproval { req, reply } => {
                self.agent_ui.present_sink_prompt(req, reply);
                cx.notify();
            }
            ShellCommandEnvelope::UpdateAgentBanner { state, reply } => {
                let prev_active = self.agent_ui.banner.active;
                if !state.active {
                    self.agent_ui.set_of_mark_visible = false;
                    self.agent_ui.set_of_mark_labels.clear();
                }
                self.agent_ui.banner = state;
                if prev_active != self.agent_ui.banner.active {
                    if let Some(win) = window {
                        self.sync_viewport_size(win);
                    } else {
                        self.pending_viewport_sync = true;
                    }
                }
                cx.notify();
                let _ = reply.send(Ok(()));
            }
        }
    }

    fn handle_manage_tab_op(
        &mut self,
        op: TabOp,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<serde_json::Value> {
        match op {
            TabOp::List => Ok(serde_json::json!({
                "tabs": self.tabs.tabs(),
                "groups": self.tabs.groups(),
                "active_tab_id": self.tabs.active_tab_id(),
            })),
            TabOp::Create {
                url,
                container_id,
                ephemeral,
                background,
                group_id,
            } => {
                let cid = if ephemeral {
                    AgentShellUiState::next_ephemeral_agent_container_id()
                } else {
                    container_id.unwrap_or_else(ContainerId::default_container)
                };
                let target_url = url.unwrap_or_else(|| "about:blank".to_owned());
                self.open_new_tab_with_focus(cid.clone(), &target_url, !background, cx);
                let new_id = if !background {
                    self.tabs.active_tab_id()
                } else {
                    self.tabs
                        .tabs()
                        .last()
                        .map(|t| t.id)
                        .unwrap_or_else(|| self.tabs.active_tab_id())
                };
                if let Some(gid) = group_id {
                    let _ = self.tabs.move_tab_to_group(new_id, gid);
                }
                Ok(serde_json::json!({
                    "tab_id": new_id,
                    "id": new_id,
                    "container_id": cid,
                    "url": target_url,
                }))
            }
            TabOp::Close { tab_id } => {
                self.close_tab_by_id(tab_id, cx);
                Ok(serde_json::json!({
                    "closed": tab_id,
                    "active_tab_id": self.tabs.active_tab_id(),
                }))
            }
            TabOp::Activate { tab_id } => {
                anyhow::ensure!(self.tabs.tab(tab_id).is_some(), "unknown tab {tab_id}");
                self.switch_to_tab(tab_id, cx);
                Ok(serde_json::json!({ "active_tab_id": tab_id }))
            }
            TabOp::SetPinned { tab_id, pinned } => {
                let ok = if pinned {
                    self.tabs.pin_tab(tab_id)
                } else {
                    self.tabs.unpin_tab(tab_id)
                };
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::SetMuted { tab_id, muted } => {
                let ok = self.tabs.set_muted_tab(tab_id, muted);
                if ok && let Some(sup) = &self.supervisor {
                    sup.set_muted(tab_id, muted);
                }
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::SetParked { tab_id, parked } => {
                let ok = if parked {
                    let p = self.tabs.park_tab(tab_id);
                    if p && let Some(sup) = &self.supervisor {
                        sup.set_tab_suspended(tab_id, true);
                    }
                    p
                } else {
                    let w = self.tabs.wake_tab(tab_id);
                    if w && let Some(sup) = &self.supervisor {
                        sup.set_tab_suspended(tab_id, false);
                    }
                    w
                };
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::CreateGroup {
                title,
                color,
                tab_ids,
            } => {
                let gid = self.tabs.create_group(title, color, &tab_ids);
                cx.notify();
                Ok(serde_json::json!({ "group_id": gid }))
            }
            TabOp::SetGroupCollapsed {
                group_id,
                collapsed,
            } => {
                if let Some(g) = self.tabs.group(group_id)
                    && g.collapsed != collapsed
                {
                    let _ = self.tabs.toggle_group_collapsed(group_id);
                }
                cx.notify();
                Ok(serde_json::json!({ "ok": true }))
            }
            TabOp::AddToGroup { tab_id, group_id } => {
                let ok = self.tabs.move_tab_to_group(tab_id, group_id);
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::RemoveFromGroup { tab_id } => {
                let prev = self.tabs.ungroup_tab(tab_id);
                cx.notify();
                Ok(serde_json::json!({ "removed_from": prev }))
            }
            TabOp::CreateContainer { profile } => {
                self.custom_containers.retain(|c| c.id != profile.id);
                self.custom_containers.push(profile.clone());
                Ok(serde_json::json!({ "created": profile }))
            }
            TabOp::ListContainers => {
                let mut containers = ContainerProfile::builtins();
                for c in &self.custom_containers {
                    if !containers.iter().any(|existing| existing.id == c.id) {
                        containers.push(c.clone());
                    }
                }
                Ok(serde_json::json!({ "containers": containers }))
            }
            TabOp::CloseEphemeralAgentTabs => {
                let ids: Vec<TabId> = self
                    .tabs
                    .tabs()
                    .iter()
                    .filter(|t| t.container_id.as_str().starts_with("ephemeral-agent-"))
                    .map(|t| t.id)
                    .collect();
                let count = ids.len();
                for tid in ids {
                    self.close_tab_by_id(tid, cx);
                }
                self.agent_ui.set_of_mark_visible = false;
                self.agent_ui.set_of_mark_labels.clear();
                cx.notify();
                Ok(serde_json::json!({ "closed_count": count }))
            }
        }
    }

    fn handle_manage_privacy_op(
        &mut self,
        op: PrivacyOp,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<serde_json::Value> {
        match op {
            PrivacyOp::GetStats => {
                let stats = self
                    .privacy_broker()
                    .map(|b| {
                        b.read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .stats()
                    })
                    .unwrap_or_default();
                Ok(serde_json::to_value(stats)?)
            }
            PrivacyOp::SetTier { tier } => {
                let parsed = match tier.trim().to_ascii_lowercase().as_str() {
                    "balanced" => PrivacyTier::Balanced,
                    "strict" => PrivacyTier::Strict,
                    "paranoid" => PrivacyTier::Paranoid,
                    other => anyhow::bail!("unknown privacy tier '{other}'"),
                };
                self.set_global_privacy_tier(parsed, cx);
                self.devtools_drawer.active_privacy_tier_label = format!("{parsed:?}");
                Ok(serde_json::json!({ "tier": format!("{parsed:?}") }))
            }
            PrivacyOp::SetWebColorScheme { policy } => {
                self.theme.domain_policy = DomainPolicy::new(EngineKind::Servo, policy);
                self.apply_theme_to_shell_and_tabs(cx);
                Ok(serde_json::json!({ "ok": true }))
            }
            PrivacyOp::ClearSiteData { tab_id, origin } => {
                let tid = tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                if let Some(sup) = &self.supervisor {
                    let req_id = self.pending_rpcs.alloc_id();
                    sup.send_to_tab(
                        tid,
                        ShellToEngine::ClearStorage {
                            request_id: req_id,
                            tab_id: tid,
                            origin,
                        },
                    );
                }
                Ok(serde_json::json!({ "ok": true }))
            }
            PrivacyOp::GetContainers => {
                let mut containers = ContainerProfile::builtins();
                for c in &self.custom_containers {
                    if !containers.iter().any(|existing| existing.id == c.id) {
                        containers.push(c.clone());
                    }
                }
                Ok(serde_json::json!({ "containers": containers }))
            }
            PrivacyOp::SetTabContainer {
                tab_id,
                container_id,
            } => {
                let url = self
                    .tabs
                    .tab(tab_id)
                    .map(|t| t.nav.url.clone())
                    .ok_or_else(|| anyhow::anyhow!("unknown tab {tab_id}"))?;
                let was_active = tab_id == self.tabs.active_tab_id();
                if let Some(tab) = self.tabs.tab_mut(tab_id) {
                    tab.container_id = container_id.clone();
                }
                let tier = self.effective_tier_for_url(&url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&url).ok().as_ref());
                if let Some(sup) = &mut self.supervisor {
                    sup.close_tab(tab_id);
                    sup.spawn_tab(tab_id, container_id, web_theme, url)?;
                    if self.mute_all_audio {
                        sup.set_muted(tab_id, true);
                    }
                    if was_active {
                        sup.set_active_tab(tab_id);
                    }
                }
                self.maybe_save_session(false);
                cx.notify();
                Ok(serde_json::json!({ "ok": true }))
            }
        }
    }

    fn handle_autofill_form_detected(&mut self, event: AutofillFormEvent) {
        self.last_autofill_event = Some(event.clone());
        let Ok(url) = Url::parse(&event.origin) else {
            return;
        };
        let kpxc = Arc::clone(&self.keepassxc);
        let tx = self.autofill_ui_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn(async move {
            let status = kpxc
                .status()
                .await
                .unwrap_or_else(|e| VaultStatus::Unavailable {
                    reason: e.to_string(),
                });
            let entries = match &status {
                VaultStatus::Unlocked { .. } => kpxc.match_logins(&url).await.unwrap_or_default(),
                _ => Vec::new(),
            };
            let _ = tx.send(AutofillAsyncResult::FormMatched {
                event,
                status,
                entries,
            });
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn handle_webauthn_requested(&mut self, request: WebAuthnCeremonyRequest) {
        self.pending_webauthn_req = Some(request.clone());
        let maybe_router = self
            .webauthn_router
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(router) = maybe_router else {
            if let Some(sup) = &self.supervisor {
                sup.send_to_tab(
                    request.tab_id,
                    ShellToEngine::ResolveWebAuthn {
                        response: WebAuthnCeremonyResponse {
                            request_id: request.request_id,
                            credential_json: Err("WebAuthnRouter unavailable".to_owned()),
                        },
                    },
                );
            }
            return;
        };
        let tx = self.autofill_ui_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn(async move {
            let tab_id = request.tab_id;
            let req_id = request.request_id;
            let origin_res = Url::parse(&request.origin).map_err(|e| e.to_string());
            let credential_json = match origin_res {
                Ok(origin) => match request.kind {
                    WebAuthnKind::Create => router
                        .passkey_create(PasskeyCreateRequest {
                            origin,
                            rp_id: request.rp_id,
                            public_key_options_json: request.options_json,
                        })
                        .await
                        .map(|att| att.response_json)
                        .map_err(|e| e.to_string()),
                    WebAuthnKind::Get => router
                        .passkey_get(PasskeyGetRequest {
                            origin,
                            rp_id: request.rp_id,
                            public_key_options_json: request.options_json,
                        })
                        .await
                        .map(|ass| ass.response_json)
                        .map_err(|e| e.to_string()),
                },
                Err(e) => Err(format!("invalid WebAuthn origin: {e}")),
            };
            let _ = tx.send(AutofillAsyncResult::WebAuthnResolved {
                tab_id,
                response: WebAuthnCeremonyResponse {
                    request_id: req_id,
                    credential_json,
                },
            });
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn handle_autofill_async_result(&mut self, res: AutofillAsyncResult) {
        match res {
            AutofillAsyncResult::KeepassStatusBanner(msg) => {
                self.keepassxc_status = msg;
            }
            AutofillAsyncResult::FormMatched {
                event,
                status,
                entries,
            } => {
                if event.tab_id == self.tabs.active_tab_id() {
                    self.autofill_popover.open_for_form(&event, status, entries);
                }
            }
            AutofillAsyncResult::VaultRefreshed {
                tab_id,
                origin,
                status,
                entries,
                error,
            } => {
                if tab_id == self.tabs.active_tab_id() {
                    if let Some(ev) = self
                        .last_autofill_event
                        .as_ref()
                        .filter(|e| e.tab_id == tab_id && e.origin == origin)
                    {
                        self.autofill_popover.open_for_form(ev, status, entries);
                    } else {
                        self.autofill_popover
                            .open_for_passkey(tab_id, origin, status, entries);
                    }
                    self.autofill_popover.error_note = error;
                }
            }
            AutofillAsyncResult::FillCredential { tab_id, payload } => {
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(tab_id, ShellToEngine::FillCredential { tab_id, payload });
                }
                self.autofill_popover.close();
            }
            AutofillAsyncResult::TrustedFillCompleted {
                tab_id,
                payload,
                summary,
                reply,
            } => {
                if let Some(payload) = payload
                    && let Some(sup) = &self.supervisor
                {
                    sup.send_to_tab(tab_id, ShellToEngine::FillCredential { tab_id, payload });
                }
                let _ = reply.send(Ok(summary));
            }
            AutofillAsyncResult::WebAuthnResolved { tab_id, response } => {
                if self
                    .pending_webauthn_req
                    .as_ref()
                    .is_some_and(|r| r.request_id == response.request_id)
                {
                    self.pending_webauthn_req = None;
                }
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(tab_id, ShellToEngine::ResolveWebAuthn { response });
                }
                self.autofill_popover.close();
            }
            AutofillAsyncResult::ErrorNote(err) => {
                self.autofill_popover.error_note = Some(err);
            }
        }
    }

    fn handle_autofill_action(&mut self, action: AutofillAction, cx: &mut Context<Self>) {
        match action {
            AutofillAction::Dismiss => {
                self.autofill_popover.close();
                cx.notify();
            }
            AutofillAction::UnlockVault { tab_id, origin } => {
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    let unlock_err = kpxc.unlock().await.err().map(|e| e.to_string());
                    let status = kpxc
                        .status()
                        .await
                        .unwrap_or_else(|e| VaultStatus::Unavailable {
                            reason: e.to_string(),
                        });
                    let entries = if let Ok(url) = Url::parse(&origin)
                        && matches!(status, VaultStatus::Unlocked { .. })
                    {
                        kpxc.match_logins(&url).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let _ = tx.send(AutofillAsyncResult::VaultRefreshed {
                        tab_id,
                        origin,
                        status,
                        entries,
                        error: unlock_err,
                    });
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            AutofillAction::Fill {
                tab_id,
                origin,
                entry_id,
                include_totp,
            } => {
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    match kpxc.get_secret(&entry_id).await {
                        Ok(secret) => {
                            let payload = AutofillFillPayload {
                                tab_id,
                                origin,
                                username: secret.username,
                                password: secret.password,
                                totp_code: if include_totp { secret.totp_code } else { None },
                                submit: false,
                            };
                            let _ = tx.send(AutofillAsyncResult::FillCredential { tab_id, payload });
                        }
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::ErrorNote(e.to_string()));
                        }
                    }
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            AutofillAction::UsePasskey { tab_id, origin } => {
                if let Some(req) = self
                    .pending_webauthn_req
                    .as_ref()
                    .filter(|r| r.tab_id == tab_id)
                    .cloned()
                {
                    self.handle_webauthn_requested(req);
                } else {
                    self.autofill_popover.error_note =
                        Some(format!("Click the site's Passkey button on {origin} to begin ceremony."));
                    cx.notify();
                }
            }
        }
    }

    fn toggle_devtools(&mut self, cx: &mut Context<Self>) {
        let open = self.devtools_drawer.toggle_open();
        self.pending_viewport_sync = true;
        let active_tab = self.tabs.active_tab();
        let active_id = active_tab.id;
        self.devtools_drawer.current_page_url = active_tab.nav.url.clone();
        self.devtools_drawer.active_container = active_tab.container_id.clone();
        let tier = self.effective_tier_for_url(&active_tab.nav.url);
        self.devtools_drawer.active_privacy_tier_label = format!("{tier:?}");

        if let Some(sup) = &self.supervisor {
            sup.broadcast(ShellToEngine::EnableDevtools { enabled: open });
            if !open && self.devtools_drawer.picker_active {
                self.devtools_drawer.picker_active = false;
                sup.send_to_tab(
                    active_id,
                    ShellToEngine::SetElementPickerActive {
                        tab_id: active_id,
                        active: false,
                    },
                );
            }
        }
        if open && self.devtools_drawer.active_panel == DevtoolsPanelKind::Storage {
            self.refresh_devtools_storage();
        }
        if open
            && self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
            && !self.devtools_drawer.rdp_connected
            && let Some(info) = self.devtools_drawer.devtools_info.clone()
        {
            self.connect_devtools_rdp(info);
        }
        cx.notify();
    }

    fn cycle_devtools_panel(&mut self, cx: &mut Context<Self>) {
        if !self.devtools_drawer.open {
            self.toggle_devtools(cx);
            return;
        }
        let idx = DevtoolsPanelKind::ALL
            .iter()
            .position(|&p| p == self.devtools_drawer.active_panel)
            .unwrap_or(0);
        let next = DevtoolsPanelKind::ALL[(idx + 1) % DevtoolsPanelKind::ALL.len()];
        self.devtools_drawer.open_panel(next);
        if next == DevtoolsPanelKind::Storage {
            self.refresh_devtools_storage();
        }
        cx.notify();
    }

    fn refresh_devtools_storage(&mut self) {
        let tab_id = self.tabs.active_tab_id();
        if let Some(sup) = &self.supervisor {
            let req_id = self.pending_rpcs.alloc_id();
            self.devtools_storage_requests.insert(req_id);
            sup.send_to_tab(
                tab_id,
                ShellToEngine::QueryStorage {
                    request_id: req_id,
                    tab_id,
                },
            );
        }
    }

    fn eval_devtools_console(&mut self, expr: String, cx: &mut Context<Self>) {
        let tab_id = self.tabs.active_tab_id();
        self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
            timestamp_ms: now_epoch_ms(),
            tab_id,
            level: "info".to_owned(),
            message: format!("> {expr}"),
            source: Some("devtools-repl".to_owned()),
            line: None,
            is_exception: false,
        });
        if self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
            && self.devtools_drawer.rdp_connected
        {
            let rdp_slot = Arc::clone(&self.rdp_client);
            let tx = self.devtools_async_tx.clone();
            let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
            self.tokio_rt.spawn_blocking(move || {
                let mut guard = rdp_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(client) = guard.as_mut() {
                    let msg = match client.evaluate_console(&expr) {
                        Ok(eval) => {
                            if let Some(err) = eval.exception_message {
                                DevtoolsAsyncResult::RdpConsoleEval {
                                    tab_id,
                                    result_text: format!("✖ {err}"),
                                    is_exception: true,
                                }
                            } else {
                                DevtoolsAsyncResult::RdpConsoleEval {
                                    tab_id,
                                    result_text: format!("← {}", eval.result),
                                    is_exception: false,
                                }
                            }
                        }
                        Err(err) => DevtoolsAsyncResult::RdpConsoleEval {
                            tab_id,
                            result_text: format!("✖ RDP eval failed: {err}"),
                            is_exception: true,
                        },
                    };
                    let _ = tx.send(msg);
                    if let Some(w) = wake {
                        w.notify();
                    }
                }
            });
            cx.notify();
            return;
        }
        if let Some(sup) = &self.supervisor {
            let req_id = self.pending_rpcs.alloc_id();
            self.devtools_eval_requests.insert(req_id, tab_id);
            sup.send_to_tab(
                tab_id,
                ShellToEngine::EvalJs {
                    request_id: req_id,
                    tab_id,
                    script: expr,
                    await_promise: true,
                },
            );
        }
        cx.notify();
    }

    fn connect_devtools_rdp(&mut self, info: browser_core::DevtoolsServerInfo) {
        self.devtools_drawer.rdp_status = format!("Connecting to {}:{}…", info.host, info.port);
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let token_opt = (!info.token.is_empty()).then_some(info.token.as_str());
            let res = match RdpClient::connect(&info.host, info.port, token_opt) {
                Ok(mut client) => {
                    let session = client.session().clone();
                    let dom_tree = client.inspect_dom_tree(4).ok();
                    let stylesheets = client.list_stylesheets().unwrap_or_default();
                    *rdp_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(client);
                    DevtoolsAsyncResult::RdpConnected {
                        session: Box::new(session),
                        dom_tree,
                        stylesheets,
                    }
                }
                Err(e) => DevtoolsAsyncResult::RdpConnectFailed(e.to_string()),
            };
            let _ = tx.send(res);
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn refresh_devtools_rdp_dom(&mut self) {
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = rdp_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let res = if let Some(client) = guard.as_mut() {
                let dom_tree = client.inspect_dom_tree(4);
                let stylesheets = client.list_stylesheets().unwrap_or_default();
                let _ = client.poll_events(Duration::from_millis(2));
                let _ = client.drain_events();
                match dom_tree {
                    Ok(tree) => DevtoolsAsyncResult::RdpDomRefreshed {
                        dom_tree: Some(tree),
                        stylesheets,
                        error: None,
                    },
                    Err(e) => DevtoolsAsyncResult::RdpDomRefreshed {
                        dom_tree: None,
                        stylesheets,
                        error: Some(e.to_string()),
                    },
                }
            } else {
                DevtoolsAsyncResult::RdpConnectFailed("RDP client not connected".to_owned())
            };
            let _ = tx.send(res);
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn highlight_devtools_rdp_node(&mut self, actor: String) {
        self.devtools_drawer.selected_rdp_node_actor = Some(actor.clone());
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = rdp_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(client) = guard.as_mut()
                && let Err(e) = client.highlight_node(&actor)
            {
                let _ = tx.send(DevtoolsAsyncResult::StatusNote(format!(
                    "Highlight error: {e}"
                )));
                if let Some(w) = wake {
                    w.notify();
                }
            }
        });
    }

    fn handle_devtools_async_result(&mut self, res: DevtoolsAsyncResult) {
        match res {
            DevtoolsAsyncResult::RdpConnected {
                session,
                dom_tree,
                stylesheets,
            } => {
                self.devtools_drawer.rdp_connected = true;
                self.devtools_drawer.rdp_status = format!("Connected to {}", session.addr);
                self.devtools_drawer.rdp_session = Some(*session);
                self.devtools_drawer.rdp_dom_tree = dom_tree;
                self.devtools_drawer.rdp_stylesheets = stylesheets;
            }
            DevtoolsAsyncResult::RdpConnectFailed(err) => {
                self.devtools_drawer.rdp_connected = false;
                self.devtools_drawer.rdp_status = format!("RDP connect failed: {err}");
            }
            DevtoolsAsyncResult::RdpDomRefreshed {
                dom_tree,
                stylesheets,
                error,
            } => {
                if let Some(tree) = dom_tree {
                    self.devtools_drawer.rdp_dom_tree = Some(tree);
                }
                if !stylesheets.is_empty() {
                    self.devtools_drawer.rdp_stylesheets = stylesheets;
                }
                if let Some(err) = error {
                    self.devtools_drawer.rdp_status = format!("RDP refresh error: {err}");
                }
            }
            DevtoolsAsyncResult::RdpConsoleEval {
                tab_id,
                result_text,
                is_exception,
            } => {
                self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
                    timestamp_ms: now_epoch_ms(),
                    tab_id,
                    level: if is_exception {
                        "error".to_owned()
                    } else {
                        "log".to_owned()
                    },
                    message: result_text,
                    source: Some("servo-rdp".to_owned()),
                    line: None,
                    is_exception,
                });
            }
            DevtoolsAsyncResult::StatusNote(note) => {
                self.devtools_drawer.rdp_status = note;
            }
        }
    }

    fn build_devtools_callbacks(weak: gpui::WeakEntity<Self>) -> DevtoolsCallbacks {
        let w_close = weak.clone();
        let w_panel = weak.clone();
        let w_dock = weak.clone();
        let w_rs = weak.clone();
        let w_rm = weak.clone();
        let w_re = weak.clone();
        let w_adj = weak.clone();
        let w_nf = weak.clone();
        let w_ns = weak.clone();
        let w_nc = weak.clone();
        let w_cf = weak.clone();
        let w_cc = weak.clone();
        let w_ce = weak.clone();
        let w_ss = weak.clone();
        let w_sr = weak.clone();
        let w_sc = weak.clone();
        let w_pf = weak.clone();
        let w_pa = weak.clone();
        let w_pe = weak.clone();
        let w_tp = weak.clone();
        let w_cr = weak.clone();
        let w_rc = weak.clone();
        let w_rd = weak.clone();
        let w_rh = weak;

        DevtoolsCallbacks {
            on_close: Arc::new(move |window, cx| {
                if let Some(ent) = w_close.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.open = false;
                        this.devtools_drawer.picker_active = false;
                        this.devtools_drawer.end_resize();
                        if this.devtools_drawer.rdp_connected {
                            let rdp_slot = Arc::clone(&this.rdp_client);
                            this.tokio_rt.spawn_blocking(move || {
                                if let Some(c) = rdp_slot
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .as_mut()
                                {
                                    let _ = c.hide_highlight();
                                }
                            });
                        }
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.broadcast(ShellToEngine::EnableDevtools { enabled: false });
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::SetElementPickerActive {
                                    tab_id: tid,
                                    active: false,
                                },
                            );
                        }
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_select_panel: Arc::new(move |panel, window, cx| {
                if let Some(ent) = w_panel.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.open_panel(panel);
                        if panel == DevtoolsPanelKind::Storage {
                            this.refresh_devtools_storage();
                        } else if panel == DevtoolsPanelKind::ServoRdp
                            && !this.devtools_drawer.rdp_connected
                            && let Some(info) = this.devtools_drawer.devtools_info.clone()
                        {
                            this.connect_devtools_rdp(info);
                        }
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_set_dock_mode: Arc::new(move |mode, window, cx| {
                if let Some(ent) = w_dock.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.set_dock_mode(mode);
                        this.status_note = format!("DevTools dock: {}", mode.label());
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_resize_start: Arc::new(move |x, y, _, cx| {
                if let Some(ent) = w_rs.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.begin_resize(x, y);
                        cx.notify();
                    });
                }
            }),
            on_resize_move: Arc::new(move |x, y, window, cx| {
                if let Some(ent) = w_rm.upgrade() {
                    ent.update(cx, |this, cx| {
                        if this.devtools_drawer.update_resize(x, y) {
                            this.sync_viewport_size(window);
                            cx.notify();
                        }
                    });
                }
            }),
            on_resize_end: Arc::new(move |window, cx| {
                if let Some(ent) = w_re.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.end_resize();
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_adjust_size: Arc::new(move |delta, window, cx| {
                if let Some(ent) = w_adj.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.adjust_split_size(delta);
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_network_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_nf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.network_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_select_network_entry: Arc::new(move |id, _, cx| {
                if let Some(ent) = w_ns.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.selected_network_id = id;
                        cx.notify();
                    });
                }
            }),
            on_clear_network: Arc::new(move |_, cx| {
                if let Some(ent) = w_nc.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.network_entries.clear();
                        this.devtools_drawer.selected_network_id = None;
                        cx.notify();
                    });
                }
            }),
            on_console_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_cf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.console_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_clear_console: Arc::new(move |_, cx| {
                if let Some(ent) = w_cc.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.console_entries.clear();
                        cx.notify();
                    });
                }
            }),
            on_eval_console: Arc::new(move |expr, window, cx| {
                if let Some(ent) = w_ce.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.eval_devtools_console(expr, cx);
                        this.devtools_drawer.console_repl_draft.clear();
                        if let Some(ref repl) = this.devtools_drawer.console_repl_input {
                            repl.update(cx, |inp, cx| inp.set_text("", false, window, cx));
                        }
                    });
                }
            }),
            on_storage_subtab: Arc::new(move |sub, _, cx| {
                if let Some(ent) = w_ss.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.storage_subtab = sub;
                        cx.notify();
                    });
                }
            }),
            on_refresh_storage: Arc::new(move |_, cx| {
                if let Some(ent) = w_sr.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.refresh_devtools_storage();
                        cx.notify();
                    });
                }
            }),
            on_clear_site_data: Arc::new(move |origin, _, cx| {
                if let Some(ent) = w_sc.upgrade() {
                    ent.update(cx, |this, cx| {
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            let req_id = this.pending_rpcs.alloc_id();
                            this.devtools_storage_requests.insert(req_id);
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::ClearStorage {
                                    request_id: req_id,
                                    tab_id: tid,
                                    origin,
                                },
                            );
                        }
                        this.devtools_drawer.storage_snapshot = None;
                        this.refresh_devtools_storage();
                        cx.notify();
                    });
                }
            }),
            on_privacy_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_pf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.privacy_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_allow_domain: Arc::new(move |host, _, cx| {
                if let Some(ent) = w_pa.upgrade() {
                    ent.update(cx, |this, cx| {
                        if let Some(broker_arc) = this.privacy_broker().cloned() {
                            {
                                let mut guard = broker_arc
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard
                                    .policy_mut()
                                    .set_domain_override(&host, PrivacyTier::Balanced);
                            }
                            this.refresh_active_tab_cosmetics_and_theme(cx);
                            this.status_note = format!("Allowed {host} (Balanced tier)");
                        }
                        cx.notify();
                    });
                }
            }),
            on_escalate_tier: Arc::new(move |_, cx| {
                if let Some(ent) = w_pe.upgrade() {
                    ent.update(cx, |this, cx| {
                        let next = match this.default_privacy_tier() {
                            PrivacyTier::Balanced => PrivacyTier::Strict,
                            PrivacyTier::Strict => PrivacyTier::Paranoid,
                            PrivacyTier::Paranoid => PrivacyTier::Balanced,
                        };
                        this.set_global_privacy_tier(next, cx);
                        this.devtools_drawer.active_privacy_tier_label = format!("{next:?}");
                    });
                }
            }),
            on_toggle_picker: Arc::new(move |active, _, cx| {
                if let Some(ent) = w_tp.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.picker_active = active;
                        if !active {
                            this.devtools_drawer.hovered_element = None;
                            this.hover_pick_in_flight = false;
                        }
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::SetElementPickerActive {
                                    tab_id: tid,
                                    active,
                                },
                            );
                        }
                        cx.notify();
                    });
                }
            }),
            on_add_cosmetic_rule: Arc::new(move |rule, _, cx| {
                if let Some(ent) = w_cr.upgrade() {
                    ent.update(cx, |this, cx| {
                        let (host, sel) = rule
                            .split_once("##")
                            .map(|(h, s)| (h.trim().to_ascii_lowercase(), s.trim().to_owned()))
                            .unwrap_or_else(|| (String::new(), rule.clone()));
                        if !sel.is_empty() {
                            this.user_cosmetic_rules.entry(host).or_default().push(sel);
                        }
                        this.devtools_drawer.last_generated_rule = Some(rule);
                        this.refresh_active_tab_cosmetics_and_theme(cx);
                    });
                }
            }),
            on_connect_rdp: Arc::new(move |_, cx| {
                if let Some(ent) = w_rc.upgrade() {
                    ent.update(cx, |this, cx| {
                        if let Some(info) = this.devtools_drawer.devtools_info.clone() {
                            this.connect_devtools_rdp(info);
                        } else {
                            this.devtools_drawer.rdp_status =
                                "Servo RDP info not yet emitted by engine".to_owned();
                        }
                        cx.notify();
                    });
                }
            }),
            on_refresh_rdp_dom: Arc::new(move |_, cx| {
                if let Some(ent) = w_rd.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.refresh_devtools_rdp_dom();
                        cx.notify();
                    });
                }
            }),
            on_highlight_rdp_node: Arc::new(move |actor, _, cx| {
                if let Some(ent) = w_rh.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.highlight_devtools_rdp_node(actor);
                        cx.notify();
                    });
                }
            }),
        }
    }
}

impl Render for BrowserWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_viewport_size(window);

        let p = self.theme.palette();
        let active_tab = self.tabs.active_tab().clone();
        let active_id = active_tab.id;
        let active_url = active_tab.nav.url.clone();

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
                    if self.shield_popover_open {
                        guard.recent_events(6)
                    } else {
                        Vec::new()
                    },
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
                    || this.find_bar_open
                    || this.autofill_popover.open
                    || this.forge_ui.open
                    || this.userscript_ui.open
                    || this.devtools_drawer.picker_active;
                if had_overlay {
                    this.close_transient_popovers();
                    this.autofill_popover.close();
                    this.forge_ui.open = false;
                    this.userscript_ui.open = false;
                    if this.devtools_drawer.picker_active {
                        this.devtools_drawer.picker_active = false;
                        this.devtools_drawer.locked_element = None;
                        this.devtools_drawer.hovered_element = None;
                        let active_id = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.send_to_tab(
                                active_id,
                                ShellToEngine::SetElementPickerActive {
                                    tab_id: active_id,
                                    active: false,
                                },
                            );
                        }
                    }
                    if this.find_bar_open {
                        this.close_find_bar(cx);
                    } else {
                        cx.notify();
                    }
                } else if let Some(host) = &this.viewport_host {
                    window.focus(&host.focus_handle(cx), cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleDevTools, window, cx| {
                this.toggle_devtools(cx);
                this.sync_viewport_size(window);
            }))
            .on_action(cx.listener(|this, _: &ToggleForgePanel, _w, cx| {
                this.close_transient_popovers();
                this.userscript_ui.open = false;
                this.forge_ui.toggle();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleUserscriptsPanel, _w, cx| {
                this.close_transient_popovers();
                this.forge_ui.open = false;
                this.userscript_ui.toggle();
                cx.notify();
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
                this.set_shield_popover_open(next);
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
                this.set_history_panel_open(next);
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

        if self.devtools_drawer.resizing {
            root = root
                .on_mouse_move(cx.listener(|this, ev: &gpui::MouseMoveEvent, window, cx| {
                    if this
                        .devtools_drawer
                        .update_resize(f32::from(ev.position.x), f32::from(ev.position.y))
                    {
                        this.sync_viewport_size(window);
                        cx.notify();
                    }
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        this.devtools_drawer.end_resize();
                        this.sync_viewport_size(window);
                        cx.notify();
                    }),
                );
        }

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
                .flex_shrink_0()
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
            .flex_shrink_0()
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
                            this.set_history_panel_open(next);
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
                            this.set_shield_popover_open(next);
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
                    .id("devtools-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.devtools_drawer.open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .border_1()
                    .border_color(if self.devtools_drawer.open {
                        p.accent
                    } else {
                        p.border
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
                            this.toggle_devtools(cx);
                        }),
                    )
                    .child("DevTools"),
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

        // 2a. Persistent High-Contrast "Agent Active" Pause / Takeover Banner
        let agent_banner_offset = if self.agent_ui.banner.active {
            AGENT_BANNER_HEIGHT
        } else {
            0.0
        };
        if self.agent_ui.banner.active {
            let next_paused = !self.agent_ui.banner.paused;
            root = root.child(agent_ui::render_agent_active_bar(
                &self.agent_ui.banner,
                p,
                cx.listener(move |this, _, _, cx| {
                    let svc = Arc::clone(&this.agent_service);
                    this.tokio_rt.spawn(async move {
                        let _ = svc.set_paused(next_paused).await;
                    });
                    this.agent_ui.banner.paused = next_paused;
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    let svc = Arc::clone(&this.agent_service);
                    this.tokio_rt.spawn(async move {
                        let _ = svc.take_over().await;
                    });
                    this.agent_ui.banner.paused = true;
                    this.agent_ui.banner.last_action = "User took over control".to_owned();
                    cx.notify();
                }),
                cx.listener(|this, _, window, cx| {
                    let svc = Arc::clone(&this.agent_service);
                    this.tokio_rt.spawn(async move {
                        let _ = svc.stop_and_close_agent_tabs().await;
                    });
                    this.agent_ui.banner.active = false;
                    this.agent_ui.set_of_mark_visible = false;
                    this.sync_viewport_size(window);
                    cx.notify();
                }),
            ));
        }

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

        // 4. Out-of-process Zero-Copy Viewport (+ Agent SoM / Picker overlays + Split-Plane DevTools)
        let win_bounds = window.viewport_size();
        let win_w = f32::from(win_bounds.width).max(1.0);
        let win_h = f32::from(win_bounds.height).max(1.0);
        let top_chrome_offset = TITLEBAR_HEIGHT
            + TOOLBAR_HEIGHT
            + agent_banner_offset
            + bookmarks_bar_offset
            + drm_banner_offset;
        let content_h = (win_h - top_chrome_offset).max(1.0);
        let (dt_right_inset, dt_bottom_inset) = self.devtools_drawer.viewport_inset(win_w, content_h);
        let vp_overlay_w = (win_w - dt_right_inset).max(1.0);
        let vp_overlay_h = (content_h - dt_bottom_inset).max(1.0);

        let mut viewport_container = div()
            .id("viewport-container")
            .relative()
            .flex_1()
            .min_w(px(1.0))
            .min_h(px(1.0))
            .child(viewport_element);

        if self.agent_ui.set_of_mark_visible && !self.agent_ui.set_of_mark_labels.is_empty() {
            viewport_container = viewport_container.child(agent_ui::render_set_of_mark_overlay(
                &self.agent_ui.set_of_mark_labels,
                p,
            ));
        }

        if let Some(picker_overlay) = devtools_ui::render_element_picker_overlay(
            &self.devtools_drawer,
            p,
            0.0,
            vp_overlay_w,
            vp_overlay_h,
        ) {
            viewport_container = viewport_container.child(picker_overlay);
        }

        if self.devtools_drawer.open {
            let dt_pane = devtools_ui::render_devtools_pane(
                &self.devtools_drawer,
                p,
                win_w,
                content_h,
                &self.devtools_callbacks,
            );
            match self.devtools_drawer.dock_mode {
                DevtoolsDockMode::Bottom => {
                    root = root.child(
                        div()
                            .flex_1()
                            .w_full()
                            .flex()
                            .flex_col()
                            .overflow_hidden()
                            .child(viewport_container)
                            .child(dt_pane),
                    );
                }
                DevtoolsDockMode::Right => {
                    root = root.child(
                        div()
                            .flex_1()
                            .w_full()
                            .flex()
                            .flex_row()
                            .overflow_hidden()
                            .child(viewport_container)
                            .child(dt_pane),
                    );
                }
                DevtoolsDockMode::Detached => {
                    root = root.child(viewport_container);
                    root = root.child(
                        deferred(
                            div()
                                .id("devtools-detached-overlay")
                                .absolute()
                                .bottom(px(24.0))
                                .right(px(24.0))
                                .child(dt_pane),
                        )
                        .with_priority(3),
                    );
                }
            }
        } else {
            root = root.child(viewport_container);
        }

        if self.autofill_popover.open {
            let view_weak = cx.weak_entity();
            root = root.child(autofill_ui::render_autofill_popover(
                &self.autofill_popover,
                p,
                top_chrome_offset,
                win_w,
                win_h,
                move |action, _window, cx| {
                    let _ = view_weak.update(cx, |this, cx| {
                        this.handle_autofill_action(action, cx);
                    });
                },
            ));
        }

        if let Some((ref sink_req, _)) = self.agent_ui.pending_sink_prompt {
            root = root.child(agent_ui::render_sink_approval_sheet(
                sink_req,
                p,
                cx.listener(|this, _, _, cx| {
                    this.agent_ui.resolve_sink_prompt(SinkDecision::Deny);
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    this.agent_ui.resolve_sink_prompt(SinkDecision::AllowOnce);
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    this.agent_ui.resolve_sink_prompt(SinkDecision::AllowForSession);
                    cx.notify();
                }),
            ));
        }

        // 5. Privacy Shield Popover (composited cleanly above NativeView)
        if self.shield_popover_open {
            let host_display = if active_host.is_empty() {
                "current page".to_owned()
            } else {
                active_host.clone()
            };
            let host_for_override = active_host.clone();
            let host_for_fp_override = active_host.clone();
            let (fp_level, has_fp_site_override) = self
                .privacy_broker()
                .map(|b| {
                    let g = b.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    (
                        g.effective_fingerprint_level(&active_host),
                        !active_host.is_empty()
                            && g.policy().fingerprint.domain_override_match(&active_host).is_some(),
                    )
                })
                .unwrap_or((FingerprintLevel::Level2BalancedFarbling, false));

            let mut popover = div()
                .id("privacy-shield-popover")
                .occlude()
                .absolute()
                .top(px(top_chrome_offset + 6.0))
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
                        .id("fingerprint-level-controls")
                        .p(px(8.0))
                        .rounded(px(8.0))
                        .bg(p.overlay_bg)
                        .border_1()
                        .border_color(p.border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_primary)
                                        .child("Fingerprint Resistance (0–4)"),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_muted)
                                        .child(fp_level.label()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .children([
                                    (FingerprintLevel::Level0Off, "0"),
                                    (FingerprintLevel::Level1Passive, "1"),
                                    (FingerprintLevel::Level2BalancedFarbling, "2"),
                                    (FingerprintLevel::Level3StrictRfp, "3"),
                                    (FingerprintLevel::Level4MaxLockdown, "4"),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(idx, (lvl, lbl))| {
                                    let is_sel = fp_level == lvl;
                                    div()
                                        .id(("fp-level", idx))
                                        .flex_1()
                                        .py(px(4.0))
                                        .rounded(px(5.0))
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
                                                this.set_global_fingerprint_level(lvl, cx);
                                            }),
                                        )
                                        .child(lbl)
                                })),
                        )
                        .child(
                            div()
                                .id("fp-site-override-btn")
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(5.0))
                                .bg(p.pill_bg)
                                .border_1()
                                .border_color(p.border)
                                .text_xs()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.toggle_site_fingerprint_override(
                                            &host_for_fp_override,
                                            cx,
                                        );
                                    }),
                                )
                                .child(if has_fp_site_override {
                                    "Clear per-site Fingerprint override"
                                } else {
                                    "Toggle per-site Fingerprint override (0: Off)"
                                }),
                        ),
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
            popover = popover.child(ml_ui::render_ml_controls_section(
                &self.ml_ui,
                p,
                {
                    let view_weak = cx.weak_entity();
                    move |mode, _window, cx| {
                        let _ = view_weak.update(cx, |this, cx| {
                            this.set_ml_power_mode(mode, cx);
                        });
                    }
                },
                cx.listener(|this, _, _, cx| {
                    this.wipe_ml_replay_store(cx);
                }),
            ));
            popover = popover.child(events_box);

            root = root.child(deferred(popover).with_priority(2));
        }

        // 5b. Trusted Plugin Forge & Capability Diff Overlay (Cmd+Shift+P -> Forge Plugin; MCP-isolated)
        if self.forge_ui.open {
            let active_origin = Url::parse(&active_tab.nav.url)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|| "https://example.org".to_owned());
            root = root.child(forge_ui::render_forge_overlay(
                &self.forge_ui,
                p,
                top_chrome_offset,
                cx.listener(|this, _, _, cx| {
                    this.forge_ui.open = false;
                    cx.notify();
                }),
                cx.listener(move |this, _, _, cx| {
                    if let Err(err) = this.forge_ui.preview_draft_for_origin(&active_origin) {
                        this.forge_ui.status_message = format!("Preview rejected: {err}");
                    }
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    match this.forge_ui.approve_pending_diff() {
                        Ok(msg) => this.status_note = msg,
                        Err(err) => this.forge_ui.status_message = format!("Approval blocked: {err}"),
                    }
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    this.forge_ui.reject_pending_diff();
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    let next = !this.forge_ui.safe_mode;
                    this.forge_ui.set_safe_mode(next);
                    this.userscript_ui.set_safe_mode(next);
                    this.sync_all_tabs_userscripts();
                    this.status_note = this.forge_ui.status_message.clone();
                    cx.notify();
                }),
            ));
        }

        // 5c. Trusted Native Userscripts & .user.js Capability Diff Overlay (Cmd+Shift+P -> Userscripts)
        if self.userscript_ui.open {
            let active_origin = Url::parse(&active_tab.nav.url)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_else(|| "https://example.org".to_owned());
            root = root.child(userscript_ui::render_userscript_overlay(
                &self.userscript_ui,
                p,
                top_chrome_offset,
                cx.listener(|this, _, _, cx| {
                    this.userscript_ui.open = false;
                    cx.notify();
                }),
                cx.listener(move |this, _, _, cx| {
                    if let Err(err) = this.userscript_ui.preview_sample_for_origin(&active_origin) {
                        this.userscript_ui.status_message = format!("Preview rejected: {err}");
                    }
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    match this.userscript_ui.approve_pending_install() {
                        Ok(msg) => {
                            this.status_note = msg;
                            this.sync_all_tabs_userscripts();
                        }
                        Err(err) => {
                            this.userscript_ui.status_message = format!("Install blocked: {err}");
                        }
                    }
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    this.userscript_ui.reject_pending_install();
                    cx.notify();
                }),
                cx.listener(|this, _, _, cx| {
                    let next = !this.userscript_ui.safe_mode;
                    this.userscript_ui.set_safe_mode(next);
                    this.forge_ui.set_safe_mode(next);
                    this.sync_all_tabs_userscripts();
                    this.status_note = this.userscript_ui.status_message.clone();
                    cx.notify();
                }),
            ));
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
                    "palette-forge-plugin",
                    if self.forge_ui.safe_mode {
                        "Forge Plugin: Open Malleable Browser Forge [SAFE MODE]"
                    } else {
                        "Forge Plugin: Open Malleable Browser Forge & Capability Diff"
                    },
                    p.pill_bg,
                    cx.listener(|this, _, _, cx| {
                        this.command_palette_open = false;
                        this.userscript_ui.open = false;
                        this.forge_ui.toggle();
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "palette-userscripts",
                    if self.userscript_ui.safe_mode {
                        "Userscripts: Open Native Tampermonkey / Greasemonkey [SAFE MODE]"
                    } else {
                        "Userscripts: Open Native Tampermonkey / Greasemonkey & .user.js Diff"
                    },
                    p.pill_bg,
                    cx.listener(|this, _, _, cx| {
                        this.command_palette_open = false;
                        this.forge_ui.open = false;
                        this.userscript_ui.toggle();
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "palette-devtools",
                    "DevTools: Toggle Split-Plane DevTools (F12 / ⌘⌥I)",
                    p.pill_bg,
                    cx.listener(|this, _, _, cx| {
                        this.command_palette_open = false;
                        this.toggle_devtools(cx);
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
                .top(px(top_chrome_offset + 8.0))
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
                .top(px(top_chrome_offset + 6.0))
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
            let entries = &self.history_entries_cache;

            let mut hist = div()
                .id("history-popover")
                .occlude()
                .absolute()
                .top(px(top_chrome_offset + 6.0))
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
                                        {
                                            let guard = this
                                                .store
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                                            if let Err(err) = guard.clear_history() {
                                                warn!(?err, "failed to clear browsing history");
                                            }
                                        }
                                        this.history_entries_cache.clear();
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
                for (idx, entry) in entries.iter().enumerate() {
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
            let top_chrome = top_chrome_offset;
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
        self.shutdown_engines_sync();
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
                MenuItem::action("Toggle DevTools", ToggleDevTools),
                MenuItem::action("Forge Plugin…", ToggleForgePanel),
                MenuItem::action("Userscripts…", ToggleUserscriptsPanel),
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

fn parse_cli_args() -> anyhow::Result<(ShellCliOptions, Pass2CliOptions)> {
    let mut pass2 = Pass2CliOptions::default();
    let mut shell_args = Vec::<String>::new();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "rust-browser-shell options:\n\
                     \x20 --engine <servo|test-renderer>\n\
                     \x20 --url <url>\n\
                     \x20 --profile-dir <dir>\n\
                     \x20 --smoke-test\n\
                     \x20 --no-restore\n\
                     \x20 --no-sandbox\n\
                     \x20 --mute-audio\n\
                     \x20 --safe-mode\n\
                     \x20 --capture-scenario <file.json>\n\
                     \x20 --bench-json <out.json>\n\
                     \x20 --bus-socket <path>\n\
                     \x20 --token-file <path>\n\
                     \x20 --bidi-port <port>\n\
                     \x20 --mcp-stdio\n\
                     \x20 --mcp-mode <standard|compact>\n\
                     \x20 --ctl <json>"
                );
                std::process::exit(0);
            }
            "--bus-socket" => {
                let val = it.next().context("missing path after --bus-socket")?;
                pass2.bus_socket = Some(PathBuf::from(val));
            }
            "--token-file" => {
                let val = it.next().context("missing path after --token-file")?;
                pass2.token_file = Some(PathBuf::from(val));
            }
            "--bidi-port" => {
                let val = it.next().context("missing port after --bidi-port")?;
                let port = val.parse::<u16>().context("invalid --bidi-port")?;
                pass2.bidi_port = Some(port);
            }
            "--mcp-stdio" => {
                pass2.mcp_stdio = true;
            }
            "--mcp-mode" => {
                let val = it.next().context("missing mode after --mcp-mode")?;
                pass2.mcp_mode = match val.as_str() {
                    "standard" => McpMode::Standard,
                    "compact" => McpMode::Compact,
                    other => anyhow::bail!("invalid --mcp-mode '{other}'; expected standard|compact"),
                };
            }
            "--ctl" => {
                let val = it.next().context("missing JSON payload after --ctl")?;
                pass2.ctl_json = Some(val);
            }
            _ => shell_args.push(arg),
        }
    }
    let shell_cli = ShellCliOptions::parse_from(shell_args)?;
    Ok((shell_cli, pass2))
}

fn run_ctl_client(pass2: &Pass2CliOptions, cli: &ShellCliOptions) -> anyhow::Result<i32> {
    let raw = pass2
        .ctl_json
        .as_deref()
        .context("missing --ctl payload")?;
    #[cfg(not(unix))]
    {
        let _ = (raw, cli);
        anyhow::bail!("--ctl Unix-socket client requires a Unix platform");
    }
    #[cfg(unix)]
    {
        let payload: serde_json::Value =
            serde_json::from_str(raw).context("invalid JSON passed to --ctl")?;
        let method = payload
            .get("method")
            .and_then(serde_json::Value::as_str)
            .context("missing 'method' string in --ctl JSON")?
            .to_owned();
        let params = payload
            .get("params")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        let socket_path = agent_control::resolve_bus_socket_path(
            pass2.bus_socket.as_deref(),
            cli.profile_dir.as_deref(),
        );
        let token_path = if let Some(ref p) = pass2.token_file {
            p.clone()
        } else if let Some(ref dir) = cli.profile_dir {
            dir.join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        } else if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            parent.join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        } else {
            default_profile_dir().join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build Tokio runtime for --ctl")?;
        let resp = rt.block_on(async move {
            let client = agent_control::BusClient::from_token_file(socket_path, &token_path)?;
            client.call(method, params).await
        })?;
        println!("{}", serde_json::to_string(&resp)?);
        Ok(if resp.ok { 0 } else { 1 })
    }
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn mask_username_for_summary(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return "••••".to_owned();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        return format!("{first}***@{domain}");
    }
    let first = trimmed.chars().next().unwrap_or('*');
    format!("{first}***")
}

fn measure_process_tree_rss_bytes(engine_pids: &[u32]) -> Option<u64> {
    #[cfg(unix)]
    {
        let mut pids = vec![std::process::id().to_string()];
        for pid in engine_pids {
            let s = pid.to_string();
            if !pids.contains(&s) {
                pids.push(s);
            }
        }
        let pid_arg = pids.join(",");
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid_arg])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let kib: u64 = stdout
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .sum();
        Some(kib.saturating_mul(1024))
    }
    #[cfg(not(unix))]
    {
        let _ = engine_pids;
        None
    }
}

fn main() -> anyhow::Result<()> {
    let (cli, pass2_cli) = parse_cli_args()?;

    if pass2_cli.mcp_stdio {
        // Strict stdio MCP contract: logs must go to stderr only so stdout carries JSON-RPC only.
        agent_control::mcp::init_stdio_tracing();
    } else if pass2_cli.ctl_json.is_some() {
        // Keep stdout clean for single-line --ctl JSON response; trace warnings/errors to stderr.
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    if pass2_cli.ctl_json.is_some() {
        let code = run_ctl_client(&pass2_cli, &cli)?;
        std::process::exit(code);
    }

    // Start BrowserStore, PrivacyBroker, Tokio runtime, and servo-host immediately in parallel
    // with GPUI Metal shader compilation and macOS AppKit window creation.
    let prewarm_slot = Arc::new(Mutex::new(Some(PrewarmedStartup::spawn(cli.clone()))));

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
                KeyBinding::new("cmd-alt-i", ToggleDevTools, None),
                KeyBinding::new("ctrl-shift-i", ToggleDevTools, None),
                KeyBinding::new("f12", ToggleDevTools, None),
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
            let pass2_for_win = pass2_cli.clone();
            let prewarm_for_win = Arc::clone(&prewarm_slot);
            cx.open_window(options, move |window, cx| {
                let prewarm = prewarm_for_win
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                cx.new(|cx| BrowserWindow::new(cli_for_win, pass2_for_win, prewarm, window, cx))
            })
            .detach_and_log_err(cx);

            cx.activate(true);
        });

    Ok(())
}
