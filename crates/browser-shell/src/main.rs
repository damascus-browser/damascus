//! Production Profile C+ Browser Shell (`browser-shell`) built on official `gpui 0.3.0`.
//!
//! Slim top-level coordinator delegating to cohesive submodules:
//! - [`menus`]: Native macOS/Linux menus and cross-platform keyboard bindings.
//! - [`chrome_bar`]: Unified titlebar, tab strip, responsive toolbar, and banners.
//! - [`popovers`]: Mutually-exclusive [`ActiveOverlay`] host with keyboard navigation.
//! - [`tab_controller`]: Tab lifecycle, closed-tab undo stack, policy fan-out, and event pumping.
//! - [`bus_dispatch`]: Local control bus, MCP, BiDi, KeePassXC autofill, WebAuthn, and DevTools RDP.
//! - [`automation_runner`]: `--smoke-test`, `--capture-scenario`, benchmark export, and `--ctl`.

mod agent_ui;
mod autofill_ui;
mod automation;
mod automation_runner;
mod bus_dispatch;
mod bus_host;
mod chrome_bar;
mod copilot_ui;
mod devtools_rdp;
mod devtools_ui;
mod downloads;
mod drm;
mod engine_process;
mod forge_ui;
mod menus;
mod ml_ui;
mod omnibox;
mod popovers;
mod startup;
mod storage;
mod tab_controller;
mod tabs;
mod theme;
mod userscript_ui;
mod viewport_view;

use agent_control::{
    AgentControlService, BiDiServerConfig, BiDiServerHandle, BusServerHandle,
    InProcessMcpDispatcher, McpMode, SafetyPolicy, default_agent_scopes, resolve_bus_socket_path,
    serve_mcp_streams, start_bidi_server,
};
use autofill_ui::AutofillPopoverState;
use automation::{NavTimingEntry, ShellCliOptions};
use browser_core::{
    AutofillFillPayload, AutofillFormEvent, CompositingStats, ContainerId, ContainerProfile,
    DrmDetectionInfo, FindInPageResult, InputEvent, PrivacyEventSink, PrivacyFilterEvent,
    SinkDecision, TabId, TrustedFillSummary, ViewportSize, WebAuthnCeremonyRequest,
    WebAuthnCeremonyResponse,
};
use browser_ipc::ShellToEngine;
use bus_host::{AgentShellUiState, GpuiShellBridge, PendingShellRpcs, ShellCommandEnvelope};
use credential_keepassxc::{
    CredentialProvider as _, KeePassXcClient, LoginSummary, VaultStatus, WebAuthnRouter,
    default_platform_uv_gate,
};
use devtools_rdp::{RdpClient, RdpDomNode, RdpSessionInfo, RdpStyleSheet};
use devtools_ui::{DevtoolsCallbacks, DevtoolsDockMode, DevtoolsDrawerState};
use downloads::{DownloadManager, default_downloads_dir};
use drm::{DrmLauncher, SystemDrmLauncher};
use engine_process::{EngineSupervisor, WakeTx, wake_channel};
use gpui::{
    AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable as _, MouseButton, QuitMode,
    SharedString, Subscription, TaskExt as _, TitlebarOptions, Window, WindowBackgroundAppearance,
    WindowBounds, WindowOptions, deferred, div, point, prelude::*, px, size,
};
use menus::{
    CloseTab, DismissOverlays, FindNext, FindPrevious, FocusOmnibox, GoBack, GoForward, JumpTab1,
    JumpTab2, JumpTab3, JumpTab4, JumpTab5, JumpTab6, JumpTab7, JumpTab8, JumpTab9,
    LoadSessionFile, NewPrivateTab, NewTab, NewTabGroup, NextTab, OpenHtmlFile, OverlayConfirm,
    OverlayDown, OverlayUp, PrevTab, QuitApp, ReloadTab, ReopenClosedTab, SaveSessionFile,
    ToggleBookmark, ToggleBookmarksBar, ToggleCommandPalette, ToggleContainerPicker,
    ToggleCopilotPanel, ToggleDevTools, ToggleDownloadsPopover, ToggleFindBar, ToggleForgePanel,
    ToggleHistoryPanel, ToggleMuteTab, TogglePrivacyShield, ToggleTheme, ToggleUserscriptsPanel,
    ZoomIn, ZoomOut, ZoomReset,
};
use omnibox::{OmniboxInput, SuggestionDropdownState};
use popovers::ActiveOverlay;
use privacy_broker::PrivacyTier;
use startup::PrewarmedStartup;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use storage::{BookmarkEntry, BrowserStore, HistoryEntry};
use tabs::TabManager;
use theme::{ThemeManager, window_appearance_to_resolved};
use tokio::sync::oneshot;
use tracing::{error, warn};
use url::Url;
use viewport_view::{ViewportGesture, ViewportSurfaceHost};

pub(crate) const TITLEBAR_HEIGHT: f32 = 42.0;
pub(crate) const TOOLBAR_HEIGHT: f32 = 44.0;
pub(crate) const BOOKMARKS_BAR_HEIGHT: f32 = 30.0;
pub(crate) const DRM_BANNER_HEIGHT: f32 = 40.0;
pub(crate) const MAX_FRAME_INTERVAL_SAMPLES: usize = 2048;
pub(crate) const MAX_INPUT_LATENCY_SAMPLES: usize = 2048;
pub(crate) const ACTIVE_FRAME_IDLE_GAP_US: u64 = 250_000;

#[derive(Clone, Debug, Default)]
pub(crate) struct Pass2CliOptions {
    pub(crate) bus_socket: Option<PathBuf>,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) bidi_port: Option<u16>,
    pub(crate) mcp_stdio: bool,
    pub(crate) mcp_mode: McpMode,
    pub(crate) ctl_json: Option<String>,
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

pub(crate) enum AutofillAsyncResult {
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

pub(crate) struct UserscriptGmAsyncResult {
    pub(crate) request_id: u64,
    pub(crate) tab_id: TabId,
    #[allow(dead_code)]
    pub(crate) script_id: String,
    pub(crate) clipboard_write: Option<String>,
    pub(crate) response: std::result::Result<userscript_engine::GmBridgeResponse, String>,
}

pub(crate) enum DevtoolsAsyncResult {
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

pub(crate) struct BrowserWindow {
    pub(crate) tabs: TabManager,
    pub(crate) theme: ThemeManager,
    pub(crate) omnibox: Entity<OmniboxInput>,
    pub(crate) find_input: Entity<OmniboxInput>,
    pub(crate) supervisor: Option<EngineSupervisor>,
    pub(crate) viewport_host: Option<ViewportSurfaceHost>,
    pub(crate) input_rx: Receiver<browser_core::InputEvent>,
    pub(crate) gesture_rx: Receiver<ViewportGesture>,
    pub(crate) ctx_menu_rx: Receiver<(f32, f32)>,
    pub(crate) store: Arc<Mutex<BrowserStore>>,
    pub(crate) profile_dir: PathBuf,
    pub(crate) downloads: Arc<DownloadManager>,
    pub(crate) omnibox_dropdown: SuggestionDropdownState,
    pub(crate) drm_banners: HashMap<TabId, DrmDetectionInfo>,
    pub(crate) crashed_tabs: HashMap<TabId, String>,
    pub(crate) drm_launcher: Arc<dyn DrmLauncher>,
    pub(crate) compositing_stats: HashMap<TabId, CompositingStats>,
    pub(crate) active_overlay: ActiveOverlay,
    pub(crate) overlay_focus_handle: FocusHandle,
    pub(crate) find_bar_open: bool,
    pub(crate) find_case_sensitive: bool,
    pub(crate) find_result: FindInPageResult,
    pub(crate) bookmarks_bar_open: bool,
    pub(crate) bookmarks_cache: Vec<BookmarkEntry>,
    pub(crate) history_entries_cache: Vec<HistoryEntry>,
    pub(crate) hovered_link: Option<String>,
    pub(crate) engine_ready: bool,
    pub(crate) engine_pid: Option<u32>,
    pub(crate) frame_count: u64,
    pub(crate) zero_copy_frames: u64,
    pub(crate) cpu_readback_count: u64,
    pub(crate) dropped_busy_frames: u64,
    pub(crate) measured_fps: f32,
    pub(crate) fps_window_start: Instant,
    pub(crate) fps_window_frames: u32,
    pub(crate) launch_started: Instant,
    pub(crate) first_frame_ms: Option<u64>,
    pub(crate) last_frame_at: Option<Instant>,
    pub(crate) frame_intervals_us: Vec<u64>,
    pub(crate) nav_started_at: HashMap<TabId, Instant>,
    pub(crate) nav_timings: Vec<NavTimingEntry>,
    pub(crate) bench_json_path: Option<PathBuf>,
    pub(crate) last_session_save: Instant,
    pub(crate) last_viewport: ViewportSize,
    pub(crate) pending_viewport_sync: bool,
    pub(crate) pending_omnibox_sync: bool,
    pub(crate) mute_all_audio: bool,
    pub(crate) keepassxc_status: String,
    pub(crate) status_note: String,
    // M1 Instrumentation Bus, MCP, BiDi & Agent UX
    pub(crate) tokio_rt: Arc<tokio::runtime::Runtime>,
    pub(crate) agent_service: Arc<AgentControlService>,
    pub(crate) shell_cmd_rx: tokio::sync::mpsc::Receiver<ShellCommandEnvelope>,
    pub(crate) pending_rpcs: PendingShellRpcs,
    pub(crate) som_pending_requests: HashSet<u64>,
    pub(crate) agent_ui: AgentShellUiState,
    pub(crate) custom_containers: Vec<ContainerProfile>,
    pub(crate) privacy_event_rx: Receiver<PrivacyFilterEvent>,
    pub(crate) _bus_handle: Option<BusServerHandle>,
    pub(crate) _bidi_handle: Option<BiDiServerHandle>,
    // M2 KeePassXC & Passkeys
    pub(crate) keepassxc: Arc<KeePassXcClient>,
    pub(crate) webauthn_router: Arc<Mutex<Option<Arc<WebAuthnRouter>>>>,
    pub(crate) autofill_popover: AutofillPopoverState,
    pub(crate) last_autofill_event: Option<AutofillFormEvent>,
    pub(crate) pending_webauthn_req: Option<WebAuthnCeremonyRequest>,
    pub(crate) autofill_ui_tx: mpsc::Sender<AutofillAsyncResult>,
    pub(crate) autofill_ui_rx: Receiver<AutofillAsyncResult>,
    // M3 Split-Plane DevTools & Servo RDP
    pub(crate) devtools_drawer: DevtoolsDrawerState,
    pub(crate) devtools_callbacks: DevtoolsCallbacks,
    pub(crate) devtools_eval_requests: HashMap<u64, TabId>,
    pub(crate) devtools_storage_requests: HashSet<u64>,
    pub(crate) lock_pick_requests: HashSet<u64>,
    pub(crate) last_hover_pick_sent_at: Option<Instant>,
    pub(crate) hover_pick_in_flight: bool,
    pub(crate) user_cosmetic_rules: HashMap<String, Vec<String>>,
    pub(crate) rdp_client: Arc<Mutex<Option<RdpClient>>>,
    pub(crate) devtools_async_tx: mpsc::Sender<DevtoolsAsyncResult>,
    pub(crate) devtools_async_rx: Receiver<DevtoolsAsyncResult>,
    // Pass 3/4/7: Trusted Browser Co-Pilot, Plugin Forge, Native Userscripts & ML UI
    pub(crate) copilot_ui: copilot_ui::CopilotPanelState,
    pub(crate) forge_ui: forge_ui::ForgePanelState,
    pub(crate) userscript_ui: userscript_ui::UserscriptPanelState,
    pub(crate) gm_async_tx: mpsc::Sender<UserscriptGmAsyncResult>,
    pub(crate) gm_async_rx: Receiver<UserscriptGmAsyncResult>,
    pub(crate) ml_ui: ml_ui::MlUiState,
    // M4 Performance & Telemetry
    pub(crate) last_fps_notify_at: Instant,
    pub(crate) last_idle_park_check: Instant,
    pub(crate) is_bench_mode: bool,
    pub(crate) pending_input_started_at: Option<Instant>,
    pub(crate) input_latencies_us: Vec<u64>,
    pub(crate) window_handle: AnyWindowHandle,
    pub(crate) _subscriptions: Vec<Subscription>,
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
                host.reserve_action::<ToggleCopilotPanel>();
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
            host.set_background(initial_palette.viewport_surface_rgba(), cx);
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
                                this.dismiss_omnibox_dropdown(cx);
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
                                this.dismiss_omnibox_dropdown(cx);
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
            input.set_on_change(Arc::new(move |query, window, cx| {
                if let Some(entity) = weak_for_change.upgrade() {
                    entity.update(cx, |this, cx| {
                        let focused = this.omnibox.read(cx).is_focused(window);
                        if SuggestionDropdownState::should_open_for_edit(focused, false, &query) {
                            this.refresh_omnibox_suggestions(&query, cx);
                        } else {
                            this.dismiss_omnibox_dropdown(cx);
                        }
                    });
                }
            }));
            input.set_on_arrow(Arc::new(move |delta, window, cx| {
                if let Some(entity) = weak_for_arrow.upgrade() {
                    entity.update(cx, |this, cx| {
                        if !this.omnibox.read(cx).is_focused(window) {
                            return;
                        }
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
                    let a11y_changed = this.theme.refresh_os_accessibility();
                    if this.theme.set_os_appearance(appearance) || a11y_changed {
                        let _reduced_motion = this.theme.prefers_reduced_motion();
                        this.apply_theme_to_shell_and_tabs(cx);
                    }
                });
            }
        });

        let omnibox_focus = omnibox.read(cx).focus_handle(cx);
        let omnibox_blur_sub = cx.on_blur(&omnibox_focus, window, |this, _window, cx| {
            this.dismiss_omnibox_dropdown(cx);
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

        let copilot_ui = copilot_ui::CopilotPanelState::new(cli.safe_mode);
        let forge_ui = forge_ui::ForgePanelState::new(profile_dir.clone(), cli.safe_mode);
        let userscript_ui =
            userscript_ui::UserscriptPanelState::new(profile_dir.clone(), cli.safe_mode);
        let (gm_async_tx, gm_async_rx) = mpsc::channel::<UserscriptGmAsyncResult>();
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
            crashed_tabs: HashMap::new(),
            drm_launcher: Arc::new(SystemDrmLauncher),
            compositing_stats: HashMap::new(),
            active_overlay: ActiveOverlay::None,
            overlay_focus_handle: cx.focus_handle(),
            find_bar_open: false,
            find_case_sensitive: false,
            find_result: FindInPageResult::default(),
            bookmarks_bar_open: false,
            bookmarks_cache,
            history_entries_cache: Vec::new(),
            hovered_link: None,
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
            copilot_ui,
            forge_ui,
            userscript_ui,
            gm_async_tx,
            gm_async_rx,
            ml_ui,
            last_fps_notify_at: Instant::now(),
            last_idle_park_check: Instant::now(),
            is_bench_mode,
            pending_input_started_at: None,
            input_latencies_us: Vec::with_capacity(256),
            window_handle: window.window_handle(),
            _subscriptions: vec![appearance_sub, omnibox_blur_sub],
        }
    }

}

impl Render for BrowserWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_viewport_size(window);
        // Re-sync OS Light/Dark appearance if macOS resolved `NSWindow` appearance after construction.
        if self.theme.set_os_appearance(window.appearance()) {
            self.apply_theme_to_shell_and_tabs(cx);
        }
        // Yield macOS NSView hit-testing to GPUI whenever any overlay covers the viewport.
        if let Some(host) = &self.viewport_host {
            let overlay_open = self.has_transient_popovers_open()
                || self.find_bar_open
                || self.agent_ui.pending_sink_prompt.is_some();
            host.set_overlay_passthrough(overlay_open);
        }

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
                    if self.is_shield_popover_open() {
                        guard.recent_events(6)
                    } else {
                        Vec::new()
                    },
                )
            } else {
                (PrivacyTier::Strict, false, Default::default(), Vec::new())
            };

        let strip_items = self.tabs.strip_items();
        let drm_info = self.drm_banners.get(&active_id).cloned();
        let win_bounds = window.viewport_size();
        let win_w = f32::from(win_bounds.width).max(1.0);
        let win_h = f32::from(win_bounds.height).max(1.0);

        let viewport_element = {
            #[cfg(target_os = "macos")]
            {
                if let Some(host) = &self.viewport_host {
                    div().size_full().bg(p.surface_bg).child(host.native_view()).into_any_element()
                } else {
                    div()
                        .size_full()
                        .bg(p.surface_bg)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_color(p.text_primary)
                        .child("Loading page…")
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
                    .text_color(p.text_primary)
                    .child(if self.frame_count == 0 { "Loading page…".to_owned() } else { format!("Linux Wayland DMA-BUF viewport target — frames: {}", self.frame_count) })
                    .into_any_element()
            }
        };

        let mut root = div()
            .id("browser-root")
            .size_full()
            .flex()
            .flex_col()
            .bg(p.toolbar_bg)
            .text_color(p.text_primary)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.omnibox_dropdown.open {
                        this.dismiss_omnibox_dropdown(cx);
                    }
                }),
            )
            .on_action(cx.listener(|this, _: &ToggleCommandPalette, window, cx| {
                let next = !this.is_command_palette_open();
                this.set_command_palette_open(next);
                if next {
                    window.focus(&this.overlay_focus_handle, cx);
                } else if let Some(host) = &this.viewport_host {
                    window.focus(&host.focus_handle(cx), cx);
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &OverlayUp, _w, cx| {
                this.move_overlay_selection(-1, cx);
            }))
            .on_action(cx.listener(|this, _: &OverlayDown, _w, cx| {
                this.move_overlay_selection(1, cx);
            }))
            .on_action(cx.listener(|this, _: &OverlayConfirm, window, cx| {
                this.confirm_overlay_selection(window, cx);
            }))
            .on_action(cx.listener(|this, _: &DismissOverlays, window, cx| {
                // Fail-closed: Escape on a pending HITL approval sheet always Denies.
                if this.agent_ui.pending_sink_prompt.is_some() {
                    this.agent_ui.resolve_sink_prompt(SinkDecision::Deny);
                    cx.notify();
                    return;
                }
                let had_overlay = this.has_transient_popovers_open()
                    || this.find_bar_open
                    || this.devtools_drawer.picker_active;
                if had_overlay {
                    this.close_transient_popovers();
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
                    if let Some(host) = &this.viewport_host {
                        window.focus(&host.focus_handle(cx), cx);
                    }
                } else if let Some(host) = &this.viewport_host {
                    window.focus(&host.focus_handle(cx), cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleDevTools, window, cx| {
                this.toggle_devtools(cx);
                this.sync_viewport_size(window);
            }))
            .on_action(cx.listener(|this, _: &ToggleCopilotPanel, window, cx| {
                this.toggle_copilot_panel(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleForgePanel, window, cx| {
                this.toggle_forge_overlay(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleUserscriptsPanel, window, cx| {
                this.toggle_userscript_overlay(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewTab, window, cx| {
                this.open_new_tab_with(ContainerId::default_container(), "https://servo.org/", cx);
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &NewPrivateTab, window, cx| {
                this.open_new_tab_with(ContainerId::ephemeral(), "about:blank", cx);
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &ReopenClosedTab, window, cx| {
                this.reopen_closed_tab(window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseTab, window, cx| {
                let tid = this.tabs.active_tab_id();
                this.close_tab_by_id(tid, cx);
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &NextTab, window, cx| {
                this.cycle_tab(1, window, cx);
            }))
            .on_action(cx.listener(|this, _: &PrevTab, window, cx| {
                this.cycle_tab(-1, window, cx);
            }))
            .on_action(cx.listener(|this, _: &JumpTab1, window, cx| this.jump_to_tab_slot(1, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab2, window, cx| this.jump_to_tab_slot(2, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab3, window, cx| this.jump_to_tab_slot(3, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab4, window, cx| this.jump_to_tab_slot(4, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab5, window, cx| this.jump_to_tab_slot(5, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab6, window, cx| this.jump_to_tab_slot(6, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab7, window, cx| this.jump_to_tab_slot(7, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab8, window, cx| this.jump_to_tab_slot(8, window, cx)))
            .on_action(cx.listener(|this, _: &JumpTab9, window, cx| this.jump_to_tab_slot(9, window, cx)))
            .on_action(cx.listener(|this, _: &ReloadTab, window, cx| {
                this.reload_or_respawn_tab(this.tabs.active_tab_id(), cx);
                this.sync_viewport_size(window);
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
            .on_action(cx.listener(|this, _: &TogglePrivacyShield, window, cx| {
                let next = !this.is_shield_popover_open();
                this.set_shield_popover_open(next);
                if next {
                    window.focus(&this.overlay_focus_handle, cx);
                }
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
            .on_action(cx.listener(|this, _: &FindPrevious, _w, cx| {
                if this.find_bar_open {
                    let q = this.find_input.read(cx).text().to_owned();
                    this.dispatch_find_in_page(q, false, true, cx);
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
            .on_action(cx.listener(|this, _: &ToggleHistoryPanel, window, cx| {
                let next = !this.is_history_panel_open();
                this.set_history_panel_open(next);
                if next {
                    window.focus(&this.overlay_focus_handle, cx);
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleDownloadsPopover, window, cx| {
                let next = !this.is_downloads_popover_open();
                this.set_downloads_popover_open(next);
                if next {
                    window.focus(&this.overlay_focus_handle, cx);
                }
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ToggleContainerPicker, window, cx| {
                let next = !this.is_container_picker_open();
                this.set_container_picker_open(next);
                if next {
                    window.focus(&this.overlay_focus_handle, cx);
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
            .on_action(cx.listener(|this, _: &QuitApp, _w, cx| {
                this.maybe_save_session(true);
                this.write_bench_report();
                this.shutdown_engines_sync();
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

        // 1–3. Top browser chrome (Titlebar + Tab Strip + Toolbar + Banners)
        root = root.child(self.render_titlebar_and_tab_strip(strip_items, p, win_w, cx));
        root = root.child(self.render_toolbar(
            &active_tab,
            shield_tier,
            privacy_stats.blocked_requests,
            p,
            win_w,
            cx,
        ));
        let (agent_banner_offset, agent_banner_el) = self.render_agent_banner_if_active(p, cx);
        if let Some(el) = agent_banner_el {
            root = root.child(el);
        }
        let (bookmarks_bar_offset, bm_bar_el) = self.render_bookmarks_bar_if_open(p, cx);
        if let Some(el) = bm_bar_el {
            root = root.child(el);
        }
        let (drm_banner_offset, drm_banner_el) =
            self.render_drm_banner_if_present(active_id, drm_info, p, cx);
        if let Some(el) = drm_banner_el {
            root = root.child(el);
        }

        // 4. Out-of-process Zero-Copy Viewport (+ Agent SoM / Picker overlays + Split-Plane DevTools)
        let top_chrome_offset = TITLEBAR_HEIGHT
            + TOOLBAR_HEIGHT
            + agent_banner_offset
            + bookmarks_bar_offset
            + drm_banner_offset;
        let content_h = (win_h - top_chrome_offset).max(1.0);
        let (dt_right_inset, dt_bottom_inset) =
            self.devtools_drawer.viewport_inset(win_w, content_h);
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

        // 5–14. Find bar, Link-hover pill, and mutually-exclusive ActiveOverlay popovers/modals
        if let Some(find_el) = self.render_find_bar_if_open(p, top_chrome_offset, win_w, cx) {
            root = root.child(find_el);
        }
        if let Some(hover_el) = self.render_link_status_bar_if_hovered(p, win_w) {
            root = root.child(hover_el);
        }
        for overlay_el in self.render_active_overlays(
            &active_tab,
            &active_host,
            shield_tier,
            privacy_stats,
            has_site_override,
            recent_events,
            p,
            top_chrome_offset,
            win_w,
            win_h,
            cx,
        ) {
            root = root.child(overlay_el);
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

fn main() -> anyhow::Result<()> {
    let (cli, pass2_cli) = startup::parse_cli_args()?;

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
        let code = automation_runner::run_ctl_client(&pass2_cli, &cli)?;
        std::process::exit(code);
    }

    // Start BrowserStore, PrivacyBroker, Tokio runtime, and servo-host immediately in parallel
    // with GPUI Metal shader compilation and macOS AppKit window creation.
    let prewarm_slot = Arc::new(Mutex::new(Some(PrewarmedStartup::spawn(cli.clone()))));
    let (init_w, init_h) = cli.window_size.unwrap_or((1280, 800));

    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            menus::register_key_bindings(cx);
            cx.on_action(|_: &QuitApp, cx| cx.quit());
            menus::install_native_menus(cx);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    size(px(init_w as f32), px(init_h as f32)),
                    cx,
                ))),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("Damascus")),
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
