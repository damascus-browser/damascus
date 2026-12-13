//! Strongly typed control messages exchanged between `browser-shell` and `engine-host` / `servo-host`.

use browser_core::{
    AutofillFillPayload, AutofillFormEvent, CompositingStats, ConsoleEntry, ContainerId,
    ContextMenuActionKind, ContextMenuPayload, CookieRecord, DevtoolsServerInfo, DomAxSnapshot,
    DrmDetectionInfo, EngineKind, FindInPageQuery, FindInPageResult, FingerprintLevel,
    FramePacingMetrics, InputEvent, MediaCommand, NavigationState, NetworkEntry,
    NetworkInterceptRule, PickedElementInfo, RenderedFrameMeta, ResolvedTheme, StorageSnapshot,
    TabId, TabMediaState, ViewportSize, WaitSettledOptions, WebAuthnCeremonyRequest,
    WebAuthnCeremonyResponse,
};
pub use browser_core::ElementAction;
use serde::{Deserialize, Serialize};

/// Per-tab controllable fingerprint resistance configuration payload sent via
/// [`ShellToEngine::SetFingerprintConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintConfig {
    pub tab_id: TabId,
    pub level: FingerprintLevel,
    pub farbling_seed: u64,
    /// Optional pre-built JS defense preamble (`None` at Level 0 for zero overhead).
    #[serde(default)]
    pub script_js: Option<String>,
}

/// Execution world for JavaScript evaluation in the engine (ADR-0008 v2.1).
///
/// `ShellToEngine::EvalJs` always executes in [`EvalWorld::Main`]; isolated userscript worlds
/// are registered strictly out-of-band via `ShellToEngine::SetUserscripts` and never selected
/// by in-band comment sentinels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvalWorld {
    Main,
    Isolated { script_id: String },
}

/// Returns `true` when `script` starts with the engine's reserved `/* __RB_` sentinel prefix
/// (after leading whitespace) and must be rejected in [`EvalWorld::Main`].
pub fn is_reserved_engine_sentinel(script: &str) -> bool {
    script.trim_start().starts_with("/* __RB_")
}

/// Serialized userscript payload prepared for Stage 4B `ShellToEngine::SetUserscripts`
/// isolated-world injection wiring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserscriptPayload {
    pub script_id: String,
    pub name: String,
    pub run_at: String,
    pub inject_into: String,
    pub no_frames: bool,
    pub source_js: String,
}

/// Per-tab batch of matched userscripts for isolated-world execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserscriptsBundle {
    pub tab_id: TabId,
    pub scripts: Vec<UserscriptPayload>,
}

/// Control commands sent from `browser-shell` to an out-of-process renderer daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ShellToEngine {
    /// Initializes the initial tab session inside the renderer daemon.
    Init {
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    },
    /// Creates an additional tab inside the renderer daemon.
    CreateTab {
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    },
    /// Closes an open tab and releases its renderer resources.
    CloseTab { tab_id: TabId },
    /// Switches the active visible/painted tab.
    SetActiveTab { tab_id: TabId },
    /// Parks (`suspended: true`) or wakes (`suspended: false`) a background tab.
    SetTabSuspended { tab_id: TabId, suspended: bool },
    /// Updates the offscreen viewport logical size and display scale factor (coalesced per vsync).
    Resize {
        tab_id: TabId,
        viewport: ViewportSize,
    },
    /// Navigates the specified tab to a new URL.
    Navigate { tab_id: TabId, url: String },
    /// Reloads the specified tab's active document.
    Reload { tab_id: TabId },
    /// Navigates backward in the specified tab's session history.
    GoBack { tab_id: TabId },
    /// Navigates forward in the specified tab's session history.
    GoForward { tab_id: TabId },
    /// Updates web `prefers-color-scheme` live without reloading the page.
    SetTheme {
        tab_id: TabId,
        theme: ResolvedTheme,
    },
    /// Mutes or unmutes audio output for the specified tab.
    SetMuted { tab_id: TabId, muted: bool },
    /// Sends a media playback/seek/mute action to the specified tab.
    MediaAction {
        tab_id: TabId,
        command: MediaCommand,
    },
    /// Forwards mouse, scroll, keyboard, IME, or trackpad gesture input to the tab.
    Input { tab_id: TabId, event: InputEvent },
    /// Live-updates cosmetic CSS and scriptlet rules for an already-loaded tab.
    UpdateCosmeticRules {
        tab_id: TabId,
        css: String,
        scriptlets: Vec<String>,
    },
    /// Updates the page zoom factor for the specified tab.
    SetZoom { tab_id: TabId, zoom_factor: f32 },
    /// Performs an in-page text search (`Cmd+F`) on the specified tab.
    FindInPage {
        tab_id: TabId,
        query: FindInPageQuery,
    },
    /// Clears active find-in-page highlights on the specified tab.
    ClearFindInPage { tab_id: TabId },
    /// Requests hit-test context menu metadata at viewport coordinates `(x, y)`.
    RequestContextMenu { tab_id: TabId, x: f32, y: f32 },
    /// Executes a context menu action on the specified tab.
    ContextMenuAction {
        tab_id: TabId,
        action: ContextMenuActionKind,
    },
    /// Triggers a file download from the shell or context menu.
    TriggerDownload {
        tab_id: Option<TabId>,
        url: String,
        suggested_filename: Option<String>,
    },
    /// Evaluates JavaScript in the tab's active document and returns `JsEvalResult`.
    EvalJs {
        request_id: u64,
        tab_id: TabId,
        script: String,
        await_promise: bool,
    },
    /// Captures a DOM + Accessibility tree snapshot (or diff) for the specified tab.
    CaptureSnapshot {
        request_id: u64,
        tab_id: TabId,
        include_dom: bool,
        include_ax: bool,
        prev_snapshot_id: Option<u64>,
    },
    /// Dispatches an action against an indexed `[eN]` element reference across Shadow DOM / iframes.
    ActOnElementRef {
        request_id: u64,
        tab_id: TabId,
        ref_id: String,
        frame_path: Vec<u32>,
        action: ElementAction,
    },
    /// Waits for page loads, network idle, and DOM mutation settle before returning `SettledResult`.
    WaitSettled {
        request_id: u64,
        tab_id: TabId,
        options: WaitSettledOptions,
    },
    /// Queries cookies, `localStorage`, and `sessionStorage` for the tab's current origin.
    QueryStorage { request_id: u64, tab_id: TabId },
    /// Sets a cookie (including `HttpOnly`) via Servo's cookie manager.
    SetCookie {
        request_id: u64,
        tab_id: TabId,
        url: String,
        cookie: CookieRecord,
    },
    /// Deletes matching cookies for the specified URL/name via Servo's cookie manager.
    DeleteCookies {
        request_id: u64,
        tab_id: TabId,
        url: Option<String>,
        name: Option<String>,
    },
    /// Clears site storage (cookies / web storage) for the specified tab/origin.
    ClearStorage {
        request_id: u64,
        tab_id: TabId,
        origin: Option<String>,
    },
    /// Installs synchronous network intercept rules enforced during resource loading.
    SetNetworkIntercepts { rules: Vec<NetworkInterceptRule> },
    /// Fills trusted credentials directly into detected form inputs without echoing secrets.
    FillCredential {
        tab_id: TabId,
        payload: AutofillFillPayload,
    },
    /// Enables or disables Element Picker hover/click interception on a tab.
    SetElementPickerActive { tab_id: TabId, active: bool },
    /// Queries element metadata at viewport coordinates `(x, y)` for Element Picker.
    PickElementAt {
        request_id: u64,
        tab_id: TabId,
        x: f32,
        y: f32,
    },
    /// Resolves a pending WebAuthn `navigator.credentials` ceremony.
    ResolveWebAuthn { response: WebAuthnCeremonyResponse },
    /// Enables or disables Servo's Firefox Remote Debugging Protocol connection acceptance.
    EnableDevtools { enabled: bool },
    /// Activates or deactivates AccessKit accessibility updates on a tab.
    SetAccessibilityActive { tab_id: TabId, active: bool },
    /// Applies per-tab controllable fingerprint resistance (`0`–`4`) and farbling seed.
    SetFingerprintConfig(FingerprintConfig),
    /// Installs or updates matched isolated-world userscripts for a tab.
    SetUserscripts(UserscriptsBundle),
    /// Delivers the shell's capability-checked response to a [`EngineToShell::UserscriptGmRequest`].
    UserscriptGmResponse {
        request_id: u64,
        tab_id: TabId,
        ok: bool,
        result_json: String,
        error: Option<String>,
    },
    /// Requests graceful shutdown of the renderer process.
    Shutdown,
}

/// Control notifications sent from an out-of-process renderer back to `browser-shell`.
///
/// Note: On macOS, zero-copy `IOSurface` frames are delivered atomically with their
/// [`RenderedFrameMeta`] over [`crate::mach_surface`] so surface Mach rights and metadata
/// never race or desynchronize.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EngineToShell {
    /// Renderer process finished initialization and is ready to receive commands.
    Ready { engine: EngineKind, pid: u32 },
    /// Navigation state (URL, title, loading spinner, history buttons) changed for a tab.
    NavigationChanged {
        tab_id: TabId,
        nav: NavigationState,
    },
    /// Favicon PNG bytes updated for a tab (or `None` if cleared).
    FaviconChanged {
        tab_id: TabId,
        png_bytes: Option<Vec<u8>>,
    },
    /// HTML5 media session state or mute status changed for a tab.
    MediaStateChanged {
        tab_id: TabId,
        media: TabMediaState,
    },
    /// Nonce-authenticated EME/DRM access attempt detected for external handoff.
    DrmDetected { info: DrmDetectionInfo },
    /// Periodic compositing and zero-copy health telemetry for a tab.
    CompositingTelemetry {
        tab_id: TabId,
        stats: CompositingStats,
    },
    /// Hovering over a hyperlink updated the status URL (`None` when pointer leaves links).
    LinkHovered { tab_id: TabId, url: Option<String> },
    /// Match-count update returned in response to [`ShellToEngine::FindInPage`].
    FindResult {
        tab_id: TabId,
        result: FindInPageResult,
    },
    /// Effective page zoom changed for a tab.
    ZoomChanged { tab_id: TabId, zoom_factor: f32 },
    /// Hit-test payload returned in response to [`ShellToEngine::RequestContextMenu`].
    ContextMenuRequested {
        tab_id: TabId,
        payload: ContextMenuPayload,
    },
    /// Renderer requests opening a URL (or auxiliary `WebView`) in a new shell tab.
    OpenNewTabRequested {
        parent_tab_id: TabId,
        child_tab_id: Option<TabId>,
        url: String,
        background: bool,
    },
    /// Renderer intercepted a non-renderable download URL and hands it off to shell download manager.
    DownloadRequested {
        tab_id: TabId,
        url: String,
        suggested_filename: String,
    },
    /// Triple-buffered swapchain and frame pacing telemetry for a tab.
    FramePacingTelemetry {
        tab_id: TabId,
        metrics: FramePacingMetrics,
    },
    /// Non-Mach fallback notification (used when running headless/Linux/tests without Mach frames).
    FrameReady { frame: RenderedFrameMeta },
    /// Recoverable backend error reported to the shell UI.
    Error {
        tab_id: Option<TabId>,
        message: String,
    },
    /// Result of [`ShellToEngine::EvalJs`].
    JsEvalResult {
        request_id: u64,
        tab_id: TabId,
        value_json: Result<String, String>,
    },
    /// Result of [`ShellToEngine::CaptureSnapshot`].
    SnapshotCaptured {
        request_id: u64,
        tab_id: TabId,
        snapshot: DomAxSnapshot,
    },
    /// Result of [`ShellToEngine::ActOnElementRef`].
    ElementActionResult {
        request_id: u64,
        tab_id: TabId,
        ok: bool,
        error: Option<String>,
    },
    /// Result of [`ShellToEngine::WaitSettled`].
    SettledResult {
        request_id: u64,
        tab_id: TabId,
        settled: bool,
        inflight_requests: usize,
        elapsed_ms: u64,
    },
    /// Result of [`ShellToEngine::QueryStorage`].
    StorageQueried {
        request_id: u64,
        tab_id: TabId,
        storage: StorageSnapshot,
    },
    /// Result of [`ShellToEngine::SetCookie`] or [`ShellToEngine::DeleteCookies`].
    CookieOpResult {
        request_id: u64,
        tab_id: TabId,
        ok: bool,
        error: Option<String>,
    },
    /// Live console log or uncaught exception entry emitted by the tab.
    ConsoleLogged { entry: ConsoleEntry },
    /// Network request observation emitted by the engine.
    NetworkObserved { entry: NetworkEntry },
    /// Detected login/TOTP form fields emitted for the GPUI autofill popover.
    AutofillFormDetected { event: AutofillFormEvent },
    /// Intercepted `navigator.credentials` WebAuthn ceremony awaiting shell resolution.
    WebAuthnRequested { request: WebAuthnCeremonyRequest },
    /// Servo Firefox RDP server started on loopback.
    DevtoolsStarted { info: DevtoolsServerInfo },
    /// Element Picker hover/selection inspection result.
    ElementPicked {
        request_id: Option<u64>,
        tab_id: TabId,
        info: Option<PickedElementInfo>,
    },
    /// Capability-checked `GM_*` host bridge request emitted by an isolated userscript compartment.
    UserscriptGmRequest {
        request_id: u64,
        tab_id: TabId,
        script_id: String,
        op: String,
        payload_json: String,
    },
    /// Acknowledges graceful shutdown before exit.
    ShutdownAck,
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{
        AxNodeSnapshot, BoundingBox, InterceptAction, Modifiers, PrivacyDecisionKind, ResourceKind,
        WebAuthnKind,
    };
    use ipc_channel::ipc;
    use uuid::Uuid;

    #[test]
    fn pass2_ipc_messages_roundtrip_and_redact_fill_credential_debug() {
        let tab_id = TabId::new();
        let (s2e_tx, s2e_rx) = ipc::channel::<ShellToEngine>().unwrap();
        let (e2s_tx, e2s_rx) = ipc::channel::<EngineToShell>().unwrap();

        let fill_msg = ShellToEngine::FillCredential {
            tab_id,
            payload: AutofillFillPayload {
                tab_id,
                origin: "https://vault.example".to_owned(),
                username: "bob".to_owned(),
                password: "ultra-secret-pw".to_owned(),
                totp_code: Some("987654".to_owned()),
                submit: true,
            },
        };
        let fill_dbg = format!("{fill_msg:?}");
        assert!(!fill_dbg.contains("ultra-secret-pw"));
        assert!(!fill_dbg.contains("987654"));
        assert!(fill_dbg.contains("[REDACTED]"));

        let s2e_msgs = vec![
            ShellToEngine::EvalJs {
                request_id: 1,
                tab_id,
                script: "1 + 1".to_owned(),
                await_promise: true,
            },
            ShellToEngine::CaptureSnapshot {
                request_id: 2,
                tab_id,
                include_dom: true,
                include_ax: true,
                prev_snapshot_id: Some(1),
            },
            ShellToEngine::ActOnElementRef {
                request_id: 3,
                tab_id,
                ref_id: "e1".to_owned(),
                frame_path: vec![0, 2],
                action: ElementAction::Press {
                    key: "Enter".to_owned(),
                    modifiers: Modifiers::default(),
                },
            },
            ShellToEngine::WaitSettled {
                request_id: 4,
                tab_id,
                options: WaitSettledOptions::default(),
            },
            ShellToEngine::QueryStorage {
                request_id: 5,
                tab_id,
            },
            ShellToEngine::SetCookie {
                request_id: 6,
                tab_id,
                url: "https://example.org/".to_owned(),
                cookie: CookieRecord {
                    name: "sid".to_owned(),
                    value: "v".to_owned(),
                    domain: "example.org".to_owned(),
                    path: "/".to_owned(),
                    http_only: true,
                    secure: true,
                    same_site: Some("Lax".to_owned()),
                    expires_epoch_secs: None,
                },
            },
            ShellToEngine::DeleteCookies {
                request_id: 7,
                tab_id,
                url: Some("https://example.org/".to_owned()),
                name: Some("sid".to_owned()),
            },
            ShellToEngine::ClearStorage {
                request_id: 8,
                tab_id,
                origin: Some("https://example.org".to_owned()),
            },
            ShellToEngine::SetNetworkIntercepts {
                rules: vec![NetworkInterceptRule {
                    intercept_id: Uuid::new_v4(),
                    url_pattern: "*://ads.example/*".to_owned(),
                    action: InterceptAction::Block,
                }],
            },
            fill_msg,
            ShellToEngine::SetElementPickerActive {
                tab_id,
                active: true,
            },
            ShellToEngine::PickElementAt {
                request_id: 9,
                tab_id,
                x: 40.0,
                y: 80.0,
            },
            ShellToEngine::ResolveWebAuthn {
                response: WebAuthnCeremonyResponse {
                    request_id: Uuid::new_v4(),
                    credential_json: Ok("{}".to_owned()),
                },
            },
            ShellToEngine::EnableDevtools { enabled: true },
            ShellToEngine::SetAccessibilityActive {
                tab_id,
                active: true,
            },
        ];

        let expected_s2e_count = s2e_msgs.len();
        for msg in s2e_msgs {
            s2e_tx.send(msg).unwrap();
        }
        for _ in 0..expected_s2e_count {
            let received = s2e_rx.recv().unwrap();
            assert!(!matches!(received, ShellToEngine::Shutdown));
        }

        let e2s_msgs = vec![
            EngineToShell::JsEvalResult {
                request_id: 1,
                tab_id,
                value_json: Ok("2".to_owned()),
            },
            EngineToShell::SnapshotCaptured {
                request_id: 2,
                tab_id,
                snapshot: DomAxSnapshot {
                    snapshot_id: 2,
                    generation: 1,
                    url: "https://example.org/".to_owned(),
                    title: "Example".to_owned(),
                    is_diff: false,
                    root: Some(AxNodeSnapshot {
                        ref_id: None,
                        node_key: "root".to_owned(),
                        role: "WebArea".to_owned(),
                        name: "Example".to_owned(),
                        value: None,
                        states: Vec::new(),
                        bbox: None,
                        children: Vec::new(),
                    }),
                    diff_ops: Vec::new(),
                    refs: Vec::new(),
                },
            },
            EngineToShell::ElementActionResult {
                request_id: 3,
                tab_id,
                ok: true,
                error: None,
            },
            EngineToShell::SettledResult {
                request_id: 4,
                tab_id,
                settled: true,
                inflight_requests: 0,
                elapsed_ms: 12,
            },
            EngineToShell::StorageQueried {
                request_id: 5,
                tab_id,
                storage: StorageSnapshot::default(),
            },
            EngineToShell::CookieOpResult {
                request_id: 6,
                tab_id,
                ok: true,
                error: None,
            },
            EngineToShell::ConsoleLogged {
                entry: ConsoleEntry {
                    timestamp_ms: 100,
                    tab_id,
                    level: "info".to_owned(),
                    message: "ready".to_owned(),
                    source: None,
                    line: None,
                    is_exception: false,
                },
            },
            EngineToShell::NetworkObserved {
                entry: NetworkEntry {
                    id: 1,
                    timestamp_ms: 101,
                    tab_id,
                    method: "GET".to_owned(),
                    url: "https://example.org/".to_owned(),
                    resource_kind: ResourceKind::Document,
                    status: Some(200),
                    mime_type: Some("text/html".to_owned()),
                    size_bytes: Some(512),
                    duration_ms: Some(5),
                    privacy_decision: Some(PrivacyDecisionKind::Allowed),
                    blocked_rule: None,
                },
            },
            EngineToShell::AutofillFormDetected {
                event: AutofillFormEvent {
                    tab_id,
                    origin: "https://example.org".to_owned(),
                    action_url: None,
                    fields: Vec::new(),
                    focused_field_id: None,
                },
            },
            EngineToShell::WebAuthnRequested {
                request: WebAuthnCeremonyRequest {
                    request_id: Uuid::new_v4(),
                    tab_id,
                    origin: "https://example.org".to_owned(),
                    rp_id: "example.org".to_owned(),
                    kind: WebAuthnKind::Create,
                    options_json: "{}".to_owned(),
                },
            },
            EngineToShell::DevtoolsStarted {
                info: DevtoolsServerInfo {
                    host: "127.0.0.1".to_owned(),
                    port: 9222,
                    token: "deadbeef".to_owned(),
                },
            },
            EngineToShell::ElementPicked {
                request_id: Some(9),
                tab_id,
                info: Some(PickedElementInfo {
                    selector: "div#app".to_owned(),
                    tag: "div".to_owned(),
                    id: Some("app".to_owned()),
                    classes: Vec::new(),
                    bbox: BoundingBox::default(),
                    computed_styles: Vec::new(),
                    outer_html_preview: "<div id=\"app\"></div>".to_owned(),
                }),
            },
        ];

        let expected_e2s_count = e2s_msgs.len();
        for msg in e2s_msgs {
            e2s_tx.send(msg).unwrap();
        }
        for _ in 0..expected_e2s_count {
            let received = e2s_rx.recv().unwrap();
            assert!(!matches!(received, EngineToShell::ShutdownAck));
        }

        // Verify Pass 4 FingerprintConfig & UserscriptsBundle IPC payload roundtrip
        let (fp_tx, fp_rx) = ipc::channel::<FingerprintConfig>().unwrap();
        let fp_cfg = FingerprintConfig {
            tab_id,
            level: FingerprintLevel::Level2BalancedFarbling,
            farbling_seed: 0x0123_4567_89ab_cdef,
            script_js: Some("/* fp */".to_owned()),
        };
        fp_tx.send(fp_cfg.clone()).unwrap();
        assert_eq!(fp_rx.recv().unwrap(), fp_cfg);

        let (us_tx, us_rx) = ipc::channel::<UserscriptsBundle>().unwrap();
        let bundle = UserscriptsBundle {
            tab_id,
            scripts: vec![UserscriptPayload {
                script_id: "example-dark".to_owned(),
                name: "Example Dark".to_owned(),
                run_at: "document-start".to_owned(),
                inject_into: "content".to_owned(),
                no_frames: true,
                source_js: "console.log('ok');".to_owned(),
            }],
        };
        us_tx.send(bundle.clone()).unwrap();
        assert_eq!(us_rx.recv().unwrap(), bundle);

        // Verify new ShellToEngine & EngineToShell variants roundtrip cleanly
        s2e_tx
            .send(ShellToEngine::SetFingerprintConfig(fp_cfg))
            .unwrap();
        s2e_tx.send(ShellToEngine::SetUserscripts(bundle)).unwrap();
        s2e_tx
            .send(ShellToEngine::UserscriptGmResponse {
                request_id: 77,
                tab_id,
                ok: true,
                result_json: "\"stored\"".to_owned(),
                error: None,
            })
            .unwrap();
        assert!(matches!(
            s2e_rx.recv().unwrap(),
            ShellToEngine::SetFingerprintConfig(_)
        ));
        assert!(matches!(
            s2e_rx.recv().unwrap(),
            ShellToEngine::SetUserscripts(_)
        ));
        assert!(matches!(
            s2e_rx.recv().unwrap(),
            ShellToEngine::UserscriptGmResponse {
                request_id: 77,
                ok: true,
                ..
            }
        ));

        e2s_tx
            .send(EngineToShell::UserscriptGmRequest {
                request_id: 77,
                tab_id,
                script_id: "example-dark".to_owned(),
                op: "GM_getValue".to_owned(),
                payload_json: "{\"key\":\"theme\"}".to_owned(),
            })
            .unwrap();
        assert!(matches!(
            e2s_rx.recv().unwrap(),
            EngineToShell::UserscriptGmRequest {
                request_id: 77,
                ..
            }
        ));
    }

    #[test]
    fn eval_world_and_reserved_sentinel_detection() {
        assert_eq!(EvalWorld::Main, EvalWorld::Main);
        assert_ne!(
            EvalWorld::Main,
            EvalWorld::Isolated {
                script_id: "demo".to_owned()
            }
        );
        assert!(is_reserved_engine_sentinel("/* __RB_ENGINE_WAKE__ */"));
        assert!(is_reserved_engine_sentinel(
            " \n\t/* __RB_ISOLATED_USERSCRIPT__:{\"script_id\":\"x\"} */"
        ));
        assert!(!is_reserved_engine_sentinel("1 + 1 /* __RB_ENGINE_WAKE__ */"));
    }
}
