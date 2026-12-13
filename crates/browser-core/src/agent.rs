//! Shared agent instrumentation, capability auth, DOM/AX snapshot, and safety contracts.

use crate::devtools::DevtoolsServerInfo;
use crate::{
    ContainerId, ContainerProfile, EngineKind, Modifiers, PrivacyDecisionKind, PrivacyFilterEvent,
    PrivacyStatsSnapshot, ResourceKind, TabGroup, TabGroupColor, TabGroupId, TabId, TabRecord,
    WebColorSchemePolicy,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const fn default_true() -> bool {
    true
}

const fn default_wait_timeout_ms() -> u64 {
    10_000
}

const fn default_network_idle_ms() -> u64 {
    300
}

const fn default_dom_quiet_ms() -> u64 {
    200
}

/// Push sink registered on `privacy-broker` to stream live [`PrivacyFilterEvent`] records
/// into `agent-control` ring buffers and DevTools panels without polling.
pub trait PrivacyEventSink: Send + Sync {
    /// Delivers a newly recorded privacy decision event.
    fn on_privacy_event(&self, event: PrivacyFilterEvent);
}

/// Capability scope granted to a scoped bearer token on the Instrumentation Bus.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CapabilityScope {
    ReadInspect,
    NavigateControl,
    InputAct,
    EvalJs,
    ManageTabs,
    TrustedCredentialFill,
    AdminSink,
}

/// Claims bound to a short-lived capability-scoped Instrumentation Bus bearer token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityTokenClaims {
    pub token_id: Uuid,
    pub scopes: Vec<CapabilityScope>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub agent_name: String,
    #[serde(default)]
    pub tab_scope: Option<TabId>,
}

impl CapabilityTokenClaims {
    /// Returns `true` when this token carries `scope` (or `AdminSink` superuser scope).
    #[must_use]
    pub fn has_scope(&self, scope: CapabilityScope) -> bool {
        self.scopes.contains(&scope) || self.scopes.contains(&CapabilityScope::AdminSink)
    }

    /// Returns `true` when the token is expired at `now_ms`.
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// Logical CSS/window-viewport bounding rectangle for an element or form field.
#[derive(Copy, Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl BoundingBox {
    /// Returns the logical viewport center `(cx, cy)` of this bounding box.
    #[must_use]
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    /// Returns `true` when all coordinates are finite and dimensions are non-negative.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width >= 0.0
            && self.height >= 0.0
    }
}

/// Canonical indexed element handle (`"e1"`, `"e2"`, ...) across Shadow DOM and nested iframes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ElementRef {
    pub ref_id: String,
    #[serde(default)]
    pub frame_path: Vec<u32>,
    #[serde(default)]
    pub backend_node_id: u64,
    pub tag: String,
    pub role: String,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    pub bbox: BoundingBox,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub in_shadow_dom: bool,
    #[serde(default = "default_true")]
    pub visible: bool,
}

/// Accessibility / semantic DOM tree node in a [`DomAxSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AxNodeSnapshot {
    #[serde(default)]
    pub ref_id: Option<String>,
    pub node_key: String,
    pub role: String,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub states: Vec<String>,
    #[serde(default)]
    pub bbox: Option<BoundingBox>,
    #[serde(default)]
    pub children: Vec<AxNodeSnapshot>,
}

/// Incremental delta operation emitted when comparing against a prior snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SnapshotDiffOp {
    Added {
        parent_key: String,
        node: AxNodeSnapshot,
    },
    Removed {
        node_key: String,
    },
    Changed {
        node_key: String,
        name: Option<String>,
        value: Option<String>,
        states: Option<Vec<String>>,
        bbox: Option<BoundingBox>,
    },
}

/// Full or incremental DOM + Accessibility snapshot for a tab.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DomAxSnapshot {
    pub snapshot_id: u64,
    pub generation: u64,
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub is_diff: bool,
    #[serde(default)]
    pub root: Option<AxNodeSnapshot>,
    #[serde(default)]
    pub diff_ops: Vec<SnapshotDiffOp>,
    #[serde(default)]
    pub refs: Vec<ElementRef>,
}

/// Compositor-native Set-of-Mark `[eN]` pill overlay label drawn above `NativeView`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetOfMarkLabel {
    pub ref_id: String,
    pub bbox: BoundingBox,
    pub role: String,
    pub label: String,
}

/// Console log or uncaught JS exception entry emitted by the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub timestamp_ms: u64,
    pub tab_id: TabId,
    pub level: String,
    pub message: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub is_exception: bool,
}

/// Network request observation correlated with `privacy-broker` decision verdicts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub tab_id: TabId,
    pub method: String,
    pub url: String,
    pub resource_kind: ResourceKind,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub privacy_decision: Option<PrivacyDecisionKind>,
    #[serde(default)]
    pub blocked_rule: Option<String>,
}

/// HTTP cookie record for inspection and BiDi `storage.setCookie` / `storage.getCookies`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieRecord {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub same_site: Option<String>,
    #[serde(default)]
    pub expires_epoch_secs: Option<i64>,
}

/// Per-origin cookie, `localStorage`, and `sessionStorage` snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSnapshot {
    pub origin: String,
    #[serde(default)]
    pub cookies: Vec<CookieRecord>,
    #[serde(default)]
    pub local_storage: Vec<(String, String)>,
    #[serde(default)]
    pub session_storage: Vec<(String, String)>,
}

/// Options governing [`crate::agent::SettledResult`] wait barriers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitSettledOptions {
    #[serde(default = "default_wait_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_network_idle_ms")]
    pub network_idle_ms: u64,
    #[serde(default = "default_dom_quiet_ms")]
    pub dom_quiet_ms: u64,
    #[serde(default)]
    pub max_inflight: usize,
}

impl Default for WaitSettledOptions {
    fn default() -> Self {
        Self {
            timeout_ms: default_wait_timeout_ms(),
            network_idle_ms: default_network_idle_ms(),
            dom_quiet_ms: default_dom_quiet_ms(),
            max_inflight: 0,
        }
    }
}

/// Sensitive sink category gated by taint tracking and HITL confirmation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilitySinkKind {
    CrossOriginPost {
        origin: String,
        target_url: String,
    },
    Download {
        url: String,
        filename: String,
    },
    ClipboardRead,
    ClipboardWrite {
        byte_len: usize,
    },
    TrustedCredentialFill {
        origin: String,
        entry_label: String,
    },
    LocalNetworkAccess {
        target_host: String,
        ip_class: String,
    },
}

/// Human-in-the-loop approval prompt dispatched to `browser-shell` (`SinkApprovalSheet`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkApprovalRequest {
    pub request_id: Uuid,
    pub tab_id: TabId,
    pub agent_name: String,
    pub sink: CapabilitySinkKind,
    pub tainted: bool,
    pub reason: String,
}

/// User decision for a [`SinkApprovalRequest`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkDecision {
    AllowOnce,
    AllowForSession,
    Deny,
}

/// State rendered in `browser-shell`'s persistent "Agent Active" pause/takeover banner.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentBannerState {
    pub active: bool,
    pub paused: bool,
    pub agent_name: String,
    #[serde(default)]
    pub active_tab_id: Option<TabId>,
    #[serde(default)]
    pub last_action: String,
    #[serde(default)]
    pub tainted: bool,
}

/// Synchronous network intercept verdict enforced inside `servo-host::handle_load_web_resource`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterceptAction {
    Allow,
    Block,
    Fail,
}

/// URL pattern rule installed by BiDi `network.addIntercept` or MCP network controls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterceptRule {
    pub intercept_id: Uuid,
    pub url_pattern: String,
    pub action: InterceptAction,
}

/// Semantic element action dispatched against an indexed `[eN]` reference or viewport point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElementAction {
    Click,
    DoubleClick,
    Hover,
    Focus,
    Fill { text: String, clear_first: bool },
    Type { text: String },
    Select { value: String },
    Press { key: String, modifiers: Modifiers },
    ScrollIntoView,
}

/// Outcome returned by `ShellBridge::act` / element action execution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementActionResult {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
}

/// Outcome returned by `ShellBridge::wait_settled`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledResult {
    pub settled: bool,
    pub inflight_requests: usize,
    pub elapsed_ms: u64,
}

/// Live agent session status included in [`BrowserStatusSnapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusSnapshot {
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub agent_name: Option<String>,
    #[serde(default)]
    pub active_tab_id: Option<TabId>,
    #[serde(default)]
    pub ephemeral_tab_count: usize,
    #[serde(default)]
    pub tainted_tabs: Vec<TabId>,
    #[serde(default)]
    pub last_action: Option<String>,
}

/// High-level snapshot of browser tabs, groups, containers, privacy stats, and agent state.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BrowserStatusSnapshot {
    pub engine: EngineKind,
    #[serde(default)]
    pub active_tab_id: Option<TabId>,
    #[serde(default)]
    pub tabs: Vec<TabRecord>,
    #[serde(default)]
    pub groups: Vec<TabGroup>,
    #[serde(default)]
    pub containers: Vec<ContainerProfile>,
    #[serde(default)]
    pub privacy: PrivacyStatsSnapshot,
    #[serde(default)]
    pub agent: AgentStatusSnapshot,
    #[serde(default)]
    pub devtools_open: bool,
    #[serde(default)]
    pub devtools_info: Option<DevtoolsServerInfo>,
}

/// Tab, group, and container lifecycle command routed through `ShellBridge::manage_tab`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TabOp {
    List,
    Create {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        container_id: Option<ContainerId>,
        #[serde(default)]
        ephemeral: bool,
        #[serde(default)]
        background: bool,
        #[serde(default)]
        group_id: Option<TabGroupId>,
    },
    Close {
        tab_id: TabId,
    },
    Activate {
        tab_id: TabId,
    },
    SetPinned {
        tab_id: TabId,
        pinned: bool,
    },
    SetMuted {
        tab_id: TabId,
        muted: bool,
    },
    SetParked {
        tab_id: TabId,
        parked: bool,
    },
    CreateGroup {
        title: String,
        color: TabGroupColor,
        tab_ids: Vec<TabId>,
    },
    SetGroupCollapsed {
        group_id: TabGroupId,
        collapsed: bool,
    },
    AddToGroup {
        tab_id: TabId,
        group_id: TabGroupId,
    },
    RemoveFromGroup {
        tab_id: TabId,
    },
    CreateContainer {
        profile: ContainerProfile,
    },
    ListContainers,
    CloseEphemeralAgentTabs,
}

/// Privacy shield and container policy command routed through `ShellBridge::manage_privacy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivacyOp {
    GetStats,
    SetTier {
        tier: String,
    },
    SetWebColorScheme {
        policy: WebColorSchemePolicy,
    },
    ClearSiteData {
        #[serde(default)]
        tab_id: Option<TabId>,
        #[serde(default)]
        origin: Option<String>,
    },
    GetContainers,
    SetTabContainer {
        tab_id: TabId,
        container_id: ContainerId,
    },
}

/// Navigation command routed through `ShellBridge::navigate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NavOp {
    Go { url: String },
    Reload,
    Back,
    Forward,
    Stop,
}

/// Options controlling DOM + Accessibility snapshot capture via `ShellBridge::snapshot`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotOpts {
    #[serde(default = "default_true")]
    pub include_dom: bool,
    #[serde(default = "default_true")]
    pub include_ax: bool,
    #[serde(default)]
    pub diff_from_last: bool,
    #[serde(default)]
    pub prev_snapshot_id: Option<u64>,
    #[serde(default)]
    pub set_of_mark: bool,
}

impl Default for SnapshotOpts {
    fn default() -> Self {
        Self {
            include_dom: true,
            include_ax: true,
            diff_from_last: false,
            prev_snapshot_id: None,
            set_of_mark: false,
        }
    }
}

/// Action request dispatched through `ShellBridge::act`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActRequest {
    #[serde(default)]
    pub ref_id: Option<String>,
    #[serde(default)]
    pub frame_path: Vec<u32>,
    pub action: ElementAction,
    #[serde(default)]
    pub x: Option<f32>,
    #[serde(default)]
    pub y: Option<f32>,
}

/// Screenshot output returned by `ShellBridge::screenshot`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotOutput {
    pub png_base64: String,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub set_of_mark_labels: Vec<SetOfMarkLabel>,
    #[serde(default)]
    pub cpu_readback_count: u64,
}

/// Non-secret summary returned by `ShellBridge::trusted_credential_fill`.
///
/// Never contains raw passwords or TOTP codes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedFillSummary {
    pub filled: bool,
    pub origin: String,
    #[serde(default)]
    pub entry_label: Option<String>,
    #[serde(default)]
    pub username_masked: Option<String>,
    #[serde(default)]
    pub filled_password: bool,
    #[serde(default)]
    pub filled_totp: bool,
    #[serde(default)]
    pub error: Option<String>,
}
