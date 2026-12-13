//! Decoupled async bridge trait implemented by `browser-shell` (`GpuiShellBridge`)
//! so `agent-control` stays independent of GPUI types.

use anyhow::Result;
use async_trait::async_trait;
use browser_core::{
    ActRequest, AgentBannerState, BrowserStatusSnapshot, CookieRecord, DomAxSnapshot,
    ElementActionResult, NavOp, NavigationState, NetworkInterceptRule, PrivacyOp,
    ScreenshotOutput, SettledResult, SinkApprovalRequest, SinkDecision, SnapshotOpts,
    StorageSnapshot, TabId, TabOp, TrustedFillSummary, WaitSettledOptions,
};

/// Async host control interface implemented by `browser-shell` to execute
/// Instrumentation Bus, MCP, and WebDriver BiDi commands on the UI/engine threads.
#[async_trait]
pub trait ShellBridge: Send + Sync {
    async fn status(&self) -> Result<BrowserStatusSnapshot>;
    async fn manage_tab(&self, op: TabOp) -> Result<serde_json::Value>;
    async fn manage_privacy(&self, op: PrivacyOp) -> Result<serde_json::Value>;
    async fn navigate(&self, tab_id: TabId, op: NavOp) -> Result<NavigationState>;
    async fn snapshot(&self, tab_id: TabId, opts: SnapshotOpts) -> Result<DomAxSnapshot>;
    async fn act(&self, tab_id: TabId, req: ActRequest) -> Result<ElementActionResult>;
    async fn wait_settled(&self, tab_id: TabId, opts: WaitSettledOptions) -> Result<SettledResult>;
    async fn screenshot(&self, tab_id: TabId, set_of_mark: bool) -> Result<ScreenshotOutput>;
    async fn eval_js(&self, tab_id: TabId, script: String, await_promise: bool) -> Result<String>;
    async fn query_storage(&self, tab_id: TabId) -> Result<StorageSnapshot>;
    async fn set_cookie(&self, tab_id: TabId, url: String, cookie: CookieRecord) -> Result<()>;
    async fn delete_cookies(
        &self,
        tab_id: TabId,
        url: Option<String>,
        name: Option<String>,
    ) -> Result<()>;
    async fn set_network_intercepts(&self, rules: Vec<NetworkInterceptRule>) -> Result<()>;
    async fn trusted_credential_fill(
        &self,
        tab_id: TabId,
        entry_label: Option<String>,
    ) -> Result<TrustedFillSummary>;
    async fn request_sink_approval(&self, req: SinkApprovalRequest) -> Result<SinkDecision>;
    async fn update_agent_banner(&self, state: AgentBannerState) -> Result<()>;
}
