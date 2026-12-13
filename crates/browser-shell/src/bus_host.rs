//! `ShellBridge` GPUI host implementation (`GpuiShellBridge`) using a bounded command
//! channel + `WakeTx` + `oneshot` replies, plus `PendingShellRpcs` correlation helpers
//! for M5 `BrowserWindow` wiring.

use crate::engine_process::WakeTx;
use agent_control::ShellBridge;
use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use browser_core::{
    ActRequest, AgentBannerState, BrowserStatusSnapshot, ContainerId, CookieRecord, DomAxSnapshot,
    ElementActionResult, NavOp, NavigationState, NetworkInterceptRule, PrivacyOp,
    ScreenshotOutput, SetOfMarkLabel, SettledResult, SinkApprovalRequest, SinkDecision,
    SnapshotOpts, StorageSnapshot, TabId, TabOp, TrustedFillSummary, WaitSettledOptions,
};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Bounded capacity for pending `ShellBridge` commands queued for the GPUI main thread.
pub const SHELL_BRIDGE_QUEUE_CAPACITY: usize = 256;

/// Command envelope dispatched from `agent-control` (Tokio runtime) to GPUI's main thread.
#[derive(Debug)]
pub enum ShellCommandEnvelope {
    Status {
        reply: oneshot::Sender<Result<BrowserStatusSnapshot>>,
    },
    ManageTab {
        op: TabOp,
        reply: oneshot::Sender<Result<Value>>,
    },
    ManagePrivacy {
        op: PrivacyOp,
        reply: oneshot::Sender<Result<Value>>,
    },
    Navigate {
        tab_id: TabId,
        op: NavOp,
        reply: oneshot::Sender<Result<NavigationState>>,
    },
    Snapshot {
        tab_id: TabId,
        opts: SnapshotOpts,
        reply: oneshot::Sender<Result<DomAxSnapshot>>,
    },
    Act {
        tab_id: TabId,
        req: ActRequest,
        reply: oneshot::Sender<Result<ElementActionResult>>,
    },
    WaitSettled {
        tab_id: TabId,
        opts: WaitSettledOptions,
        reply: oneshot::Sender<Result<SettledResult>>,
    },
    Screenshot {
        tab_id: TabId,
        set_of_mark: bool,
        reply: oneshot::Sender<Result<ScreenshotOutput>>,
    },
    EvalJs {
        tab_id: TabId,
        script: String,
        await_promise: bool,
        reply: oneshot::Sender<Result<String>>,
    },
    QueryStorage {
        tab_id: TabId,
        reply: oneshot::Sender<Result<StorageSnapshot>>,
    },
    SetCookie {
        tab_id: TabId,
        url: String,
        cookie: CookieRecord,
        reply: oneshot::Sender<Result<()>>,
    },
    DeleteCookies {
        tab_id: TabId,
        url: Option<String>,
        name: Option<String>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetNetworkIntercepts {
        rules: Vec<NetworkInterceptRule>,
        reply: oneshot::Sender<Result<()>>,
    },
    TrustedCredentialFill {
        tab_id: TabId,
        entry_label: Option<String>,
        reply: oneshot::Sender<Result<TrustedFillSummary>>,
    },
    RequestSinkApproval {
        req: SinkApprovalRequest,
        reply: oneshot::Sender<Result<SinkDecision>>,
    },
    UpdateAgentBanner {
        state: AgentBannerState,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Decoupled `ShellBridge` implementation forwarding commands to GPUI via a bounded `mpsc`
/// channel and waking the GPUI loop immediately via [`WakeTx`].
#[derive(Clone, Debug)]
pub struct GpuiShellBridge {
    tx: mpsc::Sender<ShellCommandEnvelope>,
    wake_tx: Option<WakeTx>,
}

impl GpuiShellBridge {
    /// Creates a new [`GpuiShellBridge`] paired with a bounded receiver drained by `BrowserWindow`.
    #[must_use]
    pub fn channel(wake_tx: Option<WakeTx>) -> (Self, mpsc::Receiver<ShellCommandEnvelope>) {
        let (tx, rx) = mpsc::channel(SHELL_BRIDGE_QUEUE_CAPACITY);
        (Self { tx, wake_tx }, rx)
    }

    async fn send_and_wake<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T>>) -> ShellCommandEnvelope,
    ) -> Result<T> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(build(reply_tx))
            .await
            .map_err(|_| anyhow!("GPUI shell bridge channel closed"))?;
        if let Some(wake) = &self.wake_tx {
            wake.notify();
        }
        reply_rx
            .await
            .context("GPUI shell dropped reply before completing command")?
    }
}

#[async_trait]
impl ShellBridge for GpuiShellBridge {
    async fn status(&self) -> Result<BrowserStatusSnapshot> {
        self.send_and_wake(|reply| ShellCommandEnvelope::Status { reply })
            .await
    }

    async fn manage_tab(&self, op: TabOp) -> Result<Value> {
        self.send_and_wake(|reply| ShellCommandEnvelope::ManageTab { op, reply })
            .await
    }

    async fn manage_privacy(&self, op: PrivacyOp) -> Result<Value> {
        self.send_and_wake(|reply| ShellCommandEnvelope::ManagePrivacy { op, reply })
            .await
    }

    async fn navigate(&self, tab_id: TabId, op: NavOp) -> Result<NavigationState> {
        self.send_and_wake(|reply| ShellCommandEnvelope::Navigate { tab_id, op, reply })
            .await
    }

    async fn snapshot(&self, tab_id: TabId, opts: SnapshotOpts) -> Result<DomAxSnapshot> {
        self.send_and_wake(|reply| ShellCommandEnvelope::Snapshot {
            tab_id,
            opts,
            reply,
        })
        .await
    }

    async fn act(&self, tab_id: TabId, req: ActRequest) -> Result<ElementActionResult> {
        self.send_and_wake(|reply| ShellCommandEnvelope::Act { tab_id, req, reply })
            .await
    }

    async fn wait_settled(
        &self,
        tab_id: TabId,
        opts: WaitSettledOptions,
    ) -> Result<SettledResult> {
        self.send_and_wake(|reply| ShellCommandEnvelope::WaitSettled {
            tab_id,
            opts,
            reply,
        })
        .await
    }

    async fn screenshot(&self, tab_id: TabId, set_of_mark: bool) -> Result<ScreenshotOutput> {
        self.send_and_wake(|reply| ShellCommandEnvelope::Screenshot {
            tab_id,
            set_of_mark,
            reply,
        })
        .await
    }

    async fn eval_js(&self, tab_id: TabId, script: String, await_promise: bool) -> Result<String> {
        self.send_and_wake(|reply| ShellCommandEnvelope::EvalJs {
            tab_id,
            script,
            await_promise,
            reply,
        })
        .await
    }

    async fn query_storage(&self, tab_id: TabId) -> Result<StorageSnapshot> {
        self.send_and_wake(|reply| ShellCommandEnvelope::QueryStorage { tab_id, reply })
            .await
    }

    async fn set_cookie(&self, tab_id: TabId, url: String, cookie: CookieRecord) -> Result<()> {
        self.send_and_wake(|reply| ShellCommandEnvelope::SetCookie {
            tab_id,
            url,
            cookie,
            reply,
        })
        .await
    }

    async fn delete_cookies(
        &self,
        tab_id: TabId,
        url: Option<String>,
        name: Option<String>,
    ) -> Result<()> {
        self.send_and_wake(|reply| ShellCommandEnvelope::DeleteCookies {
            tab_id,
            url,
            name,
            reply,
        })
        .await
    }

    async fn set_network_intercepts(&self, rules: Vec<NetworkInterceptRule>) -> Result<()> {
        self.send_and_wake(|reply| ShellCommandEnvelope::SetNetworkIntercepts { rules, reply })
            .await
    }

    async fn trusted_credential_fill(
        &self,
        tab_id: TabId,
        entry_label: Option<String>,
    ) -> Result<TrustedFillSummary> {
        self.send_and_wake(|reply| ShellCommandEnvelope::TrustedCredentialFill {
            tab_id,
            entry_label,
            reply,
        })
        .await
    }

    async fn request_sink_approval(&self, req: SinkApprovalRequest) -> Result<SinkDecision> {
        self.send_and_wake(|reply| ShellCommandEnvelope::RequestSinkApproval { req, reply })
            .await
    }

    async fn update_agent_banner(&self, state: AgentBannerState) -> Result<()> {
        self.send_and_wake(|reply| ShellCommandEnvelope::UpdateAgentBanner { state, reply })
            .await
    }
}

/// Tracks correlated `request_id`s for async `ShellToEngine` -> `EngineToShell` RPCs inside
/// `BrowserWindow`.
#[derive(Debug, Default)]
pub struct PendingShellRpcs {
    next_id: AtomicU64,
    pub eval_js: HashMap<u64, oneshot::Sender<Result<String>>>,
    pub snapshots: HashMap<u64, oneshot::Sender<Result<DomAxSnapshot>>>,
    pub actions: HashMap<u64, oneshot::Sender<Result<ElementActionResult>>>,
    pub settled: HashMap<u64, oneshot::Sender<Result<SettledResult>>>,
    pub storage: HashMap<u64, oneshot::Sender<Result<StorageSnapshot>>>,
    pub cookies: HashMap<u64, oneshot::Sender<Result<()>>>,
}

impl PendingShellRpcs {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            ..Default::default()
        }
    }

    /// Allocates a monotonically increasing `request_id`.
    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Prunes any pending RPC entries whose receiver has been dropped/cancelled (called on tab
    /// close and periodically from shell dispatch).
    pub fn prune_stale_or_tab(&mut self, _closed_tab: Option<TabId>) {
        self.eval_js.retain(|_, tx| !tx.is_closed());
        self.snapshots.retain(|_, tx| !tx.is_closed());
        self.actions.retain(|_, tx| !tx.is_closed());
        self.settled.retain(|_, tx| !tx.is_closed());
        self.storage.retain(|_, tx| !tx.is_closed());
        self.cookies.retain(|_, tx| !tx.is_closed());
    }

    pub fn resolve_eval_js(&mut self, request_id: u64, value_json: Result<String, String>) {
        if let Some(tx) = self.eval_js.remove(&request_id) {
            let _ = tx.send(value_json.map_err(|e| anyhow!(e)));
        }
    }

    pub fn resolve_snapshot(&mut self, request_id: u64, snapshot: DomAxSnapshot) {
        if let Some(tx) = self.snapshots.remove(&request_id) {
            let _ = tx.send(Ok(snapshot));
        }
    }

    pub fn resolve_action(&mut self, request_id: u64, ok: bool, error: Option<String>) {
        if let Some(tx) = self.actions.remove(&request_id) {
            let _ = tx.send(Ok(ElementActionResult { ok, error }));
        }
    }

    pub fn resolve_settled(&mut self, request_id: u64, result: SettledResult) {
        if let Some(tx) = self.settled.remove(&request_id) {
            let _ = tx.send(Ok(result));
        }
    }

    pub fn resolve_storage(&mut self, request_id: u64, storage: StorageSnapshot) {
        if let Some(tx) = self.storage.remove(&request_id) {
            let _ = tx.send(Ok(storage));
        }
    }

    pub fn resolve_cookie_op(&mut self, request_id: u64, ok: bool, error: Option<String>) {
        if let Some(tx) = self.cookies.remove(&request_id) {
            if ok {
                let _ = tx.send(Ok(()));
            } else {
                let _ = tx.send(Err(anyhow!(
                    error.unwrap_or_else(|| "cookie operation failed".to_owned())
                )));
            }
        }
    }
}

/// Shell-side agent UI state rendered by `agent_ui.rs`.
#[derive(Default)]
pub struct AgentShellUiState {
    pub banner: AgentBannerState,
    pub set_of_mark_labels: Vec<SetOfMarkLabel>,
    pub set_of_mark_visible: bool,
    pub pending_sink_prompt: Option<(SinkApprovalRequest, oneshot::Sender<Result<SinkDecision>>)>,
}

impl AgentShellUiState {
    /// Generates an isolated ephemeral container ID (`ephemeral-agent-<uuid>`) excluded from
    /// disk history and session persistence.
    #[must_use]
    pub fn next_ephemeral_agent_container_id() -> ContainerId {
        ContainerId::new(format!("ephemeral-agent-{}", Uuid::new_v4().simple()))
    }

    /// Sets the active HITL sink approval prompt; if one is already pending, fails closed on the
    /// previous one so no request hangs silently.
    pub fn present_sink_prompt(
        &mut self,
        req: SinkApprovalRequest,
        reply: oneshot::Sender<Result<SinkDecision>>,
    ) {
        if let Some((_, prev_reply)) = self.pending_sink_prompt.take() {
            let _ = prev_reply.send(Ok(SinkDecision::Deny));
        }
        self.pending_sink_prompt = Some((req, reply));
    }

    /// Completes the active HITL sink approval prompt with `decision`.
    pub fn resolve_sink_prompt(&mut self, decision: SinkDecision) {
        if let Some((_, reply)) = self.pending_sink_prompt.take() {
            let _ = reply.send(Ok(decision));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_process::wake_channel;

    #[tokio::test]
    async fn gpui_shell_bridge_signals_wake_and_resolves_oneshot() {
        let (wake_tx, mut wake_rx) = wake_channel();
        let (bridge, mut rx) = GpuiShellBridge::channel(Some(wake_tx));

        let task = tokio::spawn(async move { bridge.status().await });
        let env = rx.recv().await.expect("receive envelope");
        assert!(wake_rx.try_recv().is_ok());
        match env {
            ShellCommandEnvelope::Status { reply } => {
                let _ = reply.send(Ok(BrowserStatusSnapshot::default()));
            }
            other => panic!("unexpected envelope: {other:?}"),
        }
        let status = task.await.unwrap().unwrap();
        assert!(status.tabs.is_empty());
    }
}
