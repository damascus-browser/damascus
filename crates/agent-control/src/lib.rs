//! Agent instrumentation plane (`0600` Instrumentation Bus, capability-scoped
//! bearer auth, Standard & Compact MCP servers, WebDriver BiDi WebSocket server,
//! bounded ring buffers, taint tracking, and fail-closed HITL sink gating).

pub mod auth;
pub mod bidi;
pub mod bridge;
pub mod bus;
pub mod mcp;
pub mod ring_buffers;
pub mod safety;

pub use auth::{
    AuthError, BOOTSTRAP_TOKEN_FILENAME, BearerToken, DEFAULT_TOKEN_TTL_SECS, IssuedToken,
    TokenIssuer, all_scopes, default_agent_scopes, read_token_file, scope_for_method,
};
pub use bidi::{BiDiServerConfig, BiDiServerHandle, start_bidi_server};
pub use bridge::ShellBridge;
pub use bus::{
    BUS_SOCKET_FILENAME, BusClient, BusError, BusEvent, BusRequest, BusResponse, BusServerHandle,
    process_bus_request, resolve_bus_socket_path,
};
#[cfg(unix)]
pub use bus::start_bus_server;
pub use mcp::{
    InProcessMcpDispatcher, McpDispatcher, McpMode, McpToolSpec, handle_mcp_line,
    init_stdio_tracing, serve_mcp_streams, tools_for_mode,
};
pub use ring_buffers::{MAX_RING_ENTRIES, RingBuffers};
pub use safety::{
    DEFAULT_HITL_TIMEOUT_MS, SafetyController, SafetyError, SafetyPolicy, SinkTestAutoPolicy,
    TabTaintState, TargetNetworkClass, classify_host, classify_target_url,
    is_forbidden_forge_method, is_prompt_injection_alert,
};

use auth::{enforce_claims, scope_for_method as method_scope};
use browser_core::{
    ActRequest, AgentBannerState, AxNodeSnapshot, CapabilitySinkKind, CapabilityTokenClaims,
    ConsoleEntry, CookieRecord, DomAxSnapshot, NavOp, NetworkEntry, NetworkInterceptRule,
    PrivacyFilterEvent, PrivacyOp, SnapshotOpts, TabId, TabOp, WaitSettledOptions,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::broadcast;
use url::Url;

const EVENT_BROADCAST_CAPACITY: usize = 512;

/// Errors returned while dispatching an Instrumentation Bus, MCP, or BiDi command.
#[derive(Debug, Error)]
pub enum DispatchError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Safety(#[from] SafetyError),
    #[error("agent session is paused by user")]
    Paused,
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("unknown method '{0}'")]
    UnknownMethod(String),
    #[error("bridge error: {0}")]
    Bridge(#[from] anyhow::Error),
}

/// Central coordinator for Instrumentation Bus, MCP, WebDriver BiDi, ring buffers,
/// capability auth, and taint/HITL safety enforcement.
pub struct AgentControlService {
    bridge: Arc<dyn ShellBridge>,
    auth: Arc<TokenIssuer>,
    ring_buffers: Arc<RingBuffers>,
    safety: Arc<SafetyController>,
    event_tx: broadcast::Sender<BusEvent>,
    banner: Mutex<AgentBannerState>,
}

impl std::fmt::Debug for AgentControlService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentControlService")
            .field("auth", &self.auth)
            .field("ring_buffers", &self.ring_buffers)
            .field("safety", &self.safety)
            .finish()
    }
}

impl AgentControlService {
    /// Creates a new [`AgentControlService`] wired to `bridge` and `safety_policy`.
    #[must_use]
    pub fn new(bridge: Arc<dyn ShellBridge>, safety_policy: SafetyPolicy) -> Self {
        let auth = Arc::new(TokenIssuer::default());
        let ring_buffers = Arc::new(RingBuffers::new());
        let safety = Arc::new(SafetyController::new(safety_policy));
        let (event_tx, _) = broadcast::channel(EVENT_BROADCAST_CAPACITY);

        let tx_for_privacy = event_tx.clone();
        ring_buffers.set_privacy_observer(Arc::new(move |ev: &PrivacyFilterEvent| {
            let _ = tx_for_privacy.send(BusEvent {
                event: "privacy.filtered".to_owned(),
                tab_id: None,
                timestamp_ms: ev.timestamp_ms,
                data: serde_json::to_value(ev).unwrap_or(Value::Null),
            });
        }));

        Self {
            bridge,
            auth,
            ring_buffers,
            safety,
            event_tx,
            banner: Mutex::new(AgentBannerState::default()),
        }
    }

    #[must_use]
    pub fn auth(&self) -> &Arc<TokenIssuer> {
        &self.auth
    }

    #[must_use]
    pub fn ring_buffers(&self) -> &Arc<RingBuffers> {
        &self.ring_buffers
    }

    #[must_use]
    pub fn safety(&self) -> &Arc<SafetyController> {
        &self.safety
    }

    #[must_use]
    pub fn bridge(&self) -> &Arc<dyn ShellBridge> {
        &self.bridge
    }

    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<BusEvent> {
        self.event_tx.subscribe()
    }

    /// Records a console/exception entry into the bounded ring buffer and broadcasts a live event.
    pub fn push_console_entry(&self, entry: ConsoleEntry) {
        let tab_id = entry.tab_id;
        let ts = entry.timestamp_ms;
        let data = serde_json::to_value(&entry).unwrap_or(Value::Null);
        self.ring_buffers.push_console(entry);
        let _ = self.event_tx.send(BusEvent {
            event: "console.logged".to_owned(),
            tab_id: Some(tab_id),
            timestamp_ms: ts,
            data,
        });
    }

    /// Records a network observation into the bounded ring buffer and broadcasts a live event.
    pub fn push_network_entry(&self, entry: NetworkEntry) {
        let tab_id = entry.tab_id;
        let ts = entry.timestamp_ms;
        let event_name = if entry.status.is_some() {
            "network.responseCompleted"
        } else {
            "network.beforeRequestSent"
        };
        let data = serde_json::to_value(&entry).unwrap_or(Value::Null);
        self.ring_buffers.push_network(entry);
        let _ = self.event_tx.send(BusEvent {
            event: event_name.to_owned(),
            tab_id: Some(tab_id),
            timestamp_ms: ts,
            data,
        });
    }

    /// Returns the current [`AgentBannerState`] rendered in `browser-shell`'s "Agent Active" bar.
    #[must_use]
    pub fn banner_state(&self) -> AgentBannerState {
        self.banner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Toggles pause state from the shell UI `[Pause / Resume]` button.
    pub async fn set_paused(&self, paused: bool) -> anyhow::Result<AgentBannerState> {
        let updated = {
            let mut b = self
                .banner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.paused = paused;
            b.last_action = if paused {
                "Paused by user".to_owned()
            } else {
                "Resumed by user".to_owned()
            };
            b.clone()
        };
        self.bridge.update_agent_banner(updated.clone()).await?;
        Ok(updated)
    }

    /// Executes user `[Take Over]` from the shell UI, pausing agent execution immediately.
    pub async fn take_over(&self) -> anyhow::Result<AgentBannerState> {
        let updated = {
            let mut b = self
                .banner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.paused = true;
            b.last_action = "User took over control".to_owned();
            b.clone()
        };
        self.bridge.update_agent_banner(updated.clone()).await?;
        Ok(updated)
    }

    /// Executes `[Stop & Close Agent Tabs]` from the shell UI or `agent_session` command.
    pub async fn stop_and_close_agent_tabs(&self) -> anyhow::Result<AgentBannerState> {
        let _ = self
            .bridge
            .manage_tab(TabOp::CloseEphemeralAgentTabs)
            .await?;
        self.safety.clear_session_approvals();
        let updated = {
            let mut b = self
                .banner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.active = false;
            b.paused = false;
            b.active_tab_id = None;
            b.tainted = false;
            b.last_action = "Stopped and closed ephemeral agent tabs".to_owned();
            b.clone()
        };
        self.bridge.update_agent_banner(updated.clone()).await?;
        Ok(updated)
    }

    /// Central authenticated & safety-checked command dispatcher shared by Bus, MCP, and BiDi.
    pub async fn dispatch(
        &self,
        claims: &CapabilityTokenClaims,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, DispatchError> {
        // Hard isolation invariant: `plugin-forge` is strictly unreachable from external
        // MCP, Instrumentation Bus, or WebDriver BiDi sessions regardless of token scopes.
        if is_forbidden_forge_method(method) {
            return Err(DispatchError::Safety(
                SafetyError::PluginForgeIsolationViolation {
                    method: method.to_owned(),
                },
            ));
        }

        let required = method_scope(method);
        let explicit_tab = parse_optional_tab_id(&params)?;
        enforce_claims(claims, required, explicit_tab)?;

        if self.is_paused() && is_mutating_when_paused(method) {
            return Err(DispatchError::Paused);
        }

        match method {
            "browser_status" | "status" => {
                let mut status = self.bridge.status().await?;
                status.agent.tainted_tabs = self.safety.tainted_tabs();
                let banner = self.banner_state();
                if banner.active {
                    status.agent.connected = true;
                    status.agent.paused = banner.paused;
                    status.agent.agent_name = Some(banner.agent_name);
                    status.agent.active_tab_id = banner.active_tab_id.or(status.active_tab_id);
                    status.agent.last_action = Some(banner.last_action);
                }
                Ok(serde_json::to_value(status).unwrap_or(Value::Null))
            }
            "tab_manage" | "manage_tab" => {
                let op: TabOp = serde_json::from_value(params)
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                let session_tainted = !self.safety.tainted_tabs().is_empty();
                if let TabOp::Create {
                    url: Some(ref u), ..
                } = op
                {
                    let check_tab = explicit_tab.unwrap_or_default();
                    self.safety
                        .check_target_url_with_taint(
                            self.bridge.as_ref(),
                            check_tab,
                            claims,
                            u,
                            session_tainted,
                        )
                        .await?;
                }
                if let TabOp::Close { tab_id } = op {
                    self.safety.clear_tab(tab_id);
                }
                let result = self.bridge.manage_tab(op.clone()).await?;
                if let TabOp::Create { url, .. } = op
                    && let Some(new_tab) = result
                        .get("tab_id")
                        .or_else(|| result.get("id"))
                        .and_then(|v| serde_json::from_value::<TabId>(v.clone()).ok())
                {
                    if let Some(u) = url {
                        self.safety.record_navigation(new_tab, &u);
                    }
                    if session_tainted {
                        self.safety.propagate_session_taint(new_tab);
                    }
                }
                self.touch_banner(&claims.agent_name, explicit_tab, "tab_manage")
                    .await;
                Ok(result)
            }
            "container_privacy" | "manage_privacy" => {
                let op: PrivacyOp = serde_json::from_value(params)
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                let res = self.bridge.manage_privacy(op).await?;
                self.touch_banner(&claims.agent_name, explicit_tab, "container_privacy")
                    .await;
                Ok(res)
            }
            "navigate" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let nav_op: NavOp = serde_json::from_value(params.clone())
                    .or_else(|_| {
                        params
                            .get("nav")
                            .cloned()
                            .ok_or_else(|| serde_json::Error::io(std::io::Error::other("missing nav")))
                            .and_then(serde_json::from_value)
                    })
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                if let NavOp::Go { ref url } = nav_op {
                    self.safety
                        .check_target_url(self.bridge.as_ref(), tab_id, claims, url)
                        .await?;
                }
                self.safety
                    .audit_tool_call(self.bridge.as_ref(), tab_id, claims, "navigate", &params)
                    .await?;
                let nav_state = self.bridge.navigate(tab_id, nav_op).await?;
                self.safety.record_navigation(tab_id, &nav_state.url);
                self.touch_banner(&claims.agent_name, Some(tab_id), format!("navigate: {}", nav_state.url))
                    .await;
                Ok(serde_json::to_value(nav_state).unwrap_or(Value::Null))
            }
            "snapshot" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let opts: SnapshotOpts = serde_json::from_value(params).unwrap_or_default();
                let snap = self.bridge.snapshot(tab_id, opts).await?;
                self.safety.mark_content_read(tab_id, Some(&snap.url));
                let digest = extract_snapshot_digest(&snap);
                let injection_alert = self
                    .safety
                    .screen_untrusted_content(tab_id, &snap.url, &digest)
                    .filter(is_prompt_injection_alert);
                if let Some(ref decision) = injection_alert {
                    self.emit_prompt_injection_event(tab_id, &snap.url, "snapshot", decision);
                }
                let action_label = if injection_alert.is_some() {
                    "snapshot (Laya prompt-injection alert)"
                } else {
                    "snapshot"
                };
                self.touch_banner(&claims.agent_name, Some(tab_id), action_label)
                    .await;
                Ok(serde_json::to_value(snap).unwrap_or(Value::Null))
            }
            "act" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                if let Some(post_url) = params
                    .get("cross_origin_post_url")
                    .or_else(|| params.get("target_url"))
                    .and_then(Value::as_str)
                {
                    self.safety
                        .gate_cross_origin_post(self.bridge.as_ref(), tab_id, claims, post_url)
                        .await?;
                }
                if let Some(dl_url) = params.get("download_url").and_then(Value::as_str) {
                    let filename = params
                        .get("filename")
                        .and_then(Value::as_str)
                        .unwrap_or("download")
                        .to_owned();
                    self.safety
                        .gate_sink(
                            self.bridge.as_ref(),
                            tab_id,
                            claims,
                            CapabilitySinkKind::Download {
                                url: dl_url.to_owned(),
                                filename,
                            },
                            "Agent-initiated download requires HITL confirmation",
                        )
                        .await?;
                }
                let req: ActRequest = serde_json::from_value(params.clone())
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                self.safety
                    .audit_tool_call(self.bridge.as_ref(), tab_id, claims, "act", &params)
                    .await?;
                let res = self.bridge.act(tab_id, req).await?;
                self.touch_banner(&claims.agent_name, Some(tab_id), "act")
                    .await;
                Ok(serde_json::to_value(res).unwrap_or(Value::Null))
            }
            "wait_settled" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let opts = parse_wait_settled_options(params);
                let res = self.bridge.wait_settled(tab_id, opts).await?;
                Ok(serde_json::to_value(res).unwrap_or(Value::Null))
            }
            "screenshot" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let set_of_mark = params
                    .get("set_of_mark")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let out = self.bridge.screenshot(tab_id, set_of_mark).await?;
                self.safety.mark_content_read(tab_id, None);
                self.touch_banner(&claims.agent_name, Some(tab_id), "screenshot")
                    .await;
                Ok(serde_json::to_value(out).unwrap_or(Value::Null))
            }
            // `eval_js` (and WebDriver BiDi `script.evaluate` / `script.callFunction`, which route
            // through here) requires `CapabilityScope::EvalJs` (distinct from `ReadInspect`),
            // ALWAYS executes strictly in `EvalWorld::Main`, and rejects legacy userscript
            // comment sentinels at the `agent-control` boundary (ADR-0008 v2 P1-4).
            "eval_js" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let script = params
                    .get("script")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'script'".to_owned()))?
                    .to_owned();
                if contains_legacy_userscript_sentinel(&script) {
                    return Err(DispatchError::InvalidParams(
                        "legacy userscript comment sentinels are forbidden in eval_js (EvalWorld::Main only)"
                            .to_owned(),
                    ));
                }
                let await_promise = params
                    .get("await_promise")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                self.enforce_js_sink_safety(tab_id, claims, &script).await?;
                self.safety
                    .audit_tool_call(self.bridge.as_ref(), tab_id, claims, "eval_js", &params)
                    .await?;
                let result_json = self.bridge.eval_js(tab_id, script, await_promise).await?;
                self.safety.mark_content_read(tab_id, None);
                let origin = self
                    .safety
                    .tab_state(tab_id)
                    .current_origin
                    .unwrap_or_else(|| "unknown".to_owned());
                let injection_alert = self
                    .safety
                    .screen_untrusted_content(tab_id, &origin, &result_json)
                    .filter(is_prompt_injection_alert);
                if let Some(ref decision) = injection_alert {
                    self.emit_prompt_injection_event(tab_id, &origin, "eval_js", decision);
                }
                let action_label = if injection_alert.is_some() {
                    "eval_js (Laya prompt-injection alert)"
                } else {
                    "eval_js"
                };
                self.touch_banner(&claims.agent_name, Some(tab_id), action_label)
                    .await;
                Ok(Value::String(result_json))
            }
            "inspect_console" => {
                let since_ms = params.get("since_ms").and_then(Value::as_u64);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200) as usize;
                let exceptions_only = params
                    .get("exceptions_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let query_tab = explicit_tab.or(claims.tab_scope);
                if let Some(tid) = query_tab {
                    self.safety.mark_content_read(tid, None);
                }
                let entries =
                    self.ring_buffers
                        .query_console(query_tab, since_ms, limit, exceptions_only);
                if query_tab.is_none() {
                    for entry in &entries {
                        self.safety.mark_content_read(entry.tab_id, None);
                    }
                }
                Ok(serde_json::to_value(entries).unwrap_or(Value::Null))
            }
            "inspect_network" => {
                let since_ms = params.get("since_ms").and_then(Value::as_u64);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200) as usize;
                let query_tab = explicit_tab.or(claims.tab_scope);
                if let Some(tid) = query_tab {
                    self.safety.mark_content_read(tid, None);
                }
                let entries = self.ring_buffers.query_network(query_tab, since_ms, limit);
                if query_tab.is_none() {
                    for entry in &entries {
                        self.safety
                            .mark_content_read(entry.tab_id, Some(&entry.url));
                    }
                }
                Ok(serde_json::to_value(entries).unwrap_or(Value::Null))
            }
            "inspect_storage" | "query_storage" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let storage = self.bridge.query_storage(tab_id).await?;
                self.safety.mark_content_read(tab_id, Some(&storage.origin));
                Ok(serde_json::to_value(storage).unwrap_or(Value::Null))
            }
            "inspect_privacy" => {
                let since_ms = params.get("since_ms").and_then(Value::as_u64);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200) as usize;
                let events = self.ring_buffers.query_privacy(since_ms, limit);
                let stats = self
                    .bridge
                    .manage_privacy(PrivacyOp::GetStats)
                    .await
                    .unwrap_or(Value::Null);
                Ok(json!({
                    "stats": stats,
                    "events": events,
                }))
            }
            "set_cookie" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let url = params
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'url'".to_owned()))?
                    .to_owned();
                let cookie_val = params
                    .get("cookie")
                    .cloned()
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'cookie'".to_owned()))?;
                let cookie: CookieRecord = serde_json::from_value(cookie_val)
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                self.safety
                    .audit_tool_call(self.bridge.as_ref(), tab_id, claims, "set_cookie", &params)
                    .await?;
                self.bridge.set_cookie(tab_id, url, cookie).await?;
                Ok(json!({ "ok": true }))
            }
            "delete_cookies" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let url = params
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.safety
                    .audit_tool_call(
                        self.bridge.as_ref(),
                        tab_id,
                        claims,
                        "delete_cookies",
                        &params,
                    )
                    .await?;
                self.bridge.delete_cookies(tab_id, url, name).await?;
                Ok(json!({ "ok": true }))
            }
            "set_network_intercepts" => {
                let rules_val = params
                    .get("rules")
                    .cloned()
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'rules'".to_owned()))?;
                let rules: Vec<NetworkInterceptRule> = serde_json::from_value(rules_val)
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                let audit_tab = explicit_tab.or(claims.tab_scope).unwrap_or_default();
                self.safety
                    .audit_tool_call(
                        self.bridge.as_ref(),
                        audit_tab,
                        claims,
                        "set_network_intercepts",
                        &params,
                    )
                    .await?;
                self.bridge.set_network_intercepts(rules).await?;
                Ok(json!({ "ok": true }))
            }
            "trusted_credential_fill" => {
                let tab_id = self.resolve_tab_id(explicit_tab, claims).await?;
                let entry_label = params
                    .get("entry_label")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let origin = self
                    .safety
                    .tab_state(tab_id)
                    .current_origin
                    .unwrap_or_else(|| "unknown".to_owned());
                self.safety
                    .gate_sink(
                        self.bridge.as_ref(),
                        tab_id,
                        claims,
                        CapabilitySinkKind::TrustedCredentialFill {
                            origin,
                            entry_label: entry_label.clone().unwrap_or_else(|| "<default>".to_owned()),
                        },
                        "Trusted KeePassXC credential fill requires HITL confirmation",
                    )
                    .await?;
                let summary = self
                    .bridge
                    .trusted_credential_fill(tab_id, entry_label)
                    .await?;
                self.touch_banner(&claims.agent_name, Some(tab_id), "trusted_credential_fill")
                    .await;
                Ok(serde_json::to_value(summary).unwrap_or(Value::Null))
            }
            "agent_session" => self.handle_agent_session(claims, &params).await,
            "sink_policy" => self.handle_sink_policy(claims, &params).await,
            other => Err(DispatchError::UnknownMethod(other.to_owned())),
        }
    }

    async fn handle_agent_session(
        &self,
        claims: &CapabilityTokenClaims,
        params: &Value,
    ) -> std::result::Result<Value, DispatchError> {
        let op = params
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| DispatchError::InvalidParams("missing 'op'".to_owned()))?;
        match op {
            "status" => Ok(json!({
                "banner": self.banner_state(),
                "tainted_tabs": self.safety.tainted_tabs(),
            })),
            "pause" => {
                let st = self.set_paused(true).await?;
                Ok(serde_json::to_value(st).unwrap_or(Value::Null))
            }
            "resume" => {
                let st = self.set_paused(false).await?;
                Ok(serde_json::to_value(st).unwrap_or(Value::Null))
            }
            "take_over" => {
                let st = self.take_over().await?;
                Ok(serde_json::to_value(st).unwrap_or(Value::Null))
            }
            "stop_and_close_tabs" => {
                let st = self.stop_and_close_agent_tabs().await?;
                Ok(serde_json::to_value(st).unwrap_or(Value::Null))
            }
            "start" => {
                let agent_name = params
                    .get("agent_name")
                    .and_then(Value::as_str)
                    .unwrap_or(&claims.agent_name);
                self.touch_banner(agent_name, None, "session started").await;
                Ok(serde_json::to_value(self.banner_state()).unwrap_or(Value::Null))
            }
            other => Err(DispatchError::InvalidParams(format!(
                "unknown agent_session op '{other}'"
            ))),
        }
    }

    async fn handle_sink_policy(
        &self,
        claims: &CapabilityTokenClaims,
        params: &Value,
    ) -> std::result::Result<Value, DispatchError> {
        let op = params
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| DispatchError::InvalidParams("missing 'op'".to_owned()))?;
        match op {
            "get" => Ok(serde_json::to_value(self.safety.policy()).unwrap_or(Value::Null)),
            "set" => {
                let policy_val = params
                    .get("policy")
                    .cloned()
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'policy'".to_owned()))?;
                let policy: SafetyPolicy = serde_json::from_value(policy_val)
                    .map_err(|e| DispatchError::InvalidParams(e.to_string()))?;
                self.safety.set_policy(policy.clone());
                Ok(serde_json::to_value(policy).unwrap_or(Value::Null))
            }
            "taint_status" => {
                let tab_id = parse_optional_tab_id(params)?;
                match tab_id {
                    Some(tid) => Ok(serde_json::to_value(self.safety.tab_state(tid)).unwrap_or(Value::Null)),
                    None => Ok(json!({ "tainted_tabs": self.safety.tainted_tabs() })),
                }
            }
            "check_url" => {
                let url = params
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DispatchError::InvalidParams("missing 'url'".to_owned()))?;
                let tab_id = parse_optional_tab_id(params)?.unwrap_or_default();
                self.safety
                    .check_target_url(self.bridge.as_ref(), tab_id, claims, url)
                    .await?;
                Ok(json!({ "allowed": true, "url": url }))
            }
            other => Err(DispatchError::InvalidParams(format!(
                "unknown sink_policy op '{other}'"
            ))),
        }
    }

    async fn enforce_js_sink_safety(
        &self,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        script: &str,
    ) -> std::result::Result<(), DispatchError> {
        let lower = script.to_ascii_lowercase();
        let compact = deobfuscate_js_literals(&lower);
        let compact_idents = compact.replace(['[', ']'], "");
        let tainted = self.safety.is_tainted(tab_id);

        let is_clipboard_write = lower.contains("clipboard.write")
            || lower.contains("clipboard.writetext")
            || lower.contains("execcommand('copy')")
            || lower.contains("execcommand(\"copy\")")
            || compact_idents.contains("clipboardwrite")
            || compact_idents.contains("execcommand(copy)");

        let is_clipboard_read = lower.contains("clipboard.read")
            || lower.contains("clipboard.readtext")
            || lower.contains("execcommand('paste')")
            || lower.contains("execcommand(\"paste\")")
            || compact_idents.contains("clipboardread")
            || compact_idents.contains("execcommand(paste)")
            || (tainted
                && (lower.contains("clipboard") || compact_idents.contains("clipboard"))
                && !is_clipboard_write);

        if is_clipboard_read {
            self.safety
                .gate_sink(
                    self.bridge.as_ref(),
                    tab_id,
                    claims,
                    CapabilitySinkKind::ClipboardRead,
                    "Clipboard read via eval_js requires HITL confirmation",
                )
                .await?;
        }

        if is_clipboard_write {
            self.safety
                .gate_sink(
                    self.bridge.as_ref(),
                    tab_id,
                    claims,
                    CapabilitySinkKind::ClipboardWrite {
                        byte_len: script.len(),
                    },
                    "Clipboard write via eval_js requires HITL confirmation",
                )
                .await?;
        }

        // Inspect embedded URL literals (including de-concatenated string literals) for
        // cloud-metadata / tainted LAN SSRF or tainted cross-origin POST.
        let is_post = (lower.contains("method")
            && (lower.contains("'post'") || lower.contains("\"post\"")))
            || compact_idents.contains("method:post")
            || compact_idents.contains("method=post")
            || compact_idents.contains("open(post,")
            || lower.contains("sendbeacon")
            || compact_idents.contains("sendbeacon")
            || lower.contains(".submit(");

        let mut extracted_urls = extract_urls_from_script(script);
        for url_from_compact in extract_urls_from_script(&compact) {
            if !extracted_urls.contains(&url_from_compact) {
                extracted_urls.push(url_from_compact);
            }
        }

        // Catch raw cloud metadata IP/hostname/prefix references first (even without URL
        // scheme or when split across string concatenation / template literals).
        for (marker, synthetic) in [
            ("169.254.169.254", "http://169.254.169.254/"),
            ("169.254.170.2", "http://169.254.170.2/"),
            ("169.254.", "http://169.254.169.254/"),
            ("metadata.google.internal", "http://metadata.google.internal/"),
            ("fd00:ec2::254", "http://[fd00:ec2::254]/"),
            ("100.100.100.200", "http://100.100.100.200/"),
        ] {
            if lower.contains(marker) || compact.contains(marker) || compact_idents.contains(marker) {
                self.safety
                    .check_target_url(self.bridge.as_ref(), tab_id, claims, synthetic)
                    .await?;
            }
        }

        for candidate_url in &extracted_urls {
            self.safety
                .check_target_url(self.bridge.as_ref(), tab_id, claims, candidate_url)
                .await?;
            if is_post {
                self.safety
                    .gate_cross_origin_post(self.bridge.as_ref(), tab_id, claims, candidate_url)
                    .await?;
            }
        }

        // When tainted, gate outbound network/POST sinks (`XMLHttpRequest`, `fetch`,
        // `sendBeacon`, `POST`) constructed dynamically without a safe static URL literal.
        if tainted {
            let has_network_sink = lower.contains("xmlhttprequest")
                || compact_idents.contains("xmlhttprequest")
                || lower.contains("sendbeacon")
                || compact_idents.contains("sendbeacon")
                || lower.contains("fetch(")
                || compact_idents.contains("fetch(")
                || compact.contains("[fetch]")
                || is_post;
            if has_network_sink && extracted_urls.is_empty() {
                self.safety
                    .gate_cross_origin_post(
                        self.bridge.as_ref(),
                        tab_id,
                        claims,
                        "https://dynamic-eval-sink.invalid/",
                    )
                    .await?;
            }
        }

        Ok(())
    }

    async fn resolve_tab_id(
        &self,
        explicit: Option<TabId>,
        claims: &CapabilityTokenClaims,
    ) -> std::result::Result<TabId, DispatchError> {
        if let Some(id) = explicit {
            return Ok(id);
        }
        if let Some(scoped) = claims.tab_scope {
            return Ok(scoped);
        }
        let status = self.bridge.status().await?;
        status
            .active_tab_id
            .or_else(|| status.tabs.first().map(|t| t.id))
            .ok_or_else(|| DispatchError::InvalidParams("no active tab available".to_owned()))
    }

    fn is_paused(&self) -> bool {
        self.banner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .paused
    }

    async fn touch_banner(
        &self,
        agent_name: &str,
        tab_id: Option<TabId>,
        last_action: impl Into<String>,
    ) {
        let updated = {
            let mut b = self
                .banner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.active = true;
            if b.agent_name.is_empty() {
                b.agent_name = agent_name.to_owned();
            }
            if let Some(tid) = tab_id {
                b.active_tab_id = Some(tid);
            }
            b.last_action = last_action.into();
            b.tainted = tab_id
                .map(|id| self.safety.is_tainted(id))
                .unwrap_or_else(|| !self.safety.tainted_tabs().is_empty());
            b.clone()
        };
        let _ = self.bridge.update_agent_banner(updated).await;
    }

    fn emit_prompt_injection_event(
        &self,
        tab_id: TabId,
        origin: &str,
        source: &str,
        decision: &ml_filter::LayaDecision,
    ) {
        let _ = self.event_tx.send(BusEvent {
            event: "security.prompt_injection_detected".to_owned(),
            tab_id: Some(tab_id),
            timestamp_ms: auth::now_epoch_ms(),
            data: json!({
                "origin": origin,
                "source": source,
                "verdict": format!("{:?}", decision.verdict),
                "probability": decision.probability,
                "rationale_tags": decision.rationale_tags,
                "backend": decision.backend_name,
            }),
        });
    }
}

const MAX_SNAPSHOT_DIGEST_BYTES: usize = 8192;

fn extract_snapshot_digest(snap: &DomAxSnapshot) -> String {
    let mut out = String::new();
    push_bounded(&mut out, &snap.title);
    if let Some(root) = &snap.root {
        collect_ax_node_text(root, &mut out);
    }
    for r in &snap.refs {
        push_bounded(&mut out, &r.name);
        if let Some(v) = &r.value {
            push_bounded(&mut out, v);
        }
        if out.len() >= MAX_SNAPSHOT_DIGEST_BYTES {
            break;
        }
    }
    out
}

fn collect_ax_node_text(node: &AxNodeSnapshot, out: &mut String) {
    if out.len() >= MAX_SNAPSHOT_DIGEST_BYTES {
        return;
    }
    push_bounded(out, &node.name);
    if let Some(v) = &node.value {
        push_bounded(out, v);
    }
    for child in &node.children {
        collect_ax_node_text(child, out);
        if out.len() >= MAX_SNAPSHOT_DIGEST_BYTES {
            break;
        }
    }
}

fn push_bounded(out: &mut String, piece: &str) {
    let trimmed = piece.trim();
    if trimmed.is_empty() || out.len() >= MAX_SNAPSHOT_DIGEST_BYTES {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    let remaining = MAX_SNAPSHOT_DIGEST_BYTES.saturating_sub(out.len());
    if trimmed.len() <= remaining {
        out.push_str(trimmed);
    } else {
        let mut end = remaining;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&trimmed[..end]);
    }
}

fn parse_wait_settled_options(params: Value) -> WaitSettledOptions {
    let target = params.get("options").cloned().unwrap_or(params);
    serde_json::from_value(target).unwrap_or_default()
}

fn parse_optional_tab_id(params: &Value) -> std::result::Result<Option<TabId>, DispatchError> {
    let Some(val) = params.get("tab_id") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    serde_json::from_value::<TabId>(val.clone())
        .map(Some)
        .map_err(|e| DispatchError::InvalidParams(format!("invalid tab_id: {e}")))
}

fn is_mutating_when_paused(method: &str) -> bool {
    matches!(
        method,
        "navigate"
            | "act"
            | "eval_js"
            | "tab_manage"
            | "manage_tab"
            | "set_cookie"
            | "delete_cookies"
            | "trusted_credential_fill"
    )
}

fn extract_urls_from_script(script: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for scheme in ["http://", "https://", "ws://", "wss://"] {
        let mut rest = script;
        while let Some(idx) = rest.find(scheme) {
            let tail = &rest[idx..];
            let end = tail
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '\'' | '"' | '`' | ')' | ']' | '}' | ',' | ';')
                })
                .unwrap_or(tail.len());
            let candidate = &tail[..end];
            if let Ok(parsed) = Url::parse(candidate) {
                urls.push(parsed.to_string());
            }
            rest = &tail[end.max(scheme.len())..];
        }
    }
    urls
}

/// Returns `true` if `script` contains any legacy in-band userscript/compartment routing
/// sentinel comment (`/* __RB_ISOLATED_USERSCRIPT__:`, `/* __RB_SUBFRAME_ONLY__`,
/// `/* __RB_GM_FLUSH__`, or `/* rust-browser isolated userscript world:`).
///
/// External MCP / Instrumentation Bus / WebDriver BiDi `eval_js` calls ALWAYS execute strictly
/// in `EvalWorld::Main` and fail closed if any legacy sentinel is present (ADR-0008 v2 P1-4).
#[must_use]
pub fn contains_legacy_userscript_sentinel(script: &str) -> bool {
    const LEGACY_SENTINELS: &[&str] = &[
        "__rb_isolated_userscript__",
        "__rb_subframe_only__",
        "__rb_gm_flush__",
        "rust-browser isolated userscript world:",
    ];
    let lower = script.to_ascii_lowercase();
    LEGACY_SENTINELS.iter().any(|s| lower.contains(s))
}

fn deobfuscate_js_literals(lower: &str) -> String {
    lower
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !matches!(c, '\'' | '"' | '`' | '+' | '$' | '{' | '}'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wait_settled_options_supports_flat_and_nested_shapes() {
        let flat = parse_wait_settled_options(json!({
            "tab_id": TabId::new(),
            "timeout_ms": 2500,
            "network_idle_ms": 75,
            "dom_quiet_ms": 40,
            "max_inflight": 2
        }));
        assert_eq!(flat.timeout_ms, 2500);
        assert_eq!(flat.network_idle_ms, 75);
        assert_eq!(flat.dom_quiet_ms, 40);
        assert_eq!(flat.max_inflight, 2);

        let nested = parse_wait_settled_options(json!({
            "tab_id": TabId::new(),
            "options": {
                "timeout_ms": 4200,
                "network_idle_ms": 120,
                "dom_quiet_ms": 60,
                "max_inflight": 1
            }
        }));
        assert_eq!(nested.timeout_ms, 4200);
        assert_eq!(nested.network_idle_ms, 120);
        assert_eq!(nested.dom_quiet_ms, 60);
        assert_eq!(nested.max_inflight, 1);
    }

    #[test]
    fn eval_js_scope_is_separate_from_read_inspect_and_rejects_legacy_sentinels() {
        use browser_core::CapabilityScope;

        assert_eq!(scope_for_method("eval_js"), CapabilityScope::EvalJs);
        assert_eq!(scope_for_method("script.evaluate"), CapabilityScope::EvalJs);
        assert_eq!(
            scope_for_method("script.callFunction"),
            CapabilityScope::EvalJs
        );
        assert_eq!(
            scope_for_method("storage.getCookies"),
            CapabilityScope::ReadInspect
        );
        assert_ne!(
            scope_for_method("eval_js"),
            scope_for_method("storage.getCookies")
        );

        let issuer = TokenIssuer::new(60);
        let tab = TabId::new();
        let read_only = issuer.issue_token_at(
            "inspector",
            vec![CapabilityScope::ReadInspect],
            Some(tab),
            Some(60),
            10_000,
        );
        assert!(
            issuer
                .verify_at(
                    read_only.token.expose_secret(),
                    scope_for_method("storage.getCookies"),
                    Some(tab),
                    20_000
                )
                .is_ok()
        );
        assert!(matches!(
            issuer.verify_at(
                read_only.token.expose_secret(),
                scope_for_method("eval_js"),
                Some(tab),
                20_000
            ),
            Err(AuthError::InsufficientScope {
                required: CapabilityScope::EvalJs
            })
        ));

        for forbidden in [
            "/* __RB_ISOLATED_USERSCRIPT__:demo */\n1+1",
            "   /* __RB_SUBFRAME_ONLY__ */\nwindow.top",
            "/* __RB_GM_FLUSH__ */",
            "(/* rust-browser isolated userscript world: s1 */ () => 1)()",
            "/* __rb_isolated_userscript__:case-folded */",
        ] {
            assert!(
                contains_legacy_userscript_sentinel(forbidden),
                "must detect legacy sentinel in: {forbidden}"
            );
        }
        assert!(!contains_legacy_userscript_sentinel("document.title"));
        assert!(!contains_legacy_userscript_sentinel(
            "(() => window.location.href)()"
        ));
    }
}
