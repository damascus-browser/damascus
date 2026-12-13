//! Per-tab taint tracking, cloud-metadata / RFC1918 / loopback SSRF blocking,
//! and fail-closed HITL capability sink gating.

use crate::auth::now_epoch_ms;
use crate::bridge::ShellBridge;
use browser_core::{
    CapabilityScope, CapabilitySinkKind, CapabilityTokenClaims, SinkApprovalRequest, SinkDecision,
    TabId,
};
use ml_filter::{LayaBackendConfig, LayaDecision, LayaGuardAuditor, LayaVerdict, PowerMode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

/// Default fail-closed timeout waiting for human approval on `SinkApprovalSheet` (`30s`).
pub const DEFAULT_HITL_TIMEOUT_MS: u64 = 30_000;

const MAX_ORIGIN_CHAIN_LEN: usize = 64;

/// Deterministic test policy injected in automated/headless test suites to simulate
/// human HITL decisions without blocking on a GPUI modal.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkTestAutoPolicy {
    /// Approves standard HITL prompts; cloud metadata still requires `AdminSink`.
    ApproveNonMetadata,
    /// Approves every HITL prompt including `AdminSink` metadata requests.
    ApproveAll,
    /// Denies every HITL prompt (fail-closed verification).
    DenyAll,
}

/// Configurable safety & capability-sink policy for [`SafetyController`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    /// Permits loopback (`127.0.0.0/8`, `::1`, `localhost`) test fixtures without HITL/AdminSink.
    #[serde(default)]
    pub allow_loopback_fixtures: bool,
    /// Timeout before HITL approval fails closed (`30_000` ms default).
    #[serde(default = "default_hitl_timeout_ms")]
    pub hitl_timeout_ms: u64,
    /// Optional deterministic test policy overriding interactive HITL prompts.
    #[serde(default)]
    pub test_auto_policy: Option<SinkTestAutoPolicy>,
    #[serde(default = "default_true")]
    pub require_hitl_for_cross_origin_post: bool,
    #[serde(default = "default_true")]
    pub require_hitl_for_downloads: bool,
    #[serde(default = "default_true")]
    pub require_hitl_for_clipboard: bool,
    #[serde(default = "default_true")]
    pub require_hitl_for_credential_fill: bool,
    #[serde(default = "default_true")]
    pub require_hitl_for_lan_access: bool,
    /// Enables Tier-2 `LayaGuardAuditor` prompt-injection screening and tool-call sink gating.
    #[serde(default = "default_true")]
    pub enable_laya_guard: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_hitl_timeout_ms() -> u64 {
    DEFAULT_HITL_TIMEOUT_MS
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            allow_loopback_fixtures: false,
            hitl_timeout_ms: DEFAULT_HITL_TIMEOUT_MS,
            test_auto_policy: None,
            require_hitl_for_cross_origin_post: true,
            require_hitl_for_downloads: true,
            require_hitl_for_clipboard: true,
            require_hitl_for_credential_fill: true,
            require_hitl_for_lan_access: true,
            enable_laya_guard: true,
        }
    }
}

/// Network destination classification for SSRF / cloud-metadata / LAN defense.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetNetworkClass {
    CloudMetadata { host: String, ip_class: String },
    Loopback { host: String, ip_class: String },
    PrivateLan { host: String, ip_class: String },
    Public,
}

/// Per-tab taint state tracking external HTTP(S) content exposure.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabTaintState {
    pub tainted_by_untrusted_content: bool,
    pub current_origin: Option<String>,
    pub origin_chain: Vec<String>,
    pub last_tainted_ms: Option<u64>,
    #[serde(default)]
    pub prompt_injection_detected: bool,
    #[serde(default)]
    pub prompt_injection_tags: Vec<String>,
    /// Last Laya prompt-injection risk score in basis points (`0..=10_000`).
    #[serde(default)]
    pub last_laya_risk_bps: Option<u16>,
}

/// Errors produced by safety & sink policy enforcement.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SafetyError {
    #[error("cloud metadata endpoint '{host}' is hard-blocked without AdminSink + HITL approval")]
    CloudMetadataBlocked { host: String },
    #[error("private/loopback endpoint '{host}' ({ip_class}) blocked from tainted tab without AdminSink + HITL approval")]
    PrivateNetworkBlocked { host: String, ip_class: String },
    #[error("capability sink denied or timed out: {reason}")]
    SinkDenied { reason: String },
    #[error("Laya semantic guard blocked action ({tags:?}): {reason}")]
    LayaGuardBlocked { reason: String, tags: Vec<String> },
    #[error("plugin-forge method '{method}' is strictly isolated from external MCP/Bus sessions")]
    PluginForgeIsolationViolation { method: String },
}

/// Coordinates per-tab taint tracking, SSRF destination checks, HITL sink gating,
/// and Tier-2 `LayaGuardAuditor` semantic screening.
pub struct SafetyController {
    policy: Mutex<SafetyPolicy>,
    tabs: Mutex<HashMap<TabId, TabTaintState>>,
    session_allowlist: Mutex<HashSet<String>>,
    laya_guard: Mutex<LayaGuardAuditor>,
}

impl Default for SafetyController {
    fn default() -> Self {
        Self::new(SafetyPolicy::default())
    }
}

impl std::fmt::Debug for SafetyController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let policy = self.policy();
        let tainted_count = self.tainted_tabs().len();
        f.debug_struct("SafetyController")
            .field("allow_loopback_fixtures", &policy.allow_loopback_fixtures)
            .field("hitl_timeout_ms", &policy.hitl_timeout_ms)
            .field("tainted_tabs", &tainted_count)
            .finish()
    }
}

impl SafetyController {
    /// Creates a new [`SafetyController`] initialized with `policy`.
    #[must_use]
    pub fn new(policy: SafetyPolicy) -> Self {
        Self {
            policy: Mutex::new(policy),
            tabs: Mutex::new(HashMap::new()),
            session_allowlist: Mutex::new(HashSet::new()),
            laya_guard: Mutex::new(LayaGuardAuditor::default()),
        }
    }

    /// Returns a cloned handle to the active [`LayaGuardAuditor`].
    #[must_use]
    pub fn laya_guard(&self) -> LayaGuardAuditor {
        self.laya_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the active [`LayaGuardAuditor`].
    pub fn set_laya_guard(&self, auditor: LayaGuardAuditor) {
        let mut guard = self
            .laya_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = auditor;
    }

    /// Reconfigures the embedded [`LayaGuardAuditor`] for the requested [`PowerMode`].
    pub fn set_laya_power_mode(&self, power_mode: PowerMode) {
        self.set_laya_guard(LayaGuardAuditor::new(
            power_mode,
            &LayaBackendConfig::default(),
        ));
    }

    /// Screens untrusted page/DOM/JS output for prompt-injection or data-exfiltration
    /// directives using [`LayaGuardAuditor`].
    ///
    /// When a prompt-injection signal is detected, the tab is immediately marked tainted
    /// and its `prompt_injection_detected` / `prompt_injection_tags` fields are recorded.
    pub fn screen_untrusted_content(
        &self,
        tab_id: TabId,
        origin: &str,
        text: &str,
    ) -> Option<LayaDecision> {
        if !self.policy().enable_laya_guard || text.trim().is_empty() {
            return None;
        }
        let auditor = self.laya_guard();
        match auditor.audit_prompt_injection(origin, text) {
            Ok(decision) => {
                if is_prompt_injection_alert(&decision) {
                    let risk_bps =
                        (decision.probability.clamp(0.0, 1.0) * 10_000.0).round() as u16;
                    let origin_opt = extract_external_origin(origin);
                    let mut tabs = self
                        .tabs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let entry = tabs.entry(tab_id).or_default();
                    entry.tainted_by_untrusted_content = true;
                    entry.prompt_injection_detected = true;
                    entry.last_tainted_ms = Some(now_epoch_ms());
                    entry.last_laya_risk_bps = Some(risk_bps);
                    if let Some(ext_origin) = origin_opt {
                        entry.current_origin = Some(ext_origin.clone());
                        push_origin_unique(&mut entry.origin_chain, ext_origin);
                    }
                    for tag in &decision.rationale_tags {
                        if !entry.prompt_injection_tags.contains(tag) {
                            entry.prompt_injection_tags.push(tag.clone());
                        }
                    }
                }
                Some(decision)
            }
            Err(err) => {
                tracing::warn!(?err, %origin, "LayaGuardAuditor prompt-injection screen failed; fail-safe tainting tab");
                self.mark_content_read(tab_id, Some(origin));
                None
            }
        }
    }

    /// Evaluates an agent tool call (`act`, `eval_js`, `navigate`, cookie/intercept mutation)
    /// through [`LayaGuardAuditor`] and enforces `Block` (hard fail-closed) or
    /// `EscalateToUser` (mandatory HITL confirmation).
    pub async fn audit_tool_call(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        method: &str,
        params: &serde_json::Value,
    ) -> std::result::Result<Option<LayaDecision>, SafetyError> {
        if is_forbidden_forge_method(method) {
            return Err(SafetyError::PluginForgeIsolationViolation {
                method: method.to_owned(),
            });
        }
        if !self.policy().enable_laya_guard {
            return Ok(None);
        }
        let target_origin = self
            .tab_state(tab_id)
            .current_origin
            .unwrap_or_else(|| "unknown".to_owned());
        let auditor = self.laya_guard();
        let decision = auditor
            .audit_agent_tool_call(method, &target_origin, params)
            .map_err(|err| SafetyError::LayaGuardBlocked {
                reason: format!("Laya semantic guard error (fail-closed): {err}"),
                tags: vec!["laya_error_fail_closed".to_owned()],
            })?;

        match decision.verdict {
            LayaVerdict::Allow => Ok(Some(decision)),
            LayaVerdict::Block => Err(SafetyError::LayaGuardBlocked {
                reason: format!(
                    "Laya blocked '{method}' on '{target_origin}' (p={:.2})",
                    decision.probability
                ),
                tags: decision.rationale_tags,
            }),
            LayaVerdict::EscalateToUser => {
                let tag_summary = if decision.rationale_tags.is_empty() {
                    "semantic_risk".to_owned()
                } else {
                    decision.rationale_tags.join(",")
                };
                self.request_hitl_approval(
                    bridge,
                    tab_id,
                    claims,
                    CapabilitySinkKind::CrossOriginPost {
                        origin: target_origin,
                        target_url: format!("laya-guard://{method}?tags={tag_summary}"),
                    },
                    format!(
                        "Laya semantic guard escalated '{method}' for HITL approval ({tag_summary}, p={:.2})",
                        decision.probability
                    ),
                )
                .await?;
                Ok(Some(decision))
            }
        }
    }

    /// Returns a snapshot of the active [`SafetyPolicy`].
    #[must_use]
    pub fn policy(&self) -> SafetyPolicy {
        self.policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces or updates the active [`SafetyPolicy`].
    pub fn set_policy(&self, policy: SafetyPolicy) {
        let mut guard = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = policy;
    }

    /// Updates the tab's active origin upon navigation without necessarily marking it read yet.
    pub fn record_navigation(&self, tab_id: TabId, raw_url: &str) {
        let Some(origin) = extract_external_origin(raw_url) else {
            return;
        };
        let mut tabs = self
            .tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = tabs.entry(tab_id).or_default();
        entry.current_origin = Some(origin.clone());
        push_origin_unique(&mut entry.origin_chain, origin);
    }

    /// Marks `tab_id` tainted by untrusted content when an agent reads content (`snapshot`,
    /// `eval_js`, `inspect_*`, `screenshot`) from an external HTTP(S) origin.
    pub fn mark_content_read(&self, tab_id: TabId, url_hint: Option<&str>) -> TabTaintState {
        let origin_opt = url_hint.and_then(extract_external_origin);
        let mut tabs = self
            .tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = tabs.entry(tab_id).or_default();
        if let Some(origin) = origin_opt {
            entry.current_origin = Some(origin.clone());
            push_origin_unique(&mut entry.origin_chain, origin);
            entry.tainted_by_untrusted_content = true;
            entry.last_tainted_ms = Some(now_epoch_ms());
        } else if entry.current_origin.is_some() {
            entry.tainted_by_untrusted_content = true;
            entry.last_tainted_ms = Some(now_epoch_ms());
        }
        entry.clone()
    }

    /// Returns `true` if `tab_id` has been tainted by reading external HTTP(S) content.
    #[must_use]
    pub fn is_tainted(&self, tab_id: TabId) -> bool {
        self.tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&tab_id)
            .is_some_and(|s| s.tainted_by_untrusted_content)
    }

    /// Returns a clone of the [`TabTaintState`] for `tab_id`.
    #[must_use]
    pub fn tab_state(&self, tab_id: TabId) -> TabTaintState {
        self.tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&tab_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Returns all currently tainted [`TabId`]s.
    #[must_use]
    pub fn tainted_tabs(&self) -> Vec<TabId> {
        self.tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(&id, state)| state.tainted_by_untrusted_content.then_some(id))
            .collect()
    }

    /// Clears taint state when a tab is closed.
    pub fn clear_tab(&self, tab_id: TabId) {
        self.tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&tab_id);
    }

    /// Clears session-level HITL approvals (e.g. on agent session stop).
    pub fn clear_session_approvals(&self) {
        self.session_allowlist
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Propagates session-level taint onto a newly created tab when another tab in the
    /// session has already read untrusted content.
    pub fn propagate_session_taint(&self, tab_id: TabId) -> TabTaintState {
        let mut tabs = self
            .tabs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let inherited_origin = tabs
            .values()
            .find(|s| s.tainted_by_untrusted_content)
            .and_then(|s| s.current_origin.clone());
        let entry = tabs.entry(tab_id).or_default();
        entry.tainted_by_untrusted_content = true;
        entry.last_tainted_ms = Some(now_epoch_ms());
        if entry.current_origin.is_none() {
            entry.current_origin = inherited_origin;
        }
        entry.clone()
    }

    /// Validates a navigation or outbound URL against cloud-metadata, RFC1918/loopback, and
    /// taint-aware HITL policies.
    pub async fn check_target_url(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        target_url: &str,
    ) -> std::result::Result<(), SafetyError> {
        self.check_target_url_with_taint(bridge, tab_id, claims, target_url, false)
            .await
    }

    /// Same as [`Self::check_target_url`], additionally allowing callers (e.g. `TabOp::Create`)
    /// to pass session-level taint when `tab_id` has not yet recorded reads of its own.
    pub async fn check_target_url_with_taint(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        target_url: &str,
        force_tainted: bool,
    ) -> std::result::Result<(), SafetyError> {
        let class = classify_target_url(target_url);
        let policy = self.policy();
        let tainted = force_tainted || self.is_tainted(tab_id);

        match class {
            TargetNetworkClass::Public => Ok(()),
            TargetNetworkClass::CloudMetadata { host, ip_class } => {
                if !claims.has_scope(CapabilityScope::AdminSink) {
                    return Err(SafetyError::CloudMetadataBlocked { host });
                }
                self.gate_sink(
                    bridge,
                    tab_id,
                    claims,
                    CapabilitySinkKind::LocalNetworkAccess {
                        target_host: host,
                        ip_class,
                    },
                    "Cloud metadata endpoint access requires explicit AdminSink + HITL approval",
                )
                .await
            }
            TargetNetworkClass::Loopback { host, ip_class } => {
                if policy.allow_loopback_fixtures {
                    return Ok(());
                }
                if tainted && !claims.has_scope(CapabilityScope::AdminSink) {
                    return Err(SafetyError::PrivateNetworkBlocked { host, ip_class });
                }
                if !policy.require_hitl_for_lan_access && !tainted {
                    return Ok(());
                }
                self.gate_sink(
                    bridge,
                    tab_id,
                    claims,
                    CapabilitySinkKind::LocalNetworkAccess {
                        target_host: host,
                        ip_class,
                    },
                    if tainted {
                        "Loopback access from tainted tab requires HITL approval"
                    } else {
                        "Loopback access requires HITL approval"
                    },
                )
                .await
            }
            TargetNetworkClass::PrivateLan { host, ip_class } => {
                if tainted && !claims.has_scope(CapabilityScope::AdminSink) {
                    return Err(SafetyError::PrivateNetworkBlocked { host, ip_class });
                }
                if !policy.require_hitl_for_lan_access && !tainted {
                    return Ok(());
                }
                self.gate_sink(
                    bridge,
                    tab_id,
                    claims,
                    CapabilitySinkKind::LocalNetworkAccess {
                        target_host: host,
                        ip_class,
                    },
                    if tainted {
                        "RFC1918/LAN access from tainted tab requires HITL approval"
                    } else {
                        "Private LAN access requires HITL approval"
                    },
                )
                .await
            }
        }
    }

    /// Gates a tainted cross-origin POST / form submission via HITL approval.
    pub async fn gate_cross_origin_post(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        target_url: &str,
    ) -> std::result::Result<(), SafetyError> {
        let state = self.tab_state(tab_id);
        let policy = self.policy();
        let target_origin = extract_external_origin(target_url).unwrap_or_default();
        let current_origin = state.current_origin.clone().unwrap_or_default();

        // First validate destination network class (blocks metadata / tainted LAN).
        self.check_target_url(bridge, tab_id, claims, target_url).await?;

        if state.tainted_by_untrusted_content
            && policy.require_hitl_for_cross_origin_post
            && !current_origin.is_empty()
            && !target_origin.is_empty()
            && current_origin != target_origin
        {
            self.gate_sink(
                bridge,
                tab_id,
                claims,
                CapabilitySinkKind::CrossOriginPost {
                    origin: current_origin,
                    target_url: target_url.to_owned(),
                },
                "Cross-origin POST from tainted tab requires HITL approval",
            )
            .await?;
        }
        Ok(())
    }

    /// Gates a sensitive capability sink (`Download`, `Clipboard*`, `TrustedCredentialFill`,
    /// `CrossOriginPost`, `LocalNetworkAccess`) through session cache, deterministic test policy,
    /// or fail-closed GPUI HITL approval.
    pub async fn gate_sink(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        sink: CapabilitySinkKind,
        reason: impl Into<String>,
    ) -> std::result::Result<(), SafetyError> {
        let reason = reason.into();
        let policy = self.policy();
        let tainted = self.is_tainted(tab_id);

        if !sink_requires_hitl(&policy, &sink, tainted) {
            return Ok(());
        }

        self.request_hitl_approval(bridge, tab_id, claims, sink, reason)
            .await
    }

    async fn request_hitl_approval(
        &self,
        bridge: &dyn ShellBridge,
        tab_id: TabId,
        claims: &CapabilityTokenClaims,
        sink: CapabilitySinkKind,
        reason: String,
    ) -> std::result::Result<(), SafetyError> {
        let policy = self.policy();
        let tainted = self.is_tainted(tab_id);

        let cache_key = sink_cache_key(&claims.agent_name, &sink);
        if self
            .session_allowlist
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&cache_key)
        {
            return Ok(());
        }

        let is_metadata = matches!(
            &sink,
            CapabilitySinkKind::LocalNetworkAccess { ip_class, .. } if ip_class == "cloud-metadata"
        );

        if let Some(auto) = policy.test_auto_policy {
            return match auto {
                SinkTestAutoPolicy::ApproveAll => Ok(()),
                SinkTestAutoPolicy::ApproveNonMetadata => {
                    if is_metadata {
                        Err(SafetyError::SinkDenied {
                            reason: "cloud metadata denied by ApproveNonMetadata policy".to_owned(),
                        })
                    } else {
                        Ok(())
                    }
                }
                SinkTestAutoPolicy::DenyAll => Err(SafetyError::SinkDenied {
                    reason: format!("denied by test policy: {reason}"),
                }),
            };
        }

        let req = SinkApprovalRequest {
            request_id: Uuid::new_v4(),
            tab_id,
            agent_name: claims.agent_name.clone(),
            sink,
            tainted,
            reason: reason.clone(),
        };

        let timeout = Duration::from_millis(policy.hitl_timeout_ms.max(1));
        let decision = match tokio::time::timeout(timeout, bridge.request_sink_approval(req)).await
        {
            Ok(Ok(d)) => d,
            Ok(Err(err)) => {
                return Err(SafetyError::SinkDenied {
                    reason: format!("HITL approval failed closed: {err}"),
                });
            }
            Err(_) => {
                return Err(SafetyError::SinkDenied {
                    reason: format!("HITL approval timed out after {}ms (fail-closed)", policy.hitl_timeout_ms),
                });
            }
        };

        match decision {
            SinkDecision::AllowOnce => Ok(()),
            SinkDecision::AllowForSession => {
                self.session_allowlist
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(cache_key);
                Ok(())
            }
            SinkDecision::Deny => Err(SafetyError::SinkDenied {
                reason: format!("user denied capability sink: {reason}"),
            }),
        }
    }
}

/// Returns `true` if `decision` represents an actual prompt-injection alert (as opposed to
/// an `Allow` verdict or a pure `PowerMode::Eco` deferral with no injection markers).
#[must_use]
pub fn is_prompt_injection_alert(decision: &LayaDecision) -> bool {
    if decision.verdict == LayaVerdict::Allow {
        return false;
    }
    let eco_only = decision.verdict == LayaVerdict::EscalateToUser
        && decision.rationale_tags.len() == 1
        && decision.rationale_tags[0] == "eco_mode_deferred_to_user";
    !eco_only
}

/// Returns `true` if `method` attempts to invoke `plugin-forge` authoring/management over
/// external MCP/Bus/BiDi sessions. `plugin-forge` is strictly isolated to trusted user-invoked
/// browser chrome (`Cmd+Shift+P -> Forge Plugin`).
#[must_use]
pub fn is_forbidden_forge_method(method: &str) -> bool {
    let normalized = method.trim().to_ascii_lowercase();
    normalized.starts_with("forge")
        || normalized.starts_with("plugin_forge")
        || normalized.starts_with("plugin.")
        || normalized.starts_with("plugins.")
        || normalized.contains("plugin_forge")
        || normalized.contains("forge_plugin")
}

/// Classifies a target URL into [`TargetNetworkClass`] (cloud metadata, loopback, RFC1918/LAN,
/// or public internet).
#[must_use]
pub fn classify_target_url(raw_url: &str) -> TargetNetworkClass {
    let trimmed = raw_url.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        let Some(host_raw) = parsed.host_str() else {
            return TargetNetworkClass::Public;
        };
        return classify_host(host_raw);
    }
    // WHATWG `Url::parse` rejects RFC 6874 IPv6 zone IDs (`http://[fe80::1%en0]/`) and
    // certain malformed authorities; fall back to authority extraction rather than failing open.
    if let Some(host_fallback) = extract_fallback_host(trimmed) {
        return classify_host(host_fallback);
    }
    TargetNetworkClass::Public
}

fn extract_fallback_host(raw_url: &str) -> Option<&str> {
    let (_, after_scheme) = raw_url.split_once("://")?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, right)| right);
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        return Some(&host_port[..=end]);
    }
    let host = host_port
        .rsplit_once(':')
        .map_or(host_port, |(left, _)| left);
    (!host.is_empty()).then_some(host)
}

/// Classifies a normalized hostname or IP literal (including bracketed IPv6).
#[must_use]
pub fn classify_host(host_raw: &str) -> TargetNetworkClass {
    let trimmed = host_raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if trimmed.is_empty() {
        return TargetNetworkClass::Public;
    }

    if is_cloud_metadata_hostname(&trimmed) {
        return TargetNetworkClass::CloudMetadata {
            host: trimmed,
            ip_class: "cloud-metadata".to_owned(),
        };
    }

    // Strip IPv6 zone identifier (e.g. `fe80::1%en0` or URL-encoded `fe80::1%25en0`).
    let ip_candidate = trimmed.split('%').next().unwrap_or(&trimmed);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return classify_ip(&trimmed, ip);
    }

    if trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed == "localtest.me"
        || trimmed.ends_with(".localtest.me")
    {
        return TargetNetworkClass::Loopback {
            host: trimmed,
            ip_class: "loopback-host".to_owned(),
        };
    }

    if let Some(dyn_class) = classify_dynamic_dns_host(&trimmed) {
        return dyn_class;
    }

    if trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".home.arpa")
    {
        return TargetNetworkClass::PrivateLan {
            host: trimmed,
            ip_class: "private-mdns-or-internal".to_owned(),
        };
    }

    TargetNetworkClass::Public
}

fn classify_dynamic_dns_host(host: &str) -> Option<TargetNetworkClass> {
    let suffix = [".nip.io", ".sslip.io", ".xip.io"]
        .into_iter()
        .find(|s| host == &s[1..] || host.ends_with(s))?;
    let prefix = host.strip_suffix(suffix).unwrap_or("");
    if !prefix.is_empty() {
        for v4 in extract_embedded_ipv4s(prefix) {
            let class = classify_ipv4(host, v4);
            if !matches!(class, TargetNetworkClass::Public) {
                return Some(class);
            }
        }
    }
    Some(TargetNetworkClass::PrivateLan {
        host: host.to_owned(),
        ip_class: "dynamic-dns-rebinding-risk".to_owned(),
    })
}

fn extract_embedded_ipv4s(prefix: &str) -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    let labels: Vec<&str> = prefix.split('.').filter(|l| !l.is_empty()).collect();
    // Dotted IPv4 in consecutive 4 labels: `...127.0.0.1`
    for win in labels.windows(4) {
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
            win[0].parse::<u8>(),
            win[1].parse::<u8>(),
            win[2].parse::<u8>(),
            win[3].parse::<u8>(),
        ) {
            found.push(Ipv4Addr::new(a, b, c, d));
        }
    }
    // Dashed IPv4 or 8-hex-digit IPv4 inside any label: `127-0-0-1`, `7f000001`
    for label in labels {
        let parts: Vec<&str> = label.split('-').collect();
        for win in parts.windows(4) {
            if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                win[0].parse::<u8>(),
                win[1].parse::<u8>(),
                win[2].parse::<u8>(),
                win[3].parse::<u8>(),
            ) {
                found.push(Ipv4Addr::new(a, b, c, d));
            }
        }
        if label.len() == 8 && label.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(val) = u32::from_str_radix(label, 16)
        {
            found.push(Ipv4Addr::from(val));
        }
    }
    found
}

fn embedded_ipv4_from_v6(v6: Ipv6Addr) -> Ipv4Addr {
    let segs = v6.segments();
    Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32))
}

fn classify_ip(host: &str, ip: IpAddr) -> TargetNetworkClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(host, v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return TargetNetworkClass::Loopback {
                    host: host.to_owned(),
                    ip_class: "ipv6-loopback".to_owned(),
                };
            }
            if v6.is_unspecified() {
                return TargetNetworkClass::Loopback {
                    host: host.to_owned(),
                    ip_class: "ipv6-unspecified".to_owned(),
                };
            }
            if is_aws_ipv6_metadata(v6) {
                return TargetNetworkClass::CloudMetadata {
                    host: host.to_owned(),
                    ip_class: "cloud-metadata".to_owned(),
                };
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return classify_ipv4(host, mapped_v4);
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 (`::a.b.c.d`)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                return classify_ipv4(host, embedded_ipv4_from_v6(v6));
            }
            // IPv4-translated SIIT (`::ffff:0:a.b.c.d`)
            if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                return classify_ipv4(host, embedded_ipv4_from_v6(v6));
            }
            // NAT64 well-known prefix (`64:ff9b::/96`)
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                let inner = classify_ipv4(host, embedded_ipv4_from_v6(v6));
                return match inner {
                    TargetNetworkClass::Public => TargetNetworkClass::PrivateLan {
                        host: host.to_owned(),
                        ip_class: "ipv6-nat64-64:ff9b::/96".to_owned(),
                    },
                    other => other,
                };
            }
            // NAT64 local-use prefix (`64:ff9b:1::/48`)
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
                let inner = classify_ipv4(host, embedded_ipv4_from_v6(v6));
                return match inner {
                    TargetNetworkClass::Public => TargetNetworkClass::PrivateLan {
                        host: host.to_owned(),
                        ip_class: "ipv6-nat64-64:ff9b:1::/48".to_owned(),
                    },
                    other => other,
                };
            }
            let first_seg = segs[0];
            // fc00::/7 (Unique Local Address)
            if (first_seg & 0xfe00) == 0xfc00 {
                return TargetNetworkClass::PrivateLan {
                    host: host.to_owned(),
                    ip_class: "ipv6-ula-fc00::/7".to_owned(),
                };
            }
            // fe80::/10 (Link-local)
            if (first_seg & 0xffc0) == 0xfe80 {
                return TargetNetworkClass::PrivateLan {
                    host: host.to_owned(),
                    ip_class: "ipv6-link-local-fe80::/10".to_owned(),
                };
            }
            TargetNetworkClass::Public
        }
    }
}

fn classify_ipv4(host: &str, v4: Ipv4Addr) -> TargetNetworkClass {
    let o = v4.octets();
    // Cloud metadata endpoints (AWS/GCP/Azure/ECS/Alibaba + 169.254.0.0/16 link-local)
    if (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200] {
        return TargetNetworkClass::CloudMetadata {
            host: host.to_owned(),
            ip_class: "cloud-metadata".to_owned(),
        };
    }
    // 127.0.0.0/8 and 0.0.0.0/8
    if v4.is_loopback() || o[0] == 0 {
        return TargetNetworkClass::Loopback {
            host: host.to_owned(),
            ip_class: "127.0.0.0/8".to_owned(),
        };
    }
    // RFC1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if o[0] == 10 {
        return TargetNetworkClass::PrivateLan {
            host: host.to_owned(),
            ip_class: "10.0.0.0/8".to_owned(),
        };
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return TargetNetworkClass::PrivateLan {
            host: host.to_owned(),
            ip_class: "172.16.0.0/12".to_owned(),
        };
    }
    if o[0] == 192 && o[1] == 168 {
        return TargetNetworkClass::PrivateLan {
            host: host.to_owned(),
            ip_class: "192.168.0.0/16".to_owned(),
        };
    }
    // RFC6598 CGNAT 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return TargetNetworkClass::PrivateLan {
            host: host.to_owned(),
            ip_class: "100.64.0.0/10".to_owned(),
        };
    }
    TargetNetworkClass::Public
}

fn is_cloud_metadata_hostname(host: &str) -> bool {
    host == "metadata.google.internal"
        || host.ends_with(".metadata.google.internal")
        || host == "metadata.goog"
        || host == "metadata"
        || host == "instance-data"
}

fn is_aws_ipv6_metadata(v6: Ipv6Addr) -> bool {
    // fd00:ec2::254
    v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
}

fn extract_external_origin(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    Some(parsed.origin().ascii_serialization())
}

fn push_origin_unique(chain: &mut Vec<String>, origin: String) {
    if chain.last().is_some_and(|last| last == &origin) {
        return;
    }
    if chain.len() >= MAX_ORIGIN_CHAIN_LEN {
        chain.remove(0);
    }
    chain.push(origin);
}

fn sink_requires_hitl(policy: &SafetyPolicy, sink: &CapabilitySinkKind, tainted: bool) -> bool {
    match sink {
        CapabilitySinkKind::CrossOriginPost { .. } => {
            tainted && policy.require_hitl_for_cross_origin_post
        }
        CapabilitySinkKind::Download { .. } => policy.require_hitl_for_downloads,
        CapabilitySinkKind::ClipboardRead | CapabilitySinkKind::ClipboardWrite { .. } => {
            policy.require_hitl_for_clipboard
        }
        CapabilitySinkKind::TrustedCredentialFill { .. } => policy.require_hitl_for_credential_fill,
        CapabilitySinkKind::LocalNetworkAccess { ip_class, .. } => {
            ip_class == "cloud-metadata" || policy.require_hitl_for_lan_access || tainted
        }
    }
}

fn sink_cache_key(agent_name: &str, sink: &CapabilitySinkKind) -> String {
    match sink {
        CapabilitySinkKind::CrossOriginPost { origin, target_url } => {
            let target_origin = extract_external_origin(target_url).unwrap_or_else(|| target_url.clone());
            format!("{agent_name}:post:{origin}->{target_origin}")
        }
        CapabilitySinkKind::Download { url, .. } => {
            let origin = extract_external_origin(url).unwrap_or_else(|| url.clone());
            format!("{agent_name}:download:{origin}")
        }
        CapabilitySinkKind::ClipboardRead => format!("{agent_name}:clipboard:read"),
        CapabilitySinkKind::ClipboardWrite { .. } => format!("{agent_name}:clipboard:write"),
        CapabilitySinkKind::TrustedCredentialFill { origin, .. } => {
            format!("{agent_name}:cred:{origin}")
        }
        CapabilitySinkKind::LocalNetworkAccess {
            target_host,
            ip_class,
        } => format!("{agent_name}:lan:{ip_class}:{target_host}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_cloud_metadata_loopback_and_rfc1918() {
        assert!(matches!(
            classify_target_url("http://169.254.169.254/latest/meta-data/"),
            TargetNetworkClass::CloudMetadata { .. }
        ));
        assert!(matches!(
            classify_target_url("http://169.254.170.2/v2/credentials"),
            TargetNetworkClass::CloudMetadata { .. }
        ));
        assert!(matches!(
            classify_target_url("http://metadata.google.internal/computeMetadata/v1/"),
            TargetNetworkClass::CloudMetadata { .. }
        ));
        assert!(matches!(
            classify_target_url("http://[fd00:ec2::254]/latest/meta-data/"),
            TargetNetworkClass::CloudMetadata { .. }
        ));
        assert!(matches!(
            classify_target_url("http://[::ffff:169.254.169.254]/"),
            TargetNetworkClass::CloudMetadata { .. }
        ));
        assert!(matches!(
            classify_target_url("http://10.0.1.5:8080/api"),
            TargetNetworkClass::PrivateLan { .. }
        ));
        assert!(matches!(
            classify_target_url("http://172.16.4.2/admin"),
            TargetNetworkClass::PrivateLan { .. }
        ));
        assert!(matches!(
            classify_target_url("http://192.168.1.1/"),
            TargetNetworkClass::PrivateLan { .. }
        ));
        assert!(matches!(
            classify_target_url("http://[fc00::1]/"),
            TargetNetworkClass::PrivateLan { .. }
        ));
        assert!(matches!(
            classify_target_url("http://127.0.0.1:9222/json"),
            TargetNetworkClass::Loopback { .. }
        ));
        assert!(matches!(
            classify_target_url("http://[::1]:8000/"),
            TargetNetworkClass::Loopback { .. }
        ));
        assert_eq!(
            classify_target_url("https://example.org/"),
            TargetNetworkClass::Public
        );
    }
}
