//! Uniform privacy wire, decision, and telemetry event types shared across shell, IPC, and broker.

use serde::{Deserialize, Serialize};

/// Web resource type evaluated by the uniform privacy broker.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    Document,
    Subdocument,
    Script,
    Stylesheet,
    Image,
    Font,
    XhrFetch,
    Media,
    WebSocket,
    Ping,
    #[default]
    Other,
}

/// Outcome of evaluating a network request or HTML payload through the privacy pipeline.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrivacyDecisionKind {
    Allowed,
    BlockedDns,
    BlockedCname,
    BlockedAdblock,
    SubstitutedLocalCdn,
    SanitizedUrl,
    FilteredHtml,
}

/// Detailed audit record for a single request or HTML filter action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFilterEvent {
    pub timestamp_ms: u64,
    pub url: String,
    pub source_host: String,
    pub resource_kind: ResourceKind,
    pub decision: PrivacyDecisionKind,
    pub rule: Option<String>,
    pub source_list: Option<String>,
    pub latency_us: u64,
}

/// Aggregated privacy engine metrics exposed to the shell Privacy Shield UI and benchmarks.
#[derive(Copy, Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrivacyStatsSnapshot {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub cname_uncloaked_blocks: u64,
    pub cosmetic_rules_applied: u64,
    pub html_elements_stripped: u64,
    pub localcdn_substitutions: u64,
    pub params_stripped: u64,
    pub startup_ms: f64,
    pub avg_eval_us: f64,
}
