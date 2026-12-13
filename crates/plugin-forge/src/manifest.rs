//! Declarative `plugin.toml` manifest parser, ADR-0008 v2 Gate-0 fail-closed security
//! invariants, runtime host/alarm/navigation validators, and structured [`CapabilityDiff`].

use crate::origin_policy::{
    MAX_MATCH_ORIGINS, is_broad_origin_pattern, validate_match_origin_pattern,
    validate_navigation_url, validate_public_hostname,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Default maximum linear memory granted to an ephemeral Wasm plugin (`16 MiB`).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on Wasm linear memory (`64 MiB`, reconciled with ADR-0008 v2 §2.4).
pub const MAX_MEMORY_BYTES_HARD_CAP: usize = 64 * 1024 * 1024;
/// Default CPU fuel budget granted per plugin invocation (recalibrated for QuickJS-in-Wasm).
pub const DEFAULT_MAX_FUEL: u64 = 10_000_000;
/// Hard ceiling on CPU fuel per invocation (`100_000_000`, reconciled with ADR-0008 v2 §2.4).
pub const MAX_FUEL_HARD_CAP: u64 = 100_000_000;
/// Default per-plugin isolated KV storage quota (`256 KiB`).
pub const DEFAULT_STORAGE_QUOTA_BYTES: usize = 256 * 1024;
/// Maximum active host-scheduled alarms a single plugin may register (`<= 10`, ADR-0008 v2).
pub const MAX_ALARMS_PER_PLUGIN: usize = 10;
/// Minimum interval for repeating host-scheduled alarms (`60 s`, coalesced).
pub const MIN_ALARM_PERIOD_SECS: u64 = 60;
/// Maximum `request-host-permission` prompts allowed per plugin in a 60-second window.
pub const MAX_HOST_PROMPTS_PER_MINUTE: usize = 1;
/// Maximum `request-host-permission` prompts allowed per plugin per browser session.
pub const MAX_HOST_PROMPTS_PER_SESSION: usize = 5;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("failed to parse plugin.toml: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid plugin id '{0}': must be lowercase ASCII [a-z0-9-]")]
    InvalidId(String),
    #[error("hard security invariant violated: {0}")]
    SecurityInvariantViolation(String),
}

/// Execution runtime for a forged plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PluginRuntimeKind {
    /// Ephemeral Wasmtime sandbox (Tier 2 — Plane B).
    #[default]
    WasmEphemeral,
    /// Isolated-world JS/CSS content script (Tier 1 — Plane A, page-equivalent trust).
    IsolatedScript,
    /// Pure declarative CSS / URL rules (Tier 0 — zero executable code).
    DeclarativeOnly,
}

/// Plane A content-script injection timing (`document_idle` default for perf safety).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunAtTiming {
    DocumentStart,
    DocumentEnd,
    #[default]
    DocumentIdle,
}

/// Browser chrome UI slots a plugin may request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiSlotKind {
    ToolbarButton,
    SidebarPanel,
    ContextMenuItem,
    CommandPaletteAction,
}

/// Least-privilege capability grants. Defaults strictly to zero network,
/// zero cookie access, zero password-field access, zero tab navigation, and zero clipboard write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginCapabilities {
    /// Origins or host glob patterns where Plane A DOM/CSS injection is permitted
    /// (validated against `<all_urls>`, internal schemes, loopback/RFC1918/metadata,
    /// and sensitive banking/auth/health/government origins).
    pub match_origins: Vec<String>,
    /// Explicit network egress host allowlist. Default is EMPTY (zero network!).
    pub network_allowlist: Vec<String>,
    /// Declared browser chrome UI slots.
    pub ui_slots: Vec<UiSlotKind>,
    /// Isolated plugin KV storage cap in bytes.
    pub storage_quota_bytes: usize,
    /// Ephemeral Wasm memory cap in bytes (`1..=64 MiB`).
    pub max_memory_bytes: usize,
    /// Ephemeral Wasm fuel cap per invocation (`1..=100_000_000`).
    pub max_fuel: u64,
    /// Maximum scheduled alarms (`0..=10`).
    pub max_alarms: usize,
    /// Whether plugin may inject CSS into matched origins.
    pub inject_css: bool,
    /// Whether plugin may execute Plane A DOM scripts on matched origins (page-equivalent trust).
    pub dom_access: bool,
    /// Injection timing for Plane A scripts (`document_idle` default).
    pub run_at: RunAtTiming,
    /// Whether Plane A injects into subframes (`false` default — top-frame only).
    pub all_frames: bool,
    /// Whether plugin may navigate/open tabs via `tabs::open-tab` / `tabs::update-url`.
    pub allow_tab_navigation: bool,
    /// Whether plugin may read open tab URLs/titles via `tabs::list-tabs`.
    pub allow_tab_read: bool,
    /// Whether plugin may read bookmarks or browsing history.
    pub allow_bookmarks_history_read: bool,
    /// Whether plugin sidebar may render clickable `ui-node::link` URLs.
    pub allow_ui_links: bool,
    /// Hard-locked to `false`: plugins are NEVER allowed to read cookies.
    pub allow_cookie_access: bool,
    /// Hard-locked to `false`: plugins are NEVER allowed to read password/OTP inputs.
    pub allow_password_field_access: bool,
    /// Hard-locked to `false` by default: clipboard write requires explicit review.
    pub allow_clipboard_write: bool,
}

impl Default for PluginCapabilities {
    fn default() -> Self {
        Self {
            match_origins: Vec::new(),
            network_allowlist: Vec::new(),
            ui_slots: Vec::new(),
            storage_quota_bytes: DEFAULT_STORAGE_QUOTA_BYTES,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_fuel: DEFAULT_MAX_FUEL,
            max_alarms: 0,
            inject_css: false,
            dom_access: false,
            run_at: RunAtTiming::DocumentIdle,
            all_frames: false,
            allow_tab_navigation: false,
            allow_tab_read: false,
            allow_bookmarks_history_read: false,
            allow_ui_links: false,
            allow_cookie_access: false,
            allow_password_field_access: false,
            allow_clipboard_write: false,
        }
    }
}

/// Declarative `plugin.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub runtime: PluginRuntimeKind,
    #[serde(default)]
    pub capabilities: PluginCapabilities,
    #[serde(default)]
    pub upstream_reference: Option<UpstreamProvenance>,
}

/// License & provenance metadata when a plugin is ported from an OSS reference.
/// Ports are recorded honestly as **source-assisted derivatives**, never "clean-room".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProvenance {
    pub reference_name: String,
    pub upstream_license: String,
    #[serde(default = "default_true", alias = "clean_room_spec_only")]
    pub source_assisted_derivative: bool,
}

const fn default_true() -> bool {
    true
}

/// Structured diff shown to the user before activating or upgrading a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityDiff {
    pub plugin_id: String,
    pub is_new_plugin: bool,
    pub added_origins: Vec<String>,
    pub removed_origins: Vec<String>,
    pub added_network_hosts: Vec<String>,
    pub removed_network_hosts: Vec<String>,
    pub added_ui_slots: Vec<UiSlotKind>,
    pub removed_ui_slots: Vec<UiSlotKind>,
    pub storage_quota_delta_bytes: i64,
    pub dom_access_escalated: bool,
    pub clipboard_write_escalated: bool,
    pub has_broad_origins: bool,
    pub has_tab_navigation_egress: bool,
    pub has_composite_read_plus_egress: bool,
    pub requires_explicit_user_consent: bool,
    pub summary_lines: Vec<String>,
}

impl PluginManifest {
    /// Parses a `plugin.toml` string and validates all hard security invariants.
    pub fn from_toml_str(src: &str) -> Result<Self, ManifestError> {
        let manifest: Self = toml::from_str(src)?;
        manifest.validate_hard_security_invariants()?;
        Ok(manifest)
    }

    /// Serializes the manifest back to canonical TOML.
    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Enforces fail-closed ADR-0008 v2 Gate-0 invariants:
    /// - Valid lowercase plugin ID (`[a-z0-9-]`, 1..=64 chars)
    /// - `allow_cookie_access` MUST be `false`
    /// - `allow_password_field_access` MUST be `false`
    /// - Bounded Wasm memory (`1..=64 MiB`), fuel (`1..=100_000_000`), and alarms (`<= 10`)
    /// - Strict `match_origins` validation (no `<all_urls>`, `*://*/*`, internal schemes,
    ///   loopback/RFC1918/CGNAT/link-local/cloud-metadata, or banking/auth/health/gov origins)
    /// - Strict `network_allowlist` hostname validation (same public-host SSRF rules)
    pub fn validate_hard_security_invariants(&self) -> Result<(), ManifestError> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || self.id.starts_with('-')
            || self.id.ends_with('-')
        {
            return Err(ManifestError::InvalidId(self.id.clone()));
        }

        let cap = &self.capabilities;
        if cap.allow_cookie_access {
            return Err(ManifestError::SecurityInvariantViolation(
                "allow_cookie_access is permanently forbidden for forged plugins".to_owned(),
            ));
        }
        if cap.allow_password_field_access {
            return Err(ManifestError::SecurityInvariantViolation(
                "allow_password_field_access is permanently forbidden for forged plugins".to_owned(),
            ));
        }
        if cap.max_memory_bytes == 0 || cap.max_memory_bytes > MAX_MEMORY_BYTES_HARD_CAP {
            return Err(ManifestError::SecurityInvariantViolation(
                "max_memory_bytes must be within 1..=64 MiB".to_owned(),
            ));
        }
        if cap.max_fuel == 0 || cap.max_fuel > MAX_FUEL_HARD_CAP {
            return Err(ManifestError::SecurityInvariantViolation(
                "max_fuel must be within 1..=100_000_000".to_owned(),
            ));
        }
        if cap.max_alarms > MAX_ALARMS_PER_PLUGIN {
            return Err(ManifestError::SecurityInvariantViolation(format!(
                "max_alarms ({}) exceeds hard cap of {MAX_ALARMS_PER_PLUGIN}",
                cap.max_alarms
            )));
        }
        if cap.match_origins.len() > MAX_MATCH_ORIGINS {
            return Err(ManifestError::SecurityInvariantViolation(format!(
                "match_origins count ({}) exceeds limit of {MAX_MATCH_ORIGINS}",
                cap.match_origins.len()
            )));
        }
        for origin in &cap.match_origins {
            validate_match_origin_pattern(origin)
                .map_err(ManifestError::SecurityInvariantViolation)?;
        }
        for host in &cap.network_allowlist {
            validate_public_hostname(host).map_err(ManifestError::SecurityInvariantViolation)?;
        }
        Ok(())
    }

    /// Computes a structured [`CapabilityDiff`] for user review before activation/upgrade.
    #[must_use]
    pub fn diff_capabilities(old: Option<&Self>, new: &Self) -> CapabilityDiff {
        let old_origins: BTreeSet<String> = old
            .map(|m| m.capabilities.match_origins.iter().cloned().collect())
            .unwrap_or_default();
        let new_origins: BTreeSet<String> = new.capabilities.match_origins.iter().cloned().collect();

        let old_net: BTreeSet<String> = old
            .map(|m| m.capabilities.network_allowlist.iter().cloned().collect())
            .unwrap_or_default();
        let new_net: BTreeSet<String> = new
            .capabilities
            .network_allowlist
            .iter()
            .cloned()
            .collect();

        let old_ui: BTreeSet<UiSlotKind> = old
            .map(|m| m.capabilities.ui_slots.iter().copied().collect())
            .unwrap_or_default();
        let new_ui: BTreeSet<UiSlotKind> = new.capabilities.ui_slots.iter().copied().collect();

        let added_origins: Vec<String> = new_origins.difference(&old_origins).cloned().collect();
        let removed_origins: Vec<String> = old_origins.difference(&new_origins).cloned().collect();
        let added_network_hosts: Vec<String> = new_net.difference(&old_net).cloned().collect();
        let removed_network_hosts: Vec<String> = old_net.difference(&new_net).cloned().collect();
        let added_ui_slots: Vec<UiSlotKind> = new_ui.difference(&old_ui).copied().collect();
        let removed_ui_slots: Vec<UiSlotKind> = old_ui.difference(&new_ui).copied().collect();

        let old_quota = old
            .map(|m| m.capabilities.storage_quota_bytes as i64)
            .unwrap_or(0);
        let storage_quota_delta_bytes = new.capabilities.storage_quota_bytes as i64 - old_quota;

        let dom_access_escalated =
            new.capabilities.dom_access && !old.map(|m| m.capabilities.dom_access).unwrap_or(false);
        let clipboard_write_escalated = new.capabilities.allow_clipboard_write
            && !old
                .map(|m| m.capabilities.allow_clipboard_write)
                .unwrap_or(false);

        let has_broad_origins = new_origins.iter().any(|o| is_broad_origin_pattern(o));
        let has_tab_navigation_egress =
            new.capabilities.allow_tab_navigation || new.capabilities.allow_ui_links;
        let has_any_egress = !new_net.is_empty() || has_tab_navigation_egress;
        let has_browsing_read =
            new.capabilities.allow_tab_read || new.capabilities.allow_bookmarks_history_read;
        let has_composite_read_plus_egress = has_browsing_read && has_any_egress;

        let requires_explicit_user_consent = old.is_none()
            || !added_origins.is_empty()
            || !added_network_hosts.is_empty()
            || !added_ui_slots.is_empty()
            || dom_access_escalated
            || clipboard_write_escalated
            || has_tab_navigation_egress
            || has_composite_read_plus_egress
            || storage_quota_delta_bytes > 0;

        let mut summary_lines = Vec::new();
        if !added_origins.is_empty() {
            summary_lines.push(format!("+ Match origins: {}", added_origins.join(", ")));
        }
        if has_broad_origins {
            summary_lines.push(
                "WARNING: broad wildcard match_origins requested (review scope carefully)"
                    .to_owned(),
            );
        }
        if !has_any_egress {
            summary_lines.push("Network egress: NONE (zero-network lock)".to_owned());
        } else {
            if !added_network_hosts.is_empty() {
                summary_lines.push(format!(
                    "+ Network egress hosts (requires approval): {}",
                    added_network_hosts.join(", ")
                ));
            }
            if has_tab_navigation_egress {
                summary_lines.push(
                    "WARNING: Can navigate tabs to any URL (can send data anywhere)".to_owned(),
                );
            }
        }
        if has_composite_read_plus_egress {
            summary_lines.push(
                "HIGH RISK: combines browsing-data reads (tabs/history/bookmarks) with external egress"
                    .to_owned(),
            );
        }
        if !added_ui_slots.is_empty() {
            summary_lines.push(format!("+ UI chrome slots: {:?}", added_ui_slots));
        }
        if dom_access_escalated {
            summary_lines.push(
                "+ Plane A DOM script access on matched origins (page-equivalent trust)".to_owned(),
            );
        }
        if clipboard_write_escalated {
            summary_lines.push("+ Clipboard write access requested".to_owned());
        }
        summary_lines.push("Cookies & password fields: LOCKED (always denied)".to_owned());

        CapabilityDiff {
            plugin_id: new.id.clone(),
            is_new_plugin: old.is_none(),
            added_origins,
            removed_origins,
            added_network_hosts,
            removed_network_hosts,
            added_ui_slots,
            removed_ui_slots,
            storage_quota_delta_bytes,
            dom_access_escalated,
            clipboard_write_escalated,
            has_broad_origins,
            has_tab_navigation_egress,
            has_composite_read_plus_egress,
            requires_explicit_user_consent,
            summary_lines,
        }
    }
}

/// Validates a runtime `http-fetch::request-host-permission(hostname)` call (ADR-0008 v2 #188).
///
/// Enforces active user gesture, per-minute and per-session prompt rate limits, and the exact
/// same public-host SSRF denials as [`PluginManifest::validate_hard_security_invariants`].
pub fn validate_request_host_permission(
    hostname: &str,
    has_user_gesture: bool,
    prompts_in_last_minute: usize,
    prompts_in_session: usize,
) -> Result<(), ManifestError> {
    if !has_user_gesture {
        return Err(ManifestError::SecurityInvariantViolation(
            "request-host-permission requires an active user gesture".to_owned(),
        ));
    }
    if prompts_in_last_minute >= MAX_HOST_PROMPTS_PER_MINUTE {
        return Err(ManifestError::SecurityInvariantViolation(
            "request-host-permission rate limit exceeded (max 1 prompt per 60s)".to_owned(),
        ));
    }
    if prompts_in_session >= MAX_HOST_PROMPTS_PER_SESSION {
        return Err(ManifestError::SecurityInvariantViolation(
            "request-host-permission session limit exceeded (max 5 prompts per session)".to_owned(),
        ));
    }
    validate_public_hostname(hostname).map_err(ManifestError::SecurityInvariantViolation)
}

/// Validates a runtime `alarms::schedule` call: paused in `--safe-mode`, `<= 10` active alarms
/// per plugin, and repeating period `>= 60 s`.
pub fn validate_alarm_schedule(
    active_alarm_count: usize,
    safe_mode: bool,
    period_secs: Option<u64>,
) -> Result<(), ManifestError> {
    if safe_mode {
        return Err(ManifestError::SecurityInvariantViolation(
            "alarms are paused and cannot be scheduled in --safe-mode".to_owned(),
        ));
    }
    if active_alarm_count >= MAX_ALARMS_PER_PLUGIN {
        return Err(ManifestError::SecurityInvariantViolation(format!(
            "plugin exceeded maximum of {MAX_ALARMS_PER_PLUGIN} active alarms"
        )));
    }
    if let Some(period) = period_secs
        && period < MIN_ALARM_PERIOD_SECS
    {
        return Err(ManifestError::SecurityInvariantViolation(format!(
            "repeating alarm period ({period}s) must be at least {MIN_ALARM_PERIOD_SECS}s"
        )));
    }
    Ok(())
}

/// Validates a plugin-initiated `tabs::open-tab` / `tabs::update-url` URL (`http(s)` only).
pub fn validate_tab_navigation_url(raw: &str) -> Result<url::Url, ManifestError> {
    validate_navigation_url(raw).map_err(ManifestError::SecurityInvariantViolation)
}
