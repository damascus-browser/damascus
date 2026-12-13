//! Declarative `plugin.toml` manifest parser, default-deny zero-network &
//! zero-cookie/password security invariants, and structured `CapabilityDiff`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Default maximum linear memory granted to an ephemeral Wasm plugin (16 MiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Default CPU fuel budget granted per plugin invocation.
pub const DEFAULT_MAX_FUEL: u64 = 2_000_000;
/// Default per-plugin isolated KV storage quota (256 KiB).
pub const DEFAULT_STORAGE_QUOTA_BYTES: usize = 256 * 1024;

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
    /// Ephemeral Wasmtime sandbox (`.wasm` module/component).
    #[default]
    WasmEphemeral,
    /// Isolated-world stripped JS/CSS content script.
    IsolatedScript,
    /// Pure declarative CSS / URL rules (zero executable code).
    DeclarativeOnly,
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
/// zero cookie access, zero password-field access, and zero clipboard write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginCapabilities {
    /// Origins or host glob patterns where DOM/CSS access is permitted (e.g. `https://*.reddit.com`).
    pub match_origins: Vec<String>,
    /// Explicit network egress host allowlist. Default is EMPTY (zero network!).
    pub network_allowlist: Vec<String>,
    /// Declared browser chrome UI slots.
    pub ui_slots: Vec<UiSlotKind>,
    /// Isolated plugin KV storage cap in bytes.
    pub storage_quota_bytes: usize,
    /// Ephemeral Wasm memory cap in bytes.
    pub max_memory_bytes: usize,
    /// Ephemeral Wasm fuel cap per invocation.
    pub max_fuel: u64,
    /// Whether plugin may inject CSS into matched origins.
    pub inject_css: bool,
    /// Whether plugin may read/modify non-sensitive DOM on matched origins.
    pub dom_access: bool,
    /// Hard-locked to `false`: plugins are NEVER allowed to read cookies.
    pub allow_cookie_access: bool,
    /// Hard-locked to `false`: plugins are NEVER allowed to read password/credential inputs.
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
            inject_css: false,
            dom_access: false,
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

/// License & provenance metadata when a plugin is clean-room forged from an OSS reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProvenance {
    pub reference_name: String,
    pub upstream_license: String,
    pub clean_room_spec_only: bool,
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

    /// Enforces fail-closed invariants that cannot be bypassed by any prompt or manifest:
    /// - Valid lowercase plugin ID
    /// - `allow_cookie_access` MUST be `false`
    /// - `allow_password_field_access` MUST be `false`
    /// - No wildcard `*` host in `network_allowlist`
    /// - No cloud metadata / loopback SSRF hosts (`169.254.169.254`) in `network_allowlist`
    /// - Bounded Wasm memory (<= 64 MiB) and fuel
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
        if cap.max_memory_bytes == 0 || cap.max_memory_bytes > 64 * 1024 * 1024 {
            return Err(ManifestError::SecurityInvariantViolation(
                "max_memory_bytes must be within 1..=64 MiB".to_owned(),
            ));
        }
        if cap.max_fuel == 0 || cap.max_fuel > 100_000_000 {
            return Err(ManifestError::SecurityInvariantViolation(
                "max_fuel must be within 1..=100_000_000".to_owned(),
            ));
        }
        for host in &cap.network_allowlist {
            let h = host.trim().to_ascii_lowercase();
            if h.is_empty() || h.contains('*') || h == "0.0.0.0" {
                return Err(ManifestError::SecurityInvariantViolation(format!(
                    "wildcard or empty network_allowlist host '{host}' is forbidden"
                )));
            }
            if h == "localhost"
                || h.ends_with(".localhost")
                || h.ends_with(".local")
                || h == "169.254.169.254"
                || h == "metadata.google.internal"
                || h.starts_with("fd00:ec2")
            {
                return Err(ManifestError::SecurityInvariantViolation(format!(
                    "loopback, local, or cloud metadata host '{host}' is permanently blocked"
                )));
            }
            let ip_candidate = h
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&h);
            if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>()
                && is_forbidden_ip(ip)
            {
                return Err(ManifestError::SecurityInvariantViolation(format!(
                    "private, loopback, link-local, or non-global IP '{host}' is permanently blocked"
                )));
            }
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
        let storage_quota_delta_bytes =
            new.capabilities.storage_quota_bytes as i64 - old_quota;

        let dom_access_escalated =
            new.capabilities.dom_access && !old.map(|m| m.capabilities.dom_access).unwrap_or(false);
        let clipboard_write_escalated = new.capabilities.allow_clipboard_write
            && !old
                .map(|m| m.capabilities.allow_clipboard_write)
                .unwrap_or(false);

        let requires_explicit_user_consent = old.is_none()
            || !added_origins.is_empty()
            || !added_network_hosts.is_empty()
            || !added_ui_slots.is_empty()
            || dom_access_escalated
            || clipboard_write_escalated
            || storage_quota_delta_bytes > 0;

        let mut summary_lines = Vec::new();
        if !added_origins.is_empty() {
            summary_lines.push(format!("+ Match origins: {}", added_origins.join(", ")));
        }
        if added_network_hosts.is_empty() && new_net.is_empty() {
            summary_lines.push("Network egress: NONE (zero-network lock)".to_owned());
        } else if !added_network_hosts.is_empty() {
            summary_lines.push(format!(
                "+ Network egress hosts (requires approval): {}",
                added_network_hosts.join(", ")
            ));
        }
        if !added_ui_slots.is_empty() {
            summary_lines.push(format!("+ UI chrome slots: {:?}", added_ui_slots));
        }
        if dom_access_escalated {
            summary_lines.push("+ DOM access granted on matched origins".to_owned());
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
            requires_explicit_user_consent,
            summary_lines,
        }
    }
}

fn is_forbidden_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_forbidden_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
}
