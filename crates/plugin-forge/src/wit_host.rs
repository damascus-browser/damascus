//! Two-Plane WIT v2 Host Capability Runtime (ADR-0008 v2.1 §2.3 & §2.4).
//!
//! Enforces every Plane B host-call invariant deterministically in Rust:
//! - **Host-call KV (`kv_get` / `kv_set` / `kv_delete` / `kv_list_keys`):** `64 KiB` per-value
//!   cap + `manifest.capabilities.storage_quota_bytes` total quota.
//! - **Host-scheduled `alarms`:** `<= 10` active alarms per plugin, repeating period `>= 60 s`,
//!   automatically paused/suppressed in `--safe-mode`.
//! - **`tabs` navigation (`open_tab` / `update_url`):** requires `allow_tab_navigation`,
//!   strictly `http:` / `https:` via [`validate_tab_navigation_url`], and emits a structured
//!   [`TabNavigationAuditEvent`] for egress auditing.
//! - **`request_host_permission`:** requires active user gesture, rate-limited (`<= 1/60 s`,
//!   `<= 5/session`), and validates against `origin_policy::validate_public_hostname`.
//! - **Declarative `UiNodeV2` & anti-spoofing:** strips Unicode bidi/zero-width controls,
//!   rejects reserved browser headings/glyphs, validates `UiNodeV2::Link` (`http(s)` only),
//!   bounds `Table` dimensions, and attaches an immutable [`PluginAttributionHeader`].
//! - **Bidirectional bridge payload check:** `64 KiB` default (`256 KiB` declared), nesting
//!   depth `<= 16`, and `<= 10,000` JSON nodes.

use crate::manifest::{
    MAX_HOST_PROMPTS_PER_MINUTE, PluginManifest, validate_alarm_schedule,
    validate_request_host_permission, validate_tab_navigation_url,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Maximum bytes for a single WIT v2 `kv-set` value (`64 KiB`).
pub const MAX_KV_VALUE_BYTES: usize = 64 * 1024;
/// Maximum bytes for a single WIT v2 `kv-set` key.
pub const MAX_KV_KEY_BYTES: usize = 256;
/// Default Plane A <-> Plane B bridge payload cap (`64 KiB`).
pub const DEFAULT_BRIDGE_PAYLOAD_BYTES: usize = 64 * 1024;
/// Declared maximum Plane A <-> Plane B bridge payload cap (`256 KiB`).
pub const DECLARED_MAX_BRIDGE_PAYLOAD_BYTES: usize = 256 * 1024;
/// Maximum JSON nesting depth on bridge payloads.
pub const MAX_BRIDGE_JSON_DEPTH: usize = 16;
/// Maximum total JSON nodes on bridge payloads.
pub const MAX_BRIDGE_JSON_NODES: usize = 10_000;
/// Maximum columns in a declarative `UiNodeV2::Table`.
pub const MAX_UI_TABLE_COLS: usize = 8;
/// Maximum rows in a declarative `UiNodeV2::Table`.
pub const MAX_UI_TABLE_ROWS: usize = 200;
/// Maximum nodes in a single rendered plugin sidebar view.
pub const MAX_UI_SIDEBAR_NODES: usize = 128;

const RESERVED_SECURITY_HEADINGS: &[&str] = &[
    "privacy shield",
    "keepassxc",
    "approve",
    "passkey",
    "permission",
    "rustinet explorer security",
    "rust browser security",
];

const RESERVED_SECURITY_GLYPHS: &[char] = &['🛡', '🔒', '🔓', '🔑', '✅', '✔'];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WitV2Error {
    #[error("capability '{0}' not granted in plugin manifest")]
    CapabilityDenied(&'static str),
    #[error("invalid KV key or value: {0}")]
    InvalidKv(String),
    #[error("KV storage quota exceeded ({used} > {quota} bytes)")]
    KvQuotaExceeded { used: usize, quota: usize },
    #[error("alarm rejected: {0}")]
    AlarmRejected(String),
    #[error("tab navigation rejected: {0}")]
    NavigationRejected(String),
    #[error("host permission request rejected: {0}")]
    HostPermissionRejected(String),
    #[error("UI node rejected: {0}")]
    UiNodeRejected(String),
    #[error("bridge payload rejected: {0}")]
    BridgePayloadRejected(String),
}

/// Strips Unicode bidirectional override/isolate controls (`U+202A..=U+202E`, `U+2066..=U+2069`,
/// `U+200E..=U+200F`, `U+061C`) and zero-width characters (`U+200B..=U+200D`, `U+FEFF`).
#[must_use]
pub fn strip_bidi_and_zw_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect()
}

fn sanitize_plugin_ui_text(raw: &str, max_chars: usize) -> Result<String, WitV2Error> {
    let cleaned = strip_bidi_and_zw_controls(raw);
    if cleaned.chars().any(|c| RESERVED_SECURITY_GLYPHS.contains(&c)) {
        return Err(WitV2Error::UiNodeRejected(
            "reserved browser security glyph is forbidden in plugin UI text".to_owned(),
        ));
    }
    Ok(cleaned.chars().take(max_chars).collect())
}

/// Non-security badge tones permitted for plugin UI (danger/success are reserved for browser chrome).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UiBadgeTone {
    Neutral,
    Accent,
    Muted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiListItem {
    pub id: String,
    pub label: String,
    pub secondary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiTableData {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Declarative WIT v2 sidebar/panel widget node (ADR-0008 v2.1 Q6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum UiNodeV2 {
    Heading {
        text: String,
    },
    Text {
        text: String,
    },
    Badge {
        label: String,
        tone: UiBadgeTone,
    },
    Button {
        action_id: String,
        label: String,
    },
    Toggle {
        action_id: String,
        label: String,
        checked: bool,
    },
    TextInput {
        action_id: String,
        placeholder: String,
        value: String,
    },
    Link {
        label: String,
        url: String,
    },
    ListView {
        items: Vec<UiListItem>,
    },
    Collapsible {
        summary: String,
        lines: Vec<String>,
    },
    Table {
        data: UiTableData,
    },
    Progress {
        label: String,
        fraction: f32,
    },
    Divider,
}

/// Immutable install-time attribution header pinned above every plugin UI surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAttributionHeader {
    pub plugin_id: String,
    pub plugin_name: String,
    pub version: String,
    pub icon_sha256: Option<String>,
}

/// Sanitized, attributed declarative sidebar tree ready for GPUI rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginSidebarView {
    pub attribution: PluginAttributionHeader,
    pub title: String,
    pub nodes: Vec<UiNodeV2>,
}

/// One host-scheduled coalesced alarm (`<= 10` per plugin, `>= 60 s` repeating, paused in safe mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginAlarm {
    pub name: String,
    pub fire_at_epoch_ms: u64,
    pub period_secs: Option<u64>,
}

/// Kind of plugin-initiated navigation/egress event recorded for auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabNavOp {
    OpenTab,
    UpdateUrl,
    SidebarLink,
}

/// Structured audit log entry emitted on every plugin tab navigation or sidebar link render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabNavigationAuditEvent {
    pub plugin_id: String,
    pub op: TabNavOp,
    pub target_url: String,
}

/// Outcome of a `request_host_permission` call after passing gesture, rate, and SSRF checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPermissionPromptSpec {
    pub plugin_id: String,
    pub hostname: String,
    pub reason: String,
}

/// Validates a Plane A <-> Plane B JSON payload before deserialization (`64 KiB` default /
/// `256 KiB` declared, nesting depth `<= 16`, total JSON nodes `<= 10,000`).
pub fn validate_bridge_payload(
    raw_json: &str,
    declared_large_payload: bool,
) -> Result<serde_json::Value, WitV2Error> {
    let cap = if declared_large_payload {
        DECLARED_MAX_BRIDGE_PAYLOAD_BYTES
    } else {
        DEFAULT_BRIDGE_PAYLOAD_BYTES
    };
    if raw_json.len() > cap {
        return Err(WitV2Error::BridgePayloadRejected(format!(
            "payload size {} exceeds {} byte cap",
            raw_json.len(),
            cap
        )));
    }
    // Pre-serde bracket nesting scan so deeply nested inputs never reach serde recursion.
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for b in raw_json.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_BRIDGE_JSON_DEPTH {
                    return Err(WitV2Error::BridgePayloadRejected(format!(
                        "JSON nesting depth exceeds {MAX_BRIDGE_JSON_DEPTH}"
                    )));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    let val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| WitV2Error::BridgePayloadRejected(format!("invalid JSON: {e}")))?;
    let mut nodes: usize = 0;
    count_json_nodes(&val, &mut nodes)?;
    Ok(val)
}

fn count_json_nodes(val: &serde_json::Value, nodes: &mut usize) -> Result<(), WitV2Error> {
    *nodes += 1;
    if *nodes > MAX_BRIDGE_JSON_NODES {
        return Err(WitV2Error::BridgePayloadRejected(format!(
            "JSON node count exceeds {MAX_BRIDGE_JSON_NODES}"
        )));
    }
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                count_json_nodes(item, nodes)?;
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                count_json_nodes(v, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Host-side WIT v2 capability enforcer for one installed plugin.
#[derive(Debug)]
pub struct WitV2HostState {
    manifest: PluginManifest,
    attribution: PluginAttributionHeader,
    safe_mode: bool,
    kv: BTreeMap<String, String>,
    alarms: BTreeMap<String, PluginAlarm>,
    sidebar: Option<PluginSidebarView>,
    nav_audit_log: Vec<TabNavigationAuditEvent>,
    host_prompt_timestamps: Vec<Instant>,
    session_host_prompts: usize,
    runtime_allowed_hosts: Vec<String>,
}

impl WitV2HostState {
    /// Creates a new host capability controller for `manifest`.
    pub fn new(manifest: PluginManifest, safe_mode: bool) -> Result<Self, WitV2Error> {
        manifest
            .validate_hard_security_invariants()
            .map_err(|e| WitV2Error::BridgePayloadRejected(e.to_string()))?;
        let attribution = PluginAttributionHeader {
            plugin_id: manifest.id.clone(),
            plugin_name: strip_bidi_and_zw_controls(&manifest.name),
            version: manifest.version.clone(),
            icon_sha256: None,
        };
        Ok(Self {
            manifest,
            attribution,
            safe_mode,
            kv: BTreeMap::new(),
            alarms: BTreeMap::new(),
            sidebar: None,
            nav_audit_log: Vec::new(),
            host_prompt_timestamps: Vec::new(),
            session_host_prompts: 0,
            runtime_allowed_hosts: Vec::new(),
        })
    }

    pub fn set_safe_mode(&mut self, safe_mode: bool) {
        self.safe_mode = safe_mode;
    }

    #[must_use]
    pub const fn safe_mode(&self) -> bool {
        self.safe_mode
    }

    #[must_use]
    pub fn attribution(&self) -> &PluginAttributionHeader {
        &self.attribution
    }

    #[must_use]
    pub fn sidebar(&self) -> Option<&PluginSidebarView> {
        self.sidebar.as_ref()
    }

    #[must_use]
    pub fn nav_audit_log(&self) -> &[TabNavigationAuditEvent] {
        &self.nav_audit_log
    }

    // ---- Host-call KV storage (64 KiB single-value cap + total storage_quota_bytes) ----

    #[must_use]
    pub fn kv_get(&self, key: &str) -> Option<&str> {
        self.kv.get(key).map(String::as_str)
    }

    pub fn kv_set(&mut self, key: &str, value: &str) -> Result<(), WitV2Error> {
        if key.is_empty() || key.len() > MAX_KV_KEY_BYTES {
            return Err(WitV2Error::InvalidKv(format!(
                "key length must be 1..={MAX_KV_KEY_BYTES}"
            )));
        }
        if value.len() > MAX_KV_VALUE_BYTES {
            return Err(WitV2Error::InvalidKv(format!(
                "value size {} exceeds {MAX_KV_VALUE_BYTES} byte single-value cap",
                value.len()
            )));
        }
        let current: usize = self.kv.iter().map(|(k, v)| k.len() + v.len()).sum();
        let existing = self.kv.get(key).map(|v| key.len() + v.len()).unwrap_or(0);
        let next = current - existing + key.len() + value.len();
        let quota = self.manifest.capabilities.storage_quota_bytes;
        if next > quota {
            return Err(WitV2Error::KvQuotaExceeded { used: next, quota });
        }
        self.kv.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    pub fn kv_delete(&mut self, key: &str) -> bool {
        self.kv.remove(key).is_some()
    }

    #[must_use]
    pub fn kv_list_keys(&self, prefix: Option<&str>) -> Vec<String> {
        self.kv
            .keys()
            .filter(|k| prefix.is_none_or(|p| k.starts_with(p)))
            .cloned()
            .collect()
    }

    // ---- Host-scheduled Alarms (<= 10/plugin, >= 60s repeating, paused in safe mode) ----

    pub fn schedule_alarm(
        &mut self,
        name: &str,
        delay_secs: u64,
        period_secs: Option<u64>,
        now_epoch_ms: u64,
    ) -> Result<PluginAlarm, WitV2Error> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(WitV2Error::AlarmRejected(
                "alarm name must be 1..=64 characters".to_owned(),
            ));
        }
        let existing = self.alarms.contains_key(trimmed);
        let effective_count = if existing {
            self.alarms.len().saturating_sub(1)
        } else {
            self.alarms.len()
        };
        if self.manifest.capabilities.max_alarms > 0
            && effective_count >= self.manifest.capabilities.max_alarms
        {
            return Err(WitV2Error::AlarmRejected(format!(
                "exceeded manifest max_alarms ({})",
                self.manifest.capabilities.max_alarms
            )));
        }
        validate_alarm_schedule(effective_count, self.safe_mode, period_secs)
            .map_err(|e| WitV2Error::AlarmRejected(e.to_string()))?;

        let alarm = PluginAlarm {
            name: trimmed.to_owned(),
            fire_at_epoch_ms: now_epoch_ms.saturating_add(delay_secs.saturating_mul(1000)),
            period_secs,
        };
        self.alarms.insert(trimmed.to_owned(), alarm.clone());
        Ok(alarm)
    }

    pub fn clear_alarm(&mut self, name: &str) -> bool {
        self.alarms.remove(name.trim()).is_some()
    }

    /// Returns alarms due at `now_epoch_ms`. Always returns empty while `--safe-mode` is active!
    #[must_use]
    pub fn due_alarms(&self, now_epoch_ms: u64) -> Vec<PluginAlarm> {
        if self.safe_mode {
            return Vec::new();
        }
        self.alarms
            .values()
            .filter(|a| a.fire_at_epoch_ms <= now_epoch_ms)
            .cloned()
            .collect()
    }

    // ---- Tabs navigation (http(s) only + egress audit event) ----

    pub fn open_tab(&mut self, raw_url: &str) -> Result<String, WitV2Error> {
        self.validate_and_audit_nav(TabNavOp::OpenTab, raw_url)
    }

    pub fn update_url(&mut self, raw_url: &str) -> Result<String, WitV2Error> {
        self.validate_and_audit_nav(TabNavOp::UpdateUrl, raw_url)
    }

    fn validate_and_audit_nav(&mut self, op: TabNavOp, raw_url: &str) -> Result<String, WitV2Error> {
        if !self.manifest.capabilities.allow_tab_navigation {
            return Err(WitV2Error::CapabilityDenied("allow_tab_navigation"));
        }
        let parsed = validate_tab_navigation_url(raw_url)
            .map_err(|e| WitV2Error::NavigationRejected(e.to_string()))?;
        let normalized = parsed.to_string();
        self.nav_audit_log.push(TabNavigationAuditEvent {
            plugin_id: self.manifest.id.clone(),
            op,
            target_url: normalized.clone(),
        });
        Ok(normalized)
    }

    // ---- Runtime request-host-permission (gesture + rate limit + public-host SSRF check) ----

    pub fn request_host_permission(
        &mut self,
        hostname: &str,
        reason: &str,
        has_user_gesture: bool,
        now: Instant,
    ) -> Result<HostPermissionPromptSpec, WitV2Error> {
        self.host_prompt_timestamps
            .retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(60));
        let recent_count = self.host_prompt_timestamps.len();
        validate_request_host_permission(
            hostname,
            has_user_gesture,
            recent_count,
            self.session_host_prompts,
        )
        .map_err(|e| WitV2Error::HostPermissionRejected(e.to_string()))?;
        debug_assert!(recent_count < MAX_HOST_PROMPTS_PER_MINUTE);

        self.host_prompt_timestamps.push(now);
        self.session_host_prompts += 1;

        Ok(HostPermissionPromptSpec {
            plugin_id: self.manifest.id.clone(),
            hostname: hostname.trim().to_ascii_lowercase(),
            reason: strip_bidi_and_zw_controls(reason)
                .chars()
                .take(200)
                .collect(),
        })
    }

    /// Records a user's explicit approval of a previously validated host prompt.
    pub fn grant_runtime_host(&mut self, hostname: &str) {
        let h = hostname.trim().to_ascii_lowercase();
        if !self.runtime_allowed_hosts.contains(&h) {
            self.runtime_allowed_hosts.push(h);
        }
    }

    #[must_use]
    pub fn is_host_allowed(&self, hostname: &str) -> bool {
        self.manifest
            .capabilities
            .network_allowlist
            .iter()
            .chain(&self.runtime_allowed_hosts)
            .any(|h| h.eq_ignore_ascii_case(hostname))
    }

    // ---- Declarative UiNodeV2 sidebar sanitization & attribution ----

    pub fn render_sidebar(
        &mut self,
        title: &str,
        nodes: Vec<UiNodeV2>,
    ) -> Result<PluginSidebarView, WitV2Error> {
        if nodes.len() > MAX_UI_SIDEBAR_NODES {
            return Err(WitV2Error::UiNodeRejected(format!(
                "sidebar node count {} exceeds cap of {MAX_UI_SIDEBAR_NODES}",
                nodes.len()
            )));
        }
        let clean_title = sanitize_plugin_ui_text(title, 80)?;
        check_reserved_heading(&clean_title)?;

        let mut clean_nodes = Vec::with_capacity(nodes.len());
        for node in nodes {
            clean_nodes.push(self.sanitize_ui_node(node)?);
        }

        let view = PluginSidebarView {
            attribution: self.attribution.clone(),
            title: clean_title,
            nodes: clean_nodes,
        };
        self.sidebar = Some(view.clone());
        Ok(view)
    }

    fn sanitize_ui_node(&mut self, node: UiNodeV2) -> Result<UiNodeV2, WitV2Error> {
        match node {
            UiNodeV2::Heading { text } => {
                let clean = sanitize_plugin_ui_text(&text, 120)?;
                check_reserved_heading(&clean)?;
                Ok(UiNodeV2::Heading { text: clean })
            }
            UiNodeV2::Text { text } => Ok(UiNodeV2::Text {
                text: sanitize_plugin_ui_text(&text, 1024)?,
            }),
            UiNodeV2::Badge { label, tone } => Ok(UiNodeV2::Badge {
                label: sanitize_plugin_ui_text(&label, 48)?,
                tone,
            }),
            UiNodeV2::Button { action_id, label } => Ok(UiNodeV2::Button {
                action_id: sanitize_plugin_ui_text(&action_id, 64)?,
                label: sanitize_plugin_ui_text(&label, 64)?,
            }),
            UiNodeV2::Toggle {
                action_id,
                label,
                checked,
            } => Ok(UiNodeV2::Toggle {
                action_id: sanitize_plugin_ui_text(&action_id, 64)?,
                label: sanitize_plugin_ui_text(&label, 80)?,
                checked,
            }),
            UiNodeV2::TextInput {
                action_id,
                placeholder,
                value,
            } => Ok(UiNodeV2::TextInput {
                action_id: sanitize_plugin_ui_text(&action_id, 64)?,
                placeholder: sanitize_plugin_ui_text(&placeholder, 80)?,
                value: sanitize_plugin_ui_text(&value, 512)?,
            }),
            UiNodeV2::Link { label, url } => {
                if !self.manifest.capabilities.allow_ui_links {
                    return Err(WitV2Error::CapabilityDenied("allow_ui_links"));
                }
                let parsed = validate_tab_navigation_url(&url)
                    .map_err(|e| WitV2Error::NavigationRejected(e.to_string()))?;
                let normalized = parsed.to_string();
                self.nav_audit_log.push(TabNavigationAuditEvent {
                    plugin_id: self.manifest.id.clone(),
                    op: TabNavOp::SidebarLink,
                    target_url: normalized.clone(),
                });
                Ok(UiNodeV2::Link {
                    label: sanitize_plugin_ui_text(&label, 120)?,
                    url: normalized,
                })
            }
            UiNodeV2::ListView { items } => {
                if items.len() > 200 {
                    return Err(WitV2Error::UiNodeRejected(
                        "ListView exceeds 200 items".to_owned(),
                    ));
                }
                let mut clean_items = Vec::with_capacity(items.len());
                for item in items {
                    clean_items.push(UiListItem {
                        id: sanitize_plugin_ui_text(&item.id, 64)?,
                        label: sanitize_plugin_ui_text(&item.label, 120)?,
                        secondary: item
                            .secondary
                            .map(|s| sanitize_plugin_ui_text(&s, 160))
                            .transpose()?,
                    });
                }
                Ok(UiNodeV2::ListView { items: clean_items })
            }
            UiNodeV2::Collapsible { summary, lines } => {
                if lines.len() > 64 {
                    return Err(WitV2Error::UiNodeRejected(
                        "Collapsible exceeds 64 lines".to_owned(),
                    ));
                }
                let clean_summary = sanitize_plugin_ui_text(&summary, 120)?;
                check_reserved_heading(&clean_summary)?;
                let mut clean_lines = Vec::with_capacity(lines.len());
                for line in lines {
                    clean_lines.push(sanitize_plugin_ui_text(&line, 256)?);
                }
                Ok(UiNodeV2::Collapsible {
                    summary: clean_summary,
                    lines: clean_lines,
                })
            }
            UiNodeV2::Table { data } => {
                if data.headers.len() > MAX_UI_TABLE_COLS || data.rows.len() > MAX_UI_TABLE_ROWS {
                    return Err(WitV2Error::UiNodeRejected(format!(
                        "Table exceeds {MAX_UI_TABLE_COLS} cols x {MAX_UI_TABLE_ROWS} rows"
                    )));
                }
                let mut headers = Vec::with_capacity(data.headers.len());
                for h in data.headers {
                    headers.push(sanitize_plugin_ui_text(&h, 64)?);
                }
                let mut rows = Vec::with_capacity(data.rows.len());
                for row in data.rows {
                    if row.len() > MAX_UI_TABLE_COLS {
                        return Err(WitV2Error::UiNodeRejected(format!(
                            "Table row exceeds {MAX_UI_TABLE_COLS} cols"
                        )));
                    }
                    let mut clean_row = Vec::with_capacity(row.len());
                    for cell in row {
                        clean_row.push(sanitize_plugin_ui_text(&cell, 160)?);
                    }
                    rows.push(clean_row);
                }
                Ok(UiNodeV2::Table {
                    data: UiTableData { headers, rows },
                })
            }
            UiNodeV2::Progress { label, fraction } => Ok(UiNodeV2::Progress {
                label: sanitize_plugin_ui_text(&label, 80)?,
                fraction: if fraction.is_finite() {
                    fraction.clamp(0.0, 1.0)
                } else {
                    0.0
                },
            }),
            UiNodeV2::Divider => Ok(UiNodeV2::Divider),
        }
    }
}

fn check_reserved_heading(heading: &str) -> Result<(), WitV2Error> {
    let lower = heading.trim().to_ascii_lowercase();
    if RESERVED_SECURITY_HEADINGS
        .iter()
        .any(|r| lower == *r || lower.starts_with(r))
    {
        return Err(WitV2Error::UiNodeRejected(format!(
            "heading '{heading}' collides with a reserved browser security surface"
        )));
    }
    Ok(())
}
