//! Privileged `GM_*` / `GM.*` Rust IPC handler (`@connect` + SSRF-enforced
//! `GM_xmlhttpRequest`, `GM_addStyle`, `GM_registerMenuCommand`, `GM_setClipboard`,
//! `GM_notification`, `GM_info`, KV mutations) and CSP-immune isolated JS world
//! runtime preamble builder with strict least-privilege grant gating and safe
//! structured-clone `unsafeWindow` isolation.

use crate::metadata::{GmGrant, ParsedUserscript, UserscriptMetadata};
use crate::storage::{StorageError, UserscriptStorage};
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("userscript '{script_id}' was not granted '{grant}'")]
    GrantDenied { script_id: String, grant: String },
    #[error("GM_xmlhttpRequest blocked by SSRF protection for target '{url}': {reason}")]
    SsrfBlocked { url: String, reason: String },
    #[error("GM_xmlhttpRequest target host '{host}' not permitted by @connect or user consent")]
    ConnectDenied { host: String, requires_user_consent: bool },
    #[error("invalid URL '{0}'")]
    InvalidUrl(String),
    #[error("unknown @resource name '{0}'")]
    UnknownResource(String),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("network transport error: {0}")]
    Transport(String),
}

/// Outbound HTTP request submitted by a userscript via `GM_xmlhttpRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GmXhrRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// HTTP response returned to a userscript from `GM_xmlhttpRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GmXhrResponse {
    pub status: u16,
    pub final_url: String,
    pub response_headers: BTreeMap<String, String>,
    pub response_text: String,
}

/// Registered menu command entry for browser chrome / popup UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredMenuCommand {
    pub command_id: String,
    pub script_id: String,
    pub caption: String,
    pub access_key: Option<String>,
}

/// Sanitized desktop/chrome notification emitted by `GM_notification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmNotificationEvent {
    pub script_id: String,
    pub title: String,
    pub text: String,
    pub silent: bool,
}

/// Typed privileged IPC calls from an isolated userscript world to the Rust broker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GmBridgeRequest {
    GetValue {
        key: String,
        default_value: Option<serde_json::Value>,
    },
    SetValue {
        key: String,
        value: serde_json::Value,
    },
    DeleteValue {
        key: String,
    },
    ListValues,
    XmlHttpRequest {
        page_origin: String,
        request: GmXhrRequest,
    },
    AddStyle {
        css: String,
    },
    RegisterMenuCommand {
        caption: String,
        access_key: Option<String>,
    },
    UnregisterMenuCommand {
        command_id: String,
    },
    SetClipboard {
        data: String,
        mime_type: Option<String>,
    },
    Notification {
        title: String,
        text: String,
        silent: bool,
    },
    GetResourceText {
        name: String,
    },
    GetResourceUrl {
        name: String,
    },
    GetInfo,
}

/// Typed response returned to the isolated userscript world / browser shell.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GmBridgeResponse {
    Value {
        value: serde_json::Value,
    },
    Bool {
        ok: bool,
    },
    Keys {
        keys: Vec<String>,
    },
    Xhr(GmXhrResponse),
    StyleInjected {
        css: String,
    },
    MenuCommandRegistered {
        command_id: String,
    },
    ClipboardWritten {
        bytes: usize,
    },
    NotificationQueued(GmNotificationEvent),
    ResourceText {
        text: String,
    },
    ResourceUrl {
        data_url: String,
    },
    Info(serde_json::Value),
}

/// Security policy governing `GM_xmlhttpRequest` SSRF & `@connect` checks.
#[derive(Debug, Clone, Default)]
pub struct GmBridgePolicy {
    /// Per-script user-approved hosts (required for `@connect *` or undeclared hosts).
    pub user_approved_hosts: BTreeMap<String, BTreeSet<String>>,
    /// Strictly `false` in production; may be enabled only by loopback unit tests.
    pub allow_loopback_for_testing: bool,
}

impl GmBridgePolicy {
    pub fn approve_host(&mut self, script_id: impl Into<String>, host: impl Into<String>) {
        self.user_approved_hosts
            .entry(script_id.into())
            .or_default()
            .insert(host.into().to_ascii_lowercase());
    }
}

/// Validates a `GM_xmlhttpRequest` destination against SSRF hard blocks and `@connect`.
pub fn validate_connect_target(
    target_url: &str,
    page_origin: &str,
    meta: &UserscriptMetadata,
    policy: &GmBridgePolicy,
) -> std::result::Result<Url, BridgeError> {
    let parsed = Url::parse(target_url).map_err(|_| BridgeError::InvalidUrl(target_url.to_owned()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BridgeError::SsrfBlocked {
            url: target_url.to_owned(),
            reason: format!("disallowed scheme '{}'", parsed.scheme()),
        });
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| BridgeError::InvalidUrl(target_url.to_owned()))?
        .to_ascii_lowercase();
    let host_unbracketed = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&raw_host);

    // 1. Hard SSRF blocks (cloud metadata, loopback, RFC1918, link-local, CGNAT, ULA).
    let is_cloud_metadata = host_unbracketed == "169.254.169.254"
        || host_unbracketed == "metadata.google.internal"
        || host_unbracketed.starts_with("fd00:ec2");
    if is_cloud_metadata {
        return Err(BridgeError::SsrfBlocked {
            url: target_url.to_owned(),
            reason: format!("cloud metadata host '{raw_host}' is permanently blocked"),
        });
    }

    let is_local_name = host_unbracketed == "localhost"
        || host_unbracketed.ends_with(".localhost")
        || host_unbracketed.ends_with(".local");
    if is_local_name && !policy.allow_loopback_for_testing {
        return Err(BridgeError::SsrfBlocked {
            url: target_url.to_owned(),
            reason: format!("loopback/local host '{raw_host}' is blocked by SSRF policy"),
        });
    }

    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        let is_loopback = ip.is_loopback()
            || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
        if is_loopback {
            if !policy.allow_loopback_for_testing {
                return Err(BridgeError::SsrfBlocked {
                    url: target_url.to_owned(),
                    reason: format!("loopback IP '{raw_host}' is blocked by SSRF policy"),
                });
            }
        } else if is_forbidden_non_loopback_ip(ip) {
            return Err(BridgeError::SsrfBlocked {
                url: target_url.to_owned(),
                reason: format!("private/link-local/non-global IP '{raw_host}' is blocked by SSRF policy"),
            });
        }
    }

    // 2. Enforce `@connect` rules + explicit user consent.
    let approved_for_script = policy.user_approved_hosts.get(&meta.script_id);
    if approved_for_script.is_some_and(|set| set.contains(host_unbracketed)) {
        return Ok(parsed);
    }

    let page_host = Url::parse(page_origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));

    let mut has_wildcard = false;
    for rule in &meta.connects {
        let r = rule.trim().to_ascii_lowercase();
        if r == "*" {
            has_wildcard = true;
            continue;
        }
        if r == "self" {
            if page_host.as_deref() == Some(host_unbracketed) {
                return Ok(parsed);
            }
            continue;
        }
        if host_unbracketed == r
            || (host_unbracketed.ends_with(&r)
                && host_unbracketed
                    .as_bytes()
                    .get(host_unbracketed.len() - r.len() - 1)
                    == Some(&b'.'))
        {
            return Ok(parsed);
        }
    }

    // Even `@connect *` fails closed until the user explicitly approves the target host!
    Err(BridgeError::ConnectDenied {
        host: host_unbracketed.to_owned(),
        requires_user_consent: has_wildcard || meta.connects.is_empty(),
    })
}

fn is_forbidden_non_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_non_loopback_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_non_loopback_v4(mapped);
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_forbidden_non_loopback_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
}

/// Debounce window before in-memory `GM_setValue` / `GM_deleteValue` mutations are persisted to
/// SQLite on a background Tokio task (never on the `GM_*` hot path or the GPUI UI thread).
pub const KV_FLUSH_DEBOUNCE_MS: u64 = 250;

#[derive(Debug, Clone)]
enum KvOp {
    Set {
        script_id: String,
        key: String,
        value: serde_json::Value,
    },
    Delete {
        script_id: String,
        key: String,
    },
}

/// Write-behind per-script KV cache: reads/writes are served from memory; SQLite persistence is
/// debounced and ordered so `GM_setValue` bursts cost a single transaction-sized flush.
#[derive(Debug, Default)]
struct KvState {
    maps: HashMap<String, BTreeMap<String, serde_json::Value>>,
    pending: Vec<KvOp>,
    flush_scheduled: bool,
}

/// Applies queued KV mutations (in order) to SQLite. Returns the number of failed operations.
fn flush_kv_state(storage: &Arc<Mutex<UserscriptStorage>>, kv: &Arc<Mutex<KvState>>) -> usize {
    let ops = match kv.lock() {
        Ok(mut st) => {
            st.flush_scheduled = false;
            std::mem::take(&mut st.pending)
        }
        Err(_) => return 1,
    };
    if ops.is_empty() {
        return 0;
    }
    let Ok(store) = storage.lock() else {
        return ops.len();
    };
    let mut failures = 0;
    for op in ops {
        let res = match &op {
            KvOp::Set {
                script_id,
                key,
                value,
            } => store.gm_set_value(script_id, key, value),
            KvOp::Delete { script_id, key } => store.gm_delete_value(script_id, key).map(|_| ()),
        };
        if res.is_err() {
            failures += 1;
        }
    }
    failures
}

/// Stateful Rust-side `GM_*` IPC bridge handler wired to [`UserscriptStorage`].
pub struct GmBridge {
    storage: Arc<Mutex<UserscriptStorage>>,
    kv: Arc<Mutex<KvState>>,
    policy: Arc<Mutex<GmBridgePolicy>>,
    menu_commands: Arc<Mutex<Vec<RegisteredMenuCommand>>>,
    clipboard_log: Arc<Mutex<Vec<String>>>,
    notifications: Arc<Mutex<Vec<GmNotificationEvent>>>,
}

impl std::fmt::Debug for GmBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GmBridge").finish()
    }
}

impl GmBridge {
    #[must_use]
    pub fn new(storage: Arc<Mutex<UserscriptStorage>>, policy: GmBridgePolicy) -> Self {
        Self {
            storage,
            kv: Arc::new(Mutex::new(KvState::default())),
            policy: Arc::new(Mutex::new(policy)),
            menu_commands: Arc::new(Mutex::new(Vec::new())),
            clipboard_log: Arc::new(Mutex::new(Vec::new())),
            notifications: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn approve_connect_host(&self, script_id: &str, host: &str) {
        if let Ok(mut p) = self.policy.lock() {
            p.approve_host(script_id, host);
        }
    }

    /// Ensures `script_id`'s KV map is resident in memory (one SQLite read on first touch).
    fn kv_ensure_loaded(&self, script_id: &str) -> std::result::Result<(), BridgeError> {
        let resident = self
            .kv
            .lock()
            .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
            .maps
            .contains_key(script_id);
        if resident {
            return Ok(());
        }
        let snapshot = self
            .storage
            .lock()
            .map_err(|_| BridgeError::Transport("storage mutex poisoned".to_owned()))?
            .export_sync_snapshot(script_id)?;
        self.kv
            .lock()
            .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
            .maps
            .entry(script_id.to_owned())
            .or_insert(snapshot);
        Ok(())
    }

    /// Returns the live (memory-first, includes unflushed writes) KV snapshot for `script_id`.
    pub fn kv_snapshot(
        &self,
        script_id: &str,
    ) -> std::result::Result<BTreeMap<String, serde_json::Value>, BridgeError> {
        self.kv_ensure_loaded(script_id)?;
        let st = self
            .kv
            .lock()
            .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?;
        Ok(st.maps.get(script_id).cloned().unwrap_or_default())
    }

    /// Drops cached + pending KV state for `script_id` (call after uninstall / external clear).
    pub fn invalidate_kv(&self, script_id: &str) {
        if let Ok(mut st) = self.kv.lock() {
            st.maps.remove(script_id);
            st.pending.retain(|op| match op {
                KvOp::Set { script_id: s, .. } | KvOp::Delete { script_id: s, .. } => s != script_id,
            });
        }
    }

    /// Synchronously persists all queued KV mutations (shutdown / tests). Returns failed-op count.
    pub fn flush_kv_blocking(&self) -> usize {
        flush_kv_state(&self.storage, &self.kv)
    }

    /// Number of KV mutations queued but not yet persisted to SQLite.
    #[must_use]
    pub fn kv_pending_len(&self) -> usize {
        self.kv.lock().map(|st| st.pending.len()).unwrap_or(0)
    }

    fn kv_queue(&self, op: KvOp) -> std::result::Result<(), BridgeError> {
        let schedule = {
            let mut st = self
                .kv
                .lock()
                .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?;
            st.pending.push(op);
            let first = !st.flush_scheduled;
            st.flush_scheduled = true;
            first
        };
        if !schedule {
            return Ok(());
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let storage = Arc::clone(&self.storage);
            let kv = Arc::clone(&self.kv);
            handle.spawn(async move {
                tokio::time::sleep(Duration::from_millis(KV_FLUSH_DEBOUNCE_MS)).await;
                let failures = flush_kv_state(&storage, &kv);
                if failures > 0 {
                    tracing::warn!(failures, "userscript KV background flush had failures");
                }
            });
        } else {
            // No async runtime (unit tests / CLI): persist immediately.
            flush_kv_state(&self.storage, &self.kv);
        }
        Ok(())
    }

    #[must_use]
    pub fn menu_commands(&self) -> Vec<RegisteredMenuCommand> {
        self.menu_commands
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn clipboard_history(&self) -> Vec<String> {
        self.clipboard_log
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn notifications(&self) -> Vec<GmNotificationEvent> {
        self.notifications
            .lock()
            .map(|n| n.clone())
            .unwrap_or_default()
    }

    /// Dispatches a privileged `GM_*` IPC request after verifying the script's `@grant`s.
    pub async fn handle(
        &self,
        meta: &UserscriptMetadata,
        req: GmBridgeRequest,
    ) -> std::result::Result<GmBridgeResponse, BridgeError> {
        match req {
            GmBridgeRequest::GetValue { key, default_value } => {
                require_grant(meta, &GmGrant::GetValue)?;
                self.kv_ensure_loaded(&meta.script_id)?;
                let val = self
                    .kv
                    .lock()
                    .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
                    .maps
                    .get(&meta.script_id)
                    .and_then(|m| m.get(&key).cloned());
                Ok(GmBridgeResponse::Value {
                    value: val
                        .or(default_value)
                        .unwrap_or(serde_json::Value::Null),
                })
            }
            GmBridgeRequest::SetValue { key, value } => {
                require_grant(meta, &GmGrant::SetValue)?;
                self.kv_ensure_loaded(&meta.script_id)?;
                self.kv
                    .lock()
                    .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
                    .maps
                    .entry(meta.script_id.clone())
                    .or_default()
                    .insert(key.clone(), value.clone());
                self.kv_queue(KvOp::Set {
                    script_id: meta.script_id.clone(),
                    key,
                    value,
                })?;
                Ok(GmBridgeResponse::Bool { ok: true })
            }
            GmBridgeRequest::DeleteValue { key } => {
                require_grant(meta, &GmGrant::DeleteValue)?;
                self.kv_ensure_loaded(&meta.script_id)?;
                let ok = self
                    .kv
                    .lock()
                    .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
                    .maps
                    .get_mut(&meta.script_id)
                    .is_some_and(|m| m.remove(&key).is_some());
                if ok {
                    self.kv_queue(KvOp::Delete {
                        script_id: meta.script_id.clone(),
                        key,
                    })?;
                }
                Ok(GmBridgeResponse::Bool { ok })
            }
            GmBridgeRequest::ListValues => {
                require_grant(meta, &GmGrant::ListValues)?;
                self.kv_ensure_loaded(&meta.script_id)?;
                let keys = self
                    .kv
                    .lock()
                    .map_err(|_| BridgeError::Transport("kv mutex poisoned".to_owned()))?
                    .maps
                    .get(&meta.script_id)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                Ok(GmBridgeResponse::Keys { keys })
            }
            GmBridgeRequest::XmlHttpRequest {
                page_origin,
                request,
            } => {
                require_grant(meta, &GmGrant::XmlHttpRequest)?;
                let policy_snapshot = self
                    .policy
                    .lock()
                    .map_err(|_| BridgeError::Transport("policy mutex poisoned".to_owned()))?
                    .clone();
                let validated_url =
                    validate_connect_target(&request.url, &page_origin, meta, &policy_snapshot)?;
                let resp = execute_http_request(
                    &validated_url,
                    &request,
                    policy_snapshot.allow_loopback_for_testing,
                )
                .await?;
                Ok(GmBridgeResponse::Xhr(resp))
            }
            GmBridgeRequest::AddStyle { css } => {
                require_grant(meta, &GmGrant::AddStyle)?;
                Ok(GmBridgeResponse::StyleInjected { css })
            }
            GmBridgeRequest::RegisterMenuCommand {
                caption,
                access_key,
            } => {
                require_grant(meta, &GmGrant::RegisterMenuCommand)?;
                let mut cmds = self
                    .menu_commands
                    .lock()
                    .map_err(|_| BridgeError::Transport("menu mutex poisoned".to_owned()))?;
                let command_id = format!("{}-cmd-{}", meta.script_id, cmds.len() + 1);
                cmds.push(RegisteredMenuCommand {
                    command_id: command_id.clone(),
                    script_id: meta.script_id.clone(),
                    caption,
                    access_key,
                });
                Ok(GmBridgeResponse::MenuCommandRegistered { command_id })
            }
            GmBridgeRequest::UnregisterMenuCommand { command_id } => {
                require_grant(meta, &GmGrant::UnregisterMenuCommand)?;
                let mut cmds = self
                    .menu_commands
                    .lock()
                    .map_err(|_| BridgeError::Transport("menu mutex poisoned".to_owned()))?;
                let before = cmds.len();
                cmds.retain(|c| !(c.script_id == meta.script_id && c.command_id == command_id));
                Ok(GmBridgeResponse::Bool {
                    ok: cmds.len() < before,
                })
            }
            GmBridgeRequest::SetClipboard { data, mime_type: _ } => {
                require_grant(meta, &GmGrant::SetClipboard)?;
                let len = data.len();
                self.clipboard_log
                    .lock()
                    .map_err(|_| BridgeError::Transport("clipboard mutex poisoned".to_owned()))?
                    .push(data);
                Ok(GmBridgeResponse::ClipboardWritten { bytes: len })
            }
            GmBridgeRequest::Notification {
                title,
                text,
                silent,
            } => {
                require_grant(meta, &GmGrant::Notification)?;
                let ev = GmNotificationEvent {
                    script_id: meta.script_id.clone(),
                    title,
                    text,
                    silent,
                };
                self.notifications
                    .lock()
                    .map_err(|_| BridgeError::Transport("notifications mutex poisoned".to_owned()))?
                    .push(ev.clone());
                Ok(GmBridgeResponse::NotificationQueued(ev))
            }
            GmBridgeRequest::GetResourceText { name } => {
                require_grant(meta, &GmGrant::GetResourceText)?;
                let decl = meta
                    .resources
                    .iter()
                    .find(|r| r.name == name)
                    .ok_or_else(|| BridgeError::UnknownResource(name.clone()))?;
                let asset = self
                    .storage
                    .lock()
                    .map_err(|_| BridgeError::Transport("storage mutex poisoned".to_owned()))?
                    .get_verified_asset(&decl.url, decl.expected_sha256.as_deref())?
                    .ok_or(BridgeError::UnknownResource(name))?;
                let text = String::from_utf8_lossy(&asset.bytes).into_owned();
                Ok(GmBridgeResponse::ResourceText { text })
            }
            GmBridgeRequest::GetResourceUrl { name } => {
                require_grant(meta, &GmGrant::GetResourceUrl)?;
                let decl = meta
                    .resources
                    .iter()
                    .find(|r| r.name == name)
                    .ok_or_else(|| BridgeError::UnknownResource(name.clone()))?;
                let asset = self
                    .storage
                    .lock()
                    .map_err(|_| BridgeError::Transport("storage mutex poisoned".to_owned()))?
                    .get_verified_asset(&decl.url, decl.expected_sha256.as_deref())?
                    .ok_or(BridgeError::UnknownResource(name))?;
                let encoded = base64::engine::general_purpose::STANDARD.encode(&asset.bytes);
                Ok(GmBridgeResponse::ResourceUrl {
                    data_url: format!("data:{};base64,{encoded}", asset.content_type),
                })
            }
            GmBridgeRequest::GetInfo => Ok(GmBridgeResponse::Info(build_gm_info_json(meta))),
        }
    }
}

impl Drop for GmBridge {
    fn drop(&mut self) {
        flush_kv_state(&self.storage, &self.kv);
    }
}

fn require_grant(
    meta: &UserscriptMetadata,
    grant: &GmGrant,
) -> std::result::Result<(), BridgeError> {
    if meta.has_grant(grant) {
        Ok(())
    } else {
        Err(BridgeError::GrantDenied {
            script_id: meta.script_id.clone(),
            grant: grant.canonical_name(),
        })
    }
}

/// Builds the standard `GM_info` metadata JSON object.
#[must_use]
pub fn build_gm_info_json(meta: &UserscriptMetadata) -> serde_json::Value {
    let grants: Vec<String> = meta.grants.iter().map(GmGrant::canonical_name).collect();
    serde_json::json!({
        "scriptHandler": "RustBrowserUserscriptEngine",
        "version": env!("CARGO_PKG_VERSION"),
        "script": {
            "id": meta.script_id,
            "name": meta.name,
            "namespace": meta.namespace,
            "version": meta.version,
            "description": meta.description,
            "author": meta.author,
            "matches": meta.matches,
            "includes": meta.includes,
            "excludes": meta.excludes,
            "runAt": meta.run_at.as_str(),
            "grants": grants,
            "noframes": meta.noframes,
        }
    })
}

/// Output of compiling a CSP-immune isolated JS world execution bundle for a userscript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolatedWorldBundle {
    pub script_id: String,
    pub run_at: crate::metadata::RunAt,
    pub granted_apis: Vec<String>,
    pub syntax_warnings: Vec<String>,
    pub js_source: String,
}

/// Builds a CSP-immune isolated JS world preamble + preloaded `@require` libraries +
/// synchronous `document-start` KV snapshot + strict least-privilege `GM_*`/`GM.*`
/// bindings + safe structured-clone `unsafeWindow` proxy.
///
/// Untrusted page scripts can NEVER invoke privileged `GM_*` functions because the
/// IPC bridge closure stays strictly inside the isolated lexical scope and is never
/// attached to `window`, `globalThis`, or `unsafeWindow`.
pub fn build_isolated_world_bundle(
    script: &ParsedUserscript,
    kv_snapshot: &BTreeMap<String, serde_json::Value>,
    required_sources: &[String],
    resource_texts: &BTreeMap<String, String>,
) -> Result<IsolatedWorldBundle> {
    let meta = &script.metadata;

    // Validate JS syntax via `oxc_parser` so broken scripts report diagnostics cleanly.
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &script.body_source, SourceType::script()).parse();
    let syntax_warnings: Vec<String> = parsed.diagnostics.iter().map(ToString::to_string).collect();

    let kv_json = serde_json::to_string(kv_snapshot)?;
    let info_json = serde_json::to_string(&build_gm_info_json(meta))?;
    let res_json = serde_json::to_string(resource_texts)?;
    let script_id_json = serde_json::to_string(&meta.script_id)?;

    let mut granted_apis = Vec::new();
    let mut bindings = String::new();
    let mut gm_obj_entries = Vec::new();

    // `GM_info` is always read-only and safe.
    bindings.push_str(&format!("  const GM_info = __freeze({info_json});\n"));
    gm_obj_entries.push("info: GM_info".to_owned());

    if meta.has_grant(&GmGrant::GetValue) {
        granted_apis.push("GM_getValue".to_owned());
        bindings.push_str(
            "  const GM_getValue = (key, defVal) => (__hasOwn.call(__kv, key) ? __clone(__kv[key]) : defVal);\n",
        );
        gm_obj_entries.push("getValue: async (k, d) => GM_getValue(k, d)".to_owned());
    }
    if meta.has_grant(&GmGrant::SetValue) {
        granted_apis.push("GM_setValue".to_owned());
        bindings.push_str(
            "  const GM_setValue = (key, value) => { __kv[String(key)] = __clone(value); __ipc({ op: 'set_value', key: String(key), value }); };\n",
        );
        gm_obj_entries.push("setValue: async (k, v) => GM_setValue(k, v)".to_owned());
    }
    if meta.has_grant(&GmGrant::DeleteValue) {
        granted_apis.push("GM_deleteValue".to_owned());
        bindings.push_str(
            "  const GM_deleteValue = (key) => { delete __kv[String(key)]; __ipc({ op: 'delete_value', key: String(key) }); };\n",
        );
        gm_obj_entries.push("deleteValue: async (k) => GM_deleteValue(k)".to_owned());
    }
    if meta.has_grant(&GmGrant::ListValues) {
        granted_apis.push("GM_listValues".to_owned());
        bindings.push_str("  const GM_listValues = () => __keys(__kv);\n");
        gm_obj_entries.push("listValues: async () => GM_listValues()".to_owned());
    }
    if meta.has_grant(&GmGrant::XmlHttpRequest) {
        granted_apis.push("GM_xmlhttpRequest".to_owned());
        bindings.push_str(
            "  const GM_xmlhttpRequest = (details) => __ipc({ op: 'xml_http_request', page_origin: location.origin, request: details });\n",
        );
        gm_obj_entries.push("xmlHttpRequest: (d) => GM_xmlhttpRequest(d)".to_owned());
    }
    if meta.has_grant(&GmGrant::AddStyle) {
        granted_apis.push("GM_addStyle".to_owned());
        bindings.push_str(
            "  const GM_addStyle = (css) => __ipc({ op: 'add_style', css: String(css) });\n",
        );
        gm_obj_entries.push("addStyle: async (c) => GM_addStyle(c)".to_owned());
    }
    if meta.has_grant(&GmGrant::RegisterMenuCommand) {
        granted_apis.push("GM_registerMenuCommand".to_owned());
        bindings.push_str(
            "  const GM_registerMenuCommand = (caption, _fn, accessKey) => __ipc({ op: 'register_menu_command', caption: String(caption), access_key: accessKey ?? null });\n",
        );
        gm_obj_entries.push("registerMenuCommand: (c, f, a) => GM_registerMenuCommand(c, f, a)".to_owned());
    }
    if meta.has_grant(&GmGrant::SetClipboard) {
        granted_apis.push("GM_setClipboard".to_owned());
        bindings.push_str(
            "  const GM_setClipboard = (data, mimeType) => __ipc({ op: 'set_clipboard', data: String(data), mime_type: mimeType ?? null });\n",
        );
        gm_obj_entries.push("setClipboard: async (d, m) => GM_setClipboard(d, m)".to_owned());
    }
    if meta.has_grant(&GmGrant::Notification) {
        granted_apis.push("GM_notification".to_owned());
        bindings.push_str(
            "  const GM_notification = (opts) => __ipc({ op: 'notification', title: String(opts?.title ?? GM_info.script.name), text: String(opts?.text ?? opts ?? ''), silent: Boolean(opts?.silent) });\n",
        );
        gm_obj_entries.push("notification: (o) => GM_notification(o)".to_owned());
    }
    if meta.has_grant(&GmGrant::GetResourceText) {
        granted_apis.push("GM_getResourceText".to_owned());
        bindings.push_str(
            "  const GM_getResourceText = (name) => (__hasOwn.call(__res, name) ? __res[name] : null);\n",
        );
        gm_obj_entries.push("getResourceText: async (n) => GM_getResourceText(n)".to_owned());
    }
    if meta.has_grant(&GmGrant::GetResourceUrl) {
        granted_apis.push("GM_getResourceURL".to_owned());
        bindings.push_str(
            "  const GM_getResourceURL = (name) => __ipc({ op: 'get_resource_url', name: String(name) });\n",
        );
        gm_obj_entries.push("getResourceUrl: (n) => GM_getResourceURL(n)".to_owned());
    }

    // Safe structured-clone `unsafeWindow` bridge: NEVER exposes GM_* closures or host dispatchers!
    let unsafe_window_binding = if meta.has_grant(&GmGrant::UnsafeWindow) {
        granted_apis.push("unsafeWindow".to_owned());
        "  const __isBlockedBridgeProp = (prop) => typeof prop === 'string' && (prop.startsWith('GM') || prop === '__rbGmIpc' || prop === '__rbPrivateUserscriptDispatch' || prop.startsWith('__rb'));\n\
           const unsafeWindow = new Proxy(__create(null), {\n\
             get(_t, prop) {\n\
               if (__isBlockedBridgeProp(prop)) return undefined;\n\
               const raw = globalThis[prop];\n\
               if (typeof raw === 'function') return undefined;\n\
               try { return __clone(raw); } catch { return undefined; }\n\
             },\n\
             set(_t, prop, val) {\n\
               if (__isBlockedBridgeProp(prop)) return false;\n\
               try { globalThis[prop] = __clone(val); return true; } catch { return false; }\n\
             }\n\
           });\n"
    } else {
        "  const unsafeWindow = undefined;\n"
    };

    let mut requires_concat = String::new();
    for (idx, req_src) in required_sources.iter().enumerate() {
        requires_concat.push_str(&format!("  /* @require #{idx} */\n{req_src}\n"));
    }

    // Emit a self-contained closure factory that NEVER reads a dispatcher from `globalThis`.
    // The native isolated-world host invokes it directly with a closure-private dispatcher & nonce.
    let js_source = format!(
        "/* rust-browser isolated userscript world: {script_id} */\n\
         (function(__rbHostDispatch, __rbSessionNonce) {{\n\
           'use strict';\n\
           const __freeze = Object.freeze;\n\
           const __assign = Object.assign;\n\
           const __create = Object.create;\n\
           const __keys = Object.keys;\n\
           const __hasOwn = Object.prototype.hasOwnProperty;\n\
           const __clone = typeof structuredClone === 'function' ? structuredClone : (v) => JSON.parse(JSON.stringify(v));\n\
           const __Promise = Promise;\n\
           const __scriptId = {script_id_json};\n\
           const __kv = __assign(__create(null), {kv_json});\n\
           const __res = __freeze(__assign(__create(null), {res_json}));\n\
           const __ipc = (payload) => typeof __rbHostDispatch === 'function' ? __rbHostDispatch(__scriptId, __rbSessionNonce, payload) : __Promise.resolve(null);\n\
         {bindings}\
           const GM = __freeze({{ {gm_entries} }});\n\
         {unsafe_window_binding}\
         {requires_concat}\
           /* === UserScript Body === */\n\
         {body}\n\
         }})\n",
        script_id = meta.script_id,
        gm_entries = gm_obj_entries.join(", "),
        body = script.body_source,
    );

    Ok(IsolatedWorldBundle {
        script_id: meta.script_id.clone(),
        run_at: meta.run_at,
        granted_apis,
        syntax_warnings,
        js_source,
    })
}

const MAX_XHR_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

async fn execute_http_request(
    url: &Url,
    req: &GmXhrRequest,
    allow_loopback_for_testing: bool,
) -> std::result::Result<GmXhrResponse, BridgeError> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| BridgeError::InvalidUrl(url.to_string()))?
        .to_owned();
    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host)
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| BridgeError::InvalidUrl(url.to_string()))?;
    let mut path_and_query = url.path().to_owned();
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    // Strict RFC 9110 HTTP method allowlist (prevents HTTP request smuggling via method injection).
    let method_upper = req.method.trim().to_ascii_uppercase();
    let method = if method_upper.is_empty() {
        "GET"
    } else {
        match method_upper.as_str() {
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" => {
                method_upper.as_str()
            }
            other => {
                return Err(BridgeError::SsrfBlocked {
                    url: url.to_string(),
                    reason: format!("disallowed HTTP method '{other}'"),
                });
            }
        }
    };

    // DNS-rebinding defense: resolve via `lookup_host`, validate EVERY resolved IP against SSRF
    // rules, and connect directly to the validated SocketAddr.
    let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(15_000).clamp(250, 60_000));
    let resolved_addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        timeout,
        tokio::net::lookup_host((connect_host.as_str(), port)),
    )
    .await
    .map_err(|_| BridgeError::Transport("DNS lookup timed out".to_owned()))?
    .map_err(|e| BridgeError::Transport(format!("DNS lookup failed for {connect_host}: {e}")))?
    .collect();

    if resolved_addrs.is_empty() {
        return Err(BridgeError::Transport(format!(
            "DNS returned no addresses for {connect_host}"
        )));
    }
    for addr in &resolved_addrs {
        let ip = addr.ip();
        let is_loopback = ip.is_loopback()
            || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
        if is_loopback {
            if !allow_loopback_for_testing {
                return Err(BridgeError::SsrfBlocked {
                    url: url.to_string(),
                    reason: format!("DNS resolved '{host}' to loopback IP {ip}"),
                });
            }
        } else if is_forbidden_non_loopback_ip(ip) {
            return Err(BridgeError::SsrfBlocked {
                url: url.to_string(),
                reason: format!("DNS resolved '{host}' to forbidden non-global IP {ip}"),
            });
        }
    }
    let validated_addr = resolved_addrs[0];

    let body_bytes = req.body.as_deref().unwrap_or("").as_bytes();
    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n"
    );
    if !body_bytes.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    for (k, v) in &req.headers {
        // Guard against CRLF header injection.
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            continue;
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    // Coalesce headers + body into a single write_all to avoid macOS loopback TCP RST races.
    let mut wire = Vec::with_capacity(head.len() + body_bytes.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body_bytes);

    let raw_resp = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(validated_addr)
            .await
            .with_context(|| format!("connecting to {host} ({validated_addr})"))?;
        let mut buf = Vec::new();
        if scheme == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = rustls::pki_types::ServerName::try_from(connect_host.clone())
                .map_err(|_| anyhow!("invalid TLS server name '{host}'"))?;
            let mut tls = connector.connect(server_name, tcp).await?;
            tls.write_all(&wire).await?;
            tls.flush().await?;
            tls.take(MAX_XHR_RESPONSE_BYTES + 1)
                .read_to_end(&mut buf)
                .await?;
        } else {
            let mut stream = tcp;
            stream.write_all(&wire).await?;
            stream.flush().await?;
            stream
                .take(MAX_XHR_RESPONSE_BYTES + 1)
                .read_to_end(&mut buf)
                .await?;
        }
        if buf.len() as u64 > MAX_XHR_RESPONSE_BYTES {
            anyhow::bail!("GM_xmlhttpRequest response exceeded {MAX_XHR_RESPONSE_BYTES} bytes");
        }
        Ok::<Vec<u8>, anyhow::Error>(buf)
    })
    .await
    .map_err(|_| BridgeError::Transport("GM_xmlhttpRequest timed out".to_owned()))?
    .map_err(|e| BridgeError::Transport(e.to_string()))?;

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let body_offset = match resp
        .parse(&raw_resp)
        .map_err(|e| BridgeError::Transport(e.to_string()))?
    {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => {
            return Err(BridgeError::Transport("truncated HTTP response".to_owned()));
        }
    };
    let status = resp.code.unwrap_or(500);
    let mut response_headers = BTreeMap::new();
    for h in resp.headers {
        response_headers.insert(
            h.name.to_ascii_lowercase(),
            String::from_utf8_lossy(h.value).into_owned(),
        );
    }
    let response_text = String::from_utf8_lossy(&raw_resp[body_offset..]).into_owned();

    Ok(GmXhrResponse {
        status,
        final_url: url.to_string(),
        response_headers,
        response_text,
    })
}
