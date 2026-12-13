//! Native Tampermonkey / Greasemonkey Userscripts chrome UI (`Cmd+Shift+P -> Userscripts`),
//! `.user.js` Capability Diff installation preview, and `--safe-mode` bypass.
//!
//! Security boundary: Strictly user-invoked from trusted local chrome and never exposed over
//! external MCP, Instrumentation Bus, or WebDriver BiDi sessions.

use crate::theme::ChromePalette;
use anyhow::{Result, bail};
use browser_core::TabId;
use browser_ipc::UserscriptPayload;
use gpui::{AnyElement, App, MouseButton, MouseDownEvent, Window, deferred, div, prelude::*, px};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use userscript_engine::{
    CompiledScriptMatcher, GmBridge, GmBridgePolicy, GmBridgeRequest, RegisteredMenuCommand,
    UserscriptInstallDiff, UserscriptMetadata, UserscriptRegistry, UserscriptStorage,
    build_isolated_world_bundle,
};

/// Hard cap for a single `GM_*` IPC `payload_json` (ADR-0008 Gate-0; declared max is 256 KiB).
pub const GM_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Sustained per-`(tab, script)` `GM_*` request rate (requests per second).
pub const GM_RATE_PER_SEC: f64 = 20.0;
/// Burst capacity of the per-`(tab, script)` `GM_*` token bucket.
pub const GM_RATE_BURST: f64 = 40.0;

#[derive(Debug, Clone, Copy)]
struct GmRateBucket {
    tokens: f64,
    last: Instant,
}

struct CachedCompiledUserscript {
    matcher: CompiledScriptMatcher,
    metadata: UserscriptMetadata,
    payload: UserscriptPayload,
}

impl std::fmt::Debug for CachedCompiledUserscript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedCompiledUserscript")
            .field("script_id", &self.payload.script_id)
            .field("name", &self.payload.name)
            .finish()
    }
}

/// Chrome-local lazy state for the native Tampermonkey / Greasemonkey Userscript Engine.
#[derive(Debug)]
pub struct UserscriptPanelState {
    pub open: bool,
    pub safe_mode: bool,
    db_path: PathBuf,
    storage_path: PathBuf,
    registry: Option<UserscriptRegistry>,
    storage: Option<Arc<Mutex<UserscriptStorage>>>,
    gm_bridge: Option<Arc<GmBridge>>,
    compiled_cache: Vec<CachedCompiledUserscript>,
    cache_dirty: bool,
    /// Per-tab set of `script_id`s the shell has pushed to that tab's engine (`SetUserscripts`).
    /// A `GM_*` request is honoured only for ids the shell itself injected into that tab.
    injected: HashMap<TabId, HashSet<String>>,
    rate_limits: HashMap<(TabId, String), GmRateBucket>,
    pub pending_diff: Option<UserscriptInstallDiff>,
    pub pending_source: Option<String>,
    pub installed_summaries: Vec<(String, String, String, bool)>,
    pub registered_menu_commands: Vec<RegisteredMenuCommand>,
    pub status_message: String,
}

impl UserscriptPanelState {
    /// Creates lazy-initialized Userscript UI state with zero disk I/O during shell startup.
    #[must_use]
    pub fn new(profile_dir: PathBuf, safe_mode: bool) -> Self {
        let status_message = if safe_mode {
            "Safe Mode is on. All userscripts are paused.".to_owned()
        } else {
            "Userscripts run sandboxed per site with explicit permission review.".to_owned()
        };
        Self {
            open: false,
            safe_mode,
            db_path: profile_dir.join("userscripts.sqlite"),
            storage_path: profile_dir.join("userscripts_kv.sqlite"),
            registry: None,
            storage: None,
            gm_bridge: None,
            compiled_cache: Vec::new(),
            cache_dirty: true,
            injected: HashMap::new(),
            rate_limits: HashMap::new(),
            pending_diff: None,
            pending_source: None,
            installed_summaries: Vec::new(),
            registered_menu_commands: Vec::new(),
            status_message,
        }
    }

    /// Lazily opens the persistent SQLite [`UserscriptRegistry`] and refreshes summaries.
    pub fn ensure_registry(&mut self) -> Result<&mut UserscriptRegistry> {
        if self.registry.is_none() {
            let reg = UserscriptRegistry::open(&self.db_path)?;
            self.registry = Some(reg);
            self.cache_dirty = true;
            self.refresh_summaries();
        }
        self.registry
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("userscript registry uninitialized"))
    }

    fn ensure_storage(&mut self) -> Result<Arc<Mutex<UserscriptStorage>>> {
        if self.storage.is_none() {
            let st = UserscriptStorage::open(&self.storage_path)?;
            self.storage = Some(Arc::new(Mutex::new(st)));
        }
        self.storage
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("userscript storage uninitialized"))
    }

    fn ensure_gm_bridge(&mut self) -> Result<Arc<GmBridge>> {
        if self.gm_bridge.is_none() {
            let storage = self.ensure_storage()?;
            let bridge = GmBridge::new(storage, GmBridgePolicy::default());
            self.gm_bridge = Some(Arc::new(bridge));
        }
        self.gm_bridge
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("userscript GM bridge uninitialized"))
    }

    /// Marks the compiled-userscript cache dirty so updated KV snapshots rebuild on next navigation.
    pub fn mark_cache_dirty(&mut self) {
        self.cache_dirty = true;
    }

    /// Synchronizes registered `GM_registerMenuCommand` entries into UI state for `Cmd+Shift+P`.
    pub fn refresh_menu_commands(&mut self) {
        if let Some(ref bridge) = self.gm_bridge {
            self.registered_menu_commands = bridge.menu_commands();
        }
    }

    /// Parses an incoming engine `UserscriptGmRequest` (`op`, `payload_json`) into a typed
    /// [`GmBridgeRequest`]. The IPC `op` is authoritative: a payload-supplied `"op"` that
    /// disagrees is rejected (fail closed), and `page_origin` is always bound from the trusted
    /// tab URL on `xml_http_request`.
    pub fn parse_gm_request(
        op: &str,
        payload_json: &str,
        page_origin: &str,
    ) -> std::result::Result<GmBridgeRequest, String> {
        let op = op.trim();
        if op.is_empty() {
            return Err("GM_* request is missing its IPC op".to_owned());
        }
        if payload_json.len() > GM_MAX_PAYLOAD_BYTES {
            return Err(format!(
                "GM_* payload of {} bytes exceeds the {GM_MAX_PAYLOAD_BYTES}-byte cap",
                payload_json.len()
            ));
        }
        let mut val: serde_json::Value = if payload_json.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(payload_json)
                .map_err(|e| format!("invalid GM_* payload JSON: {e}"))?
        };
        let obj = val
            .as_object_mut()
            .ok_or_else(|| "GM_* payload must be a JSON object".to_owned())?;
        if let Some(payload_op) = obj.get("op")
            && payload_op.as_str() != Some(op)
        {
            return Err(format!(
                "GM_* payload op {payload_op} does not match IPC op '{op}'"
            ));
        }
        obj.insert("op".to_owned(), serde_json::Value::String(op.to_owned()));
        if op == "xml_http_request" {
            // Always bind `page_origin` from the trusted browser tab URL (never script-spoofable).
            obj.insert(
                "page_origin".to_owned(),
                serde_json::Value::String(page_origin.to_owned()),
            );
        }
        serde_json::from_value::<GmBridgeRequest>(val)
            .map_err(|e| format!("unsupported or malformed GM_* request '{op}': {e}"))
    }

    /// Token-bucket limiter (`GM_RATE_PER_SEC`, burst `GM_RATE_BURST`) per `(tab, script)`.
    fn rate_limit_allows(&mut self, tab_id: TabId, script_id: &str, now: Instant) -> bool {
        let bucket = self
            .rate_limits
            .entry((tab_id, script_id.to_owned()))
            .or_insert(GmRateBucket {
                tokens: GM_RATE_BURST,
                last: now,
            });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * GM_RATE_PER_SEC).min(GM_RATE_BURST);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Forgets all injection + rate-limit state for a closed tab.
    pub fn forget_tab(&mut self, tab_id: TabId) {
        self.injected.remove(&tab_id);
        self.rate_limits.retain(|(t, _), _| *t != tab_id);
    }

    /// Matches userscripts for `tab_id`'s URL and records exactly which `script_id`s the shell
    /// injects into that tab (the allowlist consulted by [`Self::prepare_gm_dispatch`]).
    pub fn matched_payloads_for_tab(&mut self, tab_id: TabId, url: &str) -> Vec<UserscriptPayload> {
        let payloads = self.matched_payloads_for_url(url);
        if payloads.is_empty() {
            self.injected.remove(&tab_id);
        } else {
            self.injected.insert(
                tab_id,
                payloads.iter().map(|p| p.script_id.clone()).collect(),
            );
        }
        payloads
    }

    /// Validates a live `GM_*` IPC request and returns the [`GmBridge`], verified
    /// [`UserscriptMetadata`], and typed [`GmBridgeRequest`] for async off-UI-thread execution.
    ///
    /// Fails closed unless ALL hold: not `--safe-mode`; payload `<= 64 KiB`; `script_id` was
    /// injected by the shell into THIS tab; the tab's committed URL still matches the script's
    /// `@match`; the per-`(tab, script)` rate limit has capacity; the IPC `op` is authoritative.
    /// Uses only the in-memory compiled cache (zero SQLite on the hot path).
    pub fn prepare_gm_dispatch(
        &mut self,
        tab_id: TabId,
        committed_url: &str,
        script_id: &str,
        op: &str,
        payload_json: &str,
    ) -> std::result::Result<(Arc<GmBridge>, UserscriptMetadata, GmBridgeRequest), String> {
        self.prepare_gm_dispatch_at(
            tab_id,
            committed_url,
            script_id,
            op,
            payload_json,
            Instant::now(),
        )
    }

    fn prepare_gm_dispatch_at(
        &mut self,
        tab_id: TabId,
        committed_url: &str,
        script_id: &str,
        op: &str,
        payload_json: &str,
        now: Instant,
    ) -> std::result::Result<(Arc<GmBridge>, UserscriptMetadata, GmBridgeRequest), String> {
        if self.safe_mode {
            return Err("Safe Mode is active: all userscript GM_* APIs are disabled".to_owned());
        }
        if payload_json.len() > GM_MAX_PAYLOAD_BYTES {
            return Err(format!(
                "GM_* payload of {} bytes exceeds the {GM_MAX_PAYLOAD_BYTES}-byte cap",
                payload_json.len()
            ));
        }
        if !self
            .injected
            .get(&tab_id)
            .is_some_and(|ids| ids.contains(script_id))
        {
            return Err(format!(
                "userscript '{script_id}' was not injected into this tab"
            ));
        }
        let entry = self
            .compiled_cache
            .iter()
            .find(|e| e.payload.script_id == script_id)
            .ok_or_else(|| format!("userscript '{script_id}' is not installed or is disabled"))?;
        if !entry.matcher.matches_url(committed_url, false) {
            return Err(format!(
                "userscript '{script_id}' does not match the tab's committed URL"
            ));
        }
        let metadata = entry.metadata.clone();
        let page_origin = url::Url::parse(committed_url)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        if !self.rate_limit_allows(tab_id, script_id, now) {
            return Err(format!(
                "userscript '{script_id}' exceeded the GM_* rate limit ({GM_RATE_PER_SEC}/s, burst {GM_RATE_BURST})"
            ));
        }
        let req = Self::parse_gm_request(op, payload_json, &page_origin)?;
        let bridge = self
            .ensure_gm_bridge()
            .map_err(|e| format!("userscript GM bridge unavailable: {e}"))?;
        Ok((bridge, metadata, req))
    }

    /// Synchronously persists any debounced `GM_setValue` / `GM_deleteValue` writes (shutdown).
    pub fn flush_gm_kv(&self) {
        if let Some(ref bridge) = self.gm_bridge {
            bridge.flush_kv_blocking();
        }
    }

    /// Opens or closes the Userscripts overlay from trusted chrome (`Cmd+Shift+P -> Userscripts`).
    #[allow(dead_code)]
    pub fn toggle(&mut self) {
        self.open = !self.open;
        if self.open
            && let Err(err) = self.ensure_registry()
        {
            self.status_message = format!("Userscript registry unavailable: {err}");
        }
    }

    /// Enables or disables Safe Mode at runtime without deleting installed scripts.
    pub fn set_safe_mode(&mut self, safe_mode: bool) {
        self.safe_mode = safe_mode;
        self.status_message = if safe_mode {
            "Safe Mode enabled: all userscripts bypassed cleanly.".to_owned()
        } else {
            format!(
                "Safe Mode disabled ({} enabled userscript(s)).",
                self.active_script_count()
            )
        };
    }

    /// Returns the number of currently active userscripts (always `0` in `--safe-mode`).
    #[must_use]
    pub fn active_script_count(&self) -> usize {
        if self.safe_mode {
            return 0;
        }
        self.installed_summaries
            .iter()
            .filter(|(_, _, _, enabled)| *enabled)
            .count()
    }

    /// Parses and previews a `.user.js` source string into a structured [`UserscriptInstallDiff`]
    /// without activating or persisting it until explicit user approval.
    pub fn preview_userscript_source(&mut self, raw_source: &str) -> Result<UserscriptInstallDiff> {
        let reg = self.ensure_registry()?;
        let (_parsed, diff) = reg.preview_install(raw_source)?;
        self.pending_diff = Some(diff.clone());
        self.pending_source = Some(raw_source.to_owned());
        self.status_message = format!(
            "Review Capability Diff for '{}' v{} before installing.",
            diff.name, diff.new_version
        );
        Ok(diff)
    }

    /// Builds a clean least-privilege sample `.user.js` preview targeting `active_origin`.
    pub fn preview_sample_for_origin(&mut self, active_origin: &str) -> Result<UserscriptInstallDiff> {
        let origin = if active_origin.trim().is_empty() {
            "https://example.org".to_owned()
        } else {
            active_origin.trim().trim_end_matches('/').to_owned()
        };
        let sample = format!(
            "// ==UserScript==\n\
             // @name         Readable Focus Mode\n\
             // @namespace    https://rust-browser.local/userscripts\n\
             // @version      1.0.0\n\
             // @description  Clean zero-network reading typography for {origin}\n\
             // @match        {origin}/*\n\
             // @run-at       document-end\n\
             // @grant        GM_addStyle\n\
             // @noframes\n\
             // ==/UserScript==\n\
             GM_addStyle('body {{ line-height: 1.65; }}');\n"
        );
        self.preview_userscript_source(&sample)
    }

    /// Installs or upgrades the staged `.user.js` script after explicit user consent.
    pub fn approve_pending_install(&mut self) -> Result<String> {
        if self.safe_mode {
            bail!("Cannot install or activate userscripts while --safe-mode is enabled");
        }
        let Some(source) = self.pending_source.take() else {
            bail!("no staged .user.js candidate to install");
        };
        let reg = self.ensure_registry()?;
        let installed = reg.install_or_upgrade(&source)?;
        self.pending_diff = None;
        self.cache_dirty = true;
        self.refresh_summaries();
        let msg = format!(
            "Installed userscript '{}' v{} (rev {})",
            installed.parsed.metadata.name,
            installed.parsed.metadata.version,
            installed.revision_num
        );
        self.status_message = msg.clone();
        Ok(msg)
    }

    /// Discards the staged `.user.js` install preview without mutating the registry.
    pub fn reject_pending_install(&mut self) {
        self.pending_diff = None;
        self.pending_source = None;
        self.status_message = "Rejected staged .user.js candidate.".to_owned();
    }

    /// Rebuilds the in-memory compiled-script cache from persistent storage, including
    /// SHA-256-verified `@require` sources and `@resource` text blobs.
    fn rebuild_compiled_cache(&mut self) {
        self.compiled_cache.clear();
        self.cache_dirty = false;
        if self.registry.is_none() && !self.db_path.exists() {
            return;
        }
        if self.ensure_registry().is_err() {
            return;
        }
        let installed = match self
            .registry
            .as_ref()
            .and_then(|reg| reg.list_installed().ok())
        {
            Some(list) => list,
            None => return,
        };
        if installed.is_empty() {
            return;
        }
        let storage_arc = self.ensure_storage().ok();
        // Memory-first KV (includes debounced, not-yet-flushed `GM_setValue` writes).
        let gm_bridge_for_kv = self.ensure_gm_bridge().ok();
        for entry in installed.into_iter().filter(|e| e.enabled) {
            let Ok(matcher) = CompiledScriptMatcher::compile(&entry.parsed.metadata) else {
                continue;
            };
            let kv_snapshot = gm_bridge_for_kv
                .as_ref()
                .and_then(|b| b.kv_snapshot(&entry.script_id).ok())
                .or_else(|| {
                    storage_arc.as_ref().and_then(|st| {
                        st.lock()
                            .ok()
                            .and_then(|g| g.export_sync_snapshot(&entry.script_id).ok())
                    })
                })
                .unwrap_or_default();
            let mut required_sources = Vec::with_capacity(entry.parsed.metadata.requires.len());
            let mut require_missing = false;
            for req in &entry.parsed.metadata.requires {
                match storage_arc.as_ref().and_then(|st| {
                    st.lock().ok().and_then(|g| {
                        g.get_verified_asset(&req.url, req.expected_sha256.as_deref())
                            .ok()
                            .flatten()
                    })
                }) {
                    Some(asset) => {
                        if let Ok(text) = String::from_utf8(asset.bytes) {
                            required_sources.push(text);
                        } else {
                            require_missing = true;
                            break;
                        }
                    }
                    None => {
                        require_missing = true;
                        break;
                    }
                }
            }
            if require_missing {
                continue;
            }
            let mut resources = BTreeMap::new();
            for res in &entry.parsed.metadata.resources {
                if let Some(asset) = storage_arc.as_ref().and_then(|st| {
                    st.lock().ok().and_then(|g| {
                        g.get_verified_asset(&res.url, res.expected_sha256.as_deref())
                            .ok()
                            .flatten()
                    })
                }) && let Ok(text) = String::from_utf8(asset.bytes)
                {
                    resources.insert(res.name.clone(), text);
                }
            }
            if let Ok(bundle) = build_isolated_world_bundle(
                &entry.parsed,
                &kv_snapshot,
                &required_sources,
                &resources,
            ) {
                let meta = &entry.parsed.metadata;
                self.compiled_cache.push(CachedCompiledUserscript {
                    matcher,
                    metadata: meta.clone(),
                    payload: UserscriptPayload {
                        script_id: entry.script_id,
                        name: meta.name.clone(),
                        run_at: meta.run_at.as_str().to_owned(),
                        inject_into: format!("{:?}", meta.inject_into).to_ascii_lowercase(),
                        no_frames: meta.noframes,
                        source_js: bundle.js_source,
                    },
                });
            }
        }
    }

    /// Matches all enabled userscripts for `url` from the in-memory compiled cache (zero SQLite
    /// or `oxc_parser` work on the GPUI UI thread during navigation). Always returns empty in
    /// `--safe-mode` or when no scripts are installed.
    pub fn matched_payloads_for_url(&mut self, url: &str) -> Vec<UserscriptPayload> {
        if self.safe_mode {
            return Vec::new();
        }
        if self.cache_dirty {
            self.rebuild_compiled_cache();
        }
        if self.compiled_cache.is_empty() {
            return Vec::new();
        }
        self.compiled_cache
            .iter()
            .filter(|entry| entry.matcher.matches_url(url, false))
            .map(|entry| entry.payload.clone())
            .collect()
    }

    fn refresh_summaries(&mut self) {
        if let Some(ref reg) = self.registry
            && let Ok(list) = reg.list_installed()
        {
            self.installed_summaries = list
                .into_iter()
                .map(|s| {
                    (
                        s.script_id,
                        s.parsed.metadata.name,
                        s.parsed.metadata.version,
                        s.enabled,
                    )
                })
                .collect();
        }
    }
}

/// Renders the trusted Native Userscripts & `.user.js` Capability Diff overlay above `NativeView`.
#[allow(clippy::too_many_arguments)]
pub fn render_userscript_overlay<FClose, FPreview, FApprove, FReject, FSafe>(
    state: &UserscriptPanelState,
    p: ChromePalette,
    top_offset: f32,
    win_w: f32,
    win_h: f32,
    on_close: FClose,
    on_preview: FPreview,
    on_approve: FApprove,
    on_reject: FReject,
    on_toggle_safe_mode: FSafe,
) -> AnyElement
where
    FClose: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FPreview: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FApprove: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FReject: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FSafe: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let modal_w = 560.0_f32.min((win_w - 32.0).max(280.0));
    let modal_left = ((win_w - modal_w) * 0.5).max(16.0);
    let modal_max_h = (win_h - top_offset - 36.0).max(220.0);

    let mut modal = div()
        .id("userscripts-overlay")
        .occlude()
        .absolute()
        .top(px(top_offset + 14.0))
        .left(px(modal_left))
        .w(px(modal_w))
        .max_h(px(modal_max_h))
        .overflow_y_scroll()
        .p(px(16.0))
        .rounded(px(12.0))
        .bg(p.overlay_bg)
        .border_1()
        .border_color(if state.safe_mode {
            p.warning_border
        } else {
            p.accent
        })
        .shadow_lg()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_sm()
                                .text_color(p.text_primary)
                                .child("Userscripts"),
                        )
                        .child(
                            div()
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(4.0))
                                .bg(if state.safe_mode {
                                    p.warning_bg
                                } else {
                                    p.accent_soft
                                })
                                .text_xs()
                                .text_color(if state.safe_mode {
                                    p.warning_border
                                } else {
                                    p.accent
                                })
                                .child(if state.safe_mode {
                                    "Safe Mode"
                                } else {
                                    "Sandboxed"
                                }),
                        ),
                )
                .child(
                    div()
                        .id("userscripts-close-btn")
                        .h(px(28.0))
                        .px(px(10.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(p.control_border)
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, on_close)
                        .child("Close"),
                ),
        )
        .child(
            div()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(p.pill_bg)
                .text_xs()
                .text_color(p.text_muted)
                .child(format!(
                    "{} enabled • {} installed. {}",
                    state.active_script_count(),
                    state.installed_summaries.len(),
                    state.status_message
                )),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("userscripts-preview-sample-btn")
                        .h(px(30.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(p.accent_soft)
                        .border_1()
                        .border_color(p.accent)
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, on_preview)
                        .child("Preview Sample Script for This Site"),
                )
                .child(
                    div()
                        .id("userscripts-safe-mode-btn")
                        .h(px(30.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(if state.safe_mode {
                            p.warning_border
                        } else {
                            p.control_border
                        })
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.text_primary)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, on_toggle_safe_mode)
                        .child(if state.safe_mode {
                            "Exit Safe Mode"
                        } else {
                            "Enable Safe Mode"
                        }),
                ),
        );

    if let Some(ref diff) = state.pending_diff {
        let high_risk = !diff.added_connects.is_empty()
            || diff.has_wildcard_connect
            || diff.has_unsafe_window;
        let mut diff_card = div()
            .id("userscript-install-diff-card")
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if high_risk {
                p.warning_bg
            } else {
                p.toolbar_bg
            })
            .border_1()
            .border_color(if high_risk { p.danger } else { p.control_border })
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .text_xs()
                    .text_color(if high_risk { p.danger } else { p.text_primary })
                    .child(format!(
                        "Review Script Permissions: {} v{} ({})",
                        diff.name,
                        diff.new_version,
                        if diff.is_upgrade { "Update" } else { "New Script" }
                    )),
            );

        for line in &diff.summary_lines {
            diff_card = diff_card.child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(format!("• {line}")),
            );
        }

        diff_card = diff_card.child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .pt(px(4.0))
                .child(
                    div()
                        .id("userscript-approve-btn")
                        .h(px(32.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(p.accent)
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.on_accent)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, on_approve)
                        .child("Install Script"),
                )
                .child(
                    div()
                        .id("userscript-reject-btn")
                        .h(px(32.0))
                        .px(px(12.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(p.danger)
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.danger)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, on_reject)
                        .child("Decline"),
                ),
        );
        modal = modal.child(diff_card);
    }

    if !state.installed_summaries.is_empty() {
        let mut list_box = div().flex().flex_col().gap(px(4.0));
        for (_id, name, version, enabled) in &state.installed_summaries {
            list_box = list_box.child(
                div()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(p.tab_inactive_bg)
                    .text_xs()
                    .text_color(p.text_primary)
                    .child(format!(
                        "{name} v{version} • {}",
                        if state.safe_mode {
                            "bypassed (Safe Mode)"
                        } else if *enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    )),
            );
        }
        modal = modal.child(list_box);
    }

    deferred(modal).with_priority(3).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn userscript_preview_install_match_and_safe_mode_bypass() {
        let dir = tempdir().expect("tempdir");
        let mut ui = UserscriptPanelState::new(dir.path().to_path_buf(), false);
        assert_eq!(ui.active_script_count(), 0);
        // Zero-overhead empty return before any DB exists
        assert!(ui.matched_payloads_for_url("https://docs.rs/").is_empty());

        let diff = ui
            .preview_sample_for_origin("https://docs.rs")
            .expect("preview sample");
        assert!(!diff.is_upgrade);
        assert_eq!(diff.added_matches, vec!["https://docs.rs/*"]);
        assert_eq!(diff.added_grants, vec!["GM_addStyle"]);
        assert!(diff.added_connects.is_empty());

        let msg = ui.approve_pending_install().expect("approve install");
        assert!(msg.contains("Readable Focus Mode"));
        assert_eq!(ui.active_script_count(), 1);

        // Matched URL returns compiled isolated-world payload; non-matching URL returns empty
        let matched = ui.matched_payloads_for_url("https://docs.rs/tokio");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].run_at, "document-end");
        assert!(matched[0].no_frames);
        assert!(matched[0].source_js.contains("GM_addStyle"));
        assert!(ui.matched_payloads_for_url("https://other.org/").is_empty());

        // Safe Mode bypasses all installed userscripts cleanly and blocks new installs
        let mut safe_ui = UserscriptPanelState::new(dir.path().to_path_buf(), true);
        safe_ui.ensure_registry().expect("open registry");
        assert_eq!(safe_ui.active_script_count(), 0);
        assert!(safe_ui.matched_payloads_for_url("https://docs.rs/tokio").is_empty());
        let _ = safe_ui
            .preview_sample_for_origin("https://docs.rs")
            .expect("preview still works in safe mode");
        assert!(safe_ui.approve_pending_install().is_err());
    }

    const GM_TEST_SCRIPT: &str = "// ==UserScript==\n\
                      // @name         Pass6 GM IPC Test\n\
                      // @namespace    https://rust-browser.local/test\n\
                      // @version      1.0.0\n\
                      // @match        https://example.org/*\n\
                      // @grant        GM_getValue\n\
                      // @grant        GM_setValue\n\
                      // @grant        GM_listValues\n\
                      // @grant        GM_addStyle\n\
                      // @grant        GM_registerMenuCommand\n\
                      // @grant        GM_xmlhttpRequest\n\
                      // @connect      api.example.org\n\
                      // ==/UserScript==\n\
                      GM_addStyle('body { opacity: 1; }');\n";
    const GM_TEST_URL: &str = "https://example.org/page";

    /// Installs [`GM_TEST_SCRIPT`] and injects it into a fresh tab the way navigation does.
    fn install_and_inject(ui: &mut UserscriptPanelState) -> (String, TabId) {
        let diff = ui.preview_userscript_source(GM_TEST_SCRIPT).expect("preview");
        assert!(
            diff.summary_lines
                .iter()
                .any(|l| l == userscript_engine::GM_STORAGE_VISIBILITY_WARNING),
            "install diff must carry the GM storage visibility warning"
        );
        let script_id = diff.script_id.clone();
        ui.approve_pending_install().expect("install");
        let tab = TabId::new();
        assert_eq!(ui.matched_payloads_for_tab(tab, GM_TEST_URL).len(), 1);
        (script_id, tab)
    }

    #[test]
    fn gm_ipc_dispatch_enforces_grants_ssrf_kv_menu_and_safe_mode() {
        let dir = tempdir().expect("tempdir");
        let mut ui = UserscriptPanelState::new(dir.path().to_path_buf(), false);
        let (script_id, tab) = install_and_inject(&mut ui);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");

        // 1. In-memory KV set/get roundtrip (write-behind persisted to SQLite on flush)
        let (bridge, meta, req) = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "set_value",
                r#"{"key":"theme","value":"solarized"}"#,
            )
            .expect("prepare set_value");
        let resp = rt.block_on(bridge.handle(&meta, req)).expect("set_value ok");
        assert!(matches!(resp, userscript_engine::GmBridgeResponse::Bool { ok: true }));

        let (bridge, meta, req) = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "get_value",
                r#"{"key":"theme","default_value":null}"#,
            )
            .expect("prepare get_value");
        let resp = rt.block_on(bridge.handle(&meta, req)).expect("get_value ok");
        assert!(matches!(
            resp,
            userscript_engine::GmBridgeResponse::Value { value } if value == "solarized"
        ));
        assert_eq!(bridge.flush_kv_blocking(), 0);
        assert_eq!(bridge.kv_pending_len(), 0);
        let persisted = UserscriptStorage::open(&dir.path().join("userscripts_kv.sqlite"))
            .expect("reopen kv db")
            .gm_get_value(&script_id, "theme")
            .expect("read kv");
        assert_eq!(persisted, Some(serde_json::json!("solarized")));

        // 2. GM_registerMenuCommand surfaces into registered_menu_commands
        let (bridge, meta, req) = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "register_menu_command",
                r#"{"caption":"Toggle Zen Reader","access_key":"z"}"#,
            )
            .expect("prepare register_menu_command");
        let resp = rt.block_on(bridge.handle(&meta, req)).expect("register ok");
        assert!(matches!(
            resp,
            userscript_engine::GmBridgeResponse::MenuCommandRegistered { .. }
        ));
        ui.refresh_menu_commands();
        assert_eq!(ui.registered_menu_commands.len(), 1);
        assert_eq!(ui.registered_menu_commands[0].caption, "Toggle Zen Reader");

        // 3. Un-granted GM_setClipboard is denied by GmBridge
        let (bridge, meta, req) = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "set_clipboard",
                r#"{"data":"secret","mime_type":"text/plain"}"#,
            )
            .expect("prepare set_clipboard");
        assert!(rt.block_on(bridge.handle(&meta, req)).is_err());

        // 4. SSRF cloud metadata + undeclared @connect host are blocked fail-closed
        for url in ["http://169.254.169.254/latest/meta-data/", "https://evil.invalid/exfil"] {
            let payload = format!(r#"{{"request":{{"method":"GET","url":"{url}"}}}}"#);
            let (bridge, meta, req) = ui
                .prepare_gm_dispatch(tab, GM_TEST_URL, &script_id, "xml_http_request", &payload)
                .expect("prepare xhr");
            assert!(rt.block_on(bridge.handle(&meta, req)).is_err(), "{url}");
        }

        // 5. Safe Mode rejects ALL GM_* dispatches fail-closed
        ui.set_safe_mode(true);
        let safe_err = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "get_value",
                r#"{"key":"theme"}"#,
            )
            .expect_err("safe mode must block GM_*");
        assert!(safe_err.contains("Safe Mode"));
    }

    #[test]
    fn gm_ipc_gate0_hardening_fails_closed() {
        let dir = tempdir().expect("tempdir");
        let mut ui = UserscriptPanelState::new(dir.path().to_path_buf(), false);
        let (script_id, tab) = install_and_inject(&mut ui);
        let get = r#"{"key":"k","default_value":null}"#;

        // Baseline: the legitimate request passes (payload op equal to IPC op is accepted).
        ui.prepare_gm_dispatch(tab, GM_TEST_URL, &script_id, "get_value", get)
            .expect("baseline get_value");
        ui.prepare_gm_dispatch(
            tab,
            GM_TEST_URL,
            &script_id,
            "get_value",
            r#"{"op":"get_value","key":"k"}"#,
        )
        .expect("matching payload op is accepted");

        // 1. Payload `op` that disagrees with the IPC `op` is rejected (never preferred).
        let err = ui
            .prepare_gm_dispatch(
                tab,
                GM_TEST_URL,
                &script_id,
                "get_value",
                r#"{"op":"xml_http_request","key":"k","request":{"method":"GET","url":"https://api.example.org/"}}"#,
            )
            .expect_err("mismatched payload op must fail");
        assert!(err.contains("does not match IPC op"), "{err}");
        assert!(
            UserscriptPanelState::parse_gm_request("", "{}", "https://example.org").is_err(),
            "empty IPC op must fail"
        );

        // 2. A `script_id` the shell never injected into this tab (or any tab) fails closed.
        let err = ui
            .prepare_gm_dispatch(tab, GM_TEST_URL, "forged-script-id", "get_value", get)
            .expect_err("uninjected script_id");
        assert!(err.contains("not injected"), "{err}");
        let other_tab = TabId::new();
        let err = ui
            .prepare_gm_dispatch(other_tab, GM_TEST_URL, &script_id, "get_value", get)
            .expect_err("script injected into a different tab must not be honoured here");
        assert!(err.contains("not injected"), "{err}");

        // 3. Committed URL no longer matches the script's @match.
        let err = ui
            .prepare_gm_dispatch(tab, "https://evil.example/", &script_id, "get_value", get)
            .expect_err("URL-mismatched @match");
        assert!(err.contains("does not match"), "{err}");

        // 4. Oversized payload (> 64 KiB).
        let big = format!(
            r#"{{"key":"k","value":"{}"}}"#,
            "A".repeat(GM_MAX_PAYLOAD_BYTES + 1)
        );
        let err = ui
            .prepare_gm_dispatch(tab, GM_TEST_URL, &script_id, "set_value", &big)
            .expect_err("oversized payload");
        assert!(err.contains("exceeds"), "{err}");

        // 5. Per-(tab, script) token bucket: burst 40, then 20/s refill.
        let mut limited = UserscriptPanelState::new(dir.path().to_path_buf(), false);
        let (sid, tab2) = install_and_inject(&mut limited);
        let t0 = Instant::now();
        for i in 0..40 {
            assert!(
                limited.rate_limit_allows(tab2, &sid, t0),
                "burst request {i} must pass"
            );
        }
        assert!(!limited.rate_limit_allows(tab2, &sid, t0), "41st burst request must fail");
        let err = limited
            .prepare_gm_dispatch_at(tab2, GM_TEST_URL, &sid, "get_value", get, t0)
            .expect_err("rate-limited dispatch");
        assert!(err.contains("rate limit"), "{err}");
        let later = t0 + std::time::Duration::from_secs(1);
        for i in 0..20 {
            assert!(limited.rate_limit_allows(tab2, &sid, later), "refill {i}");
        }
        assert!(!limited.rate_limit_allows(tab2, &sid, later));
        // A different tab keeps its own independent bucket.
        let tab3 = TabId::new();
        assert!(limited.rate_limit_allows(tab3, &sid, t0));

        // 6. Closing a tab revokes its injection allowlist.
        ui.forget_tab(tab);
        let err = ui
            .prepare_gm_dispatch(tab, GM_TEST_URL, &script_id, "get_value", get)
            .expect_err("closed tab");
        assert!(err.contains("not injected"), "{err}");
    }
}
