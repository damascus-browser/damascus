//! Native Tampermonkey / Greasemonkey Userscripts chrome UI (`Cmd+Shift+P -> Userscripts`),
//! `.user.js` Capability Diff installation preview, and `--safe-mode` bypass.
//!
//! Security boundary: Strictly user-invoked from trusted local chrome and never exposed over
//! external MCP, Instrumentation Bus, or WebDriver BiDi sessions.

use crate::theme::ChromePalette;
use anyhow::{Result, bail};
use browser_ipc::UserscriptPayload;
use gpui::{AnyElement, App, MouseButton, MouseDownEvent, Window, deferred, div, prelude::*, px};
use std::collections::BTreeMap;
use std::path::PathBuf;
use userscript_engine::{
    CompiledScriptMatcher, UserscriptInstallDiff, UserscriptRegistry, UserscriptStorage,
    build_isolated_world_bundle,
};

struct CachedCompiledUserscript {
    matcher: CompiledScriptMatcher,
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
    storage: Option<UserscriptStorage>,
    compiled_cache: Vec<CachedCompiledUserscript>,
    cache_dirty: bool,
    pub pending_diff: Option<UserscriptInstallDiff>,
    pub pending_source: Option<String>,
    pub installed_summaries: Vec<(String, String, String, bool)>,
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
            compiled_cache: Vec::new(),
            cache_dirty: true,
            pending_diff: None,
            pending_source: None,
            installed_summaries: Vec::new(),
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

    fn ensure_storage(&mut self) -> Result<&UserscriptStorage> {
        if self.storage.is_none() {
            let st = UserscriptStorage::open(&self.storage_path)?;
            self.storage = Some(st);
        }
        self.storage
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("userscript storage uninitialized"))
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
        let _ = self.ensure_storage();
        for entry in installed.into_iter().filter(|e| e.enabled) {
            let Ok(matcher) = CompiledScriptMatcher::compile(&entry.parsed.metadata) else {
                continue;
            };
            let kv_snapshot = self
                .storage
                .as_ref()
                .and_then(|st| st.export_sync_snapshot(&entry.script_id).ok())
                .unwrap_or_default();
            let mut required_sources = Vec::with_capacity(entry.parsed.metadata.requires.len());
            let mut require_missing = false;
            for req in &entry.parsed.metadata.requires {
                match self
                    .storage
                    .as_ref()
                    .and_then(|st| {
                        st.get_verified_asset(&req.url, req.expected_sha256.as_deref())
                            .ok()
                            .flatten()
                    })
                {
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
                if let Some(asset) = self.storage.as_ref().and_then(|st| {
                    st.get_verified_asset(&res.url, res.expected_sha256.as_deref())
                        .ok()
                        .flatten()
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
}
