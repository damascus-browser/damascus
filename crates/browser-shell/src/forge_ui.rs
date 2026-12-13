//! Trusted user-invoked Plugin Forge chrome UI (`Cmd+Shift+P -> Forge Plugin`),
//! structured [`CapabilityDiff`] review card, and `--safe-mode` plugin bypass state.
//!
//! Security boundary: This module is reachable strictly from trusted local browser chrome
//! actions and is never exposed over external MCP, Instrumentation Bus, or WebDriver BiDi.

use crate::theme::ChromePalette;
use anyhow::{Result, bail};
use gpui::{AnyElement, App, MouseButton, MouseDownEvent, Window, deferred, div, prelude::*, px};
use plugin_forge::{
    CapabilityDiff, PluginCapabilities, PluginManifest, PluginRuntimeKind, PluginStore,
    lint_and_strip_source,
};
use std::path::PathBuf;

/// Chrome-local state for the user-invoked Malleable Browser Plugin Forge overlay.
#[derive(Debug)]
pub struct ForgePanelState {
    pub open: bool,
    pub safe_mode: bool,
    plugins_dir: PathBuf,
    store: Option<PluginStore>,
    pub pending_diff: Option<CapabilityDiff>,
    pub pending_manifest: Option<PluginManifest>,
    pub pending_stripped_js: Option<String>,
    pub status_message: String,
}

impl ForgePanelState {
    /// Creates lazy-initialized Forge state with zero disk I/O during shell startup.
    #[must_use]
    pub fn new(profile_dir: PathBuf, safe_mode: bool) -> Self {
        let status_message = if safe_mode {
            "Safe Mode is on. All custom plugins are paused.".to_owned()
        } else {
            "Plugins cannot read cookies, passwords, or send data without your approval.".to_owned()
        };
        Self {
            open: false,
            safe_mode,
            plugins_dir: profile_dir.join("plugins"),
            store: None,
            pending_diff: None,
            pending_manifest: None,
            pending_stripped_js: None,
            status_message,
        }
    }

    /// Lazily opens the persistent SHA-256 [`PluginStore`] under `profile_dir/plugins`.
    pub fn ensure_store(&mut self) -> Result<&mut PluginStore> {
        if self.store.is_none() {
            let opened = PluginStore::open(&self.plugins_dir, self.safe_mode)?;
            self.store = Some(opened);
        }
        self.store
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("plugin store uninitialized"))
    }

    /// Opens or closes the Forge overlay from trusted chrome (`Cmd+Shift+P -> Forge Plugin`).
    #[allow(dead_code)]
    pub fn toggle(&mut self) {
        self.open = !self.open;
        if self.open
            && let Err(err) = self.ensure_store()
        {
            self.status_message = format!("Plugin store unavailable: {err}");
        }
    }

    /// Enables or disables Safe Mode at runtime without deleting installed plugin revisions.
    pub fn set_safe_mode(&mut self, safe_mode: bool) {
        self.safe_mode = safe_mode;
        if let Some(ref mut store) = self.store {
            store.set_safe_mode(safe_mode);
        }
        self.status_message = if safe_mode {
            "Safe Mode enabled: all user plugins bypassed cleanly.".to_owned()
        } else {
            format!(
                "Safe Mode disabled ({} active plugin(s)).",
                self.active_plugin_count()
            )
        };
    }

    /// Returns the number of currently runnable plugins (always `0` in `--safe-mode`).
    #[must_use]
    pub fn active_plugin_count(&self) -> usize {
        if self.safe_mode {
            return 0;
        }
        self.store.as_ref().map_or(0, |s| s.active_plugins().len())
    }

    /// Validates, lints/strips via `oxc`, and stages a [`CapabilityDiff`] preview for explicit
    /// user review without activating the plugin.
    pub fn preview_candidate(
        &mut self,
        manifest: PluginManifest,
        ts_or_js_source: &str,
    ) -> Result<CapabilityDiff> {
        manifest.validate_hard_security_invariants()?;
        let lint = lint_and_strip_source(ts_or_js_source, true, &manifest);
        if !lint.passed {
            let reasons: Vec<String> = lint
                .violations
                .iter()
                .map(|v| format!("{}: {}", v.rule_id, v.message))
                .collect();
            bail!("oxc AST security lint rejected candidate: {}", reasons.join("; "));
        }
        let store = self.ensure_store()?;
        let existing_manifest = store.get_state(&manifest.id).and_then(|rec| {
            rec.revisions
                .iter()
                .find(|r| r.version_num == rec.active_version)
                .map(|r| &r.manifest)
        });
        let diff = PluginManifest::diff_capabilities(existing_manifest, &manifest);
        self.pending_diff = Some(diff.clone());
        self.pending_manifest = Some(manifest);
        self.pending_stripped_js = Some(
            lint.stripped_js
                .unwrap_or_else(|| ts_or_js_source.to_owned()),
        );
        self.status_message = format!(
            "Staged Capability Diff for '{}' — review permissions before approving.",
            diff.plugin_id
        );
        Ok(diff)
    }

    /// Generates a least-privilege zero-network draft plugin preview scoped to `active_origin`
    /// so the user can inspect a live [`CapabilityDiff`] directly from chrome.
    pub fn preview_draft_for_origin(&mut self, active_origin: &str) -> Result<CapabilityDiff> {
        let origin = if active_origin.trim().is_empty() {
            "https://example.org".to_owned()
        } else {
            active_origin.trim().to_owned()
        };
        let manifest = PluginManifest {
            id: "reader-focus-draft".to_owned(),
            name: "Reader Focus Helper".to_owned(),
            version: "0.1.0".to_owned(),
            description: format!("Zero-network reading helper scoped to {origin}"),
            runtime: PluginRuntimeKind::IsolatedScript,
            capabilities: PluginCapabilities {
                match_origins: vec![origin],
                network_allowlist: Vec::new(),
                inject_css: true,
                dom_access: true,
                ..PluginCapabilities::default()
            },
            upstream_reference: None,
        };
        let draft_ts = "export function enhance(maxWidthPx: number): string { return `${maxWidthPx}px`; }";
        self.preview_candidate(manifest, draft_ts)
    }

    /// Commits the staged candidate into the immutable SHA-256 [`PluginStore`] after user approval.
    pub fn approve_pending_diff(&mut self) -> Result<String> {
        if self.safe_mode {
            bail!("Cannot activate plugins while --safe-mode is enabled");
        }
        let Some(manifest) = self.pending_manifest.take() else {
            bail!("no staged plugin candidate to approve");
        };
        let stripped_js = self.pending_stripped_js.take().unwrap_or_default();
        let store = self.ensure_store()?;
        let rev = store.commit_revision(manifest.clone(), stripped_js, None, None)?;
        self.pending_diff = None;
        let msg = format!(
            "Committed '{}' v{} (sha256: {}…)",
            manifest.id,
            rev.version_num,
            &rev.sha256[..rev.sha256.len().min(12)]
        );
        self.status_message = msg.clone();
        Ok(msg)
    }

    /// Discards any staged [`CapabilityDiff`] candidate without modifying [`PluginStore`].
    pub fn reject_pending_diff(&mut self) {
        self.pending_diff = None;
        self.pending_manifest = None;
        self.pending_stripped_js = None;
        self.status_message = "Rejected staged plugin candidate.".to_owned();
    }
}

/// Renders the trusted chrome Plugin Forge & Capability Diff modal overlay above `NativeView`.
#[allow(clippy::too_many_arguments)]
pub fn render_forge_overlay<FClose, FPreview, FApprove, FReject, FSafe>(
    state: &ForgePanelState,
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
        .id("plugin-forge-overlay")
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
                                .child("Plugin Forge"),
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
                                    "Local Only"
                                }),
                        ),
                )
                .child(
                    div()
                        .id("forge-close-btn")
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
                .child(if state.active_plugin_count() == 0 {
                    format!("No active plugins. {}", state.status_message)
                } else {
                    format!(
                        "{} active plugin(s). {}",
                        state.active_plugin_count(),
                        state.status_message
                    )
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("forge-preview-draft-btn")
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
                        .child("Preview Draft for This Site"),
                )
                .child(
                    div()
                        .id("forge-safe-mode-btn")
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
        let has_egress = !diff.added_network_hosts.is_empty();
        let mut diff_card = div()
            .id("forge-capability-diff-card")
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if has_egress {
                p.warning_bg
            } else {
                p.toolbar_bg
            })
            .border_1()
            .border_color(if has_egress { p.danger } else { p.control_border })
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .text_xs()
                    .text_color(if has_egress { p.danger } else { p.text_primary })
                    .child(format!(
                        "Review Permissions: '{}' ({}) • {}",
                        diff.plugin_id,
                        if diff.is_new_plugin {
                            "New Plugin"
                        } else {
                            "Update"
                        },
                        if has_egress {
                            "Requests network access"
                        } else {
                            "No network access"
                        }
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
                        .id("forge-approve-btn")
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
                        .child("Install Plugin"),
                )
                .child(
                    div()
                        .id("forge-reject-btn")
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

    deferred(modal).with_priority(3).into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn safe_mode_disables_all_plugins_and_blocks_activation() {
        let dir = tempdir().expect("tempdir");
        let mut forge = ForgePanelState::new(dir.path().to_path_buf(), false);
        let diff = forge
            .preview_draft_for_origin("https://docs.rs")
            .expect("preview draft");
        assert!(diff.is_new_plugin);
        assert!(diff.added_network_hosts.is_empty());
        assert_eq!(diff.added_origins, vec!["https://docs.rs"]);

        let committed = forge.approve_pending_diff().expect("commit");
        assert!(committed.contains("reader-focus-draft"));
        assert_eq!(forge.active_plugin_count(), 1);

        // Switching to --safe-mode immediately bypasses all user plugins cleanly.
        let mut safe_forge = ForgePanelState::new(dir.path().to_path_buf(), true);
        safe_forge.ensure_store().expect("open store");
        assert_eq!(safe_forge.active_plugin_count(), 0);
        let _ = safe_forge
            .preview_draft_for_origin("https://docs.rs")
            .expect("preview still works in safe mode");
        assert!(
            safe_forge.approve_pending_diff().is_err(),
            "safe mode must block activating new plugins"
        );
    }

    #[test]
    fn capability_diff_rejects_forbidden_cookie_and_ast_exfil_candidates() {
        let dir = tempdir().expect("tempdir");
        let mut forge = ForgePanelState::new(dir.path().to_path_buf(), false);

        // Forbidden cookie access fails hard manifest invariant check
        let bad_manifest = PluginManifest {
            id: "bad-cookie-plugin".to_owned(),
            name: "Bad".to_owned(),
            version: "0.1.0".to_owned(),
            description: String::new(),
            runtime: PluginRuntimeKind::IsolatedScript,
            capabilities: PluginCapabilities {
                allow_cookie_access: true,
                ..PluginCapabilities::default()
            },
            upstream_reference: None,
        };
        assert!(forge.preview_candidate(bad_manifest, "const x = 1;").is_err());

        // Forbidden eval() / document.cookie in source fails oxc AST lint
        let valid_manifest = PluginManifest {
            id: "lint-blocked".to_owned(),
            name: "Lint Blocked".to_owned(),
            version: "0.1.0".to_owned(),
            description: String::new(),
            runtime: PluginRuntimeKind::IsolatedScript,
            capabilities: PluginCapabilities::default(),
            upstream_reference: None,
        };
        assert!(
            forge
                .preview_candidate(valid_manifest, "const c = document.cookie; eval(c);")
                .is_err()
        );
    }
}
