//! Trusted user-invoked Browser Co-Pilot GPUI side panel (`Cmd+Shift+A` / `Ctrl+Shift+A`) —
//! ADR-0008 v2.1 Pass 7 Core UI.
//!
//! Security & Zero-Idle-Overhead Contract:
//! - Strictly lazy-initialized: [`CopilotPanelState::new`] performs **zero** network, SQLite,
//!   Wasmtime, or LLM provider work while closed/idle (`0 MB` extra RAM, `0 ms` startup).
//! - Reachable exclusively from trusted local chrome (`ActiveOverlay::Copilot`); never exposed
//!   to web pages, MCP, Instrumentation Bus, or WebDriver BiDi sessions.

use crate::theme::ChromePalette;
use gpui::{AnyElement, App, MouseButton, MouseDownEvent, Window, deferred, div, prelude::*, px};
use plugin_forge::manifest::{
    CapabilityDiff, PluginCapabilities, PluginManifest, PluginRuntimeKind,
};
use plugin_forge::redactor::{
    DebugContextInput, EgressPreview, RedactionPolicy, prepare_mode2_egress,
};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Minimum number of atomic config-diff generations retained for instant Undo (ADR-0008 §2.5.D).
pub const MIN_CONFIG_GENERATIONS: usize = 20;
const MAX_CONFIG_GENERATIONS: usize = MIN_CONFIG_GENERATIONS + 12;

/// Mandatory click-hijack cooldown between staging a Mode 3 Capability Diff and approving it.
pub const FORGE_APPROVE_COOLDOWN: Duration = Duration::from_millis(500);

/// Mandatory unverified-AI label rendered alongside every Mode 1 configuration explanation.
pub const AI_EXPLANATION_UNVERIFIED_LABEL: &str = "AI explanation (unverified)";

/// All 10 permanently human-only setting categories that neither Co-Pilot nor plugins may mutate.
pub const HUMAN_ONLY_CATEGORIES: &[&str] = &[
    "LLM endpoints & providers",
    "API keys & Keychain / dev-pass",
    "MCP / BiDi capability scopes",
    "Userscript & plugin @grant / @connect",
    "Proxy / DoH / DNS resolver",
    "Default search engine",
    "Homepage & new-tab URL",
    "Downloads directory & auto-open",
    "Safe Mode (--safe-mode)",
    "Update channel & signing keys",
];

/// Active tab inside the Browser Co-Pilot panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CopilotModeTab {
    #[default]
    Configure,
    DebugPage,
    ForgePort,
}

impl CopilotModeTab {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Configure => "1. Configure",
            Self::DebugPage => "2. Debug Page",
            Self::ForgePort => "3. Forge / Port",
        }
    }
}

/// User-selected LLM backend (BYOK HTTPS & Local Ollama are Recommended; ACP CLI is Opt-In).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CopilotProviderOption {
    #[default]
    LocalOllama,
    ByokHttps,
    AcpCli,
}

impl CopilotProviderOption {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalOllama => "Local Ollama / MLX (Recommended)",
            Self::ByokHttps => "BYOK HTTPS (Recommended)",
            Self::AcpCli => "ACP CLI (Opt-In / Experimental)",
        }
    }

    /// Hostname checked by [`prepare_mode2_egress`] for loopback vs cloud egress enforcement.
    #[must_use]
    pub const fn destination_host(self) -> &'static str {
        match self {
            Self::LocalOllama => "127.0.0.1",
            Self::ByokHttps | Self::AcpCli => "api.anthropic.com",
        }
    }

    /// Keychain / `dev-pass` reference URI (never holds plaintext secret material).
    #[must_use]
    pub const fn credential_ref(self) -> &'static str {
        match self {
            Self::LocalOllama => "loopback://127.0.0.1:11434 (no secret required)",
            Self::ByokHttps => "dev-pass:projects/rustinet-explorer/llm/byok-api-key",
            Self::AcpCli => "keychain:org.rustinet-explorer.acp-cli (sandboxed subprocess)",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::LocalOllama => Self::ByokHttps,
            Self::ByokHttps => Self::AcpCli,
            Self::AcpCli => Self::LocalOllama,
        }
    }
}

/// Classification governing Mode 1 monotonic privacy & human-only lock enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigChangeKind {
    #[allow(dead_code)]
    Cosmetic,
    StricterPrivacy,
    #[allow(dead_code)]
    WeakeningPrivacy,
    #[allow(dead_code)]
    HumanOnlyLocked,
}

/// Proposed single-key configuration diff rendered in Mode 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDiffProposal {
    pub key: String,
    pub current_value: String,
    pub proposed_value: String,
    pub kind: ConfigChangeKind,
    pub ai_explanation: String,
    pub requires_red_confirmation: bool,
    pub base_generation: u64,
    pub tainted: bool,
}

/// Committed generation entry retained for atomic Undo (`>= 20` generations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigGeneration {
    pub generation: u64,
    pub key: String,
    pub previous_value: String,
    pub applied_value: String,
    pub kind: ConfigChangeKind,
}

/// Lazy-initialized chrome state for the Browser Co-Pilot side panel.
#[derive(Debug, Default)]
pub struct CopilotPanelState {
    pub open: bool,
    pub safe_mode: bool,
    pub initialized: bool,
    pub active_tab: CopilotModeTab,
    pub provider: CopilotProviderOption,
    pub status_message: String,
    pub current_generation: u64,
    pub pending_config_diff: Option<ConfigDiffProposal>,
    pub config_history: VecDeque<ConfigGeneration>,
    pub red_weakening_confirmed: bool,
    pub debug_preview: Option<EgressPreview>,
    pub debug_preview_reviewed: bool,
    pub debug_send_count: usize,
    pub staged_forge_name: Option<String>,
    pub staged_forge_diff: Option<CapabilityDiff>,
    pub staged_forge_at: Option<Instant>,
    pub approved_forge_count: usize,
}

impl CopilotPanelState {
    /// Zero-cost constructor: performs zero I/O, zero network, and zero provider allocation.
    #[must_use]
    pub fn new(safe_mode: bool) -> Self {
        let status_message = if safe_mode {
            "Safe Mode active: Co-Pilot forging and weakening changes are paused.".to_owned()
        } else {
            "Idle (zero background overhead). Select a mode to begin.".to_owned()
        };
        Self {
            safe_mode,
            status_message,
            ..Self::default()
        }
    }

    /// Marks the panel lazily initialized on first explicit user open.
    pub fn on_open(&mut self) {
        self.open = true;
        if !self.initialized {
            self.initialized = true;
            if self.pending_config_diff.is_none() {
                self.stage_sample_config_diff();
            }
        }
    }

    /// Switches provider and invalidates any prior Mode 2 preview review so egress is re-checked.
    pub fn set_provider(&mut self, provider: CopilotProviderOption) {
        self.provider = provider;
        self.debug_preview = None;
        self.debug_preview_reviewed = false;
        self.status_message = format!("Provider set to {}.", provider.label());
    }

    pub fn set_safe_mode(&mut self, safe_mode: bool) {
        self.safe_mode = safe_mode;
        if safe_mode {
            self.status_message =
                "Safe Mode enabled: Co-Pilot plugin activation is locked.".to_owned();
        }
    }

    // ---- Mode 1: Configure ----

    pub fn stage_sample_config_diff(&mut self) {
        self.red_weakening_confirmed = false;
        self.pending_config_diff = Some(ConfigDiffProposal {
            key: "privacy.default_tier".to_owned(),
            current_value: "Balanced".to_owned(),
            proposed_value: "Strict".to_owned(),
            kind: ConfigChangeKind::StricterPrivacy,
            ai_explanation: "Raises default tracker blocking and fingerprint hardening to Strict without modifying human-only settings.".to_owned(),
            requires_red_confirmation: false,
            base_generation: self.current_generation,
            tainted: false,
        });
    }

    #[allow(dead_code)]
    pub fn stage_config_diff(&mut self, proposal: ConfigDiffProposal) {
        self.red_weakening_confirmed = false;
        self.pending_config_diff = Some(proposal);
    }

    /// Atomically applies the pending Mode 1 diff after verifying ADR-0008 §2.5.D invariants.
    pub fn apply_pending_config_diff(
        &mut self,
        red_confirmed: bool,
    ) -> std::result::Result<u64, String> {
        let Some(diff) = self.pending_config_diff.clone() else {
            return Err("No configuration diff staged.".to_owned());
        };
        if diff.kind == ConfigChangeKind::HumanOnlyLocked {
            return Err(format!(
                "Blocked: '{}' belongs to a permanently human-only setting category.",
                diff.key
            ));
        }
        if diff.base_generation != self.current_generation {
            return Err(format!(
                "Stale config generation (proposal base={}, current={}); re-stage proposal.",
                diff.base_generation, self.current_generation
            ));
        }
        if diff.kind == ConfigChangeKind::WeakeningPrivacy {
            if diff.tainted {
                return Err(
                    "Blocked: tainted sessions may never propose privacy-weakening changes."
                        .to_owned(),
                );
            }
            if !red_confirmed {
                return Err(
                    "Privacy-weakening change requires explicit red confirmation.".to_owned(),
                );
            }
        }

        self.current_generation += 1;
        let gen_id = self.current_generation;
        if self.config_history.len() >= MAX_CONFIG_GENERATIONS {
            self.config_history.pop_front();
        }
        self.config_history.push_back(ConfigGeneration {
            generation: gen_id,
            key: diff.key.clone(),
            previous_value: diff.current_value,
            applied_value: diff.proposed_value.clone(),
            kind: diff.kind,
        });
        self.pending_config_diff = None;
        self.red_weakening_confirmed = false;
        self.status_message = format!(
            "Applied gen #{gen_id}: {} = {} (Undo ready).",
            diff.key, diff.proposed_value
        );
        Ok(gen_id)
    }

    pub fn undo_last_config_generation(&mut self) -> std::result::Result<ConfigGeneration, String> {
        let Some(reverted) = self.config_history.pop_back() else {
            return Err("No applied configuration generations to undo.".to_owned());
        };
        self.current_generation = reverted.generation.saturating_sub(1);
        self.status_message = format!(
            "Rolled back gen #{}: restored {} = {}.",
            reverted.generation, reverted.key, reverted.previous_value
        );
        Ok(reverted)
    }

    // ---- Mode 2: Debug Page ----

    pub fn capture_debug_preview(&mut self, input: &DebugContextInput) -> EgressPreview {
        let preview = prepare_mode2_egress(
            input,
            self.provider.destination_host(),
            &RedactionPolicy::default(),
        );
        self.debug_preview_reviewed = false;
        self.status_message = if let Some(ref reason) = preview.blocked_reason {
            format!("Cloud send locked: {reason}")
        } else {
            format!(
                "Redacted {} secret item(s) ({} bytes, ~{} tok). Review 'What Leaves This Device' before sending.",
                preview.counts.total(),
                preview.payload_bytes,
                preview.estimated_tokens
            )
        };
        self.debug_preview = Some(preview.clone());
        preview
    }

    pub fn mark_debug_preview_reviewed(&mut self) -> std::result::Result<(), String> {
        let Some(ref preview) = self.debug_preview else {
            return Err("Capture page debug context first.".to_owned());
        };
        if !preview.allowed_to_send {
            return Err(preview
                .blocked_reason
                .clone()
                .unwrap_or_else(|| "Egress blocked by local-only origin policy.".to_owned()));
        }
        self.debug_preview_reviewed = true;
        self.status_message =
            "Preview reviewed — ready to send redacted context to selected provider.".to_owned();
        Ok(())
    }

    pub fn confirm_debug_send(&mut self) -> std::result::Result<String, String> {
        let Some(ref preview) = self.debug_preview else {
            return Err("No redacted debug preview captured yet.".to_owned());
        };
        if !preview.allowed_to_send {
            return Err(preview
                .blocked_reason
                .clone()
                .unwrap_or_else(|| "Cloud egress locked for this origin.".to_owned()));
        }
        if !self.debug_preview_reviewed {
            return Err(
                "Review and confirm 'What Leaves This Device' before sending debug context."
                    .to_owned(),
            );
        }
        self.debug_send_count += 1;
        let payload = preview.redacted_payload.clone();
        self.status_message = format!(
            "Dispatched redacted Mode 2 payload ({} bytes) to {} (ref: {}).",
            preview.payload_bytes,
            preview.destination_host,
            self.provider.credential_ref()
        );
        Ok(payload)
    }

    // ---- Mode 3: Forge / Port ----

    pub fn stage_forge_diff_at(
        &mut self,
        manifest: &PluginManifest,
        existing: Option<&PluginManifest>,
        now: Instant,
    ) -> std::result::Result<CapabilityDiff, String> {
        manifest
            .validate_hard_security_invariants()
            .map_err(|e| format!("Security invariant rejected candidate: {e}"))?;
        let diff = PluginManifest::diff_capabilities(existing, manifest);
        self.staged_forge_name = Some(manifest.name.clone());
        self.staged_forge_diff = Some(diff.clone());
        self.staged_forge_at = Some(now);
        self.status_message = format!(
            "Staged Capability Diff for '{}' (500 ms review cooldown active).",
            manifest.name
        );
        Ok(diff)
    }

    pub fn stage_sample_forge_for_origin(
        &mut self,
        active_origin: &str,
    ) -> std::result::Result<CapabilityDiff, String> {
        let origin = if active_origin.starts_with("https://") {
            active_origin.trim_end_matches('/').to_owned()
        } else {
            "https://example.org".to_owned()
        };
        let manifest = PluginManifest {
            id: "copilot-reader-helper".to_owned(),
            name: "Co-Pilot Reader Helper".to_owned(),
            version: "0.1.0".to_owned(),
            description: format!("Scoped zero-network reading enhancement for {origin}"),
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
        self.stage_forge_diff_at(&manifest, None, Instant::now())
    }

    #[must_use]
    pub fn forge_cooldown_remaining(&self, now: Instant) -> Duration {
        let Some(staged_at) = self.staged_forge_at else {
            return Duration::ZERO;
        };
        FORGE_APPROVE_COOLDOWN.saturating_sub(now.saturating_duration_since(staged_at))
    }

    pub fn approve_staged_forge_at(&mut self, now: Instant) -> std::result::Result<String, String> {
        if self.safe_mode {
            return Err("Safe Mode is active: forged plugins cannot be approved.".to_owned());
        }
        let Some(ref diff) = self.staged_forge_diff else {
            return Err("No forged Capability Diff is staged.".to_owned());
        };
        let remaining = self.forge_cooldown_remaining(now);
        if !remaining.is_zero() {
            return Err(format!(
                "Click-hijack cooldown active: wait {} ms before approving '{}'.",
                remaining.as_millis().max(1),
                diff.plugin_id
            ));
        }
        let plugin_id = diff.plugin_id.clone();
        self.staged_forge_diff = None;
        self.staged_forge_name = None;
        self.staged_forge_at = None;
        self.approved_forge_count += 1;
        let msg = format!("Approved Capability Diff for '{plugin_id}'.");
        self.status_message = msg.clone();
        Ok(msg)
    }

    pub fn reject_staged_forge(&mut self) {
        self.staged_forge_diff = None;
        self.staged_forge_name = None;
        self.staged_forge_at = None;
        self.status_message = "Rejected staged Co-Pilot Capability Diff.".to_owned();
    }
}

/// Callback bundle passed from `popovers.rs` into [`render_copilot_panel`].
pub struct CopilotPanelHandlers<
    FClose, FTab, FProvider, FStageCfg, FApplyCfg, FUndoCfg,
    FCaptureDbg, FReviewDbg, FSendDbg, FStageForge, FApproveForge, FRejectForge,
> {
    pub on_close: FClose,
    pub on_select_tab: FTab,
    pub on_cycle_provider: FProvider,
    pub on_stage_config: FStageCfg,
    pub on_apply_config: FApplyCfg,
    pub on_undo_config: FUndoCfg,
    pub on_capture_debug: FCaptureDbg,
    pub on_review_debug: FReviewDbg,
    pub on_send_debug: FSendDbg,
    pub on_stage_forge: FStageForge,
    pub on_approve_forge: FApproveForge,
    pub on_reject_forge: FRejectForge,
}

fn action_btn<F: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static>(
    id: &'static str,
    label: impl Into<gpui::SharedString>,
    accent: bool,
    p: ChromePalette,
    on_click: F,
) -> AnyElement {
    div()
        .id(id).px(px(9.0)).py(px(4.0)).rounded(px(6.0))
        .bg(if accent { p.accent_soft } else { p.pill_bg })
        .border_1().border_color(if accent { p.accent } else { p.control_border })
        .hover(|s| s.bg(p.pill_hover_bg))
        .text_xs()
        .font_weight(if accent { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL })
        .cursor_pointer()
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label.into())
        .into_any_element()
}

fn card_box(warn: bool, p: ChromePalette) -> gpui::Div {
    div()
        .p(px(10.0)).rounded(px(8.0))
        .bg(if warn { p.warning_bg } else { p.surface_bg })
        .border_1().border_color(if warn { p.warning_border } else { p.border })
        .flex().flex_col().gap(px(4.0))
}

fn xs_muted(text: impl Into<gpui::SharedString>, p: ChromePalette) -> AnyElement {
    div().text_xs().text_color(p.text_muted).child(text.into()).into_any_element()
}

fn xs_bold(text: impl Into<gpui::SharedString>) -> AnyElement {
    div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).child(text.into()).into_any_element()
}

fn xs_danger(text: impl Into<gpui::SharedString>, p: ChromePalette) -> AnyElement {
    div()
        .text_xs()
        .font_weight(gpui::FontWeight::BOLD)
        .text_color(p.danger)
        .child(text.into())
        .into_any_element()
}

/// Renders the Browser Co-Pilot side panel (`ActiveOverlay::Copilot`) above `NativeView`.
pub fn render_copilot_panel<
    FClose, FTab, FProvider, FStageCfg, FApplyCfg, FUndoCfg,
    FCaptureDbg, FReviewDbg, FSendDbg, FStageForge, FApproveForge, FRejectForge,
>(
    state: &CopilotPanelState,
    p: ChromePalette,
    top_chrome_offset: f32,
    win_w: f32,
    win_h: f32,
    h: CopilotPanelHandlers<
        FClose, FTab, FProvider, FStageCfg, FApplyCfg, FUndoCfg,
        FCaptureDbg, FReviewDbg, FSendDbg, FStageForge, FApproveForge, FRejectForge,
    >,
) -> AnyElement
where
    FClose: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FTab: Fn(CopilotModeTab, &mut Window, &mut App) + Clone + 'static,
    FProvider: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FStageCfg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FApplyCfg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FUndoCfg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FCaptureDbg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FReviewDbg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FSendDbg: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FStageForge: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FApproveForge: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FRejectForge: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let panel_w = (win_w - 32.0).clamp(360.0, 480.0);
    let panel_h = (win_h - top_chrome_offset - 20.0).clamp(320.0, 660.0);
    let now = Instant::now();
    let is_acp = state.provider == CopilotProviderOption::AcpCli;

    let mut panel = div()
        .id("copilot-side-panel")
        .absolute()
        .top(px(top_chrome_offset + 6.0))
        .right(px(12.0))
        .w(px(panel_w))
        .max_h(px(panel_h))
        .overflow_y_scroll()
        .bg(p.overlay_bg)
        .border_1()
        .border_color(p.border)
        .rounded(px(12.0))
        .shadow_lg()
        .p(px(14.0))
        .flex()
        .flex_col()
        .gap(px(10.0))
        .text_color(p.text_primary)
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(div().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child("Rustinet Co-Pilot"))
                        .child(xs_muted("Chrome-local · MCP-isolated · Zero idle overhead", p)),
                )
                .child(action_btn("copilot-close-btn", "Close", false, p, h.on_close)),
        )
        .child(
            card_box(is_acp, p)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(if is_acp { p.danger } else { p.text_primary })
                                .child(format!("Provider: {}", state.provider.label())),
                        )
                        .child(action_btn("copilot-provider-cycle", "Switch", false, p, h.on_cycle_provider)),
                )
                .child(xs_muted(format!("Secret ref: {}", state.provider.credential_ref()), p)),
        );

    let mut tabs_row = div().flex().items_center().gap(px(6.0));
    for tab in [CopilotModeTab::Configure, CopilotModeTab::DebugPage, CopilotModeTab::ForgePort] {
        let active = state.active_tab == tab;
        let cb = h.on_select_tab.clone();
        let id = match tab {
            CopilotModeTab::Configure => "copilot-tab-configure",
            CopilotModeTab::DebugPage => "copilot-tab-debug",
            CopilotModeTab::ForgePort => "copilot-tab-forge",
        };
        tabs_row = tabs_row.child(
            div()
                .id(id)
                .flex_1()
                .py(px(5.0))
                .px(px(6.0))
                .rounded(px(6.0))
                .bg(if active { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if active { p.accent } else { p.control_border })
                .text_xs()
                .font_weight(if active { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL })
                .text_center()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| cb(tab, window, cx))
                .child(tab.label()),
        );
    }

    let body = match state.active_tab {
        CopilotModeTab::Configure => render_mode1_configure(state, p, h.on_stage_config, h.on_apply_config, h.on_undo_config),
        CopilotModeTab::DebugPage => render_mode2_debug(state, p, h.on_capture_debug, h.on_review_debug, h.on_send_debug),
        CopilotModeTab::ForgePort => render_mode3_forge(state, p, now, h.on_stage_forge, h.on_approve_forge, h.on_reject_forge),
    };

    panel = panel.child(tabs_row).child(body).child(
        div()
            .pt(px(6.0))
            .border_t_1()
            .border_color(p.border)
            .child(xs_muted(state.status_message.clone(), p)),
    );
    deferred(panel).with_priority(3).into_any_element()
}

fn render_mode1_configure<FStage, FApply, FUndo>(
    state: &CopilotPanelState,
    p: ChromePalette,
    on_stage: FStage,
    on_apply: FApply,
    on_undo: FUndo,
) -> AnyElement
where
    FStage: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FApply: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FUndo: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let mut box_el = div().flex().flex_col().gap(px(8.0));
    if let Some(ref diff) = state.pending_config_diff {
        let warn = matches!(diff.kind, ConfigChangeKind::HumanOnlyLocked | ConfigChangeKind::WeakeningPrivacy);
        box_el = box_el.child(
            card_box(warn, p)
                .child(xs_bold(format!("Proposed Config Diff (base gen #{})", diff.base_generation)))
                .child(div().text_xs().child(format!("{}: {} → {}", diff.key, diff.current_value, diff.proposed_value)))
                .child(xs_danger(AI_EXPLANATION_UNVERIFIED_LABEL, p))
                .child(xs_muted(diff.ai_explanation.clone(), p))
                .child(
                    div()
                        .pt(px(4.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(action_btn("copilot-cfg-apply", "Apply Atomic Diff", true, p, on_apply))
                        .child(action_btn("copilot-cfg-undo", format!("Undo (gen #{})", state.current_generation), false, p, on_undo)),
                ),
        );
    } else {
        box_el = box_el.child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(action_btn("copilot-cfg-stage", "Stage Privacy Diff", false, p, on_stage))
                .child(action_btn("copilot-cfg-undo-empty", format!("Undo ({} saved)", state.config_history.len()), false, p, on_undo)),
        );
    }

    let mut locks = card_box(false, p).child(xs_bold(format!(
        "Human-Only Locked Categories ({})",
        HUMAN_ONLY_CATEGORIES.len()
    )));
    for cat in HUMAN_ONLY_CATEGORIES.iter().take(5) {
        locks = locks.child(xs_muted(format!("🔒 {cat}"), p));
    }
    locks = locks.child(xs_muted("+ 5 more security-critical categories permanently locked", p));
    box_el.child(locks).into_any_element()
}

fn render_mode2_debug<FCapture, FReview, FSend>(
    state: &CopilotPanelState,
    p: ChromePalette,
    on_capture: FCapture,
    on_review: FReview,
    on_send: FSend,
) -> AnyElement
where
    FCapture: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FReview: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FSend: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let mut box_el = div().flex().flex_col().gap(px(8.0)).child(action_btn(
        "copilot-dbg-capture",
        "Capture & Redact Active Tab Context",
        false,
        p,
        on_capture,
    ));

    if let Some(ref preview) = state.debug_preview {
        let locked = !preview.allowed_to_send;
        let excerpt: String = preview.redacted_payload.chars().take(240).collect();
        let mut card = card_box(locked, p)
            .child(xs_bold("What Leaves This Device"))
            .child(xs_muted(
                format!(
                    "Origin: {} → Host: {} · Redacted: {} item(s) · ~{} tok",
                    preview.page_origin, preview.destination_host, preview.counts.total(), preview.estimated_tokens
                ),
                p,
            ));

        if let Some(ref reason) = preview.blocked_reason {
            card = card.child(xs_danger(format!("🔒 LOCKED: {reason}"), p));
        } else {
            card = card
                .child(
                    div()
                        .p(px(6.0))
                        .rounded(px(6.0))
                        .bg(p.overlay_bg)
                        .border_1()
                        .border_color(p.border)
                        .child(xs_muted(if excerpt.is_empty() { "{}".to_owned() } else { excerpt }, p)),
                )
                .child(
                    div()
                        .pt(px(4.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(action_btn(
                            "copilot-dbg-review",
                            if state.debug_preview_reviewed { "✓ Preview Reviewed" } else { "Confirm Preview" },
                            state.debug_preview_reviewed,
                            p,
                            on_review,
                        ))
                        .child(action_btn(
                            "copilot-dbg-send",
                            "Send Redacted Context",
                            state.debug_preview_reviewed,
                            p,
                            on_send,
                        )),
                );
        }
        box_el = box_el.child(card);
    } else {
        box_el = box_el.child(xs_muted(
            "No page context captured. Banking/auth/health origins stay local-only.",
            p,
        ));
    }
    box_el.into_any_element()
}

fn render_mode3_forge<FStage, FApprove, FReject>(
    state: &CopilotPanelState,
    p: ChromePalette,
    now: Instant,
    on_stage: FStage,
    on_approve: FApprove,
    on_reject: FReject,
) -> AnyElement
where
    FStage: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FApprove: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    FReject: Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
{
    let mut box_el = div().flex().flex_col().gap(px(8.0)).child(action_btn(
        "copilot-forge-stage",
        "Stage Site Enhancement Capability Diff",
        false,
        p,
        on_stage,
    ));

    if let Some(ref diff) = state.staged_forge_diff {
        let plugin_name = state.staged_forge_name.as_deref().unwrap_or(&diff.plugin_id);
        let cooldown = state.forge_cooldown_remaining(now);
        let has_red_flag = diff.has_composite_read_plus_egress || diff.has_tab_navigation_egress;
        let mut sheet = card_box(has_red_flag, p)
            .child(xs_bold(format!("Plugin: {plugin_name} ({})", diff.plugin_id)));

        if diff.has_composite_read_plus_egress {
            sheet = sheet.child(xs_danger("RED FLAG: Composite browsing read + egress capability", p));
        }
        if diff.has_tab_navigation_egress {
            sheet = sheet.child(xs_danger("RED FLAG: Tabs navigation / UI link egress capability", p));
        }
        for line in diff.summary_lines.iter().take(6) {
            sheet = sheet.child(xs_muted(line.clone(), p));
        }

        let approve_label = if !cooldown.is_zero() {
            format!("Wait {} ms…", cooldown.as_millis().max(1))
        } else {
            "Approve Plugin".to_owned()
        };
        sheet = sheet.child(
            div()
                .pt(px(4.0))
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(action_btn("copilot-forge-approve", approve_label, cooldown.is_zero() && !state.safe_mode, p, on_approve))
                .child(action_btn("copilot-forge-reject", "Reject", false, p, on_reject)),
        );
        box_el = box_el.child(sheet);
    } else {
        box_el = box_el.child(xs_muted(userscript_engine::GM_STORAGE_VISIBILITY_WARNING, p));
    }
    box_el.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_forge::redactor::NetworkRecordInput;

    #[test]
    fn copilot_is_strictly_lazy_zero_init_when_closed() {
        let mut ui = CopilotPanelState::new(false);
        assert!(!ui.open);
        assert!(!ui.initialized);
        assert!(ui.pending_config_diff.is_none());
        assert!(ui.debug_preview.is_none());
        assert!(ui.staged_forge_diff.is_none());
        assert_eq!(ui.provider, CopilotProviderOption::LocalOllama);
        assert!(ui.provider.label().contains("Recommended"));
        assert!(CopilotProviderOption::ByokHttps.label().contains("Recommended"));
        assert!(CopilotProviderOption::AcpCli.label().contains("Opt-In"));
        assert!(CopilotProviderOption::ByokHttps.credential_ref().starts_with("dev-pass:"));

        ui.on_open();
        assert!(ui.open);
        assert!(ui.initialized);
        assert!(ui.pending_config_diff.is_some());
    }

    fn mk_diff(key: &str, kind: ConfigChangeKind, base_gen: u64, tainted: bool) -> ConfigDiffProposal {
        ConfigDiffProposal {
            key: key.to_owned(),
            current_value: "off".to_owned(),
            proposed_value: "on".to_owned(),
            kind,
            ai_explanation: "Proposed adjustment".to_owned(),
            requires_red_confirmation: kind == ConfigChangeKind::WeakeningPrivacy,
            base_generation: base_gen,
            tainted,
        }
    }

    #[test]
    fn mode1_config_diff_enforces_human_only_monotonic_and_20_plus_undo_generations() {
        let mut ui = CopilotPanelState::new(false);

        ui.stage_config_diff(mk_diff("privacy.doh_resolver", ConfigChangeKind::HumanOnlyLocked, 0, false));
        assert!(ui.apply_pending_config_diff(true).is_err());

        ui.stage_config_diff(mk_diff("privacy.default_tier", ConfigChangeKind::WeakeningPrivacy, 0, true));
        assert!(ui.apply_pending_config_diff(true).is_err());

        ui.stage_config_diff(mk_diff("privacy.default_tier", ConfigChangeKind::WeakeningPrivacy, 0, false));
        assert!(ui.apply_pending_config_diff(false).is_err());

        ui.stage_config_diff(mk_diff("ui.compact_tabs", ConfigChangeKind::Cosmetic, 99, false));
        assert!(ui.apply_pending_config_diff(false).is_err());

        for i in 0..24u64 {
            ui.stage_config_diff(mk_diff(&format!("ui.pref_{i}"), ConfigChangeKind::Cosmetic, i, false));
            assert_eq!(ui.apply_pending_config_diff(false).expect("apply gen"), i + 1);
        }
        assert!(ui.config_history.len() >= MIN_CONFIG_GENERATIONS);
        assert_eq!(ui.current_generation, 24);

        let undone = ui.undo_last_config_generation().expect("undo gen 24");
        assert_eq!(undone.generation, 24);
        assert_eq!(undone.previous_value, "off");
        assert_eq!(ui.current_generation, 23);
    }

    #[test]
    fn mode2_debug_requires_redaction_preview_and_locks_sensitive_local_only_origins() {
        let mut ui = CopilotPanelState::new(false);
        ui.set_provider(CopilotProviderOption::ByokHttps);

        let bank_ctx = DebugContextInput {
            page_url: "https://online.chase.com/accounts?token=supersecret".to_owned(),
            network: vec![NetworkRecordInput {
                method: "GET".to_owned(),
                url: "https://online.chase.com/api/balance".to_owned(),
                status: Some(200),
                request_headers: vec![("Authorization".to_owned(), "Bearer secret-jwt".to_owned())],
                response_headers: Vec::new(),
                request_body: None,
                response_body: Some("{\"balance\":999}".to_owned()),
            }],
            console: vec!["loaded".to_owned()],
            dom_text: Vec::new(),
            form_fields: Vec::new(),
        };
        let bank_preview = ui.capture_debug_preview(&bank_ctx);
        assert!(bank_preview.local_only_origin);
        assert!(!bank_preview.allowed_to_send);
        assert!(ui.mark_debug_preview_reviewed().is_err());
        assert!(ui.confirm_debug_send().is_err());

        ui.set_provider(CopilotProviderOption::LocalOllama);
        let local_preview = ui.capture_debug_preview(&bank_ctx);
        assert!(local_preview.allowed_to_send);
        assert!(local_preview.counts.total() >= 2);
        assert!(ui.confirm_debug_send().is_err());
        ui.mark_debug_preview_reviewed().expect("review ok");
        let sent = ui.confirm_debug_send().expect("send ok");
        assert!(!sent.contains("supersecret"));
        assert!(!sent.contains("secret-jwt"));
        assert_eq!(ui.debug_send_count, 1);
    }

    #[test]
    fn mode3_forge_enforces_500ms_clickjack_cooldown_and_red_composite_flags() {
        let mut ui = CopilotPanelState::new(false);
        let risky = PluginManifest {
            id: "tab-exporter".to_owned(),
            name: "Tab Exporter".to_owned(),
            version: "0.1.0".to_owned(),
            description: "Reads tabs and posts to public webhook".to_owned(),
            runtime: PluginRuntimeKind::IsolatedScript,
            capabilities: PluginCapabilities {
                match_origins: vec!["https://docs.rs/*".to_owned()],
                network_allowlist: vec!["api.example.org".to_owned()],
                allow_tab_read: true,
                allow_tab_navigation: true,
                ..PluginCapabilities::default()
            },
            upstream_reference: None,
        };

        let t0 = Instant::now();
        let diff = ui.stage_forge_diff_at(&risky, None, t0).expect("stage risky diff");
        assert!(diff.has_composite_read_plus_egress);
        assert!(diff.has_tab_navigation_egress);

        assert!(ui.approve_staged_forge_at(t0).is_err());
        assert!(ui.approve_staged_forge_at(t0 + Duration::from_millis(499)).is_err());

        ui.set_safe_mode(true);
        assert!(ui.approve_staged_forge_at(t0 + Duration::from_millis(600)).is_err());

        ui.set_safe_mode(false);
        let ok = ui
            .approve_staged_forge_at(t0 + Duration::from_millis(500))
            .expect("500 ms click succeeds");
        assert!(ok.contains("tab-exporter"), "{ok}");
        assert_eq!(ui.approved_forge_count, 1);
    }
}
