//! Unified, mutually-exclusive overlay and popover host (`ActiveOverlay`).
//!
//! Guarantees that at most one transient popover/modal is active at a time, provides a
//! click-outside dismissal scrim, unified `Escape` dismissal (with fail-closed `Deny` on
//! HITL approval sheets), Up/Down/Enter keyboard navigation inside the Command Palette,
//! and responsive centering + width/height clamping for narrow (`800x600`) windows.

use crate::engine_process::EngineSupervisor;
use crate::storage::SuggestionSource;
use crate::theme::{ChromePalette, container_badge_style};
use crate::{
    BrowserWindow, TITLEBAR_HEIGHT, TOOLBAR_HEIGHT, agent_ui, autofill_ui, copilot_ui, forge_ui,
    ml_ui, userscript_ui,
};
use browser_core::{
    ContainerId, ContainerProfile, ContextMenuActionKind, ContextMenuPayload, DownloadState,
    FingerprintLevel, PrivacyFilterEvent, SinkDecision, TabId, TabLifecycleState, TabRecord,
};
use gpui::{AnyElement, App, ClipboardItem, Context, MouseButton, Window, deferred, div, prelude::*, px, rgba};
use privacy_broker::PrivacyTier;
use tracing::warn;
use url::Url;

/// Single source of truth for which transient overlay/popover is currently open.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) enum ActiveOverlay {
    #[default]
    None,
    CommandPalette {
        selected_index: usize,
    },
    PrivacyShield,
    HistoryPanel,
    DownloadsPopover,
    ContainerPicker,
    PageContextMenu {
        tab_id: TabId,
        payload: ContextMenuPayload,
    },
    TabContextMenu {
        tab_id: TabId,
        x: f32,
    },
    OmniboxDropdown,
    Copilot,
    ForgeOverlay,
    UserscriptOverlay,
    AutofillPopover,
}

#[derive(Clone, Debug)]
enum PaletteCommandKind {
    ReopenClosedTab,
    NewPrivateTab,
    NewWorkTab,
    CreateTabGroup,
    TogglePinActiveTab,
    ToggleMuteActiveTab,
    ToggleTheme,
    TogglePrivacyShield,
    OpenCopilot,
    OpenForge,
    OpenUserscripts,
    ToggleDevTools,
    OpenInExternalBrowser,
    OpenLocalFile,
    SaveSession,
    CycleGroupColor(browser_core::TabGroupId),
    UngroupActiveTab,
    CloseGroup(browser_core::TabGroupId),
    MoveIntoFirstGroup(browser_core::TabGroupId),
    ParkBackgroundTab(TabId),
    UserscriptMenuCommand {
        script_id: String,
        command_id: String,
        caption: String,
    },
}

struct PaletteCommand {
    id: String,
    label: String,
    kind: PaletteCommandKind,
}

pub(crate) fn uuid_element_hash(bytes: &[u8; 16]) -> usize {
    let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
    let hi = u64::from_le_bytes(bytes[8..].try_into().unwrap_or([0; 8]));
    (lo ^ hi) as usize
}

/// Formats byte counts cleanly for Downloads UI (`B`, `KB`, `MB`, `GB`).
#[must_use]
pub(crate) fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn palette_action_row(
    id: impl Into<gpui::ElementId>,
    label: impl Into<String>,
    selected: bool,
    p: ChromePalette,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let mut row = div()
        .id(id)
        .h(px(30.0))
        .px(px(10.0))
        .rounded(px(6.0))
        .bg(if selected { p.accent_soft } else { p.pill_bg })
        .hover(|s| s.bg(p.pill_hover_bg))
        .flex()
        .items_center()
        .text_xs()
        .text_color(p.text_primary)
        .cursor_pointer()
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label.into());
    row = if selected {
        row.border_2().border_color(p.accent)
    } else {
        row.border_1().border_color(p.border)
    };
    row
}

impl BrowserWindow {
    #[must_use]
    pub(crate) fn is_command_palette_open(&self) -> bool {
        matches!(self.active_overlay, ActiveOverlay::CommandPalette { .. })
    }

    #[must_use]
    pub(crate) fn is_shield_popover_open(&self) -> bool {
        matches!(self.active_overlay, ActiveOverlay::PrivacyShield)
    }

    #[must_use]
    pub(crate) fn is_history_panel_open(&self) -> bool {
        matches!(self.active_overlay, ActiveOverlay::HistoryPanel)
    }

    #[must_use]
    pub(crate) fn is_downloads_popover_open(&self) -> bool {
        matches!(self.active_overlay, ActiveOverlay::DownloadsPopover)
    }

    #[must_use]
    pub(crate) fn is_container_picker_open(&self) -> bool {
        matches!(self.active_overlay, ActiveOverlay::ContainerPicker)
    }

    #[must_use]
    pub(crate) fn has_transient_popovers_open(&self) -> bool {
        self.active_overlay != ActiveOverlay::None
            || self.omnibox_dropdown.open
            || self.copilot_ui.open
            || self.forge_ui.open
            || self.userscript_ui.open
            || self.autofill_popover.open
    }

    /// Sets the single active overlay while keeping auxiliary panel state (`omnibox_dropdown`,
    /// `forge_ui`, `userscript_ui`, `autofill_popover`) and caches strictly synchronized.
    pub(crate) fn set_active_overlay(&mut self, next: ActiveOverlay) {
        if !matches!(next, ActiveOverlay::OmniboxDropdown) {
            self.omnibox_dropdown.dismiss();
        }
        if !matches!(next, ActiveOverlay::AutofillPopover) {
            self.autofill_popover.close();
        }
        self.copilot_ui.open = matches!(next, ActiveOverlay::Copilot);
        self.forge_ui.open = matches!(next, ActiveOverlay::ForgeOverlay);
        self.userscript_ui.open = matches!(next, ActiveOverlay::UserscriptOverlay);

        match &next {
            ActiveOverlay::Copilot => self.copilot_ui.on_open(),
            ActiveOverlay::HistoryPanel => self.refresh_history_cache(),
            ActiveOverlay::PrivacyShield => self.ml_ui.refresh_cached_count(),
            ActiveOverlay::ForgeOverlay => {
                if let Err(err) = self.forge_ui.ensure_store() {
                    self.forge_ui.status_message = format!("Plugin store unavailable: {err}");
                }
            }
            ActiveOverlay::UserscriptOverlay => {
                if let Err(err) = self.userscript_ui.ensure_registry() {
                    self.userscript_ui.status_message =
                        format!("Userscript registry unavailable: {err}");
                }
            }
            _ => {}
        }

        self.active_overlay = next;
    }

    pub(crate) fn close_transient_popovers(&mut self) {
        self.set_active_overlay(ActiveOverlay::None);
    }

    pub(crate) fn close_autofill_overlay(&mut self) {
        self.autofill_popover.close();
        if matches!(self.active_overlay, ActiveOverlay::AutofillPopover) {
            self.active_overlay = ActiveOverlay::None;
        }
    }

    pub(crate) fn set_command_palette_open(&mut self, open: bool) {
        self.set_active_overlay(if open {
            ActiveOverlay::CommandPalette { selected_index: 0 }
        } else {
            ActiveOverlay::None
        });
    }

    pub(crate) fn set_shield_popover_open(&mut self, open: bool) {
        self.set_active_overlay(if open {
            ActiveOverlay::PrivacyShield
        } else {
            ActiveOverlay::None
        });
    }

    pub(crate) fn set_history_panel_open(&mut self, open: bool) {
        self.set_active_overlay(if open {
            ActiveOverlay::HistoryPanel
        } else {
            ActiveOverlay::None
        });
    }

    pub(crate) fn set_downloads_popover_open(&mut self, open: bool) {
        self.set_active_overlay(if open {
            ActiveOverlay::DownloadsPopover
        } else {
            ActiveOverlay::None
        });
    }

    pub(crate) fn set_container_picker_open(&mut self, open: bool) {
        self.set_active_overlay(if open {
            ActiveOverlay::ContainerPicker
        } else {
            ActiveOverlay::None
        });
    }

    pub(crate) fn set_page_context_menu(&mut self, tab_id: TabId, payload: ContextMenuPayload) {
        self.set_active_overlay(ActiveOverlay::PageContextMenu { tab_id, payload });
    }

    pub(crate) fn set_tab_context_menu(&mut self, tab_id: TabId, x: f32) {
        self.set_active_overlay(ActiveOverlay::TabContextMenu { tab_id, x });
    }

    pub(crate) fn toggle_copilot_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = !matches!(self.active_overlay, ActiveOverlay::Copilot);
        self.set_active_overlay(if next {
            ActiveOverlay::Copilot
        } else {
            ActiveOverlay::None
        });
        if next {
            window.focus(&self.overlay_focus_handle, cx);
        } else if let Some(host) = &self.viewport_host {
            window.focus(&host.focus_handle(cx), cx);
        }
        cx.notify();
    }

    pub(crate) fn toggle_forge_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = !matches!(self.active_overlay, ActiveOverlay::ForgeOverlay);
        self.set_active_overlay(if next {
            ActiveOverlay::ForgeOverlay
        } else {
            ActiveOverlay::None
        });
        if next {
            window.focus(&self.overlay_focus_handle, cx);
        } else if let Some(host) = &self.viewport_host {
            window.focus(&host.focus_handle(cx), cx);
        }
        cx.notify();
    }

    pub(crate) fn toggle_userscript_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = !matches!(self.active_overlay, ActiveOverlay::UserscriptOverlay);
        self.set_active_overlay(if next {
            ActiveOverlay::UserscriptOverlay
        } else {
            ActiveOverlay::None
        });
        if next {
            window.focus(&self.overlay_focus_handle, cx);
        } else if let Some(host) = &self.viewport_host {
            window.focus(&host.focus_handle(cx), cx);
        }
        cx.notify();
    }

    fn build_palette_commands(&self, active_tab: &TabRecord) -> Vec<PaletteCommand> {
        let active_id = active_tab.id;
        let mut cmds = Vec::new();
        if self.tabs.closed_tab_count() > 0 {
            cmds.push(PaletteCommand {
                id: "palette-reopen-tab".to_owned(),
                label: "Tabs: Reopen Closed Tab".to_owned(),
                kind: PaletteCommandKind::ReopenClosedTab,
            });
        }
        cmds.extend([
            PaletteCommand {
                id: "palette-private-tab".to_owned(),
                label: "Tabs: New Private Tab (Ephemeral)".to_owned(),
                kind: PaletteCommandKind::NewPrivateTab,
            },
            PaletteCommand {
                id: "nav-work-tab".to_owned(),
                label: "Tabs: New Work Container Tab".to_owned(),
                kind: PaletteCommandKind::NewWorkTab,
            },
            PaletteCommand {
                id: "group-create".to_owned(),
                label: "Tab Group: Create Group From Active Tab".to_owned(),
                kind: PaletteCommandKind::CreateTabGroup,
            },
            PaletteCommand {
                id: "tab-pin".to_owned(),
                label: if active_tab.pinned {
                    "Tabs: Unpin Active Tab".to_owned()
                } else {
                    "Tabs: Pin Active Tab".to_owned()
                },
                kind: PaletteCommandKind::TogglePinActiveTab,
            },
            PaletteCommand {
                id: "tab-mute".to_owned(),
                label: if active_tab.muted {
                    "Audio: Unmute Active Tab".to_owned()
                } else {
                    "Audio: Mute Active Tab".to_owned()
                },
                kind: PaletteCommandKind::ToggleMuteActiveTab,
            },
            PaletteCommand {
                id: "palette-theme".to_owned(),
                label: "View: Toggle Dark / Light Appearance".to_owned(),
                kind: PaletteCommandKind::ToggleTheme,
            },
            PaletteCommand {
                id: "palette-shield".to_owned(),
                label: "Privacy: Open Privacy Shield".to_owned(),
                kind: PaletteCommandKind::TogglePrivacyShield,
            },
            PaletteCommand {
                id: "palette-copilot".to_owned(),
                label: if cfg!(target_os = "macos") {
                    "Co-Pilot: Open Browser Co-Pilot (⌘⇧A)".to_owned()
                } else {
                    "Co-Pilot: Open Browser Co-Pilot (Ctrl+Shift+A)".to_owned()
                },
                kind: PaletteCommandKind::OpenCopilot,
            },
            PaletteCommand {
                id: "palette-forge-plugin".to_owned(),
                label: if self.forge_ui.safe_mode {
                    "Plugins: Open Plugin Forge (Safe Mode)".to_owned()
                } else {
                    "Plugins: Open Plugin Forge…".to_owned()
                },
                kind: PaletteCommandKind::OpenForge,
            },
            PaletteCommand {
                id: "palette-userscripts".to_owned(),
                label: if self.userscript_ui.safe_mode {
                    "Userscripts: Open Userscripts (Safe Mode)".to_owned()
                } else {
                    "Userscripts: Open Userscripts…".to_owned()
                },
                kind: PaletteCommandKind::OpenUserscripts,
            },
            PaletteCommand {
                id: "palette-devtools".to_owned(),
                label: if cfg!(target_os = "macos") {
                    "View: Toggle Developer Tools (⌘⌥I)".to_owned()
                } else {
                    "View: Toggle Developer Tools (Ctrl+Shift+I)".to_owned()
                },
                kind: PaletteCommandKind::ToggleDevTools,
            },
            PaletteCommand {
                id: "palette-open-external".to_owned(),
                label: if cfg!(target_os = "macos") {
                    "Media: Open Active Tab in Safari (DRM Handoff)".to_owned()
                } else {
                    "Media: Open Active Tab in External Browser (DRM Handoff)".to_owned()
                },
                kind: PaletteCommandKind::OpenInExternalBrowser,
            },
            PaletteCommand {
                id: "palette-open-html".to_owned(),
                label: "File: Open Local File…".to_owned(),
                kind: PaletteCommandKind::OpenLocalFile,
            },
            PaletteCommand {
                id: "palette-save-session".to_owned(),
                label: "File: Save Session…".to_owned(),
                kind: PaletteCommandKind::SaveSession,
            },
        ]);

        if let Some(gid) = active_tab.group_id {
            cmds.push(PaletteCommand {
                id: "group-color".to_owned(),
                label: "Tab Group: Cycle Group Color".to_owned(),
                kind: PaletteCommandKind::CycleGroupColor(gid),
            });
            cmds.push(PaletteCommand {
                id: "group-ungroup".to_owned(),
                label: "Tab Group: Remove Tab From Group".to_owned(),
                kind: PaletteCommandKind::UngroupActiveTab,
            });
            cmds.push(PaletteCommand {
                id: "group-close".to_owned(),
                label: "Tab Group: Close Entire Group".to_owned(),
                kind: PaletteCommandKind::CloseGroup(gid),
            });
        } else if let Some(first_gid) = self.tabs.groups().first().map(|g| g.id) {
            cmds.push(PaletteCommand {
                id: "group-move-into".to_owned(),
                label: "Tab Group: Move Tab Into First Group".to_owned(),
                kind: PaletteCommandKind::MoveIntoFirstGroup(first_gid),
            });
        }

        if let Some(bg_tab) = self
            .tabs
            .tabs()
            .iter()
            .find(|t| t.id != active_id && t.lifecycle != TabLifecycleState::Parked)
        {
            cmds.push(PaletteCommand {
                id: "tab-park-bg".to_owned(),
                label: "Memory: Park Background Tab".to_owned(),
                kind: PaletteCommandKind::ParkBackgroundTab(bg_tab.id),
            });
        }

        if !self.userscript_ui.safe_mode {
            for (idx, reg_cmd) in self
                .userscript_ui
                .registered_menu_commands
                .iter()
                .enumerate()
            {
                let suffix = reg_cmd
                    .access_key
                    .as_deref()
                    .filter(|k| !k.is_empty())
                    .map(|k| format!(" ({k})"))
                    .unwrap_or_default();
                cmds.push(PaletteCommand {
                    id: format!("gm-menu-cmd-{idx}"),
                    label: format!("Userscript: {}{suffix}", reg_cmd.caption),
                    kind: PaletteCommandKind::UserscriptMenuCommand {
                        script_id: reg_cmd.script_id.clone(),
                        command_id: reg_cmd.command_id.clone(),
                        caption: reg_cmd.caption.clone(),
                    },
                });
            }
        }

        cmds
    }

    fn execute_palette_command(
        &mut self,
        kind: PaletteCommandKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let active_id = self.tabs.active_tab_id();
        match kind {
            PaletteCommandKind::ReopenClosedTab => {
                self.close_transient_popovers();
                self.reopen_closed_tab(window, cx);
            }
            PaletteCommandKind::NewPrivateTab => {
                self.open_new_tab_with(ContainerId::ephemeral(), "about:blank", cx);
                let url = self.tabs.active_tab().nav.url.clone();
                self.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }
            PaletteCommandKind::NewWorkTab => {
                self.open_new_tab_with(ContainerId::new("work"), "https://example.org/", cx);
                let url = self.tabs.active_tab().nav.url.clone();
                self.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }
            PaletteCommandKind::CreateTabGroup => {
                self.create_group_from_active_tab(cx);
            }
            PaletteCommandKind::TogglePinActiveTab => {
                if self.tabs.active_tab().pinned {
                    self.tabs.unpin_tab(active_id);
                } else {
                    self.tabs.pin_tab(active_id);
                }
                self.close_transient_popovers();
                cx.notify();
            }
            PaletteCommandKind::ToggleMuteActiveTab => {
                self.toggle_mute_tab_by_id(active_id, cx);
                self.close_transient_popovers();
            }
            PaletteCommandKind::ToggleTheme => {
                let _ = self.theme.toggle_manual();
                self.apply_theme_to_shell_and_tabs(cx);
                self.close_transient_popovers();
            }
            PaletteCommandKind::TogglePrivacyShield => {
                self.set_shield_popover_open(true);
                window.focus(&self.overlay_focus_handle, cx);
                cx.notify();
            }
            PaletteCommandKind::OpenCopilot => {
                self.toggle_copilot_panel(window, cx);
            }
            PaletteCommandKind::OpenForge => {
                self.toggle_forge_overlay(window, cx);
            }
            PaletteCommandKind::OpenUserscripts => {
                self.toggle_userscript_overlay(window, cx);
            }
            PaletteCommandKind::ToggleDevTools => {
                self.close_transient_popovers();
                self.toggle_devtools(cx);
            }
            PaletteCommandKind::OpenInExternalBrowser => {
                let info = browser_core::DrmDetectionInfo {
                    tab_id: active_id,
                    url: self.tabs.active_tab().nav.url.clone(),
                    key_system: "manual".to_owned(),
                    trigger: browser_core::DrmTrigger::DomainRule,
                    recommended_target: browser_core::DrmHandoffTarget::default_for_current_os(),
                };
                match self.drm_launcher.launch(&info) {
                    Ok(cmd) => {
                        self.status_note =
                            format!("Opened in {} {}", cmd.program, cmd.args.join(" "));
                    }
                    Err(e) => {
                        self.status_note = format!("Could not open external browser: {e}");
                    }
                }
                self.close_transient_popovers();
                cx.notify();
            }
            PaletteCommandKind::OpenLocalFile => {
                self.close_transient_popovers();
                self.open_html_file_dialog(window, cx);
            }
            PaletteCommandKind::SaveSession => {
                self.close_transient_popovers();
                self.save_session_dialog(window, cx);
            }
            PaletteCommandKind::CycleGroupColor(gid) => {
                self.cycle_group_color(gid, cx);
                self.close_transient_popovers();
            }
            PaletteCommandKind::UngroupActiveTab => {
                let _ = self.tabs.ungroup_tab(active_id);
                self.close_transient_popovers();
                cx.notify();
            }
            PaletteCommandKind::CloseGroup(gid) => {
                let default_tier = self.default_privacy_tier();
                let outcomes = self.tabs.close_group(gid);
                for outcome in &outcomes {
                    self.drm_banners.remove(&outcome.closed_tab_id);
                    self.compositing_stats.remove(&outcome.closed_tab_id);
                    if let Some(sup) = &mut self.supervisor {
                        sup.close_tab(outcome.closed_tab_id);
                        if let Some((fresh_id, cid, _kind, url)) = &outcome.replacement_tab {
                            if self.mute_all_audio {
                                self.tabs.set_muted_tab(*fresh_id, true);
                            }
                            let web_theme = self.theme.resolved_web_scheme(default_tier, None);
                            let _ = sup.spawn_tab(*fresh_id, cid.clone(), web_theme, url.clone());
                            if self.mute_all_audio {
                                sup.set_muted(*fresh_id, true);
                            }
                        }
                    }
                }
                if let Some(sup) = &mut self.supervisor {
                    sup.set_active_tab(self.tabs.active_tab_id());
                }
                let url = self.tabs.active_tab().nav.url.clone();
                self.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
                self.close_transient_popovers();
                cx.notify();
            }
            PaletteCommandKind::MoveIntoFirstGroup(first_gid) => {
                let _ = self.tabs.move_tab_to_group(active_id, first_gid);
                self.close_transient_popovers();
                cx.notify();
            }
            PaletteCommandKind::ParkBackgroundTab(bg_id) => {
                self.toggle_park_tab_by_id(bg_id, cx);
                self.close_transient_popovers();
            }
            PaletteCommandKind::UserscriptMenuCommand {
                script_id,
                command_id,
                caption,
            } => {
                self.status_note = format!("Triggered userscript command: {caption}");
                if let Some(sup) = &self.supervisor {
                    let event_js = format!(
                        "window.dispatchEvent(new CustomEvent('rust-browser-gm-menu-command', {{ detail: {{ scriptId: {}, commandId: {} }} }}));",
                        serde_json::to_string(&script_id).unwrap_or_else(|_| "\"\"".to_owned()),
                        serde_json::to_string(&command_id).unwrap_or_else(|_| "\"\"".to_owned()),
                    );
                    let req_id = self.pending_rpcs.alloc_id();
                    sup.send_to_tab(
                        active_id,
                        browser_ipc::ShellToEngine::EvalJs {
                            request_id: req_id,
                            tab_id: active_id,
                            script: event_js,
                            await_promise: false,
                        },
                    );
                }
                self.close_transient_popovers();
                cx.notify();
            }
        }
    }

    /// Moves keyboard selection inside the active overlay (`Up` = `-1`, `Down` = `+1`).
    pub(crate) fn move_overlay_selection(&mut self, delta: isize, cx: &mut Context<Self>) {
        if let ActiveOverlay::CommandPalette { selected_index } = self.active_overlay {
            let active_tab = self.tabs.active_tab().clone();
            let len = self.build_palette_commands(&active_tab).len();
            if len > 0 {
                let next = (selected_index as isize + delta).rem_euclid(len as isize) as usize;
                self.active_overlay = ActiveOverlay::CommandPalette {
                    selected_index: next,
                };
                cx.notify();
            }
        }
    }

    /// Confirms the highlighted keyboard selection inside the active overlay (`Enter`).
    pub(crate) fn confirm_overlay_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // Fail-closed: pressing Enter on HITL approval defaults to Deny unless explicitly clicked.
        if self.agent_ui.pending_sink_prompt.is_some() {
            self.agent_ui.resolve_sink_prompt(SinkDecision::Deny);
            cx.notify();
            return;
        }
        if let ActiveOverlay::CommandPalette { selected_index } = self.active_overlay {
            let active_tab = self.tabs.active_tab().clone();
            let cmds = self.build_palette_commands(&active_tab);
            if let Some(cmd) = cmds.get(selected_index) {
                self.execute_palette_command(cmd.kind.clone(), window, cx);
            }
        }
    }

    /// Renders all active overlays, modals, and context menus under a single mutually-exclusive host.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_active_overlays(
        &self,
        active_tab: &TabRecord,
        active_host: &str,
        shield_tier: PrivacyTier,
        privacy_stats: browser_core::PrivacyStatsSnapshot,
        has_site_override: bool,
        recent_events: Vec<PrivacyFilterEvent>,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        win_h: f32,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let mut out = Vec::new();
        let max_popover_h = (win_h - top_chrome_offset - 24.0).max(220.0);

        // Transparent click-outside scrim whenever a transient overlay is open (except OmniboxDropdown,
        // which dismisses via input blur/escape so typing in the omnibox stays uninterrupted).
        let needs_scrim = !matches!(
            self.active_overlay,
            ActiveOverlay::None | ActiveOverlay::OmniboxDropdown
        );
        if needs_scrim {
            let scrim = div()
                .id("overlay-backdrop-scrim")
                .key_context("BrowserOverlay")
                .track_focus(&self.overlay_focus_handle)
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .bg(rgba(0x00000018))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        this.close_transient_popovers();
                        if let Some(host) = &this.viewport_host {
                            window.focus(&host.focus_handle(cx), cx);
                        }
                        cx.notify();
                    }),
                );
            out.push(deferred(scrim).with_priority(1).into_any_element());
        }

        // Priority HITL SinkApprovalSheet (always rendered above everything else; Escape = Deny).
        if let Some((ref sink_req, _)) = self.agent_ui.pending_sink_prompt {
            out.push(
                agent_ui::render_sink_approval_sheet(
                    sink_req,
                    p,
                    win_w,
                    win_h,
                    cx.listener(|this, _, _, cx| {
                        this.agent_ui.resolve_sink_prompt(SinkDecision::Deny);
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        this.agent_ui.resolve_sink_prompt(SinkDecision::AllowOnce);
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        this.agent_ui.resolve_sink_prompt(SinkDecision::AllowForSession);
                        cx.notify();
                    }),
                )
                .into_any_element(),
            );
        }

        // Autofill popover (anchored beneath focused form field).
        if self.autofill_popover.open {
            let view_weak = cx.weak_entity();
            out.push(
                autofill_ui::render_autofill_popover(
                    &self.autofill_popover,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    move |action, _window, cx| {
                        let _ = view_weak.update(cx, |this, cx| {
                            this.handle_autofill_action(action, cx);
                        });
                    },
                )
                .into_any_element(),
            );
        }

        match &self.active_overlay {
            ActiveOverlay::None | ActiveOverlay::AutofillPopover => {}
            ActiveOverlay::PrivacyShield => {
                out.push(self.render_privacy_shield_popover(
                    active_host,
                    shield_tier,
                    privacy_stats,
                    has_site_override,
                    recent_events,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    max_popover_h,
                    cx,
                ));
            }
            ActiveOverlay::Copilot => {
                let active_url = active_tab.nav.url.clone();
                let active_origin = Url::parse(&active_url)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|| "https://example.org".to_owned());
                out.push(copilot_ui::render_copilot_panel(
                    &self.copilot_ui,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    copilot_ui::CopilotPanelHandlers {
                        on_close: cx.listener(|this, _, window, cx| {
                            this.close_transient_popovers();
                            if let Some(host) = &this.viewport_host {
                                window.focus(&host.focus_handle(cx), cx);
                            }
                            cx.notify();
                        }),
                        on_select_tab: {
                            let handle = cx.entity().downgrade();
                            move |tab: copilot_ui::CopilotModeTab, _window: &mut Window, cx: &mut App| {
                                let _ = handle.update(cx, |this, cx| {
                                    this.copilot_ui.active_tab = tab;
                                    cx.notify();
                                });
                            }
                        },
                        on_cycle_provider: cx.listener(|this, _, _, cx| {
                            let next = this.copilot_ui.provider.next();
                            this.copilot_ui.set_provider(next);
                            cx.notify();
                        }),
                        on_stage_config: cx.listener(|this, _, _, cx| {
                            this.copilot_ui.stage_sample_config_diff();
                            cx.notify();
                        }),
                        on_apply_config: cx.listener(|this, _, _, cx| {
                            let confirmed = this.copilot_ui.red_weakening_confirmed;
                            match this.copilot_ui.apply_pending_config_diff(confirmed) {
                                Ok(gen_id) => {
                                    this.status_note =
                                        format!("Co-Pilot applied config generation #{gen_id}");
                                }
                                Err(err) => this.copilot_ui.status_message = err,
                            }
                            cx.notify();
                        }),
                        on_undo_config: cx.listener(|this, _, _, cx| {
                            match this.copilot_ui.undo_last_config_generation() {
                                Ok(rev) => {
                                    this.status_note =
                                        format!("Co-Pilot undid config generation #{}", rev.generation);
                                }
                                Err(err) => this.copilot_ui.status_message = err,
                            }
                            cx.notify();
                        }),
                        on_capture_debug: cx.listener(move |this, _, _, cx| {
                            let active_id = this.tabs.active_tab_id();
                            let network = this
                                .devtools_drawer
                                .network_entries
                                .iter()
                                .filter(|e| e.tab_id == active_id)
                                .rev()
                                .take(24)
                                .map(|e| plugin_forge::redactor::NetworkRecordInput {
                                    method: e.method.clone(),
                                    url: e.url.clone(),
                                    status: e.status,
                                    request_headers: Vec::new(),
                                    response_headers: Vec::new(),
                                    request_body: None,
                                    response_body: None,
                                })
                                .collect();
                            let console = this
                                .devtools_drawer
                                .console_entries
                                .iter()
                                .filter(|e| e.tab_id == active_id)
                                .rev()
                                .take(32)
                                .map(|e| format!("[{}] {}", e.level, e.message))
                                .collect();
                            let input = plugin_forge::redactor::DebugContextInput {
                                page_url: active_url.clone(),
                                network,
                                console,
                                dom_text: Vec::new(),
                                form_fields: Vec::new(),
                            };
                            this.copilot_ui.capture_debug_preview(&input);
                            cx.notify();
                        }),
                        on_review_debug: cx.listener(|this, _, _, cx| {
                            if let Err(err) = this.copilot_ui.mark_debug_preview_reviewed() {
                                this.copilot_ui.status_message = err;
                            }
                            cx.notify();
                        }),
                        on_send_debug: cx.listener(|this, _, _, cx| {
                            match this.copilot_ui.confirm_debug_send() {
                                Ok(_) => {
                                    this.status_note = this.copilot_ui.status_message.clone();
                                }
                                Err(err) => this.copilot_ui.status_message = err,
                            }
                            cx.notify();
                        }),
                        on_stage_forge: cx.listener(move |this, _, _, cx| {
                            if let Err(err) = this
                                .copilot_ui
                                .stage_sample_forge_for_origin(&active_origin)
                            {
                                this.copilot_ui.status_message = err;
                            }
                            cx.notify();
                        }),
                        on_approve_forge: cx.listener(|this, _, _, cx| {
                            match this
                                .copilot_ui
                                .approve_staged_forge_at(std::time::Instant::now())
                            {
                                Ok(msg) => this.status_note = msg,
                                Err(err) => this.copilot_ui.status_message = err,
                            }
                            cx.notify();
                        }),
                        on_reject_forge: cx.listener(|this, _, _, cx| {
                            this.copilot_ui.reject_staged_forge();
                            cx.notify();
                        }),
                    },
                ));
            }
            ActiveOverlay::ForgeOverlay => {
                let active_origin = Url::parse(&active_tab.nav.url)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|| "https://example.org".to_owned());
                out.push(forge_ui::render_forge_overlay(
                    &self.forge_ui,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    cx.listener(|this, _, window, cx| {
                        this.close_transient_popovers();
                        if let Some(host) = &this.viewport_host {
                            window.focus(&host.focus_handle(cx), cx);
                        }
                        cx.notify();
                    }),
                    cx.listener(move |this, _, _, cx| {
                        if let Err(err) = this.forge_ui.preview_draft_for_origin(&active_origin) {
                            this.forge_ui.status_message = format!("Preview rejected: {err}");
                        }
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        match this.forge_ui.approve_pending_diff() {
                            Ok(msg) => this.status_note = msg,
                            Err(err) => {
                                this.forge_ui.status_message = format!("Approval blocked: {err}")
                            }
                        }
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        this.forge_ui.reject_pending_diff();
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        let next = !this.forge_ui.safe_mode;
                        this.forge_ui.set_safe_mode(next);
                        this.userscript_ui.set_safe_mode(next);
                        this.copilot_ui.set_safe_mode(next);
                        this.sync_all_tabs_userscripts();
                        this.status_note = this.forge_ui.status_message.clone();
                        cx.notify();
                    }),
                ));
            }
            ActiveOverlay::UserscriptOverlay => {
                let active_origin = Url::parse(&active_tab.nav.url)
                    .ok()
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|| "https://example.org".to_owned());
                out.push(userscript_ui::render_userscript_overlay(
                    &self.userscript_ui,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    cx.listener(|this, _, window, cx| {
                        this.close_transient_popovers();
                        if let Some(host) = &this.viewport_host {
                            window.focus(&host.focus_handle(cx), cx);
                        }
                        cx.notify();
                    }),
                    cx.listener(move |this, _, _, cx| {
                        if let Err(err) =
                            this.userscript_ui.preview_sample_for_origin(&active_origin)
                        {
                            this.userscript_ui.status_message = format!("Preview rejected: {err}");
                        }
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        match this.userscript_ui.approve_pending_install() {
                            Ok(msg) => {
                                this.status_note = msg;
                                this.sync_all_tabs_userscripts();
                            }
                            Err(err) => {
                                this.userscript_ui.status_message =
                                    format!("Install blocked: {err}");
                            }
                        }
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        this.userscript_ui.reject_pending_install();
                        cx.notify();
                    }),
                    cx.listener(|this, _, _, cx| {
                        let next = !this.userscript_ui.safe_mode;
                        this.userscript_ui.set_safe_mode(next);
                        this.forge_ui.set_safe_mode(next);
                        this.copilot_ui.set_safe_mode(next);
                        this.sync_all_tabs_userscripts();
                        this.status_note = this.userscript_ui.status_message.clone();
                        cx.notify();
                    }),
                ));
            }
            ActiveOverlay::CommandPalette { selected_index } => {
                out.push(self.render_command_palette(
                    active_tab,
                    *selected_index,
                    p,
                    win_w,
                    win_h,
                    cx,
                ));
            }
            ActiveOverlay::OmniboxDropdown => {
                if self.omnibox_dropdown.open && !self.omnibox_dropdown.suggestions.is_empty() {
                    out.push(self.render_omnibox_dropdown(p, win_w, max_popover_h, cx));
                }
            }
            ActiveOverlay::DownloadsPopover => {
                out.push(self.render_downloads_popover(p, top_chrome_offset, win_w, max_popover_h, cx));
            }
            ActiveOverlay::HistoryPanel => {
                out.push(self.render_history_popover(p, top_chrome_offset, win_w, max_popover_h, cx));
            }
            ActiveOverlay::ContainerPicker => {
                out.push(self.render_container_picker(p, win_w, max_popover_h, cx));
            }
            ActiveOverlay::PageContextMenu { tab_id, payload } => {
                out.push(self.render_page_context_menu(
                    *tab_id,
                    payload,
                    p,
                    top_chrome_offset,
                    win_w,
                    win_h,
                    cx,
                ));
            }
            ActiveOverlay::TabContextMenu { tab_id, x } => {
                if let Some(el) = self.render_tab_context_menu(*tab_id, *x, p, win_w, cx) {
                    out.push(el);
                }
            }
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn render_privacy_shield_popover(
        &self,
        active_host: &str,
        shield_tier: PrivacyTier,
        privacy_stats: browser_core::PrivacyStatsSnapshot,
        has_site_override: bool,
        recent_events: Vec<PrivacyFilterEvent>,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        win_h: f32,
        max_popover_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let host_display = if active_host.is_empty() {
            "this page".to_owned()
        } else {
            active_host.to_owned()
        };
        let host_for_override = active_host.to_owned();
        let host_for_fp_override = active_host.to_owned();
        let (fp_level, has_fp_site_override) = self
            .privacy_broker()
            .map(|b| {
                let g = b.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    g.effective_fingerprint_level(active_host),
                    !active_host.is_empty()
                        && g.policy().fingerprint.domain_override_match(active_host).is_some(),
                )
            })
            .unwrap_or((FingerprintLevel::Level2BalancedFarbling, false));

        let compact_height = win_h <= 640.0;
        let pop_w = 372.0_f32.min((win_w - 28.0).max(260.0));
        let mut popover = div()
            .id("privacy-shield-popover")
            .occlude()
            .absolute()
            .top(px(top_chrome_offset + 6.0))
            .right(px(14.0))
            .w(px(pop_w))
            .max_h(px(max_popover_h))
            .overflow_y_scroll()
            .px(px(14.0))
            .pt(px(if compact_height { 10.0 } else { 14.0 }))
            .pb(px(14.0))
            .rounded(px(12.0))
            .bg(p.overlay_bg)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(if compact_height { 7.0 } else { 10.0 }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().child("Privacy Shield"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child(host_display.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .children(
                        [
                            (PrivacyTier::Balanced, "Balanced"),
                            (PrivacyTier::Strict, "Strict"),
                            (PrivacyTier::Paranoid, "Paranoid"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(idx, (tier, label))| {
                            let is_sel = shield_tier == tier;
                            div()
                                .id(("tier", idx))
                                .flex_1()
                                .h(px(28.0))
                                .rounded(px(6.0))
                                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                                .hover(|s| s.bg(p.pill_hover_bg))
                                .border_1()
                                .border_color(if is_sel { p.accent } else { p.control_border })
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_xs()
                                .text_color(if is_sel { p.accent } else { p.text_primary })
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        this.set_global_privacy_tier(tier, cx);
                                    }),
                                )
                                .child(label)
                        }),
                    ),
            )
            .child(
                div()
                    .id("site-override-btn")
                    .h(px(30.0))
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
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.toggle_site_override(&host_for_override, cx);
                        }),
                    )
                    .child(if has_site_override {
                        format!("Resume Shield on {host_display}")
                    } else {
                        format!("Pause Shield on {host_display}")
                    }),
            )
            .child(
                div()
                    .id("fingerprint-level-controls")
                    .p(px(8.0))
                    .rounded(px(8.0))
                    .bg(p.toolbar_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_primary)
                                    .child("Fingerprint Resistance (0–4)"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_muted)
                                    .child(fp_level.label()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .children(
                                [
                                    (FingerprintLevel::Level0Off, "0"),
                                    (FingerprintLevel::Level1Passive, "1"),
                                    (FingerprintLevel::Level2BalancedFarbling, "2"),
                                    (FingerprintLevel::Level3StrictRfp, "3"),
                                    (FingerprintLevel::Level4MaxLockdown, "4"),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(idx, (lvl, lbl))| {
                                    let is_sel = fp_level == lvl;
                                    div()
                                        .id(("fp-level", idx))
                                        .flex_1()
                                        .h(px(28.0))
                                        .rounded(px(5.0))
                                        .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                                        .hover(|s| s.bg(p.pill_hover_bg))
                                        .border_1()
                                        .border_color(if is_sel {
                                            p.accent
                                        } else {
                                            p.control_border
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_xs()
                                        .text_color(if is_sel { p.accent } else { p.text_primary })
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.set_global_fingerprint_level(lvl, cx);
                                            }),
                                        )
                                        .child(lbl)
                                }),
                            ),
                    )
                    .child(
                        div()
                            .id("fp-site-override-btn")
                            .h(px(28.0))
                            .px(px(8.0))
                            .rounded(px(5.0))
                            .bg(p.pill_bg)
                            .hover(|s| s.bg(p.pill_hover_bg))
                            .border_1()
                            .border_color(p.control_border)
                            .flex()
                            .items_center()
                            .text_xs()
                            .text_color(p.text_primary)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.toggle_site_fingerprint_override(
                                        &host_for_fp_override,
                                        cx,
                                    );
                                }),
                            )
                            .child(if has_fp_site_override {
                                format!("Restore Fingerprint Protection on {host_display}")
                            } else {
                                format!("Turn Off Fingerprint Protection on {host_display}")
                            }),
                    ),
            )
            .child(
                div()
                    .p(px(8.0))
                    .rounded(px(8.0))
                    .bg(p.pill_bg)
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(format!(
                        "Requests: {}  •  Blocked: {}  •  CNAME: {}  •  LocalCDN: {}  •  Params: {}\nIsolated containers: {}",
                        privacy_stats.total_requests,
                        privacy_stats.blocked_requests,
                        privacy_stats.cname_uncloaked_blocks,
                        privacy_stats.localcdn_substitutions,
                        privacy_stats.params_stripped,
                        self.supervisor
                            .as_ref()
                            .map_or(0, EngineSupervisor::container_process_count),
                    )),
            );

        // Cap inline recent filter events on short (600px) windows so no row is clipped at the scroll cutline.
        let max_inline_events = if compact_height { 2 } else { 6 };
        let mut events_box = div().flex().flex_col().gap(px(4.0));
        if recent_events.is_empty() {
            events_box = events_box.child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("No blocked trackers or filter events on this page yet."),
            );
        } else {
            for ev in recent_events.into_iter().rev().take(max_inline_events) {
                let rule_txt = ev.rule.unwrap_or_else(|| "allow".to_owned());
                events_box = events_box.child(
                    div()
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.tab_inactive_bg)
                        .text_xs()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(format!("{:?} • {} ({rule_txt})", ev.decision, ev.url)),
                );
            }
        }

        popover = popover.child(ml_ui::render_ml_controls_section(
            &self.ml_ui,
            p,
            {
                let view_weak = cx.weak_entity();
                move |mode, _window, cx| {
                    let _ = view_weak.update(cx, |this, cx| {
                        this.set_ml_power_mode(mode, cx);
                    });
                }
            },
            cx.listener(|this, _, _, cx| {
                this.wipe_ml_replay_store(cx);
            }),
        ));
        popover = popover.child(events_box);

        deferred(popover).with_priority(3).into_any_element()
    }

    fn render_command_palette(
        &self,
        active_tab: &TabRecord,
        selected_index: usize,
        p: ChromePalette,
        win_w: f32,
        win_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let cmds = self.build_palette_commands(active_tab);
        let pal_w = 520.0_f32.min((win_w - 32.0).max(280.0));
        let pal_left = ((win_w - pal_w) * 0.5).max(16.0);
        let pal_max_h = (win_h - TITLEBAR_HEIGHT - 44.0).max(220.0);

        let mut palette = div()
            .id("command-palette-overlay")
            .occlude()
            .absolute()
            .top(px(TITLEBAR_HEIGHT + 16.0))
            .left(px(pal_left))
            .w(px(pal_w))
            .max_h(px(pal_max_h))
            .overflow_y_scroll()
            .p(px(14.0))
            .rounded(px(12.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(5.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .pb(px(4.0))
                    .child(div().text_sm().child("Command Palette"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child("↑↓ Navigate • ↵ Run • Esc Close"),
                    ),
            );

        for (idx, cmd) in cmds.into_iter().enumerate() {
            let kind = cmd.kind.clone();
            palette = palette.child(palette_action_row(
                gpui::SharedString::from(cmd.id),
                cmd.label,
                idx == selected_index,
                p,
                cx.listener(move |this, _, window, cx| {
                    this.execute_palette_command(kind.clone(), window, cx);
                }),
            ));
        }

        deferred(palette).with_priority(4).into_any_element()
    }

    fn render_omnibox_dropdown(
        &self,
        p: ChromePalette,
        win_w: f32,
        max_popover_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let selected_idx = self.omnibox_dropdown.selected_index;
        let (dd_left, dd_w) = match self.omnibox.read(cx).dropdown_anchor_x_and_width() {
            Some((left, width)) => {
                let max_w = (win_w - left - 12.0).max(260.0);
                let w = width.clamp(320.0, 680.0).min(max_w);
                let x = left.min((win_w - w - 12.0).max(12.0));
                (x, w)
            }
            None => {
                let w = (win_w - 520.0).clamp(320.0, 620.0).min((win_w - 24.0).max(260.0));
                (114.0_f32.min((win_w - w - 12.0).max(12.0)), w)
            }
        };

        let mut dropdown = div()
            .id("omnibox-dropdown")
            .occlude()
            .absolute()
            .top(px(TITLEBAR_HEIGHT + TOOLBAR_HEIGHT + 4.0))
            .left(px(dd_left))
            .w(px(dd_w))
            .max_h(px(max_popover_h))
            .overflow_y_scroll()
            .p(px(8.0))
            .rounded(px(12.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_2()
            .border_color(p.border)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());

        for (idx, item) in self.omnibox_dropdown.suggestions.iter().enumerate() {
            let is_sel = selected_idx == Some(idx);
            let badge_bg = match item.source {
                SuggestionSource::OpenTab => p.accent_soft,
                SuggestionSource::Bookmark => p.pill_hover_bg,
                SuggestionSource::History => p.pill_bg,
            };
            let badge_color = match item.source {
                SuggestionSource::OpenTab => p.accent,
                SuggestionSource::Bookmark => p.success,
                SuggestionSource::History => p.text_muted,
            };
            let title_display = if item.title.trim().is_empty() {
                item.url.clone()
            } else {
                item.title.clone()
            };
            dropdown = dropdown.child(
                div()
                    .id(("omnibox-item", idx))
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(8.0))
                    .bg(if is_sel { p.accent_soft } else { p.surface_bg })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if is_sel { p.accent } else { p.border })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            if let Some(chosen) = this.omnibox_dropdown.activate_index(idx) {
                                this.activate_omnibox_suggestion(chosen, window, cx);
                            } else {
                                this.dismiss_omnibox_dropdown(cx);
                            }
                            if let Some(host) = &this.viewport_host {
                                window.focus(&host.focus_handle(cx), cx);
                            }
                        }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(p.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(title_display),
                            )
                            .child(
                                div()
                                    .text_color(p.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(item.url.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(badge_bg)
                            .border_1()
                            .border_color(p.border)
                            .text_color(badge_color)
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .whitespace_nowrap()
                            .child(item.source.badge_label()),
                    ),
            );
        }

        deferred(dropdown).with_priority(5).into_any_element()
    }

    fn render_downloads_popover(
        &self,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        max_popover_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let items = self.downloads.items();
        let pop_w = 380.0_f32.min((win_w - 28.0).max(260.0));
        let mut pop = div()
            .id("downloads-popover")
            .occlude()
            .absolute()
            .top(px(top_chrome_offset + 6.0))
            .right(px(14.0))
            .w(px(pop_w))
            .max_h(px(max_popover_h))
            .overflow_y_scroll()
            .p(px(12.0))
            .rounded(px(12.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().child("Downloads"))
                    .child(
                        div()
                            .id("dl-clear-btn")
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
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.downloads.clear_finished();
                                    cx.notify();
                                }),
                            )
                            .child("Clear Finished"),
                    ),
            );

        if items.is_empty() {
            pop = pop.child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("No downloads yet. Files you download will appear here."),
            );
        } else {
            for (idx, item) in items.into_iter().take(8).enumerate() {
                let dl_id = item.id;
                let progress_txt = match (item.state, item.total_bytes) {
                    (DownloadState::Completed, _) => {
                        format!("Completed • {}", format_byte_size(item.received_bytes))
                    }
                    (DownloadState::Failed, _) => format!(
                        "Failed: {}",
                        item.error.as_deref().unwrap_or("download error")
                    ),
                    (DownloadState::Cancelled, _) => "Cancelled".to_owned(),
                    (_, Some(total)) if total > 0 => {
                        let pct = (item.received_bytes * 100) / total;
                        format!(
                            "{pct}% ({} / {})",
                            format_byte_size(item.received_bytes),
                            format_byte_size(total)
                        )
                    }
                    _ => format!("{:?} • {}", item.state, format_byte_size(item.received_bytes)),
                };

                let mut row = div()
                    .id(("dl-row", idx))
                    .p(px(8.0))
                    .rounded(px(8.0))
                    .bg(p.pill_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_primary)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(item.filename.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_muted)
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(progress_txt),
                            ),
                    );

                if matches!(item.state, DownloadState::Queued | DownloadState::InProgress) {
                    row = row.child(
                        div()
                            .id(("dl-cancel", idx))
                            .h(px(28.0))
                            .px(px(8.0))
                            .rounded(px(6.0))
                            .bg(p.toolbar_bg)
                            .border_1()
                            .border_color(p.danger)
                            .flex()
                            .items_center()
                            .text_xs()
                            .text_color(p.danger)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.downloads.cancel_download(dl_id);
                                    cx.notify();
                                }),
                            )
                            .child("Cancel"),
                    );
                } else if item.state == DownloadState::Completed {
                    row = row
                        .child(
                            div()
                                .id(("dl-open", idx))
                                .h(px(28.0))
                                .px(px(8.0))
                                .rounded(px(6.0))
                                .bg(p.toolbar_bg)
                                .border_1()
                                .border_color(p.control_border)
                                .flex()
                                .items_center()
                                .text_xs()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        if let Err(e) = this.downloads.open_download(dl_id) {
                                            this.status_note = format!("Open error: {e}");
                                            cx.notify();
                                        }
                                    }),
                                )
                                .child("Open"),
                        )
                        .child(
                            div()
                                .id(("dl-reveal", idx))
                                .h(px(28.0))
                                .px(px(8.0))
                                .rounded(px(6.0))
                                .bg(p.toolbar_bg)
                                .border_1()
                                .border_color(p.control_border)
                                .flex()
                                .items_center()
                                .text_xs()
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, _, cx| {
                                        if let Err(e) = this.downloads.reveal_in_finder(dl_id) {
                                            this.status_note = format!("Reveal error: {e}");
                                            cx.notify();
                                        }
                                    }),
                                )
                                .child(if cfg!(target_os = "macos") {
                                    "Finder"
                                } else {
                                    "Folder"
                                }),
                        );
                }
                pop = pop.child(row);
            }
        }

        deferred(pop).with_priority(4).into_any_element()
    }

    fn render_history_popover(
        &self,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        max_popover_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let entries = &self.history_entries_cache;
        let pop_w = 400.0_f32.min((win_w - 28.0).max(260.0));

        let mut hist = div()
            .id("history-popover")
            .occlude()
            .absolute()
            .top(px(top_chrome_offset + 6.0))
            .right(px(14.0))
            .w(px(pop_w))
            .max_h(px(max_popover_h))
            .overflow_y_scroll()
            .p(px(12.0))
            .rounded(px(12.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().child("History"))
                    .child(
                        div()
                            .id("hist-clear-btn")
                            .h(px(28.0))
                            .px(px(10.0))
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
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    {
                                        let guard = this
                                            .store
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        if let Err(err) = guard.clear_history() {
                                            warn!(?err, "failed to clear browsing history");
                                        }
                                    }
                                    this.history_entries_cache.clear();
                                    cx.notify();
                                }),
                            )
                            .child("Clear History"),
                    ),
            );

        if entries.is_empty() {
            hist = hist.child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("No browsing history yet. Pages you visit in regular tabs will appear here."),
            );
        } else {
            for (idx, entry) in entries.iter().enumerate() {
                let target_url = entry.url.clone();
                hist = hist.child(
                    div()
                        .id(("hist-row", idx))
                        .h(px(30.0))
                        .px(px(8.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.navigate_active_tab(&target_url, window, cx);
                            }),
                        )
                        .child(
                            div()
                                .flex_1()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(format!("{} — {}", entry.title, entry.url)),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_color(p.text_muted)
                                .child(format!("{}×", entry.visit_count)),
                        ),
                );
            }
        }

        deferred(hist).with_priority(4).into_any_element()
    }

    fn render_container_picker(
        &self,
        p: ChromePalette,
        win_w: f32,
        max_popover_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let profiles = ContainerProfile::builtins();
        let pop_w = 260.0_f32.min((win_w - 32.0).max(200.0));
        let pop_left = 140.0_f32.min((win_w - pop_w - 16.0).max(16.0));

        let mut picker = div()
            .id("container-picker-popover")
            .occlude()
            .absolute()
            .top(px(TITLEBAR_HEIGHT + 4.0))
            .left(px(pop_left))
            .w(px(pop_w))
            .max_h(px(max_popover_h))
            .overflow_y_scroll()
            .p(px(10.0))
            .rounded(px(10.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(5.0))
            .child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("New Tab in Container"),
            );

        for (idx, prof) in profiles.into_iter().enumerate() {
            let cid = prof.id.clone();
            let badge_col = container_badge_style(&cid, p.theme)
                .map(|(c, _)| c)
                .unwrap_or(p.accent);
            picker = picker.child(
                div()
                    .id(("container-opt", idx))
                    .h(px(30.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            this.open_new_tab_with(cid.clone(), "https://servo.org/", cx);
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                        }),
                    )
                    .child(div().size(px(10.0)).rounded(px(5.0)).bg(badge_col))
                    .child(prof.name),
            );
        }

        deferred(picker).with_priority(4).into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_page_context_menu(
        &self,
        ctx_tab_id: TabId,
        payload: &ContextMenuPayload,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        win_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let menu_x = (payload.x as f32).clamp(12.0, (win_w - 242.0).max(12.0));
        let menu_y = (payload.y as f32 + top_chrome_offset)
            .clamp(top_chrome_offset, (win_h - 220.0).max(top_chrome_offset));
        let mut menu = div()
            .id("page-context-menu")
            .occlude()
            .absolute()
            .top(px(menu_y))
            .left(px(menu_x))
            .w(px(230.0))
            .p(px(6.0))
            .rounded(px(9.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(3.0))
            .child(palette_action_row(
                "ctx-back",
                "Back",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    if let Some(sup) = &this.supervisor {
                        sup.go_back(ctx_tab_id);
                    }
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ))
            .child(palette_action_row(
                "ctx-forward",
                "Forward",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    if let Some(sup) = &this.supervisor {
                        sup.go_forward(ctx_tab_id);
                    }
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ))
            .child(palette_action_row(
                "ctx-reload",
                "Reload",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    if let Some(sup) = &this.supervisor {
                        sup.reload(ctx_tab_id);
                    }
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ));

        if let Some(link) = payload.link_url.clone() {
            let link_new_tab = link.clone();
            let link_copy = link.clone();
            let link_save = link;
            menu = menu
                .child(palette_action_row(
                    "ctx-open-link",
                    "Open Link in New Tab",
                    false,
                    p,
                    cx.listener(move |this, _, _, cx| {
                        let cid = this
                            .tabs
                            .tab(ctx_tab_id)
                            .map(|t| t.container_id.clone())
                            .unwrap_or_else(ContainerId::default_container);
                        this.open_new_tab_with(cid, &link_new_tab, cx);
                    }),
                ))
                .child(palette_action_row(
                    "ctx-copy-link",
                    "Copy Link Address",
                    false,
                    p,
                    cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(link_copy.clone()));
                        if let Some(sup) = &this.supervisor {
                            sup.context_menu_action(
                                ctx_tab_id,
                                ContextMenuActionKind::CopyLink {
                                    url: link_copy.clone(),
                                },
                            );
                        }
                        this.close_transient_popovers();
                        cx.notify();
                    }),
                ))
                .child(palette_action_row(
                    "ctx-save-link",
                    "Save Link As…",
                    false,
                    p,
                    cx.listener(move |this, _, _, cx| {
                        let proxy = this.download_proxy_for_tab(Some(ctx_tab_id));
                        let _ = this.downloads.start_download_with_proxy(
                            Some(ctx_tab_id),
                            link_save.clone(),
                            None,
                            proxy,
                        );
                        this.set_downloads_popover_open(true);
                        cx.notify();
                    }),
                ));
        }

        if let Some(media) = payload.media_url.clone() {
            menu = menu.child(palette_action_row(
                "ctx-copy-media",
                "Copy Image / Media URL",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(media.clone()));
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ));
        }

        if let Some(sel) = payload.selection_text.clone()
            && !sel.trim().is_empty()
        {
            menu = menu.child(palette_action_row(
                "ctx-copy-sel",
                "Copy Selection",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(sel.clone()));
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ));
        }

        deferred(menu).with_priority(6).into_any_element()
    }

    fn render_tab_context_menu(
        &self,
        ctx_tab_id: TabId,
        click_x: f32,
        p: ChromePalette,
        win_w: f32,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let target_tab = self.tabs.tab(ctx_tab_id).cloned()?;
        let menu_x = click_x.clamp(80.0, (win_w - 222.0).max(80.0));
        let mut tmenu = div()
            .id("tab-context-menu")
            .occlude()
            .absolute()
            .top(px(TITLEBAR_HEIGHT + 2.0))
            .left(px(menu_x))
            .w(px(210.0))
            .p(px(6.0))
            .rounded(px(9.0))
            .bg(p.overlay_bg)
            .text_color(p.text_primary)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(3.0))
            .child(palette_action_row(
                "tab-ctx-reload",
                "Reload Tab",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    if let Some(sup) = &this.supervisor {
                        sup.reload(ctx_tab_id);
                    }
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ))
            .child(palette_action_row(
                "tab-ctx-dup",
                "Duplicate Tab",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    this.duplicate_tab_by_id(ctx_tab_id, cx);
                }),
            ))
            .child(palette_action_row(
                "tab-ctx-mute",
                if target_tab.muted {
                    "Unmute Tab"
                } else {
                    "Mute Tab"
                },
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    this.toggle_mute_tab_by_id(ctx_tab_id, cx);
                    this.close_transient_popovers();
                }),
            ))
            .child(palette_action_row(
                "tab-ctx-pin",
                if target_tab.pinned {
                    "Unpin Tab"
                } else {
                    "Pin Tab"
                },
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    if target_tab.pinned {
                        this.tabs.unpin_tab(ctx_tab_id);
                    } else {
                        this.tabs.pin_tab(ctx_tab_id);
                    }
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ));

        if let Some(first_gid) = self.tabs.groups().first().map(|g| g.id)
            && target_tab.group_id != Some(first_gid)
            && !target_tab.pinned
        {
            tmenu = tmenu.child(palette_action_row(
                "tab-ctx-group",
                "Move to Group",
                false,
                p,
                cx.listener(move |this, _, _, cx| {
                    let _ = this.tabs.move_tab_to_group(ctx_tab_id, first_gid);
                    this.close_transient_popovers();
                    cx.notify();
                }),
            ));
        }

        tmenu = tmenu.child(palette_action_row(
            "tab-ctx-close",
            "Close Tab",
            false,
            p,
            cx.listener(move |this, _, window, cx| {
                this.close_tab_by_id(ctx_tab_id, cx);
                this.close_transient_popovers();
                let url = this.tabs.active_tab().nav.url.clone();
                this.omnibox.update(cx, |input, cx| {
                    input.sync_url(&url, true, window, cx);
                });
            }),
        ));

        Some(deferred(tmenu).with_priority(6).into_any_element())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_size_formatting_uses_human_readable_units() {
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(1_536), "1.5 KB");
        assert_eq!(format_byte_size(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(format_byte_size(3 * 1024 * 1024 * 1024), "3.00 GB");
    }
}
