//! Unspoofable GPUI 0.3.0 autofill & passkey popover composited in GPUI's Metal
//! overlay directly above `NativeView` (`crates/browser-shell/src/autofill_ui.rs`).
//!
//! Designed for M5 wiring into `BrowserWindow`:
//! - `AutofillPopoverState` tracks the focused form's origin, viewport `BoundingBox`,
//!   `VaultStatus`, and sanitized `LoginSummary` items (never storing raw passwords).
//! - `render_autofill_popover(...)` renders `[Fill]`, `[Fill + TOTP]`, `[Passkey]`,
//!   and `[Unlock KeePassXC]` controls directly beneath the focused input field.

use crate::theme::ChromePalette;
use browser_core::{AutofillFormEvent, BoundingBox, TabId};
use credential_keepassxc::{EntryId, LoginSummary, VaultStatus};
use gpui::{App, IntoElement, MouseButton, Window, deferred, div, prelude::*, px};

const POPOVER_WIDTH: f32 = 380.0;
const POPOVER_EST_HEIGHT: f32 = 220.0;

/// User interaction emitted by [`render_autofill_popover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutofillAction {
    /// Fill username + password (and optional TOTP when `include_totp` is `true`).
    Fill {
        tab_id: TabId,
        origin: String,
        entry_id: EntryId,
        include_totp: bool,
    },
    /// Trigger WebAuthn Passkey authentication/registration for `origin`.
    UsePasskey { tab_id: TabId, origin: String },
    /// Trigger KeePassXC interactive database unlock (`triggerUnlock`).
    UnlockVault { tab_id: TabId, origin: String },
    /// Dismiss the autofill popover.
    Dismiss,
}

/// UI state for the GPUI Metal-layer KeePassXC & Passkey autofill popover.
#[derive(Debug, Clone, PartialEq)]
pub struct AutofillPopoverState {
    pub open: bool,
    pub tab_id: Option<TabId>,
    pub origin: String,
    pub anchor_rect: BoundingBox,
    pub vault_status: VaultStatus,
    pub entries: Vec<LoginSummary>,
    pub has_passkey_request: bool,
    pub error_note: Option<String>,
}

impl Default for AutofillPopoverState {
    fn default() -> Self {
        Self {
            open: false,
            tab_id: None,
            origin: String::new(),
            anchor_rect: BoundingBox::default(),
            vault_status: VaultStatus::Locked,
            entries: Vec::new(),
            has_passkey_request: false,
            error_note: None,
        }
    }
}

impl AutofillPopoverState {
    /// Resolves the best anchor [`BoundingBox`] from an [`AutofillFormEvent`]
    /// (focused field first, otherwise first detected field).
    #[must_use]
    pub fn focused_anchor_rect(event: &AutofillFormEvent) -> BoundingBox {
        if let Some(fid) = &event.focused_field_id
            && let Some(field) = event.fields.iter().find(|f| &f.field_id == fid)
        {
            return field.rect;
        }
        event
            .fields
            .first()
            .map(|f| f.rect)
            .unwrap_or_default()
    }

    /// Opens or updates the popover for a detected HTML login/TOTP form.
    pub fn open_for_form(
        &mut self,
        event: &AutofillFormEvent,
        vault_status: VaultStatus,
        entries: Vec<LoginSummary>,
    ) {
        self.open = true;
        self.tab_id = Some(event.tab_id);
        self.origin = event.origin.clone();
        self.anchor_rect = Self::focused_anchor_rect(event);
        self.vault_status = vault_status;
        self.entries = entries;
        self.has_passkey_request = false;
        self.error_note = None;
    }

    /// Opens the popover for an active `navigator.credentials` Passkey ceremony.
    pub fn open_for_passkey(
        &mut self,
        tab_id: TabId,
        origin: impl Into<String>,
        vault_status: VaultStatus,
        entries: Vec<LoginSummary>,
    ) {
        self.open = true;
        self.tab_id = Some(tab_id);
        self.origin = origin.into();
        self.anchor_rect = BoundingBox {
            x: 24.0,
            y: 12.0,
            width: POPOVER_WIDTH,
            height: 0.0,
        };
        self.vault_status = vault_status;
        self.entries = entries;
        self.has_passkey_request = true;
        self.error_note = None;
    }

    /// Closes the popover and clears transient entry metadata.
    pub fn close(&mut self) {
        self.open = false;
        self.entries.clear();
        self.has_passkey_request = false;
        self.error_note = None;
    }
}

/// Computes clamped window-space `(left, top)` coordinates directly beneath `anchor_rect`.
#[must_use]
pub fn compute_popover_position(
    anchor_rect: BoundingBox,
    top_chrome_offset: f32,
    viewport_width: f32,
    viewport_height: f32,
) -> (f32, f32) {
    let max_left = (viewport_width - POPOVER_WIDTH - 12.0).max(12.0);
    let left = if anchor_rect.x.is_finite() {
        anchor_rect.x.clamp(12.0, max_left)
    } else {
        12.0
    };

    let raw_top = top_chrome_offset + anchor_rect.y + anchor_rect.height + 4.0;
    let max_top = (viewport_height - POPOVER_EST_HEIGHT).max(top_chrome_offset);
    let top = if raw_top.is_finite() {
        raw_top.clamp(top_chrome_offset, max_top)
    } else {
        top_chrome_offset
    };

    (left, top)
}

/// Renders the unspoofable GPUI Metal-layer autofill & passkey popover anchored directly
/// beneath the focused form field.
pub fn render_autofill_popover<F>(
    state: &AutofillPopoverState,
    palette: ChromePalette,
    top_chrome_offset: f32,
    viewport_width: f32,
    viewport_height: f32,
    on_action: F,
) -> impl IntoElement
where
    F: Fn(AutofillAction, &mut Window, &mut App) + Clone + 'static,
{
    let (left, top) = compute_popover_position(
        state.anchor_rect,
        top_chrome_offset,
        viewport_width,
        viewport_height,
    );
    let tab_id = state.tab_id.unwrap_or_default();
    let origin = state.origin.clone();

    let status_badge = match &state.vault_status {
        VaultStatus::Unlocked { vault_name } => {
            vault_name.as_deref().unwrap_or("KeePassXC").to_owned()
        }
        VaultStatus::Locked => "Vault Locked".to_owned(),
        VaultStatus::Unavailable { .. } => "KeePassXC Offline".to_owned(),
    };

    let dismiss_cb = on_action.clone();
    let mut popover = div()
        .id("autofill-popover")
        .occlude()
        .absolute()
        .top(px(top))
        .left(px(left))
        .w(px(POPOVER_WIDTH))
        .p(px(10.0))
        .rounded(px(10.0))
        .bg(palette.overlay_bg)
        .border_1()
        .border_color(palette.accent)
        .shadow_lg()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(
            div()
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
                        .gap(px(1.0))
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(format!("Autofill • {}", state.origin)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(status_badge),
                        ),
                )
                .child(
                    div()
                        .id("autofill-dismiss-btn")
                        .size(px(28.0))
                        .rounded(px(6.0))
                        .bg(palette.pill_bg)
                        .hover(|s| s.bg(palette.pill_hover_bg))
                        .border_1()
                        .border_color(palette.control_border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .text_color(palette.text_primary)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            dismiss_cb(AutofillAction::Dismiss, window, cx);
                        })
                        .child("✕"),
                ),
        );

    if let Some(err) = &state.error_note {
        popover = popover.child(
            div()
                .px(px(8.0))
                .py(px(5.0))
                .rounded(px(6.0))
                .bg(palette.warning_bg)
                .border_1()
                .border_color(palette.warning_border)
                .text_xs()
                .text_color(palette.text_primary)
                .child(err.clone()),
        );
    }

    match &state.vault_status {
        VaultStatus::Locked => {
            let unlock_cb = on_action.clone();
            let unlock_origin = origin.clone();
            popover = popover.child(
                div()
                    .id("autofill-unlock-btn")
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(7.0))
                    .bg(palette.accent_soft)
                    .border_1()
                    .border_color(palette.accent)
                    .hover(|s| s.bg(palette.pill_hover_bg))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(palette.text_primary)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        unlock_cb(
                            AutofillAction::UnlockVault {
                                tab_id,
                                origin: unlock_origin.clone(),
                            },
                            window,
                            cx,
                        );
                    })
                    .child("Unlock KeePassXC"),
            );
        }
        VaultStatus::Unavailable { reason } => {
            popover = popover.child(
                div()
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
                    .bg(palette.pill_bg)
                    .text_xs()
                    .text_color(palette.text_muted)
                    .child(reason.clone()),
            );
        }
        VaultStatus::Unlocked { .. } => {
            if state.entries.is_empty() && !state.has_passkey_request {
                let host = url::Url::parse(&state.origin)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_else(|| state.origin.clone());
                popover = popover.child(
                    div()
                        .px(px(8.0))
                        .py(px(6.0))
                        .rounded(px(6.0))
                        .bg(palette.pill_bg)
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child(format!("No saved logins for {host}.")),
                );
            } else {
                for (idx, entry) in state.entries.iter().take(5).enumerate() {
                    let entry_id_fill = entry.id.clone();
                    let entry_id_totp = entry.id.clone();
                    let fill_origin = origin.clone();
                    let totp_origin = origin.clone();
                    let passkey_origin = origin.clone();
                    let fill_cb = on_action.clone();
                    let totp_cb = on_action.clone();
                    let passkey_cb = on_action.clone();

                    let title = if entry.title.is_empty() {
                        entry.origin.host_str().unwrap_or("Login").to_owned()
                    } else {
                        entry.title.clone()
                    };

                    let mut actions_row = div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id(("autofill-fill-btn", idx))
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(6.0))
                                .bg(palette.accent_soft)
                                .border_1()
                                .border_color(palette.accent)
                                .hover(|s| s.bg(palette.pill_hover_bg))
                                .text_xs()
                                .text_color(palette.text_primary)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                    fill_cb(
                                        AutofillAction::Fill {
                                            tab_id,
                                            origin: fill_origin.clone(),
                                            entry_id: entry_id_fill.clone(),
                                            include_totp: false,
                                        },
                                        window,
                                        cx,
                                    );
                                })
                                .child("Fill"),
                        );

                    if entry.has_totp {
                        actions_row = actions_row.child(
                            div()
                                .id(("autofill-fill-totp-btn", idx))
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(6.0))
                                .bg(palette.pill_bg)
                                .border_1()
                                .border_color(palette.success)
                                .hover(|s| s.bg(palette.pill_hover_bg))
                                .text_xs()
                                .text_color(palette.success)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                    totp_cb(
                                        AutofillAction::Fill {
                                            tab_id,
                                            origin: totp_origin.clone(),
                                            entry_id: entry_id_totp.clone(),
                                            include_totp: true,
                                        },
                                        window,
                                        cx,
                                    );
                                })
                                .child("Fill + TOTP"),
                        );
                    }

                    if entry.has_passkey {
                        actions_row = actions_row.child(
                            div()
                                .id(("autofill-entry-passkey-btn", idx))
                                .px(px(8.0))
                                .py(px(4.0))
                                .rounded(px(6.0))
                                .bg(palette.pill_bg)
                                .border_1()
                                .border_color(palette.border)
                                .hover(|s| s.bg(palette.pill_hover_bg))
                                .text_xs()
                                .text_color(palette.text_primary)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                    passkey_cb(
                                        AutofillAction::UsePasskey {
                                            tab_id,
                                            origin: passkey_origin.clone(),
                                        },
                                        window,
                                        cx,
                                    );
                                })
                                .child("Passkey"),
                        );
                    }

                    popover = popover.child(
                        div()
                            .id(("autofill-entry-row", idx))
                            .p(px(7.0))
                            .rounded(px(7.0))
                            .bg(palette.pill_bg)
                            .border_1()
                            .border_color(palette.border)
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
                                    .gap(px(1.0))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_primary)
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .child(title),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .child(entry.username.clone()),
                                    ),
                            )
                            .child(actions_row),
                    );
                }
            }
        }
    }

    if state.has_passkey_request {
        let passkey_cb = on_action;
        popover = popover.child(
            div()
                .id("autofill-passkey-ceremony-btn")
                .px(px(10.0))
                .py(px(7.0))
                .rounded(px(7.0))
                .bg(palette.accent_soft)
                .border_1()
                .border_color(palette.accent)
                .hover(|s| s.bg(palette.pill_hover_bg))
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(palette.text_primary)
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    passkey_cb(
                        AutofillAction::UsePasskey {
                            tab_id,
                            origin: origin.clone(),
                        },
                        window,
                        cx,
                    );
                })
                .child("Passkey"),
        );
    }

    deferred(popover).with_priority(7)
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{DetectedFormField, FormFieldKind};
    use url::Url;

    #[test]
    fn anchors_popover_under_focused_field_and_clamps_to_viewport() {
        let tab_id = TabId::new();
        let event = AutofillFormEvent {
            tab_id,
            origin: "https://github.com".to_owned(),
            action_url: None,
            focused_field_id: Some("pw".to_owned()),
            fields: vec![
                DetectedFormField {
                    field_id: "user".to_owned(),
                    kind: FormFieldKind::Username,
                    name: "login".to_owned(),
                    autocomplete: "username".to_owned(),
                    rect: BoundingBox {
                        x: 100.0,
                        y: 80.0,
                        width: 240.0,
                        height: 32.0,
                    },
                    has_value: true,
                },
                DetectedFormField {
                    field_id: "pw".to_owned(),
                    kind: FormFieldKind::Password,
                    name: "password".to_owned(),
                    autocomplete: "current-password".to_owned(),
                    rect: BoundingBox {
                        x: 100.0,
                        y: 130.0,
                        width: 240.0,
                        height: 32.0,
                    },
                    has_value: false,
                },
            ],
        };

        let mut state = AutofillPopoverState::default();
        state.open_for_form(
            &event,
            VaultStatus::Unlocked {
                vault_name: Some("Vault".to_owned()),
            },
            vec![LoginSummary {
                id: EntryId("e1".to_owned()),
                title: "GitHub".to_owned(),
                username: "octocat".to_owned(),
                origin: Url::parse("https://github.com").unwrap(),
                has_totp: true,
                has_passkey: true,
            }],
        );
        assert!(state.open);
        assert_eq!(state.anchor_rect.y, 130.0);

        let (left, top) = compute_popover_position(state.anchor_rect, 86.0, 1200.0, 800.0);
        assert_eq!(left, 100.0);
        assert_eq!(top, 86.0 + 130.0 + 32.0 + 4.0);

        // Edge clamp near right/bottom
        let (clamped_left, clamped_top) = compute_popover_position(
            BoundingBox {
                x: 1150.0,
                y: 780.0,
                width: 200.0,
                height: 32.0,
            },
            86.0,
            1200.0,
            800.0,
        );
        assert!(clamped_left <= 1200.0 - POPOVER_WIDTH);
        assert!(clamped_top <= 800.0 - POPOVER_EST_HEIGHT + 1.0);

        state.close();
        assert!(!state.open);
        assert!(state.entries.is_empty());
    }
}
