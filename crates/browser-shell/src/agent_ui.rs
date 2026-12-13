//! GPUI 0.3.0 compositor-native Agent UX overlays:
//! - Set-of-Mark `[eN]` pill badges & bounding box outlines (rendered in GPUI Metal layer above `NativeView`, `cpu_readback_count == 0`)
//! - Persistent high-contrast "Agent Active" pause/takeover bar
//! - Unspoofable HITL `SinkApprovalSheet` (`[Deny]`, `[Allow Once]`, `[Allow Session]`)
//! - Ephemeral agent tab badge styling helpers

use crate::theme::ChromePalette;
use browser_core::{
    AgentBannerState, CapabilitySinkKind, ContainerId, ResolvedTheme, SetOfMarkLabel,
    SinkApprovalRequest,
};
use gpui::{
    App, IntoElement, MouseButton, MouseDownEvent, Rgba, Window, deferred, div, prelude::*, px,
    rgb, rgba,
};

/// Height in logical pixels reserved for the persistent "Agent Active" banner when visible.
pub const AGENT_BANNER_HEIGHT: f32 = 38.0;

/// Returns `(badge_color, label)` for ephemeral agent container tabs (`ephemeral-agent-*`),
/// matching Pass 2 purple/amber high-contrast styling.
#[must_use]
pub fn ephemeral_agent_badge_style(
    container_id: &ContainerId,
    theme: ResolvedTheme,
) -> Option<(Rgba, &'static str)> {
    if !container_id.as_str().starts_with("ephemeral-agent-") {
        return None;
    }
    let color = match theme {
        ResolvedTheme::Dark => rgb(0xc084fc),
        ResolvedTheme::Light => rgb(0x7b3fe4),
    };
    Some((color, "Agent"))
}

/// Renders the compositor-native Set-of-Mark `[eN]` bounding boxes and pill badges in GPUI's
/// transparent Metal overlay directly above `NativeView` (`cpu_readback_count == 0`).
pub fn render_set_of_mark_overlay(labels: &[SetOfMarkLabel], p: ChromePalette) -> impl IntoElement {
    let badge_bg = match p.theme {
        ResolvedTheme::Dark => rgba(0xf59e0be6),
        ResolvedTheme::Light => rgba(0xd97706eb),
    };
    let badge_fg = rgb(0x111827);
    let box_border = match p.theme {
        ResolvedTheme::Dark => rgb(0xfbbf24),
        ResolvedTheme::Light => rgb(0xd97706),
    };
    let box_fill = rgba(0xf59e0b18);

    let mut layer = div()
        .id("set-of-mark-overlay")
        .absolute()
        .top_0()
        .left_0()
        .right_0()
        .bottom_0();

    for (idx, item) in labels.iter().take(128).enumerate() {
        let bx = item.bbox.x.max(0.0);
        let by = item.bbox.y.max(0.0);
        let bw = item.bbox.width.max(4.0);
        let bh = item.bbox.height.max(4.0);
        let pill_top = if by >= 23.0 { by - 22.0 } else { by + bh + 2.0 };

        layer = layer
            .child(
                div()
                    .id(("som-box", idx))
                    .absolute()
                    .left(px(bx))
                    .top(px(by))
                    .w(px(bw))
                    .h(px(bh))
                    .rounded(px(3.0))
                    .border_1()
                    .border_color(box_border)
                    .bg(box_fill),
            )
            .child(
                div()
                    .id(("som-pill", idx))
                    .absolute()
                    .left(px(bx))
                    .top(px(pill_top))
                    .px(px(5.0))
                    .py(px(1.0))
                    .rounded(px(4.0))
                    .bg(badge_bg)
                    .border_1()
                    .border_color(badge_fg)
                    .text_xs()
                    .text_color(badge_fg)
                    .whitespace_nowrap()
                    .child(format!("[{}]", item.ref_id)),
            );
    }

    layer
}

/// Renders the persistent high-contrast "Agent Active" pause/takeover banner below the toolbar.
pub fn render_agent_active_bar(
    banner: &AgentBannerState,
    p: ChromePalette,
    on_pause_resume: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    on_take_over: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    on_stop_close: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (bar_bg, bar_border, badge_bg, badge_fg) = match p.theme {
        ResolvedTheme::Dark => (
            rgb(0x211b36),
            rgb(0xc084fc),
            if banner.paused {
                rgb(0xf59e0b)
            } else {
                rgb(0xc084fc)
            },
            rgb(0x0f172a),
        ),
        ResolvedTheme::Light => (
            rgb(0xf5f3ff),
            rgb(0x7c3aed),
            if banner.paused {
                rgb(0x92400e)
            } else {
                rgb(0x6d28d9)
            },
            rgb(0xffffff),
        ),
    };

    let status_badge = if banner.paused {
        "AGENT PAUSED"
    } else {
        "AGENT ACTIVE"
    };
    let agent_label = if banner.agent_name.is_empty() {
        "agent".to_owned()
    } else {
        banner.agent_name.clone()
    };
    let action_text = if banner.last_action.is_empty() {
        "Connected via Instrumentation Bus".to_owned()
    } else {
        banner.last_action.clone()
    };

    let mut bar = div()
        .id("agent-active-bar")
        .flex_shrink_0()
        .h(px(AGENT_BANNER_HEIGHT))
        .w_full()
        .bg(bar_bg)
        .border_b_1()
        .border_color(bar_border)
        .px(px(14.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .text_xs()
        .child(
            div()
                .flex_1()
                .overflow_hidden()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(5.0))
                        .bg(badge_bg)
                        .text_color(badge_fg)
                        .whitespace_nowrap()
                        .child(status_badge),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_color(p.text_primary)
                        .whitespace_nowrap()
                        .child(agent_label),
                )
                .child(
                    div()
                        .flex_1()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_color(p.text_muted)
                        .child(action_text),
                ),
        );

    if banner.tainted {
        bar = bar.child(
            div()
                .flex_shrink_0()
                .px(px(6.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .bg(p.warning_bg)
                .border_1()
                .border_color(p.warning_border)
                .text_color(p.warning_border)
                .whitespace_nowrap()
                .child("Untrusted Content"),
        );
    }

    bar.child(
        div()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(px(6.0))
            .child(
                div()
                    .id("agent-pause-btn")
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .text_color(p.text_primary)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, on_pause_resume)
                    .child(if banner.paused { "Resume" } else { "Pause" }),
            )
            .child(
                div()
                    .id("agent-takeover-btn")
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(p.accent_soft)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .text_color(p.accent)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, on_take_over)
                    .child("Take Over"),
            )
            .child(
                div()
                    .id("agent-stop-close-btn")
                    .h(px(28.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(p.danger_solid_bg)
                    .flex()
                    .items_center()
                    .text_color(p.danger_solid_fg)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, on_stop_close)
                    .child("Stop & Close Agent Tabs"),
            ),
    )
}

/// Renders the unspoofable GPUI HITL `SinkApprovalSheet` modal above `NativeView`.
pub fn render_sink_approval_sheet(
    req: &SinkApprovalRequest,
    p: ChromePalette,
    win_w: f32,
    win_h: f32,
    on_deny: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    on_allow_once: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
    on_allow_session: impl Fn(&MouseDownEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (title, detail) = describe_sink(&req.sink);
    let sheet_w = 520.0_f32.min((win_w - 32.0).max(280.0));
    let sheet_left = ((win_w - sheet_w) * 0.5).max(16.0);
    let sheet_max_h = (win_h - 140.0).max(220.0);

    let sheet = div()
        .id("sink-approval-sheet")
        .occlude()
        .absolute()
        .top(px(100.0))
        .left(px(sheet_left))
        .w(px(sheet_w))
        .max_h(px(sheet_max_h))
        .overflow_y_scroll()
        .p(px(16.0))
        .rounded(px(12.0))
        .bg(p.overlay_bg)
        .border_2()
        .border_color(p.warning_border)
        .shadow_lg()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(div().text_sm().text_color(p.text_primary).child(title))
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(7.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(if req.tainted {
                            p.warning_bg
                        } else {
                            p.pill_bg
                        })
                        .border_1()
                        .border_color(if req.tainted {
                            p.warning_border
                        } else {
                            p.control_border
                        })
                        .text_xs()
                        .text_color(if req.tainted {
                            p.warning_border
                        } else {
                            p.text_muted
                        })
                        .child(if req.tainted {
                            "Untrusted Page Content"
                        } else {
                            "Trusted Session"
                        }),
                ),
        )
        .child(
            div()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(p.pill_bg)
                .border_1()
                .border_color(p.border)
                .flex()
                .flex_col()
                .gap(px(4.0))
                .text_xs()
                .child(
                    div()
                        .text_color(p.text_primary)
                        .child(format!("Agent: {}", req.agent_name)),
                )
                .child(div().text_color(p.text_muted).child(detail))
                .child(div().text_color(p.text_muted).child(req.reason.clone())),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("Press Esc to Deny"),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .id("sink-deny-btn")
                                .h(px(32.0))
                                .px(px(14.0))
                                .rounded(px(7.0))
                                .bg(p.danger_solid_bg)
                                .border_2()
                                .border_color(p.danger_solid_fg)
                                .flex()
                                .items_center()
                                .text_xs()
                                .text_color(p.danger_solid_fg)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, on_deny)
                                .child("Deny"),
                        )
                        .child(
                            div()
                                .id("sink-allow-once-btn")
                                .h(px(32.0))
                                .px(px(12.0))
                                .rounded(px(7.0))
                                .bg(p.pill_bg)
                                .hover(|s| s.bg(p.pill_hover_bg))
                                .border_1()
                                .border_color(p.control_border)
                                .flex()
                                .items_center()
                                .text_xs()
                                .text_color(p.text_primary)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, on_allow_once)
                                .child("Allow Once"),
                        )
                        .child(
                            div()
                                .id("sink-allow-session-btn")
                                .h(px(32.0))
                                .px(px(12.0))
                                .rounded(px(7.0))
                                .bg(p.accent)
                                .flex()
                                .items_center()
                                .text_xs()
                                .text_color(p.on_accent)
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, on_allow_session)
                                .child("Allow Session"),
                        ),
                ),
        );

    deferred(sheet).with_priority(8)
}

fn describe_sink(sink: &CapabilitySinkKind) -> (&'static str, String) {
    match sink {
        CapabilitySinkKind::CrossOriginPost { origin, target_url } => (
            "Allow agent to send data to another site?",
            format!("From {origin} → {target_url}"),
        ),
        CapabilitySinkKind::Download { url, filename } => (
            "Allow agent to download a file?",
            format!("Save '{filename}' from {url}"),
        ),
        CapabilitySinkKind::ClipboardRead => (
            "Allow agent to read your clipboard?",
            "The agent wants to inspect your current clipboard contents.".to_owned(),
        ),
        CapabilitySinkKind::ClipboardWrite { byte_len } => (
            "Allow agent to copy text to your clipboard?",
            format!("The agent wants to write {byte_len} bytes to your clipboard."),
        ),
        CapabilitySinkKind::TrustedCredentialFill {
            origin,
            entry_label,
        } => (
            "Allow trusted sign-in fill?",
            format!("Fill KeePassXC entry '{entry_label}' into {origin}. The secret is never shared with the agent."),
        ),
        CapabilitySinkKind::LocalNetworkAccess {
            target_host,
            ip_class,
        } => (
            "Confirm Local Network / Metadata Access",
            format!("Target host: {target_host} ({ip_class})"),
        ),
    }
}
