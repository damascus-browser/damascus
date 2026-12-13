//! Top browser chrome: unified titlebar & tab strip, responsive toolbar, persistent
//! Agent Active banner, Bookmarks bar, DRM handoff banner, Find-in-Page bar, and link hover pill.
//!
//! Enforces Apple HIG layout invariants:
//! - macOS traffic-light safe inset (`78 px` left padding on macOS).
//! - Standardized interactive hit targets (`>= 28x28 px`, tab pills `30 px` tall, tab close/mute `>= 22x22 px`).
//! - Crisp `2 px` top accent bar on active tabs for unambiguous Light & Dark separation.
//! - Responsive compact toolbar breakpoint at `< 960 px` and titlebar debug HUD gated to `>= 1200 px`
//!   so narrow `800x600` windows never clip or overflow.

use crate::agent_ui::{self, AGENT_BANNER_HEIGHT};
use crate::drm::DrmLaunchCommand;
use crate::engine_process::{EngineSelection, EngineSupervisor};
use crate::popovers::{ActiveOverlay, uuid_element_hash};
use crate::tabs::TabStripItem;
use crate::theme::{ChromePalette, container_badge_style};
use crate::{BOOKMARKS_BAR_HEIGHT, BrowserWindow, DRM_BANNER_HEIGHT, TITLEBAR_HEIGHT, TOOLBAR_HEIGHT};
use browser_core::{
    ContainerId, DrmDetectionInfo, MediaCommand, MediaPlaybackState, TabLifecycleState, TabRecord,
    ThemeMode,
};
use gpui::{AnyElement, Context, MouseButton, deferred, div, prelude::*, px, rgb};
use privacy_broker::PrivacyTier;
use std::sync::Arc;

/// Semantic accessibility metadata for primary browser chrome controls.
///
/// Note on GPUI `0.3.0` native accessibility hooks: `gpui_platform_macos` initializes
/// `PlatformWindow::a11y_init` internally, while public `Div` `Styled` element builders do
/// not yet expose `NSAccessibility` / AT-SPI2 role attributes directly. Keeping this single
/// declarative table lets keyboard focus, tooltips, and future GPUI a11y element hooks share
/// identical, audited labels across macOS and Linux.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChromeControlA11y {
    pub(crate) id: &'static str,
    pub(crate) role: &'static str,
    pub(crate) label: &'static str,
    pub(crate) shortcut_macos: &'static str,
    pub(crate) shortcut_linux: &'static str,
}

#[allow(dead_code)]
pub(crate) const CHROME_CONTROL_A11Y: &[ChromeControlA11y] = &[
    ChromeControlA11y { id: "back-btn", role: "button", label: "Back", shortcut_macos: "⌘[", shortcut_linux: "Alt+Left" },
    ChromeControlA11y { id: "forward-btn", role: "button", label: "Forward", shortcut_macos: "⌘]", shortcut_linux: "Alt+Right" },
    ChromeControlA11y { id: "reload-btn", role: "button", label: "Reload Page", shortcut_macos: "⌘R", shortcut_linux: "Ctrl+R" },
    ChromeControlA11y { id: "omnibox-input", role: "textbox", label: "Address and Search Bar", shortcut_macos: "⌘L", shortcut_linux: "Ctrl+L" },
    ChromeControlA11y { id: "bookmark-star-btn", role: "button", label: "Bookmark This Tab", shortcut_macos: "⌘D", shortcut_linux: "Ctrl+D" },
    ChromeControlA11y { id: "bookmarks-bar-btn", role: "button", label: "Show or Hide Bookmarks Bar", shortcut_macos: "⌘⇧B", shortcut_linux: "Ctrl+Shift+B" },
    ChromeControlA11y { id: "history-btn", role: "button", label: "Show History", shortcut_macos: "⌘Y", shortcut_linux: "Ctrl+H" },
    ChromeControlA11y { id: "downloads-btn", role: "button", label: "Show Downloads", shortcut_macos: "⌘⇧J", shortcut_linux: "Ctrl+J" },
    ChromeControlA11y { id: "shield-btn", role: "button", label: "Privacy Shield", shortcut_macos: "⌘,", shortcut_linux: "Ctrl+Shift+E" },
    ChromeControlA11y { id: "devtools-btn", role: "button", label: "Toggle Developer Tools", shortcut_macos: "⌘⌥I", shortcut_linux: "Ctrl+Shift+I" },
    ChromeControlA11y { id: "copilot-btn", role: "button", label: "Toggle Browser Co-Pilot", shortcut_macos: "⌘⇧A", shortcut_linux: "Ctrl+Shift+A" },
    ChromeControlA11y { id: "cmd-palette-btn", role: "button", label: "Command Palette", shortcut_macos: "⌘⇧P", shortcut_linux: "Ctrl+Shift+P" },
];

/// Maps an EME key system string to a clear, user-friendly DRM name.
fn friendly_drm_name(key_system: &str) -> &'static str {
    let lower = key_system.to_ascii_lowercase();
    if lower.contains("apple") || lower.contains("fps") || lower.contains("fairplay") {
        "FairPlay DRM"
    } else if lower.contains("widevine") {
        "Widevine DRM"
    } else if lower.contains("playready") {
        "PlayReady DRM"
    } else if lower.contains("clearkey") {
        "ClearKey DRM"
    } else {
        "DRM"
    }
}

/// Returns whether the optional titlebar FPS/PID telemetry HUD should be shown.
fn show_titlebar_debug_hud(win_w: f32) -> bool {
    if let Ok(v) = std::env::var("RUST_BROWSER_DEBUG_HUD")
        && matches!(v.trim(), "1" | "true" | "yes")
    {
        return true;
    }
    win_w >= 1200.0
}

impl BrowserWindow {
    pub(crate) fn render_tab_pill(
        &self,
        tab: &TabRecord,
        group_color: Option<gpui::Rgba>,
        p: ChromePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let tab_id = tab.id;
        let is_active = tab_id == self.tabs.active_tab_id();
        let is_parked = tab.lifecycle == TabLifecycleState::Parked;
        let has_audio_or_mute =
            tab.muted || tab.media.has_audio || tab.media.playback != MediaPlaybackState::None;
        let container_badge = agent_ui::ephemeral_agent_badge_style(&tab.container_id, p.theme)
            .map(|(c, lbl)| (c, lbl.to_owned()))
            .or_else(|| container_badge_style(&tab.container_id, p.theme));

        let title_text = if tab.nav.title.trim().is_empty() {
            tab.nav.url.clone()
        } else {
            tab.nav.title.clone()
        };
        let label = if tab.pinned {
            format!("📌 {title_text}")
        } else if is_parked {
            format!("💤 {title_text}")
        } else {
            title_text
        };

        let border_col = if is_active {
            group_color.unwrap_or(p.accent)
        } else {
            group_color.unwrap_or(p.control_border)
        };

        let tab_hash = uuid_element_hash(tab_id.as_bytes());
        let mut pill = div()
            .id(("tab", tab_hash))
            .relative()
            .overflow_hidden()
            .h(px(30.0))
            .max_w(if tab.pinned { px(116.0) } else { px(214.0) })
            .px(px(8.0))
            .rounded(px(7.0))
            .bg(if is_active {
                p.tab_active_bg
            } else {
                p.tab_inactive_bg
            })
            .border_1()
            .border_color(border_col)
            .flex()
            .items_center()
            .gap(px(5.0))
            .text_xs()
            .text_color(if is_parked { p.text_muted } else { p.text_primary })
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.switch_to_tab(tab_id, cx);
                    let url = this.tabs.active_tab().nav.url.clone();
                    this.omnibox.update(cx, |input, cx| {
                        input.sync_url(&url, true, window, cx);
                    });
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.set_tab_context_menu(tab_id, f32::from(ev.position.x));
                    cx.notify();
                }),
            );

        // Top indicator bar: container accent takes priority; otherwise crisp 2px active-tab accent.
        if let Some((c_color, c_label)) = container_badge {
            pill = pill
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .right_0()
                        .h(px(2.5))
                        .bg(c_color),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(5.0))
                        .py(px(1.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .border_1()
                        .border_color(c_color)
                        .text_color(c_color)
                        .text_xs()
                        .child(c_label),
                );
        } else if is_active {
            pill = pill.child(
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .right_0()
                    .h(px(2.0))
                    .bg(group_color.unwrap_or(p.accent)),
            );
        }

        pill = pill.child(
            div()
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .child(label),
        );

        if has_audio_or_mute {
            let mute_label = if tab.muted { "🔇" } else { "🔊" };
            pill = pill.child(
                div()
                    .id(("tab-mute", tab_hash))
                    .size(px(22.0))
                    .rounded(px(4.0))
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.toggle_mute_tab_by_id(tab_id, cx);
                        }),
                    )
                    .child(mute_label),
            );
        }

        if !tab.pinned {
            pill = pill.child(
                div()
                    .id(("tab-close", tab_hash))
                    .size(px(22.0))
                    .rounded(px(4.0))
                    .text_color(p.text_muted)
                    .hover(|s| s.bg(p.pill_hover_bg).text_color(p.text_primary))
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab_by_id(tab_id, cx);
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                        }),
                    )
                    .child("×"),
            );
        }

        pill
    }

    /// Renders section 1: Unified Titlebar & Tab Strip with macOS traffic-light safe inset.
    pub(crate) fn render_titlebar_and_tab_strip(
        &self,
        strip_items: Vec<TabStripItem>,
        p: ChromePalette,
        win_w: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let engine_label = match self
            .supervisor
            .as_ref()
            .map(EngineSupervisor::selection)
            .unwrap_or(EngineSelection::Servo)
        {
            EngineSelection::Servo => "Servo",
            EngineSelection::TestRenderer => "Test",
        };
        let pid_suffix = self
            .engine_pid
            .map_or_else(String::new, |pid| format!(" #{pid}"));

        let theme_badge_label = match self.theme.mode {
            ThemeMode::System => format!("Auto ({:?})", p.theme),
            ThemeMode::Light => "Light".to_owned(),
            ThemeMode::Dark => "Dark".to_owned(),
        };

        let mut strip_row = div()
            .flex_1()
            .min_w(px(120.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .overflow_hidden();

        for item in strip_items {
            match item {
                TabStripItem::Tab(tid) => {
                    if let Some(tab) = self.tabs.tab(tid) {
                        strip_row = strip_row.child(self.render_tab_pill(tab, None, p, cx));
                    }
                }
                TabStripItem::Group { group_id, tab_ids } => {
                    if let Some(group) = self.tabs.group(group_id) {
                        let g_color = rgb(group.color.hex_rgb(p.theme));
                        let chevron = if group.collapsed { "▸" } else { "▾" };
                        let pill_label = if group.collapsed {
                            format!("{} ({}) {chevron}", group.title, tab_ids.len())
                        } else {
                            format!("{} {chevron}", group.title)
                        };

                        let mut group_wrap = div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .px(px(4.0))
                            .py(px(2.0))
                            .rounded(px(8.0))
                            .border_b_2()
                            .border_color(g_color)
                            .child(
                                div()
                                    .id(("group-pill", uuid_element_hash(group_id.as_bytes())))
                                    .h(px(28.0))
                                    .px(px(8.0))
                                    .rounded(px(6.0))
                                    .bg(p.pill_bg)
                                    .border_1()
                                    .border_color(g_color)
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            let _ = this.tabs.toggle_group_collapsed(group_id);
                                            cx.notify();
                                        }),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(move |this, _, _, cx| {
                                            this.cycle_group_color(group_id, cx);
                                        }),
                                    )
                                    .child(div().size(px(8.0)).rounded(px(4.0)).bg(g_color))
                                    .child(div().whitespace_nowrap().child(pill_label)),
                            );

                        if !group.collapsed {
                            for tid in tab_ids {
                                if let Some(tab) = self.tabs.tab(tid) {
                                    group_wrap = group_wrap.child(self.render_tab_pill(
                                        tab,
                                        Some(g_color),
                                        p,
                                        cx,
                                    ));
                                }
                            }
                        }

                        strip_row = strip_row.child(group_wrap);
                    }
                }
            }
        }

        let container_picker_open = self.is_container_picker_open();
        strip_row = strip_row
            .child(
                div()
                    .id("new-tab-btn")
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_sm()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.open_new_tab_with(
                                ContainerId::default_container(),
                                "https://servo.org/",
                                cx,
                            );
                            let url = this.tabs.active_tab().nav.url.clone();
                            this.omnibox.update(cx, |input, cx| {
                                input.sync_url(&url, true, window, cx);
                            });
                        }),
                    )
                    .child("+"),
            )
            .child(
                div()
                    .id("container-picker-btn")
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(if container_picker_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if container_picker_open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let next = !this.is_container_picker_open();
                            this.set_container_picker_open(next);
                            if next {
                                window.focus(&this.overlay_focus_handle, cx);
                            }
                            cx.notify();
                        }),
                    )
                    .child("▾"),
            );

        let mut right_cluster = div()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(px(6.0))
            .text_xs()
            .text_color(p.text_muted);

        if show_titlebar_debug_hud(win_w) {
            right_cluster = right_cluster.child(
                div()
                    .whitespace_nowrap()
                    .child(format!(
                        "{engine_label}{pid_suffix} • {:.0} fps • #{}",
                        self.measured_fps, self.frame_count
                    )),
            );
        }

        right_cluster = right_cluster.child(
            div()
                .id("theme-toggle")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(6.0))
                .bg(p.pill_bg)
                .hover(|s| s.bg(p.pill_hover_bg))
                .border_1()
                .border_color(p.control_border)
                .flex()
                .items_center()
                .text_color(p.text_primary)
                .whitespace_nowrap()
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        let _ = this.theme.toggle_manual();
                        this.apply_theme_to_shell_and_tabs(cx);
                    }),
                )
                .child(theme_badge_label),
        );

        let left_inset = if cfg!(target_os = "macos") {
            px(78.0)
        } else {
            px(12.0)
        };

        div()
            .flex_shrink_0()
            .h(px(TITLEBAR_HEIGHT))
            .w_full()
            .bg(p.titlebar_bg)
            .text_color(p.text_primary)
            .border_b_1()
            .border_color(p.border)
            .pl(left_inset)
            .pr(px(12.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(strip_row)
            .child(right_cluster)
            .into_any_element()
    }

    /// Renders section 2: Responsive Navigation / Omnibox / Media / Privacy Shield Toolbar.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_toolbar(
        &self,
        active_tab: &TabRecord,
        shield_tier: PrivacyTier,
        blocked_requests: u64,
        p: ChromePalette,
        win_w: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let active_id = active_tab.id;
        let active_url = &active_tab.nav.url;
        let compact = win_w < 960.0;
        let show_media_controls = active_tab.media.has_audio
            || active_tab.media.playback != MediaPlaybackState::None
            || active_tab.muted;

        let can_back = active_tab.nav.can_go_back;
        let can_forward = active_tab.nav.can_go_forward;

        let mut back_btn = div()
            .id("back-btn")
            .flex_shrink_0()
            .size(px(28.0))
            .rounded(px(6.0))
            .bg(p.pill_bg)
            .border_1()
            .border_color(if can_back { p.control_border } else { p.border })
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .text_color(if can_back { p.text_primary } else { p.text_muted })
            .child("←");
        if can_back {
            back_btn = back_btn
                .hover(|s| s.bg(p.pill_hover_bg))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, _| {
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.go_back(tid);
                        }
                    }),
                );
        } else {
            back_btn = back_btn.opacity(0.6);
        }

        let mut fwd_btn = div()
            .id("forward-btn")
            .flex_shrink_0()
            .size(px(28.0))
            .rounded(px(6.0))
            .bg(p.pill_bg)
            .border_1()
            .border_color(if can_forward { p.control_border } else { p.border })
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .text_color(if can_forward { p.text_primary } else { p.text_muted })
            .child("→");
        if can_forward {
            fwd_btn = fwd_btn
                .hover(|s| s.bg(p.pill_hover_bg))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, _| {
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.go_forward(tid);
                        }
                    }),
                );
        } else {
            fwd_btn = fwd_btn.opacity(0.6);
        }

        let mut toolbar = div()
            .flex_shrink_0()
            .h(px(TOOLBAR_HEIGHT))
            .w_full()
            .bg(p.toolbar_bg)
            .text_color(p.text_primary)
            .border_b_1()
            .border_color(p.border)
            .px(px(10.0))
            .flex()
            .items_center()
            .gap(px(5.0))
            .child(back_btn)
            .child(fwd_btn)
            .child(
                div()
                    .id("reload-btn")
                    .flex_shrink_0()
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let tid = this.tabs.active_tab_id();
                            this.reload_or_respawn_tab(tid, cx);
                            this.sync_viewport_size(window);
                        }),
                    )
                    .child(if active_tab.nav.is_loading { "✕" } else { "↻" }),
            );

        let is_bookmarked = self.bookmarks_cache.iter().any(|b| b.url == *active_url);
        let active_downloads = self.downloads.active_count();
        let zoom_pct = (active_tab.zoom_factor * 100.0).round() as i32;

        toolbar = toolbar.child(self.omnibox.clone()).child(
            div()
                .id("bookmark-star-btn")
                .flex_shrink_0()
                .size(px(28.0))
                .rounded(px(6.0))
                .bg(if is_bookmarked {
                    p.accent_soft
                } else {
                    p.pill_bg
                })
                .hover(|s| s.bg(p.pill_hover_bg))
                .border_1()
                .border_color(if is_bookmarked {
                    p.accent
                } else {
                    p.control_border
                })
                .flex()
                .items_center()
                .justify_center()
                .text_xs()
                .text_color(if is_bookmarked { p.accent } else { p.text_muted })
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.toggle_active_bookmark(cx);
                    }),
                )
                .child(if is_bookmarked { "★" } else { "☆" }),
        );

        if (active_tab.zoom_factor - 1.0).abs() > 0.001 {
            toolbar = toolbar.child(
                div()
                    .id("zoom-reset-pill")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.accent_soft)
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .text_xs()
                    .text_color(p.text_primary)
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let tid = this.tabs.active_tab_id();
                            if let Some(next) = this.tabs.reset_zoom(tid) {
                                this.apply_zoom(tid, next, cx);
                            }
                        }),
                    )
                    .child(format!("{zoom_pct}%")),
            );
        }

        if show_media_controls {
            let play_icon = if active_tab.media.playback == MediaPlaybackState::Playing {
                "⏸"
            } else {
                "▶"
            };
            let mute_icon = if active_tab.muted { "🔇" } else { "🔊" };
            let playback_state = active_tab.media.playback;
            toolbar = toolbar
                .child(
                    div()
                        .id("media-play-btn")
                        .flex_shrink_0()
                        .size(px(28.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(p.control_border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, _| {
                                let cmd = if playback_state == MediaPlaybackState::Playing {
                                    MediaCommand::Pause
                                } else {
                                    MediaCommand::Play
                                };
                                if let Some(sup) = &this.supervisor {
                                    sup.media_action(active_id, cmd);
                                }
                            }),
                        )
                        .child(play_icon),
                )
                .child(
                    div()
                        .id("media-mute-btn")
                        .flex_shrink_0()
                        .size(px(28.0))
                        .rounded(px(6.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .border_1()
                        .border_color(p.control_border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.toggle_mute_tab_by_id(active_id, cx);
                            }),
                        )
                        .child(mute_icon),
                );
        }

        let history_open = self.is_history_panel_open();
        let downloads_open = self.is_downloads_popover_open();
        let shield_open = self.is_shield_popover_open();
        let palette_open = self.is_command_palette_open();

        let shield_label = if compact {
            format!("Shield ({blocked_requests})")
        } else {
            format!("Shield: {shield_tier:?} ({blocked_requests})")
        };
        let palette_label = if cfg!(target_os = "macos") {
            if compact { "⌘P" } else { "⌘⇧P" }
        } else if compact {
            "Ctrl+P"
        } else {
            "Ctrl⇧P"
        };

        toolbar = toolbar
            .child(
                div()
                    .id("bookmarks-bar-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .min_w(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.bookmarks_bar_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if self.bookmarks_bar_open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.bookmarks_bar_open = !this.bookmarks_bar_open;
                            cx.notify();
                        }),
                    )
                    .child(if compact { "▤" } else { "Bookmarks" }),
            )
            .child(
                div()
                    .id("history-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .min_w(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if history_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if history_open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let next = !this.is_history_panel_open();
                            this.set_history_panel_open(next);
                            if next {
                                window.focus(&this.overlay_focus_handle, cx);
                            }
                            cx.notify();
                        }),
                    )
                    .child(if compact { "⏱" } else { "History" }),
            )
            .child(
                div()
                    .id("downloads-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .min_w(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if downloads_open || active_downloads > 0 {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if downloads_open || active_downloads > 0 {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let next = !this.is_downloads_popover_open();
                            this.set_downloads_popover_open(next);
                            if next {
                                window.focus(&this.overlay_focus_handle, cx);
                            }
                            cx.notify();
                        }),
                    )
                    .child(if active_downloads > 0 {
                        format!("↓ ({active_downloads})")
                    } else {
                        "↓".to_owned()
                    }),
            )
            .child(
                div()
                    .id("shield-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(9.0))
                    .rounded(px(6.0))
                    .bg(if shield_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.accent)
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let next = !this.is_shield_popover_open();
                            this.set_shield_popover_open(next);
                            if next {
                                window.focus(&this.overlay_focus_handle, cx);
                            }
                            cx.notify();
                        }),
                    )
                    .child(shield_label),
            )
            .child(
                div()
                    .id("devtools-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.devtools_drawer.open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .border_1()
                    .border_color(if self.devtools_drawer.open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.toggle_devtools(cx);
                        }),
                    )
                    .child(if compact { "Dev" } else { "DevTools" }),
            )
            .child(
                div()
                    .id("copilot-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.copilot_ui.open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .border_1()
                    .border_color(if self.copilot_ui.open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.toggle_copilot_panel(window, cx);
                        }),
                    )
                    .child(if compact { "AI" } else { "Co-Pilot" }),
            )
            .child(
                div()
                    .id("cmd-palette-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if palette_open {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if palette_open {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .text_xs()
                    .whitespace_nowrap()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            let next = !this.is_command_palette_open();
                            this.set_active_overlay(if next {
                                ActiveOverlay::CommandPalette { selected_index: 0 }
                            } else {
                                ActiveOverlay::None
                            });
                            if next {
                                window.focus(&this.overlay_focus_handle, cx);
                            }
                            cx.notify();
                        }),
                    )
                    .child(palette_label),
            );

        toolbar.into_any_element()
    }

    /// Renders section 2a: Persistent high-contrast Agent Active banner when an agent is connected.
    pub(crate) fn render_agent_banner_if_active(
        &self,
        p: ChromePalette,
        cx: &mut Context<Self>,
    ) -> (f32, Option<AnyElement>) {
        if !self.agent_ui.banner.active {
            return (0.0, None);
        }
        let next_paused = !self.agent_ui.banner.paused;
        let el = agent_ui::render_agent_active_bar(
            &self.agent_ui.banner,
            p,
            cx.listener(move |this, _, _, cx| {
                let svc = Arc::clone(&this.agent_service);
                this.tokio_rt.spawn(async move {
                    let _ = svc.set_paused(next_paused).await;
                });
                this.agent_ui.banner.paused = next_paused;
                cx.notify();
            }),
            cx.listener(|this, _, _, cx| {
                let svc = Arc::clone(&this.agent_service);
                this.tokio_rt.spawn(async move {
                    let _ = svc.take_over().await;
                });
                this.agent_ui.banner.paused = true;
                this.agent_ui.banner.last_action = "User took over control".to_owned();
                cx.notify();
            }),
            cx.listener(|this, _, window, cx| {
                let svc = Arc::clone(&this.agent_service);
                this.tokio_rt.spawn(async move {
                    let _ = svc.stop_and_close_agent_tabs().await;
                });
                this.agent_ui.banner.active = false;
                this.agent_ui.set_of_mark_visible = false;
                this.sync_viewport_size(window);
                cx.notify();
            }),
        )
        .into_any_element();
        (AGENT_BANNER_HEIGHT, Some(el))
    }

    /// Renders section 2b: Toggleable Bookmarks Bar with OS-aware shortcut hint.
    pub(crate) fn render_bookmarks_bar_if_open(
        &self,
        p: ChromePalette,
        cx: &mut Context<Self>,
    ) -> (f32, Option<AnyElement>) {
        if !self.bookmarks_bar_open {
            return (0.0, None);
        }
        let mut bm_bar = div()
            .id("bookmarks-bar")
            .h(px(BOOKMARKS_BAR_HEIGHT))
            .w_full()
            .bg(p.toolbar_bg)
            .border_b_1()
            .border_color(p.border)
            .px(px(12.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .overflow_hidden();

        if self.bookmarks_cache.is_empty() {
            let shortcut = if cfg!(target_os = "macos") {
                "⌘D"
            } else {
                "Ctrl+D"
            };
            bm_bar = bm_bar.child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(format!(
                        "No bookmarks yet. Press {shortcut} or click ☆ to save this page."
                    )),
            );
        } else {
            for (idx, bm) in self.bookmarks_cache.iter().take(12).enumerate() {
                let bm_url = bm.url.clone();
                let bm_title = bm.title.clone();
                bm_bar = bm_bar.child(
                    div()
                        .id(("bm-pill", idx))
                        .h(px(24.0))
                        .max_w(px(220.0))
                        .px(px(8.0))
                        .rounded(px(5.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .flex()
                        .items_center()
                        .text_xs()
                        .text_color(p.text_primary)
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                this.navigate_active_tab(&bm_url, window, cx);
                            }),
                        )
                        .child(format!("★ {bm_title}")),
                );
            }
        }
        (BOOKMARKS_BAR_HEIGHT, Some(bm_bar.into_any_element()))
    }

    /// Renders section 3: Non-blocking Crash Recovery Banner (if active tab renderer crashed)
    /// or DRM Handoff Banner with friendly copy and AA contrast.
    pub(crate) fn render_drm_banner_if_present(
        &self,
        active_id: browser_core::TabId,
        drm_info: Option<DrmDetectionInfo>,
        p: ChromePalette,
        cx: &mut Context<Self>,
    ) -> (f32, Option<AnyElement>) {
        if let Some(reason) = self.crashed_tabs.get(&active_id) {
            let el = div()
                .id("renderer-crash-banner")
                .h(px(DRM_BANNER_HEIGHT))
                .w_full()
                .bg(p.warning_bg)
                .border_b_1()
                .border_color(p.warning_border)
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
                        .whitespace_nowrap()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(p.text_primary)
                        .child(format!("Tab renderer crashed — Reload ({reason})")),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .id("crash-reload-btn")
                                .h(px(28.0))
                                .px(px(12.0))
                                .rounded(px(6.0))
                                .bg(p.accent)
                                .flex()
                                .items_center()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(p.on_accent)
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.reload_or_respawn_tab(active_id, cx);
                                        this.sync_viewport_size(window);
                                    }),
                                )
                                .child("Reload Tab"),
                        )
                        .child(
                            div()
                                .id("crash-dismiss-btn")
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
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.crashed_tabs.remove(&active_id);
                                        this.sync_viewport_size(window);
                                        cx.notify();
                                    }),
                                )
                                .child("Dismiss"),
                        ),
                )
                .into_any_element();
            return (DRM_BANNER_HEIGHT, Some(el));
        }

        let Some(info) = drm_info else {
            return (0.0, None);
        };
        let target_label = DrmLaunchCommand::button_label(info.recommended_target);
        let drm_name = friendly_drm_name(&info.key_system);
        let info_for_launch = info.clone();
        let el = div()
            .id("drm-handoff-banner")
            .h(px(DRM_BANNER_HEIGHT))
            .w_full()
            .bg(p.warning_bg)
            .border_b_1()
            .border_color(p.warning_border)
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
                    .whitespace_nowrap()
                    .text_color(p.text_primary)
                    .child(format!(
                        "This video uses {drm_name}, which isn't supported here."
                    )),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("drm-open-btn")
                            .h(px(28.0))
                            .px(px(12.0))
                            .rounded(px(6.0))
                            .bg(p.accent)
                            .flex()
                            .items_center()
                            .text_color(p.on_accent)
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    match this.drm_launcher.launch(&info_for_launch) {
                                        Ok(cmd) => {
                                            this.status_note = format!(
                                                "Opened in {} {}",
                                                cmd.program,
                                                cmd.args.join(" ")
                                            );
                                        }
                                        Err(e) => {
                                            this.status_note = format!("Could not open external player: {e}");
                                        }
                                    }
                                    this.drm_banners.remove(&active_id);
                                    cx.notify();
                                }),
                            )
                            .child(target_label),
                    )
                    .child(
                        div()
                            .id("drm-dismiss-btn")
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
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    this.drm_banners.remove(&active_id);
                                    cx.notify();
                                }),
                            )
                            .child("Not Now"),
                    ),
            )
            .into_any_element();
        (DRM_BANNER_HEIGHT, Some(el))
    }

    /// Renders section 8: Find-in-Page Bar (`Cmd+F` / `Ctrl+F`) with `>= 28px` hit targets.
    pub(crate) fn render_find_bar_if_open(
        &self,
        p: ChromePalette,
        top_chrome_offset: f32,
        win_w: f32,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.find_bar_open {
            return None;
        }
        let match_label = if self.find_result.total_matches == 0 {
            if self.find_input.read(cx).text().is_empty() {
                String::new()
            } else {
                "0/0".to_owned()
            }
        } else {
            format!(
                "{}/{}",
                self.find_result.active_match, self.find_result.total_matches
            )
        };
        let bar_w = 430.0_f32.min((win_w - 28.0).max(280.0));
        let find_bar = div()
            .id("find-bar-overlay")
            .occlude()
            .absolute()
            .top(px(top_chrome_offset + 8.0))
            .right(px(14.0))
            .w(px(bar_w))
            .p(px(8.0))
            .rounded(px(10.0))
            .bg(p.overlay_bg)
            .border_1()
            .border_color(p.accent)
            .shadow_lg()
            .flex()
            .items_center()
            .gap(px(6.0))
            .child(self.find_input.clone())
            .child(
                div()
                    .flex_shrink_0()
                    .min_w(px(34.0))
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(match_label),
            )
            .child(
                div()
                    .id("find-prev-btn")
                    .flex_shrink_0()
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let q = this.find_input.read(cx).text().to_owned();
                            this.dispatch_find_in_page(q, false, true, cx);
                        }),
                    )
                    .child("↑"),
            )
            .child(
                div()
                    .id("find-next-btn")
                    .flex_shrink_0()
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            let q = this.find_input.read(cx).text().to_owned();
                            this.dispatch_find_in_page(q, true, true, cx);
                        }),
                    )
                    .child("↓"),
            )
            .child(
                div()
                    .id("find-case-btn")
                    .flex_shrink_0()
                    .h(px(28.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .bg(if self.find_case_sensitive {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(if self.find_case_sensitive {
                        p.accent
                    } else {
                        p.control_border
                    })
                    .flex()
                    .items_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.find_case_sensitive = !this.find_case_sensitive;
                            let q = this.find_input.read(cx).text().to_owned();
                            this.dispatch_find_in_page(q, true, false, cx);
                        }),
                    )
                    .child("Aa"),
            )
            .child(
                div()
                    .id("find-close-btn")
                    .flex_shrink_0()
                    .size(px(28.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .border_1()
                    .border_color(p.control_border)
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            this.close_find_bar(cx);
                            if let Some(host) = &this.viewport_host {
                                window.focus(&host.focus_handle(cx), cx);
                            }
                        }),
                    )
                    .child("✕"),
            );

        Some(deferred(find_bar).with_priority(4).into_any_element())
    }

    /// Renders section 12: Bottom-left floating link-hover URL pill.
    pub(crate) fn render_link_status_bar_if_hovered(
        &self,
        p: ChromePalette,
        win_w: f32,
    ) -> Option<AnyElement> {
        let hover_url = self.hovered_link.as_ref()?;
        let max_w = 520.0_f32.min((win_w - 24.0).max(200.0));
        let pill = div()
            .id("link-hover-pill")
            .absolute()
            .bottom(px(10.0))
            .left(px(12.0))
            .max_w(px(max_w))
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .bg(p.overlay_bg)
            .border_1()
            .border_color(p.control_border)
            .shadow_md()
            .text_xs()
            .text_color(p.text_primary)
            .overflow_hidden()
            .whitespace_nowrap()
            .child(hover_url.clone());
        Some(deferred(pill).with_priority(3).into_any_element())
    }
}
