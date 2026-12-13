//! Standalone GPUI 0.3.0 Split-Plane DevTools UI and Element Picker Metal overlay.
//!
//! Renders completely inside GPUI's compositor-native layer above `ViewportSurfaceHost` (`NativeView`),
//! exposing all 6 operational panels:
//! 1. **Network** waterfall (correlated with `PrivacyFilterEvent` decision badges)
//! 2. **Console** (logs/warnings/errors/exceptions + interactive JS REPL input)
//! 3. **Storage & Cookies** (per-container cookies w/ `HttpOnly`/`Secure`/`SameSite`, `localStorage`,
//!    `sessionStorage`, `[Clear Site Data]`)
//! 4. **Privacy / Adblock Request Logger** (live `PrivacyFilterEvent` stream w/ rule, list, latency
//!    `µs`, `[Allow Domain]`, `[Escalate Tier]`)
//! 5. **Element Picker** (`[Pick Element]` toggle, GPUI highlight box + tag/dimensions tooltip above
//!    `NativeView`, locked computed styles, `[Copy Selector]`, `[Generate Adblock Cosmetic Rule]`)
//! 6. **Firefox RDP Inspector** (connected `servo-devtools` actor tree, `WalkerActor` DOM tree,
//!    stylesheets, and external Firefox `127.0.0.1:<port>` attach banner).

use crate::devtools_rdp::{RdpDomNode, RdpSessionInfo, RdpStyleSheet};
use crate::omnibox::OmniboxInput;
use crate::theme::ChromePalette;
use browser_core::{
    BoundingBox, ConsoleEntry, ContainerId, DevtoolsPanelKind, DevtoolsServerInfo, NetworkEntry,
    PickedElementInfo, PrivacyDecisionKind, PrivacyFilterEvent, ResolvedTheme, ResourceKind,
    StorageSnapshot,
};
use gpui::{
    AnyElement, App, ClipboardItem, CursorStyle, Entity, IntoElement, MouseButton, Rgba, Window,
    div, prelude::*, px, rgba,
};
use std::collections::VecDeque;
use std::sync::Arc;
use url::Url;

/// Maximum retained entries per DevTools ring buffer (Console, Network, Privacy).
pub const MAX_DEVTOOLS_LOG_ENTRIES: usize = 1024;
/// Default height (logical px) when docked to the bottom.
pub const DEFAULT_BOTTOM_HEIGHT: f32 = 280.0;
/// Minimum/maximum height (logical px) when docked to the bottom.
pub const MIN_BOTTOM_HEIGHT: f32 = 160.0;
pub const MAX_BOTTOM_HEIGHT: f32 = 560.0;
/// Default width (logical px) when docked to the right.
pub const DEFAULT_RIGHT_WIDTH: f32 = 420.0;
/// Minimum/maximum width (logical px) when docked to the right.
pub const MIN_RIGHT_WIDTH: f32 = 280.0;
pub const MAX_RIGHT_WIDTH: f32 = 760.0;

/// Dock position for the Split-Plane DevTools drawer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum DevtoolsDockMode {
    #[default]
    Bottom,
    Right,
    Detached,
}

impl DevtoolsDockMode {
    /// Human-readable dock badge label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Bottom => "Dock: Bottom",
            Self::Right => "Dock: Right",
            Self::Detached => "Detached",
        }
    }

    /// Short icon/label for dock switcher pills.
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Bottom => "Bottom",
            Self::Right => "Right",
            Self::Detached => "Float",
        }
    }

    /// Cycles `Bottom -> Right -> Detached -> Bottom`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Bottom => Self::Right,
            Self::Right => Self::Detached,
            Self::Detached => Self::Bottom,
        }
    }
}

/// Filter category for the Network Waterfall panel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum NetworkFilterKind {
    #[default]
    All,
    Blocked,
    FetchXhr,
    Scripts,
    Media,
}

impl NetworkFilterKind {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Blocked,
        Self::FetchXhr,
        Self::Scripts,
        Self::Media,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Blocked => "Blocked",
            Self::FetchXhr => "Fetch/XHR",
            Self::Scripts => "JS/CSS",
            Self::Media => "Media",
        }
    }
}

/// Filter category for the Console panel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ConsoleFilterKind {
    #[default]
    All,
    Log,
    Warn,
    Error,
}

impl ConsoleFilterKind {
    pub const ALL: [Self; 4] = [Self::All, Self::Log, Self::Warn, Self::Error];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Log => "Log",
            Self::Warn => "Warn",
            Self::Error => "Error",
        }
    }
}

/// Sub-tab selector inside the Storage & Cookies panel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum StorageSubTab {
    #[default]
    Cookies,
    LocalStorage,
    SessionStorage,
}

impl StorageSubTab {
    pub const ALL: [Self; 3] = [Self::Cookies, Self::LocalStorage, Self::SessionStorage];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cookies => "Cookies",
            Self::LocalStorage => "localStorage",
            Self::SessionStorage => "sessionStorage",
        }
    }
}

/// Filter category for the Privacy / Adblock Request Logger panel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PrivacyLogFilter {
    #[default]
    All,
    BlockedOnly,
    AllowedOrSubstituted,
}

impl PrivacyLogFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::BlockedOnly, Self::AllowedOrSubstituted];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::BlockedOnly => "Blocked",
            Self::AllowedOrSubstituted => "Allowed/CDN",
        }
    }
}

/// Zero-argument GPUI action callback used by [`DevtoolsCallbacks`].
pub type DevtoolsUnitCallback = Arc<dyn Fn(&mut Window, &mut App) + Send + Sync>;

/// Single-argument GPUI action callback used by [`DevtoolsCallbacks`].
pub type DevtoolsArgCallback<T> = Arc<dyn Fn(T, &mut Window, &mut App) + Send + Sync>;

/// Pointer-position GPUI action callback used by [`DevtoolsCallbacks`] for split-pane resizing.
pub type DevtoolsPosCallback = Arc<dyn Fn(f32, f32, &mut Window, &mut App) + Send + Sync>;

/// Host callbacks wiring Split-Plane DevTools actions back into `BrowserWindow`.
#[derive(Clone)]
pub struct DevtoolsCallbacks {
    pub on_close: DevtoolsUnitCallback,
    pub on_select_panel: DevtoolsArgCallback<DevtoolsPanelKind>,
    pub on_set_dock_mode: DevtoolsArgCallback<DevtoolsDockMode>,
    pub on_resize_start: DevtoolsPosCallback,
    pub on_resize_move: DevtoolsPosCallback,
    pub on_resize_end: DevtoolsUnitCallback,
    pub on_adjust_size: DevtoolsArgCallback<f32>,
    pub on_network_filter: DevtoolsArgCallback<NetworkFilterKind>,
    pub on_select_network_entry: DevtoolsArgCallback<Option<u64>>,
    pub on_clear_network: DevtoolsUnitCallback,
    pub on_console_filter: DevtoolsArgCallback<ConsoleFilterKind>,
    pub on_clear_console: DevtoolsUnitCallback,
    pub on_eval_console: DevtoolsArgCallback<String>,
    pub on_storage_subtab: DevtoolsArgCallback<StorageSubTab>,
    pub on_refresh_storage: DevtoolsUnitCallback,
    pub on_clear_site_data: DevtoolsArgCallback<Option<String>>,
    pub on_privacy_filter: DevtoolsArgCallback<PrivacyLogFilter>,
    pub on_allow_domain: DevtoolsArgCallback<String>,
    pub on_escalate_tier: DevtoolsUnitCallback,
    pub on_toggle_picker: DevtoolsArgCallback<bool>,
    pub on_add_cosmetic_rule: DevtoolsArgCallback<String>,
    pub on_connect_rdp: DevtoolsUnitCallback,
    pub on_refresh_rdp_dom: DevtoolsUnitCallback,
    pub on_highlight_rdp_node: DevtoolsArgCallback<String>,
}

impl Default for DevtoolsCallbacks {
    fn default() -> Self {
        Self {
            on_close: Arc::new(|_, _| {}),
            on_select_panel: Arc::new(|_, _, _| {}),
            on_set_dock_mode: Arc::new(|_, _, _| {}),
            on_resize_start: Arc::new(|_, _, _, _| {}),
            on_resize_move: Arc::new(|_, _, _, _| {}),
            on_resize_end: Arc::new(|_, _| {}),
            on_adjust_size: Arc::new(|_, _, _| {}),
            on_network_filter: Arc::new(|_, _, _| {}),
            on_select_network_entry: Arc::new(|_, _, _| {}),
            on_clear_network: Arc::new(|_, _| {}),
            on_console_filter: Arc::new(|_, _, _| {}),
            on_clear_console: Arc::new(|_, _| {}),
            on_eval_console: Arc::new(|_, _, _| {}),
            on_storage_subtab: Arc::new(|_, _, _| {}),
            on_refresh_storage: Arc::new(|_, _| {}),
            on_clear_site_data: Arc::new(|_, _, _| {}),
            on_privacy_filter: Arc::new(|_, _, _| {}),
            on_allow_domain: Arc::new(|_, _, _| {}),
            on_escalate_tier: Arc::new(|_, _| {}),
            on_toggle_picker: Arc::new(|_, _, _| {}),
            on_add_cosmetic_rule: Arc::new(|_, _, _| {}),
            on_connect_rdp: Arc::new(|_, _| {}),
            on_refresh_rdp_dom: Arc::new(|_, _| {}),
            on_highlight_rdp_node: Arc::new(|_, _, _| {}),
        }
    }
}

/// Complete state backing the GPUI Split-Plane DevTools drawer and Element Picker overlay.
#[derive(Clone, Debug)]
pub struct DevtoolsDrawerState {
    pub open: bool,
    pub dock_mode: DevtoolsDockMode,
    pub active_panel: DevtoolsPanelKind,
    pub bottom_height: f32,
    pub right_width: f32,
    pub resizing: bool,
    pub resize_last_pos: Option<(f32, f32)>,

    // Panel 1: Network Waterfall
    pub network_entries: VecDeque<NetworkEntry>,
    pub network_filter: NetworkFilterKind,
    pub selected_network_id: Option<u64>,

    // Panel 2: Console + REPL
    pub console_entries: VecDeque<ConsoleEntry>,
    pub console_filter: ConsoleFilterKind,
    pub console_repl_input: Option<Entity<OmniboxInput>>,
    pub console_repl_draft: String,

    // Panel 3: Storage & Cookies
    pub storage_snapshot: Option<StorageSnapshot>,
    pub active_container: ContainerId,
    pub storage_subtab: StorageSubTab,

    // Panel 4: Privacy / Adblock Logger
    pub privacy_events: VecDeque<PrivacyFilterEvent>,
    pub privacy_filter: PrivacyLogFilter,
    pub active_privacy_tier_label: String,

    // Panel 5: Element Picker
    pub picker_active: bool,
    pub hovered_element: Option<PickedElementInfo>,
    pub locked_element: Option<PickedElementInfo>,
    pub last_generated_rule: Option<String>,
    pub current_page_url: String,

    // Panel 6: Servo Firefox RDP Inspector
    pub devtools_info: Option<DevtoolsServerInfo>,
    pub rdp_connected: bool,
    pub rdp_status: String,
    pub rdp_session: Option<RdpSessionInfo>,
    pub rdp_dom_tree: Option<RdpDomNode>,
    pub rdp_stylesheets: Vec<RdpStyleSheet>,
    pub selected_rdp_node_actor: Option<String>,
}

impl Default for DevtoolsDrawerState {
    fn default() -> Self {
        Self {
            open: false,
            dock_mode: DevtoolsDockMode::Bottom,
            active_panel: DevtoolsPanelKind::Network,
            bottom_height: DEFAULT_BOTTOM_HEIGHT,
            right_width: DEFAULT_RIGHT_WIDTH,
            resizing: false,
            resize_last_pos: None,
            network_entries: VecDeque::with_capacity(128),
            network_filter: NetworkFilterKind::All,
            selected_network_id: None,
            console_entries: VecDeque::with_capacity(128),
            console_filter: ConsoleFilterKind::All,
            console_repl_input: None,
            console_repl_draft: String::new(),
            storage_snapshot: None,
            active_container: ContainerId::default_container(),
            storage_subtab: StorageSubTab::Cookies,
            privacy_events: VecDeque::with_capacity(128),
            privacy_filter: PrivacyLogFilter::All,
            active_privacy_tier_label: "Strict".to_owned(),
            picker_active: false,
            hovered_element: None,
            locked_element: None,
            last_generated_rule: None,
            current_page_url: String::new(),
            devtools_info: None,
            rdp_connected: false,
            rdp_status: "Awaiting Servo RDP server…".to_owned(),
            rdp_session: None,
            rdp_dom_tree: None,
            rdp_stylesheets: Vec::new(),
            selected_rdp_node_actor: None,
        }
    }
}

impl DevtoolsDrawerState {
    /// Creates a new drawer state with an optional GPUI `OmniboxInput` entity for Console REPL.
    #[must_use]
    pub fn with_repl_input(repl_input: Entity<OmniboxInput>) -> Self {
        Self {
            console_repl_input: Some(repl_input),
            ..Self::default()
        }
    }

    /// Toggles drawer open/closed (`Cmd+Option+I` / `F12` / toolbar). Returns new `open` state.
    pub fn toggle_open(&mut self) -> bool {
        self.open = !self.open;
        if !self.open {
            self.resizing = false;
            self.resize_last_pos = None;
        }
        self.open
    }

    /// Switches active panel and ensures the drawer is open.
    pub fn open_panel(&mut self, panel: DevtoolsPanelKind) {
        self.open = true;
        self.active_panel = panel;
    }

    /// Updates dock mode (`Bottom` | `Right` | `Detached`) and clears active drag state.
    pub fn set_dock_mode(&mut self, mode: DevtoolsDockMode) {
        self.dock_mode = mode;
        self.resizing = false;
        self.resize_last_pos = None;
    }

    /// Returns `(right_inset_px, bottom_inset_px)` consumed by the docked DevTools pane inside the
    /// content area (`content_width` × `content_height`) so `BrowserWindow` can shrink
    /// `ViewportSurfaceHost` and send `ShellToEngine::Resize`.
    #[must_use]
    pub fn viewport_inset(&self, content_width: f32, content_height: f32) -> (f32, f32) {
        if !self.open {
            return (0.0, 0.0);
        }
        match self.dock_mode {
            DevtoolsDockMode::Bottom => {
                let max_h = (content_height - 140.0).max(MIN_BOTTOM_HEIGHT);
                let h = self.bottom_height.clamp(MIN_BOTTOM_HEIGHT, max_h.min(MAX_BOTTOM_HEIGHT));
                (0.0, h)
            }
            DevtoolsDockMode::Right => {
                let max_w = (content_width - 240.0).max(MIN_RIGHT_WIDTH);
                let w = self.right_width.clamp(MIN_RIGHT_WIDTH, max_w.min(MAX_RIGHT_WIDTH));
                (w, 0.0)
            }
            DevtoolsDockMode::Detached => (0.0, 0.0),
        }
    }

    /// Adjusts the docked split size by `delta_px` (positive = larger DevTools pane).
    pub fn adjust_split_size(&mut self, delta_px: f32) {
        match self.dock_mode {
            DevtoolsDockMode::Bottom => {
                self.bottom_height =
                    (self.bottom_height + delta_px).clamp(MIN_BOTTOM_HEIGHT, MAX_BOTTOM_HEIGHT);
            }
            DevtoolsDockMode::Right => {
                self.right_width =
                    (self.right_width + delta_px).clamp(MIN_RIGHT_WIDTH, MAX_RIGHT_WIDTH);
            }
            DevtoolsDockMode::Detached => {}
        }
    }

    /// Begins a divider drag at window coordinates `(x, y)`.
    pub fn begin_resize(&mut self, x: f32, y: f32) {
        self.resizing = true;
        self.resize_last_pos = Some((x, y));
    }

    /// Updates split size from a pointer drag to `(x, y)`. Returns `true` if dimensions changed.
    pub fn update_resize(&mut self, x: f32, y: f32) -> bool {
        if !self.resizing {
            return false;
        }
        let Some((prev_x, prev_y)) = self.resize_last_pos else {
            self.resize_last_pos = Some((x, y));
            return false;
        };
        self.resize_last_pos = Some((x, y));
        let delta = match self.dock_mode {
            DevtoolsDockMode::Bottom => prev_y - y,
            DevtoolsDockMode::Right => prev_x - x,
            DevtoolsDockMode::Detached => 0.0,
        };
        if delta.abs() < 0.5 {
            return false;
        }
        let prev_h = self.bottom_height;
        let prev_w = self.right_width;
        self.adjust_split_size(delta);
        (self.bottom_height - prev_h).abs() > 0.01 || (self.right_width - prev_w).abs() > 0.01
    }

    /// Ends any active divider drag.
    pub fn end_resize(&mut self) {
        self.resizing = false;
        self.resize_last_pos = None;
    }

    /// Appends a network observation, maintaining the bounded ring buffer.
    pub fn push_network_entry(&mut self, entry: NetworkEntry) {
        if let Some(existing) = self
            .network_entries
            .iter_mut()
            .find(|item| item.id == entry.id)
        {
            *existing = entry;
            return;
        }
        if self.network_entries.len() >= MAX_DEVTOOLS_LOG_ENTRIES {
            self.network_entries.pop_front();
        }
        self.network_entries.push_back(entry);
    }

    /// Appends a console log / exception entry, maintaining the bounded ring buffer.
    pub fn push_console_entry(&mut self, entry: ConsoleEntry) {
        if self.console_entries.len() >= MAX_DEVTOOLS_LOG_ENTRIES {
            self.console_entries.pop_front();
        }
        self.console_entries.push_back(entry);
    }

    /// Appends a live `PrivacyFilterEvent` pushed from `PrivacyBroker`, maintaining the bounded
    /// ring buffer and correlating blocked rule badges onto matching `NetworkEntry` rows.
    pub fn push_privacy_event(&mut self, event: PrivacyFilterEvent) {
        for net in self.network_entries.iter_mut().rev().take(32) {
            if net.url == event.url && net.privacy_decision.is_none() {
                net.privacy_decision = Some(event.decision);
                if event.rule.is_some() {
                    net.blocked_rule = event.rule.clone();
                }
                break;
            }
        }
        if self.privacy_events.len() >= MAX_DEVTOOLS_LOG_ENTRIES {
            self.privacy_events.pop_front();
        }
        self.privacy_events.push_back(event);
    }

    /// Updates hovered or locked Element Picker inspection data.
    pub fn set_picked_element(&mut self, info: Option<PickedElementInfo>, lock: bool) {
        if lock {
            self.locked_element = info.clone();
            self.hovered_element = info;
        } else {
            self.hovered_element = info;
        }
    }

    /// Returns the element currently focused in the Element Picker inspector (`locked` takes
    /// precedence over `hovered`).
    #[must_use]
    pub fn inspected_element(&self) -> Option<&PickedElementInfo> {
        self.locked_element.as_ref().or(self.hovered_element.as_ref())
    }
}

/// Generates a 1-click Adblock cosmetic filter rule (`host##selector`) from a picked element.
#[must_use]
pub fn generate_cosmetic_rule(page_url: &str, element: &PickedElementInfo) -> String {
    let host = Url::parse(page_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let clean_selector = element
        .selector
        .replace(['\r', '\n'], " ")
        .trim()
        .to_owned();
    if host.is_empty() {
        format!("##{clean_selector}")
    } else {
        format!("{host}##{clean_selector}")
    }
}

/// Renders the Split-Plane DevTools pane (docked `Bottom`, docked `Right`, or floating `Detached`).
pub fn render_devtools_pane(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    content_width: f32,
    content_height: f32,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let (right_inset, bottom_inset) = state.viewport_inset(content_width, content_height);

    let panel_body = match state.active_panel {
        DevtoolsPanelKind::Network => render_network_panel(state, p, cb),
        DevtoolsPanelKind::Console => render_console_panel(state, p, cb),
        DevtoolsPanelKind::Storage => render_storage_panel(state, p, cb),
        DevtoolsPanelKind::Privacy => render_privacy_panel(state, p, cb),
        DevtoolsPanelKind::ElementPicker => render_element_picker_panel(state, p, cb),
        DevtoolsPanelKind::ServoRdp => render_servo_rdp_panel(state, p, cb),
    };

    let header = render_devtools_header(state, p, cb);

    let mut drawer = div()
        .id("devtools-drawer")
        .flex_shrink_0()
        .occlude()
        .bg(p.surface_bg)
        .border_color(p.border)
        .flex()
        .flex_col()
        .overflow_hidden();

    if state.resizing {
        let on_move = Arc::clone(&cb.on_resize_move);
        let on_end = Arc::clone(&cb.on_resize_end);
        drawer = drawer
            .on_mouse_move(move |ev, window, cx| {
                on_move(f32::from(ev.position.x), f32::from(ev.position.y), window, cx);
            })
            .on_mouse_up(MouseButton::Left, move |_, window, cx| {
                on_end(window, cx);
            });
    }

    match state.dock_mode {
        DevtoolsDockMode::Bottom => {
            drawer = drawer
                .w_full()
                .h(px(bottom_inset))
                .border_t_1()
                .child(render_splitter(true, p, cb))
                .child(header)
                .child(panel_body);
        }
        DevtoolsDockMode::Right => {
            drawer = drawer
                .h_full()
                .w(px(right_inset))
                .border_l_1()
                .flex_row()
                .child(render_splitter(false, p, cb))
                .child(
                    div()
                        .flex_1()
                        .h_full()
                        .flex()
                        .flex_col()
                        .overflow_hidden()
                        .child(header)
                        .child(panel_body),
                );
        }
        DevtoolsDockMode::Detached => {
            let float_w = (content_width * 0.72).clamp(480.0, 920.0);
            let float_h = (content_height * 0.56).clamp(280.0, 560.0);
            drawer = drawer
                .w(px(float_w))
                .h(px(float_h))
                .rounded(px(12.0))
                .border_1()
                .border_color(p.accent)
                .shadow_lg()
                .child(header)
                .child(panel_body);
        }
    }

    drawer.into_any_element()
}

/// Renders the compositor-native Element Picker highlight box + tag/dimension tooltip in GPUI's
/// transparent Metal overlay layer directly above `ViewportSurfaceHost` (`NativeView`).
#[must_use]
pub fn render_element_picker_overlay(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    viewport_top_y: f32,
    viewport_width: f32,
    viewport_height: f32,
) -> Option<AnyElement> {
    if !state.picker_active {
        return None;
    }
    let info = state.inspected_element()?;
    let bbox = clamp_bbox_to_viewport(info.bbox, viewport_width, viewport_height);
    if bbox.width < 1.0 && bbox.height < 1.0 {
        return None;
    }

    let box_fill = match p.theme {
        ResolvedTheme::Dark => rgba(0x38bdf82e),
        ResolvedTheme::Light => rgba(0x0284c726),
    };
    let locked = state.locked_element.is_some();
    let border_col = if locked { p.success } else { p.accent };

    let mut label = format!("<{}>", info.tag);
    if let Some(id) = &info.id {
        label.push('#');
        label.push_str(id);
    }
    if let Some(first_cls) = info.classes.first() {
        label.push('.');
        label.push_str(first_cls);
    }
    let dims = format!("{}×{}", bbox.width.round() as i32, bbox.height.round() as i32);
    let badge_text = if locked {
        format!("{label}  {dims}  [Locked]")
    } else {
        format!("{label}  {dims}")
    };

    let tooltip_y = if bbox.y >= 28.0 {
        viewport_top_y + bbox.y - 26.0
    } else {
        viewport_top_y + bbox.y + bbox.height + 4.0
    };
    let tooltip_x = bbox.x.clamp(6.0, (viewport_width - 280.0).max(6.0));

    let overlay = div()
        .id("element-picker-overlay")
        .absolute()
        .top(px(0.0))
        .left(px(0.0))
        .w_full()
        .h_full()
        .child(
            div()
                .id("element-picker-highlight-box")
                .absolute()
                .top(px(viewport_top_y + bbox.y))
                .left(px(bbox.x))
                .w(px(bbox.width.max(2.0)))
                .h(px(bbox.height.max(2.0)))
                .bg(box_fill)
                .border_2()
                .border_color(border_col)
                .rounded(px(2.0)),
        )
        .child(
            div()
                .id("element-picker-tooltip")
                .absolute()
                .top(px(tooltip_y))
                .left(px(tooltip_x))
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px(5.0))
                .bg(p.overlay_bg)
                .border_1()
                .border_color(border_col)
                .shadow_md()
                .text_xs()
                .text_color(p.text_primary)
                .whitespace_nowrap()
                .child(badge_text),
        );

    Some(overlay.into_any_element())
}

fn clamp_bbox_to_viewport(bbox: BoundingBox, vw: f32, vh: f32) -> BoundingBox {
    if !bbox.is_valid() || vw <= 0.0 || vh <= 0.0 {
        return BoundingBox::default();
    }
    let x = bbox.x.clamp(0.0, vw);
    let y = bbox.y.clamp(0.0, vh);
    let max_w = (vw - x).max(0.0);
    let max_h = (vh - y).max(0.0);
    BoundingBox {
        x,
        y,
        width: bbox.width.clamp(0.0, max_w),
        height: bbox.height.clamp(0.0, max_h),
    }
}

fn render_splitter(horizontal: bool, p: ChromePalette, cb: &DevtoolsCallbacks) -> AnyElement {
    let on_start = Arc::clone(&cb.on_resize_start);
    let on_move = Arc::clone(&cb.on_resize_move);
    let on_end = Arc::clone(&cb.on_resize_end);

    let base = div()
        .id("devtools-splitter")
        .bg(p.border)
        .hover(|s| s.bg(p.accent))
        .on_mouse_down(MouseButton::Left, move |ev, window, cx| {
            on_start(f32::from(ev.position.x), f32::from(ev.position.y), window, cx);
        })
        .on_mouse_move(move |ev, window, cx| {
            if ev.pressed_button == Some(MouseButton::Left) {
                on_move(f32::from(ev.position.x), f32::from(ev.position.y), window, cx);
            }
        })
        .on_mouse_up(MouseButton::Left, move |_, window, cx| {
            on_end(window, cx);
        });

    if horizontal {
        base.w_full()
            .h(px(5.0))
            .cursor(CursorStyle::ResizeUpDown)
            .into_any_element()
    } else {
        base.h_full()
            .w(px(5.0))
            .cursor(CursorStyle::ResizeLeftRight)
            .into_any_element()
    }
}

fn render_devtools_header(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_toggle_picker = Arc::clone(&cb.on_toggle_picker);
    let picker_next = !state.picker_active;

    let mut tabs_row = div()
        .flex()
        .items_center()
        .gap(px(4.0))
        .child(
            div()
                .id("dt-picker-quick-btn")
                .px(px(8.0))
                .py(px(3.0))
                .rounded(px(5.0))
                .bg(if state.picker_active {
                    p.accent_soft
                } else {
                    p.pill_bg
                })
                .border_1()
                .border_color(if state.picker_active {
                    p.accent
                } else {
                    p.border
                })
                .text_xs()
                .text_color(if state.picker_active {
                    p.accent
                } else {
                    p.text_primary
                })
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_toggle_picker(picker_next, window, cx);
                })
                .child(if state.picker_active {
                    "⌖ Picking…"
                } else {
                    "⌖ Pick"
                }),
        );

    for (idx, panel) in DevtoolsPanelKind::ALL.into_iter().enumerate() {
        let is_active = state.active_panel == panel;
        let on_select = Arc::clone(&cb.on_select_panel);
        let label = match panel {
            DevtoolsPanelKind::Network => {
                format!("{} ({})", panel.label(), state.network_entries.len())
            }
            DevtoolsPanelKind::Console => {
                format!("{} ({})", panel.label(), state.console_entries.len())
            }
            DevtoolsPanelKind::Privacy => {
                format!("{} ({})", panel.label(), state.privacy_events.len())
            }
            _ => panel.label().to_owned(),
        };

        tabs_row = tabs_row.child(
            div()
                .id(("dt-panel-tab", idx))
                .px(px(9.0))
                .py(px(4.0))
                .rounded(px(6.0))
                .bg(if is_active { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_active { p.accent } else { p.border })
                .text_xs()
                .text_color(if is_active {
                    p.text_primary
                } else {
                    p.text_muted
                })
                .whitespace_nowrap()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_select(panel, window, cx);
                })
                .child(label),
        );
    }

    let on_shrink = Arc::clone(&cb.on_adjust_size);
    let on_grow = Arc::clone(&cb.on_adjust_size);
    let on_close = Arc::clone(&cb.on_close);

    let mut dock_controls = div().flex().items_center().gap(px(4.0));
    for (idx, mode) in [
        DevtoolsDockMode::Bottom,
        DevtoolsDockMode::Right,
        DevtoolsDockMode::Detached,
    ]
    .into_iter()
    .enumerate()
    {
        let is_cur = state.dock_mode == mode;
        let on_dock = Arc::clone(&cb.on_set_dock_mode);
        dock_controls = dock_controls.child(
            div()
                .id(("dt-dock-mode", idx))
                .px(px(6.0))
                .py(px(3.0))
                .rounded(px(4.0))
                .bg(if is_cur { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_cur { p.accent } else { p.border })
                .text_xs()
                .text_color(if is_cur { p.accent } else { p.text_muted })
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_dock(mode, window, cx);
                })
                .child(mode.short_label()),
        );
    }

    if state.dock_mode != DevtoolsDockMode::Detached {
        dock_controls = dock_controls
            .child(
                div()
                    .id("dt-size-smaller")
                    .px(px(6.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_shrink(-40.0, window, cx);
                    })
                    .child("−"),
            )
            .child(
                div()
                    .id("dt-size-larger")
                    .px(px(6.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(p.pill_bg)
                    .hover(|s| s.bg(p.pill_hover_bg))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_grow(40.0, window, cx);
                    })
                    .child("+"),
            );
    }

    dock_controls = dock_controls.child(
        div()
            .id("dt-close-btn")
            .px(px(8.0))
            .py(px(3.0))
            .rounded(px(4.0))
            .bg(p.pill_bg)
            .hover(|s| s.bg(p.pill_hover_bg))
            .text_xs()
            .text_color(p.text_primary)
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                on_close(window, cx);
            })
            .child("✕"),
    );

    div()
        .id("devtools-header")
        .w_full()
        .h(px(34.0))
        .px(px(10.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(tabs_row)
        .child(dock_controls)
        .into_any_element()
}

// ============================================================================
// Panel 1: Network Waterfall (correlated with PrivacyFilterEvent verdicts)
// ============================================================================

fn render_network_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_clear = Arc::clone(&cb.on_clear_network);

    let mut filter_bar = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0));

    let mut filter_pills = div().flex().items_center().gap(px(4.0));
    for (idx, kind) in NetworkFilterKind::ALL.into_iter().enumerate() {
        let is_sel = state.network_filter == kind;
        let on_filter = Arc::clone(&cb.on_network_filter);
        filter_pills = filter_pills.child(
            div()
                .id(("dt-net-filter", idx))
                .px(px(7.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_sel { p.accent } else { p.border })
                .text_xs()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_filter(kind, window, cx);
                })
                .child(kind.label()),
        );
    }

    filter_bar = filter_bar.child(filter_pills).child(
        div()
            .id("dt-net-clear")
            .px(px(8.0))
            .py(px(2.0))
            .rounded(px(4.0))
            .bg(p.pill_bg)
            .hover(|s| s.bg(p.pill_hover_bg))
            .text_xs()
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                on_clear(window, cx);
            })
            .child("Clear"),
    );

    let filtered: Vec<&NetworkEntry> = state
        .network_entries
        .iter()
        .filter(|entry| match state.network_filter {
            NetworkFilterKind::All => true,
            NetworkFilterKind::Blocked => matches!(
                entry.privacy_decision,
                Some(
                    PrivacyDecisionKind::BlockedDns
                        | PrivacyDecisionKind::BlockedCname
                        | PrivacyDecisionKind::BlockedAdblock
                )
            ),
            NetworkFilterKind::FetchXhr => entry.resource_kind == ResourceKind::XhrFetch,
            NetworkFilterKind::Scripts => {
                matches!(
                    entry.resource_kind,
                    ResourceKind::Script | ResourceKind::Stylesheet
                )
            }
            NetworkFilterKind::Media => matches!(
                entry.resource_kind,
                ResourceKind::Image | ResourceKind::Media | ResourceKind::Font
            ),
        })
        .collect();

    let min_ts = filtered.iter().map(|e| e.timestamp_ms).min().unwrap_or(0);
    let max_end_ts = filtered
        .iter()
        .map(|e| e.timestamp_ms.saturating_add(e.duration_ms.unwrap_or(8)))
        .max()
        .unwrap_or(min_ts.saturating_add(100));
    let total_span = max_end_ts.saturating_sub(min_ts).max(1) as f32;

    let mut list = div()
        .id("dt-net-list")
        .flex_1()
        .w_full()
        .p(px(8.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(4.0));

    if filtered.is_empty() {
        list = list.child(
            div()
                .p(px(12.0))
                .text_xs()
                .text_color(p.text_muted)
                .child("No network requests captured yet for this filter."),
        );
    } else {
        for (idx, entry) in filtered.iter().rev().take(120).enumerate() {
            let is_selected = state.selected_network_id == Some(entry.id);
            let on_select = Arc::clone(&cb.on_select_network_entry);
            let entry_id = entry.id;
            let (badge_label, badge_bg, badge_fg) =
                privacy_badge_style(entry.privacy_decision, p);
            let status_str = entry
                .status
                .map_or_else(|| "—".to_owned(), |s| s.to_string());
            let size_str = entry
                .size_bytes
                .map_or_else(|| "—".to_owned(), format_bytes);
            let dur_ms = entry.duration_ms.unwrap_or(0);
            let dur_str = entry
                .duration_ms
                .map_or_else(|| "pending".to_owned(), |d| format!("{d} ms"));

            let start_frac =
                (entry.timestamp_ms.saturating_sub(min_ts) as f32 / total_span).clamp(0.0, 0.92);
            let width_frac =
                ((dur_ms.max(2) as f32) / total_span).clamp(0.06, 1.0 - start_frac);
            let bar_w = (120.0 * width_frac).clamp(6.0, 120.0);
            let bar_left = (120.0 * start_frac).clamp(0.0, 114.0);

            list = list.child(
                div()
                    .id(("dt-net-row", idx))
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(if is_selected {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .border_1()
                    .border_color(if is_selected { p.accent } else { p.border })
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_select(Some(entry_id), window, cx);
                    })
                    .child(
                        div()
                            .w(px(42.0))
                            .text_color(p.text_muted)
                            .child(entry.method.clone()),
                    )
                    .child(
                        div()
                            .w(px(36.0))
                            .text_color(status_color(entry.status, p))
                            .child(status_str),
                    )
                    .child(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(4.0))
                            .bg(badge_bg)
                            .text_color(badge_fg)
                            .whitespace_nowrap()
                            .child(badge_label),
                    )
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(p.text_primary)
                            .child(entry.url.clone()),
                    )
                    .child(
                        div()
                            .w(px(56.0))
                            .text_right()
                            .text_color(p.text_muted)
                            .child(size_str),
                    )
                    .child(
                        div()
                            .w(px(54.0))
                            .text_right()
                            .text_color(p.text_muted)
                            .child(dur_str),
                    )
                    .child(
                        div()
                            .w(px(120.0))
                            .h(px(10.0))
                            .rounded(px(3.0))
                            .bg(p.surface_bg)
                            .relative()
                            .child(
                                div()
                                    .absolute()
                                    .top(px(1.0))
                                    .left(px(bar_left))
                                    .w(px(bar_w))
                                    .h(px(8.0))
                                    .rounded(px(2.0))
                                    .bg(badge_fg),
                            ),
                    ),
            );
        }
    }

    let mut container = div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(filter_bar)
        .child(list);

    if let Some(sel_id) = state.selected_network_id
        && let Some(sel) = state.network_entries.iter().find(|e| e.id == sel_id)
    {
        let rule_info = sel
            .blocked_rule
            .as_deref()
            .unwrap_or("none");
        container = container.child(
            div()
                .w_full()
                .px(px(10.0))
                .py(px(6.0))
                .bg(p.toolbar_bg)
                .border_t_1()
                .border_color(p.border)
                .text_xs()
                .text_color(p.text_muted)
                .overflow_hidden()
                .whitespace_nowrap()
                .child(format!(
                    "{:?} • {} • MIME: {} • Rule: {}",
                    sel.resource_kind,
                    sel.url,
                    sel.mime_type.as_deref().unwrap_or("unknown"),
                    rule_info
                )),
        );
    }

    container.into_any_element()
}

// ============================================================================
// Panel 2: Console + Interactive JS REPL
// ============================================================================

fn render_console_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_clear = Arc::clone(&cb.on_clear_console);

    let mut top_bar = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0));

    let mut pills = div().flex().items_center().gap(px(4.0));
    for (idx, kind) in ConsoleFilterKind::ALL.into_iter().enumerate() {
        let is_sel = state.console_filter == kind;
        let on_filter = Arc::clone(&cb.on_console_filter);
        pills = pills.child(
            div()
                .id(("dt-con-filter", idx))
                .px(px(7.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_sel { p.accent } else { p.border })
                .text_xs()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_filter(kind, window, cx);
                })
                .child(kind.label()),
        );
    }

    top_bar = top_bar.child(pills).child(
        div()
            .id("dt-con-clear")
            .px(px(8.0))
            .py(px(2.0))
            .rounded(px(4.0))
            .bg(p.pill_bg)
            .hover(|s| s.bg(p.pill_hover_bg))
            .text_xs()
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                on_clear(window, cx);
            })
            .child("Clear"),
    );

    let mut log_list = div()
        .id("dt-console-list")
        .flex_1()
        .w_full()
        .p(px(8.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(3.0));

    let filtered: Vec<&ConsoleEntry> = state
        .console_entries
        .iter()
        .filter(|e| match state.console_filter {
            ConsoleFilterKind::All => true,
            ConsoleFilterKind::Log => !e.is_exception && e.level != "warn" && e.level != "error",
            ConsoleFilterKind::Warn => e.level == "warn",
            ConsoleFilterKind::Error => e.is_exception || e.level == "error",
        })
        .collect();

    if filtered.is_empty() {
        log_list = log_list.child(
            div()
                .p(px(12.0))
                .text_xs()
                .text_color(p.text_muted)
                .child("Console is clear. Evaluate JavaScript below to inspect the active tab."),
        );
    } else {
        for (idx, entry) in filtered.iter().enumerate() {
            let is_err = entry.is_exception || entry.level == "error";
            let is_warn = entry.level == "warn";
            let fg = if is_err {
                p.danger
            } else if is_warn {
                p.warning_border
            } else {
                p.text_primary
            };
            let row_bg = if is_err {
                rgba(0xf8717118)
            } else if is_warn {
                p.warning_bg
            } else {
                p.pill_bg
            };
            let loc = match (&entry.source, entry.line) {
                (Some(s), Some(l)) => format!("{s}:{l}"),
                (Some(s), None) => s.clone(),
                _ => String::new(),
            };

            log_list = log_list.child(
                div()
                    .id(("dt-con-row", idx))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .bg(row_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .text_xs()
                    .child(
                        div()
                            .flex_1()
                            .text_color(fg)
                            .child(format!("[{}] {}", entry.level, entry.message)),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(p.text_muted)
                            .child(loc),
                    ),
            );
        }
    }

    let on_eval_btn = Arc::clone(&cb.on_eval_console);
    let draft_for_run = state.console_repl_draft.clone();
    let repl_entity_for_run = state.console_repl_input.clone();

    let mut repl_bar = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_t_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(div().text_xs().text_color(p.accent).child(">"));

    if let Some(ref input_entity) = state.console_repl_input {
        repl_bar = repl_bar.child(div().flex_1().child(input_entity.clone()));
    } else {
        repl_bar = repl_bar.child(
            div()
                .flex_1()
                .px(px(8.0))
                .py(px(4.0))
                .rounded(px(5.0))
                .bg(p.surface_bg)
                .border_1()
                .border_color(p.border)
                .text_xs()
                .text_color(p.text_muted)
                .child(if state.console_repl_draft.is_empty() {
                    "Evaluate JS expression (e.g. document.title)…".to_owned()
                } else {
                    state.console_repl_draft.clone()
                }),
        );
    }

    repl_bar = repl_bar.child(
        div()
            .id("dt-console-run-btn")
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(5.0))
            .bg(p.accent_soft)
            .border_1()
            .border_color(p.accent)
            .text_xs()
            .text_color(p.text_primary)
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                let expr = repl_entity_for_run
                    .as_ref()
                    .map(|ent| ent.read(cx).text().to_owned())
                    .unwrap_or_else(|| draft_for_run.clone());
                if !expr.trim().is_empty() {
                    on_eval_btn(expr, window, cx);
                }
            })
            .child("Eval"),
    );

    div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(top_bar)
        .child(log_list)
        .child(repl_bar)
        .into_any_element()
}

// ============================================================================
// Panel 3: Storage & Cookies
// ============================================================================

fn render_storage_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_refresh = Arc::clone(&cb.on_refresh_storage);
    let on_clear_site = Arc::clone(&cb.on_clear_site_data);
    let origin_opt = state
        .storage_snapshot
        .as_ref()
        .map(|s| s.origin.clone())
        .filter(|o| !o.is_empty());

    let mut top_bar = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0));

    let mut subtabs = div().flex().items_center().gap(px(4.0));
    for (idx, sub) in StorageSubTab::ALL.into_iter().enumerate() {
        let is_sel = state.storage_subtab == sub;
        let on_sub = Arc::clone(&cb.on_storage_subtab);
        subtabs = subtabs.child(
            div()
                .id(("dt-storage-sub", idx))
                .px(px(8.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_sel { p.accent } else { p.border })
                .text_xs()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_sub(sub, window, cx);
                })
                .child(sub.label()),
        );
    }

    let origin_label = origin_opt
        .clone()
        .unwrap_or_else(|| "no active origin".to_owned());

    top_bar = top_bar
        .child(subtabs)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child(format!(
                            "Container: {} • {}",
                            state.active_container.as_str(),
                            origin_label
                        )),
                )
                .child(
                    div()
                        .id("dt-storage-refresh")
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_refresh(window, cx);
                        })
                        .child("Refresh"),
                )
                .child(
                    div()
                        .id("dt-storage-clear")
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .border_1()
                        .border_color(p.danger)
                        .text_xs()
                        .text_color(p.danger)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_clear_site(origin_opt.clone(), window, cx);
                        })
                        .child("Clear Site Data"),
                ),
        );

    let mut body = div()
        .id("dt-storage-list")
        .flex_1()
        .w_full()
        .p(px(8.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(4.0));

    let Some(ref snap) = state.storage_snapshot else {
        body = body.child(
            div()
                .p(px(12.0))
                .text_xs()
                .text_color(p.text_muted)
                .child("Click Refresh to inspect cookies, localStorage, and sessionStorage for the active container."),
        );
        return div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(top_bar)
            .child(body)
            .into_any_element();
    };

    match state.storage_subtab {
        StorageSubTab::Cookies => {
            if snap.cookies.is_empty() {
                body = body.child(
                    div()
                        .p(px(10.0))
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No cookies recorded for this origin."),
                );
            } else {
                for (idx, c) in snap.cookies.iter().enumerate() {
                    let mut flags = Vec::new();
                    if c.http_only {
                        flags.push("HttpOnly".to_owned());
                    }
                    if c.secure {
                        flags.push("Secure".to_owned());
                    }
                    if let Some(ref ss) = c.same_site {
                        flags.push(format!("SameSite={ss}"));
                    }
                    let flag_str = if flags.is_empty() {
                        "Default".to_owned()
                    } else {
                        flags.join(" • ")
                    };
                    body = body.child(
                        div()
                            .id(("dt-cookie-row", idx))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .bg(p.pill_bg)
                            .border_1()
                            .border_color(p.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .text_xs()
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .child(format!("{} = {}", c.name, c.value)),
                            )
                            .child(
                                div()
                                    .text_color(p.text_muted)
                                    .whitespace_nowrap()
                                    .child(format!("{}{}", c.domain, c.path)),
                            )
                            .child(
                                div()
                                    .px(px(6.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(p.accent_soft)
                                    .text_color(p.accent)
                                    .whitespace_nowrap()
                                    .child(flag_str),
                            ),
                    );
                }
            }
        }
        StorageSubTab::LocalStorage | StorageSubTab::SessionStorage => {
            let kv = match state.storage_subtab {
                StorageSubTab::LocalStorage => &snap.local_storage,
                StorageSubTab::SessionStorage => &snap.session_storage,
                StorageSubTab::Cookies => unreachable!(),
            };
            if kv.is_empty() {
                body = body.child(
                    div()
                        .p(px(10.0))
                        .text_xs()
                        .text_color(p.text_muted)
                        .child("No entries in this storage area."),
                );
            } else {
                for (idx, (k, v)) in kv.iter().enumerate() {
                    body = body.child(
                        div()
                            .id(("dt-kv-row", idx))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .bg(p.pill_bg)
                            .border_1()
                            .border_color(p.border)
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .text_xs()
                            .child(div().w(px(180.0)).text_color(p.accent).child(k.clone()))
                            .child(
                                div()
                                    .flex_1()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_color(p.text_primary)
                                    .child(v.clone()),
                            ),
                    );
                }
            }
        }
    }

    div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(top_bar)
        .child(body)
        .into_any_element()
}

// ============================================================================
// Panel 4: Privacy / Adblock Request Logger
// ============================================================================

fn render_privacy_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_escalate = Arc::clone(&cb.on_escalate_tier);

    let mut bar = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0));

    let mut pills = div().flex().items_center().gap(px(4.0));
    for (idx, kind) in PrivacyLogFilter::ALL.into_iter().enumerate() {
        let is_sel = state.privacy_filter == kind;
        let on_filter = Arc::clone(&cb.on_privacy_filter);
        pills = pills.child(
            div()
                .id(("dt-priv-filter", idx))
                .px(px(7.0))
                .py(px(2.0))
                .rounded(px(4.0))
                .bg(if is_sel { p.accent_soft } else { p.pill_bg })
                .border_1()
                .border_color(if is_sel { p.accent } else { p.border })
                .text_xs()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_filter(kind, window, cx);
                })
                .child(kind.label()),
        );
    }

    bar = bar.child(pills).child(
        div()
            .flex()
            .items_center()
            .gap(px(6.0))
            .child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(format!("Tier: {}", state.active_privacy_tier_label)),
            )
            .child(
                div()
                    .id("dt-priv-escalate")
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(p.accent_soft)
                    .border_1()
                    .border_color(p.accent)
                    .text_xs()
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_escalate(window, cx);
                    })
                    .child("Escalate Tier"),
            ),
    );

    let mut list = div()
        .id("dt-priv-list")
        .flex_1()
        .w_full()
        .p(px(8.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(4.0));

    let filtered: Vec<&PrivacyFilterEvent> = state
        .privacy_events
        .iter()
        .filter(|ev| match state.privacy_filter {
            PrivacyLogFilter::All => true,
            PrivacyLogFilter::BlockedOnly => matches!(
                ev.decision,
                PrivacyDecisionKind::BlockedDns
                    | PrivacyDecisionKind::BlockedCname
                    | PrivacyDecisionKind::BlockedAdblock
            ),
            PrivacyLogFilter::AllowedOrSubstituted => !matches!(
                ev.decision,
                PrivacyDecisionKind::BlockedDns
                    | PrivacyDecisionKind::BlockedCname
                    | PrivacyDecisionKind::BlockedAdblock
            ),
        })
        .collect();

    if filtered.is_empty() {
        list = list.child(
            div()
                .p(px(12.0))
                .text_xs()
                .text_color(p.text_muted)
                .child("No live PrivacyBroker decisions recorded yet."),
        );
    } else {
        for (idx, ev) in filtered.iter().rev().take(120).enumerate() {
            let (badge_label, badge_bg, badge_fg) = privacy_badge_style(Some(ev.decision), p);
            let allow_host = Url::parse(&ev.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| ev.source_host.clone());
            let on_allow = Arc::clone(&cb.on_allow_domain);

            list = list.child(
                div()
                    .id(("dt-priv-row", idx))
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .text_xs()
                    .child(
                        div()
                            .px(px(6.0))
                            .py(px(1.0))
                            .rounded(px(4.0))
                            .bg(badge_bg)
                            .text_color(badge_fg)
                            .whitespace_nowrap()
                            .child(badge_label),
                    )
                    .child(
                        div()
                            .flex_1()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(p.text_primary)
                            .child(ev.url.clone()),
                    )
                    .child(
                        div()
                            .max_w(px(180.0))
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_color(p.text_muted)
                            .child(format!(
                                "{} ({})",
                                ev.rule.as_deref().unwrap_or("—"),
                                ev.source_list.as_deref().unwrap_or("broker")
                            )),
                    )
                    .child(
                        div()
                            .w(px(54.0))
                            .text_right()
                            .text_color(p.text_muted)
                            .child(format!("{} µs", ev.latency_us)),
                    )
                    .child(
                        div()
                            .id(("dt-priv-allow", idx))
                            .px(px(7.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .bg(p.tab_inactive_bg)
                            .border_1()
                            .border_color(p.border)
                            .cursor_pointer()
                            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                on_allow(allow_host.clone(), window, cx);
                            })
                            .child("Allow Domain"),
                    ),
            );
        }
    }

    div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(bar)
        .child(list)
        .into_any_element()
}

// ============================================================================
// Panel 5: Element Picker & Computed Styles + 1-Click Cosmetic Rule Generator
// ============================================================================

fn render_element_picker_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_toggle = Arc::clone(&cb.on_toggle_picker);
    let next_picker = !state.picker_active;
    let inspected = state.inspected_element();

    let mut header = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("dt-picker-toggle-btn")
                        .px(px(10.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(if state.picker_active {
                            p.accent_soft
                        } else {
                            p.pill_bg
                        })
                        .border_1()
                        .border_color(if state.picker_active {
                            p.accent
                        } else {
                            p.border
                        })
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_toggle(next_picker, window, cx);
                        })
                        .child(if state.picker_active {
                            "Stop Picking (Click Page to Lock)"
                        } else {
                            "Pick Element"
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(p.text_muted)
                        .child(if state.locked_element.is_some() {
                            "Element locked"
                        } else if state.picker_active {
                            "Hover page to inspect; click suppresses navigation"
                        } else {
                            "Activate Pick Element to inspect DOM & styles"
                        }),
                ),
        );

    if let Some(el) = inspected {
        let sel_copy = el.selector.clone();
        let cosmetic_rule = generate_cosmetic_rule(&state.current_page_url, el);
        let on_add_rule = Arc::clone(&cb.on_add_cosmetic_rule);

        header = header.child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .id("dt-picker-copy-sel")
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(sel_copy.clone()));
                        })
                        .child("Copy Selector"),
                )
                .child(
                    div()
                        .id("dt-picker-gen-rule")
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(5.0))
                        .bg(p.accent_soft)
                        .border_1()
                        .border_color(p.accent)
                        .text_xs()
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(
                                cosmetic_rule.clone(),
                            ));
                            on_add_rule(cosmetic_rule.clone(), window, cx);
                        })
                        .child("Generate Adblock Cosmetic Rule"),
                ),
        );
    }

    let mut body = div()
        .id("dt-picker-body")
        .flex_1()
        .w_full()
        .p(px(10.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(8.0));

    if let Some(el) = inspected {
        body = body
            .child(
                div()
                    .p(px(8.0))
                    .rounded(px(6.0))
                    .bg(p.pill_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .text_xs()
                    .child(div().text_color(p.accent).child(format!("Selector: {}", el.selector)))
                    .child(div().text_color(p.text_primary).child(format!(
                        "Box: x={:.1}, y={:.1}, w={:.1}, h={:.1}  •  Tag: <{}>",
                        el.bbox.x, el.bbox.y, el.bbox.width, el.bbox.height, el.tag
                    )))
                    .child(
                        div()
                            .text_color(p.text_muted)
                            .child(el.outer_html_preview.clone()),
                    ),
            );

        if let Some(ref rule) = state.last_generated_rule {
            body = body.child(
                div()
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(5.0))
                    .bg(p.accent_soft)
                    .border_1()
                    .border_color(p.accent)
                    .text_xs()
                    .text_color(p.text_primary)
                    .child(format!("Added cosmetic rule: {rule}")),
            );
        }

        let mut styles_grid = div().flex().flex_col().gap(px(3.0));
        for (idx, (prop, val)) in el.computed_styles.iter().enumerate() {
            styles_grid = styles_grid.child(
                div()
                    .id(("dt-picker-style", idx))
                    .px(px(8.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .bg(p.pill_bg)
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .text_xs()
                    .child(div().w(px(140.0)).text_color(p.accent).child(prop.clone()))
                    .child(div().flex_1().text_color(p.text_primary).child(val.clone())),
            );
        }
        body = body.child(styles_grid);
    } else {
        body = body.child(
            div()
                .p(px(12.0))
                .text_xs()
                .text_color(p.text_muted)
                .child("No element selected yet. Click [Pick Element] and hover or click anywhere on the page."),
        );
    }

    div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(header)
        .child(body)
        .into_any_element()
}

// ============================================================================
// Panel 6: Servo Firefox RDP Inspector
// ============================================================================

fn render_servo_rdp_panel(
    state: &DevtoolsDrawerState,
    p: ChromePalette,
    cb: &DevtoolsCallbacks,
) -> AnyElement {
    let on_connect = Arc::clone(&cb.on_connect_rdp);
    let on_refresh_dom = Arc::clone(&cb.on_refresh_rdp_dom);

    let attach_addr = state
        .devtools_info
        .as_ref()
        .map(|i| format!("{}:{}", i.host, i.port))
        .unwrap_or_else(|| "starting…".to_owned());
    let attach_token = state
        .devtools_info
        .as_ref()
        .map(|i| i.token.clone())
        .unwrap_or_else(|| "—".to_owned());
    let copy_addr = attach_addr.clone();

    let banner = div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .bg(p.toolbar_bg)
        .border_b_1()
        .border_color(p.border)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .text_xs()
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(if state.rdp_connected {
                            rgba(0x34d39926)
                        } else {
                            p.pill_bg
                        })
                        .text_color(if state.rdp_connected {
                            p.success
                        } else {
                            p.text_muted
                        })
                        .child(if state.rdp_connected {
                            "RDP Connected"
                        } else {
                            "RDP Ready"
                        }),
                )
                .child(
                    div()
                        .text_color(p.text_primary)
                        .child(format!("Firefox Remote Attach: {attach_addr}  (token {attach_token})")),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .id("dt-rdp-copy-addr")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(copy_addr.clone()));
                        })
                        .child("Copy Addr"),
                )
                .child(
                    div()
                        .id("dt-rdp-connect")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(4.0))
                        .bg(p.accent_soft)
                        .border_1()
                        .border_color(p.accent)
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_connect(window, cx);
                        })
                        .child("Connect RDP"),
                )
                .child(
                    div()
                        .id("dt-rdp-refresh-dom")
                        .px(px(8.0))
                        .py(px(3.0))
                        .rounded(px(4.0))
                        .bg(p.pill_bg)
                        .hover(|s| s.bg(p.pill_hover_bg))
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_refresh_dom(window, cx);
                        })
                        .child("Refresh DOM"),
                ),
        );

    let mut body = div()
        .id("dt-rdp-body")
        .flex_1()
        .w_full()
        .p(px(8.0))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .text_xs();

    body = body.child(
        div()
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(5.0))
            .bg(p.pill_bg)
            .text_color(p.text_muted)
            .child(format!("Status: {}", state.rdp_status)),
    );

    if let Some(ref sess) = state.rdp_session {
        body = body.child(
            div()
                .p(px(8.0))
                .rounded(px(6.0))
                .bg(p.pill_bg)
                .border_1()
                .border_color(p.border)
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(div().text_color(p.accent).child("Connected Servo Actors"))
                .child(div().text_color(p.text_primary).child(format!(
                    "Tab: {} -> Target: {} (console={}, inspector={}, styleSheets={}, thread={}, watcher={})",
                    sess.tab.actor,
                    sess.target.actor,
                    sess.target.console_actor,
                    sess.target.inspector_actor,
                    sess.target.style_sheets_actor,
                    sess.target.thread_actor,
                    sess.watcher_actor
                ))),
        );
    }

    if let Some(ref root) = state.rdp_dom_tree {
        let mut flat_nodes = Vec::new();
        flatten_rdp_dom(root, 0, &mut flat_nodes);
        let mut dom_box = div()
            .p(px(8.0))
            .rounded(px(6.0))
            .bg(p.pill_bg)
            .border_1()
            .border_color(p.border)
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(div().text_color(p.accent).child("WalkerActor DOM Tree"));

        for (idx, (depth, actor, line)) in flat_nodes.into_iter().take(120).enumerate() {
            let is_sel = state.selected_rdp_node_actor.as_deref() == Some(actor.as_str());
            let on_hl = Arc::clone(&cb.on_highlight_rdp_node);
            dom_box = dom_box.child(
                div()
                    .id(("dt-rdp-dom-node", idx))
                    .pl(px((depth as f32) * 14.0 + 4.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(if is_sel {
                        p.accent_soft
                    } else {
                        p.pill_bg
                    })
                    .text_color(p.text_primary)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_hl(actor.clone(), window, cx);
                    })
                    .child(line),
            );
        }
        body = body.child(dom_box);
    }

    if !state.rdp_stylesheets.is_empty() {
        let mut css_box = div()
            .p(px(8.0))
            .rounded(px(6.0))
            .bg(p.pill_bg)
            .border_1()
            .border_color(p.border)
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(div().text_color(p.accent).child("StyleSheetsActor"));
        for sheet in &state.rdp_stylesheets {
            let href = sheet
                .href
                .as_deref()
                .unwrap_or("<inline stylesheet>");
            css_box = css_box.child(
                div()
                    .text_color(p.text_primary)
                    .child(format!(
                        "#{} {} ({} rules{})",
                        sheet.style_sheet_index,
                        href,
                        sheet.rule_count,
                        if sheet.disabled { ", disabled" } else { "" }
                    )),
            );
        }
        body = body.child(css_box);
    }

    div()
        .flex_1()
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(banner)
        .child(body)
        .into_any_element()
}

fn flatten_rdp_dom(node: &RdpDomNode, depth: usize, out: &mut Vec<(usize, String, String)>) {
    let attrs_summary = if node.attrs.is_empty() {
        String::new()
    } else {
        let formatted: Vec<String> = node
            .attrs
            .iter()
            .take(4)
            .map(|a| format!("{}=\"{}\"", a.name, a.value))
            .collect();
        format!(" {}", formatted.join(" "))
    };
    let line = if node.node_type == 3 {
        format!("\"{}\"", node.node_value.as_deref().unwrap_or("").trim())
    } else {
        format!("<{}{}>", node.display_name, attrs_summary)
    };
    out.push((depth, node.actor.clone(), line));
    for child in &node.children {
        flatten_rdp_dom(child, depth + 1, out);
    }
}

fn privacy_badge_style(
    decision: Option<PrivacyDecisionKind>,
    p: ChromePalette,
) -> (&'static str, Rgba, Rgba) {
    match decision {
        None | Some(PrivacyDecisionKind::Allowed) => ("ALLOW", p.tab_inactive_bg, p.success),
        Some(PrivacyDecisionKind::BlockedDns) => ("DNS BLOCK", rgba(0xf8717126), p.danger),
        Some(PrivacyDecisionKind::BlockedCname) => ("CNAME BLOCK", rgba(0xf8717126), p.danger),
        Some(PrivacyDecisionKind::BlockedAdblock) => ("ADBLOCK", rgba(0xf8717126), p.danger),
        Some(PrivacyDecisionKind::SubstitutedLocalCdn) => ("LOCALCDN", p.accent_soft, p.accent),
        Some(PrivacyDecisionKind::SanitizedUrl) => ("SANITIZED", p.warning_bg, p.warning_border),
        Some(PrivacyDecisionKind::FilteredHtml) => ("HTML STRIP", p.warning_bg, p.warning_border),
    }
}

fn status_color(status: Option<u16>, p: ChromePalette) -> Rgba {
    match status {
        Some(s) if s >= 400 => p.danger,
        Some(s) if s >= 300 => p.warning_border,
        Some(_) => p.success,
        None => p.text_muted,
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::TabId;

    #[test]
    fn dock_modes_and_viewport_insets_shrink_cleanly() {
        let mut st = DevtoolsDrawerState::default();
        assert_eq!(st.viewport_inset(1200.0, 800.0), (0.0, 0.0));

        assert!(st.toggle_open());
        assert_eq!(st.viewport_inset(1200.0, 800.0), (0.0, DEFAULT_BOTTOM_HEIGHT));

        st.adjust_split_size(1000.0);
        assert_eq!(st.bottom_height, MAX_BOTTOM_HEIGHT);
        assert_eq!(st.viewport_inset(1200.0, 800.0), (0.0, MAX_BOTTOM_HEIGHT));

        st.set_dock_mode(DevtoolsDockMode::Right);
        assert_eq!(st.viewport_inset(1200.0, 800.0), (DEFAULT_RIGHT_WIDTH, 0.0));

        st.set_dock_mode(DevtoolsDockMode::Detached);
        assert_eq!(st.viewport_inset(1200.0, 800.0), (0.0, 0.0));
    }

    #[test]
    fn divider_drag_updates_bottom_and_right_dimensions() {
        let mut st = DevtoolsDrawerState {
            open: true,
            ..DevtoolsDrawerState::default()
        };
        st.set_dock_mode(DevtoolsDockMode::Bottom);
        st.begin_resize(400.0, 500.0);
        // Dragging upward increases bottom drawer height.
        assert!(st.update_resize(400.0, 450.0));
        assert_eq!(st.bottom_height, DEFAULT_BOTTOM_HEIGHT + 50.0);
        st.end_resize();

        st.set_dock_mode(DevtoolsDockMode::Right);
        st.begin_resize(780.0, 300.0);
        // Dragging left increases right drawer width.
        assert!(st.update_resize(720.0, 300.0));
        assert_eq!(st.right_width, DEFAULT_RIGHT_WIDTH + 60.0);
        st.end_resize();
    }

    #[test]
    fn cosmetic_rule_generation_and_ring_buffer_correlation() {
        let mut st = DevtoolsDrawerState::default();
        let tab = TabId::new();
        st.push_network_entry(NetworkEntry {
            id: 7,
            timestamp_ms: 100,
            tab_id: tab,
            method: "GET".to_owned(),
            url: "https://tracker.example/pixel.js".to_owned(),
            resource_kind: ResourceKind::Script,
            status: Some(403),
            mime_type: None,
            size_bytes: Some(0),
            duration_ms: Some(1),
            privacy_decision: None,
            blocked_rule: None,
        });
        st.push_privacy_event(PrivacyFilterEvent {
            timestamp_ms: 101,
            url: "https://tracker.example/pixel.js".to_owned(),
            source_host: "example.org".to_owned(),
            resource_kind: ResourceKind::Script,
            decision: PrivacyDecisionKind::BlockedAdblock,
            rule: Some("||tracker.example^".to_owned()),
            source_list: Some("EasyPrivacy".to_owned()),
            latency_us: 42,
        });

        assert_eq!(
            st.network_entries[0].privacy_decision,
            Some(PrivacyDecisionKind::BlockedAdblock)
        );
        assert_eq!(
            st.network_entries[0].blocked_rule.as_deref(),
            Some("||tracker.example^")
        );

        let info = PickedElementInfo {
            selector: "div#banner.ad-unit".to_owned(),
            tag: "div".to_owned(),
            id: Some("banner".to_owned()),
            classes: vec!["ad-unit".to_owned()],
            bbox: BoundingBox {
                x: 10.0,
                y: 20.0,
                width: 300.0,
                height: 60.0,
            },
            computed_styles: vec![("display".to_owned(), "block".to_owned())],
            outer_html_preview: "<div id=\"banner\"></div>".to_owned(),
        };
        assert_eq!(
            generate_cosmetic_rule("https://News.Example.org/article", &info),
            "news.example.org##div#banner.ad-unit"
        );
    }
}
