//! Servo Firefox Remote Debugging Protocol (RDP) bridge and Element Picker support.
//!
//! Addresses two `servo 0.9.0` / `servo-devtools 0.9.0` quirks deterministically:
//! 1. `servo-devtools-0.9.0/lib.rs:203-209` emits `Ok(address.port())` (`0`!) when passed
//!    `127.0.0.1:0`, and `servo-0.9.0/servo.rs:1049` only inspects `devtools_server_enabled` once
//!    during `ServoBuilder::build()`. [`probe_ephemeral_devtools_port`] pre-probes a free loopback
//!    port before `ServoBuilder::build()` so both `Preferences` and Seatbelt SBPL receive an
//!    exact non-zero port.
//! 2. `servo-devtools-0.9.0/lib.rs:940` peeks a fixed 28 bytes for `25:{"auth_token":"<8hex>"}`
//!    even when `rng().next_u32()` formats to `< 8` hex chars. [`DevtoolsBridgeState`] tracks an
//!    atomic `devtools_enabled` flag toggled by `ShellToEngine::EnableDevtools` so
//!    `EngineServoDelegate::request_devtools_connection` can safely admit local connections when
//!    DevTools is active.

use anyhow::{Context, Result, bail};
use browser_core::{BoundingBox, DevtoolsServerInfo, PickedElementInfo, TabId};
use servo::{JSValue, Preferences};
use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Minimum interval between consecutive hover `PickElementAt` queries on the same tab (`>= 16 ms`).
pub const MIN_HOVER_PICK_INTERVAL: Duration = Duration::from_millis(16);

const MAX_OUTER_HTML_PREVIEW_CHARS: usize = 320;

/// Pre-probes a free loopback TCP port (`127.0.0.1:0`) before `ServoBuilder::build()`.
///
/// Works around `servo-devtools-0.9.0/lib.rs:203-209` returning `0` when bound with `:0`
/// and allows Seatbelt SBPL `(allow network-inbound (local ip "localhost:<port>"))` to be
/// configured before sandbox activation.
pub fn probe_ephemeral_devtools_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .context("failed to bind ephemeral loopback socket for DevTools port probe")?;
    let port = listener
        .local_addr()
        .context("failed to query local_addr for DevTools port probe")?
        .port();
    drop(listener);
    if port == 0 {
        bail!("probed DevTools loopback port was unexpectedly 0");
    }
    Ok(port)
}

/// Dispatch outcome for a hover `PickElementAt` request.
#[derive(Copy, Clone, Debug, PartialEq)]
pub enum PickDispatch {
    /// No query is currently in flight and the 16 ms rate-limit window has elapsed; execute now.
    DispatchNow { request_id: u64, x: f32, y: f32 },
    /// A query is already in flight or within the 16 ms cooldown; latest coordinates were coalesced.
    Deferred,
}

#[derive(Copy, Clone, Debug, PartialEq)]
struct PendingHoverPick {
    request_id: u64,
    x: f32,
    y: f32,
}

#[derive(Debug, Default)]
struct TabHoverPickState {
    in_flight: bool,
    last_dispatched_at: Option<Instant>,
    pending: Option<PendingHoverPick>,
}

/// Per-daemon Servo DevTools RDP and Element Picker coordinator state.
#[derive(Debug)]
pub struct DevtoolsBridgeState {
    port: u16,
    token: Option<String>,
    devtools_enabled: Arc<AtomicBool>,
    picker_active_tabs: HashSet<TabId>,
    hover_picks: HashMap<TabId, TabHoverPickState>,
}

impl DevtoolsBridgeState {
    /// Creates a new bridge state using a pre-probed loopback `port`.
    #[must_use]
    pub fn new(port: u16) -> Self {
        Self {
            port,
            token: None,
            devtools_enabled: Arc::new(AtomicBool::new(false)),
            picker_active_tabs: HashSet::new(),
            hover_picks: HashMap::new(),
        }
    }

    /// Probes an ephemeral loopback port and constructs [`DevtoolsBridgeState`].
    pub fn probe_and_init() -> Result<Self> {
        let port = probe_ephemeral_devtools_port()?;
        Ok(Self::new(port))
    }

    /// Returns the pre-probed loopback port (`> 0` when initialized via `probe_and_init`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `Some(port)` for [`browser_ipc::sandbox::SandboxConfig::devtools_port`] when valid.
    #[must_use]
    pub const fn sandbox_devtools_port(&self) -> Option<u16> {
        if self.port > 0 {
            Some(self.port)
        } else {
            None
        }
    }

    /// Configures `servo::Preferences` prior to `ServoBuilder::build()`.
    pub fn apply_preferences(&self, preferences: &mut Preferences) {
        if self.port > 0 {
            preferences.devtools_server_enabled = true;
            preferences.devtools_server_listen_address = format!("127.0.0.1:{}", self.port);
        }
    }

    /// Returns the shared atomic flag checked by `EngineServoDelegate::request_devtools_connection`.
    #[must_use]
    pub fn devtools_enabled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.devtools_enabled)
    }

    /// Updates whether local DevTools RDP connections should be admitted (`ShellToEngine::EnableDevtools`).
    pub fn set_devtools_enabled(&self, enabled: bool) {
        self.devtools_enabled.store(enabled, Ordering::Release);
    }

    /// Returns whether DevTools RDP connections are currently enabled.
    #[must_use]
    pub fn is_devtools_enabled(&self) -> bool {
        self.devtools_enabled.load(Ordering::Acquire)
    }

    /// Records the Servo DevTools server startup notification, substituting the known pre-probed
    /// non-zero port if Servo reported `0`.
    pub fn on_devtools_started(&mut self, reported_port: u16, token: String) -> DevtoolsServerInfo {
        let effective_port = if reported_port > 0 {
            self.port = reported_port;
            reported_port
        } else {
            self.port
        };
        self.token = Some(token.clone());
        DevtoolsServerInfo {
            host: "127.0.0.1".to_owned(),
            port: effective_port,
            token,
        }
    }

    /// Returns [`DevtoolsServerInfo`] once Servo has emitted its startup token.
    #[must_use]
    pub fn server_info(&self) -> Option<DevtoolsServerInfo> {
        let token = self.token.as_ref()?.clone();
        if self.port == 0 {
            return None;
        }
        Some(DevtoolsServerInfo {
            host: "127.0.0.1".to_owned(),
            port: self.port,
            token,
        })
    }

    /// Enables or disables Element Picker mode for `tab_id` (`ShellToEngine::SetElementPickerActive`).
    pub fn set_element_picker_active(&mut self, tab_id: TabId, active: bool) {
        if active {
            self.picker_active_tabs.insert(tab_id);
        } else {
            self.picker_active_tabs.remove(&tab_id);
            self.hover_picks.remove(&tab_id);
        }
    }

    /// Returns `true` when Element Picker is active on `tab_id` (used to suppress normal click
    /// navigation on `PointerDown` / `PointerUp`).
    #[must_use]
    pub fn is_element_picker_active(&self, tab_id: TabId) -> bool {
        self.picker_active_tabs.contains(&tab_id)
    }

    /// Cleans up per-tab DevTools picker state when a tab closes.
    pub fn remove_tab(&mut self, tab_id: TabId) {
        self.picker_active_tabs.remove(&tab_id);
        self.hover_picks.remove(&tab_id);
    }

    /// Submits a `PickElementAt` query for `tab_id` at `now`, coalescing latest coordinates and
    /// enforcing at most 1 in-flight query per tab and `>= 16 ms` spacing.
    pub fn schedule_pick_at(
        &mut self,
        tab_id: TabId,
        request_id: u64,
        x: f32,
        y: f32,
        now: Instant,
    ) -> PickDispatch {
        let state = self.hover_picks.entry(tab_id).or_default();
        let within_cooldown = state
            .last_dispatched_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < MIN_HOVER_PICK_INTERVAL);

        if state.in_flight || within_cooldown {
            state.pending = Some(PendingHoverPick { request_id, x, y });
            PickDispatch::Deferred
        } else {
            state.in_flight = true;
            state.last_dispatched_at = Some(now);
            state.pending = None;
            PickDispatch::DispatchNow { request_id, x, y }
        }
    }

    /// Marks the in-flight `PickElementAt` query for `tab_id` as completed and returns a
    /// coalesced follow-up query if the `>= 16 ms` window has already elapsed.
    pub fn complete_pick(
        &mut self,
        tab_id: TabId,
        now: Instant,
    ) -> Option<(u64, f32, f32)> {
        let state = self.hover_picks.get_mut(&tab_id)?;
        state.in_flight = false;

        let pending = state.pending?;
        let ready = state
            .last_dispatched_at
            .is_none_or(|ts| now.saturating_duration_since(ts) >= MIN_HOVER_PICK_INTERVAL);
        if ready {
            state.pending = None;
            state.in_flight = true;
            state.last_dispatched_at = Some(now);
            Some((pending.request_id, pending.x, pending.y))
        } else {
            None
        }
    }

    /// Drains any deferred hover pick queries whose 16 ms rate-limit window has now elapsed.
    pub fn drain_ready_picks(&mut self, now: Instant) -> Vec<(TabId, u64, f32, f32)> {
        let mut ready_list = Vec::new();
        for (&tab_id, state) in &mut self.hover_picks {
            if state.in_flight {
                continue;
            }
            let Some(pending) = state.pending else {
                continue;
            };
            let ready = state
                .last_dispatched_at
                .is_none_or(|ts| now.saturating_duration_since(ts) >= MIN_HOVER_PICK_INTERVAL);
            if ready {
                state.pending = None;
                state.in_flight = true;
                state.last_dispatched_at = Some(now);
                ready_list.push((tab_id, pending.request_id, pending.x, pending.y));
            }
        }
        ready_list
    }

    /// Returns the shortest remaining cooldown duration for any deferred hover pick query.
    #[must_use]
    pub fn next_hover_pick_delay(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Duration> = None;
        for state in self.hover_picks.values() {
            if state.in_flight || state.pending.is_none() {
                continue;
            }
            let delay = state.last_dispatched_at.map_or(Duration::ZERO, |ts| {
                MIN_HOVER_PICK_INTERVAL.saturating_sub(now.saturating_duration_since(ts))
            });
            earliest = Some(earliest.map_or(delay, |cur| cur.min(delay)));
        }
        earliest
    }
}

/// Builds the JS snippet installed/toggled when Element Picker mode activates or deactivates.
///
/// Captures immutable built-in DOM/Event intrinsics at initialization and installs capturing
/// event listeners so normal click navigation and form submission are suppressed while picking.
#[must_use]
pub fn build_picker_suppression_script(active: bool) -> String {
    let active_literal = if active { "true" } else { "false" };
    format!(
        r#"(() => {{
  const ACTIVE = {active_literal};
  let state = window.__rbElementPickerState;
  if (!state) {{
    const origPreventDefault = Event.prototype.preventDefault;
    const origStopImmediate = Event.prototype.stopImmediatePropagation;
    const origAddListener = window.addEventListener.bind(window);
    const suppress = (ev) => {{
      if (!state.active) return;
      try {{ origPreventDefault.call(ev); }} catch (_e) {{}}
      try {{ origStopImmediate.call(ev); }} catch (_e) {{}}
    }};
    state = {{ active: ACTIVE, suppress }};
    try {{
      Object.defineProperty(window, '__rbElementPickerState', {{
        value: state,
        writable: false,
        configurable: false,
        enumerable: false,
      }});
    }} catch (_e) {{
      window.__rbElementPickerState = state;
    }}
    for (const evt of ['click', 'auxclick', 'mousedown', 'mouseup', 'pointerdown', 'pointerup', 'submit']) {{
      origAddListener(evt, suppress, {{ capture: true, passive: false }});
    }}
  }} else {{
    state.active = ACTIVE;
  }}
  return ACTIVE;
}})();"#
    )
}

/// Builds the JS inspection script evaluated at logical viewport coordinates `(x, y)` for
/// `ShellToEngine::PickElementAt`.
///
/// Pierces open `shadowRoot` boundaries via `elementFromPoint`, computes a deterministic CSS
/// selector, extracts bounding box, computed styles, and a bounded `outerHTML` preview, and
/// returns JSON suitable for [`parse_picked_element_json`].
#[must_use]
pub fn build_pick_element_at_script(x: f32, y: f32) -> String {
    let safe_x = if x.is_finite() { x.max(0.0) } else { 0.0 };
    let safe_y = if y.is_finite() { y.max(0.0) } else { 0.0 };
    format!(
        r#"(() => {{
  const origJsonStringify = JSON.stringify;
  const origElemFromPoint = Document.prototype.elementFromPoint;
  const origGetComputedStyle = window.getComputedStyle.bind(window);
  const origGetRect = Element.prototype.getBoundingClientRect;
  const x = {safe_x:.3};
  const y = {safe_y:.3};

  let el = null;
  try {{
    el = origElemFromPoint.call(document, x, y);
  }} catch (_e) {{
    return "null";
  }}
  if (!el) return "null";

  // Pierce open Shadow DOM trees at (x, y).
  let depth = 0;
  while (el && el.shadowRoot && typeof el.shadowRoot.elementFromPoint === 'function' && depth < 16) {{
    let inner = null;
    try {{
      inner = el.shadowRoot.elementFromPoint(x, y);
    }} catch (_e) {{
      break;
    }}
    if (!inner || inner === el) break;
    el = inner;
    depth += 1;
  }}

  const escapeIdent = (s) => {{
    if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {{
      return CSS.escape(s);
    }}
    return String(s).replace(/[^a-zA-Z0-9_-]/g, '\\$&');
  }};

  const buildSelector = (target) => {{
    const parts = [];
    let cur = target;
    let steps = 0;
    while (cur && cur.nodeType === 1 && steps < 8) {{
      const tag = String(cur.tagName || 'div').toLowerCase();
      if (cur.id && typeof cur.id === 'string') {{
        parts.unshift(tag + '#' + escapeIdent(cur.id));
        break;
      }}
      let seg = tag;
      if (cur.classList && cur.classList.length > 0) {{
        const cls = Array.from(cur.classList).slice(0, 2).map(escapeIdent).join('.');
        if (cls) seg += '.' + cls;
      }}
      const parent = cur.parentElement;
      if (parent) {{
        const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (siblings.length > 1) {{
          const idx = siblings.indexOf(cur) + 1;
          seg += ':nth-of-type(' + idx + ')';
        }}
      }}
      parts.unshift(seg);
      if (tag === 'body' || tag === 'html') break;
      cur = parent;
      steps += 1;
    }}
    return parts.join(' > ') || String(target.tagName || 'element').toLowerCase();
  }};

  const rect = origGetRect.call(el);
  const cs = origGetComputedStyle(el);
  const styleKeys = [
    'display',
    'position',
    'width',
    'height',
    'margin',
    'padding',
    'color',
    'background-color',
    'font-family',
    'font-size',
    'border',
    'z-index',
    'opacity'
  ];
  const computed_styles = [];
  for (const k of styleKeys) {{
    const v = cs ? cs.getPropertyValue(k) : '';
    if (v && v.trim()) {{
      computed_styles.push([k, v.trim()]);
    }}
  }}

  const rawHtml = String(el.outerHTML || '');
  const outer_html_preview = rawHtml.length > {MAX_OUTER_HTML_PREVIEW_CHARS}
    ? rawHtml.slice(0, {MAX_OUTER_HTML_PREVIEW_CHARS}) + '…'
    : rawHtml;

  const classes = el.classList ? Array.from(el.classList).slice(0, 12) : [];
  const payload = {{
    selector: buildSelector(el),
    tag: String(el.tagName || '').toLowerCase(),
    id: el.id ? String(el.id) : null,
    classes,
    bbox: {{
      x: Number.isFinite(rect.left) ? rect.left : 0,
      y: Number.isFinite(rect.top) ? rect.top : 0,
      width: Number.isFinite(rect.width) ? Math.max(0, rect.width) : 0,
      height: Number.isFinite(rect.height) ? Math.max(0, rect.height) : 0
    }},
    computed_styles,
    outer_html_preview
  }};
  return origJsonStringify(payload);
}})();"#
    )
}

/// Parses a `servo::JSValue` returned from [`build_pick_element_at_script`] into
/// `Option<PickedElementInfo>`.
pub fn parse_picked_element_result(value: &JSValue) -> Result<Option<PickedElementInfo>> {
    match value {
        JSValue::Null | JSValue::Undefined => Ok(None),
        JSValue::String(raw) => parse_picked_element_json(raw),
        other => bail!("unexpected JSValue variant from Element Picker: {other:?}"),
    }
}

/// Parses serialized JSON returned from [`build_pick_element_at_script`] into
/// `Option<PickedElementInfo>`, validating bounding box coordinates.
pub fn parse_picked_element_json(raw: &str) -> Result<Option<PickedElementInfo>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "undefined" {
        return Ok(None);
    }

    let mut parsed: PickedElementInfo =
        serde_json::from_str(trimmed).context("failed to deserialize PickedElementInfo JSON")?;

    if !parsed.bbox.is_valid() {
        parsed.bbox = BoundingBox::default();
    }
    if parsed
        .id
        .as_deref()
        .is_some_and(|id| id.trim().is_empty())
    {
        parsed.id = None;
    }
    if parsed.outer_html_preview.chars().count() > MAX_OUTER_HTML_PREVIEW_CHARS + 1 {
        let mut preview: String = parsed
            .outer_html_preview
            .chars()
            .take(MAX_OUTER_HTML_PREVIEW_CHARS)
            .collect();
        preview.push('…');
        parsed.outer_html_preview = preview;
    }
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_ephemeral_devtools_port_returns_nonzero_loopback_port() {
        let port = probe_ephemeral_devtools_port().expect("ephemeral port probe");
        assert!(port > 0);
        // Port should have been released immediately so another bind can succeed (or at least be valid).
        let state = DevtoolsBridgeState::new(port);
        assert_eq!(state.port(), port);
        assert_eq!(state.sandbox_devtools_port(), Some(port));
    }

    #[test]
    fn bridge_state_configures_preferences_and_fixes_zero_reported_port() {
        let mut state = DevtoolsBridgeState::new(41234);
        let mut prefs = Preferences::default();
        state.apply_preferences(&mut prefs);
        assert!(prefs.devtools_server_enabled);
        assert_eq!(prefs.devtools_server_listen_address, "127.0.0.1:41234");

        // `servo-devtools 0.9.0` reports port=0 when configured with `:0`; bridge preserves pre-probed port.
        let info = state.on_devtools_started(0, "ABCD123".to_owned());
        assert_eq!(info.host, "127.0.0.1");
        assert_eq!(info.port, 41234);
        assert_eq!(info.token, "ABCD123");
        assert_eq!(state.server_info(), Some(info));

        assert!(!state.is_devtools_enabled());
        state.set_devtools_enabled(true);
        assert!(state.is_devtools_enabled());
        assert!(state.devtools_enabled_flag().load(Ordering::Acquire));
    }

    #[test]
    fn element_picker_hover_rate_limiting_and_coalescing() {
        let mut state = DevtoolsBridgeState::new(9222);
        let tab = TabId::new();
        assert!(!state.is_element_picker_active(tab));
        state.set_element_picker_active(tab, true);
        assert!(state.is_element_picker_active(tab));

        let t0 = Instant::now();
        assert_eq!(
            state.schedule_pick_at(tab, 1, 10.0, 20.0, t0),
            PickDispatch::DispatchNow {
                request_id: 1,
                x: 10.0,
                y: 20.0
            }
        );

        // Rapid subsequent hover events while in-flight coalesce to latest coords.
        assert_eq!(
            state.schedule_pick_at(tab, 2, 15.0, 25.0, t0 + Duration::from_millis(4)),
            PickDispatch::Deferred
        );
        assert_eq!(
            state.schedule_pick_at(tab, 3, 50.0, 60.0, t0 + Duration::from_millis(8)),
            PickDispatch::Deferred
        );

        // Completing before 16 ms defers dispatch until cooldown elapses.
        assert_eq!(
            state.complete_pick(tab, t0 + Duration::from_millis(10)),
            None
        );
        assert!(state.next_hover_pick_delay(t0 + Duration::from_millis(10)).is_some());

        // Draining after >= 16 ms emits only the coalesced latest request_id=3.
        assert!(
            state
                .drain_ready_picks(t0 + Duration::from_millis(12))
                .is_empty()
        );
        let drained = state.drain_ready_picks(t0 + Duration::from_millis(16));
        assert_eq!(drained, vec![(tab, 3, 50.0, 60.0)]);

        // Deactivating cleans up per-tab state.
        state.set_element_picker_active(tab, false);
        assert!(!state.is_element_picker_active(tab));
    }

    #[test]
    fn picker_scripts_and_json_parser_handle_valid_and_null_payloads() {
        let suppress_on = build_picker_suppression_script(true);
        assert!(suppress_on.contains("ACTIVE = true"));
        assert!(suppress_on.contains("origPreventDefault"));
        let suppress_off = build_picker_suppression_script(false);
        assert!(suppress_off.contains("ACTIVE = false"));

        let script = build_pick_element_at_script(120.5, 240.25);
        assert!(script.contains("120.500"));
        assert!(script.contains("240.250"));
        assert!(script.contains("shadowRoot"));

        assert_eq!(parse_picked_element_json("null").unwrap(), None);
        assert_eq!(
            parse_picked_element_result(&JSValue::Null).unwrap(),
            None
        );

        let sample = r#"{
            "selector": "button#submit-btn.primary",
            "tag": "button",
            "id": "submit-btn",
            "classes": ["primary"],
            "bbox": { "x": 40.0, "y": 80.0, "width": 120.0, "height": 36.0 },
            "computed_styles": [["display", "inline-flex"], ["color", "rgb(255, 255, 255)"]],
            "outer_html_preview": "<button id=\"submit-btn\" class=\"primary\">Go</button>"
        }"#;
        let parsed = parse_picked_element_result(&JSValue::String(sample.to_owned()))
            .expect("parse valid JSValue")
            .expect("Some(PickedElementInfo)");
        assert_eq!(parsed.selector, "button#submit-btn.primary");
        assert_eq!(parsed.tag, "button");
        assert_eq!(parsed.id.as_deref(), Some("submit-btn"));
        assert_eq!(parsed.classes, vec!["primary"]);
        assert_eq!(parsed.bbox.width, 120.0);
        assert_eq!(parsed.computed_styles.len(), 2);
    }
}
