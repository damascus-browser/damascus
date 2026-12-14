//! Servo-side DOM, AccessKit Accessibility, Shadow DOM, Cross-Origin Iframe `[eN]`
//! Registry, Incremental Diff, and `wait_settled` Bridge (`dom_bridge.rs`).
//!
//! Designed as a standalone module wired into `servo_engine.rs` during M5 integration.

use accesskit_consumer::{NodeRef as ConsumerNode, Tree as ConsumerTree, TreeChangeHandler};
use browser_core::{
    AxNodeSnapshot, BoundingBox, ConsoleEntry, DomAxSnapshot, ElementAction, ElementRef,
    InterceptAction, NetworkInterceptRule, SetOfMarkLabel, SnapshotDiffOp, TabId,
    WaitSettledOptions,
};
use serde::Deserialize;
use serde_json::Value;
use servo::JSValue;
use servo::accesskit::{
    Node as AccessKitNode, NodeId as AccessKitNodeId, Role as AccessKitRole,
    TreeId, TreeInfo as AccessKitTree, TreeUpdate,
};
use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub const EME_MARKER_PREFIX: &str = "__RUST_BROWSER_EME__:";
pub const AUTOFILL_MARKER_PREFIX: &str = "__RUST_BROWSER_AUTOFILL__:";
pub const WEBAUTHN_MARKER_PREFIX: &str = "__RUST_BROWSER_WEBAUTHN__:";
pub const BRIDGE_MARKER_PREFIX: &str = "__RUST_BROWSER_BRIDGE__:";

const MAX_STORED_SNAPSHOTS: usize = 16;

/// Internal `UserScript` marker stripped in `EngineWebViewDelegate::show_console_message`
/// so internal bridge messages are never exposed via `EngineToShell::ConsoleLogged`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InternalConsoleMarker {
    Eme { nonce: String, payload: String },
    Autofill { nonce: String, payload: String },
    WebAuthn { nonce: String, payload: String },
    Bridge { nonce: String, payload: String },
    MalformedInternal,
}

/// Strips any internal `__RUST_BROWSER_*__:` console marker prefix.
///
/// Returns `Some(...)` for all internal markers (even malformed ones) so callers can
/// handle valid nonce-authenticated payloads and unconditionally suppress forwarding
/// internal markers to `ConsoleLogged`.
#[must_use]
pub fn strip_internal_console_marker(message: &str) -> Option<InternalConsoleMarker> {
    if let Some(rest) = message.strip_prefix(EME_MARKER_PREFIX) {
        return Some(match rest.split_once(':') {
            Some((nonce, payload)) => InternalConsoleMarker::Eme {
                nonce: nonce.to_owned(),
                payload: payload.to_owned(),
            },
            None => InternalConsoleMarker::MalformedInternal,
        });
    }
    if let Some(rest) = message.strip_prefix(AUTOFILL_MARKER_PREFIX) {
        return Some(match rest.split_once(':') {
            Some((nonce, payload)) => InternalConsoleMarker::Autofill {
                nonce: nonce.to_owned(),
                payload: payload.to_owned(),
            },
            None => InternalConsoleMarker::MalformedInternal,
        });
    }
    if let Some(rest) = message.strip_prefix(WEBAUTHN_MARKER_PREFIX) {
        return Some(match rest.split_once(':') {
            Some((nonce, payload)) => InternalConsoleMarker::WebAuthn {
                nonce: nonce.to_owned(),
                payload: payload.to_owned(),
            },
            None => InternalConsoleMarker::MalformedInternal,
        });
    }
    if let Some(rest) = message.strip_prefix(BRIDGE_MARKER_PREFIX) {
        return Some(match rest.split_once(':') {
            Some((nonce, payload)) => InternalConsoleMarker::Bridge {
                nonce: nonce.to_owned(),
                payload: payload.to_owned(),
            },
            None => InternalConsoleMarker::MalformedInternal,
        });
    }
    None
}

/// Converts a Servo console message into a [`ConsoleEntry`], returning `None` if it carries
/// an internal `__RUST_BROWSER_*__:` marker.
#[must_use]
pub fn console_entry_from_servo(
    tab_id: TabId,
    level: servo::ConsoleLogLevel,
    message: String,
) -> Option<ConsoleEntry> {
    if strip_internal_console_marker(&message).is_some() {
        return None;
    }
    let (level_str, is_exception) = map_console_level(level, &message);
    Some(ConsoleEntry {
        timestamp_ms: now_epoch_ms(),
        tab_id,
        level: level_str.to_owned(),
        message,
        source: None,
        line: None,
        is_exception,
    })
}

fn map_console_level(level: servo::ConsoleLogLevel, message: &str) -> (&'static str, bool) {
    match level {
        servo::ConsoleLogLevel::Error => {
            let exc = message.contains("Error:")
                || message.contains("Exception")
                || message.contains("Uncaught");
            ("error", exc)
        }
        servo::ConsoleLogLevel::Warn => ("warn", false),
        servo::ConsoleLogLevel::Info => ("info", false),
        servo::ConsoleLogLevel::Debug => ("debug", false),
        servo::ConsoleLogLevel::Trace => ("trace", false),
        servo::ConsoleLogLevel::Log
        | servo::ConsoleLogLevel::Dir
        | servo::ConsoleLogLevel::Table => ("log", false),
    }
}

struct NoOpTreeChangeHandler;

impl TreeChangeHandler for NoOpTreeChangeHandler {
    fn node_added(&mut self, _: &ConsumerNode) {}
    fn node_updated(&mut self, _: &ConsumerNode, _: &ConsumerNode) {}
    fn focus_moved(&mut self, _: Option<&ConsumerNode>, _: Option<&ConsumerNode>) {}
    fn node_removed(&mut self, _: &ConsumerNode) {}
}

/// Per-tab DOM/AccessKit snapshot, `[eN]` ref registry, and network intercept state.
pub struct DomBridgeState {
    pub bridge_nonce: String,
    pub accessibility_active: bool,
    next_snapshot_id: u64,
    generation: u64,
    prev_snapshots: HashMap<u64, DomAxSnapshot>,
    snapshot_order: VecDeque<u64>,
    last_snapshot_id: Option<u64>,
    last_refs: Vec<ElementRef>,
    accesskit_tree: Option<ConsumerTree>,
    accesskit_updates_seen: u64,
    network_intercepts: Vec<NetworkInterceptRule>,
}

impl std::fmt::Debug for DomBridgeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomBridgeState")
            .field("accessibility_active", &self.accessibility_active)
            .field("next_snapshot_id", &self.next_snapshot_id)
            .field("generation", &self.generation)
            .field("stored_snapshots", &self.prev_snapshots.len())
            .field("last_refs", &self.last_refs.len())
            .field("accesskit_updates_seen", &self.accesskit_updates_seen)
            .field("network_intercepts", &self.network_intercepts.len())
            .finish()
    }
}

impl DomBridgeState {
    /// Creates a new per-tab [`DomBridgeState`] bound to `bridge_nonce`.
    #[must_use]
    pub fn new(bridge_nonce: impl Into<String>) -> Self {
        Self {
            bridge_nonce: bridge_nonce.into(),
            accessibility_active: false,
            next_snapshot_id: 1,
            generation: 0,
            prev_snapshots: HashMap::new(),
            snapshot_order: VecDeque::new(),
            last_snapshot_id: None,
            last_refs: Vec::new(),
            accesskit_tree: None,
            accesskit_updates_seen: 0,
            network_intercepts: Vec::new(),
        }
    }

    /// Consumes a `TreeUpdate` from `WebViewDelegate::notify_accessibility_tree_update`
    /// into the per-tab `accesskit_consumer::Tree`.
    ///
    /// Isolates `accesskit_consumer` invariant assertions so malformed or out-of-order updates
    /// emitted during navigation/teardown reset the cached AX tree instead of crashing `servo-host`.
    pub fn push_accesskit_update(&mut self, update: TreeUpdate) {
        self.accesskit_updates_seen = self.accesskit_updates_seen.saturating_add(1);

        if let Some(tree) = self.accesskit_tree.as_mut() {
            let applied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tree.update_and_process_changes(update, &mut NoOpTreeChangeHandler);
            }));
            if applied.is_err() {
                tracing::warn!(
                    "accesskit_consumer rejected TreeUpdate; resetting per-tab AX tree"
                );
                self.accesskit_tree = None;
            }
            return;
        }

        if update.tree.is_none() {
            return;
        }

        if update.tree_id == TreeId::ROOT {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                ConsumerTree::new(update, true)
            })) {
                Ok(tree) => self.accesskit_tree = Some(tree),
                Err(_) => {
                    tracing::warn!("accesskit_consumer rejected initial ROOT TreeUpdate");
                    self.accesskit_tree = None;
                }
            }
            return;
        }

        // Servo emits WebView subtrees with a non-ROOT `TreeId`. Graft them onto a
        // synthetic `TreeId::ROOT` container with initial focus on `root_id`, then
        // move focus to `graft_id` only after the subtree is populated (matching
        // `servo/tests/accessibility.rs` and satisfying `accesskit_consumer`).
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let subtree_id = update.tree_id;
            let root_id = AccessKitNodeId(0);
            let graft_id = AccessKitNodeId(1);
            let mut root_node = AccessKitNode::new(AccessKitRole::GenericContainer);
            root_node.set_children(vec![graft_id]);
            let mut graft_node = AccessKitNode::new(AccessKitRole::GenericContainer);
            graft_node.set_tree_id(subtree_id);
            let root_tree = AccessKitTree::new(root_id);
            let root_update = TreeUpdate {
                nodes: vec![(root_id, root_node), (graft_id, graft_node)],
                tree: Some(root_tree.clone()),
                tree_id: TreeId::ROOT,
                focus: root_id,
            };

            let mut tree = ConsumerTree::new(root_update, true);
            tree.update_and_process_changes(update, &mut NoOpTreeChangeHandler);
            let focus_update = TreeUpdate {
                nodes: Vec::new(),
                tree: Some(root_tree),
                tree_id: TreeId::ROOT,
                focus: graft_id,
            };
            tree.update_and_process_changes(focus_update, &mut NoOpTreeChangeHandler);
            tree
        }));
        match built {
            Ok(tree) => self.accesskit_tree = Some(tree),
            Err(_) => {
                tracing::warn!("accesskit_consumer rejected grafted subtree TreeUpdate");
                self.accesskit_tree = None;
            }
        }
    }

    /// Returns the number of AccessKit updates applied to this tab.
    #[must_use]
    pub const fn accesskit_updates_seen(&self) -> u64 {
        self.accesskit_updates_seen
    }

    /// Converts the live `accesskit_consumer::Tree` (if hydrated) into [`AxNodeSnapshot`].
    #[must_use]
    pub fn accesskit_root_snapshot(&self) -> Option<AxNodeSnapshot> {
        let tree = self.accesskit_tree.as_ref()?;
        let root = tree.state().root();
        Some(convert_accesskit_node(root, 0))
    }

    /// Updates synchronous network intercept rules for `handle_load_web_resource`.
    pub fn set_network_intercepts(&mut self, rules: Vec<NetworkInterceptRule>) {
        self.network_intercepts = rules;
    }

    /// Evaluates `url` against active [`NetworkInterceptRule`]s.
    #[must_use]
    pub fn match_network_intercept(&self, url: &str) -> Option<InterceptAction> {
        match_network_intercept_rules(&self.network_intercepts, url)
    }

    /// Resolves an indexed `[eN]` element reference from the latest snapshot.
    #[must_use]
    pub fn resolve_element_ref(&self, ref_id: &str, frame_path: &[u32]) -> Option<&ElementRef> {
        if frame_path.is_empty() {
            return self.last_refs.iter().find(|r| r.ref_id == ref_id);
        }
        self.last_refs
            .iter()
            .find(|r| r.ref_id == ref_id && r.frame_path == frame_path)
            .or_else(|| self.last_refs.iter().find(|r| r.ref_id == ref_id))
    }

    /// Finalizes a DOM + AccessKit snapshot from JS bridge JSON, assigns/records `[eN]` refs,
    /// and optionally computes incremental [`SnapshotDiffOp`] against `prev_snapshot_id`.
    pub fn finalize_snapshot(
        &mut self,
        raw_json: &str,
        fallback_url: &str,
        fallback_title: &str,
        include_dom: bool,
        include_ax: bool,
        prev_snapshot_id: Option<u64>,
    ) -> DomAxSnapshot {
        let parsed: RawDomBridgePayload = serde_json::from_str(raw_json).unwrap_or_default();
        let snapshot_id = self.next_snapshot_id;
        self.next_snapshot_id = self.next_snapshot_id.saturating_add(1);
        self.generation = self.generation.saturating_add(1);

        let url = if parsed.url.is_empty() {
            fallback_url.to_owned()
        } else {
            parsed.url
        };
        let title = if parsed.title.is_empty() {
            fallback_title.to_owned()
        } else {
            parsed.title
        };

        let mut refs = parsed.refs;
        for (idx, item) in refs.iter_mut().enumerate() {
            if item.ref_id.is_empty() {
                item.ref_id = format!("e{}", idx + 1);
            }
        }
        self.last_refs = refs.clone();

        let dom_root = if include_dom { parsed.root } else { None };
        let ax_root = if include_ax {
            self.accesskit_root_snapshot()
        } else {
            None
        };

        let fused_root = fuse_dom_and_ax_trees(dom_root, ax_root, &refs);

        let full_snapshot = DomAxSnapshot {
            snapshot_id,
            generation: self.generation,
            url: url.clone(),
            title: title.clone(),
            is_diff: false,
            root: fused_root.clone(),
            diff_ops: Vec::new(),
            refs: refs.clone(),
        };

        let diff_target = prev_snapshot_id.or(None);
        let diff_ops = diff_target
            .and_then(|id| self.prev_snapshots.get(&id))
            .and_then(|prev| {
                fused_root
                    .as_ref()
                    .and_then(|curr_root| prev.root.as_ref().map(|p| compute_snapshot_diff(p, curr_root)))
            });

        self.store_snapshot(full_snapshot.clone());

        if let Some(ops) = diff_ops {
            DomAxSnapshot {
                snapshot_id,
                generation: self.generation,
                url,
                title,
                is_diff: true,
                root: None,
                diff_ops: ops,
                refs,
            }
        } else {
            full_snapshot
        }
    }

    /// Returns the most recent `snapshot_id` recorded for this tab.
    #[must_use]
    pub const fn last_snapshot_id(&self) -> Option<u64> {
        self.last_snapshot_id
    }

    fn store_snapshot(&mut self, snapshot: DomAxSnapshot) {
        let id = snapshot.snapshot_id;
        self.last_snapshot_id = Some(id);
        self.prev_snapshots.insert(id, snapshot);
        self.snapshot_order.push_back(id);
        while self.snapshot_order.len() > MAX_STORED_SNAPSHOTS {
            if let Some(oldest) = self.snapshot_order.pop_front() {
                self.prev_snapshots.remove(&oldest);
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawDomBridgePayload {
    #[serde(default)]
    url: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    refs: Vec<ElementRef>,
    #[serde(default)]
    root: Option<AxNodeSnapshot>,
}

/// Converts a `Vec<ElementRef>` into compositor-native [`SetOfMarkLabel`] pills.
#[must_use]
pub fn build_set_of_mark_labels(refs: &[ElementRef]) -> Vec<SetOfMarkLabel> {
    refs.iter()
        .filter(|r| r.visible && r.interactive && r.bbox.is_valid() && r.bbox.width > 0.0 && r.bbox.height > 0.0)
        .map(|r| SetOfMarkLabel {
            ref_id: r.ref_id.clone(),
            bbox: r.bbox,
            role: r.role.clone(),
            label: if r.name.is_empty() {
                r.ref_id.clone()
            } else {
                format!("[{}] {}", r.ref_id, r.name)
            },
        })
        .collect()
}

/// Computes incremental [`SnapshotDiffOp`] deltas between two [`AxNodeSnapshot`] trees.
#[must_use]
pub fn compute_snapshot_diff(prev: &AxNodeSnapshot, curr: &AxNodeSnapshot) -> Vec<SnapshotDiffOp> {
    let mut prev_map: HashMap<&str, (&AxNodeSnapshot, Option<&str>)> = HashMap::new();
    let mut curr_map: HashMap<&str, (&AxNodeSnapshot, Option<&str>)> = HashMap::new();
    index_ax_tree(prev, None, &mut prev_map);
    index_ax_tree(curr, None, &mut curr_map);

    let mut ops = Vec::new();
    let mut prev_keys: Vec<&str> = prev_map.keys().copied().collect();
    prev_keys.sort_unstable();
    for key in prev_keys {
        if !curr_map.contains_key(key) {
            ops.push(SnapshotDiffOp::Removed {
                node_key: key.to_owned(),
            });
        }
    }

    collect_added_and_changed(curr, None, &prev_map, &mut ops);
    ops
}

fn index_ax_tree<'a>(
    node: &'a AxNodeSnapshot,
    parent_key: Option<&'a str>,
    out: &mut HashMap<&'a str, (&'a AxNodeSnapshot, Option<&'a str>)>,
) {
    out.insert(node.node_key.as_str(), (node, parent_key));
    for child in &node.children {
        index_ax_tree(child, Some(node.node_key.as_str()), out);
    }
}

fn collect_added_and_changed(
    node: &AxNodeSnapshot,
    parent_key: Option<&str>,
    prev_map: &HashMap<&str, (&AxNodeSnapshot, Option<&str>)>,
    ops: &mut Vec<SnapshotDiffOp>,
) {
    match prev_map.get(node.node_key.as_str()) {
        None => {
            ops.push(SnapshotDiffOp::Added {
                parent_key: parent_key.unwrap_or("root").to_owned(),
                node: node.clone(),
            });
        }
        Some((old, _)) => {
            let name_changed = old.name != node.name;
            let value_changed = old.value != node.value;
            let states_changed = old.states != node.states;
            let bbox_changed = old.bbox != node.bbox;
            if name_changed || value_changed || states_changed || bbox_changed {
                ops.push(SnapshotDiffOp::Changed {
                    node_key: node.node_key.clone(),
                    name: name_changed.then(|| node.name.clone()),
                    value: value_changed.then(|| node.value.clone()).flatten(),
                    states: states_changed.then(|| node.states.clone()),
                    bbox: bbox_changed.then_some(node.bbox).flatten(),
                });
            }
            for child in &node.children {
                collect_added_and_changed(child, Some(node.node_key.as_str()), prev_map, ops);
            }
        }
    }
}

fn convert_accesskit_node(node: ConsumerNode<'_>, depth: usize) -> AxNodeSnapshot {
    let (local_id, _) = node.locate();
    let mut states = Vec::new();
    if node.is_focused() {
        states.push("focused".to_owned());
    }
    if node.is_disabled() {
        states.push("disabled".to_owned());
    }
    if node.is_hidden() {
        states.push("hidden".to_owned());
    }
    if node.is_selected() == Some(true) {
        states.push("selected".to_owned());
    }
    if let Some(toggled) = node.toggled() {
        states.push(format!("toggled:{toggled:?}").to_ascii_lowercase());
    }

    let bbox = node.bounding_box().map(|r| BoundingBox {
        x: r.x0 as f32,
        y: r.y0 as f32,
        width: (r.x1 - r.x0).max(0.0) as f32,
        height: (r.y1 - r.y0).max(0.0) as f32,
    });

    let children = if depth < 48 {
        node.children()
            .map(|c| convert_accesskit_node(c, depth + 1))
            .collect()
    } else {
        Vec::new()
    };

    AxNodeSnapshot {
        ref_id: None,
        node_key: format!("ax:{}", local_id.0),
        role: format!("{:?}", node.role()),
        name: node.label().unwrap_or_default(),
        value: node.value(),
        states,
        bbox,
        children,
    }
}

fn fuse_dom_and_ax_trees(
    dom_root: Option<AxNodeSnapshot>,
    ax_root: Option<AxNodeSnapshot>,
    refs: &[ElementRef],
) -> Option<AxNodeSnapshot> {
    let ref_index = build_ref_index(refs);
    match (dom_root, ax_root) {
        (Some(mut dom), Some(mut ax)) => {
            // Enrich DOM nodes with AccessKit states/bounds in O(N + M) and attach [eN] refs in O(N + R).
            {
                let ax_index = AxLookupIndex::build(&ax);
                enrich_dom_from_ax(&mut dom, &ax_index);
            }
            attach_ref_ids(&mut dom, &ref_index);
            attach_ref_ids(&mut ax, &ref_index);
            if dom.children.is_empty() && !ax.children.is_empty() {
                return Some(ax);
            }
            Some(dom)
        }
        (Some(mut dom), None) => {
            attach_ref_ids(&mut dom, &ref_index);
            Some(dom)
        }
        (None, Some(mut ax)) => {
            attach_ref_ids(&mut ax, &ref_index);
            Some(ax)
        }
        (None, None) => None,
    }
}

struct AxLookupIndex<'a> {
    by_key: HashMap<&'a str, &'a AxNodeSnapshot>,
    by_role_name: HashMap<(String, &'a str), &'a AxNodeSnapshot>,
}

impl<'a> AxLookupIndex<'a> {
    fn build(root: &'a AxNodeSnapshot) -> Self {
        let mut idx = Self {
            by_key: HashMap::new(),
            by_role_name: HashMap::new(),
        };
        idx.insert_subtree(root);
        idx
    }

    fn insert_subtree(&mut self, node: &'a AxNodeSnapshot) {
        if !node.node_key.is_empty() {
            self.by_key.entry(node.node_key.as_str()).or_insert(node);
        }
        if !node.name.is_empty() {
            self.by_role_name
                .entry((node.role.to_ascii_lowercase(), node.name.as_str()))
                .or_insert(node);
        }
        for child in &node.children {
            self.insert_subtree(child);
        }
    }

    fn find(&self, dom_node: &AxNodeSnapshot) -> Option<&'a AxNodeSnapshot> {
        if !dom_node.node_key.is_empty()
            && let Some(&matched) = self.by_key.get(dom_node.node_key.as_str())
        {
            return Some(matched);
        }
        if !dom_node.name.is_empty() {
            return self
                .by_role_name
                .get(&(dom_node.role.to_ascii_lowercase(), dom_node.name.as_str()))
                .copied();
        }
        None
    }
}

fn enrich_dom_from_ax(dom_node: &mut AxNodeSnapshot, ax_index: &AxLookupIndex<'_>) {
    if let Some(ax_match) = ax_index.find(dom_node) {
        for st in &ax_match.states {
            if !dom_node.states.contains(st) {
                dom_node.states.push(st.clone());
            }
        }
        if dom_node.bbox.is_none() {
            dom_node.bbox = ax_match.bbox;
        }
        if dom_node.value.is_none() {
            dom_node.value.clone_from(&ax_match.value);
        }
    }
    for child in &mut dom_node.children {
        enrich_dom_from_ax(child, ax_index);
    }
}

fn build_ref_index(refs: &[ElementRef]) -> HashMap<(String, &str), &str> {
    let mut index = HashMap::with_capacity(refs.len());
    for r in refs {
        if !r.name.is_empty() {
            index
                .entry((r.role.to_ascii_lowercase(), r.name.as_str()))
                .or_insert(r.ref_id.as_str());
        }
    }
    index
}

fn attach_ref_ids(node: &mut AxNodeSnapshot, ref_index: &HashMap<(String, &str), &str>) {
    if node.ref_id.is_none()
        && !node.name.is_empty()
        && let Some(&matched_id) =
            ref_index.get(&(node.role.to_ascii_lowercase(), node.name.as_str()))
    {
        node.ref_id = Some(matched_id.to_owned());
    }
    for child in &mut node.children {
        attach_ref_ids(child, ref_index);
    }
}

/// Builds the hardened per-tab `UserScript` injected into every document (including Shadow DOM
/// and cross-origin `<iframe>`s) at `HTMLHeadElement` initialization before page scripts run.
///
/// Captures built-in intrinsics (`console.debug`, `JSON.stringify`, `window.postMessage`,
/// `MutationObserver`, `fetch`, `XMLHttpRequest`, `HTMLInputElement.prototype.value`) so untrusted
/// page scripts cannot spoof or hijack bridge telemetry.
#[must_use]
pub fn build_dom_bridge_userscript(bridge_nonce: &str) -> String {
    let nonce_json = serde_json::to_string(bridge_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "(() => {{\
            if (typeof window === 'undefined' || window.__rustBrowserBridge) return;\
            const NONCE = {nonce_json};\
            const origConsoleDebug = (typeof console !== 'undefined' && typeof console.debug === 'function')\
                ? console.debug.bind(console) : (() => {{}});\
            const origJsonStringify = JSON.stringify;\
            const origJsonParse = JSON.parse;\
            const origPostMessage = typeof window.postMessage === 'function' ? window.postMessage.bind(window) : (() => {{}});\
            const origAddEventListener = typeof window.addEventListener === 'function' ? window.addEventListener.bind(window) : (() => {{}});\
            const origSetTimeout = typeof window.setTimeout === 'function' ? window.setTimeout.bind(window) : ((fn) => fn());\
            const origClearTimeout = typeof window.clearTimeout === 'function' ? window.clearTimeout.bind(window) : (() => {{}});\
            const origMutationObserver = typeof MutationObserver !== 'undefined' ? MutationObserver : null;\
            const origNow = () => Date.now();\
            const origInputValueDesc = typeof HTMLInputElement !== 'undefined' ? Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value') : null;\
            const origTextAreaValueDesc = typeof HTMLTextAreaElement !== 'undefined' ? Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value') : null;\
            const origSelectValueDesc = typeof HTMLSelectElement !== 'undefined' ? Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value') : null;\
            let inflightRequests = 0;\
            let lastMutationMs = origNow();\
            let lastNetworkMs = origNow();\
            let networkHooksInstalled = false;\
            let obs = null;\
            let obsAttached = false;\
            let obsDisconnectTimer = null;\
            let lastWaitProbeMs = 0;\
            const disconnectMutationObserver = () => {{\
                if (obsDisconnectTimer !== null) {{\
                    try {{ origClearTimeout(obsDisconnectTimer); }} catch (_) {{}}\
                    obsDisconnectTimer = null;\
                }}\
                if (obs && obsAttached) {{\
                    try {{ obs.disconnect(); }} catch (_) {{}}\
                    obsAttached = false;\
                }}\
            }};\
            const ensureMutationObserver = () => {{\
                if (!origMutationObserver) return;\
                lastWaitProbeMs = origNow();\
                if (!obsAttached) {{\
                    try {{\
                        if (!obs) obs = new origMutationObserver(() => {{ lastMutationMs = origNow(); }});\
                        const target = document.documentElement || document;\
                        if (target) {{\
                            obs.observe(target, {{ childList: true, subtree: true, attributes: true, characterData: true }});\
                            obsAttached = true;\
                        }}\
                    }} catch (_) {{}}\
                }}\
                if (obsDisconnectTimer !== null) {{\
                    try {{ origClearTimeout(obsDisconnectTimer); }} catch (_) {{}}\
                    obsDisconnectTimer = null;\
                }}\
                obsDisconnectTimer = origSetTimeout(() => {{\
                    obsDisconnectTimer = null;\
                    if (obs && obsAttached && origNow() - lastWaitProbeMs >= 350) {{\
                        try {{ obs.disconnect(); }} catch (_) {{}}\
                        obsAttached = false;\
                    }}\
                }}, 375);\
            }};\
            const ensureWaitSettledHooks = () => {{\
                if (!networkHooksInstalled) {{\
                    networkHooksInstalled = true;\
                    if (typeof window.fetch === 'function') {{\
                        const origFetch = window.fetch.bind(window);\
                        window.fetch = function() {{\
                            inflightRequests++;\
                            lastNetworkMs = origNow();\
                            return origFetch.apply(window, arguments).finally(() => {{\
                                inflightRequests = Math.max(0, inflightRequests - 1);\
                                lastNetworkMs = origNow();\
                            }});\
                        }};\
                    }}\
                    if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {{\
                        const origSend = XMLHttpRequest.prototype.send;\
                        XMLHttpRequest.prototype.send = function() {{\
                            inflightRequests++;\
                            lastNetworkMs = origNow();\
                            const done = () => {{\
                                inflightRequests = Math.max(0, inflightRequests - 1);\
                                lastNetworkMs = origNow();\
                            }};\
                            try {{ this.addEventListener('loadend', done, {{ once: true }}); }} catch (_) {{}}\
                            return origSend.apply(this, arguments);\
                        }};\
                    }}\
                }}\
                ensureMutationObserver();\
            }};\
            const refMap = new Map();\
            const remoteRefMap = new Map();\
            let docIframeElements = [];\
            const docRemoteFrameWindows = new Map();\
            const safeElementValue = (el) => {{\
                const tag = (el.tagName || '').toLowerCase();\
                if (tag === 'input') {{\
                    const t = ((el.getAttribute && el.getAttribute('type')) || el.type || '').toLowerCase();\
                    if (t === 'password') {{\
                        return (typeof el.value === 'string' && el.value.length > 0) ? '••••••••' : null;\
                    }}\
                }}\
                return typeof el.value === 'string' ? el.value : null;\
            }};\
            const isInteractive = (el) => {{\
                if (!el || el.nodeType !== 1) return false;\
                const tag = (el.tagName || '').toLowerCase();\
                if (['a', 'button', 'input', 'select', 'textarea', 'summary', 'details'].includes(tag)) return true;\
                if (el.isContentEditable) return true;\
                const role = (el.getAttribute && el.getAttribute('role')) || '';\
                if (['button', 'link', 'textbox', 'checkbox', 'radio', 'combobox', 'menuitem', 'tab', 'switch', 'option'].includes(role.toLowerCase())) return true;\
                const ti = el.getAttribute && el.getAttribute('tabindex');\
                return ti !== null && ti !== '-1';\
            }};\
            const inferRole = (el) => {{\
                const explicit = el.getAttribute && el.getAttribute('role');\
                if (explicit) return explicit;\
                const tag = (el.tagName || '').toLowerCase();\
                if (tag === 'a') return 'link';\
                if (tag === 'button') return 'button';\
                if (tag === 'select') return 'combobox';\
                if (tag === 'textarea') return 'textbox';\
                if (tag === 'input') {{\
                    const t = (el.type || 'text').toLowerCase();\
                    if (t === 'checkbox') return 'checkbox';\
                    if (t === 'radio') return 'radio';\
                    if (t === 'submit' || t === 'button' || t === 'reset') return 'button';\
                    return 'textbox';\
                }}\
                if (tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'h4' || tag === 'h5' || tag === 'h6') return 'heading';\
                return tag || 'generic';\
            }};\
            const inferName = (el) => {{\
                const aria = el.getAttribute && (el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('placeholder') || el.getAttribute('alt'));\
                if (aria && aria.trim()) return aria.trim().slice(0, 160);\
                const txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();\
                return txt.slice(0, 160);\
            }};\
            const isVisible = (el) => {{\
                try {{\
                    const r = el.getBoundingClientRect();\
                    const st = window.getComputedStyle(el);\
                    return st && st.display !== 'none' && st.visibility !== 'hidden' && r.width > 0 && r.height > 0;\
                }} catch (_) {{ return true; }}\
            }};\
            const collectLocal = (rootNode, framePath, offsetX, offsetY, inShadow, state) => {{\
                const childrenOut = [];\
                const walkChildren = (parentNode, shadowFlag) => {{\
                    const nodes = parentNode.children || [];\
                    for (let i = 0; i < nodes.length; i++) {{\
                        const el = nodes[i];\
                        const tag = (el.tagName || '').toLowerCase();\
                        if (tag === 'script' || tag === 'style' || tag === 'noscript') continue;\
                        const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : {{ left: 0, top: 0, width: 0, height: 0 }};\
                        const bbox = {{ x: rect.left + offsetX, y: rect.top + offsetY, width: Math.max(0, rect.width), height: Math.max(0, rect.height) }};\
                        const inter = isInteractive(el);\
                        let refId = null;\
                        const nodeKey = 'dom:' + framePath.join('.') + ':' + (++state.keyCounter);\
                        if (inter || tag === 'iframe') {{\
                            refId = 'e' + (++state.refCounter);\
                            const key = framePath.join(',') + ':' + refId;\
                            refMap.set(key, el);\
                            refMap.set(refId, el);\
                            state.refs.push({{\
                                ref_id: refId,\
                                frame_path: framePath.slice(),\
                                backend_node_id: state.keyCounter,\
                                tag,\
                                role: inferRole(el),\
                                name: inferName(el),\
                                value: safeElementValue(el),\
                                bbox,\
                                interactive: inter,\
                                in_shadow_dom: shadowFlag,\
                                visible: isVisible(el),\
                            }});\
                        }}\
                        const subChildren = [];\
                        if (el.shadowRoot) {{\
                            const sh = collectLocal(el.shadowRoot, framePath, offsetX, offsetY, true, state);\
                            for (const c of sh.children) subChildren.push(c);\
                        }}\
                        if (tag === 'iframe') {{\
                            const childIdx = state.iframeCounter++;\
                            state.iframeElements[childIdx] = el;\
                            const childPath = framePath.concat([childIdx]);\
                            try {{\
                                const cdoc = el.contentDocument;\
                                if (cdoc && cdoc.documentElement) {{\
                                    const sub = collectLocal(cdoc.documentElement, childPath, bbox.x, bbox.y, false, state);\
                                    for (const c of sub.children) subChildren.push(c);\
                                }} else if (el.contentWindow) {{\
                                    docRemoteFrameWindows.set(childPath.join(','), el.contentWindow);\
                                    state.remoteIframes.push({{ win: el.contentWindow, framePath: childPath, offsetX: bbox.x, offsetY: bbox.y }});\
                                }}\
                            }} catch (_) {{\
                                if (el.contentWindow) {{\
                                    docRemoteFrameWindows.set(childPath.join(','), el.contentWindow);\
                                    state.remoteIframes.push({{ win: el.contentWindow, framePath: childPath, offsetX: bbox.x, offsetY: bbox.y }});\
                                }}\
                            }}\
                        }}\
                        const nested = walkChildren(el, shadowFlag);\
                        for (const c of nested) subChildren.push(c);\
                        if (refId || subChildren.length > 0 || ['main','nav','header','footer','section','article','form','h1','h2','h3'].includes(tag)) {{\
                            childrenOut.push({{\
                                ref_id: refId,\
                                node_key: nodeKey,\
                                role: inferRole(el),\
                                name: inferName(el),\
                                value: safeElementValue(el),\
                                states: el.disabled ? ['disabled'] : [],\
                                bbox,\
                                children: subChildren,\
                            }});\
                        }}\
                    }}\
                    return childrenOut;\
                }};\
                const children = walkChildren(rootNode, inShadow);\
                return {{ children }};\
            }};\
            const pendingRemote = new Map();\
            let msgSeq = 1;\
            const collectRemoteTrees = (state) => {{\
                const remotePromises = state.remoteIframes.map((item) => new Promise((resolve) => {{\
                    const reqId = 'r' + (msgSeq++);\
                    pendingRemote.set(reqId, resolve);\
                    origSetTimeout(() => {{ if (pendingRemote.delete(reqId)) resolve({{ refs: [], children: [] }}); }}, 220);\
                    try {{\
                        item.win.postMessage({{ __rustBrowserBridge: true, nonce: NONCE, cmd: 'collectRefs', reqId, framePath: item.framePath, offsetX: item.offsetX, offsetY: item.offsetY }}, '*');\
                    }} catch (_) {{ pendingRemote.delete(reqId); resolve({{ refs: [], children: [] }}); }}\
                }}));\
                return Promise.all(remotePromises);\
            }};\
            const remapTreeRefs = (nodes, idMap) => {{\
                if (!Array.isArray(nodes)) return;\
                for (const n of nodes) {{\
                    if (n && n.ref_id && idMap.has(n.ref_id)) {{\
                        n.ref_id = idMap.get(n.ref_id);\
                    }}\
                    if (n && Array.isArray(n.children)) {{\
                        remapTreeRefs(n.children, idMap);\
                    }}\
                }}\
            }};\
            const mergeRemoteResults = (remotes, state, tree) => {{\
                for (const r of remotes) {{\
                    const idMap = new Map();\
                    if (Array.isArray(r.refs)) {{\
                        for (const item of r.refs) {{\
                            const origChildRefId = item.ref_id;\
                            const newGlobalRefId = 'e' + (++state.refCounter);\
                            if (origChildRefId) {{\
                                idMap.set(origChildRefId, newGlobalRefId);\
                                remoteRefMap.set(newGlobalRefId, {{\
                                    framePath: Array.isArray(item.frame_path) ? item.frame_path.slice() : [],\
                                    localRefId: origChildRefId,\
                                }});\
                            }}\
                            item.ref_id = newGlobalRefId;\
                            state.refs.push(item);\
                        }}\
                    }}\
                    if (Array.isArray(r.children)) {{\
                        remapTreeRefs(r.children, idMap);\
                        for (const ch of r.children) tree.children.push(ch);\
                    }}\
                }}\
            }};\
            origAddEventListener('message', (ev) => {{\
                const d = ev && ev.data;\
                if (!d || d.__rustBrowserBridge !== true || d.nonce !== NONCE) return;\
                if (d.cmd === 'collectRefsReply' && pendingRemote.has(d.reqId)) {{\
                    const resolver = pendingRemote.get(d.reqId);\
                    pendingRemote.delete(d.reqId);\
                    resolver(d.payload || {{ refs: [], children: [] }});\
                    return;\
                }}\
                if (d.cmd === 'actReply' && pendingRemote.has(d.reqId)) {{\
                    const resolver = pendingRemote.get(d.reqId);\
                    pendingRemote.delete(d.reqId);\
                    resolver(d.payload || {{ ok: false, error: 'empty reply' }});\
                    return;\
                }}\
                if (d.cmd === 'collectRefs') {{\
                    refMap.clear();\
                    remoteRefMap.clear();\
                    docRemoteFrameWindows.clear();\
                    const state = {{ refCounter: 0, keyCounter: 0, iframeCounter: 0, iframeElements: [], refs: [], remoteIframes: [] }};\
                    const rootEl = document.documentElement || document.body;\
                    const tree = rootEl ? collectLocal(rootEl, d.framePath || [], d.offsetX || 0, d.offsetY || 0, false, state) : {{ children: [] }};\
                    docIframeElements = state.iframeElements;\
                    const replyWin = ev.source;\
                    collectRemoteTrees(state).then((remotes) => {{\
                        mergeRemoteResults(remotes, state, tree);\
                        if (replyWin) {{\
                            replyWin.postMessage({{ __rustBrowserBridge: true, nonce: NONCE, cmd: 'collectRefsReply', reqId: d.reqId, payload: {{ refs: state.refs, children: tree.children }} }}, '*');\
                        }}\
                    }});\
                    return;\
                }}\
                if (d.cmd === 'actOnRef') {{\
                    const replyWin = ev.source;\
                    dispatchActOnRef(d.refId, d.framePath || [], d.action).then((res) => {{\
                        if (replyWin) {{\
                            replyWin.postMessage({{ __rustBrowserBridge: true, nonce: NONCE, cmd: 'actReply', reqId: d.reqId, payload: res }}, '*');\
                        }}\
                    }});\
                }}\
            }});\
            const setInputVal = (el, val) => {{\
                const tag = (el.tagName || '').toLowerCase();\
                if (tag === 'input' && origInputValueDesc && origInputValueDesc.set) origInputValueDesc.set.call(el, val);\
                else if (tag === 'textarea' && origTextAreaValueDesc && origTextAreaValueDesc.set) origTextAreaValueDesc.set.call(el, val);\
                else if (tag === 'select' && origSelectValueDesc && origSelectValueDesc.set) origSelectValueDesc.set.call(el, val);\
                else el.value = val;\
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));\
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));\
            }};\
            const executeLocalAct = (refId, framePath, action) => {{\
                const key = framePath.join(',') + ':' + refId;\
                const el = refMap.get(key) || refMap.get(refId) || Array.from(refMap.entries()).find(([k]) => k.endsWith(':' + refId))?.[1];\
                if (!el) return {{ ok: false, error: 'element ref not found: ' + refId }};\
                try {{\
                    const kind = typeof action === 'string' ? action : Object.keys(action)[0];\
                    const payload = typeof action === 'object' ? action[kind] : null;\
                    if (kind === 'ScrollIntoView' && el.scrollIntoView) {{ el.scrollIntoView({{ block: 'center', inline: 'nearest' }}); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Focus' && el.focus) {{ el.focus(); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Hover') {{ el.dispatchEvent(new MouseEvent('mouseover', {{ bubbles: true }})); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Click') {{ if (el.focus) el.focus(); el.click(); return {{ ok: true, error: null }}; }}\
                    if (kind === 'DoubleClick') {{ el.dispatchEvent(new MouseEvent('dblclick', {{ bubbles: true }})); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Fill') {{ if (el.focus) el.focus(); const nextVal = (payload && payload.clear_first === false && typeof el.value === 'string') ? (el.value + (payload.text || '')) : ((payload && payload.text) || ''); setInputVal(el, nextVal); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Type') {{ if (el.focus) el.focus(); const cur = typeof el.value === 'string' ? el.value : ''; setInputVal(el, cur + ((payload && payload.text) || '')); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Select') {{ setInputVal(el, (payload && payload.value) || ''); return {{ ok: true, error: null }}; }}\
                    if (kind === 'Press') {{ const k = (payload && payload.key) || 'Enter'; const m = (payload && payload.modifiers) || {{}}; const evOpts = {{ key: k, shiftKey: !!m.shift, ctrlKey: !!m.control, altKey: !!m.alt, metaKey: !!m.platform, bubbles: true }}; el.dispatchEvent(new KeyboardEvent('keydown', evOpts)); el.dispatchEvent(new KeyboardEvent('keyup', evOpts)); if (k === 'Enter' && el.form && typeof el.form.requestSubmit === 'function') el.form.requestSubmit(); return {{ ok: true, error: null }}; }}\
                    return {{ ok: false, error: 'unsupported action ' + kind }};\
                }} catch (err) {{\
                    return {{ ok: false, error: String(err) }};\
                }}\
            }};\
            const dispatchActOnRef = (refId, framePath, action) => {{\
                const remote = remoteRefMap.get(refId);\
                const targetRefId = remote ? remote.localRefId : refId;\
                const effectivePath = (Array.isArray(framePath) && framePath.length > 0) ? framePath : (remote ? remote.framePath : []);\
                if (!Array.isArray(effectivePath) || effectivePath.length === 0) {{\
                    return Promise.resolve(executeLocalAct(targetRefId, [], action));\
                }}\
                if (!remote) {{\
                    const localTry = executeLocalAct(targetRefId, effectivePath, action);\
                    if (localTry.ok) return Promise.resolve(localTry);\
                }}\
                const directWin = remote && Array.isArray(remote.framePath) ? docRemoteFrameWindows.get(remote.framePath.join(',')) : null;\
                const targetIframe = docIframeElements[effectivePath[0]];\
                const targetWin = directWin || (targetIframe && targetIframe.contentWindow);\
                const nextFramePath = directWin ? [] : effectivePath.slice(1);\
                if (!targetWin) {{\
                    return Promise.resolve({{ ok: false, error: 'cross-origin iframe not found for ' + refId }});\
                }}\
                return new Promise((resolve) => {{\
                    const reqId = 'a' + (msgSeq++);\
                    pendingRemote.set(reqId, resolve);\
                    origSetTimeout(() => {{ if (pendingRemote.delete(reqId)) resolve({{ ok: false, error: 'cross-origin iframe timeout' }}); }}, 350);\
                    try {{\
                        targetWin.postMessage({{ __rustBrowserBridge: true, nonce: NONCE, cmd: 'actOnRef', reqId, framePath: nextFramePath, refId: targetRefId, action }}, '*');\
                    }} catch (err) {{ pendingRemote.delete(reqId); resolve({{ ok: false, error: String(err) }}); }}\
                }});\
            }};\
            const bridgeApi = {{\
                captureSnapshot(includeDom, includeAx) {{\
                    refMap.clear();\
                    remoteRefMap.clear();\
                    docRemoteFrameWindows.clear();\
                    const state = {{ refCounter: 0, keyCounter: 0, iframeCounter: 0, iframeElements: [], refs: [], remoteIframes: [] }};\
                    const rootEl = document.documentElement || document.body;\
                    const tree = rootEl ? collectLocal(rootEl, [], 0, 0, false, state) : {{ children: [] }};\
                    docIframeElements = state.iframeElements;\
                    return collectRemoteTrees(state).then((remotes) => {{\
                        mergeRemoteResults(remotes, state, tree);\
                        const rootNode = includeDom || includeAx ? {{\
                            ref_id: null,\
                            node_key: 'root',\
                            role: 'WebArea',\
                            name: document.title || '',\
                            value: null,\
                            states: [],\
                            bbox: null,\
                            children: tree.children,\
                        }} : null;\
                        return origJsonStringify({{ url: String(location.href || ''), title: String(document.title || ''), refs: state.refs, root: rootNode }});\
                    }});\
                }},\
                actOnRef(refId, framePath, action) {{\
                    return dispatchActOnRef(refId, framePath, action).then((res) => origJsonStringify(res));\
                }},\
                waitSettledState(disconnectIfQuietMs) {{\
                    ensureWaitSettledHooks();\
                    const now = origNow();\
                    const domQuietMs = Math.max(0, now - lastMutationMs);\
                    const networkIdleMs = Math.max(0, now - lastNetworkMs);\
                    if (typeof disconnectIfQuietMs === 'number' && domQuietMs >= disconnectIfQuietMs && inflightRequests === 0) {{\
                        disconnectMutationObserver();\
                    }}\
                    return origJsonStringify({{\
                        inflightRequests,\
                        domQuietMs,\
                        networkIdleMs,\
                        readyState: String(document.readyState || 'complete'),\
                    }});\
                }},\
                disconnectObserver() {{\
                    disconnectMutationObserver();\
                    return true;\
                }},\
                _emitDebug: (tag, obj) => origConsoleDebug('{BRIDGE_MARKER_PREFIX}' + NONCE + ':' + tag + ':' + origJsonStringify(obj)),\
                _parseJson: origJsonParse,\
            }};\
            Object.defineProperty(window, '__rustBrowserBridge', {{ value: bridgeApi, configurable: false, writable: false }});\
        }})();"
    )
}

/// Builds the subframe-only `UserScript` registered in `UserContentManager` so cross-origin
/// `<iframe>`s can answer `CaptureSnapshot`/`ActOnElementRef` `postMessage` requests without
/// eagerly executing or allocating the agent bridge on top-level documents (`window === window.top`).
///
/// Top-level documents receive [`build_dom_bridge_userscript`] lazily on the first agent/DevTools
/// RPC (`EvalJs { await_promise: true }`, `CaptureSnapshot`, `ActOnElementRef`, `WaitSettled`).
#[must_use]
pub fn build_dom_bridge_subframe_userscript(bridge_nonce: &str) -> String {
    let full = build_dom_bridge_userscript(bridge_nonce);
    format!(
        "{}(() => {{ if (typeof window === 'undefined' || window === window.top || window.__rustBrowserBridge) return; {full} }})();",
        script::SUBFRAME_ONLY_PREFIX
    )
}

/// Builds the JS expression evaluated inside Servo to capture DOM + `[eN]` refs.
#[must_use]
pub fn build_capture_snapshot_js(include_dom: bool, include_ax: bool) -> String {
    format!(
        "window.__rustBrowserBridge ? window.__rustBrowserBridge.captureSnapshot({include_dom}, {include_ax}) : JSON.stringify({{ url: String(location.href || ''), title: String(document.title || ''), refs: [], root: null }})"
    )
}

/// Builds the JS expression evaluated inside Servo to act on `[eN]` (with `frame_path`).
#[must_use]
pub fn build_act_on_ref_js(ref_id: &str, frame_path: &[u32], action: &ElementAction) -> String {
    let ref_json = serde_json::to_string(ref_id).unwrap_or_else(|_| "\"\"".to_owned());
    let fp_json = serde_json::to_string(frame_path).unwrap_or_else(|_| "[]".to_owned());
    let act_json = serde_json::to_string(action).unwrap_or_else(|_| "\"Click\"".to_owned());
    format!(
        "window.__rustBrowserBridge ? window.__rustBrowserBridge.actOnRef({ref_json}, {fp_json}, {act_json}) : JSON.stringify({{ ok: false, error: 'bridge not initialized' }})"
    )
}

/// Returns the JS probe expression queried by `wait_settled`.
#[must_use]
pub const fn build_wait_settled_probe_js() -> &'static str {
    "window.__rustBrowserBridge ? window.__rustBrowserBridge.waitSettledState() : JSON.stringify({ inflightRequests: 0, domQuietMs: 1000, networkIdleMs: 1000, readyState: document.readyState || 'complete' })"
}

/// Returns the JS release expression evaluated once `wait_settled` finishes to disconnect
/// the temporary `MutationObserver` immediately.
#[must_use]
pub const fn build_wait_settled_release_js() -> &'static str {
    "window.__rustBrowserBridge && window.__rustBrowserBridge.disconnectObserver && window.__rustBrowserBridge.disconnectObserver()"
}

/// Result of evaluating [`build_wait_settled_probe_js`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitSettledSample {
    pub settled: bool,
    pub inflight_requests: usize,
    pub dom_quiet_ms: u64,
    pub network_idle_ms: u64,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawWaitProbe {
    #[serde(default)]
    inflight_requests: usize,
    #[serde(default)]
    dom_quiet_ms: u64,
    #[serde(default)]
    network_idle_ms: u64,
    #[serde(default)]
    ready_state: String,
}

/// Parses the probe [`JSValue`] and checks whether `options` (`max_inflight`, `dom_quiet_ms`,
/// `network_idle_ms`) and `pending_loads` are satisfied.
#[must_use]
pub fn parse_wait_settled_probe(
    val: &JSValue,
    options: &WaitSettledOptions,
    pending_loads: usize,
) -> WaitSettledSample {
    let raw_str = match val {
        JSValue::String(s) => s.clone(),
        other => js_value_to_json_string(other),
    };
    let parsed: RawWaitProbe = serde_json::from_str(&raw_str).unwrap_or_default();
    let total_inflight = parsed.inflight_requests.saturating_add(pending_loads);
    let ready_ok = parsed.ready_state.is_empty() || parsed.ready_state == "complete";
    let settled = ready_ok
        && total_inflight <= options.max_inflight
        && parsed.dom_quiet_ms >= options.dom_quiet_ms
        && parsed.network_idle_ms >= options.network_idle_ms;

    WaitSettledSample {
        settled,
        inflight_requests: total_inflight,
        dom_quiet_ms: parsed.dom_quiet_ms,
        network_idle_ms: parsed.network_idle_ms,
    }
}

/// Converts a Servo [`JSValue`] into a JSON-serialized string for `EngineToShell::JsEvalResult`.
#[must_use]
pub fn js_value_to_json_string(val: &JSValue) -> String {
    let json_val = js_value_to_serde(val);
    serde_json::to_string(&json_val).unwrap_or_else(|_| "null".to_owned())
}

fn js_value_to_serde(val: &JSValue) -> Value {
    match val {
        JSValue::Undefined | JSValue::Null => Value::Null,
        JSValue::Boolean(b) => Value::Bool(*b),
        JSValue::Number(n) => serde_json::Number::from_f64(*n)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        JSValue::String(s) => Value::String(s.clone()),
        JSValue::Element(s)
        | JSValue::ShadowRoot(s)
        | JSValue::Frame(s)
        | JSValue::Window(s) => Value::String(s.clone()),
        JSValue::Array(items) => Value::Array(items.iter().map(js_value_to_serde).collect()),
        JSValue::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), js_value_to_serde(v));
            }
            Value::Object(out)
        }
    }
}

/// Evaluates `url` against a slice of [`NetworkInterceptRule`]s without allocating.
#[must_use]
pub fn match_network_intercept_rules(
    rules: &[NetworkInterceptRule],
    url: &str,
) -> Option<InterceptAction> {
    for rule in rules {
        if glob_match(&rule.url_pattern, url) {
            return Some(rule.action);
        }
    }
    None
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return text == pattern;
    }
    let mut rest = text;
    if !parts[0].is_empty() {
        let Some(after) = rest.strip_prefix(parts[0]) else {
            return false;
        };
        rest = after;
    }
    let last_idx = parts.len() - 1;
    for part in &parts[1..last_idx] {
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    if !parts[last_idx].is_empty() {
        return rest.ends_with(parts[last_idx]);
    }
    true
}

/// Builds a lightweight JSON helper expression for `QueryStorage` (`localStorage` + `sessionStorage`).
#[must_use]
pub const fn build_query_web_storage_js() -> &'static str {
    "(() => {\
        const dump = (st) => {\
            const out = [];\
            try { for (let i = 0; i < st.length; i++) { const k = st.key(i); out.push([k, String(st.getItem(k) || '')]); } } catch (_) {}\
            return out;\
        };\
        return JSON.stringify({\
            origin: String(location.origin || ''),\
            localStorage: dump(window.localStorage),\
            sessionStorage: dump(window.sessionStorage),\
        });\
    })()"
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::NetworkInterceptRule;
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn strips_all_internal_console_markers() {
        let tab = TabId::new();
        for prefix in [
            EME_MARKER_PREFIX,
            AUTOFILL_MARKER_PREFIX,
            WEBAUTHN_MARKER_PREFIX,
            BRIDGE_MARKER_PREFIX,
        ] {
            let msg = format!("{prefix}nonce123:{{\"ok\":true}}");
            assert!(strip_internal_console_marker(&msg).is_some());
            assert!(
                console_entry_from_servo(tab, servo::ConsoleLogLevel::Debug, msg).is_none()
            );
        }
        let normal = console_entry_from_servo(
            tab,
            servo::ConsoleLogLevel::Error,
            "Uncaught TypeError: cannot read".to_owned(),
        )
        .expect("normal console forwarded");
        assert!(normal.is_exception);
        assert_eq!(normal.level, "error");
    }

    #[test]
    fn incremental_snapshot_diff_emits_added_removed_changed() {
        let mut state = DomBridgeState::new("nonce-1");
        let snap1_json = json!({
            "url": "https://example.org/",
            "title": "Demo",
            "refs": [
                {
                    "ref_id": "e1",
                    "frame_path": [],
                    "backend_node_id": 1,
                    "tag": "button",
                    "role": "button",
                    "name": "Go",
                    "value": null,
                    "bbox": { "x": 10.0, "y": 20.0, "width": 80.0, "height": 30.0 },
                    "interactive": true,
                    "in_shadow_dom": false,
                    "visible": true
                }
            ],
            "root": {
                "ref_id": null,
                "node_key": "root",
                "role": "WebArea",
                "name": "Demo",
                "value": null,
                "states": [],
                "bbox": null,
                "children": [
                    {
                        "ref_id": "e1",
                        "node_key": "dom::1",
                        "role": "button",
                        "name": "Go",
                        "value": null,
                        "states": [],
                        "bbox": { "x": 10.0, "y": 20.0, "width": 80.0, "height": 30.0 },
                        "children": []
                    },
                    {
                        "ref_id": null,
                        "node_key": "dom::2",
                        "role": "heading",
                        "name": "Old Heading",
                        "value": null,
                        "states": [],
                        "bbox": null,
                        "children": []
                    }
                ]
            }
        })
        .to_string();

        let s1 = state.finalize_snapshot(&snap1_json, "https://example.org/", "Demo", true, true, None);
        assert!(!s1.is_diff);
        assert_eq!(s1.refs.len(), 1);
        assert_eq!(build_set_of_mark_labels(&s1.refs).len(), 1);

        let snap2_json = json!({
            "url": "https://example.org/",
            "title": "Demo",
            "refs": [],
            "root": {
                "ref_id": null,
                "node_key": "root",
                "role": "WebArea",
                "name": "Demo",
                "value": null,
                "states": [],
                "bbox": null,
                "children": [
                    {
                        "ref_id": "e1",
                        "node_key": "dom::1",
                        "role": "button",
                        "name": "Submit",
                        "value": null,
                        "states": [],
                        "bbox": { "x": 10.0, "y": 20.0, "width": 80.0, "height": 30.0 },
                        "children": []
                    },
                    {
                        "ref_id": "e2",
                        "node_key": "dom::3",
                        "role": "link",
                        "name": "Docs",
                        "value": null,
                        "states": [],
                        "bbox": null,
                        "children": []
                    }
                ]
            }
        })
        .to_string();

        let s2 = state.finalize_snapshot(
            &snap2_json,
            "https://example.org/",
            "Demo",
            true,
            true,
            Some(s1.snapshot_id),
        );
        assert!(s2.is_diff);
        assert!(s2.diff_ops.iter().any(|op| matches!(op, SnapshotDiffOp::Removed { node_key } if node_key == "dom::2")));
        assert!(s2.diff_ops.iter().any(|op| matches!(op, SnapshotDiffOp::Changed { node_key, name: Some(n), .. } if node_key == "dom::1" && n == "Submit")));
        assert!(s2.diff_ops.iter().any(|op| matches!(op, SnapshotDiffOp::Added { node, .. } if node.node_key == "dom::3")));
    }

    #[test]
    fn accesskit_subtree_grafting_and_network_intercept_matching() {
        let mut state = DomBridgeState::new("nonce-2");
        let subtree_id = TreeId(Uuid::new_v4());
        let mut root = AccessKitNode::new(AccessKitRole::RootWebArea);
        root.set_children(vec![AccessKitNodeId(10)]);
        let mut btn = AccessKitNode::new(AccessKitRole::Button);
        btn.set_label("Continue");
        state.push_accesskit_update(TreeUpdate {
            nodes: vec![(AccessKitNodeId(5), root), (AccessKitNodeId(10), btn)],
            tree: Some(AccessKitTree::new(AccessKitNodeId(5))),
            tree_id: subtree_id,
            focus: AccessKitNodeId(10),
        });
        let ax = state.accesskit_root_snapshot().expect("accesskit tree hydrated");
        assert!(!ax.children.is_empty());

        state.set_network_intercepts(vec![NetworkInterceptRule {
            intercept_id: Uuid::new_v4(),
            url_pattern: "*://ads.example.test/*".to_owned(),
            action: InterceptAction::Block,
        }]);
        assert_eq!(
            state.match_network_intercept("https://ads.example.test/banner.js"),
            Some(InterceptAction::Block)
        );
        assert_eq!(
            state.match_network_intercept("https://example.org/app.js"),
            None
        );
    }

    #[test]
    fn dom_bridge_userscript_attaches_mutation_observer_lazily() {
        let script = build_dom_bridge_userscript("nonce-lazy");
        assert!(script.contains("ensureWaitSettledHooks"));
        assert!(script.contains("ensureMutationObserver"));
        assert!(script.contains("disconnectObserver"));
        assert!(script.contains("obs.disconnect()"));
        assert!(script.contains(">= 350"));
        assert!(!script.contains("DOMContentLoaded', attachObs"));
        assert!(build_wait_settled_release_js().contains("disconnectObserver"));
        let hooks_idx = script.find("const ensureWaitSettledHooks =").unwrap();
        let fetch_idx = script.find("window.fetch = function()").unwrap();
        let xhr_idx = script.find("XMLHttpRequest.prototype.send = function()").unwrap();
        assert!(hooks_idx < fetch_idx && hooks_idx < xhr_idx);

        let subframe = build_dom_bridge_subframe_userscript("nonce-lazy");
        assert!(subframe.contains("window === window.top"));
        assert!(subframe.contains("window.__rustBrowserBridge"));
    }

    #[test]
    fn dom_bridge_masks_passwords_forwards_press_modifiers_remaps_iframes_and_enriches_ax() {
        let script = build_dom_bridge_userscript("nonce-reg");
        // Password masking
        assert!(script.contains("safeElementValue"));
        assert!(script.contains("t === 'password'"));
        assert!(script.contains("'••••••••'"));
        // Monotonic iframeCounter & shadow/nested cross-origin iframe remapping
        assert!(script.contains("state.iframeCounter++"));
        assert!(script.contains("state.iframeElements[childIdx] = el"));
        assert!(script.contains("remoteRefMap.set(newGlobalRefId"));
        assert!(script.contains("remapTreeRefs(r.children, idMap)"));
        assert!(script.contains("collectRemoteTrees(state).then"));
        assert!(script.contains("dispatchActOnRef"));
        // Press modifiers forwarding
        assert!(script.contains("shiftKey: !!m.shift"));
        assert!(script.contains("ctrlKey: !!m.control"));
        assert!(script.contains("altKey: !!m.alt"));
        assert!(script.contains("metaKey: !!m.platform"));

        // Act script includes Modifiers fields
        let act_js = build_act_on_ref_js(
            "e1",
            &[0],
            &ElementAction::Press {
                key: "k".to_owned(),
                modifiers: browser_core::Modifiers {
                    shift: true,
                    control: false,
                    alt: true,
                    platform: true,
                },
            },
        );
        assert!(act_js.contains("\"shift\":true"));
        assert!(act_js.contains("\"alt\":true"));
        assert!(act_js.contains("\"platform\":true"));

        // fuse_dom_and_ax_trees attaches ref_ids and enriches states from AccessKit
        let dom = AxNodeSnapshot {
            ref_id: None,
            node_key: "dom::1".to_owned(),
            role: "button".to_owned(),
            name: "Submit".to_owned(),
            value: None,
            states: vec![],
            bbox: None,
            children: vec![],
        };
        let ax = AxNodeSnapshot {
            ref_id: None,
            node_key: "ax::1".to_owned(),
            role: "button".to_owned(),
            name: "Submit".to_owned(),
            value: None,
            states: vec!["focused".to_owned()],
            bbox: Some(BoundingBox {
                x: 10.0,
                y: 20.0,
                width: 80.0,
                height: 30.0,
            }),
            children: vec![],
        };
        let refs = vec![ElementRef {
            ref_id: "e1".to_owned(),
            frame_path: vec![],
            backend_node_id: 1,
            tag: "button".to_owned(),
            role: "button".to_owned(),
            name: "Submit".to_owned(),
            value: None,
            bbox: BoundingBox {
                x: 10.0,
                y: 20.0,
                width: 80.0,
                height: 30.0,
            },
            interactive: true,
            in_shadow_dom: false,
            visible: true,
        }];
        let fused = fuse_dom_and_ax_trees(Some(dom), Some(ax), &refs).unwrap();
        assert_eq!(fused.ref_id.as_deref(), Some("e1"));
        assert!(fused.states.contains(&"focused".to_owned()));
        assert!(fused.bbox.is_some());
    }

    #[test]
    fn malformed_accesskit_update_does_not_panic_and_resets_tree() {
        let mut state = DomBridgeState::new("nonce-ax");
        // Malformed ROOT update referencing a nonexistent root/focus node (empty `nodes` list)
        // must be isolated instead of panicking inside `accesskit_consumer::Tree::new`.
        let bad_root = TreeUpdate {
            nodes: Vec::new(),
            tree: Some(AccessKitTree::new(AccessKitNodeId(42))),
            tree_id: TreeId::ROOT,
            focus: AccessKitNodeId(42),
        };
        state.push_accesskit_update(bad_root);
        assert_eq!(state.accesskit_updates_seen(), 1);
        assert!(state.accesskit_root_snapshot().is_none());
    }
}
