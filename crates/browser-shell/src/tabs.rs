//! Pure Tab & Tab Group lifecycle state machine backed by `browser_core` types.

use anyhow::{Context, Result};
use browser_core::{
    ContainerId, EngineKind, MediaPlaybackState, NavigationState, SessionSnapshot, TabGroup,
    TabGroupColor, TabGroupId, TabId, TabLifecycleState, TabMediaState, TabRecord,
    clamp_zoom_factor,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};
use uuid::Uuid;

const ZOOM_STEPS: &[f32] = &[
    0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0, 4.0, 5.0,
];

/// Result of closing a tab so the shell can synchronize engine processes cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseTabOutcome {
    pub closed_tab_id: TabId,
    pub replacement_tab: Option<(TabId, ContainerId, EngineKind, String)>,
    pub new_active_tab_id: TabId,
    pub removed_group_id: Option<TabGroupId>,
}

/// Ordered representation of items in the browser tab strip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabStripItem {
    Tab(TabId),
    Group {
        group_id: TabGroupId,
        tab_ids: Vec<TabId>,
    },
}

/// Configurable idle background tab auto-parking policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TabParkingPolicy {
    /// Number of most recently active background tabs kept warm (unparked).
    pub keep_warm_tabs: usize,
    /// Seconds of inactivity after which eligible background tabs are parked.
    pub park_after_secs: u64,
}

impl Default for TabParkingPolicy {
    fn default() -> Self {
        Self {
            keep_warm_tabs: 3,
            park_after_secs: 300,
        }
    }
}

/// Metadata preserved for recently closed non-ephemeral tabs (`Cmd+Shift+T` Undo Close Tab).
#[derive(Clone, Debug, PartialEq)]
pub struct ClosedTabRecord {
    pub url: String,
    pub title: String,
    pub container_id: ContainerId,
    pub engine_kind: EngineKind,
    pub zoom_factor: f32,
    pub pinned: bool,
    pub muted: bool,
}

const MAX_CLOSED_TABS_HISTORY: usize = 25;

/// Deterministic manager for open tabs, tab groups, and atomic session persistence.
#[derive(Clone, Debug)]
pub struct TabManager {
    tabs: Vec<TabRecord>,
    groups: Vec<TabGroup>,
    active_tab_id: TabId,
    default_engine: EngineKind,
    last_activity: HashMap<TabId, Instant>,
    closed_tabs: Vec<ClosedTabRecord>,
    #[allow(dead_code)] // M4 tab parking policy wired into main.rs in M5
    parking_policy: TabParkingPolicy,
}

#[allow(dead_code)] // M4 tab parking helpers wired into main.rs in M5
impl TabManager {
    /// Creates a manager with one initial default tab.
    #[must_use]
    pub fn new(default_engine: EngineKind, initial_url: impl Into<String>) -> Self {
        let initial_url = initial_url.into();
        let mut tab = TabRecord::new(TabId::new(), ContainerId::default_container(), default_engine);
        tab.nav.url = initial_url.clone();
        tab.nav.title = default_title_for_url(&initial_url);
        tab.lifecycle = TabLifecycleState::Active;
        let active_tab_id = tab.id;
        let now = Instant::now();
        let mut last_activity = HashMap::new();
        last_activity.insert(active_tab_id, now);
        Self {
            tabs: vec![tab],
            groups: Vec::new(),
            active_tab_id,
            default_engine,
            last_activity,
            closed_tabs: Vec::new(),
            parking_policy: TabParkingPolicy::default(),
        }
    }

    /// Restores a [`TabManager`] from a [`SessionSnapshot`], normalizing all invariants.
    #[must_use]
    pub fn from_snapshot(snapshot: SessionSnapshot, default_engine: EngineKind) -> Self {
        let normalized = snapshot.normalized();
        if normalized.tabs.is_empty() {
            return Self::new(default_engine, "about:blank");
        }
        let active_tab_id = normalized
            .active_tab_id
            .unwrap_or_else(|| normalized.tabs[0].id);

        let now = Instant::now();
        let mut last_activity = HashMap::with_capacity(normalized.tabs.len());
        let mut tabs = normalized.tabs;
        for tab in &mut tabs {
            last_activity.insert(tab.id, now);
            if tab.id == active_tab_id {
                tab.lifecycle = TabLifecycleState::Active;
            } else if tab.lifecycle == TabLifecycleState::Active {
                tab.lifecycle = TabLifecycleState::Background;
            }
        }

        Self {
            tabs,
            groups: normalized.groups,
            active_tab_id,
            default_engine,
            last_activity,
            closed_tabs: Vec::new(),
            parking_policy: TabParkingPolicy::default(),
        }
    }

    /// Exports a normalized [`SessionSnapshot`] ready for persistence.
    #[must_use]
    pub fn to_snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            tabs: self.tabs.clone(),
            groups: self.groups.clone(),
            active_tab_id: Some(self.active_tab_id),
        }
        .normalized()
    }

    /// Exports a normalized [`SessionSnapshot`] excluding all ephemeral-container tabs
    /// for automatic crash-safe session restore.
    #[must_use]
    pub fn to_persistable_snapshot(&self) -> SessionSnapshot {
        let non_ephemeral_tabs: Vec<TabRecord> = self
            .tabs
            .iter()
            .filter(|t| !t.container_id.is_ephemeral())
            .cloned()
            .collect();
        SessionSnapshot {
            tabs: non_ephemeral_tabs,
            groups: self.groups.clone(),
            active_tab_id: Some(self.active_tab_id),
        }
        .normalized()
    }

    #[must_use]
    pub fn tabs(&self) -> &[TabRecord] {
        &self.tabs
    }

    #[must_use]
    pub fn groups(&self) -> &[TabGroup] {
        &self.groups
    }

    #[must_use]
    pub fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    #[must_use]
    pub fn active_tab(&self) -> &TabRecord {
        self.tabs
            .iter()
            .find(|t| t.id == self.active_tab_id)
            .unwrap_or(&self.tabs[0])
    }

    #[must_use]
    pub fn tab(&self, tab_id: TabId) -> Option<&TabRecord> {
        self.tabs.iter().find(|t| t.id == tab_id)
    }

    #[must_use]
    pub fn tab_mut(&mut self, tab_id: TabId) -> Option<&mut TabRecord> {
        self.tabs.iter_mut().find(|t| t.id == tab_id)
    }

    #[must_use]
    pub fn group(&self, group_id: TabGroupId) -> Option<&TabGroup> {
        self.groups.iter().find(|g| g.id == group_id)
    }

    /// Opens a new tab and optionally activates it.
    pub fn new_tab(
        &mut self,
        container_id: ContainerId,
        engine_kind: EngineKind,
        initial_url: impl Into<String>,
        make_active: bool,
    ) -> TabId {
        let initial_url = initial_url.into();
        let id = TabId::new();
        let mut record = TabRecord::new(id, container_id, engine_kind);
        record.nav.url = initial_url.clone();
        record.nav.title = default_title_for_url(&initial_url);
        record.lifecycle = if make_active {
            TabLifecycleState::Active
        } else {
            TabLifecycleState::Background
        };

        if make_active {
            if let Some(prev) = self.tab_mut(self.active_tab_id)
                && prev.lifecycle == TabLifecycleState::Active
            {
                prev.lifecycle = TabLifecycleState::Background;
            }
            self.active_tab_id = id;
        }
        self.last_activity.insert(id, Instant::now());
        self.tabs.push(record);
        id
    }

    /// Switches active focus to `tab_id`, waking it if previously parked.
    pub fn switch_tab(&mut self, tab_id: TabId) -> Option<TabId> {
        if !self.tabs.iter().any(|t| t.id == tab_id) {
            return None;
        }
        let now = Instant::now();
        let prev_id = self.active_tab_id;
        if prev_id != tab_id
            && let Some(prev) = self.tab_mut(prev_id)
            && prev.lifecycle == TabLifecycleState::Active
        {
            prev.lifecycle = TabLifecycleState::Background;
            self.last_activity.insert(prev_id, now);
        }
        if let Some(target) = self.tab_mut(tab_id) {
            target.lifecycle = TabLifecycleState::Active;
        }
        self.last_activity.insert(tab_id, now);
        self.active_tab_id = tab_id;
        Some(tab_id)
    }

    /// Closes `tab_id`. If it was the last remaining tab, opens a fresh default tab so
    /// the shell never enters a zero-tab state. Non-ephemeral closed tabs are pushed onto
    /// the bounded Undo Close Tab stack (`Cmd+Shift+T`).
    pub fn close_tab(&mut self, tab_id: TabId) -> Option<CloseTabOutcome> {
        let idx = self.tabs.iter().position(|t| t.id == tab_id)?;
        let removed_group_id = self.remove_tab_from_groups(tab_id);
        let removed = self.tabs.remove(idx);
        self.last_activity.remove(&tab_id);

        // Preserve non-ephemeral tabs with a real URL on the Undo Close Tab stack;
        // ephemeral/private tabs are never recorded to uphold zero-trace privacy.
        if !removed.container_id.is_ephemeral()
            && !removed.nav.url.trim().is_empty()
            && removed.nav.url != "about:blank"
        {
            self.closed_tabs.push(ClosedTabRecord {
                url: removed.nav.url,
                title: removed.nav.title,
                container_id: removed.container_id,
                engine_kind: removed.engine_kind,
                zoom_factor: removed.zoom_factor,
                pinned: removed.pinned,
                muted: removed.muted,
            });
            if self.closed_tabs.len() > MAX_CLOSED_TABS_HISTORY {
                let excess = self.closed_tabs.len() - MAX_CLOSED_TABS_HISTORY;
                self.closed_tabs.drain(..excess);
            }
        }

        if self.tabs.is_empty() {
            let fresh_id = TabId::new();
            let fresh_url = "about:blank".to_owned();
            let mut fresh =
                TabRecord::new(fresh_id, ContainerId::default_container(), self.default_engine);
            fresh.nav.url = fresh_url.clone();
            fresh.nav.title = "New Tab".to_owned();
            fresh.lifecycle = TabLifecycleState::Active;
            self.last_activity.insert(fresh_id, Instant::now());
            self.tabs.push(fresh);
            self.active_tab_id = fresh_id;
            return Some(CloseTabOutcome {
                closed_tab_id: tab_id,
                replacement_tab: Some((
                    fresh_id,
                    ContainerId::default_container(),
                    self.default_engine,
                    fresh_url,
                )),
                new_active_tab_id: fresh_id,
                removed_group_id,
            });
        }

        if self.active_tab_id == tab_id {
            let next_idx = idx.min(self.tabs.len() - 1);
            let next_id = self.tabs[next_idx].id;
            self.tabs[next_idx].lifecycle = TabLifecycleState::Active;
            self.last_activity.insert(next_id, Instant::now());
            self.active_tab_id = next_id;
        }

        Some(CloseTabOutcome {
            closed_tab_id: tab_id,
            replacement_tab: None,
            new_active_tab_id: self.active_tab_id,
            removed_group_id,
        })
    }

    /// Pins a tab, moving it to the pinned prefix and removing it from any tab group.
    pub fn pin_tab(&mut self, tab_id: TabId) -> bool {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        if self.tabs[idx].pinned {
            return true;
        }
        self.remove_tab_from_groups(tab_id);
        let mut tab = self.tabs.remove(idx);
        tab.pinned = true;
        tab.group_id = None;
        let insert_at = self
            .tabs
            .iter()
            .position(|t| !t.pinned)
            .unwrap_or(self.tabs.len());
        self.tabs.insert(insert_at, tab);
        true
    }

    /// Unpins a previously pinned tab.
    pub fn unpin_tab(&mut self, tab_id: TabId) -> bool {
        let Some(idx) = self.tabs.iter().position(|t| t.id == tab_id) else {
            return false;
        };
        if !self.tabs[idx].pinned {
            return true;
        }
        let mut tab = self.tabs.remove(idx);
        tab.pinned = false;
        let insert_at = self
            .tabs
            .iter()
            .position(|t| !t.pinned)
            .unwrap_or(self.tabs.len());
        self.tabs.insert(insert_at, tab);
        true
    }

    /// Toggles the mute flag on `tab_id`, returning the new muted state.
    pub fn toggle_mute_tab(&mut self, tab_id: TabId) -> Option<bool> {
        let tab = self.tab_mut(tab_id)?;
        tab.muted = !tab.muted;
        tab.media.muted = tab.muted;
        Some(tab.muted)
    }

    /// Explicitly sets the mute flag on `tab_id`.
    pub fn set_muted_tab(&mut self, tab_id: TabId, muted: bool) -> bool {
        let Some(tab) = self.tab_mut(tab_id) else {
            return false;
        };
        tab.muted = muted;
        tab.media.muted = muted;
        true
    }

    /// Returns the active [`TabParkingPolicy`].
    #[must_use]
    #[allow(dead_code)]
    pub fn parking_policy(&self) -> TabParkingPolicy {
        self.parking_policy
    }

    /// Updates the idle auto-parking policy (`keep_warm_tabs` / `park_after_secs`).
    #[allow(dead_code)]
    pub fn set_parking_policy(&mut self, policy: TabParkingPolicy) {
        self.parking_policy = policy;
    }

    /// Records recent user/navigation activity on `tab_id`.
    #[allow(dead_code)]
    pub fn touch_tab_activity(&mut self, tab_id: TabId) {
        self.touch_tab_activity_at(tab_id, Instant::now());
    }

    /// Records activity on `tab_id` at an explicit timestamp (useful for deterministic tests).
    #[allow(dead_code)]
    pub fn touch_tab_activity_at(&mut self, tab_id: TabId, at: Instant) {
        if self.tabs.iter().any(|t| t.id == tab_id) {
            self.last_activity.insert(tab_id, at);
        }
    }

    /// Parks (suspends) a background tab to release renderer memory while preserving its URL,
    /// title, history flags, zoom, and container metadata. Active tabs are never parked.
    pub fn park_tab(&mut self, tab_id: TabId) -> bool {
        if tab_id == self.active_tab_id {
            return false;
        }
        let Some(tab) = self.tab_mut(tab_id) else {
            return false;
        };
        tab.lifecycle = TabLifecycleState::Parked;
        true
    }

    /// Automatically parks idle background tabs exceeding [`TabParkingPolicy::park_after_secs`]
    /// while keeping at least [`TabParkingPolicy::keep_warm_tabs`] most recently active background
    /// tabs warm (plus active, pinned, and audio-playing tabs). Returns the newly parked `TabId`s.
    #[allow(dead_code)]
    pub fn park_idle_tabs(&mut self) -> Vec<TabId> {
        self.park_idle_tabs_at(Instant::now())
    }

    /// Deterministic variant of [`Self::park_idle_tabs`] evaluated at `now`.
    #[allow(dead_code)]
    pub fn park_idle_tabs_at(&mut self, now: Instant) -> Vec<TabId> {
        let policy = self.parking_policy;
        let idle_threshold = Duration::from_secs(policy.park_after_secs);

        let mut candidates: Vec<(TabId, Instant)> = self
            .tabs
            .iter()
            .filter(|tab| {
                tab.id != self.active_tab_id
                    && tab.lifecycle == TabLifecycleState::Background
                    && !tab.pinned
                    && tab.media.playback != MediaPlaybackState::Playing
            })
            .map(|tab| {
                let last = self.last_activity.get(&tab.id).copied().unwrap_or(now);
                (tab.id, last)
            })
            .collect();

        // Keep the `keep_warm_tabs` most recently active background tabs unparked.
        candidates.sort_by_key(|a| std::cmp::Reverse(a.1));

        let mut newly_parked = Vec::new();
        for (tab_id, last_active) in candidates.into_iter().skip(policy.keep_warm_tabs) {
            if now.saturating_duration_since(last_active) >= idle_threshold
                && self.park_tab(tab_id)
            {
                newly_parked.push(tab_id);
            }
        }
        newly_parked
    }

    /// Wakes a parked tab (to `Active` if currently selected, else `Background`), preserving URL,
    /// title, and history metadata.
    pub fn wake_tab(&mut self, tab_id: TabId) -> bool {
        let is_active = self.active_tab_id == tab_id;
        let Some(tab) = self.tab_mut(tab_id) else {
            return false;
        };
        if tab.lifecycle == TabLifecycleState::Parked {
            tab.lifecycle = if is_active {
                TabLifecycleState::Active
            } else {
                TabLifecycleState::Background
            };
        }
        self.last_activity.insert(tab_id, Instant::now());
        true
    }

    /// Returns the number of currently parked tabs.
    #[must_use]
    #[allow(dead_code)]
    pub fn parked_tab_count(&self) -> usize {
        self.tabs
            .iter()
            .filter(|t| t.lifecycle == TabLifecycleState::Parked)
            .count()
    }

    /// Returns the number of currently warm (`Active` or `Background`) tabs.
    #[must_use]
    #[allow(dead_code)]
    pub fn warm_tab_count(&self) -> usize {
        self.tabs
            .iter()
            .filter(|t| t.lifecycle != TabLifecycleState::Parked)
            .count()
    }

    /// Creates a new tab group containing the specified unpinned tabs.
    pub fn create_group(
        &mut self,
        title: impl Into<String>,
        color: TabGroupColor,
        tab_ids: &[TabId],
    ) -> Option<TabGroupId> {
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        for &tid in tab_ids {
            if seen.insert(tid)
                && let Some(tab) = self.tab(tid)
                && !tab.pinned
            {
                members.push(tid);
            }
        }
        if members.is_empty() {
            return None;
        }

        for &tid in &members {
            self.remove_tab_from_groups(tid);
        }

        let trimmed_title = title.into().trim().to_owned();
        let group_title = if trimmed_title.is_empty() {
            "Group".to_owned()
        } else {
            trimmed_title
        };
        let group = TabGroup::new(group_title, color, members.clone());
        let group_id = group.id;
        for &tid in &members {
            if let Some(tab) = self.tab_mut(tid) {
                tab.group_id = Some(group_id);
            }
        }
        self.groups.push(group);
        Some(group_id)
    }

    /// Renames an existing tab group, ignoring empty or whitespace-only titles.
    pub fn rename_group(&mut self, group_id: TabGroupId, title: impl Into<String>) -> bool {
        let trimmed = title.into().trim().to_owned();
        if trimmed.is_empty() {
            return false;
        }
        let Some(group) = self.groups.iter_mut().find(|g| g.id == group_id) else {
            return false;
        };
        group.title = trimmed;
        true
    }

    /// Updates a tab group's color accent.
    pub fn set_group_color(&mut self, group_id: TabGroupId, color: TabGroupColor) -> bool {
        let Some(group) = self.groups.iter_mut().find(|g| g.id == group_id) else {
            return false;
        };
        group.color = color;
        true
    }

    /// Toggles collapsed state of a tab group, returning the new `collapsed` state.
    pub fn toggle_group_collapsed(&mut self, group_id: TabGroupId) -> Option<bool> {
        let group = self.groups.iter_mut().find(|g| g.id == group_id)?;
        group.collapsed = !group.collapsed;
        Some(group.collapsed)
    }

    /// Moves an unpinned tab into `group_id`.
    pub fn move_tab_to_group(&mut self, tab_id: TabId, group_id: TabGroupId) -> bool {
        let Some(tab) = self.tab(tab_id) else {
            return false;
        };
        if tab.pinned || !self.groups.iter().any(|g| g.id == group_id) {
            return false;
        }
        if tab.group_id == Some(group_id) {
            return true;
        }
        self.remove_tab_from_groups(tab_id);
        if let Some(group) = self.groups.iter_mut().find(|g| g.id == group_id) {
            group.tab_ids.push(tab_id);
        }
        if let Some(tab) = self.tab_mut(tab_id) {
            tab.group_id = Some(group_id);
        }
        true
    }

    /// Removes `tab_id` from its current group without closing the tab.
    pub fn ungroup_tab(&mut self, tab_id: TabId) -> Option<TabGroupId> {
        if let Some(tab) = self.tab_mut(tab_id) {
            let prev = tab.group_id.take();
            if prev.is_some() {
                self.remove_tab_from_groups(tab_id);
            }
            prev
        } else {
            None
        }
    }

    /// Closes all tabs belonging to `group_id` and removes the group.
    pub fn close_group(&mut self, group_id: TabGroupId) -> Vec<CloseTabOutcome> {
        let Some(tab_ids) = self
            .groups
            .iter()
            .find(|g| g.id == group_id)
            .map(|g| g.tab_ids.clone())
        else {
            return Vec::new();
        };

        let mut outcomes = Vec::with_capacity(tab_ids.len());
        for tid in tab_ids {
            if let Some(outcome) = self.close_tab(tid) {
                outcomes.push(outcome);
            }
        }
        self.groups.retain(|g| g.id != group_id);
        outcomes
    }

    /// Updates navigation state on a tab.
    /// Updates a tab's navigation state while preventing stale titles from a previous host from
    /// bleeding onto a newly navigated URL before the new document sends its real `<title>`.
    pub fn update_navigation(&mut self, tab_id: TabId, mut nav: NavigationState) {
        if let Some(tab) = self.tab_mut(tab_id) {
            let old_host = url_host_key(&tab.nav.url);
            let new_host = url_host_key(&nav.url);
            if old_host != new_host && (nav.title.trim().is_empty() || nav.title == tab.nav.title) {
                nav.title = default_title_for_url(&nav.url);
            }
            tab.nav = nav;
            self.last_activity.insert(tab_id, Instant::now());
        }
    }

    /// Sets a tab's page zoom factor (clamped `[0.25, 5.0]`), returning the effective value.
    pub fn set_zoom(&mut self, tab_id: TabId, zoom_factor: f32) -> Option<f32> {
        let tab = self.tab_mut(tab_id)?;
        let clamped = clamp_zoom_factor(zoom_factor);
        tab.zoom_factor = clamped;
        Some(clamped)
    }

    /// Steps page zoom up to the next Firefox-aligned preset.
    pub fn zoom_in(&mut self, tab_id: TabId) -> Option<f32> {
        let cur = self.tab(tab_id)?.zoom_factor;
        let next = ZOOM_STEPS
            .iter()
            .copied()
            .find(|&step| step > cur + 0.01)
            .unwrap_or(5.0);
        self.set_zoom(tab_id, next)
    }

    /// Steps page zoom down to the previous Firefox-aligned preset.
    pub fn zoom_out(&mut self, tab_id: TabId) -> Option<f32> {
        let cur = self.tab(tab_id)?.zoom_factor;
        let next = ZOOM_STEPS
            .iter()
            .copied()
            .rev()
            .find(|&step| step < cur - 0.01)
            .unwrap_or(0.25);
        self.set_zoom(tab_id, next)
    }

    /// Resets page zoom to `1.0` (`100%`).
    pub fn reset_zoom(&mut self, tab_id: TabId) -> Option<f32> {
        self.set_zoom(tab_id, 1.0)
    }

    /// Duplicates `tab_id` into a new active tab in the same container, returning the cloned record.
    pub fn duplicate_tab(&mut self, tab_id: TabId) -> Option<TabRecord> {
        let src = self.tab(tab_id)?.clone();
        let new_id = self.new_tab(src.container_id, src.engine_kind, src.nav.url, true);
        if let Some(dst) = self.tab_mut(new_id) {
            dst.nav.title = src.nav.title;
            dst.zoom_factor = src.zoom_factor;
            return Some(dst.clone());
        }
        None
    }

    /// Updates media state on a tab while preserving shell-side mute state if needed.
    pub fn update_media(&mut self, tab_id: TabId, mut media: TabMediaState) {
        if let Some(tab) = self.tab_mut(tab_id) {
            media.muted = tab.muted || media.muted;
            tab.media = media;
        }
    }

    /// Computes ordered tab strip items (pinned tabs, ungrouped tabs, and contiguous group pills).
    #[must_use]
    pub fn strip_items(&self) -> Vec<TabStripItem> {
        let mut items = Vec::new();
        let mut emitted_groups = HashSet::new();

        for tab in &self.tabs {
            if let Some(gid) = tab.group_id {
                if emitted_groups.insert(gid)
                    && let Some(group) = self.group(gid)
                {
                    items.push(TabStripItem::Group {
                        group_id: gid,
                        tab_ids: group.tab_ids.clone(),
                    });
                }
            } else {
                items.push(TabStripItem::Tab(tab.id));
            }
        }
        items
    }

    /// Atomically persists the current session snapshot to `path` (temp file + rename).
    pub fn save_session(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create session directory '{}'", parent.display())
            })?;
        }

        let snapshot = self.to_snapshot();
        let json = serde_json::to_vec_pretty(&snapshot).context("failed to serialize session")?;

        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("session.json");
        let tmp_path = path.with_file_name(format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4()
        ));

        {
            let mut file = fs::File::create(&tmp_path).with_context(|| {
                format!("failed to create temp session file '{}'", tmp_path.display())
            })?;
            file.write_all(&json)?;
            file.sync_all()?;
        }

        fs::rename(&tmp_path, path).with_context(|| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to atomically rename session file '{}' -> '{}'",
                tmp_path.display(),
                path.display()
            )
        })?;

        Ok(())
    }

    /// Loads a [`TabManager`] from a persisted session JSON file.
    pub fn load_session(path: &Path, default_engine: EngineKind) -> Result<Self> {
        let data = fs::read(path)
            .with_context(|| format!("failed to read session file '{}'", path.display()))?;
        let snapshot: SessionSnapshot = serde_json::from_slice(&data)
            .with_context(|| format!("failed to parse session JSON '{}'", path.display()))?;
        Ok(Self::from_snapshot(snapshot, default_engine))
    }

    /// Pops the most recently closed non-ephemeral tab for `Cmd+Shift+T` / `Ctrl+Shift+T`.
    pub fn pop_closed_tab(&mut self) -> Option<ClosedTabRecord> {
        self.closed_tabs.pop()
    }

    /// Number of recently closed non-ephemeral tabs available to reopen.
    #[must_use]
    pub fn closed_tab_count(&self) -> usize {
        self.closed_tabs.len()
    }

    /// Resolves a 1-based browser shortcut slot (`Cmd+1..9`): slots `1..=8` map directly to
    /// tab indices `0..=7`, while slot `9` jumps to the last tab (matching Safari/Chrome/Firefox).
    #[must_use]
    pub fn tab_id_for_slot(&self, slot_1_based: usize) -> Option<TabId> {
        if self.tabs.is_empty() || slot_1_based == 0 {
            return None;
        }
        if slot_1_based >= 9 {
            return self.tabs.last().map(|t| t.id);
        }
        self.tabs.get(slot_1_based - 1).map(|t| t.id)
    }

    /// Returns the previous (`delta < 0`) or next (`delta > 0`) tab ID wrapping cleanly.
    #[must_use]
    pub fn adjacent_tab_id(&self, delta: isize) -> Option<TabId> {
        if self.tabs.len() <= 1 {
            return None;
        }
        let cur = self
            .tabs
            .iter()
            .position(|t| t.id == self.active_tab_id)
            .unwrap_or(0);
        let len = self.tabs.len() as isize;
        let next = (cur as isize + delta).rem_euclid(len) as usize;
        self.tabs.get(next).map(|t| t.id)
    }

    fn remove_tab_from_groups(&mut self, tab_id: TabId) -> Option<TabGroupId> {
        let mut removed_group = None;
        for group in &mut self.groups {
            let before = group.tab_ids.len();
            group.tab_ids.retain(|&id| id != tab_id);
            if group.tab_ids.len() != before && group.tab_ids.is_empty() {
                removed_group = Some(group.id);
            }
        }
        self.groups.retain(|g| !g.tab_ids.is_empty());
        if let Some(tab) = self.tab_mut(tab_id) {
            tab.group_id = None;
        }
        removed_group
    }
}

fn url_host_key(raw_url: &str) -> Option<String> {
    url::Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
}

fn default_title_for_url(url: &str) -> String {
    if url == "about:blank" {
        return "New Tab".to_owned();
    }
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| url.to_owned())
}

/// Resets `tab.nav.url` and clears any stale title from a previous page when starting navigation.
pub fn begin_tab_navigation(tab: &mut TabRecord, effective_url: &str) {
    let same_url = tab.nav.url == effective_url;
    tab.nav.url = effective_url.to_owned();
    tab.nav.is_loading = true;
    if !same_url {
        tab.nav.title = default_title_for_url(effective_url);
    }
}

/// Collects `"Switch to Tab"` candidates strictly excluding `active_tab_id` so the omnibox never
/// suggests switching to the tab the user is already viewing.
#[must_use]
pub fn collect_switchable_open_tabs(
    tabs: &[TabRecord],
    active_tab_id: TabId,
) -> Vec<crate::storage::OpenTabCandidate> {
    tabs.iter()
        .filter(|t| t.id != active_tab_id)
        .map(|t| crate::storage::OpenTabCandidate {
            tab_id: t.id,
            title: t.nav.title.clone(),
            url: t.nav.url.clone(),
            container_id: t.container_id.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_lifecycle_new_switch_pin_mute_park_wake_close() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://servo.org/");
        let t1 = mgr.active_tab_id();
        assert_eq!(mgr.tabs().len(), 1);
        assert_eq!(mgr.active_tab().lifecycle, TabLifecycleState::Active);

        let t2 = mgr.new_tab(
            ContainerId::new("work"),
            EngineKind::Servo,
            "https://example.org/",
            true,
        );
        assert_eq!(mgr.active_tab_id(), t2);
        assert_eq!(mgr.tab(t1).unwrap().lifecycle, TabLifecycleState::Background);
        assert_eq!(mgr.tab(t2).unwrap().lifecycle, TabLifecycleState::Active);

        // Cannot park active tab, can park background tab.
        assert!(!mgr.park_tab(t2));
        assert!(mgr.park_tab(t1));
        assert_eq!(mgr.tab(t1).unwrap().lifecycle, TabLifecycleState::Parked);

        // Switching to a parked tab wakes it cleanly.
        assert_eq!(mgr.switch_tab(t1), Some(t1));
        assert_eq!(mgr.tab(t1).unwrap().lifecycle, TabLifecycleState::Active);
        assert_eq!(mgr.tab(t2).unwrap().lifecycle, TabLifecycleState::Background);

        // Park & explicit wake on background tab.
        assert!(mgr.park_tab(t2));
        assert!(mgr.wake_tab(t2));
        assert_eq!(mgr.tab(t2).unwrap().lifecycle, TabLifecycleState::Background);

        // Pin & unpin moves tab to front.
        assert!(mgr.pin_tab(t2));
        assert!(mgr.tab(t2).unwrap().pinned);
        assert_eq!(mgr.tabs()[0].id, t2);
        assert!(mgr.unpin_tab(t2));
        assert!(!mgr.tab(t2).unwrap().pinned);

        // Mute toggle.
        assert_eq!(mgr.toggle_mute_tab(t1), Some(true));
        assert!(mgr.tab(t1).unwrap().muted);
        assert_eq!(mgr.toggle_mute_tab(t1), Some(false));
        assert!(!mgr.tab(t1).unwrap().muted);

        // Close t1 -> t2 becomes active.
        let outcome = mgr.close_tab(t1).expect("close t1");
        assert_eq!(outcome.new_active_tab_id, t2);
        assert!(outcome.replacement_tab.is_none());
        assert_eq!(mgr.tabs().len(), 1);

        // Closing the last tab opens a fresh default tab so tab count never drops to 0.
        let last_outcome = mgr.close_tab(t2).expect("close last tab");
        assert!(last_outcome.replacement_tab.is_some());
        assert_eq!(mgr.tabs().len(), 1);
        assert_eq!(mgr.active_tab().nav.url, "about:blank");
    }

    #[test]
    fn switch_to_tab_excludes_active_tab_and_nav_clears_stale_title() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://www.nbc.com/");
        let first_id = mgr.active_tab_id();
        mgr.tab_mut(first_id).unwrap().nav.title =
            "NBC TV Network - Shows, Episodes, Schedule".to_owned();

        // With only 1 tab open, Switch-to-Tab candidates MUST be empty (never suggest active tab).
        assert!(collect_switchable_open_tabs(mgr.tabs(), first_id).is_empty());

        // Open a second tab; Switch-to-Tab must suggest ONLY the other tab, never the active tab.
        let second_id = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://slashdot.org/",
            true,
        );
        let candidates = collect_switchable_open_tabs(mgr.tabs(), second_id);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].tab_id, first_id);
        assert!(candidates.iter().all(|c| c.tab_id != second_id));

        // Navigating the NBC tab to YouTube MUST clear the stale NBC title immediately.
        begin_tab_navigation(mgr.tab_mut(first_id).unwrap(), "https://youtube.com/");
        assert_eq!(mgr.tab(first_id).unwrap().nav.url, "https://youtube.com/");
        assert_eq!(mgr.tab(first_id).unwrap().nav.title, "youtube.com");

        // Even if an engine NavigationChanged echoes a stale title on a new host, update_navigation clears it.
        mgr.tab_mut(first_id).unwrap().nav.title =
            "NBC TV Network - Shows, Episodes, Schedule".to_owned();
        mgr.tab_mut(first_id).unwrap().nav.url = "https://www.nbc.com/".to_owned();
        let stale_nav = NavigationState {
            url: "https://www.youtube.com/".to_owned(),
            title: "NBC TV Network - Shows, Episodes, Schedule".to_owned(),
            is_loading: true,
            ..NavigationState::default()
        };
        mgr.update_navigation(first_id, stale_nav);
        assert_eq!(mgr.tab(first_id).unwrap().nav.title, "www.youtube.com");
    }

    #[test]
    fn tab_groups_create_rename_color_collapse_move_ungroup_and_close() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://a.example/");
        let t1 = mgr.active_tab_id();
        let t2 = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://b.example/",
            false,
        );
        let t3 = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://c.example/",
            false,
        );
        let t4_pinned = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://pinned.example/",
            false,
        );
        assert!(mgr.pin_tab(t4_pinned));

        // Pinned tabs are excluded from groups.
        let gid = mgr
            .create_group("Research", TabGroupColor::Blue, &[t1, t2, t4_pinned])
            .expect("create group");
        assert_eq!(mgr.group(gid).unwrap().tab_ids, vec![t1, t2]);
        assert_eq!(mgr.tab(t1).unwrap().group_id, Some(gid));
        assert_eq!(mgr.tab(t4_pinned).unwrap().group_id, None);

        assert!(mgr.rename_group(gid, "  Deep Work  "));
        assert_eq!(mgr.group(gid).unwrap().title, "Deep Work");
        assert!(!mgr.rename_group(gid, ""));
        assert!(!mgr.rename_group(gid, "   \t\n "));
        assert_eq!(mgr.group(gid).unwrap().title, "Deep Work");

        let blank_gid = mgr
            .create_group("   ", TabGroupColor::Gray, &[t3])
            .expect("create group with fallback title");
        assert_eq!(mgr.group(blank_gid).unwrap().title, "Group");
        let _ = mgr.ungroup_tab(t3);

        assert!(mgr.set_group_color(gid, TabGroupColor::Teal));
        assert_eq!(mgr.group(gid).unwrap().color, TabGroupColor::Teal);

        assert_eq!(mgr.toggle_group_collapsed(gid), Some(true));
        assert!(mgr.group(gid).unwrap().collapsed);
        assert_eq!(mgr.toggle_group_collapsed(gid), Some(false));

        // Move t3 into group, then ungroup t1.
        assert!(mgr.move_tab_to_group(t3, gid));
        assert_eq!(mgr.tab(t3).unwrap().group_id, Some(gid));
        assert_eq!(mgr.group(gid).unwrap().tab_ids, vec![t1, t2, t3]);

        assert_eq!(mgr.ungroup_tab(t1), Some(gid));
        assert_eq!(mgr.tab(t1).unwrap().group_id, None);
        assert_eq!(mgr.group(gid).unwrap().tab_ids, vec![t2, t3]);

        // Pinning a grouped tab automatically ungroups it.
        assert!(mgr.pin_tab(t2));
        assert_eq!(mgr.tab(t2).unwrap().group_id, None);
        assert_eq!(mgr.group(gid).unwrap().tab_ids, vec![t3]);

        // Closing the group removes remaining member tab t3 and deletes the group.
        let outcomes = mgr.close_group(gid);
        assert_eq!(outcomes.len(), 1);
        assert!(mgr.group(gid).is_none());
        assert!(mgr.tab(t3).is_none());
    }

    #[test]
    fn atomic_session_json_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!("rust-browser-tabs-{}", Uuid::new_v4()));
        let session_path = tmp_dir.join("session.json");

        let mut mgr = TabManager::new(EngineKind::Servo, "https://servo.org/");
        let t1 = mgr.active_tab_id();
        let t2 = mgr.new_tab(
            ContainerId::new("banking"),
            EngineKind::Servo,
            "https://bank.example/",
            true,
        );
        let t3 = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://docs.example/",
            false,
        );
        let gid = mgr
            .create_group("Finance", TabGroupColor::Green, &[t2, t3])
            .expect("create group");
        let _ = mgr.toggle_group_collapsed(gid);
        let _ = mgr.set_muted_tab(t1, true);
        let _ = mgr.park_tab(t3);

        mgr.save_session(&session_path).expect("save_session");
        assert!(session_path.is_file());

        // Verify no leftover temp files remain in tmp_dir.
        let entries: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);

        let restored = TabManager::load_session(&session_path, EngineKind::Servo)
            .expect("load_session");
        assert_eq!(restored.tabs().len(), 3);
        assert_eq!(restored.groups().len(), 1);
        assert_eq!(restored.active_tab_id(), t2);
        assert_eq!(restored.groups()[0].title, "Finance");
        assert_eq!(restored.groups()[0].color, TabGroupColor::Green);
        assert!(restored.groups()[0].collapsed);
        assert!(restored.tab(t1).unwrap().muted);
        assert_eq!(restored.tab(t3).unwrap().lifecycle, TabLifecycleState::Parked);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn zoom_stepping_duplicate_and_persistable_snapshot_exclude_ephemeral() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://servo.org/");
        let t1 = mgr.active_tab_id();
        assert_eq!(mgr.tab(t1).unwrap().zoom_factor, 1.0);
        assert_eq!(mgr.zoom_in(t1), Some(1.1));
        assert_eq!(mgr.zoom_in(t1), Some(1.25));
        assert_eq!(mgr.zoom_out(t1), Some(1.1));
        assert_eq!(mgr.reset_zoom(t1), Some(1.0));
        assert_eq!(mgr.set_zoom(t1, 99.0), Some(5.0));

        let dup = mgr.duplicate_tab(t1).expect("duplicate tab");
        assert_eq!(dup.nav.url, "https://servo.org/");
        assert_eq!(dup.zoom_factor, 5.0);
        assert_eq!(mgr.active_tab_id(), dup.id);

        let _ephem = mgr.new_tab(
            ContainerId::ephemeral(),
            EngineKind::Servo,
            "https://private.example/",
            true,
        );
        let persistable = mgr.to_persistable_snapshot();
        assert_eq!(persistable.tabs.len(), 2);
        assert!(persistable.tabs.iter().all(|t| !t.container_id.is_ephemeral()));
        assert_ne!(persistable.active_tab_id, Some(_ephem));
    }

    #[test]
    fn idle_auto_parking_keeps_warm_tabs_and_preserves_metadata_across_wake() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://active.example/");
        let active_id = mgr.active_tab_id();

        let t_old1 = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://old1.example/article",
            false,
        );
        mgr.update_navigation(
            t_old1,
            NavigationState {
                url: "https://old1.example/article".to_owned(),
                title: "Old Article 1".to_owned(),
                is_loading: false,
                can_go_back: true,
                can_go_forward: true,
            },
        );
        let _ = mgr.set_zoom(t_old1, 1.5);

        let t_old2 = mgr.new_tab(
            ContainerId::work(),
            EngineKind::Servo,
            "https://old2.example/",
            false,
        );
        let t_warm = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://warm.example/",
            false,
        );
        let t_pinned = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://pinned.example/",
            false,
        );
        assert!(mgr.pin_tab(t_pinned));

        let t_playing = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://audio.example/",
            false,
        );
        mgr.update_media(
            t_playing,
            TabMediaState {
                playback: MediaPlaybackState::Playing,
                ..TabMediaState::default()
            },
        );

        mgr.set_parking_policy(TabParkingPolicy {
            keep_warm_tabs: 1,
            park_after_secs: 60,
        });

        let base = Instant::now();
        mgr.touch_tab_activity_at(t_old1, base);
        mgr.touch_tab_activity_at(t_old2, base + Duration::from_secs(10));
        mgr.touch_tab_activity_at(t_warm, base + Duration::from_secs(90));
        mgr.touch_tab_activity_at(t_pinned, base);
        mgr.touch_tab_activity_at(t_playing, base);

        let parked = mgr.park_idle_tabs_at(base + Duration::from_secs(120));
        assert_eq!(parked.len(), 2);
        assert!(parked.contains(&t_old1));
        assert!(parked.contains(&t_old2));

        // Active, most recent warm, pinned, and playing-media tabs remain unparked.
        assert_eq!(mgr.tab(active_id).unwrap().lifecycle, TabLifecycleState::Active);
        assert_eq!(mgr.tab(t_warm).unwrap().lifecycle, TabLifecycleState::Background);
        assert_eq!(mgr.tab(t_pinned).unwrap().lifecycle, TabLifecycleState::Background);
        assert_eq!(mgr.tab(t_playing).unwrap().lifecycle, TabLifecycleState::Background);
        assert_eq!(mgr.parked_tab_count(), 2);
        assert_eq!(mgr.warm_tab_count(), 4);

        // Parked tab preserves URL, title, history flags, zoom, and container metadata.
        let parked_rec = mgr.tab(t_old1).unwrap();
        assert_eq!(parked_rec.lifecycle, TabLifecycleState::Parked);
        assert_eq!(parked_rec.nav.url, "https://old1.example/article");
        assert_eq!(parked_rec.nav.title, "Old Article 1");
        assert!(parked_rec.nav.can_go_back);
        assert!(parked_rec.nav.can_go_forward);
        assert_eq!(parked_rec.zoom_factor, 1.5);

        // Wake restores Background/Active cleanly without losing metadata.
        assert!(mgr.wake_tab(t_old1));
        let woken = mgr.tab(t_old1).unwrap();
        assert_eq!(woken.lifecycle, TabLifecycleState::Background);
        assert_eq!(woken.nav.url, "https://old1.example/article");
        assert!(woken.nav.can_go_back);
    }

    #[test]
    fn undo_close_tab_excludes_ephemeral_and_slot_jump_handles_9_as_last() {
        let mut mgr = TabManager::new(EngineKind::Servo, "https://first.example/");
        let t1 = mgr.active_tab_id();
        let t2 = mgr.new_tab(
            ContainerId::work(),
            EngineKind::Servo,
            "https://work.example/doc",
            true,
        );
        let t_eph = mgr.new_tab(
            ContainerId::ephemeral(),
            EngineKind::Servo,
            "https://secret.example/private",
            true,
        );
        let t3 = mgr.new_tab(
            ContainerId::default_container(),
            EngineKind::Servo,
            "https://last.example/",
            true,
        );

        assert_eq!(mgr.tab_id_for_slot(1), Some(t1));
        assert_eq!(mgr.tab_id_for_slot(2), Some(t2));
        assert_eq!(mgr.tab_id_for_slot(9), Some(t3));
        assert_eq!(mgr.adjacent_tab_id(1), Some(t1));
        assert_eq!(mgr.adjacent_tab_id(-1), Some(t_eph));

        // Closing ephemeral tab must NOT push onto closed-tab undo stack.
        let _ = mgr.close_tab(t_eph);
        assert_eq!(mgr.closed_tab_count(), 0);

        // Closing non-ephemeral Work tab pushes cleanly onto closed-tab stack.
        let _ = mgr.close_tab(t2);
        assert_eq!(mgr.closed_tab_count(), 1);
        let popped = mgr.pop_closed_tab().expect("closed work tab");
        assert_eq!(popped.url, "https://work.example/doc");
        assert_eq!(popped.container_id, ContainerId::work());
        assert_eq!(mgr.closed_tab_count(), 0);
    }
}
