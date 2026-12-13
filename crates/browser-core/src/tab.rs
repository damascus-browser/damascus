//! Tab lifecycle, tab group, and session snapshot contracts.

use crate::{ContainerId, EngineKind, NavigationState, ResolvedTheme, TabId, TabMediaState};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use uuid::Uuid;

/// Unique identifier for a browser tab group.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TabGroupId(Uuid);

impl TabGroupId {
    /// Generates a new random tab group identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Returns the raw 16-byte UUID representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Reconstructs a [`TabGroupId`] from its raw 16-byte UUID representation.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }
}

impl Default for TabGroupId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TabGroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Firefox/native-aligned color palette for browser tab groups.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TabGroupColor {
    #[default]
    Blue,
    Purple,
    Pink,
    Red,
    Orange,
    Yellow,
    Green,
    Teal,
    Gray,
}

impl TabGroupColor {
    /// All supported tab group colors in display order.
    pub const ALL: [Self; 9] = [
        Self::Blue,
        Self::Purple,
        Self::Pink,
        Self::Red,
        Self::Orange,
        Self::Yellow,
        Self::Green,
        Self::Teal,
        Self::Gray,
    ];

    /// Deterministic RGB accent color tuned for Light and Dark browser chrome.
    #[must_use]
    pub const fn palette_rgb(self, theme: ResolvedTheme) -> (u8, u8, u8) {
        match (self, theme) {
            (Self::Blue, ResolvedTheme::Light) => (0x00, 0x60, 0xDF),
            (Self::Blue, ResolvedTheme::Dark) => (0x5B, 0xB3, 0xFF),
            (Self::Purple, ResolvedTheme::Light) => (0x7B, 0x3F, 0xE4),
            (Self::Purple, ResolvedTheme::Dark) => (0xB7, 0x8B, 0xFF),
            (Self::Pink, ResolvedTheme::Light) => (0xD6, 0x2F, 0x86),
            (Self::Pink, ResolvedTheme::Dark) => (0xFF, 0x7A, 0xBE),
            (Self::Red, ResolvedTheme::Light) => (0xD9, 0x2D, 0x20),
            (Self::Red, ResolvedTheme::Dark) => (0xFF, 0x78, 0x70),
            (Self::Orange, ResolvedTheme::Light) => (0xD9, 0x5F, 0x02),
            (Self::Orange, ResolvedTheme::Dark) => (0xFF, 0xA6, 0x4D),
            (Self::Yellow, ResolvedTheme::Light) => (0xB5, 0x7B, 0x00),
            (Self::Yellow, ResolvedTheme::Dark) => (0xF7, 0xC9, 0x48),
            (Self::Green, ResolvedTheme::Light) => (0x12, 0x80, 0x5C),
            (Self::Green, ResolvedTheme::Dark) => (0x4A, 0xDE, 0x80),
            (Self::Teal, ResolvedTheme::Light) => (0x0E, 0x74, 0x90),
            (Self::Teal, ResolvedTheme::Dark) => (0x38, 0xD9, 0xC0),
            (Self::Gray, ResolvedTheme::Light) => (0x5B, 0x64, 0x76),
            (Self::Gray, ResolvedTheme::Dark) => (0x98, 0xA2, 0xB3),
        }
    }

    /// Packed `0xRRGGBB` value for UI toolkits such as GPUI `rgb(...)`.
    #[must_use]
    pub const fn hex_rgb(self, theme: ResolvedTheme) -> u32 {
        let (r, g, b) = self.palette_rgb(theme);
        ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    }

    /// Human-readable color label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Blue => "Blue",
            Self::Purple => "Purple",
            Self::Pink => "Pink",
            Self::Red => "Red",
            Self::Orange => "Orange",
            Self::Yellow => "Yellow",
            Self::Green => "Green",
            Self::Teal => "Teal",
            Self::Gray => "Gray",
        }
    }
}

/// Named, colored, collapsible collection of tabs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabGroup {
    pub id: TabGroupId,
    pub title: String,
    pub color: TabGroupColor,
    pub collapsed: bool,
    pub tab_ids: Vec<TabId>,
}

impl TabGroup {
    /// Creates an expanded tab group with the given title, color, and initial member tabs.
    #[must_use]
    pub fn new(title: impl Into<String>, color: TabGroupColor, tab_ids: Vec<TabId>) -> Self {
        Self {
            id: TabGroupId::new(),
            title: title.into(),
            color,
            collapsed: false,
            tab_ids,
        }
    }
}

/// Runtime memory lifecycle state of a tab.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabLifecycleState {
    #[default]
    Active,
    Background,
    /// Suspended/parked tab whose renderer `WebView` has been released while preserving metadata.
    Parked,
}

const fn default_zoom_factor() -> f32 {
    1.0
}

/// Clamps a page zoom factor to a safe finite range `[0.25, 5.0]`, defaulting invalid values to `1.0`.
#[must_use]
pub fn clamp_zoom_factor(zoom_factor: f32) -> f32 {
    if zoom_factor.is_finite() {
        zoom_factor.clamp(0.25, 5.0)
    } else {
        1.0
    }
}

/// Serializable state of an open browser tab.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TabRecord {
    pub id: TabId,
    pub group_id: Option<TabGroupId>,
    pub container_id: ContainerId,
    pub pinned: bool,
    pub muted: bool,
    pub lifecycle: TabLifecycleState,
    pub nav: NavigationState,
    pub media: TabMediaState,
    pub blocked_count: u64,
    pub engine_kind: EngineKind,
    #[serde(default = "default_zoom_factor")]
    pub zoom_factor: f32,
}

impl TabRecord {
    /// Creates a new tab record initialized with default navigation and media state.
    #[must_use]
    pub fn new(id: TabId, container_id: ContainerId, engine_kind: EngineKind) -> Self {
        Self {
            id,
            group_id: None,
            container_id,
            pinned: false,
            muted: false,
            lifecycle: TabLifecycleState::Active,
            nav: NavigationState::default(),
            media: TabMediaState::default(),
            blocked_count: 0,
            engine_kind,
            zoom_factor: default_zoom_factor(),
        }
    }
}

/// Serializable snapshot of tabs, tab groups, and active tab selection for session persistence.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub tabs: Vec<TabRecord>,
    pub groups: Vec<TabGroup>,
    pub active_tab_id: Option<TabId>,
}

impl SessionSnapshot {
    /// Normalizes cross-references after deserializing an untrusted or partial session file:
    /// deduplicates tabs by [`TabId`] and groups by [`TabGroupId`] (keeping first occurrences),
    /// removes missing tab IDs from groups, clears dangling `group_id` pointers on tabs,
    /// ensures each tab belongs to at most one group, and repairs `active_tab_id` if missing.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        let mut seen_tabs = HashSet::new();
        self.tabs.retain(|t| seen_tabs.insert(t.id));

        let mut seen_groups = HashSet::new();
        self.groups.retain(|g| seen_groups.insert(g.id));

        let mut tab_to_group: HashMap<TabId, TabGroupId> = HashMap::new();

        for group in &mut self.groups {
            let mut seen_in_group = HashSet::new();
            group.tab_ids.retain(|tid| {
                seen_tabs.contains(tid)
                    && seen_in_group.insert(*tid)
                    && !tab_to_group.contains_key(tid)
            });
            for &tid in &group.tab_ids {
                tab_to_group.insert(tid, group.id);
            }
        }

        // Remove empty groups that have zero valid tabs.
        self.groups.retain(|g| !g.tab_ids.is_empty());

        for tab in &mut self.tabs {
            tab.group_id = tab_to_group.get(&tab.id).copied();
            if tab.pinned {
                tab.group_id = None;
            }
        }

        // Keep group tab_ids consistent if pinned tabs were ungrouped.
        let grouped_tabs: HashSet<TabId> = self
            .tabs
            .iter()
            .filter_map(|t| t.group_id.map(|_| t.id))
            .collect();
        for group in &mut self.groups {
            group.tab_ids.retain(|tid| grouped_tabs.contains(tid));
        }
        self.groups.retain(|g| !g.tab_ids.is_empty());

        if let Some(active) = self.active_tab_id
            && !seen_tabs.contains(&active)
        {
            self.active_tab_id = self.tabs.first().map(|t| t.id);
        } else if self.active_tab_id.is_none() {
            self.active_tab_id = self.tabs.first().map(|t| t.id);
        }

        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_deduplicates_duplicate_tab_ids_and_group_ids_without_dropping_third_tabs() {
        let t1_id = TabId::new();
        let t2_id = TabId::new();
        let t3_id = TabId::new();

        let mut t1_first = TabRecord::new(t1_id, ContainerId::default_container(), EngineKind::Servo);
        t1_first.nav.title = "First T1".to_owned();
        let mut t1_dup = TabRecord::new(t1_id, ContainerId::default_container(), EngineKind::Servo);
        t1_dup.nav.title = "Duplicate T1".to_owned();

        let mut t2 = TabRecord::new(t2_id, ContainerId::new("work"), EngineKind::Servo);
        t2.nav.title = "Tab Two".to_owned();

        let mut t3 = TabRecord::new(t3_id, ContainerId::default_container(), EngineKind::Servo);
        t3.nav.title = "Tab Three".to_owned();

        let g1_id = TabGroupId::new();
        let g2_id = TabGroupId::new();

        let g1_first = TabGroup {
            id: g1_id,
            title: "Primary Group".to_owned(),
            color: TabGroupColor::Blue,
            collapsed: false,
            tab_ids: vec![t1_id, t1_id, t2_id],
        };
        let g1_dup = TabGroup {
            id: g1_id,
            title: "Shadow Duplicate Group".to_owned(),
            color: TabGroupColor::Red,
            collapsed: true,
            tab_ids: vec![t3_id],
        };
        let g2 = TabGroup {
            id: g2_id,
            title: "Second Group".to_owned(),
            color: TabGroupColor::Green,
            collapsed: false,
            tab_ids: vec![t2_id, t3_id],
        };

        let normalized = SessionSnapshot {
            tabs: vec![t1_first, t1_dup, t2, t3],
            groups: vec![g1_first, g1_dup, g2],
            active_tab_id: Some(t3_id),
        }
        .normalized();

        // Unique tabs: t1 (first occurrence kept), t2, t3 (zero dropped third tabs).
        assert_eq!(normalized.tabs.len(), 3);
        assert_eq!(normalized.tabs[0].id, t1_id);
        assert_eq!(normalized.tabs[0].nav.title, "First T1");
        assert_eq!(normalized.tabs[1].id, t2_id);
        assert_eq!(normalized.tabs[2].id, t3_id);
        assert_eq!(normalized.tabs[2].nav.title, "Tab Three");

        // Unique groups: g1 (first occurrence kept) and g2 (with t2 claimed by g1, leaving t3 in g2).
        assert_eq!(normalized.groups.len(), 2);
        assert_eq!(normalized.groups[0].id, g1_id);
        assert_eq!(normalized.groups[0].title, "Primary Group");
        assert_eq!(normalized.groups[0].tab_ids, vec![t1_id, t2_id]);
        assert_eq!(normalized.groups[1].id, g2_id);
        assert_eq!(normalized.groups[1].tab_ids, vec![t3_id]);

        // Tab group pointers match surviving groups.
        assert_eq!(normalized.tabs[0].group_id, Some(g1_id));
        assert_eq!(normalized.tabs[1].group_id, Some(g1_id));
        assert_eq!(normalized.tabs[2].group_id, Some(g2_id));
        assert_eq!(normalized.active_tab_id, Some(t3_id));
    }
}
