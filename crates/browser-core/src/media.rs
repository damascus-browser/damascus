//! Media playback, control, and external DRM handoff contracts.

use crate::TabId;
use serde::{Deserialize, Serialize};

/// Current playback state of a tab's active HTML5 media session.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaPlaybackState {
    #[default]
    None,
    Playing,
    Paused,
}

/// User-triggered media playback or mute command routed from shell chrome to the renderer.
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum MediaCommand {
    Play,
    Pause,
    TogglePlayPause,
    SeekSeconds(f64),
    SetMuted(bool),
}

/// Per-tab media metadata and mute status reported by the renderer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TabMediaState {
    pub playback: MediaPlaybackState,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub duration_secs: Option<f64>,
    pub position_secs: Option<f64>,
    pub muted: bool,
    pub has_audio: bool,
}

/// External browser target used when handing off EME/DRM-protected media playback (ADR 0001).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DrmHandoffTarget {
    SafariWebApp,
    FirefoxApp,
    ChromiumApp,
}

impl DrmHandoffTarget {
    /// Returns the platform-preferred external DRM handoff target.
    #[must_use]
    pub const fn default_for_current_os() -> Self {
        if cfg!(target_os = "macos") {
            Self::SafariWebApp
        } else {
            Self::FirefoxApp
        }
    }
}

/// How DRM requirement was detected for a tab.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DrmTrigger {
    /// Page invoked `navigator.requestMediaKeySystemAccess(...)`.
    RequestMediaKeySystemAccess,
    /// Domain matched an explicit DRM handoff rule.
    DomainRule,
}

/// Nonce-authenticated EME/DRM detection event emitted by the renderer for seamless external handoff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrmDetectionInfo {
    pub tab_id: TabId,
    pub url: String,
    pub key_system: String,
    pub trigger: DrmTrigger,
    pub recommended_target: DrmHandoffTarget,
}
