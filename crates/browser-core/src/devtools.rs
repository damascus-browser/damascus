//! Shared Split-Plane DevTools panel, Servo RDP server, and Element Picker contracts.

use crate::agent::BoundingBox;
use serde::{Deserialize, Serialize};

/// Available panels inside the GPUI Split-Plane DevTools drawer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DevtoolsPanelKind {
    #[default]
    Network,
    Console,
    Storage,
    Privacy,
    ElementPicker,
    ServoRdp,
}

impl DevtoolsPanelKind {
    /// All DevTools panel tabs in display order.
    pub const ALL: [Self; 6] = [
        Self::Network,
        Self::Console,
        Self::Storage,
        Self::Privacy,
        Self::ElementPicker,
        Self::ServoRdp,
    ];

    /// Human-readable label for tab strip buttons.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network => "Network",
            Self::Console => "Console",
            Self::Storage => "Storage",
            Self::Privacy => "Privacy",
            Self::ElementPicker => "Elements",
            Self::ServoRdp => "Firefox RDP",
        }
    }
}

/// Active loopback endpoint and auth token for Servo's Firefox Remote Debugging Protocol server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevtoolsServerInfo {
    pub host: String,
    pub port: u16,
    pub token: String,
}

/// Inspected DOM element metadata returned by Element Picker hover/selection queries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PickedElementInfo {
    pub selector: String,
    pub tag: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub classes: Vec<String>,
    pub bbox: BoundingBox,
    #[serde(default)]
    pub computed_styles: Vec<(String, String)>,
    #[serde(default)]
    pub outer_html_preview: String,
}
