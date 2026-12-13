//! Shared domain types, policies, and engine backend contract for the Profile C+ Rust browser.

pub mod agent;
pub mod credentials;
pub mod devtools;
pub mod media;
pub mod privacy;
pub mod tab;
pub mod telemetry;

pub use agent::{
    ActRequest, AgentBannerState, AgentStatusSnapshot, AxNodeSnapshot, BoundingBox,
    BrowserStatusSnapshot, CapabilityScope, CapabilitySinkKind, CapabilityTokenClaims,
    ConsoleEntry, CookieRecord, DomAxSnapshot, ElementAction, ElementActionResult, ElementRef,
    InterceptAction, NavOp, NetworkEntry, NetworkInterceptRule, PrivacyEventSink, PrivacyOp,
    ScreenshotOutput, SetOfMarkLabel, SettledResult, SinkApprovalRequest, SinkDecision,
    SnapshotDiffOp, SnapshotOpts, StorageSnapshot, TabOp, TrustedFillSummary, WaitSettledOptions,
};
pub use credentials::{
    AutofillFillPayload, AutofillFormEvent, DetectedFormField, FormFieldKind,
    WebAuthnCeremonyRequest, WebAuthnCeremonyResponse, WebAuthnKind,
};
pub use devtools::{DevtoolsPanelKind, DevtoolsServerInfo, PickedElementInfo};
pub use media::{
    DrmDetectionInfo, DrmHandoffTarget, DrmTrigger, MediaCommand, MediaPlaybackState, TabMediaState,
};
pub use privacy::{
    FingerprintLevel, FingerprintPolicy, PrivacyDecisionKind, PrivacyFilterEvent,
    PrivacyStatsSnapshot, ResourceKind, derive_farbling_seed, extract_etld_plus_one,
    generate_session_farbling_secret, normalize_domain_host,
};
pub use tab::{
    SessionSnapshot, TabGroup, TabGroupColor, TabGroupId, TabLifecycleState, TabRecord,
    clamp_zoom_factor,
};
pub use telemetry::{CompositingPath, CompositingStats, FramePacingMetrics};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

/// Unique identifier for a browser tab.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TabId(Uuid);

impl TabId {
    /// Generates a new random tab identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Returns the raw 16-byte UUID representation for zero-copy Mach/IPC payloads.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Reconstructs a [`TabId`] from its raw 16-byte UUID representation.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }
}

impl Default for TabId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique identifier for an isolated cookie/storage container.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ContainerId(String);

impl ContainerId {
    /// Default personal browsing container.
    #[must_use]
    pub fn default_container() -> Self {
        Self("default".to_owned())
    }

    /// Personal browsing container (`"personal"`).
    #[must_use]
    pub fn personal() -> Self {
        Self("personal".to_owned())
    }

    /// Work browsing container (`"work"`).
    #[must_use]
    pub fn work() -> Self {
        Self("work".to_owned())
    }

    /// Shopping browsing container (`"shopping"`).
    #[must_use]
    pub fn shopping() -> Self {
        Self("shopping".to_owned())
    }

    /// Ephemeral/private container (`"ephemeral"`), excluded from disk history and session restore.
    #[must_use]
    pub fn ephemeral() -> Self {
        Self("ephemeral".to_owned())
    }

    /// Creates a named container identifier (e.g., `"work"`, `"banking"`, `"ephemeral-1"`).
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Returns the container name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when this container is ephemeral (private/temporary) and must never be
    /// persisted to disk history, DNS caches, or session snapshots.
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        self.0 == "ephemeral" || self.0.starts_with("ephemeral-")
    }
}

/// User-facing metadata and isolation policy for a browsing container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerProfile {
    pub id: ContainerId,
    pub name: String,
    pub color_hex: u32,
    /// Private/Temp container: excluded from disk history & session restore.
    pub ephemeral: bool,
}

impl ContainerProfile {
    /// Returns the built-in container profiles (`Personal`, `Work`, `Shopping`, `Private / Ephemeral`).
    #[must_use]
    pub fn builtins() -> Vec<Self> {
        vec![
            Self {
                id: ContainerId::personal(),
                name: "Personal".to_owned(),
                color_hex: 0x0060DF,
                ephemeral: false,
            },
            Self {
                id: ContainerId::work(),
                name: "Work".to_owned(),
                color_hex: 0x0E7490,
                ephemeral: false,
            },
            Self {
                id: ContainerId::shopping(),
                name: "Shopping".to_owned(),
                color_hex: 0xD95F02,
                ephemeral: false,
            },
            Self {
                id: ContainerId::ephemeral(),
                name: "Private (Ephemeral)".to_owned(),
                color_hex: 0x7B3FE4,
                ephemeral: true,
            },
        ]
    }
}

impl Default for ContainerId {
    fn default() -> Self {
        Self::default_container()
    }
}

/// Logical and physical viewport dimensions plus HiDPI scale factor.
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ViewportSize {
    /// Logical width in CSS/points pixels.
    pub width: u32,
    /// Logical height in CSS/points pixels.
    pub height: u32,
    /// Display scale factor (e.g., `2.0` on Retina, `1.25`/`1.5` on Linux Wayland fractional HiDPI).
    pub scale_factor: f32,
}

impl ViewportSize {
    /// Creates a validated viewport size, clamping zero dimensions and invalid scale factors.
    #[must_use]
    pub fn new(width: u32, height: u32, scale_factor: f32) -> Self {
        let clamped_scale = if scale_factor.is_finite() && scale_factor > 0.0 {
            scale_factor.clamp(0.5, 4.0)
        } else {
            1.0
        };
        Self {
            width: width.max(1),
            height: height.max(1),
            scale_factor: clamped_scale,
        }
    }

    /// Returns physical pixel width rounded to at least 1 pixel.
    #[must_use]
    pub fn physical_width(&self) -> u32 {
        ((self.width as f32) * self.scale_factor).round().max(1.0) as u32
    }

    /// Returns physical pixel height rounded to at least 1 pixel.
    #[must_use]
    pub fn physical_height(&self) -> u32 {
        ((self.height as f32) * self.scale_factor).round().max(1.0) as u32
    }
}

impl Default for ViewportSize {
    fn default() -> Self {
        Self::new(1280, 800, 2.0)
    }
}

/// User-configured browser chrome theme mode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    /// Follow the operating system's live Dark/Light preference.
    #[default]
    System,
    /// Force Light mode.
    Light,
    /// Force Dark mode.
    Dark,
}

/// Concrete Light or Dark color scheme resolved from [`ThemeMode`] + OS appearance.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolvedTheme {
    Light,
    Dark,
}

impl ThemeMode {
    /// Resolves this mode against the current OS appearance.
    #[must_use]
    pub fn resolve(self, os_theme: ResolvedTheme) -> ResolvedTheme {
        match self {
            Self::System => os_theme,
            Self::Light => ResolvedTheme::Light,
            Self::Dark => ResolvedTheme::Dark,
        }
    }
}

/// Policy controlling how `prefers-color-scheme` is exposed to untrusted web content.
///
/// Browser chrome theme is decoupled from web content to support strict anti-fingerprinting.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebColorSchemePolicy {
    /// Mirror the browser's resolved Dark/Light theme (best usability; standard privacy).
    #[default]
    MirrorOs,
    /// Always report `prefers-color-scheme: light` to websites (Tor/Mullvad/Firefox RFP uniformity).
    StrictRfpLight,
    /// Always report `prefers-color-scheme: dark` to websites.
    ForceDark,
}

impl WebColorSchemePolicy {
    /// Resolves the `prefers-color-scheme` value sent to web content.
    #[must_use]
    pub fn resolve_web_scheme(self, chrome_theme: ResolvedTheme) -> ResolvedTheme {
        match self {
            Self::MirrorOs => chrome_theme,
            Self::StrictRfpLight => ResolvedTheme::Light,
            Self::ForceDark => ResolvedTheme::Dark,
        }
    }
}

/// Rendering engine backend identity behind the [`EngineBackend`] contract.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EngineKind {
    /// Lightweight out-of-process GPU/IOSurface test renderer (Milestone 0 fast iteration).
    #[default]
    TestRenderer,
    /// Servo v0.9+ parallel web rendering engine.
    Servo,
    /// External DRM handoff (Safari Web App on macOS; Firefox/Chromium `--app` on Linux).
    ExternalDrmHandoff,
}

/// Per-domain engine and color-scheme policy router.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DomainPolicy {
    default_engine: EngineKind,
    default_web_scheme: WebColorSchemePolicy,
    domain_engines: BTreeMap<String, EngineKind>,
    domain_web_schemes: BTreeMap<String, WebColorSchemePolicy>,
}

impl DomainPolicy {
    /// Creates a policy with explicit defaults.
    #[must_use]
    pub fn new(default_engine: EngineKind, default_web_scheme: WebColorSchemePolicy) -> Self {
        Self {
            default_engine,
            default_web_scheme,
            domain_engines: BTreeMap::new(),
            domain_web_schemes: BTreeMap::new(),
        }
    }

    /// Registers a per-domain engine override (exact host or suffix match).
    pub fn set_engine_override(&mut self, domain: impl Into<String>, engine: EngineKind) {
        self.domain_engines
            .insert(domain.into().to_ascii_lowercase(), engine);
    }

    /// Registers a per-domain `prefers-color-scheme` override.
    pub fn set_web_scheme_override(
        &mut self,
        domain: impl Into<String>,
        policy: WebColorSchemePolicy,
    ) {
        self.domain_web_schemes
            .insert(domain.into().to_ascii_lowercase(), policy);
    }

    /// Resolves which engine should render the given URL.
    #[must_use]
    pub fn resolve_engine(&self, url: &Url) -> EngineKind {
        let Some(host) = url.host_str() else {
            return self.default_engine;
        };
        lookup_domain_rule(&self.domain_engines, host).unwrap_or(self.default_engine)
    }

    /// Resolves the `prefers-color-scheme` policy for the given URL.
    #[must_use]
    pub fn resolve_web_scheme(&self, url: &Url, chrome_theme: ResolvedTheme) -> ResolvedTheme {
        let policy = url
            .host_str()
            .and_then(|host| lookup_domain_rule(&self.domain_web_schemes, host))
            .unwrap_or(self.default_web_scheme);
        policy.resolve_web_scheme(chrome_theme)
    }
}

fn lookup_domain_rule<T: Copy>(map: &BTreeMap<String, T>, host: &str) -> Option<T> {
    let lower = host.to_ascii_lowercase();
    if let Some(&val) = map.get(&lower) {
        return Some(val);
    }
    let mut remainder = lower.as_str();
    while let Some((_, parent)) = remainder.split_once('.') {
        if let Some(&val) = map.get(parent) {
            return Some(val);
        }
        remainder = parent;
    }
    None
}

/// Mouse button identifier for viewport input events.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Keyboard modifier flags attached to input events.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Modifiers {
    pub shift: bool,
    pub control: bool,
    pub alt: bool,
    pub platform: bool,
}

/// Platform-neutral input events forwarded from the GPUI shell to the active renderer process.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    PointerMove {
        x: f32,
        y: f32,
    },
    PointerDown {
        x: f32,
        y: f32,
        button: MouseButton,
        modifiers: Modifiers,
    },
    PointerUp {
        x: f32,
        y: f32,
        button: MouseButton,
        modifiers: Modifiers,
    },
    Scroll {
        delta_x: f32,
        delta_y: f32,
        x: f32,
        y: f32,
    },
    KeyDown {
        key: String,
        modifiers: Modifiers,
    },
    KeyUp {
        key: String,
        modifiers: Modifiers,
    },
    ImeCommit {
        text: String,
    },
    Pinch {
        magnification: f32,
        x: f32,
        y: f32,
    },
}

/// Navigation status of a tab or engine instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavigationState {
    pub url: String,
    pub title: String,
    pub is_loading: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

impl Default for NavigationState {
    fn default() -> Self {
        Self {
            url: "about:blank".to_owned(),
            title: "New Tab".to_owned(),
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        }
    }
}

/// Query parameters for in-page text search (`Cmd+F`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindInPageQuery {
    pub text: String,
    pub case_sensitive: bool,
    pub forward: bool,
    pub find_next: bool,
}

/// Match count result for an in-page text search query.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindInPageResult {
    /// 1-based index of the active match; `0` when there are no matches.
    pub active_match: usize,
    pub total_matches: usize,
}

/// Action dispatched from a page or link context menu.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextMenuActionKind {
    GoBack,
    GoForward,
    Reload,
    OpenLinkInNewTab { url: String },
    CopyLink { url: String },
    SaveLinkAs { url: String },
    CopySelection { text: String },
    CopyImageLocation { url: String },
}

/// Hit-test metadata emitted by the renderer for displaying a native/GPUI context menu.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuPayload {
    pub x: i32,
    pub y: i32,
    pub link_url: Option<String>,
    pub media_url: Option<String>,
    pub selection_text: Option<String>,
    pub editable: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Lifecycle state of a file download managed by the shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadState {
    Queued,
    InProgress,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

/// Persistent download record tracked across shell UI and SQLite storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: u64,
    pub tab_id: Option<TabId>,
    pub url: String,
    pub filename: String,
    pub dest_path: String,
    pub mime_type: String,
    pub received_bytes: u64,
    pub total_bytes: Option<u64>,
    pub state: DownloadState,
    pub error: Option<String>,
}

/// Normalized RGBA background color reported by an engine so resize catch-up strips match the page.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Default light page background.
    pub const LIGHT_BG: Self = Self::new(247, 248, 250, 255);
    /// Default dark page background.
    pub const DARK_BG: Self = Self::new(20, 23, 30, 255);
}

/// Metadata accompanying every zero-copy rendered frame from an [`EngineBackend`].
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RenderedFrameMeta {
    pub tab_id: TabId,
    pub frame_id: u64,
    pub physical_width: u32,
    pub physical_height: u32,
    pub scale_factor: f32,
    pub background: RgbaColor,
    /// `true` for bottom-up GL FBO surfaces (`servo`/`surfman`), `false` for top-down pixel buffers.
    pub y_flipped: bool,
    pub compositing_path: CompositingPath,
}

/// Errors returned by [`EngineBackend`] implementations.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("surface allocation failed: {0}")]
    SurfaceAllocation(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Core rendering engine trait implemented inside `engine-host` by the fast Milestone 0
/// test renderer and inside the isolated `engines/servo-host` package for Servo `v0.9+`.
pub trait EngineBackend: Send {
    /// Returns the engine kind implemented by this backend.
    fn kind(&self) -> EngineKind;

    /// Resizes the offscreen render target to match the viewport's logical size and scale factor.
    fn resize(&mut self, viewport: ViewportSize) -> Result<(), EngineError>;

    /// Navigates to the given URL string (normalized if scheme is omitted).
    fn navigate(&mut self, raw_url: &str) -> Result<NavigationState, EngineError>;

    /// Reloads the current page.
    fn reload(&mut self) -> Result<NavigationState, EngineError>;

    /// Navigates backward in session history if available.
    fn go_back(&mut self) -> Result<NavigationState, EngineError>;

    /// Navigates forward in session history if available.
    fn go_forward(&mut self) -> Result<NavigationState, EngineError>;

    /// Updates the web content `prefers-color-scheme` setting live without reloading.
    fn set_color_scheme(&mut self, theme: ResolvedTheme);

    /// Mutes or unmutes audio output for the active tab.
    fn set_muted(&mut self, _muted: bool) {}

    /// Dispatches a media playback/seek/mute command to the active tab.
    fn media_command(&mut self, _cmd: MediaCommand) {}

    /// Delivers a user input event (mouse, scroll, keyboard, IME, pinch) to the page.
    fn handle_input(&mut self, event: InputEvent);

    /// Advances animations/layout and renders the next frame into the backend's active surface.
    fn render_frame(&mut self) -> Result<RenderedFrameMeta, EngineError>;

    /// Returns the latest navigation state.
    fn navigation_state(&self) -> &NavigationState;

    /// Sets the page zoom factor (clamped `[0.25, 5.0]` by implementations).
    fn set_zoom(&mut self, _zoom_factor: f32) -> Result<(), EngineError> {
        Ok(())
    }

    /// Searches for text within the active page and highlights matches.
    fn find_in_page(&mut self, _query: FindInPageQuery) -> Result<FindInPageResult, EngineError> {
        Ok(FindInPageResult::default())
    }

    /// Clears active in-page search highlights.
    fn clear_find_in_page(&mut self) -> Result<(), EngineError> {
        Ok(())
    }
}

/// Normalizes user-typed address bar input into a valid URL string.
pub fn normalize_address_input(input: &str) -> Result<Url, EngineError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Url::parse("about:blank").map_err(|e| EngineError::InvalidUrl(e.to_string()));
    }
    if let Ok(url) = Url::parse(trimmed) {
        return Ok(url);
    }
    let with_scheme = format!("https://{trimmed}");
    Url::parse(&with_scheme).map_err(|e| EngineError::InvalidUrl(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewport_size_calculates_fractional_hidpi_pixels() {
        let vp = ViewportSize::new(1000, 600, 1.25);
        assert_eq!(vp.physical_width(), 1250);
        assert_eq!(vp.physical_height(), 750);

        let zero = ViewportSize::new(0, 0, f32::NAN);
        assert_eq!(zero.width, 1);
        assert_eq!(zero.height, 1);
        assert_eq!(zero.scale_factor, 1.0);
    }

    #[test]
    fn theme_and_rfp_web_scheme_decoupling() {
        assert_eq!(
            ThemeMode::System.resolve(ResolvedTheme::Dark),
            ResolvedTheme::Dark
        );
        assert_eq!(
            ThemeMode::Light.resolve(ResolvedTheme::Dark),
            ResolvedTheme::Light
        );
        assert_eq!(
            WebColorSchemePolicy::StrictRfpLight.resolve_web_scheme(ResolvedTheme::Dark),
            ResolvedTheme::Light
        );
        assert_eq!(
            WebColorSchemePolicy::MirrorOs.resolve_web_scheme(ResolvedTheme::Dark),
            ResolvedTheme::Dark
        );
    }

    #[test]
    fn domain_policy_matches_exact_and_parent_suffixes() {
        let mut policy = DomainPolicy::new(EngineKind::Servo, WebColorSchemePolicy::StrictRfpLight);
        policy.set_engine_override("netflix.com", EngineKind::ExternalDrmHandoff);
        policy.set_web_scheme_override("github.com", WebColorSchemePolicy::ForceDark);

        let netflix_sub = Url::parse("https://www.netflix.com/watch/123").unwrap();
        assert_eq!(
            policy.resolve_engine(&netflix_sub),
            EngineKind::ExternalDrmHandoff
        );

        let docs_gh = Url::parse("https://docs.github.com/en").unwrap();
        assert_eq!(policy.resolve_engine(&docs_gh), EngineKind::Servo);
        assert_eq!(
            policy.resolve_web_scheme(&docs_gh, ResolvedTheme::Light),
            ResolvedTheme::Dark
        );

        let other = Url::parse("https://example.org").unwrap();
        assert_eq!(
            policy.resolve_web_scheme(&other, ResolvedTheme::Dark),
            ResolvedTheme::Light
        );
    }

    #[test]
    fn normalize_address_adds_https_when_missing() {
        assert_eq!(
            normalize_address_input("servo.org").unwrap().as_str(),
            "https://servo.org/"
        );
        assert_eq!(
            normalize_address_input("about:blank").unwrap().as_str(),
            "about:blank"
        );
        assert_eq!(
            normalize_address_input("   ").unwrap().as_str(),
            "about:blank"
        );
    }

    #[test]
    fn tab_id_bytes_roundtrip() {
        let id = TabId::new();
        let bytes = *id.as_bytes();
        let restored = TabId::from_bytes(bytes);
        assert_eq!(id, restored);
        assert_eq!(restored.as_bytes(), &bytes);
    }

    #[test]
    fn compositing_path_u8_roundtrip_and_zero_copy_check() {
        for (path, byte, zero_copy) in [
            (CompositingPath::MacOsIosurfaceZeroCopy, 0, true),
            (CompositingPath::LinuxDmaBufZeroCopy, 1, true),
            (CompositingPath::HeadlessTest, 2, false),
            (CompositingPath::CpuReadbackFallback, 3, false),
        ] {
            assert_eq!(path.to_u8(), byte);
            assert_eq!(CompositingPath::from_u8(byte), path);
            assert_eq!(path.is_zero_copy(), zero_copy);
        }
        assert_eq!(
            CompositingPath::from_u8(255),
            CompositingPath::CpuReadbackFallback
        );
    }

    #[test]
    fn tab_group_palette_is_distinct_between_light_and_dark() {
        for color in TabGroupColor::ALL {
            let light = color.palette_rgb(ResolvedTheme::Light);
            let dark = color.palette_rgb(ResolvedTheme::Dark);
            assert_ne!(light, dark);
            assert_ne!(color.hex_rgb(ResolvedTheme::Light), 0);
            assert!(!color.label().is_empty());
        }
    }

    #[test]
    fn session_snapshot_json_roundtrip_and_normalization() {
        let mut t1 = TabRecord::new(TabId::new(), ContainerId::default_container(), EngineKind::Servo);
        t1.nav.url = "https://servo.org/".to_owned();
        t1.nav.title = "Servo".to_owned();
        t1.media = TabMediaState {
            playback: MediaPlaybackState::Playing,
            title: Some("Sample Video".to_owned()),
            artist: None,
            duration_secs: Some(60.0),
            position_secs: Some(12.5),
            muted: false,
            has_audio: true,
        };

        let mut t2_pinned =
            TabRecord::new(TabId::new(), ContainerId::new("work"), EngineKind::Servo);
        t2_pinned.pinned = true;

        let orphan_tab = TabId::new();
        let mut group = TabGroup::new("Research", TabGroupColor::Teal, vec![t1.id, t2_pinned.id, orphan_tab]);
        group.collapsed = true;
        let group_id = group.id;

        let snapshot = SessionSnapshot {
            tabs: vec![t1.clone(), t2_pinned.clone()],
            groups: vec![group],
            active_tab_id: Some(orphan_tab),
        }
        .normalized();

        assert_eq!(snapshot.groups.len(), 1);
        assert_eq!(snapshot.groups[0].id, group_id);
        assert_eq!(snapshot.groups[0].tab_ids, vec![t1.id]);
        assert_eq!(snapshot.tabs[0].group_id, Some(group_id));
        assert_eq!(snapshot.tabs[1].group_id, None);
        assert_eq!(snapshot.active_tab_id, Some(t1.id));

        let json = serde_json::to_string(&snapshot).expect("serialize SessionSnapshot");
        let parsed: SessionSnapshot =
            serde_json::from_str(&json).expect("deserialize SessionSnapshot");
        assert_eq!(parsed, snapshot);
    }

    #[test]
    fn privacy_and_drm_types_serialize_cleanly() {
        let info = DrmDetectionInfo {
            tab_id: TabId::new(),
            url: "https://example.org/watch".to_owned(),
            key_system: "com.widevine.alpha".to_owned(),
            trigger: DrmTrigger::RequestMediaKeySystemAccess,
            recommended_target: DrmHandoffTarget::default_for_current_os(),
        };
        let encoded = serde_json::to_string(&info).expect("serialize DrmDetectionInfo");
        let decoded: DrmDetectionInfo =
            serde_json::from_str(&encoded).expect("deserialize DrmDetectionInfo");
        assert_eq!(decoded, info);

        let ev = PrivacyFilterEvent {
            timestamp_ms: 1_700_000_000_000,
            url: "https://tracker.example/pixel.js".to_owned(),
            source_host: "news.example".to_owned(),
            resource_kind: ResourceKind::Script,
            decision: PrivacyDecisionKind::BlockedCname,
            rule: Some("||tracker.example^".to_owned()),
            source_list: Some("HaGeZi Pro".to_owned()),
            latency_us: 120,
        };
        let ev_json = serde_json::to_string(&ev).expect("serialize PrivacyFilterEvent");
        let ev_back: PrivacyFilterEvent =
            serde_json::from_str(&ev_json).expect("deserialize PrivacyFilterEvent");
        assert_eq!(ev_back, ev);
        assert_eq!(ev_back.recommended_cache_ttl_secs(), 60);

        let doc_ev = PrivacyFilterEvent {
            resource_kind: ResourceKind::Document,
            decision: PrivacyDecisionKind::Allowed,
            ..ev
        };
        assert_eq!(doc_ev.recommended_cache_ttl_secs(), 0);
    }

    #[test]
    fn container_profiles_and_m0_contracts_roundtrip() {
        assert!(!ContainerId::personal().is_ephemeral());
        assert!(!ContainerId::work().is_ephemeral());
        assert!(!ContainerId::shopping().is_ephemeral());
        assert!(ContainerId::ephemeral().is_ephemeral());
        assert!(ContainerId::new("ephemeral-42").is_ephemeral());

        let builtins = ContainerProfile::builtins();
        assert_eq!(builtins.len(), 4);
        assert_eq!(builtins.iter().filter(|p| p.ephemeral).count(), 1);

        let query = FindInPageQuery {
            text: "rust".to_owned(),
            case_sensitive: false,
            forward: true,
            find_next: false,
        };
        let q_json = serde_json::to_string(&query).expect("serialize FindInPageQuery");
        let q_back: FindInPageQuery = serde_json::from_str(&q_json).expect("deserialize");
        assert_eq!(q_back, query);

        let dl = DownloadItem {
            id: 7,
            tab_id: Some(TabId::new()),
            url: "https://example.org/archive.zip".to_owned(),
            filename: "archive.zip".to_owned(),
            dest_path: "/tmp/archive.zip".to_owned(),
            mime_type: "application/zip".to_owned(),
            received_bytes: 1024,
            total_bytes: Some(2048),
            state: DownloadState::InProgress,
            error: None,
        };
        let dl_json = serde_json::to_string(&dl).expect("serialize DownloadItem");
        let dl_back: DownloadItem = serde_json::from_str(&dl_json).expect("deserialize");
        assert_eq!(dl_back, dl);

        // Legacy TabRecord JSON without `zoom_factor` defaults to 1.0.
        let legacy_tab = serde_json::json!({
            "id": TabId::new(),
            "group_id": null,
            "container_id": ContainerId::default_container(),
            "pinned": false,
            "muted": false,
            "lifecycle": "Active",
            "nav": NavigationState::default(),
            "media": TabMediaState::default(),
            "blocked_count": 0,
            "engine_kind": "Servo"
        });
        let tab: TabRecord = serde_json::from_value(legacy_tab).expect("deserialize legacy TabRecord");
        assert_eq!(tab.zoom_factor, 1.0);
    }

    #[test]
    fn pass2_agent_credentials_devtools_dtos_roundtrip_and_redact_secrets() {
        let tab_id = TabId::new();
        let claims = CapabilityTokenClaims {
            token_id: Uuid::new_v4(),
            scopes: vec![
                CapabilityScope::ReadInspect,
                CapabilityScope::NavigateControl,
            ],
            issued_at_ms: 1_000,
            expires_at_ms: 901_000,
            agent_name: "pi-agent".to_owned(),
            tab_scope: Some(tab_id),
        };
        assert!(claims.has_scope(CapabilityScope::ReadInspect));
        assert!(!claims.has_scope(CapabilityScope::AdminSink));
        assert!(!claims.is_expired(500_000));
        assert!(claims.is_expired(901_000));
        let claims_round: CapabilityTokenClaims =
            serde_json::from_str(&serde_json::to_string(&claims).unwrap()).unwrap();
        assert_eq!(claims_round, claims);

        let bbox = BoundingBox {
            x: 10.0,
            y: 20.0,
            width: 100.0,
            height: 40.0,
        };
        assert!(bbox.is_valid());
        assert_eq!(bbox.center(), (60.0, 40.0));

        let snapshot = DomAxSnapshot {
            snapshot_id: 7,
            generation: 3,
            url: "https://example.org/".to_owned(),
            title: "Example".to_owned(),
            is_diff: true,
            root: None,
            diff_ops: vec![
                SnapshotDiffOp::Added {
                    parent_key: "root".to_owned(),
                    node: AxNodeSnapshot {
                        ref_id: Some("e1".to_owned()),
                        node_key: "btn-1".to_owned(),
                        role: "button".to_owned(),
                        name: "Submit".to_owned(),
                        value: None,
                        states: vec!["focusable".to_owned()],
                        bbox: Some(bbox),
                        children: Vec::new(),
                    },
                },
                SnapshotDiffOp::Changed {
                    node_key: "btn-1".to_owned(),
                    name: Some("Save".to_owned()),
                    value: None,
                    states: None,
                    bbox: None,
                },
                SnapshotDiffOp::Removed {
                    node_key: "old-1".to_owned(),
                },
            ],
            refs: vec![ElementRef {
                ref_id: "e1".to_owned(),
                frame_path: vec![0, 1],
                backend_node_id: 42,
                tag: "button".to_owned(),
                role: "button".to_owned(),
                name: "Save".to_owned(),
                value: None,
                bbox,
                interactive: true,
                in_shadow_dom: true,
                visible: true,
            }],
        };
        let snap_round: DomAxSnapshot =
            serde_json::from_str(&serde_json::to_string(&snapshot).unwrap()).unwrap();
        assert_eq!(snap_round, snapshot);

        let storage = StorageSnapshot {
            origin: "https://example.org".to_owned(),
            cookies: vec![CookieRecord {
                name: "sid".to_owned(),
                value: "opaque".to_owned(),
                domain: "example.org".to_owned(),
                path: "/".to_owned(),
                http_only: true,
                secure: true,
                same_site: Some("Strict".to_owned()),
                expires_epoch_secs: Some(1_900_000_000),
            }],
            local_storage: vec![("k".to_owned(), "v".to_owned())],
            session_storage: vec![("sk".to_owned(), "sv".to_owned())],
        };
        let storage_round: StorageSnapshot =
            serde_json::from_str(&serde_json::to_string(&storage).unwrap()).unwrap();
        assert_eq!(storage_round, storage);

        let intercept = NetworkInterceptRule {
            intercept_id: Uuid::new_v4(),
            url_pattern: "*://tracker.test/*".to_owned(),
            action: InterceptAction::Block,
        };
        let intercept_round: NetworkInterceptRule =
            serde_json::from_str(&serde_json::to_string(&intercept).unwrap()).unwrap();
        assert_eq!(intercept_round, intercept);

        let sink_req = SinkApprovalRequest {
            request_id: Uuid::new_v4(),
            tab_id,
            agent_name: "claude".to_owned(),
            sink: CapabilitySinkKind::CrossOriginPost {
                origin: "https://untrusted.example".to_owned(),
                target_url: "https://api.other.example/post".to_owned(),
            },
            tainted: true,
            reason: "Tainted cross-origin POST".to_owned(),
        };
        let sink_round: SinkApprovalRequest =
            serde_json::from_str(&serde_json::to_string(&sink_req).unwrap()).unwrap();
        assert_eq!(sink_round, sink_req);
        assert_eq!(
            serde_json::from_str::<SinkDecision>(
                &serde_json::to_string(&SinkDecision::AllowOnce).unwrap()
            )
            .unwrap(),
            SinkDecision::AllowOnce
        );

        let payload = AutofillFillPayload {
            tab_id,
            origin: "https://login.example".to_owned(),
            username: "alice@example.org".to_owned(),
            password: "super-secret-password-999".to_owned(),
            totp_code: Some("654321".to_owned()),
            submit: false,
        };
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("super-secret-password-999"));
        assert!(!dbg.contains("654321"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("alice@example.org"));

        let webauthn_req = WebAuthnCeremonyRequest {
            request_id: Uuid::new_v4(),
            tab_id,
            origin: "https://passkey.example".to_owned(),
            rp_id: "passkey.example".to_owned(),
            kind: WebAuthnKind::Get,
            options_json: r#"{"challenge":"abc"}"#.to_owned(),
        };
        let webauthn_round: WebAuthnCeremonyRequest =
            serde_json::from_str(&serde_json::to_string(&webauthn_req).unwrap()).unwrap();
        assert_eq!(webauthn_round, webauthn_req);

        let picked = PickedElementInfo {
            selector: "button#save.primary".to_owned(),
            tag: "button".to_owned(),
            id: Some("save".to_owned()),
            classes: vec!["primary".to_owned()],
            bbox,
            computed_styles: vec![("color".to_owned(), "rgb(255, 255, 255)".to_owned())],
            outer_html_preview: "<button id=\"save\">Save</button>".to_owned(),
        };
        let picked_round: PickedElementInfo =
            serde_json::from_str(&serde_json::to_string(&picked).unwrap()).unwrap();
        assert_eq!(picked_round, picked);

        let status = BrowserStatusSnapshot {
            engine: EngineKind::Servo,
            active_tab_id: Some(tab_id),
            devtools_info: Some(DevtoolsServerInfo {
                host: "127.0.0.1".to_owned(),
                port: 9222,
                token: "abcdef12".to_owned(),
            }),
            ..Default::default()
        };
        let status_round: BrowserStatusSnapshot =
            serde_json::from_str(&serde_json::to_string(&status).unwrap()).unwrap();
        assert_eq!(status_round, status);

        let act = ActRequest {
            ref_id: Some("e1".to_owned()),
            frame_path: vec![0],
            action: ElementAction::Press {
                key: "Enter".to_owned(),
                modifiers: Modifiers {
                    shift: false,
                    control: false,
                    alt: false,
                    platform: true,
                },
            },
            x: None,
            y: None,
        };
        let act_round: ActRequest =
            serde_json::from_str(&serde_json::to_string(&act).unwrap()).unwrap();
        assert_eq!(act_round, act);
    }
}
