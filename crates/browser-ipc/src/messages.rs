//! Strongly typed control messages exchanged between `browser-shell` and `engine-host` / `servo-host`.

use browser_core::{
    CompositingStats, ContainerId, ContextMenuActionKind, ContextMenuPayload, DrmDetectionInfo,
    EngineKind, FindInPageQuery, FindInPageResult, FramePacingMetrics, InputEvent, MediaCommand,
    NavigationState, RenderedFrameMeta, ResolvedTheme, TabId, TabMediaState, ViewportSize,
};
use serde::{Deserialize, Serialize};

/// Control commands sent from `browser-shell` to an out-of-process renderer daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ShellToEngine {
    /// Initializes the initial tab session inside the renderer daemon.
    Init {
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    },
    /// Creates an additional tab inside the renderer daemon.
    CreateTab {
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    },
    /// Closes an open tab and releases its renderer resources.
    CloseTab { tab_id: TabId },
    /// Switches the active visible/painted tab.
    SetActiveTab { tab_id: TabId },
    /// Parks (`suspended: true`) or wakes (`suspended: false`) a background tab.
    SetTabSuspended { tab_id: TabId, suspended: bool },
    /// Updates the offscreen viewport logical size and display scale factor (coalesced per vsync).
    Resize {
        tab_id: TabId,
        viewport: ViewportSize,
    },
    /// Navigates the specified tab to a new URL.
    Navigate { tab_id: TabId, url: String },
    /// Reloads the specified tab's active document.
    Reload { tab_id: TabId },
    /// Navigates backward in the specified tab's session history.
    GoBack { tab_id: TabId },
    /// Navigates forward in the specified tab's session history.
    GoForward { tab_id: TabId },
    /// Updates web `prefers-color-scheme` live without reloading the page.
    SetTheme {
        tab_id: TabId,
        theme: ResolvedTheme,
    },
    /// Mutes or unmutes audio output for the specified tab.
    SetMuted { tab_id: TabId, muted: bool },
    /// Sends a media playback/seek/mute action to the specified tab.
    MediaAction {
        tab_id: TabId,
        command: MediaCommand,
    },
    /// Forwards mouse, scroll, keyboard, IME, or trackpad gesture input to the tab.
    Input { tab_id: TabId, event: InputEvent },
    /// Live-updates cosmetic CSS and scriptlet rules for an already-loaded tab.
    UpdateCosmeticRules {
        tab_id: TabId,
        css: String,
        scriptlets: Vec<String>,
    },
    /// Updates the page zoom factor for the specified tab.
    SetZoom { tab_id: TabId, zoom_factor: f32 },
    /// Performs an in-page text search (`Cmd+F`) on the specified tab.
    FindInPage {
        tab_id: TabId,
        query: FindInPageQuery,
    },
    /// Clears active find-in-page highlights on the specified tab.
    ClearFindInPage { tab_id: TabId },
    /// Requests hit-test context menu metadata at viewport coordinates `(x, y)`.
    RequestContextMenu { tab_id: TabId, x: f32, y: f32 },
    /// Executes a context menu action on the specified tab.
    ContextMenuAction {
        tab_id: TabId,
        action: ContextMenuActionKind,
    },
    /// Triggers a file download from the shell or context menu.
    TriggerDownload {
        tab_id: Option<TabId>,
        url: String,
        suggested_filename: Option<String>,
    },
    /// Requests graceful shutdown of the renderer process.
    Shutdown,
}

/// Control notifications sent from an out-of-process renderer back to `browser-shell`.
///
/// Note: On macOS, zero-copy `IOSurface` frames are delivered atomically with their
/// [`RenderedFrameMeta`] over [`crate::mach_surface`] so surface Mach rights and metadata
/// never race or desynchronize.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EngineToShell {
    /// Renderer process finished initialization and is ready to receive commands.
    Ready { engine: EngineKind, pid: u32 },
    /// Navigation state (URL, title, loading spinner, history buttons) changed for a tab.
    NavigationChanged {
        tab_id: TabId,
        nav: NavigationState,
    },
    /// Favicon PNG bytes updated for a tab (or `None` if cleared).
    FaviconChanged {
        tab_id: TabId,
        png_bytes: Option<Vec<u8>>,
    },
    /// HTML5 media session state or mute status changed for a tab.
    MediaStateChanged {
        tab_id: TabId,
        media: TabMediaState,
    },
    /// Nonce-authenticated EME/DRM access attempt detected for external handoff.
    DrmDetected { info: DrmDetectionInfo },
    /// Periodic compositing and zero-copy health telemetry for a tab.
    CompositingTelemetry {
        tab_id: TabId,
        stats: CompositingStats,
    },
    /// Hovering over a hyperlink updated the status URL (`None` when pointer leaves links).
    LinkHovered { tab_id: TabId, url: Option<String> },
    /// Match-count update returned in response to [`ShellToEngine::FindInPage`].
    FindResult {
        tab_id: TabId,
        result: FindInPageResult,
    },
    /// Effective page zoom changed for a tab.
    ZoomChanged { tab_id: TabId, zoom_factor: f32 },
    /// Hit-test payload returned in response to [`ShellToEngine::RequestContextMenu`].
    ContextMenuRequested {
        tab_id: TabId,
        payload: ContextMenuPayload,
    },
    /// Renderer requests opening a URL (or auxiliary `WebView`) in a new shell tab.
    OpenNewTabRequested {
        parent_tab_id: TabId,
        child_tab_id: Option<TabId>,
        url: String,
        background: bool,
    },
    /// Renderer intercepted a non-renderable download URL and hands it off to shell download manager.
    DownloadRequested {
        tab_id: TabId,
        url: String,
        suggested_filename: String,
    },
    /// Triple-buffered swapchain and frame pacing telemetry for a tab.
    FramePacingTelemetry {
        tab_id: TabId,
        metrics: FramePacingMetrics,
    },
    /// Non-Mach fallback notification (used when running headless/Linux/tests without Mach frames).
    FrameReady { frame: RenderedFrameMeta },
    /// Recoverable backend error reported to the shell UI.
    Error {
        tab_id: Option<TabId>,
        message: String,
    },
    /// Acknowledges graceful shutdown before exit.
    ShutdownAck,
}
