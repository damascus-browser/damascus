//! Servo `v0.9+` runtime, multi-tab lifecycle, input translation, privacy interception,
//! cosmetic rule swapping, HTML5 media control, and nonce-authenticated EME detection.

use crate::rendering_context::SurfmanIosurfaceRenderingContext;
use anyhow::{Context, Result, anyhow};
use browser_core::{
    ContainerId, DrmDetectionInfo, DrmHandoffTarget, DrmTrigger, EngineBackend, EngineError,
    EngineKind, InputEvent, MediaCommand, MediaPlaybackState, MouseButton, NavigationState,
    RenderedFrameMeta, ResolvedTheme, ResourceKind, RgbaColor, TabId, TabMediaState, ViewportSize,
    normalize_address_input,
};
use browser_ipc::privacy_channel::{PrivacyBrokerClient, PrivacyResponse};
use browser_ipc::{EngineControlChannel, EngineToShell, ShellToEngine};
use content_security_policy::Destination;
use crossbeam_channel::{Receiver, Sender, unbounded};
use dpi::PhysicalSize;
use euclid::{Point2D, Scale};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use image::{ImageBuffer, ImageFormat, Rgba};
use keyboard_types::{Code, Key, KeyState, Location, Modifiers as ServoModifiers};
use serde::Deserialize;
use servo::user_contents::UserStyleSheet;
use servo::{
    ConsoleLogLevel, DevicePoint, EmbedderControl, EventLoopWaker, ImeEvent,
    InputEvent as ServoInputEvent, KeyboardEvent as ServoKeyboardEvent, LoadStatus,
    MediaSessionActionType, MediaSessionEvent, MediaSessionPlaybackState,
    MouseButton as ServoMouseButton, MouseButtonAction, MouseButtonEvent, MouseMoveEvent,
    NavigationRequest, Opts, PixelFormat, Preferences, RenderingContext, Servo, ServoBuilder,
    ServoDelegate, ServoError, SimpleDialog, Theme, UserContentManager, UserScript, WebResourceLoad,
    WebResourceResponse, WebView, WebViewBuilder, WebViewDelegate, WebViewId, WebViewPoint,
    WheelDelta, WheelEvent, WheelMode,
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Cursor;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};
use url::Url;
use uuid::Uuid;

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceSender;

const PRIVACY_WORKER_COUNT: usize = 4;
const COSMETIC_STYLESHEET_URL: &str = "https://cosmetic.internal/rules.css";
const EME_MARKER_PREFIX: &str = "__RUST_BROWSER_EME__:";

/// CLI configuration for the out-of-process `servo-host` daemon.
#[derive(Clone, Debug)]
pub struct ServoHostConfig {
    pub control_server: String,
    pub surface_server: Option<String>,
    pub privacy_server: Option<String>,
    pub privacy_proxy: Option<String>,
    pub sandbox: bool,
    pub headless: bool,
}

#[derive(Debug)]
enum WakeMsg {
    ServoWake,
    Control(ShellToEngine),
    ControlClosed,
    PrivacyResult {
        load_id: u64,
        response: Option<PrivacyResponse>,
    },
}

struct PrivacyEvalJob {
    load_id: u64,
    tab_id: TabId,
    container_id: ContainerId,
    url: String,
    source_url: Option<String>,
    top_level_url: Option<String>,
    resource_kind: ResourceKind,
    is_main_frame: bool,
}

#[derive(Clone)]
struct ServoWaker {
    tx: Sender<WakeMsg>,
    pending: Arc<AtomicBool>,
}

impl ServoWaker {
    fn new(tx: Sender<WakeMsg>, pending: Arc<AtomicBool>) -> Self {
        Self { tx, pending }
    }
}

impl EventLoopWaker for ServoWaker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(WakeMsg::ServoWake);
        }
    }
}

#[derive(Deserialize)]
struct EmeConsolePayload {
    #[serde(rename = "keySystem", default)]
    key_system: String,
}

struct TabWebViewState {
    tab_id: TabId,
    container_id: ContainerId,
    viewport: ViewportSize,
    theme: ResolvedTheme,
    muted: bool,
    suspended: bool,
    constellation_ready: bool,
    pending_navigation: Option<Url>,
    eme_nonce: String,
    top_level_url: Option<String>,
    last_url: String,
    last_nav: NavigationState,
    history_entries: Vec<Url>,
    history_current: usize,
    media: TabMediaState,
    animating: bool,
    ucm: Option<Rc<UserContentManager>>,
    webview: Option<WebView>,
    cosmetic_stylesheet: Option<Rc<UserStyleSheet>>,
    cosmetic_scripts: Vec<Rc<UserScript>>,
    mute_script: Option<Rc<UserScript>>,
}

impl TabWebViewState {
    fn background_color(&self) -> RgbaColor {
        match self.theme {
            ResolvedTheme::Dark => RgbaColor::DARK_BG,
            ResolvedTheme::Light => RgbaColor::LIGHT_BG,
        }
    }
}

struct SharedEngineState {
    control_tx: ipc_channel::ipc::IpcSender<EngineToShell>,
    rendering_context: Rc<SurfmanIosurfaceRenderingContext>,
    privacy_client: Option<PrivacyBrokerClient>,
    privacy_job_tx: Option<Sender<PrivacyEvalJob>>,
    tabs: RefCell<HashMap<TabId, TabWebViewState>>,
    webview_to_tab: RefCell<HashMap<WebViewId, TabId>>,
    active_tab_id: Cell<Option<TabId>>,
    needs_present: Cell<bool>,
    pending_loads: RefCell<HashMap<u64, WebResourceLoad>>,
    next_load_id: AtomicU64,
}

impl SharedEngineState {
    fn emit(&self, msg: EngineToShell) {
        if let Err(err) = self.control_tx.send(msg) {
            warn!(?err, "failed to send EngineToShell message");
        }
    }

    fn tab_id_for_webview(&self, webview_id: WebViewId) -> Option<TabId> {
        self.webview_to_tab.borrow().get(&webview_id).copied()
    }

    fn mark_constellation_ready_and_flush(&self, webview: &WebView) -> bool {
        let Some(tab_id) = self.tab_id_for_webview(webview.id()) else {
            return false;
        };

        let pending = {
            let mut tabs = self.tabs.borrow_mut();
            let Some(tab) = tabs.get_mut(&tab_id) else {
                return false;
            };
            tab.constellation_ready = true;
            tab.pending_navigation.take()
        };

        if let Some(target_url) = pending {
            self.fetch_and_swap_cosmetic_for_url(tab_id, &target_url);
            webview.load(target_url);
            true
        } else {
            false
        }
    }

    fn sync_nav_state(&self, webview: &WebView) {
        let Some(tab_id) = self.tab_id_for_webview(webview.id()) else {
            return;
        };

        let mut tabs = self.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };

        if tab.pending_navigation.is_some() {
            return;
        }

        let url = webview
            .url()
            .map(|u| u.to_string())
            .unwrap_or_else(|| tab.last_url.clone());
        let title = webview
            .page_title()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| default_title_for_url(&url));
        let is_loading = matches!(
            webview.load_status(),
            LoadStatus::Started | LoadStatus::HeadParsed
        );
        let nav = NavigationState {
            url: url.clone(),
            title,
            is_loading,
            can_go_back: webview.can_go_back(),
            can_go_forward: webview.can_go_forward(),
        };

        if url.starts_with("http://") || url.starts_with("https://") {
            tab.top_level_url = Some(url.clone());
        }
        tab.last_url = url;

        if tab.last_nav != nav {
            tab.last_nav = nav.clone();
            drop(tabs);
            self.emit(EngineToShell::NavigationChanged { tab_id, nav });
        }
    }

    fn handle_load_web_resource(&self, maybe_webview: Option<WebView>, load: WebResourceLoad) {
        let scheme = load.request.url.scheme();
        if scheme != "http" && scheme != "https" {
            // DoNotIntercept for local/internal schemes (`about:`, `data:`, `blob:`, `servo:`, `file:`).
            drop(load);
            return;
        }

        let Some(job_tx) = &self.privacy_job_tx else {
            // No privacy broker wired -> DoNotIntercept.
            drop(load);
            return;
        };

        let mut tab_id = self.active_tab_id.get().unwrap_or_default();
        let mut container_id = ContainerId::default_container();
        let mut top_level_url = load.request.referrer_url.as_ref().map(|u| u.to_string());

        if let Some(webview) = maybe_webview
            && let Some(mapped_tab) = self.tab_id_for_webview(webview.id())
        {
            tab_id = mapped_tab;
            let mut tabs = self.tabs.borrow_mut();
            if let Some(tab) = tabs.get_mut(&mapped_tab) {
                container_id = tab.container_id.clone();
                if load.request.is_for_main_frame {
                    tab.top_level_url = Some(load.request.url.to_string());
                }
                if let Some(existing_top) = &tab.top_level_url {
                    top_level_url = Some(existing_top.clone());
                }
            }
        }

        let load_id = self.next_load_id.fetch_add(1, Ordering::Relaxed);
        let job = PrivacyEvalJob {
            load_id,
            tab_id,
            container_id,
            url: load.request.url.to_string(),
            source_url: load.request.referrer_url.as_ref().map(|u| u.to_string()),
            top_level_url,
            resource_kind: map_destination_to_resource_kind(load.request.destination),
            is_main_frame: load.request.is_for_main_frame,
        };

        self.pending_loads.borrow_mut().insert(load_id, load);
        if let Err(err) = job_tx.send(job) {
            warn!(?err, "privacy worker pool disconnected; allowing load");
            self.pending_loads.borrow_mut().remove(&load_id);
        }
    }

    fn resolve_privacy_result(&self, load_id: u64, response: Option<PrivacyResponse>) {
        let Some(load) = self.pending_loads.borrow_mut().remove(&load_id) else {
            return;
        };
        let Some(response) = response else {
            // Drop -> DoNotIntercept.
            drop(load);
            return;
        };

        let req_url = load.request.url.clone().into_url();
        match response {
            PrivacyResponse::Blocked { .. } => {
                let resp = WebResourceResponse::new(req_url).status_code(StatusCode::FORBIDDEN);
                load.intercept(resp).cancel();
            }
            PrivacyResponse::Substitute {
                status,
                headers,
                body,
                ..
            } => {
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
                let mut header_map = HeaderMap::new();
                for (name, value) in headers {
                    if let (Ok(h_name), Ok(h_val)) = (
                        HeaderName::from_bytes(name.as_bytes()),
                        HeaderValue::from_str(&value),
                    ) {
                        header_map.insert(h_name, h_val);
                    }
                }
                let resp = WebResourceResponse::new(req_url)
                    .status_code(code)
                    .headers(header_map);
                let mut intercepted = load.intercept(resp);
                intercepted.send_body_data(body);
                intercepted.finish();
            }
            PrivacyResponse::RedirectSanitized { sanitized_url, .. } => {
                let mut header_map = HeaderMap::new();
                if let Ok(loc) = HeaderValue::from_str(&sanitized_url) {
                    header_map.insert(http::header::LOCATION, loc);
                    let resp = WebResourceResponse::new(req_url)
                        .status_code(StatusCode::TEMPORARY_REDIRECT)
                        .headers(header_map);
                    load.intercept(resp).finish();
                } else {
                    drop(load);
                }
            }
            PrivacyResponse::Allow { .. }
            | PrivacyResponse::CosmeticRules { .. }
            | PrivacyResponse::FilteredHtml { .. } => {
                drop(load);
            }
        }
    }

    fn apply_cosmetic_rules_for_tab(
        &self,
        tab_id: TabId,
        css: String,
        scriptlets: Vec<String>,
        inject_live_dom: bool,
    ) {
        let mut tabs = self.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };

        if let Some(ucm) = &tab.ucm {
            if let Some(old_sheet) = tab.cosmetic_stylesheet.take() {
                ucm.remove_stylesheet(old_sheet);
            }
            for old_script in tab.cosmetic_scripts.drain(..) {
                ucm.remove_script(old_script);
            }

            if !css.is_empty()
                && let Ok(url) = Url::parse(COSMETIC_STYLESHEET_URL)
            {
                let sheet = Rc::new(UserStyleSheet::new(css.clone(), url));
                ucm.add_stylesheet(sheet.clone());
                tab.cosmetic_stylesheet = Some(sheet);
            }

            for scriptlet in &scriptlets {
                if !scriptlet.trim().is_empty() {
                    let script = Rc::new(UserScript::from(scriptlet.clone()));
                    ucm.add_script(script.clone());
                    tab.cosmetic_scripts.push(script);
                }
            }
        }

        let webview = if inject_live_dom {
            tab.webview.clone()
        } else {
            None
        };
        drop(tabs);

        if let Some(webview) = webview {
            let css_json = serde_json::to_string(&css).unwrap_or_else(|_| "\"\"".to_owned());
            let js = format!(
                "(() => {{\
                    const css = {css_json};\
                    let el = document.getElementById('__rust_browser_cosmetic');\
                    if (!css) {{\
                        if (el) el.remove();\
                        return;\
                    }}\
                    if (!el) {{\
                        el = document.createElement('style');\
                        el.id = '__rust_browser_cosmetic';\
                        (document.head || document.documentElement).appendChild(el);\
                    }}\
                    el.textContent = css;\
                }})();"
            );
            webview.evaluate_javascript(js, |_| {});
            for scriptlet in scriptlets {
                if !scriptlet.trim().is_empty() {
                    webview.evaluate_javascript(scriptlet, |_| {});
                }
            }
        }
    }

    fn fetch_and_swap_cosmetic_for_url(&self, tab_id: TabId, url: &Url) {
        if url.scheme() != "http" && url.scheme() != "https" {
            // Clear previous site's cosmetic rules on internal schemes (`about:`, `data:`, etc.)
            self.apply_cosmetic_rules_for_tab(tab_id, String::new(), Vec::new(), false);
            return;
        }

        let Some(client) = &self.privacy_client else {
            return;
        };

        match client.cosmetic_for_url(tab_id, url.to_string()) {
            Ok(PrivacyResponse::CosmeticRules {
                css, scriptlets, ..
            }) => {
                self.apply_cosmetic_rules_for_tab(tab_id, css, scriptlets, false);
            }
            Ok(_) => {}
            Err(err) => {
                warn!(?err, %tab_id, "CosmeticForUrl IPC failed");
            }
        }
    }
}

struct EngineServoDelegate {
    shared: Rc<SharedEngineState>,
}

impl ServoDelegate for EngineServoDelegate {
    fn notify_error(&self, error: ServoError) {
        error!(?error, "Servo backend error");
        self.shared.emit(EngineToShell::Error {
            tab_id: self.shared.active_tab_id.get(),
            message: format!("servo error: {error:?}"),
        });
    }

    fn load_web_resource(&self, load: WebResourceLoad) {
        self.shared.handle_load_web_resource(None, load);
    }
}

struct EngineWebViewDelegate {
    shared: Rc<SharedEngineState>,
}

impl WebViewDelegate for EngineWebViewDelegate {
    fn notify_url_changed(&self, webview: WebView, url: Url) {
        debug!(wv = ?webview.id(), %url, "notify_url_changed");
        if self.shared.mark_constellation_ready_and_flush(&webview) {
            return;
        }
        self.shared.sync_nav_state(&webview);
    }

    fn notify_page_title_changed(&self, webview: WebView, title: Option<String>) {
        debug!(wv = ?webview.id(), ?title, "notify_page_title_changed");
        self.shared.sync_nav_state(&webview);
    }

    fn notify_load_status_changed(&self, webview: WebView, status: LoadStatus) {
        debug!(wv = ?webview.id(), ?status, "notify_load_status_changed");
        if matches!(status, LoadStatus::Complete)
            && self.shared.mark_constellation_ready_and_flush(&webview)
        {
            return;
        }
        self.shared.sync_nav_state(&webview);
    }

    fn notify_history_changed(&self, webview: WebView, entries: Vec<Url>, current: usize) {
        debug!(wv = ?webview.id(), count = entries.len(), current, "notify_history_changed");
        if let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.history_entries = entries;
            tab.history_current = current;
        }
        if self.shared.mark_constellation_ready_and_flush(&webview) {
            return;
        }
        self.shared.sync_nav_state(&webview);
    }

    fn notify_animating_changed(&self, webview: WebView, animating: bool) {
        if let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.animating = animating;
        }
    }

    fn notify_favicon_changed(&self, webview: WebView) {
        let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) else {
            return;
        };
        let png_bytes = webview
            .favicon()
            .and_then(|img| encode_servo_image_as_png(&img));
        self.shared
            .emit(EngineToShell::FaviconChanged { tab_id, png_bytes });
    }

    fn notify_new_frame_ready(&self, webview: WebView) {
        let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) else {
            return;
        };
        if self.shared.active_tab_id.get() == Some(tab_id) {
            self.shared.needs_present.set(true);
        }
    }

    fn notify_media_session_event(&self, webview: WebView, event: MediaSessionEvent) {
        let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) else {
            return;
        };
        let updated_media = {
            let mut tabs = self.shared.tabs.borrow_mut();
            let Some(tab) = tabs.get_mut(&tab_id) else {
                return;
            };
            match event {
                MediaSessionEvent::SetMetadata(meta) => {
                    tab.media.title = (!meta.title.is_empty()).then_some(meta.title);
                    tab.media.artist = (!meta.artist.is_empty()).then_some(meta.artist);
                }
                MediaSessionEvent::PlaybackStateChange(state) => {
                    tab.media.playback = match state {
                        MediaSessionPlaybackState::None_ => MediaPlaybackState::None,
                        MediaSessionPlaybackState::Playing => {
                            tab.media.has_audio = true;
                            MediaPlaybackState::Playing
                        }
                        MediaSessionPlaybackState::Paused => MediaPlaybackState::Paused,
                    };
                }
                MediaSessionEvent::SetPositionState(pos) => {
                    tab.media.duration_secs =
                        pos.duration.is_finite().then_some(pos.duration);
                    tab.media.position_secs =
                        pos.position.is_finite().then_some(pos.position);
                }
            }
            tab.media.muted = tab.muted;
            tab.media.clone()
        };

        self.shared.emit(EngineToShell::MediaStateChanged {
            tab_id,
            media: updated_media,
        });
    }

    fn request_navigation(&self, webview: WebView, navigation_request: NavigationRequest) {
        if let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) {
            self.shared
                .fetch_and_swap_cosmetic_for_url(tab_id, &navigation_request.url);
        }
        navigation_request.allow();
    }

    fn load_web_resource(&self, webview: WebView, load: WebResourceLoad) {
        self.shared.handle_load_web_resource(Some(webview), load);
    }

    fn show_embedder_control(&self, _webview: WebView, embedder_control: EmbedderControl) {
        // Automatically confirm simple dialogs in headless/daemon mode if unhandled by chrome.
        if let EmbedderControl::SimpleDialog(SimpleDialog::Alert(alert)) = embedder_control {
            alert.confirm();
        }
    }

    fn notify_crashed(&self, webview: WebView, reason: String, _backtrace: Option<String>) {
        let tab_id = self.shared.tab_id_for_webview(webview.id());
        self.shared.emit(EngineToShell::Error {
            tab_id,
            message: format!("page crashed: {reason}"),
        });
    }

    fn show_console_message(&self, webview: WebView, level: ConsoleLogLevel, message: String) {
        if let Some(rest) = message.strip_prefix(EME_MARKER_PREFIX) {
            if let Some((candidate_nonce, payload_json)) = rest.split_once(':')
                && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            {
                let (nonce_matches, fallback_url) = {
                    let tabs = self.shared.tabs.borrow();
                    tabs.get(&tab_id)
                        .map(|t| (t.eme_nonce == candidate_nonce, t.last_url.clone()))
                        .unwrap_or((false, String::new()))
                };

                if nonce_matches
                    && let Ok(parsed) = serde_json::from_str::<EmeConsolePayload>(payload_json)
                {
                    let real_url = webview
                        .url()
                        .map(|u| u.to_string())
                        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                        .unwrap_or(fallback_url);
                    if real_url.starts_with("http://") || real_url.starts_with("https://") {
                        self.shared.emit(EngineToShell::DrmDetected {
                            info: DrmDetectionInfo {
                                tab_id,
                                url: real_url,
                                key_system: parsed.key_system,
                                trigger: DrmTrigger::RequestMediaKeySystemAccess,
                                recommended_target: DrmHandoffTarget::default_for_current_os(),
                            },
                        });
                    }
                }
            }
            return;
        }

        debug!(?level, %message, "page console");
    }
}

/// Runs the out-of-process `servo-host` event loop until `Shutdown` or IPC disconnect.
pub fn run_servo_host_daemon(config: ServoHostConfig) -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let control = EngineControlChannel::connect(&config.control_server)?;

    #[cfg(target_os = "macos")]
    let surface_sender = if !config.headless {
        config
            .surface_server
            .as_deref()
            .map(MachSurfaceSender::connect)
            .transpose()?
    } else {
        None
    };

    let privacy_client = config
        .privacy_server
        .as_deref()
        .map(PrivacyBrokerClient::connect)
        .transpose()?;

    let (wake_tx, wake_rx) = unbounded::<WakeMsg>();
    let wake_pending = Arc::new(AtomicBool::new(false));
    let waker = ServoWaker::new(wake_tx.clone(), wake_pending.clone());

    let headless_control_tx = control.tx.clone();
    let on_headless_frame = Box::new(move |frame: RenderedFrameMeta| {
        let _ = headless_control_tx.send(EngineToShell::FrameReady { frame });
    });

    let rendering_context = Rc::new(
        SurfmanIosurfaceRenderingContext::new(
            ViewportSize::default(),
            config.headless,
            #[cfg(target_os = "macos")]
            surface_sender,
            Some(on_headless_frame),
        )
        .map_err(|err| anyhow!("failed to initialize SurfmanIosurfaceRenderingContext: {err:?}"))?,
    );

    let opts = Opts {
        multiprocess: false,
        sandbox: config.sandbox,
        temporary_storage: true,
        ..Default::default()
    };

    let mut preferences = Preferences::default();
    if let Some(proxy) = &config.privacy_proxy {
        let proxy_uri = normalize_proxy_uri(proxy);
        preferences.network_http_proxy_uri = proxy_uri.clone();
        preferences.network_https_proxy_uri = proxy_uri;
        preferences.network_http_no_proxy = String::new();
    } else {
        preferences.network_http_proxy_uri = String::new();
        preferences.network_https_proxy_uri = String::new();
    }
    preferences.media_glvideo_enabled = true;
    preferences.dom_webgpu_enabled = false;
    preferences.dom_webgl2_enabled = true;

    let servo = ServoBuilder::default()
        .opts(opts)
        .preferences(preferences)
        .event_loop_waker(Box::new(waker))
        .build();

    let privacy_job_tx = if let Some(client) = &privacy_client {
        let (job_tx, job_rx) = unbounded::<PrivacyEvalJob>();
        spawn_privacy_workers(client.clone(), job_rx, wake_tx.clone());
        Some(job_tx)
    } else {
        None
    };

    let shared = Rc::new(SharedEngineState {
        control_tx: control.tx.clone(),
        rendering_context: rendering_context.clone(),
        privacy_client,
        privacy_job_tx,
        tabs: RefCell::new(HashMap::new()),
        webview_to_tab: RefCell::new(HashMap::new()),
        active_tab_id: Cell::new(None),
        needs_present: Cell::new(false),
        pending_loads: RefCell::new(HashMap::new()),
        next_load_id: AtomicU64::new(1),
    });

    let servo_delegate = Rc::new(EngineServoDelegate {
        shared: shared.clone(),
    });
    servo.set_delegate(servo_delegate);

    let webview_delegate: Rc<dyn WebViewDelegate> = Rc::new(EngineWebViewDelegate {
        shared: shared.clone(),
    });

    // Forward incoming `ShellToEngine` IPC commands onto the unified wake channel.
    let ipc_wake_tx = wake_tx.clone();
    let ipc_reader = thread::Builder::new()
        .name("servo-ipc-reader".to_owned())
        .spawn(move || {
            while let Ok(msg) = control.rx.recv() {
                let is_shutdown = matches!(msg, ShellToEngine::Shutdown);
                if ipc_wake_tx.send(WakeMsg::Control(msg)).is_err() || is_shutdown {
                    break;
                }
            }
            let _ = ipc_wake_tx.send(WakeMsg::ControlClosed);
        })
        .context("failed to spawn IPC reader thread")?;

    let pid = std::process::id();
    info!(pid, headless = config.headless, "servo-host ready");
    shared.emit(EngineToShell::Ready {
        engine: EngineKind::Servo,
        pid,
    });

    let mut telemetry_count: u64 = 0;
    let mut running = true;
    let mut needs_spin = false;

    while running {
        let is_animating = shared
            .active_tab_id
            .get()
            .and_then(|id| shared.tabs.borrow().get(&id).map(|t| t.animating))
            .unwrap_or(false);

        let first_msg = if needs_spin || wake_pending.load(Ordering::Acquire) {
            wake_rx.try_recv().ok()
        } else if is_animating {
            match wake_rx.recv_timeout(Duration::from_millis(8)) {
                Ok(msg) => Some(msg),
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => None,
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match wake_rx.recv() {
                Ok(msg) => Some(msg),
                Err(_) => break,
            }
        };
        needs_spin = false;

        let mut pending_resizes: HashMap<TabId, ViewportSize> = HashMap::new();
        let mut control_msgs = Vec::new();
        let mut privacy_results = Vec::new();

        for msg in first_msg.into_iter().chain(wake_rx.try_iter()) {
            match msg {
                WakeMsg::ServoWake => {
                    wake_pending.store(false, Ordering::Release);
                }
                WakeMsg::Control(cmd) => match cmd {
                    ShellToEngine::Resize { tab_id, viewport } => {
                        pending_resizes.insert(tab_id, viewport);
                    }
                    other => control_msgs.push(other),
                },
                WakeMsg::ControlClosed => {
                    if control_msgs.is_empty() {
                        running = false;
                    }
                }
                WakeMsg::PrivacyResult { load_id, response } => {
                    privacy_results.push((load_id, response));
                }
            }
        }

        for (load_id, response) in privacy_results {
            shared.resolve_privacy_result(load_id, response);
        }

        for cmd in control_msgs {
            if !handle_control_command(&servo, &webview_delegate, &shared, cmd) {
                running = false;
                break;
            }
        }

        if !running {
            break;
        }

        for (tab_id, viewport) in pending_resizes {
            handle_resize_tab(&shared, tab_id, viewport);
        }

        wake_pending.store(false, Ordering::Release);
        servo.spin_event_loop();

        // Drain any privacy results or wakeups that arrived during `spin_event_loop`.
        for msg in wake_rx.try_iter() {
            match msg {
                WakeMsg::PrivacyResult { load_id, response } => {
                    shared.resolve_privacy_result(load_id, response);
                    needs_spin = true;
                }
                WakeMsg::ServoWake => {
                    wake_pending.store(false, Ordering::Release);
                    needs_spin = true;
                }
                WakeMsg::Control(ShellToEngine::Shutdown) => {
                    running = false;
                }
                WakeMsg::Control(ShellToEngine::Resize { tab_id, viewport }) => {
                    handle_resize_tab(&shared, tab_id, viewport);
                    needs_spin = true;
                }
                WakeMsg::Control(cmd) => {
                    if !handle_control_command(&servo, &webview_delegate, &shared, cmd) {
                        running = false;
                    }
                    needs_spin = true;
                }
                WakeMsg::ControlClosed => {
                    running = false;
                }
            }
        }
        if wake_pending.load(Ordering::Acquire) {
            needs_spin = true;
        }

        if !running {
            break;
        }

        if shared.needs_present.replace(false)
            && let Some(active_id) = shared.active_tab_id.get()
        {
            let active_webview = shared
                .tabs
                .borrow()
                .get(&active_id)
                .and_then(|t| t.webview.clone());
            if let Some(webview) = active_webview {
                webview.paint();
                rendering_context.present();

                telemetry_count = telemetry_count.saturating_add(1);
                if telemetry_count == 1 || telemetry_count.is_multiple_of(30) {
                    let stats = rendering_context.compositing_stats(active_id);
                    shared.emit(EngineToShell::CompositingTelemetry {
                        tab_id: active_id,
                        stats,
                    });
                }
            }
        }
    }

    // Emit final compositing telemetry and ShutdownAck before dropping Servo/RenderingContext.
    if let Some(active_id) = shared.active_tab_id.get() {
        let stats = rendering_context.compositing_stats(active_id);
        shared.emit(EngineToShell::CompositingTelemetry {
            tab_id: active_id,
            stats,
        });
    }
    shared.emit(EngineToShell::ShutdownAck);

    // Drop pending loads, tabs/WebViews, Servo, then RenderingContext in safe order.
    shared.pending_loads.borrow_mut().clear();
    shared.tabs.borrow_mut().clear();
    shared.webview_to_tab.borrow_mut().clear();
    drop(shared);
    drop(servo);
    drop(rendering_context);
    let _ = ipc_reader.join();

    Ok(())
}

fn spawn_privacy_workers(
    client: PrivacyBrokerClient,
    job_rx: Receiver<PrivacyEvalJob>,
    wake_tx: Sender<WakeMsg>,
) {
    for idx in 0..PRIVACY_WORKER_COUNT {
        let worker_rx = job_rx.clone();
        let worker_client = client.clone();
        let worker_wake = wake_tx.clone();
        let _ = thread::Builder::new()
            .name(format!("servo-privacy-{idx}"))
            .spawn(move || {
                while let Ok(job) = worker_rx.recv() {
                    let response = match worker_client.evaluate_only(
                        job.tab_id,
                        job.container_id,
                        job.url,
                        job.source_url,
                        job.top_level_url,
                        job.resource_kind,
                        job.is_main_frame,
                    ) {
                        Ok(resp) => Some(resp),
                        Err(err) => {
                            warn!(?err, "EvaluateOnly IPC error");
                            None
                        }
                    };
                    if worker_wake
                        .send(WakeMsg::PrivacyResult {
                            load_id: job.load_id,
                            response,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
    }
}

fn handle_control_command(
    servo: &Servo,
    delegate: &Rc<dyn WebViewDelegate>,
    shared: &Rc<SharedEngineState>,
    cmd: ShellToEngine,
) -> bool {
    match cmd {
        ShellToEngine::Init {
            tab_id,
            container_id,
            viewport,
            theme,
            initial_url,
        } => {
            create_or_replace_tab(
                servo,
                delegate,
                shared,
                tab_id,
                container_id,
                viewport,
                theme,
                &initial_url,
                true,
            );
        }
        ShellToEngine::CreateTab {
            tab_id,
            container_id,
            viewport,
            theme,
            initial_url,
        } => {
            let make_active = shared.active_tab_id.get().is_none();
            create_or_replace_tab(
                servo,
                delegate,
                shared,
                tab_id,
                container_id,
                viewport,
                theme,
                &initial_url,
                make_active,
            );
        }
        ShellToEngine::CloseTab { tab_id } => {
            close_tab(shared, tab_id);
        }
        ShellToEngine::SetActiveTab { tab_id } => {
            set_active_tab(servo, delegate, shared, tab_id);
        }
        ShellToEngine::SetTabSuspended { tab_id, suspended } => {
            set_tab_suspended(servo, delegate, shared, tab_id, suspended);
        }
        ShellToEngine::Resize { tab_id, viewport } => {
            handle_resize_tab(shared, tab_id, viewport);
        }
        ShellToEngine::Navigate { tab_id, url } => {
            navigate_tab(shared, tab_id, &url);
        }
        ShellToEngine::Reload { tab_id } => {
            let maybe = {
                let mut tabs = shared.tabs.borrow_mut();
                tabs.get_mut(&tab_id).map(|t| {
                    if !t.constellation_ready && t.pending_navigation.is_none() {
                        t.pending_navigation = Url::parse(&t.last_url).ok();
                        (None, t.last_url.clone())
                    } else {
                        (t.webview.clone(), t.last_url.clone())
                    }
                })
            };
            if let Some((Some(webview), last_url)) = maybe {
                if let Ok(parsed) = Url::parse(&last_url) {
                    shared.fetch_and_swap_cosmetic_for_url(tab_id, &parsed);
                }
                webview.reload();
            }
        }
        ShellToEngine::GoBack { tab_id } => {
            let maybe = shared.tabs.borrow().get(&tab_id).map(|t| {
                let target = t
                    .history_current
                    .checked_sub(1)
                    .and_then(|idx| t.history_entries.get(idx).cloned());
                (t.webview.clone(), target)
            });
            if let Some((Some(webview), target)) = maybe
                && webview.can_go_back()
            {
                if let Some(target_url) = target {
                    shared.fetch_and_swap_cosmetic_for_url(tab_id, &target_url);
                }
                let _ = webview.go_back(1);
            }
        }
        ShellToEngine::GoForward { tab_id } => {
            let maybe = shared.tabs.borrow().get(&tab_id).map(|t| {
                let target = t
                    .history_current
                    .checked_add(1)
                    .and_then(|idx| t.history_entries.get(idx).cloned());
                (t.webview.clone(), target)
            });
            if let Some((Some(webview), target)) = maybe
                && webview.can_go_forward()
            {
                if let Some(target_url) = target {
                    shared.fetch_and_swap_cosmetic_for_url(tab_id, &target_url);
                }
                let _ = webview.go_forward(1);
            }
        }
        ShellToEngine::SetTheme { tab_id, theme } => {
            let (webview, background, scale, is_active) = {
                let mut tabs = shared.tabs.borrow_mut();
                let Some(tab) = tabs.get_mut(&tab_id) else {
                    return true;
                };
                tab.theme = theme;
                (
                    tab.webview.clone(),
                    tab.background_color(),
                    tab.viewport.scale_factor,
                    shared.active_tab_id.get() == Some(tab_id),
                )
            };
            if let Some(webview) = webview {
                webview.notify_theme_change(map_theme(theme));
            }
            if is_active {
                shared
                    .rendering_context
                    .set_active_tab_metadata(tab_id, scale, background);
                shared.needs_present.set(true);
            }
        }
        ShellToEngine::SetMuted { tab_id, muted } => {
            apply_tab_muted(shared, tab_id, muted);
        }
        ShellToEngine::MediaAction { tab_id, command } => {
            apply_media_command(shared, tab_id, command);
        }
        ShellToEngine::Input { tab_id, event } => {
            apply_tab_input(shared, tab_id, event);
        }
        ShellToEngine::UpdateCosmeticRules {
            tab_id,
            css,
            scriptlets,
        } => {
            shared.apply_cosmetic_rules_for_tab(tab_id, css, scriptlets, true);
        }
        ShellToEngine::Shutdown => {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn create_or_replace_tab(
    servo: &Servo,
    delegate: &Rc<dyn WebViewDelegate>,
    shared: &Rc<SharedEngineState>,
    tab_id: TabId,
    container_id: ContainerId,
    viewport: ViewportSize,
    theme: ResolvedTheme,
    initial_url: &str,
    make_active: bool,
) {
    let parsed_url = match normalize_address_input(initial_url) {
        Ok(url) => url,
        Err(err) => {
            shared.emit(EngineToShell::Error {
                tab_id: Some(tab_id),
                message: err.to_string(),
            });
            return;
        }
    };

    let eme_nonce = Uuid::new_v4().simple().to_string();
    let url_str = parsed_url.to_string();
    let initial_nav = NavigationState {
        url: url_str.clone(),
        title: default_title_for_url(&url_str),
        is_loading: true,
        can_go_back: false,
        can_go_forward: false,
    };

    let tab_state = TabWebViewState {
        tab_id,
        container_id,
        viewport,
        theme,
        muted: false,
        suspended: false,
        constellation_ready: false,
        pending_navigation: None,
        eme_nonce,
        top_level_url: (parsed_url.scheme() == "http" || parsed_url.scheme() == "https")
            .then(|| url_str.clone()),
        last_url: url_str,
        last_nav: initial_nav.clone(),
        history_entries: Vec::new(),
        history_current: 0,
        media: TabMediaState::default(),
        animating: false,
        ucm: None,
        webview: None,
        cosmetic_stylesheet: None,
        cosmetic_scripts: Vec::new(),
        mute_script: None,
    };

    if let Some(old_tab) = shared.tabs.borrow_mut().insert(tab_id, tab_state)
        && let Some(old_wv) = old_tab.webview
    {
        shared.webview_to_tab.borrow_mut().remove(&old_wv.id());
    }

    if make_active {
        if let Some(prev_id) = shared.active_tab_id.get()
            && prev_id != tab_id
            && let Some(prev_wv) = shared
                .tabs
                .borrow()
                .get(&prev_id)
                .and_then(|t| t.webview.clone())
        {
            prev_wv.hide();
        }
        shared.active_tab_id.set(Some(tab_id));
    }

    build_webview_for_tab(servo, delegate, shared, tab_id, parsed_url, make_active);
    shared.emit(EngineToShell::NavigationChanged {
        tab_id,
        nav: initial_nav,
    });
}

fn build_webview_for_tab(
    servo: &Servo,
    delegate: &Rc<dyn WebViewDelegate>,
    shared: &Rc<SharedEngineState>,
    tab_id: TabId,
    url: Url,
    is_active: bool,
) {
    let (viewport, theme, eme_nonce, muted) = {
        let tabs = shared.tabs.borrow();
        let Some(tab) = tabs.get(&tab_id) else {
            return;
        };
        (tab.viewport, tab.theme, tab.eme_nonce.clone(), tab.muted)
    };

    let ucm = Rc::new(UserContentManager::new(servo));
    let eme_script = Rc::new(UserScript::from(build_eme_hook_script(&eme_nonce)));
    ucm.add_script(eme_script);

    let mute_script = if muted {
        let script = Rc::new(UserScript::from(build_mute_script(true)));
        ucm.add_script(script.clone());
        Some(script)
    } else {
        None
    };

    // Store UCM on the tab state before fetching initial cosmetic rules so `apply_cosmetic_rules_for_tab`
    // registers them into `ucm` prior to `WebViewBuilder::build()`.
    {
        let mut tabs = shared.tabs.borrow_mut();
        if let Some(tab) = tabs.get_mut(&tab_id) {
            tab.ucm = Some(ucm.clone());
            tab.mute_script = mute_script;
            tab.suspended = false;
            tab.constellation_ready = false;
            tab.pending_navigation = None;
        }
    }

    shared.fetch_and_swap_cosmetic_for_url(tab_id, &url);

    if is_active {
        let bg = match theme {
            ResolvedTheme::Dark => RgbaColor::DARK_BG,
            ResolvedTheme::Light => RgbaColor::LIGHT_BG,
        };
        shared
            .rendering_context
            .set_active_tab_metadata(tab_id, viewport.scale_factor, bg);
    }

    let webview = WebViewBuilder::new(servo, shared.rendering_context.clone())
        .delegate(delegate.clone())
        .user_content_manager(ucm)
        .hidpi_scale_factor(Scale::new(viewport.scale_factor))
        .url(url)
        .build();

    webview.notify_theme_change(map_theme(theme));

    if is_active {
        webview.resize(PhysicalSize::new(
            viewport.physical_width(),
            viewport.physical_height(),
        ));
        webview.show();
        shared.needs_present.set(true);
    } else {
        webview.hide();
    }

    let wv_id = webview.id();
    shared.webview_to_tab.borrow_mut().insert(wv_id, tab_id);
    if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
        tab.webview = Some(webview);
    }
}

fn close_tab(shared: &Rc<SharedEngineState>, tab_id: TabId) {
    let removed = shared.tabs.borrow_mut().remove(&tab_id);
    if let Some(tab) = removed
        && let Some(wv) = tab.webview
    {
        shared.webview_to_tab.borrow_mut().remove(&wv.id());
    }

    if shared.active_tab_id.get() == Some(tab_id) {
        let next = {
            let tabs = shared.tabs.borrow();
            tabs.values()
                .find(|t| !t.suspended && t.webview.is_some())
                .or_else(|| tabs.values().next())
                .map(|t| {
                    (
                        t.tab_id,
                        t.viewport,
                        t.background_color(),
                        t.webview.clone(),
                    )
                })
        };

        if let Some((next_id, vp, bg, maybe_wv)) = next {
            shared.active_tab_id.set(Some(next_id));
            shared
                .rendering_context
                .set_active_tab_metadata(next_id, vp.scale_factor, bg);
            if let Some(wv) = maybe_wv {
                wv.set_hidpi_scale_factor(Scale::new(vp.scale_factor));
                wv.resize(PhysicalSize::new(
                    vp.physical_width(),
                    vp.physical_height(),
                ));
                wv.show();
                shared.needs_present.set(true);
            }
        } else {
            shared.active_tab_id.set(None);
        }
    }
}

fn set_active_tab(
    servo: &Servo,
    delegate: &Rc<dyn WebViewDelegate>,
    shared: &Rc<SharedEngineState>,
    tab_id: TabId,
) {
    let prev_id = shared.active_tab_id.get();
    if prev_id != Some(tab_id)
        && let Some(old_id) = prev_id
        && let Some(old_wv) = shared
            .tabs
            .borrow()
            .get(&old_id)
            .and_then(|t| t.webview.clone())
    {
        old_wv.hide();
    }

    let info = {
        let tabs = shared.tabs.borrow();
        let Some(tab) = tabs.get(&tab_id) else {
            shared.emit(EngineToShell::Error {
                tab_id: Some(tab_id),
                message: format!("unknown tab {tab_id}"),
            });
            return;
        };
        (
            tab.suspended,
            tab.webview.clone(),
            tab.viewport,
            tab.background_color(),
            tab.last_url.clone(),
        )
    };

    let (suspended, maybe_wv, vp, bg, last_url) = info;
    shared.active_tab_id.set(Some(tab_id));
    shared
        .rendering_context
        .set_active_tab_metadata(tab_id, vp.scale_factor, bg);

    if suspended || maybe_wv.is_none() {
        let url = normalize_address_input(&last_url)
            .unwrap_or_else(|_| Url::parse("about:blank").expect("valid url"));
        build_webview_for_tab(servo, delegate, shared, tab_id, url, true);
    } else if let Some(wv) = maybe_wv {
        wv.set_hidpi_scale_factor(Scale::new(vp.scale_factor));
        wv.resize(PhysicalSize::new(
            vp.physical_width(),
            vp.physical_height(),
        ));
        wv.show();
        shared.needs_present.set(true);
    }
}

fn set_tab_suspended(
    servo: &Servo,
    delegate: &Rc<dyn WebViewDelegate>,
    shared: &Rc<SharedEngineState>,
    tab_id: TabId,
    suspended: bool,
) {
    if suspended {
        let mut tabs = shared.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };
        if let Some(wv) = tab.webview.take() {
            shared.webview_to_tab.borrow_mut().remove(&wv.id());
        }
        tab.ucm = None;
        tab.cosmetic_stylesheet = None;
        tab.cosmetic_scripts.clear();
        tab.mute_script = None;
        tab.animating = false;
        tab.constellation_ready = false;
        tab.pending_navigation = None;
        tab.suspended = true;
    } else {
        let wake_info = {
            let tabs = shared.tabs.borrow();
            tabs.get(&tab_id)
                .filter(|t| t.suspended || t.webview.is_none())
                .map(|t| t.last_url.clone())
        };
        if let Some(last_url) = wake_info {
            let is_active = shared.active_tab_id.get() == Some(tab_id);
            let url = normalize_address_input(&last_url)
                .unwrap_or_else(|_| Url::parse("about:blank").expect("valid url"));
            build_webview_for_tab(servo, delegate, shared, tab_id, url, is_active);
        }
    }
}

fn handle_resize_tab(shared: &Rc<SharedEngineState>, tab_id: TabId, viewport: ViewportSize) {
    let (webview, bg, is_active) = {
        let mut tabs = shared.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };
        tab.viewport = viewport;
        (
            tab.webview.clone(),
            tab.background_color(),
            shared.active_tab_id.get() == Some(tab_id),
        )
    };

    if is_active {
        shared
            .rendering_context
            .set_active_tab_metadata(tab_id, viewport.scale_factor, bg);
        if let Some(wv) = webview {
            wv.set_hidpi_scale_factor(Scale::new(viewport.scale_factor));
            wv.resize(PhysicalSize::new(
                viewport.physical_width(),
                viewport.physical_height(),
            ));
            shared.needs_present.set(true);
        }
    }
}

fn navigate_tab(shared: &Rc<SharedEngineState>, tab_id: TabId, raw_url: &str) {
    let parsed = match normalize_address_input(raw_url) {
        Ok(url) => url,
        Err(err) => {
            shared.emit(EngineToShell::Error {
                tab_id: Some(tab_id),
                message: err.to_string(),
            });
            return;
        }
    };

    let (webview, ready) = {
        let mut tabs = shared.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };
        let url_str = parsed.to_string();
        if parsed.scheme() == "http" || parsed.scheme() == "https" {
            tab.top_level_url = Some(url_str.clone());
        }
        tab.last_url = url_str;
        if tab.webview.is_some() && !tab.constellation_ready {
            tab.pending_navigation = Some(parsed.clone());
            (None, false)
        } else {
            (tab.webview.clone(), tab.constellation_ready)
        }
    };

    if ready && let Some(wv) = webview {
        shared.fetch_and_swap_cosmetic_for_url(tab_id, &parsed);
        wv.load(parsed);
    }
}

fn apply_tab_muted(shared: &Rc<SharedEngineState>, tab_id: TabId, muted: bool) {
    let (webview, updated_media) = {
        let mut tabs = shared.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };
        tab.muted = muted;
        tab.media.muted = muted;

        if let Some(ucm) = &tab.ucm {
            if let Some(old) = tab.mute_script.take() {
                ucm.remove_script(old);
            }
            if muted {
                let script = Rc::new(UserScript::from(build_mute_script(true)));
                ucm.add_script(script.clone());
                tab.mute_script = Some(script);
            }
        }

        (tab.webview.clone(), tab.media.clone())
    };

    if let Some(wv) = webview {
        wv.evaluate_javascript(build_mute_script(muted), |_| {});
    }

    shared.emit(EngineToShell::MediaStateChanged {
        tab_id,
        media: updated_media,
    });
}

fn apply_media_command(shared: &Rc<SharedEngineState>, tab_id: TabId, command: MediaCommand) {
    match command {
        MediaCommand::SetMuted(muted) => {
            apply_tab_muted(shared, tab_id, muted);
        }
        MediaCommand::Play => {
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                wv.notify_media_session_action_event(MediaSessionActionType::Play);
                wv.evaluate_javascript(
                    "document.querySelectorAll('audio,video').forEach(e=>e.play().catch(()=>{}))",
                    |_| {},
                );
            }
        }
        MediaCommand::Pause => {
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                wv.notify_media_session_action_event(MediaSessionActionType::Pause);
                wv.evaluate_javascript(
                    "document.querySelectorAll('audio,video').forEach(e=>e.pause())",
                    |_| {},
                );
            }
        }
        MediaCommand::TogglePlayPause => {
            let playback = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .map(|t| t.media.playback)
                .unwrap_or(MediaPlaybackState::None);
            let next = match playback {
                MediaPlaybackState::Playing => MediaCommand::Pause,
                MediaPlaybackState::Paused | MediaPlaybackState::None => MediaCommand::Play,
            };
            apply_media_command(shared, tab_id, next);
        }
        MediaCommand::SeekSeconds(secs) => {
            let clamped = if secs.is_finite() { secs.max(0.0) } else { 0.0 };
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                let js = format!(
                    "document.querySelectorAll('audio,video').forEach(e=>{{\
                        if (Number.isFinite(e.duration)) e.currentTime = Math.min(e.duration, {clamped});\
                        else e.currentTime = {clamped};\
                    }})"
                );
                wv.evaluate_javascript(js, |_| {});
            }
        }
    }
}

fn apply_tab_input(shared: &Rc<SharedEngineState>, tab_id: TabId, event: InputEvent) {
    let (webview, scale_factor) = {
        let tabs = shared.tabs.borrow();
        let Some(tab) = tabs.get(&tab_id) else {
            return;
        };
        (tab.webview.clone(), tab.viewport.scale_factor)
    };

    let Some(wv) = webview else {
        return;
    };

    match event {
        InputEvent::Pinch {
            magnification,
            x,
            y,
        } => {
            let delta = (1.0 + magnification).clamp(0.5, 2.0);
            wv.adjust_pinch_zoom(
                delta,
                DevicePoint::new(x * scale_factor, y * scale_factor),
            );
        }
        other => {
            if let Some(servo_event) = translate_input_event(other) {
                wv.notify_input_event(servo_event);
            }
        }
    }
}

/// Translates a `browser_core::InputEvent` into a `servo::InputEvent`.
#[must_use]
pub fn translate_input_event(event: InputEvent) -> Option<ServoInputEvent> {
    match event {
        InputEvent::PointerMove { x, y } => Some(ServoInputEvent::MouseMove(MouseMoveEvent::new(
            WebViewPoint::Page(Point2D::new(x, y)),
        ))),
        InputEvent::PointerDown { x, y, button, .. } => {
            Some(ServoInputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Down,
                map_mouse_button(button),
                WebViewPoint::Page(Point2D::new(x, y)),
            )))
        }
        InputEvent::PointerUp { x, y, button, .. } => {
            Some(ServoInputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Up,
                map_mouse_button(button),
                WebViewPoint::Page(Point2D::new(x, y)),
            )))
        }
        InputEvent::Scroll {
            delta_x,
            delta_y,
            x,
            y,
        } => Some(ServoInputEvent::Wheel(WheelEvent::new(
            WheelDelta {
                x: f64::from(delta_x),
                y: f64::from(delta_y),
                z: 0.0,
                mode: WheelMode::DeltaPixel,
            },
            WebViewPoint::Page(Point2D::new(x, y)),
            ServoModifiers::default(),
        ))),
        InputEvent::KeyDown { key, modifiers } => {
            Some(ServoInputEvent::Keyboard(ServoKeyboardEvent::new_without_event(
                KeyState::Down,
                map_key(&key),
                Code::Unidentified,
                Location::Standard,
                map_modifiers(modifiers),
                false,
                false,
            )))
        }
        InputEvent::KeyUp { key, modifiers } => {
            Some(ServoInputEvent::Keyboard(ServoKeyboardEvent::new_without_event(
                KeyState::Up,
                map_key(&key),
                Code::Unidentified,
                Location::Standard,
                map_modifiers(modifiers),
                false,
                false,
            )))
        }
        InputEvent::ImeCommit { text } => Some(ServoInputEvent::Ime(ImeEvent::Commit(text))),
        InputEvent::Pinch { .. } => None,
    }
}

fn map_mouse_button(button: MouseButton) -> ServoMouseButton {
    match button {
        MouseButton::Left => ServoMouseButton::Primary,
        MouseButton::Right => ServoMouseButton::Secondary,
        MouseButton::Middle => ServoMouseButton::Auxiliary,
    }
}

fn map_modifiers(mods: browser_core::Modifiers) -> ServoModifiers {
    let mut out = ServoModifiers::empty();
    if mods.shift {
        out.insert(ServoModifiers::SHIFT);
    }
    if mods.control {
        out.insert(ServoModifiers::CONTROL);
    }
    if mods.alt {
        out.insert(ServoModifiers::ALT);
    }
    if mods.platform {
        out.insert(ServoModifiers::META);
    }
    out
}

fn map_key(key: &str) -> Key {
    use servo::NamedKey;
    match key {
        "Enter" | "\r" | "\n" => Key::Named(NamedKey::Enter),
        "Backspace" => Key::Named(NamedKey::Backspace),
        "Tab" | "\t" => Key::Named(NamedKey::Tab),
        "Escape" => Key::Named(NamedKey::Escape),
        "ArrowLeft" => Key::Named(NamedKey::ArrowLeft),
        "ArrowRight" => Key::Named(NamedKey::ArrowRight),
        "ArrowUp" => Key::Named(NamedKey::ArrowUp),
        "ArrowDown" => Key::Named(NamedKey::ArrowDown),
        "Delete" => Key::Named(NamedKey::Delete),
        "Home" => Key::Named(NamedKey::Home),
        "End" => Key::Named(NamedKey::End),
        "PageUp" => Key::Named(NamedKey::PageUp),
        "PageDown" => Key::Named(NamedKey::PageDown),
        other => Key::Character(other.to_owned()),
    }
}

fn map_theme(theme: ResolvedTheme) -> Theme {
    match theme {
        ResolvedTheme::Light => Theme::Light,
        ResolvedTheme::Dark => Theme::Dark,
    }
}

fn map_destination_to_resource_kind(dest: Destination) -> ResourceKind {
    match dest {
        Destination::Document => ResourceKind::Document,
        Destination::Frame | Destination::IFrame => ResourceKind::Subdocument,
        Destination::Script
        | Destination::ServiceWorker
        | Destination::SharedWorker
        | Destination::Worker
        | Destination::PaintWorklet
        | Destination::AudioWorklet => ResourceKind::Script,
        Destination::Style => ResourceKind::Stylesheet,
        Destination::Image => ResourceKind::Image,
        Destination::Font => ResourceKind::Font,
        Destination::Audio | Destination::Video | Destination::Track => ResourceKind::Media,
        Destination::Json | Destination::Text => ResourceKind::XhrFetch,
        Destination::Report => ResourceKind::Ping,
        Destination::None
        | Destination::Embed
        | Destination::Manifest
        | Destination::Object
        | Destination::WebIdentity
        | Destination::Xslt => ResourceKind::Other,
    }
}

fn normalize_proxy_uri(proxy: &str) -> String {
    let trimmed = proxy.trim();
    if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    }
}

fn default_title_for_url(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| url.to_owned())
}

/// Builds the nonce-authenticated EME detector `UserScript` registered once per `WebView`.
#[must_use]
pub fn build_eme_hook_script(nonce: &str) -> String {
    let nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "(() => {{\
            const emitDebug = (typeof console !== 'undefined' && typeof console.debug === 'function')\
                ? console.debug.bind(console)\
                : (() => {{}});\
            const nonce = {nonce_json};\
            const marker = '{EME_MARKER_PREFIX}';\
            if (typeof window !== 'undefined' && !window.__rustBrowserEmeInstalled) {{\
                Object.defineProperty(window, '__rustBrowserEmeInstalled', {{ value: true, configurable: false }});\
                const emeHook = function(keySystem, _supportedConfigurations) {{\
                    try {{\
                        const ks = typeof keySystem === 'string' ? keySystem : String(keySystem || '');\
                        emitDebug(marker + nonce + ':' + JSON.stringify({{ keySystem: ks }}));\
                    }} catch (_) {{}}\
                    return Promise.reject(new DOMException('Unsupported keySystem', 'NotSupportedError'));\
                }};\
                if (typeof Navigator !== 'undefined' && Navigator.prototype) {{\
                    try {{\
                        Object.defineProperty(Navigator.prototype, 'requestMediaKeySystemAccess', {{\
                            value: emeHook,\
                            configurable: true,\
                            writable: false\
                        }});\
                    }} catch (_) {{}}\
                }}\
                if (typeof navigator !== 'undefined') {{\
                    try {{\
                        Object.defineProperty(navigator, 'requestMediaKeySystemAccess', {{\
                            value: emeHook,\
                            configurable: true,\
                            writable: false\
                        }});\
                    }} catch (_) {{\
                        try {{ navigator.requestMediaKeySystemAccess = emeHook; }} catch (_) {{}}\
                    }}\
                }}\
            }}\
        }})();"
    )
}

fn build_mute_script(muted: bool) -> String {
    let flag = if muted { "true" } else { "false" };
    format!(
        "(() => {{\
            const muted = {flag};\
            window.__rustBrowserTabMuted = muted;\
            document.querySelectorAll('audio, video').forEach((el) => {{ el.muted = muted; }});\
            if (!window.__rustBrowserMuteHooked) {{\
                window.__rustBrowserMuteHooked = true;\
                const origPlay = HTMLMediaElement.prototype.play;\
                HTMLMediaElement.prototype.play = function() {{\
                    if (window.__rustBrowserTabMuted) {{ this.muted = true; }}\
                    return origPlay.apply(this, arguments);\
                }};\
                if (typeof AudioContext !== 'undefined' && AudioContext.prototype) {{\
                    const origResume = AudioContext.prototype.resume;\
                    AudioContext.prototype.resume = function() {{\
                        if (window.__rustBrowserTabMuted && typeof this.suspend === 'function') {{\
                            return this.suspend();\
                        }}\
                        return origResume.apply(this, arguments);\
                    }};\
                }}\
            }}\
        }})();"
    )
}

fn encode_servo_image_as_png(image: &servo::Image) -> Option<Vec<u8>> {
    if image.width == 0 || image.height == 0 {
        return None;
    }
    let data = image.data();
    let rgba_bytes = match image.format {
        PixelFormat::RGBA8 => data.to_vec(),
        PixelFormat::BGRA8 => {
            let mut out = data.to_vec();
            for chunk in out.as_chunks_mut::<4>().0 {
                chunk.swap(0, 2);
            }
            out
        }
        PixelFormat::RGB8 => {
            let mut out = Vec::with_capacity((image.width * image.height * 4) as usize);
            for chunk in data.as_chunks::<3>().0 {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        PixelFormat::KA8 => {
            let mut out = Vec::with_capacity((image.width * image.height * 4) as usize);
            for chunk in data.as_chunks::<2>().0 {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        PixelFormat::K8 => {
            let mut out = Vec::with_capacity((image.width * image.height * 4) as usize);
            for &l in data {
                out.extend_from_slice(&[l, l, l, 255]);
            }
            out
        }
    };

    let buffer: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_raw(image.width, image.height, rgba_bytes)?;
    let mut png = Vec::new();
    buffer
        .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
        .ok()?;
    Some(png)
}

/// In-process single-tab adapter implementing `browser_core::EngineBackend` for library/test callers.
///
/// Runs Servo (`!Send`) on a dedicated actor thread so `ServoBackend` satisfies `EngineBackend: Send`.
/// Note: Servo `v0.9` uses a process-global `OnceLock<Opts>`, so at most one `ServoBackend` instance
/// may be constructed per OS process. Production multi-process usage spawns `servo-host` directly.
pub struct ServoBackend {
    cmd_tx: Sender<BackendCmd>,
    nav: NavigationState,
    worker: Option<thread::JoinHandle<()>>,
}

enum BackendCmd {
    Resize {
        viewport: ViewportSize,
        reply: Sender<Result<(), EngineError>>,
    },
    Navigate {
        raw_url: String,
        reply: Sender<Result<NavigationState, EngineError>>,
    },
    Reload {
        reply: Sender<Result<NavigationState, EngineError>>,
    },
    GoBack {
        reply: Sender<Result<NavigationState, EngineError>>,
    },
    GoForward {
        reply: Sender<Result<NavigationState, EngineError>>,
    },
    SetColorScheme {
        theme: ResolvedTheme,
    },
    SetMuted {
        muted: bool,
    },
    MediaCommand {
        cmd: MediaCommand,
    },
    HandleInput {
        event: InputEvent,
    },
    RenderFrame {
        reply: Sender<Result<RenderedFrameMeta, EngineError>>,
    },
    Shutdown,
}

struct BackendDelegateState {
    nav: RefCell<NavigationState>,
    needs_present: Cell<bool>,
}

struct BackendWebViewDelegate(Rc<BackendDelegateState>);

impl WebViewDelegate for BackendWebViewDelegate {
    fn notify_url_changed(&self, webview: WebView, url: Url) {
        let mut nav = self.0.nav.borrow_mut();
        nav.url = url.to_string();
        nav.can_go_back = webview.can_go_back();
        nav.can_go_forward = webview.can_go_forward();
    }

    fn notify_page_title_changed(&self, _webview: WebView, title: Option<String>) {
        if let Some(title) = title
            && !title.is_empty()
        {
            self.0.nav.borrow_mut().title = title;
        }
    }

    fn notify_load_status_changed(&self, webview: WebView, status: LoadStatus) {
        let mut nav = self.0.nav.borrow_mut();
        nav.is_loading = matches!(status, LoadStatus::Started | LoadStatus::HeadParsed);
        nav.can_go_back = webview.can_go_back();
        nav.can_go_forward = webview.can_go_forward();
    }

    fn notify_new_frame_ready(&self, _webview: WebView) {
        self.0.needs_present.set(true);
    }

    fn request_navigation(&self, _webview: WebView, request: NavigationRequest) {
        request.allow();
    }
}

impl ServoBackend {
    /// Boots an in-process headless `Servo` instance wrapped behind [`EngineBackend`].
    pub fn new(viewport: ViewportSize, theme: ResolvedTheme) -> Result<Self, EngineError> {
        let (init_tx, init_rx) = unbounded::<Result<(), EngineError>>();
        let (cmd_tx, cmd_rx) = unbounded::<BackendCmd>();

        let worker = thread::Builder::new()
            .name("servo-backend".to_owned())
            .spawn(move || {
                let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

                let rendering_context = match SurfmanIosurfaceRenderingContext::new(
                    viewport,
                    true,
                    #[cfg(target_os = "macos")]
                    None,
                    None,
                ) {
                    Ok(ctx) => Rc::new(ctx),
                    Err(err) => {
                        let _ = init_tx.send(Err(EngineError::SurfaceAllocation(format!(
                            "{err:?}"
                        ))));
                        return;
                    }
                };

                let tab_id = TabId::new();
                let mut current_viewport = viewport;
                let mut current_theme = theme;
                rendering_context.set_active_tab_metadata(
                    tab_id,
                    viewport.scale_factor,
                    match theme {
                        ResolvedTheme::Dark => RgbaColor::DARK_BG,
                        ResolvedTheme::Light => RgbaColor::LIGHT_BG,
                    },
                );

                let opts = Opts {
                    multiprocess: false,
                    temporary_storage: true,
                    ..Default::default()
                };

                let prefs = Preferences {
                    network_http_proxy_uri: String::new(),
                    network_https_proxy_uri: String::new(),
                    media_glvideo_enabled: true,
                    ..Default::default()
                };

                let servo = ServoBuilder::default()
                    .opts(opts)
                    .preferences(prefs)
                    .build();

                let initial_nav = NavigationState::default();
                let delegate_state = Rc::new(BackendDelegateState {
                    nav: RefCell::new(initial_nav),
                    needs_present: Cell::new(false),
                });
                let webview_delegate: Rc<dyn WebViewDelegate> =
                    Rc::new(BackendWebViewDelegate(delegate_state.clone()));

                let webview = WebViewBuilder::new(&servo, rendering_context.clone())
                    .delegate(webview_delegate)
                    .hidpi_scale_factor(Scale::new(viewport.scale_factor))
                    .build();
                webview.notify_theme_change(map_theme(theme));
                webview.resize(PhysicalSize::new(
                    viewport.physical_width(),
                    viewport.physical_height(),
                ));
                webview.show();

                let _ = init_tx.send(Ok(()));

                let spin_briefly = |servo: &Servo, state: &BackendDelegateState| {
                    let deadline = Instant::now() + Duration::from_millis(25);
                    while Instant::now() < deadline {
                        servo.spin_event_loop();
                        if state.needs_present.get() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                };

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        BackendCmd::Resize { viewport, reply } => {
                            current_viewport = viewport;
                            rendering_context.set_active_tab_metadata(
                                tab_id,
                                viewport.scale_factor,
                                match current_theme {
                                    ResolvedTheme::Dark => RgbaColor::DARK_BG,
                                    ResolvedTheme::Light => RgbaColor::LIGHT_BG,
                                },
                            );
                            webview.set_hidpi_scale_factor(Scale::new(viewport.scale_factor));
                            webview.resize(PhysicalSize::new(
                                viewport.physical_width(),
                                viewport.physical_height(),
                            ));
                            delegate_state.needs_present.set(true);
                            let _ = reply.send(Ok(()));
                        }
                        BackendCmd::Navigate { raw_url, reply } => {
                            let res = match normalize_address_input(&raw_url) {
                                Ok(parsed) => {
                                    webview.load(parsed.clone());
                                    let nav = NavigationState {
                                        url: parsed.to_string(),
                                        title: default_title_for_url(parsed.as_str()),
                                        is_loading: true,
                                        can_go_back: webview.can_go_back(),
                                        can_go_forward: false,
                                    };
                                    *delegate_state.nav.borrow_mut() = nav;
                                    spin_briefly(&servo, &delegate_state);
                                    Ok(delegate_state.nav.borrow().clone())
                                }
                                Err(err) => Err(err),
                            };
                            let _ = reply.send(res);
                        }
                        BackendCmd::Reload { reply } => {
                            webview.reload();
                            spin_briefly(&servo, &delegate_state);
                            let _ = reply.send(Ok(delegate_state.nav.borrow().clone()));
                        }
                        BackendCmd::GoBack { reply } => {
                            if webview.can_go_back() {
                                let _ = webview.go_back(1);
                            }
                            spin_briefly(&servo, &delegate_state);
                            let _ = reply.send(Ok(delegate_state.nav.borrow().clone()));
                        }
                        BackendCmd::GoForward { reply } => {
                            if webview.can_go_forward() {
                                let _ = webview.go_forward(1);
                            }
                            spin_briefly(&servo, &delegate_state);
                            let _ = reply.send(Ok(delegate_state.nav.borrow().clone()));
                        }
                        BackendCmd::SetColorScheme { theme } => {
                            current_theme = theme;
                            webview.notify_theme_change(map_theme(theme));
                            rendering_context.set_active_tab_metadata(
                                tab_id,
                                current_viewport.scale_factor,
                                match theme {
                                    ResolvedTheme::Dark => RgbaColor::DARK_BG,
                                    ResolvedTheme::Light => RgbaColor::LIGHT_BG,
                                },
                            );
                            delegate_state.needs_present.set(true);
                        }
                        BackendCmd::SetMuted { muted } => {
                            webview.evaluate_javascript(build_mute_script(muted), |_| {});
                        }
                        BackendCmd::MediaCommand { cmd } => match cmd {
                            MediaCommand::SetMuted(muted) => {
                                webview.evaluate_javascript(build_mute_script(muted), |_| {});
                            }
                            MediaCommand::Play => {
                                webview
                                    .notify_media_session_action_event(MediaSessionActionType::Play);
                            }
                            MediaCommand::Pause => {
                                webview.notify_media_session_action_event(
                                    MediaSessionActionType::Pause,
                                );
                            }
                            MediaCommand::TogglePlayPause | MediaCommand::SeekSeconds(_) => {}
                        },
                        BackendCmd::HandleInput { event } => match event {
                            InputEvent::Pinch {
                                magnification,
                                x,
                                y,
                            } => {
                                let delta = (1.0 + magnification).clamp(0.5, 2.0);
                                webview.adjust_pinch_zoom(
                                    delta,
                                    DevicePoint::new(
                                        x * current_viewport.scale_factor,
                                        y * current_viewport.scale_factor,
                                    ),
                                );
                            }
                            other => {
                                if let Some(ev) = translate_input_event(other) {
                                    webview.notify_input_event(ev);
                                }
                            }
                        },
                        BackendCmd::RenderFrame { reply } => {
                            servo.spin_event_loop();
                            if delegate_state.needs_present.replace(false) {
                                webview.paint();
                                rendering_context.present();
                            }
                            let _ = reply.send(Ok(rendering_context.latest_frame_meta()));
                        }
                        BackendCmd::Shutdown => break,
                    }
                }

                drop(webview);
                drop(servo);
                drop(rendering_context);
            })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;

        init_rx
            .recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))??;

        Ok(Self {
            cmd_tx,
            nav: NavigationState::default(),
            worker: Some(worker),
        })
    }
}

impl Drop for ServoBackend {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(BackendCmd::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl EngineBackend for ServoBackend {
    fn kind(&self) -> EngineKind {
        EngineKind::Servo
    }

    fn resize(&mut self, viewport: ViewportSize) -> Result<(), EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::Resize { viewport, reply })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        rx.recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))?
    }

    fn navigate(&mut self, raw_url: &str) -> Result<NavigationState, EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::Navigate {
                raw_url: raw_url.to_owned(),
                reply,
            })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        let nav = rx
            .recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))??;
        self.nav = nav.clone();
        Ok(nav)
    }

    fn reload(&mut self) -> Result<NavigationState, EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::Reload { reply })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        let nav = rx
            .recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))??;
        self.nav = nav.clone();
        Ok(nav)
    }

    fn go_back(&mut self) -> Result<NavigationState, EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::GoBack { reply })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        let nav = rx
            .recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))??;
        self.nav = nav.clone();
        Ok(nav)
    }

    fn go_forward(&mut self) -> Result<NavigationState, EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::GoForward { reply })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        let nav = rx
            .recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))??;
        self.nav = nav.clone();
        Ok(nav)
    }

    fn set_color_scheme(&mut self, theme: ResolvedTheme) {
        let _ = self.cmd_tx.send(BackendCmd::SetColorScheme { theme });
    }

    fn set_muted(&mut self, muted: bool) {
        let _ = self.cmd_tx.send(BackendCmd::SetMuted { muted });
    }

    fn media_command(&mut self, cmd: MediaCommand) {
        let _ = self.cmd_tx.send(BackendCmd::MediaCommand { cmd });
    }

    fn handle_input(&mut self, event: InputEvent) {
        let _ = self.cmd_tx.send(BackendCmd::HandleInput { event });
    }

    fn render_frame(&mut self) -> Result<RenderedFrameMeta, EngineError> {
        let (reply, rx) = unbounded();
        self.cmd_tx
            .send(BackendCmd::RenderFrame { reply })
            .map_err(|err| EngineError::Unavailable(err.to_string()))?;
        rx.recv()
            .map_err(|err| EngineError::Unavailable(err.to_string()))?
    }

    fn navigation_state(&self) -> &NavigationState {
        &self.nav
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::Modifiers;

    #[test]
    fn eme_script_contains_nonce_and_rejects_not_supported() {
        let script = build_eme_hook_script("secret-nonce-123");
        assert!(script.contains("secret-nonce-123"));
        assert!(script.contains("NotSupportedError"));
        assert!(script.contains("__RUST_BROWSER_EME__:"));
        assert!(script.contains("console.debug.bind(console)"));
    }

    #[test]
    fn input_translation_preserves_pointer_scroll_and_keys() {
        let move_ev = translate_input_event(InputEvent::PointerMove { x: 12.5, y: 34.0 })
            .expect("PointerMove translates");
        assert!(matches!(move_ev, ServoInputEvent::MouseMove(_)));

        let key_ev = translate_input_event(InputEvent::KeyDown {
            key: "Enter".to_owned(),
            modifiers: Modifiers {
                shift: true,
                control: false,
                alt: false,
                platform: true,
            },
        })
        .expect("KeyDown translates");
        assert!(matches!(key_ev, ServoInputEvent::Keyboard(_)));

        let ime_ev = translate_input_event(InputEvent::ImeCommit {
            text: "こんにちは".to_owned(),
        })
        .expect("ImeCommit translates");
        assert!(matches!(ime_ev, ServoInputEvent::Ime(ImeEvent::Commit(_))));
    }

    #[test]
    fn proxy_uri_normalization_adds_http_scheme_when_missing() {
        assert_eq!(normalize_proxy_uri("127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(
            normalize_proxy_uri("http://127.0.0.1:9090"),
            "http://127.0.0.1:9090"
        );
    }
}
