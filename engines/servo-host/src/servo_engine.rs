//! Servo `v0.9+` runtime, multi-tab lifecycle, input translation, privacy interception,
//! cosmetic rule swapping, HTML5 media control, and nonce-authenticated EME detection.

use crate::rendering_context::SurfmanIosurfaceRenderingContext;
use anyhow::{Context, Result, anyhow};
use browser_core::{
    ContainerId, ContextMenuActionKind, ContextMenuPayload, DrmDetectionInfo, DrmHandoffTarget,
    DrmTrigger, EngineBackend, EngineError, EngineKind, FindInPageQuery, FindInPageResult,
    InputEvent, MediaCommand, MediaPlaybackState, MouseButton, NavigationState,
    PrivacyDecisionKind, RenderedFrameMeta, ResolvedTheme, ResourceKind, RgbaColor, TabId,
    TabMediaState, ViewportSize, normalize_address_input,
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
    InputEvent as ServoInputEvent, JSValue, KeyboardEvent as ServoKeyboardEvent, LoadStatus,
    MediaSessionActionType, MediaSessionEvent, MediaSessionPlaybackState,
    MouseButton as ServoMouseButton, MouseButtonAction, MouseButtonEvent, MouseMoveEvent,
    NavigationRequest, Opts, PixelFormat, Preferences, RenderingContext, Servo, ServoBuilder,
    ServoDelegate, ServoError, SimpleDialog, Theme, UserContentManager, UserScript, WebResourceLoad,
    WebResourceResponse, WebView, WebViewBuilder, WebViewDelegate, WebViewId, WebViewPoint,
    WheelDelta, WheelEvent, WheelMode,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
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
const PRIVACY_CACHE_CAPACITY: usize = 4096;
const HTTP_DISK_CACHE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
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
    pub container_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub proxy_port: Option<u16>,
    pub sandbox_self_test: bool,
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
    zoom_factor: f32,
    muted: bool,
    suspended: bool,
    constellation_ready: bool,
    pending_navigation: Option<Url>,
    pending_popup_parent: Option<TabId>,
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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PrivacyCacheKey {
    policy_gen: u64,
    top_level_site: String,
    scope: String,
    kind: ResourceKind,
}

#[derive(Clone, Debug)]
enum CachedPrivacyVerdict {
    Allow,
    Blocked,
}

struct CachedPrivacyEntry {
    expires_at: Instant,
    verdict: CachedPrivacyVerdict,
}

struct PrivacyDecisionCache {
    entries: HashMap<PrivacyCacheKey, CachedPrivacyEntry>,
    insertion_order: VecDeque<PrivacyCacheKey>,
    capacity: usize,
}

impl PrivacyDecisionCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(capacity.min(256)),
            insertion_order: VecDeque::with_capacity(capacity.min(256)),
            capacity: capacity.max(1),
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.insertion_order.clear();
    }

    fn get(&mut self, key: &PrivacyCacheKey, now: Instant) -> Option<CachedPrivacyVerdict> {
        if let Some(entry) = self.entries.get(key) {
            if now < entry.expires_at {
                return Some(entry.verdict.clone());
            }
            self.entries.remove(key);
        }
        None
    }

    fn insert(
        &mut self,
        key: PrivacyCacheKey,
        verdict: CachedPrivacyVerdict,
        ttl_secs: u32,
        now: Instant,
    ) {
        if ttl_secs == 0 {
            return;
        }
        let expires_at = now + Duration::from_secs(u64::from(ttl_secs));
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = CachedPrivacyEntry {
                expires_at,
                verdict,
            };
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                self.entries.clear();
                break;
            }
        }
        self.insertion_order.push_back(key.clone());
        self.entries
            .insert(key, CachedPrivacyEntry { expires_at, verdict });
    }
}

struct PendingLoadMeta {
    load: WebResourceLoad,
    policy_gen: u64,
    url: String,
    host: String,
    top_level_host: Option<String>,
    resource_kind: ResourceKind,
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
    default_muted: bool,
    pending_loads: RefCell<HashMap<u64, PendingLoadMeta>>,
    next_load_id: AtomicU64,
    privacy_policy_gen: Cell<u64>,
    privacy_cache: RefCell<PrivacyDecisionCache>,
    last_context_menu_request: RefCell<Option<(TabId, Instant)>>,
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

        let url_str = load.request.url.to_string();
        let host = load
            .request
            .url
            .host_str()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let resource_kind = map_destination_to_resource_kind(load.request.destination);

        if host.ends_with("googlevideo.com") || url_str.contains("/youtubei/v1/player") {
            let referer = load
                .request
                .referrer_url
                .as_ref()
                .map(|u| u.as_str())
                .unwrap_or("<none>");
            let origin = load
                .request
                .headers
                .get(http::header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<none>");
            let ua = load
                .request
                .headers
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<default>");
            info!(
                %host,
                method = %load.request.method,
                %referer,
                %origin,
                %ua,
                url = %url_str,
                "YouTube/googlevideo pre-flight request"
            );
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
                    tab.top_level_url = Some(url_str.clone());
                }
                if let Some(existing_top) = &tab.top_level_url {
                    top_level_url = Some(existing_top.clone());
                }
            }
        }

        let top_level_host = top_level_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        let policy_gen = self.privacy_policy_gen.get();

        if !load.request.is_for_main_frame
            && let Some(cached) = self.lookup_privacy_cache(
                policy_gen,
                &host,
                top_level_host.as_deref(),
                &url_str,
                resource_kind,
            )
        {
            match cached {
                CachedPrivacyVerdict::Allow => {
                    drop(load);
                    return;
                }
                CachedPrivacyVerdict::Blocked => {
                    let req_url = load.request.url.clone().into_url();
                    let resp =
                        WebResourceResponse::new(req_url).status_code(StatusCode::FORBIDDEN);
                    load.intercept(resp).cancel();
                    return;
                }
            }
        }

        let load_id = self.next_load_id.fetch_add(1, Ordering::Relaxed);
        let job = PrivacyEvalJob {
            load_id,
            tab_id,
            container_id,
            url: url_str.clone(),
            source_url: load.request.referrer_url.as_ref().map(|u| u.to_string()),
            top_level_url,
            resource_kind,
            is_main_frame: load.request.is_for_main_frame,
        };

        self.pending_loads.borrow_mut().insert(
            load_id,
            PendingLoadMeta {
                load,
                policy_gen,
                url: url_str,
                host,
                top_level_host,
                resource_kind,
            },
        );
        if let Err(err) = job_tx.send(job) {
            warn!(?err, "privacy worker pool disconnected; allowing load");
            self.pending_loads.borrow_mut().remove(&load_id);
        }
    }

    fn lookup_privacy_cache(
        &self,
        policy_gen: u64,
        host: &str,
        top_level_host: Option<&str>,
        url: &str,
        kind: ResourceKind,
    ) -> Option<CachedPrivacyVerdict> {
        let now = Instant::now();
        let mut cache = self.privacy_cache.borrow_mut();
        let top_level_site = top_level_host.unwrap_or_default().to_ascii_lowercase();

        if !host.is_empty() {
            let host_key = PrivacyCacheKey {
                policy_gen,
                top_level_site: top_level_site.clone(),
                scope: format!("host:{host}"),
                kind,
            };
            if let Some(verdict) = cache.get(&host_key, now) {
                return Some(verdict);
            }
        }

        let exact_key = PrivacyCacheKey {
            policy_gen,
            top_level_site,
            scope: format!("url:{url}"),
            kind,
        };
        cache.get(&exact_key, now)
    }

    fn store_privacy_cache(
        &self,
        meta: &PendingLoadMeta,
        response: &PrivacyResponse,
    ) {
        let ttl_secs = response.cache_ttl_secs();
        if ttl_secs == 0 || meta.policy_gen != self.privacy_policy_gen.get() {
            return;
        }
        let now = Instant::now();
        let mut cache = self.privacy_cache.borrow_mut();
        let top_level_site = meta
            .top_level_host
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();

        match response {
            PrivacyResponse::Blocked { event } => {
                let host_wide = matches!(
                    event.decision,
                    PrivacyDecisionKind::BlockedDns | PrivacyDecisionKind::BlockedCname
                );
                let scope = if host_wide && !meta.host.is_empty() {
                    format!("host:{}", meta.host)
                } else {
                    format!("url:{}", meta.url)
                };
                cache.insert(
                    PrivacyCacheKey {
                        policy_gen: meta.policy_gen,
                        top_level_site,
                        scope,
                        kind: meta.resource_kind,
                    },
                    CachedPrivacyVerdict::Blocked,
                    ttl_secs,
                    now,
                );
            }
            PrivacyResponse::Allow { .. } => {
                let is_third_party_static = !meta.host.is_empty()
                    && meta.top_level_host.as_deref() != Some(meta.host.as_str())
                    && matches!(
                        meta.resource_kind,
                        ResourceKind::Image | ResourceKind::Font | ResourceKind::Stylesheet
                    );
                let scope = if is_third_party_static {
                    format!("host:{}", meta.host)
                } else {
                    format!("url:{}", meta.url)
                };
                cache.insert(
                    PrivacyCacheKey {
                        policy_gen: meta.policy_gen,
                        top_level_site,
                        scope,
                        kind: meta.resource_kind,
                    },
                    CachedPrivacyVerdict::Allow,
                    ttl_secs,
                    now,
                );
            }
            _ => {}
        }
    }

    fn resolve_privacy_result(&self, load_id: u64, response: Option<PrivacyResponse>) {
        let Some(meta) = self.pending_loads.borrow_mut().remove(&load_id) else {
            return;
        };
        let Some(response) = response else {
            // Drop -> DoNotIntercept.
            drop(meta.load);
            return;
        };

        self.store_privacy_cache(&meta, &response);
        let load = meta.load;

        if meta.host.ends_with("googlevideo.com") || meta.url.contains("/youtubei/v1/player") {
            info!(host = %meta.host, ?response, "YouTube/googlevideo privacy verdict");
        }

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
        if let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) {
            let popup_parent = self
                .shared
                .tabs
                .borrow_mut()
                .get_mut(&tab_id)
                .and_then(|t| t.pending_popup_parent.take());
            if let Some(parent_tab_id) = popup_parent {
                self.shared.emit(EngineToShell::OpenNewTabRequested {
                    parent_tab_id,
                    child_tab_id: Some(tab_id),
                    url: url.to_string(),
                    background: false,
                });
            }
        }
        if self.shared.mark_constellation_ready_and_flush(&webview) {
            return;
        }
        self.shared.sync_nav_state(&webview);
    }

    fn notify_page_title_changed(&self, webview: WebView, title: Option<String>) {
        debug!(wv = ?webview.id(), ?title, "notify_page_title_changed");
        self.shared.sync_nav_state(&webview);
    }

    fn notify_status_text_changed(&self, webview: WebView, status: Option<String>) {
        let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) else {
            return;
        };
        let url = status.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });
        self.shared.emit(EngineToShell::LinkHovered { tab_id, url });
    }

    fn notify_load_status_changed(&self, webview: WebView, status: LoadStatus) {
        debug!(wv = ?webview.id(), ?status, "notify_load_status_changed");
        if matches!(
            status,
            LoadStatus::Started | LoadStatus::HeadParsed | LoadStatus::Complete
        ) && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
        {
            let tab_muted = self
                .shared
                .tabs
                .borrow()
                .get(&tab_id)
                .is_some_and(|t| t.muted);
            if tab_muted {
                webview.evaluate_javascript(build_mute_script(true), |_| {});
            }
        }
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
                    debug!(%tab_id, ?state, "notify_media_session_event playback");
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
            if let Some(suggested_filename) = detect_download_url(&navigation_request.url) {
                let download_url = navigation_request.url.to_string();
                info!(%tab_id, url = %download_url, %suggested_filename, "intercepting non-renderable download navigation");
                self.shared.emit(EngineToShell::DownloadRequested {
                    tab_id,
                    url: download_url,
                    suggested_filename,
                });
                navigation_request.deny();
                return;
            }
            self.shared
                .fetch_and_swap_cosmetic_for_url(tab_id, &navigation_request.url);
        }
        navigation_request.allow();
    }

    fn request_create_new(
        &self,
        parent_webview: WebView,
        request: servo::CreateNewWebViewRequest,
    ) {
        let Some(parent_tab_id) = self.shared.tab_id_for_webview(parent_webview.id()) else {
            return;
        };
        let (container_id, viewport, theme) = {
            let tabs = self.shared.tabs.borrow();
            let Some(parent) = tabs.get(&parent_tab_id) else {
                return;
            };
            (parent.container_id.clone(), parent.viewport, parent.theme)
        };

        let aux_webview = request
            .builder(self.shared.rendering_context.clone())
            .delegate(parent_webview.delegate())
            .hidpi_scale_factor(Scale::new(viewport.scale_factor))
            .build();
        aux_webview.notify_theme_change(map_theme(theme));
        aux_webview.hide();

        let default_muted = self.shared.default_muted;
        if default_muted {
            aux_webview.evaluate_javascript(build_mute_script(true), |_| {});
        }
        let child_tab_id = TabId::new();
        let eme_nonce = Uuid::new_v4().simple().to_string();
        let tab_state = TabWebViewState {
            tab_id: child_tab_id,
            container_id,
            viewport,
            theme,
            zoom_factor: 1.0,
            muted: default_muted,
            suspended: false,
            constellation_ready: true,
            pending_navigation: None,
            pending_popup_parent: Some(parent_tab_id),
            eme_nonce,
            top_level_url: None,
            last_url: "about:blank".to_owned(),
            last_nav: NavigationState::default(),
            history_entries: Vec::new(),
            history_current: 0,
            media: TabMediaState {
                muted: default_muted,
                ..Default::default()
            },
            animating: false,
            ucm: None,
            webview: Some(aux_webview.clone()),
            cosmetic_stylesheet: None,
            cosmetic_scripts: Vec::new(),
            mute_script: None,
        };

        self.shared
            .webview_to_tab
            .borrow_mut()
            .insert(aux_webview.id(), child_tab_id);
        self.shared.tabs.borrow_mut().insert(child_tab_id, tab_state);
    }

    fn load_web_resource(&self, webview: WebView, load: WebResourceLoad) {
        self.shared.handle_load_web_resource(Some(webview), load);
    }

    fn show_embedder_control(&self, webview: WebView, embedder_control: EmbedderControl) {
        match embedder_control {
            EmbedderControl::SimpleDialog(SimpleDialog::Alert(alert)) => {
                alert.confirm();
            }
            EmbedderControl::SimpleDialog(SimpleDialog::Confirm(confirm)) => {
                confirm.dismiss();
            }
            EmbedderControl::SimpleDialog(SimpleDialog::Prompt(prompt)) => {
                prompt.dismiss();
            }
            EmbedderControl::ContextMenu(menu) => {
                let info = menu.element_info().clone();
                let pos = menu.position();
                menu.dismiss();

                let Some(tab_id) = self.shared.tab_id_for_webview(webview.id()) else {
                    return;
                };
                let recent_explicit = self
                    .shared
                    .last_context_menu_request
                    .borrow()
                    .is_some_and(|(tid, ts)| {
                        tid == tab_id && ts.elapsed() < Duration::from_millis(500)
                    });
                if recent_explicit {
                    return;
                }

                let scale = self
                    .shared
                    .tabs
                    .borrow()
                    .get(&tab_id)
                    .map(|t| t.viewport.scale_factor)
                    .unwrap_or(1.0)
                    .max(0.5);
                let x = ((pos.min.x as f32) / scale).round() as i32;
                let y = ((pos.min.y as f32) / scale).round() as i32;
                let editable = info
                    .flags
                    .contains(servo::ContextMenuElementInformationFlags::EditableText);
                let has_selection = info
                    .flags
                    .contains(servo::ContextMenuElementInformationFlags::Selection);
                let payload = ContextMenuPayload {
                    x,
                    y,
                    link_url: info.link_url.map(|u| u.to_string()),
                    media_url: info.image_url.map(|u| u.to_string()),
                    selection_text: None,
                    editable,
                    can_go_back: webview.can_go_back(),
                    can_go_forward: webview.can_go_forward(),
                };
                if has_selection {
                    let shared = self.shared.clone();
                    webview.evaluate_javascript(
                        "window.getSelection ? String(window.getSelection()).trim() : ''",
                        move |res| {
                            let mut payload = payload;
                            if let Ok(JSValue::String(s)) = res
                                && !s.is_empty()
                            {
                                payload.selection_text = Some(s);
                            }
                            shared.emit(EngineToShell::ContextMenuRequested { tab_id, payload });
                        },
                    );
                } else {
                    self.shared
                        .emit(EngineToShell::ContextMenuRequested { tab_id, payload });
                }
            }
            _ => {}
        }
    }

    fn notify_closed(&self, webview: WebView) {
        if let Some(tab_id) = self.shared.webview_to_tab.borrow_mut().remove(&webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.webview = None;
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

    let (_storage_temp_dir, active_container_dir, http_disk_cache_path, http_disk_cache_size) =
        prepare_container_storage(&config)?;

    let opts = Opts {
        multiprocess: false,
        sandbox: config.sandbox,
        config_dir: Some(active_container_dir.clone()),
        temporary_storage: false,
        ..Default::default()
    };

    let mut preferences = Preferences::default();
    let effective_proxy_port = config
        .proxy_port
        .or_else(|| config.privacy_proxy.as_deref().and_then(parse_proxy_port));
    if let Some(proxy) = &config.privacy_proxy {
        let proxy_uri = normalize_proxy_uri(proxy);
        preferences.network_http_proxy_uri = proxy_uri.clone();
        preferences.network_https_proxy_uri = proxy_uri;
        preferences.network_http_no_proxy = String::new();
    } else if let Some(port) = config.proxy_port {
        let proxy_uri = format!("http://127.0.0.1:{port}");
        preferences.network_http_proxy_uri = proxy_uri.clone();
        preferences.network_https_proxy_uri = proxy_uri;
        preferences.network_http_no_proxy = String::new();
    } else {
        preferences.network_http_proxy_uri = String::new();
        preferences.network_https_proxy_uri = String::new();
    }

    preferences.user_agent = compat_firefox_user_agent().to_owned();
    preferences.dom_intersection_observer_enabled = true;
    preferences.dom_adoptedstylesheet_enabled = true;
    preferences.dom_web_animations_enabled = true;
    preferences.dom_visual_viewport_enabled = true;
    preferences.dom_fontface_enabled = true;
    preferences.dom_indexeddb_enabled = true;
    preferences.dom_offscreen_canvas_enabled = true;
    preferences.dom_crypto_subtle_enabled = true;
    preferences.dom_cookiestore_enabled = true;
    preferences.layout_css_container_queries_enabled = true;
    preferences.layout_css_aspect_ratio_enabled = true;
    preferences.layout_css_backdrop_filter_enabled = true;
    preferences.layout_css_columns_enabled = true;
    preferences.layout_css_font_variations_enabled = true;
    preferences.media_glvideo_enabled = true;
    preferences.dom_webgpu_enabled = false;
    preferences.dom_webgl2_enabled = true;
    preferences.network_use_webpki_roots = true;
    preferences.network_http_disk_cache = http_disk_cache_path;
    preferences.network_http_disk_cache_size = http_disk_cache_size;

    let servo = ServoBuilder::default()
        .opts(opts)
        .preferences(preferences)
        .event_loop_waker(Box::new(waker))
        .build();

    if config.sandbox {
        let sandbox_cfg = browser_ipc::sandbox::SandboxConfig {
            container_dir: Some(active_container_dir),
            proxy_port: effective_proxy_port,
            extra_read_paths: Vec::new(),
        };
        browser_ipc::sandbox::apply_renderer_sandbox(&sandbox_cfg)
            .context("failed to apply renderer sandbox")?;
    }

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
        default_muted: env_mute_audio_enabled(),
        pending_loads: RefCell::new(HashMap::new()),
        next_load_id: AtomicU64::new(1),
        privacy_policy_gen: Cell::new(0),
        privacy_cache: RefCell::new(PrivacyDecisionCache::new(PRIVACY_CACHE_CAPACITY)),
        last_context_menu_request: RefCell::new(None),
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
                    let metrics = rendering_context.frame_pacing_metrics(active_id);
                    shared.emit(EngineToShell::FramePacingTelemetry {
                        tab_id: active_id,
                        metrics,
                    });
                }
            }
        }
    }

    // Emit final compositing & frame-pacing telemetry and ShutdownAck before dropping Servo/RenderingContext.
    if let Some(active_id) = shared.active_tab_id.get() {
        let stats = rendering_context.compositing_stats(active_id);
        shared.emit(EngineToShell::CompositingTelemetry {
            tab_id: active_id,
            stats,
        });
        let metrics = rendering_context.frame_pacing_metrics(active_id);
        shared.emit(EngineToShell::FramePacingTelemetry {
            tab_id: active_id,
            metrics,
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
    drop(_storage_temp_dir);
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
            let next_gen = shared.privacy_policy_gen.get().saturating_add(1);
            shared.privacy_policy_gen.set(next_gen);
            shared.privacy_cache.borrow_mut().clear();
            shared.apply_cosmetic_rules_for_tab(tab_id, css, scriptlets, true);
        }
        ShellToEngine::SetZoom {
            tab_id,
            zoom_factor,
        } => {
            apply_tab_zoom(shared, tab_id, zoom_factor);
        }
        ShellToEngine::FindInPage { tab_id, query } => {
            apply_find_in_page(shared, tab_id, query);
        }
        ShellToEngine::ClearFindInPage { tab_id } => {
            clear_find_in_page(shared, tab_id);
        }
        ShellToEngine::RequestContextMenu { tab_id, x, y } => {
            *shared.last_context_menu_request.borrow_mut() = Some((tab_id, Instant::now()));
            trigger_context_menu_hittest(shared, tab_id, x, y);
        }
        ShellToEngine::ContextMenuAction { tab_id, action } => {
            apply_context_menu_action(shared, tab_id, action);
        }
        ShellToEngine::TriggerDownload {
            tab_id,
            url,
            suggested_filename,
        } => {
            let target_tab = tab_id
                .or_else(|| shared.active_tab_id.get())
                .unwrap_or_default();
            let filename = suggested_filename.unwrap_or_else(|| infer_filename_from_url(&url));
            shared.emit(EngineToShell::DownloadRequested {
                tab_id: target_tab,
                url,
                suggested_filename: filename,
            });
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

    let default_muted = shared.default_muted;
    let tab_state = TabWebViewState {
        tab_id,
        container_id,
        viewport,
        theme,
        zoom_factor: 1.0,
        muted: default_muted,
        suspended: false,
        constellation_ready: false,
        pending_navigation: None,
        pending_popup_parent: None,
        eme_nonce,
        top_level_url: (parsed_url.scheme() == "http" || parsed_url.scheme() == "https")
            .then(|| url_str.clone()),
        last_url: url_str,
        last_nav: initial_nav.clone(),
        history_entries: Vec::new(),
        history_current: 0,
        media: TabMediaState {
            muted: default_muted,
            ..Default::default()
        },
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
    let (viewport, theme, eme_nonce, muted, zoom_factor) = {
        let tabs = shared.tabs.borrow();
        let Some(tab) = tabs.get(&tab_id) else {
            return;
        };
        (
            tab.viewport,
            tab.theme,
            tab.eme_nonce.clone(),
            tab.muted,
            tab.zoom_factor,
        )
    };

    let ucm = Rc::new(UserContentManager::new(servo));
    let eme_script = Rc::new(UserScript::from(build_eme_hook_script(&eme_nonce)));
    ucm.add_script(eme_script);
    let document_all_script = Rc::new(UserScript::from(build_compat_document_all_script()));
    ucm.add_script(document_all_script);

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
    if (zoom_factor - 1.0).abs() > f32::EPSILON {
        webview.set_page_zoom(zoom_factor);
    }

    if is_active {
        webview.resize(PhysicalSize::new(
            viewport.physical_width(),
            viewport.physical_height(),
        ));
        webview.show();
        webview.set_focused(true);
        shared.needs_present.set(true);
    } else {
        webview.hide();
        webview.set_focused(false);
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
                wv.set_focused(true);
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
        old_wv.set_focused(false);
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
        wv.set_focused(true);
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

    if let Some(suggested_filename) = detect_download_url(&parsed) {
        let download_url = parsed.to_string();
        info!(%tab_id, url = %download_url, %suggested_filename, "intercepting non-renderable download navigation");
        shared.emit(EngineToShell::DownloadRequested {
            tab_id,
            url: download_url,
            suggested_filename,
        });
        return;
    }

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
            let maybe = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .map(|t| (t.webview.clone(), t.media.playback != MediaPlaybackState::None));
            if let Some((Some(wv), has_session)) = maybe {
                if has_session {
                    wv.notify_media_session_action_event(MediaSessionActionType::Play);
                }
                let shared_cb = shared.clone();
                wv.evaluate_javascript(
                    "(() => {\
                        const els = Array.from(document.querySelectorAll('audio,video'));\
                        els.forEach((e) => { try { const p = e.play(); if (p && typeof p.catch === 'function') p.catch(() => {}); } catch (_) {} });\
                        return els.length > 0;\
                    })()",
                    move |res| {
                        if matches!(res, Ok(JSValue::Boolean(true))) {
                            let updated = {
                                let mut tabs = shared_cb.tabs.borrow_mut();
                                tabs.get_mut(&tab_id).map(|tab| {
                                    tab.media.playback = MediaPlaybackState::Playing;
                                    tab.media.has_audio = true;
                                    tab.media.muted = tab.muted;
                                    tab.media.clone()
                                })
                            };
                            if let Some(media) = updated {
                                shared_cb.emit(EngineToShell::MediaStateChanged { tab_id, media });
                            }
                        }
                    },
                );
            }
        }
        MediaCommand::Pause => {
            let maybe = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .map(|t| (t.webview.clone(), t.media.playback != MediaPlaybackState::None));
            if let Some((Some(wv), has_session)) = maybe {
                if has_session {
                    wv.notify_media_session_action_event(MediaSessionActionType::Pause);
                }
                let shared_cb = shared.clone();
                wv.evaluate_javascript(
                    "(() => {\
                        const els = Array.from(document.querySelectorAll('audio,video'));\
                        els.forEach((e) => { try { e.pause(); } catch (_) {} });\
                        return els.length > 0 && els.every((e) => e.paused);\
                    })()",
                    move |res| {
                        if matches!(res, Ok(JSValue::Boolean(true))) {
                            let updated = {
                                let mut tabs = shared_cb.tabs.borrow_mut();
                                tabs.get_mut(&tab_id).map(|tab| {
                                    tab.media.playback = MediaPlaybackState::Paused;
                                    tab.media.muted = tab.muted;
                                    tab.media.clone()
                                })
                            };
                            if let Some(media) = updated {
                                shared_cb.emit(EngineToShell::MediaStateChanged { tab_id, media });
                            }
                        }
                    },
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

fn apply_tab_zoom(shared: &Rc<SharedEngineState>, tab_id: TabId, zoom_factor: f32) {
    let clamped = if zoom_factor.is_finite() {
        zoom_factor.clamp(0.25, 5.0)
    } else {
        1.0
    };
    let webview = {
        let mut tabs = shared.tabs.borrow_mut();
        let Some(tab) = tabs.get_mut(&tab_id) else {
            return;
        };
        tab.zoom_factor = clamped;
        tab.webview.clone()
    };
    if let Some(wv) = webview {
        wv.set_page_zoom(clamped);
        if shared.active_tab_id.get() == Some(tab_id) {
            shared.needs_present.set(true);
        }
        shared.emit(EngineToShell::ZoomChanged {
            tab_id,
            zoom_factor: clamped,
        });
    }
}

fn apply_find_in_page(shared: &Rc<SharedEngineState>, tab_id: TabId, query: FindInPageQuery) {
    if query.text.is_empty() {
        clear_find_in_page(shared, tab_id);
        return;
    }
    let Some(wv) = shared
        .tabs
        .borrow()
        .get(&tab_id)
        .and_then(|t| t.webview.clone())
    else {
        shared.emit(EngineToShell::FindResult {
            tab_id,
            result: FindInPageResult::default(),
        });
        return;
    };

    let js = find_in_page_js(&query);
    let shared_cb = shared.clone();
    wv.evaluate_javascript(js, move |res| {
        let result = match res {
            Ok(val) => extract_find_result(&val),
            Err(err) => {
                debug!(?err, %tab_id, "FindInPage evaluation failed");
                FindInPageResult::default()
            }
        };
        if shared_cb.active_tab_id.get() == Some(tab_id) {
            shared_cb.needs_present.set(true);
        }
        shared_cb.emit(EngineToShell::FindResult { tab_id, result });
    });
}

fn clear_find_in_page(shared: &Rc<SharedEngineState>, tab_id: TabId) {
    if let Some(wv) = shared
        .tabs
        .borrow()
        .get(&tab_id)
        .and_then(|t| t.webview.clone())
    {
        let shared_cb = shared.clone();
        wv.evaluate_javascript(clear_find_in_page_js(), move |_| {
            if shared_cb.active_tab_id.get() == Some(tab_id) {
                shared_cb.needs_present.set(true);
            }
        });
    }
    shared.emit(EngineToShell::FindResult {
        tab_id,
        result: FindInPageResult::default(),
    });
}

fn trigger_context_menu_hittest(shared: &Rc<SharedEngineState>, tab_id: TabId, x: f32, y: f32) {
    let maybe_wv = shared
        .tabs
        .borrow()
        .get(&tab_id)
        .and_then(|t| t.webview.clone());
    let Some(wv) = maybe_wv else {
        shared.emit(EngineToShell::ContextMenuRequested {
            tab_id,
            payload: ContextMenuPayload {
                x: x.round() as i32,
                y: y.round() as i32,
                ..Default::default()
            },
        });
        return;
    };

    let can_go_back = wv.can_go_back();
    let can_go_forward = wv.can_go_forward();
    let px = x.round() as i32;
    let py = y.round() as i32;
    let js = context_menu_hittest_js(x, y);
    let shared_cb = shared.clone();

    wv.evaluate_javascript(js, move |res| {
        let payload = match res {
            Ok(val) => extract_context_menu_payload(&val, px, py, can_go_back, can_go_forward),
            Err(err) => {
                debug!(?err, %tab_id, "ContextMenu hit-test JS failed");
                ContextMenuPayload {
                    x: px,
                    y: py,
                    can_go_back,
                    can_go_forward,
                    ..Default::default()
                }
            }
        };
        shared_cb.emit(EngineToShell::ContextMenuRequested { tab_id, payload });
    });
}

fn apply_context_menu_action(
    shared: &Rc<SharedEngineState>,
    tab_id: TabId,
    action: ContextMenuActionKind,
) {
    match action {
        ContextMenuActionKind::GoBack => {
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
        ContextMenuActionKind::GoForward => {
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
        ContextMenuActionKind::Reload => {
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
        ContextMenuActionKind::OpenLinkInNewTab { url } => {
            shared.emit(EngineToShell::OpenNewTabRequested {
                parent_tab_id: tab_id,
                child_tab_id: None,
                url,
                background: false,
            });
        }
        ContextMenuActionKind::SaveLinkAs { url } => {
            let suggested_filename = infer_filename_from_url(&url);
            shared.emit(EngineToShell::DownloadRequested {
                tab_id,
                url,
                suggested_filename,
            });
        }
        ContextMenuActionKind::CopyLink { url }
        | ContextMenuActionKind::CopyImageLocation { url } => {
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                let json = serde_json::to_string(&url).unwrap_or_else(|_| "\"\"".to_owned());
                let js = format!(
                    "try {{ if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText({json}).catch(()=>{{}}); }} catch (_) {{}}"
                );
                wv.evaluate_javascript(js, |_| {});
            }
        }
        ContextMenuActionKind::CopySelection { text } => {
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                let json = serde_json::to_string(&text).unwrap_or_else(|_| "\"\"".to_owned());
                let js = format!(
                    "try {{ if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText({json}).catch(()=>{{}}); }} catch (_) {{}}"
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

    if matches!(event, InputEvent::PointerDown { .. }) {
        wv.set_focused(true);
    }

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

fn compat_firefox_user_agent() -> &'static str {
    if cfg!(target_os = "macos") {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0"
    } else {
        "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0"
    }
}

fn env_mute_audio_enabled() -> bool {
    matches!(
        std::env::var("RUST_BROWSER_MUTE_AUDIO")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn prepare_container_storage(
    config: &ServoHostConfig,
) -> Result<(Option<tempfile::TempDir>, PathBuf, String, u64)> {
    if config.ephemeral {
        if let Some(dir) = &config.container_dir {
            std::fs::create_dir_all(dir).with_context(|| {
                format!("create ephemeral container storage dir {}", dir.display())
            })?;
            return Ok((None, dir.clone(), String::new(), 0));
        }
        let temp_dir = tempfile::tempdir().context("create ephemeral Servo container dir")?;
        let active_dir = temp_dir.path().to_path_buf();
        std::fs::create_dir_all(&active_dir).context("ensure ephemeral container dir exists")?;
        return Ok((Some(temp_dir), active_dir, String::new(), 0));
    }

    if let Some(dir) = &config.container_dir {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create container storage dir {}", dir.display()))?;
        let cache_path = dir.join("http_cache.sqlite3").to_string_lossy().into_owned();
        return Ok((None, dir.clone(), cache_path, HTTP_DISK_CACHE_SIZE_BYTES));
    }

    let temp_dir = tempfile::tempdir().context("create fallback Servo container dir")?;
    let active_dir = temp_dir.path().to_path_buf();
    std::fs::create_dir_all(&active_dir).context("ensure fallback container dir exists")?;
    let cache_path = active_dir
        .join("http_cache.sqlite3")
        .to_string_lossy()
        .into_owned();
    Ok((
        Some(temp_dir),
        active_dir,
        cache_path,
        HTTP_DISK_CACHE_SIZE_BYTES,
    ))
}

fn parse_proxy_port(proxy: &str) -> Option<u16> {
    let normalized = normalize_proxy_uri(proxy);
    Url::parse(&normalized).ok().and_then(|u| u.port())
}

fn detect_download_url(url: &Url) -> Option<String> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }

    const DOWNLOAD_EXTS: &[&str] = &[
        ".tar.gz",
        ".tar.xz",
        ".tar.bz2",
        ".tar.zst",
        ".zip",
        ".dmg",
        ".pkg",
        ".tgz",
        ".tbz2",
        ".txz",
        ".xz",
        ".gz",
        ".bz2",
        ".7z",
        ".rar",
        ".iso",
        ".img",
        ".exe",
        ".msi",
        ".deb",
        ".rpm",
        ".appimage",
        ".apk",
        ".ipa",
        ".bin",
        ".whl",
        ".crate",
    ];

    let last_segment = url
        .path_segments()
        .and_then(|mut segs| segs.rfind(|s| !s.is_empty()))
        .unwrap_or("");
    let lower_seg = last_segment.to_ascii_lowercase();

    let ext_match = DOWNLOAD_EXTS.iter().any(|ext| lower_seg.ends_with(ext));
    let query_download = url.query_pairs().any(|(k, v)| {
        let kl = k.to_ascii_lowercase();
        let vl = v.to_ascii_lowercase();
        (kl == "download" && (vl == "1" || vl == "true" || vl.is_empty()))
            || (kl == "response-content-disposition" && vl.contains("attachment"))
    });

    if ext_match || query_download {
        Some(infer_filename_from_url(url.as_str()))
    } else {
        None
    }
}

fn infer_filename_from_url(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| {
            u.path_segments()
                .and_then(|mut segs| segs.rfind(|s| !s.is_empty()).map(str::to_owned))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "download".to_owned())
}

fn find_in_page_js(query: &FindInPageQuery) -> String {
    let needle_json = serde_json::to_string(&query.text).unwrap_or_else(|_| "\"\"".to_owned());
    let case_sensitive = if query.case_sensitive { "true" } else { "false" };
    let forward = if query.forward { "true" } else { "false" };
    let find_next = if query.find_next { "true" } else { "false" };

    format!(
        "(() => {{\
            const rawNeedle = {needle_json};\
            const caseSensitive = {case_sensitive};\
            const forward = {forward};\
            const findNext = {find_next};\
            if (!rawNeedle || !document.body) {{\
                window.__rustBrowserFind = null;\
                return [0, 0];\
            }}\
            const needle = caseSensitive ? rawNeedle : rawNeedle.toLowerCase();\
            const matches = [];\
            const walker = document.createTreeWalker(\
                document.body,\
                NodeFilter.SHOW_TEXT,\
                {{\
                    acceptNode(node) {{\
                        const parent = node.parentElement;\
                        if (!parent) return NodeFilter.FILTER_REJECT;\
                        const tag = parent.tagName;\
                        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') {{\
                            return NodeFilter.FILTER_REJECT;\
                        }}\
                        const st = window.getComputedStyle(parent);\
                        if (!st || st.display === 'none' || st.visibility === 'hidden') {{\
                            return NodeFilter.FILTER_REJECT;\
                        }}\
                        return node.nodeValue && node.nodeValue.length > 0\
                            ? NodeFilter.FILTER_ACCEPT\
                            : NodeFilter.FILTER_SKIP;\
                    }}\
                }}\
            );\
            let node;\
            while ((node = walker.nextNode())) {{\
                const text = node.nodeValue || '';\
                const hay = caseSensitive ? text : text.toLowerCase();\
                let from = 0;\
                while (from <= hay.length - needle.length) {{\
                    const idx = hay.indexOf(needle, from);\
                    if (idx === -1) break;\
                    matches.push({{ node, start: idx, end: idx + needle.length }});\
                    from = idx + Math.max(1, needle.length);\
                }}\
            }}\
            const total = matches.length;\
            if (total === 0) {{\
                window.__rustBrowserFind = {{ key: rawNeedle + '|' + caseSensitive, index: -1 }};\
                const sel = window.getSelection();\
                if (sel) sel.removeAllRanges();\
                return [0, 0];\
            }}\
            const key = rawNeedle + '|' + caseSensitive;\
            const prev = window.__rustBrowserFind;\
            let activeIdx = forward ? 0 : total - 1;\
            if (findNext && prev && prev.key === key && prev.index >= 0) {{\
                activeIdx = forward\
                    ? (prev.index + 1) % total\
                    : (prev.index - 1 + total) % total;\
            }}\
            window.__rustBrowserFind = {{ key, index: activeIdx }};\
            const hit = matches[activeIdx];\
            try {{\
                const range = document.createRange();\
                range.setStart(hit.node, hit.start);\
                range.setEnd(hit.node, hit.end);\
                const sel = window.getSelection();\
                if (sel) {{\
                    sel.removeAllRanges();\
                    sel.addRange(range);\
                }}\
                const el = hit.node.parentElement;\
                if (el && typeof el.scrollIntoView === 'function') {{\
                    el.scrollIntoView({{ block: 'center', inline: 'nearest', behavior: 'instant' }});\
                }}\
            }} catch (_) {{}}\
            return [activeIdx + 1, total];\
        }})()"
    )
}

fn clear_find_in_page_js() -> &'static str {
    "(() => {\
        window.__rustBrowserFind = null;\
        try {\
            const sel = window.getSelection();\
            if (sel) sel.removeAllRanges();\
        } catch (_) {}\
        return true;\
    })()"
}

fn context_menu_hittest_js(x: f32, y: f32) -> String {
    let sx = if x.is_finite() { x } else { 0.0 };
    let sy = if y.is_finite() { y } else { 0.0 };
    format!(
        "(() => {{\
            const el = document.elementFromPoint({sx}, {sy});\
            const link = el && typeof el.closest === 'function' ? el.closest('a[href]') : null;\
            const mediaEl = el && typeof el.closest === 'function'\
                ? el.closest('img[src],video[src],audio[src]')\
                : null;\
            const mediaUrl = mediaEl ? (mediaEl.currentSrc || mediaEl.src || null) : null;\
            const sel = window.getSelection ? String(window.getSelection()).trim() : '';\
            const editable = Boolean(\
                el && (\
                    el.isContentEditable ||\
                    el.tagName === 'TEXTAREA' ||\
                    (el.tagName === 'INPUT' && !['button','submit','reset','checkbox','radio','file','image'].includes((el.type || '').toLowerCase()))\
                )\
            );\
            return {{\
                linkUrl: link ? link.href : null,\
                mediaUrl: mediaUrl || null,\
                selectionText: sel || null,\
                editable\
            }};\
        }})()"
    )
}

fn extract_find_result(val: &JSValue) -> FindInPageResult {
    if let JSValue::Array(items) = val
        && items.len() >= 2
        && let (JSValue::Number(active), JSValue::Number(total)) = (&items[0], &items[1])
    {
        return FindInPageResult {
            active_match: (*active).max(0.0).round() as usize,
            total_matches: (*total).max(0.0).round() as usize,
        };
    }
    FindInPageResult::default()
}

fn extract_context_menu_payload(
    val: &JSValue,
    x: i32,
    y: i32,
    can_go_back: bool,
    can_go_forward: bool,
) -> ContextMenuPayload {
    let mut payload = ContextMenuPayload {
        x,
        y,
        can_go_back,
        can_go_forward,
        ..Default::default()
    };
    if let JSValue::Object(map) = val {
        if let Some(JSValue::String(s)) = map.get("linkUrl")
            && !s.is_empty()
        {
            payload.link_url = Some(s.clone());
        }
        if let Some(JSValue::String(s)) = map.get("mediaUrl")
            && !s.is_empty()
        {
            payload.media_url = Some(s.clone());
        }
        if let Some(JSValue::String(s)) = map.get("selectionText")
            && !s.is_empty()
        {
            payload.selection_text = Some(s.clone());
        }
        if let Some(JSValue::Boolean(editable)) = map.get("editable") {
            payload.editable = *editable;
        }
    }
    payload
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

/// Defines `Document.prototype.all` when missing in Servo 0.9.0 so libraries that compare
/// against `document.all` (e.g. `S !== document.all` in Google Closure / Polymer Resin) do not
/// confuse `undefined` with `document.all`.
#[must_use]
fn build_compat_document_all_script() -> &'static str {
    "(() => {\
        try {\
            if (typeof Document === 'undefined' || 'all' in Document.prototype) return;\
            const cache = new WeakMap();\
            Object.defineProperty(Document.prototype, 'all', {\
                configurable: true,\
                enumerable: false,\
                get() {\
                    let proxy = cache.get(this);\
                    if (!proxy) {\
                        const doc = this;\
                        const target = function(id) {\
                            return arguments.length ? doc.getElementById(String(id)) : null;\
                        };\
                        proxy = new Proxy(target, {\
                            get(_, prop) {\
                                const col = doc.getElementsByTagName('*');\
                                if (prop === 'item') return (i) => col.item(i);\
                                if (prop === 'namedItem') return (n) => col.namedItem(n);\
                                const val = Reflect.get(col, prop, col);\
                                return typeof val === 'function' ? val.bind(col) : val;\
                            },\
                            has(_, prop) {\
                                return prop in doc.getElementsByTagName('*');\
                            },\
                            ownKeys() {\
                                return Reflect.ownKeys(doc.getElementsByTagName('*'));\
                            },\
                        });\
                        cache.set(this, proxy);\
                    }\
                    return proxy;\
                },\
            });\
        } catch (_) {}\
    })();"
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
            const proto = typeof HTMLMediaElement !== 'undefined' ? HTMLMediaElement.prototype : null;\
            if (proto && !window.__rustBrowserMuteHooked) {{\
                window.__rustBrowserMuteHooked = true;\
                const origMutedDesc = Object.getOwnPropertyDescriptor(proto, 'muted');\
                const origVolDesc = Object.getOwnPropertyDescriptor(proto, 'volume');\
                const savedVolumes = new WeakMap();\
                const setRawMuted = (el, val) => {{\
                    try {{\
                        if (origMutedDesc && origMutedDesc.set) origMutedDesc.set.call(el, !!val);\
                        else el.muted = !!val;\
                    }} catch (_) {{}}\
                }};\
                const getRawMuted = (el) => {{\
                    try {{\
                        return origMutedDesc && origMutedDesc.get ? !!origMutedDesc.get.call(el) : !!el.muted;\
                    }} catch (_) {{ return false; }}\
                }};\
                const setRawVolume = (el, val) => {{\
                    try {{\
                        const clamped = Math.max(0, Math.min(1, Number(val)));\
                        if (!Number.isFinite(clamped)) return;\
                        if (origVolDesc && origVolDesc.set) origVolDesc.set.call(el, clamped);\
                        else el.volume = clamped;\
                    }} catch (_) {{}}\
                }};\
                const getRawVolume = (el) => {{\
                    try {{\
                        return origVolDesc && origVolDesc.get ? Number(origVolDesc.get.call(el)) : Number(el.volume);\
                    }} catch (_) {{ return 1; }}\
                }};\
                const applyToEl = (el, forceMute) => {{\
                    if (!el) return;\
                    if (forceMute) {{\
                        if (!savedVolumes.has(el)) {{\
                            const cur = getRawVolume(el);\
                            if (Number.isFinite(cur) && cur > 0) savedVolumes.set(el, cur);\
                        }}\
                        setRawMuted(el, true);\
                        setRawVolume(el, 0);\
                    }} else {{\
                        setRawMuted(el, false);\
                        if (savedVolumes.has(el)) {{\
                            setRawVolume(el, savedVolumes.get(el));\
                            savedVolumes.delete(el);\
                        }}\
                    }}\
                }};\
                window.__rustBrowserApplyMuteAll = (forceMute) => {{\
                    document.querySelectorAll('audio, video').forEach((el) => applyToEl(el, forceMute));\
                }};\
                if (origMutedDesc && origMutedDesc.configurable) {{\
                    Object.defineProperty(proto, 'muted', {{\
                        configurable: true,\
                        enumerable: origMutedDesc.enumerable,\
                        get() {{ return window.__rustBrowserTabMuted ? true : getRawMuted(this); }},\
                        set(v) {{ setRawMuted(this, window.__rustBrowserTabMuted ? true : !!v); }},\
                    }});\
                }}\
                if (origVolDesc && origVolDesc.configurable) {{\
                    Object.defineProperty(proto, 'volume', {{\
                        configurable: true,\
                        enumerable: origVolDesc.enumerable,\
                        get() {{ return window.__rustBrowserTabMuted ? 0 : getRawVolume(this); }},\
                        set(v) {{\
                            const num = Number(v);\
                            if (window.__rustBrowserTabMuted) {{\
                                if (Number.isFinite(num)) savedVolumes.set(this, Math.max(0, Math.min(1, num)));\
                                setRawVolume(this, 0);\
                            }} else {{\
                                setRawVolume(this, num);\
                            }}\
                        }},\
                    }});\
                }}\
                const origPlay = proto.play;\
                proto.play = function() {{\
                    if (window.__rustBrowserTabMuted) applyToEl(this, true);\
                    return origPlay.apply(this, arguments);\
                }};\
                for (const evt of ['play', 'playing', 'loadedmetadata', 'volumechange']) {{\
                    document.addEventListener(evt, (e) => {{\
                        if (window.__rustBrowserTabMuted && e && e.target instanceof HTMLMediaElement) {{\
                            applyToEl(e.target, true);\
                        }}\
                    }}, true);\
                }}\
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
            if (typeof window.__rustBrowserApplyMuteAll === 'function') {{\
                window.__rustBrowserApplyMuteAll(muted);\
            }} else {{\
                document.querySelectorAll('audio, video').forEach((el) => {{ el.muted = muted; if (muted) el.volume = 0; }});\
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

                let backend_temp_dir = tempfile::tempdir().ok();
                let opts = Opts {
                    multiprocess: false,
                    config_dir: backend_temp_dir.as_ref().map(|d| d.path().to_path_buf()),
                    temporary_storage: false,
                    ..Default::default()
                };

                let prefs = Preferences {
                    user_agent: compat_firefox_user_agent().to_owned(),
                    network_http_proxy_uri: String::new(),
                    network_https_proxy_uri: String::new(),
                    media_glvideo_enabled: true,
                    dom_intersection_observer_enabled: true,
                    dom_adoptedstylesheet_enabled: true,
                    dom_web_animations_enabled: true,
                    dom_visual_viewport_enabled: true,
                    dom_fontface_enabled: true,
                    dom_indexeddb_enabled: true,
                    network_use_webpki_roots: true,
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
                drop(backend_temp_dir);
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
        assert_eq!(parse_proxy_port("127.0.0.1:8123"), Some(8123));
    }

    #[test]
    fn compat_user_agent_excludes_servo_token() {
        let ua = compat_firefox_user_agent();
        assert!(!ua.contains("Servo/"));
        assert!(ua.contains("Firefox/"));
        if cfg!(target_os = "macos") {
            assert!(ua.contains("Macintosh"));
        } else {
            assert!(ua.contains("Linux"));
        }
    }

    #[test]
    fn download_url_detection_catches_binary_archives_and_download_params() {
        assert_eq!(
            detect_download_url(&Url::parse("https://example.org/files/archive.tar.gz").unwrap()),
            Some("archive.tar.gz".to_owned())
        );
        assert_eq!(
            detect_download_url(&Url::parse("https://example.org/installer.dmg").unwrap()),
            Some("installer.dmg".to_owned())
        );
        assert_eq!(
            detect_download_url(&Url::parse("https://example.org/report.pdf?download=1").unwrap()),
            Some("report.pdf".to_owned())
        );
        assert_eq!(
            detect_download_url(&Url::parse("https://www.youtube.com/watch?v=dQw4w9WgXcQ").unwrap()),
            None
        );
    }

    #[test]
    fn privacy_decision_cache_evicts_at_capacity_and_respects_ttl() {
        let mut cache = PrivacyDecisionCache::new(2);
        let now = Instant::now();
        let k1 = PrivacyCacheKey {
            policy_gen: 1,
            top_level_site: "site-a.example".to_owned(),
            scope: "host:a.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let k2 = PrivacyCacheKey {
            policy_gen: 1,
            top_level_site: "site-a.example".to_owned(),
            scope: "host:b.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let k3 = PrivacyCacheKey {
            policy_gen: 1,
            top_level_site: "site-a.example".to_owned(),
            scope: "host:c.example".to_owned(),
            kind: ResourceKind::Image,
        };
        cache.insert(k1.clone(), CachedPrivacyVerdict::Allow, 60, now);
        cache.insert(k2.clone(), CachedPrivacyVerdict::Blocked, 60, now);
        cache.insert(k3.clone(), CachedPrivacyVerdict::Allow, 60, now);

        assert!(cache.get(&k1, now).is_none());
        assert!(matches!(cache.get(&k2, now), Some(CachedPrivacyVerdict::Blocked)));
        assert!(matches!(cache.get(&k3, now), Some(CachedPrivacyVerdict::Allow)));
        assert!(cache.get(&k3, now + Duration::from_secs(61)).is_none());
    }

    #[test]
    fn privacy_decision_cache_isolates_top_level_sites() {
        let mut cache = PrivacyDecisionCache::new(8);
        let now = Instant::now();
        let site_a = PrivacyCacheKey {
            policy_gen: 1,
            top_level_site: "news.example".to_owned(),
            scope: "host:cdn.tracker.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let site_b = PrivacyCacheKey {
            policy_gen: 1,
            top_level_site: "blog.example".to_owned(),
            scope: "host:cdn.tracker.example".to_owned(),
            kind: ResourceKind::Image,
        };
        cache.insert(site_a.clone(), CachedPrivacyVerdict::Allow, 60, now);

        assert!(matches!(
            cache.get(&site_a, now),
            Some(CachedPrivacyVerdict::Allow)
        ));
        assert!(
            cache.get(&site_b, now).is_none(),
            "Allow verdict on one top-level site must not leak to another top-level site"
        );
    }

    #[test]
    fn prepare_container_storage_reuses_provided_ephemeral_dir() {
        let provided = tempfile::tempdir().expect("tempdir");
        let cfg = ServoHostConfig {
            control_server: "ctrl".to_owned(),
            surface_server: None,
            privacy_server: None,
            privacy_proxy: None,
            sandbox: false,
            headless: true,
            container_dir: Some(provided.path().to_path_buf()),
            ephemeral: true,
            proxy_port: None,
            sandbox_self_test: false,
        };
        let (owned_tmp, active_dir, cache_path, cache_size) =
            prepare_container_storage(&cfg).expect("prepare_container_storage");
        assert!(
            owned_tmp.is_none(),
            "ephemeral mode with pre-created container_dir must reuse it without creating a second TempDir"
        );
        assert_eq!(active_dir, provided.path());
        assert!(cache_path.is_empty());
        assert_eq!(cache_size, 0);

        let fallback_cfg = ServoHostConfig {
            container_dir: None,
            ..cfg
        };
        let (fallback_tmp, fallback_dir, fallback_cache, fallback_size) =
            prepare_container_storage(&fallback_cfg).expect("prepare_container_storage fallback");
        assert!(fallback_tmp.is_some());
        assert!(fallback_dir.exists());
        assert!(fallback_cache.is_empty());
        assert_eq!(fallback_size, 0);
    }

    #[test]
    fn find_in_page_js_escapes_special_characters_safely() {
        let query = FindInPageQuery {
            text: "a\"; alert(1); //".to_owned(),
            case_sensitive: false,
            forward: true,
            find_next: false,
        };
        let js = find_in_page_js(&query);
        assert!(js.contains("\"a\\\"; alert(1); //\""));
    }

    #[test]
    fn mute_script_locks_media_properties_and_capture_listeners() {
        let script = build_mute_script(true);
        assert!(script.contains("Object.getOwnPropertyDescriptor(proto, 'muted')"));
        assert!(script.contains("Object.getOwnPropertyDescriptor(proto, 'volume')"));
        assert!(script.contains("const muted = true;"));
        assert!(script.contains("window.__rustBrowserTabMuted = muted;"));
        for evt in ["'play'", "'playing'", "'loadedmetadata'", "'volumechange'"] {
            assert!(script.contains(evt), "missing capture listener for {evt}");
        }
    }
}
