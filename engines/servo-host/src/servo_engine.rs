//! Servo `v0.9+` runtime, multi-tab lifecycle, input translation, privacy interception,
//! cosmetic rule swapping, HTML5 media control, and nonce-authenticated EME detection.

use crate::devtools_bridge::{self, DevtoolsBridgeState, PickDispatch};
use crate::dom_bridge::{self, DomBridgeState, InternalConsoleMarker};
use crate::form_detector;
use crate::net_ipc_webtransport::{NetIpcWebTransportBackend, WebViewDirectory};
use crate::rendering_context::SurfmanIosurfaceRenderingContext;
use anyhow::{Context, Result, anyhow};
use browser_core::{
    ContainerId, ContextMenuActionKind, ContextMenuPayload, CookieRecord, DomAxSnapshot,
    DrmDetectionInfo, DrmHandoffTarget, DrmTrigger, EngineBackend, EngineError,
    EngineKind, FindInPageQuery, FindInPageResult, FingerprintLevel, InputEvent, InterceptAction,
    MediaCommand, MediaPlaybackState, MouseButton, NavigationState, NetworkEntry,
    NetworkInterceptRule, PrivacyDecisionKind, RenderedFrameMeta, ResolvedTheme, ResourceKind,
    RgbaColor, SettledResult, StorageSnapshot, TabId, TabMediaState, ViewportSize,
    WaitSettledOptions, normalize_address_input,
};
use browser_ipc::privacy_channel::{PrivacyBrokerClient, PrivacyResponse};
use browser_ipc::{
    EngineControlChannel, EngineToShell, FingerprintConfig, ShellToEngine, UserscriptPayload,
};
use content_security_policy::Destination;
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded, unbounded};
use dpi::PhysicalSize;
use euclid::{Point2D, Scale};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use image::{ImageBuffer, ImageFormat, Rgba};
use keyboard_types::{Code, Key, KeyState, Location, Modifiers as ServoModifiers};
use serde::Deserialize;
use servo::user_contents::UserStyleSheet;
use servo::{
    AllowOrDenyRequest, ConsoleLogLevel, CookieSource, DevicePoint, EmbedderControl,
    EventLoopWaker, ImeEvent, InputEvent as ServoInputEvent, JSValue,
    KeyboardEvent as ServoKeyboardEvent, LoadStatus, MediaSessionActionType, MediaSessionEvent,
    MediaSessionPlaybackState, MouseButton as ServoMouseButton, MouseButtonAction,
    MouseButtonEvent, MouseMoveEvent, NavigationRequest, Opts, PixelFormat, Preferences,
    RenderingContext, Servo, ServoBuilder, ServoDelegate, ServoError, SimpleDialog, StorageType,
    Theme, UserContentManager, UserScript, WebResourceLoad, WebResourceResponse, WebView,
    WebViewBuilder, WebViewDelegate, WebViewId, WebViewPoint, WheelDelta, WheelEvent, WheelMode,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info, warn};
use url::Url;
use uuid::Uuid;

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceSender;

const PRIVACY_WORKER_COUNT: usize = 4;
const PRIVACY_CACHE_CAPACITY: usize = 4096;
const WAKE_CHANNEL_CAPACITY: usize = 4096;
const PRIVACY_JOB_QUEUE_CAPACITY: usize = 2048;
const MAX_FAVICON_DIMENSION: u32 = 512;
const HTTP_DISK_CACHE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
const COSMETIC_STYLESHEET_URL: &str = "https://cosmetic.internal/rules.css";
const ANIM_SAFETY_FALLBACK_INTERVAL: Duration = Duration::from_millis(25);
const DEFERRED_PRESENT_RETRY_INTERVAL: Duration = Duration::from_millis(8);
const MAX_DEFERRED_PRESENT_RETRIES: u32 = 125;
const WAIT_SETTLED_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PENDING_BRIDGE_RPC_TTL: Duration = Duration::from_secs(30);
const PENDING_WEBAUTHN_TTL: Duration = Duration::from_secs(120);
const PENDING_POPUP_TTL: Duration = Duration::from_secs(15);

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
    pub mute_audio: bool,
    pub sandbox_self_test: bool,
    /// Path of the `PrivacyBroker` `net_ipc` Unix socket (`--net-ipc-socket`, falling back to
    /// `DAMASCUS_NET_IPC_SOCKET`). WebTransport sessions are carried over it.
    pub net_ipc_socket: Option<PathBuf>,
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
    UserscriptGmRequest(script::UserscriptGmCall),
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
        if !self.pending.swap(true, Ordering::AcqRel)
            && self.tx.try_send(WakeMsg::ServoWake).is_err()
        {
            // Channel is either full (already has wakeups queued) or disconnected; reset flag
            // so future wakes can enqueue once drained without ever blocking the caller.
            self.pending.store(false, Ordering::Release);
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
    awaiting_nav_start: bool,
    pending_navigation: Option<Url>,
    pending_popup_parent: Option<(TabId, Instant)>,
    eme_nonce: String,
    autofill_nonce: String,
    webauthn_nonce: String,
    dom_bridge: DomBridgeState,
    dom_bridge_injected: bool,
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
    applied_cosmetic_css: String,
    applied_cosmetic_scriptlets: Vec<String>,
    mute_script: Option<Rc<UserScript>>,
    fingerprint_config: Option<FingerprintConfig>,
    fingerprint_script: Option<Rc<UserScript>>,
    userscript_payloads: Vec<UserscriptPayload>,
    userscript_handles: Vec<Rc<UserScript>>,
    injected_scripts: HashSet<String>,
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
    container_id: ContainerId,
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
            if self.insertion_order.len() > self.capacity.saturating_mul(2) {
                self.insertion_order
                    .retain(|k| self.entries.contains_key(k));
            }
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
        if self.insertion_order.len() > self.capacity.saturating_mul(2) {
            self.insertion_order
                .retain(|k| self.entries.contains_key(k));
        }
        self.insertion_order.push_back(key.clone());
        self.entries
            .insert(key, CachedPrivacyEntry { expires_at, verdict });
    }
}

struct PendingLoadMeta {
    load: WebResourceLoad,
    tab_id: TabId,
    container_id: ContainerId,
    method: String,
    started_at: Instant,
    policy_gen: u64,
    url: String,
    host: String,
    top_level_host: Option<String>,
    resource_kind: ResourceKind,
}

enum PendingBridgeRpcKind {
    EvalJs {
        request_id: u64,
        tab_id: TabId,
    },
    CaptureSnapshot {
        request_id: u64,
        tab_id: TabId,
        fallback_url: String,
        fallback_title: String,
        include_dom: bool,
        include_ax: bool,
        prev_snapshot_id: Option<u64>,
    },
    ActOnElementRef {
        request_id: u64,
        tab_id: TabId,
    },
}

struct PendingBridgeRpc {
    created_at: Instant,
    kind: PendingBridgeRpcKind,
}

struct PendingWaitSettled {
    request_id: u64,
    tab_id: TabId,
    options: WaitSettledOptions,
    started_at: Instant,
    deadline: Instant,
    probe_in_flight: bool,
    last_probe_at: Option<Instant>,
    last_inflight: usize,
}

type CosmeticCacheMap = HashMap<(u64, String), (String, Vec<String>)>;

struct SharedEngineState {
    control_tx: ipc_channel::ipc::IpcSender<EngineToShell>,
    waker: ServoWaker,
    in_spin: Cell<bool>,
    rendering_context: Rc<SurfmanIosurfaceRenderingContext>,
    privacy_client: Option<PrivacyBrokerClient>,
    privacy_job_tx: RefCell<Option<Sender<PrivacyEvalJob>>>,
    tabs: RefCell<HashMap<TabId, TabWebViewState>>,
    webview_to_tab: RefCell<HashMap<WebViewId, TabId>>,
    /// Tab and container of every `WebView` created so far, shared with the WebTransport
    /// backend's threads. Entries are small and `WebViewId`s are never reused, so they are
    /// only dropped at shutdown.
    webtransport_webviews: WebViewDirectory,
    active_tab_id: Cell<Option<TabId>>,
    needs_present: Cell<bool>,
    default_muted: bool,
    pending_loads: RefCell<HashMap<u64, PendingLoadMeta>>,
    next_load_id: AtomicU64,
    next_network_id: AtomicU64,
    next_bridge_token: AtomicU64,
    privacy_policy_gen: Cell<u64>,
    privacy_cache: RefCell<PrivacyDecisionCache>,
    cosmetic_cache: RefCell<CosmeticCacheMap>,
    network_intercepts: RefCell<Vec<NetworkInterceptRule>>,
    pending_bridge_rpcs: RefCell<HashMap<u64, PendingBridgeRpc>>,
    pending_wait_settled: RefCell<Vec<PendingWaitSettled>>,
    pending_deferred_js: RefCell<Vec<(TabId, String)>>,
    pending_follow_up_picks: RefCell<Vec<(TabId, u64, f32, f32)>>,
    pending_webauthn_tabs: RefCell<HashMap<Uuid, (TabId, Instant)>>,
    devtools_bridge: RefCell<DevtoolsBridgeState>,
    devtools_enabled: Arc<AtomicBool>,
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
            if let Some(tab) = self.tabs.borrow_mut().get_mut(&tab_id) {
                tab.awaiting_nav_start = true;
            }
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

    #[allow(clippy::too_many_arguments)]
    fn emit_network_observed(
        &self,
        tab_id: TabId,
        method: String,
        url: String,
        resource_kind: ResourceKind,
        status: Option<u16>,
        mime_type: Option<String>,
        size_bytes: Option<u64>,
        duration_ms: Option<u64>,
        privacy_decision: Option<PrivacyDecisionKind>,
        blocked_rule: Option<String>,
    ) {
        let id = self.next_network_id.fetch_add(1, Ordering::Relaxed);
        self.emit(EngineToShell::NetworkObserved {
            entry: NetworkEntry {
                id,
                timestamp_ms: now_epoch_ms(),
                tab_id,
                method,
                url,
                resource_kind,
                status,
                mime_type,
                size_bytes,
                duration_ms,
                privacy_decision,
                blocked_rule,
            },
        });
    }

    fn match_network_intercept_for_tab(&self, tab_id: TabId, url: &str) -> Option<InterceptAction> {
        let tabs = self.tabs.borrow();
        if let Some(tab) = tabs.get(&tab_id) {
            return tab.dom_bridge.match_network_intercept(url);
        }
        drop(tabs);
        let rules = self.network_intercepts.borrow();
        dom_bridge::match_network_intercept_rules(&rules, url)
    }

    fn handle_load_web_resource(&self, maybe_webview: Option<WebView>, load: WebResourceLoad) {
        let scheme = load.request.url.scheme();
        if scheme != "http" && scheme != "https" {
            // DoNotIntercept for local/internal schemes (`about:`, `data:`, `blob:`, `servo:`, `file:`).
            drop(load);
            return;
        }

        let url_str = load.request.url.to_string();
        let method = load.request.method.to_string();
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
            debug!(
                %host,
                %method,
                %referer,
                %origin,
                %ua,
                url = %url_str,
                "YouTube/googlevideo pre-flight request"
            );
        }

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

        if let Some(action) = self.match_network_intercept_for_tab(tab_id, &url_str) {
            match action {
                InterceptAction::Block => {
                    self.emit_network_observed(
                        tab_id,
                        method,
                        url_str,
                        resource_kind,
                        Some(StatusCode::FORBIDDEN.as_u16()),
                        None,
                        None,
                        Some(0),
                        Some(PrivacyDecisionKind::BlockedAdblock),
                        Some("network.addIntercept:Block".to_owned()),
                    );
                    let req_url = load.request.url.clone().into_url();
                    let resp =
                        WebResourceResponse::new(req_url).status_code(StatusCode::FORBIDDEN);
                    load.intercept(resp).cancel();
                    return;
                }
                InterceptAction::Fail => {
                    self.emit_network_observed(
                        tab_id,
                        method,
                        url_str,
                        resource_kind,
                        None,
                        None,
                        None,
                        Some(0),
                        Some(PrivacyDecisionKind::BlockedAdblock),
                        Some("network.addIntercept:Fail".to_owned()),
                    );
                    let req_url = load.request.url.clone().into_url();
                    let resp =
                        WebResourceResponse::new(req_url).status_code(StatusCode::BAD_GATEWAY);
                    load.intercept(resp).cancel();
                    return;
                }
                InterceptAction::Allow => {
                    self.emit_network_observed(
                        tab_id,
                        method,
                        url_str,
                        resource_kind,
                        None,
                        None,
                        None,
                        Some(0),
                        Some(PrivacyDecisionKind::Allowed),
                        None,
                    );
                    drop(load);
                    return;
                }
            }
        }

        let Some(job_tx) = self.privacy_job_tx.borrow().clone() else {
            // No privacy broker wired -> DoNotIntercept.
            self.emit_network_observed(
                tab_id,
                method,
                url_str,
                resource_kind,
                None,
                None,
                None,
                Some(0),
                Some(PrivacyDecisionKind::Allowed),
                None,
            );
            drop(load);
            return;
        };

        let top_level_host = top_level_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        let policy_gen = self.privacy_policy_gen.get();

        let allow_host_scope = !load.request.is_for_main_frame;
        if let Some(cached) = self.lookup_privacy_cache(
            policy_gen,
            &container_id,
            &host,
            top_level_host.as_deref(),
            &url_str,
            resource_kind,
            allow_host_scope,
        ) {
            match cached {
                CachedPrivacyVerdict::Allow => {
                    self.emit_network_observed(
                        tab_id,
                        method,
                        url_str,
                        resource_kind,
                        None,
                        None,
                        None,
                        Some(0),
                        Some(PrivacyDecisionKind::Allowed),
                        None,
                    );
                    drop(load);
                    return;
                }
                CachedPrivacyVerdict::Blocked => {
                    self.emit_network_observed(
                        tab_id,
                        method,
                        url_str,
                        resource_kind,
                        Some(StatusCode::FORBIDDEN.as_u16()),
                        None,
                        None,
                        Some(0),
                        Some(PrivacyDecisionKind::BlockedAdblock),
                        Some("privacy-cache".to_owned()),
                    );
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
            container_id: container_id.clone(),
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
                tab_id,
                container_id,
                method,
                started_at: Instant::now(),
                policy_gen,
                url: url_str,
                host,
                top_level_host,
                resource_kind,
            },
        );
        if let Err(err) = job_tx.try_send(job) {
            match err {
                TrySendError::Full(_) => {
                    warn!("privacy worker queue full; allowing load under backpressure");
                }
                TrySendError::Disconnected(_) => {
                    warn!("privacy worker pool disconnected; allowing load");
                }
            }
            if let Some(meta) = self.pending_loads.borrow_mut().remove(&load_id) {
                self.emit_network_observed(
                    meta.tab_id,
                    meta.method,
                    meta.url,
                    meta.resource_kind,
                    None,
                    None,
                    None,
                    Some(meta.started_at.elapsed().as_millis() as u64),
                    Some(PrivacyDecisionKind::Allowed),
                    None,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lookup_privacy_cache(
        &self,
        policy_gen: u64,
        container_id: &ContainerId,
        host: &str,
        top_level_host: Option<&str>,
        url: &str,
        kind: ResourceKind,
        allow_host_scope: bool,
    ) -> Option<CachedPrivacyVerdict> {
        let now = Instant::now();
        let mut cache = self.privacy_cache.borrow_mut();
        let top_level_site = top_level_host.unwrap_or_default().to_ascii_lowercase();

        if allow_host_scope && !host.is_empty() {
            let host_key = PrivacyCacheKey {
                policy_gen,
                container_id: container_id.clone(),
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
            container_id: container_id.clone(),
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
                        container_id: meta.container_id.clone(),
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
                        container_id: meta.container_id.clone(),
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
        let elapsed_ms = meta.started_at.elapsed().as_millis() as u64;
        let Some(response) = response else {
            // Drop -> DoNotIntercept.
            self.emit_network_observed(
                meta.tab_id,
                meta.method,
                meta.url,
                meta.resource_kind,
                None,
                None,
                None,
                Some(elapsed_ms),
                Some(PrivacyDecisionKind::Allowed),
                None,
            );
            drop(meta.load);
            return;
        };

        self.store_privacy_cache(&meta, &response);
        let tab_id = meta.tab_id;
        let method = meta.method;
        let url_str = meta.url;
        let host = meta.host;
        let resource_kind = meta.resource_kind;
        let load = meta.load;

        if host.ends_with("googlevideo.com") || url_str.contains("/youtubei/v1/player") {
            debug!(%host, ?response, "YouTube/googlevideo privacy verdict");
        }

        let req_url = load.request.url.clone().into_url();
        match response {
            PrivacyResponse::Blocked { event } => {
                self.emit_network_observed(
                    tab_id,
                    method,
                    url_str,
                    resource_kind,
                    Some(StatusCode::FORBIDDEN.as_u16()),
                    None,
                    None,
                    Some(elapsed_ms),
                    Some(event.decision),
                    event.rule,
                );
                let resp = WebResourceResponse::new(req_url).status_code(StatusCode::FORBIDDEN);
                load.intercept(resp).cancel();
            }
            PrivacyResponse::Substitute {
                status,
                headers,
                body,
                event,
            } => {
                let mime_type = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.clone());
                let size_bytes = Some(body.len() as u64);
                self.emit_network_observed(
                    tab_id,
                    method,
                    url_str,
                    resource_kind,
                    Some(status),
                    mime_type,
                    size_bytes,
                    Some(elapsed_ms),
                    Some(event.decision),
                    event.rule,
                );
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
            PrivacyResponse::RedirectSanitized {
                sanitized_url,
                event,
            } => {
                self.emit_network_observed(
                    tab_id,
                    method,
                    url_str,
                    resource_kind,
                    Some(StatusCode::TEMPORARY_REDIRECT.as_u16()),
                    None,
                    None,
                    Some(elapsed_ms),
                    Some(event.decision),
                    event.rule,
                );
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
            PrivacyResponse::Allow { event } => {
                self.emit_network_observed(
                    tab_id,
                    method,
                    url_str,
                    resource_kind,
                    None,
                    None,
                    None,
                    Some(elapsed_ms),
                    Some(event.decision),
                    event.rule,
                );
                drop(load);
            }
            PrivacyResponse::CosmeticRules { .. } | PrivacyResponse::FilteredHtml { .. } => {
                self.emit_network_observed(
                    tab_id,
                    method,
                    url_str,
                    resource_kind,
                    None,
                    None,
                    None,
                    Some(elapsed_ms),
                    Some(PrivacyDecisionKind::Allowed),
                    None,
                );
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

        let unchanged =
            tab.applied_cosmetic_css == css && tab.applied_cosmetic_scriptlets == scriptlets;
        if unchanged && !inject_live_dom {
            return;
        }

        if !unchanged
            && let Some(ucm) = &tab.ucm
        {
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
            tab.applied_cosmetic_css = css.clone();
            tab.applied_cosmetic_scriptlets = scriptlets.clone();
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

        let policy_gen = self.privacy_policy_gen.get();
        let url_key = url
            .as_str()
            .split(['?', '#'])
            .next()
            .unwrap_or(url.as_str())
            .to_owned();
        if let Some((cached_css, cached_scriptlets)) = self
            .cosmetic_cache
            .borrow()
            .get(&(policy_gen, url_key.clone()))
            .cloned()
        {
            self.apply_cosmetic_rules_for_tab(tab_id, cached_css, cached_scriptlets, false);
            return;
        }

        match client.cosmetic_for_url(tab_id, url.to_string()) {
            Ok(PrivacyResponse::CosmeticRules {
                css, scriptlets, ..
            }) => {
                {
                    let mut cache = self.cosmetic_cache.borrow_mut();
                    if cache.len() >= 512 {
                        // Drop stale-generation entries first; if still full, evict half to avoid thundering-herd clears.
                        cache.retain(|(entry_gen, _), _| *entry_gen == policy_gen);
                        if cache.len() >= 512 {
                            let to_drop: Vec<_> =
                                cache.keys().take(cache.len() / 2).cloned().collect();
                            for k in to_drop {
                                cache.remove(&k);
                            }
                        }
                    }
                    cache.insert((policy_gen, url_key), (css.clone(), scriptlets.clone()));
                }
                self.apply_cosmetic_rules_for_tab(tab_id, css, scriptlets, false);
            }
            Ok(_) => {}
            Err(err) => {
                warn!(?err, %tab_id, "CosmeticForUrl IPC failed");
            }
        }
    }

    fn alloc_bridge_token(&self) -> u64 {
        self.next_bridge_token.fetch_add(1, Ordering::Relaxed)
    }

    /// Lazily injects the top-level `window.__rustBrowserBridge` runtime into `wv` on the first
    /// agent/DevTools RPC after a document navigation so normal browsing and benchmarks pay zero
    /// bridge initialization cost on top-level documents.
    fn ensure_dom_bridge_injected(&self, tab_id: TabId, wv: &WebView) {
        let maybe_nonce = {
            let mut tabs = self.tabs.borrow_mut();
            tabs.get_mut(&tab_id).and_then(|tab| {
                if tab.dom_bridge_injected {
                    None
                } else {
                    tab.dom_bridge_injected = true;
                    Some(tab.dom_bridge.bridge_nonce.clone())
                }
            })
        };
        if let Some(nonce) = maybe_nonce {
            wv.evaluate_javascript(dom_bridge::build_dom_bridge_userscript(&nonce), |_| {});
        }
    }

    fn resolve_bridge_rpc_sync(
        &self,
        bridge_token: u64,
        res: std::result::Result<JSValue, servo::JavaScriptEvaluationError>,
    ) {
        let is_async = matches!(&res, Ok(JSValue::String(s)) if s == "__ASYNC__");
        if is_async {
            return;
        }
        let Some(entry) = self.pending_bridge_rpcs.borrow_mut().remove(&bridge_token) else {
            return;
        };
        match entry.kind {
            PendingBridgeRpcKind::EvalJs { request_id, tab_id } => {
                let value_json = match res {
                    Ok(JSValue::String(raw)) => parse_eval_envelope(&raw),
                    Ok(other) => Ok(dom_bridge::js_value_to_json_string(&other)),
                    Err(err) => Err(format!("{err:?}")),
                };
                self.emit(EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json,
                });
            }
            PendingBridgeRpcKind::CaptureSnapshot {
                request_id,
                tab_id,
                fallback_url,
                fallback_title,
                include_dom,
                include_ax,
                prev_snapshot_id,
            } => {
                let raw_json = match res {
                    Ok(JSValue::String(raw)) => raw,
                    Ok(other) => dom_bridge::js_value_to_json_string(&other),
                    Err(_) => "{}".to_owned(),
                };
                let snapshot = {
                    let mut tabs = self.tabs.borrow_mut();
                    if let Some(tab) = tabs.get_mut(&tab_id) {
                        tab.dom_bridge.finalize_snapshot(
                            &raw_json,
                            &fallback_url,
                            &fallback_title,
                            include_dom,
                            include_ax,
                            prev_snapshot_id,
                        )
                    } else {
                        DomAxSnapshot::default()
                    }
                };
                self.emit(EngineToShell::SnapshotCaptured {
                    request_id,
                    tab_id,
                    snapshot,
                });
            }
            PendingBridgeRpcKind::ActOnElementRef { request_id, tab_id } => {
                let (ok, error) = match res {
                    Ok(JSValue::String(raw)) => parse_act_result_json(&raw),
                    Ok(_) => (false, Some("unexpected actOnRef return value".to_owned())),
                    Err(err) => (false, Some(format!("{err:?}"))),
                };
                if ok && self.active_tab_id.get() == Some(tab_id) {
                    self.needs_present.set(true);
                }
                self.emit(EngineToShell::ElementActionResult {
                    request_id,
                    tab_id,
                    ok,
                    error,
                });
            }
        }
    }

    fn handle_bridge_console_payload(&self, tab_id: TabId, nonce: &str, payload: &str) {
        let nonce_matches = self
            .tabs
            .borrow()
            .get(&tab_id)
            .is_some_and(|t| t.dom_bridge.bridge_nonce == nonce);
        if !nonce_matches {
            return;
        }
        let Some((kind, rest)) = payload.split_once(':') else {
            return;
        };
        let Some((token_str, json_str)) = rest.split_once(':') else {
            return;
        };
        let Ok(bridge_token) = token_str.parse::<u64>() else {
            return;
        };
        let Some(entry) = self.pending_bridge_rpcs.borrow_mut().remove(&bridge_token) else {
            return;
        };
        match (kind, entry.kind) {
            ("eval", PendingBridgeRpcKind::EvalJs { request_id, tab_id }) => {
                let value_json = parse_eval_envelope(json_str);
                self.emit(EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json,
                });
            }
            (
                "snap",
                PendingBridgeRpcKind::CaptureSnapshot {
                    request_id,
                    tab_id,
                    fallback_url,
                    fallback_title,
                    include_dom,
                    include_ax,
                    prev_snapshot_id,
                },
            ) => {
                #[derive(Deserialize)]
                struct SnapEnvelope {
                    #[serde(default)]
                    json: String,
                }
                let raw_json = serde_json::from_str::<SnapEnvelope>(json_str)
                    .map(|e| e.json)
                    .unwrap_or_else(|_| "{}".to_owned());
                let snapshot = {
                    let mut tabs = self.tabs.borrow_mut();
                    if let Some(tab) = tabs.get_mut(&tab_id) {
                        tab.dom_bridge.finalize_snapshot(
                            &raw_json,
                            &fallback_url,
                            &fallback_title,
                            include_dom,
                            include_ax,
                            prev_snapshot_id,
                        )
                    } else {
                        DomAxSnapshot::default()
                    }
                };
                self.emit(EngineToShell::SnapshotCaptured {
                    request_id,
                    tab_id,
                    snapshot,
                });
            }
            ("act", PendingBridgeRpcKind::ActOnElementRef { request_id, tab_id }) => {
                #[derive(Deserialize)]
                struct ActEnvelope {
                    #[serde(default)]
                    json: String,
                }
                let raw_json = serde_json::from_str::<ActEnvelope>(json_str)
                    .map(|e| e.json)
                    .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"invalid act payload\"}".to_owned());
                let (ok, error) = parse_act_result_json(&raw_json);
                if ok && self.active_tab_id.get() == Some(tab_id) {
                    self.needs_present.set(true);
                }
                self.emit(EngineToShell::ElementActionResult {
                    request_id,
                    tab_id,
                    ok,
                    error,
                });
            }
            _ => {}
        }
    }

    fn expire_stale_bridge_rpcs(&self, now: Instant) {
        let expired_tokens: Vec<u64> = self
            .pending_bridge_rpcs
            .borrow()
            .iter()
            .filter_map(|(&tok, rpc)| {
                (now.saturating_duration_since(rpc.created_at) >= PENDING_BRIDGE_RPC_TTL)
                    .then_some(tok)
            })
            .collect();
        for tok in expired_tokens {
            if let Some(rpc) = self.pending_bridge_rpcs.borrow_mut().remove(&tok) {
                match rpc.kind {
                    PendingBridgeRpcKind::EvalJs { request_id, tab_id } => {
                        self.emit(EngineToShell::JsEvalResult {
                            request_id,
                            tab_id,
                            value_json: Err("EvalJs promise timed out".to_owned()),
                        });
                    }
                    PendingBridgeRpcKind::CaptureSnapshot {
                        request_id,
                        tab_id,
                        fallback_url,
                        fallback_title,
                        include_dom,
                        include_ax,
                        prev_snapshot_id,
                    } => {
                        let snapshot = self
                            .tabs
                            .borrow_mut()
                            .get_mut(&tab_id)
                            .map(|t| {
                                t.dom_bridge.finalize_snapshot(
                                    "{}",
                                    &fallback_url,
                                    &fallback_title,
                                    include_dom,
                                    include_ax,
                                    prev_snapshot_id,
                                )
                            })
                            .unwrap_or_default();
                        self.emit(EngineToShell::SnapshotCaptured {
                            request_id,
                            tab_id,
                            snapshot,
                        });
                    }
                    PendingBridgeRpcKind::ActOnElementRef { request_id, tab_id } => {
                        self.emit(EngineToShell::ElementActionResult {
                            request_id,
                            tab_id,
                            ok: false,
                            error: Some("element action timed out".to_owned()),
                        });
                    }
                }
            }
        }

        // Evict stale pending WebAuthn ceremonies that never received a response.
        self.pending_webauthn_tabs
            .borrow_mut()
            .retain(|_, (_, created_at)| {
                now.saturating_duration_since(*created_at) < PENDING_WEBAUTHN_TTL
            });

        // Evict orphaned auxiliary popups that never navigated (e.g. `window.open()` + `document.write`).
        let expired_popups: Vec<TabId> = self
            .tabs
            .borrow()
            .iter()
            .filter_map(|(&tab_id, tab)| {
                tab.pending_popup_parent
                    .filter(|(_, created_at)| {
                        now.saturating_duration_since(*created_at) >= PENDING_POPUP_TTL
                    })
                    .map(|_| tab_id)
            })
            .collect();
        for popup_id in expired_popups {
            if let Some(tab) = self.tabs.borrow_mut().remove(&popup_id)
                && let Some(wv) = tab.webview
            {
                self.webview_to_tab.borrow_mut().remove(&wv.id());
            }
            self.rendering_context.remove_tab(popup_id);
            self.cleanup_tab_pending_rpcs(popup_id);
        }
    }

    fn cleanup_tab_pending_rpcs(&self, tab_id: TabId) {
        let tokens: Vec<u64> = self
            .pending_bridge_rpcs
            .borrow()
            .iter()
            .filter_map(|(&tok, rpc)| {
                let matches = match &rpc.kind {
                    PendingBridgeRpcKind::EvalJs { tab_id: tid, .. }
                    | PendingBridgeRpcKind::CaptureSnapshot { tab_id: tid, .. }
                    | PendingBridgeRpcKind::ActOnElementRef { tab_id: tid, .. } => *tid == tab_id,
                };
                matches.then_some(tok)
            })
            .collect();
        for tok in tokens {
            if let Some(rpc) = self.pending_bridge_rpcs.borrow_mut().remove(&tok) {
                match rpc.kind {
                    PendingBridgeRpcKind::EvalJs { request_id, tab_id } => {
                        self.emit(EngineToShell::JsEvalResult {
                            request_id,
                            tab_id,
                            value_json: Err("tab closed".to_owned()),
                        });
                    }
                    PendingBridgeRpcKind::CaptureSnapshot {
                        request_id, tab_id, ..
                    } => {
                        self.emit(EngineToShell::SnapshotCaptured {
                            request_id,
                            tab_id,
                            snapshot: DomAxSnapshot::default(),
                        });
                    }
                    PendingBridgeRpcKind::ActOnElementRef { request_id, tab_id } => {
                        self.emit(EngineToShell::ElementActionResult {
                            request_id,
                            tab_id,
                            ok: false,
                            error: Some("tab closed".to_owned()),
                        });
                    }
                }
            }
        }

        let mut drained_wait = Vec::new();
        {
            let mut waits = self.pending_wait_settled.borrow_mut();
            let mut idx = 0;
            while idx < waits.len() {
                if waits[idx].tab_id == tab_id {
                    drained_wait.push(waits.swap_remove(idx));
                } else {
                    idx += 1;
                }
            }
        }
        for w in drained_wait {
            self.emit(EngineToShell::SettledResult {
                request_id: w.request_id,
                tab_id,
                settled: false,
                inflight_requests: w.last_inflight,
                elapsed_ms: w.started_at.elapsed().as_millis() as u64,
            });
        }

        self.pending_loads
            .borrow_mut()
            .retain(|_, meta| meta.tab_id != tab_id);
        self.pending_deferred_js
            .borrow_mut()
            .retain(|(tid, _)| *tid != tab_id);
        self.pending_follow_up_picks
            .borrow_mut()
            .retain(|(tid, _, _, _)| *tid != tab_id);
        self.pending_webauthn_tabs
            .borrow_mut()
            .retain(|_, (tid, _)| *tid != tab_id);
        self.devtools_bridge.borrow_mut().remove_tab(tab_id);
    }

    fn pending_loads_for_tab(&self, tab_id: TabId) -> usize {
        self.pending_loads
            .borrow()
            .values()
            .filter(|m| m.tab_id == tab_id)
            .count()
    }

    fn next_wait_settled_deadline(&self, now: Instant) -> Option<Instant> {
        let waits = self.pending_wait_settled.borrow();
        let mut earliest: Option<Instant> = None;
        for w in waits.iter() {
            let next_poll = if w.probe_in_flight {
                w.deadline
            } else {
                let poll_at = w
                    .last_probe_at
                    .map_or(now, |ts| ts + WAIT_SETTLED_POLL_INTERVAL);
                poll_at.min(w.deadline)
            };
            earliest = Some(earliest.map_or(next_poll, |cur| cur.min(next_poll)));
        }
        earliest
    }

    fn poll_wait_settled(self: &Rc<Self>, now: Instant) {
        let len = self.pending_wait_settled.borrow().len();
        if len == 0 {
            return;
        }

        let mut finished: Vec<SettledResult> = Vec::new();
        let mut finish_req_ids: Vec<(u64, TabId)> = Vec::new();
        let mut to_probe: Vec<(u64, TabId, WebView, WaitSettledOptions)> = Vec::new();

        {
            let mut waits = self.pending_wait_settled.borrow_mut();
            let tabs = self.tabs.borrow();
            let mut idx = 0;
            while idx < waits.len() {
                let req_id = waits[idx].request_id;
                let tab_id = waits[idx].tab_id;
                let pending_loads = self.pending_loads_for_tab(tab_id);
                waits[idx].last_inflight = pending_loads;

                let Some(tab) = tabs.get(&tab_id) else {
                    let w = waits.swap_remove(idx);
                    finished.push(SettledResult {
                        settled: false,
                        inflight_requests: pending_loads,
                        elapsed_ms: w.started_at.elapsed().as_millis() as u64,
                    });
                    finish_req_ids.push((req_id, tab_id));
                    continue;
                };

                if now >= waits[idx].deadline {
                    let w = waits.swap_remove(idx);
                    finished.push(SettledResult {
                        settled: false,
                        inflight_requests: pending_loads,
                        elapsed_ms: w.started_at.elapsed().as_millis() as u64,
                    });
                    finish_req_ids.push((req_id, tab_id));
                    continue;
                }

                let nav_ready = tab.constellation_ready
                    && !tab.awaiting_nav_start
                    && tab.pending_navigation.is_none()
                    && tab
                        .webview
                        .as_ref()
                        .is_some_and(|wv| wv.load_status() == LoadStatus::Complete);

                if nav_ready
                    && !waits[idx].probe_in_flight
                    && waits[idx].last_probe_at.is_none_or(|ts| {
                        now.saturating_duration_since(ts) >= WAIT_SETTLED_POLL_INTERVAL
                    })
                    && let Some(wv) = tab.webview.clone()
                {
                    waits[idx].probe_in_flight = true;
                    waits[idx].last_probe_at = Some(now);
                    to_probe.push((req_id, tab_id, wv, waits[idx].options));
                }

                idx += 1;
            }
        }

        for ((request_id, tab_id), res) in finish_req_ids.into_iter().zip(finished) {
            self.emit(EngineToShell::SettledResult {
                request_id,
                tab_id,
                settled: res.settled,
                inflight_requests: res.inflight_requests,
                elapsed_ms: res.elapsed_ms,
            });
        }

        for (request_id, tab_id, wv, options) in to_probe {
            self.ensure_dom_bridge_injected(tab_id, &wv);
            let shared_cb = self.clone();
            wv.clone()
                .evaluate_javascript(dom_bridge::build_wait_settled_probe_js(), move |res| {
                let pending_loads = shared_cb.pending_loads_for_tab(tab_id);
                let sample = match res {
                    Ok(val) => dom_bridge::parse_wait_settled_probe(&val, &options, pending_loads),
                    Err(_) => dom_bridge::WaitSettledSample {
                        settled: false,
                        inflight_requests: pending_loads,
                        ..Default::default()
                    },
                };

                let nav_complete = shared_cb.tabs.borrow().get(&tab_id).is_some_and(|t| {
                    t.constellation_ready
                        && !t.awaiting_nav_start
                        && t.pending_navigation.is_none()
                        && t.webview
                            .as_ref()
                            .is_some_and(|w| w.load_status() == LoadStatus::Complete)
                });
                let settled = sample.settled && nav_complete;

                let mut done_result: Option<(u64, TabId, SettledResult)> = None;
                {
                    let mut waits = shared_cb.pending_wait_settled.borrow_mut();
                    if let Some(pos) = waits.iter().position(|w| w.request_id == request_id) {
                        let timed_out = Instant::now() >= waits[pos].deadline;
                        if settled || timed_out {
                            let w = waits.swap_remove(pos);
                            done_result = Some((
                                request_id,
                                tab_id,
                                SettledResult {
                                    settled,
                                    inflight_requests: sample.inflight_requests,
                                    elapsed_ms: w.started_at.elapsed().as_millis() as u64,
                                },
                            ));
                        } else {
                            waits[pos].probe_in_flight = false;
                            waits[pos].last_inflight = sample.inflight_requests;
                        }
                    }
                }

                if let Some((request_id, tab_id, res)) = done_result {
                    if res.settled {
                        shared_cb.pending_deferred_js.borrow_mut().push((
                            tab_id,
                            dom_bridge::build_wait_settled_release_js().to_owned(),
                        ));
                        if !shared_cb.in_spin.get() {
                            shared_cb.waker.wake();
                        }
                        if shared_cb.active_tab_id.get() == Some(tab_id) {
                            shared_cb.needs_present.set(true);
                        }
                    }
                    shared_cb.emit(EngineToShell::SettledResult {
                        request_id,
                        tab_id,
                        settled: res.settled,
                        inflight_requests: res.inflight_requests,
                        elapsed_ms: res.elapsed_ms,
                    });
                }
            });
        }
    }

    fn dispatch_pick_element_at(
        self: &Rc<Self>,
        tab_id: TabId,
        request_id: Option<u64>,
        x: f32,
        y: f32,
        is_hover_query: bool,
    ) {
        let maybe_wv = self
            .tabs
            .borrow()
            .get(&tab_id)
            .and_then(|t| t.webview.clone());
        let Some(wv) = maybe_wv else {
            if is_hover_query {
                let follow_up = self
                    .devtools_bridge
                    .borrow_mut()
                    .complete_pick(tab_id, Instant::now());
                if let Some((next_req, nx, ny)) = follow_up {
                    self.dispatch_pick_element_at(tab_id, Some(next_req), nx, ny, true);
                }
            }
            self.emit(EngineToShell::ElementPicked {
                request_id,
                tab_id,
                info: None,
            });
            return;
        };

        let shared_cb = self.clone();
        wv.evaluate_javascript(devtools_bridge::build_pick_element_at_script(x, y), move |res| {
            let info = match res {
                Ok(val) => devtools_bridge::parse_picked_element_result(&val)
                    .ok()
                    .flatten(),
                Err(_) => None,
            };
            shared_cb.emit(EngineToShell::ElementPicked {
                request_id,
                tab_id,
                info,
            });

            if is_hover_query {
                let follow_up = shared_cb
                    .devtools_bridge
                    .borrow_mut()
                    .complete_pick(tab_id, Instant::now());
                if let Some((next_req, nx, ny)) = follow_up {
                    shared_cb
                        .pending_follow_up_picks
                        .borrow_mut()
                        .push((tab_id, next_req, nx, ny));
                    if !shared_cb.in_spin.get() {
                        shared_cb.waker.wake();
                    }
                }
            }
        });
    }

    fn drain_ready_picks(self: &Rc<Self>, now: Instant) {
        let ready = self.devtools_bridge.borrow_mut().drain_ready_picks(now);
        for (tab_id, request_id, x, y) in ready {
            self.dispatch_pick_element_at(tab_id, Some(request_id), x, y, true);
        }
    }

    /// Dispatches JS evaluations and follow-up hover picks queued inside `evaluate_javascript`
    /// callbacks once `servo.spin_event_loop()` has exited and released `javascript_evaluator`.
    fn drain_deferred_after_spin(self: &Rc<Self>) -> bool {
        let deferred_js = std::mem::take(&mut *self.pending_deferred_js.borrow_mut());
        let had_deferred = !deferred_js.is_empty();
        if had_deferred {
            let tabs = self.tabs.borrow();
            for (tab_id, script) in deferred_js {
                if let Some(wv) = tabs.get(&tab_id).and_then(|t| t.webview.as_ref()) {
                    wv.evaluate_javascript(script, |_| {});
                }
            }
        }

        let follow_up_picks = std::mem::take(&mut *self.pending_follow_up_picks.borrow_mut());
        let had_picks = !follow_up_picks.is_empty();
        for (tab_id, request_id, x, y) in follow_up_picks {
            self.dispatch_pick_element_at(tab_id, Some(request_id), x, y, true);
        }

        had_deferred || had_picks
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

    fn notify_devtools_server_started(&self, port: u16, token: String) {
        let info = self
            .shared
            .devtools_bridge
            .borrow_mut()
            .on_devtools_started(port, token);
        info!(
            host = %info.host,
            port = info.port,
            "Servo DevTools RDP server started"
        );
        self.shared.emit(EngineToShell::DevtoolsStarted { info });
    }

    fn request_devtools_connection(&self, request: AllowOrDenyRequest) {
        if self.shared.devtools_enabled.load(Ordering::Acquire) {
            request.allow();
        } else {
            request.deny();
        }
    }

    fn load_web_resource(&self, load: WebResourceLoad) {
        self.shared.handle_load_web_resource(None, load);
    }

    fn show_console_message(&self, level: ConsoleLogLevel, message: String) {
        if dom_bridge::strip_internal_console_marker(&message).is_some()
            || form_detector::is_internal_credential_marker(&message)
        {
            return;
        }
        if let Some(tab_id) = self.shared.active_tab_id.get()
            && let Some(entry) = dom_bridge::console_entry_from_servo(tab_id, level, message)
        {
            debug!(?level, msg = %entry.message, "servo console");
            self.shared.emit(EngineToShell::ConsoleLogged { entry });
        }
    }
}

struct EngineWebViewDelegate {
    shared: Rc<SharedEngineState>,
    servo: Weak<Servo>,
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
                .and_then(|t| t.pending_popup_parent.take())
                .map(|(parent_id, _)| parent_id);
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
        if webview.load_status() == LoadStatus::Complete
            && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.awaiting_nav_start = false;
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
            let needs_eval_mute = self
                .shared
                .tabs
                .borrow()
                .get(&tab_id)
                .is_some_and(|t| t.muted && t.mute_script.is_none());
            if needs_eval_mute {
                webview.evaluate_javascript(build_mute_script(true), |_| {});
            }
        }
        if matches!(status, LoadStatus::Started | LoadStatus::HeadParsed)
            && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.dom_bridge_injected = false;
        }
        if matches!(status, LoadStatus::Complete)
            && self.shared.mark_constellation_ready_and_flush(&webview)
        {
            return;
        }
        if matches!(status, LoadStatus::Started | LoadStatus::Complete)
            && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.awaiting_nav_start = false;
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
        if webview.load_status() == LoadStatus::Complete
            && let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.awaiting_nav_start = false;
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
            if !self.shared.in_spin.get() {
                self.shared.waker.wake();
            }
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
        let (container_id, viewport, theme, parent_fp_cfg, parent_userscripts) = {
            let tabs = self.shared.tabs.borrow();
            let Some(parent) = tabs.get(&parent_tab_id) else {
                return;
            };
            (
                parent.container_id.clone(),
                parent.viewport,
                parent.theme,
                parent.fingerprint_config.clone(),
                parent.userscript_payloads.clone(),
            )
        };

        let child_tab_id = TabId::new();
        let eme_nonce = Uuid::new_v4().simple().to_string();
        let bridge_nonce = Uuid::new_v4().simple().to_string();
        let autofill_nonce = Uuid::new_v4().simple().to_string();
        let webauthn_nonce = Uuid::new_v4().simple().to_string();
        let default_muted = self.shared.default_muted;

        let mut ucm: Option<Rc<UserContentManager>> = None;
        let mut mute_script: Option<Rc<UserScript>> = None;
        let mut fingerprint_script: Option<Rc<UserScript>> = None;
        let mut userscript_handles: Vec<Rc<UserScript>> = Vec::new();

        let mut builder = request
            .builder(self.shared.rendering_context.clone())
            .delegate(parent_webview.delegate())
            .hidpi_scale_factor(Scale::new(viewport.scale_factor));

        if let Some(servo) = self.servo.upgrade() {
            let child_ucm = Rc::new(UserContentManager::new(&servo));
            let combined_bootstrap_script = format!(
                "{};\n{};\n{};\n{};\n{}",
                build_eme_hook_script(&eme_nonce),
                build_compat_document_all_script(),
                build_w3c_standards_compat_script(),
                form_detector::build_form_detector_userscript(&autofill_nonce),
                form_detector::build_webauthn_hook_script(&webauthn_nonce),
            );
            child_ucm.add_script(Rc::new(UserScript::from(combined_bootstrap_script)));
            child_ucm.add_script(Rc::new(UserScript::from(
                dom_bridge::build_dom_bridge_subframe_userscript(&bridge_nonce),
            )));
            if default_muted {
                let script = Rc::new(UserScript::from(build_mute_script(true)));
                child_ucm.add_script(script.clone());
                mute_script = Some(script);
            }
            if let Some(ref fp_cfg) = parent_fp_cfg
                && fp_cfg.level != FingerprintLevel::Level0Off
                && let Some(ref js) = fp_cfg.script_js
                && !js.trim().is_empty()
            {
                let handle = Rc::new(UserScript::from(js.clone()));
                child_ucm.add_script(handle.clone());
                fingerprint_script = Some(handle);
            }
            for payload in &parent_userscripts {
                if payload.source_js.trim().is_empty()
                    || !payload.inject_into.eq_ignore_ascii_case("page")
                {
                    continue;
                }
                let handle = Rc::new(UserScript::from(wrap_page_userscript_for_ucm(payload)));
                child_ucm.add_script(handle.clone());
                userscript_handles.push(handle);
            }
            builder = builder.user_content_manager(child_ucm.clone());
            ucm = Some(child_ucm);
        }

        let aux_webview = builder.build();
        let (isolated_specs, injected_scripts) =
            build_isolated_userscript_specs(&parent_userscripts);
        if !isolated_specs.is_empty() {
            script::set_isolated_userscripts(aux_webview.id(), isolated_specs);
        }
        aux_webview.notify_theme_change(map_theme(theme));
        aux_webview.hide();

        if default_muted && mute_script.is_none() {
            aux_webview.evaluate_javascript(build_mute_script(true), |_| {});
        }
        let mut dom_bridge = DomBridgeState::new(bridge_nonce);
        dom_bridge.set_network_intercepts(self.shared.network_intercepts.borrow().clone());
        let tab_state = TabWebViewState {
            tab_id: child_tab_id,
            container_id,
            viewport,
            theme,
            zoom_factor: 1.0,
            muted: default_muted,
            suspended: false,
            constellation_ready: true,
            awaiting_nav_start: false,
            pending_navigation: None,
            pending_popup_parent: Some((parent_tab_id, Instant::now())),
            eme_nonce,
            autofill_nonce,
            webauthn_nonce,
            dom_bridge,
            dom_bridge_injected: false,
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
            ucm,
            webview: Some(aux_webview.clone()),
            cosmetic_stylesheet: None,
            cosmetic_scripts: Vec::new(),
            applied_cosmetic_css: String::new(),
            applied_cosmetic_scriptlets: Vec::new(),
            mute_script,
            fingerprint_config: parent_fp_cfg,
            fingerprint_script,
            userscript_payloads: parent_userscripts,
            userscript_handles,
            injected_scripts,
        };

        self.shared
            .webview_to_tab
            .borrow_mut()
            .insert(aux_webview.id(), child_tab_id);
        self.shared.webtransport_webviews.insert(
            aux_webview.id(),
            child_tab_id,
            tab_state.container_id.clone(),
        );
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
        if let Some(tab_id) = self.shared.webview_to_tab.borrow_mut().remove(&webview.id()) {
            if let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id) {
                tab.webview = None;
            }
            self.shared.cleanup_tab_pending_rpcs(tab_id);
        }
    }

    fn notify_crashed(&self, webview: WebView, reason: String, _backtrace: Option<String>) {
        let tab_id = self.shared.tab_id_for_webview(webview.id());
        if let Some(tid) = tab_id {
            self.shared.cleanup_tab_pending_rpcs(tid);
        }
        self.shared.emit(EngineToShell::Error {
            tab_id,
            message: format!("page crashed: {reason}"),
        });
    }

    fn notify_accessibility_tree_update(
        &self,
        webview: WebView,
        tree_update: servo::accesskit::TreeUpdate,
    ) {
        if let Some(tab_id) = self.shared.tab_id_for_webview(webview.id())
            && let Some(tab) = self.shared.tabs.borrow_mut().get_mut(&tab_id)
        {
            tab.dom_bridge.push_accesskit_update(tree_update);
        }
    }

    fn show_console_message(&self, webview: WebView, level: ConsoleLogLevel, message: String) {
        let tab_id = self.shared.tab_id_for_webview(webview.id());

        if let Some(marker) = dom_bridge::strip_internal_console_marker(&message) {
            match marker {
                InternalConsoleMarker::Eme { nonce, payload } => {
                    if let Some(tab_id) = tab_id {
                        let (nonce_matches, fallback_url) = {
                            let tabs = self.shared.tabs.borrow();
                            tabs.get(&tab_id)
                                .map(|t| (t.eme_nonce == nonce, t.last_url.clone()))
                                .unwrap_or((false, String::new()))
                        };

                        if nonce_matches
                            && let Ok(parsed) = serde_json::from_str::<EmeConsolePayload>(&payload)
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
                }
                InternalConsoleMarker::Autofill { .. } => {
                    if let Some(tab_id) = tab_id {
                        let expected_nonce = self
                            .shared
                            .tabs
                            .borrow()
                            .get(&tab_id)
                            .map(|t| t.autofill_nonce.clone());
                        if let Some(expected_nonce) = expected_nonce {
                            let real_url = webview.url();
                            if let Some(event) = form_detector::parse_and_validate_autofill_marker(
                                tab_id,
                                &expected_nonce,
                                real_url.as_ref(),
                                &message,
                            ) {
                                self.shared
                                    .emit(EngineToShell::AutofillFormDetected { event });
                            }
                        }
                    }
                }
                InternalConsoleMarker::WebAuthn { .. } => {
                    if let Some(tab_id) = tab_id {
                        let expected_nonce = self
                            .shared
                            .tabs
                            .borrow()
                            .get(&tab_id)
                            .map(|t| t.webauthn_nonce.clone());
                        if let Some(expected_nonce) = expected_nonce {
                            let real_url = webview.url();
                            if let Some(request) = form_detector::parse_and_validate_webauthn_marker(
                                tab_id,
                                &expected_nonce,
                                real_url.as_ref(),
                                &message,
                            ) {
                                self.shared
                                    .pending_webauthn_tabs
                                    .borrow_mut()
                                    .insert(request.request_id, (tab_id, Instant::now()));
                                self.shared
                                    .emit(EngineToShell::WebAuthnRequested { request });
                            }
                        }
                    }
                }
                InternalConsoleMarker::Bridge { nonce, payload } => {
                    if let Some(tab_id) = tab_id {
                        self.shared
                            .handle_bridge_console_payload(tab_id, &nonce, &payload);
                    }
                }
                InternalConsoleMarker::MalformedInternal => {}
            }
            return;
        }

        if form_detector::is_internal_credential_marker(&message) {
            return;
        }

        debug!(?level, %message, "page console");
        if let Some(tab_id) = tab_id
            && let Some(entry) = dom_bridge::console_entry_from_servo(tab_id, level, message)
        {
            self.shared.emit(EngineToShell::ConsoleLogged { entry });
        }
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

    let (wake_tx, wake_rx) = bounded::<WakeMsg>(WAKE_CHANNEL_CAPACITY);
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
    script::set_opfs_root_dir(active_container_dir.join("opfs"));

    let opts = Opts {
        multiprocess: false,
        sandbox: config.sandbox,
        storage_directory: Some(active_container_dir.clone()),
        cache_directory: Some(active_container_dir.clone()),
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

    let devtools_bridge = DevtoolsBridgeState::probe_and_init()
        .context("failed to initialize Servo DevTools bridge")?;
    let devtools_port = devtools_bridge.sandbox_devtools_port();
    let devtools_enabled = devtools_bridge.devtools_enabled_flag();

    preferences.user_agent = compat_firefox_user_agent().to_owned();
    preferences.accessibility_enabled = true;
    devtools_bridge.apply_preferences(&mut preferences);
    preferences.dom_intersection_observer_enabled = true;
    preferences.dom_adoptedstylesheet_enabled = true;
    preferences.dom_async_clipboard_enabled = true;
    preferences.dom_credential_management_enabled = true;
    preferences.dom_permissions_enabled = true;
    preferences.dom_storage_manager_api_enabled = true;
    preferences.dom_serviceworker_enabled = true;
    preferences.dom_webrtc_enabled = true;
    preferences.dom_webrtc_transceiver_enabled = true;
    preferences.dom_canvas_capture_enabled = true;
    preferences.dom_mediarecorder_enabled = true;
    preferences.dom_webcodecs_enabled = true;
    preferences.dom_worklet_enabled = true;
    preferences.dom_audioworklet_enabled = true;
    preferences.dom_notification_enabled = true;
    preferences.dom_exec_command_enabled = true;
    preferences.dom_composition_event_enabled = true;
    preferences.dom_entries_api_enabled = true;
    preferences.dom_wakelock_enabled = true;
    preferences.dom_sanitizer_enabled = true;
    // The Navigation API (`window.navigation`) is backed by the real session history.
    // `RUST_BROWSER_DISABLE_NAVIGATION_API` turns it off, for the session history tests
    // that have to hold without it too.
    preferences.dom_navigation_api_enabled =
        std::env::var_os("RUST_BROWSER_DISABLE_NAVIGATION_API").is_none();
    preferences.mathml_core_enabled = true;
    preferences.viewport_meta_enabled = true;
    preferences.largest_contentful_paint_enabled = false;
    preferences.dom_web_animations_enabled = true;
    preferences.dom_visual_viewport_enabled = true;
    preferences.dom_fontface_enabled = true;
    preferences.dom_indexeddb_enabled = true;
    preferences.dom_offscreen_canvas_enabled = true;
    preferences.dom_crypto_subtle_enabled = true;
    preferences.layout_css_container_queries_enabled = true;
    preferences.layout_css_anchor_positioning_enabled = true;
    preferences.layout_css_aspect_ratio_enabled = true;
    preferences.layout_css_backdrop_filter_enabled = true;
    preferences.layout_css_columns_enabled = true;
    preferences.layout_css_ellipse_corners_enabled = true;
    preferences.layout_css_font_variations_enabled = true;
    preferences.layout_css_webkit_text_fill_color_enabled = true;
    preferences.layout_css_writing_mode_enabled = true;
    preferences.media_glvideo_enabled = true;
    preferences.dom_webgpu_enabled = true;
    preferences.dom_webgl2_enabled = true;
    preferences.network_use_webpki_roots = true;
    // The disk cache lives in `Opts::cache_directory`; an empty path means ephemeral (disabled).
    preferences.network_http_disk_cache_enabled = !http_disk_cache_path.is_empty();
    preferences.network_http_disk_cache_size = http_disk_cache_size;

    // M4/Pass-4 performance & memory tuning
    preferences.js_mem_gc_per_zone_enabled = true;
    preferences.js_mem_gc_compacting_enabled = false;
    preferences.js_mem_gc_incremental_enabled = false;
    preferences.js_mem_gc_urgent_threshold_mb = 64;
    preferences.js_mem_gc_high_frequency_low_limit_mb = 128;
    preferences.js_mem_gc_high_frequency_high_limit_mb = 512;
    preferences.js_mem_gc_malloc_threshold_base_mb = 96;
    preferences.js_mem_gc_empty_chunk_count_min = 0;
    preferences.js_baseline_jit_unsafe_eager_compilation_enabled = false;
    preferences.js_ion_unsafe_eager_compilation_enabled = false;
    preferences.js_timers_minimum_duration = 0;
    preferences.dom_canvas_msg_buffer_size = 256;
    preferences.dom_servoparser_async_html_tokenizer_enabled = true;
    preferences.layout_threads = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(3)
        .clamp(2, 6);
    preferences.layout_parallelism_job_count_minimum = 8;
    preferences.layout_parallelism_job_size_minimum = 32;
    preferences.thread_pool_canvas_workers = 4;
    preferences.thread_pool_webrender_workers_max = 6;
    preferences.network_http_cache_size = 16384;
    preferences.gfx_precache_shaders = false;
    preferences.perf_thread_boost_enabled = true;

    // Enable modern Stylo 0.25 CSS selector & styling features BEFORE building Servo so all
    // Stylo worker threads observe consistent preferences from startup.
    stylo_static_prefs::set_pref!("layout.css.has-selector.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.at-scope.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.contain.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.nth-child-of.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.background-clip.text.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.overscroll-behavior.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.scroll-behavior.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.svg-properties.enabled", true);
    stylo_static_prefs::set_pref!("layout.css.anchor-positioning.enabled", true);
    // Scroll-driven animations: scroll and view progress timelines are sampled from the real
    // scroll offsets once per rendering update and drive computed animated styles (Pass 8C-2B).
    stylo_static_prefs::set_pref!("layout.css.scroll-driven-animations.enabled", true);
    preferences.dom_scroll_driven_animations_enabled = true;
    // Keep view transitions disabled by default until layout/WebRender genuinely drive visual
    // transition snapshots (Fable P1-13).
    stylo_static_prefs::set_pref!("layout.css.view-transitions.enabled", false);

    // Pre-initialize GStreamer's plugin registry and preload WebRTC/ICE plugins on the main
    // thread BEFORE activating the OS renderer sandbox so `gst-plugin-scanner` and registry
    // cache reads succeed outside Seatbelt/Landlock, while every Servo and GStreamer worker
    // thread is still spawned AFTER sandbox activation (P0-2).
    #[cfg(feature = "media-gstreamer")]
    {
        if let Err(err) = gstreamer::init() {
            tracing::warn!(error = %err, "pre-sandbox GStreamer init failed");
        } else {
            for plugin in ["webrtc", "nice", "dtls", "sctp", "rtp", "rtpmanager"] {
                let _ = gstreamer::Plugin::load_by_name(plugin);
            }
            if config.mute_audio || env_mute_audio_enabled() {
                demote_real_audio_sinks();
            }
        }
    }

    // WebTransport: connect to the PrivacyBroker `net_ipc` socket BEFORE the sandbox (which
    // forbids `connect(2)`) and hand the transport to Servo's script layer. The interface is
    // only exposed when a transport is really there.
    let webtransport_webviews = WebViewDirectory::default();
    if let Some(socket_path) = &config.net_ipc_socket {
        match NetIpcWebTransportBackend::connect(socket_path, webtransport_webviews.clone()) {
            Ok(backend) => {
                script::set_webtransport_backend(Arc::new(backend));
                preferences.dom_webtransport_enabled = true;
            }
            Err(err) => {
                warn!(?err, socket = %socket_path.display(), "net_ipc connect failed; WebTransport is disabled");
            }
        }
    }

    // P0-2: Apply the OS renderer sandbox BEFORE `ServoBuilder::build()` spawns Servo's
    // script, layout, webrender, and net threads so every renderer thread inherits full
    // Landlock + seccomp-bpf (TSYNC) / Seatbelt confinement from birth.
    if config.sandbox {
        let sandbox_cfg = browser_ipc::sandbox::SandboxConfig {
            container_dir: Some(active_container_dir),
            proxy_port: effective_proxy_port,
            devtools_port,
            extra_read_paths: Vec::new(),
        };
        browser_ipc::sandbox::apply_renderer_sandbox(&sandbox_cfg)
            .context("failed to apply renderer sandbox")?;
    }

    let servo = Rc::new(
        ServoBuilder::default()
            .opts(opts)
            .preferences(preferences)
            .event_loop_waker(Box::new(waker.clone()))
            .build(),
    );

    let (privacy_job_tx, privacy_workers) = if let Some(client) = &privacy_client {
        let (job_tx, job_rx) = bounded::<PrivacyEvalJob>(PRIVACY_JOB_QUEUE_CAPACITY);
        let handles = spawn_privacy_workers(client.clone(), job_rx, wake_tx.clone());
        (Some(job_tx), handles)
    } else {
        (None, Vec::new())
    };

    let shared = Rc::new(SharedEngineState {
        control_tx: control.tx.clone(),
        waker,
        in_spin: Cell::new(false),
        rendering_context: rendering_context.clone(),
        privacy_client,
        privacy_job_tx: RefCell::new(privacy_job_tx),
        tabs: RefCell::new(HashMap::new()),
        webview_to_tab: RefCell::new(HashMap::new()),
        webtransport_webviews,
        active_tab_id: Cell::new(None),
        needs_present: Cell::new(false),
        default_muted: config.mute_audio || env_mute_audio_enabled(),
        pending_loads: RefCell::new(HashMap::new()),
        next_load_id: AtomicU64::new(1),
        next_network_id: AtomicU64::new(1),
        next_bridge_token: AtomicU64::new(1),
        privacy_policy_gen: Cell::new(0),
        privacy_cache: RefCell::new(PrivacyDecisionCache::new(PRIVACY_CACHE_CAPACITY)),
        cosmetic_cache: RefCell::new(HashMap::new()),
        network_intercepts: RefCell::new(Vec::new()),
        pending_bridge_rpcs: RefCell::new(HashMap::new()),
        pending_wait_settled: RefCell::new(Vec::new()),
        pending_deferred_js: RefCell::new(Vec::new()),
        pending_follow_up_picks: RefCell::new(Vec::new()),
        pending_webauthn_tabs: RefCell::new(HashMap::new()),
        devtools_bridge: RefCell::new(devtools_bridge),
        devtools_enabled,
        last_context_menu_request: RefCell::new(None),
    });

    let servo_delegate = Rc::new(EngineServoDelegate {
        shared: shared.clone(),
    });
    servo.set_delegate(servo_delegate);

    let webview_delegate: Rc<dyn WebViewDelegate> = Rc::new(EngineWebViewDelegate {
        shared: shared.clone(),
        servo: Rc::downgrade(&servo),
    });

    // Register native isolated-compartment `GM_*` host request callback (never exposed to page JS).
    let gm_wake_tx = wake_tx.clone();
    script::set_gm_request_handler(Box::new(move |call| {
        let _ = gm_wake_tx.try_send(WakeMsg::UserscriptGmRequest(call));
    }));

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
    let mut next_tick: Option<Instant> = None;
    let mut deferred_present_at: Option<Instant> = None;
    let mut deferred_present_retries: u32 = 0;

    while running {
        let now = Instant::now();
        let is_animating = shared
            .active_tab_id
            .get()
            .and_then(|id| shared.tabs.borrow().get(&id).map(|t| t.animating))
            .unwrap_or(false);

        let anim_deadline = if is_animating {
            Some(*next_tick.get_or_insert_with(|| now + ANIM_SAFETY_FALLBACK_INTERVAL))
        } else {
            next_tick = None;
            None
        };

        let deferred_deadline = if rendering_context.has_deferred_present()
            && deferred_present_retries < MAX_DEFERRED_PRESENT_RETRIES
        {
            Some(*deferred_present_at.get_or_insert_with(|| now + DEFERRED_PRESENT_RETRY_INTERVAL))
        } else {
            deferred_present_at = None;
            None
        };

        let wait_settled_deadline = shared.next_wait_settled_deadline(now);
        let picker_deadline = shared
            .devtools_bridge
            .borrow()
            .next_hover_pick_delay(now)
            .map(|d| now + d);

        let earliest_deadline = [
            anim_deadline,
            deferred_deadline,
            wait_settled_deadline,
            picker_deadline,
        ]
        .into_iter()
        .flatten()
        .min();

        let first_msg = if needs_spin
            || wake_pending.load(Ordering::Acquire)
            || shared.needs_present.get()
        {
            wake_rx.try_recv().ok()
        } else if let Some(deadline) = earliest_deadline {
            let timeout = deadline.saturating_duration_since(now);
            if timeout.is_zero() {
                wake_rx.try_recv().ok()
            } else {
                match wake_rx.recv_timeout(timeout) {
                    Ok(msg) => Some(msg),
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => None,
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                }
            }
        } else {
            match wake_rx.recv() {
                Ok(msg) => Some(msg),
                Err(_) => break,
            }
        };
        needs_spin = false;

        if is_animating {
            let post_wait = Instant::now();
            if let Some(prev_tick) = next_tick
                && post_wait >= prev_tick
            {
                let mut advanced = prev_tick + ANIM_SAFETY_FALLBACK_INTERVAL;
                if post_wait.saturating_duration_since(prev_tick)
                    > ANIM_SAFETY_FALLBACK_INTERVAL * 4
                {
                    advanced = post_wait + ANIM_SAFETY_FALLBACK_INTERVAL;
                } else {
                    while advanced <= post_wait {
                        advanced += ANIM_SAFETY_FALLBACK_INTERVAL;
                    }
                }
                next_tick = Some(advanced);
            }
        }

        if let Some(retry_at) = deferred_present_at
            && Instant::now() >= retry_at
        {
            deferred_present_at = None;
            if rendering_context.has_deferred_present() {
                deferred_present_retries = deferred_present_retries.saturating_add(1);
                shared.needs_present.set(true);
            }
        }

        let mut pending_resizes: HashMap<TabId, ViewportSize> = HashMap::new();
        let mut control_msgs = Vec::new();
        let mut privacy_results = Vec::new();
        let mut gm_requests = Vec::new();

        for msg in first_msg.into_iter().chain(wake_rx.try_iter()) {
            match msg {
                WakeMsg::ServoWake => {
                    wake_pending.store(false, Ordering::Release);
                }
                WakeMsg::Control(cmd) => match cmd {
                    ShellToEngine::Resize { tab_id, viewport } => {
                        pending_resizes.insert(tab_id, viewport);
                    }
                    ShellToEngine::Input { .. } => {
                        needs_spin = true;
                        control_msgs.push(cmd);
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
                WakeMsg::UserscriptGmRequest(call) => {
                    gm_requests.push(call);
                }
            }
        }

        for (load_id, response) in privacy_results {
            shared.resolve_privacy_result(load_id, response);
        }

        for call in gm_requests {
            forward_userscript_gm_request(&shared, call);
        }

        for cmd in control_msgs {
            deferred_present_retries = 0;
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

        let loop_now = Instant::now();
        shared.drain_ready_picks(loop_now);
        shared.poll_wait_settled(loop_now);
        shared.expire_stale_bridge_rpcs(loop_now);

        wake_pending.store(false, Ordering::Release);
        shared.in_spin.set(true);
        servo.spin_event_loop();
        shared.in_spin.set(false);
        if shared.drain_deferred_after_spin() {
            needs_spin = true;
        }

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
                WakeMsg::UserscriptGmRequest(call) => {
                    forward_userscript_gm_request(&shared, call);
                    needs_spin = true;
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
                if !rendering_context.has_deferred_present() {
                    deferred_present_at = None;
                    deferred_present_retries = 0;
                }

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
    shared.pending_bridge_rpcs.borrow_mut().clear();
    shared.pending_wait_settled.borrow_mut().clear();
    shared.pending_webauthn_tabs.borrow_mut().clear();
    shared.pending_loads.borrow_mut().clear();
    // Explicitly close `privacy_job_tx` before joining workers (Servo still holds `servo_delegate`
    // which holds an `Rc<SharedEngineState>` until `drop(servo)`).
    let _ = shared.privacy_job_tx.borrow_mut().take();
    shared.tabs.borrow_mut().clear();
    shared.webview_to_tab.borrow_mut().clear();
    shared.webtransport_webviews.clear();
    drop(webview_delegate);
    drop(shared);
    // Drop `wake_rx` BEFORE joining privacy workers so any worker blocked sending into the
    // bounded `wake_tx` observes `SendError` immediately and exits cleanly without deadlock.
    drop(wake_tx);
    drop(wake_rx);
    for handle in privacy_workers {
        let _ = handle.join();
    }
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
) -> Vec<thread::JoinHandle<()>> {
    let mut handles = Vec::with_capacity(PRIVACY_WORKER_COUNT);
    for idx in 0..PRIVACY_WORKER_COUNT {
        let worker_rx = job_rx.clone();
        let worker_client = client.clone();
        let worker_wake = wake_tx.clone();
        match thread::Builder::new()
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
            }) {
            Ok(handle) => handles.push(handle),
            Err(err) => warn!(?err, idx, "failed to spawn servo privacy worker thread"),
        }
    }
    handles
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
                        t.awaiting_nav_start = true;
                        (None, t.last_url.clone())
                    } else {
                        if t.webview.is_some() {
                            t.awaiting_nav_start = true;
                        }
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
                if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
                    tab.awaiting_nav_start = true;
                }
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
                if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
                    tab.awaiting_nav_start = true;
                }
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
            shared.cosmetic_cache.borrow_mut().clear();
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
        ShellToEngine::EvalJs {
            request_id,
            tab_id,
            script,
            await_promise,
        } => {
            // ADR-0008 v2.1 Gate-0: `EvalJs` always executes in `EvalWorld::Main` and must
            // never accept reserved `/* __RB_` engine control sentinels.
            if script::is_reserved_engine_sentinel(&script) {
                shared.emit(EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json: Err("rejected reserved engine sentinel in EvalWorld::Main".to_owned()),
                });
                return true;
            }
            let webview = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone());
            let Some(wv) = webview else {
                shared.emit(EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json: Err("tab has no active WebView".to_owned()),
                });
                return true;
            };

            if !await_promise {
                let shared_cb = shared.clone();
                wv.evaluate_javascript(script, move |res| {
                    let value_json = match res {
                        Ok(val) => Ok(dom_bridge::js_value_to_json_string(&val)),
                        Err(err) => Err(format!("{err:?}")),
                    };
                    shared_cb.emit(EngineToShell::JsEvalResult {
                        request_id,
                        tab_id,
                        value_json,
                    });
                });
            } else {
                shared.ensure_dom_bridge_injected(tab_id, &wv);
                let bridge_token = shared.alloc_bridge_token();
                shared.pending_bridge_rpcs.borrow_mut().insert(
                    bridge_token,
                    PendingBridgeRpc {
                        created_at: Instant::now(),
                        kind: PendingBridgeRpcKind::EvalJs { request_id, tab_id },
                    },
                );
                let script_json =
                    serde_json::to_string(&script).unwrap_or_else(|_| "\"\"".to_owned());
                let js = format!(
                    "(() => {{\
                        const safeJson = (v) => {{\
                            if (v === undefined) return 'null';\
                            try {{ const s = JSON.stringify(v); return s === undefined ? 'null' : s; }}\
                            catch (_) {{ return JSON.stringify(String(v)); }}\
                        }};\
                        try {{\
                            const res = (0, eval)({script_json});\
                            const isPromiseLike = res instanceof Promise\
                                || Object.prototype.toString.call(res) === '[object Promise]'\
                                || (typeof res === 'object' && res !== null && Object.prototype.hasOwnProperty.call(res, 'then') && typeof res.then === 'function');\
                            if (isPromiseLike) {{\
                                if (window.__rustBrowserBridge && typeof window.__rustBrowserBridge._emitDebug === 'function') {{\
                                    Promise.resolve(res).then(\
                                        (v) => window.__rustBrowserBridge._emitDebug('eval:{bridge_token}', {{ ok: true, valueJson: safeJson(v) }}),\
                                        (e) => window.__rustBrowserBridge._emitDebug('eval:{bridge_token}', {{ ok: false, error: String(e) }})\
                                    );\
                                    return '__ASYNC__';\
                                }}\
                            }}\
                            return JSON.stringify({{ ok: true, valueJson: safeJson(res) }});\
                        }} catch (e) {{\
                            return JSON.stringify({{ ok: false, error: String(e) }});\
                        }}\
                    }})()"
                );
                let shared_cb = shared.clone();
                wv.evaluate_javascript(js, move |res| {
                    shared_cb.resolve_bridge_rpc_sync(bridge_token, res);
                });
            }
        }
        ShellToEngine::CaptureSnapshot {
            request_id,
            tab_id,
            include_dom,
            include_ax,
            prev_snapshot_id,
        } => {
            let (webview, fallback_url, fallback_title, enable_ax_now) = {
                let mut tabs = shared.tabs.borrow_mut();
                let Some(tab) = tabs.get_mut(&tab_id) else {
                    drop(tabs);
                    shared.emit(EngineToShell::SnapshotCaptured {
                        request_id,
                        tab_id,
                        snapshot: DomAxSnapshot::default(),
                    });
                    return true;
                };
                let enable_ax_now = include_ax && !tab.dom_bridge.accessibility_active;
                if enable_ax_now {
                    tab.dom_bridge.accessibility_active = true;
                }
                (
                    tab.webview.clone(),
                    tab.last_url.clone(),
                    tab.last_nav.title.clone(),
                    enable_ax_now,
                )
            };

            let Some(wv) = webview else {
                shared.emit(EngineToShell::SnapshotCaptured {
                    request_id,
                    tab_id,
                    snapshot: DomAxSnapshot::default(),
                });
                return true;
            };

            if enable_ax_now {
                wv.set_accessibility_active(true);
            }

            shared.ensure_dom_bridge_injected(tab_id, &wv);
            let bridge_token = shared.alloc_bridge_token();
            shared.pending_bridge_rpcs.borrow_mut().insert(
                bridge_token,
                PendingBridgeRpc {
                    created_at: Instant::now(),
                    kind: PendingBridgeRpcKind::CaptureSnapshot {
                        request_id,
                        tab_id,
                        fallback_url,
                        fallback_title,
                        include_dom,
                        include_ax,
                        prev_snapshot_id,
                    },
                },
            );

            let capture_expr = dom_bridge::build_capture_snapshot_js(include_dom, include_ax);
            let js = format!(
                "(() => {{\
                    const fallback = JSON.stringify({{ url: String(location.href || ''), title: String(document.title || ''), refs: [], root: null }});\
                    try {{\
                        if (!window.__rustBrowserBridge) return fallback;\
                        const res = {capture_expr};\
                        if (res && typeof res.then === 'function') {{\
                            res.then(\
                                (jsonStr) => window.__rustBrowserBridge._emitDebug('snap:{bridge_token}', {{ json: jsonStr }}),\
                                () => window.__rustBrowserBridge._emitDebug('snap:{bridge_token}', {{ json: fallback }})\
                            );\
                            return '__ASYNC__';\
                        }}\
                        return typeof res === 'string' ? res : fallback;\
                    }} catch (_) {{\
                        return fallback;\
                    }}\
                }})()"
            );
            let shared_cb = shared.clone();
            wv.evaluate_javascript(js, move |res| {
                shared_cb.resolve_bridge_rpc_sync(bridge_token, res);
            });
        }
        ShellToEngine::ActOnElementRef {
            request_id,
            tab_id,
            ref_id,
            frame_path,
            action,
        } => {
            let webview = {
                let tabs = shared.tabs.borrow();
                tabs.get(&tab_id).and_then(|t| t.webview.clone())
            };
            let Some(wv) = webview else {
                shared.emit(EngineToShell::ElementActionResult {
                    request_id,
                    tab_id,
                    ok: false,
                    error: Some("tab has no active WebView".to_owned()),
                });
                return true;
            };

            shared.ensure_dom_bridge_injected(tab_id, &wv);
            let bridge_token = shared.alloc_bridge_token();
            shared.pending_bridge_rpcs.borrow_mut().insert(
                bridge_token,
                PendingBridgeRpc {
                    created_at: Instant::now(),
                    kind: PendingBridgeRpcKind::ActOnElementRef { request_id, tab_id },
                },
            );

            let act_expr = dom_bridge::build_act_on_ref_js(&ref_id, &frame_path, &action);
            let js = format!(
                "(() => {{\
                    try {{\
                        if (!window.__rustBrowserBridge) return JSON.stringify({{ ok: false, error: 'bridge not initialized' }});\
                        const res = {act_expr};\
                        if (res && typeof res.then === 'function') {{\
                            res.then(\
                                (resJson) => window.__rustBrowserBridge._emitDebug('act:{bridge_token}', {{ json: resJson }}),\
                                (err) => window.__rustBrowserBridge._emitDebug('act:{bridge_token}', {{ json: JSON.stringify({{ ok: false, error: String(err) }}) }})\
                            );\
                            return '__ASYNC__';\
                        }}\
                        return typeof res === 'string' ? res : JSON.stringify({{ ok: false, error: 'unexpected actOnRef result' }});\
                    }} catch (err) {{\
                        return JSON.stringify({{ ok: false, error: String(err) }});\
                    }}\
                }})()"
            );
            let shared_cb = shared.clone();
            wv.evaluate_javascript(js, move |res| {
                shared_cb.resolve_bridge_rpc_sync(bridge_token, res);
            });
        }
        ShellToEngine::WaitSettled {
            request_id,
            tab_id,
            options,
        } => {
            let has_webview = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .is_some_and(|t| t.webview.is_some());
            if !has_webview {
                shared.emit(EngineToShell::SettledResult {
                    request_id,
                    tab_id,
                    settled: false,
                    inflight_requests: 0,
                    elapsed_ms: 0,
                });
                return true;
            }
            let now = Instant::now();
            shared.pending_wait_settled.borrow_mut().push(PendingWaitSettled {
                request_id,
                tab_id,
                options,
                started_at: now,
                deadline: now + Duration::from_millis(options.timeout_ms),
                probe_in_flight: false,
                last_probe_at: None,
                last_inflight: shared.pending_loads_for_tab(tab_id),
            });
            shared.poll_wait_settled(now);
        }
        ShellToEngine::QueryStorage { request_id, tab_id } => {
            let (webview, last_url) = {
                let tabs = shared.tabs.borrow();
                match tabs.get(&tab_id) {
                    Some(t) => (t.webview.clone(), t.last_url.clone()),
                    None => (None, String::new()),
                }
            };
            let current_url = webview
                .as_ref()
                .and_then(|wv| wv.url())
                .or_else(|| Url::parse(&last_url).ok());
            let cookies: Vec<CookieRecord> = match current_url.as_ref() {
                Some(u) if u.scheme() == "http" || u.scheme() == "https" => servo
                    .site_data_manager()
                    .cookies_for_url(u.clone(), CookieSource::HTTP)
                    .into_iter()
                    .map(|c| CookieRecord {
                        name: c.name().to_owned(),
                        value: c.value().to_owned(),
                        domain: c.domain().unwrap_or_default().to_owned(),
                        path: c.path().unwrap_or("/").to_owned(),
                        http_only: c.http_only().unwrap_or(false),
                        secure: c.secure().unwrap_or(false),
                        same_site: c.same_site().map(|s| s.to_string()),
                        expires_epoch_secs: c.expires_datetime().map(|dt| dt.unix_timestamp()),
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let fallback_origin = current_url
                .as_ref()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_default();

            let Some(wv) = webview else {
                shared.emit(EngineToShell::StorageQueried {
                    request_id,
                    tab_id,
                    storage: StorageSnapshot {
                        origin: fallback_origin,
                        cookies,
                        local_storage: Vec::new(),
                        session_storage: Vec::new(),
                    },
                });
                return true;
            };

            let shared_cb = shared.clone();
            wv.evaluate_javascript(dom_bridge::build_query_web_storage_js(), move |res| {
                #[derive(Default, Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct RawWebStorage {
                    #[serde(default)]
                    origin: String,
                    #[serde(default)]
                    local_storage: Vec<(String, String)>,
                    #[serde(default)]
                    session_storage: Vec<(String, String)>,
                }
                let parsed: RawWebStorage = match res {
                    Ok(JSValue::String(s)) => serde_json::from_str(&s).unwrap_or_default(),
                    _ => RawWebStorage::default(),
                };
                let origin = if parsed.origin.is_empty() {
                    fallback_origin
                } else {
                    parsed.origin
                };
                shared_cb.emit(EngineToShell::StorageQueried {
                    request_id,
                    tab_id,
                    storage: StorageSnapshot {
                        origin,
                        cookies,
                        local_storage: parsed.local_storage,
                        session_storage: parsed.session_storage,
                    },
                });
            });
        }
        ShellToEngine::SetCookie {
            request_id,
            tab_id,
            url,
            cookie,
        } => {
            let result: Result<(), String> = (|| {
                let parsed_url =
                    Url::parse(&url).map_err(|e| format!("invalid cookie url '{url}': {e}"))?;
                let header = build_cookie_header_for_servo(&cookie)?;
                let parsed_cookie = header
                    .parse()
                    .map_err(|e| format!("invalid cookie attributes: {e}"))?;
                servo
                    .site_data_manager()
                    .set_cookie_for_url(parsed_url, parsed_cookie, None);
                Ok(())
            })();
            shared.emit(EngineToShell::CookieOpResult {
                request_id,
                tab_id,
                ok: result.is_ok(),
                error: result.err(),
            });
        }
        ShellToEngine::DeleteCookies {
            request_id,
            tab_id,
            url,
            name,
        } => {
            let result: Result<(), String> = if url.is_none() && name.is_none() {
                servo.site_data_manager().clear_cookies(None);
                Ok(())
            } else {
                let fallback_url = shared
                    .tabs
                    .borrow()
                    .get(&tab_id)
                    .and_then(|t| t.webview.as_ref().and_then(|w| w.url()).or_else(|| Url::parse(&t.last_url).ok()));
                let target_url = match url.as_deref() {
                    Some(raw) => Url::parse(raw)
                        .map_err(|e| format!("invalid cookie url '{raw}': {e}")),
                    None => fallback_url
                        .ok_or_else(|| "no URL available for DeleteCookies".to_owned()),
                };
                match target_url {
                    Ok(parsed_url) => {
                        let existing = servo
                            .site_data_manager()
                            .cookies_for_url(parsed_url.clone(), CookieSource::HTTP);
                        for existing_cookie in existing {
                            if name.as_deref().is_none_or(|n| existing_cookie.name() == n) {
                                let mut removal = format!(
                                    "{}=; Path={}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                                    existing_cookie.name(),
                                    existing_cookie.path().unwrap_or("/")
                                );
                                if existing_cookie.http_only() == Some(true) {
                                    removal.push_str("; HttpOnly");
                                }
                                if existing_cookie.secure() == Some(true) {
                                    removal.push_str("; Secure");
                                }
                                // RFC 6265bis §5.7 step 23 only replaces a stored cookie whose
                                // host-only flag matches, and the embedder API does not expose
                                // that flag: expire both the host-only and the Domain variant.
                                let mut removals = vec![removal.clone()];
                                if let Some(domain) = existing_cookie.domain() {
                                    removals.push(format!("{removal}; Domain={domain}"));
                                }
                                for removal in removals {
                                    if let Ok(parsed_removal) = removal.parse() {
                                        servo.site_data_manager().set_cookie_for_url(
                                            parsed_url.clone(),
                                            parsed_removal,
                                            None,
                                        );
                                    }
                                }
                            }
                        }
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            };
            shared.emit(EngineToShell::CookieOpResult {
                request_id,
                tab_id,
                ok: result.is_ok(),
                error: result.err(),
            });
        }
        ShellToEngine::ClearStorage {
            request_id,
            tab_id,
            origin,
        } => {
            let (webview, last_url) = {
                let tabs = shared.tabs.borrow();
                match tabs.get(&tab_id) {
                    Some(t) => (t.webview.clone(), t.last_url.clone()),
                    None => (None, String::new()),
                }
            };
            let site_host = origin
                .as_deref()
                .and_then(|o| Url::parse(o).ok().or_else(|| Url::parse(&format!("https://{o}")).ok()))
                .and_then(|u| u.host_str().map(str::to_owned))
                .or_else(|| Url::parse(&last_url).ok().and_then(|u| u.host_str().map(str::to_owned)));
            if let Some(host) = site_host.as_deref() {
                servo
                    .site_data_manager()
                    .clear_site_data(&[host], StorageType::all());
            } else if origin.is_none() {
                servo.site_data_manager().clear_cookies(None);
            }
            if let Some(wv) = webview {
                wv.evaluate_javascript(
                    "try { window.localStorage && localStorage.clear(); window.sessionStorage && sessionStorage.clear(); } catch (_) {}",
                    |_| {},
                );
            }
            shared.emit(EngineToShell::CookieOpResult {
                request_id,
                tab_id,
                ok: true,
                error: None,
            });
        }
        ShellToEngine::SetNetworkIntercepts { rules } => {
            *shared.network_intercepts.borrow_mut() = rules.clone();
            for tab in shared.tabs.borrow_mut().values_mut() {
                tab.dom_bridge.set_network_intercepts(rules.clone());
            }
        }
        ShellToEngine::FillCredential { tab_id, payload } => {
            let maybe = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .map(|t| (t.autofill_nonce.clone(), t.webview.clone()));
            if let Some((autofill_nonce, Some(wv))) = maybe {
                let js = form_detector::build_fill_credential_script(&autofill_nonce, &payload);
                wv.evaluate_javascript(js, |_| {});
                if shared.active_tab_id.get() == Some(tab_id) {
                    shared.needs_present.set(true);
                }
            }
        }
        ShellToEngine::SetElementPickerActive { tab_id, active } => {
            shared
                .devtools_bridge
                .borrow_mut()
                .set_element_picker_active(tab_id, active);
            if let Some(wv) = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone())
            {
                wv.evaluate_javascript(devtools_bridge::build_picker_suppression_script(active), |_| {});
            }
        }
        ShellToEngine::PickElementAt {
            request_id,
            tab_id,
            x,
            y,
        } => {
            let dispatch = shared.devtools_bridge.borrow_mut().schedule_pick_at(
                tab_id,
                request_id,
                x,
                y,
                Instant::now(),
            );
            if let PickDispatch::DispatchNow { request_id, x, y } = dispatch {
                shared.dispatch_pick_element_at(tab_id, Some(request_id), x, y, true);
            }
        }
        ShellToEngine::ResolveWebAuthn { response } => {
            let target_tab_id = shared
                .pending_webauthn_tabs
                .borrow_mut()
                .remove(&response.request_id)
                .map(|(tab_id, _)| tab_id)
                .or_else(|| shared.active_tab_id.get());
            if let Some(tab_id) = target_tab_id {
                let maybe = shared
                    .tabs
                    .borrow()
                    .get(&tab_id)
                    .map(|t| (t.webauthn_nonce.clone(), t.webview.clone()));
                if let Some((webauthn_nonce, Some(wv))) = maybe {
                    let js =
                        form_detector::build_resolve_webauthn_script(&webauthn_nonce, &response);
                    wv.evaluate_javascript(js, |_| {});
                }
            }
        }
        ShellToEngine::EnableDevtools { enabled } => {
            script::set_js_debugger_attached(enabled);
            shared.devtools_bridge.borrow().set_devtools_enabled(enabled);
        }
        ShellToEngine::SetAccessibilityActive { tab_id, active } => {
            let webview = {
                let mut tabs = shared.tabs.borrow_mut();
                let Some(tab) = tabs.get_mut(&tab_id) else {
                    return true;
                };
                tab.dom_bridge.accessibility_active = active;
                tab.webview.clone()
            };
            if let Some(wv) = webview {
                wv.set_accessibility_active(active);
            }
        }
        ShellToEngine::SetFingerprintConfig(cfg) => {
            let live_eval = {
                let mut tabs = shared.tabs.borrow_mut();
                let Some(tab) = tabs.get_mut(&cfg.tab_id) else {
                    return true;
                };
                if let (Some(ucm), Some(old_script)) = (&tab.ucm, tab.fingerprint_script.take()) {
                    ucm.remove_script(old_script);
                }
                let script_js = if cfg.level == FingerprintLevel::Level0Off {
                    None
                } else {
                    cfg.script_js
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                };
                if let (Some(ucm), Some(js)) = (&tab.ucm, &script_js) {
                    let handle = Rc::new(UserScript::from(js.clone()));
                    ucm.add_script(handle.clone());
                    tab.fingerprint_script = Some(handle);
                }
                tab.fingerprint_config = Some(cfg);
                script_js.and_then(|js| tab.webview.clone().map(|wv| (wv, js)))
            };
            if let Some((wv, js)) = live_eval {
                wv.evaluate_javascript(js, |_| {});
            }
        }
        ShellToEngine::SetUserscripts(bundle) => {
            let live_update = {
                let mut tabs = shared.tabs.borrow_mut();
                let Some(tab) = tabs.get_mut(&bundle.tab_id) else {
                    return true;
                };
                if let Some(ucm) = &tab.ucm {
                    for old in tab.userscript_handles.drain(..) {
                        ucm.remove_script(old);
                    }
                } else {
                    tab.userscript_handles.clear();
                }
                let mut page_scripts = Vec::new();
                for payload in &bundle.scripts {
                    if payload.source_js.trim().is_empty()
                        || !payload.inject_into.eq_ignore_ascii_case("page")
                    {
                        continue;
                    }
                    let wrapped = wrap_page_userscript_for_ucm(payload);
                    if let Some(ucm) = &tab.ucm {
                        let handle = Rc::new(UserScript::from(wrapped.clone()));
                        ucm.add_script(handle.clone());
                        tab.userscript_handles.push(handle);
                    }
                    page_scripts.push(wrapped);
                }
                let (isolated_specs, injected_scripts) =
                    build_isolated_userscript_specs(&bundle.scripts);
                tab.injected_scripts = injected_scripts;
                tab.userscript_payloads = bundle.scripts;
                tab.webview
                    .clone()
                    .map(|wv| (wv, page_scripts, isolated_specs))
            };
            if let Some((wv, page_scripts, isolated_specs)) = live_update {
                let has_isolated = !isolated_specs.is_empty();
                script::set_isolated_userscripts(wv.id(), isolated_specs);
                if has_isolated {
                    script::queue_live_isolated_injection(wv.id());
                    wv.evaluate_javascript(script::ENGINE_WAKE_SENTINEL, |_| {});
                }
                for js in page_scripts {
                    wv.evaluate_javascript(js, |_| {});
                }
            }
        }
        ShellToEngine::UserscriptGmResponse {
            request_id,
            tab_id,
            ok,
            result_json,
            error,
        } => {
            let webview = shared
                .tabs
                .borrow()
                .get(&tab_id)
                .and_then(|t| t.webview.clone());
            if let Some(wv) = webview {
                script::enqueue_gm_reply(
                    wv.id(),
                    script::UserscriptGmReply {
                        request_id,
                        ok,
                        result_json,
                        error,
                    },
                );
                wv.evaluate_javascript(script::ENGINE_WAKE_SENTINEL, |_| {});
            }
        }
    }
    true
}

fn forward_userscript_gm_request(shared: &Rc<SharedEngineState>, call: script::UserscriptGmCall) {
    let Some(tab_id) = shared.tab_id_for_webview(call.webview_id) else {
        return;
    };
    let (script_installed, webview) = {
        let tabs = shared.tabs.borrow();
        match tabs.get(&tab_id) {
            Some(tab) => (
                tab.injected_scripts.contains(&call.script_id),
                tab.webview.clone(),
            ),
            None => (false, None),
        }
    };
    if !script_installed {
        if let Some(wv) = webview {
            script::enqueue_gm_reply(
                wv.id(),
                script::UserscriptGmReply {
                    request_id: call.request_id,
                    ok: false,
                    result_json: String::new(),
                    error: Some(format!(
                        "userscript '{}' is not installed on tab {}",
                        call.script_id, tab_id
                    )),
                },
            );
            wv.evaluate_javascript(script::ENGINE_WAKE_SENTINEL, |_| {});
        }
        return;
    }
    shared.emit(EngineToShell::UserscriptGmRequest {
        request_id: call.request_id,
        tab_id,
        script_id: call.script_id,
        op: call.op,
        payload_json: call.payload_json,
    });
}

fn build_isolated_userscript_specs(
    payloads: &[UserscriptPayload],
) -> (Vec<script::IsolatedUserscriptSpec>, HashSet<String>) {
    let mut specs = Vec::new();
    let mut ids = HashSet::new();
    for payload in payloads {
        if payload.source_js.trim().is_empty()
            || payload.inject_into.eq_ignore_ascii_case("page")
            || payload.script_id.trim().is_empty()
        {
            continue;
        }
        if !ids.insert(payload.script_id.clone()) {
            continue;
        }
        specs.push(script::IsolatedUserscriptSpec {
            script_id: payload.script_id.clone(),
            run_at: payload.run_at.clone(),
            no_frames: payload.no_frames,
            source: payload.source_js.clone(),
        });
    }
    (specs, ids)
}

fn wrap_page_userscript_for_ucm(payload: &UserscriptPayload) -> String {
    // Explicit `@inject-into page` scripts run in page realm fail-closed with zero `GM_*` access.
    let trimmed_start = payload.source_js.trim_start();
    let trimmed_end = payload.source_js.trim_end();
    let mut body = if trimmed_start.starts_with("/* rust-browser isolated userscript world:")
        && trimmed_end.ends_with("})")
    {
        format!("{trimmed_end}(undefined, undefined);")
    } else {
        payload.source_js.clone()
    };
    if payload.run_at.eq_ignore_ascii_case("document-end")
        || payload.run_at.eq_ignore_ascii_case("document-idle")
    {
        body = format!(
            "(() => {{\n\
               const __run = () => {{\n{body}\n}};\n\
               if (typeof document !== 'undefined' && document.readyState === 'loading') {{\n\
                 document.addEventListener('DOMContentLoaded', __run, {{ once: true }});\n\
               }} else {{\n\
                 __run();\n\
               }}\n\
             }})();"
        );
    }
    if payload.no_frames {
        format!(
            "if (typeof window === 'undefined' || window.top === window.self) {{\n{body}\n}}"
        )
    } else {
        body
    }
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
    let bridge_nonce = Uuid::new_v4().simple().to_string();
    let autofill_nonce = Uuid::new_v4().simple().to_string();
    let webauthn_nonce = Uuid::new_v4().simple().to_string();
    let mut dom_bridge = DomBridgeState::new(bridge_nonce);
    dom_bridge.set_network_intercepts(shared.network_intercepts.borrow().clone());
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
        awaiting_nav_start: false,
        pending_navigation: None,
        pending_popup_parent: None,
        eme_nonce,
        autofill_nonce,
        webauthn_nonce,
        dom_bridge,
        dom_bridge_injected: false,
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
        applied_cosmetic_css: String::new(),
        applied_cosmetic_scriptlets: Vec::new(),
        mute_script: None,
        fingerprint_config: None,
        fingerprint_script: None,
        userscript_payloads: Vec::new(),
        userscript_handles: Vec::new(),
        injected_scripts: HashSet::new(),
    };

    if let Some(old_tab) = shared.tabs.borrow_mut().insert(tab_id, tab_state)
        && let Some(old_wv) = old_tab.webview
    {
        script::clear_isolated_userscripts(old_wv.id());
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
    let (
        viewport,
        theme,
        eme_nonce,
        bridge_nonce,
        autofill_nonce,
        webauthn_nonce,
        ax_active,
        muted,
        zoom_factor,
    ) = {
        let tabs = shared.tabs.borrow();
        let Some(tab) = tabs.get(&tab_id) else {
            return;
        };
        (
            tab.viewport,
            tab.theme,
            tab.eme_nonce.clone(),
            tab.dom_bridge.bridge_nonce.clone(),
            tab.autofill_nonce.clone(),
            tab.webauthn_nonce.clone(),
            tab.dom_bridge.accessibility_active,
            tab.muted,
            tab.zoom_factor,
        )
    };

    let ucm = Rc::new(UserContentManager::new(servo));
    let combined_bootstrap_script = format!(
        "{};\n{};\n{};\n{};\n{}",
        build_eme_hook_script(&eme_nonce),
        build_compat_document_all_script(),
        build_w3c_standards_compat_script(),
        form_detector::build_form_detector_userscript(&autofill_nonce),
        form_detector::build_webauthn_hook_script(&webauthn_nonce),
    );
    ucm.add_script(Rc::new(UserScript::from(combined_bootstrap_script)));
    ucm.add_script(Rc::new(UserScript::from(
        dom_bridge::build_dom_bridge_subframe_userscript(&bridge_nonce),
    )));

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
            tab.cosmetic_stylesheet = None;
            tab.cosmetic_scripts.clear();
            tab.applied_cosmetic_css.clear();
            tab.applied_cosmetic_scriptlets.clear();
            tab.mute_script = mute_script;
            tab.fingerprint_script = None;
            if let Some(ref fp_cfg) = tab.fingerprint_config
                && fp_cfg.level != FingerprintLevel::Level0Off
                && let Some(ref js) = fp_cfg.script_js
                && !js.trim().is_empty()
            {
                let handle = Rc::new(UserScript::from(js.clone()));
                ucm.add_script(handle.clone());
                tab.fingerprint_script = Some(handle);
            }
            tab.userscript_handles.clear();
            for payload in &tab.userscript_payloads {
                if payload.source_js.trim().is_empty()
                    || !payload.inject_into.eq_ignore_ascii_case("page")
                {
                    continue;
                }
                let handle = Rc::new(UserScript::from(wrap_page_userscript_for_ucm(payload)));
                ucm.add_script(handle.clone());
                tab.userscript_handles.push(handle);
            }
            tab.suspended = false;
            tab.constellation_ready = false;
            tab.dom_bridge_injected = false;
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

    let wv_id = webview.id();
    let isolated_specs = {
        let mut tabs = shared.tabs.borrow_mut();
        if let Some(tab) = tabs.get_mut(&tab_id) {
            let (specs, injected) = build_isolated_userscript_specs(&tab.userscript_payloads);
            tab.injected_scripts = injected;
            specs
        } else {
            Vec::new()
        }
    };
    if !isolated_specs.is_empty() {
        script::set_isolated_userscripts(wv_id, isolated_specs);
    }

    webview.notify_theme_change(map_theme(theme));
    if ax_active {
        webview.set_accessibility_active(true);
    }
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

    shared.webview_to_tab.borrow_mut().insert(wv_id, tab_id);
    if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
        shared
            .webtransport_webviews
            .insert(wv_id, tab_id, tab.container_id.clone());
        tab.webview = Some(webview);
    }
}

fn close_tab(shared: &Rc<SharedEngineState>, tab_id: TabId) {
    let removed = shared.tabs.borrow_mut().remove(&tab_id);
    if let Some(tab) = removed
        && let Some(wv) = tab.webview
    {
        script::clear_isolated_userscripts(wv.id());
        shared.webview_to_tab.borrow_mut().remove(&wv.id());
    }
    shared.rendering_context.remove_tab(tab_id);
    shared.cleanup_tab_pending_rpcs(tab_id);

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
        {
            let mut tabs = shared.tabs.borrow_mut();
            let Some(tab) = tabs.get_mut(&tab_id) else {
                return;
            };
            if let Some(wv) = tab.webview.take() {
                script::clear_isolated_userscripts(wv.id());
                shared.webview_to_tab.borrow_mut().remove(&wv.id());
            }
            tab.injected_scripts.clear();
            tab.ucm = None;
            tab.cosmetic_stylesheet = None;
            tab.cosmetic_scripts.clear();
            tab.mute_script = None;
            tab.animating = false;
            tab.constellation_ready = false;
            tab.dom_bridge_injected = false;
            tab.pending_navigation = None;
            tab.suspended = true;
        }
        shared.cleanup_tab_pending_rpcs(tab_id);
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
            tab.awaiting_nav_start = true;
            (None, false)
        } else if tab.constellation_ready && tab.webview.is_some() {
            tab.awaiting_nav_start = true;
            (tab.webview.clone(), true)
        } else {
            (None, false)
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
                if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
                    tab.awaiting_nav_start = true;
                }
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
                if let Some(tab) = shared.tabs.borrow_mut().get_mut(&tab_id) {
                    tab.awaiting_nav_start = true;
                }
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
                        t.awaiting_nav_start = true;
                        (None, t.last_url.clone())
                    } else {
                        if t.webview.is_some() {
                            t.awaiting_nav_start = true;
                        }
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
    if shared.devtools_bridge.borrow().is_element_picker_active(tab_id) {
        match event {
            InputEvent::PointerDown { x, y, .. } => {
                shared.dispatch_pick_element_at(tab_id, None, x, y, false);
                return;
            }
            InputEvent::PointerUp { .. } => {
                return;
            }
            _ => {}
        }
    }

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

/// Makes muting hold for every audio output path, not only the platform default sink.
///
/// `autoaudiosink` picks the highest-ranked `Sink/Audio` element, so demoting only
/// `osxaudiosink` (as `GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE` does) lets it fall through to
/// another real device sink such as `openalsink`. When muted, every real audio sink is ranked
/// `NONE`; `autoaudiosink` then finds no candidate and uses its built-in `fakesink` fallback.
#[cfg(feature = "media-gstreamer")]
fn demote_real_audio_sinks() {
    use gstreamer::prelude::*;

    let registry = gstreamer::Registry::get();
    for feature in registry.features(gstreamer::ElementFactory::static_type()) {
        let Ok(factory) = feature.downcast::<gstreamer::ElementFactory>() else {
            continue;
        };
        let klass = factory.metadata("klass").unwrap_or_default();
        let is_audio_sink = klass.contains("Sink") && klass.contains("Audio");
        let name = factory.name();
        if is_audio_sink && !matches!(name.as_str(), "autoaudiosink" | "fakeaudiosink") {
            factory.set_rank(gstreamer::Rank::NONE);
        }
    }
}

#[cfg(all(test, feature = "media-gstreamer"))]
mod mute_audio_sink_tests {
    use gstreamer::prelude::*;

    /// With muting applied, no real `Sink/Audio` element may keep a rank that `autoaudiosink`
    /// would select, and `autoaudiosink` itself must resolve to a fake sink. Nothing is played:
    /// the element is only brought to `READY`, after every device sink has been demoted.
    #[test]
    fn muted_autoaudiosink_never_selects_a_device_sink() {
        if gstreamer::init().is_err() {
            return;
        }
        super::demote_real_audio_sinks();

        let registry = gstreamer::Registry::get();
        for feature in registry.features(gstreamer::ElementFactory::static_type()) {
            let factory = feature
                .downcast::<gstreamer::ElementFactory>()
                .expect("element factory feature");
            let klass = factory.metadata("klass").unwrap_or_default();
            let name = factory.name();
            if klass.contains("Sink")
                && klass.contains("Audio")
                && !matches!(name.as_str(), "autoaudiosink" | "fakeaudiosink")
            {
                assert_eq!(
                    factory.rank(),
                    gstreamer::Rank::NONE,
                    "audio sink {name} must be demoted while muted"
                );
            }
        }

        let Ok(auto) = gstreamer::ElementFactory::make("autoaudiosink").build() else {
            return;
        };
        auto.set_state(gstreamer::State::Ready)
            .expect("autoaudiosink reaches READY");
        let children: Vec<String> = auto
            .downcast_ref::<gstreamer::Bin>()
            .expect("autoaudiosink is a bin")
            .children()
            .iter()
            .filter_map(|child| child.factory().map(|factory| factory.name().to_string()))
            .collect();
        let _ = auto.set_state(gstreamer::State::Null);
        assert!(
            !children.is_empty() && children.iter().all(|name| name.starts_with("fake")),
            "muted autoaudiosink must resolve to a fake sink, got {children:?}"
        );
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

/// Installs general, standards-compliant W3C WebIDL APIs not yet exposed natively by Servo 0.9.0:
/// - `Element.prototype.checkVisibility(options)` (CSSOM View)
/// - `HTMLImageElement.prototype.loading` (WHATWG HTML lazy-loading attribute reflection)
/// - `window.requestIdleCallback` / `cancelIdleCallback` (W3C Cooperative Scheduling)
/// - `SVGGraphicsElement.prototype.getBBox()` (SVG 2 geometry bounding box)
#[must_use]
fn build_w3c_standards_compat_script() -> &'static str {
    "(() => {\
        try {\
            if (typeof Element !== 'undefined' && Element.prototype && typeof Element.prototype.checkVisibility !== 'function') {\
                Element.prototype.checkVisibility = function(opts) {\
                    if (!this.isConnected) return false;\
                    const o = opts || {};\
                    const checkOp = !!(o.opacityProperty || o.checkOpacity);\
                    const checkVis = !!(o.visibilityProperty || o.checkVisibilityCSS);\
                    let cur = this;\
                    while (cur && cur.nodeType === 1) {\
                        const cs = window.getComputedStyle ? window.getComputedStyle(cur) : null;\
                        if (cs) {\
                            if (cs.display === 'none') return false;\
                            if (cur !== this && cs.contentVisibility === 'hidden') return false;\
                            if (checkOp && parseFloat(cs.opacity) === 0) return false;\
                        }\
                        cur = cur.parentElement;\
                    }\
                    if (checkVis && window.getComputedStyle) {\
                        const cs = window.getComputedStyle(this);\
                        if (cs && (cs.visibility === 'hidden' || cs.visibility === 'collapse')) return false;\
                    }\
                    return true;\
                };\
            }\
            if (typeof HTMLImageElement !== 'undefined' && HTMLImageElement.prototype && !('loading' in HTMLImageElement.prototype)) {\
                Object.defineProperty(HTMLImageElement.prototype, 'loading', {\
                    configurable: true,\
                    enumerable: true,\
                    get() {\
                        const v = this.getAttribute('loading');\
                        return (v && v.toLowerCase() === 'lazy') ? 'lazy' : 'eager';\
                    },\
                    set(v) { this.setAttribute('loading', String(v)); }\
                });\
            }\
            if (typeof window !== 'undefined' && typeof window.requestIdleCallback !== 'function') {\
                let nextIdleId = 1;\
                const idleTimers = new Map();\
                window.requestIdleCallback = function(cb, opts) {\
                    if (typeof cb !== 'function') throw new TypeError('Callback must be a function');\
                    const id = nextIdleId++;\
                    const timeout = (opts && typeof opts.timeout === 'number' && opts.timeout >= 0) ? opts.timeout : 0;\
                    const scheduledAt = performance.now();\
                    const handle = setTimeout(() => {\
                        idleTimers.delete(id);\
                        const start = performance.now();\
                        const didTimeout = timeout > 0 && (start - scheduledAt) >= timeout;\
                        cb({\
                            didTimeout,\
                            timeRemaining: () => Math.max(0, 50 - (performance.now() - start))\
                        });\
                    }, 1);\
                    idleTimers.set(id, handle);\
                    return id;\
                };\
                window.cancelIdleCallback = function(id) {\
                    const h = idleTimers.get(id);\
                    if (h !== undefined) { clearTimeout(h); idleTimers.delete(id); }\
                };\
            }\
            const svgProto = (typeof SVGGraphicsElement !== 'undefined' && SVGGraphicsElement.prototype)\
                || (typeof SVGElement !== 'undefined' && SVGElement.prototype);\
            if (svgProto && typeof svgProto.getBBox !== 'function') {\
                const numAttr = (el, k) => {\
                    const v = el.getAttribute && el.getAttribute(k);\
                    const n = v == null ? NaN : parseFloat(v);\
                    return Number.isFinite(n) ? n : 0;\
                };\
                const makeRect = (x, y, w, h) => typeof DOMRect === 'function'\
                    ? new DOMRect(x, y, w, h)\
                    : { x, y, width: w, height: h, top: y, left: x, right: x + w, bottom: y + h };\
                svgProto.getBBox = function() {\
                    const tag = String(this.localName || this.tagName || '').toLowerCase();\
                    if (tag === 'rect' || tag === 'image' || tag === 'foreignobject' || tag === 'use') {\
                        return makeRect(numAttr(this, 'x'), numAttr(this, 'y'), numAttr(this, 'width'), numAttr(this, 'height'));\
                    }\
                    if (tag === 'circle') {\
                        const cx = numAttr(this, 'cx'), cy = numAttr(this, 'cy'), r = Math.max(0, numAttr(this, 'r'));\
                        return makeRect(cx - r, cy - r, r * 2, r * 2);\
                    }\
                    if (tag === 'ellipse') {\
                        const cx = numAttr(this, 'cx'), cy = numAttr(this, 'cy');\
                        const rx = Math.max(0, numAttr(this, 'rx')), ry = Math.max(0, numAttr(this, 'ry'));\
                        return makeRect(cx - rx, cy - ry, rx * 2, ry * 2);\
                    }\
                    if (tag === 'line') {\
                        const x1 = numAttr(this, 'x1'), y1 = numAttr(this, 'y1'), x2 = numAttr(this, 'x2'), y2 = numAttr(this, 'y2');\
                        return makeRect(Math.min(x1, x2), Math.min(y1, y2), Math.abs(x2 - x1), Math.abs(y2 - y1));\
                    }\
                    if (typeof this.getBoundingClientRect === 'function') {\
                        const r = this.getBoundingClientRect();\
                        const owner = this.ownerSVGElement;\
                        const o = owner && owner.getBoundingClientRect ? owner.getBoundingClientRect() : { left: 0, top: 0 };\
                        return makeRect(r.left - o.left, r.top - o.top, r.width, r.height);\
                    }\
                    return makeRect(0, 0, 0, 0);\
                };\
            }\
        } catch (_) {}\
    })();"
}

/// Builds the nonce-authenticated EME detector `UserScript` registered once per `WebView`.
#[must_use]
pub fn build_eme_hook_script(nonce: &str) -> String {
    let nonce_json = serde_json::to_string(nonce).unwrap_or_else(|_| "\"\"".to_owned());
    let eme_marker = dom_bridge::EME_MARKER_PREFIX;
    format!(
        "(() => {{\
            const emitDebug = (typeof console !== 'undefined' && typeof console.debug === 'function')\
                ? console.debug.bind(console)\
                : (() => {{}});\
            const nonce = {nonce_json};\
            const marker = '{eme_marker}';\
            if (typeof window !== 'undefined' && !window.__rustBrowserEmeInstalled) {{\
                Object.defineProperty(window, '__rustBrowserEmeInstalled', {{ value: true, configurable: false }});\
                const nativeRequestMediaKeySystemAccess = (typeof Navigator !== 'undefined' && Navigator.prototype && typeof Navigator.prototype.requestMediaKeySystemAccess === 'function')\
                    ? Navigator.prototype.requestMediaKeySystemAccess\
                    : null;\
                const emeHook = function(keySystem, supportedConfigurations) {{\
                    const ks = typeof keySystem === 'string' ? keySystem : String(keySystem || '');\
                    if (ks !== 'org.w3.clearkey' && ks !== 'org.w3c.clearkey') {{\
                        try {{\
                            emitDebug(marker + nonce + ':' + JSON.stringify({{ keySystem: ks }}));\
                        }} catch (_) {{}}\
                    }}\
                    if (nativeRequestMediaKeySystemAccess) {{\
                        return nativeRequestMediaKeySystemAccess.call(this, keySystem, supportedConfigurations);\
                    }}\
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
    if image.width == 0
        || image.height == 0
        || image.width > MAX_FAVICON_DIMENSION
        || image.height > MAX_FAVICON_DIMENSION
    {
        return None;
    }
    let pixel_count = (image.width as usize).checked_mul(image.height as usize)?;
    let rgba_capacity = pixel_count.checked_mul(4)?;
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
            let mut out = Vec::with_capacity(rgba_capacity);
            for chunk in data.as_chunks::<3>().0 {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        PixelFormat::KA8 => {
            let mut out = Vec::with_capacity(rgba_capacity);
            for chunk in data.as_chunks::<2>().0 {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        PixelFormat::K8 => {
            let mut out = Vec::with_capacity(rgba_capacity);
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

fn parse_eval_envelope(raw: &str) -> std::result::Result<String, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct EvalEnvelope {
        ok: bool,
        #[serde(default)]
        value_json: Option<String>,
        #[serde(default)]
        error: Option<String>,
    }

    match serde_json::from_str::<EvalEnvelope>(raw) {
        Ok(env) if env.ok => Ok(env.value_json.unwrap_or_else(|| "null".to_owned())),
        Ok(env) => Err(env.error.unwrap_or_else(|| "JS evaluation failed".to_owned())),
        Err(_) => Ok(serde_json::to_string(raw).unwrap_or_else(|_| "null".to_owned())),
    }
}

fn parse_act_result_json(raw: &str) -> (bool, Option<String>) {
    #[derive(Deserialize)]
    struct ActResult {
        #[serde(default)]
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    }
    match serde_json::from_str::<ActResult>(raw) {
        Ok(parsed) => (parsed.ok, parsed.error),
        Err(err) => (false, Some(format!("invalid actOnRef payload: {err}"))),
    }
}

fn sanitize_cookie_attr(raw: &str) -> std::result::Result<&str, String> {
    if raw.chars().any(|c| matches!(c, ';' | '\r' | '\n' | '\0')) {
        return Err("cookie attribute contains forbidden control or ';' character".to_owned());
    }
    Ok(raw)
}

fn build_cookie_header_for_servo(cookie: &CookieRecord) -> std::result::Result<String, String> {
    if cookie.name.is_empty()
        || cookie
            .name
            .chars()
            .any(|c| matches!(c, '=' | ';' | '\r' | '\n' | '\0'))
    {
        return Err(format!("invalid cookie name '{}'", cookie.name));
    }
    if cookie
        .value
        .chars()
        .any(|c| matches!(c, ';' | '\r' | '\n' | '\0'))
    {
        return Err("cookie value contains forbidden character".to_owned());
    }

    let mut header = format!("{}={}", cookie.name, cookie.value);
    if !cookie.domain.is_empty() {
        let dom = sanitize_cookie_attr(&cookie.domain)?;
        header.push_str(&format!("; Domain={dom}"));
    }
    if !cookie.path.is_empty() {
        let path = sanitize_cookie_attr(&cookie.path)?;
        header.push_str(&format!("; Path={path}"));
    }
    if cookie.http_only {
        header.push_str("; HttpOnly");
    }
    if cookie.secure {
        header.push_str("; Secure");
    }
    if let Some(ss) = &cookie.same_site {
        match ss.trim().to_ascii_lowercase().as_str() {
            "strict" => header.push_str("; SameSite=Strict"),
            "lax" => header.push_str("; SameSite=Lax"),
            "none" => header.push_str("; SameSite=None"),
            _ => {}
        }
    }
    if let Some(expires_epoch_secs) = cookie.expires_epoch_secs {
        header.push_str(&format!("; Expires={}", format_http_date(expires_epoch_secs)));
    }
    Ok(header)
}

/// Formats a Unix epoch timestamp (seconds) as an RFC 7231 / IMF-fixdate string for `Expires=`.
fn format_http_date(epoch_secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let clamped = epoch_secs.clamp(0, 253_402_300_799);
    let days_since_epoch = clamped.div_euclid(86_400);
    let sec_of_day = clamped.rem_euclid(86_400);
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;

    let weekday = DAYS[(days_since_epoch.rem_euclid(7)) as usize];
    // Howard Hinnant civil_from_days algorithm (epoch 1970-01-01 -> +719468).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let month_name = MONTHS[(m - 1) as usize];

    format!("{weekday}, {d:02} {month_name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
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
                    storage_directory: backend_temp_dir.as_ref().map(|d| d.path().to_path_buf()),
                    cache_directory: backend_temp_dir.as_ref().map(|d| d.path().to_path_buf()),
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
        let default_cid = ContainerId::default_container();
        let k1 = PrivacyCacheKey {
            policy_gen: 1,
            container_id: default_cid.clone(),
            top_level_site: "site-a.example".to_owned(),
            scope: "host:a.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let k2 = PrivacyCacheKey {
            policy_gen: 1,
            container_id: default_cid.clone(),
            top_level_site: "site-a.example".to_owned(),
            scope: "host:b.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let k3 = PrivacyCacheKey {
            policy_gen: 1,
            container_id: default_cid,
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
    fn privacy_decision_cache_isolates_top_level_sites_and_containers() {
        let mut cache = PrivacyDecisionCache::new(8);
        let now = Instant::now();
        let site_a = PrivacyCacheKey {
            policy_gen: 1,
            container_id: ContainerId::new("work"),
            top_level_site: "news.example".to_owned(),
            scope: "host:cdn.tracker.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let site_b = PrivacyCacheKey {
            policy_gen: 1,
            container_id: ContainerId::new("work"),
            top_level_site: "blog.example".to_owned(),
            scope: "host:cdn.tracker.example".to_owned(),
            kind: ResourceKind::Image,
        };
        let other_container = PrivacyCacheKey {
            policy_gen: 1,
            container_id: ContainerId::new("personal"),
            top_level_site: "news.example".to_owned(),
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
        assert!(
            cache.get(&other_container, now).is_none(),
            "Allow verdict in one container must not leak to another container"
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
            mute_audio: false,
            sandbox_self_test: false,
            net_ipc_socket: None,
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

    #[test]
    fn cookie_header_builder_formats_httponly_secure_samesite_and_expires() {
        let cookie = CookieRecord {
            name: "sid".to_owned(),
            value: "abc123".to_owned(),
            domain: "example.org".to_owned(),
            path: "/app".to_owned(),
            http_only: true,
            secure: true,
            same_site: Some("Lax".to_owned()),
            expires_epoch_secs: Some(1_700_000_000),
        };
        let header = build_cookie_header_for_servo(&cookie).expect("valid cookie");
        assert!(header.contains("sid=abc123"));
        assert!(header.contains("Domain=example.org"));
        assert!(header.contains("Path=/app"));
        assert!(header.contains("HttpOnly"));
        assert!(header.contains("Secure"));
        assert!(header.contains("SameSite=Lax"));
        assert!(header.contains("Expires=Tue, 14 Nov 2023 22:13:20 GMT"));

        let bad = CookieRecord {
            name: "bad;name".to_owned(),
            ..cookie
        };
        assert!(build_cookie_header_for_servo(&bad).is_err());
    }

    #[test]
    fn eval_and_act_envelope_parsers_handle_ok_and_errors() {
        assert_eq!(
            parse_eval_envelope(r#"{"ok":true,"valueJson":"42"}"#),
            Ok("42".to_owned())
        );
        assert_eq!(
            parse_eval_envelope(r#"{"ok":false,"error":"ReferenceError"}"#),
            Err("ReferenceError".to_owned())
        );
        assert_eq!(
            parse_act_result_json(r#"{"ok":true,"error":null}"#),
            (true, None)
        );
        assert_eq!(
            parse_act_result_json(r#"{"ok":false,"error":"missing"}"#),
            (false, Some("missing".to_owned()))
        );
    }

    #[test]
    fn privacy_decision_cache_compacts_stale_insertion_order_keys() {
        let mut cache = PrivacyDecisionCache::new(4);
        let mut now = Instant::now();
        for i in 0..32u32 {
            let key = PrivacyCacheKey {
                policy_gen: 1,
                container_id: ContainerId::default_container(),
                top_level_site: "site.example".to_owned(),
                scope: format!("host:tracker-{i}.example"),
                kind: ResourceKind::Script,
            };
            cache.insert(key.clone(), CachedPrivacyVerdict::Blocked, 1, now);
            now += Duration::from_secs(2);
            // Reading after TTL removes from `entries` and triggers periodic compaction.
            assert!(cache.get(&key, now).is_none());
        }
        assert!(
            cache.insertion_order.len() <= cache.capacity * 2,
            "insertion_order should stay bounded, got {}",
            cache.insertion_order.len()
        );
    }

    #[test]
    fn userscript_routing_uses_out_of_band_isolated_specs_and_fail_closed_page_ucm() {
        let factory_js = "/* rust-browser isolated userscript world: demo-script */\n\
            (function(__rbHostDispatch, __rbSessionNonce) {\n\
              'use strict';\n\
              document.title = 'ran';\n\
            })\n";
        let content_payload = UserscriptPayload {
            script_id: "demo-script".to_owned(),
            name: "Demo".to_owned(),
            run_at: "document-start".to_owned(),
            inject_into: "content".to_owned(),
            no_frames: true,
            source_js: factory_js.to_owned(),
        };
        let page_payload = UserscriptPayload {
            script_id: "demo-page".to_owned(),
            name: "Demo Page".to_owned(),
            run_at: "document-end".to_owned(),
            inject_into: "page".to_owned(),
            no_frames: true,
            source_js: factory_js.to_owned(),
        };

        let (specs, injected) =
            build_isolated_userscript_specs(&[content_payload.clone(), page_payload.clone()]);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].script_id, "demo-script");
        assert!(specs[0].no_frames);
        assert!(!script::is_reserved_engine_sentinel(&specs[0].source));
        assert!(injected.contains("demo-script"));
        assert!(!injected.contains("demo-page"));

        let wrapped_page = wrap_page_userscript_for_ucm(&page_payload);
        assert!(wrapped_page.contains("})(undefined, undefined);"));
        assert!(wrapped_page.contains("DOMContentLoaded"));
        assert!(wrapped_page.contains("window.top === window.self"));
        assert!(!wrapped_page.contains("__rbPrivateUserscriptDispatch"));
        assert!(!script::is_reserved_engine_sentinel(&wrapped_page));
    }
}
