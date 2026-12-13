//! Zero-MITM Loopback HTTP/CONNECT Proxy (`PrivacyBrokerProxy`).
//!
//! Binds `127.0.0.1:0` (plus per-container isolated loopback ports via
//! [`PrivacyBrokerProxy::bind_container_port`] / [`PrivacyBrokerProxy::bind_container_port_blocking`])
//! and enforces:
//! - `CONNECT host:port`: Runs `DnsUncloaker` (`hickory-resolver` + CNAME chasing up to 8 hops)
//!   and `FstDomainSinkhole`; blocks CNAME-cloaked trackers with `403 Forbidden` before opening
//!   any upstream TCP socket, races dual-stack endpoints via RFC 8305 Happy Eyeballs with
//!   eTLD+1 address-family affinity, and tunnels allowed HTTPS connections end-to-end with
//!   64 KiB bidirectional buffers (zero MITM CA).
//! - Plain HTTP (`GET`/`POST` etc.): Enforces container-scoped DNS+CNAME sinkhole, `adblock-rust`,
//!   LocalCDN substitution, ClearURLs query/redirector sanitization, `Sec-GPC: 1` / `DNT: 1`
//!   headers, EFF yellowlist third-party `Cookie`/`Set-Cookie`/`Referer` stripping, streaming
//!   `lol_html` filtering on `text/html` responses, and bounded per-host HTTP/1.1 keep-alive
//!   connection reuse (`<= 8` idle connections per host).

use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use browser_core::{ContainerId, ResourceKind, TabId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tracing::{debug, warn};
use url::Url;

use crate::dns::DnsResolution;
use crate::policy::{
    TierPreset, is_eff_yellowlist_domain, is_third_party_host, normalize_host,
};
use crate::sinkhole::SinkholeVerdict;
use crate::{EvaluateRequest, PrivacyBroker, PrivacyDecision};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const CLOUD_METADATA_BLOCK_MARKER: &str = "blocked upstream connection to cloud metadata IP";
const REQUEST_BODY_TOO_LARGE_MARKER: &str = "exceeds maximum buffered body limit";
const CONNECT_TUNNEL_BUF_BYTES: usize = 64 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const FAMILY_AFFINITY_TTL: Duration = Duration::from_secs(300);
const MAX_AFFINITY_ENTRIES: usize = 4_096;
const POOL_MAX_IDLE_PER_HOST: usize = 16;
const POOL_MAX_HOSTS: usize = 256;
const POOL_IDLE_TTL: Duration = Duration::from_secs(90);
const HOT_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const HOT_CACHE_MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const HOT_CACHE_MAX_ENTRIES: usize = 1_024;
const HOT_CACHE_MAX_TTL_SECS: u64 = 3_600;

/// IP address family used for RFC 8305 Happy Eyeballs racing and eTLD+1 affinity caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

#[derive(Debug, Default)]
struct FamilyAffinityCache {
    entries: Mutex<HashMap<(ContainerId, String), (IpFamily, Instant)>>,
}

impl FamilyAffinityCache {
    fn get(&self, container_id: &ContainerId, host: &str) -> Option<IpFamily> {
        let etld1 = etld_plus_one(host);
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(&(family, expires_at)) = guard.get(&(container_id.clone(), etld1.clone())) {
            if expires_at > now {
                return Some(family);
            }
            guard.remove(&(container_id.clone(), etld1.clone()));
        }

        // Keep YouTube and its media CDN domains on the same IP family within the container
        // so `videoplayback?ip=...` does not hit IPv4/IPv6 egress mismatch 403s.
        for sibling in related_affinity_sites(&etld1) {
            if let Some(&(family, expires_at)) =
                guard.get(&(container_id.clone(), (*sibling).to_owned()))
            {
                if expires_at > now {
                    return Some(family);
                }
                guard.remove(&(container_id.clone(), (*sibling).to_owned()));
            }
        }
        None
    }

    fn record(&self, container_id: &ContainerId, host: &str, family: IpFamily) {
        let etld1 = etld_plus_one(host);
        if etld1.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_AFFINITY_ENTRIES {
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.len() >= MAX_AFFINITY_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            (container_id.clone(), etld1),
            (family, now + FAMILY_AFFINITY_TTL),
        );
    }
}

fn related_affinity_sites(etld1: &str) -> &'static [&'static str] {
    match etld1 {
        "googlevideo.com" | "ytimg.com" | "ggpht.com" => &["youtube.com", "googlevideo.com"],
        "youtube.com" | "youtu.be" => &["googlevideo.com", "youtube.com"],
        _ => &[],
    }
}

#[derive(Debug)]
struct PooledConn {
    stream: TcpStream,
    last_used: Instant,
}

#[derive(Debug, Default)]
struct UpstreamPool {
    idle: Mutex<HashMap<(ContainerId, String, u16), VecDeque<PooledConn>>>,
}

impl UpstreamPool {
    fn take(&self, container_id: &ContainerId, host: &str, port: u16) -> Option<TcpStream> {
        let key = (container_id.clone(), normalize_host(host), port);
        let now = Instant::now();
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let queue = guard.get_mut(&key)?;

        while let Some(entry) = queue.pop_back() {
            if now.duration_since(entry.last_used) > POOL_IDLE_TTL {
                continue;
            }
            if is_socket_idle_healthy(&entry.stream) {
                let _ = entry.stream.set_nodelay(true);
                if queue.is_empty() {
                    guard.remove(&key);
                }
                return Some(entry.stream);
            }
        }

        if queue.is_empty() {
            guard.remove(&key);
        }
        None
    }

    fn put(&self, container_id: &ContainerId, host: &str, port: u16, stream: TcpStream) {
        let key = (container_id.clone(), normalize_host(host), port);
        let now = Instant::now();
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if !guard.contains_key(&key) && guard.len() >= POOL_MAX_HOSTS {
            guard.retain(|_, q| {
                q.retain(|c| now.duration_since(c.last_used) <= POOL_IDLE_TTL);
                !q.is_empty()
            });
            if guard.len() >= POOL_MAX_HOSTS
                && let Some(evict_key) = guard.keys().next().cloned()
            {
                guard.remove(&evict_key);
            }
        }

        let queue = guard.entry(key).or_default();
        queue.retain(|c| now.duration_since(c.last_used) <= POOL_IDLE_TTL);
        while queue.len() >= POOL_MAX_IDLE_PER_HOST {
            queue.pop_front();
        }
        queue.push_back(PooledConn {
            stream,
            last_used: now,
        });
    }

    #[cfg(test)]
    fn idle_count(&self, container_id: &ContainerId, host: &str, port: u16) -> usize {
        let key = (container_id.clone(), normalize_host(host), port);
        self.idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            .map_or(0, VecDeque::len)
    }
}

fn is_socket_idle_healthy(stream: &TcpStream) -> bool {
    let mut probe = [0u8; 1];
    matches!(
        stream.try_read(&mut probe),
        Err(ref err) if err.kind() == ErrorKind::WouldBlock
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct HotCacheKey {
    container_id: ContainerId,
    policy_gen: u64,
    url: String,
    accept_encoding_identity: bool,
    is_head: bool,
}

#[derive(Clone, Debug)]
struct CachedHttpResponse {
    status_code: u16,
    reason: String,
    /// Filtered response headers excluding hop-by-hop (`Connection`, `Transfer-Encoding`, `Content-Length`).
    headers: Vec<(String, String)>,
    etag: Option<String>,
    body: Arc<Vec<u8>>,
    expires_at: Instant,
    approx_bytes: usize,
    last_access_seq: u64,
}

#[derive(Debug, Default)]
struct HotCacheInner {
    entries: HashMap<HotCacheKey, CachedHttpResponse>,
    lru: VecDeque<(HotCacheKey, u64)>,
    total_bytes: usize,
    access_seq: u64,
}

/// Bounded, container-isolated, policy-generation-aware in-memory HTTP response cache.
///
/// Ephemeral containers are strictly excluded by callers so zero RAM traces remain after
/// ephemeral browsing.
#[derive(Debug, Default)]
struct HotResponseCache {
    inner: Mutex<HotCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HotResponseCache {
    fn get(&self, key: &HotCacheKey) -> Option<CachedHttpResponse> {
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired = guard
            .entries
            .get(key)
            .is_some_and(|entry| now >= entry.expires_at);
        if expired {
            if let Some(removed) = guard.entries.remove(key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
            }
            self.misses.fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
        guard.access_seq = guard.access_seq.saturating_add(1);
        let seq = guard.access_seq;
        if let Some(entry) = guard.entries.get_mut(key) {
            entry.last_access_seq = seq;
            let cloned = entry.clone();
            guard.lru.push_back((key.clone(), seq));
            if guard.lru.len() > HOT_CACHE_MAX_ENTRIES * 4 {
                Self::compact_lru(&mut guard);
            }
            self.hits.fetch_add(1, AtomicOrdering::Relaxed);
            Some(cloned)
        } else {
            self.misses.fetch_add(1, AtomicOrdering::Relaxed);
            None
        }
    }

    fn insert(&self, key: HotCacheKey, mut entry: CachedHttpResponse) {
        if entry.approx_bytes > HOT_CACHE_MAX_ENTRY_BYTES {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.approx_bytes);
        }

        // Purge expired entries first when approaching capacity.
        if guard.entries.len() >= HOT_CACHE_MAX_ENTRIES
            || guard.total_bytes.saturating_add(entry.approx_bytes) > HOT_CACHE_MAX_BYTES
        {
            let mut freed = 0usize;
            guard.entries.retain(|_, v| {
                if now >= v.expires_at {
                    freed = freed.saturating_add(v.approx_bytes);
                    false
                } else {
                    true
                }
            });
            guard.total_bytes = guard.total_bytes.saturating_sub(freed);
        }

        while guard.entries.len() >= HOT_CACHE_MAX_ENTRIES
            || guard.total_bytes.saturating_add(entry.approx_bytes) > HOT_CACHE_MAX_BYTES
        {
            let Some((evict_key, evict_seq)) = guard.lru.pop_front() else {
                guard.entries.clear();
                guard.total_bytes = 0;
                break;
            };
            let is_live = guard
                .entries
                .get(&evict_key)
                .is_some_and(|e| e.last_access_seq == evict_seq);
            if is_live && let Some(removed) = guard.entries.remove(&evict_key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
            }
        }

        guard.access_seq = guard.access_seq.saturating_add(1);
        let seq = guard.access_seq;
        entry.last_access_seq = seq;
        guard.total_bytes = guard.total_bytes.saturating_add(entry.approx_bytes);
        guard.lru.push_back((key.clone(), seq));
        guard.entries.insert(key, entry);
    }

    fn compact_lru(inner: &mut HotCacheInner) {
        let mut live: Vec<(u64, HotCacheKey)> = inner
            .entries
            .iter()
            .map(|(k, v)| (v.last_access_seq, k.clone()))
            .collect();
        live.sort_unstable_by_key(|(seq, _)| *seq);
        inner.lru = live.into_iter().map(|(seq, k)| (k, seq)).collect();
    }

    fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.clear();
        guard.lru.clear();
        guard.total_bytes = 0;
    }

    fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(AtomicOrdering::Relaxed),
            self.misses.load(AtomicOrdering::Relaxed),
        )
    }
}

fn request_allows_hot_cache(method: &str, headers: &[(String, String)]) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "authorization" | "cookie" | "range") {
            return false;
        }
        if lower == "pragma" && v.to_ascii_lowercase().contains("no-cache") {
            return false;
        }
        if lower == "cache-control" {
            for token in v.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if token == "no-store" || token == "no-cache" || token == "max-age=0" {
                    return false;
                }
            }
        }
    }
    true
}

fn compute_response_cache_ttl(
    status_code: u16,
    headers: &[(String, String)],
) -> Option<Duration> {
    if status_code != 200 {
        return None;
    }

    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;

    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower == "set-cookie" {
            return None;
        }
        if lower == "vary" {
            for token in v.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if !token.is_empty() && token != "accept-encoding" {
                    return None;
                }
            }
        }
        if lower == "pragma" && v.to_ascii_lowercase().contains("no-cache") {
            return None;
        }
        if lower == "cache-control" {
            for directive in v.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if matches!(
                    directive.as_str(),
                    "no-store" | "no-cache" | "private" | "must-revalidate"
                ) {
                    return None;
                }
                if let Some(raw) = directive.strip_prefix("s-maxage=")
                    && let Ok(secs) = raw.trim_matches('"').parse::<u64>()
                {
                    s_maxage = Some(secs);
                } else if let Some(raw) = directive.strip_prefix("max-age=")
                    && let Ok(secs) = raw.trim_matches('"').parse::<u64>()
                {
                    max_age = Some(secs);
                }
            }
        }
    }

    let ttl_secs = s_maxage.or(max_age)?;
    if ttl_secs == 0 {
        return None;
    }
    Some(Duration::from_secs(ttl_secs.min(HOT_CACHE_MAX_TTL_SECS)))
}

fn build_cached_response_entry(
    status_code: u16,
    reason: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
    ttl: Duration,
) -> CachedHttpResponse {
    let mut stored_headers = Vec::with_capacity(headers.len());
    let mut etag = None;
    let mut header_bytes = reason.len();
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "content-length" | "proxy-connection"
        ) {
            continue;
        }
        if lower == "etag" && etag.is_none() {
            etag = Some(v.trim().to_owned());
        }
        header_bytes = header_bytes.saturating_add(k.len() + v.len() + 4);
        stored_headers.push((k.clone(), v.clone()));
    }
    let approx_bytes = header_bytes.saturating_add(body.len());
    CachedHttpResponse {
        status_code,
        reason: reason.to_owned(),
        headers: stored_headers,
        etag,
        body: Arc::new(body),
        expires_at: Instant::now() + ttl,
        approx_bytes,
        last_access_seq: 0,
    }
}

async fn write_cached_http_response(
    client: &mut TcpStream,
    cached: &CachedHttpResponse,
    is_head: bool,
    client_conn_hdr: &str,
) -> Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", cached.status_code, cached.reason);
    for (k, v) in &cached.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !is_head {
        head.push_str(&format!("Content-Length: {}\r\n", cached.body.len()));
    }
    head.push_str(&format!("Connection: {client_conn_hdr}\r\n\r\n"));

    if is_head || cached.body.is_empty() {
        client.write_all(head.as_bytes()).await?;
    } else if cached.body.len() <= 64 * 1024 {
        let mut packet = head.into_bytes();
        packet.extend_from_slice(&cached.body);
        client.write_all(&packet).await?;
    } else {
        client.write_all(head.as_bytes()).await?;
        client.write_all(&cached.body).await?;
    }
    Ok(())
}

async fn write_cached_not_modified(
    client: &mut TcpStream,
    cached: &CachedHttpResponse,
    client_conn_hdr: &str,
) -> Result<()> {
    let mut head = String::from("HTTP/1.1 304 Not Modified\r\n");
    for (k, v) in &cached.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "etag" | "cache-control" | "expires" | "date" | "vary"
        ) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str(&format!(
        "Content-Length: 0\r\nConnection: {client_conn_hdr}\r\n\r\n"
    ));
    client.write_all(head.as_bytes()).await?;
    Ok(())
}

struct ProxyState {
    broker: Arc<RwLock<PrivacyBroker>>,
    runtime_handle: Handle,
    pool: Arc<UpstreamPool>,
    affinity: Arc<FamilyAffinityCache>,
    hot_cache: Arc<HotResponseCache>,
    container_listeners: Mutex<HashMap<ContainerId, (u16, oneshot::Sender<()>)>>,
}

impl Drop for ProxyState {
    fn drop(&mut self) {
        let mut guard = self
            .container_listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, (_, shutdown_tx)) in guard.drain() {
            let _ = shutdown_tx.send(());
        }
    }
}

/// Loopback HTTP/1.1 + HTTPS `CONNECT` proxy enforcing `PrivacyBroker` policies.
#[derive(Clone)]
pub struct PrivacyBrokerProxy {
    state: Arc<ProxyState>,
}

impl std::fmt::Debug for PrivacyBrokerProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivacyBrokerProxy").finish()
    }
}

impl PrivacyBrokerProxy {
    /// Creates a [`PrivacyBrokerProxy`] handle attached to an existing Tokio runtime [`Handle`].
    #[must_use]
    pub fn new(broker: Arc<RwLock<PrivacyBroker>>, runtime_handle: Handle) -> Self {
        Self {
            state: Arc::new(ProxyState {
                broker,
                runtime_handle,
                pool: Arc::new(UpstreamPool::default()),
                affinity: Arc::new(FamilyAffinityCache::default()),
                hot_cache: Arc::new(HotResponseCache::default()),
                container_listeners: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Returns `(hits, misses)` for the container-isolated in-memory HTTP response cache.
    #[must_use]
    pub fn hot_cache_stats(&self) -> (u64, u64) {
        self.state.hot_cache.stats()
    }

    /// Clears all entries from the container-isolated in-memory HTTP response cache.
    pub fn clear_hot_cache(&self) {
        self.state.hot_cache.clear();
    }

    /// Starts the proxy on `127.0.0.1:0`, spawning its accept loop onto the current Tokio
    /// runtime and returning the bound [`SocketAddr`].
    pub async fn start(broker: Arc<RwLock<PrivacyBroker>>) -> Result<SocketAddr> {
        let (addr, shutdown_tx) = Self::start_with_shutdown(broker).await?;
        // Keep the shutdown sender alive by forgetting it when caller doesn't need explicit stop.
        std::mem::forget(shutdown_tx);
        Ok(addr)
    }

    /// Starts the proxy on `127.0.0.1:0` and returns `(SocketAddr, shutdown_tx)`.
    /// Sending on `shutdown_tx` stops accepting new connections.
    pub async fn start_with_shutdown(
        broker: Arc<RwLock<PrivacyBroker>>,
    ) -> Result<(SocketAddr, oneshot::Sender<()>)> {
        let (_proxy, addr, shutdown_tx) = Self::start_handle(broker).await?;
        Ok((addr, shutdown_tx))
    }

    /// Starts the proxy on `127.0.0.1:0` and returns `(PrivacyBrokerProxy, SocketAddr, shutdown_tx)`
    /// so callers can additionally bind per-container ports via [`Self::bind_container_port`] or
    /// [`Self::bind_container_port_blocking`].
    pub async fn start_handle(
        broker: Arc<RwLock<PrivacyBroker>>,
    ) -> Result<(Self, SocketAddr, oneshot::Sender<()>)> {
        let proxy = Self::new(broker, Handle::current());
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind loopback PrivacyBrokerProxy listener")?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let state_ref = Arc::clone(&proxy.state);
        proxy.state.runtime_handle.spawn(run_accept_loop(
            listener,
            state_ref,
            None,
            shutdown_rx,
        ));

        Ok((proxy, local_addr, shutdown_tx))
    }

    /// Binds (or returns the already-bound) loopback proxy port (`127.0.0.1:<port>`) dedicated to
    /// `container_id`, evaluating `PrivacyBroker::container_overrides` and isolating upstream pools
    /// and eTLD+1 IP family affinity per container.
    pub async fn bind_container_port(&self, container_id: ContainerId) -> Result<u16> {
        if let Some(port) = self.existing_container_port(&container_id) {
            return Ok(port);
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind container PrivacyBrokerProxy listener")?;
        let port = listener.local_addr()?.port();
        Ok(self.register_container_listener(container_id, listener, port))
    }

    /// Synchronous/blocking helper that binds a container-tagged loopback listener onto the proxy's
    /// Tokio runtime handle and returns its bound `127.0.0.1:<port>` port.
    ///
    /// Safe to invoke from any thread (including non-Tokio UI threads) without `block_on`.
    pub fn bind_container_port_blocking(&self, container_id: ContainerId) -> Result<u16> {
        if let Some(port) = self.existing_container_port(&container_id) {
            return Ok(port);
        }

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
            .context("failed to bind container PrivacyBrokerProxy std listener")?;
        std_listener
            .set_nonblocking(true)
            .context("failed to set nonblocking on container proxy listener")?;
        let port = std_listener.local_addr()?.port();

        let _guard = self.state.runtime_handle.enter();
        let listener = TcpListener::from_std(std_listener)
            .context("failed to adopt container proxy listener into Tokio runtime")?;
        Ok(self.register_container_listener(container_id, listener, port))
    }

    fn existing_container_port(&self, container_id: &ContainerId) -> Option<u16> {
        self.state
            .container_listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(container_id)
            .map(|(port, _)| *port)
    }

    fn register_container_listener(
        &self,
        container_id: ContainerId,
        listener: TcpListener,
        port: u16,
    ) -> u16 {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        {
            let mut guard = self
                .state
                .container_listeners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&(existing_port, _)) = guard.get(&container_id) {
                let _ = shutdown_tx.send(());
                return existing_port;
            }
            guard.insert(container_id.clone(), (port, shutdown_tx));
        }

        let state_ref = Arc::clone(&self.state);
        self.state.runtime_handle.spawn(run_accept_loop(
            listener,
            state_ref,
            Some(container_id),
            shutdown_rx,
        ));
        port
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    bound_container: Option<ContainerId>,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                debug!(?bound_container, "PrivacyBrokerProxy shutting down");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        let state_ref = Arc::clone(&state);
                        let container_ref = bound_container.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_client(stream, state_ref, container_ref).await {
                                debug!(?err, "proxy connection ended");
                            }
                        });
                    }
                    Err(err) => {
                        warn!(?err, "proxy accept error");
                        break;
                    }
                }
            }
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    was_chunked: bool,
}

async fn handle_client(
    mut client: TcpStream,
    state: Arc<ProxyState>,
    bound_container: Option<ContainerId>,
) -> Result<()> {
    let _ = client.set_nodelay(true);
    let mut client_buf = Vec::with_capacity(2048);
    loop {
        let req = match read_http_request(&mut client, &mut client_buf).await {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(err) => {
                let status = if err.to_string().contains(REQUEST_BODY_TOO_LARGE_MARKER) {
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                };
                let _ = client.write_all(status).await;
                let _ = client.shutdown().await;
                return Err(err);
            }
        };

        // Dedicated container ports enforce their bound ContainerId (cannot be spoofed by headers).
        // Shared/default port ALWAYS binds to the default container — never honor unauthenticated
        // `Proxy-Authorization` headers for container switching (`Proxy-Authorization` is still
        // stripped before forwarding upstream).
        let container_id = bound_container
            .clone()
            .unwrap_or_else(ContainerId::default_container);

        if req.method.eq_ignore_ascii_case("CONNECT") {
            return handle_connect(client, &req.target, state, container_id, client_buf).await;
        }

        let client_wants_keep_alive = client_requests_keep_alive(&req.headers);
        let keep_open = handle_plain_http(
            &mut client,
            &mut client_buf,
            req,
            &state,
            container_id,
            client_wants_keep_alive,
        )
        .await?;
        if !keep_open {
            let _ = client.shutdown().await;
            return Ok(());
        }
    }
}

fn client_requests_keep_alive(headers: &[(String, String)]) -> bool {
    for name in ["connection", "proxy-connection"] {
        for (_, val) in headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)) {
            if val
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
            {
                return false;
            }
        }
    }
    for name in ["connection", "proxy-connection"] {
        for (_, val) in headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)) {
            if val
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("keep-alive"))
            {
                return true;
            }
        }
    }
    false
}

async fn handle_connect(
    mut client: TcpStream,
    target: &str,
    state: Arc<ProxyState>,
    container_id: ContainerId,
    buffered_client_bytes: Vec<u8>,
) -> Result<()> {
    let started = Instant::now();
    let (host, port) = match parse_host_port(target, 443) {
        Ok(hp) => hp,
        Err(err) => {
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\
                 X-Privacy-Error: {err}\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };

    let (cname_uncloaking, dns_uncloaker) = {
        let guard = state
            .broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tier = guard.effective_tier_for_context(&host, &host, &container_id);
        let preset = TierPreset::for_tier(tier);
        (preset.cname_uncloaking, guard.dns_uncloaker().clone())
    };

    let resolution = if cname_uncloaking {
        dns_uncloaker
            .resolve_for_container(&host, container_id.is_ephemeral())
            .await
    } else {
        DnsResolution {
            chain: vec![normalize_host(&host)],
            ips: Vec::new(),
            cycle_detected: false,
            from_cache: false,
        }
    };

    let verdict = {
        let guard = state
            .broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let chain_refs: Vec<&str> = resolution.chain.iter().map(String::as_str).collect();
        let v = guard.evaluate_dns_chain(&chain_refs);
        let latency_us = started.elapsed().as_micros() as u64;
        guard.record_proxy_dns_verdict(&host, &v, latency_us);
        v
    };

    if let SinkholeVerdict::Blocked {
        matched_rule,
        source_id,
        cname_uncloaked,
        ..
    } = verdict
    {
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\
             X-Privacy-Broker: blocked\r\n\
             X-Privacy-Block-Source: {source_id}\r\n\
             X-Privacy-Block-Rule: {matched_rule}\r\n\
             X-Privacy-Cname-Uncloaked: {cname_uncloaked}\r\n\r\n"
        );
        client.write_all(resp.as_bytes()).await?;
        let _ = client.shutdown().await;
        return Ok(());
    }

    let mut upstream = match connect_upstream(&host, port, &resolution, &state, &container_id).await
    {
        Ok(s) => s,
        Err(err) => {
            warn!(%host, port, ?err, "CONNECT upstream connection failed");
            let resp = format_upstream_connect_error(&err);
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    if !buffered_client_bytes.is_empty() {
        upstream.write_all(&buffered_client_bytes).await?;
    }

    let _ = tokio::io::copy_bidirectional_with_sizes(
        &mut client,
        &mut upstream,
        CONNECT_TUNNEL_BUF_BYTES,
        CONNECT_TUNNEL_BUF_BYTES,
    )
    .await;
    Ok(())
}

fn is_websocket_upgrade_request(method: &str, headers: &[(String, String)]) -> bool {
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let has_ws_upgrade = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("upgrade")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
    });
    if !has_ws_upgrade {
        return false;
    }
    headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection"))
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    })
}

async fn handle_plain_http(
    client: &mut TcpStream,
    client_buf: &mut Vec<u8>,
    req: ParsedHttpRequest,
    state: &Arc<ProxyState>,
    container_id: ContainerId,
    client_wants_keep_alive: bool,
) -> Result<bool> {
    let raw_url = build_request_url(&req.target, &req.headers)?;
    let parsed_url = Url::parse(&raw_url).context("invalid proxy HTTP URL")?;
    let host = parsed_url
        .host_str()
        .map(normalize_host)
        .unwrap_or_default();
    if host.is_empty() {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(false);
    }

    let referer = header_value(&req.headers, "referer").map(str::to_owned);
    let origin = header_value(&req.headers, "origin").map(str::to_owned);
    let top_level_url = referer.clone().or_else(|| origin.clone());
    let initial_site_host = top_level_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| u.host_str().map(normalize_host))
        .unwrap_or_else(|| host.clone());

    let (cname_uncloaking, dns_uncloaker) = {
        let guard = state
            .broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tier = guard.effective_tier_for_context(&initial_site_host, &host, &container_id);
        let preset = TierPreset::for_tier(tier);
        (preset.cname_uncloaking, guard.dns_uncloaker().clone())
    };

    if cname_uncloaking {
        // Populate DNS/CNAME cache before calling synchronous evaluate_request.
        let _ = dns_uncloaker
            .resolve_for_container(&host, container_id.is_ephemeral())
            .await;
    }

    let resource_kind = infer_resource_kind(&req.headers, &parsed_url);
    let is_main_frame = matches!(resource_kind, ResourceKind::Document);

    let eval_req = EvaluateRequest {
        tab_id: TabId::new(),
        container_id: container_id.clone(),
        url: parsed_url.to_string(),
        source_url: referer.clone(),
        top_level_url: top_level_url.clone(),
        resource_kind,
        is_main_frame,
    };

    let decision = {
        let guard = state
            .broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.evaluate_request_with_options(&eval_req, false)
    };

    let client_conn_hdr = if client_wants_keep_alive {
        "keep-alive"
    } else {
        "close"
    };

    let effective_url = match decision {
        PrivacyDecision::Blocked { event } => {
            let rule = event.rule.unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\n\
                 Content-Length: 0\r\n\
                 Connection: {client_conn_hdr}\r\n\
                 X-Privacy-Broker: blocked\r\n\
                 X-Privacy-Block-Rule: {rule}\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(client_wants_keep_alive);
        }
        PrivacyDecision::Substitute {
            status,
            headers,
            body,
            ..
        } => {
            let mut head = format!("HTTP/1.1 {status} OK\r\n");
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: {client_conn_hdr}\r\n\r\n",
                body.len()
            ));
            let mut packet = head.into_bytes();
            packet.extend_from_slice(&body);
            client.write_all(&packet).await?;
            return Ok(client_wants_keep_alive);
        }
        PrivacyDecision::RedirectSanitized { sanitized_url, .. } => {
            let sanitized = Url::parse(&sanitized_url).unwrap_or_else(|_| parsed_url.clone());
            let sanitized_host = sanitized.host_str().map(normalize_host);
            let scheme_changed = sanitized.scheme() != parsed_url.scheme();
            let host_changed = sanitized_host.as_deref() != Some(host.as_str());
            if scheme_changed || host_changed {
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\n\
                     Location: {sanitized_url}\r\n\
                     Content-Length: 0\r\n\
                     Connection: {client_conn_hdr}\r\n\r\n"
                );
                client.write_all(resp.as_bytes()).await?;
                return Ok(client_wants_keep_alive);
            }
            sanitized
        }
        PrivacyDecision::Allow { .. } => parsed_url,
    };

    let target_host = effective_url
        .host_str()
        .map(normalize_host)
        .unwrap_or_else(|| host.clone());
    let target_port = effective_url.port_or_known_default().unwrap_or(80);

    let site_host = top_level_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| u.host_str().map(normalize_host))
        .unwrap_or_else(|| target_host.clone());

    let (preset, policy_gen, fp_level) = {
        let guard = state
            .broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tier = guard.effective_tier_for_context(&site_host, &target_host, &container_id);
        let fp_level = guard.effective_fingerprint_level(&site_host);
        (TierPreset::for_tier(tier), guard.policy_generation(), fp_level)
    };

    let is_ws_upgrade = is_websocket_upgrade_request(&req.method, &req.headers);
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let hot_cache_key = if !is_ws_upgrade
        && !container_id.is_ephemeral()
        && request_allows_hot_cache(&req.method, &req.headers)
    {
        Some(HotCacheKey {
            container_id: container_id.clone(),
            policy_gen,
            url: effective_url.to_string(),
            accept_encoding_identity: preset.html_filtering,
            is_head,
        })
    } else {
        None
    };

    if let Some(ref key) = hot_cache_key
        && let Some(cached) = state.hot_cache.get(key)
    {
        let inm = header_value(&req.headers, "if-none-match").map(str::trim);
        let ims = header_value(&req.headers, "if-modified-since");
        if let Some(inm_val) = inm {
            if cached
                .etag
                .as_deref()
                .is_some_and(|etag| inm_val == etag || inm_val == "*")
            {
                write_cached_not_modified(client, &cached, client_conn_hdr).await?;
                return Ok(client_wants_keep_alive);
            }
        } else if ims.is_none() {
            write_cached_http_response(client, &cached, is_head, client_conn_hdr).await?;
            return Ok(client_wants_keep_alive);
        }
    }

    let resolution = dns_uncloaker
        .resolve_for_container(&target_host, container_id.is_ephemeral())
        .await;

    let is_third_party =
        !site_host.is_empty() && is_third_party_host(&target_host, &site_host);
    let strip_yellowlist = preset.eff_yellowlist_cookie_strip
        && is_third_party
        && is_eff_yellowlist_domain(&target_host);

    // Build sanitized origin-form HTTP/1.1 request
    let mut path_and_query = effective_url.path().to_owned();
    if let Some(q) = effective_url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    // Apply Controllable Fingerprint Resistance outbound header sanitization (zero overhead at Level 0).
    let mut outbound_headers = req.headers;
    if fp_level != browser_core::FingerprintLevel::Level0Off {
        crate::fingerprint::FingerprintDefense::sanitize_request_headers(
            fp_level,
            &mut outbound_headers,
        );
    }

    let mut out_head = format!("{} {} HTTP/1.1\r\n", req.method, path_and_query);
    let mut has_host = false;
    for (k, v) in &outbound_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "sec-gpc"
                | "dnt"
        ) || (!is_ws_upgrade && lower == "upgrade")
        {
            continue;
        }
        if !is_ws_upgrade && preset.html_filtering && lower == "accept-encoding" {
            // Request plain identity encoding so lol_html can rewrite text/html directly.
            continue;
        }
        if strip_yellowlist && matches!(lower.as_str(), "cookie" | "referer") {
            continue;
        }
        if req.was_chunked && (lower == "transfer-encoding" || lower == "content-length") {
            continue;
        }
        if lower == "host" {
            has_host = true;
            if let Some(port) = effective_url.port() {
                out_head.push_str(&format!("Host: {target_host}:{port}\r\n"));
            } else {
                out_head.push_str(&format!("Host: {target_host}\r\n"));
            }
            continue;
        }
        out_head.push_str(&format!("{k}: {v}\r\n"));
    }

    if !has_host {
        if let Some(port) = effective_url.port() {
            out_head.push_str(&format!("Host: {target_host}:{port}\r\n"));
        } else {
            out_head.push_str(&format!("Host: {target_host}\r\n"));
        }
    }
    if req.was_chunked {
        out_head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    if preset.gpc_header {
        out_head.push_str("Sec-GPC: 1\r\n");
    }
    if preset.dnt_header {
        out_head.push_str("DNT: 1\r\n");
    }
    if !is_ws_upgrade && preset.html_filtering {
        out_head.push_str("Accept-Encoding: identity\r\n");
    }
    if is_ws_upgrade {
        out_head.push_str("Connection: Upgrade\r\n\r\n");
    } else {
        out_head.push_str("Connection: keep-alive\r\n\r\n");
    }

    let mut upstream = None;
    let mut from_pool = false;
    if !is_ws_upgrade
        && let Some(pooled) = state.pool.take(&container_id, &target_host, target_port)
    {
        upstream = Some(pooled);
        from_pool = true;
    }

    let (mut upstream, status_code, http_version, reason, mut resp_headers, mut leftover) = loop {
        let mut conn = match upstream.take() {
            Some(s) => s,
            None => {
                from_pool = false;
                match connect_upstream(&target_host, target_port, &resolution, state, &container_id)
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        let resp = format_upstream_connect_error(&err);
                        client.write_all(resp.as_bytes()).await?;
                        return Ok(false);
                    }
                }
            }
        };

        let write_ok = async {
            if req.body.is_empty() {
                conn.write_all(out_head.as_bytes()).await
            } else if req.body.len() <= 16 * 1024 {
                let mut combined = Vec::with_capacity(out_head.len() + req.body.len());
                combined.extend_from_slice(out_head.as_bytes());
                combined.extend_from_slice(&req.body);
                conn.write_all(&combined).await
            } else {
                conn.write_all(out_head.as_bytes()).await?;
                conn.write_all(&req.body).await
            }
        }
        .await;

        if write_ok.is_err() && from_pool {
            // Stale pooled socket closed by server; retry once on a fresh upstream socket.
            continue;
        }
        write_ok?;

        let mut resp_buf = Vec::with_capacity(4096);
        let mut sent_1xx = false;
        let mut interim_count = 0u8;
        let head_res = loop {
            match read_http_response_head_into(&mut conn, &mut resp_buf).await {
                Ok((code, version, reason, headers)) => {
                    if (100..200).contains(&code) && code != 101 {
                        interim_count = interim_count.saturating_add(1);
                        if interim_count > 8 {
                            return Err(anyhow::anyhow!(
                                "upstream sent too many 1xx informational responses"
                            ));
                        }
                        let mut info_head = format!("HTTP/1.1 {code} {reason}\r\n");
                        for (k, v) in &headers {
                            info_head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        info_head.push_str("\r\n");
                        client.write_all(info_head.as_bytes()).await?;
                        sent_1xx = true;
                        continue;
                    }
                    break Ok((code, version, reason, headers));
                }
                Err(_) if from_pool && !sent_1xx => {
                    break Err(());
                }
                Err(err) => return Err(err),
            }
        };

        match head_res {
            Ok((code, version, reason, headers)) => {
                break (conn, code, version, reason, headers, resp_buf);
            }
            Err(()) => {
                // Idle pooled connection was closed right as we wrote; retry with fresh socket.
                continue;
            }
        }
    };

    if strip_yellowlist {
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
    }

    if is_ws_upgrade && status_code == 101 {
        let mut upgrade_head = format!("HTTP/1.1 101 {reason}\r\n");
        for (k, v) in &resp_headers {
            upgrade_head.push_str(&format!("{k}: {v}\r\n"));
        }
        upgrade_head.push_str("\r\n");
        client.write_all(upgrade_head.as_bytes()).await?;
        if !leftover.is_empty() {
            client.write_all(&leftover).await?;
        }
        if !client_buf.is_empty() {
            let buffered = std::mem::take(client_buf);
            upstream.write_all(&buffered).await?;
        }
        let _ = tokio::io::copy_bidirectional_with_sizes(
            client,
            &mut upstream,
            CONNECT_TUNNEL_BUF_BYTES,
            CONNECT_TUNNEL_BUF_BYTES,
        )
        .await;
        return Ok(false);
    }

    let upstream_keep_alive = response_allows_keep_alive(http_version, &resp_headers);
    let has_body = !req.method.eq_ignore_ascii_case("HEAD")
        && status_code != 204
        && status_code != 304
        && !(100..200).contains(&status_code);
    let is_html = header_value(&resp_headers, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
    let is_uncompressed = header_value(&resp_headers, "content-encoding")
        .is_none_or(|ce| ce.trim().is_empty() || ce.eq_ignore_ascii_case("identity"));
    let has_resp_te = header_value(&resp_headers, "transfer-encoding").is_some();
    let is_chunked = header_value(&resp_headers, "transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));
    let (content_len, has_resp_cl, has_conflicting_resp_cl) =
        parse_content_length_headers(&resp_headers);
    let has_conflicting_framing = (has_resp_te && has_resp_cl) || has_conflicting_resp_cl;

    let mut exceeded_buffer_cap = false;
    if has_body
        && preset.html_filtering
        && is_html
        && is_uncompressed
        && content_len.is_none_or(|n| n <= MAX_BUFFERED_BODY_BYTES)
    {
        match read_full_http_body_bounded(
            &mut upstream,
            &resp_headers,
            leftover,
            MAX_BUFFERED_BODY_BYTES,
        )
        .await?
        {
            ReadBodyOutcome::Complete {
                body: mut resp_body,
                cleanly_framed,
            } => {
                if upstream_keep_alive && cleanly_framed && !has_conflicting_framing {
                    state
                        .pool
                        .put(&container_id, &target_host, target_port, upstream);
                }

                if !resp_body.is_empty() {
                    let (filtered, _stripped) = {
                        let guard = state
                            .broker
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.filter_html_for_context(
                            &effective_url,
                            &site_host,
                            &container_id,
                            &resp_body,
                            &[],
                        )
                    };
                    resp_body = filtered;
                }

                let html_client_ka = client_wants_keep_alive && !has_conflicting_framing;
                let html_conn_hdr = if html_client_ka { "keep-alive" } else { "close" };
                if let Some(key) = hot_cache_key
                    && !has_conflicting_framing
                    && cleanly_framed
                    && resp_body.len() <= HOT_CACHE_MAX_ENTRY_BYTES
                    && let Some(ttl) = compute_response_cache_ttl(status_code, &resp_headers)
                {
                    let cached = build_cached_response_entry(
                        status_code,
                        &reason,
                        &resp_headers,
                        resp_body.clone(),
                        ttl,
                    );
                    state.hot_cache.insert(key, cached);
                }
                let mut client_head = format!("HTTP/1.1 {status_code} {reason}\r\n");
                for (k, v) in resp_headers {
                    let lower = k.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "content-length" | "transfer-encoding" | "connection"
                    ) {
                        continue;
                    }
                    client_head.push_str(&format!("{k}: {v}\r\n"));
                }
                client_head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: {html_conn_hdr}\r\n\r\n",
                    resp_body.len()
                ));

                if resp_body.is_empty() {
                    client.write_all(client_head.as_bytes()).await?;
                } else if resp_body.len() <= 64 * 1024 {
                    let mut packet = client_head.into_bytes();
                    packet.extend_from_slice(&resp_body);
                    client.write_all(&packet).await?;
                } else {
                    client.write_all(client_head.as_bytes()).await?;
                    client.write_all(&resp_body).await?;
                }
                return Ok(html_client_ka);
            }
            ReadBodyOutcome::ExceededLimit(raw_prefix) => {
                // Body exceeded MAX_BUFFERED_BODY_BYTES; stream directly to the client in O(1) RAM.
                leftover = raw_prefix;
                exceeded_buffer_cap = true;
            }
        }
    }

    // Buffer & cache small RFC-fresh non-HTML responses (CSS/JS/SVG/fonts/etc.) in container-isolated RAM.
    if !exceeded_buffer_cap
        && let Some(key) = hot_cache_key
        && !has_conflicting_framing
        && !is_chunked
        && (!has_body || content_len.is_some_and(|n| n <= HOT_CACHE_MAX_ENTRY_BYTES))
        && let Some(ttl) = compute_response_cache_ttl(status_code, &resp_headers)
    {
        let body_outcome = if has_body {
            read_full_http_body_bounded(
                &mut upstream,
                &resp_headers,
                leftover,
                HOT_CACHE_MAX_ENTRY_BYTES,
            )
            .await?
        } else {
            let cleanly_framed = leftover.is_empty();
            ReadBodyOutcome::Complete {
                body: Vec::new(),
                cleanly_framed,
            }
        };
        match body_outcome {
            ReadBodyOutcome::Complete {
                body,
                cleanly_framed,
            } => {
                if upstream_keep_alive && cleanly_framed {
                    state
                        .pool
                        .put(&container_id, &target_host, target_port, upstream);
                }
                let cached =
                    build_cached_response_entry(status_code, &reason, &resp_headers, body, ttl);
                if cleanly_framed {
                    state.hot_cache.insert(key, cached.clone());
                }
                let client_ka = client_wants_keep_alive && cleanly_framed;
                let conn_hdr = if client_ka { "keep-alive" } else { "close" };
                write_cached_http_response(client, &cached, is_head, conn_hdr).await?;
                return Ok(client_ka);
            }
            ReadBodyOutcome::ExceededLimit(raw_prefix) => {
                leftover = raw_prefix;
            }
        }
    }

    // Stream non-HTML / unfiltered response directly without buffering entire body in RAM
    let client_can_keep_alive = client_wants_keep_alive
        && !has_conflicting_framing
        && (!has_body || is_chunked || content_len.is_some());
    let stream_conn_hdr = if client_can_keep_alive {
        "keep-alive"
    } else {
        "close"
    };
    let mut client_head = format!("HTTP/1.1 {status_code} {reason}\r\n");
    for (k, v) in &resp_headers {
        if k.eq_ignore_ascii_case("connection")
            || (is_chunked && k.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        client_head.push_str(&format!("{k}: {v}\r\n"));
    }
    client_head.push_str(&format!("Connection: {stream_conn_hdr}\r\n\r\n"));
    client.write_all(client_head.as_bytes()).await?;

    let cleanly_framed = if has_body {
        if is_chunked {
            stream_chunked_response_body(&mut upstream, client, leftover).await?
        } else if content_len.is_some() {
            stream_response_body(&mut upstream, client, leftover, content_len).await?
        } else {
            if !leftover.is_empty() {
                client.write_all(&leftover).await?;
            }
            let _ = tokio::io::copy(&mut upstream, client).await?;
            false
        }
    } else {
        leftover.is_empty()
    };

    if upstream_keep_alive && cleanly_framed && !has_conflicting_framing {
        state
            .pool
            .put(&container_id, &target_host, target_port, upstream);
    }

    Ok(client_can_keep_alive && cleanly_framed)
}

fn response_allows_keep_alive(http_version: u8, headers: &[(String, String)]) -> bool {
    let mut saw_keep_alive = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if token == "close" {
                    return false;
                }
                if token == "keep-alive" {
                    saw_keep_alive = true;
                }
            }
        }
    }
    if http_version == 0 {
        saw_keep_alive
    } else {
        true
    }
}

fn format_upstream_connect_error(err: &anyhow::Error) -> String {
    let err_str = err.to_string();
    if err_str.contains(CLOUD_METADATA_BLOCK_MARKER) {
        let msg = format!("403 Forbidden: {err_str}");
        format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             X-Privacy-Broker: blocked\r\n\
             X-Privacy-Block-Source: cloud-metadata-guard\r\n\r\n{msg}",
            msg.len()
        )
    } else {
        let msg = format!("502 Bad Gateway: {err_str}");
        format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        )
    }
}

/// Returns `true` when `ip` targets a cloud instance metadata endpoint (AWS/GCP/Azure/DigitalOcean
/// `169.254.0.0/16` link-local range including `169.254.169.254` & `169.254.170.2`, Alibaba Cloud
/// `100.100.100.200`, AWS IPv6 IMDS `fd00:ec2::254`, or their IPv4-mapped/compatible IPv6 forms).
/// Loopback (`127.0.0.1` / `::1`) remains permitted for local development and test fixtures.
#[must_use]
pub fn is_blocked_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == Ipv4Addr::new(100, 100, 100, 200),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_cloud_metadata_ip(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4()
                && !v6.is_loopback()
                && !v6.is_unspecified()
            {
                return is_blocked_cloud_metadata_ip(IpAddr::V4(compat));
            }
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

async fn connect_upstream(
    host: &str,
    port: u16,
    resolution: &DnsResolution,
    state: &ProxyState,
    container_id: &ContainerId,
) -> Result<TcpStream> {
    let mut ips = resolution.ips.clone();
    if ips.is_empty() {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            ips.push(ip);
        } else {
            let resolved = tokio::net::lookup_host((host, port))
                .await
                .with_context(|| format!("failed to resolve upstream host {host}:{port}"))?;
            for addr in resolved {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
        }
    }

    if ips.is_empty() {
        bail!("failed to resolve upstream host {host}:{port}");
    }

    // Network-layer SSRF guard: reject before dialing if any candidate IP targets a cloud metadata
    // endpoint (including DNS-rebinding multi-record answers and IPv4-mapped IPv6 addresses).
    for &ip in &ips {
        if is_blocked_cloud_metadata_ip(ip) {
            bail!("{CLOUD_METADATA_BLOCK_MARKER} {ip} for host '{host}'");
        }
    }

    if ips.len() == 1 {
        let addr = SocketAddr::new(ips[0], port);
        let stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow::anyhow!("timed out connecting upstream {addr}"))?
            .with_context(|| format!("failed to connect upstream {addr}"))?;
        let _ = stream.set_nodelay(true);
        state
            .affinity
            .record(container_id, host, IpFamily::from_ip(addr.ip()));
        return Ok(stream);
    }

    let preferred = state.affinity.get(container_id, host);
    let ordered_addrs = interleave_socket_addrs(&ips, port, preferred);
    let (stream, winning_addr) =
        connect_happy_eyeballs(&ordered_addrs, UPSTREAM_CONNECT_TIMEOUT).await?;
    state
        .affinity
        .record(container_id, host, IpFamily::from_ip(winning_addr.ip()));
    Ok(stream)
}

/// Orders `ips` per RFC 8305 §4, interleaving address families starting with `preferred`
/// (or IPv6 first per RFC 8305 when no preference is cached).
#[must_use]
pub fn interleave_socket_addrs(
    ips: &[IpAddr],
    port: u16,
    preferred: Option<IpFamily>,
) -> Vec<SocketAddr> {
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    for &ip in ips {
        match ip {
            IpAddr::V6(_) if !v6.contains(&ip) => v6.push_back(ip),
            IpAddr::V4(_) if !v4.contains(&ip) => v4.push_back(ip),
            _ => {}
        }
    }

    let prefer_v4 = preferred == Some(IpFamily::V4);
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut take_v4 = prefer_v4;
    while !v6.is_empty() || !v4.is_empty() {
        if take_v4 {
            if let Some(ip) = v4.pop_front() {
                ordered.push(SocketAddr::new(ip, port));
            } else if let Some(ip) = v6.pop_front() {
                ordered.push(SocketAddr::new(ip, port));
            }
        } else if let Some(ip) = v6.pop_front() {
            ordered.push(SocketAddr::new(ip, port));
        } else if let Some(ip) = v4.pop_front() {
            ordered.push(SocketAddr::new(ip, port));
        }
        take_v4 = !take_v4;
    }
    ordered
}

/// Races TCP connection attempts across `addrs` following RFC 8305 Happy Eyeballs:
/// - Starts attempt #0 immediately;
/// - Staggers subsequent attempts by `250ms` (or immediately if an active attempt fails early);
/// - Cancels all losing connection attempts on first success and enables `TCP_NODELAY`.
pub async fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr)> {
    connect_happy_eyeballs_with_delay(addrs, timeout, HAPPY_EYEBALLS_DELAY).await
}

async fn connect_happy_eyeballs_with_delay(
    addrs: &[SocketAddr],
    timeout: Duration,
    stagger_delay: Duration,
) -> Result<(TcpStream, SocketAddr)> {
    if addrs.is_empty() {
        bail!("no candidate socket addresses for Happy Eyeballs");
    }

    let mut pending: JoinSet<(SocketAddr, std::io::Result<TcpStream>)> = JoinSet::new();
    let mut next_idx: usize = 0;

    let first_addr = addrs[next_idx];
    next_idx += 1;
    pending.spawn(async move { (first_addr, TcpStream::connect(first_addr).await) });

    let overall_sleep = tokio::time::sleep(timeout);
    tokio::pin!(overall_sleep);

    let stagger_sleep = tokio::time::sleep(stagger_delay);
    tokio::pin!(stagger_sleep);

    let mut last_err: Option<anyhow::Error> = None;

    while !pending.is_empty() || next_idx < addrs.len() {
        if pending.is_empty() && next_idx < addrs.len() {
            let addr = addrs[next_idx];
            next_idx += 1;
            pending.spawn(async move { (addr, TcpStream::connect(addr).await) });
            stagger_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + stagger_delay);
        }

        tokio::select! {
            biased;
            joined = pending.join_next(), if !pending.is_empty() => {
                match joined {
                    Some(Ok((addr, Ok(stream)))) => {
                        let _ = stream.set_nodelay(true);
                        pending.abort_all();
                        return Ok((stream, addr));
                    }
                    Some(Ok((addr, Err(err)))) => {
                        last_err = Some(
                            anyhow::Error::new(err)
                                .context(format!("failed to connect upstream {addr}")),
                        );
                        // RFC 8305 §5: If an attempt fails before the stagger timer expires,
                        // start the next candidate immediately.
                        if next_idx < addrs.len() {
                            let next_addr = addrs[next_idx];
                            next_idx += 1;
                            pending.spawn(async move {
                                (next_addr, TcpStream::connect(next_addr).await)
                            });
                            stagger_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + stagger_delay);
                        }
                    }
                    Some(Err(join_err)) => {
                        last_err = Some(anyhow::anyhow!("connect task aborted: {join_err}"));
                    }
                    None => {}
                }
            }
            _ = &mut stagger_sleep, if next_idx < addrs.len() => {
                let next_addr = addrs[next_idx];
                next_idx += 1;
                pending.spawn(async move { (next_addr, TcpStream::connect(next_addr).await) });
                stagger_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + stagger_delay);
            }
            _ = &mut overall_sleep => {
                pending.abort_all();
                return Err(last_err.unwrap_or_else(|| {
                    anyhow::anyhow!("timed out connecting upstream via Happy Eyeballs")
                }));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all upstream Happy Eyeballs attempts failed")))
}

fn etld_plus_one(host: &str) -> String {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return String::new();
    }
    let unbracketed = normalized.trim_matches(['[', ']']);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return unbracketed.to_owned();
    }
    let parts: Vec<&str> = unbracketed.split('.').collect();
    if parts.len() <= 2 {
        return unbracketed.to_owned();
    }
    let last_two_len = parts[parts.len() - 1].len() + parts[parts.len() - 2].len() + 1;
    let second_last = parts[parts.len() - 2];
    let last = parts[parts.len() - 1];
    if matches!(second_last, "co" | "org" | "net" | "com" | "edu" | "gov")
        && last.len() == 2
        && parts.len() >= 3
    {
        let len3 = parts[parts.len() - 3].len() + 1 + last_two_len;
        return unbracketed[unbracketed.len() - len3..].to_owned();
    }
    unbracketed[unbracketed.len() - last_two_len..].to_owned()
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Option<ParsedHttpRequest>> {
    let head_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP request headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let mut chunk = [0u8; 2048];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(anyhow::Error::new(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF while reading HTTP request headers",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers_buf);
    let status = parsed
        .parse(&buf[..head_end])
        .context("malformed HTTP request")?;
    if !status.is_complete() {
        bail!("incomplete HTTP request headers");
    }

    let method = parsed.method.unwrap_or("GET").to_owned();
    let target = parsed.path.unwrap_or("/").to_owned();
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();

    // RFC 9112 §6.3 framing validation:
    // - Reject Transfer-Encoding + Content-Length present together.
    // - Reject multiple differing or invalid Content-Length headers.
    let mut te_tokens: Vec<String> = Vec::new();
    for (_, v) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        for part in v.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                te_tokens.push(trimmed);
            }
        }
    }
    let has_te = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));

    let mut cl_values: Vec<usize> = Vec::new();
    for (_, v) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        for part in v.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                bail!("empty Content-Length in HTTP request");
            }
            let parsed_len = trimmed
                .parse::<usize>()
                .context("invalid Content-Length in HTTP request")?;
            cl_values.push(parsed_len);
        }
    }

    if has_te && !cl_values.is_empty() {
        bail!("conflicting Transfer-Encoding and Content-Length in HTTP request");
    }
    if cl_values.windows(2).any(|w| w[0] != w[1]) {
        bail!("conflicting multiple Content-Length headers in HTTP request");
    }

    // Consume only the request header block; keep any trailing body + pipelined bytes in `buf`.
    buf.drain(..head_end);

    let (body, was_chunked) = if has_te {
        if te_tokens.last().map(String::as_str) != Some("chunked")
            || te_tokens.iter().filter(|t| t.as_str() == "chunked").count() != 1
        {
            bail!("unsupported Transfer-Encoding in HTTP request");
        }
        let decoded = read_chunked_request_body(stream, buf).await?;
        (decoded, true)
    } else if let Some(&content_len) = cl_values.first() {
        if content_len > MAX_BUFFERED_BODY_BYTES {
            bail!(
                "HTTP request Content-Length {content_len} {REQUEST_BODY_TOO_LARGE_MARKER} ({MAX_BUFFERED_BODY_BYTES} bytes)"
            );
        }
        while buf.len() < content_len {
            let mut chunk = vec![0u8; (content_len - buf.len()).min(8192)];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(anyhow::Error::new(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading HTTP request body",
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body: Vec<u8> = buf.drain(..content_len).collect();
        (body, false)
    } else {
        (Vec::new(), false)
    };

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
        was_chunked,
    }))
}

async fn read_chunked_request_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    // Allow modest framing overhead on top of MAX_BUFFERED_BODY_BYTES for chunk headers & trailers.
    let max_wire_bytes = MAX_BUFFERED_BODY_BYTES.saturating_add(256 * 1024);
    loop {
        if let Some((decoded, consumed)) =
            try_decode_chunked_with_len_capped(buf, MAX_BUFFERED_BODY_BYTES)?
        {
            buf.drain(..consumed);
            return Ok(decoded);
        }
        if buf.len() > max_wire_bytes {
            bail!(
                "chunked HTTP request body {REQUEST_BODY_TOO_LARGE_MARKER} ({MAX_BUFFERED_BODY_BYTES} bytes)"
            );
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(anyhow::Error::new(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF while reading chunked HTTP request body",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_http_response_head_into(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<(u16, u8, String, Vec<(String, String)>)> {
    let head_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("upstream HTTP response headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("upstream closed connection before sending headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers_buf);
    let status = parsed
        .parse(&buf[..head_end])
        .context("malformed upstream HTTP response")?;
    if !status.is_complete() {
        bail!("incomplete upstream HTTP response headers");
    }

    let code = parsed.code.unwrap_or(200);
    let version = parsed.version.unwrap_or(1);
    let reason = parsed.reason.unwrap_or("OK").to_owned();
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();

    buf.drain(..head_end);
    Ok((code, version, reason, headers))
}

fn parse_content_length_headers(headers: &[(String, String)]) -> (Option<usize>, bool, bool) {
    let mut has_cl = false;
    let mut conflicting = false;
    let mut parsed_val: Option<usize> = None;
    for (_, raw) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        has_cl = true;
        for part in raw.split(',') {
            match part.trim().parse::<usize>() {
                Ok(n) => match parsed_val {
                    None => parsed_val = Some(n),
                    Some(prev) if prev != n => conflicting = true,
                    Some(_) => {}
                },
                Err(_) => conflicting = true,
            }
        }
    }
    if conflicting {
        (None, has_cl, true)
    } else {
        (parsed_val, has_cl, false)
    }
}

enum ReadBodyOutcome {
    Complete {
        body: Vec<u8>,
        cleanly_framed: bool,
    },
    ExceededLimit(Vec<u8>),
}

async fn read_full_http_body_bounded(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    mut raw_body: Vec<u8>,
    max_bytes: usize,
) -> Result<ReadBodyOutcome> {
    let is_chunked = header_value(headers, "transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));

    if is_chunked {
        let max_wire_bytes = max_bytes.saturating_add(256 * 1024);
        loop {
            match try_decode_chunked_with_len_capped(&raw_body, max_bytes) {
                Ok(Some((decoded, _))) => {
                    return Ok(ReadBodyOutcome::Complete {
                        body: decoded,
                        cleanly_framed: true,
                    });
                }
                Ok(None) => {}
                Err(err) if err.to_string().contains(REQUEST_BODY_TOO_LARGE_MARKER) => {
                    return Ok(ReadBodyOutcome::ExceededLimit(raw_body));
                }
                Err(err) => return Err(err),
            }
            if raw_body.len() > max_wire_bytes {
                return Ok(ReadBodyOutcome::ExceededLimit(raw_body));
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&chunk[..n]);
        }
        match try_decode_chunked_with_len_capped(&raw_body, max_bytes) {
            Ok(Some((decoded, _))) => Ok(ReadBodyOutcome::Complete {
                body: decoded,
                cleanly_framed: true,
            }),
            Ok(None) => Ok(ReadBodyOutcome::Complete {
                body: raw_body,
                cleanly_framed: false,
            }),
            Err(err) if err.to_string().contains(REQUEST_BODY_TOO_LARGE_MARKER) => {
                Ok(ReadBodyOutcome::ExceededLimit(raw_body))
            }
            Err(err) => Err(err),
        }
    } else if let Some(content_len) =
        header_value(headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok())
    {
        if content_len > max_bytes {
            return Ok(ReadBodyOutcome::ExceededLimit(raw_body));
        }
        let mut eof = false;
        while raw_body.len() < content_len {
            let mut chunk = vec![0u8; (content_len - raw_body.len()).min(8192)];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                eof = true;
                break;
            }
            raw_body.extend_from_slice(&chunk[..n]);
        }
        let exact = !eof && raw_body.len() == content_len;
        raw_body.truncate(content_len);
        Ok(ReadBodyOutcome::Complete {
            body: raw_body,
            cleanly_framed: exact,
        })
    } else {
        if raw_body.len() > max_bytes {
            return Ok(ReadBodyOutcome::ExceededLimit(raw_body));
        }
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&chunk[..n]);
            if raw_body.len() > max_bytes {
                return Ok(ReadBodyOutcome::ExceededLimit(raw_body));
            }
        }
        Ok(ReadBodyOutcome::Complete {
            body: raw_body,
            cleanly_framed: false,
        })
    }
}

async fn stream_response_body(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    leftover: Vec<u8>,
    content_len: Option<usize>,
) -> Result<bool> {
    if let Some(expected) = content_len {
        let mut remaining = expected;
        if !leftover.is_empty() && remaining > 0 {
            let to_write = leftover.len().min(remaining);
            client.write_all(&leftover[..to_write]).await?;
            remaining -= to_write;
        }
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = upstream.read(&mut buf[..to_read]).await?;
            if n == 0 {
                return Ok(false);
            }
            client.write_all(&buf[..n]).await?;
            remaining -= n;
        }
        return Ok(leftover.len() <= expected);
    }

    if !leftover.is_empty() {
        client.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy(upstream, client).await?;
    Ok(false)
}

async fn stream_chunked_response_body(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    mut buf: Vec<u8>,
) -> Result<bool> {
    loop {
        let crlf_pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                if pos > MAX_CHUNK_LINE_BYTES {
                    bail!("upstream chunk size line exceeds {MAX_CHUNK_LINE_BYTES} bytes");
                }
                break pos;
            }
            if buf.len() > MAX_CHUNK_LINE_BYTES {
                bail!("upstream chunk size line exceeds {MAX_CHUNK_LINE_BYTES} bytes");
            }
            let mut tmp = [0u8; 4096];
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                if !buf.is_empty() {
                    client.write_all(&buf).await?;
                }
                return Ok(false);
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..crlf_pos])
            .context("non-UTF8 upstream chunk size line")?;
        let size_hex = size_line
            .split(';')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("empty upstream chunk size")?;
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid upstream chunk size '{size_hex}'"))?;

        let size_line_end = crlf_pos
            .checked_add(2)
            .context("upstream chunk header offset overflow")?;
        // Ensure chunk_size + 2 cannot overflow usize.
        let _ = chunk_size
            .checked_add(2)
            .and_then(|v| v.checked_add(size_line_end))
            .context("upstream chunk size arithmetic overflow")?;

        if chunk_size == 0 {
            // Drain empty terminator `\r\n` or optional trailers + `\r\n\r\n` with bounded RAM.
            let trailer_start = crlf_pos;
            let end_offset = loop {
                let trailer_slice = &buf[trailer_start..];
                if let Some(rel_end) = find_header_end(trailer_slice) {
                    break trailer_start
                        .checked_add(rel_end)
                        .context("upstream chunk trailer offset overflow")?;
                }
                if trailer_slice.len() > MAX_TRAILER_BYTES {
                    bail!("upstream chunk trailers exceed {MAX_TRAILER_BYTES} bytes");
                }
                let mut tmp = [0u8; 1024];
                let n = upstream.read(&mut tmp).await?;
                if n == 0 {
                    if !buf.is_empty() {
                        client.write_all(&buf).await?;
                    }
                    return Ok(false);
                }
                buf.extend_from_slice(&tmp[..n]);
            };
            client.write_all(&buf[..end_offset]).await?;
            return Ok(end_offset == buf.len());
        }

        // Write chunk header line and stream chunk payload in O(1) memory (<= 16 KiB buffer).
        client.write_all(&buf[..size_line_end]).await?;
        buf.drain(..size_line_end);

        let mut remaining = chunk_size;
        if !buf.is_empty() && remaining > 0 {
            let to_write = buf.len().min(remaining);
            client.write_all(&buf[..to_write]).await?;
            buf.drain(..to_write);
            remaining -= to_write;
        }
        let mut io_buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(io_buf.len());
            let n = upstream.read(&mut io_buf[..to_read]).await?;
            if n == 0 {
                return Ok(false);
            }
            client.write_all(&io_buf[..n]).await?;
            remaining -= n;
        }

        // Ensure trailing `\r\n` framing bytes are present before continuing or pooling.
        while buf.len() < 2 {
            let mut tmp = [0u8; 1024];
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                if !buf.is_empty() {
                    client.write_all(&buf).await?;
                }
                return Ok(false);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            bail!("missing CRLF after upstream chunk payload");
        }
        client.write_all(b"\r\n").await?;
        buf.drain(..2);
    }
}

fn try_decode_chunked_with_len_capped(
    data: &[u8],
    max_decoded_bytes: usize,
) -> Result<Option<(Vec<u8>, usize)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            if data.len().saturating_sub(pos) > MAX_CHUNK_LINE_BYTES {
                bail!("chunk size line exceeds {MAX_CHUNK_LINE_BYTES} bytes");
            }
            return Ok(None);
        };
        if rel_crlf > MAX_CHUNK_LINE_BYTES {
            bail!("chunk size line exceeds {MAX_CHUNK_LINE_BYTES} bytes");
        }
        let line_end = pos
            .checked_add(rel_crlf)
            .context("chunk size line offset overflow")?;
        let line = std::str::from_utf8(&data[pos..line_end]).context("non-UTF8 chunk size line")?;
        let size_hex = line
            .split(';')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("missing chunk size")?;
        let size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid chunk size '{size_hex}'"))?;
        let payload_start = line_end
            .checked_add(2)
            .context("chunk header offset overflow")?;
        if size == 0 {
            let trailer_slice = &data[line_end..];
            let Some(trailers_end) = find_header_end(trailer_slice) else {
                if trailer_slice.len() > MAX_TRAILER_BYTES {
                    bail!("chunked trailers exceed {MAX_TRAILER_BYTES} bytes");
                }
                return Ok(None);
            };
            let consumed = line_end
                .checked_add(trailers_end)
                .context("chunk trailer offset overflow")?;
            return Ok(Some((out, consumed)));
        }
        let new_decoded_len = out
            .len()
            .checked_add(size)
            .context("decoded chunked body length overflow")?;
        if new_decoded_len > max_decoded_bytes {
            bail!(
                "decoded chunked body ({new_decoded_len} bytes) {REQUEST_BODY_TOO_LARGE_MARKER} ({max_decoded_bytes} bytes)"
            );
        }
        let payload_end = payload_start
            .checked_add(size)
            .context("chunk payload end overflow")?;
        let chunk_end = payload_end
            .checked_add(2)
            .context("chunk framing end overflow")?;
        if chunk_end > data.len() {
            return Ok(None);
        }
        if &data[payload_end..chunk_end] != b"\r\n" {
            bail!("missing CRLF after chunk payload");
        }
        out.extend_from_slice(&data[payload_start..payload_end]);
        pos = chunk_end;
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn parse_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("empty CONNECT target");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            bail!("unclosed IPv6 bracket in CONNECT target: {target}");
        };
        let addr = addr.trim();
        if addr.is_empty() || addr.chars().any(char::is_whitespace) {
            bail!("invalid IPv6 host in CONNECT target: {target}");
        }
        if after.is_empty() {
            return Ok((addr.to_owned(), default_port));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            bail!("invalid port delimiter after IPv6 host: {target}");
        };
        let port = port_str
            .parse::<u16>()
            .context("invalid port in IPv6 CONNECT target")?;
        if port == 0 {
            bail!("port 0 is invalid in CONNECT target: {target}");
        }
        return Ok((addr.to_owned(), port));
    }
    if trimmed.contains('[') || trimmed.contains(']') || trimmed.chars().any(char::is_whitespace) {
        bail!("malformed CONNECT target: {target}");
    }
    if let Some((h, p)) = trimmed.split_once(':') {
        if h.is_empty() || p.contains(':') {
            bail!("invalid host:port in CONNECT target: {target}");
        }
        let port = p
            .parse::<u16>()
            .context("invalid port in CONNECT target")?;
        if port == 0 {
            bail!("port 0 is invalid in CONNECT target: {target}");
        }
        return Ok((h.to_owned(), port));
    }
    Ok((trimmed.to_owned(), default_port))
}

fn build_request_url(target: &str, headers: &[(String, String)]) -> Result<String> {
    if target.starts_with("http://") || target.starts_with("https://") {
        return Ok(target.to_owned());
    }
    let host = header_value(headers, "host").context("missing Host header in HTTP request")?;
    let path = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    Ok(format!("http://{host}{path}"))
}

fn infer_resource_kind(headers: &[(String, String)], url: &Url) -> ResourceKind {
    if header_value(headers, "upgrade")
        .is_some_and(|v| v.to_ascii_lowercase().contains("websocket"))
    {
        return ResourceKind::WebSocket;
    }
    if let Some(dest) = header_value(headers, "sec-fetch-dest") {
        return match dest.to_ascii_lowercase().as_str() {
            "document" => ResourceKind::Document,
            "iframe" | "frame" => ResourceKind::Subdocument,
            "script" => ResourceKind::Script,
            "style" => ResourceKind::Stylesheet,
            "image" => ResourceKind::Image,
            "font" => ResourceKind::Font,
            "audio" | "video" => ResourceKind::Media,
            _ => ResourceKind::Other,
        };
    }
    let path_lower = url.path().to_ascii_lowercase();
    if path_lower.ends_with(".js") {
        ResourceKind::Script
    } else if path_lower.ends_with(".css") {
        ResourceKind::Stylesheet
    } else if path_lower.ends_with(".png")
        || path_lower.ends_with(".jpg")
        || path_lower.ends_with(".gif")
        || path_lower.ends_with(".svg")
    {
        ResourceKind::Image
    } else if header_value(headers, "accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"))
    {
        ResourceKind::Document
    } else {
        ResourceKind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsUncloaker, MockDnsLookup};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn connect_upstream_races_happy_eyeballs_quickly_on_unreachable_ipv6() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let port = listener.local_addr().expect("local_addr").port();

        let broker = Arc::new(RwLock::new(PrivacyBroker::default()));
        let proxy = PrivacyBrokerProxy::new(broker, Handle::current());
        let container_id = ContainerId::default_container();

        // Put an IPv6 address (which is unreachable/refused on this IPv4-only listener) BEFORE IPv4 localhost.
        let resolution = DnsResolution {
            chain: vec!["www.youtube.com".to_owned()],
            ips: vec![IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)],
            cycle_detected: false,
            from_cache: false,
        };

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let started = Instant::now();
        let stream = connect_upstream("www.youtube.com", port, &resolution, &proxy.state, &container_id)
            .await
            .expect("connect_upstream should race and connect via IPv4");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(400),
            "Happy Eyeballs took {elapsed:?}, expected <400ms"
        );
        assert_eq!(stream.peer_addr().expect("peer_addr").port(), port);
        assert_eq!(
            proxy.state.affinity.get(&container_id, "rr3---sn-test.googlevideo.com"),
            Some(IpFamily::V4),
            "winning YouTube V4 affinity must carry over to googlevideo.com"
        );
        accept_task
            .await
            .expect("accept task joined")
            .expect("accepted connection");
    }

    #[tokio::test]
    async fn happy_eyeballs_stagger_recovers_from_blackholed_first_address_under_400ms() {
        // Reserve a port on IPv4 localhost for the fast second candidate, and simulate a stalled
        // first candidate by passing a non-routable TEST-NET-1 IP (192.0.2.1) or unbound IPv6
        // using connect_happy_eyeballs_with_delay.
        let fast_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind fast listener");
        let fast_port = fast_listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move { fast_listener.accept().await });

        // First candidate: TEST-NET-1 blackhole (SYN stalls, does not fail immediately),
        // Second candidate: 127.0.0.1:fast_port (succeeds immediately once staggered at 250ms).
        let addrs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 65534),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fast_port),
        ];

        let started = Instant::now();
        let (stream, winner) =
            connect_happy_eyeballs(&addrs, Duration::from_secs(5))
                .await
                .expect("Happy Eyeballs must connect to fast candidate");
        let elapsed = started.elapsed();

        assert_eq!(winner.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(winner.port(), fast_port);
        assert!(stream.nodelay().unwrap_or(false), "TCP_NODELAY should be enabled");
        assert!(
            elapsed < Duration::from_millis(400),
            "Happy Eyeballs stagger took {elapsed:?}, expected <400ms (must not wait 5s timeout)"
        );
        accept_task.await.unwrap().unwrap();
    }

    #[test]
    fn interleave_socket_addrs_obeys_preference_and_rfc8305_default() {
        let v4_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let v4_b = IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1));
        let v6_a = IpAddr::V6("2606:4700:4700::1111".parse().unwrap());
        let v6_b = IpAddr::V6("2606:4700:4700::1001".parse().unwrap());

        let default_order = interleave_socket_addrs(&[v4_a, v4_b, v6_a, v6_b], 443, None);
        assert_eq!(
            default_order.into_iter().map(|s| s.ip()).collect::<Vec<_>>(),
            vec![v6_a, v4_a, v6_b, v4_b]
        );

        let v4_preferred =
            interleave_socket_addrs(&[v6_a, v6_b, v4_a, v4_b], 443, Some(IpFamily::V4));
        assert_eq!(
            v4_preferred.into_iter().map(|s| s.ip()).collect::<Vec<_>>(),
            vec![v4_a, v6_a, v4_b, v6_b]
        );
    }

    #[tokio::test]
    async fn upstream_http_pool_reuses_keep_alive_connections_bounded_to_16() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let accepted_tcp_conns = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&accepted_tcp_conns);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                counter_clone.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("pool.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        // Issue 5 sequential requests; keep-alive pooling should reuse 1 TCP connection.
        for i in 0..5 {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "GET http://pool.example.test:{}/item/{i} HTTP/1.1\r\nHost: pool.example.test:{}\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let s = String::from_utf8_lossy(&resp);
            assert!(s.starts_with("HTTP/1.1 200 OK"), "unexpected resp: {s}");
            assert!(s.ends_with("ok"));
        }

        assert_eq!(
            accepted_tcp_conns.load(Ordering::Relaxed),
            1,
            "sequential HTTP/1.1 requests should reuse the pooled keep-alive socket"
        );
        assert_eq!(
            proxy.state.pool.idle_count(
                &ContainerId::default_container(),
                "pool.example.test",
                origin_addr.port()
            ),
            1
        );

        // Verify pool cap <= POOL_MAX_IDLE_PER_HOST per host even if 20 connections are returned.
        for _ in 0..20 {
            let s = TcpStream::connect(origin_addr).await.unwrap();
            proxy.state.pool.put(
                &ContainerId::default_container(),
                "cap.example.test",
                origin_addr.port(),
                s,
            );
        }
        assert_eq!(
            proxy.state.pool.idle_count(
                &ContainerId::default_container(),
                "cap.example.test",
                origin_addr.port()
            ),
            POOL_MAX_IDLE_PER_HOST
        );

        // Verify client-side HTTP/1.1 keep-alive reuse when client sends `Connection: keep-alive`.
        let mut ka_client = TcpStream::connect(proxy_addr).await.unwrap();
        let req1 = format!(
            "GET http://pool.example.test:{}/ka1 HTTP/1.1\r\nHost: pool.example.test:{}\r\nConnection: keep-alive\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        ka_client.write_all(req1.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n1 = ka_client.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n1]).contains("200 OK"));

        let req2 = format!(
            "GET http://pool.example.test:{}/ka2 HTTP/1.1\r\nHost: pool.example.test:{}\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        ka_client.write_all(req2.as_bytes()).await.unwrap();
        let mut tail = Vec::new();
        ka_client.read_to_end(&mut tail).await.unwrap();
        assert!(String::from_utf8_lossy(&tail).ends_with("ok"));

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn upstream_100_continue_followed_by_200_ok_reuses_pool() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                accepted_clone.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        let resp = concat!(
                            "HTTP/1.1 100 Continue\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("continue.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        for i in 0..2 {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "POST http://continue.example.test:{}/upload/{i} HTTP/1.1\r\nHost: continue.example.test:{}\r\nContent-Length: 4\r\n\r\nping",
                origin_addr.port(),
                origin_addr.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let s = String::from_utf8_lossy(&resp);
            assert!(s.contains("HTTP/1.1 100 Continue"), "missing 100 Continue: {s}");
            assert!(s.contains("HTTP/1.1 200 OK"), "missing final 200 OK: {s}");
            assert!(s.ends_with("ok"), "missing final body: {s}");
        }

        assert_eq!(accepted.load(Ordering::Relaxed), 1);
        assert_eq!(
            proxy.state.pool.idle_count(
                &ContainerId::default_container(),
                "continue.example.test",
                origin_addr.port()
            ),
            1
        );
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn streaming_chunked_overrides_conflicting_content_length_without_pooling() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = origin.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/plain\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Content-Length: 999\r\n",
                    "\r\n",
                    "5\r\nhello\r\n0\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("chunked.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://chunked.example.test:{}/data HTTP/1.1\r\nHost: chunked.example.test:{}\r\nConnection: keep-alive\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut resp))
            .await
            .expect("must finish chunked response without waiting for 999 Content-Length")
            .unwrap();
        let s = String::from_utf8_lossy(&resp);
        assert!(s.contains("Transfer-Encoding: chunked"));
        assert!(!s.contains("Content-Length: 999"));
        assert!(s.contains("5\r\nhello\r\n0\r\n\r\n"));
        assert_eq!(
            proxy.state.pool.idle_count(
                &ContainerId::default_container(),
                "chunked.example.test",
                origin_addr.port()
            ),
            0,
            "conflicting framing must not return upstream socket to pool"
        );
        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn rejects_malformed_smuggled_requests_and_preserves_pipelined_keepalive() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        hits.fetch_add(1, Ordering::Relaxed);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let body = if req_str.contains("hello") { "r1" } else { "r2" };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("smuggle.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (_proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        // 1. Conflicting Transfer-Encoding + Content-Length -> 400 Bad Request, never hits upstream.
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let bad1 = format!(
            "POST http://smuggle.example.test:{}/ HTTP/1.1\r\nHost: smuggle.example.test:{}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        c1.write_all(bad1.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 400 Bad Request"));

        // 2. Conflicting duplicate Content-Length -> 400 Bad Request.
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let bad2 = format!(
            "POST http://smuggle.example.test:{}/ HTTP/1.1\r\nHost: smuggle.example.test:{}\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\nhello",
            origin_addr.port(),
            origin_addr.port()
        );
        c2.write_all(bad2.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).starts_with("HTTP/1.1 400 Bad Request"));

        // 3. Truncated body on EOF -> 400 Bad Request, never forwards truncated body upstream.
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        let bad3 = format!(
            "POST http://smuggle.example.test:{}/ HTTP/1.1\r\nHost: smuggle.example.test:{}\r\nContent-Length: 10\r\n\r\nabcd",
            origin_addr.port(),
            origin_addr.port()
        );
        c3.write_all(bad3.as_bytes()).await.unwrap();
        c3.shutdown().await.unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 400 Bad Request"));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 0);

        // 4. Pipelined keep-alive + Connection: close precedence over Proxy-Connection: keep-alive.
        let mut c4 = TcpStream::connect(proxy_addr).await.unwrap();
        let pipelined = format!(
            concat!(
                "POST http://smuggle.example.test:{}/p1 HTTP/1.1\r\nHost: smuggle.example.test:{}\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhello",
                "GET http://smuggle.example.test:{}/p2 HTTP/1.1\r\nHost: smuggle.example.test:{}\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n"
            ),
            origin_addr.port(),
            origin_addr.port(),
            origin_addr.port(),
            origin_addr.port()
        );
        c4.write_all(pipelined.as_bytes()).await.unwrap();
        let mut r4 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), c4.read_to_end(&mut r4))
            .await
            .expect("Connection: close must override Proxy-Connection: keep-alive")
            .unwrap();
        let s4 = String::from_utf8_lossy(&r4);
        assert!(s4.contains("r1") && s4.contains("r2"), "pipelined replies missing: {s4}");

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn hot_cache_serves_cached_response_and_304_without_second_upstream_hit() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if sock.read(&mut buf).await.unwrap_or(0) > 0 {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let body = "<html><body><h1>Cached Page</h1></body></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: public, max-age=300\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("cache.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        let req_str = format!(
            "GET http://cache.example.test:{}/bench.html HTTP/1.1\r\nHost: cache.example.test:{}\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );

        // Request 1: cache miss -> hits origin.
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(req_str.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1).contains("Cached Page"));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

        // Request 2: cache hit -> zero additional origin hits.
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(req_str.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        c2.read_to_end(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2).contains("Cached Page"));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);
        assert_eq!(proxy.hot_cache_stats().0, 1);

        // Request 3: matching If-None-Match -> served 304 directly from RAM.
        let cond_req = format!(
            "GET http://cache.example.test:{}/bench.html HTTP/1.1\r\nHost: cache.example.test:{}\r\nIf-None-Match: \"v1\"\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        c3.write_all(cond_req.as_bytes()).await.unwrap();
        let mut r3 = Vec::new();
        c3.read_to_end(&mut r3).await.unwrap();
        assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 304 Not Modified"));
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 1);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn hot_cache_respects_no_store_set_cookie_ephemeral_and_container_isolation() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let count = hits.fetch_add(1, Ordering::Relaxed) + 1;
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.contains("/no-store") {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhit{count}"
                        )
                    } else if req.contains("/cookie") {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=300\r\nSet-Cookie: sid={count}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nhit{count}"
                        )
                    } else {
                        let body = format!("gen-{count}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("iso.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let broker = Arc::new(RwLock::new(broker));

        let (proxy, _default_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(Arc::clone(&broker))
                .await
                .unwrap();

        let port_a = proxy
            .bind_container_port(ContainerId::new("work"))
            .await
            .unwrap();
        let port_b = proxy
            .bind_container_port(ContainerId::new("personal"))
            .await
            .unwrap();
        let port_eph = proxy
            .bind_container_port(ContainerId::ephemeral())
            .await
            .unwrap();

        let fetch = |proxy_port: u16, path: &'static str| async move {
            let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
            let req = format!(
                "GET http://iso.example.test:{}{path} HTTP/1.1\r\nHost: iso.example.test:{}\r\nConnection: close\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };

        // 1. no-store never cached
        let _ = fetch(port_a, "/no-store").await;
        let _ = fetch(port_a, "/no-store").await;
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 2);

        // 2. Set-Cookie never cached
        let _ = fetch(port_a, "/cookie").await;
        let _ = fetch(port_a, "/cookie").await;
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 4);

        // 3. Ephemeral container never reads/writes hot cache
        let _ = fetch(port_eph, "/asset.css").await;
        let _ = fetch(port_eph, "/asset.css").await;
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 6);

        // 4. Container isolation: work caches /asset.css, personal MUST still hit origin
        let work_first = fetch(port_a, "/asset.css").await;
        let work_second = fetch(port_a, "/asset.css").await;
        assert_eq!(work_first, work_second);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 7);

        let personal_first = fetch(port_b, "/asset.css").await;
        assert_ne!(personal_first, work_first);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 8);

        // 5. Policy generation bump invalidates work's cached entry immediately
        broker.write().unwrap().bump_policy_generation();
        let work_after_bump = fetch(port_a, "/asset.css").await;
        assert_ne!(work_after_bump, work_first);
        assert_eq!(upstream_hits.load(Ordering::Relaxed), 9);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn proxy_tunnels_websocket_upgrade_and_blocks_sinkholed_ws_host() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    assert!(
                        req.to_ascii_lowercase().contains("upgrade: websocket"),
                        "expected Upgrade: websocket forwarded upstream, got:\n{req}"
                    );
                    assert!(
                        req.to_ascii_lowercase().contains("connection: upgrade"),
                        "expected Connection: Upgrade forwarded upstream, got:\n{req}"
                    );
                    let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    // Echo raw WebSocket payload bytes back until client closes.
                    let mut frame_buf = [0u8; 1024];
                    if let Ok(m) = sock.read(&mut frame_buf).await
                        && m > 0
                    {
                        let _ = sock.write_all(&frame_buf[..m]).await;
                    }
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("ws.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        mock.add_ip("tracker-ws.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        broker
            .sinkhole_mut()
            .load_list("test-block", "tracker-ws.example.test\n");
        let broker = Arc::new(RwLock::new(broker));

        let (_proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(broker).await.unwrap();

        // 1. Blocked host must be rejected with 403 before WebSocket upgrade.
        let mut blocked = TcpStream::connect(proxy_addr).await.unwrap();
        let blocked_req = format!(
            "GET http://tracker-ws.example.test:{}/ws HTTP/1.1\r\nHost: tracker-ws.example.test:{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        blocked.write_all(blocked_req.as_bytes()).await.unwrap();
        let mut blocked_resp = Vec::new();
        blocked.read_to_end(&mut blocked_resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&blocked_resp).starts_with("HTTP/1.1 403 Forbidden"),
            "sinkholed WS host must be blocked"
        );

        // 2. Allowed host must receive 101 Switching Protocols and tunnel bidirectional frames.
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let ws_req = format!(
            "GET http://ws.example.test:{}/ws HTTP/1.1\r\nHost: ws.example.test:{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        client.write_all(ws_req.as_bytes()).await.unwrap();

        let mut hs_buf = Vec::new();
        let mut chunk = [0u8; 512];
        while !hs_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut chunk))
                .await
                .expect("timed out waiting for 101 handshake")
                .unwrap();
            assert!(n > 0, "unexpected EOF before 101 Switching Protocols");
            hs_buf.extend_from_slice(&chunk[..n]);
        }
        let hs_str = String::from_utf8_lossy(&hs_buf);
        assert!(
            hs_str.starts_with("HTTP/1.1 101 Switching Protocols"),
            "expected 101 response, got:\n{hs_str}"
        );

        let payload = b"\x81\x04ping";
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed))
            .await
            .expect("timed out waiting for tunneled WS echo")
            .unwrap();
        assert_eq!(echoed.as_slice(), payload);

        let _ = shutdown_tx.send(());
    }

    #[test]
    fn chunked_decoder_rejects_integer_overflow_and_oversized_chunks() {
        // Near-usize::MAX chunk size must error cleanly without panic or wraparound.
        let overflow_hex = format!("{:x}\r\nhello\r\n0\r\n\r\n", usize::MAX - 1);
        assert!(
            try_decode_chunked_with_len_capped(overflow_hex.as_bytes(), MAX_BUFFERED_BODY_BYTES)
                .is_err(),
            "near-usize::MAX chunk size must be rejected"
        );

        let max_hex = "ffffffffffffffff\r\n0\r\n\r\n";
        assert!(
            try_decode_chunked_with_len_capped(max_hex.as_bytes(), MAX_BUFFERED_BODY_BYTES)
                .is_err(),
            "usize::MAX chunk size must be rejected"
        );

        // Chunk exceeding explicit decoded cap must be rejected immediately.
        let over_cap = "100\r\n";
        let err = try_decode_chunked_with_len_capped(over_cap.as_bytes(), 64)
            .expect_err("chunk size > max_decoded_bytes must error");
        assert!(err.to_string().contains(REQUEST_BODY_TOO_LARGE_MARKER));
    }

    #[tokio::test]
    async fn proxy_rejects_oversized_request_body_and_overflowing_upstream_chunk() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\nhello\r\n0\r\n\r\n",
                        usize::MAX - 1
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("overflow.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let (_proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(Arc::new(RwLock::new(broker)))
                .await
                .unwrap();

        // 1. Oversized Content-Length request body -> 413 Payload Too Large immediately (no OOM).
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let huge_req = format!(
            "POST http://overflow.example.test:{}/upload HTTP/1.1\r\nHost: overflow.example.test:{}\r\nContent-Length: {}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port(),
            MAX_BUFFERED_BODY_BYTES + 1
        );
        c1.write_all(huge_req.as_bytes()).await.unwrap();
        let mut r1 = Vec::new();
        c1.read_to_end(&mut r1).await.unwrap();
        assert!(
            String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413 Payload Too Large, got: {}",
            String::from_utf8_lossy(&r1)
        );

        // 2. Overflowing upstream chunk size must terminate cleanly without panic or hang.
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let req2 = format!(
            "GET http://overflow.example.test:{}/bad-chunk HTTP/1.1\r\nHost: overflow.example.test:{}\r\nConnection: close\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        c2.write_all(req2.as_bytes()).await.unwrap();
        let mut r2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut r2))
            .await
            .expect("overflowing chunk must not hang")
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&r2).contains("hello"),
            "overflowing chunk payload must not be forwarded"
        );

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn hot_cache_bypasses_cookie_requests_and_non_accept_encoding_vary() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin.accept().await {
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let count = hits.fetch_add(1, Ordering::Relaxed) + 1;
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.contains("/vary-origin") {
                        let body = format!("origin-{count}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=300\r\nVary: Origin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else if req.contains("/vary-ae") {
                        let body = format!("ae-{count}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=300\r\nVary: Accept-Encoding\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        let body = format!("authed-{count}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mock = MockDnsLookup::new();
        mock.add_ip("vary.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let (_proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(Arc::new(RwLock::new(broker)))
                .await
                .unwrap();

        let send = |extra_headers: &'static str, path: &'static str| async move {
            let mut s = TcpStream::connect(proxy_addr).await.unwrap();
            let req = format!(
                "GET http://vary.example.test:{}{path} HTTP/1.1\r\nHost: vary.example.test:{}\r\n{extra_headers}Connection: close\r\n\r\n",
                origin_addr.port(),
                origin_addr.port()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp).into_owned()
        };

        // 1. Cookie-bearing requests must never read or write HotResponseCache.
        let r1 = send("Cookie: session=alice\r\n", "/me").await;
        let r2 = send("Cookie: session=bob\r\n", "/me").await;
        assert_ne!(r1, r2, "authenticated responses with Cookie must not collide in HotResponseCache");
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // 2. Vary: Origin responses must NOT be cached.
        let v1 = send("Origin: https://a.example\r\n", "/vary-origin").await;
        let v2 = send("Origin: https://b.example\r\n", "/vary-origin").await;
        assert_ne!(v1, v2, "Vary: Origin responses must not be cached");
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // 3. Vary: Accept-Encoding remains cacheable (keyed by accept_encoding_identity).
        let ae1 = send("", "/vary-ae").await;
        let ae2 = send("", "/vary-ae").await;
        assert_eq!(ae1, ae2, "Vary: Accept-Encoding should still hit HotResponseCache");
        assert_eq!(hits.load(Ordering::Relaxed), 5);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test]
    async fn cloud_metadata_ips_are_blocked_in_connect_and_plain_http() {
        // Unit check across IPv4, Alibaba IMDS, AWS IPv6 IMDS, IPv4-mapped IPv6, and loopback allow.
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2))));
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))));
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V6(
            "fd00:ec2::254".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V6(
            "::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(is_blocked_cloud_metadata_ip(IpAddr::V6(
            "::ffff:100.100.100.200".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(!is_blocked_cloud_metadata_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_blocked_cloud_metadata_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // End-to-end proxy test: literal metadata IP + DNS-rebound hostname returning metadata IP.
        let mock = MockDnsLookup::new();
        mock.add_ip(
            "rebind-imds.example.test",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            60,
        );
        mock.add_ip(
            "rebind-imds-v6.example.test",
            IpAddr::V6("fd00:ec2::254".parse::<Ipv6Addr>().unwrap()),
            60,
        );
        let mut broker = PrivacyBroker::default();
        broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
        let (_proxy, proxy_addr, shutdown_tx) =
            PrivacyBrokerProxy::start_handle(Arc::new(RwLock::new(broker)))
                .await
                .unwrap();

        for raw_req in [
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n",
            "GET http://rebind-imds.example.test/latest/meta-data/ HTTP/1.1\r\nHost: rebind-imds.example.test\r\nConnection: close\r\n\r\n",
            "CONNECT [fd00:ec2::254]:80 HTTP/1.1\r\nHost: [fd00:ec2::254]:80\r\n\r\n",
            "CONNECT [::ffff:169.254.169.254]:80 HTTP/1.1\r\nHost: [::ffff:169.254.169.254]:80\r\n\r\n",
            "CONNECT rebind-imds-v6.example.test:443 HTTP/1.1\r\nHost: rebind-imds-v6.example.test:443\r\n\r\n",
            "CONNECT 100.100.100.200:80 HTTP/1.1\r\nHost: 100.100.100.200:80\r\n\r\n",
        ] {
            let mut s = TcpStream::connect(proxy_addr).await.unwrap();
            s.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403 Forbidden")
                    && text.contains("X-Privacy-Block-Source: cloud-metadata-guard"),
                "expected cloud-metadata 403 block for request `{raw_req}`, got:\n{text}"
            );
        }

        let _ = shutdown_tx.send(());
    }
}
