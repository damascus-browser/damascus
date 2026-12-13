//! Layer-0 DNS Resolver & Bounded Post-CNAME Uncloaking (`hickory-resolver`).
//!
//! Chases `CNAME` chains returned in `CNAME` / `A` / `AAAA` DNS lookups up to
//! [`MAX_CNAME_DEPTH`] (8 hops) with visited-set cycle detection, a bounded TTL cache,
//! and optional persistent SQLite backing via [`DnsCacheStore`].
//! Includes a deterministic [`MockDnsLookup`] for offline testing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::ResolverConfig;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::rdata::CNAME;
use hickory_resolver::proto::rr::{RData, RecordType};
use rusqlite::{Connection, params};
use tracing::{debug, warn};

use crate::policy::normalize_host;

/// Maximum number of CNAME hops chased before stopping to bound latency and loops.
pub const MAX_CNAME_DEPTH: usize = 8;

const DEFAULT_CACHE_TTL_SECS: u32 = 60;
const MIN_CACHE_TTL_SECS: u32 = 60;
const MAX_CACHE_TTL_SECS: u32 = 3600;
const MAX_CACHE_ENTRIES: usize = 16_384;
const FLUSH_DEBOUNCE_DELAY: Duration = Duration::from_millis(200);
const FLUSH_IMMEDIATE_BATCH: usize = 128;

/// Result of a single-hop DNS lookup for `host`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsHopResult {
    /// CNAME targets returned for this hop (normalized hostnames without trailing dot).
    pub cnames: Vec<String>,
    /// IP addresses returned for this hop.
    pub ips: Vec<IpAddr>,
    /// Minimum record TTL in seconds.
    pub ttl_secs: u32,
}

/// Complete post-CNAME resolution output returned by [`DnsUncloaker::resolve_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResolution {
    /// Ordered domain chain `[queried_host, cname_1, ..., cname_k]`.
    pub chain: Vec<String>,
    /// Resolved IP addresses at the end of the chain (if any).
    pub ips: Vec<IpAddr>,
    /// `true` if CNAME chasing terminated due to a CNAME cycle.
    pub cycle_detected: bool,
    /// `true` if served directly from the in-memory TTL cache.
    pub from_cache: bool,
}

/// Abstract single-hop DNS lookup trait (real `hickory-resolver` or deterministic mock).
pub trait DnsLookup: Send + Sync {
    /// Resolves `host` for one DNS hop, returning any CNAME targets, IPs, and TTL.
    fn lookup_host<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsHopResult>> + Send + 'a>>;
}

/// Live DNS lookup backed by [`hickory_resolver::TokioResolver`].
#[derive(Clone)]
pub struct HickoryDnsLookup {
    resolver: TokioResolver,
}

impl HickoryDnsLookup {
    /// Builds a resolver from the host OS configuration (`/etc/resolv.conf` on Unix),
    /// falling back to standard UDP/TCP resolver configuration if system config fails.
    pub fn system() -> Result<Self> {
        let resolver = match TokioResolver::builder_tokio() {
            Ok(builder) => builder.build()?,
            Err(_) => TokioResolver::builder_with_config(
                ResolverConfig::default(),
                TokioRuntimeProvider::default(),
            )
            .build()?,
        };
        Ok(Self { resolver })
    }

    /// Builds a resolver with an explicit [`ResolverConfig`].
    pub fn with_config(config: ResolverConfig) -> Result<Self> {
        let resolver =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()?;
        Ok(Self { resolver })
    }
}

impl DnsLookup for HickoryDnsLookup {
    fn lookup_host<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsHopResult>> + Send + 'a>> {
        Box::pin(async move {
            let normalized = normalize_host(host);
            if normalized.is_empty() {
                return Ok(DnsHopResult::default());
            }
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                return Ok(DnsHopResult {
                    cnames: Vec::new(),
                    ips: vec![ip],
                    ttl_secs: DEFAULT_CACHE_TTL_SECS,
                });
            }

            let fqdn = format!("{normalized}.");
            let mut cnames = Vec::new();
            let mut ips = Vec::new();
            let mut min_ttl: Option<u32> = None;

            // 1. Explicit CNAME query
            match self.resolver.lookup(&fqdn, RecordType::CNAME).await {
                Ok(lookup) => {
                    for record in lookup.answers() {
                        min_ttl = Some(min_ttl.map_or(record.ttl, |t| t.min(record.ttl)));
                        if let RData::CNAME(CNAME(target)) = &record.data {
                            let cname = normalize_host(&target.to_utf8());
                            if !cname.is_empty() && !cnames.contains(&cname) {
                                cnames.push(cname);
                            }
                        }
                    }
                }
                Err(err) => {
                    debug!(host = %normalized, ?err, "HickoryDnsLookup CNAME query failed");
                }
            }

            // 2. Dual-stack A/AAAA lookup (also inspecting any inline CNAME records)
            match self.resolver.lookup_ip(&fqdn).await {
                Ok(ip_lookup) => {
                    for record in ip_lookup.as_lookup().answers() {
                        min_ttl = Some(min_ttl.map_or(record.ttl, |t| t.min(record.ttl)));
                        match &record.data {
                            RData::CNAME(CNAME(target)) => {
                                let cname = normalize_host(&target.to_utf8());
                                if !cname.is_empty() && !cnames.contains(&cname) {
                                    cnames.push(cname);
                                }
                            }
                            other => {
                                if let Some(ip) = other.ip_addr()
                                    && !ips.contains(&ip)
                                {
                                    ips.push(ip);
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    debug!(host = %normalized, ?err, "HickoryDnsLookup A/AAAA query failed");
                }
            }

            Ok(DnsHopResult {
                cnames,
                ips,
                ttl_secs: min_ttl.unwrap_or(DEFAULT_CACHE_TTL_SECS).max(1),
            })
        })
    }
}

/// Deterministic in-memory DNS lookup for offline tests and reproducible benchmarks.
#[derive(Debug, Default, Clone)]
pub struct MockDnsLookup {
    records: Arc<RwLock<HashMap<String, DnsHopResult>>>,
}

impl MockDnsLookup {
    /// Creates an empty mock resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a single CNAME hop `from_host -> to_cname` with `ttl_secs`.
    pub fn add_cname(&self, from_host: &str, to_cname: &str, ttl_secs: u32) {
        let key = normalize_host(from_host);
        let target = normalize_host(to_cname);
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            key,
            DnsHopResult {
                cnames: vec![target],
                ips: Vec::new(),
                ttl_secs: ttl_secs.max(1),
            },
        );
    }

    /// Registers an A/AAAA IP resolution for `host`.
    pub fn add_ip(&self, host: &str, ip: IpAddr, ttl_secs: u32) {
        let key = normalize_host(host);
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            key,
            DnsHopResult {
                cnames: Vec::new(),
                ips: vec![ip],
                ttl_secs: ttl_secs.max(1),
            },
        );
    }

    /// Registers an arbitrary [`DnsHopResult`] for `host`.
    pub fn insert(&self, host: &str, result: DnsHopResult) {
        let key = normalize_host(host);
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(key, result);
    }
}

impl DnsLookup for MockDnsLookup {
    fn lookup_host<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DnsHopResult>> + Send + 'a>> {
        Box::pin(async move {
            let normalized = normalize_host(host);
            let guard = self
                .records
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.get(&normalized).cloned().unwrap_or_default())
        })
    }
}

#[derive(Debug, Clone)]
struct CachedResolution {
    chain: Vec<String>,
    ips: Vec<IpAddr>,
    cycle_detected: bool,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct PersistedEntry {
    host: String,
    chain: Vec<String>,
    ips: Vec<IpAddr>,
    cycle_detected: bool,
    expires_at_epoch_s: i64,
    updated_at_epoch_s: i64,
}

/// Persistent SQLite DNS/CNAME resolution cache (`<profile_root>/dns_cache.sqlite3`).
pub struct DnsCacheStore {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for DnsCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCacheStore").finish()
    }
}

impl DnsCacheStore {
    /// Opens or creates the SQLite DNS cache at `path`, enabling WAL mode and enforcing
    /// owner-only (`0600`) file permissions on Unix platforms.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let created_parent = !parent.exists();
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create DNS cache directory '{}'", parent.display())
            })?;
            #[cfg(unix)]
            if created_parent {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        // Pre-create the SQLite database file with mode 0600 on Unix to eliminate any TOCTOU
        // window where the file briefly inherits a permissive umask (e.g. 0644).
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path);
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open DNS cache '{}'", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             CREATE TABLE IF NOT EXISTS dns_cache (
                 host TEXT PRIMARY KEY NOT NULL,
                 chain_json TEXT NOT NULL,
                 ips_json TEXT NOT NULL,
                 cycle_detected INTEGER NOT NULL,
                 expires_at_epoch_s INTEGER NOT NULL,
                 updated_at_epoch_s INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_dns_cache_expires ON dns_cache(expires_at_epoch_s);",
        )
        .context("failed to initialize dns_cache schema")?;

        #[cfg(unix)]
        enforce_owner_only_sqlite_perms(path);

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn load_non_expired(&self, now_epoch_s: i64) -> Result<HashMap<String, CachedResolution>> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = conn.execute(
            "DELETE FROM dns_cache WHERE expires_at_epoch_s <= ?1",
            params![now_epoch_s],
        );

        let mut stmt = conn.prepare(
            "SELECT host, chain_json, ips_json, cycle_detected, expires_at_epoch_s
             FROM dns_cache
             WHERE expires_at_epoch_s > ?1
             ORDER BY updated_at_epoch_s DESC
             LIMIT ?2",
        )?;

        let mut rows = stmt.query(params![now_epoch_s, MAX_CACHE_ENTRIES as i64])?;
        let now_instant = Instant::now();
        let mut hydrated = HashMap::new();

        while let Some(row) = rows.next()? {
            let host: String = row.get(0)?;
            let chain_json: String = row.get(1)?;
            let ips_json: String = row.get(2)?;
            let cycle_int: i64 = row.get(3)?;
            let expires_at_epoch_s: i64 = row.get(4)?;

            let Ok(chain) = serde_json::from_str::<Vec<String>>(&chain_json) else {
                continue;
            };
            let Ok(ips) = serde_json::from_str::<Vec<IpAddr>>(&ips_json) else {
                continue;
            };
            let remaining_secs = (expires_at_epoch_s - now_epoch_s).clamp(1, i64::from(MAX_CACHE_TTL_SECS));
            hydrated.insert(
                host,
                CachedResolution {
                    chain,
                    ips,
                    cycle_detected: cycle_int != 0,
                    expires_at: now_instant + Duration::from_secs(remaining_secs as u64),
                },
            );
        }

        Ok(hydrated)
    }

    fn write_batch(&self, batch: &[PersistedEntry]) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO dns_cache (host, chain_json, ips_json, cycle_detected, expires_at_epoch_s, updated_at_epoch_s)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(host) DO UPDATE SET
                     chain_json = excluded.chain_json,
                     ips_json = excluded.ips_json,
                     cycle_detected = excluded.cycle_detected,
                     expires_at_epoch_s = excluded.expires_at_epoch_s,
                     updated_at_epoch_s = excluded.updated_at_epoch_s",
            )?;

            for entry in batch {
                let chain_json = serde_json::to_string(&entry.chain)?;
                let ips_json = serde_json::to_string(&entry.ips)?;
                stmt.execute(params![
                    entry.host,
                    chain_json,
                    ips_json,
                    i64::from(entry.cycle_detected),
                    entry.expires_at_epoch_s,
                    entry.updated_at_epoch_s,
                ])?;
            }
        }

        // Enforce bounded disk capacity (`MAX_CACHE_ENTRIES`).
        tx.execute(
            "DELETE FROM dns_cache WHERE host IN (
                 SELECT host FROM dns_cache
                 ORDER BY updated_at_epoch_s DESC
                 LIMIT -1 OFFSET ?1
             )",
            params![MAX_CACHE_ENTRIES as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn clear_all(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        conn.execute("DELETE FROM dns_cache", [])?;
        Ok(())
    }
}

#[derive(Default)]
struct FlushQueue {
    pending: HashMap<String, PersistedEntry>,
    shutdown: bool,
}

struct FlushState {
    queue: Mutex<FlushQueue>,
    cvar: Condvar,
}

struct DnsCachePersistence {
    store: Arc<DnsCacheStore>,
    state: Arc<FlushState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DnsCachePersistence {
    fn open_and_hydrate(path: &Path) -> Result<(Arc<Self>, HashMap<String, CachedResolution>)> {
        let store = Arc::new(DnsCacheStore::open(path)?);
        let hydrated = store.load_non_expired(now_epoch_secs())?;
        let state = Arc::new(FlushState {
            queue: Mutex::new(FlushQueue::default()),
            cvar: Condvar::new(),
        });

        let worker_store = Arc::clone(&store);
        let worker_state = Arc::clone(&state);
        let handle = thread::Builder::new()
            .name("dns-cache-flusher".to_owned())
            .spawn(move || Self::worker_loop(worker_store, worker_state))
            .context("failed to spawn dns-cache-flusher thread")?;

        let persistence = Arc::new(Self {
            store,
            state,
            worker: Mutex::new(Some(handle)),
        });

        Ok((persistence, hydrated))
    }

    fn enqueue(&self, entry: PersistedEntry) {
        let mut guard = self
            .state
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.shutdown {
            return;
        }
        guard.pending.insert(entry.host.clone(), entry);
        self.state.cvar.notify_one();
    }

    fn flush_now(&self) -> Result<()> {
        let batch: Vec<PersistedEntry> = {
            let mut guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.drain().map(|(_, v)| v).collect()
        };
        self.store.write_batch(&batch)
    }

    fn clear(&self) -> Result<()> {
        {
            let mut guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.clear();
        }
        self.store.clear_all()
    }

    fn worker_loop(store: Arc<DnsCacheStore>, state: Arc<FlushState>) {
        loop {
            let batch: Vec<PersistedEntry> = {
                let mut guard = state
                    .queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while guard.pending.is_empty() && !guard.shutdown {
                    guard = state
                        .cvar
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                if guard.pending.is_empty() && guard.shutdown {
                    break;
                }
                if !guard.shutdown && guard.pending.len() < FLUSH_IMMEDIATE_BATCH {
                    let (new_guard, _) = state
                        .cvar
                        .wait_timeout(guard, FLUSH_DEBOUNCE_DELAY)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = new_guard;
                }
                guard.pending.drain().map(|(_, v)| v).collect()
            };

            if !batch.is_empty()
                && let Err(err) = store.write_batch(&batch)
            {
                warn!(?err, count = batch.len(), "failed to flush DNS cache batch");
            }
        }
    }
}

impl Drop for DnsCachePersistence {
    fn drop(&mut self) {
        {
            let mut guard = self
                .state
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.shutdown = true;
            self.state.cvar.notify_all();
        }
        if let Some(handle) = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

/// Bounded CNAME-chasing uncloaker with cycle detection, in-memory TTL cache, and optional
/// persistent SQLite disk backing.
#[derive(Clone)]
pub struct DnsUncloaker {
    lookup: Arc<dyn DnsLookup>,
    cache: Arc<RwLock<HashMap<String, CachedResolution>>>,
    ephemeral_cache: Arc<RwLock<HashMap<String, CachedResolution>>>,
    persistence: Option<Arc<DnsCachePersistence>>,
}

impl std::fmt::Debug for DnsUncloaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cache_len = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("DnsUncloaker")
            .field("cached_hosts", &cache_len)
            .field("persistent", &self.persistence.is_some())
            .finish()
    }
}

impl DnsUncloaker {
    /// Creates an uncloaker backed by the supplied [`DnsLookup`] implementation.
    #[must_use]
    pub fn new(lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            lookup,
            cache: Arc::new(RwLock::new(HashMap::new())),
            ephemeral_cache: Arc::new(RwLock::new(HashMap::new())),
            persistence: None,
        }
    }

    /// Creates an uncloaker backed by the live system [`HickoryDnsLookup`] and optional
    /// persistent SQLite cache at `cache_path` (e.g. `<profile_root>/dns_cache.sqlite3`).
    pub fn with_cache_path(cache_path: Option<PathBuf>) -> Result<Self> {
        let lookup: Arc<dyn DnsLookup> = match HickoryDnsLookup::system() {
            Ok(hickory) => Arc::new(hickory),
            Err(_) => Arc::new(MockDnsLookup::new()),
        };
        Self::new_with_cache(lookup, cache_path)
    }

    /// Creates an uncloaker backed by `lookup` and optional persistent SQLite cache at `cache_path`,
    /// hydrating up to `16_384` non-expired entries into memory on startup.
    pub fn new_with_cache(lookup: Arc<dyn DnsLookup>, cache_path: Option<PathBuf>) -> Result<Self> {
        let (persistence, hydrated) = match cache_path {
            Some(path) => {
                let (p, map) = DnsCachePersistence::open_and_hydrate(&path)?;
                (Some(p), map)
            }
            None => (None, HashMap::new()),
        };
        Ok(Self {
            lookup,
            cache: Arc::new(RwLock::new(hydrated)),
            ephemeral_cache: Arc::new(RwLock::new(HashMap::new())),
            persistence,
        })
    }

    /// Creates an uncloaker backed by the live system [`HickoryDnsLookup`].
    pub fn system() -> Result<Self> {
        let hickory = HickoryDnsLookup::system().context("failed to initialize HickoryDnsLookup")?;
        Ok(Self::new(Arc::new(hickory)))
    }

    /// Creates an uncloaker backed by an offline [`MockDnsLookup`].
    #[must_use]
    pub fn with_mock(mock: MockDnsLookup) -> Self {
        Self::new(Arc::new(mock))
    }

    /// Creates an uncloaker backed by an offline [`MockDnsLookup`] and persistent SQLite cache.
    pub fn with_mock_and_cache(mock: MockDnsLookup, cache_path: Option<PathBuf>) -> Result<Self> {
        Self::new_with_cache(Arc::new(mock), cache_path)
    }

    /// Flushes any debounced persistent DNS cache entries to disk synchronously.
    pub fn flush(&self) -> Result<()> {
        if let Some(persistence) = &self.persistence {
            persistence.flush_now()?;
        }
        Ok(())
    }

    /// Non-blocking cache check returning a previously resolved CNAME chain if valid.
    #[must_use]
    pub fn cached_chain(&self, host: &str) -> Option<Vec<String>> {
        self.cached_chain_for_container(host, false)
    }

    /// Non-blocking cache check returning a previously resolved CNAME chain for either
    /// persistent or ephemeral container contexts (never persisting ephemeral data to disk).
    #[must_use]
    pub fn cached_chain_for_container(&self, host: &str, ephemeral: bool) -> Option<Vec<String>> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return None;
        }
        let now = Instant::now();
        if ephemeral {
            let eph_guard = self
                .ephemeral_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = eph_guard
                .get(&normalized)
                .filter(|entry| entry.expires_at > now)
            {
                return Some(entry.chain.clone());
            }
        }
        let guard = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&normalized)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.chain.clone())
    }

    /// Seeds the TTL cache for `host` with a known CNAME chain (used in tests and pre-warming).
    pub fn seed_cache(&self, host: &str, chain: Vec<String>, ttl_secs: u32) {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return;
        }
        Self::insert_map(
            &self.cache,
            normalized,
            CachedResolution {
                chain,
                ips: Vec::new(),
                cycle_detected: false,
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl_secs.max(1))),
            },
        );
    }

    /// Clears all cached DNS/CNAME entries (both in-memory and persistent disk cache).
    pub fn clear_cache(&self) {
        self.cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.ephemeral_cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        if let Some(persistence) = &self.persistence
            && let Err(err) = persistence.clear()
        {
            warn!(?err, "failed to clear persistent DNS cache");
        }
    }

    /// Resolves `host` and iteratively chases `CNAME` records up to [`MAX_CNAME_DEPTH`] (8) hops
    /// with visited-set cycle detection.
    pub async fn resolve_chain(&self, host: &str) -> DnsResolution {
        self.resolve_for_container(host, false).await
    }

    /// Resolves `host` for a container context. When `ephemeral == true`, results are NEVER
    /// persisted to [`DnsCacheStore`] and never populate the shared persistent cache.
    pub async fn resolve_for_container(&self, host: &str, ephemeral: bool) -> DnsResolution {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return DnsResolution {
                chain: Vec::new(),
                ips: Vec::new(),
                cycle_detected: false,
                from_cache: false,
            };
        }

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return DnsResolution {
                chain: vec![normalized],
                ips: vec![ip],
                cycle_detected: false,
                from_cache: false,
            };
        }

        let now = Instant::now();
        {
            let target_map = if ephemeral {
                &self.ephemeral_cache
            } else {
                &self.cache
            };
            let guard = target_map
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.get(&normalized)
                && entry.expires_at > now
            {
                return DnsResolution {
                    chain: entry.chain.clone(),
                    ips: entry.ips.clone(),
                    cycle_detected: entry.cycle_detected,
                    from_cache: true,
                };
            }
        }

        let mut chain = vec![normalized.clone()];
        let mut visited: HashSet<String> = HashSet::with_capacity(MAX_CNAME_DEPTH + 1);
        visited.insert(normalized.clone());

        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        let mut cycle_detected = false;
        let mut current = normalized.clone();

        for _hop in 0..MAX_CNAME_DEPTH {
            let Ok(hop_res) = self.lookup.lookup_host(&current).await else {
                break;
            };
            if hop_res.ttl_secs > 0 {
                min_ttl = Some(min_ttl.map_or(hop_res.ttl_secs, |t| t.min(hop_res.ttl_secs)));
            }
            for ip in hop_res.ips {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }

            // Pick the first CNAME target at this hop
            let Some(next_raw) = hop_res.cnames.first() else {
                break;
            };
            let next_target = normalize_host(next_raw);
            if next_target.is_empty() {
                break;
            }
            if !visited.insert(next_target.clone()) {
                cycle_detected = true;
                break;
            }
            chain.push(next_target.clone());
            current = next_target;
        }

        let ttl = min_ttl
            .unwrap_or(DEFAULT_CACHE_TTL_SECS)
            .clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
        let entry = CachedResolution {
            chain: chain.clone(),
            ips: ips.clone(),
            cycle_detected,
            expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
        };

        if ephemeral {
            Self::insert_map(&self.ephemeral_cache, normalized, entry);
        } else {
            Self::insert_map(&self.cache, normalized.clone(), entry);
            if let Some(persistence) = &self.persistence
                && (!ips.is_empty() || chain.len() > 1)
            {
                let now_s = now_epoch_secs();
                persistence.enqueue(PersistedEntry {
                    host: normalized,
                    chain: chain.clone(),
                    ips: ips.clone(),
                    cycle_detected,
                    expires_at_epoch_s: now_s.saturating_add(i64::from(ttl)),
                    updated_at_epoch_s: now_s,
                });
            }
        }

        DnsResolution {
            chain,
            ips,
            cycle_detected,
            from_cache: false,
        }
    }

    fn insert_map(
        cache: &RwLock<HashMap<String, CachedResolution>>,
        key: String,
        val: CachedResolution,
    ) {
        let mut guard = cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&key) {
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, val);
    }
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(unix)]
fn enforce_owner_only_sqlite_perms(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mode_600 = std::fs::Permissions::from_mode(0o600);
    let _ = std::fs::set_permissions(path, mode_600.clone());
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = std::fs::set_permissions(&sidecar_path, mode_600.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn chases_cname_up_to_8_hops_and_caches() {
        let mock = MockDnsLookup::new();
        // 10 hops: start -> h1 -> h2 -> ... -> h10
        mock.add_cname("start.example", "h1.example", 120);
        for i in 1..=9 {
            mock.add_cname(&format!("h{i}.example"), &format!("h{}.example", i + 1), 120);
        }
        mock.add_ip("h10.example", IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 120);

        let uncloaker = DnsUncloaker::with_mock(mock);
        let res = uncloaker.resolve_chain("start.example").await;
        assert!(!res.from_cache);
        assert!(!res.cycle_detected);
        // start + 8 hops = 9 total entries
        assert_eq!(res.chain.len(), MAX_CNAME_DEPTH + 1);
        assert_eq!(res.chain[0], "start.example");
        assert_eq!(res.chain[8], "h8.example");

        let cached = uncloaker.resolve_chain("start.example").await;
        assert!(cached.from_cache);
        assert_eq!(cached.chain, res.chain);
    }

    #[tokio::test]
    async fn detects_cname_cycles_safely() {
        let mock = MockDnsLookup::new();
        mock.add_cname("a.example", "b.example", 60);
        mock.add_cname("b.example", "c.example", 60);
        mock.add_cname("c.example", "a.example", 60);

        let uncloaker = DnsUncloaker::with_mock(mock);
        let res = uncloaker.resolve_chain("a.example").await;
        assert!(res.cycle_detected);
        assert_eq!(res.chain, vec!["a.example", "b.example", "c.example"]);
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn persistent_dns_cache_hydrates_across_restarts_and_excludes_ephemeral() {
        let dir = TempDirGuard::new("dns-cache-test");
        let db_path = dir.0.join("dns_cache.sqlite3");

        // 1. First instance resolves persistent & ephemeral hosts, then drops (flushing to SQLite).
        {
            let mock = MockDnsLookup::new();
            mock.add_cname("cdn.site.example", "edge.cdn.example", 120);
            mock.add_ip(
                "edge.cdn.example",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                120,
            );
            mock.add_ip(
                "secret.ephemeral.example",
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                120,
            );

            let uncloaker = DnsUncloaker::with_mock_and_cache(mock, Some(db_path.clone()))
                .expect("open persistent dns cache");

            let normal = uncloaker.resolve_for_container("cdn.site.example", false).await;
            assert!(!normal.from_cache);
            assert_eq!(normal.chain, vec!["cdn.site.example", "edge.cdn.example"]);
            assert_eq!(
                normal.ips,
                vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
            );

            // Ephemeral query succeeds in-memory for the ephemeral container...
            let eph = uncloaker
                .resolve_for_container("secret.ephemeral.example", true)
                .await;
            assert!(!eph.from_cache);
            let eph_cached = uncloaker
                .resolve_for_container("secret.ephemeral.example", true)
                .await;
            assert!(eph_cached.from_cache);

            // Drop triggers background flusher drain before joining.
        }

        // 2. Second instance with an EMPTY MockDnsLookup hydrates persistent host from disk in <1ms
        //    and has ZERO trace of the ephemeral host.
        let empty_mock = MockDnsLookup::new();
        let restarted = DnsUncloaker::with_mock_and_cache(empty_mock, Some(db_path))
            .expect("hydrate persistent dns cache");

        let t0 = Instant::now();
        let warm = restarted.resolve_chain("cdn.site.example").await;
        let warm_elapsed = t0.elapsed();
        assert!(warm.from_cache, "expected hydrated cache hit after restart");
        assert_eq!(warm.chain, vec!["cdn.site.example", "edge.cdn.example"]);
        assert_eq!(
            warm.ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        assert!(
            warm_elapsed < Duration::from_millis(1),
            "warm DNS lookup took {:?}, expected <1ms",
            warm_elapsed
        );

        let eph_after_restart = restarted.resolve_chain("secret.ephemeral.example").await;
        assert!(!eph_after_restart.from_cache);
        assert!(
            eph_after_restart.ips.is_empty(),
            "ephemeral DNS entry must NEVER persist to disk"
        );
    }

    #[tokio::test]
    async fn persistent_dns_cache_skips_expired_rows_and_clamps_ttl() {
        let dir = TempDirGuard::new("dns-cache-ttl");
        let db_path = dir.0.join("dns_cache.sqlite3");

        // Seed an expired row and a valid row directly in SQLite.
        let store = DnsCacheStore::open(&db_path).expect("open store");
        let now_s = now_epoch_secs();
        store
            .write_batch(&[
                PersistedEntry {
                    host: "expired.example".to_owned(),
                    chain: vec!["expired.example".to_owned()],
                    ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                    cycle_detected: false,
                    expires_at_epoch_s: now_s - 5,
                    updated_at_epoch_s: now_s - 65,
                },
                PersistedEntry {
                    host: "fresh.example".to_owned(),
                    chain: vec!["fresh.example".to_owned()],
                    ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))],
                    cycle_detected: false,
                    expires_at_epoch_s: now_s + 180,
                    updated_at_epoch_s: now_s,
                },
            ])
            .expect("seed store");
        drop(store);

        let uncloaker =
            DnsUncloaker::with_mock_and_cache(MockDnsLookup::new(), Some(db_path)).expect("hydrate");
        let expired = uncloaker.resolve_chain("expired.example").await;
        assert!(!expired.from_cache);
        assert!(expired.ips.is_empty());

        let fresh = uncloaker.resolve_chain("fresh.example").await;
        assert!(fresh.from_cache);
        assert_eq!(fresh.ips, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))]);
    }

    #[cfg(unix)]
    #[test]
    fn dns_cache_store_enforces_0600_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDirGuard::new("dns-cache-perms");
        let nested = dir.0.join("private_dir");
        let db_path = nested.join("dns_cache.sqlite3");

        let _store = DnsCacheStore::open(&db_path).expect("open store");
        let dir_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created parent dir must be 0700");

        let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "dns_cache.sqlite3 must be 0600");

        for suffix in ["-wal", "-shm"] {
            let mut sidecar = db_path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let sidecar_path = PathBuf::from(sidecar);
            if sidecar_path.exists() {
                let mode = std::fs::metadata(&sidecar_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "SQLite sidecar {suffix} must be 0600");
            }
        }
    }
}
