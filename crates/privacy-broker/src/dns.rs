//! Layer-0 DNS Resolver & Bounded Post-CNAME Uncloaking (`hickory-resolver`).
//!
//! Chases `CNAME` chains returned in `CNAME` / `A` / `AAAA` DNS lookups up to
//! [`MAX_CNAME_DEPTH`] (8 hops) with visited-set cycle detection and a bounded TTL cache.
//! Includes a deterministic [`MockDnsLookup`] for offline testing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::ResolverConfig;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::rdata::CNAME;
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::policy::normalize_host;

/// Maximum number of CNAME hops chased before stopping to bound latency and loops.
pub const MAX_CNAME_DEPTH: usize = 8;

const DEFAULT_CACHE_TTL_SECS: u32 = 60;
const MAX_CACHE_ENTRIES: usize = 16_384;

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
            if let Ok(lookup) = self.resolver.lookup(&fqdn, RecordType::CNAME).await {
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

            // 2. Dual-stack A/AAAA lookup (also inspecting any inline CNAME records)
            if let Ok(ip_lookup) = self.resolver.lookup_ip(&fqdn).await {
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

/// Bounded CNAME-chasing uncloaker with cycle detection and TTL caching.
#[derive(Clone)]
pub struct DnsUncloaker {
    lookup: Arc<dyn DnsLookup>,
    cache: Arc<RwLock<HashMap<String, CachedResolution>>>,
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
        }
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

    /// Non-blocking cache check returning a previously resolved CNAME chain if valid.
    #[must_use]
    pub fn cached_chain(&self, host: &str) -> Option<Vec<String>> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return None;
        }
        let now = Instant::now();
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
        self.insert_cache(
            normalized,
            CachedResolution {
                chain,
                ips: Vec::new(),
                cycle_detected: false,
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl_secs.max(1))),
            },
        );
    }

    /// Clears all cached DNS/CNAME entries.
    pub fn clear_cache(&self) {
        self.cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Resolves `host` and iteratively chases `CNAME` records up to [`MAX_CNAME_DEPTH`] (8) hops
    /// with visited-set cycle detection.
    pub async fn resolve_chain(&self, host: &str) -> DnsResolution {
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
            let guard = self
                .cache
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

        let ttl = min_ttl.unwrap_or(DEFAULT_CACHE_TTL_SECS).clamp(1, 3600);
        self.insert_cache(
            normalized,
            CachedResolution {
                chain: chain.clone(),
                ips: ips.clone(),
                cycle_detected,
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
            },
        );

        DnsResolution {
            chain,
            ips,
            cycle_detected,
            from_cache: false,
        }
    }

    fn insert_cache(&self, key: String, val: CachedResolution) {
        let mut guard = self
            .cache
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
}
