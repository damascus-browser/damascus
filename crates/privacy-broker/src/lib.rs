//! Uniform Rust Network & Privacy Broker (`privacy-broker`).
//!
//! Two-layer privacy enforcement pipeline (ADR 0004):
//! - **Layer 0:** `hickory-resolver` + bounded post-CNAME uncloaking (`MAX_CNAME_DEPTH = 8`) +
//!   memory-compact HaGeZi `fst::Map` sinkhole (`<20 ms` cold start).
//! - **Layer 1:** `adblock` (`adblock-rust`) network/cosmetic/scriptlet engine, `lol_html`
//!   streaming HTML filter, SRI-verified LocalCDN substitution, ClearURLs param stripping +
//!   redirector unwrapping, `Sec-GPC`/`DNT`/EFF yellowlist signal defense, and a zero-MITM
//!   loopback HTTP/CONNECT proxy (`PrivacyBrokerProxy`).

pub mod adblock;
pub mod address_space;
pub mod alt_svc;
pub mod dns;
pub mod fingerprint;
pub mod fst_sinkhole;
pub mod h3_client;
pub mod html_filter;
pub mod localcdn;
pub mod net_ipc_server;
pub mod policy;
pub mod proxy;
pub mod sanitizer;
pub mod sinkhole;
pub mod webtransport;

pub use adblock::{AdblockEngine, CosmeticBundle, NetworkCheckResult};
pub use alt_svc::{
    AltSvcCache, AltSvcDirective, AltSvcEndpoint, DEFAULT_H3_FAILURE_COOLDOWN,
    extract_h3_from_svcb, lookup_https_svcb_h3, parse_alt_svc_header,
};
pub use dns::{
    DnsCacheStore, DnsHopResult, DnsLookup, DnsResolution, DnsUncloaker, HickoryDnsLookup,
    MAX_CNAME_DEPTH, MockDnsLookup,
};
pub use fingerprint::{
    DEFAULT_FP_SCRIPT_HOSTS, DEFAULT_FP_SCRIPT_PATH_SIGNATURES, FingerprintDefense,
    REDUCED_USER_AGENT, RFP_ACCEPT_LANGUAGE,
};
pub use fst_sinkhole::FstDomainSinkhole;
pub use h3_client::{
    UnifiedFetchOutcome, UnifiedFetchRequest, UnifiedHttpClient, UnifiedHttpConfig,
};
pub use html_filter::HtmlRewriterFilter;
pub use localcdn::{LocalCdnAsset, LocalCdnRegistry, LocalCdnSubstitution};
pub use net_ipc_server::{NetIpcServerConfig, NetIpcServerHandle};
pub use policy::{
    FilterListSource, ListKind, PrivacyPolicy, PrivacyTier, TierPreset, container_partition_key,
    is_eff_yellowlist_domain, is_third_party_host, normalize_host, upgrade_https_only,
};
pub use proxy::{IpFamily, PrivacyBrokerProxy, is_blocked_cloud_metadata_ip};
pub use sanitizer::{SanitizeResult, UrlSanitizer};
pub use sinkhole::{DomainSinkhole, SinkholeVerdict};
pub use address_space::{
    AddressSpace, address_space_of_ip, address_space_of_origin, is_serialized_origin,
};
pub use webtransport::{
    WebTransportBroker, WebTransportConfig, WebTransportOpenRequest, WebTransportSession,
    http3_code_to_webtransport, webtransport_code_to_http3,
};

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use browser_core::{
    ContainerId, FingerprintLevel, PrivacyDecisionKind, PrivacyEventSink, PrivacyFilterEvent,
    PrivacyStatsSnapshot, ResourceKind, TabId,
};
use browser_ipc::{PrivacyControlServer, PrivacyRequest, PrivacyResponse};
use ml_filter::{
    CascadeAction, CascadeDecision, FilterCategory, FilterObservation, FilterResourceKind,
    MlContentFilter,
};
use thiserror::Error;
use url::Url;

const MAX_RECENT_EVENTS: usize = 512;

/// Built-in default HaGeZi-style DNS domains fixture bundled for zero-network startup.
pub const DEFAULT_BUNDLED_HAGEZI_LIST: &str = r#"
# Bundled HaGeZi Multi Pro baseline fixture (offline default)
doubleclick.net
googlesyndication.com
googleadservices.com
google-analytics.com
googletagmanager.com
adservice.google.com
connect.facebook.net
pixel.facebook.com
ads.twitter.com
analytics.tiktok.com
bat.bing.com
scorecardresearch.com
quantserve.com
eulerian.net
criteo.com
outbrain.com
taboola.com
"#;

/// Built-in default EasyList/EasyPrivacy/uBO fixture bundled for zero-network startup.
pub const DEFAULT_BUNDLED_ADBLOCK_LIST: &str = r#"
! Bundled EasyList / EasyPrivacy / uBO Filters baseline fixture
||ads.example.test^$third-party
||tracker.example.test^
||telemetry.example.test/collect$third-party
||beacon.example.test^$ping
##div.ad-banner
##ins.adsbygoogle
##[data-ad-slot]
"#;

/// Errors produced by privacy broker operations.
#[derive(Debug, Error)]
pub enum PrivacyError {
    #[error("invalid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
}

/// Request metadata passed into [`PrivacyBroker::evaluate_request`].
#[derive(Debug, Clone)]
pub struct EvaluateRequest {
    pub tab_id: TabId,
    pub container_id: ContainerId,
    pub url: String,
    pub source_url: Option<String>,
    pub top_level_url: Option<String>,
    pub resource_kind: ResourceKind,
    pub is_main_frame: bool,
}

/// Decision returned by [`PrivacyBroker::evaluate_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyDecision {
    Blocked {
        event: PrivacyFilterEvent,
    },
    Substitute {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        event: PrivacyFilterEvent,
    },
    RedirectSanitized {
        sanitized_url: String,
        event: PrivacyFilterEvent,
    },
    Allow {
        event: PrivacyFilterEvent,
    },
}

impl PrivacyDecision {
    /// Converts this decision into the IPC wire [`PrivacyResponse`].
    #[must_use]
    pub fn into_ipc_response(self) -> PrivacyResponse {
        match self {
            Self::Blocked { event } => PrivacyResponse::Blocked { event },
            Self::Substitute {
                status,
                headers,
                body,
                event,
            } => PrivacyResponse::Substitute {
                status,
                headers,
                body,
                event,
            },
            Self::RedirectSanitized {
                sanitized_url,
                event,
            } => PrivacyResponse::RedirectSanitized {
                sanitized_url,
                event,
            },
            Self::Allow { event } => PrivacyResponse::Allow { event },
        }
    }
}

#[derive(Default)]
struct BrokerTelemetry {
    total_requests: AtomicU64,
    blocked_requests: AtomicU64,
    cname_uncloaked_blocks: AtomicU64,
    cosmetic_rules_applied: AtomicU64,
    html_elements_stripped: AtomicU64,
    localcdn_substitutions: AtomicU64,
    params_stripped: AtomicU64,
    total_eval_us: AtomicU64,
    startup_us: AtomicU64,
    policy_generation: AtomicU64,
    recent_events: Mutex<VecDeque<PrivacyFilterEvent>>,
    event_sink: Mutex<Option<Arc<dyn PrivacyEventSink>>>,
}

impl std::fmt::Debug for BrokerTelemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerTelemetry")
            .field("total_requests", &self.total_requests)
            .field("blocked_requests", &self.blocked_requests)
            .field("cname_uncloaked_blocks", &self.cname_uncloaked_blocks)
            .field("cosmetic_rules_applied", &self.cosmetic_rules_applied)
            .field("html_elements_stripped", &self.html_elements_stripped)
            .field("localcdn_substitutions", &self.localcdn_substitutions)
            .field("params_stripped", &self.params_stripped)
            .field("total_eval_us", &self.total_eval_us)
            .field("startup_us", &self.startup_us)
            .field(
                "has_event_sink",
                &self
                    .event_sink
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_some(),
            )
            .finish()
    }
}

impl BrokerTelemetry {
    fn set_event_sink(&self, sink: Option<Arc<dyn PrivacyEventSink>>) {
        let mut guard = self
            .event_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = sink;
    }

    fn record_event(&self, event: PrivacyFilterEvent) {
        let sink = self
            .event_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        {
            let mut guard = self
                .recent_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_RECENT_EVENTS {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }
        if let Some(sink) = sink {
            sink.on_privacy_event(event);
        }
    }

    fn snapshot(&self) -> PrivacyStatsSnapshot {
        let total = self.total_requests.load(Ordering::Relaxed);
        let sum_us = self.total_eval_us.load(Ordering::Relaxed);
        let avg_eval_us = if total == 0 {
            0.0
        } else {
            (sum_us as f64) / (total as f64)
        };
        let startup_ms = (self.startup_us.load(Ordering::Relaxed) as f64) / 1000.0;

        PrivacyStatsSnapshot {
            total_requests: total,
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            cname_uncloaked_blocks: self.cname_uncloaked_blocks.load(Ordering::Relaxed),
            cosmetic_rules_applied: self.cosmetic_rules_applied.load(Ordering::Relaxed),
            html_elements_stripped: self.html_elements_stripped.load(Ordering::Relaxed),
            localcdn_substitutions: self.localcdn_substitutions.load(Ordering::Relaxed),
            params_stripped: self.params_stripped.load(Ordering::Relaxed),
            startup_ms,
            avg_eval_us,
        }
    }
}

/// Unified privacy evaluation facade shared across the browser network pipeline and IPC server.
#[derive(Debug, Clone)]
pub struct PrivacyBroker {
    policy: PrivacyPolicy,
    container_overrides: BTreeMap<ContainerId, PrivacyTier>,
    sinkhole: DomainSinkhole,
    fst_sinkhole: FstDomainSinkhole,
    dns_uncloaker: DnsUncloaker,
    adblock: Arc<AdblockEngine>,
    html_filter: HtmlRewriterFilter,
    localcdn: LocalCdnRegistry,
    sanitizer: UrlSanitizer,
    fingerprint: FingerprintDefense,
    ml_filter: Option<Arc<Mutex<MlContentFilter>>>,
    telemetry: Arc<BrokerTelemetry>,
}

impl Default for PrivacyBroker {
    fn default() -> Self {
        Self::new(PrivacyPolicy::default())
    }
}

impl PrivacyBroker {
    /// Creates a new broker initialized with the given [`PrivacyPolicy`].
    #[must_use]
    pub fn new(policy: PrivacyPolicy) -> Self {
        let start = Instant::now();
        let dns_uncloaker = DnsUncloaker::system()
            .unwrap_or_else(|_| DnsUncloaker::with_mock(MockDnsLookup::new()));
        let telemetry = Arc::new(BrokerTelemetry::default());
        let broker = Self {
            policy,
            container_overrides: BTreeMap::new(),
            sinkhole: DomainSinkhole::new(),
            fst_sinkhole: FstDomainSinkhole::new(),
            dns_uncloaker,
            adblock: Arc::new(AdblockEngine::default()),
            html_filter: HtmlRewriterFilter::new(),
            localcdn: LocalCdnRegistry::with_bundled_assets(),
            sanitizer: UrlSanitizer::new(),
            fingerprint: FingerprintDefense::new(),
            ml_filter: None,
            telemetry,
        };
        broker
            .telemetry
            .startup_us
            .store(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        broker
    }

    /// Creates a broker preloaded with the built-in offline HaGeZi FST, EasyList/uBO
    /// ruleset, LocalCDN SRI bundles, and ClearURLs sanitizer.
    #[must_use]
    pub fn with_default_bundled_lists() -> Self {
        let start = Instant::now();
        let mut broker = Self::new(PrivacyPolicy::default());
        broker.fst_sinkhole =
            FstDomainSinkhole::from_lists([("hagezi-multi-pro", DEFAULT_BUNDLED_HAGEZI_LIST)]);
        broker.adblock = Arc::new(AdblockEngine::from_filter_lists(&[
            DEFAULT_BUNDLED_ADBLOCK_LIST,
        ]));
        broker
            .telemetry
            .startup_us
            .store(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        broker
    }

    /// Fast cold-load constructor from precompiled HaGeZi FST bytes and `adblock-rust` `.dat` bytes.
    pub fn from_precompiled(
        fst_bytes: &[u8],
        adblock_dat: &[u8],
        policy: PrivacyPolicy,
    ) -> Result<Self> {
        let start = Instant::now();
        let fst_sinkhole = FstDomainSinkhole::from_bytes(fst_bytes)
            .context("failed to load precompiled FST sinkhole")?;
        let adblock = AdblockEngine::from_serialized(adblock_dat)
            .context("failed to load precompiled adblock .dat")?;
        let mut broker = Self::new(policy);
        broker.fst_sinkhole = fst_sinkhole;
        broker.adblock = Arc::new(adblock);
        broker
            .telemetry
            .startup_us
            .store(start.elapsed().as_micros() as u64, Ordering::Relaxed);
        Ok(broker)
    }

    /// Returns the monotonic policy/rule generation counter used to invalidate response caches.
    #[must_use]
    pub fn policy_generation(&self) -> u64 {
        self.telemetry.policy_generation.load(Ordering::Acquire)
    }

    /// Increments the monotonic policy/rule generation counter and returns the new value.
    pub fn bump_policy_generation(&self) -> u64 {
        self.telemetry
            .policy_generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Returns a reference to the active [`PrivacyPolicy`].
    #[must_use]
    pub fn policy(&self) -> &PrivacyPolicy {
        &self.policy
    }

    /// Returns a mutable reference to the active [`PrivacyPolicy`].
    pub fn policy_mut(&mut self) -> &mut PrivacyPolicy {
        self.bump_policy_generation();
        &mut self.policy
    }

    /// Sets a tier override scoped to a [`ContainerId`].
    pub fn set_container_override(&mut self, container_id: ContainerId, tier: PrivacyTier) {
        self.container_overrides.insert(container_id, tier);
        self.bump_policy_generation();
    }

    /// Clears a [`ContainerId`]-scoped tier override.
    pub fn clear_container_override(&mut self, container_id: &ContainerId) -> Option<PrivacyTier> {
        let prev = self.container_overrides.remove(container_id);
        if prev.is_some() {
            self.bump_policy_generation();
        }
        prev
    }

    /// Returns a reference to the legacy in-memory [`DomainSinkhole`].
    #[must_use]
    pub fn sinkhole(&self) -> &DomainSinkhole {
        &self.sinkhole
    }

    /// Returns a mutable reference to the legacy in-memory [`DomainSinkhole`].
    pub fn sinkhole_mut(&mut self) -> &mut DomainSinkhole {
        self.bump_policy_generation();
        &mut self.sinkhole
    }

    /// Returns a reference to the compiled [`FstDomainSinkhole`].
    #[must_use]
    pub fn fst_sinkhole(&self) -> &FstDomainSinkhole {
        &self.fst_sinkhole
    }

    /// Replaces the compiled [`FstDomainSinkhole`].
    pub fn set_fst_sinkhole(&mut self, sinkhole: FstDomainSinkhole) {
        self.fst_sinkhole = sinkhole;
        self.bump_policy_generation();
    }

    /// Returns a reference to the [`FingerprintDefense`] engine.
    #[must_use]
    pub fn fingerprint_defense(&self) -> &FingerprintDefense {
        &self.fingerprint
    }

    /// Replaces the [`FingerprintDefense`] engine (e.g., to inject a deterministic session secret
    /// or custom `fp_scripts` signatures) and bumps `policy_generation()`.
    pub fn set_fingerprint_defense(&mut self, defense: FingerprintDefense) {
        self.fingerprint = defense;
        self.bump_policy_generation();
    }

    /// Resolves the effective [`FingerprintLevel`] (`0`–`4`) for `site_host`.
    #[must_use]
    pub fn effective_fingerprint_level(&self, site_host: &str) -> FingerprintLevel {
        self.policy.effective_fingerprint_level(site_host)
    }

    /// Sets the global default [`FingerprintLevel`] (`0`–`4`) and bumps `policy_generation()`.
    pub fn set_fingerprint_level(&mut self, level: FingerprintLevel) {
        self.policy.set_fingerprint_level(level);
        self.bump_policy_generation();
    }

    /// Sets a per-domain [`FingerprintLevel`] override (`0`–`4`) and bumps `policy_generation()`.
    pub fn set_fingerprint_domain_override(&mut self, domain: &str, level: FingerprintLevel) {
        self.policy.set_fingerprint_domain_override(domain, level);
        self.bump_policy_generation();
    }

    /// Clears a per-domain [`FingerprintLevel`] override and bumps `policy_generation()` if changed.
    pub fn clear_fingerprint_domain_override(&mut self, domain: &str) -> Option<FingerprintLevel> {
        let prev = self.policy.clear_fingerprint_domain_override(domain);
        if prev.is_some() {
            self.bump_policy_generation();
        }
        prev
    }

    /// Derives the deterministic per-session, per-`(ContainerId, eTLD+1)` farbling seed for a tab.
    #[must_use]
    pub fn farbling_seed_for_context(&self, container_id: &ContainerId, site_host: &str) -> u64 {
        self.fingerprint.derive_seed(container_id, site_host)
    }

    /// Builds the anti-fingerprinting JS preamble for `(container_id, site_host)` based on its
    /// effective [`FingerprintLevel`] (`None` when `Level0Off`).
    #[must_use]
    pub fn fingerprint_js_for_context(
        &self,
        container_id: &ContainerId,
        site_host: &str,
    ) -> Option<String> {
        let level = self.effective_fingerprint_level(site_host);
        let seed = self.farbling_seed_for_context(container_id, site_host);
        FingerprintDefense::build_fingerprint_js(level, seed)
    }

    /// Sanitizes outbound HTTP request headers according to the effective [`FingerprintLevel`]
    /// for `site_host`.
    pub fn sanitize_fingerprint_headers(
        &self,
        site_host: &str,
        headers: &mut Vec<(String, String)>,
    ) {
        let level = self.effective_fingerprint_level(site_host);
        FingerprintDefense::sanitize_request_headers(level, headers);
    }

    /// Attaches an optional Tier-1/Tier-2 [`MlContentFilter`] escalation hook invoked only
    /// when deterministic Layer-0/Layer-1 checks would otherwise return [`PrivacyDecision::Allow`].
    #[must_use]
    pub fn with_ml_filter(mut self, filter: Arc<Mutex<MlContentFilter>>) -> Self {
        self.ml_filter = Some(filter);
        self.bump_policy_generation();
        self
    }

    /// Replaces or clears the optional [`MlContentFilter`] escalation hook and invalidates
    /// downstream response caches.
    pub fn set_ml_filter(&mut self, filter: Option<Arc<Mutex<MlContentFilter>>>) {
        self.ml_filter = filter;
        self.bump_policy_generation();
    }

    /// Returns a cloned handle to the attached [`MlContentFilter`], if configured.
    #[must_use]
    pub fn ml_filter(&self) -> Option<Arc<Mutex<MlContentFilter>>> {
        self.ml_filter.as_ref().map(Arc::clone)
    }

    /// Feeds an explicit user Block (`true`) or Allow (`false`) override directly into the
    /// attached [`MlContentFilter`]'s `<5 ms` online FTRL/prototype learner and encrypted replay store.
    pub fn record_ml_user_feedback(
        &self,
        req: &EvaluateRequest,
        target_block: bool,
    ) -> Result<Option<CascadeDecision>> {
        let Some(ref ml_lock) = self.ml_filter else {
            return Ok(None);
        };
        let obs = build_ml_observation(req);
        let mut guard = ml_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let decision = guard.record_user_feedback(&obs, target_block)?;
        drop(guard);
        self.bump_policy_generation();
        Ok(Some(decision))
    }

    /// Returns a reference to the [`DnsUncloaker`].
    #[must_use]
    pub fn dns_uncloaker(&self) -> &DnsUncloaker {
        &self.dns_uncloaker
    }

    /// Replaces the [`DnsUncloaker`] (e.g., with a [`MockDnsLookup`] for offline testing).
    pub fn set_dns_uncloaker(&mut self, uncloaker: DnsUncloaker) {
        self.dns_uncloaker = uncloaker;
    }

    /// Configures a persistent SQLite DNS cache at `cache_path` (e.g. `<profile_root>/dns_cache.sqlite3`),
    /// hydrating non-expired entries immediately.
    pub fn enable_dns_cache(&mut self, cache_path: std::path::PathBuf) -> Result<()> {
        self.dns_uncloaker = DnsUncloaker::with_cache_path(Some(cache_path))?;
        Ok(())
    }

    /// Flushes any pending persistent DNS cache writes to disk.
    pub fn flush_dns_cache(&self) -> Result<()> {
        self.dns_uncloaker.flush()
    }

    /// Returns a reference to the [`AdblockEngine`].
    #[must_use]
    pub fn adblock(&self) -> &AdblockEngine {
        &self.adblock
    }

    /// Replaces the [`AdblockEngine`].
    pub fn set_adblock(&mut self, adblock: AdblockEngine) {
        self.adblock = Arc::new(adblock);
        self.bump_policy_generation();
    }

    /// Returns a reference to the [`LocalCdnRegistry`].
    #[must_use]
    pub fn localcdn(&self) -> &LocalCdnRegistry {
        &self.localcdn
    }

    /// Returns a mutable reference to the [`LocalCdnRegistry`].
    pub fn localcdn_mut(&mut self) -> &mut LocalCdnRegistry {
        self.bump_policy_generation();
        &mut self.localcdn
    }

    /// Returns a reference to the [`UrlSanitizer`].
    #[must_use]
    pub fn sanitizer(&self) -> &UrlSanitizer {
        &self.sanitizer
    }

    /// Returns a mutable reference to the [`UrlSanitizer`].
    pub fn sanitizer_mut(&mut self) -> &mut UrlSanitizer {
        self.bump_policy_generation();
        &mut self.sanitizer
    }

    /// Returns the effective [`PrivacyTier`] for `host` (respecting per-domain overrides).
    #[must_use]
    pub fn effective_tier(&self, host: &str) -> PrivacyTier {
        self.policy.effective_tier(host)
    }

    /// Resolves the effective [`PrivacyTier`] considering `site_host` override, `request_host`
    /// override, [`ContainerId`] override, and global default.
    #[must_use]
    pub fn effective_tier_for_context(
        &self,
        site_host: &str,
        request_host: &str,
        container_id: &ContainerId,
    ) -> PrivacyTier {
        if let Some(tier) = self.policy.domain_override_match(site_host) {
            return tier;
        }
        if !request_host.is_empty()
            && let Some(tier) = self.policy.domain_override_match(request_host)
        {
            return tier;
        }
        if let Some(&tier) = self.container_overrides.get(container_id) {
            return tier;
        }
        self.policy.default_tier
    }

    /// Evaluates a DNS request and its resolved CNAME chain against both the FST sinkhole
    /// and the dynamic `DomainSinkhole`.
    ///
    /// When the effective tier for the queried host disables CNAME uncloaking, only
    /// `chain[0]` is evaluated.
    #[must_use]
    pub fn evaluate_dns_chain(&self, chain: &[&str]) -> SinkholeVerdict {
        let Some(first) = chain.first() else {
            return SinkholeVerdict::Allowed;
        };
        let tier = self.effective_tier(first);
        let preset = TierPreset::for_tier(tier);
        let effective_chain = if preset.cname_uncloaking {
            chain
        } else {
            &chain[..1]
        };

        let fst_verdict = self.fst_sinkhole.evaluate_chain(effective_chain);
        if matches!(fst_verdict, SinkholeVerdict::Blocked { .. }) {
            return fst_verdict;
        }
        self.sinkhole.evaluate_chain(effective_chain)
    }

    /// Sanitizes tracking parameters (and redirectors on Strict/Paranoid) from `url`.
    #[must_use]
    pub fn sanitize_url(&self, url: &Url) -> SanitizeResult {
        let tier = url
            .host_str()
            .map_or(self.policy.default_tier, |host| self.effective_tier(host));
        self.sanitizer.sanitize(url, tier)
    }

    /// Evaluates a single network request strictly in-memory (`<0.5 ms` p95 target) across
    /// Layer 0 (cached DNS/CNAME + HaGeZi FST) and Layer 1 (`adblock-rust` + LocalCDN +
    /// ClearURLs + HTTPS-Only).
    pub fn evaluate_request(&self, req: &EvaluateRequest) -> PrivacyDecision {
        self.evaluate_request_with_options(req, true)
    }

    pub(crate) fn evaluate_request_with_options(
        &self,
        req: &EvaluateRequest,
        apply_https_only_upgrade: bool,
    ) -> PrivacyDecision {
        let started = Instant::now();
        let Ok(parsed_url) = Url::parse(&req.url) else {
            return self.finish_allow(req, String::new(), started);
        };

        if !matches!(parsed_url.scheme(), "http" | "https" | "ws" | "wss") {
            return self.finish_allow(req, String::new(), started);
        }

        let request_host = parsed_url
            .host_str()
            .map(policy::normalize_host)
            .unwrap_or_default();
        let top_level_url = req
            .top_level_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| req.source_url.as_deref().filter(|s| !s.is_empty()));
        let site_host = top_level_url
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(policy::normalize_host))
            .unwrap_or_else(|| request_host.clone());

        let tier = self.effective_tier_for_context(&site_host, &request_host, &req.container_id);
        let preset = TierPreset::for_tier(tier);

        // Layer 0: DNS + cached CNAME uncloaking against FST + dynamic sinkhole
        if !request_host.is_empty() {
            let owned_chain: Vec<String> = if preset.cname_uncloaking {
                self.dns_uncloaker
                    .cached_chain_for_container(&request_host, req.container_id.is_ephemeral())
                    .unwrap_or_else(|| vec![request_host.clone()])
            } else {
                vec![request_host.clone()]
            };
            let chain_refs: Vec<&str> = owned_chain.iter().map(String::as_str).collect();

            let verdict = {
                let v1 = self.fst_sinkhole.evaluate_chain(&chain_refs);
                if matches!(v1, SinkholeVerdict::Blocked { .. }) {
                    v1
                } else {
                    self.sinkhole.evaluate_chain(&chain_refs)
                }
            };

            if let SinkholeVerdict::Blocked {
                matched_rule,
                source_id,
                cname_uncloaked,
                ..
            } = verdict
            {
                let latency_us = started.elapsed().as_micros() as u64;
                self.telemetry
                    .total_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .blocked_requests
                    .fetch_add(1, Ordering::Relaxed);
                if cname_uncloaked {
                    self.telemetry
                        .cname_uncloaked_blocks
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.telemetry
                    .total_eval_us
                    .fetch_add(latency_us, Ordering::Relaxed);

                let event = PrivacyFilterEvent {
                    timestamp_ms: now_epoch_ms(),
                    url: req.url.clone(),
                    source_host: site_host,
                    resource_kind: req.resource_kind,
                    decision: if cname_uncloaked {
                        PrivacyDecisionKind::BlockedCname
                    } else {
                        PrivacyDecisionKind::BlockedDns
                    },
                    rule: Some(matched_rule),
                    source_list: Some(source_id),
                    latency_us,
                };
                self.telemetry.record_event(event.clone());
                return PrivacyDecision::Blocked { event };
            }
        }

        // Layer 1A: adblock-rust network filtering ($third-party, $domain=, @@, $important)
        let ab = self.adblock.check_network(
            &req.url,
            req.source_url.as_deref().unwrap_or(""),
            top_level_url,
            req.resource_kind,
        );
        if ab.blocked {
            let latency_us = started.elapsed().as_micros() as u64;
            self.telemetry
                .total_requests
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .blocked_requests
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .total_eval_us
                .fetch_add(latency_us, Ordering::Relaxed);

            let event = PrivacyFilterEvent {
                timestamp_ms: now_epoch_ms(),
                url: req.url.clone(),
                source_host: site_host,
                resource_kind: req.resource_kind,
                decision: PrivacyDecisionKind::BlockedAdblock,
                rule: ab.rule,
                source_list: Some("adblock-rust".to_owned()),
                latency_us,
            };
            self.telemetry.record_event(event.clone());
            return PrivacyDecision::Blocked { event };
        }

        // Layer 1A.5: Controllable Fingerprint Resistance known `fp_scripts` blocking (Level 1+)
        let fp_level = self.effective_fingerprint_level(&site_host);
        if fp_level >= FingerprintLevel::Level1Passive {
            let is_third_party = policy::is_third_party_host(&request_host, &site_host);
            if let Some(matched_sig) =
                self.fingerprint
                    .match_fp_script(&req.url, req.resource_kind, is_third_party)
            {
                let latency_us = started.elapsed().as_micros() as u64;
                self.telemetry
                    .total_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .blocked_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.telemetry
                    .total_eval_us
                    .fetch_add(latency_us, Ordering::Relaxed);

                let event = PrivacyFilterEvent {
                    timestamp_ms: now_epoch_ms(),
                    url: req.url.clone(),
                    source_host: site_host,
                    resource_kind: req.resource_kind,
                    decision: PrivacyDecisionKind::BlockedAdblock,
                    rule: Some(format!("fp-script:{matched_sig}")),
                    source_list: Some("fingerprint-defense".to_owned()),
                    latency_us,
                };
                self.telemetry.record_event(event.clone());
                return PrivacyDecision::Blocked { event };
            }
        }

        // Layer 1B: LocalCDN SRI-verified asset substitution
        if !req.is_main_frame
            && matches!(
                req.resource_kind,
                ResourceKind::Script | ResourceKind::Stylesheet | ResourceKind::Other
            )
            && let Some(sub) = self
                .localcdn
                .match_and_substitute(&parsed_url, preset.local_cdn_full)
        {
            let latency_us = started.elapsed().as_micros() as u64;
            self.telemetry
                .total_requests
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .localcdn_substitutions
                .fetch_add(1, Ordering::Relaxed);
            self.telemetry
                .total_eval_us
                .fetch_add(latency_us, Ordering::Relaxed);

            let event = PrivacyFilterEvent {
                timestamp_ms: now_epoch_ms(),
                url: req.url.clone(),
                source_host: site_host,
                resource_kind: req.resource_kind,
                decision: PrivacyDecisionKind::SubstitutedLocalCdn,
                rule: Some(sub.asset_id),
                source_list: Some("localcdn".to_owned()),
                latency_us,
            };
            self.telemetry.record_event(event.clone());
            return PrivacyDecision::Substitute {
                status: sub.status,
                headers: sub.headers,
                body: sub.body,
                event,
            };
        }

        // Layer 1C: ClearURLs tracking param / redirector stripping + $removeparam + HTTPS-Only
        let sanitized = self.sanitizer.sanitize(&parsed_url, tier);
        let mut working_url = sanitized.url.clone();
        let mut stripped_count = sanitized.stripped_params.len() as u64;
        let mut rule_notes: Vec<String> = sanitized.stripped_params.clone();
        if sanitized.unwrapped_redirect {
            rule_notes.push("redirect-unwrap".to_owned());
        }

        if let Some(rewritten) = ab.rewritten_url
            && !sanitized.was_modified()
            && let Ok(rw_url) = Url::parse(&rewritten)
            && rw_url != working_url
        {
            working_url = rw_url;
            stripped_count += 1;
            rule_notes.push("removeparam".to_owned());
        }

        if apply_https_only_upgrade
            && preset.https_only
            && let Some(upgraded) = policy::upgrade_https_only(&working_url)
        {
            working_url = upgraded;
            rule_notes.push("https-only".to_owned());
        }

        if working_url != parsed_url {
            let latency_us = started.elapsed().as_micros() as u64;
            self.telemetry
                .total_requests
                .fetch_add(1, Ordering::Relaxed);
            if stripped_count > 0 {
                self.telemetry
                    .params_stripped
                    .fetch_add(stripped_count, Ordering::Relaxed);
            }
            self.telemetry
                .total_eval_us
                .fetch_add(latency_us, Ordering::Relaxed);

            let event = PrivacyFilterEvent {
                timestamp_ms: now_epoch_ms(),
                url: req.url.clone(),
                source_host: site_host,
                resource_kind: req.resource_kind,
                decision: PrivacyDecisionKind::SanitizedUrl,
                rule: if rule_notes.is_empty() {
                    None
                } else {
                    Some(rule_notes.join(","))
                },
                source_list: Some("clearurls".to_owned()),
                latency_us,
            };
            self.telemetry.record_event(event.clone());
            return PrivacyDecision::RedirectSanitized {
                sanitized_url: working_url.to_string(),
                event,
            };
        }

        self.finish_allow(req, site_host, started)
    }

    fn finish_allow(
        &self,
        req: &EvaluateRequest,
        site_host: String,
        started: Instant,
    ) -> PrivacyDecision {
        // Optional Tier-1/Tier-2 ML escalation hook on deterministic `Allow` decisions.
        // Zero overhead when `ml_filter` is `None`.
        let mut ml_warn_rule: Option<String> = None;
        if let Some(ref ml_lock) = self.ml_filter {
            let obs = build_ml_observation(req);
            let eval_res = {
                let mut guard = ml_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.evaluate(&obs)
            };
            match eval_res {
                Ok(decision) => match decision.action {
                    CascadeAction::Block => {
                        let latency_us = started.elapsed().as_micros() as u64;
                        self.telemetry
                            .total_requests
                            .fetch_add(1, Ordering::Relaxed);
                        self.telemetry
                            .blocked_requests
                            .fetch_add(1, Ordering::Relaxed);
                        self.telemetry
                            .total_eval_us
                            .fetch_add(latency_us, Ordering::Relaxed);
                        let event = PrivacyFilterEvent {
                            timestamp_ms: now_epoch_ms(),
                            url: req.url.clone(),
                            source_host: site_host,
                            resource_kind: req.resource_kind,
                            decision: PrivacyDecisionKind::BlockedAdblock,
                            rule: Some(format!(
                                "ml:p={:.2}:t2={}",
                                decision.probability, decision.escalated_to_tier2
                            )),
                            source_list: Some("ml-filter".to_owned()),
                            latency_us,
                        };
                        self.telemetry.record_event(event.clone());
                        return PrivacyDecision::Blocked { event };
                    }
                    CascadeAction::WarnOrEscalate => {
                        ml_warn_rule = Some(format!(
                            "ml-warn:p={:.2}:t2={}",
                            decision.probability, decision.escalated_to_tier2
                        ));
                    }
                    CascadeAction::Allow => {}
                },
                Err(err) => {
                    tracing::debug!(?err, url = %req.url, "ML escalation hook error; failing open to Allow");
                }
            }
        }

        let latency_us = started.elapsed().as_micros() as u64;
        self.telemetry
            .total_requests
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .total_eval_us
            .fetch_add(latency_us, Ordering::Relaxed);

        let source_list = ml_warn_rule.as_ref().map(|_| "ml-filter".to_owned());
        let event = PrivacyFilterEvent {
            timestamp_ms: now_epoch_ms(),
            url: req.url.clone(),
            source_host: site_host,
            resource_kind: req.resource_kind,
            decision: PrivacyDecisionKind::Allowed,
            rule: ml_warn_rule,
            source_list,
            latency_us,
        };
        self.telemetry.record_event(event.clone());
        PrivacyDecision::Allow { event }
    }

    /// Resolves cosmetic CSS and scriptlets for `url`.
    #[must_use]
    pub fn cosmetic_for_url(&self, url: &Url) -> CosmeticBundle {
        let bundle = self.adblock.cosmetic_resources(url.as_str());
        if !bundle.css.is_empty() || !bundle.scriptlets.is_empty() {
            self.telemetry
                .cosmetic_rules_applied
                .fetch_add(1, Ordering::Relaxed);
        }
        bundle
    }

    /// Filters HTML bytes for `url` via `lol_html` when `html_filtering` is enabled for the
    /// host's effective tier, skipping unsupported uBO procedural selectors cleanly.
    #[must_use]
    pub fn filter_html(&self, url: &Url, html: &[u8]) -> (Vec<u8>, u64) {
        self.filter_html_with_selectors(url, html, &[])
    }

    /// Filters HTML bytes with additional CSS selectors alongside defaults and `<a ping>` stripping.
    #[must_use]
    pub fn filter_html_with_selectors(
        &self,
        url: &Url,
        html: &[u8],
        extra_selectors: &[&str],
    ) -> (Vec<u8>, u64) {
        self.filter_html_for_context(url, "", &ContainerId::default_container(), html, extra_selectors)
    }

    /// Filters HTML bytes using container- and site-aware tier resolution
    /// (`effective_tier_for_context`), keeping proxy and IPC evaluation consistent.
    #[must_use]
    pub fn filter_html_for_context(
        &self,
        url: &Url,
        site_host: &str,
        container_id: &ContainerId,
        html: &[u8],
        extra_selectors: &[&str],
    ) -> (Vec<u8>, u64) {
        let host = url.host_str().unwrap_or("");
        let effective_site = if site_host.is_empty() { host } else { site_host };
        let tier = self.effective_tier_for_context(effective_site, host, container_id);
        let preset = TierPreset::for_tier(tier);
        if !preset.html_filtering {
            return (html.to_vec(), 0);
        }

        let (filtered, stripped) =
            self.html_filter
                .filter_html_with_options(html, extra_selectors, true, true);
        if stripped > 0 {
            self.telemetry
                .html_elements_stripped
                .fetch_add(stripped, Ordering::Relaxed);
            self.telemetry.record_event(PrivacyFilterEvent {
                timestamp_ms: now_epoch_ms(),
                url: url.to_string(),
                source_host: policy::normalize_host(effective_site),
                resource_kind: ResourceKind::Document,
                decision: PrivacyDecisionKind::FilteredHtml,
                rule: Some(format!("lol-html({stripped})")),
                source_list: Some("html-filter".to_owned()),
                latency_us: 0,
            });
        }
        (filtered, stripped)
    }

    /// Handles a single [`PrivacyRequest`] received over `PrivacyControlServer`, sending the
    /// response on `req.reply_tx`. Returns `false` when `PrivacyRequest::Shutdown` is received.
    pub fn handle_ipc_request(&self, req: PrivacyRequest) -> bool {
        match req {
            PrivacyRequest::EvaluateOnly {
                tab_id,
                container_id,
                url,
                source_url,
                top_level_url,
                resource_kind,
                is_main_frame,
                reply_tx,
            } => {
                let eval_req = EvaluateRequest {
                    tab_id,
                    container_id,
                    url,
                    source_url,
                    top_level_url,
                    resource_kind,
                    is_main_frame,
                };
                let decision = self.evaluate_request(&eval_req);
                let _ = reply_tx.send(decision.into_ipc_response());
                true
            }
            PrivacyRequest::CosmeticForUrl { url, reply_tx, .. } => {
                let bundle = Url::parse(&url)
                    .map(|u| self.cosmetic_for_url(&u))
                    .unwrap_or_default();
                let _ = reply_tx.send(PrivacyResponse::CosmeticRules {
                    css: bundle.css,
                    scriptlets: bundle.scriptlets,
                    generichide: bundle.generichide,
                });
                true
            }
            PrivacyRequest::FilterHtml {
                url,
                html_bytes,
                reply_tx,
                ..
            } => {
                let (filtered, stripped_count) = match Url::parse(&url) {
                    Ok(u) => self.filter_html(&u, &html_bytes),
                    Err(_) => (html_bytes, 0),
                };
                let _ = reply_tx.send(PrivacyResponse::FilteredHtml {
                    html_bytes: filtered,
                    stripped_count,
                });
                true
            }
            PrivacyRequest::Shutdown => false,
        }
    }

    /// Registers a live push sink receiving [`PrivacyFilterEvent`] updates without polling.
    pub fn set_event_sink(&self, sink: Arc<dyn PrivacyEventSink>) {
        self.telemetry.set_event_sink(Some(sink));
    }

    /// Clears any previously registered [`PrivacyEventSink`].
    pub fn clear_event_sink(&self) {
        self.telemetry.set_event_sink(None);
    }

    /// Starts the unified pure-Rust Network Process typed IPC server (`0600` Unix domain socket)
    /// serving HTTP/1.1, HTTP/2, HTTP/3 (`quinn`/`h3`), and WebTransport (`wtransport`) requests
    /// through this [`PrivacyBroker`].
    pub fn start_net_ipc_server(
        broker: Arc<RwLock<Self>>,
        socket_path: std::path::PathBuf,
        runtime: tokio::runtime::Handle,
        config: NetIpcServerConfig,
    ) -> Result<NetIpcServerHandle> {
        net_ipc_server::start_net_ipc_server(broker, socket_path, runtime, config)
    }

    /// Returns a snapshot of aggregated privacy filter metrics.
    #[must_use]
    pub fn stats(&self) -> PrivacyStatsSnapshot {
        self.telemetry.snapshot()
    }

    /// Returns up to `limit` most recent [`PrivacyFilterEvent`] entries (newest last).
    #[must_use]
    pub fn recent_events(&self, limit: usize) -> Vec<PrivacyFilterEvent> {
        let guard = self
            .telemetry
            .recent_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let len = guard.len();
        let skip = len.saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    /// Records a DNS/CNAME evaluation triggered outside `evaluate_request` (e.g., proxy `CONNECT`).
    pub(crate) fn record_proxy_dns_verdict(
        &self,
        host: &str,
        verdict: &SinkholeVerdict,
        latency_us: u64,
    ) {
        self.telemetry
            .total_requests
            .fetch_add(1, Ordering::Relaxed);
        self.telemetry
            .total_eval_us
            .fetch_add(latency_us, Ordering::Relaxed);

        let event = match verdict {
            SinkholeVerdict::Blocked {
                matched_rule,
                source_id,
                cname_uncloaked,
                ..
            } => {
                self.telemetry
                    .blocked_requests
                    .fetch_add(1, Ordering::Relaxed);
                if *cname_uncloaked {
                    self.telemetry
                        .cname_uncloaked_blocks
                        .fetch_add(1, Ordering::Relaxed);
                }
                PrivacyFilterEvent {
                    timestamp_ms: now_epoch_ms(),
                    url: format!("https://{host}/"),
                    source_host: host.to_owned(),
                    resource_kind: ResourceKind::Other,
                    decision: if *cname_uncloaked {
                        PrivacyDecisionKind::BlockedCname
                    } else {
                        PrivacyDecisionKind::BlockedDns
                    },
                    rule: Some(matched_rule.clone()),
                    source_list: Some(source_id.clone()),
                    latency_us,
                }
            }
            SinkholeVerdict::Allowed => PrivacyFilterEvent {
                timestamp_ms: now_epoch_ms(),
                url: format!("https://{host}/"),
                source_host: host.to_owned(),
                resource_kind: ResourceKind::Other,
                decision: PrivacyDecisionKind::Allowed,
                rule: None,
                source_list: None,
                latency_us,
            },
        };
        self.telemetry.record_event(event);
    }
}

/// Runs the blocking IPC server loop for a [`PrivacyControlServer`], dispatching each
/// [`PrivacyRequest`] to `broker` until [`PrivacyRequest::Shutdown`] or channel close.
pub fn serve_ipc_channel(
    server: PrivacyControlServer,
    broker: Arc<RwLock<PrivacyBroker>>,
) -> Result<()> {
    let rx = server
        .accept()
        .context("failed to accept PrivacyControlServer client")?;
    while let Ok(req) = rx.recv() {
        let keep_running = {
            let guard = broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.handle_ipc_request(req)
        };
        if !keep_running {
            break;
        }
    }
    Ok(())
}

/// Spawns [`serve_ipc_channel`] on a dedicated OS thread for `browser-shell` / renderer IPC.
pub fn spawn_ipc_server(
    server: PrivacyControlServer,
    broker: Arc<RwLock<PrivacyBroker>>,
) -> JoinHandle<Result<()>> {
    thread::Builder::new()
        .name("privacy-ipc-server".to_owned())
        .spawn(move || serve_ipc_channel(server, broker))
        .expect("spawn privacy-ipc-server thread")
}

fn build_ml_observation(req: &EvaluateRequest) -> FilterObservation {
    let resource_kind = match req.resource_kind {
        ResourceKind::Document => FilterResourceKind::Document,
        ResourceKind::Subdocument => FilterResourceKind::Subframe,
        ResourceKind::Script => FilterResourceKind::Script,
        ResourceKind::Stylesheet => FilterResourceKind::Stylesheet,
        ResourceKind::Image => FilterResourceKind::Image,
        ResourceKind::XhrFetch => FilterResourceKind::XhrFetch,
        ResourceKind::Ping => FilterResourceKind::Beacon,
        ResourceKind::Font | ResourceKind::Media | ResourceKind::WebSocket | ResourceKind::Other => {
            FilterResourceKind::Other
        }
    };
    let category_hint = if req.is_main_frame || matches!(req.resource_kind, ResourceKind::Document)
    {
        FilterCategory::PhishingScam
    } else {
        FilterCategory::AdTracker
    };
    FilterObservation {
        url: req.url.clone(),
        top_level_url: req.top_level_url.clone().or_else(|| req.source_url.clone()),
        resource_kind,
        category_hint,
        ..Default::default()
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_combines_policy_sinkhole_and_sanitizer() {
        let mut broker = PrivacyBroker::default();
        broker
            .sinkhole_mut()
            .add_domain("metrics.tracker.example", "hagezi-pro");

        let verdict = broker.evaluate_dns_chain(&[
            "analytics.shop.example",
            "cname.metrics.tracker.example",
        ]);
        assert!(matches!(
            verdict,
            SinkholeVerdict::Blocked {
                cname_uncloaked: true,
                ..
            }
        ));

        let url = Url::parse("https://shop.example/item?id=42&utm_source=email&fbclid=abc")
            .expect("valid test url");
        let sanitized = broker.sanitize_url(&url);
        assert_eq!(sanitized.url.as_str(), "https://shop.example/item?id=42");
        assert_eq!(sanitized.stripped_params, vec!["utm_source", "fbclid"]);
    }

    #[test]
    fn evaluate_request_is_shared_ref_and_pushes_to_event_sink() {
        struct RecordingSink {
            events: Mutex<Vec<PrivacyFilterEvent>>,
        }
        impl PrivacyEventSink for RecordingSink {
            fn on_privacy_event(&self, event: PrivacyFilterEvent) {
                self.events.lock().unwrap().push(event);
            }
        }

        let broker = PrivacyBroker::with_default_bundled_lists();
        let sink = Arc::new(RecordingSink {
            events: Mutex::new(Vec::new()),
        });
        broker.set_event_sink(sink.clone());

        let decision = broker.evaluate_request(&EvaluateRequest {
            tab_id: TabId::new(),
            container_id: ContainerId::default_container(),
            url: "https://doubleclick.net/pixel.gif".to_owned(),
            source_url: Some("https://example.org/".to_owned()),
            top_level_url: Some("https://example.org/".to_owned()),
            resource_kind: ResourceKind::Image,
            is_main_frame: false,
        });
        assert!(matches!(decision, PrivacyDecision::Blocked { .. }));

        let recorded = sink.events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].decision, PrivacyDecisionKind::BlockedDns);
        drop(recorded);

        broker.clear_event_sink();
    }

    #[test]
    fn ml_escalation_hook_blocks_suspicious_allowed_request_and_supports_online_feedback() {
        use ml_filter::CascadeConfig;

        let tab_id = TabId::new();
        let container_id = ContainerId::default_container();
        // Suspicious third-party ad/tracker URL not present in static HaGeZi/adblock fixtures
        let suspicious_req = EvaluateRequest {
            tab_id,
            container_id: container_id.clone(),
            url: "https://cdn.taboola-partner.example/outbrain/prebid/sponsored/track.js?pixel=1&uid=9876543210abcdef&utm_campaign=retarget&click=1".to_owned(),
            source_url: Some("https://news.example.org/article".to_owned()),
            top_level_url: Some("https://news.example.org/article".to_owned()),
            resource_kind: ResourceKind::Script,
            is_main_frame: false,
        };
        let benign_req = EvaluateRequest {
            tab_id,
            container_id,
            url: "https://news.example.org/assets/app.js".to_owned(),
            source_url: Some("https://news.example.org/article".to_owned()),
            top_level_url: Some("https://news.example.org/article".to_owned()),
            resource_kind: ResourceKind::Script,
            is_main_frame: false,
        };

        // Without ML hook, deterministic broker allows (or sanitizes) unknown third-party host.
        let base_broker = PrivacyBroker::with_default_bundled_lists();
        let base_decision = base_broker.evaluate_request(&EvaluateRequest {
            url: "https://cdn.taboola-partner.example/outbrain/prebid/sponsored/track.js?pixel=1&uid=9876543210abcdef".to_owned(),
            ..suspicious_req.clone()
        });
        assert!(matches!(base_decision, PrivacyDecision::Allow { .. }));

        // Attach MlContentFilter escalation hook.
        let ml = Arc::new(Mutex::new(
            MlContentFilter::in_memory(CascadeConfig::default()).expect("in-memory ml filter"),
        ));
        let ml_broker = base_broker.with_ml_filter(Arc::clone(&ml));
        let gen_before = ml_broker.policy_generation();

        // Suspicious request escalates out of Allow -> Blocked by ml-filter!
        let ml_decision = ml_broker.evaluate_request(&EvaluateRequest {
            url: "https://cdn.taboola-partner.example/outbrain/prebid/sponsored/track.js?pixel=1&uid=9876543210abcdef".to_owned(),
            ..suspicious_req
        });
        match ml_decision {
            PrivacyDecision::Blocked { event } => {
                assert_eq!(event.source_list.as_deref(), Some("ml-filter"));
                assert!(event.rule.as_deref().unwrap_or("").starts_with("ml:"));
            }
            other => panic!("expected ML escalation to block suspicious request, got {other:?}"),
        }

        // Benign first-party asset remains Allowed.
        let benign_decision = ml_broker.evaluate_request(&benign_req);
        assert!(
            matches!(benign_decision, PrivacyDecision::Allow { .. }),
            "expected benign first-party script to remain allowed, got {benign_decision:?}"
        );

        // User feedback updates online head & bumps policy_generation.
        let fb = ml_broker
            .record_ml_user_feedback(&benign_req, false)
            .expect("record feedback")
            .expect("ml filter attached");
        assert_eq!(fb.action, CascadeAction::Allow);
        assert!(ml_broker.policy_generation() > gen_before);
    }
}
