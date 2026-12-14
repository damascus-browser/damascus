//! RFC 7838 `Alt-Svc` header parser, `(ContainerId, top_level_site)`-partitioned HTTP/3
//! endpoint cache, and DNS `HTTPS`/`SVCB` (RFC 9460) ALPN `h3` discovery.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use browser_core::ContainerId;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::rdata::svcb::{SVCB, SvcParamValue};
use hickory_resolver::proto::rr::{RData, RecordType};

use crate::policy::normalize_host;

/// RFC 7838 §3.1 default `ma` (max-age) is 24 hours.
pub const DEFAULT_ALT_SVC_MAX_AGE: Duration = Duration::from_secs(86_400);
/// Upper bound on cached `Alt-Svc` TTL (7 days) to avoid unbounded stale entries.
pub const MAX_ALT_SVC_TTL: Duration = Duration::from_secs(7 * 86_400);
/// Default temporary cooldown after an HTTP/3 QUIC handshake or transport failure.
pub const DEFAULT_H3_FAILURE_COOLDOWN: Duration = Duration::from_secs(120);
/// Hard cap on tracked `(container, top_level_site, origin)` entries to bound memory usage.
pub const MAX_ALT_SVC_ENTRIES: usize = 4_096;

/// A single parsed alternative service endpoint from `Alt-Svc` or DNS `HTTPS`/`SVCB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltSvcEndpoint {
    /// ALPN protocol token (e.g. `"h3"`, `"h3-29"`, `"h2"`).
    pub protocol: String,
    /// Optional alternative authority host (`None` means same host as the origin).
    pub host: Option<String>,
    /// Alternative port number.
    pub port: u16,
    /// Cache freshness lifetime (`ma=` parameter or DNS RR TTL).
    pub max_age: Duration,
    /// Whether `persist=1` was specified.
    pub persist: bool,
}

impl AltSvcEndpoint {
    /// Returns `true` if this endpoint advertises standard HTTP/3 (`h3`).
    #[must_use]
    pub fn is_h3(&self) -> bool {
        self.protocol == "h3"
    }
}

/// Parsed result of an `Alt-Svc` response header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltSvcDirective {
    /// `Alt-Svc: clear` — evicts all cached alternative services for the origin.
    Clear,
    /// One or more alternative service endpoints.
    Endpoints(Vec<AltSvcEndpoint>),
}

/// Parses an RFC 7838 `Alt-Svc` header value into an [`AltSvcDirective`].
#[must_use]
pub fn parse_alt_svc_header(header_value: &str) -> AltSvcDirective {
    let trimmed = header_value.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return AltSvcDirective::Clear;
    }

    let mut endpoints = Vec::new();
    for raw_entry in split_unquoted(trimmed, ',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some(ep) = parse_single_alt_svc_entry(entry) {
            endpoints.push(ep);
        }
    }
    AltSvcDirective::Endpoints(endpoints)
}

fn parse_single_alt_svc_entry(entry: &str) -> Option<AltSvcEndpoint> {
    let mut parts = split_unquoted(entry, ';');
    let first = parts.next()?.trim();
    let (proto_raw, authority_raw) = first.split_once('=')?;
    let protocol = proto_raw.trim().to_ascii_lowercase();
    if protocol.is_empty() {
        return None;
    }

    let authority = unquote_http_string(authority_raw.trim())?;
    let (host, port) = parse_alt_authority(&authority)?;

    let mut max_age = DEFAULT_ALT_SVC_MAX_AGE;
    let mut persist = false;

    for param in parts {
        let param = param.trim();
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("ma") {
            if let Ok(secs) = val.parse::<u64>() {
                max_age = Duration::from_secs(secs).min(MAX_ALT_SVC_TTL);
            }
        } else if key.eq_ignore_ascii_case("persist") {
            persist = val == "1";
        }
    }

    Some(AltSvcEndpoint {
        protocol,
        host,
        port,
        max_age,
        persist,
    })
}

fn parse_alt_authority(authority: &str) -> Option<(Option<String>, u16)> {
    let trimmed = authority.trim();
    if let Some(port_str) = trimmed.strip_prefix(':') {
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((None, port));
    }

    // IPv6 literal form: `[::1]:443`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, after_bracket) = rest.split_once(']')?;
        let port_str = after_bracket.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if ip_part.is_empty() || port == 0 {
            return None;
        }
        return Some((Some(format!("[{ip_part}]")), port));
    }

    let (host_part, port_str) = trimmed.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let host = if host_part.is_empty() {
        None
    } else {
        let normalized = normalize_host(host_part);
        if normalized.is_empty() {
            return None;
        }
        Some(normalized)
    };
    Some((host, port))
}

fn unquote_http_string(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.push(chars.next()?);
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn split_unquoted(input: &str, delim: char) -> impl Iterator<Item = &str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch == delim && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts.into_iter()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AltSvcKey {
    container_id: ContainerId,
    top_level_site: String,
    scheme: String,
    host: String,
    port: u16,
}

#[derive(Debug, Clone)]
struct CachedEndpoint {
    endpoint: AltSvcEndpoint,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedAltSvc {
    endpoints: Vec<CachedEndpoint>,
    h3_cooldown_until: Option<Instant>,
}

impl CachedAltSvc {
    fn max_expiry(&self) -> Option<Instant> {
        let ep_max = self.endpoints.iter().map(|e| e.expires_at).max();
        match (ep_max, self.h3_cooldown_until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn is_completely_expired(&self, now: Instant) -> bool {
        self.max_expiry().is_none_or(|t| t <= now)
    }
}

/// Container- and top-level-site-partitioned `Alt-Svc` + DNS `HTTPS`/`SVCB` cache with per-endpoint
/// TTL tracking and HTTP/3 failure cooldowns.
///
/// Entries are strictly keyed by `(ContainerId, top_level_site, scheme, host, port)` so
/// alternative-service advertisements can never be used as a cross-container or cross-site
/// tracking oracle. Plaintext `http://` `Alt-Svc` headers are ignored.
#[derive(Debug)]
pub struct AltSvcCache {
    entries: Mutex<HashMap<AltSvcKey, CachedAltSvc>>,
    max_entries: usize,
}

impl Default for AltSvcCache {
    fn default() -> Self {
        Self::with_capacity(MAX_ALT_SVC_ENTRIES)
    }
}

impl AltSvcCache {
    /// Creates an empty partitioned `Alt-Svc` cache with the default entry cap (`4096`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty partitioned `Alt-Svc` cache with an explicit entry cap.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Returns the number of tracked keys currently stored in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parses and records an `Alt-Svc` response header for `(container_id, top_level_site, origin)`.
    ///
    /// Plaintext `http://` responses are ignored. `Alt-Svc: clear` or `ma=0` evicts existing
    /// cached endpoints immediately.
    pub fn record_header(
        &self,
        container_id: &ContainerId,
        top_level_site: &str,
        origin_scheme: &str,
        origin_host: &str,
        origin_port: u16,
        header_value: &str,
    ) {
        if !origin_scheme.eq_ignore_ascii_case("https") {
            return;
        }
        let key = make_key(
            container_id,
            top_level_site,
            origin_scheme,
            origin_host,
            origin_port,
        );
        if key.host.is_empty() {
            return;
        }

        match parse_alt_svc_header(header_value) {
            AltSvcDirective::Clear => {
                let mut guard = self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(&key);
            }
            AltSvcDirective::Endpoints(endpoints) => {
                if endpoints.is_empty() {
                    return;
                }
                self.insert_endpoints(key, endpoints);
            }
        }
    }

    /// Records HTTP/3 endpoints discovered via DNS `HTTPS` or `SVCB` records.
    pub fn record_https_svcb(
        &self,
        container_id: &ContainerId,
        top_level_site: &str,
        origin_host: &str,
        origin_port: u16,
        endpoints: Vec<AltSvcEndpoint>,
    ) {
        if endpoints.is_empty() {
            return;
        }
        let key = make_key(
            container_id,
            top_level_site,
            "https",
            origin_host,
            origin_port,
        );
        if key.host.is_empty() {
            return;
        }
        self.insert_endpoints(key, endpoints);
    }

    fn enforce_capacity_locked(
        &self,
        guard: &mut HashMap<AltSvcKey, CachedAltSvc>,
        now: Instant,
    ) {
        if guard.len() < self.max_entries {
            return;
        }
        guard.retain(|_, v| !v.is_completely_expired(now));
        while guard.len() >= self.max_entries {
            let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.max_expiry())
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            guard.remove(&oldest_key);
        }
    }

    fn insert_endpoints(&self, key: AltSvcKey, endpoints: Vec<AltSvcEndpoint>) {
        let now = Instant::now();
        let live_endpoints: Vec<CachedEndpoint> = endpoints
            .into_iter()
            .filter(|ep| !ep.max_age.is_zero())
            .map(|ep| {
                let ttl = ep.max_age.min(MAX_ALT_SVC_TTL);
                CachedEndpoint {
                    endpoint: ep,
                    expires_at: now + ttl,
                }
            })
            .collect();

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // `ma=0` on all endpoints evicts any existing endpoints for this key immediately.
        if live_endpoints.is_empty() {
            if let Some(existing) = guard.get_mut(&key) {
                existing.endpoints.clear();
                if existing.is_completely_expired(now) {
                    guard.remove(&key);
                }
            }
            return;
        }

        let existing_cooldown = guard
            .get(&key)
            .and_then(|entry| entry.h3_cooldown_until)
            .filter(|&until| until > now);

        if !guard.contains_key(&key) {
            self.enforce_capacity_locked(&mut guard, now);
        }

        guard.insert(
            key,
            CachedAltSvc {
                endpoints: live_endpoints,
                h3_cooldown_until: existing_cooldown,
            },
        );
    }

    /// Looks up a fresh HTTP/3 `(target_host, target_port)` for `(container_id, top_level_site, origin)`.
    ///
    /// Returns `None` if no non-expired `h3` advertisement is cached or if the origin is currently
    /// in an HTTP/3 failure cooldown window.
    #[must_use]
    pub fn lookup_h3_endpoint(
        &self,
        container_id: &ContainerId,
        top_level_site: &str,
        origin_scheme: &str,
        origin_host: &str,
        origin_port: u16,
    ) -> Option<(String, u16)> {
        if !origin_scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        let key = make_key(
            container_id,
            top_level_site,
            origin_scheme,
            origin_host,
            origin_port,
        );
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let entry = guard.get_mut(&key)?;
        entry.endpoints.retain(|ep| ep.expires_at > now);
        if entry.is_completely_expired(now) {
            guard.remove(&key);
            return None;
        }
        if entry.h3_cooldown_until.is_some_and(|until| until > now) {
            return None;
        }

        entry
            .endpoints
            .iter()
            .find(|ep| ep.endpoint.is_h3())
            .map(|ep| {
                let target_host = ep
                    .endpoint
                    .host
                    .clone()
                    .unwrap_or_else(|| key.host.clone());
                (target_host, ep.endpoint.port)
            })
    }

    /// Marks HTTP/3 as temporarily failed for `(container_id, top_level_site, origin)` so
    /// subsequent requests skip QUIC and go straight to HTTP/2 / HTTP/1.1 until `cooldown` elapses.
    pub fn mark_h3_failed(
        &self,
        container_id: &ContainerId,
        top_level_site: &str,
        origin_scheme: &str,
        origin_host: &str,
        origin_port: u16,
        cooldown: Duration,
    ) {
        if !origin_scheme.eq_ignore_ascii_case("https") || cooldown.is_zero() {
            return;
        }
        let key = make_key(
            container_id,
            top_level_site,
            origin_scheme,
            origin_host,
            origin_port,
        );
        if key.host.is_empty() {
            return;
        }
        let now = Instant::now();
        let until = now + cooldown.min(MAX_ALT_SVC_TTL);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(entry) = guard.get_mut(&key) {
            entry.h3_cooldown_until = Some(until);
        } else {
            self.enforce_capacity_locked(&mut guard, now);
            guard.insert(
                key,
                CachedAltSvc {
                    endpoints: Vec::new(),
                    h3_cooldown_until: Some(until),
                },
            );
        }
    }

    /// Returns `true` if `(container_id, top_level_site, origin)` is currently in an HTTP/3
    /// failure cooldown.
    #[must_use]
    pub fn is_h3_in_cooldown(
        &self,
        container_id: &ContainerId,
        top_level_site: &str,
        origin_scheme: &str,
        origin_host: &str,
        origin_port: u16,
    ) -> bool {
        let key = make_key(
            container_id,
            top_level_site,
            origin_scheme,
            origin_host,
            origin_port,
        );
        let now = Instant::now();
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&key)
            .and_then(|e| e.h3_cooldown_until)
            .is_some_and(|until| until > now)
    }

    /// Evicts all cached entries belonging to `container_id` (e.g. ephemeral container teardown).
    pub fn clear_container(&self, container_id: &ContainerId) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|k, _| &k.container_id != container_id);
    }
}

fn make_key(
    container_id: &ContainerId,
    top_level_site: &str,
    origin_scheme: &str,
    origin_host: &str,
    origin_port: u16,
) -> AltSvcKey {
    let norm_host = normalize_host(origin_host);
    let norm_site = normalize_host(top_level_site);
    let effective_site = if norm_site.is_empty() {
        norm_host.clone()
    } else {
        norm_site
    };
    AltSvcKey {
        container_id: container_id.clone(),
        top_level_site: effective_site,
        scheme: origin_scheme.to_ascii_lowercase(),
        host: norm_host,
        port: origin_port,
    }
}

/// Extracts an HTTP/3 [`AltSvcEndpoint`] from a DNS `HTTPS` or `SVCB` record if `alpn` includes `h3`.
#[must_use]
pub fn extract_h3_from_svcb(
    svcb: &SVCB,
    default_port: u16,
    ttl: Duration,
) -> Option<AltSvcEndpoint> {
    // Priority 0 is AliasMode (no service parameters); ServiceMode has priority >= 1.
    if svcb.svc_priority == 0 {
        return None;
    }

    let mut has_h3 = false;
    let mut port = default_port;

    for (_key, value) in &svcb.svc_params {
        match value {
            SvcParamValue::Alpn(alpn) => {
                if alpn.0.iter().any(|proto| proto == "h3") {
                    has_h3 = true;
                }
            }
            SvcParamValue::Port(p) if *p > 0 => {
                port = *p;
            }
            _ => {}
        }
    }

    if !has_h3 {
        return None;
    }

    let target = svcb.target_name.to_utf8();
    let target_trimmed = target.trim_end_matches('.');
    let host = if target_trimmed.is_empty() {
        None
    } else {
        Some(normalize_host(target_trimmed))
    };

    Some(AltSvcEndpoint {
        protocol: "h3".to_owned(),
        host,
        port,
        max_age: ttl.clamp(Duration::from_secs(30), MAX_ALT_SVC_TTL),
        persist: false,
    })
}

/// Queries DNS `HTTPS` (and falls back to `SVCB`) records for `host` to discover HTTP/3 endpoints.
pub async fn lookup_https_svcb_h3(
    resolver: &TokioResolver,
    host: &str,
    default_port: u16,
) -> Vec<AltSvcEndpoint> {
    let normalized = normalize_host(host);
    if normalized.is_empty() || normalized.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    let fqdn = format!("{normalized}.");

    for rtype in [RecordType::HTTPS, RecordType::SVCB] {
        let Ok(lookup) = resolver.lookup(&fqdn, rtype).await else {
            continue;
        };
        let mut out = Vec::new();
        for record in lookup.answers() {
            let ttl = Duration::from_secs(u64::from(record.ttl));
            match &record.data {
                RData::HTTPS(https) => {
                    if let Some(ep) = extract_h3_from_svcb(&https.0, default_port, ttl) {
                        out.push(ep);
                    }
                }
                RData::SVCB(svcb) => {
                    if let Some(ep) = extract_h3_from_svcb(svcb, default_port, ttl) {
                        out.push(ep);
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc7838_alt_svc_headers_and_clear() {
        assert_eq!(parse_alt_svc_header("clear"), AltSvcDirective::Clear);
        assert_eq!(parse_alt_svc_header("  CLEAR "), AltSvcDirective::Clear);

        let parsed =
            parse_alt_svc_header(r#"h3=":443"; ma=2592000; persist=1, h3-29=":443"; ma=3600"#);
        let AltSvcDirective::Endpoints(eps) = parsed else {
            panic!("expected endpoints");
        };
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].protocol, "h3");
        assert_eq!(eps[0].host, None);
        assert_eq!(eps[0].port, 443);
        assert_eq!(eps[0].max_age, MAX_ALT_SVC_TTL); // clamped from 30d to 7d
        assert!(eps[0].persist);
        assert!(eps[0].is_h3());

        assert_eq!(eps[1].protocol, "h3-29");
        assert!(!eps[1].is_h3());
        assert_eq!(eps[1].max_age, Duration::from_secs(3600));

        let with_host = parse_alt_svc_header(r#"h3="edge.example.com:8443"; ma=120"#);
        let AltSvcDirective::Endpoints(eps) = with_host else {
            panic!("expected endpoints");
        };
        assert_eq!(eps[0].host.as_deref(), Some("edge.example.com"));
        assert_eq!(eps[0].port, 8443);
        assert_eq!(eps[0].max_age, Duration::from_secs(120));
    }

    #[test]
    fn alt_svc_cache_is_partitioned_by_container_and_site_and_respects_ma0_and_plaintext() {
        let cache = AltSvcCache::new();
        let c1 = ContainerId::default_container();
        let c2 = ContainerId::ephemeral();

        // Plaintext http:// Alt-Svc MUST be ignored.
        cache.record_header(&c1, "site-a.test", "http", "cdn.test", 80, r#"h3=":443"; ma=300"#);
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "site-a.test", "http", "cdn.test", 80),
            None
        );
        assert!(cache.is_empty());

        // HTTPS Alt-Svc is partitioned by BOTH container AND top-level site.
        cache.record_header(&c1, "site-a.test", "https", "cdn.test", 443, r#"h3=":8443"; ma=300"#);
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "site-a.test", "https", "cdn.test", 443),
            Some(("cdn.test".to_owned(), 8443))
        );
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "site-b.test", "https", "cdn.test", 443),
            None
        );
        assert_eq!(
            cache.lookup_h3_endpoint(&c2, "site-a.test", "https", "cdn.test", 443),
            None
        );

        // `ma=0` evicts the existing entry immediately.
        cache.record_header(&c1, "site-a.test", "https", "cdn.test", 443, r#"h3=":8443"; ma=0"#);
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "site-a.test", "https", "cdn.test", 443),
            None
        );

        // Cooldown suppresses H3 lookup immediately and `clear` removes it.
        cache.record_header(&c1, "site-a.test", "https", "cdn.test", 443, r#"h3=":8443"; ma=300"#);
        cache.mark_h3_failed(
            &c1,
            "site-a.test",
            "https",
            "cdn.test",
            443,
            Duration::from_secs(60),
        );
        assert!(cache.is_h3_in_cooldown(&c1, "site-a.test", "https", "cdn.test", 443));
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "site-a.test", "https", "cdn.test", 443),
            None
        );
        cache.record_header(&c1, "site-a.test", "https", "cdn.test", 443, "clear");
        assert!(!cache.is_h3_in_cooldown(&c1, "site-a.test", "https", "cdn.test", 443));
    }

    #[test]
    fn alt_svc_per_endpoint_expiry_and_mark_h3_failed_cap() {
        let cache = AltSvcCache::with_capacity(4);
        let c1 = ContainerId::default_container();

        // Short-lived `h3` paired with long-lived `h2`: `h3` must expire on its own `ma`.
        cache.record_https_svcb(
            &c1,
            "example.test",
            "example.test",
            443,
            vec![
                AltSvcEndpoint {
                    protocol: "h3".to_owned(),
                    host: None,
                    port: 443,
                    max_age: Duration::from_millis(20),
                    persist: false,
                },
                AltSvcEndpoint {
                    protocol: "h2".to_owned(),
                    host: None,
                    port: 443,
                    max_age: Duration::from_secs(3600),
                    persist: false,
                },
            ],
        );
        std::thread::sleep(Duration::from_millis(35));
        assert_eq!(
            cache.lookup_h3_endpoint(&c1, "example.test", "https", "example.test", 443),
            None
        );

        // `mark_h3_failed` must obey `max_entries`.
        for i in 0..10u16 {
            cache.mark_h3_failed(
                &c1,
                "site.test",
                "https",
                &format!("host-{i}.test"),
                443,
                Duration::from_secs(60),
            );
        }
        assert!(cache.len() <= 4, "cache exceeded cap: {}", cache.len());
    }
}
