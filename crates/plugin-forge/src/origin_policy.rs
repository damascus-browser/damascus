//! Shared deterministic host, origin, and URL policy (ADR-0008 v2 Gate-0).
//!
//! One implementation backs every place a plugin or delegated agent can name a destination:
//! - `plugin.toml` `match_origins` and `network_allowlist` validation,
//! - runtime `request-host-permission` grants,
//! - `tabs::open-tab` / `tabs::update-url` navigation guards,
//! - the ACP CLI vendor-egress proxy, and
//! - the Mode 2 "local model only" origin classifier used by the egress redactor.

use std::net::{IpAddr, Ipv4Addr};
use url::Url;

/// Maximum number of `match_origins` patterns a single manifest may declare.
pub const MAX_MATCH_ORIGINS: usize = 32;

/// Host suffixes that are treated as sensitive (banking, payments, identity providers,
/// password managers, government, health portals). Plane A code may not be granted these
/// origins by default, and Mode 2 debugging context from them never leaves the device.
const SENSITIVE_HOST_SUFFIXES: &[&str] = &[
    // Banking, brokerage, payments, crypto exchanges
    "paypal.com",
    "venmo.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citi.com",
    "capitalone.com",
    "usbank.com",
    "americanexpress.com",
    "discover.com",
    "schwab.com",
    "fidelity.com",
    "vanguard.com",
    "hsbc.com",
    "barclays.co.uk",
    "wise.com",
    "revolut.com",
    "coinbase.com",
    "kraken.com",
    "binance.com",
    // Identity providers / SSO
    "accounts.google.com",
    "myaccount.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "account.microsoft.com",
    "appleid.apple.com",
    "account.apple.com",
    "idmsa.apple.com",
    "okta.com",
    "oktapreview.com",
    "auth0.com",
    "onelogin.com",
    "duosecurity.com",
    "login.gov",
    "id.me",
    // Password managers
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    // Health portals
    "mychart.com",
    "healthcare.gov",
];

/// Whole-label keywords that mark a host as sensitive regardless of the registrable domain.
const SENSITIVE_LABEL_KEYWORDS: &[&str] = &[
    "bank",
    "banking",
    "mychart",
    "patient",
    "patientportal",
    "healthportal",
    "medicare",
    "medicaid",
];

/// Leading labels conventionally used for authentication front doors (`login.example.com`).
const SENSITIVE_LEADING_LABELS: &[&str] = &[
    "login", "signin", "sso", "auth", "oauth", "accounts", "account", "idp", "id",
];

/// Second-level labels that combine with a two-letter ccTLD to form a public suffix
/// (`co.uk`, `com.au`). Used to reject `*.co.uk`-style wildcards without a full PSL.
const PUBLIC_SUFFIX_SECOND_LEVELS: &[&str] =
    &["co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go", "gob", "nic"];

/// Returns `true` for loopback, private (RFC 1918), link-local / cloud-metadata
/// (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), unspecified, broadcast, multicast,
/// IPv6 unique-local / link-local, and IPv4-mapped equivalents.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
    let is_this_network = octets[0] == 0;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
        || is_this_network
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Returns `true` if `host` is `localhost`, a `*.localhost` name, or a loopback IP literal.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let h = strip_brackets(host.trim()).trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates a concrete hostname used as a network-egress destination (manifest
/// `network_allowlist`, runtime `request-host-permission`, ACP vendor proxy).
///
/// Rejects empty or oversized names, any wildcard, single-label intranet names,
/// `localhost` / `.localhost` / `.local` / `.internal` / `.home.arpa` / `.lan`,
/// cloud-metadata names, malformed labels, and non-global IP literals.
pub fn validate_public_hostname(host: &str) -> Result<(), String> {
    let raw = host.trim();
    let h = strip_brackets(raw).trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 {
        return Err(format!("empty or oversized host '{raw}'"));
    }
    if h.contains('*') {
        return Err(format!("wildcard host '{raw}' is forbidden"));
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(format!(
                "private, loopback, link-local, CGNAT, or non-global IP '{raw}' is permanently blocked"
            ));
        }
        return Ok(());
    }
    const BLOCKED_NAMES: &[&str] = &[
        "localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
    ];
    const BLOCKED_SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".internal",
        ".home.arpa",
        ".lan",
        ".intranet",
        ".corp",
    ];
    if BLOCKED_NAMES.contains(&h.as_str()) || BLOCKED_SUFFIXES.iter().any(|s| h.ends_with(s)) {
        return Err(format!(
            "loopback, local, or cloud metadata host '{raw}' is permanently blocked"
        ));
    }
    if !h.contains('.') {
        return Err(format!("single-label intranet host '{raw}' is forbidden"));
    }
    for label in h.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(format!("malformed host label in '{raw}'"));
        }
    }
    Ok(())
}

/// Returns `true` when `host` belongs to a sensitive category (banking, payments, identity,
/// password managers, government `.gov` / `.mil`, health portals) that defaults to
/// "no Plane A injection" and "local model only" for Mode 2 debugging.
#[must_use]
pub fn is_sensitive_origin_host(host: &str) -> bool {
    let h = strip_brackets(host.trim()).trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if SENSITIVE_HOST_SUFFIXES
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
    {
        return true;
    }
    if h.ends_with(".gov") || h.ends_with(".mil") || h.contains(".gov.") {
        return true;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.iter().any(|l| {
        SENSITIVE_LABEL_KEYWORDS.contains(l) || l.contains("bank") || l.contains("mychart")
    }) {
        return true;
    }
    labels.len() >= 3 && SENSITIVE_LEADING_LABELS.contains(&labels[0])
}

fn is_public_suffix_like(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    match labels.as_slice() {
        [_] => true,
        [second, tld] => tld.len() == 2 && PUBLIC_SUFFIX_SECOND_LEVELS.contains(second),
        _ => false,
    }
}

/// Validates one `plugin.toml` `match_origins` pattern for LLM-forged / default plugins.
///
/// Accepted shapes: `https://host`, `http://host`, `https://*.example.org`, optional port
/// and path. Rejected: `<all_urls>`, scheme wildcards (`*://`), non-HTTP(S) schemes
/// (`file:`, `about:`, `data:`, internal browser schemes), userinfo, bare / public-suffix
/// wildcards (`*`, `*.com`, `*.co.uk`), interior wildcards, loopback / private / CGNAT /
/// link-local / cloud-metadata hosts, and sensitive (banking/auth/health/gov) origins.
pub fn validate_match_origin_pattern(pattern: &str) -> Result<(), String> {
    let p = pattern.trim();
    let lower = p.to_ascii_lowercase();
    if lower.is_empty() {
        return Err("empty match_origins pattern".to_owned());
    }
    if lower == "<all_urls>" || lower == "*" || lower.starts_with("*://") {
        return Err(format!("all-sites pattern '{p}' is forbidden for forged plugins"));
    }
    let Some((scheme, rest)) = lower.split_once("://") else {
        return Err(format!("match_origins pattern '{p}' must be scheme://host"));
    };
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "scheme '{scheme}' is forbidden in match_origins (only http/https)"
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(format!("userinfo is forbidden in match_origins pattern '{p}'"));
    }
    let host = if let Some(after) = authority.strip_prefix('[') {
        let end = after
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 literal in '{p}'"))?;
        &authority[..end + 2]
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => authority,
        }
    };
    if host.is_empty() {
        return Err(format!("missing host in match_origins pattern '{p}'"));
    }
    let (is_wildcard, concrete) = match host.strip_prefix("*.") {
        Some(stripped) => (true, stripped),
        None => (false, host),
    };
    if concrete.contains('*') {
        return Err(format!(
            "wildcards are only allowed as a single leading '*.' label in '{p}'"
        ));
    }
    validate_public_hostname(concrete)?;
    if is_wildcard {
        if strip_brackets(concrete).parse::<IpAddr>().is_ok() {
            return Err(format!("wildcard over an IP literal is forbidden in '{p}'"));
        }
        if is_public_suffix_like(concrete) {
            return Err(format!("public-suffix wildcard '{p}' is forbidden"));
        }
    }
    if is_sensitive_origin_host(concrete) {
        return Err(format!(
            "sensitive origin '{p}' (banking/auth/health/government) is denied by default"
        ));
    }
    Ok(())
}

/// Returns `true` for a `match_origins` pattern that spans many sites (leading `*.`),
/// which the Capability Diff flags in red.
#[must_use]
pub fn is_broad_origin_pattern(pattern: &str) -> bool {
    pattern
        .trim()
        .split_once("://")
        .is_some_and(|(_, rest)| rest.starts_with("*."))
}

/// Validates a plugin-initiated tab navigation target (`tabs::open-tab`, `tabs::update-url`).
///
/// Only `http:` / `https:` URLs with a host are accepted. `javascript:`, `data:`, `file:`,
/// `about:`, `blob:`, and internal browser schemes are rejected, as are embedded
/// credentials (`https://bank.example@evil.example/`) and loopback / private / metadata hosts.
pub fn validate_navigation_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|e| format!("invalid navigation URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "scheme '{other}' is forbidden for plugin tab navigation (http/https only)"
            ));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| "navigation URL is missing a host".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("credentials embedded in navigation URL are forbidden".to_owned());
    }
    validate_public_hostname(host)?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_origin_patterns_reject_broad_internal_and_sensitive_targets() {
        for ok in [
            "https://docs.example.org",
            "https://docs.rs",
            "https://*.example.org",
            "https://www.youtube.com/*",
            "http://news.example.net:8080/path",
        ] {
            assert!(validate_match_origin_pattern(ok).is_ok(), "{ok} should pass");
        }
        for bad in [
            "<all_urls>",
            "*://*/*",
            "*",
            "file:///etc/passwd",
            "about:blank",
            "chrome://settings",
            "https://*",
            "https://*.com",
            "https://*.co.uk",
            "https://a.*.example.org",
            "https://user@example.org",
            "http://127.0.0.1:57359",
            "http://localhost:3000",
            "http://192.168.1.1",
            "http://100.64.1.1",
            "http://169.254.169.254",
            "https://intranet",
            "https://printer.local",
            "https://www.chase.com",
            "https://login.example.com",
            "https://www.irs.gov",
            "https://mybank.example",
        ] {
            assert!(validate_match_origin_pattern(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn navigation_urls_are_http_s_only_without_credentials_or_internal_hosts() {
        assert!(validate_navigation_url("https://example.org/?q=1").is_ok());
        for bad in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/hosts",
            "about:config",
            "blob:https://example.org/uuid",
            "https://bank.example@evil.example/",
            "http://127.0.0.1/admin",
            "http://192.168.0.1/",
        ] {
            assert!(validate_navigation_url(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn sensitive_origin_classifier_and_loopback_detection() {
        assert!(is_sensitive_origin_host("www.paypal.com"));
        assert!(is_sensitive_origin_host("accounts.google.com"));
        assert!(is_sensitive_origin_host("secure.usbank.com"));
        assert!(is_sensitive_origin_host("www.ssa.gov"));
        assert!(!is_sensitive_origin_host("docs.rs"));
        assert!(!is_sensitive_origin_host("www.youtube.com"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("api.anthropic.com"));
        assert!(is_broad_origin_pattern("https://*.example.org"));
        assert!(!is_broad_origin_pattern("https://example.org"));
    }
}
