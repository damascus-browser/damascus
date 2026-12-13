//! 3-Tier Privacy Policy, HaGeZi & uBO Presets, and Per-Domain Overrides.

use std::collections::BTreeMap;

use browser_core::{ContainerId, FingerprintLevel, FingerprintPolicy};
use serde::{Deserialize, Serialize};
use url::Url;

/// Opinionated 3-tier privacy presets matching ADR 0004.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyTier {
    /// Tier 1: Zero-friction daily browsing (~0% breakage).
    Balanced,
    /// Tier 2 (Recommended Default): High privacy with rare breakage (~2–3%).
    #[default]
    Strict,
    /// Tier 3: Maximum anti-tracking & RFP anti-fingerprinting (10–25% breakage).
    Paranoid,
}

/// Categories of filter/rule subscriptions supported by the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// DNS/domain-level list (e.g., HaGeZi `domains.txt` or hosts files).
    HageziDns,
    /// HTTP/cosmetic/scriptlet list (e.g., EasyList, EasyPrivacy, uBO Filters).
    AdblockFilter,
    /// ClearURLs-compatible query-parameter / redirector ruleset.
    ClearUrls,
    /// LocalCDN bundled asset mapping manifest.
    LocalCdn,
}

/// Metadata describing a built-in or user-subscribed filter list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterListSource {
    pub id: String,
    pub name: String,
    pub kind: ListKind,
    pub url: String,
    pub enabled: bool,
}

/// Concrete feature & list configuration resolved for a [`PrivacyTier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierPreset {
    pub tier: PrivacyTier,
    pub dns_lists: Vec<FilterListSource>,
    pub adblock_lists: Vec<FilterListSource>,
    pub cname_uncloaking: bool,
    pub html_filtering: bool,
    pub gpc_header: bool,
    pub dnt_header: bool,
    pub first_party_storage_partitioning: bool,
    pub https_only: bool,
    pub eff_yellowlist_cookie_strip: bool,
    pub click_to_activate_embeds: bool,
    pub local_cdn_full: bool,
    pub rfp_fingerprint_hardening: bool,
    pub ephemeral_per_domain_containers: bool,
}

impl TierPreset {
    /// Returns the canonical built-in preset for `tier` (HaGeZi + uBO + native modules).
    #[must_use]
    pub fn for_tier(tier: PrivacyTier) -> Self {
        match tier {
            PrivacyTier::Balanced => Self {
                tier,
                dns_lists: vec![
                    hagezi_list(
                        "hagezi-multi-normal",
                        "HaGeZi Multi Normal",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/multi.txt",
                    ),
                    hagezi_list(
                        "hagezi-tif-mini",
                        "HaGeZi Threat Intelligence Feeds (Mini)",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.mini.txt",
                    ),
                ],
                adblock_lists: base_adblock_lists(),
                cname_uncloaking: true,
                html_filtering: false,
                gpc_header: true,
                dnt_header: true,
                first_party_storage_partitioning: true,
                https_only: true,
                eff_yellowlist_cookie_strip: false,
                click_to_activate_embeds: false,
                local_cdn_full: false,
                rfp_fingerprint_hardening: false,
                ephemeral_per_domain_containers: false,
            },
            PrivacyTier::Strict => {
                let mut adblock_lists = base_adblock_lists();
                adblock_lists.push(adblock_list(
                    "ubo-annoyances",
                    "uBlock Origin Annoyances",
                    "https://ublockorigin.github.io/uAssetsCDN/filters/annoyances.min.txt",
                ));
                adblock_lists.push(adblock_list(
                    "peter-lowe",
                    "Peter Lowe's Ad and Tracking Server List",
                    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1",
                ));

                Self {
                    tier,
                    dns_lists: vec![
                        hagezi_list(
                            "hagezi-multi-pro",
                            "HaGeZi Multi Pro",
                            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt",
                        ),
                        hagezi_list(
                            "hagezi-tif",
                            "HaGeZi Threat Intelligence Feeds (Full)",
                            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt",
                        ),
                        hagezi_list(
                            "hagezi-popup-ads",
                            "HaGeZi Popup Ads",
                            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/popupads.txt",
                        ),
                        hagezi_list(
                            "hagezi-fake",
                            "HaGeZi Fake / Scams / Traps",
                            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/fake.txt",
                        ),
                    ],
                    adblock_lists,
                    cname_uncloaking: true,
                    html_filtering: true,
                    gpc_header: true,
                    dnt_header: true,
                    first_party_storage_partitioning: true,
                    https_only: true,
                    eff_yellowlist_cookie_strip: true,
                    click_to_activate_embeds: true,
                    local_cdn_full: true,
                    rfp_fingerprint_hardening: false,
                    ephemeral_per_domain_containers: false,
                }
            }
            PrivacyTier::Paranoid => {
                let mut strict = Self::for_tier(PrivacyTier::Strict);
                strict.tier = PrivacyTier::Paranoid;
                strict.dns_lists = vec![
                    hagezi_list(
                        "hagezi-multi-pro-plus",
                        "HaGeZi Multi Pro++",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.plus.txt",
                    ),
                    hagezi_list(
                        "hagezi-tif",
                        "HaGeZi Threat Intelligence Feeds (Full)",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt",
                    ),
                    hagezi_list(
                        "hagezi-popup-ads",
                        "HaGeZi Popup Ads",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/popupads.txt",
                    ),
                    hagezi_list(
                        "hagezi-fake",
                        "HaGeZi Fake / Scams / Traps",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/fake.txt",
                    ),
                    hagezi_list(
                        "hagezi-badware-hoster",
                        "HaGeZi Badware Hosters",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/hoster.txt",
                    ),
                    hagezi_list(
                        "hagezi-nrd-14d",
                        "HaGeZi Newly Registered Domains (14d)",
                        "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/nrd14.txt",
                    ),
                ];
                strict.rfp_fingerprint_hardening = true;
                strict.ephemeral_per_domain_containers = true;
                strict
            }
        }
    }
}

/// User-configurable browser privacy policy with global default, per-domain tier
/// overrides, and custom subscribed filter lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyPolicy {
    pub default_tier: PrivacyTier,
    pub domain_overrides: BTreeMap<String, PrivacyTier>,
    pub custom_lists: Vec<FilterListSource>,
    /// Controllable fingerprint resistance levels (`0`–`4`), global default + per-domain overrides.
    #[serde(default)]
    pub fingerprint: FingerprintPolicy,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            default_tier: PrivacyTier::Strict,
            domain_overrides: BTreeMap::new(),
            custom_lists: Vec::new(),
            fingerprint: FingerprintPolicy::default(),
        }
    }
}

impl PrivacyPolicy {
    /// Creates a policy with the specified default tier.
    #[must_use]
    pub fn with_default_tier(default_tier: PrivacyTier) -> Self {
        Self {
            default_tier,
            ..Self::default()
        }
    }

    /// Sets a per-domain [`PrivacyTier`] override (applies to exact host and subdomains).
    pub fn set_domain_override(&mut self, domain: &str, tier: PrivacyTier) {
        let normalized = normalize_host(domain);
        if !normalized.is_empty() {
            self.domain_overrides.insert(normalized, tier);
        }
    }

    /// Removes a previously configured per-domain override.
    pub fn clear_domain_override(&mut self, domain: &str) -> Option<PrivacyTier> {
        let normalized = normalize_host(domain);
        self.domain_overrides.remove(&normalized)
    }

    /// Adds a user-configured filter list URL.
    pub fn add_custom_list(&mut self, source: FilterListSource) {
        self.custom_lists.push(source);
    }

    /// Resolves the effective [`PrivacyTier`] for `host`.
    ///
    /// Checks exact host first, then walks parent domain suffixes
    /// (`app.bank.example` -> `bank.example` -> `example`), falling back to
    /// [`Self::default_tier`].
    #[must_use]
    pub fn effective_tier(&self, host: &str) -> PrivacyTier {
        self.domain_override_match(host).unwrap_or(self.default_tier)
    }

    /// Returns an explicit per-domain override matching `host` or any parent suffix, if set.
    #[must_use]
    pub fn domain_override_match(&self, host: &str) -> Option<PrivacyTier> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return None;
        }

        let mut candidate: &str = &normalized;
        loop {
            if let Some(&tier) = self.domain_overrides.get(candidate) {
                return Some(tier);
            }
            match candidate.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => candidate = parent,
                _ => return None,
            }
        }
    }

    /// Resolves the effective [`FingerprintLevel`] for `host` (per-domain override or global default).
    #[must_use]
    pub fn effective_fingerprint_level(&self, host: &str) -> FingerprintLevel {
        self.fingerprint.effective_level(host)
    }

    /// Sets the global default [`FingerprintLevel`] (`0`–`4`).
    pub fn set_fingerprint_level(&mut self, level: FingerprintLevel) {
        self.fingerprint.default_level = level;
    }

    /// Sets a per-domain [`FingerprintLevel`] override (`0`–`4`) matching exact host & subdomains.
    pub fn set_fingerprint_domain_override(&mut self, domain: &str, level: FingerprintLevel) {
        self.fingerprint.set_domain_override(domain, level);
    }

    /// Clears a per-domain [`FingerprintLevel`] override if present.
    pub fn clear_fingerprint_domain_override(&mut self, domain: &str) -> Option<FingerprintLevel> {
        self.fingerprint.clear_domain_override(domain)
    }

    /// Returns all active filter list sources for `host` (preset + enabled custom lists).
    #[must_use]
    pub fn active_lists_for_host(&self, host: &str) -> Vec<FilterListSource> {
        let preset = TierPreset::for_tier(self.effective_tier(host));
        let mut lists = preset.dns_lists;
        lists.extend(preset.adblock_lists);
        lists.extend(self.custom_lists.iter().filter(|l| l.enabled).cloned());
        lists
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// EFF Privacy Badger-style yellowlist of dual-use third-party domains where
/// cookies and Referer headers are stripped instead of blocking the asset outright.
const EFF_YELLOWLIST_DOMAINS: &[&str] = &[
    "cloudfront.net",
    "googleapis.com",
    "gstatic.com",
    "akamaized.net",
    "fastly.net",
    "cloudflare.com",
    "amazonaws.com",
    "azureedge.net",
    "ytimg.com",
    "twimg.com",
    "fbcdn.net",
    "gravatar.com",
    "wp.com",
    "disqus.com",
];

/// Returns `true` if `host` belongs to the EFF yellowlist (exact or subdomain match).
#[must_use]
pub fn is_eff_yellowlist_domain(host: &str) -> bool {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return false;
    }
    EFF_YELLOWLIST_DOMAINS
        .iter()
        .any(|d| normalized == *d || normalized.ends_with(&format!(".{d}")))
}

/// Returns `true` if `request_host` is third-party relative to `top_level_host`.
#[must_use]
pub fn is_third_party_host(request_host: &str, top_level_host: &str) -> bool {
    let req = normalize_host(request_host);
    let top = normalize_host(top_level_host);
    if req.is_empty() || top.is_empty() {
        return false;
    }
    if req == top {
        return false;
    }
    registrable_domain(&req) != registrable_domain(&top)
}

fn registrable_domain(host: &str) -> &str {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() <= 2 {
        return host;
    }
    let last_two = &host[host.len() - parts[parts.len() - 1].len() - parts[parts.len() - 2].len() - 1..];
    // Handle common two-label public suffixes such as `.co.uk`, `.org.uk`, `.com.au`
    let second_last = parts[parts.len() - 2];
    let last = parts[parts.len() - 1];
    if matches!(second_last, "co" | "org" | "net" | "com" | "edu" | "gov") && last.len() == 2 && parts.len() >= 3 {
        let len3 = parts[parts.len() - 3].len() + 1 + last_two.len();
        return &host[host.len() - len3..];
    }
    last_two
}

/// Upgrades an `http://` URL to `https://` when `https_only` is active, excluding local
/// loopback hosts (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`).
#[must_use]
pub fn upgrade_https_only(url: &Url) -> Option<Url> {
    if url.scheme() != "http" {
        return None;
    }
    let host = url.host_str().map(normalize_host)?;
    if host == "localhost"
        || host == "127.0.0.1"
        || host == "::1"
        || host == "[::1]"
        || host.ends_with(".localhost")
    {
        return None;
    }
    let mut upgraded = url.clone();
    if upgraded.set_scheme("https").is_ok() {
        Some(upgraded)
    } else {
        None
    }
}

/// Computes the storage/session partition key for a [`ContainerId`], top-level site host,
/// and active [`PrivacyTier`].
#[must_use]
pub fn container_partition_key(
    container_id: &ContainerId,
    top_level_host: &str,
    tier: PrivacyTier,
) -> String {
    let preset = TierPreset::for_tier(tier);
    let site = normalize_host(top_level_host);
    if preset.ephemeral_per_domain_containers {
        format!("{}:{}:ephemeral", container_id.as_str(), registrable_domain(&site))
    } else if preset.first_party_storage_partitioning {
        format!("{}:{}", container_id.as_str(), registrable_domain(&site))
    } else {
        container_id.as_str().to_owned()
    }
}

fn hagezi_list(id: &str, name: &str, url: &str) -> FilterListSource {
    FilterListSource {
        id: id.to_owned(),
        name: name.to_owned(),
        kind: ListKind::HageziDns,
        url: url.to_owned(),
        enabled: true,
    }
}

fn adblock_list(id: &str, name: &str, url: &str) -> FilterListSource {
    FilterListSource {
        id: id.to_owned(),
        name: name.to_owned(),
        kind: ListKind::AdblockFilter,
        url: url.to_owned(),
        enabled: true,
    }
}

fn base_adblock_lists() -> Vec<FilterListSource> {
    vec![
        adblock_list(
            "ubo-filters",
            "uBlock Origin Filters",
            "https://ublockorigin.github.io/uAssetsCDN/filters/filters.min.txt",
        ),
        adblock_list(
            "easylist",
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
        ),
        adblock_list(
            "easyprivacy",
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tier_is_strict() {
        let policy = PrivacyPolicy::default();
        assert_eq!(policy.default_tier, PrivacyTier::Strict);
        assert_eq!(policy.effective_tier("example.org"), PrivacyTier::Strict);
    }

    #[test]
    fn domain_override_applies_to_exact_and_subdomains() {
        let mut policy = PrivacyPolicy::default();
        policy.set_domain_override("Bank.Example.com.", PrivacyTier::Balanced);
        policy.set_domain_override("ads.bank.example.com", PrivacyTier::Paranoid);

        assert_eq!(
            policy.effective_tier("bank.example.com"),
            PrivacyTier::Balanced
        );
        assert_eq!(
            policy.effective_tier("portal.bank.example.com"),
            PrivacyTier::Balanced
        );
        // More-specific subdomain override takes precedence over parent override.
        assert_eq!(
            policy.effective_tier("ads.bank.example.com"),
            PrivacyTier::Paranoid
        );
        // Unrelated sibling falls back to global default.
        assert_eq!(policy.effective_tier("other.example.com"), PrivacyTier::Strict);
    }

    #[test]
    fn clear_domain_override_restores_default() {
        let mut policy = PrivacyPolicy::default();
        policy.set_domain_override("news.example", PrivacyTier::Paranoid);
        assert_eq!(policy.effective_tier("news.example"), PrivacyTier::Paranoid);

        assert_eq!(
            policy.clear_domain_override("NEWS.EXAMPLE."),
            Some(PrivacyTier::Paranoid)
        );
        assert_eq!(policy.effective_tier("news.example"), PrivacyTier::Strict);
    }

    #[test]
    fn tier_presets_escalate_hagezi_and_protections() {
        let balanced = TierPreset::for_tier(PrivacyTier::Balanced);
        let strict = TierPreset::for_tier(PrivacyTier::Strict);
        let paranoid = TierPreset::for_tier(PrivacyTier::Paranoid);

        assert!(balanced.dns_lists.iter().any(|l| l.id == "hagezi-multi-normal"));
        assert!(!balanced.html_filtering);
        assert!(!balanced.rfp_fingerprint_hardening);

        assert!(strict.dns_lists.iter().any(|l| l.id == "hagezi-multi-pro"));
        assert!(strict.dns_lists.iter().any(|l| l.id == "hagezi-tif"));
        assert!(strict.html_filtering);
        assert!(strict.eff_yellowlist_cookie_strip);
        assert!(strict.local_cdn_full);
        assert!(!strict.rfp_fingerprint_hardening);

        assert!(paranoid.dns_lists.iter().any(|l| l.id == "hagezi-multi-pro-plus"));
        assert!(paranoid.dns_lists.iter().any(|l| l.id == "hagezi-nrd-14d"));
        assert!(paranoid.rfp_fingerprint_hardening);
        assert!(paranoid.ephemeral_per_domain_containers);
    }

    #[test]
    fn active_lists_include_enabled_custom_subscriptions() {
        let mut policy = PrivacyPolicy::default();
        policy.add_custom_list(FilterListSource {
            id: "hagezi-native-apple".to_owned(),
            name: "HaGeZi Native Apple Tracker".to_owned(),
            kind: ListKind::HageziDns,
            url: "https://example.invalid/apple.txt".to_owned(),
            enabled: true,
        });
        policy.add_custom_list(FilterListSource {
            id: "disabled-list".to_owned(),
            name: "Disabled".to_owned(),
            kind: ListKind::AdblockFilter,
            url: "https://example.invalid/disabled.txt".to_owned(),
            enabled: false,
        });

        let active = policy.active_lists_for_host("example.com");
        assert!(active.iter().any(|l| l.id == "hagezi-native-apple"));
        assert!(!active.iter().any(|l| l.id == "disabled-list"));
    }
}
