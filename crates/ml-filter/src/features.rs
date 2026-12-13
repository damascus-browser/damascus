//! 27-feature AdFlush/WebGraph-inspired extractor for real-time URL, network,
//! behavioral, DOM, ARIA, and CSS ad/tracker/phishing classification.

use serde::{Deserialize, Serialize};
use url::Url;

/// Total number of extracted Tier-1 features.
pub const FEATURE_COUNT: usize = 27;

/// Human-readable names corresponding to each index in `[f32; FEATURE_COUNT]`.
pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    "url_length_norm",
    "url_path_entropy",
    "query_param_count_norm",
    "subdomain_depth_norm",
    "digit_ratio",
    "ad_token_density",
    "is_third_party",
    "is_ip_literal_host",
    "has_punycode_or_homoglyph",
    "suspicious_tld",
    "initiator_chain_depth_norm",
    "dynamic_script_injected",
    "storage_or_cookie_write",
    "is_beacon_or_ping",
    "is_tracking_pixel_size",
    "iframe_nesting_depth_norm",
    "ad_slot_css_marker",
    "sponsored_aria_or_text",
    "fixed_overlay_high_zindex",
    "cross_origin_form_action",
    "hidden_input_count_norm",
    "password_field_insecure_or_untrusted",
    "brand_impersonation_mismatch",
    "redirect_chain_len_norm",
    "obfuscated_script_marker",
    "fingerprint_api_calls_norm",
    "external_script_ratio",
];

/// Resource category for network/DOM filtering decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterResourceKind {
    #[default]
    Document,
    Script,
    XhrFetch,
    Image,
    Subframe,
    Stylesheet,
    Beacon,
    DomElement,
    FormSubmission,
    Other,
}

/// High-level content/security filtering category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterCategory {
    #[default]
    AdTracker,
    CosmeticAd,
    PhishingScam,
    PromptInjection,
    AgentToolCall,
    PluginCodeAudit,
}

/// Input observation passed to the Tier-1 / Tier-2 ML content filter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterObservation {
    pub url: String,
    pub top_level_url: Option<String>,
    pub resource_kind: FilterResourceKind,
    pub category_hint: FilterCategory,
    pub initiator_chain_depth: u8,
    pub dynamic_script_injected: bool,
    pub storage_or_cookie_write: bool,
    pub redirect_chain_len: u8,
    pub element_width: Option<u32>,
    pub element_height: Option<u32>,
    pub iframe_nesting_depth: u8,
    pub css_classes_and_id: String,
    pub aria_label_and_role: String,
    pub text_snippet: String,
    pub is_fixed_overlay: bool,
    pub z_index: i32,
    pub form_action_url: Option<String>,
    pub hidden_input_count: u16,
    pub has_password_field: bool,
    pub script_snippet: Option<String>,
    pub fingerprint_api_calls: u8,
    pub external_script_ratio: f32,
}

/// Extracted 27-dimensional feature vector plus compact summary text for Tier-1B/Tier-2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedFeatures {
    pub vector: [f32; FEATURE_COUNT],
    pub semantic_text: String,
    pub host: String,
}

const AD_TOKENS: &[&str] = &[
    "ad",
    "ads",
    "adserver",
    "adslot",
    "advert",
    "affiliate",
    "analytics",
    "banner",
    "beacon",
    "click",
    "doubleclick",
    "impression",
    "outbrain",
    "pixel",
    "prebid",
    "promo",
    "promoted",
    "sponsored",
    "taboola",
    "telemetry",
    "track",
    "tracker",
];

const AD_CSS_MARKERS: &[&str] = &[
    "ad-banner",
    "ad-container",
    "ad-slot",
    "ad-unit",
    "ad_box",
    "adsbygoogle",
    "dfp-",
    "gpt-ad",
    "native-ad",
    "outbrain",
    "promoted-post",
    "sponsored",
    "taboola",
];

const SPONSORED_TEXT_MARKERS: &[&str] = &[
    "sponsored",
    "promoted",
    "advertisement",
    "paid partner",
    "paid content",
    "brand voice",
    "recommended by",
    "ad choices",
];

const SUSPICIOUS_TLDS: &[&str] = &[
    ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf", ".zip", ".mov", ".loan", ".work",
    ".support", ".rest",
];

const BRAND_TARGETS: &[(&str, &str)] = &[
    ("paypal", "paypal.com"),
    ("apple id", "apple.com"),
    ("icloud", "icloud.com"),
    ("microsoft", "microsoft.com"),
    ("office 365", "microsoft.com"),
    ("google account", "google.com"),
    ("chase bank", "chase.com"),
    ("bank of america", "bankofamerica.com"),
    ("coinbase", "coinbase.com"),
    ("binance", "binance.com"),
    ("1password", "1password.com"),
    ("github", "github.com"),
];

const OBFUSCATION_MARKERS: &[&str] = &[
    "eval(",
    "new function(",
    "atob(",
    "fromcharcode",
    "document.write(",
    "\\x",
    "\\u00",
    "unescape(",
];

/// Computes normalized Shannon entropy in `[0.0, 1.0]` for ASCII/UTF-8 bytes.
#[must_use]
pub fn shannon_entropy_norm(input: &str) -> f32 {
    let bytes = input.as_bytes();
    if bytes.len() < 2 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            entropy -= p * p.log2();
        }
    }
    // 6.0 bits/byte is near maximum for printable URL characters.
    (entropy / 6.0).clamp(0.0, 1.0)
}

/// Extracts registrable-ish tail (`eTLD+1` heuristic) for fast third-party checks.
#[must_use]
pub fn host_base_domain(host: &str) -> &str {
    let trimmed = host.trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() <= 2 {
        return trimmed;
    }
    // Handle common two-label public suffixes (co.uk, com.au, co.jp).
    let last2_start = trimmed.len()
        - parts[parts.len() - 1].len()
        - parts[parts.len() - 2].len()
        - 1;
    let second_last = parts[parts.len() - 2];
    if matches!(second_last, "co" | "com" | "org" | "net" | "gov" | "edu") && parts.len() >= 3 {
        let last3_start = last2_start - parts[parts.len() - 3].len() - 1;
        &trimmed[last3_start..]
    } else {
        &trimmed[last2_start..]
    }
}

/// Extracts the 27-feature vector and normalized semantic text from `obs`.
#[must_use]
pub fn extract_features(obs: &FilterObservation) -> ExtractedFeatures {
    let parsed_url = Url::parse(&obs.url).ok();
    let top_url = obs.top_level_url.as_deref().and_then(|u| Url::parse(u).ok());

    let host = parsed_url
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let top_host = top_url
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let url_lower = obs.url.to_ascii_lowercase();
    let path_and_query = parsed_url
        .as_ref()
        .map(|u| {
            let mut s = u.path().to_owned();
            if let Some(q) = u.query() {
                s.push('?');
                s.push_str(q);
            }
            s
        })
        .unwrap_or_else(|| obs.url.clone());

    let url_length_norm = (obs.url.len() as f32 / 256.0).clamp(0.0, 1.0);
    let url_path_entropy = shannon_entropy_norm(&path_and_query);
    let query_param_count = parsed_url
        .as_ref()
        .map(|u| u.query_pairs().count())
        .unwrap_or(0);
    let query_param_count_norm = (query_param_count as f32 / 12.0).clamp(0.0, 1.0);

    let subdomain_depth = host.split('.').count().saturating_sub(2);
    let subdomain_depth_norm = (subdomain_depth as f32 / 4.0).clamp(0.0, 1.0);

    let digits = obs.url.bytes().filter(u8::is_ascii_digit).count();
    let digit_ratio = if obs.url.is_empty() {
        0.0
    } else {
        (digits as f32 / obs.url.len() as f32).clamp(0.0, 1.0)
    };

    let url_tokens: Vec<&str> = url_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let ad_hits = url_tokens
        .iter()
        .filter(|tok| AD_TOKENS.contains(tok))
        .count();
    let ad_token_density = if url_tokens.is_empty() {
        0.0
    } else {
        ((ad_hits as f32) / (url_tokens.len().min(12) as f32)).clamp(0.0, 1.0)
    };

    let is_third_party = if !host.is_empty() && !top_host.is_empty() {
        if host_base_domain(&host) != host_base_domain(&top_host) {
            1.0
        } else {
            0.0
        }
    } else {
        0.0
    };

    let is_ip_literal_host = parsed_url
        .as_ref()
        .and_then(|u| u.host())
        .map(|h| matches!(h, url::Host::Ipv4(_) | url::Host::Ipv6(_)))
        .unwrap_or(false);

    let has_punycode_or_homoglyph =
        host.contains("xn--") || obs.url.chars().any(|c| !c.is_ascii() && c.is_alphabetic());

    let suspicious_tld = SUSPICIOUS_TLDS.iter().any(|tld| host.ends_with(tld));

    let initiator_chain_depth_norm = (f32::from(obs.initiator_chain_depth) / 6.0).clamp(0.0, 1.0);
    let dynamic_script_injected = if obs.dynamic_script_injected { 1.0 } else { 0.0 };
    let storage_or_cookie_write = if obs.storage_or_cookie_write { 1.0 } else { 0.0 };
    let is_beacon_or_ping = if obs.resource_kind == FilterResourceKind::Beacon {
        1.0
    } else {
        0.0
    };

    let is_tracking_pixel_size = match (obs.element_width, obs.element_height) {
        (Some(w), Some(h)) if w <= 2 && h <= 2 => 1.0,
        _ => 0.0,
    };

    let iframe_nesting_depth_norm = (f32::from(obs.iframe_nesting_depth) / 4.0).clamp(0.0, 1.0);

    let css_lower = obs.css_classes_and_id.to_ascii_lowercase();
    let ad_slot_css_marker = if AD_CSS_MARKERS.iter().any(|m| css_lower.contains(m)) {
        1.0
    } else {
        0.0
    };

    let combined_text_lower = format!(
        "{} {}",
        obs.aria_label_and_role.to_ascii_lowercase(),
        obs.text_snippet.to_ascii_lowercase()
    );
    let sponsored_aria_or_text = if SPONSORED_TEXT_MARKERS
        .iter()
        .any(|m| combined_text_lower.contains(m))
    {
        1.0
    } else {
        0.0
    };

    let fixed_overlay_high_zindex = if obs.is_fixed_overlay && obs.z_index >= 1_000 {
        1.0
    } else {
        0.0
    };

    let cross_origin_form_action = obs
        .form_action_url
        .as_deref()
        .and_then(|a| Url::parse(a).ok())
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .map(|action_host| {
            !host.is_empty() && host_base_domain(&action_host) != host_base_domain(&host)
        })
        .unwrap_or(false);

    let hidden_input_count_norm = (f32::from(obs.hidden_input_count) / 10.0).clamp(0.0, 1.0);

    let is_https = parsed_url
        .as_ref()
        .map(|u| u.scheme() == "https")
        .unwrap_or(false);
    let password_field_insecure_or_untrusted =
        obs.has_password_field && (!is_https || is_ip_literal_host || suspicious_tld || cross_origin_form_action);

    let brand_impersonation_mismatch = BRAND_TARGETS.iter().any(|(brand, official_domain)| {
        (combined_text_lower.contains(brand) || url_lower.contains(&brand.replace(' ', "")))
            && !host.is_empty()
            && host_base_domain(&host) != *official_domain
    });

    let redirect_chain_len_norm = (f32::from(obs.redirect_chain_len) / 5.0).clamp(0.0, 1.0);

    let script_lower = obs
        .script_snippet
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let obfuscated_hits = OBFUSCATION_MARKERS
        .iter()
        .filter(|m| script_lower.contains(*m))
        .count();
    let obfuscated_script_marker = (obfuscated_hits as f32 / 3.0).clamp(0.0, 1.0);

    let fingerprint_api_calls_norm = (f32::from(obs.fingerprint_api_calls) / 5.0).clamp(0.0, 1.0);
    let external_script_ratio = obs.external_script_ratio.clamp(0.0, 1.0);

    let vector = [
        url_length_norm,
        url_path_entropy,
        query_param_count_norm,
        subdomain_depth_norm,
        digit_ratio,
        ad_token_density,
        is_third_party,
        if is_ip_literal_host { 1.0 } else { 0.0 },
        if has_punycode_or_homoglyph { 1.0 } else { 0.0 },
        if suspicious_tld { 1.0 } else { 0.0 },
        initiator_chain_depth_norm,
        dynamic_script_injected,
        storage_or_cookie_write,
        is_beacon_or_ping,
        is_tracking_pixel_size,
        iframe_nesting_depth_norm,
        ad_slot_css_marker,
        sponsored_aria_or_text,
        fixed_overlay_high_zindex,
        if cross_origin_form_action { 1.0 } else { 0.0 },
        hidden_input_count_norm,
        if password_field_insecure_or_untrusted {
            1.0
        } else {
            0.0
        },
        if brand_impersonation_mismatch {
            1.0
        } else {
            0.0
        },
        redirect_chain_len_norm,
        obfuscated_script_marker,
        fingerprint_api_calls_norm,
        external_script_ratio,
    ];

    let mut semantic_parts = Vec::with_capacity(5);
    if !obs.url.is_empty() {
        semantic_parts.push(obs.url.as_str());
    }
    if !obs.css_classes_and_id.is_empty() {
        semantic_parts.push(obs.css_classes_and_id.as_str());
    }
    if !obs.aria_label_and_role.is_empty() {
        semantic_parts.push(obs.aria_label_and_role.as_str());
    }
    if !obs.text_snippet.is_empty() {
        semantic_parts.push(obs.text_snippet.as_str());
    }
    if let Some(script) = obs.script_snippet.as_deref()
        && !script.is_empty()
    {
        semantic_parts.push(script);
    }

    ExtractedFeatures {
        vector,
        semantic_text: semantic_parts.join(" "),
        host,
    }
}
