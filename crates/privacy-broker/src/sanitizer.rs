//! ClearURLs-style tracking query parameter sanitizer and redirect unwrapper.

use std::collections::HashSet;

use url::Url;

use crate::policy::{PrivacyTier, normalize_host};

const CORE_EXACT_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "mc_cid",
    "mc_eid",
    "msclkid",
    "yclid",
    "igshid",
    "igsh",
];

const CORE_PREFIX_PARAMS: &[&str] = &["utm_"];

const EXTENDED_EXACT_PARAMS: &[&str] = &[
    "mkt_tok",
    "oly_anon_id",
    "oly_enc_id",
    "vero_id",
    "_hsenc",
    "_hsmi",
    "hsctatracking",
    "ref_src",
    "ref_url",
    "si",
    "spm",
    "scid",
    "wickedid",
    "s_cid",
];

const EXTENDED_PREFIX_PARAMS: &[&str] = &["hsa_", "pk_", "mtm_", "matomo_", "ga_"];

const MAX_REDIRECT_UNWRAP_DEPTH: usize = 4;

/// Result of running [`UrlSanitizer::sanitize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeResult {
    /// Sanitized URL (identical to input when no parameters were stripped or unwrapped).
    pub url: Url,
    /// Query parameter keys stripped from the URL, in original order.
    pub stripped_params: Vec<String>,
    /// `true` if a tracking redirector (`l.facebook.com`, `google.com/url`, `out.reddit.com`, etc.)
    /// was unwrapped to its target destination.
    pub unwrapped_redirect: bool,
}

impl SanitizeResult {
    /// Returns `true` if one or more tracking parameters were removed or a redirector was unwrapped.
    #[must_use]
    pub fn was_modified(&self) -> bool {
        !self.stripped_params.is_empty() || self.unwrapped_redirect
    }
}

/// Strips known cross-site tracking query parameters and unwraps tracking redirectors
/// while preserving functional query arguments and URL fragments.
#[derive(Debug, Clone, Default)]
pub struct UrlSanitizer {
    extra_exact_params: HashSet<String>,
}

impl UrlSanitizer {
    /// Creates a new sanitizer with the built-in ClearURLs ruleset.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an additional exact query parameter key to strip (case-insensitive).
    pub fn add_param_rule(&mut self, param: &str) {
        let key = param.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.extra_exact_params.insert(key);
        }
    }

    /// Attempts to unwrap a single tracking redirector URL (e.g., `l.facebook.com/l.php?u=...`,
    /// `google.com/url?q=...`, `out.reddit.com?url=...`). Only unwraps into valid `http:` or
    /// `https:` URLs.
    #[must_use]
    pub fn unwrap_redirector(&self, url: &Url) -> Option<Url> {
        let host = url.host_str().map(normalize_host)?;
        let path = url.path();

        let target_param_candidates: &[&str] = match host.as_str() {
            "l.facebook.com" | "lm.facebook.com" | "l.instagram.com" if path == "/l.php" => {
                &["u"]
            }
            "google.com" | "www.google.com" if path == "/url" => &["q", "url"],
            "out.reddit.com" => &["url"],
            "exit.sc" => &["url"],
            "steamcommunity.com" if path.starts_with("/linkfilter") => &["url", "u"],
            "vk.com" if path == "/away.php" => &["to"],
            "t.umblr.com" if path == "/redirect" => &["z"],
            _ => return None,
        };

        for (k, v) in url.query_pairs() {
            let k_lower = k.to_ascii_lowercase();
            if target_param_candidates.contains(&k_lower.as_str())
                && let Ok(parsed) = Url::parse(v.as_ref())
                && matches!(parsed.scheme(), "http" | "https")
            {
                return Some(parsed);
            }
        }

        None
    }

    /// Sanitizes `url` according to `tier` (`Balanced` uses Core rules; `Strict`
    /// and `Paranoid` add Extended rules + tracking redirector unwrapping).
    #[must_use]
    pub fn sanitize(&self, url: &Url, tier: PrivacyTier) -> SanitizeResult {
        let use_extended = matches!(tier, PrivacyTier::Strict | PrivacyTier::Paranoid);

        let mut working = url.clone();
        let mut unwrapped_redirect = false;
        if use_extended {
            for _ in 0..MAX_REDIRECT_UNWRAP_DEPTH {
                if let Some(target) = self.unwrap_redirector(&working) {
                    working = target;
                    unwrapped_redirect = true;
                } else {
                    break;
                }
            }
        }

        if working.query().is_none() {
            return SanitizeResult {
                url: working,
                stripped_params: Vec::new(),
                unwrapped_redirect,
            };
        }

        let mut kept: Vec<(String, String)> = Vec::new();
        let mut stripped: Vec<String> = Vec::new();

        for (key, value) in working.query_pairs() {
            let lowered = key.to_ascii_lowercase();
            if self.should_strip(&lowered, use_extended) {
                stripped.push(key.into_owned());
            } else {
                kept.push((key.into_owned(), value.into_owned()));
            }
        }

        if stripped.is_empty() {
            return SanitizeResult {
                url: working,
                stripped_params: stripped,
                unwrapped_redirect,
            };
        }

        let mut cleaned = working;
        if kept.is_empty() {
            cleaned.set_query(None);
        } else {
            let mut serializer = cleaned.query_pairs_mut();
            serializer.clear();
            for (k, v) in kept {
                serializer.append_pair(&k, &v);
            }
        }

        SanitizeResult {
            url: cleaned,
            stripped_params: stripped,
            unwrapped_redirect,
        }
    }

    fn should_strip(&self, lowered_key: &str, use_extended: bool) -> bool {
        if CORE_EXACT_PARAMS.contains(&lowered_key)
            || CORE_PREFIX_PARAMS
                .iter()
                .any(|prefix| lowered_key.starts_with(prefix))
            || self.extra_exact_params.contains(lowered_key)
        {
            return true;
        }

        if use_extended
            && (EXTENDED_EXACT_PARAMS.contains(&lowered_key)
                || EXTENDED_PREFIX_PARAMS
                    .iter()
                    .any(|prefix| lowered_key.starts_with(prefix)))
        {
            return true;
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_core_tracking_params_and_preserves_functional_params_and_fragment() {
        let sanitizer = UrlSanitizer::new();
        let input = Url::parse(
            "https://example.org/article?id=123&utm_source=newsletter&UTM_MEDIUM=email&fbclid=xyz&page=2#comments",
        )
        .expect("valid url");

        let result = sanitizer.sanitize(&input, PrivacyTier::Balanced);
        assert!(result.was_modified());
        assert!(!result.unwrapped_redirect);
        assert_eq!(
            result.url.as_str(),
            "https://example.org/article?id=123&page=2#comments"
        );
        assert_eq!(
            result.stripped_params,
            vec!["utm_source", "UTM_MEDIUM", "fbclid"]
        );
    }

    #[test]
    fn removes_empty_query_delimiter_when_all_params_stripped() {
        let sanitizer = UrlSanitizer::new();
        let input = Url::parse("https://example.org/landing?gclid=123&mc_eid=456#top")
            .expect("valid url");

        let result = sanitizer.sanitize(&input, PrivacyTier::Strict);
        assert!(result.was_modified());
        assert_eq!(result.url.as_str(), "https://example.org/landing#top");
        assert!(result.url.query().is_none());
    }

    #[test]
    fn extended_rules_apply_on_strict_not_balanced() {
        let sanitizer = UrlSanitizer::new();
        let input = Url::parse("https://video.example/watch?v=abc123&si=sharetoken&pk_campaign=ad")
            .expect("valid url");

        let balanced = sanitizer.sanitize(&input, PrivacyTier::Balanced);
        assert!(!balanced.was_modified());
        assert_eq!(balanced.url.as_str(), input.as_str());

        let strict = sanitizer.sanitize(&input, PrivacyTier::Strict);
        assert!(strict.was_modified());
        assert_eq!(strict.url.as_str(), "https://video.example/watch?v=abc123");
        assert_eq!(strict.stripped_params, vec!["si", "pk_campaign"]);
    }

    #[test]
    fn supports_custom_param_rules() {
        let mut sanitizer = UrlSanitizer::new();
        sanitizer.add_param_rule("custom_track");

        let input =
            Url::parse("https://example.org/?q=rust&custom_track=999").expect("valid url");
        let result = sanitizer.sanitize(&input, PrivacyTier::Balanced);
        assert_eq!(result.url.as_str(), "https://example.org/?q=rust");
    }

    #[test]
    fn unwraps_redirectors_and_cleans_destination_params() {
        let sanitizer = UrlSanitizer::new();

        let fb = Url::parse(
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.example%2Fstory%3Fid%3D9%26fbclid%3Dbad123&h=AT0xyz",
        )
        .expect("valid url");
        let fb_res = sanitizer.sanitize(&fb, PrivacyTier::Strict);
        assert!(fb_res.unwrapped_redirect);
        assert_eq!(fb_res.url.as_str(), "https://news.example/story?id=9");
        assert_eq!(fb_res.stripped_params, vec!["fbclid"]);

        let goog = Url::parse(
            "https://www.google.com/url?q=https://docs.example/guide?utm_source=search&sa=U",
        )
        .expect("valid url");
        let goog_res = sanitizer.sanitize(&goog, PrivacyTier::Strict);
        assert!(goog_res.unwrapped_redirect);
        assert_eq!(goog_res.url.as_str(), "https://docs.example/guide");

        let reddit = Url::parse(
            "https://out.reddit.com/?url=https%3A%2F%2Fshop.example%2Fitem%3Fref%3D1%26gclid%3Dxyz",
        )
        .expect("valid url");
        let reddit_res = sanitizer.sanitize(&reddit, PrivacyTier::Strict);
        assert!(reddit_res.unwrapped_redirect);
        assert_eq!(reddit_res.url.as_str(), "https://shop.example/item?ref=1");

        // Reject javascript: schemes in redirector params
        let xss = Url::parse("https://www.google.com/url?q=javascript:alert(1)").expect("valid url");
        assert!(sanitizer.unwrap_redirector(&xss).is_none());
    }
}
