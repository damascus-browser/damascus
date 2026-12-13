//! Layer-1 Streaming HTML Filtering (`lol_html`).
//!
//! Strips `<a ping>` hyperlink auditing attributes and removes tracking/ad elements
//! matching validated CSS selectors. Unsupported uBO procedural/extended selectors
//! (`:has-text(`, `:-abp-`, `:upward(`, `:style(`, `$$`, `##^`, etc.) are rejected
//! cleanly during selector validation without failing HTML rewrites.

use std::borrow::Cow;
use std::cell::Cell;
use std::rc::Rc;

use lol_html::html_content::Element as LolElement;
use lol_html::{ElementContentHandlers, HtmlRewriter, Selector, Settings};

/// Unsupported uBO / ABP procedural or non-CSS selector fragments rejected before
/// passing selectors to `lol_html`.
const UNSUPPORTED_PROCEDURAL_TOKENS: &[&str] = &[
    ":has-text(",
    ":-abp-",
    ":upward(",
    ":style(",
    ":matches-css(",
    ":matches-attr(",
    ":matches-path(",
    ":matches-prop(",
    ":min-text-length(",
    ":nth-ancestor(",
    ":xpath(",
    ":remove(",
    ":remove-attr(",
    ":remove-class(",
    ":watch-attr(",
    ":others(",
    "$$",
    "$@",
    "##^",
    "##+js",
    "#@#",
];

/// Streaming HTML filter backed by Cloudflare's `lol_html`.
#[derive(Debug, Clone)]
pub struct HtmlRewriterFilter {
    default_selectors: Vec<String>,
}

impl Default for HtmlRewriterFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl HtmlRewriterFilter {
    /// Creates an [`HtmlRewriterFilter`] with standard built-in tracking pixel / beacon selectors.
    #[must_use]
    pub fn new() -> Self {
        Self {
            default_selectors: vec![
                "a[ping]".to_owned(),
                "div.ad-banner".to_owned(),
                "ins.adsbygoogle".to_owned(),
                "iframe[src*='doubleclick.net']".to_owned(),
            ],
        }
    }

    /// Creates a filter with custom validated CSS selectors (ignoring any invalid or
    /// procedural selectors).
    #[must_use]
    pub fn with_selectors<I, S>(selectors: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let valid = selectors
            .into_iter()
            .filter_map(|s| {
                let normalized = normalize_selector_candidate(s.as_ref())?;
                parse_valid_css_selector(&normalized).map(|_| normalized)
            })
            .collect();
        Self {
            default_selectors: valid,
        }
    }

    /// Returns `true` if `raw_selector` is a valid, safe CSS selector supported by `lol_html`
    /// (rejecting uBO procedural / extended syntax such as `:has-text(`, `:-abp-`, `:upward(`,
    /// `:style(`, `$$`, `##^`).
    #[must_use]
    pub fn is_valid_selector(raw_selector: &str) -> bool {
        normalize_selector_candidate(raw_selector)
            .and_then(|norm| parse_valid_css_selector(&norm))
            .is_some()
    }

    /// Parses and validates a list of raw cosmetic/`##`/`$$` selector strings, returning only
    /// those accepted by `lol_html`.
    #[must_use]
    pub fn validate_selectors<'a, I>(selectors: I) -> Vec<String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        selectors
            .into_iter()
            .filter_map(|s| {
                let norm = normalize_selector_candidate(s)?;
                parse_valid_css_selector(&norm).map(|_| norm)
            })
            .collect()
    }

    /// Filters `html` bytes by stripping `<a ping>` (when `strip_a_ping` is `true`) and
    /// removing elements matching `extra_selectors` (plus built-in ad-element selectors if
    /// `include_defaults` is `true`).
    ///
    /// Unsupported/procedural selectors in `extra_selectors` are skipped cleanly.
    /// Returns `(filtered_html_bytes, stripped_count)`.
    #[must_use]
    pub fn filter_html(
        &self,
        html: &[u8],
        extra_selectors: &[&str],
        strip_a_ping: bool,
    ) -> (Vec<u8>, u64) {
        self.filter_html_with_options(html, extra_selectors, strip_a_ping, false)
    }

    /// Full-control HTML filter pass allowing callers to optionally include the filter's
    /// `default_selectors` alongside `extra_selectors`.
    #[must_use]
    pub fn filter_html_with_options(
        &self,
        html: &[u8],
        extra_selectors: &[&str],
        strip_a_ping: bool,
        include_defaults: bool,
    ) -> (Vec<u8>, u64) {
        if html.is_empty() {
            return (Vec::new(), 0);
        }

        let mut remove_selectors: Vec<Selector> = Vec::new();

        if include_defaults {
            for sel in &self.default_selectors {
                if sel == "a[ping]" {
                    continue;
                }
                if let Some(parsed) = parse_valid_css_selector(sel) {
                    remove_selectors.push(parsed);
                }
            }
        }

        let mut raw_valid_strings: Vec<String> = Vec::new();
        for &raw in extra_selectors {
            if let Some(norm) = normalize_selector_candidate(raw)
                && parse_valid_css_selector(&norm).is_some()
            {
                raw_valid_strings.push(norm);
            }
        }

        if !raw_valid_strings.is_empty() {
            // Try compiling as a single combined CSS selector list first for minimal VM overhead.
            let joined = raw_valid_strings.join(", ");
            if let Ok(combined) = joined.parse::<Selector>() {
                remove_selectors.push(combined);
            } else {
                for s in raw_valid_strings {
                    if let Ok(parsed) = s.parse::<Selector>() {
                        remove_selectors.push(parsed);
                    }
                }
            }
        }

        if !strip_a_ping && remove_selectors.is_empty() {
            return (html.to_vec(), 0);
        }

        let stripped_count = Rc::new(Cell::new(0u64));
        let mut settings = Settings::new();

        if strip_a_ping
            && let Ok(ping_selector) = "a[ping]".parse::<Selector>()
        {
            let counter = Rc::clone(&stripped_count);
            settings = settings.append_element_content_handler((
                Cow::Owned(ping_selector),
                ElementContentHandlers::default().element(move |el: &mut LolElement<'_, '_>| {
                    if el.has_attribute("ping") {
                        el.remove_attribute("ping");
                        counter.set(counter.get() + 1);
                    }
                    Ok(())
                }),
            ));
        }

        for selector in remove_selectors {
            let counter = Rc::clone(&stripped_count);
            settings = settings.append_element_content_handler((
                Cow::Owned(selector),
                ElementContentHandlers::default().element(move |el: &mut LolElement<'_, '_>| {
                    if !el.removed() {
                        el.remove();
                        counter.set(counter.get() + 1);
                    }
                    Ok(())
                }),
            ));
        }

        let mut output = Vec::with_capacity(html.len());
        let mut rewriter = HtmlRewriter::new(settings, |chunk: &[u8]| {
            output.extend_from_slice(chunk);
        });

        if rewriter.write(html).is_err() || rewriter.end().is_err() {
            return (html.to_vec(), 0);
        }

        (output, stripped_count.get())
    }
}

fn normalize_selector_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Reject full-line procedural/HTML-filter rules outright
    let lowered = trimmed.to_ascii_lowercase();
    if UNSUPPORTED_PROCEDURAL_TOKENS
        .iter()
        .any(|tok| lowered.contains(tok))
    {
        return None;
    }

    // Strip leading domain## or ## if caller passed an adblock cosmetic rule line
    let sel = if let Some((_, after)) = trimmed.split_once("##") {
        after.trim()
    } else {
        trimmed
    };

    if sel.is_empty() || sel.starts_with('^') || sel.starts_with("+js(") {
        return None;
    }

    Some(sel.to_owned())
}

fn parse_valid_css_selector(selector: &str) -> Option<Selector> {
    if UNSUPPORTED_PROCEDURAL_TOKENS
        .iter()
        .any(|tok| selector.to_ascii_lowercase().contains(tok))
    {
        return None;
    }
    selector.parse::<Selector>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_a_ping_and_validated_css_selectors_while_skipping_procedural_rules() {
        let filter = HtmlRewriterFilter::new();
        let html = br#"
<html>
  <body>
    <a href="https://example.org" ping="https://tracker.example/ping">Read more</a>
    <div class="ad-banner">Buy now!</div>
    <section id="promo-box" data-ad="1">Sponsored</section>
    <p class="article-body">Real content</p>
  </body>
</html>
"#;

        let selectors = [
            ".ad-banner",
            "section[data-ad=\"1\"]",
            // Unsupported uBO procedural & HTML-filtering rules must be skipped safely:
            "div:has-text(Sponsored)",
            "div:-abp-contains(Buy)",
            "span:upward(2)",
            "div:style(opacity:0)",
            "example.com$$script:contains(ads)",
            "example.com##^script:has-text(tracker)",
        ];

        let (filtered, count) = filter.filter_html(html, &selectors, true);
        let out = String::from_utf8(filtered).expect("valid utf-8");

        assert_eq!(count, 3);
        assert!(!out.contains("ping="));
        assert!(out.contains("href=\"https://example.org\""));
        assert!(!out.contains("ad-banner"));
        assert!(!out.contains("promo-box"));
        assert!(out.contains("Real content"));
    }

    #[test]
    fn selector_validation_rejects_procedural_syntax() {
        assert!(HtmlRewriterFilter::is_valid_selector("div.ad-slot"));
        assert!(HtmlRewriterFilter::is_valid_selector("a[href*='doubleclick']"));
        assert!(HtmlRewriterFilter::is_valid_selector("example.com##.banner"));

        assert!(!HtmlRewriterFilter::is_valid_selector("div:has-text(Ad)"));
        assert!(!HtmlRewriterFilter::is_valid_selector("div:-abp-has(.ad)"));
        assert!(!HtmlRewriterFilter::is_valid_selector("span:upward(1)"));
        assert!(!HtmlRewriterFilter::is_valid_selector("div:style(color:red)"));
        assert!(!HtmlRewriterFilter::is_valid_selector("##^script"));
        assert!(!HtmlRewriterFilter::is_valid_selector("example.com$$script"));
        assert!(!HtmlRewriterFilter::is_valid_selector("div + p")); // '+' combinator unsupported in lol_html
    }
}
