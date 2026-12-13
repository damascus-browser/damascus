//! Layer-1 Network, Cosmetic & Scriptlet Engine powered by `adblock` (`adblock-rust`).
//!
//! Supports EasyList, EasyPrivacy, uBlock Origin filters (`$third-party`, `$domain=`,
//! `@@` exceptions, `$important`, `$generichide`, `$removeparam`), cosmetic CSS hiding
//! (`##` / `#@#`), and scriptlet injections (`##+js(...)`), with fast `.dat` binary
//! serialization/deserialization.

use std::collections::HashSet;
use std::fmt;

use adblock::cosmetic_filter_cache::ProceduralOrActionFilter;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use adblock::{Engine, blocker::BlockerResult};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use browser_core::ResourceKind;
use serde::{Deserialize, Serialize};

const MAX_TRACKED_GENERIC_TOKENS: usize = 4096;
const ADBLOCK_ENVELOPE_MAGIC: &[u8; 8] = b"RBAB0001";

/// Cosmetic CSS rules and JS scriptlets resolved for a page URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticBundle {
    /// Combined CSS stylesheet hiding matched elements (`display: none !important`).
    pub css: String,
    /// JavaScript scriptlets to inject into the page's document context.
    pub scriptlets: Vec<String>,
    /// `true` if a `$generichide` exception applies to this URL.
    pub generichide: bool,
}

/// Network evaluation outcome returned by [`AdblockEngine::check_network`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkCheckResult {
    /// `true` if the request should be blocked (`filter` matched without `exception`, or `$important`).
    pub blocked: bool,
    /// `true` if a `$important` rule matched.
    pub important: bool,
    /// Matched blocking rule text (when debug metadata is available).
    pub rule: Option<String>,
    /// Matched exception rule text (if an `@@` rule allowed the request).
    pub exception: Option<String>,
    /// Optional `$redirect` / `$redirect-rule` data-URL substitution.
    pub redirect: Option<String>,
    /// Optional URL rewritten by `$removeparam`.
    pub rewritten_url: Option<String>,
}

impl From<BlockerResult> for NetworkCheckResult {
    fn from(res: BlockerResult) -> Self {
        let blocked = res.should_block();
        let rule = res
            .filter
            .as_ref()
            .and_then(|f| f.raw_line.clone())
            .or_else(|| res.filter.as_ref().map(|_| "adblock-rule".to_owned()));
        let exception = res
            .exception
            .as_ref()
            .and_then(|e| e.raw_line.clone())
            .or_else(|| res.exception.as_ref().map(|_| "adblock-exception".to_owned()));
        Self {
            blocked,
            important: res.important,
            rule,
            exception,
            redirect: res.redirect,
            rewritten_url: res.rewritten_url,
        }
    }
}

/// Thread-safe (`Send + Sync`) wrapper around `adblock::Engine`.
pub struct AdblockEngine {
    engine: Engine,
    generic_classes: Vec<String>,
    generic_ids: Vec<String>,
}

impl fmt::Debug for AdblockEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdblockEngine")
            .field("generic_classes", &self.generic_classes.len())
            .field("generic_ids", &self.generic_ids.len())
            .finish()
    }
}

impl Default for AdblockEngine {
    fn default() -> Self {
        Self::from_filter_lists(&[])
    }
}

impl AdblockEngine {
    /// Compiles one or more filter list texts (`EasyList`, `EasyPrivacy`, `uBO Filters`)
    /// into a ready-to-query [`AdblockEngine`].
    #[must_use]
    pub fn from_filter_lists(lists: &[&str]) -> Self {
        Self::from_filter_lists_with_debug(lists, true)
    }

    /// Compiles filter lists with configurable debug rule-string retention.
    #[must_use]
    pub fn from_filter_lists_with_debug(lists: &[&str], debug: bool) -> Self {
        let mut filter_set = FilterSet::new(debug);
        let mut generic_classes = Vec::new();
        let mut generic_ids = Vec::new();
        let mut seen_classes = HashSet::new();
        let mut seen_ids = HashSet::new();

        for list in lists {
            filter_set.add_filter_list((*list).to_owned(), ParseOptions::default());
            if generic_classes.len() + generic_ids.len() < MAX_TRACKED_GENERIC_TOKENS {
                collect_generic_class_id_tokens(
                    list,
                    &mut generic_classes,
                    &mut generic_ids,
                    &mut seen_classes,
                    &mut seen_ids,
                );
            }
        }

        let mut engine = Engine::new_with_filter_set(filter_set);
        engine.use_resources(default_scriptlet_and_redirect_resources());

        Self {
            engine,
            generic_classes,
            generic_ids,
        }
    }

    /// Serializes the compiled engine into `adblock-rust`'s binary `.dat` format wrapped
    /// with tracked generic `.class`/`#id` cosmetic tokens so cold reload preserves generic
    /// element-hiding rules.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let dat = self.engine.serialize();
        let mut out = Vec::with_capacity(
            16 + (self.generic_classes.len() + self.generic_ids.len()) * 16 + dat.len(),
        );
        out.extend_from_slice(ADBLOCK_ENVELOPE_MAGIC);
        write_string_vec(&mut out, &self.generic_classes);
        write_string_vec(&mut out, &self.generic_ids);
        out.extend_from_slice(&dat);
        out
    }

    /// Deserializes an [`AdblockEngine`] from bytes produced by [`Self::serialize`] (also
    /// accepting raw `adblock-rust` `.dat` payloads for compatibility).
    pub fn from_serialized(bytes: &[u8]) -> Result<Self> {
        let (generic_classes, generic_ids, dat_slice) = if bytes.starts_with(ADBLOCK_ENVELOPE_MAGIC)
        {
            let mut offset = ADBLOCK_ENVELOPE_MAGIC.len();
            let classes = read_string_vec(bytes, &mut offset)?;
            let ids = read_string_vec(bytes, &mut offset)?;
            (classes, ids, &bytes[offset..])
        } else {
            (Vec::new(), Vec::new(), bytes)
        };

        let mut engine = Engine::default();
        engine
            .deserialize(dat_slice)
            .map_err(|e| anyhow::anyhow!("failed to deserialize adblock .dat payload: {e:?}"))?;
        engine.use_resources(default_scriptlet_and_redirect_resources());
        Ok(Self {
            engine,
            generic_classes,
            generic_ids,
        })
    }

    /// Evaluates a network request against compiled rules (`$third-party`, `$domain=`,
    /// `@@` exceptions, `$important`, `$removeparam`).
    #[must_use]
    pub fn check_network(
        &self,
        url: &str,
        source_url: &str,
        top_level_url: Option<&str>,
        resource_kind: ResourceKind,
    ) -> NetworkCheckResult {
        let effective_source = top_level_url
            .filter(|s| !s.is_empty())
            .unwrap_or(if source_url.is_empty() { url } else { source_url });

        let request_type = resource_kind_to_cpt(resource_kind);
        let Ok(request) = Request::new(url, effective_source, request_type, "get") else {
            return NetworkCheckResult::default();
        };
        let result = self.engine.check_network_request(&request);
        NetworkCheckResult::from(result)
    }

    /// Resolves cosmetic hiding CSS, scriptlets (`##+js(...)`), and `$generichide` status for `url`.
    #[must_use]
    pub fn cosmetic_resources(&self, url: &str) -> CosmeticBundle {
        let res = self.engine.url_cosmetic_resources(url);
        let mut selectors: Vec<String> = res.hide_selectors.iter().cloned().collect();

        if !res.generichide
            && (!self.generic_classes.is_empty() || !self.generic_ids.is_empty())
        {
            let matched = self.engine.hidden_class_id_selectors(
                &self.generic_classes,
                &self.generic_ids,
                &res.exceptions,
            );
            for sel in matched {
                if !res.hide_selectors.contains(&sel) {
                    selectors.push(sel);
                }
            }
        }

        selectors.sort_unstable();
        selectors.dedup();

        let mut css_rules = Vec::new();
        if !selectors.is_empty() {
            // Group display:none selectors cleanly; emit individually if large to avoid a single broken selector invalidating the rule.
            for sel in &selectors {
                css_rules.push(format!("{sel} {{ display: none !important; }}"));
            }
        }

        let mut procedural_sorted: Vec<&String> = res.procedural_actions.iter().collect();
        procedural_sorted.sort_unstable();
        for action_json in procedural_sorted {
            if let Ok(parsed) = serde_json::from_str::<ProceduralOrActionFilter>(action_json)
                && let Some((selector, style)) = parsed.as_css()
            {
                css_rules.push(format!("{selector} {{ {style} }}"));
            }
        }

        let mut scriptlets = Vec::new();
        let trimmed_script = res.injected_script.trim();
        if !trimmed_script.is_empty() {
            scriptlets.push(trimmed_script.to_owned());
        }

        CosmeticBundle {
            css: css_rules.join("\n"),
            scriptlets,
            generichide: res.generichide,
        }
    }

    /// Queries generic class/id cosmetic hiding selectors matching DOM classes/IDs on a page,
    /// honoring site exceptions.
    #[must_use]
    pub fn hidden_class_id_selectors(
        &self,
        classes: &[&str],
        ids: &[&str],
        exceptions: &HashSet<String>,
    ) -> Vec<String> {
        self.engine
            .hidden_class_id_selectors(classes, ids, exceptions)
    }
}

fn resource_kind_to_cpt(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Document => "document",
        ResourceKind::Subdocument => "subdocument",
        ResourceKind::Script => "script",
        ResourceKind::Stylesheet => "stylesheet",
        ResourceKind::Image => "image",
        ResourceKind::Font => "font",
        ResourceKind::XhrFetch => "xmlhttprequest",
        ResourceKind::Media => "media",
        ResourceKind::WebSocket => "websocket",
        ResourceKind::Ping => "ping",
        ResourceKind::Other => "other",
    }
}

fn write_string_vec(out: &mut Vec<u8>, items: &[String]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        let bytes = item.as_bytes();
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
}

fn read_string_vec(bytes: &[u8], offset: &mut usize) -> Result<Vec<String>> {
    if *offset + 4 > bytes.len() {
        bail!("truncated generic token list header in adblock payload");
    }
    let count = u32::from_le_bytes(bytes[*offset..*offset + 4].try_into()?) as usize;
    *offset += 4;
    if count > MAX_TRACKED_GENERIC_TOKENS {
        bail!("excessive generic token count in adblock payload: {count}");
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        if *offset + 4 > bytes.len() {
            bail!("truncated generic token length in adblock payload");
        }
        let len = u32::from_le_bytes(bytes[*offset..*offset + 4].try_into()?) as usize;
        *offset += 4;
        if *offset + len > bytes.len() {
            bail!("truncated generic token bytes in adblock payload");
        }
        let s = std::str::from_utf8(&bytes[*offset..*offset + len])
            .context("invalid UTF-8 generic token in adblock payload")?
            .to_owned();
        *offset += len;
        items.push(s);
    }
    Ok(items)
}

fn collect_generic_class_id_tokens(
    list: &str,
    classes: &mut Vec<String>,
    ids: &mut Vec<String>,
    seen_classes: &mut HashSet<String>,
    seen_ids: &mut HashSet<String>,
) {
    for raw_line in list.lines() {
        if classes.len() + ids.len() >= MAX_TRACKED_GENERIC_TOKENS {
            break;
        }
        let line = raw_line.trim();
        let Some(sel) = line.strip_prefix("##") else {
            continue;
        };
        if sel.starts_with("+js(") || sel.starts_with('^') || sel.contains(":has-text(") {
            continue;
        }
        if let Some(rest) = sel.strip_prefix('.') {
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !token.is_empty() && seen_classes.insert(token.clone()) {
                classes.push(token);
            }
        } else if let Some(rest) = sel.strip_prefix('#') {
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if !token.is_empty() && seen_ids.insert(token.clone()) {
                ids.push(token);
            }
        }
    }
}

/// Built-in uBlock Origin-compatible scriptlet and redirect resources (clean-room minimal implementations).
fn default_scriptlet_and_redirect_resources() -> Vec<Resource> {
    let abort_on_prop_read = r#"function abortOnPropertyRead(chain) {
  if (!chain) { return; }
  const parts = chain.split('.');
  let owner = window;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!owner || typeof owner[parts[i]] !== 'object') { return; }
    owner = owner[parts[i]];
  }
  const prop = parts[parts.length - 1];
  const magic = '__rust_browser_abort__';
  Object.defineProperty(owner, prop, {
    configurable: true,
    get() { throw new ReferenceError(magic); },
    set() {}
  });
}"#;

    let set_constant = r#"function setConstant(chain, rawVal) {
  if (!chain) { return; }
  let val = undefined;
  if (rawVal === 'true') val = true;
  else if (rawVal === 'false') val = false;
  else if (rawVal === 'null') val = null;
  else if (rawVal === 'emptyObj') val = {};
  else if (rawVal === 'emptyArr') val = [];
  else if (rawVal === 'noopFunc') val = function() {};
  else if (rawVal === 'trueFunc') val = function() { return true; };
  else if (rawVal === 'falseFunc') val = function() { return false; };
  else if (!Number.isNaN(Number(rawVal))) val = Number(rawVal);
  const parts = chain.split('.');
  let owner = window;
  for (let i = 0; i < parts.length - 1; i++) {
    if (!owner[parts[i]] || typeof owner[parts[i]] !== 'object') {
      owner[parts[i]] = {};
    }
    owner = owner[parts[i]];
  }
  const prop = parts[parts.length - 1];
  Object.defineProperty(owner, prop, {
    configurable: true,
    get() { return val; },
    set() {}
  });
}"#;

    let noop_js = "function noopJs() {}\n";

    // Minimal 1x1 transparent GIF (35 bytes)
    const TRANSPARENT_GIF_1X1: &[u8] = &[
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff,
        0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
    ];

    vec![
        Resource {
            name: "abort-on-property-read.js".to_owned(),
            aliases: vec!["aopr.js".to_owned()],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: BASE64_STANDARD.encode(abort_on_prop_read),
            dependencies: Vec::new(),
            permission: PermissionMask::default(),
        },
        Resource {
            name: "set-constant.js".to_owned(),
            aliases: vec!["set.js".to_owned()],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: BASE64_STANDARD.encode(set_constant),
            dependencies: Vec::new(),
            permission: PermissionMask::default(),
        },
        Resource {
            name: "noopjs".to_owned(),
            aliases: vec!["noop.js".to_owned(), "empty".to_owned()],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: BASE64_STANDARD.encode(noop_js),
            dependencies: Vec::new(),
            permission: PermissionMask::default(),
        },
        Resource {
            name: "1x1.gif".to_owned(),
            aliases: vec!["1x1-transparent.gif".to_owned()],
            kind: ResourceType::Mime(MimeType::ImageGif),
            content: BASE64_STANDARD.encode(TRANSPARENT_GIF_1X1),
            dependencies: Vec::new(),
            permission: PermissionMask::default(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn third_party_domain_exception_and_important_rules() {
        let rules = r#"
||ads.tracker.example^$third-party
||cdn.partner.example/telemetry.js$domain=news.example
@@||ads.tracker.example/allowed.js$domain=publisher.example
||malware.bad.example^$important
@@||malware.bad.example^
"#;
        let engine = AdblockEngine::from_filter_lists(&[rules]);

        // Third-party block
        let blocked = engine.check_network(
            "https://ads.tracker.example/banner.js",
            "https://news.example/article",
            Some("https://news.example/article"),
            ResourceKind::Script,
        );
        assert!(blocked.blocked);

        // First-party allowed under $third-party
        let first_party = engine.check_network(
            "https://ads.tracker.example/banner.js",
            "https://ads.tracker.example/index.html",
            Some("https://ads.tracker.example/index.html"),
            ResourceKind::Script,
        );
        assert!(!first_party.blocked);

        // $domain= match vs non-match
        let domain_blocked = engine.check_network(
            "https://cdn.partner.example/telemetry.js",
            "https://news.example/",
            Some("https://news.example/"),
            ResourceKind::Script,
        );
        assert!(domain_blocked.blocked);

        let domain_allowed = engine.check_network(
            "https://cdn.partner.example/telemetry.js",
            "https://other.example/",
            Some("https://other.example/"),
            ResourceKind::Script,
        );
        assert!(!domain_allowed.blocked);

        // Exception @@ overrides normal block
        let excepted = engine.check_network(
            "https://ads.tracker.example/allowed.js",
            "https://publisher.example/",
            Some("https://publisher.example/"),
            ResourceKind::Script,
        );
        assert!(!excepted.blocked);
        assert!(excepted.exception.is_some());

        // $important overrides @@ exception
        let important = engine.check_network(
            "https://malware.bad.example/payload.js",
            "https://publisher.example/",
            Some("https://publisher.example/"),
            ResourceKind::Script,
        );
        assert!(important.blocked);
        assert!(important.important);
    }

    #[test]
    fn cosmetic_hiding_generichide_and_scriptlets_work_and_serialize() {
        let rules = r#"
##.global-ad-banner
example.com##.site-promo
example.com##+js(abort-on-property-read, adsbygoogle)
clean.example#@#.global-ad-banner
@@||quiet.example^$generichide
"#;
        let engine = AdblockEngine::from_filter_lists(&[rules]);

        let bundle = engine.cosmetic_resources("https://example.com/news");
        assert!(bundle.css.contains(".global-ad-banner"));
        assert!(bundle.css.contains(".site-promo"));
        assert!(!bundle.generichide);
        assert!(!bundle.scriptlets.is_empty());
        assert!(bundle.scriptlets[0].contains("abortOnPropertyRead"));

        let clean = engine.cosmetic_resources("https://clean.example/");
        assert!(!clean.css.contains(".global-ad-banner"));

        let quiet = engine.cosmetic_resources("https://quiet.example/");
        assert!(quiet.generichide);
        assert!(!quiet.css.contains(".global-ad-banner"));

        // .dat serialization / deserialization roundtrip
        let dat = engine.serialize();
        let reloaded = AdblockEngine::from_serialized(&dat).expect("deserialize .dat");
        let reloaded_bundle = reloaded.cosmetic_resources("https://example.com/news");
        assert!(reloaded_bundle.css.contains(".global-ad-banner"));
        assert!(reloaded_bundle.css.contains(".site-promo"));
        assert!(!reloaded_bundle.scriptlets.is_empty());
    }
}
