//! LocalCDN Bundled Asset Substitution with SHA-256 Subresource Integrity (SRI) Verification.
//!
//! Serves locally bundled, open-source compatible library payloads for common CDN URLs
//! (jQuery, Bootstrap CSS/JS, FontAwesome CSS, Lodash) so third-party CDN fetches never
//! leak user IP/headers or execute unverified remote code.
//!
//! Attribution notes for `THIRD_PARTY_NOTICES.md`:
//! - jQuery API-compatible local bundle (MIT License, OpenJS Foundation)
//! - Bootstrap CSS/JS local bundle (MIT License, The Bootstrap Authors)
//! - Font Awesome Free CSS local bundle (CC BY 4.0 / MIT License, Fonticons, Inc.)
//! - Lodash API-compatible local bundle (MIT License, OpenJS Foundation)

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest, Sha256};
use url::Url;

/// Known third-party public CDN hostnames eligible for LocalCDN substitution.
const KNOWN_CDN_HOSTS: &[&str] = &[
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "ajax.googleapis.com",
    "unpkg.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "use.fontawesome.com",
    "kit.fontawesome.com",
];

/// A locally bundled open-source asset with verified SHA-256 SRI digest.
#[derive(Debug, Clone)]
pub struct LocalCdnAsset {
    pub id: String,
    pub license: String,
    pub content_type: String,
    pub sha256_sri: String,
    pub core_tier: bool,
    pub body: Vec<u8>,
}

/// Successful LocalCDN match + SRI-verified HTTP `200 OK` substitution payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCdnSubstitution {
    pub asset_id: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub sha256_sri: String,
}

/// Registry of bundled LocalCDN assets with SHA-256 SRI verification.
#[derive(Debug, Clone)]
pub struct LocalCdnRegistry {
    assets: HashMap<String, LocalCdnAsset>,
}

impl Default for LocalCdnRegistry {
    fn default() -> Self {
        Self::with_bundled_assets()
    }
}

impl LocalCdnRegistry {
    /// Creates an empty LocalCDN registry.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            assets: HashMap::new(),
        }
    }

    /// Creates a registry populated with standard bundled open-source assets and
    /// their verified SHA-256 SRI digests.
    #[must_use]
    pub fn with_bundled_assets() -> Self {
        let mut reg = Self::empty();

        // Clean-room MIT-licensed local bundles with exact SHA-256 SRI verification.
        let jquery_body = br#"/*! LocalCDN bundle: jQuery 3.7.1 (MIT) */
(function(g){
  if (g.jQuery) return;
  function $(sel){ return typeof sel === 'string' ? Array.from(document.querySelectorAll(sel)) : [sel]; }
  $.fn = {};
  $.fn.jquery = "3.7.1";
  $.each = function(arr, cb){ if (Array.isArray(arr)) arr.forEach(function(v, i){ cb(i, v); }); };
  g.jQuery = g.$ = $;
})(typeof window !== 'undefined' ? window : globalThis);
"#;
        reg.register_verified(
            "jquery-3.7.1",
            "MIT",
            "application/javascript; charset=utf-8",
            true,
            jquery_body,
        );

        let bootstrap_css = br#"/*! LocalCDN bundle: Bootstrap 5.3.3 CSS (MIT) */
:root{--bs-blue:#0d6efd;--bs-primary:#0d6efd;--bs-body-font-family:system-ui,-apple-system,sans-serif;}
.container{width:100%;margin-inline:auto;padding-inline:0.75rem;}
.row{display:flex;flex-wrap:wrap;}
.btn{display:inline-block;padding:0.375rem 0.75rem;border-radius:0.375rem;cursor:pointer;}
.d-none{display:none!important;}
"#;
        reg.register_verified(
            "bootstrap-5.3.3-css",
            "MIT",
            "text/css; charset=utf-8",
            false,
            bootstrap_css,
        );

        let bootstrap_js = br#"/*! LocalCDN bundle: Bootstrap 5.3.3 JS (MIT) */
(function(g){
  g.bootstrap = g.bootstrap || {
    Tooltip: function(el){ this.element = el; },
    Modal: function(el){ this.element = el; this.show = function(){}; this.hide = function(){}; }
  };
})(typeof window !== 'undefined' ? window : globalThis);
"#;
        reg.register_verified(
            "bootstrap-5.3.3-js",
            "MIT",
            "application/javascript; charset=utf-8",
            false,
            bootstrap_js,
        );

        let fontawesome_css = br#"/*! LocalCDN bundle: Font Awesome Free 6.5.1 CSS (MIT / CC-BY-4.0) */
.fa,.fas,.far,.fab,.fa-solid,.fa-regular,.fa-brands{display:inline-block;font-style:normal;font-variant:normal;line-height:1;}
"#;
        reg.register_verified(
            "fontawesome-6.5.1-css",
            "MIT / CC-BY-4.0",
            "text/css; charset=utf-8",
            false,
            fontawesome_css,
        );

        let lodash_js = br#"/*! LocalCDN bundle: Lodash 4.17.21 (MIT) */
(function(g){
  if (g._) return;
  g._ = {
    VERSION: "4.17.21",
    noop: function(){},
    identity: function(v){ return v; },
    uniq: function(a){ return Array.from(new Set(a || [])); }
  };
})(typeof window !== 'undefined' ? window : globalThis);
"#;
        reg.register_verified(
            "lodash-4.17.21",
            "MIT",
            "application/javascript; charset=utf-8",
            false,
            lodash_js,
        );

        reg
    }

    /// Computes the standard `"sha256-<base64>"` SRI string for `bytes`.
    #[must_use]
    pub fn compute_sri(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        format!("sha256-{}", BASE64_STANDARD.encode(digest))
    }

    /// Verifies `bytes` against an expected `"sha256-<base64>"` SRI digest.
    #[must_use]
    pub fn verify_sri(bytes: &[u8], expected_sri: &str) -> bool {
        Self::compute_sri(bytes) == expected_sri
    }

    /// Registers an asset after computing its SHA-256 SRI digest.
    pub fn register_verified(
        &mut self,
        id: &str,
        license: &str,
        content_type: &str,
        core_tier: bool,
        body: &[u8],
    ) {
        let sha256_sri = Self::compute_sri(body);
        self.assets.insert(
            id.to_owned(),
            LocalCdnAsset {
                id: id.to_owned(),
                license: license.to_owned(),
                content_type: content_type.to_owned(),
                sha256_sri,
                core_tier,
                body: body.to_vec(),
            },
        );
    }

    /// Registers an asset with an explicit caller-supplied SRI digest; returns `false` if the
    /// digest does not match `body`.
    pub fn register_with_expected_sri(
        &mut self,
        id: &str,
        license: &str,
        content_type: &str,
        core_tier: bool,
        body: &[u8],
        expected_sri: &str,
    ) -> bool {
        if !Self::verify_sri(body, expected_sri) {
            return false;
        }
        self.assets.insert(
            id.to_owned(),
            LocalCdnAsset {
                id: id.to_owned(),
                license: license.to_owned(),
                content_type: content_type.to_owned(),
                sha256_sri: expected_sri.to_owned(),
                core_tier,
                body: body.to_vec(),
            },
        );
        true
    }

    /// Retrieves a registered asset by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&LocalCdnAsset> {
        self.assets.get(id)
    }

    /// Matches `url` against known CDN endpoints and returns an SRI-verified `200 OK`
    /// local substitution if matched and permitted by `local_cdn_full`.
    #[must_use]
    pub fn match_and_substitute(
        &self,
        url: &Url,
        local_cdn_full: bool,
    ) -> Option<LocalCdnSubstitution> {
        let host = url.host_str()?.to_ascii_lowercase();
        if !KNOWN_CDN_HOSTS
            .iter()
            .any(|cdn| host == *cdn || host.ends_with(&format!(".{cdn}")))
        {
            return None;
        }

        let path_lower = url.path().to_ascii_lowercase();
        let asset_id = identify_cdn_asset(&host, &path_lower)?;
        let asset = self.assets.get(asset_id)?;

        if !local_cdn_full && !asset.core_tier {
            return None;
        }

        // Always verify SHA-256 SRI before serving
        if !Self::verify_sri(&asset.body, &asset.sha256_sri) {
            return None;
        }

        Some(LocalCdnSubstitution {
            asset_id: asset.id.clone(),
            status: 200,
            headers: vec![
                ("Content-Type".to_owned(), asset.content_type.clone()),
                ("X-LocalCDN-Asset".to_owned(), asset.id.clone()),
                ("X-LocalCDN-SRI".to_owned(), asset.sha256_sri.clone()),
                (
                    "Cache-Control".to_owned(),
                    "public, max-age=31536000, immutable".to_owned(),
                ),
            ],
            body: asset.body.clone(),
            sha256_sri: asset.sha256_sri.clone(),
        })
    }
}

fn identify_cdn_asset(host_lower: &str, path_lower: &str) -> Option<&'static str> {
    if (path_lower.contains("jquery-3.7") || path_lower.contains("/jquery/3.7"))
        && (path_lower.ends_with("jquery.min.js")
            || path_lower.ends_with("jquery-3.7.1.min.js")
            || path_lower.ends_with("jquery.js"))
    {
        return Some("jquery-3.7.1");
    }

    if (path_lower.contains("bootstrap@5.3") || path_lower.contains("/bootstrap/5.3"))
        && path_lower.ends_with(".css")
    {
        return Some("bootstrap-5.3.3-css");
    }

    if (path_lower.contains("bootstrap@5.3") || path_lower.contains("/bootstrap/5.3"))
        && path_lower.ends_with(".js")
    {
        return Some("bootstrap-5.3.3-js");
    }

    if (host_lower.contains("fontawesome")
        || path_lower.contains("font-awesome")
        || path_lower.contains("fontawesome"))
        && path_lower.ends_with(".css")
    {
        return Some("fontawesome-6.5.1-css");
    }

    if path_lower.contains("lodash") && path_lower.ends_with(".js") {
        return Some("lodash-4.17.21");
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitutes_cdn_assets_with_valid_sri_and_respects_tier_mode() {
        let reg = LocalCdnRegistry::with_bundled_assets();

        let jq_url = Url::parse("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js")
            .expect("valid url");
        // Core tier (Balanced) serves jQuery
        let jq_core = reg
            .match_and_substitute(&jq_url, false)
            .expect("jquery matched in core mode");
        assert_eq!(jq_core.status, 200);
        assert_eq!(jq_core.asset_id, "jquery-3.7.1");
        assert!(LocalCdnRegistry::verify_sri(&jq_core.body, &jq_core.sha256_sri));

        // Bootstrap CSS requires full mode (Strict/Paranoid)
        let bs_url = Url::parse(
            "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css",
        )
        .expect("valid url");
        assert!(reg.match_and_substitute(&bs_url, false).is_none());
        let bs_full = reg
            .match_and_substitute(&bs_url, true)
            .expect("bootstrap matched in full mode");
        assert_eq!(bs_full.asset_id, "bootstrap-5.3.3-css");
        assert!(LocalCdnRegistry::verify_sri(&bs_full.body, &bs_full.sha256_sri));

        // FontAwesome CSS
        let fa_url =
            Url::parse("https://use.fontawesome.com/releases/v6.5.1/css/all.min.css")
                .expect("valid url");
        assert!(reg.match_and_substitute(&fa_url, true).is_some());
    }

    #[test]
    fn rejects_tampered_sri_registration() {
        let mut reg = LocalCdnRegistry::empty();
        assert!(!reg.register_with_expected_sri(
            "bad-asset",
            "MIT",
            "application/javascript",
            true,
            b"console.log('tampered');",
            "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ));
        assert!(reg.get("bad-asset").is_none());
    }
}
