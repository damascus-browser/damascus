//! Controllable Fingerprint Resistance Engine (`Levels 0–4`).
//!
//! Provides:
//! - Request header sanitization (`sanitize_request_headers`) across Levels `0..=4`
//! - Known fingerprinting script (`fp_scripts`) signature matching (active at Level `1+`)
//! - Per-session, per-`(ContainerId, eTLD+1)` deterministic farbling seed derivation
//! - Standards-safe JavaScript defense preamble generator (`build_fingerprint_js`) for Levels `1..=4`

use browser_core::{
    ContainerId, FingerprintLevel, ResourceKind, derive_farbling_seed,
    generate_session_farbling_secret,
};
use url::Url;

/// Uniform baseline User-Agent emitted at Level 1+ when reducing high-entropy UA strings.
pub const REDUCED_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0";

/// Uniform Accept-Language header enforced at Level 3+ (Strict RFP & Max Lockdown).
pub const RFP_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.5";

/// High-entropy Client Hints and device-capability headers stripped at Level 1+.
const HIGH_ENTROPY_CLIENT_HINT_HEADERS: &[&str] = &[
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-model",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-wow64",
    "sec-ch-ua-form-factors",
    "sec-ch-prefers-color-scheme",
    "sec-ch-prefers-reduced-motion",
    "device-memory",
    "dpr",
    "viewport-width",
    "width",
];

/// Additional low-entropy Client Hints stripped at Level 3+ (Strict RFP uniformity).
const RFP_STRIPPED_CLIENT_HINT_HEADERS: &[&str] = &[
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
];

/// Known dedicated fingerprinting collector hosts (blocked at Level 1+ regardless of path).
pub const DEFAULT_FP_SCRIPT_HOSTS: &[&str] = &[
    "fpjscdn.net",
    "fpnpmcdn.net",
    "api.fpjs.io",
    "fp.datadome.co",
    "mpsnare.iesnare.com",
    "h.online-metrix.net",
    "cdn.perimeterx.net",
    "client.perimeterx.net",
    "px-cdn.net",
    "px-cloud.net",
    "fingerprintjs.com",
];

/// Known fingerprinting script filename / path signatures (matched on scripts & beacons at Level 1+).
pub const DEFAULT_FP_SCRIPT_PATH_SIGNATURES: &[&str] = &[
    "fingerprintjs",
    "fingerprint2.min.js",
    "fingerprint2.js",
    "fpjs",
    "clientjs",
    "client.min.js",
    "evercookie",
    "canvas-fingerprint",
    "canvas_fingerprint",
    "audiocontext-fingerprint",
    "webgl-fingerprint",
    "font-fingerprint",
    "botd.min.js",
    "iovation",
    "threatmetrix",
];

/// Per-broker controllable fingerprint defense engine holding a CSPRNG per-session farbling key.
#[derive(Clone)]
pub struct FingerprintDefense {
    session_secret: [u8; 32],
    fp_hosts: Vec<String>,
    fp_path_signatures: Vec<String>,
}

impl std::fmt::Debug for FingerprintDefense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintDefense")
            .field("session_secret", &"[REDACTED]")
            .field("fp_hosts_count", &self.fp_hosts.len())
            .field("fp_path_signatures_count", &self.fp_path_signatures.len())
            .finish()
    }
}

impl Default for FingerprintDefense {
    fn default() -> Self {
        Self::new()
    }
}

impl FingerprintDefense {
    /// Creates a new [`FingerprintDefense`] backed by a fresh CSPRNG 256-bit session secret
    /// and built-in `fp_scripts` signatures.
    #[must_use]
    pub fn new() -> Self {
        Self::with_session_secret(generate_session_farbling_secret())
    }

    /// Creates a [`FingerprintDefense`] with an explicit session secret (useful for deterministic
    /// tests or restoring a session secret across helper processes within the same browser run).
    #[must_use]
    pub fn with_session_secret(session_secret: [u8; 32]) -> Self {
        Self {
            session_secret,
            fp_hosts: DEFAULT_FP_SCRIPT_HOSTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            fp_path_signatures: DEFAULT_FP_SCRIPT_PATH_SIGNATURES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    /// Returns the active 32-byte per-session farbling secret.
    #[must_use]
    pub const fn session_secret(&self) -> &[u8; 32] {
        &self.session_secret
    }

    /// Derives a deterministic, non-zero farbling seed for `(container_id, eTLD+1(site_host))`
    /// scoped to this browser session.
    #[must_use]
    pub fn derive_seed(&self, container_id: &ContainerId, site_host: &str) -> u64 {
        derive_farbling_seed(&self.session_secret, container_id, site_host)
    }

    /// Adds a custom fingerprinting script host or path signature (normalized to ASCII lowercase).
    pub fn add_fp_script_signature(&mut self, signature: &str) {
        let trimmed = signature.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && !self.fp_path_signatures.contains(&trimmed) {
            self.fp_path_signatures.push(trimmed);
        }
    }

    /// Checks whether `raw_url` matches a known fingerprinting script host or path signature.
    ///
    /// Intended to be invoked when the effective [`FingerprintLevel`] is `Level1Passive` or higher.
    #[must_use]
    pub fn match_fp_script(
        &self,
        raw_url: &str,
        resource_kind: ResourceKind,
        is_third_party: bool,
    ) -> Option<&str> {
        let parsed = Url::parse(raw_url).ok()?;
        let host = parsed
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();

        // Dedicated fingerprinting collector hosts match on scripts/XHR/beacons/other subresources.
        if !matches!(
            resource_kind,
            ResourceKind::Document | ResourceKind::Stylesheet | ResourceKind::Font
        ) {
            for fp_host in &self.fp_hosts {
                if host == *fp_host
                    || (host.len() > fp_host.len()
                        && host.ends_with(fp_host.as_str())
                        && host.as_bytes()[host.len() - fp_host.len() - 1] == b'.')
                {
                    return Some(fp_host.as_str());
                }
            }
        }

        // Script / XHR / Ping path signatures (always match on Script/Ping; also on third-party XHR/Other).
        let inspect_path = matches!(resource_kind, ResourceKind::Script | ResourceKind::Ping)
            || (is_third_party && matches!(resource_kind, ResourceKind::XhrFetch | ResourceKind::Other));
        if !inspect_path {
            return None;
        }

        let path_lower = parsed.path().to_ascii_lowercase();
        let query_lower = parsed.query().unwrap_or("").to_ascii_lowercase();
        for sig in &self.fp_path_signatures {
            if path_lower.contains(sig.as_str())
                || (sig.contains("fingerprint") && query_lower.contains(sig.as_str()))
            {
                return Some(sig.as_str());
            }
        }
        None
    }

    /// Sanitizes outbound HTTP request headers according to `level`.
    ///
    /// - **Level 0 (`Level0Off`):** Leaves headers completely untouched.
    /// - **Level 1–2:** Strips high-entropy Client Hints (`Sec-CH-UA-Full-Version-List`,
    ///   `Sec-CH-UA-Platform-Version`, `Sec-CH-UA-Model`, `Sec-CH-UA-Arch`, `Sec-CH-UA-Bitness`,
    ///   `Device-Memory`, `DPR`, `Viewport-Width`, `Width`, etc.), reduces `User-Agent` and
    ///   overly-specific `Accept-Language`, and ensures `Sec-GPC: 1` + `DNT: 1`.
    /// - **Level 3–4:** Additionally normalizes `Accept-Language: en-US,en;q=0.5` and strips
    ///   remaining `Sec-CH-UA*` headers for strict RFP uniformity.
    pub fn sanitize_request_headers(level: FingerprintLevel, headers: &mut Vec<(String, String)>) {
        if level == FingerprintLevel::Level0Off {
            return;
        }

        let strict_rfp = level >= FingerprintLevel::Level3StrictRfp;
        headers.retain(|(name, _)| {
            let lower = name.trim().to_ascii_lowercase();
            if HIGH_ENTROPY_CLIENT_HINT_HEADERS.contains(&lower.as_str()) {
                return false;
            }
            if strict_rfp && RFP_STRIPPED_CLIENT_HINT_HEADERS.contains(&lower.as_str()) {
                return false;
            }
            true
        });

        let mut has_gpc = false;
        let mut has_dnt = false;
        let mut has_accept_lang = false;

        for (name, value) in headers.iter_mut() {
            let lower = name.trim().to_ascii_lowercase();
            match lower.as_str() {
                "user-agent" => {
                    *value = REDUCED_USER_AGENT.to_owned();
                }
                "accept-language" => {
                    has_accept_lang = true;
                    if strict_rfp {
                        *value = RFP_ACCEPT_LANGUAGE.to_owned();
                    } else {
                        *value = reduce_accept_language(value);
                    }
                }
                "sec-gpc" => {
                    has_gpc = true;
                    *value = "1".to_owned();
                }
                "dnt" => {
                    has_dnt = true;
                    *value = "1".to_owned();
                }
                _ => {}
            }
        }

        if strict_rfp && !has_accept_lang {
            headers.push(("Accept-Language".to_owned(), RFP_ACCEPT_LANGUAGE.to_owned()));
        }
        if !has_gpc {
            headers.push(("Sec-GPC".to_owned(), "1".to_owned()));
        }
        if !has_dnt {
            headers.push(("DNT".to_owned(), "1".to_owned()));
        }
    }

    /// Generates a standards-safe, deterministic JavaScript anti-fingerprinting preamble for
    /// `level` and `seed` (returns `None` at `Level0Off` for zero runtime overhead).
    #[must_use]
    pub fn build_fingerprint_js(level: FingerprintLevel, seed: u64) -> Option<String> {
        if level == FingerprintLevel::Level0Off {
            return None;
        }

        let effective_seed = if seed == 0 { 1 } else { seed };
        let seed_lo = (effective_seed & 0xffff_ffff) as u32;
        let seed_hi = ((effective_seed >> 32) & 0xffff_ffff) as u32;
        let hw_bucket: u32 = if (seed_lo & 1) == 0 { 4 } else { 8 };
        let mem_bucket: u32 = if ((seed_lo >> 1) & 1) == 0 { 4 } else { 8 };

        let mut js = String::with_capacity(4096);
        js.push_str("(function(){\n'use strict';\n");
        js.push_str(&format!(
            "const __fpLevel = {};\nconst __fpSeedLo = {} >>> 0;\nconst __fpSeedHi = {} >>> 0;\n",
            level.as_u8(),
            seed_lo,
            seed_hi
        ));

        // Level 1+: Passive Hygiene (GPC + DNT)
        js.push_str(
            "try {\n\
               if (typeof navigator !== 'undefined') {\n\
                 Object.defineProperty(navigator, 'globalPrivacyControl', { get: () => true, configurable: true });\n\
                 Object.defineProperty(navigator, 'doNotTrack', { get: () => '1', configurable: true });\n\
               }\n\
             } catch (_) {}\n",
        );

        if level == FingerprintLevel::Level1Passive {
            js.push_str("})();\n");
            return Some(js);
        }

        // Level 2+: Deterministic seeded PRNG + Balanced Farbling (Canvas, Audio, WebGL, hardware, 100 us timer)
        js.push_str(
            "function __fpHash32(x) {\n\
               let h = (x ^ __fpSeedLo ^ Math.imul(__fpSeedHi, 0x9e3779b1)) >>> 0;\n\
               h = Math.imul(h ^ (h >>> 16), 0x85ebca6b) >>> 0;\n\
               h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35) >>> 0;\n\
               return (h ^ (h >>> 16)) >>> 0;\n\
             }\n\
             function __fpLsbDelta(idx) {\n\
               const r = __fpHash32(idx) & 3;\n\
               return r === 0 ? -1 : (r === 1 ? 1 : 0);\n\
             }\n",
        );

        // Hardware concurrency & deviceMemory clamping (4 or 8)
        js.push_str(&format!(
            "try {{\n\
               if (typeof navigator !== 'undefined') {{\n\
                 Object.defineProperty(navigator, 'hardwareConcurrency', {{ get: () => {hw_bucket}, configurable: true }});\n\
                 Object.defineProperty(navigator, 'deviceMemory', {{ get: () => {mem_bucket}, configurable: true }});\n\
               }}\n\
             }} catch (_) {{}}\n"
        ));

        // Timer coarsening: Level 2 -> 100 us (0.1 ms), Level 3 -> 1 ms, Level 4 -> 10 ms
        let timer_quantum_ms = match level {
            FingerprintLevel::Level0Off | FingerprintLevel::Level1Passive => 0.0,
            FingerprintLevel::Level2BalancedFarbling => 0.1,
            FingerprintLevel::Level3StrictRfp => 1.0,
            FingerprintLevel::Level4MaxLockdown => 10.0,
        };
        js.push_str(&format!(
            "try {{\n\
               if (typeof performance !== 'undefined' && typeof performance.now === 'function') {{\n\
                 const __origPerfNow = performance.now.bind(performance);\n\
                 const __q = {timer_quantum_ms};\n\
                 performance.now = function() {{\n\
                   const t = __origPerfNow();\n\
                   return __q >= 1 ? Math.floor(t / __q) * __q : Math.floor(t * 10) / 10;\n\
                 }};\n\
               }}\n\
             }} catch (_) {{}}\n"
        ));

        // Canvas 2D & OffscreenCanvas farbling (Level 2 & 3) vs blanking (Level 4)
        if level < FingerprintLevel::Level4MaxLockdown {
            js.push_str(
                "try {\n\
                   function __fpPerturbImageData(img) {\n\
                     const d = img && img.data;\n\
                     const minLen = __fpLevel >= 3 ? 4 : 64;\n\
                     if (d && d.length >= minLen) {\n\
                       const stride = Math.max(4, Math.floor(d.length / 256) * 4);\n\
                       for (let i = 0; i < d.length; i += stride) {\n\
                         const v = d[i] + __fpLsbDelta(i);\n\
                         d[i] = v < 0 ? 0 : (v > 255 ? 255 : v);\n\
                       }\n\
                     }\n\
                     return img;\n\
                   }\n\
                   const __origGetImageData = (typeof CanvasRenderingContext2D !== 'undefined' && CanvasRenderingContext2D.prototype.getImageData)\n\
                     ? CanvasRenderingContext2D.prototype.getImageData : null;\n\
                   if (__origGetImageData) {\n\
                     CanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh, settings) {\n\
                       const img = __origGetImageData.call(this, sx, sy, sw, sh, settings);\n\
                       return __fpPerturbImageData(img);\n\
                     };\n\
                   }\n\
                   function __fpClonePerturbedCanvas(src) {\n\
                     const w = src.width | 0;\n\
                     const h = src.height | 0;\n\
                     const minPixels = __fpLevel >= 3 ? 1 : 16;\n\
                     if (w <= 0 || h <= 0 || w * h < minPixels || !__origGetImageData) return null;\n\
                     if (typeof document === 'undefined' || !document.createElement) return null;\n\
                     const clone = document.createElement('canvas');\n\
                     clone.width = w;\n\
                     clone.height = h;\n\
                     const cctx = clone.getContext && clone.getContext('2d');\n\
                     if (!cctx) return null;\n\
                     cctx.drawImage(src, 0, 0);\n\
                     const img = __origGetImageData.call(cctx, 0, 0, w, h);\n\
                     __fpPerturbImageData(img);\n\
                     cctx.putImageData(img, 0, 0);\n\
                     return clone;\n\
                   }\n\
                   if (typeof HTMLCanvasElement !== 'undefined') {\n\
                     if (typeof HTMLCanvasElement.prototype.toDataURL === 'function') {\n\
                       const __origToDataURL = HTMLCanvasElement.prototype.toDataURL;\n\
                       HTMLCanvasElement.prototype.toDataURL = function(...args) {\n\
                         try {\n\
                           const clone = __fpClonePerturbedCanvas(this);\n\
                           if (clone) return __origToDataURL.apply(clone, args);\n\
                         } catch (_) {}\n\
                         return __origToDataURL.apply(this, args);\n\
                       };\n\
                     }\n\
                     if (typeof HTMLCanvasElement.prototype.toBlob === 'function') {\n\
                       const __origToBlob = HTMLCanvasElement.prototype.toBlob;\n\
                       HTMLCanvasElement.prototype.toBlob = function(...args) {\n\
                         try {\n\
                           const clone = __fpClonePerturbedCanvas(this);\n\
                           if (clone) return __origToBlob.apply(clone, args);\n\
                         } catch (_) {}\n\
                         return __origToBlob.apply(this, args);\n\
                       };\n\
                     }\n\
                   }\n\
                   const __origOffGetImageData = (typeof OffscreenCanvasRenderingContext2D !== 'undefined' && OffscreenCanvasRenderingContext2D.prototype.getImageData)\n\
                     ? OffscreenCanvasRenderingContext2D.prototype.getImageData : null;\n\
                   if (__origOffGetImageData) {\n\
                     OffscreenCanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh, settings) {\n\
                       const img = __origOffGetImageData.call(this, sx, sy, sw, sh, settings);\n\
                       return __fpPerturbImageData(img);\n\
                     };\n\
                   }\n\
                   if (typeof OffscreenCanvas !== 'undefined' && typeof OffscreenCanvas.prototype.convertToBlob === 'function') {\n\
                     const __origConvertToBlob = OffscreenCanvas.prototype.convertToBlob;\n\
                     OffscreenCanvas.prototype.convertToBlob = function(...args) {\n\
                       try {\n\
                         const w = this.width | 0;\n\
                         const h = this.height | 0;\n\
                         const minPixels = __fpLevel >= 3 ? 1 : 16;\n\
                         if (w > 0 && h > 0 && w * h >= minPixels) {\n\
                           const clone = new OffscreenCanvas(w, h);\n\
                           const cctx = clone.getContext && clone.getContext('2d');\n\
                           if (cctx && __origOffGetImageData) {\n\
                             cctx.drawImage(this, 0, 0);\n\
                             const img = __origOffGetImageData.call(cctx, 0, 0, w, h);\n\
                             __fpPerturbImageData(img);\n\
                             cctx.putImageData(img, 0, 0);\n\
                             return __origConvertToBlob.apply(clone, args);\n\
                           }\n\
                         }\n\
                       } catch (_) {}\n\
                       return __origConvertToBlob.apply(this, args);\n\
                     };\n\
                   }\n\
                 } catch (_) {}\n",
            );

            // AudioBuffer.getChannelData / copyFromChannel & AnalyserNode deterministic noise
            js.push_str(
                "try {\n\
                   const __fpFarbledAudio = typeof WeakSet !== 'undefined' ? new WeakSet() : null;\n\
                   if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype.getChannelData) {\n\
                     const __origGetChannelData = AudioBuffer.prototype.getChannelData;\n\
                     AudioBuffer.prototype.getChannelData = function(ch) {\n\
                       const buf = __origGetChannelData.call(this, ch);\n\
                       if (buf && buf.length > 0 && (!__fpFarbledAudio || !__fpFarbledAudio.has(buf))) {\n\
                         const step = Math.max(1, Math.floor(buf.length / 128));\n\
                         for (let i = 0; i < buf.length; i += step) {\n\
                           buf[i] = buf[i] + (__fpLsbDelta(i + ch * 31) * 1e-6);\n\
                         }\n\
                         if (__fpFarbledAudio) { try { __fpFarbledAudio.add(buf); } catch (_) {} }\n\
                       }\n\
                       return buf;\n\
                     };\n\
                     // copyFromChannel reads the same samples without going through\n\
                     // getChannelData, so farble the channel in place first: both calls\n\
                     // then return identical, perturbed data.\n\
                     if (AudioBuffer.prototype.copyFromChannel) {\n\
                       const __origCopyFromChannel = AudioBuffer.prototype.copyFromChannel;\n\
                       const __farbledGetChannelData = AudioBuffer.prototype.getChannelData;\n\
                       AudioBuffer.prototype.copyFromChannel = function(destination, channelNumber, startInChannel) {\n\
                         try { __farbledGetChannelData.call(this, channelNumber >>> 0); } catch (_) {}\n\
                         return __origCopyFromChannel.apply(this, arguments);\n\
                       };\n\
                     }\n\
                   }\n\
                   if (typeof AnalyserNode !== 'undefined') {\n\
                     if (AnalyserNode.prototype.getFloatFrequencyData) {\n\
                       const __origFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;\n\
                       AnalyserNode.prototype.getFloatFrequencyData = function(arr) {\n\
                         __origFloatFreq.call(this, arr);\n\
                         for (let i = 0; i < arr.length; i += 8) {\n\
                           arr[i] = arr[i] + (__fpLsbDelta(i + 7) * 1e-4);\n\
                         }\n\
                       };\n\
                     }\n\
                     if (AnalyserNode.prototype.getByteFrequencyData) {\n\
                       const __origByteFreq = AnalyserNode.prototype.getByteFrequencyData;\n\
                       AnalyserNode.prototype.getByteFrequencyData = function(arr) {\n\
                         __origByteFreq.call(this, arr);\n\
                         for (let i = 0; i < arr.length; i += 8) {\n\
                           const v = arr[i] + __fpLsbDelta(i + 13);\n\
                           arr[i] = v < 0 ? 0 : (v > 255 ? 255 : v);\n\
                         }\n\
                       };\n\
                     }\n\
                   }\n\
                 } catch (_) {}\n",
            );

            // WebGL parameter bucketing (Level 2+)
            js.push_str(
                "try {\n\
                   for (const Ctor of [globalThis.WebGLRenderingContext, globalThis.WebGL2RenderingContext]) {\n\
                     if (!Ctor || !Ctor.prototype || !Ctor.prototype.getParameter) continue;\n\
                     const __origGetParam = Ctor.prototype.getParameter;\n\
                     Ctor.prototype.getParameter = function(p) {\n\
                       if (p === 0x0D33) return 8192;\n\
                       if (p === 0x851C) return 8192;\n\
                       if (p === 0x1F00) return 'Mozilla';\n\
                       if (p === 0x1F01) return 'Mozilla WebGL';\n\
                       return __origGetParam.call(this, p);\n\
                     };\n\
                   }\n\
                 } catch (_) {}\n",
            );
        }

        if level == FingerprintLevel::Level2BalancedFarbling {
            js.push_str("})();\n");
            return Some(js);
        }

        // Level 3+: Strict RFP Uniformity
        js.push_str(
            "try {\n\
               if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {\n\
                 const __origMatchMedia = window.matchMedia.bind(window);\n\
                 window.matchMedia = function(q) {\n\
                   const m = __origMatchMedia(q);\n\
                   const ql = String(q || '').toLowerCase();\n\
                   if (ql.includes('prefers-color-scheme') && ql.includes('dark')) {\n\
                     return Object.assign(Object.create(m), { matches: false, media: q });\n\
                   }\n\
                   if (ql.includes('prefers-color-scheme') && ql.includes('light')) {\n\
                     return Object.assign(Object.create(m), { matches: true, media: q });\n\
                   }\n\
                   return m;\n\
                 };\n\
               }\n\
               if (typeof Intl !== 'undefined' && Intl.DateTimeFormat && Intl.DateTimeFormat.prototype.resolvedOptions) {\n\
                 const __origResolved = Intl.DateTimeFormat.prototype.resolvedOptions;\n\
                 Intl.DateTimeFormat.prototype.resolvedOptions = function() {\n\
                   const opts = __origResolved.call(this);\n\
                   return Object.assign({}, opts, { timeZone: 'UTC', locale: 'en-US' });\n\
                 };\n\
               }\n\
               Date.prototype.getTimezoneOffset = function() { return 0; };\n\
               if (typeof navigator !== 'undefined') {\n\
                 Object.defineProperty(navigator, 'language', { get: () => 'en-US', configurable: true });\n\
                 Object.defineProperty(navigator, 'languages', { get: () => Object.freeze(['en-US', 'en']), configurable: true });\n\
                 navigator.getBattery = undefined;\n\
                 navigator.getGamepads = function() { return []; };\n\
               }\n\
               if (typeof speechSynthesis !== 'undefined') {\n\
                 speechSynthesis.getVoices = function() { return []; };\n\
               }\n\
               for (const Ctor of [globalThis.WebGLRenderingContext, globalThis.WebGL2RenderingContext]) {\n\
                 if (!Ctor || !Ctor.prototype) continue;\n\
                 if (Ctor.prototype.getExtension) {\n\
                   const __origGetExt = Ctor.prototype.getExtension;\n\
                   Ctor.prototype.getExtension = function(name) {\n\
                     if (String(name || '') === 'WEBGL_debug_renderer_info') return null;\n\
                     return __origGetExt.call(this, name);\n\
                   };\n\
                 }\n\
                 if (Ctor.prototype.getSupportedExtensions) {\n\
                   const __origSupExt = Ctor.prototype.getSupportedExtensions;\n\
                   Ctor.prototype.getSupportedExtensions = function() {\n\
                     const exts = __origSupExt.call(this) || [];\n\
                     return exts.filter((e) => e !== 'WEBGL_debug_renderer_info');\n\
                   };\n\
                 }\n\
               }\n\
             } catch (_) {}\n",
        );

        if level == FingerprintLevel::Level3StrictRfp {
            js.push_str("})();\n");
            return Some(js);
        }

        // Level 4: Max Tor-Class Lockdown
        js.push_str(
            "try {\n\
               const __BLANK_PNG = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';\n\
               const __makeBlankPngBlob = function() {\n\
                 const raw = atob(__BLANK_PNG.split(',')[1]);\n\
                 const bytes = new Uint8Array(raw.length);\n\
                 for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);\n\
                 return new Blob([bytes], { type: 'image/png' });\n\
               };\n\
               if (typeof HTMLCanvasElement !== 'undefined') {\n\
                 const __origGetCtx = HTMLCanvasElement.prototype.getContext;\n\
                 HTMLCanvasElement.prototype.getContext = function(type, attrs) {\n\
                   const t = String(type || '').toLowerCase();\n\
                   if (t === 'webgl' || t === 'webgl2' || t === 'experimental-webgl' || t === 'webgpu') {\n\
                     return null;\n\
                   }\n\
                   return __origGetCtx.call(this, type, attrs);\n\
                 };\n\
                 HTMLCanvasElement.prototype.toDataURL = function() { return __BLANK_PNG; };\n\
                 HTMLCanvasElement.prototype.toBlob = function(cb) {\n\
                   if (typeof cb === 'function') { try { cb(__makeBlankPngBlob()); } catch (_) {} }\n\
                 };\n\
               }\n\
               if (typeof CanvasRenderingContext2D !== 'undefined') {\n\
                 const __origGetImg = CanvasRenderingContext2D.prototype.getImageData;\n\
                 CanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh, settings) {\n\
                   const img = __origGetImg.call(this, sx, sy, sw, sh, settings);\n\
                   if (img && img.data) img.data.fill(0);\n\
                   return img;\n\
                 };\n\
               }\n\
               if (typeof OffscreenCanvasRenderingContext2D !== 'undefined' && OffscreenCanvasRenderingContext2D.prototype.getImageData) {\n\
                 const __origOffGetImg = OffscreenCanvasRenderingContext2D.prototype.getImageData;\n\
                 OffscreenCanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh, settings) {\n\
                   const img = __origOffGetImg.call(this, sx, sy, sw, sh, settings);\n\
                   if (img && img.data) img.data.fill(0);\n\
                   return img;\n\
                 };\n\
               }\n\
               if (typeof OffscreenCanvas !== 'undefined') {\n\
                 OffscreenCanvas.prototype.convertToBlob = function() {\n\
                   return Promise.resolve(__makeBlankPngBlob());\n\
                 };\n\
               }\n\
               if (typeof navigator !== 'undefined') {\n\
                 try { Object.defineProperty(navigator, 'gpu', { get: () => undefined, configurable: true }); } catch (_) {}\n\
               }\n\
               for (const api of ['AudioContext', 'webkitAudioContext', 'OfflineAudioContext', 'RTCPeerConnection', 'webkitRTCPeerConnection']) {\n\
                 try { Object.defineProperty(globalThis, api, { get: () => undefined, configurable: true }); } catch (_) {}\n\
               }\n\
               try {\n\
                 Object.defineProperty(globalThis, 'FontFace', {\n\
                   value: function FontFace() { throw new DOMException('FontFace blocked at FingerprintLevel 4', 'SecurityError'); },\n\
                   configurable: true\n\
                 });\n\
                 if (typeof document !== 'undefined' && document.fonts && document.fonts.add) {\n\
                   document.fonts.add = function() { return document.fonts; };\n\
                 }\n\
               } catch (_) {}\n\
             } catch (_) {}\n",
        );

        js.push_str("})();\n");
        Some(js)
    }
}

/// Reduces a high-entropy multi-locale `Accept-Language` header (e.g.
/// `"en-US,en;q=0.9,fr-CA;q=0.8,de-CH;q=0.7"`) to its primary language family (`"en-US,en;q=0.5"`).
fn reduce_accept_language(raw: &str) -> String {
    let first = raw
        .split(',')
        .next()
        .map(|part| part.split(';').next().unwrap_or("").trim())
        .unwrap_or("");
    if first.is_empty() {
        return RFP_ACCEPT_LANGUAGE.to_owned();
    }
    if let Some((lang, _region)) = first.split_once('-') {
        format!("{first},{lang};q=0.5")
    } else {
        first.to_owned()
    }
}
