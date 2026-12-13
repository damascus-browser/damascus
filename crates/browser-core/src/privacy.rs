//! Uniform privacy wire, decision, telemetry, and controllable fingerprint-resistance
//! types shared across shell, IPC, and broker.

use crate::ContainerId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

/// Web resource type evaluated by the uniform privacy broker.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceKind {
    Document,
    Subdocument,
    Script,
    Stylesheet,
    Image,
    Font,
    XhrFetch,
    Media,
    WebSocket,
    Ping,
    #[default]
    Other,
}

/// Controllable anti-fingerprinting defense levels (`0`–`4`), decoupled from
/// network blocklist tiers and configurable globally or per-domain.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum FingerprintLevel {
    /// Level 0 — Off: zero spoofing or farbling; raw engine surfaces exposed.
    Level0Off = 0,
    /// Level 1 — Passive Hygiene: GPC/DNT, reduced UA/Client Hints, `fp_scripts` blocking.
    Level1Passive = 1,
    /// Level 2 — Balanced Farbling (Default): per-session/site deterministic Canvas, Audio,
    /// WebGL, hardware concurrency/memory, and 100 µs timer farbling.
    #[default]
    Level2BalancedFarbling = 2,
    /// Level 3 — Strict RFP Uniformity: `prefers-color-scheme: light`, UTC timezone, `en-US`
    /// locale, strip `WEBGL_debug_renderer_info`, stub Battery/Gamepads/Speech, 1 ms timers.
    Level3StrictRfp = 3,
    /// Level 4 — Max Tor-Class Lockdown: disable WebGL/WebGPU/AudioContext/RTCPeerConnection,
    /// blank Canvas 2D readback, block `FontFace`, and 10 ms timer coarsening.
    Level4MaxLockdown = 4,
}

impl FingerprintLevel {
    /// All supported fingerprint resistance levels ordered from `0` to `4`.
    pub const ALL: [Self; 5] = [
        Self::Level0Off,
        Self::Level1Passive,
        Self::Level2BalancedFarbling,
        Self::Level3StrictRfp,
        Self::Level4MaxLockdown,
    ];

    /// Converts this level to its canonical numeric code (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a numeric code (`0..=4`) into a [`FingerprintLevel`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Level0Off),
            1 => Some(Self::Level1Passive),
            2 => Some(Self::Level2BalancedFarbling),
            3 => Some(Self::Level3StrictRfp),
            4 => Some(Self::Level4MaxLockdown),
            _ => None,
        }
    }

    /// Converts any numeric byte to [`FingerprintLevel`], clamping values `> 4` to `Level4MaxLockdown`.
    #[must_use]
    pub const fn from_u8_clamped(value: u8) -> Self {
        match Self::from_u8(value) {
            Some(level) => level,
            None => Self::Level4MaxLockdown,
        }
    }

    /// Short human-readable label for chrome UI & telemetry.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Level0Off => "0: Off",
            Self::Level1Passive => "1: Passive Hygiene",
            Self::Level2BalancedFarbling => "2: Balanced Farbling",
            Self::Level3StrictRfp => "3: Strict RFP",
            Self::Level4MaxLockdown => "4: Max Lockdown",
        }
    }

    /// Concise explanation of active mitigations at this level.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Level0Off => "No fingerprint farbling or spoofing (maximum compatibility).",
            Self::Level1Passive => {
                "GPC/DNT signals, reduced Client Hints/UA, and known fingerprinting script blocking."
            }
            Self::Level2BalancedFarbling => {
                "Per-session/site deterministic Canvas, Audio, WebGL, hardware, and 100 µs timer farbling."
            }
            Self::Level3StrictRfp => {
                "Uniform RFP surface: UTC timezone, en-US locale, light scheme, stripped WebGL debug info, 1 ms timers."
            }
            Self::Level4MaxLockdown => {
                "Tor-class lockdown: disabled WebGL/WebGPU/Audio/WebRTC, blank Canvas readback, blocked FontFace, 10 ms timers."
            }
        }
    }
}

impl From<FingerprintLevel> for u8 {
    fn from(value: FingerprintLevel) -> Self {
        value.as_u8()
    }
}

impl TryFrom<u8> for FingerprintLevel {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_u8(value).ok_or(value)
    }
}

impl fmt::Display for FingerprintLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Global default and per-domain override policy for [`FingerprintLevel`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintPolicy {
    #[serde(default)]
    pub default_level: FingerprintLevel,
    #[serde(default)]
    pub domain_overrides: BTreeMap<String, FingerprintLevel>,
}

impl Default for FingerprintPolicy {
    fn default() -> Self {
        Self {
            default_level: FingerprintLevel::Level2BalancedFarbling,
            domain_overrides: BTreeMap::new(),
        }
    }
}

impl FingerprintPolicy {
    /// Creates a policy initialized with `default_level` and no per-domain overrides.
    #[must_use]
    pub fn with_default_level(default_level: FingerprintLevel) -> Self {
        Self {
            default_level,
            domain_overrides: BTreeMap::new(),
        }
    }

    /// Sets a per-domain [`FingerprintLevel`] override (exact host or parent/eTLD+1 suffix).
    pub fn set_domain_override(&mut self, domain: &str, level: FingerprintLevel) {
        let normalized = normalize_domain_host(domain);
        if !normalized.is_empty() {
            self.domain_overrides.insert(normalized, level);
        }
    }

    /// Removes a per-domain override if present.
    pub fn clear_domain_override(&mut self, domain: &str) -> Option<FingerprintLevel> {
        let normalized = normalize_domain_host(domain);
        self.domain_overrides.remove(&normalized)
    }

    /// Returns the most specific override matching `host` (exact host -> parent suffixes -> eTLD+1).
    #[must_use]
    pub fn domain_override_match(&self, host: &str) -> Option<FingerprintLevel> {
        let normalized = normalize_domain_host(host);
        if normalized.is_empty() {
            return None;
        }
        let mut candidate: &str = &normalized;
        loop {
            if let Some(&level) = self.domain_overrides.get(candidate) {
                return Some(level);
            }
            match candidate.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => candidate = parent,
                _ => return None,
            }
        }
    }

    /// Resolves the effective [`FingerprintLevel`] for `host`, falling back to `default_level`.
    #[must_use]
    pub fn effective_level(&self, host: &str) -> FingerprintLevel {
        self.domain_override_match(host)
            .unwrap_or(self.default_level)
    }
}

/// Normalizes a hostname by trimming whitespace/trailing dots and lowercasing ASCII.
#[must_use]
pub fn normalize_domain_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Extracts the registrable domain (`eTLD+1`) for `host` (handling IP literals and common
/// two-label public suffixes such as `.co.uk`, `.org.uk`, `.com.au`, `.co.jp`, `.com.br`).
#[must_use]
pub fn extract_etld_plus_one(host: &str) -> String {
    let normalized = normalize_domain_host(host);
    if normalized.is_empty() || normalized.parse::<std::net::IpAddr>().is_ok() {
        return normalized;
    }
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() <= 2 {
        return normalized;
    }
    let second_last = parts[parts.len() - 2];
    let last = parts[parts.len() - 1];
    let take = if matches!(
        second_last,
        "co" | "org" | "net" | "com" | "edu" | "gov" | "ac" | "or" | "ne"
    ) && last.len() == 2
        && parts.len() >= 3
    {
        3
    } else {
        2
    };
    parts[parts.len() - take..].join(".")
}

/// Generates a fresh 256-bit OS-CSPRNG session secret for per-session farbling derivation.
#[must_use]
pub fn generate_session_farbling_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    secret[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    secret
}

/// Derives a deterministic, cryptographically unlinkable per-session, per-`(ContainerId, eTLD+1)`
/// farbling seed using RFC 2104 HMAC-SHA256.
///
/// - Identical `(session_secret, container_id, eTLD+1)` inputs (including subdomains of the same
///   site such as `www.example.com` and `static.example.com`) yield the exact same non-zero seed.
/// - Different sites, different containers, or a new browser session secret yield independent seeds.
#[must_use]
pub fn derive_farbling_seed(
    session_secret: &[u8; 32],
    container_id: &ContainerId,
    site_host: &str,
) -> u64 {
    let etld1 = extract_etld_plus_one(site_host);
    let mut msg = Vec::with_capacity(28 + container_id.as_str().len() + etld1.len());
    msg.extend_from_slice(b"rust-browser:farble:v1\0");
    msg.extend_from_slice(container_id.as_str().as_bytes());
    msg.push(0);
    msg.extend_from_slice(etld1.as_bytes());

    let mac = hmac_sha256(session_secret, &msg);
    let seed = u64::from_le_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ]);
    if seed == 0 { 1 } else { seed }
}

/// Pure-Rust FIPS 180-4 SHA-256 (zero external crate dependency in `browser-core`).
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
        0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
        0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
        0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
        0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
        0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
        0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let delta = [a, b, c, d, e, f, g, hh];
        for (slot, val) in h.iter_mut().zip(delta) {
            *slot = slot.wrapping_add(val);
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_input = Vec::with_capacity(64 + msg.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(msg);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = [0u8; 96];
    outer_input[..64].copy_from_slice(&opad);
    outer_input[64..].copy_from_slice(&inner_hash);
    sha256(&outer_input)
}

/// Outcome of evaluating a network request or HTML payload through the privacy pipeline.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PrivacyDecisionKind {
    Allowed,
    BlockedDns,
    BlockedCname,
    BlockedAdblock,
    SubstitutedLocalCdn,
    SanitizedUrl,
    FilteredHtml,
}

/// Detailed audit record for a single request or HTML filter action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFilterEvent {
    pub timestamp_ms: u64,
    pub url: String,
    pub source_host: String,
    pub resource_kind: ResourceKind,
    pub decision: PrivacyDecisionKind,
    pub rule: Option<String>,
    pub source_list: Option<String>,
    pub latency_us: u64,
}

impl PrivacyFilterEvent {
    /// Recommends a bounded renderer-side verdict cache TTL (in seconds) for this event.
    ///
    /// Returns `60` for static block verdicts (`BlockedDns`, `BlockedCname`, `BlockedAdblock`)
    /// and static subresource `Allowed` verdicts (`Script`, `Stylesheet`, `Image`, `Font`), and
    /// `0` for dynamic/mutating decisions (`Document`, `Subdocument`, `SanitizedUrl`,
    /// `SubstitutedLocalCdn`, `FilteredHtml`, or non-static `Allowed` resources).
    #[must_use]
    pub const fn recommended_cache_ttl_secs(&self) -> u32 {
        match self.decision {
            PrivacyDecisionKind::BlockedDns
            | PrivacyDecisionKind::BlockedCname
            | PrivacyDecisionKind::BlockedAdblock => match self.resource_kind {
                ResourceKind::Document | ResourceKind::Subdocument => 0,
                _ => 60,
            },
            PrivacyDecisionKind::Allowed => match self.resource_kind {
                ResourceKind::Script
                | ResourceKind::Stylesheet
                | ResourceKind::Image
                | ResourceKind::Font => 60,
                _ => 0,
            },
            PrivacyDecisionKind::SanitizedUrl
            | PrivacyDecisionKind::SubstitutedLocalCdn
            | PrivacyDecisionKind::FilteredHtml => 0,
        }
    }
}

/// Aggregated privacy engine metrics exposed to the shell Privacy Shield UI and benchmarks.
#[derive(Copy, Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PrivacyStatsSnapshot {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub cname_uncloaked_blocks: u64,
    pub cosmetic_rules_applied: u64,
    pub html_elements_stripped: u64,
    pub localcdn_substitutions: u64,
    pub params_stripped: u64,
    pub startup_ms: f64,
    pub avg_eval_us: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn sha256_and_hmac_sha256_match_standard_vectors() {
        // FIPS 180-4 SHA-256("abc")
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn fingerprint_level_u8_and_serde_roundtrip() {
        assert_eq!(
            FingerprintLevel::default(),
            FingerprintLevel::Level2BalancedFarbling
        );
        for (idx, level) in FingerprintLevel::ALL.into_iter().enumerate() {
            let code = idx as u8;
            assert_eq!(level.as_u8(), code);
            assert_eq!(u8::from(level), code);
            assert_eq!(FingerprintLevel::from_u8(code), Some(level));
            assert_eq!(FingerprintLevel::try_from(code), Ok(level));
            let json = serde_json::to_string(&level).unwrap();
            let parsed: FingerprintLevel = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, level);
        }
        assert_eq!(FingerprintLevel::from_u8(5), None);
        assert_eq!(
            FingerprintLevel::from_u8_clamped(99),
            FingerprintLevel::Level4MaxLockdown
        );
    }

    #[test]
    fn fingerprint_policy_resolves_exact_parent_and_default_overrides() {
        let mut policy = FingerprintPolicy::default();
        policy.set_domain_override("example.co.uk.", FingerprintLevel::Level0Off);
        policy.set_domain_override("login.example.co.uk", FingerprintLevel::Level3StrictRfp);

        assert_eq!(
            policy.effective_level("other.org"),
            FingerprintLevel::Level2BalancedFarbling
        );
        assert_eq!(
            policy.effective_level("app.example.co.uk"),
            FingerprintLevel::Level0Off
        );
        assert_eq!(
            policy.effective_level("login.example.co.uk"),
            FingerprintLevel::Level3StrictRfp
        );

        assert_eq!(
            policy.clear_domain_override("login.example.co.uk"),
            Some(FingerprintLevel::Level3StrictRfp)
        );
        assert_eq!(
            policy.effective_level("login.example.co.uk"),
            FingerprintLevel::Level0Off
        );
    }

    #[test]
    fn farbling_seed_is_stable_per_session_container_site_and_diverges_across_boundaries() {
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let c_personal = ContainerId::personal();
        let c_work = ContainerId::work();

        let seed_www = derive_farbling_seed(&s1, &c_personal, "www.example.com");
        let seed_api = derive_farbling_seed(&s1, &c_personal, "API.EXAMPLE.COM.");
        assert_ne!(seed_www, 0);
        // Same eTLD+1 in same container & session shares seed for smooth same-site rendering
        assert_eq!(seed_www, seed_api);

        // Different eTLD+1 diverges
        let seed_other_site = derive_farbling_seed(&s1, &c_personal, "www.other.org");
        assert_ne!(seed_www, seed_other_site);

        // Different container diverges
        let seed_other_container = derive_farbling_seed(&s1, &c_work, "www.example.com");
        assert_ne!(seed_www, seed_other_container);

        // Different session secret (browser restart) diverges
        let seed_next_session = derive_farbling_seed(&s2, &c_personal, "www.example.com");
        assert_ne!(seed_www, seed_next_session);
    }
}
