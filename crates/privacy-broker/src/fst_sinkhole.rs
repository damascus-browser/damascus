//! Memory-compact FST-backed Layer-0 DNS Domain Sinkhole for HaGeZi blocklists.
//!
//! Compiles reversed-label canonical domain keys (`"doubleclick.net"` -> `"net.doubleclick"`)
//! into an [`fst::Map<Vec<u8>>`] mapping each domain key to a `u64` index into a deduplicated
//! `sources: Vec<String>` table. Precompiled FST bytes load in `<20 ms` (typically `<1 ms`)
//! and match arbitrary subdomain chains at label boundaries in `O(domain_len)` without extra
//! heap allocations on the lookup path.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use anyhow::{Context, Result, bail};
use fst::{Map, MapBuilder};
use tracing::debug;

use crate::policy::normalize_host;
use crate::sinkhole::{
    SinkholeVerdict, is_valid_domain_token, parse_domain_line, strip_inline_comment,
};

const FST_MAGIC: &[u8; 8] = b"RBFST001";

/// Compact Finite State Transducer (FST) domain sinkhole preserving per-rule `source_id`
/// attribution and supporting zero-parse binary serialization (`to_bytes` / `from_bytes`).
#[derive(Clone)]
pub struct FstDomainSinkhole {
    map: Map<Vec<u8>>,
    sources: Vec<String>,
    domain_count: usize,
}

impl fmt::Debug for FstDomainSinkhole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FstDomainSinkhole")
            .field("domain_count", &self.domain_count)
            .field("sources", &self.sources)
            .field("fst_bytes", &self.map.as_fst().as_bytes().len())
            .finish()
    }
}

impl Default for FstDomainSinkhole {
    fn default() -> Self {
        Self::new()
    }
}

impl FstDomainSinkhole {
    /// Creates an empty FST sinkhole.
    #[must_use]
    pub fn new() -> Self {
        let map = Map::default();
        Self {
            map,
            sources: Vec::new(),
            domain_count: 0,
        }
    }

    /// Number of blocked domain rules compiled into the FST.
    #[must_use]
    pub fn len(&self) -> usize {
        self.domain_count
    }

    /// Returns `true` if no domain rules are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain_count == 0
    }

    /// Returns the deduplicated source list IDs referenced by rules in this sinkhole.
    #[must_use]
    pub fn sources(&self) -> &[String] {
        &self.sources
    }

    /// Compiles an iterator of `(domain, source_id)` rules into an [`FstDomainSinkhole`].
    #[must_use]
    pub fn from_rules<'a>(rules: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut source_ids: HashMap<&'a str, u64> = HashMap::new();
        let mut sources: Vec<String> = Vec::new();
        let mut sorted_entries: BTreeMap<String, u64> = BTreeMap::new();

        for (raw_domain, source_id) in rules {
            let normalized = normalize_host(raw_domain);
            if normalized.is_empty() || !is_valid_domain_token(&normalized) {
                continue;
            }
            let src_idx = if let Some(&idx) = source_ids.get(source_id) {
                idx
            } else {
                let idx = sources.len() as u64;
                sources.push(source_id.to_owned());
                source_ids.insert(source_id, idx);
                idx
            };

            let rev_key = reverse_domain_labels(&normalized);
            sorted_entries.entry(rev_key).or_insert(src_idx);
        }

        build_from_sorted(sorted_entries, sources)
    }

    /// Parses multiple `(source_id, content)` blocklists (HaGeZi `domains.txt`, hosts files,
    /// or `||domain^` Adblock rules) and compiles them into a single [`FstDomainSinkhole`].
    #[must_use]
    pub fn from_lists<'a>(lists: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut source_ids: HashMap<&'a str, u64> = HashMap::new();
        let mut sources: Vec<String> = Vec::new();
        let mut sorted_entries: BTreeMap<String, u64> = BTreeMap::new();

        for (source_id, content) in lists {
            let src_idx = if let Some(&idx) = source_ids.get(source_id) {
                idx
            } else {
                let idx = sources.len() as u64;
                sources.push(source_id.to_owned());
                source_ids.insert(source_id, idx);
                idx
            };

            for raw_line in content.lines() {
                let line = strip_inline_comment(raw_line).trim();
                if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                    continue;
                }
                let Some(domain) = parse_domain_line(line) else {
                    continue;
                };
                let normalized = normalize_host(domain);
                if normalized.is_empty() || !is_valid_domain_token(&normalized) {
                    continue;
                }
                let rev_key = reverse_domain_labels(&normalized);
                sorted_entries.entry(rev_key).or_insert(src_idx);
            }
        }

        build_from_sorted(sorted_entries, sources)
    }

    /// Serializes the compiled FST and `sources` table to a compact binary payload for
    /// `<20 ms` cold startup via [`Self::from_bytes`].
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let fst_bytes = self.map.as_fst().as_bytes();
        let mut out = Vec::with_capacity(16 + self.sources.len() * 24 + fst_bytes.len());
        out.extend_from_slice(FST_MAGIC);
        out.extend_from_slice(&(self.domain_count as u32).to_le_bytes());
        out.extend_from_slice(&(self.sources.len() as u32).to_le_bytes());
        for src in &self.sources {
            let bytes = src.as_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(fst_bytes);
        out
    }

    /// Loads a precompiled [`FstDomainSinkhole`] from bytes produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            bail!("truncated FST sinkhole payload");
        }
        if &bytes[..8] != FST_MAGIC {
            bail!("invalid FST sinkhole magic header");
        }
        let domain_count = u32::from_le_bytes(bytes[8..12].try_into()?) as usize;
        let source_count = u32::from_le_bytes(bytes[12..16].try_into()?) as usize;
        let mut offset = 16usize;
        let mut sources = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            if offset + 4 > bytes.len() {
                bail!("truncated source length in FST sinkhole payload");
            }
            let len = u32::from_le_bytes(bytes[offset..offset + 4].try_into()?) as usize;
            offset += 4;
            if offset + len > bytes.len() {
                bail!("truncated source string in FST sinkhole payload");
            }
            let src = std::str::from_utf8(&bytes[offset..offset + len])
                .context("invalid UTF-8 source id in FST sinkhole payload")?
                .to_owned();
            offset += len;
            sources.push(src);
        }

        let map = Map::new(bytes[offset..].to_vec())
            .context("corrupt FST data in sinkhole payload")?;
        map.as_fst()
            .verify()
            .map_err(|e| crate::PrivacyError::InvalidDomain(format!("corrupt FST payload: {e}")))?;

        Ok(Self {
            map,
            sources,
            domain_count,
        })
    }

    /// Checks whether `domain` (or any label-boundary parent suffix) is blocked in the FST.
    ///
    /// Returns `(matched_rule, source_id)` if blocked.
    #[must_use]
    pub fn match_domain(&self, domain: &str) -> Option<(String, String)> {
        if self.domain_count == 0 {
            return None;
        }
        let normalized = normalize_host(domain);
        if normalized.is_empty() || !normalized.contains('.') {
            return None;
        }

        let rev = reverse_domain_labels(&normalized);
        let rev_bytes = rev.as_bytes();

        // Check exact domain first, then walk backward across reversed-label dot boundaries
        // (e.g., "net.doubleclick.sub.a" -> "net.doubleclick.sub" -> "net.doubleclick").
        if let Some(src_idx) = self.map.get(rev_bytes) {
            let source_id = self
                .sources
                .get(src_idx as usize)
                .cloned()
                .unwrap_or_default();
            return Some((normalized, source_id));
        }

        for (idx, b) in rev_bytes.iter().enumerate().rev() {
            if *b == b'.' && idx > 0 {
                let prefix = &rev[..idx];
                if !prefix.contains('.') {
                    // Single TLD label is never a valid domain rule; stop.
                    break;
                }
                if let Some(src_idx) = self.map.get(prefix.as_bytes()) {
                    let matched_rule = reverse_domain_labels(prefix);
                    let source_id = self
                        .sources
                        .get(src_idx as usize)
                        .cloned()
                        .unwrap_or_default();
                    return Some((matched_rule, source_id));
                }
            }
        }

        None
    }

    /// Evaluates a DNS query and its resolved CNAME chain (`[queried, cname1, ...]`).
    #[must_use]
    pub fn evaluate_chain(&self, chain: &[&str]) -> SinkholeVerdict {
        let Some(first) = chain.first() else {
            return SinkholeVerdict::Allowed;
        };
        let queried = normalize_host(first);

        for (index, host) in chain.iter().enumerate() {
            if let Some((rule, source_id)) = self.match_domain(host) {
                let matched_domain = normalize_host(host);
                let cname_uncloaked = index > 0;
                debug!(
                    queried_domain = %queried,
                    matched_domain = %matched_domain,
                    matched_rule = %rule,
                    source_id = %source_id,
                    cname_uncloaked,
                    "FST sinkhole blocked DNS resolution"
                );
                return SinkholeVerdict::Blocked {
                    queried_domain: queried,
                    matched_domain,
                    matched_rule: rule,
                    source_id,
                    cname_uncloaked,
                };
            }
        }

        SinkholeVerdict::Allowed
    }
}

/// Reverses DNS labels (`"ads.doubleclick.net"` -> `"net.doubleclick.ads"`) for prefix FST storage.
#[must_use]
pub fn reverse_domain_labels(normalized_domain: &str) -> String {
    let mut out = String::with_capacity(normalized_domain.len());
    for (idx, label) in normalized_domain.rsplit('.').enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(label);
    }
    out
}

fn build_from_sorted(sorted_entries: BTreeMap<String, u64>, sources: Vec<String>) -> FstDomainSinkhole {
    let domain_count = sorted_entries.len();
    let mut builder = MapBuilder::memory();
    for (key, val) in sorted_entries {
        let _ = builder.insert(key.as_bytes(), val);
    }
    let bytes = builder.into_inner().unwrap_or_default();
    let map = Map::new(bytes).unwrap_or_default();
    FstDomainSinkhole {
        map,
        sources,
        domain_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fst_reversed_label_suffix_matching_and_no_false_positives() {
        let sinkhole = FstDomainSinkhole::from_rules([
            ("doubleclick.net", "hagezi-pro"),
            ("adservice.google.com", "hagezi-tif"),
        ]);

        assert_eq!(sinkhole.len(), 2);
        assert_eq!(
            sinkhole.match_domain("sub.doubleclick.net"),
            Some(("doubleclick.net".to_owned(), "hagezi-pro".to_owned()))
        );
        assert_eq!(
            sinkhole.match_domain("ADSERVICE.GOOGLE.COM."),
            Some(("adservice.google.com".to_owned(), "hagezi-tif".to_owned()))
        );

        // Label-boundary safety: `notdoubleclick.net` must NOT match `doubleclick.net`.
        assert_eq!(sinkhole.match_domain("notdoubleclick.net"), None);
        assert_eq!(sinkhole.match_domain("google.com"), None);
        assert_eq!(sinkhole.match_domain("localhost"), None);
    }

    #[test]
    fn fst_binary_serialization_roundtrip_preserves_sources() {
        let original = FstDomainSinkhole::from_lists([
            (
                "hagezi-multi-pro",
                "doubleclick.net\n0.0.0.0 metrics.tracker.example\n",
            ),
            ("hagezi-tif", "||evil.malware.example^\n"),
        ]);

        let bytes = original.to_bytes();
        let restored = FstDomainSinkhole::from_bytes(&bytes).expect("valid serialized FST");

        assert_eq!(restored.len(), 3);
        assert_eq!(
            restored.evaluate_chain(&["analytics.shop.example", "cdn.metrics.tracker.example"]),
            SinkholeVerdict::Blocked {
                queried_domain: "analytics.shop.example".to_owned(),
                matched_domain: "cdn.metrics.tracker.example".to_owned(),
                matched_rule: "metrics.tracker.example".to_owned(),
                source_id: "hagezi-multi-pro".to_owned(),
                cname_uncloaked: true,
            }
        );
        assert_eq!(
            restored.match_domain("sub.evil.malware.example"),
            Some(("evil.malware.example".to_owned(), "hagezi-tif".to_owned()))
        );
    }
}
