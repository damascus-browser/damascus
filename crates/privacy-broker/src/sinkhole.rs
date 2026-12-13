//! Layer-0 DNS Domain Sinkhole with Post-CNAME Uncloaking.
//!
//! Designed to back `hickory-dns` resolution and HaGeZi `domains.txt` / hosts
//! lists (and later compile down to a memory-mapped FST for `<20 ms` cold start).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::policy::normalize_host;

/// Verdict returned by [`DomainSinkhole::evaluate_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkholeVerdict {
    /// Domain (and all resolved CNAME targets) passed the sinkhole.
    Allowed,
    /// Domain or a resolved CNAME target matched a blocklist rule.
    Blocked {
        /// Original domain requested by the page.
        queried_domain: String,
        /// Specific domain in the chain that matched.
        matched_domain: String,
        /// Exact blocklist rule suffix that matched `matched_domain`.
        matched_rule: String,
        /// Identifier of the blocklist source (e.g., `"hagezi-multi-pro"`).
        source_id: String,
        /// `true` if the block was triggered by a resolved CNAME target rather
        /// than the initially queried host.
        cname_uncloaked: bool,
    },
}

/// Fast suffix-matching domain sinkhole supporting HaGeZi `domains.txt`,
/// standard hosts files, and simple Adblock `||domain^` entries.
#[derive(Debug, Clone, Default)]
pub struct DomainSinkhole {
    /// Maps normalized blocked domain -> source list ID.
    rules: HashMap<String, String>,
}

impl DomainSinkhole {
    /// Creates an empty sinkhole.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of blocked domain entries currently loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no blocklist rules are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Inserts a single domain rule attributed to `source_id`.
    pub fn add_domain(&mut self, domain: &str, source_id: &str) -> bool {
        let normalized = normalize_host(domain);
        if normalized.is_empty() || !is_valid_domain_token(&normalized) {
            return false;
        }
        self.rules
            .entry(normalized)
            .or_insert_with(|| source_id.to_owned());
        true
    }

    /// Parses a HaGeZi `domains.txt`, hosts file (`0.0.0.0 host`), or basic
    /// Adblock domain list (`||host^`) and inserts all valid domain entries.
    ///
    /// Returns the count of parsed entries inserted.
    pub fn load_list(&mut self, source_id: &str, content: &str) -> usize {
        let mut added = 0;
        for raw_line in content.lines() {
            let line = strip_inline_comment(raw_line).trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }

            if let Some(domain) = parse_domain_line(line)
                && self.add_domain(domain, source_id)
            {
                added += 1;
            }
        }
        added
    }

    /// Checks whether `domain` (or any parent suffix of `domain`) is blocked.
    ///
    /// Returns `(matched_rule, source_id)` if blocked.
    #[must_use]
    pub fn match_domain(&self, domain: &str) -> Option<(&str, &str)> {
        let normalized = normalize_host(domain);
        if normalized.is_empty() {
            return None;
        }

        let mut candidate: &str = &normalized;
        loop {
            if let Some((rule, source)) = self.rules.get_key_value(candidate) {
                return Some((rule.as_str(), source.as_str()));
            }
            match candidate.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => candidate = parent,
                _ => return None,
            }
        }
    }

    /// Evaluates a DNS query and its resolved CNAME chain (`[queried, cname1, ...]`).
    #[must_use]
    pub fn evaluate_chain(&self, chain: &[&str]) -> SinkholeVerdict {
        let Some(first) = chain.first() else {
            return SinkholeVerdict::Allowed;
        };
        let queried = normalize_host(first);

        for (index, host) in chain.iter().enumerate() {
            if let Some((rule, source)) = self.match_domain(host) {
                let matched_domain = normalize_host(host);
                let cname_uncloaked = index > 0;
                debug!(
                    queried_domain = %queried,
                    matched_domain = %matched_domain,
                    matched_rule = rule,
                    source_id = source,
                    cname_uncloaked,
                    "sinkhole blocked DNS resolution"
                );
                return SinkholeVerdict::Blocked {
                    queried_domain: queried,
                    matched_domain,
                    matched_rule: rule.to_owned(),
                    source_id: source.to_owned(),
                    cname_uncloaked,
                };
            }
        }

        SinkholeVerdict::Allowed
    }
}

pub(crate) fn strip_inline_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

pub(crate) fn parse_domain_line(line: &str) -> Option<&str> {
    // Adblock domain syntax: `||tracker.example^` (skip exception `@@` or path rules)
    if let Some(rest) = line.strip_prefix("||") {
        let candidate = rest.strip_suffix('^').unwrap_or(rest);
        if !candidate.contains('/') && !candidate.contains('$') {
            return Some(candidate);
        }
        return None;
    }

    // Hosts file syntax: `0.0.0.0 tracker.example` or `127.0.0.1 tracker.example`
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    if let Some(second) = parts.next() {
        if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            return Some(second);
        }
        return None;
    }

    // Plain `domains.txt` entry
    Some(first)
}

pub(crate) fn is_valid_domain_token(domain: &str) -> bool {
    if domain.eq_ignore_ascii_case("localhost") || !domain.contains('.') {
        return false;
    }
    domain
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_domains_hosts_and_adblock_formats() {
        let list = r#"
# HaGeZi Multi Pro snippet
! Adblock comment
doubleclick.net
0.0.0.0 adservice.google.com # inline comment
127.0.0.1 localhost
||telemetry.vendor.example^
||ignored.example/path^
"#;
        let mut sinkhole = DomainSinkhole::new();
        let count = sinkhole.load_list("hagezi-pro", list);
        assert_eq!(count, 3);
        assert_eq!(sinkhole.len(), 3);

        assert_eq!(
            sinkhole.match_domain("sub.doubleclick.net"),
            Some(("doubleclick.net", "hagezi-pro"))
        );
        assert_eq!(
            sinkhole.match_domain("ADSERVICE.GOOGLE.COM."),
            Some(("adservice.google.com", "hagezi-pro"))
        );
        assert_eq!(
            sinkhole.match_domain("ingest.telemetry.vendor.example"),
            Some(("telemetry.vendor.example", "hagezi-pro"))
        );
        assert_eq!(sinkhole.match_domain("localhost"), None);
        assert_eq!(sinkhole.match_domain("ignored.example"), None);
    }

    #[test]
    fn evaluates_direct_and_cname_uncloaked_chains() {
        let mut sinkhole = DomainSinkhole::new();
        sinkhole.add_domain("eulerian.net", "hagezi-pro");

        // Direct block
        let direct = sinkhole.evaluate_chain(&["et.eulerian.net"]);
        assert_eq!(
            direct,
            SinkholeVerdict::Blocked {
                queried_domain: "et.eulerian.net".to_owned(),
                matched_domain: "et.eulerian.net".to_owned(),
                matched_rule: "eulerian.net".to_owned(),
                source_id: "hagezi-pro".to_owned(),
                cname_uncloaked: false,
            }
        );

        // First-party subdomain CNAME-cloaked to third-party tracker
        let cloaked = sinkhole.evaluate_chain(&[
            "metrics.store.example",
            "store.example.edge.eulerian.net.",
        ]);
        assert_eq!(
            cloaked,
            SinkholeVerdict::Blocked {
                queried_domain: "metrics.store.example".to_owned(),
                matched_domain: "store.example.edge.eulerian.net".to_owned(),
                matched_rule: "eulerian.net".to_owned(),
                source_id: "hagezi-pro".to_owned(),
                cname_uncloaked: true,
            }
        );

        // Clean chain
        let clean = sinkhole.evaluate_chain(&["cdn.store.example", "store.fastly.net"]);
        assert_eq!(clean, SinkholeVerdict::Allowed);
    }
}
