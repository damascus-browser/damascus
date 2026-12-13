//! Compiled URL pattern matcher supporting Chrome/Firefox `@match` patterns
//! (`<all_urls>`, `*://*.example.com/*`), Tampermonkey `@include`/`@exclude`
//! wildcard globs & `/regex/` patterns, and `@noframes` filtering.

use crate::metadata::UserscriptMetadata;
use regex::{Regex, RegexBuilder};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum MatcherError {
    #[error("invalid @match pattern '{pattern}': {reason}")]
    InvalidMatchPattern { pattern: String, reason: String },
    #[error("invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
}

#[derive(Debug, Clone)]
enum CompiledMatchRule {
    AllUrls,
    Structured {
        scheme: SchemeRule,
        host: HostRule,
        path_regex: Regex,
    },
}

#[derive(Debug, Clone)]
enum SchemeRule {
    /// `*` matches `http` and `https` only (WebExtensions spec).
    HttpOrHttps,
    Exact(String),
}

#[derive(Debug, Clone)]
enum HostRule {
    Any,
    /// `*.example.com` matches both `example.com` and `sub.example.com`.
    Suffix(String),
    Exact(String),
}

#[derive(Debug, Clone)]
struct CompiledGlobOrRegex {
    regex: Regex,
}

/// Pre-compiled URL & frame matcher for one userscript.
#[derive(Debug, Clone)]
pub struct CompiledScriptMatcher {
    matches: Vec<CompiledMatchRule>,
    includes: Vec<CompiledGlobOrRegex>,
    excludes: Vec<CompiledGlobOrRegex>,
    noframes: bool,
}

impl CompiledScriptMatcher {
    /// Compiles all `@match`, `@include`, `@exclude`, and `@noframes` rules.
    pub fn compile(meta: &UserscriptMetadata) -> Result<Self, MatcherError> {
        let mut matches = Vec::with_capacity(meta.matches.len());
        for pat in &meta.matches {
            matches.push(compile_match_pattern(pat)?);
        }

        let mut includes = Vec::with_capacity(meta.includes.len());
        for pat in &meta.includes {
            includes.push(compile_include_or_exclude(pat)?);
        }

        let mut excludes = Vec::with_capacity(meta.excludes.len());
        for pat in &meta.excludes {
            excludes.push(compile_include_or_exclude(pat)?);
        }

        Ok(Self {
            matches,
            includes,
            excludes,
            noframes: meta.noframes,
        })
    }

    /// Evaluates whether this userscript should execute on `url` (given `is_subframe`).
    #[must_use]
    pub fn matches_url(&self, url: &str, is_subframe: bool) -> bool {
        if self.noframes && is_subframe {
            return false;
        }
        let Ok(parsed) = Url::parse(url) else {
            return false;
        };

        // `@exclude` always takes precedence over `@match` and `@include`.
        if self.excludes.iter().any(|r| r.regex.is_match(url)) {
            return false;
        }

        if self.matches.iter().any(|r| r.is_match(&parsed)) {
            return true;
        }
        self.includes.iter().any(|r| r.regex.is_match(url))
    }
}

impl CompiledMatchRule {
    fn is_match(&self, parsed: &Url) -> bool {
        match self {
            Self::AllUrls => matches!(parsed.scheme(), "http" | "https" | "file" | "ftp"),
            Self::Structured {
                scheme,
                host,
                path_regex,
            } => {
                let scheme_ok = match scheme {
                    SchemeRule::HttpOrHttps => matches!(parsed.scheme(), "http" | "https"),
                    SchemeRule::Exact(s) => parsed.scheme().eq_ignore_ascii_case(s),
                };
                if !scheme_ok {
                    return false;
                }

                let actual_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
                let host_ok = match host {
                    HostRule::Any => true,
                    HostRule::Exact(h) => actual_host == *h,
                    HostRule::Suffix(suffix) => {
                        actual_host == *suffix
                            || (actual_host.ends_with(suffix)
                                && actual_host
                                    .as_bytes()
                                    .get(actual_host.len() - suffix.len() - 1)
                                    == Some(&b'.'))
                    }
                };
                if !host_ok {
                    return false;
                }

                let mut path_and_query = parsed.path().to_owned();
                if let Some(q) = parsed.query() {
                    path_and_query.push('?');
                    path_and_query.push_str(q);
                }
                path_regex.is_match(&path_and_query)
            }
        }
    }
}

fn compile_match_pattern(pattern: &str) -> Result<CompiledMatchRule, MatcherError> {
    let trimmed = pattern.trim();
    if trimmed == "<all_urls>" {
        return Ok(CompiledMatchRule::AllUrls);
    }

    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(MatcherError::InvalidMatchPattern {
            pattern: pattern.to_owned(),
            reason: "missing '://' scheme separator".to_owned(),
        });
    };

    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "*" => SchemeRule::HttpOrHttps,
        "http" | "https" | "file" | "ftp" => SchemeRule::Exact(scheme_raw.to_ascii_lowercase()),
        other => {
            return Err(MatcherError::InvalidMatchPattern {
                pattern: pattern.to_owned(),
                reason: format!("unsupported scheme '{other}'"),
            });
        }
    };

    let Some(slash_pos) = rest.find('/') else {
        return Err(MatcherError::InvalidMatchPattern {
            pattern: pattern.to_owned(),
            reason: "missing '/' path portion".to_owned(),
        });
    };

    let host_raw = &rest[..slash_pos];
    let path_raw = &rest[slash_pos..];

    let host = if host_raw == "*"
        || (matches!(scheme, SchemeRule::Exact(ref s) if s == "file") && host_raw.is_empty())
    {
        HostRule::Any
    } else if let Some(suffix) = host_raw.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return Err(MatcherError::InvalidMatchPattern {
                pattern: pattern.to_owned(),
                reason: format!("invalid wildcard host '{host_raw}'"),
            });
        }
        HostRule::Suffix(suffix.to_ascii_lowercase())
    } else if host_raw.is_empty() || host_raw.contains('*') {
        return Err(MatcherError::InvalidMatchPattern {
            pattern: pattern.to_owned(),
            reason: format!("invalid host '{host_raw}'"),
        });
    } else {
        HostRule::Exact(host_raw.to_ascii_lowercase())
    };

    let path_regex = glob_to_regex(path_raw, true).map_err(|source| MatcherError::InvalidRegex {
        pattern: pattern.to_owned(),
        source,
    })?;

    Ok(CompiledMatchRule::Structured {
        scheme,
        host,
        path_regex,
    })
}

fn compile_include_or_exclude(pattern: &str) -> Result<CompiledGlobOrRegex, MatcherError> {
    let trimmed = pattern.trim();

    // Tampermonkey regex syntax: `/pattern/` or `/pattern/i`
    if trimmed.starts_with('/') && trimmed.len() >= 2 {
        if let Some(inner) = trimmed.strip_prefix('/').and_then(|s| s.strip_suffix("/i")) {
            let regex = RegexBuilder::new(inner)
                .case_insensitive(true)
                .build()
                .map_err(|source| MatcherError::InvalidRegex {
                    pattern: pattern.to_owned(),
                    source,
                })?;
            return Ok(CompiledGlobOrRegex { regex });
        }
        if let Some(inner) = trimmed.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
            let regex = Regex::new(inner).map_err(|source| MatcherError::InvalidRegex {
                pattern: pattern.to_owned(),
                source,
            })?;
            return Ok(CompiledGlobOrRegex { regex });
        }
    }

    // Tampermonkey magic `.tld` support (e.g. `https://www.google.tld/*`).
    let regex = glob_to_regex(trimmed, false).map_err(|source| MatcherError::InvalidRegex {
        pattern: pattern.to_owned(),
        source,
    })?;
    Ok(CompiledGlobOrRegex { regex })
}

fn glob_to_regex(glob: &str, case_sensitive: bool) -> Result<Regex, regex::Error> {
    let mut expr = String::with_capacity(glob.len() * 2 + 4);
    expr.push('^');

    // Expand Tampermonkey `.tld` token when present before escaping.
    let mut rest = glob;
    while let Some(pos) = rest.find(".tld") {
        append_escaped_glob(&mut expr, &rest[..pos]);
        expr.push_str(r"\.(?:[a-z]{2,6}(?:\.[a-z]{2})?)");
        rest = &rest[pos + 4..];
    }
    append_escaped_glob(&mut expr, rest);
    expr.push('$');

    RegexBuilder::new(&expr)
        .case_insensitive(!case_sensitive)
        .build()
}

fn append_escaped_glob(out: &mut String, segment: &str) {
    for ch in segment.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
}
