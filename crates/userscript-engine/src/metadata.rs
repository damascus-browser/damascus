//! Complete Tampermonkey / Greasemonkey `==UserScript==` metadata block parser.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MetadataError {
    #[error("missing '// ==UserScript==' header block")]
    MissingHeaderBlock,
    #[error("unterminated '// ==UserScript==' header block (missing '// ==/UserScript==')")]
    UnterminatedHeaderBlock,
    #[error("missing required @name directive")]
    MissingName,
    #[error("invalid @run-at value '{0}'")]
    InvalidRunAt(String),
    #[error("invalid @inject-into value '{0}'")]
    InvalidInjectInto(String),
    #[error("malformed @resource directive '{0}' (expected '<name> <url>')")]
    MalformedResource(String),
}

/// Lifecycle timing for userscript execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RunAt {
    DocumentStart,
    DocumentBody,
    #[default]
    DocumentEnd,
    DocumentIdle,
    ContextMenu,
}

impl RunAt {
    pub fn parse(raw: &str) -> Result<Self, MetadataError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "document-start" => Ok(Self::DocumentStart),
            "document-body" => Ok(Self::DocumentBody),
            "document-end" => Ok(Self::DocumentEnd),
            "document-idle" => Ok(Self::DocumentIdle),
            "context-menu" => Ok(Self::ContextMenu),
            other => Err(MetadataError::InvalidRunAt(other.to_owned())),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DocumentStart => "document-start",
            Self::DocumentBody => "document-body",
            Self::DocumentEnd => "document-end",
            Self::DocumentIdle => "document-idle",
            Self::ContextMenu => "context-menu",
        }
    }
}

/// Execution world preference (`@inject-into`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum InjectInto {
    #[default]
    Auto,
    Content,
    Page,
}

impl InjectInto {
    pub fn parse(raw: &str) -> Result<Self, MetadataError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "content" => Ok(Self::Content),
            "page" => Ok(Self::Page),
            other => Err(MetadataError::InvalidInjectInto(other.to_owned())),
        }
    }
}

/// Privileged `GM_*` / `GM.*` API grant declared via `@grant`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GmGrant {
    None,
    GetValue,
    SetValue,
    DeleteValue,
    ListValues,
    XmlHttpRequest,
    AddStyle,
    RegisterMenuCommand,
    UnregisterMenuCommand,
    SetClipboard,
    Notification,
    OpenInTab,
    GetResourceText,
    GetResourceUrl,
    Info,
    UnsafeWindow,
    Other(String),
}

impl GmGrant {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "none" => Self::None,
            "GM_getValue" | "GM.getValue" => Self::GetValue,
            "GM_setValue" | "GM.setValue" => Self::SetValue,
            "GM_deleteValue" | "GM.deleteValue" => Self::DeleteValue,
            "GM_listValues" | "GM.listValues" => Self::ListValues,
            "GM_xmlhttpRequest" | "GM.xmlHttpRequest" | "GM.xmlhttpRequest" => Self::XmlHttpRequest,
            "GM_addStyle" | "GM.addStyle" => Self::AddStyle,
            "GM_registerMenuCommand" | "GM.registerMenuCommand" => Self::RegisterMenuCommand,
            "GM_unregisterMenuCommand" | "GM.unregisterMenuCommand" => Self::UnregisterMenuCommand,
            "GM_setClipboard" | "GM.setClipboard" => Self::SetClipboard,
            "GM_notification" | "GM.notification" => Self::Notification,
            "GM_openInTab" | "GM.openInTab" => Self::OpenInTab,
            "GM_getResourceText" | "GM.getResourceText" => Self::GetResourceText,
            "GM_getResourceURL" | "GM.getResourceUrl" => Self::GetResourceUrl,
            "GM_info" | "GM.info" => Self::Info,
            "unsafeWindow" => Self::UnsafeWindow,
            other => Self::Other(other.to_owned()),
        }
    }

    #[must_use]
    pub fn canonical_name(&self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::GetValue => "GM_getValue".to_owned(),
            Self::SetValue => "GM_setValue".to_owned(),
            Self::DeleteValue => "GM_deleteValue".to_owned(),
            Self::ListValues => "GM_listValues".to_owned(),
            Self::XmlHttpRequest => "GM_xmlhttpRequest".to_owned(),
            Self::AddStyle => "GM_addStyle".to_owned(),
            Self::RegisterMenuCommand => "GM_registerMenuCommand".to_owned(),
            Self::UnregisterMenuCommand => "GM_unregisterMenuCommand".to_owned(),
            Self::SetClipboard => "GM_setClipboard".to_owned(),
            Self::Notification => "GM_notification".to_owned(),
            Self::OpenInTab => "GM_openInTab".to_owned(),
            Self::GetResourceText => "GM_getResourceText".to_owned(),
            Self::GetResourceUrl => "GM_getResourceURL".to_owned(),
            Self::Info => "GM_info".to_owned(),
            Self::UnsafeWindow => "unsafeWindow".to_owned(),
            Self::Other(s) => s.clone(),
        }
    }
}

/// External library dependency declared via `@require`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequireDecl {
    pub url: String,
    /// Optional `#sha256=<hex>` integrity digest parsed from URL fragment.
    pub expected_sha256: Option<String>,
}

/// Named resource blob declared via `@resource <name> <url>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDecl {
    pub name: String,
    pub url: String,
    /// Optional `#sha256=<hex>` integrity digest parsed from URL fragment.
    pub expected_sha256: Option<String>,
}

/// Parsed representation of a `==UserScript==` metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserscriptMetadata {
    /// Deterministic unique identifier derived from `namespace + name`.
    pub script_id: String,
    pub name: String,
    pub namespace: String,
    pub version: String,
    pub description: String,
    pub author: Option<String>,
    pub icon: Option<String>,
    pub matches: Vec<String>,
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
    pub run_at: RunAt,
    pub grants: BTreeSet<GmGrant>,
    pub requires: Vec<RequireDecl>,
    pub resources: Vec<ResourceDecl>,
    pub connects: Vec<String>,
    pub inject_into: InjectInto,
    pub noframes: bool,
    pub update_url: Option<String>,
    pub download_url: Option<String>,
    /// SHA-256 hex digest of the full raw userscript source.
    pub source_sha256: String,
}

/// Result of parsing a complete `.user.js` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUserscript {
    pub metadata: UserscriptMetadata,
    pub raw_source: String,
    pub body_source: String,
}

impl UserscriptMetadata {
    /// Returns `true` if the script explicitly declared `grant` (note: `GM_info` is always safe).
    #[must_use]
    pub fn has_grant(&self, grant: &GmGrant) -> bool {
        if matches!(grant, GmGrant::Info) {
            return true;
        }
        if self.grants.contains(&GmGrant::None) && self.grants.len() == 1 {
            return false;
        }
        self.grants.contains(grant)
    }
}

/// Parses a complete `.user.js` source string into [`ParsedUserscript`].
pub fn parse_userscript(source: &str) -> Result<ParsedUserscript, MetadataError> {
    let clean = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut in_block = false;
    let mut found_end = false;
    let mut header_end_byte = 0usize;

    let mut name: Option<String> = None;
    let mut namespace = "default".to_owned();
    let mut version = "0.0.0".to_owned();
    let mut description = String::new();
    let mut author: Option<String> = None;
    let mut icon: Option<String> = None;
    let mut matches = Vec::new();
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    let mut run_at = RunAt::DocumentEnd;
    let mut grants = BTreeSet::new();
    let mut requires = Vec::new();
    let mut resources = Vec::new();
    let mut connects = Vec::new();
    let mut inject_into = InjectInto::Auto;
    let mut noframes = false;
    let mut update_url: Option<String> = None;
    let mut download_url: Option<String> = None;

    let mut offset = 0usize;
    for raw_line in clean.split_inclusive('\n') {
        let line_end = offset + raw_line.len();
        let trimmed = raw_line.trim();
        if !in_block {
            if trimmed == "// ==UserScript==" {
                in_block = true;
            }
            offset = line_end;
            continue;
        }

        if trimmed == "// ==/UserScript==" {
            found_end = true;
            header_end_byte = line_end;
            break;
        }

        if let Some(rest) = trimmed.strip_prefix("//") {
            let directive_line = rest.trim();
            if let Some(after_at) = directive_line.strip_prefix('@') {
                let mut parts = after_at.splitn(2, char::is_whitespace);
                let key = parts.next().unwrap_or("").trim();
                let val = parts.next().unwrap_or("").trim();

                match key {
                    "name" => name = Some(val.to_owned()),
                    "namespace" if !val.is_empty() => namespace = val.to_owned(),
                    "version" if !val.is_empty() => version = val.to_owned(),
                    "description" => {
                        if !description.is_empty() {
                            description.push(' ');
                        }
                        description.push_str(val);
                    }
                    "author" if !val.is_empty() => author = Some(val.to_owned()),
                    "icon" | "iconURL" | "defaulticon" if !val.is_empty() => {
                        icon = Some(val.to_owned())
                    }
                    "match" if !val.is_empty() => matches.push(val.to_owned()),
                    "include" if !val.is_empty() => includes.push(val.to_owned()),
                    "exclude" if !val.is_empty() => excludes.push(val.to_owned()),
                    "run-at" if !val.is_empty() => run_at = RunAt::parse(val)?,
                    "grant" if !val.is_empty() => {
                        grants.insert(GmGrant::parse(val));
                    }
                    "require" if !val.is_empty() => {
                        let (url, expected_sha256) = split_sri_fragment(val);
                        requires.push(RequireDecl {
                            url,
                            expected_sha256,
                        });
                    }
                    "resource" => {
                        let mut rparts = val.split_whitespace();
                        let Some(rname) = rparts.next() else {
                            return Err(MetadataError::MalformedResource(val.to_owned()));
                        };
                        let Some(rurl_raw) = rparts.next() else {
                            return Err(MetadataError::MalformedResource(val.to_owned()));
                        };
                        let (url, expected_sha256) = split_sri_fragment(rurl_raw);
                        resources.push(ResourceDecl {
                            name: rname.to_owned(),
                            url,
                            expected_sha256,
                        });
                    }
                    "connect" if !val.is_empty() => connects.push(val.to_ascii_lowercase()),
                    "inject-into" if !val.is_empty() => inject_into = InjectInto::parse(val)?,
                    "noframes" => noframes = true,
                    "updateURL" if !val.is_empty() => update_url = Some(val.to_owned()),
                    "downloadURL" if !val.is_empty() => download_url = Some(val.to_owned()),
                    _ => {}
                }
            }
        }

        offset = line_end;
    }

    if !in_block {
        return Err(MetadataError::MissingHeaderBlock);
    }
    if !found_end {
        return Err(MetadataError::UnterminatedHeaderBlock);
    }
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or(MetadataError::MissingName)?;

    // Fail-closed default: if no `@grant` was declared, default to `GmGrant::None`.
    if grants.is_empty() {
        grants.insert(GmGrant::None);
    }

    let script_id = compute_script_id(&namespace, &name);
    let source_sha256 = sha256_hex(clean.as_bytes());
    let body_source = clean[header_end_byte..].trim_start().to_owned();

    Ok(ParsedUserscript {
        metadata: UserscriptMetadata {
            script_id,
            name,
            namespace,
            version,
            description,
            author,
            icon,
            matches,
            includes,
            excludes,
            run_at,
            grants,
            requires,
            resources,
            connects,
            inject_into,
            noframes,
            update_url,
            download_url,
            source_sha256,
        },
        raw_source: clean.to_owned(),
        body_source,
    })
}

/// Splits optional `#sha256=<hex>` or `#sri=sha256-...` subresource integrity hash from a URL.
fn split_sri_fragment(raw: &str) -> (String, Option<String>) {
    if let Some((base, frag)) = raw.split_once('#') {
        for part in frag.split([',', '&', ';']) {
            let trimmed = part.trim();
            if let Some(hex) = trimmed.strip_prefix("sha256=") {
                return (base.to_owned(), Some(hex.trim().to_ascii_lowercase()));
            }
            if let Some(hex) = trimmed.strip_prefix("sha256:") {
                return (base.to_owned(), Some(hex.trim().to_ascii_lowercase()));
            }
            if let Some(sri) = trimmed.strip_prefix("sri=sha256-") {
                return (base.to_owned(), Some(format!("sri:{}", sri.trim())));
            }
        }
    }
    (raw.to_owned(), None)
}

#[must_use]
pub fn compute_script_id(namespace: &str, name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(32)
        .collect();
    let digest = sha256_hex(format!("{namespace}\0{name}").as_bytes());
    let short_hash = &digest[..12];
    if slug.is_empty() {
        format!("script-{short_hash}")
    } else {
        format!("{slug}-{short_hash}")
    }
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
