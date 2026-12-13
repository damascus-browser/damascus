//! `.user.js` navigation detector, structured [`UserscriptInstallDiff`], and
//! persistent SQLite-backed revision registry (install, upgrade, enable/disable,
//! uninstall, and 1-click rollback).

use crate::matcher::CompiledScriptMatcher;
use crate::metadata::{GmGrant, ParsedUserscript, RunAt, UserscriptMetadata, parse_userscript};
use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

/// Detects whether a browser navigation / response represents an installable `.user.js` script.
#[must_use]
pub fn is_userscript_navigation(
    url: &str,
    content_type: Option<&str>,
    body_preview: Option<&str>,
) -> bool {
    let url_is_user_js = Url::parse(url)
        .ok()
        .map(|u| u.path().to_ascii_lowercase().ends_with(".user.js"))
        .unwrap_or_else(|| url.to_ascii_lowercase().ends_with(".user.js"));

    if url_is_user_js {
        return true;
    }

    let is_js_mime = content_type.is_some_and(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.contains("javascript") || lower.contains("ecmascript") || lower.contains("text/plain")
    });
    if is_js_mime
        && let Some(preview) = body_preview
        && preview.contains("// ==UserScript==")
        && preview.contains("// ==/UserScript==")
    {
        return true;
    }
    false
}

/// Mandatory install-time warning shown on every `.user.js` install / upgrade diff (ADR-0008 Gate-0).
pub const GM_STORAGE_VISIBILITY_WARNING: &str = "WARNING: GM storage and @connect responses are visible to matched pages; do not store secrets or tokens in GM storage.";

/// Structured permission & version diff presented to the user before installing or upgrading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserscriptInstallDiff {
    pub script_id: String,
    pub name: String,
    pub is_upgrade: bool,
    pub old_version: Option<String>,
    pub new_version: String,
    pub added_matches: Vec<String>,
    pub removed_matches: Vec<String>,
    pub added_grants: Vec<String>,
    pub removed_grants: Vec<String>,
    pub added_connects: Vec<String>,
    pub removed_connects: Vec<String>,
    pub has_wildcard_connect: bool,
    pub has_unsafe_window: bool,
    pub requires_explicit_user_consent: bool,
    pub summary_lines: Vec<String>,
}

/// Computes a structured [`UserscriptInstallDiff`] between an existing installed script and a candidate.
#[must_use]
pub fn compute_install_diff(
    existing: Option<&UserscriptMetadata>,
    candidate: &UserscriptMetadata,
) -> UserscriptInstallDiff {
    let old_matches: BTreeSet<String> = existing
        .map(|m| {
            m.matches
                .iter()
                .chain(m.includes.iter())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let new_matches: BTreeSet<String> = candidate
        .matches
        .iter()
        .chain(candidate.includes.iter())
        .cloned()
        .collect();

    let old_grants: BTreeSet<String> = existing
        .map(|m| m.grants.iter().map(GmGrant::canonical_name).collect())
        .unwrap_or_default();
    let new_grants: BTreeSet<String> = candidate
        .grants
        .iter()
        .map(GmGrant::canonical_name)
        .collect();

    let old_connects: BTreeSet<String> = existing
        .map(|m| m.connects.iter().cloned().collect())
        .unwrap_or_default();
    let new_connects: BTreeSet<String> = candidate.connects.iter().cloned().collect();

    let added_matches: Vec<String> = new_matches.difference(&old_matches).cloned().collect();
    let removed_matches: Vec<String> = old_matches.difference(&new_matches).cloned().collect();
    let added_grants: Vec<String> = new_grants.difference(&old_grants).cloned().collect();
    let removed_grants: Vec<String> = old_grants.difference(&new_grants).cloned().collect();
    let added_connects: Vec<String> = new_connects.difference(&old_connects).cloned().collect();
    let removed_connects: Vec<String> = old_connects.difference(&new_connects).cloned().collect();

    let has_wildcard_connect = candidate.connects.iter().any(|c| c.trim() == "*");
    let has_unsafe_window = candidate.has_grant(&GmGrant::UnsafeWindow);

    let requires_explicit_user_consent = existing.is_none()
        || !added_matches.is_empty()
        || !added_grants.is_empty()
        || !added_connects.is_empty()
        || has_wildcard_connect;

    let mut summary_lines = Vec::new();
    if let Some(old) = existing {
        summary_lines.push(format!(
            "Upgrade '{}' ({} -> {})",
            candidate.name, old.version, candidate.version
        ));
    } else {
        summary_lines.push(format!(
            "Install '{}' v{}",
            candidate.name, candidate.version
        ));
    }
    if !added_matches.is_empty() {
        summary_lines.push(format!("+ Match origins: {}", added_matches.join(", ")));
    }
    if !added_grants.is_empty() {
        summary_lines.push(format!("+ Grants: {}", added_grants.join(", ")));
    }
    if !added_connects.is_empty() {
        summary_lines.push(format!("+ @connect hosts: {}", added_connects.join(", ")));
    }
    if has_wildcard_connect {
        summary_lines.push(
            "WARNING: @connect * declared (per-host user consent still enforced at runtime)"
                .to_owned(),
        );
    }
    if has_unsafe_window {
        summary_lines.push(
            "NOTE: unsafeWindow requested (isolated structured-clone proxy enforced)".to_owned(),
        );
    }
    summary_lines.push(GM_STORAGE_VISIBILITY_WARNING.to_owned());

    UserscriptInstallDiff {
        script_id: candidate.script_id.clone(),
        name: candidate.name.clone(),
        is_upgrade: existing.is_some(),
        old_version: existing.map(|m| m.version.clone()),
        new_version: candidate.version.clone(),
        added_matches,
        removed_matches,
        added_grants,
        removed_grants,
        added_connects,
        removed_connects,
        has_wildcard_connect,
        has_unsafe_window,
        requires_explicit_user_consent,
        summary_lines,
    }
}

/// Active installed userscript entry tracked by [`UserscriptRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledUserscript {
    pub script_id: String,
    pub revision_num: u32,
    pub enabled: bool,
    pub installed_at_ms: i64,
    pub parsed: ParsedUserscript,
}

/// Persistent SQLite-backed userscript registry supporting install, upgrade,
/// enable/disable, uninstall, rollback, and compiled URL matching.
pub struct UserscriptRegistry {
    conn: Connection,
    compiled_matchers: BTreeMap<String, CompiledScriptMatcher>,
}

impl std::fmt::Debug for UserscriptRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserscriptRegistry")
            .field("compiled_count", &self.compiled_matchers.len())
            .finish()
    }
}

impl UserscriptRegistry {
    /// Opens or creates the persistent userscript registry database at `db_path`
    /// with `0700` parent directory and `0600` database file permissions.
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("opening userscript registry at {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn)
    }

    /// Creates an in-memory registry (for tests and ephemeral containers).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS userscripts (
                 script_id TEXT PRIMARY KEY,
                 enabled INTEGER NOT NULL,
                 active_revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS userscript_revisions (
                 script_id TEXT NOT NULL,
                 revision_num INTEGER NOT NULL,
                 version TEXT NOT NULL,
                 source_sha256 TEXT NOT NULL,
                 raw_source TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (script_id, revision_num),
                 FOREIGN KEY (script_id) REFERENCES userscripts(script_id) ON DELETE CASCADE
             );",
        )?;
        let mut reg = Self {
            conn,
            compiled_matchers: BTreeMap::new(),
        };
        reg.rebuild_matchers()?;
        Ok(reg)
    }

    /// Prepares an install/upgrade diff preview without modifying the registry.
    pub fn preview_install(&self, raw_source: &str) -> Result<(ParsedUserscript, UserscriptInstallDiff)> {
        let parsed = parse_userscript(raw_source)?;
        // Validate URL matchers eagerly before offering installation.
        let _ = CompiledScriptMatcher::compile(&parsed.metadata)?;
        let existing = self.get_installed(&parsed.metadata.script_id)?;
        let diff = compute_install_diff(
            existing.as_ref().map(|e| &e.parsed.metadata),
            &parsed.metadata,
        );
        Ok((parsed, diff))
    }

    /// Installs a new userscript or commits a new versioned upgrade revision.
    pub fn install_or_upgrade(&mut self, raw_source: &str) -> Result<InstalledUserscript> {
        let parsed = parse_userscript(raw_source)?;
        let matcher = CompiledScriptMatcher::compile(&parsed.metadata)?;
        let script_id = parsed.metadata.script_id.clone();
        let now_ms = now_epoch_ms();

        let next_rev: u32 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(revision_num), 0) + 1 FROM userscript_revisions WHERE script_id = ?1",
                params![&script_id],
                |r| r.get(0),
            )?;

        self.conn.execute(
            "INSERT INTO userscripts (script_id, enabled, active_revision, updated_at_ms)
             VALUES (?1, 1, ?2, ?3)
             ON CONFLICT(script_id) DO UPDATE SET
                 enabled = 1,
                 active_revision = excluded.active_revision,
                 updated_at_ms = excluded.updated_at_ms",
            params![&script_id, next_rev, now_ms],
        )?;
        self.conn.execute(
            "INSERT INTO userscript_revisions (script_id, revision_num, version, source_sha256, raw_source, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &script_id,
                next_rev,
                &parsed.metadata.version,
                &parsed.metadata.source_sha256,
                &parsed.raw_source,
                now_ms
            ],
        )?;

        self.compiled_matchers.insert(script_id.clone(), matcher);
        Ok(InstalledUserscript {
            script_id,
            revision_num: next_rev,
            enabled: true,
            installed_at_ms: now_ms,
            parsed,
        })
    }

    pub fn set_enabled(&mut self, script_id: &str, enabled: bool) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE userscripts SET enabled = ?1, updated_at_ms = ?2 WHERE script_id = ?3",
            params![i64::from(enabled), now_epoch_ms(), script_id],
        )?;
        Ok(affected > 0)
    }

    pub fn uninstall(&mut self, script_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "DELETE FROM userscripts WHERE script_id = ?1",
            params![script_id],
        )?;
        self.compiled_matchers.remove(script_id);
        Ok(affected > 0)
    }

    /// Rolls an upgraded userscript back to its immediately preceding revision (`vN -> v(N-1)`).
    pub fn rollback(&mut self, script_id: &str) -> Result<InstalledUserscript> {
        let current_rev: u32 = self
            .conn
            .query_row(
                "SELECT active_revision FROM userscripts WHERE script_id = ?1",
                params![script_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow!("unknown userscript '{script_id}'"))?;

        let prev: Option<(u32, String, i64)> = self
            .conn
            .query_row(
                "SELECT revision_num, raw_source, created_at_ms
                 FROM userscript_revisions
                 WHERE script_id = ?1 AND revision_num < ?2
                 ORDER BY revision_num DESC
                 LIMIT 1",
                params![script_id, current_rev],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (prev_rev, raw_source, created_at_ms) = prev.ok_or_else(|| {
            anyhow!("userscript '{script_id}' has no earlier revision before r{current_rev}")
        })?;

        let parsed = parse_userscript(&raw_source)?;
        let matcher = CompiledScriptMatcher::compile(&parsed.metadata)?;

        self.conn.execute(
            "UPDATE userscripts SET active_revision = ?1, enabled = 1, updated_at_ms = ?2 WHERE script_id = ?3",
            params![prev_rev, now_epoch_ms(), script_id],
        )?;
        self.compiled_matchers
            .insert(script_id.to_owned(), matcher);

        Ok(InstalledUserscript {
            script_id: script_id.to_owned(),
            revision_num: prev_rev,
            enabled: true,
            installed_at_ms: created_at_ms,
            parsed,
        })
    }

    pub fn get_installed(&self, script_id: &str) -> Result<Option<InstalledUserscript>> {
        let row: Option<(i64, u32, String, i64)> = self
            .conn
            .query_row(
                "SELECT u.enabled, u.active_revision, r.raw_source, r.created_at_ms
                 FROM userscripts u
                 JOIN userscript_revisions r
                   ON r.script_id = u.script_id AND r.revision_num = u.active_revision
                 WHERE u.script_id = ?1",
                params![script_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((enabled, rev, raw_source, created_at_ms)) = row else {
            return Ok(None);
        };
        let parsed = parse_userscript(&raw_source)?;
        Ok(Some(InstalledUserscript {
            script_id: script_id.to_owned(),
            revision_num: rev,
            enabled: enabled != 0,
            installed_at_ms: created_at_ms,
            parsed,
        }))
    }

    pub fn list_installed(&self) -> Result<Vec<InstalledUserscript>> {
        let mut stmt = self.conn.prepare(
            "SELECT u.script_id, u.enabled, u.active_revision, r.raw_source, r.created_at_ms
             FROM userscripts u
             JOIN userscript_revisions r
               ON r.script_id = u.script_id AND r.revision_num = u.active_revision
             ORDER BY u.script_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, u32>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (script_id, enabled, rev, raw_source, created_at_ms) = row?;
            let parsed = parse_userscript(&raw_source)?;
            out.push(InstalledUserscript {
                script_id,
                revision_num: rev,
                enabled: enabled != 0,
                installed_at_ms: created_at_ms,
                parsed,
            });
        }
        Ok(out)
    }

    /// Returns all enabled userscripts matching `url`, `is_subframe`, and optional `run_at` phase.
    pub fn match_for_url(
        &self,
        url: &str,
        run_at: Option<RunAt>,
        is_subframe: bool,
    ) -> Result<Vec<InstalledUserscript>> {
        let mut matched = Vec::new();
        for entry in self.list_installed()? {
            if !entry.enabled {
                continue;
            }
            if let Some(phase) = run_at
                && entry.parsed.metadata.run_at != phase
            {
                continue;
            }
            if let Some(matcher) = self.compiled_matchers.get(&entry.script_id)
                && matcher.matches_url(url, is_subframe)
            {
                matched.push(entry);
            }
        }
        Ok(matched)
    }

    fn rebuild_matchers(&mut self) -> Result<()> {
        self.compiled_matchers.clear();
        for entry in self.list_installed()? {
            let matcher = CompiledScriptMatcher::compile(&entry.parsed.metadata)?;
            self.compiled_matchers.insert(entry.script_id, matcher);
        }
        Ok(())
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
