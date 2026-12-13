//! Persistent `rusqlite` WAL per-script namespaced KV store (`GM_getValue` /
//! `GM_setValue` / `GM_deleteValue` / `GM_listValues`) with synchronous
//! `document-start` snapshot export + local SHA-256 integrity-verified cache
//! for `@require` scripts and `@resource` blobs.

use crate::metadata::sha256_hex;
use anyhow::{Context, Result};
use base64::Engine as _;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("integrity mismatch for asset '{url}': expected {expected}, actual {actual}")]
    IntegrityMismatch {
        url: String,
        expected: String,
        actual: String,
    },
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Integrity-verified cached `@require` or `@resource` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedAsset {
    pub url: String,
    pub content_type: String,
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
    pub cached_at_ms: i64,
}

/// Persistent SQLite WAL store for userscript KV data and verified external assets.
pub struct UserscriptStorage {
    conn: Connection,
}

impl std::fmt::Debug for UserscriptStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserscriptStorage").finish()
    }
}

impl UserscriptStorage {
    /// Opens or creates the persistent userscript SQLite database at `db_path`
    /// with `0700` parent directory and `0600` file permissions.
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
            .with_context(|| format!("opening userscript storage at {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn)
    }

    /// Creates an in-memory SQLite store (for ephemeral containers and offline tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS userscript_kv (
                 script_id TEXT NOT NULL,
                 key TEXT NOT NULL,
                 value_json TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (script_id, key)
             );
             CREATE TABLE IF NOT EXISTS userscript_assets (
                 url TEXT PRIMARY KEY,
                 content_type TEXT NOT NULL,
                 sha256_hex TEXT NOT NULL,
                 body BLOB NOT NULL,
                 cached_at_ms INTEGER NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    // ------------------------------------------------------------------------
    // Per-Script Namespaced KV (`GM_getValue` / `GM_setValue` / `GM_deleteValue` / `GM_listValues`)
    // ------------------------------------------------------------------------

    pub fn gm_get_value(
        &self,
        script_id: &str,
        key: &str,
    ) -> std::result::Result<Option<serde_json::Value>, StorageError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM userscript_kv WHERE script_id = ?1 AND key = ?2",
                params![script_id, key],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn gm_set_value(
        &self,
        script_id: &str,
        key: &str,
        value: &serde_json::Value,
    ) -> std::result::Result<(), StorageError> {
        let json = serde_json::to_string(value)?;
        let now_ms = now_epoch_ms();
        self.conn.execute(
            "INSERT INTO userscript_kv (script_id, key, value_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(script_id, key) DO UPDATE SET
                 value_json = excluded.value_json,
                 updated_at_ms = excluded.updated_at_ms",
            params![script_id, key, json, now_ms],
        )?;
        Ok(())
    }

    pub fn gm_delete_value(
        &self,
        script_id: &str,
        key: &str,
    ) -> std::result::Result<bool, StorageError> {
        let affected = self.conn.execute(
            "DELETE FROM userscript_kv WHERE script_id = ?1 AND key = ?2",
            params![script_id, key],
        )?;
        Ok(affected > 0)
    }

    pub fn gm_list_values(&self, script_id: &str) -> std::result::Result<Vec<String>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key FROM userscript_kv WHERE script_id = ?1 ORDER BY key ASC")?;
        let rows = stmt.query_map(params![script_id], |row| row.get::<_, String>(0))?;
        let mut keys = Vec::new();
        for r in rows {
            keys.push(r?);
        }
        Ok(keys)
    }

    /// Exports the full synchronous KV map for `script_id` so `document-start`
    /// isolated worlds can serve `GM_getValue` / `GM_listValues` in O(1) with zero IPC stall.
    pub fn export_sync_snapshot(
        &self,
        script_id: &str,
    ) -> std::result::Result<BTreeMap<String, serde_json::Value>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT key, value_json FROM userscript_kv WHERE script_id = ?1 ORDER BY key ASC",
        )?;
        let rows = stmt.query_map(params![script_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (k, v_json) = row?;
            map.insert(k, serde_json::from_str(&v_json)?);
        }
        Ok(map)
    }

    /// Removes all KV data belonging to `script_id` (used on uninstall).
    pub fn clear_script_values(&self, script_id: &str) -> std::result::Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM userscript_kv WHERE script_id = ?1",
            params![script_id],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // SHA-256 Integrity-Verified Cache for `@require` & `@resource`
    // ------------------------------------------------------------------------

    /// Verifies `bytes` against `expected_sha256` (if provided) and stores it in SQLite.
    pub fn put_verified_asset(
        &self,
        url: &str,
        content_type: &str,
        bytes: &[u8],
        expected_sha256: Option<&str>,
    ) -> std::result::Result<CachedAsset, StorageError> {
        let actual_hex = verify_digest(url, bytes, expected_sha256)?;
        let now_ms = now_epoch_ms();
        self.conn.execute(
            "INSERT INTO userscript_assets (url, content_type, sha256_hex, body, cached_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(url) DO UPDATE SET
                 content_type = excluded.content_type,
                 sha256_hex = excluded.sha256_hex,
                 body = excluded.body,
                 cached_at_ms = excluded.cached_at_ms",
            params![url, content_type, actual_hex, bytes, now_ms],
        )?;
        Ok(CachedAsset {
            url: url.to_owned(),
            content_type: content_type.to_owned(),
            sha256_hex: actual_hex,
            bytes: bytes.to_vec(),
            cached_at_ms: now_ms,
        })
    }

    /// Fetches a cached `@require`/`@resource` asset and re-verifies BOTH its stored
    /// SHA-256 digest (tamper detection) AND any caller-supplied `expected_sha256`.
    pub fn get_verified_asset(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
    ) -> std::result::Result<Option<CachedAsset>, StorageError> {
        let row: Option<(String, String, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT content_type, sha256_hex, body, cached_at_ms
                 FROM userscript_assets WHERE url = ?1",
                params![url],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((content_type, stored_hex, body, cached_at_ms)) = row else {
            return Ok(None);
        };

        // Re-verify on-disk body against stored digest (fail closed on tampering).
        let actual_hex = verify_digest(url, &body, Some(&stored_hex))?;
        // Also verify against caller's `@require`/`@resource` SRI expectation if present.
        if let Some(exp) = expected_sha256 {
            let _ = verify_digest(url, &body, Some(exp))?;
        }

        Ok(Some(CachedAsset {
            url: url.to_owned(),
            content_type,
            sha256_hex: actual_hex,
            bytes: body,
            cached_at_ms,
        }))
    }
}

fn verify_digest(
    url: &str,
    bytes: &[u8],
    expected: Option<&str>,
) -> std::result::Result<String, StorageError> {
    let actual_hex = sha256_hex(bytes);
    if let Some(exp) = expected {
        if let Some(sri_b64) = exp.strip_prefix("sri:") {
            let digest = Sha256::digest(bytes);
            let actual_b64 = base64::engine::general_purpose::STANDARD.encode(digest);
            if actual_b64 != sri_b64 {
                return Err(StorageError::IntegrityMismatch {
                    url: url.to_owned(),
                    expected: format!("sha256-{sri_b64}"),
                    actual: format!("sha256-{actual_b64}"),
                });
            }
        } else if !actual_hex.eq_ignore_ascii_case(exp.trim()) {
            return Err(StorageError::IntegrityMismatch {
                url: url.to_owned(),
                expected: exp.trim().to_ascii_lowercase(),
                actual: actual_hex,
            });
        }
    }
    Ok(actual_hex)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
