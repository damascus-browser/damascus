//! Encrypted local SQLite replay buffer (`rusqlite` + `crypto_secretbox`
//! XSalsa20-Poly1305 AEAD per-row encryption, random 24-byte nonces, `0600` key,
//! `zeroize`, bounded ring cap, and one-click `wipe_all()`).

use crate::features::{FEATURE_COUNT, FilterCategory};
use anyhow::{Context, Result, anyhow};
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{Key, Nonce, XSalsa20Poly1305};
use hkdf::Hkdf;
use rand::RngCore;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Default maximum number of encrypted replay records retained locally.
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 2048;

/// Decrypted replay payload stored encrypted-at-rest in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayEntryPayload {
    pub url_hint: String,
    pub host: String,
    pub text_excerpt: String,
    pub features: [f32; FEATURE_COUNT],
    pub category: FilterCategory,
    pub target_block: bool,
}

/// Decrypted replay row returned to the local inspector / idle trainer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRecord {
    pub id: i64,
    pub created_at_ms: i64,
    pub category: FilterCategory,
    pub target_block: bool,
    pub payload: ReplayEntryPayload,
}

/// Local AEAD-encrypted SQLite replay store. Zero browsing data ever leaves the device,
/// and zero plaintext URLs/DOM excerpts are written to SQLite columns.
pub struct EncryptedReplayStore {
    conn: Connection,
    key: Zeroizing<[u8; 32]>,
    max_entries: usize,
}

impl std::fmt::Debug for EncryptedReplayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedReplayStore")
            .field("max_entries", &self.max_entries)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl EncryptedReplayStore {
    /// Opens or creates an encrypted SQLite replay buffer at `db_path` using a `0600`
    /// profile master key file at `key_path` inside a `0700` directory.
    pub fn open(db_path: &Path, key_path: &Path, max_entries: usize) -> Result<Self> {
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
        let master_key = load_or_create_key_file(key_path)?;
        let derived_key = derive_replay_subkey(&master_key)?;
        let conn = Connection::open(db_path)
            .with_context(|| format!("opening encrypted replay store at {}", db_path.display()))?;
        let store = Self::init_with_conn(conn, derived_key, max_entries)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            let _ = std::fs::set_permissions(db_path, perms.clone());
            for suffix in ["-wal", "-shm"] {
                let mut name = db_path.as_os_str().to_os_string();
                name.push(suffix);
                let sidecar = std::path::PathBuf::from(name);
                if sidecar.exists() {
                    let _ = std::fs::set_permissions(&sidecar, perms.clone());
                }
            }
        }
        Ok(store)
    }

    /// Creates an in-memory encrypted replay store with an ephemeral random key (ideal for tests/ephemeral tabs).
    pub fn open_in_memory(max_entries: usize) -> Result<Self> {
        let mut raw = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *raw);
        let derived_key = derive_replay_subkey(&raw)?;
        let conn = Connection::open_in_memory()?;
        Self::init_with_conn(conn, derived_key, max_entries)
    }

    fn init_with_conn(
        conn: Connection,
        key: Zeroizing<[u8; 32]>,
        max_entries: usize,
    ) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS ml_replay_entries (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at_ms INTEGER NOT NULL,
                 category TEXT NOT NULL,
                 target_block INTEGER NOT NULL,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ml_replay_created ON ml_replay_entries(created_at_ms);",
        )?;
        Ok(Self {
            conn,
            key,
            max_entries: max_entries.max(1),
        })
    }

    /// Encrypts and inserts a user feedback sample, enforcing the bounded ring cap.
    pub fn record(&mut self, payload: &ReplayEntryPayload) -> Result<i64> {
        let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);

        let cipher = XSalsa20Poly1305::new(Key::from_slice(&*self.key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .map_err(|_| anyhow!("XSalsa20Poly1305 encryption failed"))?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let category_str = serde_json::to_string(&payload.category)?;
        let block_flag: i64 = if payload.target_block { 1 } else { 0 };

        self.conn.execute(
            "INSERT INTO ml_replay_entries (created_at_ms, category, target_block, nonce, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_ms, category_str, block_flag, &nonce_bytes[..], ciphertext],
        )?;
        let inserted_id = self.conn.last_insert_rowid();

        // Enforce bounded ring-buffer cap by pruning oldest rows.
        self.conn.execute(
            "DELETE FROM ml_replay_entries
             WHERE id NOT IN (
                 SELECT id FROM ml_replay_entries ORDER BY id DESC LIMIT ?1
             )",
            params![self.max_entries as i64],
        )?;

        Ok(inserted_id)
    }

    /// Returns total stored replay records.
    pub fn count(&self) -> Result<usize> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ml_replay_entries", [], |r| r.get(0))?;
        Ok(c.max(0) as usize)
    }

    /// Decrypts and returns up to `limit` most-recent replay entries.
    pub fn list_decrypted(&self, limit: usize) -> Result<Vec<ReplayRecord>> {
        let cipher = XSalsa20Poly1305::new(Key::from_slice(&*self.key));
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at_ms, category, target_block, nonce, ciphertext
             FROM ml_replay_entries
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id, created_at_ms, cat_str, block_flag, nonce_vec, ct) = row?;
            if nonce_vec.len() != 24 {
                return Err(anyhow!("corrupt replay nonce length for row {id}"));
            }
            let plaintext = Zeroizing::new(
                cipher
                    .decrypt(Nonce::from_slice(&nonce_vec), ct.as_slice())
                    .map_err(|_| anyhow!("AEAD decryption/authentication failed for row {id}"))?,
            );
            let payload: ReplayEntryPayload = serde_json::from_slice(&plaintext)?;
            let category: FilterCategory = serde_json::from_str(&cat_str)?;
            out.push(ReplayRecord {
                id,
                created_at_ms,
                category,
                target_block: block_flag != 0,
                payload,
            });
        }
        Ok(out)
    }

    /// One-click wipe: securely deletes all rows and compacts SQLite pages via `VACUUM`.
    pub fn wipe_all(&mut self) -> Result<()> {
        self.conn
            .execute_batch("DELETE FROM ml_replay_entries; VACUUM;")?;
        Ok(())
    }
}

fn derive_replay_subkey(master_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(b"rust-browser-ml-replay-v1"), master_key);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(b"xsalsa20poly1305-row-key", &mut *subkey)
        .map_err(|_| anyhow!("HKDF key derivation failed"))?;
    Ok(subkey)
}

fn read_existing_key_file(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(std::fs::read(key_path)?);
    if bytes.len() != 32 {
        return Err(anyhow!(
            "invalid replay key file length ({} bytes, expected 32)",
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn load_or_create_key_file(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if key_path.is_file() {
        return read_existing_key_file(key_path);
    }

    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *key);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(key_path)
        {
            Ok(mut file) => {
                file.write_all(&*key)?;
                file.sync_all()?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                read_existing_key_file(key_path)
            }
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::write(key_path, *key)?;
        Ok(key)
    }
}
