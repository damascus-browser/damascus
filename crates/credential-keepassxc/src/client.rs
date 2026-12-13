//! KeePassXC Desktop Unix-socket client & cross-platform socket discovery.

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::RwLock;
use totp_rs::{Algorithm as TotpAlgorithm, Builder as TotpBuilder, Secret as TotpSecret, Totp};
use tracing::debug;
use url::Url;
use uuid::Uuid;

use crate::protocol::{
    AssociateResponse, AssociationKey, ChangePublicKeysResponse, EncryptedEnvelope,
    GetDatabaseHashResponse, GetLoginsResponse, GetTotpResponse, KeePassXcErrorCode,
    KeePassXcErrorFields, KeePassXcRequest, LoginEntryDto, PasskeysGetResponse,
    PasskeysRegisterResponse, ServerResponseEnvelope, SetLoginResponse, TestAssociateResponse,
};
use crate::provider::{
    CredentialError, CredentialProvider, EntryId, LoginSecret, LoginSummary, NewLogin,
    PasskeyAssertion, PasskeyAttestation, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};

/// Standard KeePassXC browser-integration socket filename (KeePassXC 2.6+).
pub const KEEPASSXC_SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";
/// Legacy KeePassXC socket filename fallback.
pub const KEEPASSXC_LEGACY_SOCKET_NAME: &str = "kpxc_server";
/// Filename used to persist KeePassXC database associations under a profile directory (`0600`).
pub const KEEPASSXC_ASSOC_FILENAME: &str = "keepassxc_assoc.json";

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_CACHED_ENTRY_ORIGINS: usize = 1024;

/// Target OS selector for deterministic, cross-platform socket path resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPlatform {
    MacOs,
    Linux,
}

impl TargetPlatform {
    /// Returns the compile-time host platform.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Linux
        }
    }
}

/// Environment snapshot used to resolve KeePassXC socket paths without mutating
/// global process environment variables in tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketEnv {
    pub tmpdir: Option<PathBuf>,
    pub xdg_runtime_dir: Option<PathBuf>,
}

impl SocketEnv {
    /// Captures `TMPDIR` and `XDG_RUNTIME_DIR` from the current process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            tmpdir: std::env::var_os("TMPDIR").map(PathBuf::from),
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        }
    }
}

/// Computes ordered candidate Unix domain socket paths for KeePassXC Desktop.
///
/// - **macOS:** `$TMPDIR/org.keepassxc.KeePassXC.BrowserServer`, legacy `$TMPDIR/kpxc_server`,
///   and `/tmp/org.keepassxc.KeePassXC.BrowserServer`.
/// - **Linux:** `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer`,
///   Flatpak `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer`,
///   legacy `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`, `$XDG_RUNTIME_DIR/kpxc_server`,
///   and `/tmp` fallbacks.
#[must_use]
pub fn candidate_socket_paths(platform: TargetPlatform, env: &SocketEnv) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    match platform {
        TargetPlatform::MacOs => {
            if let Some(tmpdir) = &env.tmpdir {
                paths.push(tmpdir.join(KEEPASSXC_SOCKET_NAME));
                paths.push(tmpdir.join(KEEPASSXC_LEGACY_SOCKET_NAME));
            }
            paths.push(PathBuf::from("/tmp").join(KEEPASSXC_SOCKET_NAME));
        }
        TargetPlatform::Linux => {
            if let Some(runtime_dir) = &env.xdg_runtime_dir {
                // Standard native KeePassXC (2.7+)
                paths.push(
                    runtime_dir
                        .join("org.keepassxc.KeePassXC")
                        .join(KEEPASSXC_SOCKET_NAME),
                );
                // Flatpak KeePassXC
                paths.push(
                    runtime_dir
                        .join("app")
                        .join("org.keepassxc.KeePassXC")
                        .join(KEEPASSXC_SOCKET_NAME),
                );
                // Older / flat XDG runtime directory paths
                paths.push(runtime_dir.join(KEEPASSXC_SOCKET_NAME));
                paths.push(runtime_dir.join(KEEPASSXC_LEGACY_SOCKET_NAME));
            }
            paths.push(PathBuf::from("/tmp").join(KEEPASSXC_SOCKET_NAME));
            paths.push(PathBuf::from("/tmp").join(KEEPASSXC_LEGACY_SOCKET_NAME));
        }
    }
    paths
}

/// Validates via `lstat` (`symlink_metadata`) that `path` is a non-symlink Unix domain
/// socket owned by the current effective UID with strict owner-only permissions (`mode & 0o077 == 0`).
fn validate_socket_path_security(path: &Path) -> Result<(), CredentialError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            CredentialError::VaultUnavailable(format!(
                "cannot stat KeePassXC socket {}: {e}",
                path.display()
            ))
        })?;
        let ftype = meta.file_type();
        if ftype.is_symlink() || !ftype.is_socket() {
            return Err(CredentialError::VaultUnavailable(format!(
                "refusing unsafe KeePassXC socket {} (symlink or non-socket)",
                path.display()
            )));
        }
        // SAFETY: `geteuid` is always safe to call on Unix.
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            return Err(CredentialError::VaultUnavailable(format!(
                "refusing KeePassXC socket {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                my_uid
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(CredentialError::VaultUnavailable(format!(
                "refusing KeePassXC socket {} with overly permissive mode {:04o}",
                path.display(),
                meta.mode() & 0o7777
            )));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if path.exists() {
            Ok(())
        } else {
            Err(CredentialError::VaultUnavailable(format!(
                "KeePassXC socket missing at {}",
                path.display()
            )))
        }
    }
}

/// Verifies the connected Unix socket peer's effective UID (`getpeereid` on macOS,
/// `SO_PEERCRED` on Linux via Tokio `UnixStream::peer_cred`) before exchanging keys.
fn verify_peer_uid(stream: &UnixStream, socket_path: &Path) -> Result<(), CredentialError> {
    #[cfg(unix)]
    {
        let cred = stream.peer_cred().map_err(|e| {
            CredentialError::VaultUnavailable(format!(
                "failed to verify peer credentials on {}: {e}",
                socket_path.display()
            ))
        })?;
        // SAFETY: `geteuid` is always safe to call on Unix.
        let my_uid = unsafe { libc::geteuid() };
        if cred.uid() != my_uid {
            return Err(CredentialError::VaultUnavailable(format!(
                "refusing KeePassXC peer uid {} on {} (expected {})",
                cred.uid(),
                socket_path.display(),
                my_uid
            )));
        }
    }
    Ok(())
}

/// Discovers the first verified, owner-only KeePassXC Unix domain socket on the host system.
#[must_use]
pub fn discover_socket_path() -> Option<PathBuf> {
    let env = SocketEnv::from_process();
    candidate_socket_paths(TargetPlatform::current(), &env)
        .into_iter()
        .find(|path| validate_socket_path_security(path).is_ok())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAssociation {
    id: String,
    key: String,
    #[serde(default)]
    database_hash: Option<String>,
}

/// Direct Unix-socket KeePassXC Desktop client implementing [`CredentialProvider`]
/// with NaCl `crypto_box` (`curve25519xsalsa20poly1305`) encryption.
#[derive(Debug, Clone)]
pub struct KeePassXcClient {
    client_id: Uuid,
    socket_path: Option<PathBuf>,
    profile_dir: Option<PathBuf>,
    association: Option<AssociationKey>,
    runtime_association: Arc<RwLock<Option<AssociationKey>>>,
    entry_origins: Arc<RwLock<HashMap<String, Url>>>,
}

impl Default for KeePassXcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl KeePassXcClient {
    /// Creates a client using automatic host socket discovery.
    #[must_use]
    pub fn new() -> Self {
        Self {
            client_id: Uuid::new_v4(),
            socket_path: discover_socket_path(),
            profile_dir: None,
            association: None,
            runtime_association: Arc::new(RwLock::new(None)),
            entry_origins: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Creates a client pinned to an explicit Unix domain socket path.
    #[must_use]
    pub fn with_socket_path(socket_path: PathBuf) -> Self {
        Self {
            client_id: Uuid::new_v4(),
            socket_path: Some(socket_path),
            profile_dir: None,
            association: None,
            runtime_association: Arc::new(RwLock::new(None)),
            entry_origins: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Creates a client pinned to an explicit socket path and profile directory,
    /// loading any persisted `0600` association from `<profile_dir>/keepassxc_assoc.json`.
    #[must_use]
    pub fn with_socket_and_profile(socket_path: PathBuf, profile_dir: PathBuf) -> Self {
        Self::with_socket_path(socket_path).with_profile_dir(profile_dir)
    }

    /// Configures a profile directory for persisting database associations (`0600`),
    /// loading an existing `keepassxc_assoc.json` if present.
    #[must_use]
    pub fn with_profile_dir(mut self, profile_dir: PathBuf) -> Self {
        let loaded = load_persisted_association(&profile_dir);
        self.profile_dir = Some(profile_dir);
        if let Some(assoc) = loaded {
            self.association = Some(assoc.clone());
            self.runtime_association = Arc::new(RwLock::new(Some(assoc)));
        }
        self
    }

    /// Returns this client's session UUID.
    #[must_use]
    pub fn client_id(&self) -> Uuid {
        self.client_id
    }

    /// Returns the currently configured or discovered socket path, if any.
    #[must_use]
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Stores a persisted database association keypair.
    pub fn set_association(&mut self, association: AssociationKey) {
        self.association = Some(association.clone());
        self.runtime_association = Arc::new(RwLock::new(Some(association)));
    }

    /// Returns the active statically configured database association, if set.
    #[must_use]
    pub fn association(&self) -> Option<&AssociationKey> {
        self.association.as_ref()
    }

    /// Returns the active database association (including runtime `associate()` results).
    pub async fn current_association(&self) -> Option<AssociationKey> {
        self.runtime_association.read().await.clone()
    }

    fn require_socket(&self) -> Result<&Path, CredentialError> {
        self.socket_path.as_deref().ok_or_else(|| {
            CredentialError::VaultUnavailable(
                "KeePassXC BrowserServer socket not found; ensure KeePassXC is running with Browser Integration enabled".to_owned(),
            )
        })
    }

    async fn require_association(&self) -> Result<AssociationKey, CredentialError> {
        if let Some(assoc) = self.runtime_association.read().await.clone() {
            return Ok(assoc);
        }
        Err(CredentialError::NotAssociated)
    }

    async fn open_session(&self) -> Result<KeePassXcSession, CredentialError> {
        let socket = self.require_socket()?;
        KeePassXcSession::connect(socket, self.client_id).await
    }

    /// Queries the active KeePassXC database hash (`get-databasehash`).
    pub async fn database_hash(&self) -> Result<String, CredentialError> {
        let mut session = self.open_session().await?;
        let resp: GetDatabaseHashResponse = session
            .send_encrypted(&KeePassXcRequest::GetDatabaseHash, false)
            .await?;
        if resp.success.as_deref() != Some("true") {
            return Err(CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::DatabaseHashNotReceived as u32),
                message: "KeePassXC get-databasehash did not succeed".to_owned(),
            });
        }
        resp.hash.filter(|h| !h.is_empty()).ok_or_else(|| {
            CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::DatabaseHashNotReceived as u32),
                message: "KeePassXC did not return a database hash".to_owned(),
            }
        })
    }

    /// Associates this browser with the currently active KeePassXC database and
    /// persists the resulting [`AssociationKey`] to `<profile_dir>/keepassxc_assoc.json` (`0600`).
    pub async fn associate(&self) -> Result<AssociationKey, CredentialError> {
        let mut session = self.open_session().await?;
        let id_secret = BoxSecretKey::generate(&mut OsRng);
        let id_pub_b64 = BASE64_STANDARD.encode(id_secret.public_key().as_bytes());
        let session_pub_b64 = session.client_public_key_b64().to_owned();

        let resp: AssociateResponse = session
            .send_encrypted(
                &KeePassXcRequest::Associate {
                    key: session_pub_b64,
                    id_key: id_pub_b64.clone(),
                },
                true,
            )
            .await?;

        if resp.success.as_deref() != Some("true") {
            return Err(CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::AssociationFailed as u32),
                message: "KeePassXC associate did not succeed".to_owned(),
            });
        }

        let id = resp
            .id
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::AssociationFailed as u32),
                message: "KeePassXC associate response missing database id".to_owned(),
            })?;

        let assoc = AssociationKey {
            id,
            key: id_pub_b64,
        };
        *self.runtime_association.write().await = Some(assoc.clone());
        if let Some(profile_dir) = &self.profile_dir {
            save_persisted_association(profile_dir, &assoc, resp.hash.as_deref())?;
        }
        Ok(assoc)
    }

    /// Verifies the stored database association with KeePassXC (`test-associate`).
    pub async fn test_associate(&self) -> Result<bool, CredentialError> {
        let Some(assoc) = self.current_association().await else {
            return Ok(false);
        };
        let mut session = self.open_session().await?;
        match session
            .send_encrypted::<TestAssociateResponse>(
                &KeePassXcRequest::TestAssociate {
                    id: assoc.id,
                    key: assoc.key,
                },
                false,
            )
            .await
        {
            Ok(resp) => Ok(resp.success.as_deref() == Some("true")),
            Err(CredentialError::NotAssociated) => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn fetch_raw_logins(&self, origin: &Url) -> Result<Vec<LoginEntryDto>, CredentialError> {
        if origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(origin.to_string()));
        }
        let assoc = self.require_association().await?;
        let mut session = self.open_session().await?;
        match session
            .send_encrypted::<GetLoginsResponse>(
                &KeePassXcRequest::GetLogins {
                    url: origin.as_str().to_owned(),
                    submit_url: None,
                    keys: vec![assoc],
                },
                false,
            )
            .await
        {
            Ok(resp) => Ok(resp.entries),
            Err(CredentialError::Protocol { code: Some(15), .. }) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    async fn remember_entry_origins(&self, entries: &[LoginEntryDto], origin: &Url) {
        let mut map = self.entry_origins.write().await;
        if map.len() + entries.len() > MAX_CACHED_ENTRY_ORIGINS {
            map.clear();
        }
        for entry in entries {
            map.insert(entry.uuid.clone(), origin.clone());
        }
    }
}

#[async_trait]
impl CredentialProvider for KeePassXcClient {
    async fn status(&self) -> Result<VaultStatus, CredentialError> {
        let Some(path) = self.socket_path() else {
            return Ok(VaultStatus::Unavailable {
                reason: "KeePassXC BrowserServer socket not discovered".to_owned(),
            });
        };
        if !path.exists() {
            return Ok(VaultStatus::Unavailable {
                reason: format!("KeePassXC socket missing at {}", path.display()),
            });
        }

        let mut session = match KeePassXcSession::connect(path, self.client_id).await {
            Ok(s) => s,
            Err(CredentialError::VaultUnavailable(reason)) => {
                return Ok(VaultStatus::Unavailable { reason });
            }
            Err(err) => {
                return Ok(VaultStatus::Unavailable {
                    reason: err.to_string(),
                });
            }
        };

        match session
            .send_encrypted::<GetDatabaseHashResponse>(&KeePassXcRequest::GetDatabaseHash, false)
            .await
        {
            Ok(hash_resp) if hash_resp.success.as_deref() == Some("true") => {
                debug!(socket = %path.display(), "KeePassXC vault unlocked");
                let vault_name = if let Some(assoc) = self.current_association().await {
                    Some(assoc.id)
                } else {
                    hash_resp.hash.filter(|h| !h.is_empty())
                };
                Ok(VaultStatus::Unlocked { vault_name })
            }
            Ok(_) => Ok(VaultStatus::Locked),
            Err(CredentialError::VaultLocked) => Ok(VaultStatus::Locked),
            Err(CredentialError::VaultUnavailable(reason)) => Ok(VaultStatus::Unavailable { reason }),
            Err(err) => Ok(VaultStatus::Unavailable {
                reason: err.to_string(),
            }),
        }
    }

    async fn unlock(&self) -> Result<(), CredentialError> {
        let mut session = self.open_session().await?;
        let resp: GetDatabaseHashResponse = session
            .send_encrypted(&KeePassXcRequest::GetDatabaseHash, true)
            .await?;
        if resp.success.as_deref() != Some("true") {
            return Err(CredentialError::VaultLocked);
        }
        Ok(())
    }

    async fn match_logins(&self, origin: &Url) -> Result<Vec<LoginSummary>, CredentialError> {
        let entries = self.fetch_raw_logins(origin).await?;
        self.remember_entry_origins(&entries, origin).await;

        Ok(entries
            .into_iter()
            .map(|entry| {
                let has_totp = entry_has_totp(&entry);
                let has_passkey = entry_has_passkey(&entry);
                LoginSummary {
                    id: EntryId(entry.uuid),
                    title: entry.name,
                    username: entry.login,
                    origin: origin.clone(),
                    has_totp,
                    has_passkey,
                }
            })
            .collect())
    }

    async fn get_secret(&self, id: &EntryId) -> Result<LoginSecret, CredentialError> {
        let origin = self
            .entry_origins
            .read()
            .await
            .get(&id.0)
            .cloned()
            .ok_or_else(|| CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::NoLoginsFound as u32),
                message: format!("unknown entry id '{}' (call match_logins first)", id.0),
            })?;

        let entries = self.fetch_raw_logins(&origin).await?;
        let entry = entries
            .into_iter()
            .find(|e| e.uuid == id.0)
            .ok_or_else(|| CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::NoLoginsFound as u32),
                message: format!("login entry '{}' not found in vault", id.0),
            })?;

        let mut session = self.open_session().await?;
        let totp_code = match session
            .send_encrypted::<GetTotpResponse>(
                &KeePassXcRequest::GetTotp {
                    uuid: id.0.clone(),
                },
                false,
            )
            .await
        {
            Ok(resp) if !resp.totp.trim().is_empty() => Some(resp.totp),
            _ => entry
                .totp
                .as_deref()
                .and_then(compute_totp_code)
                .or_else(|| {
                    extract_string_field_totp(&entry).and_then(|raw| compute_totp_code(&raw))
                }),
        };

        Ok(LoginSecret {
            id: id.clone(),
            username: entry.login,
            password: entry.password,
            totp_code,
        })
    }

    async fn save_login(&self, entry: NewLogin) -> Result<EntryId, CredentialError> {
        if entry.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(entry.origin.to_string()));
        }
        let assoc = self.require_association().await?;
        let mut session = self.open_session().await?;
        let resp: SetLoginResponse = session
            .send_encrypted(
                &KeePassXcRequest::SetLogin {
                    url: entry.origin.as_str().to_owned(),
                    submit_url: entry.submit_url.map(|u| u.to_string()),
                    id: assoc.id,
                    login: entry.username,
                    password: entry.password,
                    uuid: None,
                    group: None,
                },
                true,
            )
            .await?;

        if resp.success.as_deref() != Some("true") {
            return Err(CredentialError::Protocol {
                code: None,
                message: "KeePassXC set-login did not succeed".to_owned(),
            });
        }

        let entry_id = resp
            .uuid
            .or(resp.id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        self.entry_origins
            .write()
            .await
            .insert(entry_id.clone(), entry.origin);
        Ok(EntryId(entry_id))
    }

    async fn passkey_create(
        &self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyAttestation, CredentialError> {
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        let assoc = self.require_association().await?;
        let public_key = unwrap_public_key_options(&req.public_key_options_json)?;
        let origin_str = req.origin.origin().ascii_serialization();

        let mut session = self.open_session().await?;
        let resp: PasskeysRegisterResponse = session
            .send_encrypted(
                &KeePassXcRequest::PasskeysRegister {
                    public_key,
                    origin: origin_str,
                    keys: vec![assoc],
                },
                true,
            )
            .await?;

        let credential_id = extract_credential_id(&resp.response)?;
        let response_json =
            serde_json::to_string(&resp.response).map_err(|e| CredentialError::Protocol {
                code: None,
                message: format!("failed to serialize passkeys-register response: {e}"),
            })?;

        Ok(PasskeyAttestation {
            credential_id,
            response_json,
        })
    }

    async fn passkey_get(
        &self,
        req: PasskeyGetRequest,
    ) -> Result<PasskeyAssertion, CredentialError> {
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        let assoc = self.require_association().await?;
        let public_key = unwrap_public_key_options(&req.public_key_options_json)?;
        let origin_str = req.origin.origin().ascii_serialization();

        let mut session = self.open_session().await?;
        let resp: PasskeysGetResponse = session
            .send_encrypted(
                &KeePassXcRequest::PasskeysGet {
                    public_key,
                    origin: origin_str,
                    keys: vec![assoc],
                },
                true,
            )
            .await?;

        let credential_id = extract_credential_id(&resp.response)?;
        let response_json =
            serde_json::to_string(&resp.response).map_err(|e| CredentialError::Protocol {
                code: None,
                message: format!("failed to serialize passkeys-get response: {e}"),
            })?;

        Ok(PasskeyAssertion {
            credential_id,
            response_json,
        })
    }
}

struct KeePassXcSession {
    stream: UnixStream,
    read_buf: Vec<u8>,
    client_id_b64: String,
    client_pub_b64: String,
    salsa_box: SalsaBox,
    seen_nonces: HashSet<[u8; 24]>,
}

fn decode_nonce_24(b64: &str) -> Result<[u8; 24], CredentialError> {
    let nonce_bytes = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|e| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
            message: format!("invalid base64 nonce: {e}"),
        })?;
    nonce_bytes
        .try_into()
        .map_err(|_| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
            message: "invalid 24-byte NaCl nonce length".to_owned(),
        })
}

impl KeePassXcSession {
    async fn connect(socket_path: &Path, client_id: Uuid) -> Result<Self, CredentialError> {
        validate_socket_path_security(socket_path)?;
        let stream = tokio::time::timeout(SOCKET_IO_TIMEOUT, UnixStream::connect(socket_path))
            .await
            .map_err(|_| {
                CredentialError::VaultUnavailable(format!(
                    "timed out connecting to KeePassXC socket at {}",
                    socket_path.display()
                ))
            })?
            .map_err(|e| {
                CredentialError::VaultUnavailable(format!(
                    "failed to connect to KeePassXC socket {}: {e}",
                    socket_path.display()
                ))
            })?;
        verify_peer_uid(&stream, socket_path)?;

        let client_secret = BoxSecretKey::generate(&mut OsRng);
        let client_pub = client_secret.public_key();
        let client_pub_b64 = BASE64_STANDARD.encode(client_pub.as_bytes());
        let client_id_b64 = BASE64_STANDARD.encode(client_id.as_bytes());
        let client_nonce = SalsaBox::generate_nonce(&mut OsRng);
        let client_nonce_arr: [u8; 24] = client_nonce.into();
        let nonce_b64 = BASE64_STANDARD.encode(client_nonce_arr);

        let mut seen_nonces = HashSet::new();
        seen_nonces.insert(client_nonce_arr);

        let mut session = Self {
            stream,
            read_buf: Vec::with_capacity(4096),
            client_id_b64: client_id_b64.clone(),
            client_pub_b64: client_pub_b64.clone(),
            // Replaced immediately after change-public-keys completes.
            salsa_box: SalsaBox::new(&client_pub, &client_secret),
            seen_nonces,
        };

        let req = KeePassXcRequest::ChangePublicKeys {
            public_key: client_pub_b64,
            nonce: nonce_b64,
            client_id: client_id_b64,
        };
        session.write_json(&req).await?;

        let resp: ChangePublicKeysResponse = session.read_json().await?;
        if let Some(ref resp_action) = resp.action
            && resp_action != "change-public-keys"
        {
            return Err(CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::IncorrectAction as u32),
                message: format!(
                    "KeePassXC action mismatch during handshake: expected change-public-keys, got {resp_action}"
                ),
            });
        }
        if let Some(code) = resp.error_code {
            return Err(map_keepassxc_error(Some(code), resp.error));
        }
        if resp.success.as_deref() != Some("true") {
            return Err(map_keepassxc_error(
                Some(KeePassXcErrorCode::KeyChangeFailed as u32),
                resp.error.or_else(|| {
                    Some("KeePassXC change-public-keys did not succeed".to_owned())
                }),
            ));
        }
        let resp_nonce_b64 = resp.nonce.ok_or_else(|| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::KeyChangeFailed as u32),
            message: "KeePassXC change-public-keys response missing nonce".to_owned(),
        })?;
        let resp_nonce_arr = decode_nonce_24(&resp_nonce_b64)?;
        if resp_nonce_arr == client_nonce_arr {
            return Err(CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::KeyChangeFailed as u32),
                message: "KeePassXC change-public-keys reflected client nonce".to_owned(),
            });
        }
        session.seen_nonces.insert(resp_nonce_arr);

        let server_pub_b64 = resp
            .public_key
            .ok_or_else(|| CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::KeyChangeFailed as u32),
                message: "KeePassXC change-public-keys response missing publicKey".to_owned(),
            })?;
        let server_pub = decode_box_public_key(&server_pub_b64)?;
        session.salsa_box = SalsaBox::new(&server_pub, &client_secret);

        Ok(session)
    }

    fn client_public_key_b64(&self) -> &str {
        &self.client_pub_b64
    }

    async fn send_encrypted<T: DeserializeOwned>(
        &mut self,
        req: &KeePassXcRequest,
        trigger_unlock: bool,
    ) -> Result<T, CredentialError> {
        let inner_value = serde_json::to_value(req).map_err(|e| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::CannotEncryptMessage as u32),
            message: format!("failed to encode request: {e}"),
        })?;
        let action = inner_value
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(&inner_value).map_err(|e| {
            CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::CannotEncryptMessage as u32),
                message: format!("failed to serialize inner request: {e}"),
            }
        })?);

        let sent_nonce_arr: [u8; 24] = loop {
            let candidate_arr: [u8; 24] = SalsaBox::generate_nonce(&mut OsRng).into();
            if self.seen_nonces.insert(candidate_arr) {
                break candidate_arr;
            }
        };
        let ciphertext = self
            .salsa_box
            .encrypt((&sent_nonce_arr).into(), plaintext.as_slice())
            .map_err(|_| CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::CannotEncryptMessage as u32),
                message: "NaCl crypto_box encryption failed".to_owned(),
            })?;

        let envelope = EncryptedEnvelope {
            action: action.clone(),
            message: BASE64_STANDARD.encode(ciphertext),
            nonce: BASE64_STANDARD.encode(sent_nonce_arr),
            client_id: self.client_id_b64.clone(),
            trigger_unlock: trigger_unlock.then(|| "true".to_owned()),
        };

        self.write_json(&envelope).await?;
        let resp_env: ServerResponseEnvelope = self.read_json().await?;

        if let Some(ref resp_action) = resp_env.action
            && resp_action != &action
        {
            return Err(CredentialError::Protocol {
                code: Some(KeePassXcErrorCode::IncorrectAction as u32),
                message: format!(
                    "KeePassXC response action mismatch: expected {action}, got {resp_action}"
                ),
            });
        }

        if let (Some(msg_b64), Some(nonce_b64)) = (&resp_env.message, &resp_env.nonce)
            && !msg_b64.is_empty()
        {
            let ct = BASE64_STANDARD
                .decode(msg_b64)
                .map_err(|e| CredentialError::Protocol {
                    code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
                    message: format!("invalid base64 ciphertext: {e}"),
                })?;
            let nonce_arr = decode_nonce_24(nonce_b64)?;
            if nonce_arr == sent_nonce_arr || !self.seen_nonces.insert(nonce_arr) {
                return Err(CredentialError::Protocol {
                    code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
                    message: "KeePassXC response reused or reflected NaCl nonce".to_owned(),
                });
            }

            let plaintext = zeroize::Zeroizing::new(
                self.salsa_box
                    .decrypt((&nonce_arr).into(), ct.as_slice())
                    .map_err(|_| CredentialError::Protocol {
                        code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
                        message: "NaCl crypto_box decryption failed".to_owned(),
                    })?,
            );

            let payload_val: serde_json::Value =
                serde_json::from_slice(&plaintext).map_err(|e| CredentialError::Protocol {
                    code: Some(KeePassXcErrorCode::CannotDecryptMessage as u32),
                    message: format!("invalid decrypted JSON response: {e}"),
                })?;

            if let Some(inner_action) = payload_val.get("action").and_then(|v| v.as_str())
                && inner_action != action
            {
                return Err(CredentialError::Protocol {
                    code: Some(KeePassXcErrorCode::IncorrectAction as u32),
                    message: format!(
                        "KeePassXC inner action mismatch: expected {action}, got {inner_action}"
                    ),
                });
            }

            if let Ok(err_fields) = serde_json::from_value::<KeePassXcErrorFields>(payload_val.clone())
                && (err_fields.error_code.is_some()
                    || err_fields.error.is_some()
                    || err_fields.success.as_deref() == Some("false"))
            {
                return Err(map_keepassxc_error(err_fields.error_code, err_fields.error));
            }

            return serde_json::from_value(payload_val).map_err(|e| CredentialError::Protocol {
                code: None,
                message: format!("unexpected KeePassXC response shape: {e}"),
            });
        }

        if resp_env.error_code.is_some() || resp_env.error.is_some() {
            return Err(map_keepassxc_error(resp_env.error_code, resp_env.error));
        }

        Err(CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::EmptyMessageReceived as u32),
            message: "empty KeePassXC server response".to_owned(),
        })
    }

    async fn write_json<T: Serialize>(&mut self, value: &T) -> Result<(), CredentialError> {
        let bytes = serde_json::to_vec(value).map_err(|e| CredentialError::Protocol {
            code: None,
            message: format!("JSON serialization error: {e}"),
        })?;
        tokio::time::timeout(SOCKET_IO_TIMEOUT, async {
            self.stream.write_all(&bytes).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| {
            CredentialError::VaultUnavailable("timed out writing to KeePassXC socket".to_owned())
        })?
        .map_err(CredentialError::Io)
    }

    async fn read_json<T: DeserializeOwned>(&mut self) -> Result<T, CredentialError> {
        let frame = read_json_object_frame(&mut self.stream, &mut self.read_buf).await?;
        serde_json::from_slice(&frame).map_err(|e| CredentialError::Protocol {
            code: None,
            message: format!("invalid JSON envelope from KeePassXC: {e}"),
        })
    }
}

/// Reads one balanced `{ ... }` JSON object frame from `stream` into `buf` and returns it.
pub(crate) async fn read_json_object_frame(
    stream: &mut UnixStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, CredentialError> {
    tokio::time::timeout(SOCKET_IO_TIMEOUT, async {
        loop {
            if let Some(frame_end) = find_complete_json_object(buf)? {
                let frame = buf.drain(..frame_end).collect::<Vec<u8>>();
                return Ok(frame);
            }
            if buf.len() >= MAX_FRAME_BYTES {
                return Err(CredentialError::Protocol {
                    code: None,
                    message: "KeePassXC response exceeded maximum frame size".to_owned(),
                });
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(CredentialError::VaultUnavailable(
                    "KeePassXC closed Unix socket unexpectedly".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| {
        CredentialError::VaultUnavailable("timed out waiting for KeePassXC response".to_owned())
    })?
}

fn find_complete_json_object(buf: &[u8]) -> Result<Option<usize>, CredentialError> {
    let mut start = None;
    for (idx, &b) in buf.iter().enumerate() {
        if !b.is_ascii_whitespace() {
            if b != b'{' {
                return Err(CredentialError::Protocol {
                    code: None,
                    message: "expected JSON object frame from KeePassXC".to_owned(),
                });
            }
            start = Some(idx);
            break;
        }
    }
    let Some(start_idx) = start else {
        return Ok(None);
    };

    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for (offset, &b) in buf[start_idx..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(Some(start_idx + offset + 1));
                }
            }
            _ => {}
        }
    }

    Ok(None)
}

fn decode_box_public_key(b64: &str) -> Result<BoxPublicKey, CredentialError> {
    let bytes = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|e| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::KeyChangeFailed as u32),
            message: format!("invalid base64 public key: {e}"),
        })?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|_| CredentialError::Protocol {
        code: Some(KeePassXcErrorCode::KeyChangeFailed as u32),
        message: "Curve25519 public key must be 32 bytes".to_owned(),
    })?;
    Ok(BoxPublicKey::from(key_bytes))
}

fn map_keepassxc_error(code: Option<u32>, message: Option<String>) -> CredentialError {
    let msg = message.unwrap_or_else(|| "KeePassXC protocol error".to_owned());
    match code.and_then(KeePassXcErrorCode::from_code) {
        Some(KeePassXcErrorCode::DatabaseNotOpened) => CredentialError::VaultLocked,
        Some(KeePassXcErrorCode::ActionCancelledOrDenied) => CredentialError::UserCancelled,
        Some(
            KeePassXcErrorCode::AssociationFailed | KeePassXcErrorCode::EncryptionKeyUnrecognized,
        ) => CredentialError::NotAssociated,
        _ => CredentialError::Protocol { code, message: msg },
    }
}

fn entry_has_totp(entry: &LoginEntryDto) -> bool {
    entry.totp.as_deref().is_some_and(|t| !t.trim().is_empty())
        || extract_string_field_totp(entry).is_some()
}

fn extract_string_field_totp(entry: &LoginEntryDto) -> Option<String> {
    for map in &entry.string_fields {
        for (k, v) in map {
            let lower = k.to_ascii_lowercase();
            if (lower == "otp" || lower == "totp" || lower == "kph: totp") && !v.trim().is_empty()
            {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn entry_has_passkey(entry: &LoginEntryDto) -> bool {
    entry.string_fields.iter().any(|map| {
        map.keys()
            .any(|k| k.starts_with("KPEX_PASSKEY_") || k.eq_ignore_ascii_case("passkey"))
    })
}

/// Computes a live TOTP code from an `otpauth://` URI, a Base32 TOTP secret, or passes
/// through an already-computed numeric TOTP token string.
///
/// Rejects KeePassXC boolean metadata flags (`"true"` / `"false"`) so they are never
/// misinterpreted as Base32 TOTP secrets.
#[must_use]
pub fn compute_totp_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("false")
    {
        return None;
    }
    if (6..=8).contains(&trimmed.len()) && trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Some(trimmed.to_owned());
    }
    if trimmed.starts_with("otpauth://") {
        if let Ok(totp) = Totp::from_url_unchecked(trimmed) {
            return Some(totp.generate_current().to_string());
        }
        return None;
    }
    if let Ok(secret) = TotpSecret::try_from_base32(trimmed)
        && secret.as_bytes().len() >= 10
    {
        let totp = TotpBuilder::new()
            .with_algorithm(TotpAlgorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret)
            .build_noncompliant();
        return Some(totp.generate_current().to_string());
    }
    None
}

fn unwrap_public_key_options(options_json: &str) -> Result<serde_json::Value, CredentialError> {
    let val: serde_json::Value =
        serde_json::from_str(options_json).map_err(|e| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::PasskeysError as u32),
            message: format!("invalid WebAuthn options JSON: {e}"),
        })?;
    if let Some(inner) = val.get("publicKey") {
        Ok(inner.clone())
    } else {
        Ok(val)
    }
}

fn extract_credential_id(response: &serde_json::Value) -> Result<String, CredentialError> {
    response
        .get("id")
        .or_else(|| response.get("rawId"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| CredentialError::Protocol {
            code: Some(KeePassXcErrorCode::PasskeysError as u32),
            message: "KeePassXC passkey response missing credential id".to_owned(),
        })
}

fn load_persisted_association(profile_dir: &Path) -> Option<AssociationKey> {
    let path = profile_dir.join(KEEPASSXC_ASSOC_FILENAME);
    let raw = std::fs::read_to_string(path).ok()?;
    let parsed: PersistedAssociation = serde_json::from_str(&raw).ok()?;
    if parsed.id.is_empty() || parsed.key.is_empty() {
        return None;
    }
    Some(AssociationKey {
        id: parsed.id,
        key: parsed.key,
    })
}

fn save_persisted_association(
    profile_dir: &Path,
    assoc: &AssociationKey,
    database_hash: Option<&str>,
) -> Result<(), CredentialError> {
    std::fs::create_dir_all(profile_dir)?;
    let dest = profile_dir.join(KEEPASSXC_ASSOC_FILENAME);
    let tmp = profile_dir.join(format!(
        "{KEEPASSXC_ASSOC_FILENAME}.{}.tmp",
        Uuid::new_v4().simple()
    ));
    let payload = PersistedAssociation {
        id: assoc.id.clone(),
        key: assoc.key.clone(),
        database_hash: database_hash.map(str::to_owned),
    };
    let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| CredentialError::Protocol {
        code: None,
        message: format!("failed to serialize KeePassXC association: {e}"),
    })?;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(&bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_mock {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    #[derive(Debug, Clone)]
    pub struct MockVaultState {
        pub unlocked: bool,
        pub database_hash: String,
        pub association_id: String,
        pub known_id_keys: Vec<String>,
        pub entries: Vec<LoginEntryDto>,
        pub totp_codes: HashMap<String, String>,
        pub saved_logins: Vec<NewLogin>,
        pub registered_passkeys: Vec<(String, serde_json::Value)>,
        pub passkey_assertion_response: serde_json::Value,
    }

    impl Default for MockVaultState {
        fn default() -> Self {
            let mut totp_codes = HashMap::new();
            totp_codes.insert("entry-uuid-1".to_owned(), "492817".to_owned());
            Self {
                unlocked: true,
                database_hash: "dbhash-deadbeef-01".to_owned(),
                association_id: "rust-browser-vault".to_owned(),
                known_id_keys: Vec::new(),
                entries: vec![LoginEntryDto {
                    uuid: "entry-uuid-1".to_owned(),
                    name: "GitHub".to_owned(),
                    login: "octocat".to_owned(),
                    password: "mock-test-password-only".to_owned(),
                    totp: Some("true".to_owned()),
                    string_fields: vec![],
                }],
                totp_codes,
                saved_logins: Vec::new(),
                registered_passkeys: Vec::new(),
                passkey_assertion_response: serde_json::json!({
                    "id": "cred-kpxc-1",
                    "rawId": "cred-kpxc-1",
                    "type": "public-key",
                    "response": {
                        "clientDataJSON": "e30",
                        "authenticatorData": "AAAA",
                        "signature": "BBBB",
                        "userHandle": "dXNlcg"
                    }
                }),
            }
        }
    }

    pub struct MockKeePassXcServer {
        pub socket_path: PathBuf,
        pub state: Arc<Mutex<MockVaultState>>,
        _temp_dir: tempfile::TempDir,
        task: JoinHandle<()>,
    }

    impl Drop for MockKeePassXcServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl MockKeePassXcServer {
        pub async fn start(initial: MockVaultState) -> Self {
            let temp_dir = tempfile::tempdir().expect("tempdir");
            let socket_path = temp_dir.path().join(KEEPASSXC_SOCKET_NAME);
            let listener = UnixListener::bind(&socket_path).expect("bind mock KeePassXC socket");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod 0600 mock KeePassXC socket");
            }
            let state = Arc::new(Mutex::new(initial));
            let state_clone = state.clone();

            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let conn_state = state_clone.clone();
                    tokio::spawn(async move {
                        let _ = handle_mock_connection(stream, conn_state).await;
                    });
                }
            });

            Self {
                socket_path,
                state,
                _temp_dir: temp_dir,
                task,
            }
        }
    }

    async fn handle_mock_connection(
        mut stream: UnixStream,
        state: Arc<Mutex<MockVaultState>>,
    ) -> Result<(), CredentialError> {
        let server_secret = BoxSecretKey::generate(&mut OsRng);
        let server_pub_b64 = BASE64_STANDARD.encode(server_secret.public_key().as_bytes());
        let mut buf = Vec::new();

        let handshake_bytes = read_json_object_frame(&mut stream, &mut buf).await?;
        let handshake: serde_json::Value =
            serde_json::from_slice(&handshake_bytes).expect("valid handshake JSON");
        assert_eq!(handshake["action"], "change-public-keys");
        let client_pub_b64 = handshake["publicKey"].as_str().expect("client publicKey");
        let client_pub = decode_box_public_key(client_pub_b64)?;
        let client_id = handshake["clientID"].as_str().unwrap_or_default().to_owned();
        let salsa = SalsaBox::new(&client_pub, &server_secret);

        let server_nonce = SalsaBox::generate_nonce(&mut OsRng);
        let reply = serde_json::json!({
            "action": "change-public-keys",
            "publicKey": server_pub_b64,
            "nonce": BASE64_STANDARD.encode(server_nonce.as_slice()),
            "success": "true",
            "version": "2.7.9",
        });
        stream
            .write_all(&serde_json::to_vec(&reply).unwrap())
            .await?;
        stream.flush().await?;

        while let Ok(frame) = read_json_object_frame(&mut stream, &mut buf).await {
            let env: EncryptedEnvelope = serde_json::from_slice(&frame).expect("valid envelope");
            let nonce_bytes = BASE64_STANDARD.decode(&env.nonce).unwrap();
            let nonce_arr: [u8; 24] = nonce_bytes.try_into().unwrap();
            let ct = BASE64_STANDARD.decode(&env.message).unwrap();
            let pt = salsa
                .decrypt((&nonce_arr).into(), ct.as_slice())
                .expect("decrypt inner request");
            let inner: serde_json::Value = serde_json::from_slice(&pt).unwrap();
            let action = inner["action"].as_str().unwrap_or_default();

            let resp_inner = process_mock_action(action, &inner, &env, &state);
            let resp_pt = serde_json::to_vec(&resp_inner).unwrap();
            let resp_nonce = SalsaBox::generate_nonce(&mut OsRng);
            let resp_ct = salsa.encrypt(&resp_nonce, resp_pt.as_slice()).unwrap();

            let out = serde_json::json!({
                "action": action,
                "message": BASE64_STANDARD.encode(resp_ct),
                "nonce": BASE64_STANDARD.encode(resp_nonce.as_slice()),
                "clientID": client_id,
            });
            stream.write_all(&serde_json::to_vec(&out).unwrap()).await?;
            stream.flush().await?;
        }
        Ok(())
    }

    fn process_mock_action(
        action: &str,
        inner: &serde_json::Value,
        env: &EncryptedEnvelope,
        state: &Arc<Mutex<MockVaultState>>,
    ) -> serde_json::Value {
        let mut guard = state.lock().unwrap();

        if !guard.unlocked {
            if env.trigger_unlock.as_deref() == Some("true") {
                guard.unlocked = true;
            } else {
                return serde_json::json!({
                    "action": action,
                    "error": "Database not opened",
                    "errorCode": "1",
                    "success": "false",
                });
            }
        }

        match action {
            "get-databasehash" => serde_json::json!({
                "action": action,
                "hash": guard.database_hash,
                "success": "true",
                "version": "2.7.9",
            }),
            "associate" => {
                let id_key = inner["idKey"].as_str().unwrap_or_default().to_owned();
                if !guard.known_id_keys.contains(&id_key) {
                    guard.known_id_keys.push(id_key);
                }
                serde_json::json!({
                    "action": action,
                    "hash": guard.database_hash,
                    "id": guard.association_id,
                    "success": "true",
                    "version": "2.7.9",
                })
            }
            "test-associate" => {
                let id = inner["id"].as_str().unwrap_or_default();
                let key = inner["key"].as_str().unwrap_or_default();
                if id == guard.association_id && guard.known_id_keys.iter().any(|k| k == key) {
                    serde_json::json!({
                        "action": action,
                        "hash": guard.database_hash,
                        "id": guard.association_id,
                        "success": "true",
                    })
                } else {
                    serde_json::json!({
                        "action": action,
                        "error": "Association failed",
                        "errorCode": "8",
                        "success": "false",
                    })
                }
            }
            "get-logins" => {
                let keys = inner["keys"].as_array().cloned().unwrap_or_default();
                let valid = keys.iter().any(|k| {
                    k["id"].as_str() == Some(guard.association_id.as_str())
                        && k["key"]
                            .as_str()
                            .is_some_and(|key| guard.known_id_keys.iter().any(|x| x == key))
                });
                if !valid {
                    return serde_json::json!({
                        "action": action,
                        "error": "Association failed",
                        "errorCode": "8",
                        "success": "false",
                    });
                }
                let url = inner["url"].as_str().unwrap_or_default();
                if url.contains("empty.example") {
                    return serde_json::json!({
                        "action": action,
                        "error": "No logins found",
                        "errorCode": "15",
                        "success": "false",
                    });
                }
                serde_json::json!({
                    "action": action,
                    "count": guard.entries.len(),
                    "entries": guard.entries,
                    "hash": guard.database_hash,
                    "success": "true",
                    "version": "2.7.9",
                })
            }
            "get-totp" => {
                let uuid = inner["uuid"].as_str().unwrap_or_default();
                if let Some(code) = guard.totp_codes.get(uuid) {
                    serde_json::json!({
                        "action": action,
                        "totp": code,
                        "success": "true",
                    })
                } else {
                    serde_json::json!({
                        "action": action,
                        "error": "No logins found",
                        "errorCode": "15",
                        "success": "false",
                    })
                }
            }
            "set-login" => {
                let url = Url::parse(inner["url"].as_str().unwrap_or("https://example.org"))
                    .unwrap();
                let login = inner["login"].as_str().unwrap_or_default().to_owned();
                let password = inner["password"].as_str().unwrap_or_default().to_owned();
                let uuid = format!("entry-uuid-{}", guard.entries.len() + 1);
                guard.saved_logins.push(NewLogin {
                    origin: url.clone(),
                    submit_url: None,
                    title: url.host_str().unwrap_or("Saved").to_owned(),
                    username: login.clone(),
                    password: password.clone(),
                });
                guard.entries.push(LoginEntryDto {
                    uuid: uuid.clone(),
                    name: url.host_str().unwrap_or("Saved").to_owned(),
                    login,
                    password,
                    totp: None,
                    string_fields: vec![],
                });
                serde_json::json!({
                    "action": action,
                    "count": 1,
                    "hash": guard.database_hash,
                    "id": guard.association_id,
                    "uuid": uuid,
                    "success": "true",
                })
            }
            "passkeys-register" => {
                let origin = inner["origin"].as_str().unwrap_or_default().to_owned();
                let pk = inner["publicKey"].clone();
                guard.registered_passkeys.push((origin, pk));
                serde_json::json!({
                    "action": action,
                    "response": {
                        "id": "cred-kpxc-new-1",
                        "rawId": "cred-kpxc-new-1",
                        "type": "public-key",
                        "response": {
                            "clientDataJSON": "e30",
                            "attestationObject": "o2NmbXRkbm9uZQ"
                        }
                    },
                    "version": "2.7.9",
                })
            }
            "passkeys-get" => serde_json::json!({
                "action": action,
                "response": guard.passkey_assertion_response,
                "version": "2.7.9",
            }),
            _ => serde_json::json!({
                "action": action,
                "error": "Incorrect action",
                "errorCode": "12",
                "success": "false",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_mock::{MockKeePassXcServer, MockVaultState};
    use super::*;

    #[test]
    fn resolves_macos_socket_candidates_in_priority_order() {
        let env = SocketEnv {
            tmpdir: Some(PathBuf::from("/var/folders/aa/bb/T")),
            xdg_runtime_dir: None,
        };
        let paths = candidate_socket_paths(TargetPlatform::MacOs, &env);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/var/folders/aa/bb/T/org.keepassxc.KeePassXC.BrowserServer"),
                PathBuf::from("/var/folders/aa/bb/T/kpxc_server"),
                PathBuf::from("/tmp/org.keepassxc.KeePassXC.BrowserServer"),
            ]
        );
    }

    #[test]
    fn resolves_linux_native_and_flatpak_socket_candidates() {
        let env = SocketEnv {
            tmpdir: None,
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
        };
        let paths = candidate_socket_paths(TargetPlatform::Linux, &env);
        assert_eq!(
            paths,
            vec![
                PathBuf::from(
                    "/run/user/1000/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer"
                ),
                PathBuf::from(
                    "/run/user/1000/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer"
                ),
                PathBuf::from("/run/user/1000/org.keepassxc.KeePassXC.BrowserServer"),
                PathBuf::from("/run/user/1000/kpxc_server"),
                PathBuf::from("/tmp/org.keepassxc.KeePassXC.BrowserServer"),
                PathBuf::from("/tmp/kpxc_server"),
            ]
        );
    }

    #[tokio::test]
    async fn reports_unavailable_when_socket_missing() {
        let client = KeePassXcClient::with_socket_path(PathBuf::from(
            "/nonexistent/path/org.keepassxc.KeePassXC.BrowserServer",
        ));
        let status = client.status().await.expect("status returns Ok");
        assert!(matches!(status, VaultStatus::Unavailable { .. }));
    }

    #[tokio::test]
    async fn full_nacl_crypto_box_handshake_and_crud_flow() {
        let server = MockKeePassXcServer::start(MockVaultState {
            unlocked: false,
            ..MockVaultState::default()
        })
        .await;
        let profile_dir = tempfile::tempdir().expect("profile dir");
        let client = KeePassXcClient::with_socket_and_profile(
            server.socket_path.clone(),
            profile_dir.path().to_path_buf(),
        );

        // Initially locked
        assert_eq!(client.status().await.unwrap(), VaultStatus::Locked);

        // Unlock triggers triggerUnlock=true
        client.unlock().await.unwrap();
        assert!(matches!(
            client.status().await.unwrap(),
            VaultStatus::Unlocked { .. }
        ));
        assert_eq!(
            client.database_hash().await.unwrap(),
            "dbhash-deadbeef-01"
        );

        // Associate and verify 0600 persistence
        let assoc = client.associate().await.unwrap();
        assert_eq!(assoc.id, "rust-browser-vault");
        let assoc_file = profile_dir.path().join(KEEPASSXC_ASSOC_FILENAME);
        assert!(assoc_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&assoc_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload client from persisted profile_dir without calling associate again
        let reloaded = KeePassXcClient::with_socket_and_profile(
            server.socket_path.clone(),
            profile_dir.path().to_path_buf(),
        );
        assert!(reloaded.test_associate().await.unwrap());

        // match_logins strips secrets
        let origin = Url::parse("https://github.com/login").unwrap();
        let summaries = reloaded.match_logins(&origin).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].username, "octocat");
        assert!(summaries[0].has_totp);

        // Empty site maps KeePassXC errorCode 15 (NoLoginsFound) to empty Vec
        let empty_origin = Url::parse("https://empty.example/login").unwrap();
        assert!(reloaded.match_logins(&empty_origin).await.unwrap().is_empty());

        // get_secret returns password + live TOTP
        let secret = reloaded.get_secret(&summaries[0].id).await.unwrap();
        assert_eq!(secret.username, "octocat");
        assert_eq!(secret.password, "mock-test-password-only");
        assert_eq!(secret.totp_code.as_deref(), Some("492817"));

        // save_login stores new entry
        let saved_id = reloaded
            .save_login(NewLogin {
                origin: Url::parse("https://example.org/signin").unwrap(),
                submit_url: None,
                title: "Example".to_owned(),
                username: "alice".to_owned(),
                password: "saved-pw-value".to_owned(),
            })
            .await
            .unwrap();
        let after = reloaded.get_secret(&saved_id).await.unwrap();
        assert_eq!(after.username, "alice");
        assert_eq!(after.password, "saved-pw-value");

        // passkeys-register & passkeys-get
        let reg = reloaded
            .passkey_create(PasskeyCreateRequest {
                origin: origin.clone(),
                rp_id: "github.com".to_owned(),
                public_key_options_json: r#"{"publicKey":{"rp":{"id":"github.com","name":"GitHub"},"challenge":"AQID"}}"#
                    .to_owned(),
            })
            .await
            .unwrap();
        assert_eq!(reg.credential_id, "cred-kpxc-new-1");
        assert_eq!(server.state.lock().unwrap().registered_passkeys.len(), 1);
        assert_eq!(server.state.lock().unwrap().saved_logins.len(), 1);

        let assertion = reloaded
            .passkey_get(PasskeyGetRequest {
                origin,
                rp_id: "github.com".to_owned(),
                public_key_options_json: r#"{"rpId":"github.com","challenge":"AQID"}"#.to_owned(),
            })
            .await
            .unwrap();
        assert_eq!(assertion.credential_id, "cred-kpxc-1");
    }

    #[test]
    fn computes_totp_from_otpauth_uri_and_base32_secret() {
        let code = compute_totp_code(
            "otpauth://totp/Example:alice@example.org?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        )
        .expect("totp from otpauth");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));

        let code2 = compute_totp_code("JBSWY3DPEHPK3PXP").expect("totp from base32");
        assert_eq!(code2, code);
        assert_eq!(compute_totp_code("654321").as_deref(), Some("654321"));

        // KeePassXC boolean metadata flags must never be parsed as Base32 TOTP secrets.
        assert_eq!(compute_totp_code("true"), None);
        assert_eq!(compute_totp_code("TRUE"), None);
        assert_eq!(compute_totp_code("false"), None);
        assert_eq!(compute_totp_code("False"), None);
        assert_eq!(compute_totp_code(""), None);
    }

    #[tokio::test]
    async fn rejects_nacl_nonce_reflection_and_action_mismatch() {
        use tokio::net::UnixListener;

        fn bind_0600_socket(path: &Path) -> UnixListener {
            let l = UnixListener::bind(path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            l
        }

        // 1. Handshake nonce reflection must be rejected.
        let tmp = tempfile::tempdir().unwrap();
        let sock_reflect_hs = tmp.path().join("reflect_hs.sock");
        let listener = bind_0600_socket(&sock_reflect_hs);
        let h1 = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let hs_bytes = read_json_object_frame(&mut stream, &mut buf).await.unwrap();
            let hs: serde_json::Value = serde_json::from_slice(&hs_bytes).unwrap();
            let server_secret = BoxSecretKey::generate(&mut OsRng);
            let reply = serde_json::json!({
                "action": "change-public-keys",
                "publicKey": BASE64_STANDARD.encode(server_secret.public_key().as_bytes()),
                "nonce": hs["nonce"], // reflected client nonce!
                "success": "true",
            });
            stream.write_all(&serde_json::to_vec(&reply).unwrap()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client_hs = KeePassXcClient::with_socket_path(sock_reflect_hs);
        let err = client_hs.database_hash().await.unwrap_err();
        assert!(matches!(err, CredentialError::Protocol { .. }));
        h1.await.unwrap();

        // 2. Encrypted RPC nonce reflection must be rejected.
        let sock_reflect_rpc = tmp.path().join("reflect_rpc.sock");
        let listener2 = bind_0600_socket(&sock_reflect_rpc);
        let h2 = tokio::spawn(async move {
            let (mut stream, _) = listener2.accept().await.unwrap();
            let mut buf = Vec::new();
            let hs_bytes = read_json_object_frame(&mut stream, &mut buf).await.unwrap();
            let hs: serde_json::Value = serde_json::from_slice(&hs_bytes).unwrap();
            let client_pub = decode_box_public_key(hs["publicKey"].as_str().unwrap()).unwrap();
            let server_secret = BoxSecretKey::generate(&mut OsRng);
            let salsa = SalsaBox::new(&client_pub, &server_secret);
            let server_nonce = SalsaBox::generate_nonce(&mut OsRng);
            let reply = serde_json::json!({
                "action": "change-public-keys",
                "publicKey": BASE64_STANDARD.encode(server_secret.public_key().as_bytes()),
                "nonce": BASE64_STANDARD.encode(server_nonce.as_slice()),
                "success": "true",
            });
            stream.write_all(&serde_json::to_vec(&reply).unwrap()).await.unwrap();
            stream.flush().await.unwrap();

            let req_bytes = read_json_object_frame(&mut stream, &mut buf).await.unwrap();
            let env: EncryptedEnvelope = serde_json::from_slice(&req_bytes).unwrap();
            let ct = salsa
                .encrypt(
                    (&decode_nonce_24(&env.nonce).unwrap()).into(),
                    br#"{"action":"get-databasehash","hash":"abc","success":"true"}"#.as_slice(),
                )
                .unwrap();
            let out = serde_json::json!({
                "action": "get-databasehash",
                "message": BASE64_STANDARD.encode(ct),
                "nonce": env.nonce, // reflected request nonce!
            });
            stream.write_all(&serde_json::to_vec(&out).unwrap()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client_rpc = KeePassXcClient::with_socket_path(sock_reflect_rpc);
        let err2 = client_rpc.database_hash().await.unwrap_err();
        assert!(matches!(err2, CredentialError::Protocol { .. }));
        h2.await.unwrap();

        // 3. Response action mismatch must be rejected.
        let sock_mismatch = tmp.path().join("action_mismatch.sock");
        let listener3 = bind_0600_socket(&sock_mismatch);
        let h3 = tokio::spawn(async move {
            let (mut stream, _) = listener3.accept().await.unwrap();
            let mut buf = Vec::new();
            let hs_bytes = read_json_object_frame(&mut stream, &mut buf).await.unwrap();
            let hs: serde_json::Value = serde_json::from_slice(&hs_bytes).unwrap();
            let client_pub = decode_box_public_key(hs["publicKey"].as_str().unwrap()).unwrap();
            let server_secret = BoxSecretKey::generate(&mut OsRng);
            let salsa = SalsaBox::new(&client_pub, &server_secret);
            let server_nonce = SalsaBox::generate_nonce(&mut OsRng);
            let reply = serde_json::json!({
                "action": "change-public-keys",
                "publicKey": BASE64_STANDARD.encode(server_secret.public_key().as_bytes()),
                "nonce": BASE64_STANDARD.encode(server_nonce.as_slice()),
                "success": "true",
            });
            stream.write_all(&serde_json::to_vec(&reply).unwrap()).await.unwrap();
            stream.flush().await.unwrap();

            let _req_bytes = read_json_object_frame(&mut stream, &mut buf).await.unwrap();
            let resp_nonce = SalsaBox::generate_nonce(&mut OsRng);
            let ct = salsa
                .encrypt(
                    &resp_nonce,
                    br#"{"action":"get-logins","hash":"abc","success":"true"}"#.as_slice(),
                )
                .unwrap();
            let out = serde_json::json!({
                "action": "get-logins", // mismatched action!
                "message": BASE64_STANDARD.encode(ct),
                "nonce": BASE64_STANDARD.encode(resp_nonce.as_slice()),
            });
            stream.write_all(&serde_json::to_vec(&out).unwrap()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client_mismatch = KeePassXcClient::with_socket_path(sock_mismatch);
        let err3 = client_mismatch.database_hash().await.unwrap_err();
        assert!(matches!(err3, CredentialError::Protocol { .. }));
        h3.await.unwrap();
    }

    #[tokio::test]
    async fn get_secret_does_not_treat_totp_true_flag_as_code_when_get_totp_unavailable() {
        let mut state = MockVaultState::default();
        // Remove pre-populated TOTP token so get-totp returns NoLoginsFound,
        // while entry.totp remains the boolean flag "true".
        state.totp_codes.clear();
        let server = MockKeePassXcServer::start(state).await;
        let dir = tempfile::tempdir().unwrap();
        let client = KeePassXcClient::with_socket_and_profile(
            server.socket_path.clone(),
            dir.path().to_path_buf(),
        );
        client.associate().await.unwrap();
        let origin = Url::parse("https://github.com/login").unwrap();
        let summaries = client.match_logins(&origin).await.unwrap();
        assert!(summaries[0].has_totp);
        let secret = client.get_secret(&summaries[0].id).await.unwrap();
        assert_eq!(secret.totp_code, None);
        // Verify Debug redacts secrets.
        assert!(!format!("{secret:?}").contains("mock-test-password-only"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlink_and_world_accessible_keepassxc_sockets() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let perm_sock = tmp.path().join("world_readable.sock");
        let _l = UnixListener::bind(&perm_sock).unwrap();
        std::fs::set_permissions(&perm_sock, std::fs::Permissions::from_mode(0o644)).unwrap();

        let client_perm = KeePassXcClient::with_socket_path(perm_sock.clone());
        let err = client_perm.database_hash().await.unwrap_err();
        assert!(matches!(err, CredentialError::VaultUnavailable(_)));

        // Even a symlink pointing to a 0600 socket must be rejected (lstat check).
        std::fs::set_permissions(&perm_sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link_path = tmp.path().join("symlink.sock");
        std::os::unix::fs::symlink(&perm_sock, &link_path).unwrap();
        let client_link = KeePassXcClient::with_socket_path(link_path);
        let err_link = client_link.database_hash().await.unwrap_err();
        assert!(matches!(err_link, CredentialError::VaultUnavailable(_)));
    }
}
