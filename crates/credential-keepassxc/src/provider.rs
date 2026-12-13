//! Pluggable [`CredentialProvider`] trait and shared credential/Passkey types.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Opaque backend-specific identifier for a stored credential entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntryId(pub String);

/// Connection and lock state of a [`CredentialProvider`] vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    /// Vault is reachable and unlocked for credential operations.
    Unlocked { vault_name: Option<String> },
    /// Vault is reachable but currently locked.
    Locked,
    /// Vault daemon or backing store cannot be reached.
    Unavailable { reason: String },
}

/// Non-secret metadata shown in the native GPUI autofill popover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSummary {
    pub id: EntryId,
    pub title: String,
    pub username: String,
    pub origin: Url,
    pub has_totp: bool,
    pub has_passkey: bool,
}

/// Decrypted secret material fetched only upon explicit user confirmation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginSecret {
    pub id: EntryId,
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for LoginSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginSecret")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "totp_code",
                &self.totp_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Payload for saving a new login entry into the vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewLogin {
    pub origin: Url,
    pub submit_url: Option<Url>,
    pub title: String,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for NewLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewLogin")
            .field("origin", &self.origin)
            .field("submit_url", &self.submit_url)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Request to create a WebAuthn / Passkey credential (`navigator.credentials.create`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreateRequest {
    pub origin: Url,
    pub rp_id: String,
    /// Serialized `PublicKeyCredentialCreationOptions` JSON.
    pub public_key_options_json: String,
}

/// Attestation returned after creating a Passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAttestation {
    pub credential_id: String,
    /// Serialized `PublicKeyCredential` attestation response JSON.
    pub response_json: String,
}

/// Request to authenticate with a Passkey (`navigator.credentials.get`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyGetRequest {
    pub origin: Url,
    pub rp_id: String,
    /// Serialized `PublicKeyCredentialRequestOptions` JSON.
    pub public_key_options_json: String,
}

/// Signed WebAuthn assertion returned by the authenticator/vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertion {
    pub credential_id: String,
    /// Serialized `PublicKeyCredential` assertion response JSON.
    pub response_json: String,
}

/// Errors returned by [`CredentialProvider`] implementations.
#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("credential vault unavailable: {0}")]
    VaultUnavailable(String),
    #[error("credential vault is locked")]
    VaultLocked,
    #[error("browser is not associated with the vault")]
    NotAssociated,
    #[error("user cancelled credential request")]
    UserCancelled,
    #[error("invalid credential origin: {0}")]
    InvalidOrigin(String),
    #[error("vault protocol error (code {code:?}): {message}")]
    Protocol {
        code: Option<u32>,
        message: String,
    },
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}

/// Pluggable async backend contract for open-source password & Passkey vaults
/// (KeePassXC Desktop, Direct KDBX4, Bitwarden/Vaultwarden, Unix `pass`/`passage`).
#[async_trait]
pub trait CredentialProvider: Send + Sync {
    /// Checks whether the vault is reachable and unlocked.
    async fn status(&self) -> Result<VaultStatus, CredentialError>;

    /// Triggers an interactive unlock flow (e.g., KeePassXC prompt or OS biometrics).
    async fn unlock(&self) -> Result<(), CredentialError>;

    /// Lists matching non-secret login summaries for `origin`.
    async fn match_logins(&self, origin: &Url) -> Result<Vec<LoginSummary>, CredentialError>;

    /// Fetches decrypted secret material (password + optional TOTP) for `id`.
    async fn get_secret(&self, id: &EntryId) -> Result<LoginSecret, CredentialError>;

    /// Saves a new login credential to the vault.
    async fn save_login(&self, entry: NewLogin) -> Result<EntryId, CredentialError>;

    /// Registers a new WebAuthn Passkey in the vault.
    async fn passkey_create(
        &self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyAttestation, CredentialError>;

    /// Produces a WebAuthn Passkey assertion signed by the vault.
    async fn passkey_get(&self, req: PasskeyGetRequest)
    -> Result<PasskeyAssertion, CredentialError>;
}
