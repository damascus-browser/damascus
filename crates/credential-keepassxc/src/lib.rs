//! Pluggable `CredentialProvider` trait and direct KeePassXC Desktop Unix-socket
//! protocol integration (`credential-keepassxc`).
//!
//! Implements ADR 0003: zero browser extensions required, supporting logins,
//! TOTP, and native Passkeys (`passkeys-register` / `passkeys-get`) on macOS
//! and Linux.

pub mod client;
pub mod protocol;
pub mod provider;
pub mod webauthn;

pub use client::{
    KEEPASSXC_ASSOC_FILENAME, KEEPASSXC_LEGACY_SOCKET_NAME, KEEPASSXC_SOCKET_NAME,
    KeePassXcClient, SocketEnv, TargetPlatform, candidate_socket_paths, compute_totp_code,
    discover_socket_path,
};
pub use protocol::{
    AssociateResponse, AssociationKey, ChangePublicKeysResponse, EncryptedEnvelope,
    GetDatabaseHashResponse, GetLoginsResponse, GetTotpResponse, KeePassXcErrorCode,
    KeePassXcErrorFields, KeePassXcRequest, LoginEntryDto, PasskeysGetResponse,
    PasskeysRegisterResponse, ServerResponseEnvelope, SetLoginResponse, TestAssociateResponse,
};
pub use provider::{
    CredentialError, CredentialProvider, EntryId, LoginSecret, LoginSummary, NewLogin,
    PasskeyAssertion, PasskeyAttestation, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};
#[cfg(target_os = "macos")]
pub use webauthn::LacontextUvGate;
#[cfg(not(target_os = "macos"))]
pub use webauthn::PolkitUvGate;
pub use webauthn::{
    Fido2HardwareClient, FilePasskeyStore, MockUvGate, PLATFORM_PASSKEYS_DB_FILENAME,
    UserVerificationGate, UserVerificationOutcome, VerificationMethod, WebAuthnRouter,
    default_platform_uv_gate,
};
