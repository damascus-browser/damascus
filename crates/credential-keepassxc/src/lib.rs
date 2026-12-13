//! Pluggable `CredentialProvider` trait and direct KeePassXC Desktop Unix-socket
//! protocol integration (`credential-keepassxc`).
//!
//! Implements ADR 0003: zero browser extensions required, supporting logins,
//! TOTP, and native Passkeys (`passkeys-register` / `passkeys-get`) on macOS
//! and Linux.

pub mod client;
pub mod protocol;
pub mod provider;

pub use client::{KeePassXcClient, SocketEnv, TargetPlatform, candidate_socket_paths};
pub use protocol::{
    AssociationKey, EncryptedEnvelope, GetLoginsResponse, GetTotpResponse, KeePassXcErrorCode,
    KeePassXcRequest, LoginEntryDto, PasskeysGetResponse, PasskeysRegisterResponse,
};
pub use provider::{
    CredentialError, CredentialProvider, EntryId, LoginSecret, LoginSummary, NewLogin,
    PasskeyAssertion, PasskeyAttestation, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};
