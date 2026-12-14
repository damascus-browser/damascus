//! Typed errors for the isolated `cdm-host` runtime, ClearKey engine, Widevine ABI loader,
//! and sandboxed IPC daemon.

use std::path::PathBuf;
use thiserror::Error;

/// Result alias for `cdm-host` operations.
pub type CdmResult<T> = Result<T, CdmError>;

/// Fail-closed error taxonomy for Content Decryption Module hosting.
#[derive(Debug, Error)]
pub enum CdmError {
    #[error("unsupported key system: {0}")]
    UnsupportedKeySystem(String),

    #[error("invalid EME initialization data: {0}")]
    InvalidInitData(String),

    #[error("invalid ClearKey JWK license payload: {0}")]
    InvalidJwk(String),

    #[error("CDM session not found: {0}")]
    SessionNotFound(String),

    #[error("CDM session is already closed: {0}")]
    SessionClosed(String),

    #[error("decryption key not found in session for key_id={key_id_hex}")]
    KeyNotFound { key_id_hex: String },

    #[error("invalid IV length: expected {expected}, got {actual} bytes")]
    InvalidIvLength {
        expected: &'static str,
        actual: usize,
    },

    #[error("invalid CENC subsample layout: {0}")]
    InvalidSubsampleLayout(String),

    #[error("sample decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("CDM module not installed for key system '{key_system}' (searched: {searched_paths:?})")]
    ModuleNotInstalled {
        key_system: String,
        searched_paths: Vec<PathBuf>,
    },

    #[error("unsafe CDM module path '{}': {reason}", path.display())]
    UnsafeModulePath { path: PathBuf, reason: String },

    #[error("failed to dynamically load CDM module '{}': {detail}", path.display())]
    ModuleLoadFailed { path: PathBuf, detail: String },

    #[error("CDM module '{}' is missing required C ABI symbol '{symbol}'", path.display())]
    MissingCdmSymbol {
        path: PathBuf,
        symbol: &'static str,
    },

    #[error("CDM module '{}' does not support requested interface version {requested}", path.display())]
    IncompatibleCdmInterface { path: PathBuf, requested: i32 },

    #[error("IPC frame exceeds maximum allowed size ({size} > {max} bytes)")]
    PayloadTooLarge { size: usize, max: usize },

    #[error("CDM IPC error: {0}")]
    Ipc(String),

    #[error("CDM sandbox enforcement failed: {0}")]
    Sandbox(String),

    #[error("unauthorized CDM control operation: {0}")]
    Unauthorized(String),
}

impl CdmError {
    /// Stable machine-readable error code returned across the IPC boundary.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedKeySystem(_) => "UNSUPPORTED_KEY_SYSTEM",
            Self::InvalidInitData(_) => "INVALID_INIT_DATA",
            Self::InvalidJwk(_) => "INVALID_JWK",
            Self::SessionNotFound(_) => "SESSION_NOT_FOUND",
            Self::SessionClosed(_) => "SESSION_CLOSED",
            Self::KeyNotFound { .. } => "KEY_NOT_FOUND",
            Self::InvalidIvLength { .. } => "INVALID_IV_LENGTH",
            Self::InvalidSubsampleLayout(_) => "INVALID_SUBSAMPLE_LAYOUT",
            Self::DecryptionFailed(_) => "DECRYPTION_FAILED",
            Self::ModuleNotInstalled { .. } => "MODULE_NOT_INSTALLED",
            Self::UnsafeModulePath { .. } => "UNSAFE_MODULE_PATH",
            Self::ModuleLoadFailed { .. } => "MODULE_LOAD_FAILED",
            Self::MissingCdmSymbol { .. } => "MISSING_CDM_SYMBOL",
            Self::IncompatibleCdmInterface { .. } => "INCOMPATIBLE_CDM_INTERFACE",
            Self::PayloadTooLarge { .. } => "PAYLOAD_TOO_LARGE",
            Self::Ipc(_) => "IPC_ERROR",
            Self::Sandbox(_) => "SANDBOX_ERROR",
            Self::Unauthorized(_) => "UNAUTHORIZED",
        }
    }
}
