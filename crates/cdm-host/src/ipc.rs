//! Sandboxed Unix-socket IPC daemon contract for out-of-process CDM hosting.
//!
//! # Security Invariants
//! - **Zero Network Access (macOS & Linux):** `cdm-host` activates
//!   `browser_ipc::sandbox::apply_renderer_sandbox_with_options` with
//!   [`SandboxOptions::zero_network()`] (`proxy_port = None`, `devtools_port = None`,
//!   `container_dir = None`). All EME license HTTP/HTTPS exchange happens exclusively in page JS
//!   via `PrivacyBroker` in the renderer — never inside `cdm-host`.
//! - **`0700` Parent Directory & `0600` Unix Socket:** Pre-existing loose parent directories are
//!   rejected fail-closed (never silently `chmod`ed); stale sockets are unlinked only when owned by
//!   the current effective UID; bound sockets are restricted to `0600`.
//! - **Peer-UID Verification:** Every accepted client connection is verified via `getpeereid`
//!   (macOS/BSD) or `SO_PEERCRED` (Linux) against `geteuid()`.
//! - **Per-Client Session Isolation & Bounded Concurrency:** Each client connection gets its own
//!   isolated [`ClearKeyCdm`] session table under a bounded concurrency semaphore
//!   ([`MAX_CONCURRENT_CLIENTS`]). A malformed frame closes only the offending client connection
//!   without crashing or exiting the daemon.
//! - **Authenticated Shutdown:** Remote `Shutdown` requires the per-launch parent-only control
//!   token checked in constant time.
//! - **Honest Sandbox Telemetry:** `Capabilities.network_isolated` reflects the actual runtime
//!   sandbox enforcement state (`sandbox_enforced`), never a hardcoded constant.

use crate::clearkey::{
    CLEARKEY_KEY_SYSTEM, ClearKeyCdm, InitDataType, KeyStatus, SessionType, SubsampleEntry,
    WIDEVINE_KEY_SYSTEM, key_id_to_hex,
};
use crate::error::{CdmError, CdmResult};
use crate::widevine_abi::{
    CDM_INTERFACE_VERSION_10, CDM_INTERFACE_VERSION_11, WidevineProbeReport,
    default_widevine_search_paths, probe_installed_widevine,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use browser_ipc::sandbox::{SandboxConfig, SandboxOptions, apply_renderer_sandbox_with_options};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use uuid::Uuid;

/// 4-byte binary framing magic (`CDM1`) prefixed to every IPC packet.
pub const IPC_FRAME_MAGIC: [u8; 4] = *b"CDM1";

/// Hard upper bound for a single framed IPC message (`16 MiB`, sufficient for 4K IDR samples).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of simultaneous client connections handled by [`CdmIpcServer`].
pub const MAX_CONCURRENT_CLIENTS: usize = 32;

/// Builds a strictly zero-network, zero-write [`SandboxConfig`] for the `cdm-host` process.
///
/// If a verified Widevine module path is supplied, only its binary (read-only) is added to
/// `extra_read_paths`. Neither `proxy_port`, `devtools_port`, nor `container_dir` is ever set.
#[must_use]
pub fn build_cdm_sandbox_config(widevine_module_path: Option<&Path>) -> SandboxConfig {
    let mut extra_read_paths = Vec::new();
    if let Some(module_path) = widevine_module_path {
        extra_read_paths.push(module_path.to_path_buf());
    }
    SandboxConfig {
        container_dir: None,
        proxy_port: None,
        devtools_port: None,
        extra_read_paths,
    }
}

/// Activates OS-level zero-network sandboxing (`Seatbelt` on macOS, `Landlock + seccomp` on Linux)
/// for the current `cdm-host` process via
/// [`browser_ipc::sandbox::apply_renderer_sandbox_with_options`] with
/// [`SandboxOptions::zero_network()`].
pub fn apply_cdm_sandbox(widevine_module_path: Option<&Path>) -> CdmResult<()> {
    let cfg = build_cdm_sandbox_config(widevine_module_path);
    apply_renderer_sandbox_with_options(&cfg, SandboxOptions::zero_network())
        .map_err(|err| CdmError::Sandbox(err.to_string()))
}

/// Capability descriptor reported by [`CdmRequest::QueryCapabilities`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySystemCapability {
    pub key_system: String,
    pub installed: bool,
    pub version: Option<String>,
    pub cdm_interfaces: Vec<i32>,
    pub decryption_schemes: Vec<String>,
    pub vmp_available: bool,
    pub status_code: Option<String>,
}

/// Serializable `(key_id, MediaKeyStatus)` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStatusEntry {
    pub key_id_hex: String,
    pub status: KeyStatus,
}

/// Requests sent from the renderer / shell to the isolated `cdm-host` process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CdmRequest {
    QueryCapabilities,
    CreateSession {
        key_system: String,
        #[serde(default)]
        session_type: SessionType,
        init_data_type: InitDataType,
        init_data_b64: String,
    },
    UpdateSession {
        session_id: String,
        response_b64: String,
    },
    DecryptSample {
        session_id: String,
        key_id_b64: String,
        iv_b64: String,
        ciphertext_b64: String,
        #[serde(default)]
        subsamples: Vec<SubsampleEntry>,
    },
    CloseSession {
        session_id: String,
    },
    Shutdown {
        #[serde(default)]
        control_token: Option<String>,
    },
}

/// Responses returned by the isolated `cdm-host` process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CdmResponse {
    Capabilities {
        key_systems: Vec<KeySystemCapability>,
        sandbox_enforced: bool,
        network_isolated: bool,
    },
    SessionCreated {
        session_id: String,
        license_request_b64: String,
        key_ids_hex: Vec<String>,
    },
    SessionUpdated {
        session_id: String,
        key_statuses: Vec<KeyStatusEntry>,
    },
    SampleDecrypted {
        plaintext_b64: String,
    },
    SessionClosed {
        session_id: String,
    },
    ShutdownAck,
    Error {
        code: String,
        message: String,
    },
}

/// Constant-time byte comparison for shutdown control token validation.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Immutable server-wide configuration cloned into each isolated per-client [`CdmService`].
#[derive(Clone, Debug)]
struct SharedServerConfig {
    widevine_probe: Option<WidevineProbeReport>,
    widevine_search_paths: Vec<PathBuf>,
    sandbox_enforced: bool,
    shutdown_token: Option<String>,
}

/// Stateful per-client CDM request dispatcher combining an isolated [`ClearKeyCdm`] session
/// table with server capability metadata.
pub struct CdmService {
    clearkey: ClearKeyCdm,
    widevine_probe: Option<WidevineProbeReport>,
    widevine_search_paths: Vec<PathBuf>,
    sandbox_enforced: bool,
    shutdown_token: Option<String>,
}

impl CdmService {
    /// Creates a service with explicit Widevine search paths (failing closed if absent).
    #[must_use]
    pub fn new(widevine_search_paths: Vec<PathBuf>, sandbox_enforced: bool) -> Self {
        let widevine_probe = probe_installed_widevine(&widevine_search_paths).ok();
        Self {
            clearkey: ClearKeyCdm::new(),
            widevine_probe,
            widevine_search_paths,
            sandbox_enforced,
            shutdown_token: None,
        }
    }

    /// Creates a service using Damascus's default opt-in Widevine search locations.
    #[must_use]
    pub fn with_default_paths(sandbox_enforced: bool) -> Self {
        Self::new(default_widevine_search_paths(), sandbox_enforced)
    }

    fn from_shared(cfg: &SharedServerConfig) -> Self {
        Self {
            clearkey: ClearKeyCdm::new(),
            widevine_probe: cfg.widevine_probe.clone(),
            widevine_search_paths: cfg.widevine_search_paths.clone(),
            sandbox_enforced: cfg.sandbox_enforced,
            shutdown_token: cfg.shutdown_token.clone(),
        }
    }

    fn to_shared(&self, shutdown_token: String) -> SharedServerConfig {
        SharedServerConfig {
            widevine_probe: self.widevine_probe.clone(),
            widevine_search_paths: self.widevine_search_paths.clone(),
            sandbox_enforced: self.sandbox_enforced,
            shutdown_token: Some(shutdown_token),
        }
    }

    /// Returns whether OS sandboxing was activated for this service.
    #[must_use]
    pub const fn sandbox_enforced(&self) -> bool {
        self.sandbox_enforced
    }

    /// Marks the service as sandbox-enforced once `apply_cdm_sandbox` succeeds.
    pub fn set_sandbox_enforced(&mut self, enforced: bool) {
        self.sandbox_enforced = enforced;
    }

    /// Sets the parent-only control token required to authorize [`CdmRequest::Shutdown`].
    pub fn set_shutdown_token(&mut self, token: Option<String>) {
        self.shutdown_token = token;
    }

    /// Processes a single [`CdmRequest`] and returns a typed [`CdmResponse`] plus a flag
    /// indicating whether the daemon should gracefully shut down after sending the reply.
    pub fn handle_request(&mut self, req: CdmRequest) -> (CdmResponse, bool) {
        match req {
            CdmRequest::Shutdown { control_token } => {
                let authorized = match (&self.shutdown_token, control_token.as_deref()) {
                    (Some(expected), Some(supplied)) if !expected.is_empty() => {
                        constant_time_eq(expected.as_bytes(), supplied.as_bytes())
                    }
                    _ => false,
                };
                if !authorized {
                    let err = CdmError::Unauthorized(
                        "remote shutdown requires the parent-only control token".to_owned(),
                    );
                    return (
                        CdmResponse::Error {
                            code: err.code().to_owned(),
                            message: err.to_string(),
                        },
                        false,
                    );
                }
                self.clearkey.clear_all_sessions();
                (CdmResponse::ShutdownAck, true)
            }
            other => match self.dispatch(other) {
                Ok(resp) => (resp, false),
                Err(err) => (
                    CdmResponse::Error {
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    },
                    false,
                ),
            },
        }
    }

    fn dispatch(&mut self, req: CdmRequest) -> CdmResult<CdmResponse> {
        match req {
            CdmRequest::QueryCapabilities => {
                let clearkey_cap = KeySystemCapability {
                    key_system: CLEARKEY_KEY_SYSTEM.to_owned(),
                    installed: true,
                    version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                    cdm_interfaces: vec![],
                    decryption_schemes: vec!["cenc".to_owned()],
                    vmp_available: false,
                    status_code: None,
                };
                let widevine_cap = if let Some(report) = &self.widevine_probe {
                    KeySystemCapability {
                        key_system: WIDEVINE_KEY_SYSTEM.to_owned(),
                        installed: true,
                        version: Some(report.version.clone()),
                        cdm_interfaces: report.supported_interfaces.clone(),
                        decryption_schemes: vec!["cenc".to_owned(), "cbcs".to_owned()],
                        vmp_available: report.has_vmp_verify_host,
                        status_code: None,
                    }
                } else {
                    KeySystemCapability {
                        key_system: WIDEVINE_KEY_SYSTEM.to_owned(),
                        installed: false,
                        version: None,
                        cdm_interfaces: vec![CDM_INTERFACE_VERSION_11, CDM_INTERFACE_VERSION_10],
                        decryption_schemes: vec!["cenc".to_owned(), "cbcs".to_owned()],
                        vmp_available: false,
                        status_code: Some("MODULE_NOT_INSTALLED".to_owned()),
                    }
                };
                Ok(CdmResponse::Capabilities {
                    key_systems: vec![clearkey_cap, widevine_cap],
                    sandbox_enforced: self.sandbox_enforced,
                    // Honest telemetry: zero-network isolation is only guaranteed once the OS
                    // zero-network sandbox has actually been enforced on this process.
                    network_isolated: self.sandbox_enforced,
                })
            }
            CdmRequest::CreateSession {
                key_system,
                session_type,
                init_data_type,
                init_data_b64,
            } => {
                if key_system == CLEARKEY_KEY_SYSTEM {
                    let init_data = B64_STD.decode(&init_data_b64).map_err(|err| {
                        CdmError::InvalidInitData(format!("invalid base64 init_data: {err}"))
                    })?;
                    let created =
                        self.clearkey
                            .create_session(session_type, init_data_type, &init_data)?;
                    return Ok(CdmResponse::SessionCreated {
                        session_id: created.session_id,
                        license_request_b64: B64_STD.encode(&created.license_request_json),
                        key_ids_hex: created.key_ids.iter().map(key_id_to_hex).collect(),
                    });
                }

                if key_system == WIDEVINE_KEY_SYSTEM {
                    if self.widevine_probe.is_none() {
                        return Err(CdmError::ModuleNotInstalled {
                            key_system,
                            searched_paths: self.widevine_search_paths.clone(),
                        });
                    }
                    return Err(CdmError::IncompatibleCdmInterface {
                        path: self
                            .widevine_probe
                            .as_ref()
                            .map(|r| r.path.clone())
                            .unwrap_or_default(),
                        requested: CDM_INTERFACE_VERSION_11,
                    });
                }

                Err(CdmError::UnsupportedKeySystem(key_system))
            }
            CdmRequest::UpdateSession {
                session_id,
                response_b64,
            } => {
                let raw = B64_STD.decode(&response_b64).map_err(|err| {
                    CdmError::InvalidJwk(format!("invalid base64 response: {err}"))
                })?;
                let statuses = self.clearkey.update_session(&session_id, &raw)?;
                Ok(CdmResponse::SessionUpdated {
                    session_id,
                    key_statuses: statuses
                        .into_iter()
                        .map(|(kid, status)| KeyStatusEntry {
                            key_id_hex: key_id_to_hex(&kid),
                            status,
                        })
                        .collect(),
                })
            }
            CdmRequest::DecryptSample {
                session_id,
                key_id_b64,
                iv_b64,
                ciphertext_b64,
                subsamples,
            } => {
                let key_id_vec = B64_STD.decode(&key_id_b64).map_err(|err| {
                    CdmError::DecryptionFailed(format!("invalid base64 key_id: {err}"))
                })?;
                let key_id: [u8; 16] = key_id_vec.try_into().map_err(|v: Vec<u8>| {
                    CdmError::DecryptionFailed(format!(
                        "key_id must be exactly 16 bytes, got {}",
                        v.len()
                    ))
                })?;
                let iv = B64_STD.decode(&iv_b64).map_err(|err| {
                    CdmError::DecryptionFailed(format!("invalid base64 iv: {err}"))
                })?;
                let ciphertext = B64_STD.decode(&ciphertext_b64).map_err(|err| {
                    CdmError::DecryptionFailed(format!("invalid base64 ciphertext: {err}"))
                })?;
                let plaintext = self.clearkey.decrypt_sample(
                    &session_id,
                    &key_id,
                    &iv,
                    &ciphertext,
                    &subsamples,
                )?;
                Ok(CdmResponse::SampleDecrypted {
                    plaintext_b64: B64_STD.encode(&plaintext),
                })
            }
            CdmRequest::CloseSession { session_id } => {
                self.clearkey.close_session(&session_id)?;
                Ok(CdmResponse::SessionClosed { session_id })
            }
            CdmRequest::Shutdown { .. } => Ok(CdmResponse::ShutdownAck),
        }
    }
}

/// Writes a framed (`b"CDM1"` + `u32` BE length + JSON body) IPC message.
pub async fn write_framed_message<W, T>(writer: &mut W, msg: &T) -> CdmResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)
        .map_err(|err| CdmError::Ipc(format!("failed to serialize IPC message: {err}")))?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CdmError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }

    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&IPC_FRAME_MAGIC);
    header[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer
        .write_all(&header)
        .await
        .map_err(|err| CdmError::Ipc(format!("failed to write IPC frame header: {err}")))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|err| CdmError::Ipc(format!("failed to write IPC frame body: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| CdmError::Ipc(format!("failed to flush IPC stream: {err}")))?;
    Ok(())
}

/// Reads a framed (`b"CDM1"` + `u32` BE length + JSON body) IPC message.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_framed_message<R, T>(reader: &mut R) -> CdmResult<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut header = [0u8; 8];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => {
            return Err(CdmError::Ipc(format!(
                "failed to read IPC frame header: {err}"
            )));
        }
    }

    if header[..4] != IPC_FRAME_MAGIC {
        return Err(CdmError::Ipc(format!(
            "invalid IPC frame magic: {:?}",
            &header[..4]
        )));
    }

    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(CdmError::PayloadTooLarge {
            size: len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }

    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|err| CdmError::Ipc(format!("failed to read IPC frame body: {err}")))?;
    let parsed = serde_json::from_slice(&body)
        .map_err(|err| CdmError::Ipc(format!("failed to decode IPC JSON payload: {err}")))?;
    Ok(Some(parsed))
}

/// Verifies that the peer connected to a Unix domain socket runs as the current effective UID.
#[cfg(unix)]
pub fn verify_peer_is_same_user(stream: &UnixStream) -> CdmResult<()> {
    let peer = peer_uid(stream)?;
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if peer != euid {
        return Err(CdmError::Unauthorized(format!(
            "cdm-host peer UID {peer} does not match current UID {euid}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> CdmResult<libc::uid_t> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred`/`len` are valid out pointers sized for `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(CdmError::Ipc(format!(
            "SO_PEERCRED failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(cred.uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn peer_uid(stream: &UnixStream) -> CdmResult<libc::uid_t> {
    use std::os::fd::AsRawFd;
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `uid`/`gid` are valid out pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(CdmError::Ipc(format!(
            "getpeereid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(uid)
}

/// Validates (or creates with `0700`) the socket parent directory without ever `chmod`ing a
/// pre-existing loose directory, and verifies any stale socket is owned by the current UID.
#[cfg(unix)]
fn prepare_secure_socket_path(socket_path: &Path) -> CdmResult<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CdmError::Ipc(format!(
                "CDM socket path '{}' must have an explicit parent directory",
                socket_path.display()
            ))
        })?;

    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|err| {
            CdmError::Ipc(format!(
                "failed to create socket parent dir '{}': {err}",
                parent.display()
            ))
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
            |err| {
                CdmError::Ipc(format!(
                    "failed to chmod 0700 newly created socket parent dir '{}': {err}",
                    parent.display()
                ))
            },
        )?;
    }

    let parent_meta = std::fs::symlink_metadata(parent).map_err(|err| {
        CdmError::Ipc(format!(
            "failed to stat socket parent dir '{}': {err}",
            parent.display()
        ))
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(CdmError::Ipc(format!(
            "CDM socket parent '{}' must be a real directory (not a symlink)",
            parent.display()
        )));
    }
    if parent_meta.uid() != euid {
        return Err(CdmError::Ipc(format!(
            "CDM socket parent '{}' is owned by UID {}, expected {}",
            parent.display(),
            parent_meta.uid(),
            euid
        )));
    }
    // Fail closed on loose pre-existing directories; NEVER silently chmod an existing dir
    // (which could unexpectedly mutate `$HOME` or `/tmp`).
    if parent_meta.mode() & 0o077 != 0 {
        return Err(CdmError::Ipc(format!(
            "CDM socket parent '{}' has overly permissive mode {:04o}; expected 0700 (group/other bits must be 0)",
            parent.display(),
            parent_meta.mode() & 0o7777
        )));
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != euid {
                return Err(CdmError::Ipc(format!(
                    "refusing to unlink '{}': not a Unix socket owned by current UID {}",
                    socket_path.display(),
                    euid
                )));
            }
            std::fs::remove_file(socket_path).map_err(|err| {
                CdmError::Ipc(format!(
                    "failed to remove stale CDM socket '{}': {err}",
                    socket_path.display()
                ))
            })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CdmError::Ipc(format!(
                "failed to stat CDM socket path '{}': {err}",
                socket_path.display()
            )));
        }
    }

    Ok(())
}

/// Unix-domain-socket IPC server hosting isolated per-client [`CdmService`] instances on a
/// `0600` socket inside a `0700` directory.
pub struct CdmIpcServer {
    socket_path: PathBuf,
    listener: UnixListener,
    shared: SharedServerConfig,
    shutdown_token: String,
    max_clients: usize,
}

impl CdmIpcServer {
    /// Binds a `0600` Unix domain socket at `socket_path` inside a `0700` directory, generating a
    /// fresh random per-launch shutdown control token.
    pub fn bind(socket_path: impl AsRef<Path>, service: CdmService) -> CdmResult<Self> {
        let token = Uuid::new_v4().to_string();
        Self::bind_with_shutdown_token(socket_path, service, token)
    }

    /// Binds a `0600` Unix domain socket at `socket_path` with an explicit parent-only
    /// `shutdown_token`.
    pub fn bind_with_shutdown_token(
        socket_path: impl AsRef<Path>,
        service: CdmService,
        shutdown_token: String,
    ) -> CdmResult<Self> {
        if shutdown_token.is_empty() {
            return Err(CdmError::Ipc(
                "cdm-host shutdown control token must not be empty".to_owned(),
            ));
        }

        let socket_path = socket_path.as_ref().to_path_buf();
        #[cfg(unix)]
        prepare_secure_socket_path(&socket_path)?;

        let listener = UnixListener::bind(&socket_path).map_err(|err| {
            CdmError::Ipc(format!(
                "failed to bind CDM Unix socket '{}': {err}",
                socket_path.display()
            ))
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    CdmError::Ipc(format!(
                        "failed to chmod 0600 CDM socket '{}': {err}",
                        socket_path.display()
                    ))
                })?;
        }

        let shared = service.to_shared(shutdown_token.clone());
        Ok(Self {
            socket_path,
            listener,
            shared,
            shutdown_token,
            max_clients: MAX_CONCURRENT_CLIENTS,
        })
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the per-launch parent-only control token required to authorize `Shutdown`.
    #[must_use]
    pub fn shutdown_token(&self) -> &str {
        &self.shutdown_token
    }

    /// Activates the zero-network OS sandbox on the current process **after** socket bind.
    pub fn activate_sandbox(&mut self, widevine_module_path: Option<&Path>) -> CdmResult<()> {
        apply_cdm_sandbox(widevine_module_path)?;
        self.shared.sandbox_enforced = true;
        Ok(())
    }

    /// Runs the bounded-concurrency accept loop until an authorized `Shutdown` request arrives.
    ///
    /// - Each accepted connection is checked with `verify_peer_is_same_user`.
    /// - Each client receives its own isolated [`CdmService`] (sessions are never shared across
    ///   clients).
    /// - Malformed frames or I/O errors close only the offending client connection; the daemon
    ///   remains alive for all other clients.
    pub async fn run_until_shutdown(self) -> CdmResult<()> {
        let shared = Arc::new(self.shared.clone());
        let permits = Arc::new(Semaphore::new(self.max_clients));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        loop {
            let permit = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                acquired = Arc::clone(&permits).acquire_owned() => {
                    match acquired {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                }
            };

            let accept_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        drop(permit);
                        break;
                    }
                    continue;
                }
                res = self.listener.accept() => res,
            };

            let (mut stream, _addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!("cdm-host UnixListener::accept error (continuing): {err}");
                    drop(permit);
                    continue;
                }
            };

            #[cfg(unix)]
            if let Err(err) = verify_peer_is_same_user(&stream) {
                tracing::warn!("rejecting cdm-host client failed peer-UID check: {err}");
                drop(permit);
                continue;
            }

            let client_shared = Arc::clone(&shared);
            let client_shutdown_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let mut service = CdmService::from_shared(&client_shared);
                loop {
                    match read_framed_message::<_, CdmRequest>(&mut stream).await {
                        Ok(Some(req)) => {
                            let (resp, should_shutdown) = service.handle_request(req);
                            if let Err(err) = write_framed_message(&mut stream, &resp).await {
                                tracing::warn!("cdm-host client write error (closing client): {err}");
                                break;
                            }
                            if should_shutdown {
                                let _ = client_shutdown_tx.send(true);
                                break;
                            }
                        }
                        Ok(None) => break, // clean client EOF
                        Err(err) => {
                            // Never terminate the daemon on one client's malformed frame;
                            // close only this connection and wipe its per-client sessions.
                            tracing::warn!(
                                "cdm-host client sent malformed frame (closing client): {err}"
                            );
                            break;
                        }
                    }
                }
            });
        }

        Ok(())
    }
}

impl Drop for CdmIpcServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Typed async Unix-socket client for talking to an isolated `cdm-host` daemon.
pub struct CdmIpcClient {
    stream: UnixStream,
}

impl CdmIpcClient {
    /// Connects to a running `cdm-host` Unix domain socket.
    pub async fn connect(socket_path: impl AsRef<Path>) -> CdmResult<Self> {
        let stream = UnixStream::connect(socket_path.as_ref())
            .await
            .map_err(|err| {
                CdmError::Ipc(format!(
                    "failed to connect to CDM socket '{}': {err}",
                    socket_path.as_ref().display()
                ))
            })?;
        Ok(Self { stream })
    }

    /// Sends a single request and awaits its framed response.
    pub async fn call(&mut self, request: &CdmRequest) -> CdmResult<CdmResponse> {
        write_framed_message(&mut self.stream, request).await?;
        read_framed_message::<_, CdmResponse>(&mut self.stream)
            .await?
            .ok_or_else(|| CdmError::Ipc("cdm-host closed connection before responding".to_owned()))
    }

    /// Convenience helper for [`CdmRequest::QueryCapabilities`].
    pub async fn query_capabilities(&mut self) -> CdmResult<CdmResponse> {
        self.call(&CdmRequest::QueryCapabilities).await
    }

    /// Sends an authenticated [`CdmRequest::Shutdown`] using the parent-only control token.
    pub async fn shutdown_with_token(&mut self, control_token: &str) -> CdmResult<CdmResponse> {
        self.call(&CdmRequest::Shutdown {
            control_token: Some(control_token.to_owned()),
        })
        .await
    }
}
