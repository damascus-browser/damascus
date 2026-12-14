//! Sandboxed Unix-socket IPC daemon contract for out-of-process CDM hosting.
//!
//! # Security Invariants
//! - **Zero Network Access:** `cdm-host` activates `browser_ipc::sandbox::apply_renderer_sandbox`
//!   with `proxy_port = None`, `devtools_port = None`, and `container_dir = None`. All EME license
//!   HTTP/HTTPS exchange happens exclusively in page JS via `PrivacyBroker` in the renderer —
//!   never inside `cdm-host`.
//! - **`0600` Unix Socket:** Listener sockets are restricted to owner read/write (`0o600`) before
//!   accepting clients.
//! - **Bounded Binary Framing:** Every message uses an 8-byte header (`b"CDM1"` + `u32` BE length)
//!   with a hard [`MAX_IPC_FRAME_BYTES`] ceiling to prevent OOM DoS from a compromised renderer.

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
use browser_ipc::sandbox::{SandboxConfig, apply_renderer_sandbox};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// 4-byte binary framing magic (`CDM1`) prefixed to every IPC packet.
pub const IPC_FRAME_MAGIC: [u8; 4] = *b"CDM1";

/// Hard upper bound for a single framed IPC message (`16 MiB`, sufficient for 4K IDR samples).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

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

/// Activates OS-level zero-network sandboxing (`Seatbelt` on macOS, `Landlock` on Linux)
/// for the current `cdm-host` process via [`browser_ipc::sandbox::apply_renderer_sandbox`].
pub fn apply_cdm_sandbox(widevine_module_path: Option<&Path>) -> CdmResult<()> {
    let cfg = build_cdm_sandbox_config(widevine_module_path);
    apply_renderer_sandbox(&cfg).map_err(|err| CdmError::Sandbox(err.to_string()))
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
    Shutdown,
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

/// Stateful CDM request dispatcher combining built-in ClearKey and optional Widevine probe state.
pub struct CdmService {
    clearkey: ClearKeyCdm,
    widevine_probe: Option<WidevineProbeReport>,
    widevine_search_paths: Vec<PathBuf>,
    sandbox_enforced: bool,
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
        }
    }

    /// Creates a service using Damascus's default opt-in Widevine search locations.
    #[must_use]
    pub fn with_default_paths(sandbox_enforced: bool) -> Self {
        Self::new(default_widevine_search_paths(), sandbox_enforced)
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

    /// Processes a single [`CdmRequest`] and returns a typed [`CdmResponse`] plus a flag
    /// indicating whether the daemon should gracefully shut down after sending the reply.
    pub fn handle_request(&mut self, req: CdmRequest) -> (CdmResponse, bool) {
        match req {
            CdmRequest::Shutdown => {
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
                    network_isolated: true,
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
            CdmRequest::Shutdown => Ok(CdmResponse::ShutdownAck),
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

/// Unix-domain-socket IPC server hosting [`CdmService`] on a `0600` socket.
pub struct CdmIpcServer {
    socket_path: PathBuf,
    listener: UnixListener,
    service: CdmService,
}

impl CdmIpcServer {
    /// Binds a `0600` Unix domain socket at `socket_path` (removing any stale socket first).
    pub fn bind(socket_path: impl AsRef<Path>, service: CdmService) -> CdmResult<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                CdmError::Ipc(format!(
                    "failed to create socket parent dir '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(CdmError::Ipc(format!(
                        "refusing to unlink non-socket path '{}'",
                        socket_path.display()
                    )));
                }
            }
            let _ = std::fs::remove_file(&socket_path);
        }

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

        Ok(Self {
            socket_path,
            listener,
            service,
        })
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Activates the zero-network OS sandbox on the current process **after** socket bind.
    pub fn activate_sandbox(&mut self, widevine_module_path: Option<&Path>) -> CdmResult<()> {
        apply_cdm_sandbox(widevine_module_path)?;
        self.service.set_sandbox_enforced(true);
        Ok(())
    }

    /// Runs the accept/dispatch loop until a client sends [`CdmRequest::Shutdown`].
    pub async fn run_until_shutdown(mut self) -> CdmResult<()> {
        loop {
            let (mut stream, _addr) = self
                .listener
                .accept()
                .await
                .map_err(|err| CdmError::Ipc(format!("UnixListener::accept failed: {err}")))?;

            while let Some(req) = read_framed_message::<_, CdmRequest>(&mut stream).await? {
                let (resp, should_shutdown) = self.service.handle_request(req);
                write_framed_message(&mut stream, &resp).await?;
                if should_shutdown {
                    return Ok(());
                }
            }
        }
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

    /// Convenience helper for [`CdmRequest::Shutdown`].
    pub async fn shutdown(&mut self) -> CdmResult<CdmResponse> {
        self.call(&CdmRequest::Shutdown).await
    }
}
