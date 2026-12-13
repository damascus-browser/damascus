//! KeePassXC Desktop Unix-socket client & cross-platform socket discovery.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tracing::debug;
use url::Url;
use uuid::Uuid;

use crate::protocol::AssociationKey;
use crate::provider::{
    CredentialError, CredentialProvider, EntryId, LoginSecret, LoginSummary, NewLogin,
    PasskeyAssertion, PasskeyAttestation, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};

/// Standard KeePassXC browser-integration socket filename (KeePassXC 2.6+).
pub const KEEPASSXC_SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";
/// Legacy KeePassXC socket filename fallback.
pub const KEEPASSXC_LEGACY_SOCKET_NAME: &str = "kpxc_server";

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

/// Discovers the first existing KeePassXC Unix domain socket on the host system.
#[must_use]
pub fn discover_socket_path() -> Option<PathBuf> {
    let env = SocketEnv::from_process();
    candidate_socket_paths(TargetPlatform::current(), &env)
        .into_iter()
        .find(|path| path.exists())
}

/// Direct Unix-socket KeePassXC Desktop client implementing [`CredentialProvider`].
///
/// Milestone 0 provides cross-platform socket discovery, association state, and
/// typed protocol DTOs; Milestone 2 wires the NaCl `crypto_box` handshake and
/// async Unix-socket session loop.
#[derive(Debug, Clone)]
pub struct KeePassXcClient {
    client_id: Uuid,
    socket_path: Option<PathBuf>,
    association: Option<AssociationKey>,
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
            association: None,
        }
    }

    /// Creates a client pinned to an explicit Unix domain socket path.
    #[must_use]
    pub fn with_socket_path(socket_path: PathBuf) -> Self {
        Self {
            client_id: Uuid::new_v4(),
            socket_path: Some(socket_path),
            association: None,
        }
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
        self.association = Some(association);
    }

    /// Returns the active database association, if configured.
    #[must_use]
    pub fn association(&self) -> Option<&AssociationKey> {
        self.association.as_ref()
    }

    fn require_socket(&self) -> Result<&Path, CredentialError> {
        self.socket_path.as_deref().ok_or_else(|| {
            CredentialError::VaultUnavailable(
                "KeePassXC BrowserServer socket not found; ensure KeePassXC is running with Browser Integration enabled".to_owned(),
            )
        })
    }
}

#[async_trait]
impl CredentialProvider for KeePassXcClient {
    async fn status(&self) -> Result<VaultStatus, CredentialError> {
        match self.socket_path() {
            Some(path) if path.exists() => {
                debug!(socket = %path.display(), "KeePassXC socket discovered");
                Ok(VaultStatus::Locked)
            }
            Some(path) => Ok(VaultStatus::Unavailable {
                reason: format!("KeePassXC socket missing at {}", path.display()),
            }),
            None => Ok(VaultStatus::Unavailable {
                reason: "KeePassXC BrowserServer socket not discovered".to_owned(),
            }),
        }
    }

    async fn unlock(&self) -> Result<(), CredentialError> {
        let _socket = self.require_socket()?;
        Err(CredentialError::NotImplemented(
            "KeePassXC NaCl crypto_box unlock handshake scheduled for Milestone 2",
        ))
    }

    async fn match_logins(&self, origin: &Url) -> Result<Vec<LoginSummary>, CredentialError> {
        let _socket = self.require_socket()?;
        if origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(origin.to_string()));
        }
        Err(CredentialError::NotImplemented(
            "KeePassXC get-logins NaCl transport scheduled for Milestone 2",
        ))
    }

    async fn get_secret(&self, _id: &EntryId) -> Result<LoginSecret, CredentialError> {
        let _socket = self.require_socket()?;
        Err(CredentialError::NotImplemented(
            "KeePassXC get-secret / get-totp transport scheduled for Milestone 2",
        ))
    }

    async fn save_login(&self, entry: NewLogin) -> Result<EntryId, CredentialError> {
        let _socket = self.require_socket()?;
        if entry.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(entry.origin.to_string()));
        }
        Err(CredentialError::NotImplemented(
            "KeePassXC set-login transport scheduled for Milestone 2",
        ))
    }

    async fn passkey_create(
        &self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyAttestation, CredentialError> {
        let _socket = self.require_socket()?;
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        Err(CredentialError::NotImplemented(
            "KeePassXC passkeys-register transport scheduled for Milestone 2",
        ))
    }

    async fn passkey_get(
        &self,
        req: PasskeyGetRequest,
    ) -> Result<PasskeyAssertion, CredentialError> {
        let _socket = self.require_socket()?;
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        Err(CredentialError::NotImplemented(
            "KeePassXC passkeys-get transport scheduled for Milestone 2",
        ))
    }
}

#[cfg(test)]
mod tests {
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
}
