//! Cross-platform WebAuthn Passkey router, hardware FIDO2 CTAP2 client (`authenticator-rs`
//! with `crypto_rust`), and OS biometric-gated platform passkey authenticator (`passkey-rs`).
//!
//! Routing priority:
//! 1. **KeePassXC** (`passkeys-register` / `passkeys-get`) when unlocked and associated.
//! 2. **USB FIDO2 hardware token** (`authenticator` `crypto_rust` CTAP2) when requested or present.
//! 3. **Platform software Passkey** (`passkey-client` + `passkey-authenticator` backed by
//!    `<profile_dir>/passkeys.db` and gated by [`UserVerificationGate`]).

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use authenticator::authenticatorservice::{AuthenticatorService, RegisterArgs, SignArgs};
use authenticator::crypto::COSEAlgorithm as AuthCoseAlg;
use authenticator::ctap2::server::{
    AuthenticationExtensionsClientInputs as AuthExtInputs,
    PublicKeyCredentialDescriptor as AuthDescriptor,
    PublicKeyCredentialParameters as AuthCredParam,
    PublicKeyCredentialUserEntity as AuthUserEntity, RelyingParty as AuthRelyingParty,
    ResidentKeyRequirement as AuthRkReq, Transport as AuthTransport,
    UserVerificationRequirement as AuthUvReq,
};
use authenticator::errors::AuthenticatorError;
use authenticator::statecallback::StateCallback;
use passkey_authenticator::{
    Authenticator, CredentialStore, DiscoverabilitySupport, StoreInfo, UiHint, UserCheck,
    UserValidationMethod,
};
use passkey_client::{Client, DefaultClientData, WebauthnError};
use passkey_crypto::coset::{CborSerializable, CoseKey, iana::EnumI64};
use passkey_crypto::{AvailableBackend, AvailableSha2, hash::Sha256Backend};
use passkey_types::ctap2::{Aaguid, Ctap2Error, Flags, StatusCode, make_credential};
use passkey_types::encoding::base64url;
use passkey_types::webauthn::{
    AuthenticatorAttachment, CredentialCreationOptions, CredentialRequestOptions,
    PublicKeyCredentialCreationOptions, PublicKeyCredentialDescriptor,
    PublicKeyCredentialRequestOptions, ResidentKeyRequirement, UserVerificationRequirement,
};
use passkey_types::{Bytes, CredentialExtensions, Passkey, StoredHmacSecret};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, warn};
use url::Url;

use crate::client::KeePassXcClient;
use crate::provider::{
    CredentialError, CredentialProvider, EntryId, LoginSecret, LoginSummary, NewLogin,
    PasskeyAssertion, PasskeyAttestation, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};

/// Default filename for persisted software platform passkeys under `<profile_dir>`.
pub const PLATFORM_PASSKEYS_DB_FILENAME: &str = "passkeys.db";

const HARDWARE_FIDO2_TIMEOUT_MS: u64 = 15_000;

/// Verification mechanism that satisfied a [`UserVerificationGate`] prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationMethod {
    TouchIdOrPasscode,
    Polkit,
    Mock,
}

/// Outcome returned by [`UserVerificationGate::verify_user`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserVerificationOutcome {
    pub verified: bool,
    pub method: VerificationMethod,
}

/// Cross-platform user-verification / biometric consent seam (Touch ID on macOS,
/// Polkit on Linux, or deterministic [`MockUvGate`] in headless tests).
#[async_trait]
pub trait UserVerificationGate: Send + Sync {
    /// Prompts the user for local presence + verification with `reason`.
    async fn verify_user(&self, reason: &str) -> Result<UserVerificationOutcome, CredentialError>;

    /// Returns `true` when this verification gate is configured/available on the host.
    fn is_available(&self) -> bool;
}

/// Deterministic test/headless [`UserVerificationGate`].
#[derive(Debug)]
pub struct MockUvGate {
    allow: AtomicBool,
    calls: AtomicUsize,
    last_reason: std::sync::Mutex<Option<String>>,
}

impl Default for MockUvGate {
    fn default() -> Self {
        Self::new(true)
    }
}

impl MockUvGate {
    /// Creates a mock gate that approves (`allow = true`) or denies (`allow = false`).
    #[must_use]
    pub fn new(allow: bool) -> Self {
        Self {
            allow: AtomicBool::new(allow),
            calls: AtomicUsize::new(0),
            last_reason: std::sync::Mutex::new(None),
        }
    }

    /// Updates whether subsequent checks approve or deny.
    pub fn set_allow(&self, allow: bool) {
        self.allow.store(allow, Ordering::Release);
    }

    /// Returns total number of `verify_user` invocations.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }

    /// Returns the most recent prompt reason passed to `verify_user`.
    #[must_use]
    pub fn last_reason(&self) -> Option<String> {
        self.last_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl UserVerificationGate for MockUvGate {
    async fn verify_user(&self, reason: &str) -> Result<UserVerificationOutcome, CredentialError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        *self
            .last_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason.to_owned());
        if self.allow.load(Ordering::Acquire) {
            Ok(UserVerificationOutcome {
                verified: true,
                method: VerificationMethod::Mock,
            })
        } else {
            Err(CredentialError::UserCancelled)
        }
    }

    fn is_available(&self) -> bool {
        true
    }
}

/// macOS `LocalAuthentication.framework` (`LAContext`) biometric & device-passcode gate.
///
/// Uses Objective-C runtime messaging via `objc2` directly against `LocalAuthentication.framework`
/// without requiring any restricted Apple entitlements (`com.apple.developer.webauthn` etc.).
#[cfg(target_os = "macos")]
#[derive(Debug, Default, Clone, Copy)]
pub struct LacontextUvGate;

#[cfg(target_os = "macos")]
#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {
    static LAErrorDomain: *const std::ffi::c_void;
}

#[cfg(target_os = "macos")]
struct SendLaContext(objc2::rc::Retained<objc2_foundation::NSObject>);

#[cfg(target_os = "macos")]
// Safety: `LAContext` is thread-safe for retention/invalidation/release after `evaluatePolicy:localizedReason:reply:`
// dispatches to its internal LocalAuthentication XPC queue.
unsafe impl Send for SendLaContext {}

#[cfg(target_os = "macos")]
impl LacontextUvGate {
    /// Creates a new macOS `LAContext` user verification gate.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn can_evaluate_policy() -> Option<isize> {
        use objc2::rc::Retained;
        use objc2::runtime::Bool;
        use objc2::{class, msg_send};
        use objc2_foundation::{NSError, NSObject};

        // Keep an explicit Mach-O symbol reference into LocalAuthentication.framework so
        // `-dead_strip_dylibs` never drops the framework when linking release binaries.
        let _la_domain = unsafe { std::ptr::read_volatile(&raw const LAErrorDomain) };

        let cls = class!(LAContext);
        // Safety: `LAContext` is a standard AppKit/LocalAuthentication NSObject subclass.
        let ctx: Retained<NSObject> = unsafe { msg_send![cls, new] };
        // 2 = LAPolicyDeviceOwnerAuthentication (Touch ID / Watch / Passcode)
        // 1 = LAPolicyDeviceOwnerAuthenticationWithBiometrics
        for policy in [2_isize, 1_isize] {
            let mut err: *mut NSError = std::ptr::null_mut();
            let ok: Bool = unsafe { msg_send![&ctx, canEvaluatePolicy: policy, error: &mut err] };
            if ok.as_bool() {
                return Some(policy);
            }
        }
        None
    }
}

#[cfg(target_os = "macos")]
#[async_trait]
impl UserVerificationGate for LacontextUvGate {
    async fn verify_user(&self, reason: &str) -> Result<UserVerificationOutcome, CredentialError> {
        use block2::RcBlock;
        use objc2::rc::Retained;
        use objc2::runtime::Bool;
        use objc2::{class, msg_send};
        use objc2_foundation::{NSError, NSObject, NSString};

        let Some(policy) = Self::can_evaluate_policy() else {
            return Err(CredentialError::VaultUnavailable(
                "macOS LocalAuthentication policy unavailable in current session".to_owned(),
            ));
        };

        let _la_domain = unsafe { std::ptr::read_volatile(&raw const LAErrorDomain) };

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<bool, String>>();
        let ctx_guard = {
            let cls = class!(LAContext);
            // Safety: `LAContext` allocates a fresh authentication context per ceremony.
            let ctx: Retained<NSObject> = unsafe { msg_send![cls, new] };
            let reason_ns = NSString::from_str(reason);

            let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
            let tx_for_block = tx_cell.clone();

            let block = RcBlock::new(move |success: Bool, err: *mut NSError| {
                let res = if success.as_bool() {
                    Ok(true)
                } else if !err.is_null() {
                    // Safety: `err` is non-null and valid for the duration of the LA reply block.
                    let desc = unsafe { (&*err).localizedDescription() };
                    Err(desc.to_string())
                } else {
                    Ok(false)
                };
                if let Some(sender) = tx_for_block
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    let _ = sender.send(res);
                }
            });

            // Safety: `evaluatePolicy:localizedReason:reply:` retains the block and invokes it asynchronously.
            unsafe {
                let _: () = msg_send![
                    &ctx,
                    evaluatePolicy: policy,
                    localizedReason: &*reason_ns,
                    reply: &*block
                ];
            }
            SendLaContext(ctx)
        };

        let result = match tokio::time::timeout(Duration::from_secs(60), rx).await {
            Ok(Ok(Ok(true))) => Ok(UserVerificationOutcome {
                verified: true,
                method: VerificationMethod::TouchIdOrPasscode,
            }),
            Ok(Ok(Ok(false))) => Err(CredentialError::UserCancelled),
            Ok(Ok(Err(msg))) => {
                debug!(%msg, "LAContext authentication declined");
                Err(CredentialError::UserCancelled)
            }
            Ok(Err(_)) | Err(_) => {
                // Safety: `invalidate` cancels any pending LocalAuthentication sheet cleanly.
                unsafe {
                    let _: () = msg_send![&*ctx_guard.0, invalidate];
                }
                Err(CredentialError::UserCancelled)
            }
        };
        drop(ctx_guard);
        result
    }

    fn is_available(&self) -> bool {
        Self::can_evaluate_policy().is_some()
    }
}

/// Linux Polkit user verification gate (`pkcheck`).
#[cfg(not(target_os = "macos"))]
#[derive(Debug, Default, Clone, Copy)]
pub struct PolkitUvGate;

#[cfg(not(target_os = "macos"))]
impl PolkitUvGate {
    /// Creates a new Linux Polkit user verification gate.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn pkcheck_path() -> Option<PathBuf> {
        let std_path = Path::new("/usr/bin/pkcheck");
        if std_path.is_file() {
            return Some(std_path.to_path_buf());
        }
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("pkcheck"))
                .find(|p| p.is_file())
        })
    }
}

#[cfg(not(target_os = "macos"))]
#[async_trait]
impl UserVerificationGate for PolkitUvGate {
    async fn verify_user(&self, reason: &str) -> Result<UserVerificationOutcome, CredentialError> {
        let Some(pkcheck) = Self::pkcheck_path() else {
            return Err(CredentialError::VaultUnavailable(
                "Polkit `pkcheck` binary not found for Linux user verification".to_owned(),
            ));
        };
        let pid = std::process::id().to_string();
        debug!(%reason, %pid, "requesting Polkit user verification");
        let output = tokio::process::Command::new(pkcheck)
            .args([
                "--action-id",
                "org.freedesktop.policykit.exec",
                "--process",
                &pid,
                "--allow-user-interaction",
            ])
            .output()
            .await?;

        if output.status.success() {
            Ok(UserVerificationOutcome {
                verified: true,
                method: VerificationMethod::Polkit,
            })
        } else {
            Err(CredentialError::UserCancelled)
        }
    }

    fn is_available(&self) -> bool {
        Self::pkcheck_path().is_some()
    }
}

/// Returns the default platform [`UserVerificationGate`] (`LacontextUvGate` on macOS,
/// `PolkitUvGate` on Linux).
#[must_use]
pub fn default_platform_uv_gate() -> Arc<dyn UserVerificationGate> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(LacontextUvGate::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(PolkitUvGate::new())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHmacSecretRecord {
    cred_with_uv: Vec<u8>,
    cred_without_uv: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskeyRecord {
    key_cbor: Vec<u8>,
    credential_id: Vec<u8>,
    rp_id: String,
    user_handle: Option<Vec<u8>>,
    username: Option<String>,
    user_display_name: Option<String>,
    counter: Option<u32>,
    hmac_secret: Option<StoredHmacSecretRecord>,
}

impl StoredPasskeyRecord {
    fn from_passkey(pk: &Passkey) -> Result<Self, StatusCode> {
        let key_cbor = pk
            .key
            .clone()
            .to_vec()
            .map_err(|_| StatusCode::from(Ctap2Error::Other))?;
        Ok(Self {
            key_cbor,
            credential_id: pk.credential_id.to_vec(),
            rp_id: pk.rp_id.clone(),
            user_handle: pk.user_handle.as_ref().map(|b| b.to_vec()),
            username: pk.username.clone(),
            user_display_name: pk.user_display_name.clone(),
            counter: pk.counter,
            hmac_secret: pk.extensions.hmac_secret.as_ref().map(|h| {
                StoredHmacSecretRecord {
                    cred_with_uv: h.cred_with_uv.clone(),
                    cred_without_uv: h.cred_without_uv.clone(),
                }
            }),
        })
    }

    fn to_passkey(&self) -> Result<Passkey, StatusCode> {
        let key = CoseKey::from_slice(&self.key_cbor)
            .map_err(|_| StatusCode::from(Ctap2Error::InvalidCredential))?;
        Ok(Passkey {
            key,
            credential_id: Bytes::from(self.credential_id.clone()),
            rp_id: self.rp_id.clone(),
            user_handle: self.user_handle.clone().map(Bytes::from),
            username: self.username.clone(),
            user_display_name: self.user_display_name.clone(),
            counter: self.counter,
            extensions: CredentialExtensions {
                hmac_secret: self.hmac_secret.as_ref().map(|h| StoredHmacSecret {
                    cred_with_uv: h.cred_with_uv.clone(),
                    cred_without_uv: h.cred_without_uv.clone(),
                }),
            },
        })
    }
}

/// Persistent file-backed [`CredentialStore`] storing platform passkeys at
/// `<profile_dir>/passkeys.db` with `0600` Unix permissions.
#[derive(Debug, Clone)]
pub struct FilePasskeyStore {
    db_path: PathBuf,
    records: Arc<AsyncMutex<HashMap<Vec<u8>, StoredPasskeyRecord>>>,
}

impl FilePasskeyStore {
    /// Opens (or initializes) a file-backed passkey store at `db_path`.
    pub fn open(db_path: PathBuf) -> Result<Self, CredentialError> {
        let records = if db_path.is_file() {
            let raw = std::fs::read(&db_path)?;
            let list: Vec<StoredPasskeyRecord> =
                serde_json::from_slice(&raw).map_err(|e| CredentialError::Protocol {
                    code: None,
                    message: format!("corrupt passkeys.db at {}: {e}", db_path.display()),
                })?;
            list.into_iter()
                .map(|r| (r.credential_id.clone(), r))
                .collect()
        } else {
            HashMap::new()
        };
        Ok(Self {
            db_path,
            records: Arc::new(AsyncMutex::new(records)),
        })
    }

    /// Returns the number of stored passkey credentials.
    pub async fn len(&self) -> usize {
        self.records.lock().await.len()
    }

    /// Returns `true` when no passkeys are stored yet.
    pub async fn is_empty(&self) -> bool {
        self.records.lock().await.is_empty()
    }

    fn persist_snapshot(
        db_path: &Path,
        records: &HashMap<Vec<u8>, StoredPasskeyRecord>,
    ) -> Result<(), StatusCode> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| StatusCode::from(Ctap2Error::Other))?;
        }
        let mut list: Vec<&StoredPasskeyRecord> = records.values().collect();
        list.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
        let bytes =
            serde_json::to_vec_pretty(&list).map_err(|_| StatusCode::from(Ctap2Error::Other))?;
        let tmp = db_path.with_extension(format!("db.{}.tmp", uuid::Uuid::new_v4().simple()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|_| StatusCode::from(Ctap2Error::Other))?;
        if file
            .write_all(&bytes)
            .and_then(|()| file.flush())
            .is_err()
        {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(StatusCode::from(Ctap2Error::Other));
        }
        drop(file);
        if std::fs::rename(&tmp, db_path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(StatusCode::from(Ctap2Error::Other));
        }
        Ok(())
    }
}

#[async_trait]
impl CredentialStore for FilePasskeyStore {
    type PasskeyItem = Passkey;

    async fn find_credentials(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Self::PasskeyItem>, StatusCode> {
        let guard = self.records.lock().await;
        let mut matches = Vec::new();
        for rec in guard.values() {
            if rec.rp_id != rp_id {
                continue;
            }
            if let Some(uh) = user_handle
                && rec.user_handle.as_deref() != Some(uh)
            {
                continue;
            }
            if let Some(allow_list) = ids
                && !allow_list.is_empty()
                && !allow_list
                    .iter()
                    .any(|desc| desc.id.as_slice() == rec.credential_id.as_slice())
            {
                continue;
            }
            matches.push(rec.to_passkey()?);
        }

        if matches.is_empty() {
            Err(Ctap2Error::NoCredentials.into())
        } else {
            Ok(matches)
        }
    }

    async fn save_credential(
        &mut self,
        cred: Passkey,
        _user: make_credential::PublicKeyCredentialUserEntity,
        _rp: make_credential::PublicKeyCredentialRpEntity,
        _options: make_credential::Options,
    ) -> Result<(), StatusCode> {
        let record = StoredPasskeyRecord::from_passkey(&cred)?;
        let mut guard = self.records.lock().await;
        guard.insert(record.credential_id.clone(), record);
        Self::persist_snapshot(&self.db_path, &guard)
    }

    async fn update_credential(&mut self, cred: &Self::PasskeyItem) -> Result<(), StatusCode> {
        let record = StoredPasskeyRecord::from_passkey(cred)?;
        let mut guard = self.records.lock().await;
        guard.insert(record.credential_id.clone(), record);
        Self::persist_snapshot(&self.db_path, &guard)
    }

    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: DiscoverabilitySupport::Full,
        }
    }
}

/// Bridges `passkey_authenticator::UserValidationMethod` onto [`UserVerificationGate`].
struct GateUserValidation {
    gate: Arc<dyn UserVerificationGate>,
}

impl GateUserValidation {
    fn new(gate: Arc<dyn UserVerificationGate>) -> Self {
        Self { gate }
    }
}

#[async_trait]
impl UserValidationMethod for GateUserValidation {
    type PasskeyItem = Passkey;

    async fn check_user<'a>(
        &self,
        hint: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        let reason = match hint {
            UiHint::RequestNewCredential(user, rp) => format!(
                "Create a passkey for {} ({})",
                rp.id,
                user.display_name
                    .as_deref()
                    .or(user.name.as_deref())
                    .unwrap_or("account")
            ),
            UiHint::RequestExistingCredential(pk) => {
                let who = pk.username.as_deref().unwrap_or("saved account");
                format!("Sign in to {} with passkey ({who})", pk.rp_id)
            }
            UiHint::InformExcludedCredentialFound(pk) => {
                format!("Passkey already exists for {}", pk.rp_id)
            }
            UiHint::InformNoCredentialsFound => {
                "No matching passkey found in local vault".to_owned()
            }
        };

        if !presence && !verification {
            return Ok(UserCheck {
                presence: false,
                verification: false,
            });
        }

        match self.gate.verify_user(&reason).await {
            Ok(outcome) => Ok(UserCheck {
                presence: true,
                verification: outcome.verified,
            }),
            Err(_) => Err(Ctap2Error::OperationDenied),
        }
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(self.gate.is_available())
    }
}

/// USB HID FIDO2 / CTAP2 hardware authenticator client powered by `authenticator-rs`
/// (`crypto_rust` pure-Rust crypto backend — zero NSS/C dependencies).
pub struct Fido2HardwareClient {
    service: std::sync::Mutex<AuthenticatorService>,
}

impl std::fmt::Debug for Fido2HardwareClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fido2HardwareClient").finish_non_exhaustive()
    }
}

impl Fido2HardwareClient {
    /// Initializes an `authenticator::AuthenticatorService` with detected USB HID transports.
    pub fn new() -> Result<Self, CredentialError> {
        let mut service = AuthenticatorService::new().map_err(|e| {
            CredentialError::VaultUnavailable(format!("failed to initialize FIDO2 service: {e}"))
        })?;
        service.add_detected_transports();
        Ok(Self {
            service: std::sync::Mutex::new(service),
        })
    }

    /// Executes a hardware FIDO2 registration ceremony (`make_credential`).
    pub async fn register(
        &self,
        origin: &Url,
        options: &PublicKeyCredentialCreationOptions,
    ) -> Result<PasskeyAttestation, CredentialError> {
        let origin_str = origin.origin().ascii_serialization();
        let rp_id = options
            .rp
            .id
            .clone()
            .or_else(|| origin.host_str().map(str::to_owned))
            .ok_or_else(|| CredentialError::InvalidOrigin(origin.to_string()))?;

        let (client_data_json, client_data_hash) =
            build_webauthn_client_data("webauthn.create", &options.challenge, &origin_str)?;

        let pub_cred_params: Vec<AuthCredParam> = options
            .pub_key_cred_params
            .iter()
            .filter_map(|p| AuthCoseAlg::try_from(p.alg.to_i64()).ok())
            .map(|alg| AuthCredParam { alg })
            .collect();
        let pub_cred_params = if pub_cred_params.is_empty() {
            vec![AuthCredParam {
                alg: AuthCoseAlg::ES256,
            }]
        } else {
            pub_cred_params
        };

        let exclude_list = options
            .exclude_credentials
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|d| AuthDescriptor {
                id: d.id.to_vec(),
                transports: vec![AuthTransport::USB],
            })
            .collect();

        let rk = match options
            .authenticator_selection
            .as_ref()
            .and_then(|s| s.resident_key)
        {
            Some(ResidentKeyRequirement::Required) => AuthRkReq::Required,
            Some(ResidentKeyRequirement::Preferred) => AuthRkReq::Preferred,
            Some(ResidentKeyRequirement::Discouraged) => AuthRkReq::Discouraged,
            None => {
                if options
                    .authenticator_selection
                    .as_ref()
                    .is_some_and(|s| s.require_resident_key)
                {
                    AuthRkReq::Required
                } else {
                    AuthRkReq::Discouraged
                }
            }
        };

        let uv = match options
            .authenticator_selection
            .as_ref()
            .map(|s| s.user_verification)
            .unwrap_or_default()
        {
            UserVerificationRequirement::Required => AuthUvReq::Required,
            UserVerificationRequirement::Preferred => AuthUvReq::Preferred,
            UserVerificationRequirement::Discouraged => AuthUvReq::Discouraged,
        };

        let args = RegisterArgs {
            client_data_hash,
            relying_party: AuthRelyingParty {
                id: rp_id,
                name: Some(options.rp.name.clone()),
            },
            origin: origin_str,
            user: AuthUserEntity {
                id: options.user.id.to_vec(),
                name: Some(options.user.name.clone()),
                display_name: Some(options.user.display_name.clone()),
            },
            pub_cred_params,
            exclude_list,
            user_verification_req: uv,
            resident_key_req: rk,
            extensions: AuthExtInputs::default(),
            pin: None,
            use_ctap1_fallback: true,
        };

        let (status_tx, _status_rx) = std::sync::mpsc::channel();
        let (res_tx, res_rx) = tokio::sync::oneshot::channel();
        let res_tx_cell = Arc::new(std::sync::Mutex::new(Some(res_tx)));
        let callback = StateCallback::new(Box::new(move |rv| {
            if let Some(tx) = res_tx_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let _ = tx.send(rv);
            }
        }));

        {
            let mut guard = self
                .service
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .register(HARDWARE_FIDO2_TIMEOUT_MS, args, status_tx, callback)
                .map_err(map_authenticator_err)?;
        }

        let reg = tokio::time::timeout(
            Duration::from_millis(HARDWARE_FIDO2_TIMEOUT_MS + 1000),
            res_rx,
        )
        .await
        .map_err(|_| CredentialError::VaultUnavailable("hardware FIDO2 token timed out".to_owned()))?
        .map_err(|_| CredentialError::UserCancelled)?
        .map_err(map_authenticator_err)?;

        let cred_id_bytes = reg
            .att_obj
            .auth_data
            .credential_data
            .as_ref()
            .map(|c| c.credential_id.clone())
            .ok_or_else(|| CredentialError::Protocol {
                code: None,
                message: "FIDO2 registration missing attestedCredentialData".to_owned(),
            })?;
        let cred_id_b64 = base64url(&cred_id_bytes);
        let auth_data_bytes = reg.att_obj.auth_data.to_vec();
        let mut att_obj_bytes = Vec::new();
        ciborium::into_writer(&reg.att_obj, &mut att_obj_bytes).map_err(|e| {
            CredentialError::Protocol {
                code: None,
                message: format!("failed to CBOR-encode FIDO2 attestationObject: {e}"),
            }
        })?;

        let response_json = serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": base64url(client_data_json.as_bytes()),
                "authenticatorData": base64url(&auth_data_bytes),
                "attestationObject": base64url(&att_obj_bytes),
                "transports": ["usb"]
            },
            "clientExtensionResults": {}
        })
        .to_string();

        Ok(PasskeyAttestation {
            credential_id: cred_id_b64,
            response_json,
        })
    }

    /// Executes a hardware FIDO2 assertion ceremony (`get_assertion`).
    pub async fn sign(
        &self,
        origin: &Url,
        options: &PublicKeyCredentialRequestOptions,
    ) -> Result<PasskeyAssertion, CredentialError> {
        let origin_str = origin.origin().ascii_serialization();
        let rp_id = options
            .rp_id
            .clone()
            .or_else(|| origin.host_str().map(str::to_owned))
            .ok_or_else(|| CredentialError::InvalidOrigin(origin.to_string()))?;

        let (client_data_json, client_data_hash) =
            build_webauthn_client_data("webauthn.get", &options.challenge, &origin_str)?;

        let allow_list = options
            .allow_credentials
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|d| AuthDescriptor {
                id: d.id.to_vec(),
                transports: vec![AuthTransport::USB],
            })
            .collect();

        let uv = match options.user_verification {
            UserVerificationRequirement::Required => AuthUvReq::Required,
            UserVerificationRequirement::Preferred => AuthUvReq::Preferred,
            UserVerificationRequirement::Discouraged => AuthUvReq::Discouraged,
        };

        let args = SignArgs {
            client_data_hash,
            origin: origin_str,
            relying_party_id: rp_id,
            allow_list,
            user_verification_req: uv,
            user_presence_req: true,
            extensions: AuthExtInputs::default(),
            pin: None,
            use_ctap1_fallback: true,
        };

        let (status_tx, _status_rx) = std::sync::mpsc::channel();
        let (res_tx, res_rx) = tokio::sync::oneshot::channel();
        let res_tx_cell = Arc::new(std::sync::Mutex::new(Some(res_tx)));
        let callback = StateCallback::new(Box::new(move |rv| {
            if let Some(tx) = res_tx_cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let _ = tx.send(rv);
            }
        }));

        {
            let mut guard = self
                .service
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .sign(HARDWARE_FIDO2_TIMEOUT_MS, args, status_tx, callback)
                .map_err(map_authenticator_err)?;
        }

        let sign_res = tokio::time::timeout(
            Duration::from_millis(HARDWARE_FIDO2_TIMEOUT_MS + 1000),
            res_rx,
        )
        .await
        .map_err(|_| CredentialError::VaultUnavailable("hardware FIDO2 token timed out".to_owned()))?
        .map_err(|_| CredentialError::UserCancelled)?
        .map_err(map_authenticator_err)?;

        let cred_id_bytes = sign_res
            .assertion
            .credentials
            .as_ref()
            .map(|c| c.id.clone())
            .ok_or_else(|| CredentialError::Protocol {
                code: None,
                message: "FIDO2 assertion missing credential id".to_owned(),
            })?;
        let cred_id_b64 = base64url(&cred_id_bytes);
        let auth_data_bytes = sign_res.assertion.auth_data.to_vec();
        let user_handle = sign_res
            .assertion
            .user
            .as_ref()
            .map(|u| base64url(&u.id));

        let response_json = serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": base64url(client_data_json.as_bytes()),
                "authenticatorData": base64url(&auth_data_bytes),
                "signature": base64url(&sign_res.assertion.signature),
                "userHandle": user_handle,
            },
            "clientExtensionResults": {}
        })
        .to_string();

        Ok(PasskeyAssertion {
            credential_id: cred_id_b64,
            response_json,
        })
    }
}

/// Cross-platform WebAuthn & credential router unifying KeePassXC (`passkeys-*`),
/// hardware USB FIDO2 (`authenticator` `crypto_rust`), and software platform passkeys
/// (`passkey-client` + `passkey-authenticator` + `<profile_dir>/passkeys.db`).
#[derive(Clone)]
pub struct WebAuthnRouter {
    keepassxc: Option<Arc<KeePassXcClient>>,
    fido2: Option<Arc<Fido2HardwareClient>>,
    platform_store: FilePasskeyStore,
    uv_gate: Arc<dyn UserVerificationGate>,
    prefer_keepassxc: bool,
    allow_insecure_localhost: bool,
}

impl std::fmt::Debug for WebAuthnRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAuthnRouter")
            .field("has_keepassxc", &self.keepassxc.is_some())
            .field("has_fido2", &self.fido2.is_some())
            .field("prefer_keepassxc", &self.prefer_keepassxc)
            .field("allow_insecure_localhost", &self.allow_insecure_localhost)
            .finish()
    }
}

impl WebAuthnRouter {
    /// Constructs a [`WebAuthnRouter`] backed by `<profile_dir>/passkeys.db` and `uv_gate`.
    pub fn new(
        profile_dir: &Path,
        keepassxc: Option<Arc<KeePassXcClient>>,
        fido2: Option<Arc<Fido2HardwareClient>>,
        uv_gate: Arc<dyn UserVerificationGate>,
    ) -> Result<Self, CredentialError> {
        let db_path = profile_dir.join(PLATFORM_PASSKEYS_DB_FILENAME);
        let platform_store = FilePasskeyStore::open(db_path)?;
        Ok(Self {
            keepassxc,
            fido2,
            platform_store,
            uv_gate,
            prefer_keepassxc: true,
            allow_insecure_localhost: false,
        })
    }

    /// Sets whether unlocked KeePassXC is preferred ahead of the local platform passkey store.
    #[must_use]
    pub fn with_prefer_keepassxc(mut self, prefer: bool) -> Self {
        self.prefer_keepassxc = prefer;
        self
    }

    /// Permits `http://localhost` / `http://127.0.0.1` origins in local test harnesses.
    #[must_use]
    pub fn with_allow_insecure_localhost(mut self, allow: bool) -> Self {
        self.allow_insecure_localhost = allow;
        self
    }

    /// Returns a reference to the persistent platform passkey store.
    #[must_use]
    pub fn platform_store(&self) -> &FilePasskeyStore {
        &self.platform_store
    }

    async fn keepassxc_is_ready(&self) -> bool {
        let Some(kpxc) = &self.keepassxc else {
            return false;
        };
        if kpxc.current_association().await.is_none() {
            return false;
        }
        matches!(kpxc.status().await, Ok(VaultStatus::Unlocked { .. }))
    }

    async fn platform_create(
        &self,
        origin: &Url,
        options: CredentialCreationOptions,
    ) -> Result<PasskeyAttestation, CredentialError> {
        let user_val = GateUserValidation::new(self.uv_gate.clone());
        let auth = Authenticator::new(
            Aaguid::new_empty(),
            self.platform_store.clone(),
            user_val,
            AvailableBackend,
        );
        let mut client = Client::new(auth).allows_insecure_localhost(self.allow_insecure_localhost);
        let created = client
            .register(origin, options, DefaultClientData)
            .await
            .map_err(map_passkey_webauthn_err)?;
        let credential_id = created.id.clone();
        let response_json = serialize_created_credential_json(&created)?;
        Ok(PasskeyAttestation {
            credential_id,
            response_json,
        })
    }

    async fn platform_get(
        &self,
        origin: &Url,
        options: CredentialRequestOptions,
    ) -> Result<PasskeyAssertion, CredentialError> {
        let user_val = GateUserValidation::new(self.uv_gate.clone());
        let auth = Authenticator::new(
            Aaguid::new_empty(),
            self.platform_store.clone(),
            user_val,
            AvailableBackend,
        );
        let mut client = Client::new(auth).allows_insecure_localhost(self.allow_insecure_localhost);
        let asserted = client
            .authenticate(origin, options, DefaultClientData)
            .await
            .map_err(map_passkey_webauthn_err)?;
        let credential_id = asserted.id.clone();
        let response_json = serialize_asserted_credential_json(&asserted)?;
        Ok(PasskeyAssertion {
            credential_id,
            response_json,
        })
    }
}

#[async_trait]
impl CredentialProvider for WebAuthnRouter {
    async fn status(&self) -> Result<VaultStatus, CredentialError> {
        if let Some(kpxc) = &self.keepassxc {
            kpxc.status().await
        } else if self.uv_gate.is_available() {
            Ok(VaultStatus::Unlocked {
                vault_name: Some("Platform Passkey Store".to_owned()),
            })
        } else {
            Ok(VaultStatus::Locked)
        }
    }

    async fn unlock(&self) -> Result<(), CredentialError> {
        if let Some(kpxc) = &self.keepassxc {
            kpxc.unlock().await
        } else {
            let _ = self.uv_gate.verify_user("Unlock platform passkeys").await?;
            Ok(())
        }
    }

    async fn match_logins(&self, origin: &Url) -> Result<Vec<LoginSummary>, CredentialError> {
        if let Some(kpxc) = &self.keepassxc {
            kpxc.match_logins(origin).await
        } else {
            Ok(Vec::new())
        }
    }

    async fn get_secret(&self, id: &EntryId) -> Result<LoginSecret, CredentialError> {
        let kpxc = self.keepassxc.as_ref().ok_or_else(|| {
            CredentialError::VaultUnavailable("KeePassXC client not configured".to_owned())
        })?;
        kpxc.get_secret(id).await
    }

    async fn save_login(&self, entry: NewLogin) -> Result<EntryId, CredentialError> {
        let kpxc = self.keepassxc.as_ref().ok_or_else(|| {
            CredentialError::VaultUnavailable("KeePassXC client not configured".to_owned())
        })?;
        kpxc.save_login(entry).await
    }

    async fn passkey_create(
        &self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyAttestation, CredentialError> {
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        let parsed = parse_creation_options(&req.public_key_options_json)?;
        let attachment = parsed
            .public_key
            .authenticator_selection
            .as_ref()
            .and_then(|s| s.authenticator_attachment);

        if attachment == Some(AuthenticatorAttachment::CrossPlatform) {
            if let Some(fido2) = &self.fido2 {
                return fido2.register(&req.origin, &parsed.public_key).await;
            }
            return Err(CredentialError::VaultUnavailable(
                "no cross-platform FIDO2 authenticator available".to_owned(),
            ));
        }

        if self.prefer_keepassxc
            && attachment != Some(AuthenticatorAttachment::Platform)
            && self.keepassxc_is_ready().await
            && let Some(kpxc) = &self.keepassxc
        {
            match kpxc.passkey_create(req.clone()).await {
                Ok(att) => return Ok(att),
                Err(CredentialError::UserCancelled) => return Err(CredentialError::UserCancelled),
                Err(err) => warn!(?err, "KeePassXC passkeys-register fell back to platform store"),
            }
        }

        match self.platform_create(&req.origin, parsed).await {
            Ok(att) => Ok(att),
            Err(CredentialError::UserCancelled) => Err(CredentialError::UserCancelled),
            Err(platform_err) => {
                if let Some(fido2) = &self.fido2
                    && let Ok(parsed_again) = parse_creation_options(&req.public_key_options_json)
                    && let Ok(att) = fido2.register(&req.origin, &parsed_again.public_key).await
                {
                    return Ok(att);
                }
                Err(platform_err)
            }
        }
    }

    async fn passkey_get(
        &self,
        req: PasskeyGetRequest,
    ) -> Result<PasskeyAssertion, CredentialError> {
        if req.origin.host_str().is_none() {
            return Err(CredentialError::InvalidOrigin(req.origin.to_string()));
        }
        let parsed = parse_request_options(&req.public_key_options_json)?;
        let rp_id = parsed
            .public_key
            .rp_id
            .as_deref()
            .or_else(|| req.origin.host_str())
            .unwrap_or(&req.rp_id)
            .to_owned();

        // Check platform store first if matching credential exists for this RP/allowList.
        let has_local_match = self
            .platform_store
            .find_credentials(parsed.public_key.allow_credentials.as_deref(), &rp_id, None)
            .await
            .is_ok();

        if self.prefer_keepassxc && !has_local_match && self.keepassxc_is_ready().await
            && let Some(kpxc) = &self.keepassxc
        {
            match kpxc.passkey_get(req.clone()).await {
                Ok(assertion) => return Ok(assertion),
                Err(CredentialError::UserCancelled) => return Err(CredentialError::UserCancelled),
                Err(err) => debug!(?err, "KeePassXC passkeys-get did not fulfill; continuing"),
            }
        }

        if has_local_match {
            return self.platform_get(&req.origin, parsed).await;
        }

        if let Some(fido2) = &self.fido2 {
            match fido2.sign(&req.origin, &parsed.public_key).await {
                Ok(assertion) => return Ok(assertion),
                Err(CredentialError::UserCancelled) => return Err(CredentialError::UserCancelled),
                Err(err) => debug!(?err, "FIDO2 hardware sign did not fulfill; falling back"),
            }
        }

        if self.prefer_keepassxc && self.keepassxc_is_ready().await
            && let Some(kpxc) = &self.keepassxc
        {
            return kpxc.passkey_get(req).await;
        }

        self.platform_get(&req.origin, parsed).await
    }
}

fn serialize_created_credential_json(
    cred: &passkey_types::webauthn::CreatedPublicKeyCredential,
) -> Result<String, CredentialError> {
    let attachment = cred.authenticator_attachment.and_then(|a| {
        serde_json::to_value(a)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
    });
    let transports = cred.response.transports.as_ref().map(|ts| {
        ts.iter()
            .filter_map(|t| {
                serde_json::to_value(t)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
            })
            .collect::<Vec<_>>()
    });
    let ext = serde_json::to_value(&cred.client_extension_results)
        .unwrap_or_else(|_| serde_json::json!({}));

    Ok(serde_json::json!({
        "id": cred.id,
        "rawId": base64url(&cred.raw_id),
        "type": "public-key",
        "authenticatorAttachment": attachment,
        "response": {
            "clientDataJSON": base64url(&cred.response.client_data_json),
            "authenticatorData": base64url(&cred.response.authenticator_data),
            "attestationObject": base64url(&cred.response.attestation_object),
            "publicKey": cred.response.public_key.as_ref().map(|pk| base64url(pk)),
            "publicKeyAlgorithm": cred.response.public_key_algorithm,
            "transports": transports.unwrap_or_else(|| vec!["internal".to_owned()]),
        },
        "clientExtensionResults": ext,
    })
    .to_string())
}

fn serialize_asserted_credential_json(
    cred: &passkey_types::webauthn::AuthenticatedPublicKeyCredential,
) -> Result<String, CredentialError> {
    let attachment = cred.authenticator_attachment.and_then(|a| {
        serde_json::to_value(a)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
    });
    let ext = serde_json::to_value(&cred.client_extension_results)
        .unwrap_or_else(|_| serde_json::json!({}));

    Ok(serde_json::json!({
        "id": cred.id,
        "rawId": base64url(&cred.raw_id),
        "type": "public-key",
        "authenticatorAttachment": attachment,
        "response": {
            "clientDataJSON": base64url(&cred.response.client_data_json),
            "authenticatorData": base64url(&cred.response.authenticator_data),
            "signature": base64url(&cred.response.signature),
            "userHandle": cred.response.user_handle.as_ref().map(|u| base64url(u)),
        },
        "clientExtensionResults": ext,
    })
    .to_string())
}

fn parse_creation_options(json: &str) -> Result<CredentialCreationOptions, CredentialError> {
    if let Ok(wrapped) = serde_json::from_str::<CredentialCreationOptions>(json) {
        return Ok(wrapped);
    }
    let public_key = serde_json::from_str::<PublicKeyCredentialCreationOptions>(json).map_err(|e| {
        CredentialError::Protocol {
            code: None,
            message: format!("invalid PublicKeyCredentialCreationOptions JSON: {e}"),
        }
    })?;
    Ok(CredentialCreationOptions { public_key })
}

fn parse_request_options(json: &str) -> Result<CredentialRequestOptions, CredentialError> {
    if let Ok(wrapped) = serde_json::from_str::<CredentialRequestOptions>(json) {
        return Ok(wrapped);
    }
    let public_key = serde_json::from_str::<PublicKeyCredentialRequestOptions>(json).map_err(|e| {
        CredentialError::Protocol {
            code: None,
            message: format!("invalid PublicKeyCredentialRequestOptions JSON: {e}"),
        }
    })?;
    Ok(CredentialRequestOptions { public_key })
}

fn build_webauthn_client_data(
    ty: &str,
    challenge: &[u8],
    origin: &str,
) -> Result<(String, [u8; 32]), CredentialError> {
    let client_data_json = serde_json::json!({
        "type": ty,
        "challenge": base64url(challenge),
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    let hash = AvailableSha2::sha256(client_data_json.as_bytes());
    Ok((client_data_json, hash))
}

fn map_passkey_webauthn_err(err: WebauthnError) -> CredentialError {
    match err {
        WebauthnError::AuthenticatorError(code) => {
            if code == u8::from(StatusCode::from(Ctap2Error::OperationDenied)) {
                CredentialError::UserCancelled
            } else {
                CredentialError::Protocol {
                    code: Some(u32::from(code)),
                    message: format!("passkey authenticator CTAP2 error 0x{code:02x}"),
                }
            }
        }
        WebauthnError::CredentialNotFound => CredentialError::Protocol {
            code: None,
            message: "no matching passkey credential found".to_owned(),
        },
        other => CredentialError::Protocol {
            code: None,
            message: format!("WebAuthn error: {other:?}"),
        },
    }
}

fn map_authenticator_err(err: AuthenticatorError) -> CredentialError {
    match err {
        AuthenticatorError::CancelledByUser => CredentialError::UserCancelled,
        AuthenticatorError::NoConfiguredTransports => {
            CredentialError::VaultUnavailable("no FIDO2 USB transports configured".to_owned())
        }
        other => CredentialError::VaultUnavailable(format!("FIDO2 error: {other}")),
    }
}

/// Unused-import guard for `Flags` if referenced in tests or extensions.
#[allow(dead_code)]
const _FLAGS_CHECK: Flags = Flags::UP;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::test_mock::{MockKeePassXcServer, MockVaultState};
    use passkey_crypto::{AvailableRng, rng::RngBackend};
    use passkey_crypto::coset::iana;

    fn sample_creation_options_json(rp_id: &str, attachment: Option<&str>) -> String {
        let mut selection = serde_json::json!({
            "residentKey": "required",
            "userVerification": "required"
        });
        if let Some(att) = attachment {
            selection["authenticatorAttachment"] = serde_json::json!(att);
        }
        serde_json::json!({
            "publicKey": {
                "rp": { "id": rp_id, "name": "Example RP" },
                "user": {
                    "id": base64url(&AvailableRng::random_vec(16)),
                    "name": "alice@example.com",
                    "displayName": "Alice"
                },
                "challenge": base64url(&AvailableRng::random_vec(32)),
                "pubKeyCredParams": [
                    { "type": "public-key", "alg": iana::Algorithm::ES256.to_i64() }
                ],
                "authenticatorSelection": selection
            }
        })
        .to_string()
    }

    fn sample_request_options_json(rp_id: &str, allow_cred_id: Option<&str>) -> String {
        let mut pk = serde_json::json!({
            "challenge": base64url(&AvailableRng::random_vec(32)),
            "rpId": rp_id,
            "userVerification": "required"
        });
        if let Some(cid) = allow_cred_id {
            pk["allowCredentials"] = serde_json::json!([{
                "type": "public-key",
                "id": cid
            }]);
        }
        serde_json::json!({ "publicKey": pk }).to_string()
    }

    #[tokio::test]
    async fn platform_passkey_create_persist_and_get_with_mock_uv_gate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uv = Arc::new(MockUvGate::new(true));
        let router = WebAuthnRouter::new(dir.path(), None, None, uv.clone()).unwrap();

        let origin = Url::parse("https://login.example.com").unwrap();
        let create_req = PasskeyCreateRequest {
            origin: origin.clone(),
            rp_id: "login.example.com".to_owned(),
            public_key_options_json: sample_creation_options_json(
                "login.example.com",
                Some("platform"),
            ),
        };
        let attestation = router.passkey_create(create_req).await.unwrap();
        assert!(!attestation.credential_id.is_empty());
        assert_eq!(uv.call_count(), 1);
        assert!(
            uv.last_reason()
                .unwrap()
                .contains("login.example.com")
        );

        let db_file = dir.path().join(PLATFORM_PASSKEYS_DB_FILENAME);
        assert!(db_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reopen router from disk to verify persistence across restarts
        let uv2 = Arc::new(MockUvGate::new(true));
        let router2 = WebAuthnRouter::new(dir.path(), None, None, uv2.clone()).unwrap();
        assert_eq!(router2.platform_store().len().await, 1);

        let get_req = PasskeyGetRequest {
            origin,
            rp_id: "login.example.com".to_owned(),
            public_key_options_json: sample_request_options_json(
                "login.example.com",
                Some(&attestation.credential_id),
            ),
        };
        let assertion = router2.passkey_get(get_req).await.unwrap();
        assert_eq!(assertion.credential_id, attestation.credential_id);
        assert_eq!(uv2.call_count(), 1);
        let parsed_assertion: serde_json::Value =
            serde_json::from_str(&assertion.response_json).unwrap();
        assert_eq!(parsed_assertion["type"], "public-key");
        assert!(parsed_assertion["response"]["signature"].is_string());
    }

    #[tokio::test]
    async fn denied_uv_gate_rejects_passkey_ceremony() {
        let dir = tempfile::tempdir().expect("tempdir");
        let uv = Arc::new(MockUvGate::new(false));
        let router = WebAuthnRouter::new(dir.path(), None, None, uv).unwrap();

        let err = router
            .passkey_create(PasskeyCreateRequest {
                origin: Url::parse("https://login.example.com").unwrap(),
                rp_id: "login.example.com".to_owned(),
                public_key_options_json: sample_creation_options_json(
                    "login.example.com",
                    Some("platform"),
                ),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, CredentialError::UserCancelled));
        assert_eq!(router.platform_store().len().await, 0);
    }

    #[tokio::test]
    async fn router_prefers_unlocked_associated_keepassxc_and_initializes_fido2_service() {
        let server = MockKeePassXcServer::start(MockVaultState::default()).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let kpxc = Arc::new(KeePassXcClient::with_socket_and_profile(
            server.socket_path.clone(),
            dir.path().to_path_buf(),
        ));
        kpxc.associate().await.unwrap();

        // Verify Fido2HardwareClient initializes cleanly with crypto_rust (no NSS).
        let fido2 = Arc::new(Fido2HardwareClient::new().expect("FIDO2 service init"));
        let uv = Arc::new(MockUvGate::new(true));
        let router = WebAuthnRouter::new(
            dir.path(),
            Some(kpxc),
            Some(fido2),
            uv.clone(),
        )
        .unwrap();

        let att = router
            .passkey_create(PasskeyCreateRequest {
                origin: Url::parse("https://github.com").unwrap(),
                rp_id: "github.com".to_owned(),
                public_key_options_json: sample_creation_options_json("github.com", None),
            })
            .await
            .unwrap();
        assert_eq!(att.credential_id, "cred-kpxc-new-1");
        assert_eq!(uv.call_count(), 0);

        let assertion = router
            .passkey_get(PasskeyGetRequest {
                origin: Url::parse("https://github.com").unwrap(),
                rp_id: "github.com".to_owned(),
                public_key_options_json: sample_request_options_json("github.com", None),
            })
            .await
            .unwrap();
        assert_eq!(assertion.credential_id, "cred-kpxc-1");
    }
}
