//! Clean-room Chromium `ContentDecryptionModule_10` / `ContentDecryptionModule_11` C ABI
//! declarations and fail-closed dynamic loader (`libwidevinecdm.dylib` / `libwidevinecdm.so`).
//!
//! # Security & Licensing Boundary
//! - Damascus is strictly `AGPL-3.0-only` and **never** links or bundles Google's proprietary
//!   Widevine binary.
//! - When a user explicitly opts in to *"Play DRM-controlled content"* and installs a Widevine
//!   CDM module on disk, this loader dynamically validates path safety (no symlinks, no
//!   world-writable files or parent directories), loads the module inside the zero-network
//!   `cdm-host` sandbox, and verifies all required C ABI entry points (`InitializeCdmModule_4`,
//!   `CreateCdmInstance`, `GetCdmVersion`).
//! - When no module is installed, every probe fails closed with [`CdmError::ModuleNotInstalled`].

use crate::clearkey::WIDEVINE_KEY_SYSTEM;
use crate::error::{CdmError, CdmResult};
use libloading::{Library, Symbol};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fs;
use std::path::{Path, PathBuf};

/// Chromium `ContentDecryptionModule_10` ABI version.
pub const CDM_INTERFACE_VERSION_10: i32 = 10;

/// Chromium `ContentDecryptionModule_11` ABI version.
pub const CDM_INTERFACE_VERSION_11: i32 = 11;

/// Required C symbol to initialize the CDM library once per process.
pub const SYMBOL_INITIALIZE_CDM_MODULE_4: &[u8] = b"InitializeCdmModule_4\0";
/// Optional C symbol to tear down the CDM library on shutdown.
pub const SYMBOL_DEINITIALIZE_CDM_MODULE: &[u8] = b"DeinitializeCdmModule\0";
/// Required C symbol to instantiate a `ContentDecryptionModule_10/11` object.
pub const SYMBOL_CREATE_CDM_INSTANCE: &[u8] = b"CreateCdmInstance\0";
/// Required C symbol returning the static NUL-terminated CDM version string.
pub const SYMBOL_GET_CDM_VERSION: &[u8] = b"GetCdmVersion\0";
/// Optional VMP (Verified Media Path) host binary verification entry point.
pub const SYMBOL_VERIFY_CDM_HOST_0: &[u8] = b"VerifyCdmHost_0\0";

/// Expected platform filename for the Widevine CDM shared library.
#[cfg(target_os = "macos")]
pub const WIDEVINE_CDM_FILENAME: &str = "libwidevinecdm.dylib";
#[cfg(target_os = "linux")]
pub const WIDEVINE_CDM_FILENAME: &str = "libwidevinecdm.so";
#[cfg(target_os = "windows")]
pub const WIDEVINE_CDM_FILENAME: &str = "widevinecdm.dll";
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub const WIDEVINE_CDM_FILENAME: &str = "libwidevinecdm.so";

/// Environment variable allowing operators/tests to specify an explicit Widevine binary path.
pub const ENV_WIDEVINE_CDM_PATH: &str = "DAMASCUS_WIDEVINE_CDM_PATH";

/// Chromium `cdm::Status` status codes.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdmStatus {
    Success = 0,
    NeedMoreData = 1,
    NoKey = 2,
    SessionError = 3,
    DecryptError = 4,
    DecodeError = 5,
    DeferredInitialization = 6,
}

/// Chromium `cdm::EncryptionScheme`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdmEncryptionScheme {
    Unencrypted = 0,
    Cenc = 1,
    Cbcs = 2,
}

/// Chromium `cdm::SubsampleEntry` (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdmSubsampleEntry {
    pub clear_bytes: u32,
    pub cipher_bytes: u32,
}

/// Chromium `cdm::Pattern` for `cbcs` pattern encryption (`#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdmPattern {
    pub crypt_byte_block: u32,
    pub skip_byte_block: u32,
}

/// Chromium `cdm::InputBuffer_2` (`CDM_10` / `CDM_11` decrypt input buffer).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CdmInputBufferV2 {
    pub data: *const u8,
    pub data_size: u32,
    pub encryption_scheme: CdmEncryptionScheme,
    pub key_id: *const u8,
    pub key_id_size: u32,
    pub iv: *const u8,
    pub iv_size: u32,
    pub subsamples: *const CdmSubsampleEntry,
    pub num_subsamples: u32,
    pub pattern: CdmPattern,
    pub timestamp: i64,
}

/// Chromium `cdm::HostFile` descriptor passed to `VerifyCdmHost_0` for VMP attestation.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CdmHostFile {
    pub file_path: *const c_char,
    pub file: i64,
    pub sig_file: i64,
}

/// Chromium `Host_10`/`Host_11` callback signature passed into `CreateCdmInstance`.
pub type GetCdmHostFunc =
    unsafe extern "C" fn(host_interface_version: c_int, user_data: *mut c_void) -> *mut c_void;

/// C ABI signature for `InitializeCdmModule_4`.
pub type InitializeCdmModule4Fn = unsafe extern "C" fn();

/// C ABI signature for `DeinitializeCdmModule`.
pub type DeinitializeCdmModuleFn = unsafe extern "C" fn();

/// C ABI signature for `CreateCdmInstance`.
pub type CreateCdmInstanceFn = unsafe extern "C" fn(
    cdm_interface_version: c_int,
    key_system: *const c_char,
    key_system_size: u32,
    get_cdm_host_func: GetCdmHostFunc,
    user_data: *mut c_void,
) -> *mut c_void;

/// C ABI signature for `GetCdmVersion`.
pub type GetCdmVersionFn = unsafe extern "C" fn() -> *const c_char;

/// C ABI signature for `VerifyCdmHost_0` (Widevine VMP host signature check).
pub type VerifyCdmHost0Fn =
    unsafe extern "C" fn(host_files: *const CdmHostFile, num_files: u32) -> bool;

/// C++ virtual table layout contract for `cdm::Buffer`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CdmBufferVTable {
    pub destroy: unsafe extern "C" fn(this: *mut c_void),
    pub capacity: unsafe extern "C" fn(this: *const c_void) -> u32,
    pub data: unsafe extern "C" fn(this: *mut c_void) -> *mut u8,
    pub set_size: unsafe extern "C" fn(this: *mut c_void, size: u32),
    pub size: unsafe extern "C" fn(this: *const c_void) -> u32,
}

/// C++ virtual table layout contract for `cdm::DecryptedBlock`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CdmDecryptedBlockVTable {
    pub set_decrypted_buffer: unsafe extern "C" fn(this: *mut c_void, buffer: *mut c_void),
    pub decrypted_buffer: unsafe extern "C" fn(this: *mut c_void) -> *mut c_void,
    pub set_timestamp: unsafe extern "C" fn(this: *mut c_void, timestamp: i64),
    pub timestamp: unsafe extern "C" fn(this: *const c_void) -> i64,
}

/// Core method table slice for `ContentDecryptionModule_10` / `ContentDecryptionModule_11`.
///
/// Matches the leading C++ virtual slots in Chromium's `content_decryption_module.h` (`CDM_10`
/// and `CDM_11` share this prefix for session lifecycle and `Decrypt`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CdmModuleV10VTable {
    pub initialize: unsafe extern "C" fn(
        this: *mut c_void,
        allow_distinctive_identifier: bool,
        allow_persistent_state: bool,
        use_hw_secure_codecs: bool,
    ),
    pub get_status_for_policy: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        policy: *const c_void,
    ),
    pub set_server_certificate: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        server_certificate_data: *const u8,
        server_certificate_data_size: u32,
    ),
    pub create_session_and_generate_request: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_type: u32,
        init_data_type: u32,
        init_data: *const u8,
        init_data_size: u32,
    ),
    pub load_session: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_type: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub update_session: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
        response: *const u8,
        response_size: u32,
    ),
    pub close_session: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub remove_session: unsafe extern "C" fn(
        this: *mut c_void,
        promise_id: u32,
        session_id: *const c_char,
        session_id_size: u32,
    ),
    pub timer_expired: unsafe extern "C" fn(this: *mut c_void, context: *mut c_void),
    pub decrypt: unsafe extern "C" fn(
        this: *mut c_void,
        encrypted_buffer: *const CdmInputBufferV2,
        decrypted_block: *mut c_void,
    ) -> CdmStatus,
}

/// Summary report returned after validating and probing an installed Widevine CDM library.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WidevineProbeReport {
    pub key_system: String,
    pub path: PathBuf,
    pub version: String,
    pub supported_interfaces: Vec<i32>,
    pub has_deinitialize: bool,
    pub has_vmp_verify_host: bool,
}

/// Validates that a CDM shared library path is safe to `dlopen`:
/// - Must exist and be a regular file (never a symlink, directory, or FIFO).
/// - Its immediate parent directory must not be a symlink.
/// - On Unix, neither the library file nor its immediate parent directory may be world-writable
///   (`mode & 0o002 == 0`), blocking local binary-swap / `/tmp` hijacking attacks.
/// - When `enforce_expected_filename` is `true`, verifies the file basename matches
///   [`WIDEVINE_CDM_FILENAME`].
pub fn validate_module_path(path: &Path, enforce_expected_filename: bool) -> CdmResult<PathBuf> {
    if !path.is_absolute() {
        return Err(CdmError::UnsafeModulePath {
            path: path.to_path_buf(),
            reason: "CDM module path must be absolute".to_owned(),
        });
    }

    if enforce_expected_filename {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name != WIDEVINE_CDM_FILENAME {
            return Err(CdmError::UnsafeModulePath {
                path: path.to_path_buf(),
                reason: format!(
                    "unexpected CDM filename '{name}'; expected '{WIDEVINE_CDM_FILENAME}'"
                ),
            });
        }
    }

    let meta = fs::symlink_metadata(path).map_err(|err| CdmError::UnsafeModulePath {
        path: path.to_path_buf(),
        reason: format!("cannot stat CDM binary: {err}"),
    })?;
    if meta.file_type().is_symlink() {
        return Err(CdmError::UnsafeModulePath {
            path: path.to_path_buf(),
            reason: "CDM binary cannot be a symbolic link".to_owned(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(CdmError::UnsafeModulePath {
            path: path.to_path_buf(),
            reason: "CDM path must be a regular file".to_owned(),
        });
    }

    let parent = path.parent().ok_or_else(|| CdmError::UnsafeModulePath {
        path: path.to_path_buf(),
        reason: "CDM path has no parent directory".to_owned(),
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|err| CdmError::UnsafeModulePath {
        path: path.to_path_buf(),
        reason: format!("cannot stat CDM parent directory: {err}"),
    })?;
    if parent_meta.file_type().is_symlink() {
        return Err(CdmError::UnsafeModulePath {
            path: path.to_path_buf(),
            reason: "CDM parent directory cannot be a symbolic link".to_owned(),
        });
    }
    if !parent_meta.file_type().is_dir() {
        return Err(CdmError::UnsafeModulePath {
            path: path.to_path_buf(),
            reason: "CDM parent path is not a directory".to_owned(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = meta.permissions().mode();
        if file_mode & 0o002 != 0 {
            return Err(CdmError::UnsafeModulePath {
                path: path.to_path_buf(),
                reason: format!("CDM binary is world-writable (mode {:04o})", file_mode & 0o7777),
            });
        }
        let parent_mode = parent_meta.permissions().mode();
        if parent_mode & 0o002 != 0 {
            return Err(CdmError::UnsafeModulePath {
                path: path.to_path_buf(),
                reason: format!(
                    "CDM parent directory '{}' is world-writable (mode {:04o})",
                    parent.display(),
                    parent_mode & 0o7777
                ),
            });
        }
    }

    fs::canonicalize(path).map_err(|err| CdmError::UnsafeModulePath {
        path: path.to_path_buf(),
        reason: format!("failed to canonicalize CDM path: {err}"),
    })
}

/// Returns the default opt-in Damascus CDM search paths (never silently scrapes other browsers).
#[must_use]
pub fn default_widevine_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(explicit) = std::env::var_os(ENV_WIDEVINE_CDM_PATH)
        && !explicit.is_empty()
    {
        paths.push(PathBuf::from(explicit));
    }

    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from) {
        #[cfg(target_os = "macos")]
        {
            paths.push(
                home.join("Library/Application Support/Damascus/CDM/WidevineCdm")
                    .join(WIDEVINE_CDM_FILENAME),
            );
        }
        #[cfg(target_os = "linux")]
        {
            let data_home = std::env::var_os("XDG_DATA_HOME")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"));
            paths.push(
                data_home
                    .join("damascus/cdm/widevine")
                    .join(WIDEVINE_CDM_FILENAME),
            );
        }
    }

    paths
}

/// Handle to a dynamically loaded, symbol-verified Widevine `CDM_10/11` module.
pub struct LoadedWidevineModule {
    _library: Library,
    report: WidevineProbeReport,
    initialize_fn: InitializeCdmModule4Fn,
    deinitialize_fn: Option<DeinitializeCdmModuleFn>,
    create_instance_fn: CreateCdmInstanceFn,
    verify_host_fn: Option<VerifyCdmHost0Fn>,
    initialized: bool,
}

impl LoadedWidevineModule {
    /// Validates `path`, loads the dynamic library, and verifies all required Chromium CDM symbols.
    pub fn load(path: &Path) -> CdmResult<Self> {
        Self::load_with_options(path, true)
    }

    /// Same as [`Self::load`], allowing test fixtures to bypass the strict filename check while
    /// keeping symlink, regular-file, and world-writable protections enforced.
    pub fn load_with_options(path: &Path, enforce_expected_filename: bool) -> CdmResult<Self> {
        let safe_path = validate_module_path(path, enforce_expected_filename)?;

        // SAFETY: Path safety (regular file, non-symlink, non-world-writable binary & parent)
        // has been verified above; loading a user-installed CDM dynamic library is explicitly
        // gated on user opt-in and runs inside the isolated `cdm-host` process.
        let library = unsafe { Library::new(&safe_path) }.map_err(|err| {
            CdmError::ModuleLoadFailed {
                path: safe_path.clone(),
                detail: err.to_string(),
            }
        })?;

        // SAFETY: Checking exact C ABI symbol signatures defined by Chromium `CDM_10/11`.
        let initialize_fn: InitializeCdmModule4Fn = unsafe {
            let sym: Symbol<'_, InitializeCdmModule4Fn> = library
                .get(SYMBOL_INITIALIZE_CDM_MODULE_4)
                .map_err(|_| CdmError::MissingCdmSymbol {
                    path: safe_path.clone(),
                    symbol: "InitializeCdmModule_4",
                })?;
            *sym
        };

        let create_instance_fn: CreateCdmInstanceFn = unsafe {
            let sym: Symbol<'_, CreateCdmInstanceFn> = library
                .get(SYMBOL_CREATE_CDM_INSTANCE)
                .map_err(|_| CdmError::MissingCdmSymbol {
                    path: safe_path.clone(),
                    symbol: "CreateCdmInstance",
                })?;
            *sym
        };

        let get_version_fn: GetCdmVersionFn = unsafe {
            let sym: Symbol<'_, GetCdmVersionFn> = library
                .get(SYMBOL_GET_CDM_VERSION)
                .map_err(|_| CdmError::MissingCdmSymbol {
                    path: safe_path.clone(),
                    symbol: "GetCdmVersion",
                })?;
            *sym
        };

        let deinitialize_fn: Option<DeinitializeCdmModuleFn> = unsafe {
            library
                .get::<DeinitializeCdmModuleFn>(SYMBOL_DEINITIALIZE_CDM_MODULE)
                .ok()
                .map(|sym| *sym)
        };

        let verify_host_fn: Option<VerifyCdmHost0Fn> = unsafe {
            library
                .get::<VerifyCdmHost0Fn>(SYMBOL_VERIFY_CDM_HOST_0)
                .ok()
                .map(|sym| *sym)
        };

        // SAFETY: `GetCdmVersion` returns a static NUL-terminated ASCII version string or NULL.
        let version = unsafe {
            let ptr = get_version_fn();
            if ptr.is_null() {
                "unknown".to_owned()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };

        let report = WidevineProbeReport {
            key_system: WIDEVINE_KEY_SYSTEM.to_owned(),
            path: safe_path,
            version,
            supported_interfaces: vec![CDM_INTERFACE_VERSION_11, CDM_INTERFACE_VERSION_10],
            has_deinitialize: deinitialize_fn.is_some(),
            has_vmp_verify_host: verify_host_fn.is_some(),
        };

        Ok(Self {
            _library: library,
            report,
            initialize_fn,
            deinitialize_fn,
            create_instance_fn,
            verify_host_fn,
            initialized: false,
        })
    }

    /// Returns the probed ABI report for this loaded module.
    #[must_use]
    pub fn report(&self) -> &WidevineProbeReport {
        &self.report
    }

    /// Returns whether `VerifyCdmHost_0` (Widevine VMP) is exported by this binary.
    #[must_use]
    pub fn has_vmp_verify_host(&self) -> bool {
        self.verify_host_fn.is_some()
    }

    /// Calls `InitializeCdmModule_4()` once (idempotent).
    pub fn initialize_module(&mut self) {
        if !self.initialized {
            // SAFETY: Validated `InitializeCdmModule_4` symbol from loaded CDM library.
            unsafe { (self.initialize_fn)() };
            self.initialized = true;
        }
    }

    /// Returns the validated `CreateCdmInstance` function pointer for host integration.
    #[must_use]
    pub fn create_instance_fn(&self) -> CreateCdmInstanceFn {
        self.create_instance_fn
    }
}

impl Drop for LoadedWidevineModule {
    fn drop(&mut self) {
        if self.initialized
            && let Some(deinit) = self.deinitialize_fn
        {
            // SAFETY: Paired with `InitializeCdmModule_4` before `_library` drops.
            unsafe { deinit() };
        }
    }
}

/// Fail-closed search for an installed Widevine `CDM_10/11` binary across `search_paths`.
///
/// Returns [`CdmError::ModuleNotInstalled`] if no candidate exists on disk, or a typed path/ABI
/// error if a candidate exists but is unsafe or missing required symbols.
pub fn probe_installed_widevine(search_paths: &[PathBuf]) -> CdmResult<WidevineProbeReport> {
    for candidate in search_paths {
        if fs::symlink_metadata(candidate).is_ok() {
            let loaded = LoadedWidevineModule::load(candidate)?;
            return Ok(loaded.report().clone());
        }
    }

    Err(CdmError::ModuleNotInstalled {
        key_system: WIDEVINE_KEY_SYSTEM.to_owned(),
        searched_paths: search_paths.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn abi_structs_have_valid_c_layout() {
        assert_eq!(size_of::<CdmSubsampleEntry>(), 8);
        assert_eq!(align_of::<CdmSubsampleEntry>(), 4);
        assert_eq!(size_of::<CdmPattern>(), 8);
        assert!(size_of::<CdmInputBufferV2>() >= 56);
        assert!(size_of::<CdmModuleV10VTable>() == 10 * size_of::<usize>());
    }

    #[test]
    fn probe_missing_widevine_fails_closed() {
        let missing = vec![PathBuf::from(
            "/nonexistent-damascus-cdm-dir/libwidevinecdm.dylib",
        )];
        let err = probe_installed_widevine(&missing).expect_err("must fail closed");
        assert!(matches!(err, CdmError::ModuleNotInstalled { .. }));
        assert_eq!(err.code(), "MODULE_NOT_INSTALLED");
    }

    #[cfg(unix)]
    #[test]
    fn path_validator_rejects_symlinks_and_world_writable_dirs() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().expect("tempdir");
        // Make an explicitly private 0700 dir.
        let safe_dir = tmp.path().join("safe_cdm");
        fs::create_dir(&safe_dir).unwrap();
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let real_bin = safe_dir.join(WIDEVINE_CDM_FILENAME);
        fs::write(&real_bin, b"not-a-real-dylib").unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(validate_module_path(&real_bin, true).is_ok());

        // Symlink binary must be rejected.
        let sym_dir = tmp.path().join("sym_cdm");
        fs::create_dir(&sym_dir).unwrap();
        fs::set_permissions(&sym_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sym_bin = sym_dir.join(WIDEVINE_CDM_FILENAME);
        symlink(&real_bin, &sym_bin).unwrap();
        assert!(matches!(
            validate_module_path(&sym_bin, true),
            Err(CdmError::UnsafeModulePath { .. })
        ));

        // World-writable directory must be rejected.
        let ww_dir = tmp.path().join("ww_cdm");
        fs::create_dir(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let ww_bin = ww_dir.join(WIDEVINE_CDM_FILENAME);
        fs::write(&ww_bin, b"not-a-real-dylib").unwrap();
        fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            validate_module_path(&ww_bin, true),
            Err(CdmError::UnsafeModulePath { .. })
        ));

        // World-writable file in safe dir must be rejected.
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            validate_module_path(&real_bin, true),
            Err(CdmError::UnsafeModulePath { .. })
        ));
    }
}
