//! Isolated out-of-process Content Decryption Module (`cdm-host`) runtime for Damascus.
//!
//! Modeled after Firefox's Gecko Media Plugin (GMP) process boundary:
//! - **Built-in W3C ClearKey (`org.w3.clearkey`):** Real `cenc`/`keyids`/`webm` initData parsing,
//!   W3C JSON license request generation, strict JWK key-set parsing with `Zeroize`-protected key
//!   tables, and real ISO/IEC 23001-7 **AES-128-CTR CENC** sample & subsample decryption.
//! - **Chromium `ContentDecryptionModule_10/11` Widevine L3 Loader:** Clean-room FFI ABI
//!   declarations (`widevine_abi`) and fail-closed dynamic loader checking path safety (no
//!   symlinks, no world-writable files/dirs) and exported C ABI symbols.
//! - **Zero-Network Sandboxed IPC Daemon (`ipc`):** `0700` parent-dir validated `0600` Unix domain
//!   socket with peer-UID verification, per-client session isolation, bounded concurrency,
//!   parent-authenticated shutdown, bounded binary framing (`CDM1`), and
//!   `browser_ipc::sandbox::apply_renderer_sandbox_with_options(..., SandboxOptions::zero_network())`
//!   integration enforcing zero network access and zero filesystem writes inside `cdm-host`.

pub mod clearkey;
pub mod error;
pub mod ipc;
pub mod widevine_abi;

pub use clearkey::{
    CLEARKEY_KEY_SYSTEM, CLEARKEY_PSSH_SYSTEM_ID, ClearKeyCdm, ClearKeyMaterial, CreatedSession,
    InitDataType, KeyStatus, MAX_ACTIVE_SESSIONS, MAX_KEYS_PER_PAYLOAD, SessionType,
    SubsampleEntry, WIDEVINE_KEY_SYSTEM, build_clearkey_cenc_pssh, decrypt_cenc_aes128_ctr,
    encode_b64url, generate_license_request, key_id_to_hex, parse_init_data, parse_jwk_key_set,
};
pub use error::{CdmError, CdmResult};
pub use ipc::{
    CdmIpcClient, CdmIpcServer, CdmRequest, CdmResponse, CdmService, IPC_FRAME_MAGIC,
    KeyStatusEntry, KeySystemCapability, MAX_CONCURRENT_CLIENTS, MAX_IPC_FRAME_BYTES,
    apply_cdm_sandbox, build_cdm_sandbox_config, read_framed_message, write_framed_message,
};
#[cfg(unix)]
pub use ipc::verify_peer_is_same_user;
pub use widevine_abi::{
    CDM_INTERFACE_VERSION_10, CDM_INTERFACE_VERSION_11, CdmBufferVTable, CdmDecryptedBlockVTable,
    CdmEncryptionScheme, CdmHostFile, CdmInputBufferV2, CdmModuleV10VTable, CdmPattern, CdmStatus,
    CdmSubsampleEntry, CreateCdmInstanceFn, DeinitializeCdmModuleFn, ENV_WIDEVINE_CDM_PATH,
    GetCdmHostFunc, GetCdmVersionFn, InitializeCdmModule4Fn, LoadedWidevineModule,
    SYMBOL_CREATE_CDM_INSTANCE, SYMBOL_DEINITIALIZE_CDM_MODULE, SYMBOL_GET_CDM_VERSION,
    SYMBOL_INITIALIZE_CDM_MODULE_4, SYMBOL_VERIFY_CDM_HOST_0, VerifyCdmHost0Fn,
    WIDEVINE_CDM_FILENAME, WidevineProbeReport, default_widevine_search_paths,
    probe_installed_widevine, validate_module_path,
};
