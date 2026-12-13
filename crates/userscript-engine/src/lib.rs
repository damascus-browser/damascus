//! Native Tampermonkey / Greasemonkey Userscript Engine (`userscript-engine`).
//!
//! - **`metadata`**: Complete `==UserScript==` block parser (`@name`, `@namespace`, `@version`,
//!   `@match`, `@include`, `@exclude`, `@run-at`, `@grant`, `@require`, `@resource`, `@connect`,
//!   `@inject-into`, `@noframes`, `@updateURL`, `@downloadURL`, `@icon`).
//! - **`matcher`**: Compiled Chrome/Firefox `@match` (`<all_urls>`, `*://*.example.com/*`),
//!   Tampermonkey `@include`/`@exclude` globs & `/regex/` patterns, and `@noframes` filtering.
//! - **`storage`**: Persistent `rusqlite` WAL per-script KV store with synchronous `document-start`
//!   snapshot export + SHA-256 integrity-verified `@require` / `@resource` cache.
//! - **`bridge`**: Privileged `GM_*` / `GM.*` Rust IPC handler with SSRF-hardened `@connect`
//!   `GM_xmlhttpRequest` + CSP-immune isolated JS world preamble builder with least-privilege
//!   grants and safe structured-clone `unsafeWindow` isolation.
//! - **`installer`**: `.user.js` navigation detector, structured [`UserscriptInstallDiff`], and
//!   persistent SQLite-backed revision registry (install, upgrade, enable/disable, uninstall, rollback).

pub mod bridge;
pub mod installer;
pub mod matcher;
pub mod metadata;
pub mod storage;

pub use bridge::{
    BridgeError, GmBridge, GmBridgePolicy, GmBridgeRequest, GmBridgeResponse, GmNotificationEvent,
    GmXhrRequest, GmXhrResponse, IsolatedWorldBundle, KV_FLUSH_DEBOUNCE_MS, RegisteredMenuCommand,
    build_gm_info_json, build_isolated_world_bundle, validate_connect_target,
};
pub use installer::{
    GM_STORAGE_VISIBILITY_WARNING, InstalledUserscript, UserscriptInstallDiff, UserscriptRegistry,
    compute_install_diff, is_userscript_navigation,
};
pub use matcher::{CompiledScriptMatcher, MatcherError};
pub use metadata::{
    GmGrant, InjectInto, MetadataError, ParsedUserscript, RequireDecl, ResourceDecl, RunAt,
    UserscriptMetadata, compute_script_id, parse_userscript, sha256_hex,
};
pub use storage::{CachedAsset, StorageError, UserscriptStorage};
