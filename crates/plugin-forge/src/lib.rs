//! LLM-Driven Self-Modifying Plugin Runtime ("Malleable Browser" Forge — `plugin-forge`).
//!
//! - **`manifest`:** Declarative `plugin.toml` parser, hard-locked default-deny zero-network &
//!   zero-cookie/password invariants, and structured [`CapabilityDiff`] cards.
//! - **`lint`:** Real `oxc_parser` AST security linter + TypeScript-to-JavaScript type stripper.
//! - **`sandbox`:** Real ephemeral `wasmtime` sandbox with Cranelift, CPU fuel metering,
//!   `StoreLimitsBuilder` RAM caps, capability-gated host imports, and guaranteed `Store` teardown.
//! - **`providers`:** Three equal LLM providers — ACP local CLIs, BYOK HTTPS APIs, and local Ollama/MLX.
//! - **`quarantine`:** True CaMeL 2-pass Quarantined OSS Repo Reader + deterministic sanitization
//!   firewall + 4-stage pre-activation verification gate (incl. `LayaGuardAuditor`).
//! - **`store`:** Content-addressed SHA-256 revision store, 3-trap auto-disable circuit breaker,
//!   1-click rollback, and `--safe-mode` bypass.

pub mod lint;
pub mod manifest;
pub mod providers;
pub mod quarantine;
pub mod sandbox;
pub mod store;

pub use lint::{LintAndStripReport, LintSeverity, LintViolation, lint_and_strip_source};
pub use manifest::{
    CapabilityDiff, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_STORAGE_QUOTA_BYTES,
    ManifestError, PluginCapabilities, PluginManifest, PluginRuntimeKind, UiSlotKind,
    UpstreamProvenance,
};
pub use providers::{
    AcpCliProvider, AcpCliSpec, ByokApiProvider, ByokDialect, ForgeLlmProvider, ForgePromptRequest,
    ForgePromptResponse, ForgeProviderKind, LocalModelDialect, LocalModelProvider,
    discover_acp_clis,
};
pub use quarantine::{
    BehavioralSpec, ForgeVerificationReport, ForgedPluginBundle, QuarantineSanitizeReport,
    build_plugin_from_sanitized_spec, extract_quarantined_oss_spec, read_oss_repo_for_quarantine,
    sanitize_behavioral_spec, verify_forged_bundle,
};
pub use sandbox::{
    BROWSER_PLUGIN_WIT, EphemeralWasmSandbox, SandboxError, SandboxExecutionResult,
    wrap_isolated_world_script,
};
pub use store::{CIRCUIT_BREAKER_TRAP_LIMIT, PluginRevision, PluginStateRecord, PluginStore};
