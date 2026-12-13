//! LLM-Driven Self-Modifying Plugin Runtime ("Malleable Browser" Forge — `plugin-forge`).
//!
//! Hardened to ADR-0008 v2 Gate-0 invariants:
//! - **`origin_policy`:** Shared public-hostname, `match_origins`, sensitive-origin, and `http(s)`
//!   navigation URL validators.
//! - **`manifest`:** Declarative `plugin.toml` parser, fail-closed security invariants, runtime
//!   `request-host-permission` / `alarms` / tab-navigation validators, and [`CapabilityDiff`].
//! - **`lint`:** Advisory `oxc_parser` AST lint + TypeScript-to-JavaScript type stripper.
//! - **`sandbox`:** Ephemeral `wasmtime` sandbox with CPU fuel, `16/64 MiB` linear-memory caps,
//!   global (`<= 4`) & per-plugin (`1`) Store concurrency limits, and guaranteed `Store` teardown.
//! - **`acp` & `providers`:** Contained ACP CLI delegation (Seatbelt/bwrap, `env_clear`, `0700`
//!   temp cwd, permission auto-rejection, `session/update` streaming), BYOK HTTPS-only + pinned
//!   vendor hosts + zeroized wire, and local Ollama/MLX loopback provider.
//! - **`redactor`:** Deterministic Mode 2 pre-egress secret redactor + "What Leaves This Device"
//!   preview + local-only sensitive origin guard.
//! - **`quarantine`:** Closed-vocabulary two-pass source-assisted OSS porting + deterministic SPDX
//!   license gate + zero LLM `wasm_bytes` enforcement.
//! - **`store`:** Content-addressed SHA-256 revision store, 3-trap auto-disable circuit breaker,
//!   1-click rollback, and `--safe-mode` bypass.

pub mod acp;
pub mod lint;
pub mod manifest;
pub mod origin_policy;
pub mod providers;
pub mod quarantine;
pub mod redactor;
pub mod sandbox;
pub mod store;

pub use acp::{
    AcpCliProvider, AcpCliSpec, AcpSandboxBackend, AcpSandboxPolicy, AcpSessionTranscript,
    build_bwrap_args, build_seatbelt_profile, discover_acp_clis, proxy_target_allowed,
};
pub use lint::{LintAndStripReport, LintSeverity, LintViolation, lint_and_strip_source};
pub use manifest::{
    CapabilityDiff, DEFAULT_MAX_FUEL, DEFAULT_MAX_MEMORY_BYTES, DEFAULT_STORAGE_QUOTA_BYTES,
    MAX_ALARMS_PER_PLUGIN, MAX_FUEL_HARD_CAP, MAX_MEMORY_BYTES_HARD_CAP, MIN_ALARM_PERIOD_SECS,
    ManifestError, PluginCapabilities, PluginManifest, PluginRuntimeKind, RunAtTiming, UiSlotKind,
    UpstreamProvenance, validate_alarm_schedule, validate_request_host_permission,
    validate_tab_navigation_url,
};
pub use origin_policy::{
    MAX_MATCH_ORIGINS, is_broad_origin_pattern, is_forbidden_ip, is_loopback_host,
    is_sensitive_origin_host, validate_match_origin_pattern, validate_navigation_url,
    validate_public_hostname,
};
pub use providers::{
    ByokApiProvider, ByokDialect, ForgeLlmProvider, ForgePromptRequest, ForgePromptResponse,
    ForgeProviderKind, ForgeSecurityError, LocalModelDialect, LocalModelProvider,
    ProviderToolCapability, validate_byok_endpoint,
};
pub use quarantine::{
    BehaviorTag, BehavioralSpec, ClosedBehavioralSpec, ForgeVerificationReport, ForgedPluginBundle,
    QuarantineSanitizeReport, UiSurfaceTag, build_plugin_from_sanitized_spec, detect_spdx_hint,
    extract_quarantined_oss_spec, read_oss_repo_for_quarantine, sanitize_behavioral_spec,
    validate_spdx_license_compatible, verify_forged_bundle,
};
pub use redactor::{
    DebugContextInput, EgressPreview, FormFieldInput, NetworkRecordInput, RedactionCounts,
    RedactionPolicy, prepare_mode2_egress, redact_form_field, redact_headers, redact_text,
    redact_url, requires_local_model_only,
};
pub use sandbox::{
    BROWSER_PLUGIN_WIT, EphemeralWasmSandbox, MAX_GLOBAL_ACTIVE_STORES, SandboxError,
    SandboxExecutionResult, wrap_isolated_world_script,
};
pub use store::{CIRCUIT_BREAKER_TRAP_LIMIT, PluginRevision, PluginStateRecord, PluginStore};
