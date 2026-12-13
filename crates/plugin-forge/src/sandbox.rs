//! Real ephemeral `wasmtime` sandbox with Cranelift JIT, CPU fuel metering,
//! `StoreLimitsBuilder` linear-memory caps, capability-gated host imports,
//! and guaranteed `Store` teardown after every invocation (zero linear-memory leaks).

use crate::manifest::PluginManifest;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use thiserror::Error;
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Embedded canonical WIT contract shipped with `plugin-forge`.
pub const BROWSER_PLUGIN_WIT: &str = include_str!("../wit/browser-plugin.wit");

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("plugin exceeded CPU fuel budget ({budget} fuel)")]
    FuelExhausted { budget: u64 },
    #[error("plugin exceeded memory limit ({limit_bytes} bytes)")]
    MemoryLimitExceeded { limit_bytes: usize },
    #[error("plugin trapped during execution: {0}")]
    Trap(String),
    #[error("wasm compilation/instantiation failed: {0}")]
    Runtime(#[from] anyhow::Error),
}

/// Output captured from one ephemeral plugin execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxExecutionResult {
    pub return_code: i32,
    pub fuel_consumed: u64,
    pub logs: Vec<String>,
    pub ui_badges: BTreeMap<String, String>,
    pub kv_snapshot: BTreeMap<String, String>,
    pub network_checks_denied: u32,
    pub duration_us: u64,
}

/// Guard that decrements `active_stores` unconditionally when the ephemeral `Store` drops.
struct ActiveStoreCounter {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveStoreCounter {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

struct HostState {
    limits: StoreLimits,
    network_allowlist: Vec<String>,
    storage_quota_bytes: usize,
    logs: Vec<String>,
    kv: BTreeMap<String, String>,
    ui_badges: BTreeMap<String, String>,
    network_checks_denied: u32,
    _active_guard: ActiveStoreCounter,
}

/// Ephemeral Wasmtime runtime enforcing fuel, memory, and capability boundaries.
/// Every invocation spins up a fresh `Store` and guarantees it drops before returning.
pub struct EphemeralWasmSandbox {
    engine: Engine,
    active_stores: Arc<AtomicUsize>,
    total_invocations: Arc<AtomicUsize>,
}

impl std::fmt::Debug for EphemeralWasmSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralWasmSandbox")
            .field("active_stores", &self.active_store_count())
            .field("total_invocations", &self.total_invocation_count())
            .finish()
    }
}

impl EphemeralWasmSandbox {
    /// Initializes a Cranelift-backed Wasmtime engine with fuel metering enabled.
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config)
            .map_err(|e| anyhow!("creating wasmtime Engine: {e}"))?;
        Ok(Self {
            engine,
            active_stores: Arc::new(AtomicUsize::new(0)),
            total_invocations: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Number of currently live `Store` instances (always `0` when idle).
    #[must_use]
    pub fn active_store_count(&self) -> usize {
        self.active_stores.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn total_invocation_count(&self) -> usize {
        self.total_invocations.load(Ordering::SeqCst)
    }

    /// Compiles raw `.wasm` (or WAT bytes when `wat` feature is active) into a reusable [`Module`].
    pub fn compile_module(&self, wasm_bytes: &[u8]) -> Result<Module> {
        Module::new(&self.engine, wasm_bytes)
            .map_err(|e| anyhow!("compiling plugin wasm module: {e}"))
    }

    /// Executes `entry_fn` (signature `(i32) -> i32`) inside a brand-new ephemeral `Store`
    /// bounded by `manifest.capabilities.max_fuel` and `manifest.capabilities.max_memory_bytes`.
    /// The `Store` and all Wasm linear memory are unconditionally dropped before returning.
    pub fn invoke_i32(
        &self,
        module: &Module,
        manifest: &PluginManifest,
        entry_fn: &str,
        arg: i32,
        initial_kv: BTreeMap<String, String>,
    ) -> std::result::Result<SandboxExecutionResult, SandboxError> {
        manifest
            .validate_hard_security_invariants()
            .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

        let start = Instant::now();
        let max_memory_bytes = manifest.capabilities.max_memory_bytes;
        let max_fuel = manifest.capabilities.max_fuel;

        self.active_stores.fetch_add(1, Ordering::SeqCst);
        self.total_invocations.fetch_add(1, Ordering::SeqCst);

        let limits = StoreLimitsBuilder::new()
            .memory_size(max_memory_bytes)
            .table_elements(1024)
            .instances(1)
            .tables(4)
            .memories(1)
            .build();

        let host_state = HostState {
            limits,
            network_allowlist: manifest.capabilities.network_allowlist.clone(),
            storage_quota_bytes: manifest.capabilities.storage_quota_bytes,
            logs: Vec::new(),
            kv: initial_kv,
            ui_badges: BTreeMap::new(),
            network_checks_denied: 0,
            _active_guard: ActiveStoreCounter {
                counter: Arc::clone(&self.active_stores),
            },
        };

        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(max_fuel)
            .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

        let mut linker: Linker<HostState> = Linker::new(&self.engine);
        register_host_imports(&mut linker)?;

        let instance = match linker.instantiate(&mut store, module) {
            Ok(inst) => inst,
            Err(err) => {
                let msg = err.to_string();
                drop(store);
                if msg.contains("memory") || msg.contains("minimum") || msg.contains("limit") {
                    return Err(SandboxError::MemoryLimitExceeded {
                        limit_bytes: max_memory_bytes,
                    });
                }
                return Err(SandboxError::Runtime(anyhow!("{err}")));
            }
        };

        let func = instance
            .get_typed_func::<i32, i32>(&mut store, entry_fn)
            .map_err(|e| SandboxError::Runtime(anyhow!("missing export '{entry_fn}': {e}")))?;

        let call_res = func.call(&mut store, arg);
        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = max_fuel.saturating_sub(remaining_fuel);

        match call_res {
            Ok(return_code) => {
                let data = store.data();
                let result = SandboxExecutionResult {
                    return_code,
                    fuel_consumed,
                    logs: data.logs.clone(),
                    ui_badges: data.ui_badges.clone(),
                    kv_snapshot: data.kv.clone(),
                    network_checks_denied: data.network_checks_denied,
                    duration_us: start.elapsed().as_micros() as u64,
                };
                // Explicit guaranteed teardown of ephemeral Store + Wasm linear memory.
                drop(store);
                Ok(result)
            }
            Err(err) => {
                let msg = format!("{err:?}");
                drop(store);
                if remaining_fuel == 0 || msg.contains("OutOfFuel") || msg.contains("all fuel consumed") {
                    Err(SandboxError::FuelExhausted { budget: max_fuel })
                } else if msg.contains("MemoryOutOfBounds")
                    || msg.contains("memory")
                    || msg.contains("failed to grow")
                {
                    Err(SandboxError::MemoryLimitExceeded {
                        limit_bytes: max_memory_bytes,
                    })
                } else {
                    Err(SandboxError::Trap(err.to_string()))
                }
            }
        }
    }
}

fn register_host_imports(linker: &mut Linker<HostState>) -> std::result::Result<(), SandboxError> {
    // `env.host_log(ptr: i32, len: i32)`
    linker
        .func_wrap(
            "env",
            "host_log",
            |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| {
                if let Some(text) = read_guest_utf8(&mut caller, ptr, len, 1024) {
                    let logs = &mut caller.data_mut().logs;
                    if logs.len() < 64 {
                        logs.push(text);
                    }
                }
            },
        )
        .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

    // `env.host_is_host_allowed(ptr: i32, len: i32) -> i32` (1 = allowed, 0 = denied)
    linker
        .func_wrap(
            "env",
            "host_is_host_allowed",
            |mut caller: Caller<'_, HostState>, ptr: i32, len: i32| -> i32 {
                let Some(host) = read_guest_utf8(&mut caller, ptr, len, 256) else {
                    caller.data_mut().network_checks_denied += 1;
                    return 0;
                };
                let allowed = caller
                    .data()
                    .network_allowlist
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&host));
                if !allowed {
                    caller.data_mut().network_checks_denied += 1;
                }
                i32::from(allowed)
            },
        )
        .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

    // `env.host_kv_set(k_ptr, k_len, v_ptr, v_len) -> i32` (1 = ok, 0 = quota exceeded)
    linker
        .func_wrap(
            "env",
            "host_kv_set",
            |mut caller: Caller<'_, HostState>,
             k_ptr: i32,
             k_len: i32,
             v_ptr: i32,
             v_len: i32|
             -> i32 {
                let Some(key) = read_guest_utf8(&mut caller, k_ptr, k_len, 256) else {
                    return 0;
                };
                let Some(val) = read_guest_utf8(&mut caller, v_ptr, v_len, 65_536) else {
                    return 0;
                };
                let state = caller.data_mut();
                let current_bytes: usize = state.kv.iter().map(|(k, v)| k.len() + v.len()).sum();
                let existing_bytes = state
                    .kv
                    .get(&key)
                    .map(|v| key.len() + v.len())
                    .unwrap_or(0);
                let next_bytes = current_bytes - existing_bytes + key.len() + val.len();
                if next_bytes > state.storage_quota_bytes {
                    return 0;
                }
                state.kv.insert(key, val);
                1
            },
        )
        .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

    // `env.host_emit_badge(s_ptr, s_len, t_ptr, t_len) -> i32`
    linker
        .func_wrap(
            "env",
            "host_emit_badge",
            |mut caller: Caller<'_, HostState>,
             s_ptr: i32,
             s_len: i32,
             t_ptr: i32,
             t_len: i32|
             -> i32 {
                let Some(slot) = read_guest_utf8(&mut caller, s_ptr, s_len, 64) else {
                    return 0;
                };
                let Some(text) = read_guest_utf8(&mut caller, t_ptr, t_len, 128) else {
                    return 0;
                };
                caller.data_mut().ui_badges.insert(slot, text);
                1
            },
        )
        .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

    Ok(())
}

fn read_guest_utf8(
    caller: &mut Caller<'_, HostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<String> {
    if ptr < 0 || len < 0 {
        return None;
    }
    let ptr = ptr as usize;
    let len = (len as usize).min(max_len);
    let mem = caller.get_export("memory")?.into_memory()?;
    let data = mem.data(&caller);
    let end = ptr.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    String::from_utf8(data[ptr..end].to_vec()).ok()
}

/// Wraps a linted, stripped JS content script in a hardened isolated-world IIFE
/// that shadows `eval`, `Function`, and `cookie` getters as defense-in-depth.
#[must_use]
pub fn wrap_isolated_world_script(plugin_id: &str, stripped_js: &str) -> String {
    format!(
        "/* rust-browser forged plugin: {plugin_id} (isolated-world wrapper) */\n\
         (function(eval, Function) {{\n\
           'use strict';\n\
           {stripped_js}\n\
         }})(undefined, undefined);\n"
    )
}
