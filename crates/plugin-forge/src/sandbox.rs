//! Real ephemeral `wasmtime` sandbox with Cranelift JIT, precompiled `.cwasm` +
//! `wasmtime::InstancePre` caching (`< 1 ms` warm instantiation), CPU fuel metering,
//! `StoreLimitsBuilder` linear-memory caps, global (`<= 4`) & per-plugin (`1`) Store
//! concurrency caps, capability-gated host imports, and guaranteed `Store` teardown
//! immediately after every invocation (zero linear-memory leaks).

use crate::manifest::{MAX_FUEL_HARD_CAP, MAX_MEMORY_BYTES_HARD_CAP, PluginManifest};
use crate::wit_host::MAX_KV_VALUE_BYTES;
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;
use wasmtime::{
    Caller, Config, Engine, InstancePre, Linker, Module, Precompiled, Store, StoreLimits,
    StoreLimitsBuilder,
};

/// Embedded legacy v0.1 WIT contract shipped with `plugin-forge`.
pub const BROWSER_PLUGIN_WIT: &str = include_str!("../wit/browser-plugin.wit");
/// Embedded ADR-0008 v2.1 Two-Plane WIT v2 contract shipped with `plugin-forge`.
pub const BROWSER_PLUGIN_V2_WIT: &str = include_str!("../wit/browser-plugin-v2.wit");
/// Hard ceiling on simultaneously active Plane B `Store` instances across the entire browser
/// (ADR-0008 v2 §2.4: 2–4 globally, 1 per plugin).
pub const MAX_GLOBAL_ACTIVE_STORES: usize = 4;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("plugin exceeded CPU fuel budget ({budget} fuel)")]
    FuelExhausted { budget: u64 },
    #[error("plugin exceeded memory limit ({limit_bytes} bytes)")]
    MemoryLimitExceeded { limit_bytes: usize },
    #[error("concurrency limit exceeded (max {max_global} global stores, plugin '{plugin_id}')")]
    ConcurrencyLimitExceeded {
        max_global: usize,
        plugin_id: String,
    },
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

/// RAII guard that releases both the global counter and per-plugin slot unconditionally on drop.
struct ActiveStoreGuard {
    counter: Arc<AtomicUsize>,
    active_plugins: Arc<Mutex<HashSet<String>>>,
    plugin_id: String,
}

impl Drop for ActiveStoreGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
        let mut set = self
            .active_plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.remove(&self.plugin_id);
    }
}

/// Per-invocation Wasmtime host state (dropped immediately when the ephemeral `Store` drops).
pub struct HostState {
    limits: StoreLimits,
    network_allowlist: Vec<String>,
    storage_quota_bytes: usize,
    logs: Vec<String>,
    kv: BTreeMap<String, String>,
    ui_badges: BTreeMap<String, String>,
    network_checks_denied: u32,
    _active_guard: ActiveStoreGuard,
}

/// Reusable pre-linked Wasmtime handle backed by [`InstancePre`] and a verified `.cwasm` digest.
#[derive(Clone)]
pub struct PrecompiledPlugin {
    instance_pre: Arc<InstancePre<HostState>>,
    cwasm_sha256: String,
}

impl std::fmt::Debug for PrecompiledPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrecompiledPlugin")
            .field("cwasm_sha256", &self.cwasm_sha256)
            .finish()
    }
}

impl PrecompiledPlugin {
    /// Hex SHA-256 digest of the precompiled `.cwasm` artifact backing this handle.
    #[must_use]
    pub fn cwasm_sha256(&self) -> &str {
        &self.cwasm_sha256
    }
}

/// Ephemeral Wasmtime runtime enforcing fuel, memory, concurrency, and capability boundaries,
/// with a shared [`Linker`] + `.cwasm` / [`InstancePre`] cache for `< 1 ms` warm invocation.
pub struct EphemeralWasmSandbox {
    engine: Engine,
    linker: Linker<HostState>,
    max_global_stores: usize,
    active_stores: Arc<AtomicUsize>,
    active_plugins: Arc<Mutex<HashSet<String>>>,
    precompiled_cache: Mutex<HashMap<String, PrecompiledPlugin>>,
    total_invocations: Arc<AtomicUsize>,
}

impl std::fmt::Debug for EphemeralWasmSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralWasmSandbox")
            .field("max_global_stores", &self.max_global_stores)
            .field("active_stores", &self.active_store_count())
            .field("cached_precompiled", &self.cached_precompiled_count())
            .field("total_invocations", &self.total_invocation_count())
            .finish()
    }
}

impl EphemeralWasmSandbox {
    /// Initializes a Cranelift-backed Wasmtime engine with fuel metering, a shared pre-bound
    /// [`Linker`], and a global cap of [`MAX_GLOBAL_ACTIVE_STORES`] (`4`) concurrent `Store`s.
    pub fn new() -> Result<Self> {
        Self::with_max_global_stores(MAX_GLOBAL_ACTIVE_STORES)
    }

    /// Initializes the engine with an explicit global `Store` cap (clamped to `1..=4`).
    pub fn with_max_global_stores(max_global: usize) -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config)
            .map_err(|e| anyhow!("creating wasmtime Engine: {e}"))?;
        let mut linker: Linker<HostState> = Linker::new(&engine);
        register_host_imports(&mut linker)
            .map_err(|e| anyhow!("registering shared wasmtime host linker: {e}"))?;
        Ok(Self {
            engine,
            linker,
            max_global_stores: max_global.clamp(1, MAX_GLOBAL_ACTIVE_STORES),
            active_stores: Arc::new(AtomicUsize::new(0)),
            active_plugins: Arc::new(Mutex::new(HashSet::new())),
            precompiled_cache: Mutex::new(HashMap::new()),
            total_invocations: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Configured global concurrent `Store` ceiling (`<= 4`).
    #[must_use]
    pub const fn max_global_stores(&self) -> usize {
        self.max_global_stores
    }

    /// Number of currently live `Store` instances (always `0` when idle).
    #[must_use]
    pub fn active_store_count(&self) -> usize {
        self.active_stores.load(Ordering::SeqCst)
    }

    /// Number of precompiled `InstancePre` handles cached in memory.
    #[must_use]
    pub fn cached_precompiled_count(&self) -> usize {
        self.precompiled_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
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

    /// Precompiles `.wasm` bytes into native `.cwasm` artifact bytes + hex SHA-256 digest for
    /// fast disk/memory reload without re-running Cranelift compilation.
    pub fn precompile_to_cwasm(&self, wasm_bytes: &[u8]) -> Result<(Vec<u8>, String)> {
        let cwasm = self
            .engine
            .precompile_module(wasm_bytes)
            .map_err(|e| anyhow!("precompiling plugin to .cwasm: {e}"))?;
        let digest = hex_sha256(&cwasm);
        Ok((cwasm, digest))
    }

    /// Loads a trusted precompiled `.cwasm` artifact produced by this [`Engine`] (verifying
    /// `expected_sha256` and [`Engine::detect_precompiled`]) into a pre-linked [`PrecompiledPlugin`].
    pub fn load_precompiled_cwasm(
        &self,
        cwasm_bytes: &[u8],
        expected_sha256: &str,
    ) -> Result<PrecompiledPlugin> {
        let actual = hex_sha256(cwasm_bytes);
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            bail!(
                ".cwasm SHA-256 mismatch: expected {expected_sha256}, got {actual}"
            );
        }
        if Engine::detect_precompiled(cwasm_bytes) != Some(Precompiled::Module) {
            bail!("bytes are not a valid Wasmtime precompiled .cwasm module");
        }
        // SAFETY: `cwasm_bytes` was SHA-256 verified against the trusted digest produced by
        // `precompile_to_cwasm` for this host Engine and passed `Engine::detect_precompiled`.
        let module = unsafe { Module::deserialize(&self.engine, cwasm_bytes) }
            .map_err(|e| anyhow!("deserializing precompiled .cwasm: {e}"))?;
        let pre = self
            .linker
            .instantiate_pre(&module)
            .map_err(|e| anyhow!("creating InstancePre from .cwasm: {e}"))?;
        Ok(PrecompiledPlugin {
            instance_pre: Arc::new(pre),
            cwasm_sha256: actual,
        })
    }

    /// Pre-links an already-compiled [`Module`] into a fast [`PrecompiledPlugin`] (`InstancePre`).
    pub fn prepare_module(&self, module: &Module) -> Result<PrecompiledPlugin> {
        let cwasm = module
            .serialize()
            .map_err(|e| anyhow!("serializing module for .cwasm digest: {e}"))?;
        let pre = self
            .linker
            .instantiate_pre(module)
            .map_err(|e| anyhow!("creating InstancePre: {e}"))?;
        Ok(PrecompiledPlugin {
            instance_pre: Arc::new(pre),
            cwasm_sha256: hex_sha256(&cwasm),
        })
    }

    /// Returns a cached [`PrecompiledPlugin`] keyed by `(plugin_id, revision_key)`, precompiling
    /// via `.cwasm` + `InstancePre` on first use.
    pub fn get_or_precompile_cached(
        &self,
        plugin_id: &str,
        revision_key: &str,
        wasm_bytes: &[u8],
    ) -> Result<PrecompiledPlugin> {
        let cache_key = format!("{plugin_id}@{revision_key}");
        if let Some(hit) = self
            .precompiled_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cache_key)
            .cloned()
        {
            return Ok(hit);
        }
        let (cwasm, sha) = self.precompile_to_cwasm(wasm_bytes)?;
        let pre = self.load_precompiled_cwasm(&cwasm, &sha)?;
        let mut cache = self
            .precompiled_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.insert(cache_key, pre.clone());
        Ok(pre)
    }

    /// Clears all cached `InstancePre` entries (e.g., on `--safe-mode` or memory pressure).
    pub fn clear_precompiled_cache(&self) {
        self.precompiled_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn acquire_store_slot(
        &self,
        plugin_id: &str,
    ) -> std::result::Result<ActiveStoreGuard, SandboxError> {
        let mut set = self
            .active_plugins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set.len() >= self.max_global_stores || set.contains(plugin_id) {
            return Err(SandboxError::ConcurrencyLimitExceeded {
                max_global: self.max_global_stores,
                plugin_id: plugin_id.to_owned(),
            });
        }
        set.insert(plugin_id.to_owned());
        self.active_stores.fetch_add(1, Ordering::SeqCst);
        Ok(ActiveStoreGuard {
            counter: Arc::clone(&self.active_stores),
            active_plugins: Arc::clone(&self.active_plugins),
            plugin_id: plugin_id.to_owned(),
        })
    }

    /// Executes `entry_fn` via a pre-linked [`PrecompiledPlugin`] (`InstancePre`, `< 1 ms` warm
    /// instantiation) and unconditionally drops the ephemeral `Store` on return.
    pub fn invoke_pre_i32(
        &self,
        pre: &PrecompiledPlugin,
        manifest: &PluginManifest,
        entry_fn: &str,
        arg: i32,
        initial_kv: BTreeMap<String, String>,
    ) -> std::result::Result<SandboxExecutionResult, SandboxError> {
        self.invoke_inner(
            |store| pre.instance_pre.instantiate(store),
            manifest,
            entry_fn,
            arg,
            initial_kv,
        )
    }

    /// Executes `entry_fn` (signature `(i32) -> i32`) inside a brand-new ephemeral `Store`
    /// bounded by `manifest.capabilities.max_fuel` (`<= 100M`), `max_memory_bytes` (`<= 64 MiB`),
    /// and global/per-plugin concurrency caps. The `Store` is unconditionally dropped on return.
    pub fn invoke_i32(
        &self,
        module: &Module,
        manifest: &PluginManifest,
        entry_fn: &str,
        arg: i32,
        initial_kv: BTreeMap<String, String>,
    ) -> std::result::Result<SandboxExecutionResult, SandboxError> {
        self.invoke_inner(
            |store| self.linker.instantiate(store, module),
            manifest,
            entry_fn,
            arg,
            initial_kv,
        )
    }

    fn invoke_inner<F>(
        &self,
        instantiate: F,
        manifest: &PluginManifest,
        entry_fn: &str,
        arg: i32,
        initial_kv: BTreeMap<String, String>,
    ) -> std::result::Result<SandboxExecutionResult, SandboxError>
    where
        F: FnOnce(&mut Store<HostState>) -> std::result::Result<wasmtime::Instance, wasmtime::Error>,
    {
        manifest
            .validate_hard_security_invariants()
            .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

        let guard = self.acquire_store_slot(&manifest.id)?;
        let start = Instant::now();
        let max_memory_bytes = manifest
            .capabilities
            .max_memory_bytes
            .min(MAX_MEMORY_BYTES_HARD_CAP);
        let max_fuel = manifest.capabilities.max_fuel.min(MAX_FUEL_HARD_CAP);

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
            _active_guard: guard,
        };

        let mut store = Store::new(&self.engine, host_state);
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(max_fuel)
            .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

        let instance = match instantiate(&mut store) {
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
                drop(store);
                Ok(result)
            }
            Err(err) => {
                let msg = format!("{err:?}");
                drop(store);
                if remaining_fuel == 0
                    || msg.contains("OutOfFuel")
                    || msg.contains("all fuel consumed")
                {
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

fn hex_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn register_host_imports(linker: &mut Linker<HostState>) -> std::result::Result<(), SandboxError> {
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

    // `env.host_kv_get(k_ptr, k_len, out_ptr, out_cap) -> i32` (>= 0 bytes written, -1 missing/too big)
    linker
        .func_wrap(
            "env",
            "host_kv_get",
            |mut caller: Caller<'_, HostState>,
             k_ptr: i32,
             k_len: i32,
             out_ptr: i32,
             out_cap: i32|
             -> i32 {
                let Some(key) = read_guest_utf8(&mut caller, k_ptr, k_len, 256) else {
                    return -1;
                };
                if out_ptr < 0 || out_cap < 0 {
                    return -1;
                }
                let Some(val) = caller.data().kv.get(&key).cloned() else {
                    return -1;
                };
                let bytes = val.as_bytes();
                let cap = (out_cap as usize).min(MAX_KV_VALUE_BYTES);
                if bytes.len() > cap {
                    return -1;
                }
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return -1;
                };
                let start = out_ptr as usize;
                let Some(end) = start.checked_add(bytes.len()) else {
                    return -1;
                };
                let data = mem.data_mut(&mut caller);
                if end > data.len() {
                    return -1;
                }
                data[start..end].copy_from_slice(bytes);
                bytes.len() as i32
            },
        )
        .map_err(|e| SandboxError::Runtime(anyhow!(e)))?;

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
                if v_len < 0 || (v_len as usize) > MAX_KV_VALUE_BYTES {
                    return 0;
                }
                let Some(key) = read_guest_utf8(&mut caller, k_ptr, k_len, 256) else {
                    return 0;
                };
                let Some(val) = read_guest_utf8(&mut caller, v_ptr, v_len, MAX_KV_VALUE_BYTES)
                else {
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

/// Wraps a linted, stripped JS content script in a strict-mode IIFE that shadows `eval` and
/// `Function` as defense-in-depth (advisory only; real cookie/password bans are enforced in
/// Servo's Rust DOM bindings per ADR-0008 v2 §2.1).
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
