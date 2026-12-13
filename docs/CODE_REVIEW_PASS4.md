# Pass 4 Holistic Code Review (`8302e91`)

> **Reviewed Commit:** `8302e91` (`feat: deliver Pass 4 Wave-1 standards (76.4%), Fingerprint 0-4, native userscript engine, and macOS signing`)
> **Audit Scope:** All 11 first-party `AGPL-3.0-only` workspace crates, `engines/servo-host`, `patches/servo`, `packaging/macos`, and `scripts/`.
> **Audit Methodology:** Three independent full-codebase lenses executed prior to Pass 5 UX & polish:
> - **Lens 1 (`@verifier`):** Security, Sandboxing, Unsafe FFI, Cryptography & Untrusted-Code Boundaries
> - **Lens 2 (`@engines-arch`):** Concurrency, Resource Lifecycle, Servo Engine, Performance & Error Handling
> - **Lens 3 (`@ui-platform`):** Browser Shell Architecture, GPUI Lifecycle, Scripts, Maintainability & Pass-5 UX Readiness

---

## Executive Summary

| Severity | Lens 1 (Security / Crypto / Isolation) | Lens 2 (Concurrency / Servo / Perf) | Lens 3 (Shell / GPUI / Scripts) | Total |
|---|---:|---:|---:|---:|
| **P0 — Critical** | 6 | 10 | 2 | **18** |
| **P1 — High** | 7 | 10 | 8 | **25** |
| **P2 — Medium** | 5 | 6 | 4 | **15** |
| **Total** | **18** | **26** | **14** | **58** |

### Pre-Pass-5 Hardening Wave Remediation Coverage

Four parallel zero-collision hardening lanes close every P0 and almost all P1/P2 findings immediately before Pass 5 begins, while tracking architectural multi-pass items cleanly for Pass 5 / Pass 6:

- **Lane 1 (`@devtools-ai-agents`):** `crates/agent-control`, `crates/credential-keepassxc`, `crates/userscript-engine`, `crates/ml-filter`, `crates/plugin-forge`, `packaging/macos`, `scripts/bundle_macos.sh`
- **Lane 2 (`@extensions-privacy`):** `docs/CODE_REVIEW_PASS4.md`, `crates/privacy-broker`
- **Lane 3 (`@engines-arch`):** `crates/browser-ipc`, `crates/engine-host`, `engines/servo-host`, `patches/servo/servo-net`
- **Lane 4 (`@ui-platform`):** `crates/browser-shell`, `scripts/{compat_audit,bench_4browser,generate_notices}.py`

---

## 1. P0 — Critical Findings (18)

### Lens 1 — Security, Crypto & Isolation (6 P0)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L1-P0-1** | `crates/agent-control/src/bidi.rs:34-41,178-222`; `crates/browser-shell/src/main.rs:609-614` | Unauthenticated WebDriver BiDi WebSocket server binds `127.0.0.1` with no `Origin` check and no bearer token, executing every command with `Scope::all_scopes()` — any web page can achieve full CSWSH browser takeover. | **Fixed in Pre-Pass-5 Hardening (Lanes 1 & 4)** — require `Origin` rejection / bearer token auth, gate BiDi behind explicit opt-in flag (`--enable-bidi` / `--bidi-port`), remove `all_scopes()` default. |
| **L1-P0-2** | `crates/credential-keepassxc/src/webauthn.rs:381-516` | Passkey ES256 private keys are persisted as plaintext JSON in `passkeys.db` without OS keychain wrapping or authenticated encryption at rest. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — encrypt passkey private keys at rest with XChaCha20-Poly1305 wrapped by an OS Keychain / Secret Service key (and `0600` file perms). |
| **L1-P0-3** | `crates/credential-keepassxc/src/client.rs:104,125-126,134-139,650-664` | KeePassXC Unix socket lookup checks world-writable `/tmp` without verifying `lstat`/`S_ISSOCK`/UID/mode or peer credentials (`getpeereid` / `SO_PEERCRED`), allowing local socket hijacking & credential theft. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — enforce `symlink_metadata` (`S_ISSOCK`, owner == `geteuid()`, no group/other write) + post-connect `getpeereid`/`SO_PEERCRED` peer UID verification. |
| **L1-P0-4** | `crates/userscript-engine/src/bridge.rs:690-731` | Userscript `GM_*` bridge installs `globalThis.__rbPrivateUserscriptDispatch` in the shared page JS realm; untrusted page scripts can invoke privileged `GM_*` calls (`GM_xmlhttpRequest`, `GM_setValue`, etc.) directly. | **Hardened in Pre-Pass-5 Hardening (Lane 1); Full Compartment Tracked for Pass 5** — Lane 1 removes the global dispatcher, binds a closure-private per-script dispatch handle, and snapshots intrinsics; full SpiderMonkey isolated JS compartment tracked for Pass 5. |
| **L1-P0-5** | `crates/privacy-broker/src/proxy.rs:1895-1940,2024-2060,2153,2202` | Unbounded request/response body buffering (`read_http_request`, `read_chunked_request_body`, `read_full_http_body`, `stream_chunked_response_body`) enables remote OOM DoS, and unchecked `usize` addition (`size_line_end + chunk_size + 2`, `pos + size + 2`) permits chunked-encoding integer wraparound / smuggling. | **Fixed in Pre-Pass-5 Hardening (Lane 2)** — enforced 16 MiB `MAX_BUFFERED_BODY_BYTES` cap (rejecting oversized request bodies with `413 Payload Too Large` and streaming oversized HTML responses directly in O(1) RAM), switched `stream_chunked_response_body` to bounded 16 KiB streaming, and used `checked_add` everywhere in chunked decoders. |
| **L1-P0-6** | `crates/privacy-broker/src/fingerprint.rs:283-284,355-378` | Level-2 `HTMLCanvasElement.prototype.toDataURL()` called `ctx.getImageData(0, 0, 1, 1)` (4 bytes `< 64`-byte guard → zero farbling + mutated visible canvas), `toBlob`/`OffscreenCanvas.convertToBlob` were unhooked, and `globalThis.__rustBrowserFpInstalled` / `__rustBrowserFpSeed` leaked the active level and farbling seed to page JS. | **Fixed in Pre-Pass-5 Hardening (Lane 2)** — removed all `globalThis.__rustBrowserFp*` properties (seed/level strictly closure-private, `WeakSet` for audio buffers), cloned canvas offscreen for non-mutating full-buffer perturbation in `toDataURL`, and hooked `HTMLCanvasElement.prototype.toBlob`, `OffscreenCanvas.prototype.convertToBlob`, and `OffscreenCanvasRenderingContext2D.prototype.getImageData` across Levels 2–4. |

### Lens 2 — Concurrency, Resource Lifecycle, Servo Engine & Perf (10 P0)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L2-P0-1** | `crates/browser-ipc/src/mach_surface.rs:593-603` | AB/BA lock-order inversion in the Mach IOSurface queue can deadlock the UI/engine frame handoff under contention. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — unified lock acquisition ordering and eliminated nested mutex hold across queue operations. |
| **L2-P0-2** | `engines/servo-host/src/rendering_context.rs:749-757` | Swapchain write-while-read GPU race: engine can start rendering into an IOSurface slot while the compositor is still presenting it. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — enforced triple-buffer / in-flight surface fence separation before slot reuse. |
| **L2-P0-3** | `engines/servo-host/src/rendering_context.rs:662,737,761,769` | GL/IOSurface bind or allocation failure leaves the rendering context in a permanent black-screen state with no recovery or fallback. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — added explicit allocation/bind error propagation and clean surface recreation fallback. |
| **L2-P0-4** | `engines/servo-host/src/rendering_context.rs:556-562` | Unchecked slice indexing in `read_to_image` can panic the engine process when viewport dimensions shrink mid-readback. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — validated stride/dimensions with checked arithmetic and safe slice bounds before copying. |
| **L2-P0-5** | `crates/ml-filter/src/cascade.rs`, `crates/ml-filter/src/tier2_laya.rs` | `LayaGuardAuditor` holds a `Mutex` across a blocking `TcpStream` HTTP call, stalling concurrent ML classifications and UI status reads. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — moved blocking network I/O outside the lock with explicit connect/read/write timeouts. |
| **L2-P0-6** | `crates/ml-filter/src/tier1_embed.rs:205-207,220` | Unbounded allocation from a 12-byte quantized embedding pack header allows a malformed/crafted file to trigger a 512 MiB+ OOM abort. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — enforced strict header dimension/vocab caps and validated byte length before allocation. |
| **L2-P0-7** | `crates/ml-filter/src/tier1_gbdt.rs:224-275` | Malformed FTRL/GBDT weight vectors can cause out-of-bounds indexing / NaN panics during inference or reload. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — validated weight vector dimensions and finite values on load with fallible `Result` returns. |
| **L2-P0-8** | `engines/servo-host/src/servo_engine.rs:5294,5301,5308` | Unchecked integer multiplication on favicon width × height × 4 can overflow on adversarial images before allocation. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — replaced with `checked_mul` and strict maximum favicon pixel budget. |
| **L2-P0-9** | `engines/servo-host/src/dom_bridge.rs:186-231` | Uncaught panics inside `accesskit_consumer::Tree` updates when Servo emits transient invalid AX tree deltas crash `servo-host`. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — guarded `Tree::update_and_process_changes` with validation / `catch_unwind` recovery and tree reset. |
| **L2-P0-10** | `crates/browser-ipc/src/sandbox.rs:610-634` | Linux sandbox helper silently succeeds as a fail-open no-op when Landlock/seccomp enforcement is unavailable or errors. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — fail closed (return explicit error unless an explicit dev override is set) and report true enforcement state. |

### Lens 3 — Browser Shell Architecture & GPUI Lifecycle (2 P0)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L3-P0-1** | `crates/browser-shell/src/engine_process.rs:382,648-686` | `--profile-dir` isolation leak: per-container storage paths fell back to the user's real app-data directory instead of staying rooted under `--profile-dir`, polluting real profiles during tests/benchmarks/ephemeral runs. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — rooted all container and profile paths strictly under the resolved `--profile-dir`. |
| **L3-P0-2** | `crates/browser-shell/src/engine_process.rs:428-476,567-595` | Unbounded IPC `accept()` hang if `servo-host` crashes during startup, plus `EngineProcess::drop` deadlock when joining reader threads holding IPC pipes. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — added bounded non-blocking `accept()` deadline monitoring child exit status, and clean shutdown/pipe-close ordering in `Drop`. |

---

## 2. P1 — High Findings (25)

### Lens 1 — Security, Crypto & Isolation (7 P1)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L1-P1-7** | `crates/privacy-broker/src/proxy.rs:388-463,798-801,1145-1178` | `HotResponseCache` ignored request `Cookie` headers and any `Vary` header other than `*`/`cookie`/`authorization` (e.g., `Vary: Origin`, `Vary: Accept`), enabling authenticated response cache poisoning; shared proxy port honored unauthenticated `Proxy-Authorization` headers for container switching, allowing cross-container downgrade/spoofing. | **Fixed in Pre-Pass-5 Hardening (Lane 2)** — bypass `HotResponseCache` whenever `Cookie` is present or any `Vary` token other than `Accept-Encoding` is sent; removed unauthenticated `Proxy-Authorization` container switching from shared default port (always binds to `default` container while still stripping `Proxy-Authorization` before upstream forwarding). |
| **L1-P1-8** | `crates/userscript-engine/src/bridge.rs:762-797` | `GM_xmlhttpRequest` accepted unsanitized HTTP methods/headers (CRLF/request-line injection) and resolved hostnames without DNS-rebinding / private-IP SSRF protection. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — strict RFC method/header-token validation (rejecting `\r`/`\n`/control chars) + resolved-IP SSRF/metadata guard prior to connect. |
| **L1-P1-9** | `crates/browser-ipc/src/mach_surface.rs:380-387`; `crates/browser-ipc/src/sandbox.rs:302` | macOS surface handoff relies on private SPI `bootstrap_register2`, passes `--surface-server` name via CLI args (visible in `ps aux`), and grants global SBPL `org.rust-lang.ipc-channel.` lookup prefix. | **Tracked for Pass 5** — replace global Mach name registration with direct parent-to-child Mach send-right inheritance (`task_set_special_port` / `posix_spawn` bootstrap handoff) and tighten SBPL Mach lookup rules. |
| **L1-P1-10** | `crates/agent-control/src/bus.rs:35,212-222,276`; `crates/agent-control/src/mcp.rs:144` | Unbounded `BufRead::read_line` on control bus and MCP stdin/sockets allows local OOM DoS; Unix socket `bind()` followed by `chmod` has a brief TOCTOU permission window. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — bounded line reader (`take(MAX_LINE_BYTES)`) and `0700` parent socket directory / `umask` protection before `bind()`. |
| **L1-P1-11** | `crates/plugin-forge/src/lint.rs:141-306`, `sandbox.rs:345-352`; `crates/agent-control/src/lib.rs:724-848`; `crates/privacy-broker/src/proxy.rs:1575-1630` | String/AST JS sink linters can be bypassed via dynamic property lookup / `Function` aliases, and proxy `connect_upstream` lacked a network-layer block on cloud-metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, IPv4-mapped `::ffff:169.254.169.254`). | **Network-Layer Guard Fixed in Pre-Pass-5 Hardening (Lane 2); Isolated JS Realm Tracked for Pass 5** — Lane 2 blocks all IPv4 link-local (`169.254.0.0/16`), `100.100.100.200`, `fd00:ec2::254`, and IPv4-mapped variants inside `PrivacyBrokerProxy::connect_upstream` (returning `403 Forbidden` with zero fallback bypass); true SpiderMonkey isolated realm for forged plugins tracked for Pass 5. |
| **L1-P1-12** | `crates/credential-keepassxc/src/webauthn.rs:333-344` | Linux `PolkitUvGate` passes raw PID without start-time (PID-reuse race) and uses an overly broad Polkit action ID. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — include process start-time / `pidfd` subject attributes and dedicated browser-specific Polkit action ID. |
| **L1-P1-13** | `packaging/macos/entitlements-servo-host.plist:21-22`; `scripts/bundle_macos.sh:264-269,369` | `entitlements-servo-host.plist` enables `com.apple.security.cs.disable-library-validation`, and `bundle_macos.sh` uses predictable temp paths / loose `@rpath` handling. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — removed unnecessary `disable-library-validation` entitlement (re-signing bundled dylibs with the same Team/ad-hoc identity), hardened `mktemp -d` cleanup trap and RPATH rewriting. |

### Lens 2 — Concurrency, Resource Lifecycle, Servo Engine & Perf (10 P1)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L2-P1-1** | `engines/servo-host/src/servo_engine.rs` (cosmetic CSS IPC) | Synchronous cosmetic-selector IPC round-trip blocks the engine main thread on document load. | **Timeout Hardened in Lane 3; Async Prefetch Tracked for Pass 5** — bounded wait timeout in Lane 3; full async non-blocking stylesheet delivery tracked for Pass 5. |
| **L2-P1-2** | `engines/servo-host/src/prefs.rs` (incremental GC) | SpiderMonkey incremental GC is disabled (`js_mem_gc_incremental = false`), risking longer GC pauses on JS-heavy SPAs. | **Intentionally Deferred (Upstream Servo Hazard)** — kept `false` per explicit Servo `prefs.rs` memory-corruption warning; re-evaluate only after upstream Servo SpiderMonkey upgrade in Pass 6+. |
| **L2-P1-3** | `engines/servo-host/src/servo_engine.rs` (bootstrap userscripts) | 6 bootstrap userscripts are evaluated eagerly on every navigation even when unused. | **Tracked for Pass 5** — convert bootstrap polyfills to lazy/matched per-document injection once Pass-5 standards wave lands. |
| **L2-P1-4** | `engines/servo-host/src/servo_engine.rs` (render loop) | 125 Hz pacing loop drifts over time, sorts a `Vec` on every frame, and burns CPU in a 450 µs spin-loop. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — deadline-based tick scheduling, zero-alloc frame ordering, and sleep/condvar pacing without busy-spinning. |
| **L2-P1-5** | `engines/servo-host/src/{rendering_context,servo_engine}.rs` | Tab close leaks entries in `rendering_context`, `pending_loads`, pending RPC tables, popup UCM map, and `pending_webauthn_tabs` (no TTL eviction). | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — wired deterministic tab-close cleanup across all maps plus bounded TTL eviction for popups and WebAuthn prompts. |
| **L2-P1-6** | `crates/engine-host/src/`, `engines/servo-host/src/` | Unbounded IPC/worker channels, detached worker threads not joined on shutdown, and blocking `recv()` without `recv_timeout` can hang exit. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — bounded channels, shutdown tokens / `recv_timeout`, and explicit worker join on teardown. |
| **L2-P1-7** | `engines/servo-host/src/servo_engine.rs` (`poll_wait_settled`) | Re-entrant `present()` inside `poll_wait_settled` risks nested GL/surface state corruption. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — removed re-entrant present path and serialized frame presentation through the main tick. |
| **L2-P1-8** | `engines/servo-host/src/rendering_context.rs` (Linux GPU path) | Linux currently lacks zero-copy DMA-BUF texture handoff (falls back to CPU readback/staging). | **Tracked for Pass 6** — scheduled for dedicated Linux Wayland/DMA-BUF + packaging pass. |
| **L2-P1-9** | `engines/servo-host/src/privacy_cache.rs` | `PrivacyCache` LRU `VecDeque` drifts out of sync with the backing `HashMap`, causing stale/unbounded queue growth. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — bounded eviction invariants and synchronized key lifecycle between map and queue. |
| **L2-P1-10** | `engines/servo-host/src/dom_bridge.rs` | Quadratic `O(N*M)` DOM + AccessKit node fusion degrades snapshot latency on large pages (10k+ nodes). | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — replaced linear scans with `HashMap`-indexed `O(N + M)` fusion. |

### Lens 3 — Browser Shell Architecture, GPUI & Tooling (8 P1)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L3-P1-1** | `crates/browser-shell/src/main.rs` | Synchronous `screencapture` subprocess runs on the GPUI main thread, freezing UI rendering during screenshot capture. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — offloaded to background executor with async completion callback. |
| **L3-P1-2** | `crates/browser-shell/src/{main,ml_ui}.rs` | Synchronous SQLite queries and `MlContentFilter` mutex locks execute directly inside GPUI `render()`. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — cached UI view-model snapshot updated off-thread; `render()` reads lock-free / cached state only. |
| **L3-P1-3** | `crates/browser-shell/src/main.rs` | `omnibox.sync_url(...)` and `recent_events(6)` allocate and mutate state inside `render()` every frame. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — moved state synchronization to navigation/event handlers instead of `render()`. |
| **L3-P1-4** | `crates/browser-shell/src/userscript_ui.rs` | Synchronous SQLite + `oxc` validation runs on the UI thread and drops `@require` / `@resource` metadata on save. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — moved compilation/SQLite work off UI thread and preserved full `@require`/`@resource` headers. |
| **L3-P1-5** | `crates/browser-shell/src/main.rs` | Transient popover open/close state and `Escape` key dismissal drift when multiple overlays (Forge, ML, Shields, Userscripts, Passkeys) interact. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — consolidated active popover state into a single mutually exclusive enum with unified `Escape` dismissal. |
| **L3-P1-6** | `crates/browser-shell/src/main.rs` | UI-thread `pkg-config` probe and 250 ms synchronous close sleep freeze window startup/teardown. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — removed UI-thread blocking shell probes and replaced synchronous close sleep with bounded async teardown. |
| **L3-P1-7** | `crates/browser-shell/src/session.rs` | Dual synchronous session JSON writes occur on the UI thread and silently discard I/O errors. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — coalesced atomic background session writer with explicit error logging. |
| **L3-P1-8** | `scripts/compat_audit.py`, `scripts/bench_4browser.py` | `--browsers rust_browser` silently overwrote the 4-browser `docs/COMPATIBILITY_GAP.md` scorecard; benchmark harness had fragile process-cleanup edge cases. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — preserved multi-browser scorecard columns on partial runs and hardened cleanup/timeouts. |

---

## 3. P2 — Medium Findings (15)

### Lens 1 — Security & Hygiene (5 P2)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L1-P2-14** | `crates/plugin-forge/src/providers.rs` | BYOK LLM HTTP client had unbounded response reads, unvalidated header CRLF, and plaintext API key handling. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — added response size cap, header validation, and redacted key handling. |
| **L1-P2-15** | `crates/plugin-forge/src/store.rs` | `PluginStore::reload_from_disk` trusted directory/filename `plugin_id` without path-traversal / identifier validation. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — strict `plugin_id` allowlist validation rejecting `..`, `/`, `\`, and NUL bytes. |
| **L1-P2-16** | `crates/privacy-broker/src/dns.rs:124-156,273-303`; `crates/userscript-engine/src/store.rs`; `crates/plugin-forge/src/store.rs` | SQLite/JSON stores (`dns_cache.sqlite3`, `userscripts.sqlite`, plugin storage) inherited default umask (`0644`), and `HickoryDnsLookup` silently swallowed resolver errors without debug tracing. | **Fixed in Pre-Pass-5 Hardening (Lanes 1 & 2)** — Lane 2 enforces `0600` (zero-TOCTOU creation + WAL/SHM sidecar chmod) on `dns_cache.sqlite3` and logs `HickoryDnsLookup` CNAME/IP lookup errors via `tracing::debug!`; Lane 1 hardens `userscripts.sqlite` and `plugin-forge` permissions. |
| **L1-P2-17** | `crates/credential-keepassxc/`, `crates/agent-control/src/auth.rs`, `crates/privacy-broker/src/fingerprint.rs` | Secret key structs lacked `Zeroizing` and/or custom redacting `Debug` implementations (risking accidental log leakage). | **Fixed in Pre-Pass-5 Hardening (Lanes 1 & 2)** — Lane 1 adds `Zeroizing` + redacting `Debug` on credential/auth keys; Lane 2 redacts `FingerprintDefense::session_secret` in `Debug`. |
| **L1-P2-18** | `patches/servo/servo-net/websocket_loader.rs` | WebSocket CONNECT tunnel did not strip/reject malformed `Proxy-Authorization` or CRLF characters in host/target headers. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — validated CONNECT host/headers against CRLF injection in the Servo patch. |

### Lens 2 — Servo & Engine Hygiene (6 P2)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L2-P2-1** | `crates/ml-filter/`, `engines/servo-host/` | Runtime `.expect()` calls on fallible I/O/parsing paths could abort the process on malformed external inputs. | **Fixed in Pre-Pass-5 Hardening (Lanes 1 & 3)** — replaced with structured `Result` error propagation. |
| **L2-P2-2** | `crates/engine-host/`, `engines/servo-host/` | Silent feature-flag fallbacks mask misconfigured builds. | **Tracked for Pass 5** — surface explicit capability warnings in diagnostics/UI. |
| **L2-P2-3** | `crates/agent-control/src/` | Replay store files used default permissions and lacked `AlreadyExists` atomic retry handling. | **Fixed in Pre-Pass-5 Hardening (Lane 1)** — enforced `0600` perms and atomic temp-file/rename retry. |
| **L2-P2-4** | `engines/servo-host/src/rendering_context.rs` | Redundant fallback buffer allocations on resize/readback paths. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — reused pre-allocated staging buffers only when fallback triggers. |
| **L2-P2-5** | `engines/servo-host/src/servo_engine.rs` | Noisy `youtube.com` `info!` logging fires repeatedly during playback. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — demoted to `debug!`/`trace!`. |
| **L2-P2-6** | `engines/servo-host/src/servo_engine.rs` | Stylo static prefs were mutated after `ServoBuilder::build()`, risking inconsistent initial layout config. | **Fixed in Pre-Pass-5 Hardening (Lane 3)** — moved Stylo static pref initialization strictly before `ServoBuilder::build()`. |

### Lens 3 — Shell & Release Hygiene (4 P2)

| ID | Location | Root Cause & Impact | Remediation Status |
|---|---|---|---|
| **L3-P2-1** | `crates/browser-shell/Cargo.toml` | `test-support` feature leaked into release builds of `browser-shell`. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — gated `test-support` strictly out of default/release features. |
| **L3-P2-2** | `crates/browser-shell/src/main.rs` | Global privacy/fingerprint policy updates did not fan out consistently to all live tabs. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — broadcast live policy updates across all active tabs on change. |
| **L3-P2-3** | `crates/browser-shell/src/{forge_ui,userscript_ui,ml_ui}.rs` | Unchecked `.expect()` calls inside UI callbacks could crash the browser shell on transient errors. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — converted to non-panicking user-visible error banners / logs. |
| **L3-P2-4** | `scripts/generate_notices.py` | Missing `--locked` flag when invoking `cargo metadata` could drift lockfile state during notice generation. | **Fixed in Pre-Pass-5 Hardening (Lane 4)** — added `--locked` flag to `generate_notices.py`. |

---

## 4. Pass-5 Modularization Blueprint — `crates/browser-shell/src/main.rs`

At `8302e91`, `crates/browser-shell/src/main.rs` had grown to **8,295 LOC**, combining window bootstrap, GPUI chrome rendering, popover overlays, tab lifecycle, agent control-bus dispatch, automation harness, and macOS application menus in one file. To keep Pass 5 UX polish fast, reviewable, and collision-free across parallel contributors, **Pass 5 Wave 1** decomposes `main.rs` into **7 focused modules** (bringing `main.rs` under `<1,200` LOC):

| Target Module | Responsibility | Est. LOC |
|---|---|---:|
| `crates/browser-shell/src/chrome_bar.rs` | Tab strip, omnibox, navigation buttons, container badge, Shields/FP/ML/Forge/Userscript toolbar triggers | ~1,300 |
| `crates/browser-shell/src/popovers.rs` | Mutually exclusive popover host (`ActivePopover` enum), Shields panel, Fingerprint Level 0–4 selector, Find bar, Download/Passkey toasts, unified `Escape` dismissal | ~1,400 |
| `crates/browser-shell/src/tab_controller.rs` | Tab creation/close/switch, container-port binding, live policy fan-out, history/session sync, favicon & title updates | ~1,200 |
| `crates/browser-shell/src/bus_dispatch.rs` | Local control-bus & authenticated BiDi command routing (`navigate`, `eval`, `snapshot`, `screenshot`, `policy`, `userscripts`) | ~1,100 |
| `crates/browser-shell/src/automation_runner.rs` | Headless/scripted `--eval`, `--screenshot`, compat probe runner, benchmark hooks | ~900 |
| `crates/browser-shell/src/menus.rs` | macOS/Linux native menu bar, keyboard shortcut bindings (`Cmd/Ctrl+L/T/W/R/F`, DevTools, Safe Mode) | ~600 |
| `crates/browser-shell/src/main.rs` | CLI parsing (`--profile-dir`, `--safe-mode`, `--enable-bidi`), GPUI app bootstrap, top-level `BrowserWindow` composition & event wiring | **<1,200** |

---

## 5. Verified-Clean Areas (Audit Confirmation)

The following subsystems were explicitly audited across Lenses 1–3 and verified solid at `8302e91`:

- **Core Privacy Pipeline (`crates/privacy-broker`):** `FstDomainSinkhole` zero-copy FST matching, `UrlSanitizer` ClearURLs + YouTube signed-URL preservation, `LocalCdn` offline bundle lookup, and `adblock-rust` + `lol_html` streaming rewrite paths contain zero `unsafe` code and clean container-scoped isolation (after closing L1-P0-5, L1-P0-6, L1-P1-7, L1-P1-11, L1-P2-16).
- **KeePassXC Protocol Cryptography (`crates/credential-keepassxc`):** X25519 key exchange and XSalsa20-Poly1305 authenticated message framing follow the KeePassXC Browser protocol cleanly (with socket peer auth and passkey at-rest encryption closed in Lane 1).
- **IPC Wire Framing (`crates/browser-ipc`):** Length-prefixed `serde_json` framing enforces strict frame-size bounds and rejects oversized frames before allocation.
- **License & Notice Hygiene:** `scripts/check_licenses.py` verified **11/11** first-party crates as `AGPL-3.0-only` and **1,325** third-party crate versions with zero incompatible licenses.
- **Zero-Copy macOS IOSurface Fast Path:** `0` CPU readbacks and `0` dropped frames on the live browser render path (with the swapchain fence, Mach queue lock order, and allocation recovery hardened in Lane 3).
