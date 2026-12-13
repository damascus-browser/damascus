# Engineering Roadmap — Profile C+ Rust Browser

Target horizon for a 1–2 engineer team: incremental, benchmark-gated passes building toward a daily-driver **AGPL-3.0-only** Rust browser (**GPUI 0.3.0 + Servo 0.9.0 + lean upstream-first Servo Rust patchset**) guided by three North Stars:
1. **≥5% faster & lighter than Safari, Firefox, and Chrome** across Memory, Load Time, Latency, and Speed/Rendering ([docs/BENCHMARKS.md](BENCHMARKS.md)).
2. **Superset (Union) of Modern Web Platform Standards (`Chrome ∪ Firefox ∪ Safari`):** Close all 3-of-3, 2-of-3, and single-incumbent W3C/WHATWG web-standards gaps—not merely their Baseline intersection—via our upstream-first Servo Rust patchset (`[patch.crates-io]` / `patches/servo/`, MPL-2.0 ↔ `AGPL-3.0-only`), tracked continuously via `scripts/compat_audit.py`, [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md), and WPT / Interop 2026.
3. **Full Native MCP Controllability & Privacy-Native Differentiators:** Local `0600` MCP/BiDi, Controllable Fingerprint Resistance (`0`–`4`), KeePassXC + Native Passkeys, **Native Tampermonkey/Greasemonkey Userscript Engine**, Ephemeral Wasmtime Plugin Forge, and Layered System-1 ML.

---

## Completed: Milestone 0 (macOS Spikes 1 & 3) & Pass 1 — Daily-Driver Essentials, YouTube Fix, Benchmarks & Seatbelt Sandbox

**Status:** **Completed & Verified** (`6c4b091` baseline, `bd6565e` Pass 1, `bb74bc9` doc sync).

- Out-of-process zero-copy `32BGRA` `IOSurface` → `CALayer` inside `gpui::NativeView` (`readbacks=0`), `WindowBackgroundAppearance::Blurred`, native `NSMenu`, `Cmd+Shift+P` Command Palette.
- macOS Seatbelt SBPL renderer sandboxing (`crates/browser-ipc/src/sandbox.rs`) with automated boundary probes.
- Bookmarks bar, Zoom, Container Tabs, Tab Groups, Find-in-Page, Link-hover pill, Downloads popover, Omnibox frecency dropdown, Context Menu, live Dark/Light OS theme, crash-safe SQLite storage, live YouTube UX fix, and `PrivacyBrokerProxy` (IPv4/IPv6 fallback, DNS sinkhole + CNAME uncloaking, ClearURLs).

---

## Completed: Pass 2 — Full MCP Control/Inspection, KeePassXC Passkeys, Split-Plane DevTools & 4-Browser Harness

**Status:** **Completed & Verified** (`275d39b`; **216/216 tests passing**, **0 Clippy warnings**, `scripts/check_licenses.py` PASS across 8 first-party `AGPL-3.0-only` crates and 1,254 third-party crate versions).

### What Shipped
- **Full MCP Controllability, Inspectability & WebDriver BiDi (`crates/agent-control`, `rust-browser-mcp`, `rust-browser-ctl`):**
  - Local `0600` Unix-socket Rust Instrumentation Bus + short-lived capability-scoped auth tokens.
  - Native MCP in **Standard Mode** (~12–18 typed tools) and **Compact/Pi Mode** (2–3 meta-tools), plus WebDriver BiDi bridge.
  - Full lifecycle, tab/group/container, navigation, pointer/keyboard/scroll input, semantic DOM/AXTree snapshots & diffs with stable `[eN]` refs (`dom_bridge.rs`), zero-copy screenshots/Set-of-Mark overlays, deterministic `wait_settled`, Network/Console/Storage/Privacy ring buffers, ephemeral agent tabs + human takeover banner (`agent_ui.rs`), and session taint + capability sink HITL (`safety.rs`).
- **Direct KeePassXC Vault & Native Cross-Platform Passkeys (`crates/credential-keepassxc`, `autofill_ui.rs`, `form_detector.rs`):**
  - Live KeePassXC Desktop Unix-socket + NaCl `crypto_box` client (`get-logins`, `get-totp`, `set-login`, `passkeys-register`, `passkeys-get`), native GPUI unspoofable autofill popover, trusted credential fill for agents, and `WebAuthnRouter` (`webauthn.rs`) supporting software Passkeys (`passkey-rs`) and hardware FIDO2 USB keys (`authenticator-rs`).
- **Split-Plane DevTools (`devtools_ui.rs`, `devtools_rdp.rs`, `devtools_bridge.rs`):**
  - Unified GPUI operational panels (Network Waterfall correlated with Privacy Broker verdicts, Console/Exceptions, Storage/Containers, AXTree, Agent Flight-Recorder) + Firefox RDP DevTools bridge.
- **4-Browser Benchmark Harness & Pass 2 Speed Wins (`scripts/bench_4browser.py`, [docs/BENCHMARKS.md](BENCHMARKS.md)):**
  - Quad-buffered `IOSurface` swapchain (`dropped_frames = 0`, `dropped_busy_frames = 0`, `cpu_readback_count = 0`), lock-free `PrivacyBroker` read path + expanded `UpstreamPool`, decoupled `CALayer` viewport present, idle tab auto-parking, and 120Hz input fast-path.
  - **Measured 4-Browser Wins (macOS arm64 `--release`, vs. Safari / Firefox / Chrome):**
    - **Memory RSS:** **47.6%–87.4% lower** across Idle (`179.9 MiB`), 1 tab (`197.7 MiB`), 10 tabs (`309.6 MiB`), and 25 tabs (`402.4 MiB` vs. `2.13 GiB` Safari, `2.45 GiB` Firefox, `3.15 GiB` Chrome).
    - **Cold Load / FCP / LCP:** **+18.9% to +86.5% faster** than all 3 browsers.
    - **Input Latency p95:** **+48.3% to +81.7% lower** (`2.38 ms` vs. `4.6–13.0 ms`).
    - **120Hz Pacing:** **124.9 fps** / `9.47 ms` p95 / `0` drops (vs. Safari `60.0 fps` / `36` drops; `+4.0–4.1%` vs. Firefox/Chrome).
  - **WPT Smoke Harness:** `scripts/wpt_runner.py` passed **17/17** offline smoke checks *(harness smoke check only — full standards completeness audit moves to Pass 3)*.

---

## Completed: Pass 3 — Standards Completeness Audit, Performance Gap Closure, Plugin Forge & Layered System-1 ML

**Status:** **Completed & Verified** (`79f15fd`; **189/189 workspace tests + 41/41 `servo-host` tests PASS**, **0 Clippy warnings**, `scripts/check_licenses.py` PASS across 10 first-party `AGPL-3.0-only` crates).

**Goal:** Quantify Servo's real web-standards completeness gap honestly against Safari, Firefox, and Chrome; close the remaining Pass 2 benchmark gaps; and ship the differentiating **Ephemeral Wasmtime/QuickJS Plugin Forge**, **Native Tampermonkey/Greasemonkey Userscript Engine**, and **Layered System-1 ML** subsystems.

### Track A — Real Web Standards Completeness Gap Audit & Locked Engine Strategy (`scripts/compat_audit.py` → `docs/COMPATIBILITY_GAP.md`) — **Completed**
- Delivered a repeatable **157-probe 4-browser conformance matrix** across 14 web-platform categories (`/compat_main.html` + COOP/COEP `/compat_isolated.html`), strictly muted across all 4 browsers:
  - **Measured Baseline:** `rust-browser` **66.2% (104/157)** vs. Safari **95.5% (150/157)**, Firefox **97.5% (153/157)**, Chrome **98.7% (155/157)**.
  - **Gap Breakdown:** **23 P0 Daily-Driver Blockers** (4 Bucket 1 Trivial/Config, 4 Bucket 2 Small Rust Patch, 9 Bucket 3 Medium Subsystem Patch, 5 Bucket 4 Large Engine Epic, 1 Bucket 5 Institutional/Vendor Wall), **17 P1 Modern Baseline**, **7 P2 Niche**, and **3 2-of-3 Incumbent Gaps**.
- **Locked Engine Decision (Strategy B — see [ADR 0001](adr/0001-servo-first-and-drm-strategy.md)):** Stick with **Servo + lean upstream-first Rust patchset (`[patch.crates-io]` / `patches/servo/`, MPL-2.0 ↔ `AGPL-3.0-only`)** unless a hard block is hit, carrying `<15` atomic commits (Buckets 1–2 + targeted Bucket 3) and upstreaming every patch to `servo/servo`. Delegate the **6 multi-quarter/vendor P0 gaps** (**WebRTC**, **Service Workers/Cache**, **Commercial DRM/VMP**) cleanly to **Per-Domain Compatibility Handoff** (Safari Web App on macOS / Firefox or Chromium `--app` on Linux) until upstream Servo lands them.

### Track B — Performance Improvements (Closing Remaining Pass 2 Gaps)
- **Warm Load (`11.7 ms` → `<2.8 ms`):** Hot in-memory HTTP/subresource cache & Servo reload fast-path to beat Safari (`3.0 ms`), Chrome (`5.9 ms`), and Firefox (`11.0 ms`) by ≥5%.
- **Cold Startup (`572.2 ms` → `<450 ms`):** Defer non-critical post-first-paint initialization (background history/SQLite warmers, non-visible UI state, lazy proxy/filter warming) to beat Chrome (`498.6 ms`) and Safari (`568.0 ms`) by ≥5%.
- **Unbiased Speedometer Fixture & Rendering Hot Paths:** Higher-iteration Speedometer workload so Safari/Firefox no longer clamp at the `240,000.0` coarse-timer ceiling, tightened `p95_frame_ms` (`9.47 ms` → `<8.6 ms`), and MotionMark hot-path profiling.

### Track C — Ephemeral Wasmtime/QuickJS Plugin Forge & Native Tampermonkey/Greasemonkey Userscript Engine (`crates/plugin-forge`)
- **Zero-Recompile Plugin Forge (`<50 ms` reload, zero memory leak):** Declarative `plugin.toml` manifest + **Wasmtime Component Model (WIT)** hosting a single **`wizer`-snapshotted QuickJS** Wasm component + embedded Rust `oxc` TypeScript transpiler & AST linter (plus optional compiled Rust `.wasm` components against the same `.wit` ABI). Instantiate event-driven and drop the Wasmtime `Store` on idle.
- **Core Feature — Native Tampermonkey / Greasemonkey Userscript Engine:** Full `==UserScript==` header parsing (`@match`, `@include`, `@exclude`, `@run-at`, `@grant`, `@connect`, `@require`, `@resource`), 1-click `.user.js` install/update with **Capability Diff** preview, CSP-immune isolated JS world + controlled `unsafeWindow` membrane, and `@connect`-gated `GM_xmlhttpRequest` + `GM_*`/`GM.*` IPC bridge (encrypted per-script storage, `GM_addStyle`, `GM_registerMenuCommand`, `GM_setClipboard`).
- **3 Equal-Citizen ToS-Safe LLM Backends:** ACP local CLI delegation (`gemini`, `copilot`, `codex`, `claude`, `pi`), BYOK API keys / OpenRouter, and offline local models (Ollama / MLX).
- **Hard Security Gates:** Strict browsing-tab/external-MCP vs. Forge isolation (`Cmd+Shift+P → Forge Plugin` only), **CaMeL 2-Pass Quarantined OSS Repo Reader**, default `network_allowlist = []`, engine-enforced ban on `<input type="password">` / `document.cookie` reads, red-banner Capability Diff approval, `oxc` AST lint + `Laya Guard` pre-activation audit + Wasmtime dry-run, git-versioned snapshots + 3-trap circuit breaker + 1-click Rollback + `--safe-mode`.

### Track D — Layered Real-Time System-1 ML Cascade (`crates/ml-filter`)
- **Tier 1 Always-On (`<5 ms` CPU, `<50 MB` RAM):** `AdFlush`/`WebGraph` GBDT + frozen `model2vec-rs` (`potion-base-8M/32M`) / compact static embeddings or frozen `Ettin-17M/32M` (`ort` INT8) + pure-Rust **`<5 ms` online FTRL/k-NN head** trained live from user Block/Allow/Phishing clicks (zero backprop in `ort`).
- **Tier 2 Lazy-Loaded / Idle-Evicted (`Laya` + `Laya Guard`):** Pluggable adapter supporting `laya-rust` (`candle` Metal/CUDA) and quantized INT8 `ort` without bloating offline builds; wired into `privacy-broker` escalation hooks and `agent-control` `SafetyController` (untrusted-page prompt-injection screening + agent tool-call sink gating) plus Plugin Forge code audits.
- **Privacy & Power Modes:** Encrypted local SQLite replay buffer (zero data leaves device, inspectable & one-click wipeable in shell UI) + **Eco / Balanced / Max** power modes.

---

## Completed: Pass 4 — Web Standards Wave 1 (`66.2% → 76.4%`), Native Userscripts, Fingerprint Resistance (`0–4`) & macOS `.app` Bundler

**Status:** **Completed & Verified** (11 first-party `AGPL-3.0-only` crates, 0 Clippy warnings, strictly muted E2E & standards conformance verified).

### What Shipped
- **Web Standards Wave 1 (`66.2% → 76.4%`, +16 probes / +10 P0s closed, `23 → 13` P0s remaining — see [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md)):**
  - `patches/servo/servo-net/` (`MPL-2.0`, `[patch.crates-io]`) + `crates/privacy-broker/src/proxy.rs`: RFC 6455 WebSocket `Upgrade: websocket` / `101 Switching Protocols` proxy tunnel & Servo `CONNECT` proxy routing inside macOS Seatbelt sandbox (`net.websocket_echo` PASS).
  - `engines/servo-host/`: Enabled WebGPU (`navigator.gpu` + Metal adapter + WGSL compute readback), GStreamer codec auto-discovery (`h264`/`vp9`/`av1`/`opus` all `probably`), native Stylo `:has()` & `@scope`, `Async Clipboard`, `Permissions`, `StorageManager`, `ServiceWorker`, `PublicKeyCredential` (`WebAuthnRouter`), `Element.checkVisibility`, `HTMLImageElement.loading`, `requestIdleCallback`, and inline SVG `getBBox`.
  - **Perf Wins ([docs/BENCHMARKS.md](BENCHMARKS.md)):** Warm Load cut **-30.6%** (`8.56 ms → 5.94 ms`, now beating Chrome `6.5 ms` by **+8.6%** and Firefox `12.0 ms` by **+50.5%**), Speedometer improved **+5.6%** (`36,107 → 38,119`, peak `41,047`), Startup held at **`319.5 ms`**, `0` dropped frames / `0` CPU readbacks.
- **Native Tampermonkey / Greasemonkey Userscript Engine (`crates/userscript-engine` + `browser-shell/src/userscript_ui.rs`):**
  - Complete `==UserScript==` metadata parser, compiled `@match`/`@include`/`@exclude`/`@noframes` URL matcher, `rusqlite` WAL KV store with sync `document-start` snapshot export + SHA-256/SRI-verified `@require`/`@resource` cache, SSRF-hardened `@connect`-gated `GM_xmlhttpRequest` & `GM_*`/`GM.*` bridge, CSP-immune isolated world bundle + structured-clone `unsafeWindow`, `.user.js` Capability Diff overlay (`Cmd+Shift+P → Userscripts`), and `--safe-mode` bypass.
- **Controllable Fingerprint Resistance (`Levels 0–4`, global default + per-domain override):**
  - `FingerprintLevel` (`0: Off`, `1: Passive Hygiene`, `2: Balanced Farbling [Default]`, `3: Strict RFP Uniformity`, `4: Max Tor-Class Lockdown`) + `FingerprintPolicy` + HMAC-SHA256 per-session/container/`eTLD+1` `derive_farbling_seed` (`browser-core`), `FingerprintDefense` request-header sanitizer + `fp_scripts` blocker + standards-safe JS defense preamble (`privacy-broker`), `ShellToEngine::SetFingerprintConfig` (`browser-ipc` / `servo-host`), and Privacy Shield `0–4` global/per-site selector (`browser-shell`).
- **macOS `.app` Bundler & Developer ID Signer (`packaging/macos/` + `scripts/bundle_macos.sh`):**
  - Role-split Hardened Runtime entitlements (`browser-shell` strictly JIT-free; `Contents/Helpers/servo-host` scoped JIT), `Info.plist`, inside-out Developer ID `codesign --options runtime --timestamp`, `--bundle-dylibs` relocation, optional `notarytool` + `stapler` notarization, and `--dry-run`.

### Web Platform Standards Superset Tracker (`Chrome ∪ Firefox ∪ Safari`)
Systematically closing gaps from [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md) via `[patch.crates-io]` / `patches/servo/` and upstream `servo/servo` PRs:
- [x] **Wave 1 — Initial P0/P1 Wins (16 probes closed: 10 P0 + 5 P1 + 1 P2 → `66.2% → 76.4%`):** WebGPU (`surface`/`adapter`/`compute_readback`), HTML5 codecs (`h264`/`vp9`/`av1`/`opus`), sandboxed WebSocket proxy echo, `:has()`, `@scope`, inline SVG `getBBox()`, Async Clipboard, `PublicKeyCredential`, `ServiceWorker`, `Permissions`, `StorageManager`, `Element.checkVisibility()`, `HTMLImageElement.loading`, `requestIdleCallback`.
- [ ] **Wave 2 — Remaining Bucket 2 Small Clean Rust Patches:** `@property` (`CSS.registerProperty`), `CookieStore`, Canvas `conicGradient` + `ctx.filter`, WebGL extensions, `@starting-style`, SVG SMIL, `document.all` Annex B falsiness, plus Speedometer SpiderMonkey/Stylo flamegraph optimization.
- [ ] **Wave 3 — Remaining Bucket 3 Medium Subsystem Patches (9 P0 + 7 P1 probes):** Container Queries + `cqw`/`cqh` units, CSS Subgrid, Web Animations API (`element.animate`), COOP/COEP Cross-Origin Isolation + `SharedArrayBuffer` + `Atomics` + WASM Threads, OPFS, `AudioWorkletNode`, Picture-in-Picture, SVG filters → lifts conformance to **~89%**.
- [ ] **Wave 4 — Upstream Multi-Quarter Epics & Single-Incumbent Superset (Bucket 4 + Interop 2026):** `MediaSource` (MSE), `Cache API` (`c.put`), WebRTC (`libnice`/`webrtcbin` + `mediaDevices`), WebCodecs, `MediaRecorder`, WebTransport (HTTP/3 QUIC), CSS Anchor Positioning, View Transitions, Scroll-Driven Animations, and Navigation API (`window.navigation`) — aiming for **>98% union parity across Chrome, Firefox, and Safari**.

### Daily-Driver Browser Feature Checklist (Chrome / Firefox / Safari / Arc-Zen Essentials)
- [x] Tab Groups, Container Tabs, Bookmarks Bar, Zoom, Find-in-Page, Downloads Popover, Omnibox Frecency, Context Menu, Auto Dark/Light OS Theme, Idle Tab Parking, Command Palette (`Cmd+Shift+P`)
- [ ] Vertical & Horizontal Tabs toggle, Pinned Tabs, Split View, Workspaces/Profiles, Tab Search, Undo Close Tab (`Cmd+Shift+T`), Private Windows, HTTPS-Only Mode, Reader Mode, Picture-in-Picture, Full-Page Screenshots, Print / Save-to-PDF, Per-Site Permissions UI, Optional E2E Sync
- [x] Native Differentiators: Full MCP/BiDi (`agent-control`), KeePassXC + Passkeys (`credential-keepassxc`), Split-Plane DevTools, Plugin Forge (`plugin-forge`), Layered System-1 ML (`ml-filter`), **Controllable Fingerprint Resistance (`0`–`4`)**, and **Native Tampermonkey/Greasemonkey Userscripts (`userscript-engine`)**.

---

## Pass 5 (Next Milestone) — Full UX, HIG, Accessibility & Platform-Standards Review + Privacy/Vault Polish

### Track A — Full UX, Apple HIG, Accessibility & Platform-Standards Review
- Comprehensive end-to-end visual, interaction, keyboard-navigation, and platform-convention audit across macOS (`Apple Human Interface Guidelines`) and Linux desktop portals:
  - **Chrome Ergonomics & HIG Alignment:** Native spacing, typography hierarchy, focus rings, vibrancy/translucency legibility across Light & Dark themes, traffic-light alignment, native `NSMenu` accelerator consistency, empty states, and crisp error/status copy.
  - **Accessibility (WCAG / VoiceOver / AT-SPI):** Full AccessKit semantic tree audit for browser chrome (tabs, omnibox, shield/forge/userscript popovers, DevTools, autofill), keyboard-only tab order, high-contrast / reduced-motion respect, and screen-reader announcements.
  - **Daily-Driver Polish:** Vertical/Horizontal tab strip toggle, Undo Close Tab (`Cmd+Shift+T`), Tab Search, Split View, Reader Mode, Print / Save-to-PDF, Per-Site Permissions UI, and polished Per-Domain Compatibility & DRM Handoff.

### Track B — Secondary Open-Source Vaults, Full Privacy List Sync & Standards Wave 2
- **Secondary Open-Source `CredentialProvider` Backends:** Direct pure-Rust **KDBX4** (`keepass`/`kdbx-core` + `KPEX_PASSKEY_*`), **Bitwarden / Vaultwarden** (`/api/sync` + `fido2Credentials`), and Unix **`pass`/`passage`**.
- **Full Privacy Broker Polish:** Complete `adblock-rust` + `lol-html` streaming HTML filtering + **LocalCDN** (100+ SRI-verified libs) + click-to-activate embed placeholders + memory-mapped HaGeZi FST (`<20 ms` cold start) + custom list subscriptions.
- **Standards Wave 2 & Speedometer Flamegraph Profiling:** Close remaining Bucket 2 probes and profile Servo's SpiderMonkey DOM binding / Stylo `offsetHeight` flush hot path to close the remaining Speedometer gap.

---

## Pass 6 / Deferred — Linux Wayland Parity, v2 Linux Widevine & Web3 Wallets

- **Linux Wayland Zero-Copy Compositing & Sandboxing (Milestone 0 Spike 2 & Linux Spike 3):**
  - Export `DMA-BUF` FD + DRM format modifiers + `sync_file` fence over `SCM_RIGHTS` into GPUI's `wgpu` renderer via `wgpu-hal` Vulkan (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`, Path A) with `wl_subsurface` + `xdg_popup` fallback (Path B), verified at 1.25x/1.5x fractional HiDPI.
  - Linux renderer confinement via unprivileged namespaces (`CLONE_NEWUSER`/`CLONE_NEWNET`/`CLONE_NEWPID`) + **Landlock LSM (ABI v4–v6)** + **seccomp-bpf** (`seccompiler`), packaged primarily as native distro packages and a Nix flake.
- **Optional v2 Linux In-Tab DRM Upgrade:** Upstream Servo MSE + W3C EME + `seccomp-bpf`-sandboxed minimal C++ Widevine L3 CDM ABI shim (`libwidevinecdm.so`, best-effort bonus keeping v1 handoff as guaranteed fallback).
- **Deferred — Web3 Wallets (Solflare / EVM):** See [ADR 0007](adr/0007-deferred-web3-wallets.md). Zero Web3 code or `window.*` globals in Passes 1–4.
- **Deferred — Windows Support:** GPUI (DirectX) and Servo both support Windows, leaving a clean future port once macOS and Linux hit v1 stability.
