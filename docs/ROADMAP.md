# Engineering Roadmap — Profile C+ Rust Browser

Target horizon for a 1–2 engineer team: incremental, benchmark-gated passes building toward a daily-driver **AGPL-3.0-only** Rust browser (**GPUI 0.3.0 + Servo 0.9.0**) that is **≥5% faster/lighter than Safari, Firefox, and Chrome** and **fully controllable & inspectable over native MCP**.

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

## Pass 3 (Immediate Next Milestone) — Standards Completeness Audit, Performance Gap Closure, Plugin Forge & Layered System-1 ML

**Goal:** Quantify Servo's real web-standards completeness gap honestly against Safari, Firefox, and Chrome; close the remaining Pass 2 benchmark gaps; and ship the differentiating **Ephemeral Wasmtime/QuickJS Plugin Forge** and **Layered System-1 ML** subsystems.

### Track A — Real Web Standards Completeness Gap Audit (`scripts/compat_audit.py` → `docs/COMPATIBILITY_GAP.md`)
- Replace Pass 2's 17-test WPT smoke check with a comprehensive, repeatable **120–200 probe 4-browser conformance matrix** across 14 real-world web-platform categories (HTML5 Popovers/Dialogs, Shadow DOM & Custom Elements, Modern CSS Grid/Subgrid/`@container`/`:has()`/Nesting/`@layer`, Fetch/Streams/WebCrypto/Intl, Storage/IndexedDB/Cache/Service Workers/OPFS, Workers/`SharedArrayBuffer`/OffscreenCanvas, Media/MSE/WebAudio/WebCodecs/EME, Canvas2D/WebGL1/2/WebGPU/SVG, WebSockets/SSE/WebRTC/WebTransport, CSP/COOP-COEP/Permissions/WebAuthn, Pointer/Clipboard/Fullscreen/ARIA, and WASM/SIMD/Threads/WasmGC).
- Run the exact same local muted harness against **`rust-browser`, Safari, Firefox, and Chrome** and publish per-category pass rates, exact APIs missing/failing in `rust-browser` that mainstream browsers pass, severity classifications (*Daily-Driver Blocker* vs. *Nice-to-Have* vs. *Niche*), and an evidence-backed engine roadmap recommendation.

### Track B — Performance Improvements (Closing Remaining Pass 2 Gaps)
- **Warm Load (`11.7 ms` → `<2.8 ms`):** Add a hot in-memory HTTP/subresource cache & Servo reload fast-path to beat Safari (`3.0 ms`), Chrome (`5.9 ms`), and Firefox (`11.0 ms`) by ≥5%.
- **Cold Startup (`572.2 ms` → `<450 ms`):** Defer non-critical post-first-paint initialization (background history/SQLite warmers, non-visible UI state, lazy proxy/filter warming) to beat Chrome (`498.6 ms`) and Safari (`568.0 ms`) by ≥5%.
- **Unbiased Speedometer Fixture & Rendering Hot Paths:** Increase local Speedometer fixture workload iterations so Safari and Firefox no longer clamp at the `240,000.0` coarse-timer ceiling, tighten `p95_frame_ms` (`9.47 ms` → `<8.6 ms`), and profile MotionMark (`29.6k` vs. Chrome `77.4k`).

### Track C — Ephemeral Wasmtime/QuickJS LLM Plugin Forge (`crates/plugin-forge`)
- **Zero-Recompile Runtime (`<50 ms` reload, zero memory leak):** Declarative `plugin.toml` manifest + **Wasmtime Component Model (WIT)** hosting a single **`wizer`-snapshotted QuickJS** Wasm component + embedded Rust `oxc` TypeScript transpiler & AST linter (plus optional compiled Rust `.wasm` components against the same `.wit` ABI). Instantiate event-driven and drop the Wasmtime `Store` on idle.
- **Native Tampermonkey-Compatible Userscripts:** `==UserScript==`, `@match`, `@run-at`, `GM_*` bridged over IPC with strict `@connect` gates on the same isolated-world/Wasm substrate.
- **3 Equal-Citizen ToS-Safe LLM Backends:** ACP local CLI delegation (`gemini`, `copilot`, `codex`, `claude`, `pi`), BYOK API keys / OpenRouter, and offline local models (Ollama / MLX).
- **Hard Security Gates:** Strict browsing-tab vs. Forge isolation, **CaMeL 2-Pass Quarantined OSS Repo Reader**, default `network_allowlist = []`, engine-enforced ban on `<input type="password">` / `document.cookie` reads, red-banner capability diff approval, `oxc` AST lint + `Laya Guard` pre-activation audit + Wasmtime dry-run, git-versioned snapshots + 3-trap circuit breaker + 1-click Rollback + `--safe-mode`.

### Track D — Layered Real-Time System-1 ML Cascade (`crates/ml-filter`)
- **Tier 1 Always-On (`<5 ms` CPU, `<50 MB` RAM):** `AdFlush`/`WebGraph` GBDT + frozen `model2vec-rs` (`potion-base-8M/32M`) / compact static embeddings or frozen `Ettin-17M/32M` (`ort` INT8) + pure-Rust **`<5 ms` online FTRL/k-NN head** trained live from user Block/Allow/Phishing clicks (zero backprop in `ort`).
- **Tier 2 Lazy-Loaded / Idle-Evicted (`Laya` + `Laya Guard`):** Pluggable adapter supporting `laya-rust` (`candle` Metal/CUDA) and quantized INT8 `ort` without bloating offline builds; strictly async for browsing escalations (`0.35 < p < 0.75`, zero-day phishing) and synchronous-with-progress for AI Agent sink gates & Plugin Forge audits.
- **Privacy & Power Modes:** Encrypted local SQLite replay buffer (zero data leaves device, inspectable & one-click wipeable) + **Eco / Balanced / Max** power modes.

---

## Pass 4 — Full Privacy Broker Polish, Secondary Vaults & v1 DRM Handoff

- Complete `adblock-rust` (EasyList, EasyPrivacy, uBO filters, Annoyances, trusted scriptlets) + `lol-html` streaming HTML filtering + **LocalCDN** (100+ SRI-verified libs) + EFF pre-trained seed/yellowlist & click-to-activate embed placeholders + memory-mapped HaGeZi FST (`<20 ms` cold start) + custom list subscriptions.
- Secondary open-source `CredentialProvider` backends: **Direct pure-Rust KDBX4** (`keepass`/`kdbx-core` + `KPEX_PASSKEY_*`), **Bitwarden / Vaultwarden** (`/api/sync` + `fido2Credentials`), and Unix **`pass`/`passage`**.
- Polished v1 **DRM Handoff** (EME detector + domain rules → Safari Web App on macOS 4K FairPlay / system Firefox or Chromium `--app` on Linux).

---

## Pass 5 / Deferred — Linux Wayland Parity, v2 Linux Widevine & Web3 Wallets

- **Linux Wayland Zero-Copy Compositing & Sandboxing (Milestone 0 Spike 2 & Linux Spike 3):**
  - Export `DMA-BUF` FD + DRM format modifiers + `sync_file` fence over `SCM_RIGHTS` into GPUI's `wgpu` renderer via `wgpu-hal` Vulkan (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`, Path A) with `wl_subsurface` + `xdg_popup` fallback (Path B), verified at 1.25x/1.5x fractional HiDPI.
  - Linux renderer confinement via unprivileged namespaces (`CLONE_NEWUSER`/`CLONE_NEWNET`/`CLONE_NEWPID`) + **Landlock LSM (ABI v4–v6)** + **seccomp-bpf** (`seccompiler`), packaged primarily as native distro packages and a Nix flake.
- **Optional v2 Linux In-Tab DRM Upgrade:** Upstream Servo MSE + W3C EME + `seccomp-bpf`-sandboxed minimal C++ Widevine L3 CDM ABI shim (`libwidevinecdm.so`, best-effort bonus keeping v1 handoff as guaranteed fallback).
- **Deferred — Web3 Wallets (Solflare / EVM):** See [ADR 0007](adr/0007-deferred-web3-wallets.md). Zero Web3 code or `window.*` globals in Passes 1–4.
- **Deferred — Windows Support:** GPUI (DirectX) and Servo both support Windows, leaving a clean future port once macOS and Linux hit v1 stability.
