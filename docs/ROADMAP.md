# Engineering Roadmap — Damascus (Profile C+ Rust Browser)

Repository: `https://github.com/damascus-browser/damascus`

Target horizon for a 1–2 engineer team: incremental, benchmark-gated passes building **Damascus**, a daily-driver **AGPL-3.0-only** Rust browser (**GPUI 0.3.0 + Servo 0.9.0 + lean upstream-first Servo Rust patchset**) guided by three North Stars:
1. **≥5% faster & lighter than Safari, Firefox, and Chrome** across Memory, Load Time, Latency, and Speed/Rendering ([docs/BENCHMARKS.md](BENCHMARKS.md)).
2. **Superset (Union) of Modern Web Platform Standards (`Chrome ∪ Firefox ∪ Safari` — Stretch Target `157/157 = 100.0%`, Primary Bar `>= 98.8%` / `156/157`):** Beat Chrome (`98.7%`), Firefox (`97.5%`), and Safari (`95.5%`) across our 157-probe behavioral matrix (targeting `157/157 = 100.0%` stretch, `>= 98.8%` / `156/157` primary bar, with `155/157` honest fallback strictly reserved for any single probe with a verified technical or vendor wall) via our upstream-first `MPL-2.0` Servo Rust patchset (`[patch.crates-io]` / `patches/servo/`, `MPL-2.0` ↔ `AGPL-3.0-only`) under a strict **Zero-Fake-Stub Policy**, tracked continuously via `scripts/compat_audit.py`, [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md), and WPT / Interop 2026.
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
- **Locked Engine Decision (Strategy B — see [ADR 0001](adr/0001-servo-first-and-drm-strategy.md)):** Stick with **Servo + lean upstream-first Rust patchset (pinned `damascus-main` revs of the `damascus-browser/servo` + `damascus-browser/stylo` forks, MPL-2.0 ↔ `AGPL-3.0-only`)** unless a hard block is hit, carrying `<15` atomic commits (Buckets 1–2 + targeted Bucket 3) and upstreaming every patch to `servo/servo`. Delegate the **6 multi-quarter/vendor P0 gaps** (**WebRTC**, **Service Workers/Cache**, **Commercial DRM/VMP**) cleanly to **Per-Domain Compatibility Handoff** (Safari Web App on macOS / Firefox or Chromium `--app` on Linux) until upstream Servo lands them.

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
Systematically closing gaps from [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md) via pinned `damascus-main` revs of the `damascus-browser/servo` + `damascus-browser/stylo` forks and upstream `servo/servo` PRs:
- [x] **Wave 1 — Initial P0/P1 Wins (16 probes closed: 10 P0 + 5 P1 + 1 P2 → `66.2% → 76.4%`):** WebGPU (`surface`/`adapter`/`compute_readback`), HTML5 codecs (`h264`/`vp9`/`av1`/`opus`), sandboxed WebSocket proxy echo, `:has()`, `@scope`, inline SVG `getBBox()`, Async Clipboard, `PublicKeyCredential`, `ServiceWorker`, `Permissions`, `StorageManager`, `Element.checkVisibility()`, `HTMLImageElement.loading`, `requestIdleCallback`.
- [x] **Wave 2 — COOP/COEP + SharedArrayBuffer, WAAPI, Cache API, CookieStore & Small Rust Patches (10 probes closed: 7 P0 + 3 P1 → `76.4% → 82.8%`, cutting P0 blockers `13 → 6`):** COOP/COEP Cross-Origin Isolation (`window.crossOriginIsolated`), `SharedArrayBuffer`, `Atomics`, WASM Shared-Memory Threads, WAAPI `Element.animate`, `Cache API` (`match`/`put`/`delete` + `512` entry / `32 MiB` per-origin quota cap), `CSS.registerProperty` (`@property`), Canvas `createConicGradient`, `CookieStore` on `http://localhost` (`is_potentially_trustworthy()`), plus Speedometer 6-phase profiling & generalized layout/DOM speedups ([docs/SPEEDOMETER_PROFILE.md](SPEEDOMETER_PROFILE.md)).
- [x] **Pass 8A (`130 → 137/157 = 87.3%`, cutting P0 blockers `6 → 2`):** W3C MSE (`MediaSource` + `SourceBuffer` + `ManagedMediaSource` → GStreamer `appsrc`), `gst-libav`/`gst-plugins-ugly`/`dav1d`/`libnice` codecs (`h264`/`vp9`/`av1`/`opus` all `probably`), WebRTC (`RTCPeerConnection`, `RTCDataChannel` loopback, fail-closed `navigator.mediaDevices`), `media.picture_in_picture`, native `JSCLASS_EMULATES_UNDEFINED` `html.document_all_annex_b`, and strictly localhost-only UDP Seatbelt rule.
- [x] **Pass 8B (`137 → 148/157 = 94.3%`, all 11/11 Pass 8B targets PASS, `0` P0 blockers left!):** W3C EME (`requestMediaKeySystemAccess` / `MediaKeys` / `MediaKeySession` / `encrypted`) + real pure-Rust ClearKey (`media.eme_clearkey`, NIST AES-128-CTR KAT) + isolated zero-network `crates/cdm-host` (`CDM_10/11` ABI + `docs/DRM_CDM_ARCHITECTURE.md`), `css.container_queries` (final P0!), `css.container_query_units`, `css.subgrid`, `css.starting_style`, `storage.opfs`, `storage.file_system_access`, `gfx3d.webgl_extensions` (`9` extensions), `gfx2d.canvas_filter`, and `gfx2d.svg_filters`.
- [x] **Pass 8C-1 + Claude Fable 5.2 Remediation (`148 → 150/157 = 95.5%` behavioral parity tying Safari, `0` P0 blockers, `356/356` tests PASS):** Unified Pure-Rust Network Process (HTTP/1.1 + HTTP/2 `hyper` + HTTP/3 `quinn`/`h3` + WebTransport `wtransport` + `Alt-Svc`/DNS `HTTPS`/`SVCB` + hardened typed `net_ipc` wired into `browser-shell` + `zero_network_sockets` sandbox on macOS Seatbelt & Linux Landlock/seccomp-`TSYNC`), genuine behavioral `css.anchor_positioning` + `gfx2d.svg_smil`, hardened EME CENC AES-128-CTR fMP4 decryption, `WEBGL_lose_context` suppression, per-`Document` `@container` cache, Dark Mode UA contrast fix (`servo/servo#48630`), 8 MiB Stylo stack (`servo/servo#43888`), rolling-5 peer benchmark cache + `WL6`, and honest gating OFF of incomplete shims (`view_transitions`, `scroll_driven_animations`, `navigation_api`) verified against upgraded behavioral probes.
- [x] **Pass 8C-2A (`150 → 154/157 = 98.1%`, 2026-12-14):** real `net.webtransport`, `media.webaudio_worklet`, `media.webcodecs` and `media.mediarecorder` in the Servo fork (rev `fa93f487ff`), each with a behavioral probe and end-to-end tests in `pass8c2_standards.rs`; fork migration done 2026-12-13.
- [x] **Pass 8C-2B (`154 → 157/157 = 100.0%`, 2026-12-15):** real `input.navigation_api`, `css.scroll_driven_animations` and `css.view_transitions` in the Servo and Stylo forks (revs `e40b094c1c`, `2d59ccb043`), plus memory-safety and hardening fixes for the Pass 8C-2A features. The audit covers 157 features with one probe each; it is not a conformance suite, and no Web Platform Tests baseline exists yet.

### Daily-Driver Browser Feature Checklist (Chrome / Firefox / Safari / Arc-Zen Essentials)
- [x] Tab Groups, Container Tabs, Bookmarks Bar, Zoom, Find-in-Page, Downloads Popover, Omnibox Frecency, Context Menu, Auto Dark/Light OS Theme (WCAG 2.1 AA `0/58` contrast failures), Idle Tab Parking, Command Palette (`Cmd+Shift+P`), **Undo Close Tab (`Cmd/Ctrl+Shift+T`)**, **`Cmd/Ctrl+1..9` Tab Jump**, **Complete Native macOS `NSMenu` + Emacs URL-Bar & Linux `Ctrl`/`Alt` Parity**, Responsive Narrow-Window Chrome (`800×600`).
- [ ] Vertical & Horizontal Tabs toggle, Pinned Tabs, Split View, Workspaces/Profiles, Tab Search, Private Windows, HTTPS-Only Mode, Reader Mode, Picture-in-Picture, Full-Page Screenshots, Print / Save-to-PDF, Per-Site Permissions UI, Optional E2E Sync.
- [x] Native Differentiators: Full MCP/BiDi (`agent-control`), KeePassXC + Passkeys (`credential-keepassxc`), Split-Plane DevTools, Plugin Forge (`plugin-forge`), Layered System-1 ML (`ml-filter`), **Controllable Fingerprint Resistance (`0`–`4`)**, and **Native Tampermonkey/Greasemonkey Userscripts (`userscript-engine`)**.

---

## Completed: Pre-Pass-5 Security Hardening (`02a5e5a`) & Pass 5 — Full UX/HIG/WCAG Overhaul, Shell Modularization, Standards Wave 2 (`82.2%`) & Speedometer Profiling

**Status:** **Completed & Verified** (`02a5e5a` hardening gate + Pass 5 Streams 5A-UX, 5A-UX Audit, and 5A-Standards; 11 first-party `AGPL-3.0-only` crates, `0` Clippy warnings, `scripts/check_licenses.py` PASS).

### What Shipped
- **Holistic 3-Lens Code Review & Security Hardening Gate ([docs/CODE_REVIEW_PASS4.md](CODE_REVIEW_PASS4.md), `02a5e5a`):**
  - Remediated **18/18 P0** and **25 P1** security, concurrency, GPU swapchain, and shell lifecycle findings across all 11 crates + `servo-host` (BiDi bearer auth + `Origin` CSWSH rejection, AEAD-encrypted `passkeys.db`, KeePassXC `lstat`/`peer_cred` verification, proxy 16 MiB body cap + `checked_add` chunked decoding + cloud-metadata SSRF `403` guard + `HotResponseCache` `Cookie`/`Vary` isolation, non-mutating offscreen-clone Canvas `toDataURL`/`toBlob`/`OffscreenCanvas` farbling + closure-private seed, zero-race Mach/IOSurface swapchain, `--profile-dir` isolation, fail-closed non-macOS sandbox).
- **Stream 5A-UX — `browser-shell` Modularization & Full Apple HIG / WCAG 2.1 AA / Accessibility Overhaul ([docs/UX_AUDIT_PASS5.md](UX_AUDIT_PASS5.md)):**
  - Decomposed `crates/browser-shell/src/main.rs` from **8,491 LOC → 1,442 LOC** across **8 cohesive modules** (`main.rs`, `menus.rs`, `chrome_bar.rs`, `popovers.rs`, `tab_controller.rs`, `bus_dispatch.rs`, `automation_runner.rs`, `startup.rs`).
  - Unified all modals/popovers under a single mutually-exclusive `ActiveOverlay` enum with click-outside scrim, focus restoration, and keyboard `Up`/`Down`/`Enter`/`Escape` traversal (fail-closed `Deny` on `SinkApprovalSheet`).
  - Independently audited **58 foreground/background pairs** (29 Dark + 29 Light): **22 baseline failures → 0/58 WCAG 2.1 AA failures**; standardized `>= 28×28 px` hit targets (`32 px` modal CTAs), responsive `< 960 px` compact toolbar + dynamic centering/scroll clamping at `800×600`, OS reduced-motion & high-contrast hooks, full 8-menu Apple HIG `NSMenu`, macOS Emacs URL-bar + Linux `Ctrl`/`Alt` parity, `Cmd/Ctrl+Shift+T` Undo Close Tab, polished microcopy, and **9/9 Vision UI captures verified PASS**.
- **Stream 5A-Standards — Servo Wave 2 Patches (`76.4% → 82.2%`) & Speedometer Profiling ([docs/SPEEDOMETER_PROFILE.md](SPEEDOMETER_PROFILE.md)):**
  - Landed upstream-first `patches/servo/{servo-script,servo-script-bindings,servo-net}` (`MPL-2.0` / `BSD-3-Clause` preserved) lifting standards conformance from **120/157 (76.4%) → 129/157 (82.2%)** (+9 probes, cutting P0 blockers from **`13 → 6`**): COOP/COEP + `crossOriginIsolated` + `SharedArrayBuffer` + `Atomics` + WASM shared-memory threads, WAAPI `Element.animate`, `Cache API`, `CSS.registerProperty`, and `createConicGradient`.
  - Landed lazy `dom_bridge` injection & deferred `form_detector` scans (Lens 2 P1 #3), isolating **61.5–62.6%** sync `offsetHeight` layout flush + **28.5–29.4%** DOM create/append (`0.2%` pure JS, `0` GC spikes), lifting clean Speedometer to **`41,594.5`** (`+9.1%` vs Pass 4; isolated 5-run median `41,812`), min Warm Load **`5.63 ms`**, and holding **`0` dropped frames / `0` CPU readbacks**.

---

## Completed: Pass 6 — Isolated SpiderMonkey Compartment, Live `GM_*` IPC, Generalized Layout/DOM Speedups, 5-Workload Benchmark Suite & ADR-0008

**Status:** **Completed & Verified** (**267/267 tests PASS** [`217` workspace + `50` `servo-host`], **0 Clippy warnings** across workspace + `servo-host`, `scripts/check_licenses.py` PASS across `11` first-party `AGPL-3.0-only` crates & `1,325` third-party versions, `--release` smoke test `frames=9 zc=9 readbacks=0`, standards **`130/157 = 82.8%`**).

### What Shipped
- **True Isolated SpiderMonkey Compartment & Live `GM_*` IPC (Closes Pass 4 P0 #4 / Pass 7 Plane A Prerequisite):**
  - Lazily allocates a dedicated SpiderMonkey global per `Window` via `CompartmentSpecifier::NewCompartmentAndZone` + `SIMPLE_GLOBAL_CLASS` with RAII GC-root cleanup (`patches/servo/servo-script/dom/userscripts.rs`, `window.rs`, `globalscope.rs`, `script_thread.rs`) and non-page-exposed native Rust `gm_native_send` wired to `EngineToShell::UserscriptGmRequest` ↔ `ShellToEngine::UserscriptGmResponse` (`crates/browser-ipc`, `crates/engine-host`, `engines/servo-host`).
  - Wired shell-side dispatch (`crates/browser-shell/src/{userscript_ui,tab_controller,popovers,main}.rs`) into `userscript_engine::GmBridge` enforcing fail-closed `--safe-mode`, installed+enabled checks, trusted `page_origin` overwrite, `@grant`, `@connect` + SSRF protection, persistent SQLite KV sync, `GM_addStyle`, `GM_setClipboard`, `GM_notification`, and live `GM_registerMenuCommand` surfaced in `Cmd+Shift+P`.
  - Verified end-to-end against an adversarial page polluting `Object.prototype`/`Promise`/`structuredClone`/`JSON` (`pass6_isolated_spidermonkey_compartment_userscript_gm_ipc_and_adversarial_page` + `gm_ipc_dispatch_enforces_grants_ssrf_kv_menu_and_safe_mode`).
- **Generalized Layout/DOM Optimizations & Anti-Overfitting 5-Workload Suite (`scripts/bench_4browser.py`, [docs/BENCHMARKS.md](BENCHMARKS.md)):**
  - Rust-side subframe-only `dom_bridge` short-circuit (`0` parse cost on top-level navigations), empty-parent `Node::replace_all` / `set_text_content_for_element` fast path, and evidence-driven parallel layout tuning (`layout_threads: clamp(2, 6)`, `job_count_min: 8`, `job_size_min: 32`) lifted isolated 5-run Speedometer to **`43,478` (`55.2 ms`, `+14.1%` vs Pass 4)** and cut `layout_flush_ms` **`-21.3%`** (`36.2 → 28.5 ms`).
  - Added 5 generalized DOM/Layout workloads (`WL1`–`WL5` + `WL Geomean`) across all 4 browsers to guard strictly against benchmark overfitting; final 3-run muted 4-browser median verified **`WL Geomean = 22.93 ms`** (`-18.2%` vs pre-`#172` `28.02 ms`), **`WL1 = 31.60 ms`** (beating Safari `-14.6%`), **`WL4 = 14.60 ms`** (beating Safari `-14.1%`), **`Warm Load / WL5 = 8.77 ms`** (`-18.3%` vs Pass 5), **`3-run Speedometer = 33,241`** (`+4.2%` vs Pass 5), **`Input p95 = 480 µs`**, **`RSS 25 tabs = 449.9 MiB`**, `120.0 FPS`, `0` dropped frames, `0` readbacks.
- **Wave 2 Standards Polish & Pass 5 UX Audit Follow-Ups:**
  - Flipped `storage.cookie_store_api` to `PASS` (`130/157 = 82.8%`, `6` P0 / `10` P1 / `6` P2 baseline gaps) and added per-origin `Cache API` quota caps (`512` entries / `32 MiB`).
  - Closed all 3 Pass 5 UX polish items (`▤` distinct compact bookmarks toggle, `600 px` Privacy Shield cutline padding/event cap, `ChromeControlA11y` declarative registry + `2 px` accent focus ring on Command Palette).
- **ADR-0008 Drafted for Independent Multi-Model Spec Review ([docs/adr/0008-browser-copilot-and-two-plane-plugins.md](adr/0008-browser-copilot-and-two-plane-plugins.md)):**
  - Complete adversarial-review-ready specification for the Unified Browser Co-Pilot (`Cmd+Shift+K`, BYOK + ACP local CLI + Ollama/MLX across Configure / Debug / Customize / Port OSS modes), Two-Plane Extension Security Architecture (draft `wit/browser-plugin-v2.wit`), threat model, zero-idle-overhead contract, and 7 adversarial review questions for independent review (Claude Opus 5.5 / Fable / Astra).

---

## Completed: Pass 7 Gate-0 — ADR-0008 v2.1 Security Hardening, Rustinet Explorer Branding & Linux Flake Prep

**Status:** **Completed & Verified** (**290/290 tests PASS** [`237` workspace + `53` `servo-host`], **0 Clippy warnings** across workspace + `servo-host`, `scripts/check_licenses.py` PASS across `11` first-party `AGPL-3.0-only` crates & `1,325` third-party versions, `scripts/bundle_macos.sh --dry-run` PASS for `dist/RustinetExplorer.app`, `main.rs` = `1,456 LOC`).

### What Shipped
- **ADR-0008 v2.1 Accepted After Independent Adversarial Review ([docs/adr/0008-browser-copilot-and-two-plane-plugins.md](adr/0008-browser-copilot-and-two-plane-plugins.md)):**
  - Independent multi-model review (Claude Opus 5.5 High) resolved all 5 P0s, 10 P1s, Q1–Q7 verdicts, and 4 final sign-off edits (Three-Tier model: Tier 0 Declarative / Tier 1 Plane A page-equivalent trust / Tier 2 Plane B ephemeral Wasmtime+WIT; explicit CI performance gates; honest ToS/SPDX framing).
- **Stream 7G-1 — Engine Gate-0 Hardening (`patches/servo/**`, `crates/browser-ipc`, `engines/servo-host`):**
  - Replaced in-band comment sentinels with out-of-band Rust `EvalWorld::{Main, Isolated { script_id }}` registration; `ShellToEngine::EvalJs` always executes in `EvalWorld::Main` and rejects `/* __RB_` sentinels.
  - Per-script isolated SpiderMonkey compartments (capped at `<= 8` per `Window`), dual-slot native `script_id` binding (`NewFunctionWithReserved`, never from JS), GC-safe `ISOLATED_GLOBAL_CLASS` reserved slots replacing raw `JSObject*` keys, early `FORWARDED_WEB_APIS` snapshotting, frozen intrinsics, bounded `GM_PENDING_REPLIES` (`64`/tab -> `'GM bridge busy'`), and `256 KiB` engine payload cap.
  - Enforced credential & `defaultView` bans inside Servo Rust DOM bindings (`Document::GetCookie`/`SetCookie`, `Document::GetDefaultViewForBindings`, `HTMLInputElement::ValueForBindings` for `type="password"` / `autocomplete="one-time-code"` when active realm is isolated), verified by 3 new Gate-0 integration tests (`53/53` `servo-host` PASS).
- **Stream 7G-2 — Co-Pilot, ACP Containment, Redactor & Forge Gate-0 Hardening (`crates/plugin-forge`, `crates/agent-control`):**
  - Contained ACP CLI execution (`env_clear()` + allowlist, empty `0700` temp cwd, deny-default macOS Seatbelt SBPL + loopback vendor `CONNECT` proxy / Linux `bwrap` builder, `clientCapabilities: false`, `mcpServers: []`, auto-reject `session/request_permission`, real `session/update` NDJSON streaming, forbids tool-bearing CLIs in Pass-1 quarantine).
  - Enforced BYOK HTTPS-only (except loopback), vendor host pinning, zero redirects, `Zeroizing` wire buffers; added deterministic Mode-2 pre-egress secret redactor (`redactor.rs`, stripping cookies/auth/JWT/high-entropy tokens/passwords with `"What Leaves This Device"` preview + local-only banking/auth/health origins).
  - Enforced closed-vocabulary enum quarantine, removed LLM `wasm_bytes` from `ForgedPluginBundle`, added strict `match_origins` / `request-host-permission` / `alarms <= 10` / `http(s)`-only tab-navigation guards, deterministic SPDX license gate, reconciled Wasmtime caps (`16/64 MiB`, `10M/100M` fuel, `<= 4` global / `1` per-plugin Stores), and verified `agent-control` `EvalJs` vs. `ReadInspect` scope separation + sentinel rejection (`41/41` PASS).
- **Stream 7G-3 — Shell GM Gate-0 Hardening, Rustinet Explorer Branding & Linux Prep (`crates/browser-shell`, `crates/userscript-engine`, `flake.nix`, `packaging/macos`, `scripts/bundle_macos.sh`, `README.md`):**
  - Authoritative IPC `op` (rejecting payload `op` mismatch), per-tab `injected_scripts` + `@match` verification on committed URL, `64 KiB` payload cap, per-`(tab, script)` rate limiting (`20/s`, burst `40`), memory-first write-behind debounced SQLite KV (`0` blocking SQLite on GM hot path), and mandatory `.user.js` install-diff visibility warning.
  - Rebranded user-facing chrome, `README.md` (`https://github.com/rustinet-explorer/rustinet-explorer`), `Info.plist` (`org.rustinet-explorer.RustinetExplorer`), and `bundle_macos.sh` (`dist/RustinetExplorer.app`) to **Rustinet Explorer**.
  - Updated `flake.nix` (`pkgs.systemd` for `libudev.pc`, `pkgs.libxcb`) ready for `git pull` & Linux compile/test parity on the live `rust-browser-linux` VM (`knuth` / `192.168.122.6`).

---

## Completed: Pass 7 Core + Live Dogfooding Fixes — Browser Co-Pilot, WIT v2 Runtime, Linux Landlock Sandbox, Servo Perf Leap (`-24.4%` WL Geomean) & Self-Contained Signed `.app`

**Status:** **Completed & Verified** (**301/301 tests PASS** [`247` workspace + `54` `servo-host`], **0 Clippy warnings** across workspace + `servo-host`, `scripts/check_licenses.py` PASS across `11` first-party `AGPL-3.0-only` crates & `1,325` third-party versions, `codesign --verify --deep --strict` VALID on self-contained `dist/RustinetExplorer.app` with **228** bundled GStreamer plugins & **0** external `/nix/store`/`/opt/homebrew` dylib deps, `main.rs` = `1,483 LOC`, `copilot_ui.rs` = `987 LOC`).

### What Shipped
- **Browser Co-Pilot GPUI Side Panel & Two-Plane WIT v2 Runtime (`crates/browser-shell/src/copilot_ui.rs`, `crates/plugin-forge/src/{copilot,wit_host,sandbox}.rs`, `wit/browser-plugin-v2.wit`):**
  - Shipped the lazy zero-init Browser Co-Pilot side panel (`Cmd+Shift+A`) supporting Mode 1 (Configure), Mode 2 (Debug This Page with deterministic `"What Leaves This Device"` pre-egress redaction preview), and Mode 3 (Customize This Site) plus a `500 ms` click-hijack guard on security approval sheets.
  - Shipped Mode 1 Atomic `ConfigDiffLedger` (`>= 20` rollback generations, optimistic `base_generation`, monotonic stricter-only plugin rules, 10 permanently human-only categories), Mode 2 → Mode 3 `TypedDebugHandoff` (browser-regenerated selectors, typed `SafeCssRule`, tainted-lineage cap), and Two-Plane WIT v2 runtime (`InstancePre`/`.cwasm` caching + immediate Store drop, `kv`/`alarms`/`tabs` `http(s)`-only/`request-host-permission`/`ui-node` v2 with Unicode bidi-control stripping).
- **Linux Renderer Sandbox & Headless Wayland Parity (`crates/browser-ipc/src/{sandbox,dmabuf_surface}.rs`, `crates/engine-host/**`):**
  - Implemented real fail-closed Linux renderer sandboxing (`PR_SET_NO_NEW_PRIVS` + Landlock LSM ABI v1–v3 FS ruleset & ABI v4+ TCP `BIND`/`CONNECT` rules via raw `libc::syscall`), `memfd_create`/`SCM_RIGHTS` IPC roundtrip, and Linux zero-warning compile/test parity ready for `knuth` VM (`192.168.122.6`).
- **Generalized Servo Performance Leap (`patches/servo/servo-layout`, `patches/servo/servo-script`, [docs/BENCHMARKS.md](BENCHMARKS.md)):**
  - Shipped 4 general, spec-compliant engine improvements (`UpdateScrollNode` deferred display-list, parallel table cell measure + nested `par_iter` fix, raw in-place attribute/`style` fast paths, targeted non-layout `getComputedStyle`), cutting **`WL Geomean` −24.4%** (`23.80 → 17.99 ms`), **`WL2` −40.8%** (`78.10 → 46.20 ms`), **`WL3` −63.0%** (`28.90 → 10.70 ms`, now beating Firefox!), **`WL4` −38.0%** (`21.30 → 13.20 ms`, beating Safari!), lifting Speedometer **`+5.7%`**, and cutting Cold Load **`−3.5%`**.
- **All 4 Live Dogfooding Fixes & Self-Contained Signed `.app` (`viewport_view.rs`, `omnibox.rs`, `theme.rs`, `engine_process.rs`, `build.rs`, `scripts/bundle_macos.sh`):**
  - `RustBrowserViewportView` AppKit `hitTest:` overlay passthrough fixing `"Switch to Tab"` clicks & omnibox dismissal.
  - Strengthened Light Mode contrast (`#111827` / `#374151`) + live `window.appearance()` sync + explicit `.text_color()` on all deferred popovers.
  - Silenced proactive FairPlay DRM nag banners (moved manual Safari handoff to Command Palette on demand).
  - Fixed self-contained `--bundle-dylibs` `dist/RustinetExplorer.app` with 228 relocated/signed GStreamer plugins in dot-free `Contents/Frameworks/gstreamer/` + `Contents/Helpers/gst-plugin-scanner`, `0` external dylib deps, POSIX `find` replacing Nix-bash `compgen`, and `codesign --verify --deep --strict` PASS.

---

## Pass 8 (Active Milestone) — Web Standards Superset (`157/157 = 100.0%` Stretch / `>= 98.8%` Primary Bar) Across Passes 8A / 8B / 8C

> **Web Standards North Star:** Stretch target **`157/157 (100.0%)`**, primary bar **`>= 98.8%` (`156/157 = 99.4%`, beating Chrome `98.7%`, Firefox `97.5%`, and Safari `95.5%`)**, with **`155/157`** permitted as an honest fallback *only* if any single probe hits a verified, documented technical or institutional vendor wall.
>
> **Zero-Fake-Stub Policy:** Every probe flipped to `PASS` MUST implement real, W3C/WHATWG-spec-compliant behavior backed by automated behavioral integration tests in `engines/servo-host/tests/` — **never** empty JS shims, mocked APIs, or capability-only stubs.
>
> **Upstream-First `MPL-2.0` Patch Hygiene:** Every Servo/Stylo fork commit preserves original `MPL-2.0` / `BSD-3-Clause` headers, passes `scripts/check_licenses.py`, stays clean and atomic for upstream `servo/servo` PRs, and carries a live regression probe in `scripts/compat_audit.py`.

### Completed: Pass 8A (`130 → 137/157 = 87.3%`, Only `2` P0 Blockers Left!)
- **W3C MSE & `ManagedMediaSource` (`media.mse_mediasource` P0 + `media.managed_mediasource`, beats Chrome):** Implemented real W3C `MediaSource`, `SourceBuffer`, `SourceBufferList`, and `ManagedMediaSource` wired into `HTMLMediaElement` and backed by GStreamer `appsrc` (`addSourceBuffer`, `appendBuffer`, `remove`, `abort`, `endOfStream`, incremental fMP4/WebM segment timing parser, `buffered` `TimeRanges`, live GStreamer codec probing in `isTypeSupported`), unlocking YouTube VOD, YouTube Live, Twitch, and Vimeo natively.
- **Complete Codec & WebRTC Stack (`flake.nix`, `crates/browser-ipc/src/sandbox.rs`, `engines/servo-host`):** Added `gst-libav`, `gst-plugins-ugly`, `dav1d`, and `libnice` (`webrtcbin`/`nicesrc`/`nicesink`, `h264`/`vp9`/`av1`/`opus` all `probably`), enabled real WebRTC (`net.webrtc_peerconnection`, `net.webrtc_datachannel_loopback`, `net.media_devices` — **3 P0s**, fail-closed `NotAllowedError` permission gates + redacted `enumerateDevices`), and added a strictly `proxy_port`-gated **localhost-only UDP** rule in macOS Seatbelt (preserving 100% denial of external IPs/TCP/UDP and `direct_network_blocked=true`).
- **Clean Media/HTML Wins:** Shipped real `media.picture_in_picture` (`PictureInPictureWindow`, `PictureInPictureEvent`, `requestPictureInPicture`, `exitPictureInPicture`) and native SpiderMonkey `JSCLASS_EMULATES_UNDEFINED` `html.document_all_annex_b` (`HTMLAllCollection`), verified `137/157` across 3/3 consecutive sandboxed `compat_audit.py` runs (**+7 PASS**, **4 P0s eliminated**, `3` PARTIAL, `17` FAIL; only `css.container_queries` & `media.eme_api_surface` P0s remaining) + `58/58` `servo-host` tests & `20/20` `browser-ipc` tests PASS.
- **Post-Gmail-Fix (`89e22b1`) 4-Browser Re-Benchmark:** Ready to capture after `dbg.onNewScript` global Debugger attachment elimination and **Damascus** rebrand (`https://github.com/damascus-browser/damascus`).

### Completed: Pass 8B (`137 → 148/157 = 94.3%`, All 11/11 Pass 8B Targets PASS, `0` P0 Blockers Left!)
- **W3C EME + Real Pure-Rust ClearKey + Isolated `crates/cdm-host` (`#253`, `#256`, [docs/DRM_CDM_ARCHITECTURE.md](DRM_CDM_ARCHITECTURE.md)):**
  - Implemented W3C EME WebIDLs & DOM classes (`navigator.requestMediaKeySystemAccess`, `MediaKeySystemAccess`, `MediaKeys`, `MediaKeySession`, `MediaKeyStatusMap`, `MediaKeyMessageEvent`, `MediaEncryptedEvent`, `HTMLMediaElement.{mediaKeys, setMediaKeys, onencrypted, onwaitingforkey}`) and real `org.w3.clearkey` CDM with FIPS-197 AES-128-CTR CENC decryption (`media.eme_api_surface` P0 + `media.eme_clearkey` P1 both **PASS**).
  - Shipped new first-party `AGPL-3.0-only` crate **`crates/cdm-host`** (`11/11` tests PASS): zero-network OS-sandboxed `0600` Unix-socket daemon (`CDM1` framing), ClearKey CENC/JWK engine (`ZeroizeOnDrop`), fail-closed Chromium `ContentDecryptionModule_10/11` dynamic loader (`libloading`), and `docs/DRM_CDM_ARCHITECTURE.md` (Google Widevine CWIP/VMP onboarding checklist for `org.damascus-browser.Damascus` + reactive-only Firefox-style DRM opt-in UX), bundled & signed inside `dist/Damascus.app/Contents/Helpers/cdm-host`.
- **CSS Container Queries (`FINAL P0`), Units, Subgrid & `@starting-style` (`patches/servo/stylo`, `servo-layout`, `servo-script`):**
  - Vendored `stylo-0.25.0` (`MPL-2.0`), implemented bounded two-pass `@container` inline-size restyle/relayout & `cqw`/`cqh`/`cqi`/`cqb` units, Taffy `subgrid` parent track & gap inheritance, and `CSSContainerRule` / `CSSStartingStyleRule` (`css.container_queries` P0, `css.container_query_units`, `css.subgrid`, `css.starting_style` all **PASS**).
- **OPFS, Fail-Closed File System Access, WebGL2 Extensions, Canvas `filter` & SVG Filters:**
  - Shipped origin-isolated `storage.opfs` (`StorageManager.getDirectory()`, strict path-traversal & symlink rejection), fail-closed `storage.file_system_access` pickers (`SecurityError`), `9` WebGL2 extensions (`gfx3d.webgl_extensions` including `EXT_color_buffer_float`, `EXT_float_blend`, `WEBGL_lose_context`), CSS Filter Effects 1 `gfx2d.canvas_filter`, and `gfx2d.svg_filters` (`SVGFilterElement` + filter primitives) — **all 11/11 Pass 8B targets PASS** + `net.webrtc_datachannel_loopback` PASS cleanly on idle CPU (`148/157 = 94.3%`, `0` P0 blockers, `324/324` total tests PASS [`261` workspace + `63` `servo-host`], `0` Clippy warnings, `12/12` `AGPL-3.0-only` crates, `codesign --verify --deep --strict` VALID on `dist/Damascus.app`).

### Completed: Pass 8C-1 (`148 → 153/157 = 97.5%`, Beats Safari `150/157` & Ties Firefox `153/157`, `0` P0 Blockers!)
- **Unified Pure-Rust Network Process (`crates/privacy-broker`, `crates/browser-ipc`, [docs/NETWORK_PROCESS_ARCHITECTURE.md](NETWORK_PROCESS_ARCHITECTURE.md)):**
  - Consolidated HTTP/1.1 + HTTP/2 (`hyper`), **HTTP/3 (`quinn` + `h3`)**, and **WebTransport (`wtransport`)** on pure-Rust `rustls 0.23` + `ring` (zero OpenSSL/BoringSSL) with RFC 7838 `Alt-Svc` + RFC 9460 DNS `HTTPS`/`SVCB` container-partitioned discovery, automatic Happy Eyeballs H3 → H2/H1.1 fallback + cooldowns, typed `0600` Unix-socket `net_ipc` with `SCM_RIGHTS` SHM handoff (`>64 KiB`), and opt-in `SandboxOptions::zero_network()` (macOS Seatbelt `(deny network*)`; Linux Landlock + seccomp-bpf `SYS_socket(AF_INET|AF_INET6) → EACCES`). Verified `100/100` tests PASS (`75` `privacy-broker` + `25` `browser-ipc`), `0` Clippy warnings, `check_licenses.py` PASS (`12` first-party `AGPL-3.0-only`, `1,347` third-party compatible).
- **Pass 8B Engineering Hardening + 5 Genuine Web Standards (`148 → 153/157 = 97.5%`):**
  - Closed all 3 Pass 8B depth gaps: real end-to-end ISO/IEC 23001-7 `cenc` AES-128-CTR fMP4 EME decryption into GStreamer `appsrc`, `WEBGL_lose_context` draw/command suppression, and per-`Document` `@container` size cache with drop/layout eviction.
  - Landed genuine implementations + behavioral tests for `input.navigation_api`, `css.view_transitions`, `gfx2d.svg_smil`, `css.scroll_driven_animations`, and `css.anchor_positioning` (`73/73` `servo-host` tests PASS).
- **Dogfooding & Harness Hardening:**
  - Fixed upstream Dark Mode UA contrast bug (`servo/servo#48630` in `stylo/device/servo.rs`) so unstyled pages render dark text on white rather than light-grey-on-white, paired with live `NativeView` surface sync + WCAG AAA contrast tests in `browser-shell` (`69/69` tests PASS, `main.rs` = `1,494 LOC`).
  - Configured `SERVO_STYLE_THREAD_STACK_SIZE_KB = "8192"` (`engines/servo-host/.cargo/config.toml`, per `servo/servo#43888`) verified on 500-level nested DOMs.
  - Shipped fingerprinted rolling-5 peer benchmark cache (`docs/bench_peer_cache.json`) and offline deterministic `WL6` WebGL2/Canvas2D GPU workload (`9.30 ms` on Damascus).

### Completed: Claude Fable 5.2 Remediation Pass (`150/157 = 95.5%` Behavioral Parity Tying Safari, `0` P0 Blockers, `356/356` Tests PASS)
Following the independent external audit in [code-reviews/FABLE_REVIEW_PASS8C_FINDINGS.md](../code-reviews/FABLE_REVIEW_PASS8C_FINDINGS.md), all P0/P1/P2 findings were remediated and verified before proceeding to Pass 8C-2:
- **Linux & Process Sandbox Hardening (`P0-1`, `P0-2`, `P1-1`, `P1-2`, `P2-1`, `P2-3`):** Fixed Linux `sandbox.rs` compilation, moved `servo-host` sandbox activation **before** `ServoBuilder::build()` spawns Servo threads (with pre-sandbox GStreamer WebRTC plugin init keeping `net.webrtc_datachannel_loopback` passing 2/2), switched Linux seccomp to `SYS_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC)` with `seccomp_data.arch` + x32-bit checks and a strict **`AF_UNIX` allowlist**, wired `cdm-host` to `SandboxOptions::zero_network()` + `0700`/peer-UID/per-client session isolation/64-bit CENC counter wrap (`P2-9`), and made `bind_net_ipc_listener` refuse loose pre-existing parent dirs without `chmod`.
- **Network Process & `net_ipc` Hardening (`P1-3`–`P1-8`, `P1-14`, `P2-2`, `P2-4`, `browser-shell` `#288`):** Wired `PrivacyBroker::start_net_ipc_server` into `browser-shell` → `servo-host` (`--net-ipc-socket` + `DAMASCUS_NET_IPC_SOCKET`), added broker-side `bound_container_id` override, non-blocking bounded writer thread (`cap 64`, `5 s` timeout), connection/in-flight concurrency caps (`64`), working `FetchCancel` `AbortHandle`, incremental `32 MiB` H1.1/H2 body cap, compressed-HTML `filter_html` guard + `Content-Length` update, idempotent-only H3 → TCP fallback (no `POST` replay), `Host` header stripping, synchronous WT stream channel registration + `WtIncomingStream`, and `(ContainerId, top_level_site)`-partitioned `AltSvcCache` (`ma=0` eviction, per-endpoint TTL, plaintext `http://` ignored).
- **Engine Safety & Honest Zero-Fake-Stub Gating (`P1-9`–`P1-13`, `P2-5`, `P2-8`):** Hardened `cenc.rs` against 64-bit box-size overflow, `u32::MAX` `trun` sample counts, negative `data_offset`, and short-box indexing + bounded `pending_encrypted` (`32 MiB`/`256` chunks); short-circuited `@container`/anchor layout walks on ordinary documents; fixed SMIL (`href`, color interpolation, base-value restore on `fill="remove"`); upgraded all 5 existence probes in `scripts/compat_audit.py` to behavioral probes; and honestly gated OFF incomplete `input.navigation_api`, `css.scroll_driven_animations`, and `css.view_transitions` until full engine integration (`150/157 = 95.5%` verified 2/2 back-to-back, `356/356` tests PASS [`284` workspace + `72` `servo-host`], `0` Clippy warnings, `check_licenses.py` PASS).

### Completed: Pass 8C-2A (`150 → 154/157 = 98.1%`, `0` P0 Blockers, `447/447` Tests PASS)
Four features were implemented in `damascus-browser/servo` (`damascus-main` rev `fa93f487ff`, 28 topic commits on top of the migrated fork), each developed, independently reviewed and tested before integration. Verified on the pinned tree: `154/157` on three back-to-back audit runs, `447/447` tests (`297` workspace + `150` `servo-host`, 1 ignored measurement test), `0` Clippy warnings, `check_licenses.py` PASS, signed bundle and clean-environment smoke tests PASS.
- **WebTransport (`net.webtransport`):** the fork exposes an embedder-provided transport; `servo-host` speaks `net_ipc` to the PrivacyBroker (`wtransport` / QUIC). Streams, datagrams, credit-based flow control in both directions, per-renderer session/stream/memory caps, an `Origin` header, and a Private-Network-Access-style guard: a public page cannot reach private or loopback addresses, a `localhost` page can reach `localhost`. `RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES=1` disables the guard for tests.
- **AudioWorklet (`media.webaudio_worklet`):** `AudioWorkletGlobalScope`, `AudioWorkletNode`, `AudioParam` automation and `MessagePort`, exact and deterministic in `OfflineAudioContext`; a hung processor is aborted instead of hanging the render.
- **WebCodecs (`media.webcodecs`):** GStreamer-backed `VideoEncoder`/`VideoDecoder` (VP8, VP9 profile 0, H.264), `AudioEncoder`/`AudioDecoder` (Opus), `VideoFrame`, `AudioData`, encoded chunks and `ImageDecoder`, with caps on live codecs, frame size and image memory.
- **MediaRecorder (`media.mediarecorder`):** `canvas.captureStream()` and Web Audio streams recorded to WebM (VP8/VP9/Opus) and Ogg/Opus through real GStreamer muxers.
- **Audio muting:** muted runs now rank every real audio sink unusable, not only `osxaudiosink` (a test had been audible through `openalsink`).

**Known gaps (unsupported is reported as unsupported; nothing is faked):**
- *WebTransport:* the initiating origin is supplied by the renderer, so a compromised renderer could misstate it; no `CLOSE_WEBTRANSPORT_SESSION` capsule on client close (not possible with `wtransport` 0.7); `getStats()`, `exportKeyingMaterial`, send groups and `draining` are absent; service workers fail closed; the session cap is per connection, not per origin; intranet pages served by hostname count as public. The HTTP/CONNECT proxy and `h3_client` paths have only the cloud-metadata block, no private-network guard.
- *AudioWorklet:* the audio render thread waits on a separate worklet thread for each 128-frame quantum. Measured: no quantum missed the 50 ms live budget and at most 1.3% exceeded 2.9 ms, so no redesign is planned; a late quantum plays as silence. Active-input detection is by non-silence; sample arrays are reallocated per quantum; 256-port limit.
- *WebCodecs:* no AV1, HEVC, AAC or non-Opus audio; VP9 profile 0 only; no alpha, SVC or quantizer mode; `VideoFrame`/`AudioData` are not transferable to workers; encoder hints are accepted and ignored; VideoToolbox H.264 always uses CBR; `ImageDecoder` decodes eagerly with one track.
- *MediaRecorder:* WebM and Ogg only (no MP4/H.264); a zero-size canvas track delays muxing until `stop()`; frames are dropped silently at the queue cap; `stop()` within milliseconds of the first frame can drop a track.
- *Audit:* the Safari, Firefox and Chrome columns in `docs/COMPATIBILITY_GAP.md` were not re-measured with the four upgraded probes; they are the 2026-12-14 02:43 UTC results.
- *Intermittent tests on the development machine:* `pass2_integration` (one test, varying), `browser-shell` `gate2_probes` under load, and the WebRTC data-channel probe on the first audit run after a fresh build.

### Completed: Pass 8C-2B (`154 → 157/157`, `0` P0 Blockers, `570/570` Tests PASS)
The last three probes, plus a memory-safety and hardening round over Pass 8C-2A. `damascus-browser/servo` `damascus-main` rev `e40b094c1c`, `damascus-browser/stylo` rev `2d59ccb043`. Every feature was reviewed by someone other than its author, who tried to break it and reproduced each finding. Verified on the pinned tree: `157/157` on two back-to-back audit runs, `570/570` tests (`297` workspace + `273` `servo-host`, 1 ignored measurement test), `0` Clippy warnings, `0` rooting-lint findings, `check_licenses.py` PASS, signed bundle with clean-environment smoke test, and H.264 (VideoToolbox included) through the engine in the bundle.
- **Navigation API (`input.navigation_api`):** `navigation` on the constellation's session history: entries, `navigate` events with `intercept()`, `navigate()`/`reload()`/`traverseTo()`/`back()`/`forward()`, entry state, `currententrychange`. A document only sees entries of its own origin, checked in the constellation. The same work fixed `history.state` after a reloading traversal, a traversal answered with 204, and the loss of iframe sandbox flags when an entry is loaded again.
- **Scroll-driven animations (`css.scroll_driven_animations`):** `scroll()`, `view()`, named timelines and `animation-range` in Stylo, `ScrollTimeline`/`ViewTimeline` and `element.animate()` on them.
- **View transitions (`css.view_transitions`):** same-document `document.startViewTransition()` with real old images, live new images, the `::view-transition-*` tree, `view-transition-name`/`-class`, and an image memory cap.
- **Memory safety:** pending promises and arguments that were not kept alive for the garbage collector are fixed in WebCodecs, WebTransport, streams, `postMessage`, WAAPI and the dictionary bindings. `scripts/crown_check.sh` runs Servo's rooting lint on the fork: 51 findings before, 0 now.
- **Hardening of Pass 8C-2A:** AudioWorklet enforces its document's CSP and refuses dynamic `import()` (it aborted the engine); caps on recordings; abandoned codecs are released and codecs are shared between the documents of a thread.
- **Privacy:** `AudioBuffer.copyFromChannel()` returns the same perturbed samples as `getChannelData()`.

**Known gaps:**
- *Navigation API:* no `activation`, no `precommitHandler`; cross-origin `location.replace()` on another window is not supported by Servo; the final URL of a load is reported by the renderer, so a compromised renderer could misstate it. State is capped at 32 MiB per origin and browsing context and 64 MiB per tab (80 MiB at worst); through the tab cap a page can tell the size of another origin's state above 64 KiB in 1 MiB steps. A URL typed into a popup that a sandboxed page opened loads without the popup's sandbox flags, but later links, reloads and traversals there apply them again.
- *Scroll-driven animations:* no `timeline-scope`, `rangeStart`/`rangeEnd` in script, `view-timeline-inset: auto`, or `animationiteration` on progress timelines; `startTime` is not exposed there.
- *View transitions:* ink overflow (shadows, outlines) is cut off in snapshots; `attachShadow()` on the root element throws after the first transition; no Level 2 features (cross-document, types).
- *WebCodecs:* limits are 32 codecs per global, 128 per script thread, 256 per process; workers have threads of their own, so eight of them can use up the process. Abandoned codecs count until they have been quiet for 5 s. Output that comes after more than 5 s of silence can be lost if the page neither keeps the codec nor flushes it.
- *MediaRecorder:* 8 recordings per global, 128 per process; the process limit is first come, first served. `MediaStream.clone()` shares its tracks with the original (upstream).
- *AudioWorklet:* `addModule()` resolves when a top-level `await` in the module rejects.
- *Shadow DOM styles (upstream):* later style changes do not apply after the host moved to another document or in a declarative root from `setHTMLUnsafe()`; `insertRule()` on a sheet that shares cached contents can go out of sync.
- *Upstream:* one further bug that predates this pass was found in Servo and is not fixed here.
- *Not covered by the reviews:* multiprocess mode, service workers, `window.open()`/opener.
- *Intermittent tests, at the same rate before this pass:* `pass2_integration` (about 1 run in 6, a different test each time) and `m3_devtools` (about 1 in 20, "Error loading page").

### Completed: Pass 8C-3, step 1 — navigating other windows (security fix)
`damascus-browser/servo` `damascus-main` rev `7a98383cac`. Reviewed twice by someone other than its author. `157/157` on two audit runs, `586` tests (`297` workspace + `289` `servo-host`, 1 ignored measurement test), 16 of them new; 12 of those fail on the engine before the fix.
- **The bug:** `window.open(url, name)` on a window that already existed navigated it as if that window had asked for it. A page could run a `javascript:` URL in a window of another origin on the same site. The navigation now carries the origin, policy, referrer and user activation of the document that asks for it.
- **Sandboxing:** a sandboxed document can only navigate the windows that "allowed by sandboxing to navigate" lets it, also by links, forms and `location`.
- **Content Security Policy:** `about:blank` and `about:srcdoc` documents in an existing window inherit the policy of the document that navigates them. They had none before.
- **Secure contexts:** a document made by a `javascript:` URL in a top-level window keeps the secure context state of the one it replaces. An insecure page could gain a secure context before.
- **Links:** a middle click on a `javascript:` link no longer stops the script thread, and the `Referer` follows `referrerpolicy` and the policy of the document.

**Known gaps:**
- *Content Security Policy:* `blob:` documents do not inherit the policy of their creator. `form-action` is not enforced, and `frame-src` is not applied when a script navigates an existing frame (both found by reading the code, not tested).
- *Navigation:* step 2, cross-origin `location.replace()` and the other cross-site cases, is not started. A document at `about:blank#x` gets an opaque origin when it is reloaded. A POST form to a `blob:` URL does not load. `otherWindow.open()` resolves its target from `otherWindow`.
- *Not covered by the reviews:* multiprocess mode, `https` pages, and `history.back()` and `window.close()` from sandboxed frames.

- **Upstreamable Servo/Stylo Fork Migration (DONE 2026-12-13):** `patches/servo/` is removed; `engines/servo-host/Cargo.toml` pinned `damascus-browser/servo` rev `30ee316dceb9` (since moved on by Passes 8C-2A and 8C-2B) and `damascus-browser/stylo` rev `65a6e42acce8` (`damascus-main`: 20 + 5 topic commits on `servo/main` `f16003e2be` / Stylo `f8f9c17694db`; the v0.9.0 / v0.25.0 splits are kept on `damascus-0.9` / `damascus-0.25`). Original goal: migrate `patches/servo/` out of the monorepo into dedicated **`damascus-browser/servo`** and **`damascus-browser/stylo`** git repositories tracking upstream `servo/main` via pinned `damascus-main` revs so monthly rebases and upstream `servo/servo` PRs are cleanly automated.

---

## Pass 9 / 10 Backlog — Linux Wayland DMA-BUF, Depth Follow-ups & Daily-Driver Polish

- **Pass 9 Rendering & Spec Depth Follow-ups ([docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md#8-known-rendering--depth-follow-ups-pass-9--honest-accounting)):** Anchor Positioning `@position-try` fallback flipping & `calc(anchor())`, SMIL `<animateMotion>`/`syncbase`, EME `cbcs`/`seig`, Canvas2D `filter` `blur()`/`drawImage`/`text`, and SVG `<filter>` WebRender paint.
- **Real-World CSS Compatibility Watchlist:** Track and harden complex `:has()` selectors, `backdrop-filter`, `scroll-snap-*`, and `overscroll-behavior` against mainstream web apps.
- **Upstream Servo Issue Tracking (`servo-watch`):** Weekly `servo-watch` GitHub Action monitoring our ~15 tracked upstream `servo/servo` issues & PRs (e.g. `#48630`, `#43888`) so carried patches drop automatically when upstream lands them.
- **Optional Encrypted Profile Backup / `--portable` Mode:** Strictly **non-credential** browser state (bookmarks, containers, userscripts, adblock lists, site prefs) — KeePassXC and `passkeys.db` remain the sole credential stores.
- **Opt-In Zero-Broadcast E2EE Sync:** Local-network or self-hosted end-to-end encrypted sync (zero cloud telemetry, zero mDNS/LAN broadcast when disabled).
- **Linux Wayland Zero-Copy Compositing & Packaging (`knuth` VM `192.168.122.6`):** Export `DMA-BUF` FD + DRM format modifiers + `sync_file` fence over `SCM_RIGHTS` into GPUI's `wgpu` renderer via `wgpu-hal` Vulkan (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`, Path A) with `wl_subsurface` + `xdg_popup` fallback (Path B), verified at 1.25×/1.5× fractional HiDPI, plus **Linux AppImage + `zsync` delta updates** and Nix flake binary outputs.
- **Shell Module LOC Hygiene:** Trim the 4 extracted `browser-shell` modules currently above the `1,500 LOC` ceiling (`bus_dispatch.rs`, `tab_controller.rs`, `popovers.rs`, `devtools_ui.rs`) so every module stays within the `~1,200` / `<1,500 LOC` guardrail.
- **Architectural & Engine Follow-Ups:** Parent-to-child macOS Mach send-right handoff (Lens 1 P1 #9), async cosmetic CSS IPC prefetch (Lens 2 P1 #1), secondary open-source vaults (`KDBX4`, `Bitwarden/Vaultwarden`, `pass`/`passage`), and **ADR-0009** (true per-world DOM reflectors / Xray isolation).
- **Remaining Daily-Driver & Accessibility Polish:** Vertical/Horizontal tabs toggle, Pinned Tabs, Split View, Workspaces/Profiles, Tab Search, Reader Mode, Print / Save-to-PDF, Per-Site Permissions UI, and native GPUI `NSAccessibility`/AT-SPI2 role bridging.
- **Deferred:** Web3 Wallets ([ADR 0007](adr/0007-deferred-web3-wallets.md)) and Windows port (once macOS and Linux hit v1 stability).

---

## Engineering & Codebase Manageability Guardrails

To keep the codebase crisp, auditable, and fast to iterate on for a 1–2 engineer team:
1. **Per-File Modularity Budget (`~1,200 LOC` target / `1,500 LOC` hard ceiling):** Keep `browser-shell` and new subsystem files cohesive and under `~1,200 LOC` (`main.rs` stays a slim coordinator `< 1,500 LOC`, currently `1,483 LOC`; `copilot_ui.rs` = `987 LOC`); split proactively before any file crosses the ceiling.
2. **Non-Regression Watermark Gates (Enforced Every Pass):**
   - **Web Standards:** `157/157 (100.0%)` PASS (behavioral probes) and **`0` P0 blockers** (`scripts/compat_audit.py --browsers rust_browser`).
   - **Quality & Safety:** `0` Clippy warnings (`-D warnings` across workspace + `servo-host`), `100%` passing unit/integration tests (`586/586` [`297` workspace + `289` `servo-host`]), `0` findings from `scripts/crown_check.sh`, `0/58` WCAG 2.1 AA contrast failures, and `scripts/check_licenses.py` PASS (`12/12` `AGPL-3.0-only` first-party crates + `MPL-2.0` preserved in the Servo/Stylo forks).
   - **Performance & Zero-Copy:** `cpu_readback_count == 0`, `dropped_frames == 0`, `>= 119.5 FPS` on 120Hz scrolling, and non-regression across Startup / Warm Load (`<= 8.77 ms` 3-run) / 5-workload `WL Geomean` (`<= 17.99 ms`) / RSS.
   - **Patchset Hygiene & Zero-Fake-Stub Policy:** Preserve `MPL-2.0` / `BSD-3-Clause` headers on all Servo/Stylo fork files (`scripts/check_licenses.py` PASS), keep changes clean and upstreamable to `servo/servo`, and require real W3C/WHATWG behavior + automated integration tests for every flipped probe in `compat_audit.py` (never empty JS stubs).
