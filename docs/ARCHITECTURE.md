# Architecture — Profile C+ Rust Browser

**Status:** Active Baseline (Profile C+: Servo-First, GPUI Shell, Privacy-Native, Extension-Free, MCP-First)
**License:** `AGPL-3.0-only` (all first-party crates, verified by `scripts/check_licenses.py` alongside `LICENSE` and `THIRD_PARTY_NOTICES.md`)
**Primary Targets:** macOS (Apple Silicon & Intel) and Linux (Wayland primary, X11 fallback). Windows is non-blocking/secondary.
**Target Team Scope:** 1–2 systems engineers.

---

## 1. Architectural Thesis & Core Requirements

This browser is built around a single coherent principle: **own the browser core, network/privacy pipeline, UI chrome, credential/WebAuthn broker, AI agent control plane, and extensibility runtime in Rust, and delegate only web-standards rendering to Servo (`v0.9+`).**

Three non-negotiable core requirements govern every milestone:
- **North Star Performance (≥5% Ahead of Safari, Firefox & Chrome):** Beat all three mainstream browsers by at least 5% across Memory, Load Time, Latency, and Speed/Rendering on standardized workloads, guarded by an automated 4-browser benchmark harness and targeted WPT / BrowserBench compliance checks (see §1.1 and [docs/BENCHMARKS.md](BENCHMARKS.md)).
- **North Star Web Platform Standards Superset (Chrome ∪ Firefox ∪ Safari):** Target the **superset (union) of modern W3C/WHATWG web platform standards** supported across Chrome, Firefox, and Safari—not merely their Baseline intersection—closing all 3-of-3, 2-of-3, and single-incumbent standards gaps via a lean, upstream-first Servo Rust patchset (`[patch.crates-io]` / `patches/servo/`, MPL-2.0 ↔ `AGPL-3.0-only`), tracked continuously via `scripts/compat_audit.py`, [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md), and WPT / Interop 2026.
- **Full MCP Controllability & Inspectability:** The browser is natively controllable and inspectable over a local `0600` Unix-socket MCP server (Standard & Compact/Pi modes) with full tab/group/navigation/input control, DOM/AXTree snapshots with stable `[eN]` refs, network/console/storage/privacy inspection, screenshots/Set-of-Mark overlays, deterministic `wait_settled`, and sink HITL (see §10).

Three deliberate eliminations make this architecture achievable for a small team without collapsing under multi-engine FFI or proprietary compatibility debt:

1. **No Firefox/Chrome WebExtensions runtime:** Built-in Rust privacy modules, a **native Tampermonkey / Greasemonkey userscript engine**, the **ephemeral Wasmtime/QuickJS Plugin Forge**, and direct open-source vault integration eliminate the multi-year ~70%-ceiling WebExtensions tax (as demonstrated by Kagi Orion).
2. **No proprietary 1Password integration:** Direct integration with **KeePassXC** (open Unix socket + NaCl protocol) and pure-Rust **WebAuthn/Passkeys (`passkey-rs` + `authenticator-rs`)** eliminates closed-source MV2 shims, Apple/1Password binary allowlist gates, and CLI biometric popup storms.
3. **No in-tab `WKWebView` or custom CEF fork:** Third-party macOS `WKWebView` cannot reliably play Netflix/Spotify FairPlay DRM (`S7361-1253`) and breaks uniform network filtering; custom CEF forks impose a perpetual Chromium build-farm and CVE tax. Keeping **Servo** as the sole rendering engine guarantees a **100% uniform Rust Network & Privacy Broker** and pure GPU viewport compositing inside **GPUI**.

### 1.1 North Star Performance Targets (≥5% Ahead of Safari, Firefox & Chrome)

**Quantitative Goal:** Beat **Safari**, **Firefox**, and **Chrome** by **at least 5%** across four primary axes on standardized macOS (Apple Silicon) and Linux workloads, verified continuously via an automated 4-browser benchmark harness + targeted WPT / BrowserBench compliance checks so optimizations never regress web standards:

| Axis | Primary Metrics | Architectural Levers |
| :--- | :--- | :--- |
| **Memory** | Total process-tree RSS / physical footprint at idle, 1 tab, 10 tabs, and 25 tabs | Lean GPUI Rust shell, native `adblock-rust` + HaGeZi FST (~5–15 MB vs. 100–300 MB JS extensions), ephemeral dropped-`Store` Wasm plugins, idle tab parking/suspension, lazy-loaded/evicted Tier-2 ML |
| **Load Time** | Cold & warm navigation → FCP, LCP, DOMContentLoaded, and `load` across local fixtures & real sites | Pre-TCP DNS sinkhole (`hickory-dns` + HaGeZi FST) + `adblock-rust` + LocalCDN cutting 30–60% third-party bloat, Happy Eyeballs (RFC 8305), persistent HTTP/DNS disk cache, omnibox frecency preconnect |
| **Latency** | Input-to-paint (keystroke, click, scroll, tab switch, omnibox dropdown) p50 / p95 / p99; IPC round-trip | 120Hz Metal GPUI chrome, zero-copy `32BGRA` `IOSurface`/`DMA-BUF` (`readbacks=0`), `CVDisplayLink` vsync pacing + triple-buffered `IOSurfaceIsInUse()`, direct Mach-port IPC |
| **Speed / Rendering** | 120Hz scroll frame time / dropped frames, Speedometer / BrowserBench / real-site interaction throughput, media decode | Tuned `--release` LTO builds (`browser-shell` + `servo-host`), parallel Stylo + WebRender GPU compositing, hardware video decode (VideoToolbox / VA-API), flamegraph-guided hot-path tuning |

*Engineering Reality:* Because Servo shares SpiderMonkey/Stylo/WebRender lineage with Firefox, beating Firefox by ≥5% comes directly from leaner Rust shell/IPC overhead and native privacy stripping; beating **Safari** (deep Apple OS integration/JSC) and **Chrome** (V8) across every workload—especially JS-heavy SPAs—requires continuous flamegraph profiling, eliminating unnecessary proxy/IPC copies, and gating every milestone on the 4-browser regression harness. See [docs/BENCHMARKS.md](BENCHMARKS.md) for current measured Pass 1 results.

---

## 2. System Topology

```mermaid
flowchart TB
    subgraph Shell["Browser UI Process — Single-Codebase Rust (Official GPUI 0.3.0)"]
        UI["120Hz Chrome • Native NSMenu/Vibrancy (macOS) • Wayland/ashpd Portals (Linux)<br/>Auto Dark/Light OS Theme • Unspoofable Autofill & Confirmation Popovers"]
        FORGE["Plugin Forge (User-Invoked Only • CaMeL 2-Pass OSS Quarantine)<br/>ACP Local CLIs • BYOK API Keys • Local Ollama/MLX"]
        CRED["CredentialProvider + WebAuthnRouter (passkey-rs + authenticator-rs)<br/>v1 Primary: KeePassXC Unix Socket • Pluggable: KDBX4, Bitwarden/Vaultwarden, pass"]
    end

    subgraph Runtime["Zero-Recompile Plugin Runtime (Browser Process / Isolated Worker)"]
        WASM["Ephemeral Wasmtime + WIT + Wizer-QuickJS (<50 ms reload, zero mem leak)<br/>Default: network_allowlist = [] • Hard-Blocked Password/Cookie Reads"]
    end

    subgraph Broker["Network, Privacy, ML & Agent Broker Process (JIT-Free, Unprivileged)"]
        DNS["Layer 0: hickory-dns + 3-Tier HaGeZi FST + Post-CNAME Uncloaking"]
        FILT["Layer 1: adblock-rust + lol-html + LocalCDN + ClearURLs + Containers"]
        ML1["Tier 1 ML (<5 ms CPU, ~25–60 MB): AdFlush GBDT + Frozen Model2Vec/Ettin + Online FTRL"]
        ML2["Tier 2 ML (Lazy / Idle-Evicted): Laya + Laya Guard (laya-rust Metal / ort INT8 Linux)"]
        BUS["Unified Instrumentation Bus (Unix Socket 0600 + Capability Tokens)<br/>Native MCP (Standard & Compact/Pi) • WebDriver BiDi • Firefox RDP DevTools"]
    end

    subgraph Render["Sandboxed Out-of-Process Renderers & DRM Handoff"]
        SERVO["Sandboxed Servo v0.9+ Renderer Processes (Per-Site / Container)<br/>macOS IOSurface (Mach/XPC) • Linux DMA-BUF (SCM_RIGHTS)"]
        DRM["DRM Handoff (v1): Safari Web App (macOS 4K FairPlay) / System Firefox or Chrome --app (Linux)<br/>v2 Linux Upgrade: Servo EME + seccomp-sandboxed C++ Widevine L3 Helper"]
    end

    Shell <-->|"Typed IPC + Shared Surface Handle"| Broker
    Shell <-->|"Surface Present + Input/IME"| SERVO
    FORGE -. "Sanitized Spec → Wasm Build" .-> WASM
    WASM <-->|"Capability-Gated WIT Calls"| Broker
    Broker <-->|"Filtered Fetches + Isolated Script/CSS Injection"| SERVO
    SERVO -. "EME / DRM Domain Trigger" .-> DRM
```

---

## 3. Process Separation & OS Sandboxing

Multi-process isolation is baked into Milestone 0 (Spike 3) rather than retrofitted:

| Process Role | Privileges & Capabilities | Sandboxing Mechanism |
|---|---|---|
| **Browser UI Process (`browser-shell`)** | Owns GPUI window, native OS menus/dialogs, input/IME, `CredentialProvider` UI, and `Plugin Forge` UI. **Strictly JIT-free.** | macOS Hardened Runtime (no `allow-jit`). Linux standard unprivileged user process. |
| **Network, Privacy & Agent Broker (`privacy-broker`)** | Owns all outbound sockets, TLS, DoH/DoT (`hickory-dns`), HaGeZi/adblock/LocalCDN/ClearURLs engines, container cookie jars, ML cascade, and the `0600` Agent IPC socket. **Strictly JIT-free.** | Restricted filesystem access (profile data/cache only); no UI/display access. |
| **Sandboxed Renderer Processes (`engine-host` / Servo)** | Runs SpiderMonkey JIT + Stylo + WebRender for untrusted web content, isolated per site/container. **Zero direct network sockets, zero filesystem access, zero clipboard/camera/mic access.** | **macOS:** Role-split helper bundle in `Contents/Helpers/` (the *only* binary with `com.apple.security.cs.allow-jit`) confined via **Seatbelt SBPL** (`sandbox_init` profile allowing only IPC bootstrap ports and read-only bundle/font paths).<br>**Linux:** Unprivileged **user/mount/PID/net namespaces** (`CLONE_NEWNET`) + **Landlock LSM (ABI v4–v6)** + **seccomp-bpf** (`seccompiler`). |
| **Wasmtime Plugin Sandbox (within worker)** | Executes ephemeral user/LLM-forged plugins with strict WIT capability imports, CPU fuel caps, and linear-memory caps. | Wasmtime memory/capability sandbox; `Store` dropped on idle. |

**Distribution & Packaging Rules:**
- **macOS:** Universal (`arm64` + `x86_64`) Developer ID signed & notarized `.app`/DMG + Homebrew Cask. Do **not** target the Mac App Store (incompatible with third-party JIT engines and Seatbelt sub-sandboxing).
- **Linux:** Native distro packages (`.deb`, `.rpm`, Arch) and a **Nix flake** are the primary channels (preserving full userns + Landlock + seccomp AND direct KeePassXC Unix socket access). Flatpak is secondary/optional (Landlock + seccomp work inside `bwrap` without nested userns, but KeePassXC socket access requires explicit portal/filesystem exposure).

---

## 4. UI Shell & Viewport Compositing (GPUI + Servo v0.9+)

See [ADR 0002](adr/0002-gpui-shell-and-viewport-compositing.md) for full rationale.

- **Framework:** Official standalone Apache-2.0 **`gpui` (`0.3.0`) + `gpui_platform` (`0.3.0`, `features = ["runtime_shaders"]`)** (avoiding `gpui-component`/`gpui-kit 0.13.0`, which pins the incompatible `gpui-pre` fork and causes duplicate-type conflicts). Enabling `runtime_shaders` compiles Metal shaders at runtime without requiring Xcode's optional `MetalToolchain` CLI component; `gpui-macros 0.3.0` requires **Rust `1.100.1+`** (`str::trim_prefix`), pinned reproducibly via `flake.nix`.
- **Native OS Integration:**
  - **macOS (Metal):** Real `NSMenu` top bar (`cx.set_menus`), blurred transparent titlebar (`NSVisualEffectView` via `WindowBackgroundAppearance::Blurred`), native `NSOpenPanel`/`NSSavePanel`, 120Hz ProMotion, `NSTextInputClient` IME, AccessKit → VoiceOver, and trackpad pinch/rotate (`NSEventTypeMagnify`). Two-finger back/forward swipe and elastic overscroll are implemented in our input router.
  - **Linux (`wgpu`):** Native Wayland (X11 fallback), fractional HiDPI scaling (`cosmic-text`), XDG Desktop Portals via `ashpd` (file pickers + live `org.freedesktop.portal.Settings` Dark/Light sync), `zwp_text_input_v3` IME, and AccessKit → AT-SPI. CSD tabs-in-titlebar by default with a borderless/SSD toggle for KDE/tiling WMs.
- **Theming & Anti-Fingerprinting:** OS Dark/Light auto-detection drives browser chrome live without restart, decoupled from web `prefers-color-scheme` (supporting Standard OS-mirror + per-domain override, or Paranoid RFP `light` spoofing).
- **Zero-Copy Out-of-Process Compositing:**
  - **macOS:** Stock `gpui 0.3.0` `Window::paint_surface` only supports NV12 (`kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` / `420f`), not lossless RGB/BGRA. Instead, out-of-process renderers allocate a lossless **`32BGRA` `IOSurface`**, transfer its Mach port (`IOSurfaceCreateMachPort` / `IOSurfaceLookupFromMachPort`) to `browser-shell`, and bind it zero-copy to a layer-backed `NSView`'s **`CALayer.setContents(iosurface)`** hosted inside **`gpui::NativeView`**. `gpui::NativeView` composites the `NSView` *beneath* GPUI's transparent Metal content layer, so GPUI command palettes, autofill popovers, and Set-of-Mark overlays render cleanly on top with **zero patches to `gpui 0.3.0`**. Coalesce resize requests once per vsync and retain surfaces until presentation completes to prevent 120Hz recycling artifacts.
  - **Linux:** Out-of-process renderer exports `DMA-BUF` FD (+ DRM format modifiers + `sync_file` fence) over `SCM_RIGHTS`.
    - *Target (Path A):* Focused `wgpu-hal` Vulkan import (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`) into GPUI's `wgpu` render pass for pure GPUI z-ordering (no airspace bugs over command palettes, autofill popovers, DevTools, or Set-of-Mark overlays).
    - *Fallback (Path B):* Synchronized Wayland `wl_subsurface` + `zwp_linux_dmabuf_v1` (using `xdg_popup` for overlapping chrome).
    - *Bring-up / X11 (Path C):* SHM CPU upload to `gpui::RenderImage`.

---

## 5. Rendering Engine, Upstream-First Patchset & Compatibility/DRM Handoff

See [ADR 0001](adr/0001-servo-first-and-drm-strategy.md) and [docs/COMPATIBILITY_GAP.md](COMPATIBILITY_GAP.md) for full rationale and measured 157-probe data.

- **Sole Engine + Lean Upstream-First Rust Patchset (Locked):** **Servo (`v0.9+`)** behind an internal `EngineBackend` IPC trait (SpiderMonkey JS/WASM, Stylo CSS, WebRender, `wgpu` WebGPU, GStreamer HTML5 media).
  - *Measured Baseline (`docs/COMPATIBILITY_GAP.md`):* `rust-browser` passes **66.2% (104/157)** vs. Safari **95.5%**, Firefox **97.5%**, and Chrome **98.7%**, with **23 P0 Daily-Driver Blockers** (17 patchable in Buckets 1–3; 6 multi-quarter/vendor epics).
  - *Superset Standards Strategy:* Stay on Servo + a disciplined Rust patchset (pinned `damascus-main` revs of the `damascus-browser/servo` + `damascus-browser/stylo` forks, `<15` atomic commits, upstreamed to `servo/servo` PR-by-PR; **MPL-2.0 ↔ `AGPL-3.0-only`** license-clean under MPL-2.0 §3.3) unless a hard block is hit, systematically closing 3-of-3, 2-of-3, and single-incumbent standards gaps toward the full **Chrome ∪ Firefox ∪ Safari** web-platform superset.
- **Per-Domain Compatibility & DRM Handoff (v1 Guaranteed Baseline):**
  - Covers the **6 multi-quarter/vendor P0 gaps** until upstream Servo lands them (**WebRTC** [`RTCPeerConnection`, `DataChannel`, `mediaDevices`], **Service Workers / Cache API**, and **Commercial DRM / Widevine VMP & FairPlay**), triggered automatically by `navigator.requestMediaKeySystemAccess` or editable per-domain rules (Netflix, Apple TV+, Disney+, Prime Video, Spotify, Max, Google Meet, Zoom Web).
  - Hands off cleanly (1-click or per-domain auto-launch) to a dedicated **Safari Web App** on macOS (true 4K HDR FairPlay + WebRTC) or system **Firefox / Chromium `--app=<url>`** on Linux.
  - **v2 Optional Linux In-Tab DRM Upgrade:** Upstream Servo MSE + W3C EME backed by a `seccomp-bpf`-sandboxed **minimal C++ CDM ABI shim helper** (`content_decryption_module.h`) loading a user-fetched `libwidevinecdm.so` (Linux Widevine L3 does not enforce VMP; 720p–1080p best-effort bonus, keeping v1 handoff as guaranteed fallback).

---

## 6. Uniform Rust Network & 3-Tier Privacy Broker

See [ADR 0004](adr/0004-three-tier-hagezi-privacy-stack.md) for full tier matrix.

Every Servo fetch flows through one Rust pipeline before touching the wire:

1. **Layer 0 — DNS Sinkhole & CNAME Uncloaking (`hickory-dns`):** Resolves via DoH/DoT/system resolver, inspects the **resolved CNAME chain**, and checks a memory-mapped Rust FST compiled from **HaGeZi** `domains.txt` (~1–5 MB RAM, O(1) lookup, `<20 ms` cold start).
2. **Layer 1 — HTTP / Cosmetic / Scriptlet / HTML Filtering:**
   - **`adblock-rust`** (EasyList, EasyPrivacy, uBO filters, Annoyances, trusted scriptlets).
   - **`lol-html`** streaming HTML response filtering (`$$` / `replace=` rules).
   - **LocalCDN** bundled open-source asset substitution (100+ modern libraries, SRI-verified).
   - **ClearURLs** query-parameter stripping and redirect unwrapping.
   - **Privacy Badger equivalents:** `Sec-GPC: 1`, `DNT: 1`, First-Party Storage Partitioning, EFF pre-trained seed & yellowlist cookie/Referer stripping, `fp_scripts` blocking, and click-to-activate social/comment embed placeholders.
   - **Native Container Tabs:** Isolated cookie/IndexedDB/localStorage/cache jars per container/workspace/domain with automatic bounce-tracker purging.
3. **3 Network-Filter Presets + Custom Lists:** **Balanced** (~0% breakage), **Strict** (default, HaGeZi Pro + TIF, ~2–3% minor breakage), and **Paranoid** (HaGeZi Pro++/Ultimate + ephemeral per-domain containers), plus arbitrary user-subscribed list URLs (zero-telemetry ETag updates) and a 1-click per-site shield override.
4. **Controllable Fingerprint Resistance (Levels `0`–`4`, Global Default + Per-Domain Override):**
   Decoupled from network blocklists so users can dial anti-fingerprinting strength independently per site from the omnibox Shield popover (and inspect/configure via `PrivacyOp` / MCP):

   | Level | Name | Behavior & Surfaces Hardened | Site Breakage Risk |
   | :--- | :--- | :--- | :--- |
   | **`0`** | **Off** | No fingerprint farbling or uniformity spoofing; raw engine surfaces exposed (for trusted/legacy web apps). | None |
   | **`1`** | **Passive Hygiene** | Strips passive entropy (`Sec-GPC: 1`, `DNT: 1`, reduced UA/Client Hints, clean font/plugin enumeration, partitioned storage) with zero Canvas/WebGL distortion. | Negligible |
   | **`2`** | **Balanced Farbling `[Default]`** | Deterministic per-eTLD+1/session seeded farbling on Canvas 2D, WebGL readback, AudioContext, and `hardwareConcurrency`/`deviceMemory`/screen entropy—defeats cross-site & cross-session linkability while preserving web app rendering. | Very Low |
   | **`3`** | **Strict RFP Uniformity** | Firefox `privacy.resistFingerprinting`-class uniformity: bucketed viewport, UTC timezone, uniform locale & `prefers-color-scheme: light`, coarsened timer precision, uniform WebGL/font/media-device surfaces. | Moderate |
   | **`4`** | **Max Tor-Class Lockdown** | Maximum uniformity + viewport letterboxing, strict Canvas/WebGL/WebGPU/WebAudio readback blanking/blocking, disabled high-entropy APIs, and ephemeral per-domain containers. | High (opt-in / high-risk sites) |

---

## 7. Direct Open-Source Credentials & Native Passkeys

See [ADR 0003](adr/0003-keepassxc-and-native-passkeys.md) for full comparison and trait contract.

- **Pluggable `CredentialProvider` Trait:** Decouples autofill UI and WebAuthn ceremonies from any single vault backend.
- **v1 Primary Backend (Locked):** **KeePassXC Desktop** via direct local Unix socket (`org.keepassxc.KeePassXC.BrowserServer`) + NaCl `crypto_box` (`curve25519xsalsa20poly1305`) — supports logins, `get-totp`, save/update, and native `passkeys-register` / `passkeys-get` on macOS & Linux with zero browser extension.
- **Pluggable Roadmap Backends:** Direct pure-Rust **KDBX4** (`keepass`/`kdbx-core`, Argon2id + ChaCha20, `KPEX_PASSKEY_*` schema for zero-daemon offline use), **Bitwarden / Vaultwarden** (`/api/sync` + `fido2Credentials`), and Unix **`pass` / `passage`** (`age`/GPG).
- **Native Cross-Platform WebAuthn (`WebAuthnRouter`):** Powered by **`passkey-rs`** (`passkey-client` + `passkey-authenticator`, MIT/Apache-2.0) for software Passkeys gated by OS biometrics (`LAContext` Touch ID / Linux Polkit/`fprintd`) + Mozilla's **`authenticator-rs`** for USB FIDO2 hardware keys (YubiKey). Delivers full macOS & Linux Passkeys **without** Apple's restricted `com.apple.developer.web-browser.public-key-credential` entitlement.
- **Unspoofable Autofill UX:** Isolated-world form detector reports input rects to the GPUI shell, which draws the autofill/TOTP/Passkey picker natively in browser chrome.

---

## 8. Core Extensibility: Ephemeral Wasmtime/QuickJS Plugin Forge & Native Tampermonkey/Greasemonkey Userscript Engine

See [ADR 0005](adr/0005-ephemeral-wasmtime-llm-plugin-forge.md) for full threat model. Both **Plugin Forge** and the **Native Userscript Engine** are first-class core browser capabilities sharing the same isolated-world injection and capability-diff security substrate:

### 8.1 Ephemeral Wasmtime/QuickJS Plugin Forge ("Malleable Browser")
- **Runtime (`<50 ms` Edit-to-Live-Reload):** Declarative `plugin.toml` manifest + **Wasmtime Component Model (WIT)** hosting a single pre-compiled, **`wizer`-snapshotted QuickJS** Wasm component (`componentize-qjs` / `wasm-rquickjs`) + embedded Rust `oxc` TypeScript transpiler (also accepting native Rust `.wasm` components against the same `.wit` contract) + Servo isolated-world CSS/JS injection.
- **Memory Discipline:** Plugins instantiate ephemerally on events (`<2 ms`) and drop their Wasmtime `Store` on idle so Wasm linear memory never leaks 60–250+ MB across 15–20 plugins.
- **3 Equal-Citizen LLM Backends (ToS-Safe — Zero OAuth Token Scraping):**
  1. Local CLI delegation via **ACP over stdio** (`gemini --acp`, `copilot --acp --stdio`, `codex-acp`, `claude-agent-acp`, `pi`).
  2. **BYOK API keys / OpenRouter** (stored in OS Keychain / `dev-pass`).
  3. **Offline local models** (Ollama / MLX / `llama.cpp`).
- **Hard Security Boundaries:**
  - Strict isolation between untrusted browsing tabs / external MCP sessions and the user-invoked Forge (`Cmd+Shift+P → Forge Plugin`) — `agent-control` hard-rejects any Forge method over MCP/Bus/BiDi.
  - **CaMeL 2-Pass Quarantined OSS Repo Reader:** Pass 1 (quarantined LLM, zero write tools) extracts a schema-only behavioral spec stripped of URLs/code from any OSS reference repo; Pass 2 (privileged Forge LLM) builds strictly from that sanitized spec + user prompt.
  - Default `network_allowlist = []` (zero egress) and engine-enforced ban on reading `<input type="password">` / `document.cookie`; any network host triggers a red-banner capability diff approval.
  - Pre-activation gate (`oxc` AST lint → `Laya Guard` audit → Wasmtime dry-run with CPU fuel/RAM limits), git-versioned `plugins/<id>/vN`, 3-trap auto-disable circuit breaker, 1-click Rollback, and `--safe-mode`.

### 8.2 Native Tampermonkey / Greasemonkey Userscript Engine (Core Feature)
- **First-Class `.user.js` Lifecycle:** Native parser for standard `==UserScript==` metadata blocks (`@name`, `@namespace`, `@version`, `@match`, `@include`, `@exclude`, `@run-at` [`document-start` / `document-body` / `document-end` / `document-idle`], `@grant`, `@connect`, `@require`, `@resource`, `@noframes`) with 1-click `.user.js` install/update and a mandatory **Capability Diff** review sheet (highlighting `@match` origins, `@grant` capabilities, and `@connect` hosts) before activation.
- **CSP-Immune Isolated World + `unsafeWindow` Membrane:** Scripts inject into a dedicated Servo isolated JS world immune to page Content-Security-Policy (`script-src` / Trusted Types) while optionally exposing a controlled `unsafeWindow` proxy only when `@grant unsafeWindow` is explicitly approved.
- **Privileged `@connect`-Gated `GM_xmlhttpRequest` & `GM_*` IPC Bridge:**
  - `GM_xmlhttpRequest` / `GM.xmlHttpRequest` executes through `privacy-broker` (bypassing page CORS while honoring browser privacy/DNS rules) and **fails closed** unless the target host is explicitly listed in `@connect` or approved by the user.
  - Full `GM_*` / `GM.*` API surface bridged over typed IPC: persistent encrypted per-script KV storage (`GM_getValue`, `GM_setValue`, `GM_deleteValue`, `GM_listValues`), `GM_addStyle`, `GM_registerMenuCommand`, `GM_setClipboard`, `GM_notification`, `GM_getResourceText`/`URL`, and `GM_info`.
- **Shared Hardened Guardrails:** Subject to the same `Laya Guard` pre-install audit, strict isolation from external MCP/Bus sessions, per-script enable/disable & rollback, and `--safe-mode` full bypass.

---

## 9. Layered Real-Time System-1 ML Cascade

See [ADR 0006](adr/0006-layered-system1-ml-filtering.md) for full benchmarks and training loop.

1. **Tier 0 (`<0.05 ms`, ~5–15 MB):** Deterministic `hickory-dns` + HaGeZi FST + `adblock-rust` (~90–95% of known ads/trackers/malware).
2. **Tier 1A (`0.05–0.3 ms`, ~2–5 MB):** `AdFlush`/`WebGraph`-style GBDT + online FTRL on network/DOM-graph features.
3. **Tier 1B/C (`0.1–6 ms` CPU, ~8–45 MB):** Frozen **`model2vec-rs` (`potion-base-8M/32M`)** or frozen **`Ettin-17M/32M`** (`ort` INT8, 8K context) + a tiny pure-Rust **online linear/FTRL or k-NN prototype head** updated live in **`<5 ms`** on every user Block/Allow click (zero backprop in `ort` INT8).
4. **Tier 2 (Lazy-Loaded / Idle-Evicted, 1–3s cold-wake):** **Laya** (`convaiinnovations/laya` 322M–421M) + **`Laya Guard`** via `laya-rust` (`candle` Metal/CUDA) on macOS/NVIDIA and quantized INT8 `ort`/`laya.cpp` on Linux CPU. Invoked *strictly asynchronously* for browsing escalations (`0.35 < p < 0.75`, zero-day phishing) and *synchronously with progress* for high-stakes AI Agent sink gating and Plugin Forge audits. User power modes: **Eco** (Tier 0+1 only), **Balanced** (lazy Laya, default), **Max** (resident Laya).
5. **Hard Privacy Invariant:** Zero URLs, DOM snippets, or gradients ever leave the device; local replay buffer is encrypted SQLite, user-inspectable, and one-click wipeable.

---

## 10. Full MCP Controllability, Inspectability & Split-Plane DevTools

**Hard Core Requirement:** Full native programmatic control and live introspection via **Model Context Protocol (MCP)** is a first-class architectural pillar—not an afterthought wrapper—serving coding/browser agents (**Claude Code, Antigravity, Pi Agent Harness, GPT**) and our own automated benchmark/regression tooling.

- **Native Agent Control Plane (`crates/agent-control`):**
  - **Transport & Auth:** Local **Unix domain socket (`0600`)** with short-lived, capability-scoped bearer tokens (never bound to unauthenticated localhost TCP by default).
  - **Dual MCP Modes + Standards:** Exposes **Native MCP** in both **Standard Mode** (~12–18 granular typed tools) and **Compact/Pi Mode** (2–3 meta-tools costing ~250 context tokens), alongside **WebDriver BiDi** and W3C **WebMCP**.
  - **Full Controllability Surface:**
    - *Lifecycle & Organization:* Window/tab/container creation, tab-group management, activation, close, mute, zoom, and isolated **ephemeral agent tabs** with a live human-takeover banner.
    - *Navigation & Input:* URL navigation, history back/forward/reload, deterministic **`wait_settled`** hydration/network-idle waits, pointer click/move/hover, keyboard/IME text entry, scroll, and element-targeted actions via stable `[eN]` refs.
    - *Trusted Credential Fill:* Agent requests fill by origin/label while raw passwords/TOTP stay strictly inside `CredentialProvider` and never enter LLM context.
  - **Full Inspectability Surface:**
    - *DOM & Semantic Accessibility:* Compact **AXTree + semantic DOM snapshots** and incremental diffs with stable `[eN]` element refs and bounding boxes.
    - *Visual Capture:* Zero-copy viewport screenshots and compositor-native **Set-of-Mark** labeled overlays.
    - *Runtime Telemetry:* Structured ring buffers for **Network** requests/timings/Privacy Broker verdicts, **Console/JS exceptions**, **Storage/Cookies/Containers**, and **Performance/FPS** telemetry.
  - **Prompt-Injection & Action Security:** Session-level taint tracking, explicit **capability sink HITL** prompts for sensitive actions (form submission, downloads, credential fill, cross-origin navigation), and Tier-2 **`Laya Guard`** screening.
- **Split-Plane DevTools:**
  - **Unified Rust Shell Panels (GPUI):** Network Waterfall (correlated with HaGeZi/`adblock-rust`/ML filter decisions), Console/Exceptions ring buffer, Storage/Container inspector, Semantic AXTree inspector, and Agent Flight-Recorder/Replay.
  - **Docked Engine-Native Deep Inspector:** **Firefox DevTools over RDP** (Servo's native remote debugging protocol) for JS stepping, CSS cascade/grid overlays, and performance profiling.

---

## 11. Deferred Architecture: Web3 Wallets

See [ADR 0007](adr/0007-deferred-web3-wallets.md). Zero Web3 code, dependencies, or `window.*` globals exist in v1/v2. Future support will start with an immutable, audited, feature-flagged **Rust Signing Core** (OFF by default, hardware-wallet-first), leaving open whether dApp/RPC UI layers are built statically in Rust or as non-custodial Wasmtime plugins.

---

## 12. Proposed Cargo Workspace Crate Layout

```text
rust-browser/
├── Cargo.toml                         # Workspace root (AGPL-3.0-only, resolver = "2", Rust 2024, excludes engines/servo-host)
├── LICENSE                            # GNU Affero General Public License v3.0 (AGPL-3.0-only)
├── THIRD_PARTY_NOTICES.md             # Audited third-party crate license attributions
├── flake.nix                          # Reproducible devShell: Rust 1.100.1 (fenix, needed by gpui-macros 0.3.0) + pkgs.cargo
├── docs/
│   ├── ARCHITECTURE.md                # This document
│   ├── BENCHMARKS.md                  # Repeatable release benchmark methodology & measured 4-browser results
│   ├── COMPATIBILITY_GAP.md           # 157-probe 4-browser web-standards gap audit & Servo patchset matrix
│   ├── ROADMAP.md                     # Completed Passes 1–2, Pass 3 integration, & Web Standards Superset roadmap
│   └── adr/                           # Architecture Decision Records (0001–0007)
├── scripts/
│   ├── check_licenses.py              # Enforces AGPL-3.0-only first-party & compatible third-party licenses
│   ├── bench_4browser.py              # Automated 4-browser release benchmark harness (Safari/Firefox/Chrome)
│   ├── compat_audit.py                # 157-probe offline 4-browser web-standards conformance harness
│   └── scenarios/                     # Reproducible dark/light daily-driver, local bench, and YouTube UX scenarios
├── crates/
│   ├── browser-core/                  # Shared domain types: tabs, groups, containers, profiles, telemetry, EngineBackend trait
│   ├── browser-ipc/                   # Typed IPC framing, Mach-port IOSurface, macOS Seatbelt SBPL sandbox, Linux DMA-BUF stub
│   ├── browser-shell/                 # Official GPUI 0.3.0 (runtime_shaders) app, chrome, SQLite storage, downloads, NativeView, Forge/ML UI
│   ├── engine-host/                   # Out-of-process sandboxed renderer daemon (fast 32BGRA IOSurface test renderer)
│   ├── privacy-broker/                # hickory-dns + HaGeZi FST + CNAME uncloaking + PrivacyBrokerProxy + adblock + ClearURLs + ML hook
│   ├── credential-keepassxc/          # CredentialProvider trait, KeePassXC Unix socket/NaCl client, WebAuthnRouter (passkey-rs)
│   ├── agent-control/                 # Full Unix-socket MCP (Standard & Compact/Pi), BiDi, AXTree diffs, taint/sink HITL + Laya Guard
│   ├── plugin-forge/                  # Ephemeral Wasmtime+WIT+QuickJS host, oxc transpiler, CaMeL 2-pass Forge, userscript runtime
│   └── ml-filter/                     # Tier 1 (AdFlush GBDT + Model2Vec/Ettin + FTRL) & lazy Tier 2 (Laya / Laya Guard) + encrypted Replay Store
└── engines/
    └── servo-host/                    # Isolated Cargo package (own Cargo.lock) hosting servo 0.9.0 over browser-core/browser-ipc
```

*(Why `engines/servo-host/` is isolated: `servo 0.9.0` depends on `freetype-sys 0.23` / `unicode-properties 0.1.5`, which conflicts with `gpui 0.3.0`'s `freetype-sys 0.20` / `unicode-properties 0.1.3` in a single lockfile. Isolating `engines/servo-host/` as a separate Cargo package sharing `browser-core` and `browser-ipc` by path keeps the root GPUI workspace fast to compile while speaking the exact same `EngineBackend` IPC protocol.)*
