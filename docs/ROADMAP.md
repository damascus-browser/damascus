# Engineering Roadmap — Profile C+ Rust Browser

Target horizon for a 1–2 engineer team: incremental, benchmark-gated passes building toward a daily-driver **AGPL-3.0-only** Rust browser (**GPUI 0.3.0 + Servo 0.9.0**) that is **≥5% faster/lighter than Safari, Firefox, and Chrome** and **fully controllable & inspectable over native MCP**.

---

## Completed: Milestone 0 (macOS Spikes 1 & 3) & Pass 1 — Daily-Driver Essentials, YouTube Fix, Benchmarks & Seatbelt Sandbox

**Status:** **Completed & Verified** (`git` baseline `6c4b091` + Pass 1 milestone `bd6565e`; `scripts/check_licenses.py` passing `AGPL-3.0-only` across 7 first-party crates and 1,200 third-party crate versions).

### What Shipped
- **Out-of-Process Zero-Copy macOS Compositing (`browser-shell` + `browser-ipc` + `engines/servo-host`):**
  - Official `gpui 0.3.0` + `gpui_platform 0.3.0` (`runtime_shaders`) + isolated `engines/servo-host` (`servo 0.9.0`) pinned on Rust `1.100.1` via `flake.nix`.
  - Lossless `32BGRA` `IOSurface` Mach-port handoff → `CALayer.setContents` inside `gpui::NativeView` (`readbacks=0`), `CVDisplayLink` + `WakeRx` pacing, triple-buffered `IOSurfaceIsInUse()` backpressure, and `WindowBackgroundAppearance::Blurred` chrome + native `NSMenu` + `Cmd+Shift+P` Command Palette above the live viewport.
- **macOS Seatbelt SBPL Sandboxing (`crates/browser-ipc/src/sandbox.rs`):**
  - Out-of-process renderer confined via macOS Seatbelt SBPL (`sandbox_init`) with automated boundary probes (`gate2_probes`).
- **Daily-Driver Essentials & Live YouTube UX:**
  - Bookmarks bar, page Zoom (`125%`+), Container Tabs, Tab Groups, Find-in-Page, Link-hover pill, Downloads manager/popover (`downloads.rs`), Omnibox frecency dropdown, Context Menu, Dark & Light live OS theming, and crash-safe SQLite Session/History/Bookmarks persistence (`storage.rs`).
  - Fixed live YouTube rendering/navigation workflows verified by 31-step muted scenario suites (`scripts/scenarios/youtube_ux*.json` and `daily_driver_*.json`).
- **Uniform Network & Privacy Broker (`crates/privacy-broker`):**
  - `PrivacyBrokerProxy` with IPv4/IPv6 fallback, DNS sinkhole + post-CNAME uncloaking, HTTP response caching, 3-tier `PrivacyPolicy` (`Balanced` / `Strict` / `Paranoid`), and ClearURLs query sanitization.

### Verified Pass 1 Benchmark Baseline (macOS arm64, `--release`, 5 Measured Runs — [docs/BENCHMARKS.md](BENCHMARKS.md))

| Metric | `rust-browser` (Median / p95) | Firefox 153.9.0esr (Median / p95) | Pass 1 Status |
| :--- | :---: | :---: | :--- |
| **Startup to First Frame** | **127.0 ms / 132.4 ms** | 1413.2 ms / 1532.2 ms | **~11.1× faster** than Firefox |
| **Cold Page Load (`/bench.html`)** | **32.0 ms / 40.0 ms** | 77.0 ms / 86.8 ms | **~2.4× faster** than Firefox |
| **Warm Cached Load (`/bench.html`)** | **3.0 ms / 6.4 ms** | 10.0 ms / 20.4 ms | **90.6% cache speedup** (`0` origin reqs) |
| **Animation + Scroll Avg FPS** | **102.0 fps / 102.9 fps** | 120.0 fps / 120.1 fps | Zero CPU readbacks (`0`); **Pass 2 target: ≥120 fps** |
| **Frame Interval p95 (active)** | **33.35 ms / 33.35 ms** | 9.12 ms / 9.26 ms | **Pass 2 priority:** eliminate 3-buf busy-drop stalls (`227` busy drops/run) |

---

## Pass 2 (Immediate Next Milestone) — Full MCP Control & Inspection + 4-Browser (Safari/Firefox/Chrome) ≥5% Performance & WPT Compliance Harness

**Goal:** Make `rust-browser` natively controllable & inspectable by coding/browser agents (**Claude Code, Antigravity, Pi Agent Harness, GPT**) AND establish an automated **4-browser (Safari / Firefox / Chrome)** benchmark + WPT compliance gate driving ≥5% leads across Memory, Load Time, Latency, and Speed/Rendering.

### Track A — Full MCP Controllability & Inspectability (`crates/agent-control`)
- **Secure Local Transport:** Unix domain socket (`0600`) + short-lived capability-scoped auth tokens (zero unauthenticated TCP bindings by default).
- **Dual Native MCP Modes (+ BiDi / WebMCP):**
  - **Standard Mode** (~12–18 granular typed tools) and **Compact/Pi Mode** (2–3 meta-tools costing ~250 context tokens).
  - WebDriver BiDi and W3C WebMCP alignment over the same Rust Instrumentation Bus.
- **Complete Control Surface:** Window/tab/tab-group/container lifecycle, navigation/reload/back/forward, zoom/mute, pointer/keyboard/IME/scroll input, element actions by stable `[eN]` ref, deterministic **`wait_settled`** hydration waits, and isolated ephemeral agent tabs with a live human-takeover banner.
- **Complete Inspection Surface:** Compact **DOM + semantic AXTree snapshots & incremental diffs** with stable `[eN]` refs, zero-copy screenshots + compositor-native **Set-of-Mark** overlays, and structured ring buffers for **Network** (with Privacy Broker verdicts), **Console/Exceptions**, **Storage/Cookies**, and **Performance/FPS** telemetry.
- **Safety Gates:** Session-level prompt-injection taint tracking and **capability sink HITL** confirmation sheets for sensitive operations.

### Track B — 4-Browser ≥5% Performance & WPT Compliance Harness
- **4-Browser Automated Suite:** Expand `scripts/bench_vs_firefox.py` to compare `rust-browser` side-by-side against **Safari**, **Firefox**, and **Chrome** across all four North Star axes:
  1. **Memory:** Process-tree RSS / physical footprint at idle, 1 tab, 10 tabs, and 25 tabs.
  2. **Load Time:** Cold & warm FCP, LCP, DOMContentLoaded, and `load` across deterministic local fixtures + real-world sites.
  3. **Latency:** Keystroke, click, scroll, omnibox dropdown, and tab-switch input-to-paint p50/p95/p99.
  4. **Speed / Rendering:** Close Pass 1's animation/scroll pacing gap (`102 fps` / `33.35 ms` p95 / `227` busy drops → sustained **120fps / <8.5 ms p95**) and track Speedometer / BrowserBench scores.
- **Targeted WPT Compliance Gate:** Run automated Web Platform Tests subsets (Layout, DOM, Fetch/CORS, Storage, Media, Events) in CI/harness runs to verify optimizations never break standards compliance.
- **Key Pass 2 Performance Engineering Levers:** Eliminate `IOSurface` 3-buffer busy-drop stalls, tighten proxy/IPC zero-copy paths, add persistent HTTP/DNS disk cache + omnibox frecency preconnect, and add idle Tab Parking/Suspension (OneTab equivalent).

**Exit Criteria:** Coding agents can fully drive and inspect live tabs over the `0600` Unix-socket MCP server (both Standard & Compact/Pi modes); automated 4-browser harness + WPT compliance suite runs reproducibly and tracks progress toward ≥5% ahead of Safari, Firefox, and Chrome across all 4 axes.

---

## Pass 3 (Milestone 3) — KeePassXC Vault, Native Passkeys, Full Privacy Broker & Split-Plane DevTools

**Goal:** Complete security, privacy, and web-developer daily-driver ergonomics—retiring 1Password and traditional Firefox privacy extensions.

- **Direct Open-Source Credentials & Passkeys (`crates/credential-keepassxc`):**
  - Wire live **KeePassXC Desktop** Unix socket (`org.keepassxc.KeePassXC.BrowserServer`) + NaCl `crypto_box` (`get-logins`, `get-totp`, `set-login`, `passkeys-register`, `passkeys-get`) + unspoofable native GPUI autofill popover.
  - Wire **Trusted Credential Fill** into `agent-control` (agent requests fill by site/label; raw secrets never enter LLM context).
  - Ship built-in cross-platform **`WebAuthnRouter`**: pure-Rust **`passkey-rs`** gated by macOS `LAContext` Touch ID / Linux Polkit + Mozilla **`authenticator-rs`** for USB FIDO2 hardware keys (YubiKey).
  - Companion offline backend: **Direct pure-Rust KDBX4** (`keepass`/`kdbx-core` + `KPEX_PASSKEY_*`) and optional Unix `pass`/`passage`.
- **Full 3-Tier Privacy Stack Completion (`crates/privacy-broker`):**
  - Complete `adblock-rust` (EasyList, EasyPrivacy, uBO filters, Annoyances, trusted scriptlets) + `lol-html` streaming HTML filtering + **LocalCDN** (100+ SRI-verified libs) + EFF pre-trained seed/yellowlist & click-to-activate embed placeholders + memory-mapped HaGeZi FST (`<20 ms` cold start) + custom list subscriptions.
- **Split-Plane DevTools & v1 DRM Handoff:**
  - Unified GPUI operational panels (Network Waterfall, Console, Storage/Containers, AXTree, Agent Flight-Recorder) + docked **Firefox DevTools over RDP**.
  - Polished EME detector + DRM domain handoff to Safari Web App (macOS 4K FairPlay) / system Firefox or Chromium `--app` (Linux).

---

## Pass 4 (Milestone 4) — Ephemeral Plugin Forge & Layered System-1 ML

**Goal:** Ship the differentiating malleable-browser and on-device trainable ML subsystems, plus Bitwarden/Vaultwarden sync.

- **Ephemeral Wasmtime/QuickJS Plugin Forge (`crates/plugin-forge`):**
  - `plugin.toml` manifest + **Wasmtime Component Model (WIT)** + single **`wizer`-snapshotted QuickJS** component + embedded `oxc` TypeScript transpiler (`<50 ms` reload, drop `Store` on idle to avoid Wasm linear-memory leaks).
  - Native Tampermonkey-compatible userscript runner (`==UserScript==`, `@match`, `@run-at`, `GM_*` with strict `@connect` gates).
  - 3 equal-citizen LLM backends: **ACP Local CLI delegation** (`gemini`, `copilot`, `codex`, `claude`, `pi`), **BYOK API keys / OpenRouter**, and **local Ollama/MLX**.
  - **Hard Security Gates:** Strict browsing-tab vs Forge isolation, **CaMeL 2-Pass Quarantined OSS Repo Reader**, default `network_allowlist = []`, hard-blocked password/cookie reads, `oxc` AST lint + `Laya Guard` audit + Wasmtime dry-run + git-versioned rollback + 3-trap circuit breaker + `--safe-mode`.
- **Layered Real-Time System-1 ML Cascade (`crates/ml-filter`):**
  - **Tier 1 Always-On (`<5 ms` CPU, ~25–60 MB):** `AdFlush`/`WebGraph` GBDT + frozen `model2vec-rs` (`potion-base-8M/32M`) or frozen `Ettin-17M/32M` (`ort` INT8) + pure-Rust online FTRL/k-NN head (`<5 ms` live updates, zero backprop).
  - **Tier 2 Lazy-Loaded / Idle-Evicted:** **Laya** + **`Laya Guard`** (`laya-rust` Metal/CUDA on macOS/NVIDIA; `ort` INT8 / `laya.cpp` on Linux CPU) with Eco / Balanced / Max power modes and encrypted local replay store.
  - *Research Bonus:* Distill "Mini-Laya" onto `Ettin-32M/68M` (~35–70 MB INT8, `4–10 ms` Linux CPU).
- **Secondary Vault Backend:** Native **Bitwarden / Vaultwarden** `CredentialProvider` (`/api/sync` + `fido2Credentials`).

---

## Pass 5 / Deferred — Linux Wayland Parity, v2 Linux Widevine & Web3 Wallets

- **Linux Wayland Zero-Copy Compositing & Sandboxing (Milestone 0 Spike 2 & Linux Spike 3):**
  - Export `DMA-BUF` FD + DRM format modifiers + `sync_file` fence over `SCM_RIGHTS` into GPUI's `wgpu` renderer via `wgpu-hal` Vulkan (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`, Path A) with `wl_subsurface` + `xdg_popup` fallback (Path B), verified at 1.25x/1.5x fractional HiDPI.
  - Linux renderer confinement via unprivileged namespaces (`CLONE_NEWUSER`/`CLONE_NEWNET`/`CLONE_NEWPID`) + **Landlock LSM (ABI v4–v6)** + **seccomp-bpf** (`seccompiler`).
  - Native distro packages (`.deb`, `.rpm`, Arch) + Nix flake as primary channels.
- **Optional v2 Linux In-Tab DRM Upgrade:** Upstream Servo MSE + W3C EME + `seccomp-bpf`-sandboxed minimal C++ Widevine L3 CDM ABI shim (`libwidevinecdm.so`, best-effort bonus keeping v1 handoff as guaranteed fallback).
- **Deferred — Web3 Wallets (Solflare / EVM):** See [ADR 0007](adr/0007-deferred-web3-wallets.md). Zero Web3 code or `window.*` globals in Passes 1–4.
- **Deferred — Windows Support:** GPUI (DirectX) and Servo both support Windows, leaving a clean future port once macOS and Linux hit v1 stability.
