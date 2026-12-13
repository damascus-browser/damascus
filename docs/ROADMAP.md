# Engineering Roadmap — Profile C+ Rust Browser

Target horizon for a 1–2 engineer team: **~10 months to full Profile C+ daily-driver parity**, front-loaded with a strict **Week-1 de-risking gate (Milestone 0)** so compositor, out-of-process surface sharing, and OS sandboxing are proven before building browser features.

---

## Milestone 0 — Week-1 De-Risking Spikes (Mandatory Gate)

Every spike runs out-of-process from Day 1 so multi-process isolation and GPU surface handoff are never retrofitted.

### Spike 1 (macOS, Days 1–2): Out-of-Process `32BGRA` `IOSurface` → `gpui::NativeView` 120Hz Compositing
- **Scope:**
  - Scaffold Cargo workspace (`browser-core`, `browser-ipc`, `browser-shell`, `engine-host`, `privacy-broker`, `credential-keepassxc`) pinned to official **`gpui 0.3.0` + `gpui_platform 0.3.0` (`features = ["runtime_shaders"]`)** (avoiding `gpui-component`/`gpui-kit 0.13.0`'s incompatible `gpui-pre` fork and removing the Xcode optional `MetalToolchain` CLI requirement). Pin Rust **`1.100.1`** via `flake.nix` (`fenix` + `pkgs.cargo`) to satisfy `gpui-macros 0.3.0`'s `str::trim_prefix` usage.
  - Isolate **`engines/servo-host/`** as a separate Cargo package (`exclude = ["engines/servo-host"]`, sharing `browser-core` and `browser-ipc` by path with its own `Cargo.lock`) to resolve the `freetype-sys` (`0.20` vs `0.23`) and `unicode-properties` (`0.1.3` vs `0.1.5`) dependency conflict between `gpui 0.3.0` and `servo 0.9.0`.
  - `engine-host` renders lossless **`32BGRA`** frames in a child process to an `IOSurface` (double-buffered animated test renderer for sub-second iteration), transfers the Mach port (`IOSurfaceCreateMachPort` / `IOSurfaceLookupFromMachPort`) over IPC to `browser-shell`, and binds it zero-copy to a layer-backed `NSView`'s **`CALayer.setContents(iosurface)`** hosted inside **`gpui::NativeView`** (*beneath* GPUI's transparent Metal content layer, since stock `gpui 0.3.0` `Window::paint_surface` is NV12-only).
  - Include `WindowBackgroundAppearance::Blurred` titlebar, native `NSMenu` top bar (`cx.set_menus`), and a `Cmd+Shift+P` GPUI command palette popover overlapping the live viewport.
- **Pass / Fail Acceptance Criteria:**
  - [ ] Sustained **120fps** lossless `32BGRA` frame presentation on ProMotion macOS display with **zero CPU pixel readback** and **zero patches to `gpui 0.3.0`**.
  - [ ] Live window-edge resize shows zero blank flashes, deadlocks, or recycled-buffer tearing (coalesced per vsync, safe `IOSurface` / Mach-port lifetime management).
  - [ ] GPUI `Cmd+Shift+P` popover renders cleanly **above** the `gpui::NativeView` webpage surface with working hit-testing and keyboard focus.
  - [ ] `NSTextInputClient` IME composition and scroll/pinch/pointer events route cleanly across the IPC boundary.
  - [ ] Isolated `engines/servo-host/` package implements the exact same `EngineBackend` IPC boundary for `servo 0.9.0`.

### Spike 2 (Linux Wayland, Days 3–5): Out-of-Process `DMA-BUF` → GPUI `wgpu` Compositing
- **Scope:**
  - Export `DMA-BUF` FD + DRM format modifiers + `sync_file` fence from `engine-host` over Unix socket `SCM_RIGHTS` to `browser-shell`.
  - Implement **Path A**: `wgpu-hal` Vulkan external-memory import (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`) into GPUI's `wgpu` render pass.
  - **Contingency Gate:** If GPUI's `wgpu` internals prove too coupled to maintain cleanly within 2 days, immediately gate-test **Path B** (synchronized Wayland `wl_subsurface` + `zwp_linux_dmabuf_v1` with `xdg_popup` chrome overlays) and document the decision in ADR 0002.
- **Pass / Fail Acceptance Criteria:**
  - [ ] Zero-copy 60–120fps presentation on real Linux Wayland hardware (Mesa/Intel/AMD/NVIDIA) with **zero CPU readback**.
  - [ ] Crisp text and exact cursor hit-testing at **1.25x and 1.5x fractional HiDPI scaling**.
  - [ ] GPUI popovers/command palette composite cleanly over the viewport (Path A) or via `xdg_popup` without clipping (Path B).

### Spike 3 (macOS + Linux, Days 6–7): OS Renderer Sandboxing Foundation
- **Scope:**
  - Confine the `engine-host` child process before loading any untrusted content:
    - **macOS:** Role-split helper bundle (`Contents/Helpers/`) with `allow-jit` isolated to the renderer helper; apply Seatbelt SBPL (`sandbox_init`) denying filesystem reads/writes, outbound sockets, and non-allowlisted Mach services; keep `browser-shell` and `privacy-broker` strictly JIT-free.
    - **Linux:** Apply unprivileged namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWPID`, empty read-only mount root) + **Landlock LSM (ABI v4–v6)** + **seccomp-bpf** (`seccompiler`).
- **Pass / Fail Acceptance Criteria:**
  - [ ] Automated sandbox-escape self-test inside `engine-host` confirms `open("/etc/passwd")`, `open("$HOME/.ssh/id_ed25519")`, and `connect(1.1.1.1:443)` all fail with `EACCES`/`EPERM`/`ENETUNREACH`.
  - [ ] `IOSurface` (macOS) and `DMA-BUF` `SCM_RIGHTS` (Linux) frame transfer continues working at full framerate inside the sandbox.

---

## Milestone 1 — Usable Privacy-First Browser (Months 1–3)

**Goal:** Daily-driver browsing for non-DRM websites with best-in-class built-in privacy replacing 7–8 traditional Firefox extensions.

- **GPUI Browser Chrome (`browser-shell` on official `gpui 0.3.0`):**
  - Multi-tab bar, vertical/horizontal tab toggle, omnibox/command palette, bookmarks, encrypted local history, downloads manager (parallel range-chunked Rust downloads), and Tab Parking/Suspension (OneTab equivalent).
  - Live OS Dark/Light auto-detection (`NSAppearance` KVO on macOS; `org.freedesktop.portal.Settings` via `ashpd` on Linux) + decoupled web `prefers-color-scheme` policy + per-site forced dark mode toggle.
  - Native macOS `NSMenu` / `NSOpenPanel` and Linux `ashpd` XDG portals + Wayland CSD/SSD toggle.
- **Uniform Rust Network & Privacy Broker (`privacy-broker`):**
  - `hickory-dns` (DoH/DoT) with **post-CNAME uncloaking** + memory-mapped **HaGeZi** FST (`<20 ms` cold start).
  - `adblock-rust` (EasyList, EasyPrivacy, uBO filters, Annoyances, trusted scriptlets) + `lol-html` streaming HTML filtering.
  - **LocalCDN** bundled resource interception (100+ libs, SRI-verified) + **ClearURLs** query/redirect sanitizer + **HTTPS-Only mode**.
  - **Privacy Badger equivalents:** `Sec-GPC: 1`, `DNT: 1`, First-Party Storage Partitioning, EFF pre-trained seed & yellowlist cookie/Referer stripping, `fp_scripts` blocking, and click-to-activate embed placeholders.
  - **Native Container Tabs** (isolated cookie/storage/cache jars per container/domain + bounce-tracker purge).
  - **3-Tier Privacy Presets (`Balanced` / `Strict` / `Paranoid`)** + custom filter-list URL subscriptions + 1-click per-site shield override & live request logger.
- **v1 DRM Handoff:**
  - EME (`navigator.requestMediaKeySystemAccess`) detector + editable DRM domain list → seamless handoff to **Safari Web App** (macOS 4K HDR FairPlay) or system **Firefox / Chromium `--app=<url>`** (Linux).

**Exit Criteria:** Browse top 50 everyday sites on macOS & Linux with zero third-party extensions, `<20 ms` filter startup, and verified leak-free DNS/CNAME/cookie-jar isolation.

---

## Milestone 2 — KeePassXC Vault, Native Passkeys, DevTools & AI Agents (Months 4–6)

**Goal:** Complete developer and security daily-driver ergonomics—replacing 1Password and making the browser first-class for coding/browser agents.

- **Direct Open-Source Credentials & Passkeys (`credential-keepassxc`):**
  - Pluggable `CredentialProvider` trait + isolated-world form detector + unspoofable native GPUI autofill/TOTP/save popover.
  - **v1 Primary Backend:** Direct **KeePassXC Desktop** Unix socket (`org.keepassxc.KeePassXC.BrowserServer`) + NaCl `crypto_box` (`get-logins`, `get-totp`, `set-login`, `passkeys-register`, `passkeys-get`).
  - **Built-in Cross-Platform WebAuthn (`WebAuthnRouter`):** Pure-Rust **`passkey-rs`** (`passkey-client` + `passkey-authenticator`) gated by macOS `LAContext` Touch ID / Linux Polkit + Mozilla **`authenticator-rs`** for USB FIDO2 hardware keys (YubiKey).
  - Optional v1.5 companion backend: **Direct pure-Rust KDBX4** (`keepass`/`kdbx-core` + `KPEX_PASSKEY_*` schema) and Unix `pass`/`passage`.
- **Split-Plane DevTools:**
  - Unified GPUI operational panels (Network Waterfall correlated with Privacy Broker filter decisions, Console/Exception ring buffer, Storage/Container inspector, AXTree viewer).
  - Docked **Firefox DevTools over RDP** connected to Servo's remote debugging server.
- **AI Agent Control Plane (`agent-control`):**
  - Local Unix socket (`0600`) + short-lived capability-scoped tokens.
  - **Native MCP Server** (Standard ~12–18 tools + Compact/Pi 2–3 meta-tools at ~250 context tokens) + **WebDriver BiDi** + W3C **WebMCP**.
  - Semantic AXTree snapshots & incremental diffs with stable `[eN]` refs, compositor-native Set-of-Mark overlays, deterministic `wait_settled`, ephemeral agent tabs with human-takeover banner, **trusted credential fill** (secrets never enter LLM context), and session taint tracking + capability sink HITL.

**Exit Criteria:** Full login, TOTP, and Passkey registration/auth via KeePassXC on macOS & Linux; Claude Code / Pi / Antigravity can drive an isolated tab over MCP with zero secret exposure and working human-in-the-loop sink prompts.

---

## Milestone 3 — Plugin Forge, Layered System-1 ML & Ecosystem Expansion (Months 7–10)

**Goal:** Ship the differentiating malleable-browser and on-device trainable ML subsystems, plus secondary vault/DRM upgrades.

- **Ephemeral Wasmtime/QuickJS Plugin Forge (`plugin-forge`):**
  - `plugin.toml` declarative manifest + **Wasmtime Component Model (WIT)** + single **`wizer`-snapshotted QuickJS** component + embedded `oxc` TypeScript transpiler (`<50 ms` reload, drop `Store` on idle).
  - Native Tampermonkey-compatible userscript runner (`==UserScript==`, `@match`, `@run-at`, `GM_*` bridged over IPC with strict `@connect` gates) built on the same isolated-world/Wasm substrate.
  - 3 equal-citizen LLM backends: **ACP Local CLI delegation** (`gemini`, `copilot`, `codex`, `claude`, `pi`), **BYOK API keys / OpenRouter**, and **local Ollama/MLX**.
  - **Hard Security Gates:** Strict browsing-tab vs Forge isolation, **CaMeL 2-Pass Quarantined OSS Repo Reader**, default `network_allowlist = []`, hard-blocked password/cookie reads, `oxc` AST lint + `Laya Guard` pre-activation audit + Wasmtime dry-run + git-versioned rollback + 3-trap circuit breaker + `--safe-mode`.
- **Layered Real-Time System-1 ML Cascade (`ml-filter`):**
  - **Tier 1 Always-On (`<5 ms` CPU, ~25–60 MB):** `AdFlush`/`WebGraph` GBDT + frozen `model2vec-rs` (`potion-base-8M/32M`) or frozen `Ettin-17M/32M` (`ort` INT8) + pure-Rust online FTRL/k-NN head updated in `<5 ms` from user Block/Allow clicks.
  - **Tier 2 Lazy-Loaded / Idle-Evicted:** **Laya** + **`Laya Guard`** (`laya-rust` Metal/CUDA on macOS/NVIDIA; `ort` INT8 / `laya.cpp` on Linux CPU) with Eco / Balanced / Max power modes and encrypted local replay buffer.
  - *Research Bonus:* Distill "Mini-Laya" onto `Ettin-32M/68M` for ~35–70 MB / `<10 ms` CPU calibrated decisions.
- **Secondary Ecosystem Upgrades:**
  - Native **Bitwarden / Vaultwarden** `CredentialProvider` backend (`/api/sync` + `fido2Credentials`) for real-time self-hosted/cloud sync.
  - *Optional v2 Linux DRM Upgrade:* Upstream Servo MSE + W3C EME + `seccomp-bpf`-sandboxed C++ Widevine L3 CDM shim (`libwidevinecdm.so`).

---

## Deferred (Post-v1 / Phase 4+)

- **Web3 Wallets (Solflare / EVM):** See [ADR 0007](adr/0007-deferred-web3-wallets.md). Zero code or attack surface in Milestones 0–3.
- **Windows Support:** GPUI (DirectX) and Servo both support Windows, so Windows remains a clean future port once macOS and Linux hit v1 stability.
