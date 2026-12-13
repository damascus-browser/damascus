# Architecture Decision Records (ADRs)

This directory captures the foundational architectural decisions for the **Profile C+** Rust browser.

| ADR | Title | Status | Summary |
| :--- | :--- | :--- | :--- |
| [0001](0001-servo-first-and-drm-strategy.md) | Servo-First Rendering Engine & Surgical DRM Strategy | Accepted | Use Servo v0.9+ as sole rendering engine; v1 DRM handoff to Safari Web App (macOS) / Firefox or Chrome `--app` (Linux); optional v2 Linux Widevine L3 helper. |
| [0002](0002-gpui-shell-and-viewport-compositing.md) | GPUI Single-Codebase Shell & Out-of-Process Viewport Compositing | Accepted | Use official `gpui 0.3.0` + `gpui_platform 0.3.0`; macOS lossless `32BGRA` `IOSurface` → `CALayer` inside `gpui::NativeView` (zero GPUI patch); Linux `DMA-BUF` → `wgpu-hal` Vulkan (Path A) with `wl_subsurface` fallback (Path B). |
| [0003](0003-keepassxc-and-native-passkeys.md) | Direct KeePassXC Vault Integration & Native Cross-Platform Passkeys | Accepted | Drop proprietary 1Password & WebExtensions; lock KeePassXC Unix socket/NaCl as v1 primary `CredentialProvider` + `passkey-rs` / `authenticator-rs` WebAuthn without Apple restricted entitlements. |
| [0004](0004-three-tier-hagezi-privacy-stack.md) | Uniform Rust Network Broker & 3-Tier HaGeZi Privacy Stack | Accepted | Unified `hickory-dns` + HaGeZi FST + post-CNAME uncloaking + `adblock-rust` + `lol-html` + LocalCDN + ClearURLs + Containers across Balanced / Strict / Paranoid presets. |
| [0005](0005-ephemeral-wasmtime-llm-plugin-forge.md) | Ephemeral Wasmtime/QuickJS Runtime & Self-Modifying LLM Plugin Forge | Accepted | Zero-recompile Wasmtime + WIT + `wizer`-QuickJS runtime (`<50 ms` reload, drop `Store` on idle), ToS-safe ACP/BYOK/local LLM providers, and CaMeL 2-pass OSS quarantine. |
| [0006](0006-layered-system1-ml-filtering.md) | Layered Real-Time System-1 ML Content & Security Filtering | Accepted | Always-on `<5 ms` Tier 1 (`AdFlush` GBDT + frozen `Model2Vec`/`Ettin` + online FTRL) escalating asynchronously to lazy-loaded Tier 2 **Laya / `Laya Guard`**. |
| [0007](0007-deferred-web3-wallets.md) | Deferred Web3 Wallet Strategy (Opt-In Core vs. Split-Custody LLM) | Deferred | Zero Web3 code in v1/v2; future support converges on an immutable, audited Rust Signing Core (OFF by default) with optional non-custodial Wasm dApp adapters. |
