# ADR 0001: Servo-First Rendering Engine & Surgical DRM Strategy

- **Status:** Accepted (Updated 2026-12-13 after 157-probe 4-browser audit in `docs/COMPATIBILITY_GAP.md`)
- **Date:** 2026-12-12 (Amended 2026-12-13)

## Context

Building a from-scratch web rendering engine capable of modern HTML/CSS/DOM/JS/WebGPU/WASM parity requires 10–30+ engineers and 5–10+ years (~56k WPT test files, ~2M subtests). Simultaneously, embedding multiple engines per domain introduces severe architectural collisions verified during scoping:

1. **Gecko has no desktop embedding API** (XULRunner was removed; GeckoView is Android-only). Desktop Gecko browsers (Zen, Floorp, LibreWolf) are full Firefox source-tree forks, not embedded libraries.
2. **Chromium/CEF imposes unacceptable build and API trade-offs:** Alloy runtime (required for OSR) cannot run Chrome extensions; Chrome runtime (required for extensions) cannot do OSR; `CefFrame::ExecuteJavaScript` is Main World (`WorldID = 0`) only without maintaining a custom C++ Chromium fork; shipping proprietary codecs requires a 32–64 core CI build farm and bi-weekly CVE rebasing.
3. **macOS `WKWebView` breaks uniform privacy and fails reliable DRM:** `WKWebView` cannot intercept `http`/`https` natively (`WKContentRuleList` caps at 150k rules with no CNAME uncloaking or HTML filtering), forces child `NSView` z-order airspace hacks, and **fails major FairPlay streaming services** in third-party apps (Netflix Error `S7361-1253`, broken Spotify Web Player) because Safari holds privileged Apple entitlements for `com.apple.fpsd` (`CoreFP.framework`).
4. **Why DRM is hard (not a Rust limitation):** Implementing W3C EME in Rust is normal systems work, but decryption lives inside closed-source vendor CDMs (Widevine, FairPlay, PlayReady). Google strictly enforces commercial **Widevine VMP** binary signing (via CWIP/3PL like castLabs EVS) on macOS and Windows. Paradoxically, **Linux `libwidevinecdm.so` does NOT enforce VMP** (software L3 only, 720p–1080p max).

## Decision

1. **Adopt Servo (`v0.9+`) as the sole rendering engine with a lean, upstream-first Rust patchset**, hosted out-of-process behind an internal `EngineBackend` IPC trait.
   - Milestone 0 ships a lightweight `32BGRA` `IOSurface` test renderer (`crates/engine-host`) for sub-second iteration, and isolates `servo 0.9.0` in a separate Cargo package (`engines/servo-host`, own `Cargo.lock`) sharing `browser-core` and `browser-ipc` by path—avoiding the `freetype-sys` (`0.20` vs `0.23`) and `unicode-properties` (`0.1.3` vs `0.1.5`) lockfile conflict with `gpui 0.3.0` while speaking the identical `EngineBackend` IPC contract.
   - **2026-12-13 Standards Gap Amendment (Strategy B Locked):** Following the 157-probe 4-browser conformance audit ([docs/COMPATIBILITY_GAP.md](../COMPATIBILITY_GAP.md): `rust-browser` **66.2% [104/157]** vs. Safari **95.5%**, Firefox **97.5%**, Chrome **98.7%**; **23 P0 Daily-Driver Blockers**), we lock **Servo + lean upstream-first Rust patchset** (`[patch.crates-io]` / `patches/servo/`, MPL-2.0 ↔ `AGPL-3.0-only` license-clean under MPL-2.0 §3.3) rather than adding an embedded CEF/Blink fallback, unless a hard engineering block arises:
     - **Target the Web Platform Standards Superset (`Chrome ∪ Firefox ∪ Safari`):** Close all 3-of-3, 2-of-3, and single-incumbent W3C/WHATWG standards gaps (not just Baseline intersection), tracked continuously via `scripts/compat_audit.py`, `docs/COMPATIBILITY_GAP.md`, and WPT / Interop 2026.
     - **Patchset Hygiene:** Carry only Bucket 1–2 (`<1 day` / `1–5 day`) and targeted Bucket 3 (`2–6 week`) fixes out-of-tree (`<15` atomic commits), opening upstream `servo/servo` PRs for every patch so monthly rebases drop carried commits automatically. Never fork Bucket 4 multi-quarter epics privately.
   - All normal browsing traffic routes through our single uniform Rust Network & Privacy Broker (`privacy-broker`).
2. **Ship v1 Per-Domain Compatibility & DRM Handoff as the guaranteed cross-platform baseline:**
   - Intercept `navigator.requestMediaKeySystemAccess` plus editable per-domain compatibility/DRM rules covering the **6 multi-quarter/vendor P0 gaps** until upstream Servo lands them: **WebRTC** (`RTCPeerConnection`, `DataChannel`, `navigator.mediaDevices` — Google Meet/Zoom/Discord), **Service Workers & Cache API** (offline PWAs), and **Commercial DRM / VMP** (Netflix, Apple TV+, Disney+, Prime Video, Spotify, Max).
   - Hand off cleanly (1-click or per-domain auto-launch) to:
     - **macOS:** Dedicated **Safari Web App / Safari window** (delivers genuine 4K HDR FairPlay and full WebRTC/Service Worker compatibility at zero cost and zero privacy-tier pollution of our main browser).
     - **Linux:** Chromeless system **Firefox or Chromium `--app=<url>`** window (reuses the user's installed Widevine CDM, WebRTC stack, and distro security updates).
3. **Treat v2 Linux Native Servo EME as an optional upstream upgrade (best-effort bonus, never an SLA):**
   - Implement W3C EME + mature MSE in Servo paired with a **`seccomp-bpf`-sandboxed minimal C++ CDM ABI shim helper** (`content_decryption_module.h`) loading a user-fetched `libwidevinecdm.so` (never redistributed by us).
   - *Explicit technical constraint:* Do **not** load `content_decryption_module.h` directly from Rust via `libloading` due to raw C++ vtable / `libstdc++` ABI UB; keep the thin C++ shim isolated in a dedicated sandboxed helper process, and retain v1 DRM Handoff as the guaranteed fallback against EULA/UA blocks.

## Consequences

- **Positive:**
  - 100% pure-Rust browser core and uniform Rust Network/Privacy Broker with zero Chromium build farm and zero `WKWebView` airspace/privacy compromises.
  - Unblocks **GPUI** as a single-codebase Rust UI shell (see ADR 0002).
  - Legal, zero-cost, 100%-reliable 4K FairPlay DRM on macOS and full Widevine L3 on Linux on Day 1 via v1 Handoff.
- **Negative / Risks:**
  - Servo (`v0.9+`) still lags Blink/Gecko on some web platform corners (WebRTC, Service Workers, `SharedArrayBuffer`/COOP+COEP, complex SPAs); we will need to contribute upstream fixes to Servo and accept occasional site compatibility gaps during v1.
  - DRM streaming tabs open outside the browser's tab strip (arguably a privacy win by isolating streaming cookies/accounts, but a minor UX seam).

## Alternatives Considered

- **Multi-Engine Shell (CEF + `WKWebView` + Servo):** Rejected due to 6 verified cross-subsystem collisions (broken uniform network broker on `WKWebView`, CEF Alloy vs extensions/isolated-world conflict, `WKWebView` FairPlay failures, and 6–12 engineer maintenance burden).
- **Firefox / Gecko Source Fork (Zen/LibreWolf model):** Rejected because it forfeits a clean Rust-owned architecture, adds a 4-week Gecko rebase tax, and still loses Mozilla's Widevine VMP signature.
- **Surgical On-Demand CEF Media Helper on Linux:** Rejected because bundling Chromium with `proprietary_codecs=true` reintroduces a 200–400 MB download, a massive CI build farm, bi-weekly CVE rebasing, and codec patent exposure.
- **Ladybird / Blitz / Gosub:** Rejected — Ladybird (`LibWeb`) is a monolithic browser (not an embeddable library crate) and explicitly rejects DRM; Blitz has no JS/WASM; Gosub is too early-stage.
