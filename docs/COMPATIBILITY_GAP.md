# Web Standards Completeness Gap Audit (`rust-browser` vs. Safari, Firefox & Chrome)

- **Generated (UTC):** `2026-12-13T14:26:42Z`
- **Command:** `python3 scripts/compat_audit.py` (offline deterministic `http://localhost:<port>`, strictly muted across all 4 browsers)
- **Total Conformance Probes:** **157** concrete behavioral & capability checks across **14 categories** (`/compat_main.html` + COOP/COEP `/compat_isolated.html`)

## 1. Executive Summary — Overall Pass Rates

| Browser | Pass | Partial | Fail / Timeout | Total | Pass Rate | User-Agent |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **rust-browser (Servo)** | 104 | 7 | 46 | 157 | **66.2%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0` |
| **Safari (WebKit)** | 150 | 1 | 6 | 157 | **95.5%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15` |
| **Firefox (Gecko)** | 153 | 0 | 4 | 157 | **97.5%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:153.0) Gecko/20100101 Firefox/153.0` |
| **Chrome (Blink)** | 155 | 0 | 2 | 157 | **98.7%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36` |

### Headline Gap Summary
- **3-of-3 Incumbent Baseline Parity Gap** (Safari + Firefox + Chrome all `PASS`, `rust-browser` `FAIL`/`PARTIAL`): **47 probes** (**23 P0 Daily-Driver Blockers**, **17 P1 Modern Baseline**, **7 P2 Niche**).
- **2-of-3 Incumbent Gap** (2 of Safari/Firefox/Chrome `PASS`, `rust-browser` `FAIL`/`PARTIAL`): **3 probes** (**0 P0**, **2 P1**).

## 2. Per-Category Conformance Matrix (`PASS / PARTIAL / FAIL`)

| Category | Probes | rust-browser (Servo) | Safari (WebKit) | Firefox (Gecko) | Chrome (Blink) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 1. HTML5, Forms, Popovers & Dialogs | 12 | **83%** (10/1/1) | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) |
| 2. DOM, Observers & Web Components | 13 | **92%** (12/0/1) | **92%** (12/0/1) | **100%** (13/0/0) | **100%** (13/0/0) |
| 3. CSS Layout & Responsive | 12 | **67%** (8/1/3) | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) |
| 4. Modern CSS, Color & Animations | 14 | **50%** (7/1/6) | **100%** (14/0/0) | **93%** (13/0/1) | **100%** (14/0/0) |
| 5. Core Web APIs, Fetch & Streams | 14 | **93%** (13/1/0) | **93%** (13/1/0) | **100%** (14/0/0) | **100%** (14/0/0) |
| 6. JS Built-ins, Intl & Web Crypto | 11 | **100%** (11/0/0) | **91%** (10/0/1) | **100%** (11/0/0) | **100%** (11/0/0) |
| 7. Storage, Caching & Offline | 10 | **40%** (4/0/6) | **90%** (9/0/1) | **90%** (9/0/1) | **100%** (10/0/0) |
| 8. Workers & Concurrency | 8 | **62%** (5/0/3) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 9. Media, Audio & DRM Surface | 11 | **18%** (2/1/8) | **91%** (10/0/1) | **82%** (9/0/2) | **82%** (9/0/2) |
| 10. Canvas 2D, SVG & Web Fonts | 9 | **44%** (4/1/4) | **89%** (8/0/1) | **100%** (9/0/0) | **100%** (9/0/0) |
| 11. 3D Graphics: WebGL & WebGPU | 8 | **50%** (4/1/3) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 12. Real-Time & Networking | 8 | **38%** (3/0/5) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 13. Security, Input, Clipboard & A11y | 16 | **69%** (11/0/5) | **94%** (15/0/1) | **100%** (16/0/0) | **100%** (16/0/0) |
| 14. WebAssembly (WASM) | 11 | **91%** (10/0/1) | **100%** (11/0/0) | **100%** (11/0/0) | **100%** (11/0/0) |

## 3. P0 Daily-Driver Blockers (23 probes — All 3 Incumbents PASS)

Missing or failing these APIs directly breaks mainstream daily-driver sites (video meetings, Google Docs/Notion/Figma, E2EE/passkey login, streaming DRM, offline PWAs, or threaded WASM).

| Probe ID | Category | `rust-browser` | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `css.container_queries` | `css_layout` | **PARTIAL** | `supports=true but cSmall=rgb(1, 2, 3) cBig=rgb(1, 2, 3)` | Component-level responsive design (Tailwind v4, modern UI kits) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `css.has_selector` | `css_modern` | **FAIL** | `got rgb(5, 5, 5)` | Parent/sibling conditional styling across modern sites | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `css.waapi_element_animate` | `css_modern` | **FAIL** | `animate() failed` | Framer Motion, Material/Radix transitions, smooth UI motion | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `storage.cache_api` | `storage_offline` | **FAIL** | `caches API missing` | PWAs, offline assets, AI model/WASM caching | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `storage.service_worker` | `storage_offline` | **FAIL** | `navigator.serviceWorker missing` | PWAs, offline apps (Google Docs/Notion/Linear), push & background sync | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `media.html5_codecs_canplay` | `media_audio_drm` | **FAIL** | `h264=no vp9=no av1=no opus=no` | HTML5 video/audio playback (YouTube, X, news, podcasts) | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `media.mse_mediasource` | `media_audio_drm` | **FAIL** | `MediaSource missing` | Adaptive streaming (YouTube, Twitch, Vimeo, DASH/HLS.js) | 1. Trivial / Config (<1 day) |
| `media.eme_api_surface` | `media_audio_drm` | **FAIL** | `EME API missing` | DRM streaming (Netflix, Disney+, Spotify, Prime Video, Apple TV+) | 5. Institutional / Vendor Wall |
| `gfx2d.svg_inline_getbbox` | `canvas2d_svg_fonts` | **FAIL** | `SVG getBBox missing` | Icons, D3/Mermaid charts, diagrams, vector illustrations | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `gfx3d.webgpu_surface` | `graphics_webgl_webgpu` | **FAIL** | `navigator.gpu missing` | Next-gen GPU compute, WebLLM/ONNX-Web, Babylon/Three WebGPU | 1. Trivial / Config (<1 day) |
| `gfx3d.webgpu_adapter` | `graphics_webgl_webgpu` | **FAIL** | `navigator.gpu missing` | WebGPU hardware adapter negotiation | 1. Trivial / Config (<1 day) |
| `gfx3d.webgpu_compute_readback` | `graphics_webgl_webgpu` | **FAIL** | `navigator.gpu missing` | End-to-end WGSL compute shader execution & GPU->CPU buffer readback | 1. Trivial / Config (<1 day) |
| `net.websocket_echo` | `realtime_networking` | **FAIL** | `exception: WebSocket error` | Slack, Discord, GitHub live updates, trading/collab apps, HMR | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `net.webrtc_peerconnection` | `realtime_networking` | **FAIL** | `RTCPeerConnection missing` | Google Meet, Discord voice/video, Zoom Web, Slack Huddles, Jitsi | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `net.webrtc_datachannel_loopback` | `realtime_networking` | **FAIL** | `RTCPeerConnection missing` | End-to-end WebRTC ICE/SDP/SCTP peer data exchange | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `net.media_devices` | `realtime_networking` | **FAIL** | `navigator.mediaDevices missing` | Camera/microphone/screen capture API surface for video calls | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `sec.webauthn_passkeys` | `security_input_a11y` | **FAIL** | `WebAuthn/PublicKeyCredential missing` | Passkeys & hardware security keys (GitHub, Google, Apple, 1Password, banking) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `input.async_clipboard_api` | `security_input_a11y` | **FAIL** | `navigator.clipboard missing` | Copy-code buttons, Figma/Docs/Notion rich copy & paste | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `sec.coop_coep_isolation` | `security_input_a11y` | **FAIL** | `crossOriginIsolated=undefined` | Cross-Origin Isolation (COOP/COEP) gating SharedArrayBuffer & high-res timers | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `workers.cross_origin_isolated` | `workers_concurrency` | **FAIL** | `false` | Multi-threaded web apps (Zoom Web, Photoshop, FFmpeg.wasm, WebContainers) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `workers.shared_array_buffer` | `workers_concurrency` | **FAIL** | `SharedArrayBuffer missing` | Shared-memory multithreading (FFmpeg.wasm, StackBlitz WebContainers, Figma, Zoom) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `workers.atomics_ops` | `workers_concurrency` | **FAIL** | `Atomics/SAB missing` | Lock-free synchronization across Web Workers | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `wasm.threads_shared_memory` | `wasm` | **FAIL** | `SharedArrayBuffer unavailable` | Multi-threaded Rust/C++ WASM (pthreads, FFmpeg.wasm, Photoshop Web, ONNX) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |

## 4. P1 Modern Baseline Gaps (17 probes — All 3 Incumbents PASS)

Modern Baseline features supported by Safari, Firefox, and Chrome that are missing or partial in `rust-browser`.

| Probe ID | Category | `rust-browser` | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `html.img_lazy_loading` | `html5_forms_popovers` | **FAIL** | `HTMLImageElement.loading missing` | Image lazy loading on content-heavy sites & feeds | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `html.document_all_annex_b` | `html5_forms_popovers` | **PARTIAL** | `typeof=function falsy=false` | Legacy enterprise & older web scripts checking `if (document.all)` | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `dom.check_visibility` | `dom_web_components` | **FAIL** | `Element.checkVisibility missing` | UI testing, focus management & accessibility visibility checks | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `css.subgrid` | `css_layout` | **FAIL** | `subgrid unsupported` | Aligned card grids & multi-column design systems | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `css.container_query_units` | `css_layout` | **FAIL** | `cqw unsupported` | Fluid component typography & sizing (cqw/cqh) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `css.register_property` | `css_modern` | **PARTIAL** | `registered, got ''` | Animatable typed custom properties (@property / Houdini) | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `storage.cookie_store_api` | `storage_offline` | **FAIL** | `got null` | Async cookie management in PWAs & Service Workers | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `storage.storage_manager` | `storage_offline` | **FAIL** | `navigator.storage.estimate missing` | Quota estimation for offline apps & local AI caches | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `storage.opfs` | `storage_offline` | **FAIL** | `storage.getDirectory missing` | High-speed Origin Private File System (SQLite-WASM, VS Code Web, DuckDB) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `media.webaudio_worklet` | `media_audio_drm` | **PARTIAL** | `AudioContext present, AudioWorkletNode missing` | Low-latency audio DSP & noise suppression (Discord, Meet, Zoom) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `media.webcodecs` | `media_audio_drm` | **FAIL** | `WebCodecs missing` | Browser video editors, low-latency cloud gaming & streaming | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `media.picture_in_picture` | `media_audio_drm` | **FAIL** | `PiP missing` | Floating video playback (YouTube, Meet, Twitch) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `media.mediarecorder` | `media_audio_drm` | **FAIL** | `missing` | In-browser screen/voice recording (Loom, Slack clips, Discord) | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `gfx2d.canvas_path2d_roundrect_conic` | `canvas2d_svg_fonts` | **PARTIAL** | `Path2D=true roundRect=true conic=false` | Modern Canvas UI kits & data visualization | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `gfx2d.svg_filters` | `canvas2d_svg_fonts` | **FAIL** | `SVG filter element unsupported` | SVG blur/glow/color effects | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `gfx3d.webgl_extensions` | `graphics_webgl_webgpu` | **PARTIAL** | `exts=2 float=true` | HDR/float textures & instanced 3D rendering | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `sec.permissions_api` | `security_input_a11y` | **FAIL** | `navigator.permissions missing` | Pre-flight permission status checks (camera, mic, clipboard, notifications) | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |

## 5. P2 Niche / Emerging Gaps (7 probes — All 3 Incumbents PASS)

Lower-priority or specialized standards supported by all 3 incumbents.

| Probe ID | Category | `rust-browser` | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `css.anchor_positioning` | `css_layout` | **FAIL** | `unsupported` | CSS-only positioned tooltips & menus (emerging 2025/2026) | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `css.at_scope` | `css_modern` | **FAIL** | `got rgb(232, 232, 232)` | Component-scoped stylesheets (@scope) | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `css.view_transitions` | `css_modern` | **FAIL** | `missing` | SPA / MPA native animated page transitions | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `css.starting_style` | `css_modern` | **FAIL** | `unsupported` | Animating display:none -> block & popover/dialog entry | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `gfx2d.svg_smil` | `canvas2d_svg_fonts` | **FAIL** | `SVG SMIL unsupported` | Declarative SVG <animate> spinners & vector graphics | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `net.webtransport` | `realtime_networking` | **FAIL** | `missing` | HTTP/3 QUIC low-latency streams & datagrams | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `input.navigation_api` | `security_input_a11y` | **FAIL** | `missing` | Modern SPA History replacement (`window.navigation`) | 4. Large Engine Epic (multi-quarter, high rebase cost) |

## 6. 2-of-3 Incumbent Gaps (3 probes — 2 of Safari/Firefox/Chrome PASS)

Features where two major engines already ship support (often Chrome + Firefox or Chrome + Safari) and `rust-browser` does not yet pass.

| Probe ID | Category | `rust-browser` | Safari / Firefox / Chrome | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `css.scroll_driven_animations` | `css_modern` | **FAIL** | PASS/FAIL/PASS | `unsupported` | Compositor-driven scroll parallax & reading progress bars | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `api.microtask_idle_scheduler` | `web_apis_fetch_streams` | **PARTIAL** | PARTIAL/PASS/PASS | `queueMicrotask ok; rIC=false scheduler=false` | Framework task scheduling (React/Vue/Angular) | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |
| `gfx2d.canvas_filter` | `canvas2d_svg_fonts` | **FAIL** | FAIL/PASS/PASS | `ctx.filter missing` | Canvas blur/drop-shadow rendering (image editors, games) | 2. Small Clean Rust Patch (1-5 days, low rebase risk) |

## 7. Evidence-Backed Engine Strategy & Servo Patchset Assessment

### P0 & P1 Gap Breakdown by Servo Patchability & Rebase Cost

| Patchability & Rebase-Cost Bucket | P0 Count | P1 Count | Affected P0 Probes | Engineering / Rebase Reality |
| :--- | ---: | ---: | :--- | :--- |
| **1. Trivial / Config (<1 day)** | 4 | 0 | `media.mse_mediasource`, `gfx3d.webgpu_surface`, `gfx3d.webgpu_adapter`, `gfx3d.webgpu_compute_readback` | Already implemented or partially gated behind Servo prefs (`dom_webgpu_enabled`, `media-source`, layout/DOM prefs) or minor `servo-host` config wiring. |
| **2. Small Clean Rust Patch (1-5 days, low rebase risk)** | 4 | 10 | `css.has_selector`, `media.html5_codecs_canplay`, `gfx2d.svg_inline_getbbox`, `net.websocket_echo` | Isolated WebIDL/DOM/CSS/JS binding in `components/script` or `components/style` (clean to maintain in `[patch.crates-io]` and upstream to `servo/servo`). |
| **3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk)** | 9 | 7 | `css.container_queries`, `css.waapi_element_animate`, `sec.webauthn_passkeys`, `input.async_clipboard_api`, `sec.coop_coep_isolation`, `workers.cross_origin_isolated`, `workers.shared_array_buffer`, `workers.atomics_ops`, `wasm.threads_shared_memory` | Deeper single-subsystem work (COOP/COEP + SAB/WASM Threads, IndexedDB, WebAuthn/Clipboard/Fullscreen embedder bridge, WebAudio, Container Queries/Subgrid). |
| **4. Large Engine Epic (multi-quarter, high rebase cost)** | 5 | 2 | `storage.cache_api`, `storage.service_worker`, `net.webrtc_peerconnection`, `net.webrtc_datachannel_loopback`, `net.media_devices` | Full standalone browser subsystem (WebRTC, Service Workers/Cache, WebCodecs, View Transitions); too large to carry out-of-tree long-term. |
| **5. Institutional / Vendor Wall** | 1 | 0 | `media.eme_api_surface` | Commercial DRM attestation (Widevine VMP signing on macOS; FairPlay Apple entitlements). Linux L3 EME needs Servo MSE+EME+CDM host. |

### Three-Way Engine Strategy Comparison (Measured Data)

Across **157 real behavioral & capability probes**, `rust-browser` (Servo) scores **66.2%** vs. **Safari 95.5%**, **Firefox 97.5%**, and **Chrome 98.7%** (**23 P0 Daily-Driver Blockers** where all 3 incumbents pass + **0 P0** where 2 of 3 pass).

| Strategy | P0 Gaps Closed Quickly | Remaining Unclosed Gaps | Rebase / Maintenance Tax | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **A. Stock Servo + Per-Domain Handoff (Profile C+)** | 0 in-engine; routes broken domains cleanly to Safari/Firefox/Chrome app windows | All 23 P0 gaps until upstream Servo lands them | **Lowest** (zero out-of-tree Servo patches; zero Chromium CI farm) | **Best v1 baseline** if occasional external app-window handoff is acceptable |
| **B. Disciplined Upstream-First Servo Patchset + Handoff (RECOMMENDED)** | **8 Trivial/Small P0** (<1 wk each) + select **9 Medium P0** (2–6 wks each) closed directly in Rust! | Only **6 Large-Epic / Vendor-Wall P0** (e.g., WebRTC, Service Workers, DRM/VMP) delegated to per-domain handoff | **Low–Moderate** if capped at Bucket 1–2 + targeted Bucket 3 patches and upstreamed to `servo/servo` PR-by-PR | **Best long-term Rust-native path:** steadily drives Servo toward >90% parity without forking Chromium |
| **C. Dual-Engine Embedded Fallback (Profile B: Servo + CEF Alloy)** | **100% of non-DRM P0 gaps** closed *in-tab* immediately via CEF/Blink | Widevine VMP on macOS still requires paid CWIP signing | **Very High** (+200–400 MB binary, 32–64 core Chromium build farm for codecs, bi-weekly CVE rebases, CEF Alloy lacks extensions) | Only justified if *in-tab* WebRTC + Service Workers + threaded WASM are hard v1 requirements |

### Disciplined Servo Patchset Hygiene (`[patch.crates-io]` / `patches/servo/`)

If we adopt **Strategy B (Upstream-First Servo Patchset)**, enforce four strict guardrails so the patchset never becomes an unmaintainable fork:
1. **Workspace Plumbing:** Pin Servo to tagged monthly releases in `engines/servo-host/Cargo.toml` and isolate local fixes via `[patch.crates-io]` (or git branch/submodule under `patches/servo/`) targeting only `components/script`, `components/style`, `components/net`, or embedder glue.
2. **Patch Budget Rule (Carry Only Buckets 1–2 + Select Bucket 3):** Never carry Bucket 4 multi-quarter epics (WebRTC, Service Workers) as private forks — contribute those upstream directly or wait for Servo releases. Keep the out-of-tree queue `<15` small, atomic commits and open an upstream `servo/servo` PR for every patch so it drops out of our patchset on the next monthly rebase.
3. **License Compatibility (`MPL-2.0` ↔ `AGPL-3.0-only`):** Servo is licensed under **`MPL-2.0`** (file-level weak copyleft). Under MPL-2.0 Section 3.3, combining MPL-2.0 code into an **`AGPL-3.0-only`** Larger Work is **explicitly permitted and license-clean**, provided modified Servo source files retain their MPL-2.0 notices (which also makes upstreaming PRs to `servo/servo` frictionless!).
4. **Automated Rebase & Regression Gate:** On every monthly Servo bump, gate the rebase in CI on `python3 scripts/compat_audit.py --browsers rust_browser`, `python3 scripts/wpt_runner.py`, and `python3 scripts/check_licenses.py` so every carried patch has a live behavioral probe proving it still works and automatically detects when upstream lands a native fix.

### Reproducibility

```bash
# Validate fixture server, WebSocket echo, COOP/COEP headers, and scoring logic (<1s, no browsers launched)
python3 scripts/compat_audit.py --self-test

# Run full 4-browser muted conformance audit and regenerate this report
python3 scripts/compat_audit.py --md-out docs/COMPATIBILITY_GAP.md --json-out docs/compat_audit.json
```
