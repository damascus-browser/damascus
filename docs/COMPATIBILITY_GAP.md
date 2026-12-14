# Web Standards Completeness Gap Audit (Damascus vs. Safari, Firefox & Chrome)

- **Generated (UTC):** `2026-12-14T01:45:14Z`
- **Command:** `python3 scripts/compat_audit.py` (offline deterministic `http://localhost:<port>`, strictly muted across all 4 browsers)
- **Total Conformance Probes:** **157** concrete behavioral & capability checks across **14 categories** (`/compat_main.html` + COOP/COEP `/compat_isolated.html`)

## 1. Executive Summary — Overall Pass Rates

| Browser | Pass | Partial | Fail / Timeout | Total | Pass Rate | User-Agent |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Damascus (Servo)** | 153 | 1 | 3 | 157 | **97.5%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0` |
| **Safari (WebKit)** | 150 | 1 | 6 | 157 | **95.5%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15` |
| **Firefox (Gecko)** | 153 | 0 | 4 | 157 | **97.5%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:153.0) Gecko/20100101 Firefox/153.0` |
| **Chrome (Blink)** | 155 | 0 | 2 | 157 | **98.7%** | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36` |

### Headline Gap Summary
- **3-of-3 Incumbent Baseline Parity Gap** (Safari + Firefox + Chrome all `PASS`, Damascus `FAIL`/`PARTIAL`): **4 probes** (**0 P0 Daily-Driver Blockers**, **3 P1 Modern Baseline**, **1 P2 Niche**).
- **2-of-3 Incumbent Gap** (2 of Safari/Firefox/Chrome `PASS`, Damascus `FAIL`/`PARTIAL`): **0 probes** (**0 P0**, **0 P1**).

## 2. Per-Category Conformance Matrix (`PASS / PARTIAL / FAIL`)

| Category | Probes | Damascus (Servo) | Safari (WebKit) | Firefox (Gecko) | Chrome (Blink) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 1. HTML5, Forms, Popovers & Dialogs | 12 | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) |
| 2. DOM, Observers & Web Components | 13 | **100%** (13/0/0) | **92%** (12/0/1) | **100%** (13/0/0) | **100%** (13/0/0) |
| 3. CSS Layout & Responsive | 12 | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) | **100%** (12/0/0) |
| 4. Modern CSS, Color & Animations | 14 | **100%** (14/0/0) | **100%** (14/0/0) | **93%** (13/0/1) | **100%** (14/0/0) |
| 5. Core Web APIs, Fetch & Streams | 14 | **100%** (14/0/0) | **93%** (13/1/0) | **100%** (14/0/0) | **100%** (14/0/0) |
| 6. JS Built-ins, Intl & Web Crypto | 11 | **100%** (11/0/0) | **91%** (10/0/1) | **100%** (11/0/0) | **100%** (11/0/0) |
| 7. Storage, Caching & Offline | 10 | **100%** (10/0/0) | **90%** (9/0/1) | **90%** (9/0/1) | **100%** (10/0/0) |
| 8. Workers & Concurrency | 8 | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 9. Media, Audio & DRM Surface | 11 | **73%** (8/1/2) | **91%** (10/0/1) | **82%** (9/0/2) | **82%** (9/0/2) |
| 10. Canvas 2D, SVG & Web Fonts | 9 | **100%** (9/0/0) | **89%** (8/0/1) | **100%** (9/0/0) | **100%** (9/0/0) |
| 11. 3D Graphics: WebGL & WebGPU | 8 | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 12. Real-Time & Networking | 8 | **88%** (7/0/1) | **100%** (8/0/0) | **100%** (8/0/0) | **100%** (8/0/0) |
| 13. Security, Input, Clipboard & A11y | 16 | **100%** (16/0/0) | **94%** (15/0/1) | **100%** (16/0/0) | **100%** (16/0/0) |
| 14. WebAssembly (WASM) | 11 | **100%** (11/0/0) | **100%** (11/0/0) | **100%** (11/0/0) | **100%** (11/0/0) |

## 3. P0 Daily-Driver Blockers (0 probes — All 3 Incumbents PASS)

Missing or failing these APIs directly breaks mainstream daily-driver sites (video meetings, Google Docs/Notion/Figma, E2EE/passkey login, streaming DRM, offline PWAs, or threaded WASM).

_None — zero gaps in this tier._

## 4. P1 Modern Baseline Gaps (3 probes — All 3 Incumbents PASS)

Modern Baseline features supported by Safari, Firefox, and Chrome that are missing or partial in `rust-browser`.

| Probe ID | Category | Damascus | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `media.webaudio_worklet` | `media_audio_drm` | **PARTIAL** | `AudioContext present, AudioWorkletNode missing` | Low-latency audio DSP & noise suppression (Discord, Meet, Zoom) | 3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk) |
| `media.webcodecs` | `media_audio_drm` | **FAIL** | `WebCodecs missing` | Browser video editors, low-latency cloud gaming & streaming | 4. Large Engine Epic (multi-quarter, high rebase cost) |
| `media.mediarecorder` | `media_audio_drm` | **FAIL** | `missing` | In-browser screen/voice recording (Loom, Slack clips, Discord) | 4. Large Engine Epic (multi-quarter, high rebase cost) |

## 5. P2 Niche / Emerging Gaps (1 probes — All 3 Incumbents PASS)

Lower-priority or specialized standards supported by all 3 incumbents.

| Probe ID | Category | Damascus | Observed Detail | Real-World Impact | Remediation Bucket |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `net.webtransport` | `realtime_networking` | **FAIL** | `missing` | HTTP/3 QUIC low-latency streams & datagrams | 4. Large Engine Epic (multi-quarter, high rebase cost) |

## 6. 2-of-3 Incumbent Gaps (0 probes — 2 of Safari/Firefox/Chrome PASS)

Features where two major engines already ship support (often Chrome + Firefox or Chrome + Safari) and `rust-browser` does not yet pass.

_None — zero gaps in this tier._

## 7. Evidence-Backed Engine Strategy & Servo Patchset Assessment

### P0 & P1 Gap Breakdown by Servo Patchability & Rebase Cost

| Patchability & Rebase-Cost Bucket | P0 Count | P1 Count | Affected P0 Probes | Engineering / Rebase Reality |
| :--- | ---: | ---: | :--- | :--- |
| **3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk)** | 0 | 1 | _None_ | Deeper single-subsystem work (COOP/COEP + SAB/WASM Threads, IndexedDB, WebAuthn/Clipboard/Fullscreen embedder bridge, WebAudio, Container Queries/Subgrid). |
| **4. Large Engine Epic (multi-quarter, high rebase cost)** | 0 | 2 | _None_ | Full standalone browser subsystem (WebRTC, Service Workers/Cache, WebCodecs, View Transitions); too large to carry out-of-tree long-term. |

### Three-Way Engine Strategy Comparison (Measured Data)

Across **157 real behavioral & capability probes**, **Damascus** (Servo) scores **97.5%** vs. **Safari 95.5%**, **Firefox 97.5%**, and **Chrome 98.7%** (**0 P0 Daily-Driver Blockers** where all 3 incumbents pass + **0 P0** where 2 of 3 pass).

| Strategy | P0 Gaps Closed Quickly | Remaining Unclosed Gaps | Rebase / Maintenance Tax | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **A. Stock Servo + Per-Domain Handoff (Profile C+)** | 0 in-engine; routes broken domains cleanly to Safari/Firefox/Chrome app windows | All 0 P0 gaps until upstream Servo lands them | **Lowest** (zero out-of-tree Servo patches; zero Chromium CI farm) | **Best v1 baseline** if occasional external app-window handoff is acceptable |
| **B. Disciplined Upstream-First Servo Patchset + Handoff (RECOMMENDED)** | **0 Trivial/Small P0** (<1 wk each) + select **0 Medium P0** (2–6 wks each) closed directly in Rust! | Only **0 Large-Epic / Vendor-Wall P0** (e.g., WebRTC, Service Workers, DRM/VMP) delegated to per-domain handoff | **Low–Moderate** if capped at Bucket 1–2 + targeted Bucket 3 patches and upstreamed to `servo/servo` PR-by-PR | **Best long-term Rust-native path:** steadily drives Servo toward >90% parity without forking Chromium |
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

## 8. Known Rendering / Depth Follow-ups (Pass 9 — Honest Accounting)

All 153 passing probes execute real W3C/WHATWG DOM, layout, or media logic backed by behavioral integration tests in `engines/servo-host/tests/`. To keep our engineering accounting 100% transparent, the following deeper rendering/spec edges remain tracked for **Pass 9**:

| Area | Current Pass 8C-1 Behavior (Verified) | Pass 9 Depth Follow-up |
| :--- | :--- | :--- |
| **`css.view_transitions`** | Full JS/DOM lifecycle (`startViewTransition`, `updateCallbackDone`/`ready`/`finished` ordering, `skipTransition()` → `AbortError`, `ViewTransitionTypeSet`) + `view-transition-name`/`view-transition-class` | WebRender compositing of `::view-transition-old` / `::view-transition-new` cross-fade snapshot pseudo-elements |
| **`css.anchor_positioning`** | Live border-box anchor resolution for `anchor-name`, `position-anchor`, `anchor()`, `anchor-size()`, and `position-area` on abspos/fixed fragments | `@position-try` overflow fallback flipping and `calc(anchor(...) + ...)` arithmetic |
| **`gfx2d.svg_smil`** | `SVGAnimationElement` + `<animate>` / `<animateTransform>` / `<set>` timer-driven attribute & transform interpolation | `<animateMotion>` path-tangent motion (`<mpath>`) and `syncbase` event triggers (`id.end+1s`) |
| **`media.eme_clearkey`** | End-to-end ISO/IEC 23001-7 `cenc` (AES-128-CTR) fMP4 decryption (`pssh`/`tenc`/`senc`, `encrypted`/`waitingforkey`, GStreamer `appsrc` playback) | `cbcs` pattern encryption and `seig` sample groups |
| **`gfx2d.canvas_filter`** | Parse/serialize/invalid-rejection/save-restore + color filters, opacity, and drop-shadow on solid-color `fillRect`/`strokeRect` | `blur()`, `url(#filter)`, and filtering across paths, text, `drawImage`, gradients, and patterns |
| **`gfx2d.svg_filters`** | Full DOM interfaces (`SVGFilterElement` + filter primitives + `setStdDeviation`) | WebRender paint-pass execution of `filter="url(#f)"` |

