# Damascus

A high-performance, privacy-native, extension-free Rust web browser targeting **macOS** (with **Linux** cross-platform support), licensed under **`AGPL-3.0-only`**.

- **Repository:** <https://github.com/damascus-browser/damascus>
- **Naming:** the user-facing product name is **Damascus** (window title, menu bar, `dist/Damascus.app`, bundle id `org.damascus-browser.Damascus`). Internal Cargo package / binary names (`browser-shell`, `servo-host`, `engine-host`, `rust-browser-ctl`) are unchanged.
- **Web Standards Conformance:** **137/157 (87.3%)** verified against live real-browser compatibility probes (including W3C MSE + `ManagedMediaSource`, WebRTC + `RTCDataChannel` loopback + fail-closed `MediaDevices`, Picture-in-Picture, and AV1/HEVC/VP9/H.264/Opus/AAC codecs).
- **License:** [GNU Affero General Public License v3 (`LICENSE`)](LICENSE)
- **Third-Party Attributions:** [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- **Architecture & Decisions:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/adr/README.md`](docs/adr/README.md)

---

## Key Features

- **Native GPUI Shell (`crates/browser-shell` on `gpui 0.3.0`)**
  - Out-of-process zero-copy `IOSurface` (`32BGRA`) viewport presentation via `gpui::NativeView` + child `CALayer` (`cpu_readback_count == 0`) with full mouse, scroll, pinch-zoom, keyboard, and `NSTextInputClient` IME input forwarding.
  - Multi-tab strip with **colored collapsible Tab Groups** (`TabGroupColor`), pinned tabs, per-tab muting, background tab parking/waking, and JSON session save/restore.
  - Native macOS `NSMenu` bar, native file dialogs, editable Omnibox (`EntityInputHandler`), live OS Light/Dark appearance sync, Command Palette (`Cmd+Shift+P`), and interactive Privacy Shield popover (`Cmd+Shift+S`).
- **Live Servo v0.9+ Out-of-Process Renderer (`engines/servo-host`)**
  - Runs `servo 0.9.0` (SpiderMonkey + WebRender) in an isolated out-of-process daemon communicating over `ipc-channel` and Mach `IOSurface` ports (`crates/browser-ipc`).
  - Hardware-accelerated `surfman` OpenGL-to-`IOSurface` context with event-driven `EventLoopWaker` presentation.
  - Optional fallback Milestone-0 test renderer (`crates/engine-host`) selectable via `--engine test-renderer`.
- **HTML5 Audio/Video, W3C MSE, WebRTC & EME/DRM Handoff**
  - In-tab HTML5 audio/video playback, W3C Media Source Extensions (`MediaSource`, `SourceBuffer`, `ManagedMediaSource` → GStreamer `appsrc`), and WebRTC (`RTCPeerConnection`, `RTCDataChannel`, fail-closed `navigator.mediaDevices`) powered by Servo `media-gstreamer` (GStreamer + `gst-plugins-{base,good,bad,ugly}`, `gst-libav`, `dav1d`, and `libnice` for AV1/HEVC/VP9/H.264/Opus/AAC), with per-tab mute and media playback controls.
  - Nonce-authenticated `navigator.requestMediaKeySystemAccess` EME detection (`NotSupportedError` rejection in-tab) with one-click external DRM handoff (`Open in Safari` on macOS; `Firefox` / `Chromium --app` on Linux) per [ADR 0001](docs/adr/0001-servo-first-and-drm-strategy.md).
- **Uniform Built-In Privacy Broker (`crates/privacy-broker`)**
  - **Layer 0 DNS & CNAME Uncloaking:** `hickory-resolver` bounded CNAME chasing (`MAX_CNAME_DEPTH = 8`, cycle-safe) paired with a memory-compact HaGeZi `fst::Map` domain sinkhole (`< 20 ms` cold load).
  - **Layer 1 Content & Network Filtering:** `adblock-rust` (EasyList/EasyPrivacy/uBO network, pre-navigation cosmetic CSS, and scriptlet injection), `lol-html` streaming HTML element & `<a ping>` stripping, SRI-verified LocalCDN bundled library substitution (jQuery, Bootstrap, Font Awesome, Lodash), ClearURLs query parameter stripping + redirector unwrapping, `Sec-GPC: 1` / `DNT: 1` / EFF yellowlist signal defense, and a zero-MITM loopback HTTP/CONNECT proxy (`127.0.0.1`).
  - Configurable `Balanced` / `Strict` / `Paranoid` tiers and per-site overrides.

---

## Workspace Layout

Because `servo 0.9.0` (`freetype-sys 0.23`, `unicode-properties 0.1.5`) and `gpui 0.3.0` (`freetype-sys 0.20`, `unicode-properties 0.1.3`) pin incompatible transitive versions in a single Cargo lockfile, `engines/servo-host` is excluded from the root workspace and maintains its own `Cargo.lock` while sharing `browser-core` and `browser-ipc` by path:

- `crates/browser-core` — Shared domain types (tabs, tab groups, media/DRM, compositing telemetry, privacy events, `EngineBackend` trait)
- `crates/browser-ipc` — `ipc-channel` control messages, `PrivacyControlServer`/`PrivacyBrokerClient`, and macOS `IOSurface` Mach port transport
- `crates/browser-shell` — Official `gpui 0.3.0` desktop shell, `NativeView` `CALayer` host, tab/group state machine, DRM launcher, and UI automation driver
- `crates/engine-host` — Out-of-process double-buffered `32BGRA` `IOSurface` test renderer
- `crates/privacy-broker` — Layer 0/1 DNS, FST, `adblock-rust`, `lol-html`, LocalCDN, ClearURLs, and loopback proxy
- `crates/credential-keepassxc` — KeePassXC Unix-socket NaCl `crypto_box` credential provider
- `engines/servo-host` — Isolated `servo 0.9.0` + `media-gstreamer` out-of-process engine daemon

---

## Quick Start (Nix + `direnv` + Cargo)

This project targets **Rust 2024 edition** (`rustc >= 1.100`, pinned in `rust-toolchain.toml` and `flake.nix` via `fenix`). On macOS, Xcode (with `xcrun metal`) is required for GPUI's runtime Metal shader compilation.

Use `direnv exec . <command>` (or `direnv allow` in an interactive shell) so Cargo runs with the cached Nix dev shell (`rustc`, `clippy`, `libclang`, `DEVELOPER_DIR`/`SDKROOT`, and `GST_PLUGIN_SYSTEM_PATH_1_0`):

```bash
# 1. Allow direnv once in the repo root (or enter `nix develop`)
direnv allow

# 2. Build both the GPUI shell and the isolated Servo engine daemon
direnv exec . cargo build -p browser-shell -p engine-host
direnv exec . cargo build --manifest-path engines/servo-host/Cargo.toml

# 3. Launch the browser (defaults to `--engine servo`)
direnv exec . cargo run -p browser-shell -- --engine servo --url https://example.com

# Or launch against the lightweight Milestone-0 test renderer:
direnv exec . cargo run -p browser-shell -- --engine test-renderer
```

### CLI Flags (`browser-shell`)

- `--engine <servo|test-renderer>`: Select the rendering engine daemon (`servo` by default; also configurable via `RUST_BROWSER_ENGINE`).
- `--url <url>`: Initial URL to load in the first tab.
- `--smoke-test`: Run automated live-render / IPC smoke checks and exit with status `0` on pass.
- `--capture-scenario <scenario.json>`: Execute a scripted multi-tab / tab-group / theme / overlay JSON scenario and capture PNG screenshots for visual inspection.

### Keyboard Shortcuts

| Shortcut | Action |
|---|---|
| `Cmd+T` / `Ctrl+T` | New tab |
| `Cmd+W` / `Ctrl+W` | Close active tab |
| `Cmd+Shift+G` | Create colored Tab Group from active tab |
| `Cmd+L` / `Ctrl+L` | Focus Omnibox |
| `Cmd+R` / `Ctrl+R` | Reload active tab |
| `Cmd+[` / `Cmd+]` | Navigate Back / Forward |
| `Cmd+M` | Mute / Unmute active tab |
| `Cmd+Shift+S` | Toggle Privacy Shield popover |
| `Cmd+Shift+P` / `Ctrl+Shift+P` | Toggle Command Palette |
| `Cmd+Shift+D` | Toggle Dark / Light theme |
| `Cmd+O` / `Cmd+S` | Open local HTML file / Save session JSON |
| `Escape` | Dismiss active overlays |
| `Cmd+Q` | Quit |

---

## Testing, Clippy & Benchmarks

```bash
# Workspace unit & integration tests
direnv exec . cargo test --workspace

# Isolated Servo host tests
direnv exec . cargo test --manifest-path engines/servo-host/Cargo.toml

# Strict Clippy across both workspace and servo-host
direnv exec . cargo clippy --workspace --all-targets -- -D warnings
direnv exec . cargo clippy --manifest-path engines/servo-host/Cargo.toml --all-targets -- -D warnings

# Privacy broker latency benchmarks (FST cold load, per-request eval, lol-html streaming)
direnv exec . cargo bench -p privacy-broker
```

### Rooting lint for the Servo fork (`crown`)

Servo's `crown` lint reports DOM objects, promises and JS values that are held outside of
storage the garbage collector traces. Upstream Servo builds with it in CI, and the fork has to
stay clean under it too. It is a separate compiler driver, so it does not run as part of
`cargo clippy`:

```bash
# Check the Servo fork that engines/servo-host builds; exits non-zero on any finding
scripts/crown_check.sh

# List every finding of a tree that is not clean, instead of stopping at the first crate
scripts/crown_check.sh --warn
```

The script builds what it needs (the Rust toolchain that the fork pins, with `rustc-dev`, and
crown itself) under `~/.cache/damascus-crown`, or under `CROWN_CACHE_DIR`. The first run
downloads about 2.5 GiB and takes a few minutes; later runs take about a minute. It needs Nix,
or a matching toolchain given with `CROWN_TOOLCHAIN`; `scripts/crown_check.sh --help` has the
details. Crown only knows the types that Servo marks as needing a root: it says nothing about
raw `*mut JSObject` or `JSVal` values, which the stress tests in
`engines/servo-host/tests/pass8c2_standards/` cover.

---

## Licensing & Attribution Verification

All first-party crates in this repository are licensed under **`AGPL-3.0-only`** (`LICENSE`). Third-party Cargo crates and non-Cargo components are documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Run the deterministic SPDX compatibility and attribution checker across both `Cargo.toml` and `engines/servo-host/Cargo.toml`:

```bash
direnv exec . python3 scripts/check_licenses.py
```

To regenerate `THIRD_PARTY_NOTICES.md` from `cargo metadata --format-version 1`:

```bash
direnv exec . python3 scripts/generate_notices.py
```
