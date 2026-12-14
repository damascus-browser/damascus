# Damascus — Turnover & Execution Brief for Claude Fable 5.2

- **Repository:** `/Users/hays/Projects/rust-browser` → [`https://github.com/damascus-browser/damascus`](https://github.com/damascus-browser/damascus) (`main`)
- **Base Commit:** `1946076` (Post-Fable Remediation Pass — macOS + Linux `knuth` 100% green)
- **Prior Review:** [`code-reviews/FABLE_REVIEW_PASS8C_FINDINGS.md`](../code-reviews/FABLE_REVIEW_PASS8C_FINDINGS.md) — **all 8 "Fix before Pass 8C-2" items are closed and verified on macOS and Linux.**
- **Scope of This Turnover:** Execute the next 3 major milestones in Damascus's path to a clean upstream-tracked Servo fork and **100% genuine behavioral web-standards parity (`157/157`)**:
  1. **Workstream A (Recommended First):** Migrate `patches/servo/` → [`damascus-browser/servo`](https://github.com/damascus-browser/servo) + [`damascus-browser/stylo`](https://github.com/damascus-browser/stylo) tracking `servo/main` (`damascus-main`).
  2. **Workstream B (Pass 8C-2A):** Real `net.webtransport`, `media.webaudio_worklet`, `media.webcodecs`, and `media.mediarecorder` → **`154/157 (98.1%)`** (beating Firefox `153/157`).
  3. **Workstream C (Pass 8C-2B):** Real `input.navigation_api`, `css.scroll_driven_animations`, and `css.view_transitions` (removing the Fable-remediation gates only once genuine behavior passes the upgraded behavioral probes) → **`157/157 (100.0%)`**.

> **Why Workstream A First?** Migrating `patches/servo/` out of `damascus` and rebasing onto `servo/main` *before* writing Pass 8C-2A/2B avoids rebasing 7 brand-new engine subsystems twice, immediately drops patches upstream `servo/main` (+255 commits since `v0.9.0`) already landed (e.g., CSS Grid/subgrid), and returns `damascus-browser/damascus` to 100% pure `AGPL-3.0-only` first-party code.

---

## 1. Verified Baseline State (`1946076`)

### Environments
- **macOS (local host):** `/Users/hays/Projects/rust-browser` (Nix flake dev shell via `nix develop`; Rust `1.100`, GStreamer + `gst-libav` + `gst-plugins-ugly` + `dav1d` + `libnice`).
- **Linux VM (`knuth`):** `ssh -J knuth hays@192.168.122.6` (Debian 13, kernel `6.12.121+deb13-amd64`, 12 vCPUs, 24 GiB RAM, `virtio-gpu` `/dev/dri/renderD128`, repo at `~/Projects/rustinet-explorer`, Nix at `/nix/var/nix/profiles/default/bin/nix`).

### Current Verified Watermarks (Must Not Regress)
| Gate | Verified Baseline (`1946076`) |
|---|---|
| **macOS Tests** | **356 / 356 PASS** (`284` workspace + `72` `servo-host`), 0 failed, 0 ignored |
| **Linux (`knuth`) Tests** | **100% workspace PASS** (incl. real Landlock ABI v1–v4+, `SECCOMP_FILTER_FLAG_TSYNC` + `arch` + `AF_UNIX` allowlist, `cdm-host --sandbox-self-test`, `memfd_create`/`SCM_RIGHTS` `net_ipc`, HTTP/3) + `servo-host` check PASS |
| **Clippy (`-D warnings`)** | **0 warnings** on macOS (workspace + `servo-host`) AND Linux (`knuth` workspace) |
| **Licenses (`scripts/check_licenses.py`)** | **PASS** — `12/12` first-party crates `AGPL-3.0-only`, `1,347` third-party crate versions verified compatible |
| **Web Standards (`scripts/compat_audit.py`)** | **`150 / 157 PASS (95.5%)`**, `1` PARTIAL, `6` FAIL, **`0` P0 blockers** (2/2 runs, 0 flakiness, upgraded behavioral probes; ties Safari `150/157`, behind Firefox `153/157` & Chrome `155/157`) |
| **Performance (`scripts/bench_4browser.py`)** | `WL Geomean 17.78 ms`, `Speedometer 36,809.8`, `MotionMark 29,192.2`, `WL6 WebGL2/Canvas 8.60 ± 0.06 ms`, `Cold Load 44.8 ms`, `120.0 FPS`, `0` dropped frames, `0` CPU readbacks, `458.6 MiB` RSS @ 25 tabs |
| **Signed Bundle (`dist/Damascus.app`)** | `codesign --verify --deep --strict` **VALID**, `external_deps=0`, clean-env `env -i` smoke test **PASS** (`readbacks=0`), `cdm-host --sandbox-self-test` **`zero_network_all_blocked: true`** |
| **Shell LOC Guardrail** | `crates/browser-shell/src/main.rs` = **1,494 LOC** (`< 1,500` hard ceiling) |

### Key Files & Wiring Already in Place
- `crates/browser-ipc/src/net_ipc.rs` — Typed `0600` Unix-socket + `SCM_RIGHTS` SHM (`>64 KiB`) IPC covering HTTP and WebTransport (`WtOpen`/`WtOpened`/`WtDatagram`/`WtStreamOpen`/`WtIncomingStream`/`WtStreamData`/`WtClose`/`WtError`).
- `crates/privacy-broker/src/{alt_svc,h3_client,webtransport,net_ipc_server}.rs` — Pure-Rust HTTP/3 (`quinn`+`h3`), WebTransport (`wtransport 0.7.2`), HTTP/1.1+2 (`hyper`), broker-side `bound_container_id`, bounded non-blocking writer, working `FetchCancel`, `accept_bi`/`accept_uni`, `AltSvcCache`.
- `crates/browser-shell/src/engine_process.rs` — Starts `PrivacyBroker::start_net_ipc_server` in a `0700` dir (`0600` socket) and passes **both** `--net-ipc-socket <path>` and `DAMASCUS_NET_IPC_SOCKET=<path>` when spawning `servo-host` (with a temporary 1-shot backward-compat retry while `servo-host` does not yet parse `--net-ipc-socket`).
- `crates/browser-ipc/src/sandbox.rs` — macOS Seatbelt + Linux Landlock + `SYS_seccomp(SECCOMP_FILTER_FLAG_TSYNC)` (`arch` + x32 check + `AF_UNIX` allowlist), supporting `SandboxOptions::zero_network()`.
- `crates/cdm-host/` — Isolated zero-network ClearKey + Chromium `CDM_10/11` loader (`AGPL-3.0-only`, bundled in `dist/Damascus.app/Contents/Helpers/cdm-host`).
- `scripts/bench_4browser.py` + `docs/bench_peer_cache.json` — Environment-fingerprinted rolling-5 peer cache (seeded `3/5` runs for Safari/Firefox/Chrome so Damascus-only runs take ~90s with 0 peer launches) + deterministic offline `WL6` WebGL2/Canvas2D stress workload.

---

## 2. Non-Negotiable Rules & Hard-Won Gotchas

1. **STRICT MUTE AUDIO RULE:** Every automated test, `compat_audit.py`, and `bench_4browser.py` invocation MUST keep audio muted:
   ```bash
   GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX \
   GST_AUDIO_SINK=fakesink \
   RUST_BROWSER_MUTE_AUDIO=1 \
   ORC_CODE=backup
   ```
2. **Zero-Fake-Stub Policy:** Never flip a probe with an existence-only shim or pref that breaks feature-detecting sites. Every feature must implement genuine W3C/WHATWG behavior, pass a **behavioral** probe in `scripts/compat_audit.py`, and have end-to-end integration tests in `engines/servo-host/tests/`.
3. **Always Verify on BOTH macOS AND Linux (`knuth`):** Do not leave Linux untested. After committing/pushing, pull on `knuth` (`ssh -J knuth hays@192.168.122.6`) and run `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo check --manifest-path engines/servo-host/Cargo.toml`.
4. **Stylo 8 MiB Stack Size (`servo/servo#43888`):** Preserve `[env] SERVO_STYLE_THREAD_STACK_SIZE_KB = "8192"` in `engines/servo-host/.cargo/config.toml` (compiled into `stylo` at build time to prevent style-worker stack overflows on deeply nested DOMs like Facebook).
5. **macOS Packaging & Signing (`scripts/bundle_macos.sh`):**
   - Signing identity in local keychain: `5E326841C035517629F5991313F8B77F00F5C5A0` (`Apple Development`).
   - **NEVER** put XML comments inside `packaging/macos/entitlements-*.plist` (`AMFIUnserializeXML` rejects them even when `plutil -lint` passes).
   - Keep bundled GStreamer plugins in dot-free `Contents/Frameworks/gstreamer/`.
   - Always test `dist/Damascus.app` under clean **`env -i HOME=/Users/hays PATH=/usr/bin:/bin ...`** (`Test == Deployed`).
   - *Small bonus polish from `#308`:* in `crates/browser-shell/src/engine_process.rs`, default `LANG=en_US.UTF-8` when unset so `servo-host`'s pre-sandbox `gstreamer::init()` doesn't emit a GLib `US-ASCII` locale warning under `env -i`.
6. **Licensing & Secrets:**
   - All first-party crates in `damascus-browser/damascus` stay `AGPL-3.0-only`; all Servo/Stylo/Media fork commits preserve `MPL-2.0` headers. Run `python3 scripts/check_licenses.py` after any `Cargo.toml`/`Cargo.lock` change (and regenerate `THIRD_PARTY_NOTICES.md` if new crates are added).
   - Never use `~/.password-store` for developer secrets; use `PASSWORD_STORE_DIR=~/.local/share/dev-pass` if needed, and never log/commit raw secrets.
7. **Do Not Touch `.claude/`:** Leave local `.claude/` untracked (or ignore it); do not commit it.

---

## 3. Workstream A — Fork Migration (`damascus-browser/servo` + `damascus-browser/stylo`)

### Existing GitHub Forks & Base Branches (Already Created)
- **[`damascus-browser/servo`](https://github.com/damascus-browser/servo):**
  - `damascus-0.9` branch already created at exact upstream `servo v0.9.0` commit `d3c09dcb1e33f1106af961a2bb2e9db953b1edf8`.
- **[`damascus-browser/stylo`](https://github.com/damascus-browser/stylo):**
  - `damascus-0.25` branch already created at exact upstream `stylo v0.25.0` commit `aa6c7fb3609149a26d6f9064efbb0355e9d33f92`.

### Currently Patched Crates in `patches/servo/` (5 crates)
Wired in `engines/servo-host/Cargo.toml` under `[patch.crates-io]`:
1. `servo-layout` (`components/layout`)
2. `servo-net` (`components/net`)
3. `servo-script` (`components/script`)
4. `servo-script-bindings` (`components/script_bindings`)
5. `stylo` (`style` in `servo/stylo`)

### Execution Steps
1. **Stage A1 — Clean Baseline on `damascus-0.9` & `damascus-0.25`:**
   - Shallow-clone `damascus-browser/servo` (`damascus-0.9`) and `damascus-browser/stylo` (`damascus-0.25`) into a temp workspace outside the repo (e.g. `/tmp/damascus-forks/`).
   - Diff our `patches/servo/*` against upstream `d3c09dcb1e33` / `aa6c7fb36091` and split into **clean, atomic, per-feature commits** (preserving `MPL-2.0` headers, matching Servo formatting):
     - `fix(stylo): resolve CanvasText light by default in dark mode (servo#48630)` *(clean standalone upstream PR candidate!)*
     - `feat(stylo): enable @container, cqw/cqh, subgrid, @starting-style, anchor positioning`
     - `perf(layout,script): deferred UpdateScrollNode, parallel table measure, targeted getComputedStyle, DOM fast paths`
     - `fix(script): gate DebuggerGlobalScope onNewScript to DevTools attach + pipelineId==0 guard`
     - `feat(script): isolated userscript EvalWorld compartments + GM_* IPC`
     - `feat(media): W3C MSE + ManagedMediaSource (GStreamer appsrc) + Picture-in-Picture`
     - `feat(media): W3C EME + hardened ClearKey CENC AES-128-CTR fMP4 decryption`
     - `feat(script): Annex-B document.all (JSCLASS_EMULATES_UNDEFINED) + OPFS + fail-closed File System Access`
     - `feat(gfx): WebGL2 extensions + WEBGL_lose_context suppression + Canvas2D filter + SVG filters & SMIL`
     - `feat(layout): per-Document @container queries, Taffy subgrid inheritance, anchor positioning`
     - `feat(net): PrivacyBroker proxy/connector hooks`
   - Note: drop the dead/gated-off `navigation*.rs` / `viewtransition*.rs` / `scrolltimeline*.rs` / `viewtimeline*.rs` files during extraction (or keep them off `damascus-main` until Workstream C implements them properly — eliminates the 18 dead-code warnings we saw in `knuth`'s log!).
   - Push `damascus-0.9` and `damascus-0.25`.

2. **Stage A2 — Track `servo/main` via Pinned `damascus-main`:**
   - Fetch `upstream` (`servo/servo` `main`, currently ~255 commits ahead of `v0.9.0`), create branch `damascus-main` on `damascus-browser/servo`, and rebase our atomic topic commits onto it.
   - Drop any commits upstream already landed (check CSS Grid / `subgrid` `#49810`, `IntersectionObserver`, `stylo` dark mode `#48630`, etc.).
   - Check the **exact `stylo` rev/version** pinned by that `servo/main` snapshot in `servo/Cargo.toml` / `Cargo.lock`, create `damascus-main` on `damascus-browser/stylo` at that **exact lockstep base commit**, and rebase our `stylo` commits onto it.
   - Update `engines/servo-host/Cargo.toml` to pin exact immutable commits (`git = "https://github.com/damascus-browser/servo", rev = "<sha>"` and `git = "https://github.com/damascus-browser/stylo", rev = "<sha>"`), fix any Servo embedder API changes in `engines/servo-host/src/servo_engine.rs`, and **remove the vendored `patches/servo/` directory** from `damascus-browser/damascus`.
   - Also address any `cenc.rs` cleanups from Fable's own Section 4 notes if helpful (e.g., replacing hand-rolled AES in `clearkey.rs` with `aes`/`ctr` crates if already in lockfile).
   - **Verify:** `scripts/check_licenses.py`, `cargo clippy` (`-D warnings`), `72/72+` `servo-host` tests, `compat_audit.py` (`>= 150/157`, `0` P0 blockers), `bench_4browser.py --runs 3 --no-assert` (zero perf regression vs `WL Geomean 17.78 ms` / `Speedometer 36.8k`), AND full Linux build on `knuth`. Commit & push cleanly!

---

## 4. Workstream B — Pass 8C-2A: 4 Real Standards → `154 / 157 (98.1%)` (Beating Firefox)

All 4 features MUST be genuine W3C/WHATWG implementations, pass **behavioral** probes in `scripts/compat_audit.py` (upgrade each of the 4 probes from `capability` to `behavioral`!), and have dedicated integration tests in `engines/servo-host/tests/pass8c2_standards.rs`.

### B1. `net.webtransport` (Wired to Hardened `PrivacyBroker` `net_ipc` + `wtransport`)
- **Engine CLI/Env:** Parse `--net-ipc-socket <path>` (with `DAMASCUS_NET_IPC_SOCKET` env fallback) in `engines/servo-host/src/{main,servo_engine}.rs` and pass into `servo-script` (this also removes the need for `engine_process.rs`'s temporary fallback retry).
- **WebIDL & DOM (`damascus-browser/servo`):** `WebTransport`, `WebTransportBidirectionalStream`, `WebTransportDatagramDuplexStream`, `WebTransportReceiveStream`, `WebTransportSendStream`, `WebTransportError`.
- **Transport:** Speak `browser_ipc::net_ipc` (`WtOpen`/`WtOpened`/`WtDatagram`/`WtStreamOpen`/`WtIncomingStream`/`WtStreamData`/`WtClose`/`WtError`) directly to `PrivacyBroker::start_net_ipc_server` (which runs `wtransport 0.7.2` with DNS/CNAME sinkhole, SSRF guard, broker-bound containers, and `serverCertificateHashes`).
- **Verify:**
  - Validate `https://` URL requirement and forward `serverCertificateHashes` (also verify W3C `serverCertificateHashes` constraints — ECDSA/key type & `<= 14 day` validity — if `wtransport` doesn't enforce them!).
  - End-to-end test in `pass8c2_standards.rs` spinning up a real `net_ipc` server (and/or `PrivacyBroker` + localhost `wtransport` server) verifying `wt.ready`, bidirectional stream echo, unidirectional stream, server-initiated `incomingBidirectionalStreams` (`accept_bi`), and QUIC datagram echo.
  - Upgrade `net.webtransport` probe in `scripts/compat_audit.py` to test real construction + URL validation + stream/datagram surface (keeping localhost audit fast & deterministic).
- *(Optional stretch if clean: wire `servo-net` HTTP fetches through `net_ipc` + add connection pooling to `UnifiedHttpClient`, unlocking `SandboxOptions::zero_network()` for `servo-host` too — or track cleanly for Pass 9.)*

### B2. `media.webaudio_worklet` (Currently `PARTIAL`)
- **Goal:** Real `AudioWorklet`, `AudioWorkletNode`, `AudioWorkletProcessor`, `AudioWorkletGlobalScope`, `registerProcessor(name, ctor)`, `AudioParamMap`, `MessagePort` messaging, and `BaseAudioContext.audioWorklet.addModule(url)` (`blob:`, `data:`, `http:`).
- **Real Audio Rendering:** Execute `processor.process(inputs, outputs, parameters)` across real 128-frame render quanta on the audio render path so `OfflineAudioContext.startRendering()` (and `AudioContext`) genuinely produces/transforms PCM audio samples.
  - *Fork note:* If registering a custom render-thread audio-graph node requires patching **`servo/media`** (`servo-media-audio`), fork `servo/media` → `damascus-browser/media` cleanly (same `MPL-2.0` + pinned `rev` discipline) rather than faking it on the main thread!
- **Verify:**
  - Integration test in `pass8c2_standards.rs`: load a `Blob` URL `AudioWorkletProcessor` that writes a known non-zero waveform + responds to `node.port.postMessage(...)`, connect inside `OfflineAudioContext`, call `startRendering()`, assert exact PCM samples AND `MessagePort` reply.
  - Upgrade `media.webaudio_worklet` in `scripts/compat_audit.py` to a **behavioral** probe running `addModule` + `AudioWorkletNode` inside `OfflineAudioContext` and checking non-zero rendered output!

### B3. `media.webcodecs`
- **WebIDL & DOM:** `VideoDecoder`, `VideoEncoder`, `AudioDecoder`, `AudioEncoder`, `EncodedVideoChunk`, `EncodedAudioChunk`, `VideoFrame`, `AudioData`, `ImageDecoder`.
- **Real Implementations:**
  - `ImageDecoder`: real decode of PNG/JPEG/WebP/GIF bytes (via Rust `image` crate) into real `VideoFrame`s (`copyTo()` returns exact RGBA pixels).
  - `VideoFrame` & `AudioData`: real pixel/PCM buffer ownership, `allocationSize()`, `copyTo()`, `clone()`, `close()` (strict `InvalidStateError` after close).
  - `VideoDecoder`/`VideoEncoder`/`AudioDecoder`/`AudioEncoder`: real `isConfigSupported()` probing live GStreamer codec plugins, plus real GStreamer-backed `configure()` → `encode()`/`decode()` → `flush()` delivering real `Encoded*Chunk` / `VideoFrame` / `AudioData` to `output` callback and invoking `error` callback on invalid inputs.
- **Verify:**
  - Integration test in `pass8c2_standards.rs`: (a) `ImageDecoder` PNG → `VideoFrame` exact RGBA readback, (b) `VideoFrame`/`AudioData` lifecycle + use-after-close error, (c) real GStreamer `AudioEncoder` → `AudioDecoder` (Opus) and `VideoEncoder` → `VideoDecoder` (VP8/H.264) encode→decode round-trip.
  - Upgrade `media.webcodecs` in `scripts/compat_audit.py` to a **behavioral** probe exercising `VideoFrame` + `ImageDecoder` / `isConfigSupported`!

### B4. `media.mediarecorder`
- **WebIDL & DOM:** `MediaRecorder` + `BlobEvent` (`isTypeSupported(...)` via GStreamer muxer/encoder probe, state machine `inactive`/`recording`/`paused`, `start(timeslice?)`, `stop()`, `pause()`, `resume()`, `requestData()`, `mimeType`, events `start`/`stop`/`pause`/`resume`/`dataavailable`/`error`).
- **Real Container Muxing:** Capture frames/samples from `MediaStream` (including `HTMLCanvasElement.captureStream()`) through GStreamer (`appsrc` → `vp8enc`/`opusenc` → `webmmux`/`oggmux` → `appsink`) emitting real non-empty `BlobEvent("dataavailable")` chunks with valid container headers (WebM EBML `0x1A 0x45 0xDF 0xA3` or Ogg `OggS`).
- **Verify:**
  - Integration test in `pass8c2_standards.rs`: record live `<canvas>.captureStream(30)` drawing colored frames with `new MediaRecorder(stream, { mimeType: "video/webm" })`, `start()` → `stop()`, assert `blob.size > 0` and genuine EBML/WebM magic bytes (`1A 45 DF A3`).
  - Upgrade `media.mediarecorder` in `scripts/compat_audit.py` to a **behavioral** probe recording a short canvas stream and asserting non-empty WebM/Ogg `Blob` output!

---

## 5. Workstream C — Pass 8C-2B: 3 Gated-Off Standards → `157 / 157 (100.0%)`

All 3 already have **upgraded behavioral probes** in `scripts/compat_audit.py` (from `#293`). Only un-gate each API once its genuine implementation passes the behavioral probe AND avoids breaking feature-detecting sites:

### C1. `input.navigation_api`
- Wire `window.navigation` directly into Servo's real `History` (`pushState`, `replaceState`, `back`, `forward`, `go`, `popstate`), anchor clicks, form submissions, and fragment/same-document + cross-document navigation.
- Ensure `navigation.entries()` stays strictly in sync with `history.pushState()` / `back()` / `forward()`, fires cancelable `NavigateEvent` with real `event.intercept({ handler })`, and actually navigates (never just mutating `document.URL` without loading!).
- Must pass `scripts/compat_audit.py`'s behavioral `input.navigation_api` probe (pushState entry reflection + `navigation.navigate` + `intercept`) AND a dedicated behavioral test in `engines/servo-host/tests/pass8c2_standards.rs`.

### C2. `css.scroll_driven_animations`
- Wire `ScrollTimeline` / `ViewTimeline` progress evaluation into Servo's real CSS Animations / Web Animations tick & scroll-offset update path (fixing `find_scroll_container` per Fable P2-7 to check nearest scrollable `overflow` ancestor without forcing layout per ancestor!).
- Re-enable `layout.css.scroll-driven-animations.enabled` ONLY once moving `scrollTop` genuinely advances computed animated styles (passing `scripts/compat_audit.py`'s behavioral `scrollTop` → `opacity` probe and a dedicated behavioral test).

### C3. `css.view_transitions`
- Implement real `::view-transition`, `::view-transition-group`, `::view-transition-image-pair`, `::view-transition-old`, and `::view-transition-new` pseudo-elements in Stylo + WebRender snapshot capture & crossfade compositing during `document.startViewTransition(cb)` (not a promise-only lifecycle).
- Must pass `scripts/compat_audit.py`'s behavioral `css.view_transitions` probe (`startViewTransition` promises + callback DOM mutation + `CSS.supports("selector(::view-transition-old(root))")`) and a behavioral visual/compositing test.

*(Bonus Pass 9 Depth Items if time/scope permits — otherwise keep honestly documented in `docs/COMPATIBILITY_GAP.md` §8: Anchor Positioning layout-integrated sizing/writing-mode/`@position-try`, Canvas2D `blur()`/`drawImage`/`text` filtering, SVG `<filter>` WebRender paint, CENC `cbcs`/`seig`, `servo-net` full HTTP cutover + connection pooling.)*

---

## 6. Final Verification & Release Checklist (Run After Each Workstream)

```bash
# 1. License & attribution check
python3 scripts/check_licenses.py

# 2. macOS strict Clippy & muted tests
CARGO_NET_OFFLINE=true nix develop --command cargo clippy --workspace --all-targets --offline -- -D warnings
CARGO_NET_OFFLINE=true nix develop --command cargo clippy --manifest-path engines/servo-host/Cargo.toml --all-targets --offline -- -D warnings

GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 ORC_CODE=backup \
  nix develop --command cargo test --workspace --offline
GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 ORC_CODE=backup \
  nix develop --command cargo test --manifest-path engines/servo-host/Cargo.toml --offline -- --test-threads=1

# 3. Release builds + signed Damascus.app + clean-env (env -i) verification
nix develop --command cargo build --release --workspace --offline
nix develop --command cargo build --release --manifest-path engines/servo-host/Cargo.toml --offline
nix develop --command ./scripts/bundle_macos.sh --bundle-dylibs --identity 5E326841C035517629F5991313F8B77F00F5C5A0
codesign --verify --deep --strict --verbose=2 dist/Damascus.app
env -i HOME=/Users/hays PATH=/usr/bin:/bin dist/Damascus.app/Contents/Helpers/cdm-host --sandbox-self-test
env -i HOME=/Users/hays PATH=/usr/bin:/bin \
  GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 ORC_CODE=backup \
  dist/Damascus.app/Contents/MacOS/browser-shell --smoke-test --engine servo

# 4. Behavioral conformance audit (2 back-to-back muted runs, 0 flakiness)
GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 ORC_CODE=backup \
  nix develop --command python3 scripts/compat_audit.py --browsers rust_browser --json-out /tmp/pass8c2_compat_rust.json

# 5. Fast cached 3-run Damascus benchmark (uses rolling-5 peer cache; 0 peer launches)
GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 ORC_CODE=backup \
  nix develop --command python3 scripts/bench_4browser.py --runs 3 --no-assert --json-out /tmp/pass8c2_bench4.json

# 6. Merge docs (preserving Safari/Firefox/Chrome peer entries) & push
#    Update docs/compat_audit.json, docs/COMPATIBILITY_GAP.md, docs/ROADMAP.md, docs/BENCHMARKS.md

# 7. Verify on real Debian 13 Linux VM (knuth)
ssh -J knuth hays@192.168.122.6 \
  "cd ~/Projects/rustinet-explorer && git pull --ff-only origin main && \
   GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX GST_AUDIO_SINK=fakesink RUST_BROWSER_MUTE_AUDIO=1 \
   /nix/var/nix/profiles/default/bin/nix develop --command bash -c \
   'cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo check --manifest-path engines/servo-host/Cargo.toml'"
```
