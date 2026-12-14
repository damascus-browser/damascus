# Independent External Review Brief — Damascus Pass 8B / 8C-1 (For Fable)

> **Purpose:** Self-contained technical handoff for an independent external model (**Fable**) to perform an adversarial audit of **Damascus** (`https://github.com/damascus-browser/damascus`, `AGPL-3.0-only`, Rust Edition 2024) across Pass 8B and Pass 8C-1 without needing any prior conversation history.
>
> **Current Verified Watermark (macOS arm64, Nix dev shell, offline):**
> - **Web Standards Conformance (`scripts/compat_audit.py`):** **153 / 157 PASS (97.5%)**, `1` PARTIAL (`media.webaudio_worklet`), `3` FAIL (`media.webcodecs`, `media.mediarecorder`, `net.webtransport`), **`0` P0 blockers** — beats Safari (`150/157 = 95.5%`) and ties Firefox (`153/157 = 97.5%`).
> - **Test Suites:** `browser-ipc` `25/25`, `privacy-broker` `75/75`, `browser-shell` `69/69`, `servo-host` `73/73`, `cdm-host` `11/11` — **0 Clippy warnings (`-D warnings`)**, `scripts/check_licenses.py` **PASS** (`12/12` `AGPL-3.0-only`, `1,347` third-party versions compatible, zero OpenSSL/BoringSSL).

---

## Review Scope: Three Independent Audit Lenses

### Lens 1 — Security, Sandbox & Network Isolation
Audit the trust boundaries between the sandboxed renderer/CDM processes and the privileged `PrivacyBroker` network process:

1. **Typed Network IPC (`crates/browser-ipc/src/net_ipc.rs`):**
   - `bind_net_ipc_listener` (`0600` socket inside `0700` user-owned dir; symlink/UID validation before unlink).
   - `verify_peer_is_same_user` (`getpeereid` macOS / `SO_PEERCRED` Linux) and `accept_handshake` (`NET_IPC_PROTOCOL_VERSION = 1`).
   - Bounded framing (`MAX_NET_IPC_FRAME_BYTES = 8 MiB`, `MAX_SHM_PAYLOAD_BYTES = 64 MiB`, `MAX_HEADER_COUNT = 256`, `MAX_CERT_HASHES = 16`).
   - Anonymous SHM handoff (`DEFAULT_SHM_HANDOFF_THRESHOLD = 64 KiB`, `memfd_create` Linux / unlinked `shm_open` macOS + `SCM_RIGHTS` FD passing) — check for FD leaks, truncated reads, integer overflow, or malformed flags.
2. **Zero-Network-Socket Renderer Sandbox (`crates/browser-ipc/src/sandbox.rs`):**
   - `SandboxOptions::zero_network()`, `validate_sandbox_options` (fail-closed rejection of `proxy_port`/`devtools_port`), `apply_renderer_sandbox_with_options`, `build_sbpl_profile_with_options`, `run_zero_network_probes`.
   - macOS Seatbelt: explicit `(deny network*)` with zero `network-outbound`/`network-inbound`/`network-bind`.
   - Linux: Landlock ABI v4+ with zero net port rules + classic seccomp-bpf filter (`install_zero_network_seccomp_filter`) rejecting `SYS_socket(AF_INET | AF_INET6, ..)` with `EACCES` while allowing `AF_UNIX` — check endianness/arch assumptions (`seccomp_data` offsets, `audit_arch` check!).
3. **Unified Pure-Rust Network Process (`crates/privacy-broker/src/{alt_svc,h3_client,webtransport,net_ipc_server}.rs`):**
   - `UnifiedHttpClient::fetch`: verifies Layer 0 + Layer 1 (`evaluate_request`, `DnsUncloaker::resolve_for_container`, `evaluate_dns_chain`, `is_blocked_cloud_metadata_ip`, ClearURLs, `lol_html`) cannot be bypassed via HTTP/3, `Alt-Svc` alternate host redirects, or Happy Eyeballs fallback.
   - `AltSvcCache`: container partitioning (`ContainerId` key), bounded eviction (`MAX_ALT_SVC_ENTRIES = 4096`), cooldown semantics, RFC 7838 parser edge cases.
   - `WebTransportBroker` + `PrivacyBrokerDnsResolver`: ensures `wtransport` enforces `PrivacyBroker::evaluate_request`, CNAME sinkhole, `is_blocked_cloud_metadata_ip`, and W3C `serverCertificateHashes` SHA-256 pinning without bypassing policy.
   - `net_ipc_server.rs`: concurrency safety, per-session cleanup on disconnect, unbounded channel or task-leak risks (`FetchCancel`, `WtStreamOpen`).
4. **Isolated CDM Host (`crates/cdm-host/**`, `docs/DRM_CDM_ARCHITECTURE.md`):**
   - Zero-network sandboxed `0600` Unix-socket daemon (`CDM1` framing), ClearKey CENC/JWK `ZeroizeOnDrop`, fail-closed `ContentDecryptionModule_10/11` loader.

### Lens 2 — Engine Standards & Zero-Fake-Stub Correctness
Audit all Pass 8B fixes and Pass 8C-1 Servo/Stylo implementations for spec fidelity, memory safety, and hidden shortcuts:

1. **Dark Mode UA Contrast Fix (`patches/servo/stylo/device/servo.rs`):**
   - `is_dark_color_scheme` fix for upstream `servo/servo#48630` (CSS Color Adjustment Level 1 §2.2: `color-scheme: normal` stays light canvas + dark text even in Dark Mode; `color-scheme: dark` / `light dark` switches to dark canvas + light text).
2. **Real EME/ClearKey CENC fMP4 Decryption (`patches/servo/servo-script/dom/media/{cenc,mediakeys,mediakeysession,mediasource,sourcebuffer}.rs`, `htmlmediaelement.rs`):**
   - ISO/IEC 23001-7 `cenc` AES-128-CTR box parser (`encv`/`enca` → `frma`, `pssh`/`tenc`/`senc`), subsample decryption bounds checks, `encrypted`/`waitingforkey` event ordering, GStreamer `appsrc` handoff. Verified by `engines/servo-host/tests/pass8b_eme_cenc_playback.rs`.
3. **Per-`Document` Container-Query Size Cache & Anchor Positioning (`patches/servo/servo-layout/{layout_impl,sizing,style_ext}.rs`, `patches/servo/servo-script/dom/document/document.rs`, `layout_dom/servo_dangerous_style_{document,element}.rs`):**
   - Per-document `RwLock<FxHashMap<...>>` lifecycle/eviction (no memory leak or cross-document bleed), `has_query_containers()` fast-path preservation, and `apply_anchor_positioning` bounding-box resolution.
4. **Pass 8C-1 Web APIs (`patches/servo/servo-script/dom/`):**
   - Navigation API: `window/{navigation,navigationhistoryentry,navigateevent,navigationcurrententrychangeevent,navigationtransition,navigationdestination,navigationactivation}.rs`
   - View Transitions: `document/{viewtransition,viewtransitiontypeset}.rs`
   - SVG SMIL: `svg/{svganimationelement,svganimateelement,svganimatetransformelement,svganimatemotionelement,svgsetelement}.rs`
   - Scroll-Driven Animations: `animations/{animationtimeline,scrolltimeline,viewtimeline}.rs`
   - WebGL Context Loss: `webgl/{webglrenderingcontext,webgl2renderingcontext}.rs` (`WEBGL_lose_context` command suppression + `CONTEXT_LOST_WEBGL` once).
   - Stylo Stack Size: `engines/servo-host/.cargo/config.toml` (`SERVO_STYLE_THREAD_STACK_SIZE_KB = "8192"`, per `servo/servo#43888`).

### Lens 3 — Architecture, Maintainability & Upstream Readiness
1. **Network Process Architecture (`docs/NETWORK_PROCESS_ARCHITECTURE.md`):** Evaluate readiness to wire `servo-net` and Pass 8C-2 `net.webtransport` over `browser_ipc::net_ipc` so `servo-host` runs with `zero_network_sockets: true`.
2. **Fork & Upstream Hygiene (`docs/ROADMAP.md`):** Planned migration of `patches/servo/` into `damascus-browser/servo` + `damascus-browser/stylo` tracking `servo/main` via pinned `damascus-main` revs, preserving `MPL-2.0` headers for upstream `servo/servo` PRs.
3. **Shell Modularity & Honest Gap Tracking:** `crates/browser-shell/src/main.rs` (`1,494 LOC < 1,500` guardrail; `theme.rs`/`viewport_view.rs` Dark Mode surface sync) and `docs/COMPATIBILITY_GAP.md` Section 8 (honest accounting of Pass 9 rendering/depth follow-ups: View Transitions WebRender snapshots, Anchor Positioning `@position-try`/`calc(anchor())`, SMIL `<animateMotion>`/`syncbase`, EME `cbcs`/`seig`, Canvas2D `filter` blur/paths/drawImage, SVG `<filter>` WebRender paint).

---

## Explicit Review Rubric for Fable

Please structure your review findings as:
1. **Severity-Ranked Findings (`P0` Critical / `P1` High / `P2` Medium-Low)** with exact `file:line` references and concrete reproduction or exploit scenarios.
2. **Security Boundary Audit:** Any sandbox escape, seccomp-bpf architecture/offset bug, `SCM_RIGHTS` FD/SHM DoS, DNS/CNAME/SSRF bypass on HTTP/3 or WebTransport, or container-isolation leak.
3. **Zero-Fake-Stub & Correctness Check:** Any hidden stub, race condition, memory leak, `unsafe` UB risk, or spec violation in the Pass 8B/8C-1 Servo/Stylo patches.
4. **Upstream `servo/servo` PR Readiness:** Which patches in `patches/servo/` are cleanest to upstream immediately (e.g. `#48630` Dark Mode fix, per-doc `@container` cache, `WEBGL_lose_context`, CENC EME) and what cleanup they need before opening PRs.
5. **Pass 8C-2 Go/No-Go Recommendation:** Any P0/P1 items that should be fixed before starting Pass 8C-2 (`157/157` + fork migration).
