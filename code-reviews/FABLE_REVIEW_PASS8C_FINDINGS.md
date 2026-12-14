# Damascus Pass 8B / 8C-1 — Independent Review Findings

- **Brief:** `docs/FABLE_REVIEW_PASS8C.md`
- **Reviewed at:** commit `4a07ec0` (Pass 8C-1), 2026-12-13
- **Reviewer:** Claude Fable 5.2

**Recommendation: no-go on starting Pass 8C-2 as scoped.** The macOS path is in reasonable shape, but the Linux sandbox is broken, the new network process is not wired into the browser, and several of the 153 passes are capability shims.

## Scope and method

This is a source read only: nothing was built and no tests were run. Findings marked with line numbers were read directly at those lines.

Not reviewed:

- `patches/servo/servo-script/dom/webgl/webgl2renderingcontext.rs`
- `patches/servo/servo-script/dom/media/mediakeys*.rs`
- Shell modularity (`crates/browser-shell/src/main.rs`, `theme.rs`, `viewport_view.rs`)
- The fork-migration plan in `docs/ROADMAP.md`
- Whether `wtransport` enforces the W3C `serverCertificateHashes` constraints (validity period, key type)

`WEBGL_lose_context` in `webglrenderingcontext.rs` was only skimmed.

---

## 1. Severity-ranked findings

### P0

#### P0-1. Linux sandbox module cannot compile
`apply_renderer_sandbox` is defined twice in the same Linux `mod imp` (`crates/browser-ipc/src/sandbox.rs:1267` and `:1271`), with identical signatures and no differing `cfg`. The verified watermark is macOS-only, so nothing caught it.

#### P0-2. Linux sandbox only confines one thread
`engines/servo-host/src/servo_engine.rs:2585` applies the sandbox after `ServoBuilder::build()` (`:2571`) has already spawned Servo's threads. `landlock_restrict_self` (`sandbox.rs:1254`) and `prctl(PR_SET_SECCOMP)` without TSYNC (`sandbox.rs:1110`) affect only the calling thread and its future children, so the existing script and net threads stay unconfined.

### P1 — security

#### P1-1. seccomp filter is bypassable
`crates/browser-ipc/src/sandbox.rs:1059-1102`.

- There is no `seccomp_data.arch` check. On x86_64 the x32 syscall bit, or `int 0x80` with the i386 `socket`/`socketcall` numbers, skips the `SYS_socket` comparison entirely.
- It is a denylist of `AF_INET` and `AF_INET6` only. Other families (`AF_NETLINK`, `AF_VSOCK`, `AF_ALG`, and so on) pass. Use an allowlist of `AF_UNIX`.
- `OFFSET_ARG0 = 16` reads the low word only on little-endian targets.

Landlock ABI v4 still covers TCP bind/connect, so the practical exposure is UDP (DNS exfiltration, QUIC).

#### P1-2. UDP is never restricted on Linux outside zero-network mode
Landlock does not handle UDP, and the seccomp filter is only installed when `zero_network_sockets` is set. That covers today's renderer and `cdm-host`, which calls plain `apply_renderer_sandbox` (`crates/cdm-host/src/ipc.rs:56-58`) despite its "zero-network" claim. On kernels below Landlock ABI v4, TCP is unrestricted too.

Nothing restricts connecting to existing Unix sockets such as the session D-Bus either; the ruleset sets only filesystem and TCP attributes.

#### P1-3. Container identity is renderer-asserted
`container_id`, `tab_id` and `top_level_url` arrive in every `FetchStart` and `WtOpen` (`crates/browser-ipc/src/net_ipc.rs:146`, `:172`). A compromised renderer can pick any container's policy tier, DNS cache and Alt-Svc partition. Bind the container at connection setup on the broker side.

#### P1-4. A stalled renderer can freeze the broker
`send_locked` (`crates/privacy-broker/src/net_ipc_server.rs:515-520`) does blocking socket writes under a `std::sync::Mutex`, and it is called from tokio tasks. A renderer that stops reading its socket pins runtime workers, which stalls every tab sharing that runtime.

#### P1-5. No back-pressure or cancellation
- `FetchCancel` is a no-op (`net_ipc_server.rs:247`).
- Each `FetchStart` spawns a task with no concurrency limit.
- WebTransport stream channels are unbounded (`net_ipc_server.rs:357`).
- Each connection gets its own OS thread with no cap.

#### P1-6. HTTP/1.1 and HTTP/2 response bodies are buffered unbounded
`collect().await` aggregates the whole body before the 32 MiB check runs (`crates/privacy-broker/src/h3_client.rs:771-779`). Only the 30 s request timeout bounds it. The HTTP/3 path checks incrementally and is fine.

#### P1-7. HTML filter runs on compressed bytes
`h3_client.rs:340` passes the raw body to `filter_html` without checking `Content-Encoding`. The renderer's `Accept-Encoding` is forwarded, so most real HTML arrives compressed and the filter silently no-ops. The legacy proxy guards this (`crates/privacy-broker/src/proxy.rs:1382`); the new path does not. `Content-Length` is also left stale after filtering.

#### P1-8. Non-idempotent requests are replayed
Any HTTP/3 error or timeout re-sends the same request over TCP (`h3_client.rs:286-323`), including a `POST` the server may already have processed. The H3 attempt also gets the full `request_timeout`, so the worst case is 60 s.

#### P1-9. CENC parser can hang or crash the renderer from web content
`patches/servo/servo-script/dom/media/cenc.rs`, reachable from `SourceBuffer.appendBuffer`:

- A 64-bit box size wraps `off + size` in release builds; the walker can step backwards and loop, pushing `BoxRef`s until out of memory (`:99-114`).
- A `trun` sample count of 2³² with default sample sizes pushes 4 billion ranges from a 20-byte box (`:342-376`).
- Unchecked indexing panics at `:188` (`tkhd`), `:218` (`frma`) and `:220` (`schm`) when the box body is short.
- A negative `trun` data offset is cast to a huge `usize` (`:347`).

### P1 — correctness and fake stubs

#### P1-10. Navigation API is disconnected from navigation
- `navigation.navigate()` on a same-origin URL calls `Document().set_url()` and never loads anything (`patches/servo/servo-script/dom/window/navigation.rs:412-414`). `document.URL` then disagrees with the content.
- `reload()`, `back()`, `forward()` and `traverseTo()` only move an internal index.
- Nothing outside the file references it except the getter (`window.rs:1658`), so link clicks, `pushState`, form submits and back/forward never fire `navigate` or update `entries`.

Sites that feature-detect `window.navigation` will break.

#### P1-11. Scroll-driven animations do nothing
The probe is `CSS.supports("animation-timeline", "scroll()")` (`scripts/compat_audit.py:943-947`), which passes because a Stylo pref was flipped (`servo_engine.rs`, `layout.css.scroll-driven-animations.enabled`). No layout code consumes the timeline. `ScrollTimeline` and `ViewTimeline` only feed a `currentTime` getter (`animationtimeline.rs:52-58`), which returns a bare 0–100 number.

Sites that feature-detect this will skip their JS fallback and get a time-based animation instead.

#### P1-12. SMIL mutates base DOM attributes
`patches/servo/servo-script/dom/svg/svganimationelement.rs:229-300` implements animation by calling `set_attribute` on the target every 33 ms.

- `getAttribute`, serialization and MutationObservers all see animated values.
- The original value is never restored.
- The end state always freezes, regardless of `fill`.
- The target is always the parent element; `href` / `xlink:href` are ignored.
- The `from` fallback reads the already-mutated attribute.
- Colours do not interpolate; they flip at 50%.

#### P1-13. View Transitions are a promise lifecycle only
`finished` resolves one task after `ready` (`patches/servo/servo-script/dom/document/viewtransition.rs`). No snapshots, pseudo-elements or animation. The gap doc discloses this, but it still counts as a pass.

#### P1-14. WebTransport stream handling drops data
- The sender is registered inside a spawned task (`net_ipc_server.rs:356-363`), so a `WtStreamData` sent right after `WtStreamOpen` finds no entry and is silently dropped (`:467-481`).
- `WtIncomingStream` is never emitted; `accept_bi` / `accept_uni` have no callers, so server-initiated streams never arrive.
- An error exit at `:167` skips the session cleanup at `:502-510`. The datagram pump holds the session alive until the next inbound datagram.
- A `WtOpen` that completes after disconnect inserts into a map nobody drains.
- `protocols` is always empty and never used.

### P2

#### P2-1. `cdm-host` socket hardening
`crates/cdm-host/src/ipc.rs`:

- No peer-UID check, no `0700` directory, no owner check before unlinking a stale socket (`:425-477`). `bind_net_ipc_listener` already does all three.
- One malformed frame from any client exits the daemon (`:501`).
- One open connection blocks all others; any client can send `Shutdown`.
- `network_isolated: true` is hard-coded regardless of sandbox state (`:236`).
- Sessions are shared across all clients.

#### P2-2. `AltSvcCache`
`crates/privacy-broker/src/alt_svc.rs`:

- `mark_h3_failed` inserts without checking the entry cap (`:356-387`).
- `ma=0` returns early without evicting the existing entry (`:285`).
- Entry lifetime is the maximum `ma` across endpoints, so a short-lived `h3` entry outlives its own `ma`.
- Partitioned by container but not by top-level site, so it works as a cross-site signal within a container.
- `Alt-Svc` is recorded from plaintext HTTP responses too (`h3_client.rs:327`); those entries are never used but occupy the cache.

#### P2-3. `bind_net_ipc_listener` chmods an existing parent
`crates/browser-ipc/src/net_ipc.rs:981-983` sets a user-owned parent directory to `0700` if it is looser. A misconfigured socket path directly under `$HOME` would change the home directory's mode.

#### P2-4. Renderer-supplied `Host` header is forwarded
`h3_client.rs:746` keeps a caller-provided `Host`. A compromised renderer can request an allowed URL with a different `Host` on a shared CDN IP, sidestepping the URL-based policy check.

#### P2-5. Container queries
`patches/servo/servo-layout/layout_impl.rs`:

- Style reads the previous layout's sizes and the loop is capped at two passes (`:1419`), so nested containers go stale until an unrelated reflow.
- `sync_query_container_sizes` (`:1557`) and `apply_anchor_positioning` (`:1606`) each walk the whole fragment tree on every reflow, including on pages with no containers or anchors.

#### P2-6. Anchor positioning is a post-layout fix-up
`layout_impl.rs:1606-1855` moves and resizes fragments after layout, so descendants are not re-laid-out for the new size. Anchor names are last-wins across the whole tree, and `start`/`end` ignore writing direction.

#### P2-7. `ViewTimeline` scroll container heuristic
`find_scroll_container` in `viewtimeline.rs` picks the first ancestor with `scrollHeight > clientHeight` rather than the nearest ancestor with scrollable `overflow`. It forces layout once per ancestor in the constructor.

#### P2-8. `pending_encrypted` grows without bound
`patches/servo/servo-script/dom/media/sourcebuffer.rs:117` queues every encrypted append until a key arrives. A page that never supplies one grows memory indefinitely.

#### P2-9. 16-byte IV counter differs between implementations
The renderer increments only the low 64 bits (`patches/servo/servo-script/dom/media/clearkey.rs:621`); `cdm-host` increments all 128 (`crates/cdm-host/src/clearkey.rs:511`). They disagree when the low half overflows.

#### P2-10. Trust store is `webpki-roots` only
`h3_client.rs:661` and `webtransport.rs:333`. User- or enterprise-installed CAs will not work, and there is no revocation checking.

---

## 2. Security boundary summary

- **macOS:** the Seatbelt zero-network profile is sound as written; no escape found. Worth a later look: the shared read/write Metal shader cache across containers, and `mach-lookup` access to WindowServer.
- **Linux:** the boundary is not effective (P0-1, P0-2, P1-1, P1-2).
- **SCM_RIGHTS / SHM:** framing and fd handling are careful. Lengths are checked before allocation, fds are `CLOEXEC`, a second fd is rejected, and `MSG_CTRUNC` is caught. The remaining cost is one 64 MiB read before rejection when an fd is attached to a frame kind that takes no payload.
- **DNS / SSRF:** HTTP/3, Alt-Svc alternates and WebTransport all go through `evaluate_request`, the CNAME sinkhole and the metadata-IP check, with resolved IPs pinned for the connection. Only cloud-metadata ranges are blocked; loopback and private ranges are not.
- **Container isolation:** depends on a renderer-asserted identifier (P1-3).

---

## 3. Architecture and honesty

### The network process is test-only
`start_net_ipc_server` and `SandboxOptions::zero_network()` are only called from `crates/privacy-broker/tests/http3_webtransport_ipc.rs`. `servo-host` still uses the loopback proxy port. The test's sandbox check (`:757-769`) asserts on the generated profile string; it does not activate the sandbox.

There is also no connection pooling: every request opens a new QUIC endpoint or TCP+TLS connection. That needs solving before `servo-net` is routed through it.

### `cdm-host` is unused by the renderer
No crate outside `cdm-host` references it. ClearKey decryption runs in the script process with a hand-rolled AES (`patches/servo/servo-script/dom/media/clearkey.rs:608`). Widevine `CreateSession` always returns `IncompatibleCdmInterface`.

### `docs/NETWORK_PROCESS_ARCHITECTURE.md` describes code that does not exist

| Doc claim | Actual |
| :--- | :--- |
| `Hello { protocol_version, client_pid, container_id }` | `Hello { version }` only |
| `[u32][u8 flags][bincode payload]` | `u32 len`, `u8 kind`, `u8 flags`, hand-written encoding |
| Ephemeral containers cleared on teardown | `AltSvcCache::clear_container` has no callers |
| DNS HTTPS/SVCB `h3` discovery | `lookup_https_svcb_h3` and `record_https_svcb` have no callers |
| Streaming request/response bodies | Fully buffered in both directions |
| Happy Eyeballs | Sequential: H3 first, then TCP on failure |
| "Renderers can now run with `zero_network_sockets: true`" | Not wired |

### The gap doc overstates the score
`docs/COMPATIBILITY_GAP.md` §8 says all 153 passing probes "execute real W3C/WHATWG DOM, layout, or media logic". These probes are existence checks:

| Probe | Line in `scripts/compat_audit.py` | What it tests |
| :--- | :--- | :--- |
| `css.anchor_positioning` | `:852` | `CSS.supports("anchor-name", ...)` |
| `css.view_transitions` | `:938` | `typeof document.startViewTransition` |
| `css.scroll_driven_animations` | `:943` | `CSS.supports("animation-timeline", "scroll()")` |
| `gfx2d.svg_smil` | `:1555` | `instanceof SVGAnimateElement` |
| `input.navigation_api` | `:1896` | `typeof navigation.navigate` |

"Beats Safari" compares those shims against real implementations. Scroll-driven animations is missing from §8 entirely. The audit's own bucketing (`:2915-2936`) labels four of the five (all but SMIL) as multi-quarter engine epics.

---

## 4. Upstream `servo/servo` readiness

| Patch | Status | Needed first |
| :--- | :--- | :--- |
| Dark mode `#48630` (`stylo/device/servo.rs:425-440`) | Ready | A WPT reftest |
| `WEBGL_lose_context` | Close | Check `restoreContext` semantics against the Khronos conformance tests |
| CENC / EME | Not yet | Harden and fuzz the parser; replace the hand-rolled AES with the `aes`/`ctr` crates; bound `pending_encrypted` |
| Container-query cache | Unlikely as designed | Previous-layout sizes plus a two-pass cap; upstream will want real style/layout interleaving |
| Anchor positioning | No | Post-layout fragment mutation |
| Navigation, SMIL, timelines, View Transitions | No | Shims, not implementations |

---

## 5. Fix before Pass 8C-2

1. Make Linux compile and add a Linux build to CI.
2. Apply the sandbox before Servo spawns threads (or use TSYNC for both Landlock and seccomp), add the `arch` check, and switch the filter to an `AF_UNIX` allowlist.
3. Bind container identity broker-side at connection setup.
4. Move IPC writes off the runtime, with bounded queues and a working `FetchCancel`.
5. Fix the three HTTP client bugs: unbounded buffering, filtering compressed bodies, and request replay.
6. Harden `cenc.rs` against malformed boxes and add a fuzz target.
7. Either wire Navigation and scroll-driven animations to real behaviour or stop advertising them, and re-score the audit with behavioural probes.
8. Bring `docs/NETWORK_PROCESS_ARCHITECTURE.md` and `COMPATIBILITY_GAP.md` §8 in line with the code.
