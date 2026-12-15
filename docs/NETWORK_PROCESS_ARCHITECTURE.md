# Damascus Unified Pure-Rust Network Process Architecture

> **Status:** Pass 8C-1 + Fable Security Remediation (`privacy-broker` + `browser-ipc`)  
> **License:** `AGPL-3.0-only` (first-party) / `MIT OR Apache-2.0` (third-party pure-Rust crates; zero OpenSSL/BoringSSL)

## 1. Current Wiring Status (Honest Accounting)

- **Shipped & Live-Wired:**
  - `PrivacyBroker::start_net_ipc_server` (`crates/privacy-broker/src/net_ipc_server.rs`) is started by `browser-shell` (`crates/browser-shell/src/engine_process.rs`) inside a `0700` runtime directory (`0600` socket) and propagated to `servo-host` via `--net-ipc-socket <path>` and `DAMASCUS_NET_IPC_SOCKET=<path>`.
  - `UnifiedHttpClient` (`crates/privacy-broker/src/h3_client.rs`), `WebTransportBroker` (`crates/privacy-broker/src/webtransport.rs`), `AltSvcCache` (`crates/privacy-broker/src/alt_svc.rs`), `browser_ipc::net_ipc`, and `SandboxOptions::zero_network()` (`crates/browser-ipc/src/sandbox.rs`) are implemented and verified by unit + end-to-end integration tests.
  - W3C `WebTransport` in the renderer runs over `net_ipc` to the broker's `WebTransportBroker` (Pass 8C-2A).
- **Not Yet Wired (Planned for Pass 9):**
  - `servo-net` still routes regular HTTP/HTTPS page traffic through the loopback `PrivacyBrokerProxy` TCP port; full migration of `servo-net` onto `net_ipc` (with connection pooling and streaming request/response bodies) is required before `servo-host` can enable `SandboxOptions::zero_network()` in production.

```mermaid
flowchart LR
    subgraph Renderer["Renderer Process (servo-host)"]
        IPCClient["browser_ipc::net_ipc::NetIpcConnection\n(AF_UNIX + SCM_RIGHTS SHM > 64 KiB)"]
    end

    subgraph Broker["PrivacyBroker Unified Network Process"]
        IPCServer["PrivacyBroker::start_net_ipc_server\n• 0600 socket in 0700 dir (refuses loose parent)\n• Peer UID verified (getpeereid / SO_PEERCRED)\n• Broker-bound ContainerId override\n• Bounded writer thread (cap 64, 5s timeout)\n• FetchCancel AbortHandle + concurrency caps (64)"]
        Policy["Layer 0 + Layer 1 Privacy Pipeline\n• DnsUncloaker (CNAME depth <= 8)\n• HaGeZi FST Sinkhole\n• adblock-rust + LocalCDN\n• ClearURLs + Sec-GPC/DNT\n• Cloud-Metadata SSRF Guard\n• lol_html Filter (uncompressed HTML only)"]
        AltSvc["AltSvcCache\n(ContainerId + top_level_site partitioned,\nper-endpoint TTL, ma=0 eviction, H3 cooldown)"]
        H3["UnifiedHttpClient\n• HTTP/3 (quinn + h3)\n• Sequential H3-first + idempotent-only TCP fallback\n• HTTP/2 + HTTP/1.1 (hyper + rustls)"]
        WT["WebTransportBroker\n• wtransport (QUIC + H3)\n• Bi/Uni Streams (client & server-initiated)\n• Datagrams + serverCertificateHashes"]

        IPCServer --> Policy
        Policy --> H3
        Policy --> WT
        H3 <--> AltSvc
    end

    IPCClient <== "AF_UNIX + SCM_RIGHTS SHM" ==> IPCServer
    H3 -->|"UDP/QUIC (H3) or TCP/TLS (H2/H1.1)"| Internet["Upstream Origin"]
    WT -->|"UDP/QUIC (WebTransport)"| Internet
```

---

## 2. Protocol Stack (Pure-Rust, Zero OpenSSL)

All cryptography and transport state runs on **`rustls 0.23` + `ring` + `webpki-roots`** (zero OpenSSL, zero BoringSSL, zero MITM CA; note: system/enterprise root store integration and revocation checking remain Pass 9 items):

| Layer | Crate(s) | Responsibility |
| --- | --- | --- |
| **HTTP/3 & QUIC** | `quinn 0.11` (`rustls-ring`), `h3 0.0.9`, `h3-quinn 0.0.12` | TLS 1.3 QUIC transport, `h3` ALPN framing, incremental body cap (`32 MiB`) |
| **HTTP/2 & HTTP/1.1** | `hyper 1` (`client`, `http1`, `http2`), `hyper-util`, `tokio-rustls` | TCP/TLS fallback with ALPN `h2` / `http/1.1`, origin-form URI for H1.1, incremental frame body cap (`32 MiB`) |
| **WebTransport** | `wtransport 0.7` (`ring`) | W3C WebTransport over HTTP/3: client & server-initiated bidi/uni streams, unreliable QUIC datagrams, `serverCertificateHashes` SHA-256 pinning |
| **H3 Discovery** | `privacy_broker::alt_svc` + `hickory-resolver 0.26` | RFC 7838 `Alt-Svc` parser (HTTPS-only; `clear` / `ma=0` immediate eviction; per-endpoint expiry) + optional RFC 9460 DNS `HTTPS`/`SVCB` `alpn=h3` lookup |

### Sequential H3-First with Fast-Timeout Fallback (Idempotent Methods Only)
1. On HTTPS requests, `UnifiedHttpClient` looks up `(ContainerId, top_level_site, "https", host, port)` in `AltSvcCache` (optionally querying DNS `HTTPS`/`SVCB` via `with_svcb_resolver` on cache miss).
2. If an H3 target is found (or `prefer_h3` is set) and not in cooldown, `UnifiedHttpClient` attempts QUIC/H3 with a bounded timeout (`min(h3_connect_timeout, 3s, request_timeout / 3)` for idempotent methods).
3. On H3 failure or timeout, `AltSvcCache::mark_h3_failed` records a cooldown (`120 s` default, subject to `MAX_ALT_SVC_ENTRIES = 4096`).
4. **No Non-Idempotent Replay:** Only idempotent methods (`GET`, `HEAD`, `OPTIONS`) fall back to TCP (`hyper` HTTP/2 → HTTP/1.1). Non-idempotent methods (`POST`, `PUT`, `PATCH`, `DELETE`) return the H3 error instead of replaying.
5. **Buffering Model:** Request and response bodies are currently buffered per-request in `UnifiedHttpClient` up to `max_response_body_bytes` (default `32 MiB`, enforced incrementally as each H1.1/H2/H3 frame arrives). Connection pooling across requests and end-to-end streaming bodies are tracked for Pass 9 prior to `servo-net` cutover.

---

## 3. Typed Network IPC (`browser_ipc::net_ipc`)

Defined in `crates/browser-ipc/src/net_ipc.rs`:
- **Transport:** `AF_UNIX` `SOCK_STREAM` bound at mode `0600` inside a `0700` user-owned directory. `bind_net_ipc_listener` **refuses** pre-existing directories with permissions looser than `0700` (never silently `chmod`s existing directories such as `$HOME`).
- **Peer Authentication & Handshake:** Server verifies peer UID matches `geteuid()` (`getpeereid` on macOS, `SO_PEERCRED` on Linux) before completing `Hello { version }` → `HelloAck { version }` (`NET_IPC_PROTOCOL_VERSION = 1`).
- **Framing & Bounds:** Hand-written binary framing `[u32 BE body_len][u8 kind][u8 flags][payload]`, hard-capped at `MAX_NET_IPC_FRAME_BYTES = 8 MiB`, `MAX_SHM_PAYLOAD_BYTES = 64 MiB`, `MAX_HEADER_COUNT = 256`, `MAX_CERT_HASHES = 16`.
- **Large Payload Handoff:** Payloads exceeding `DEFAULT_SHM_HANDOFF_THRESHOLD` (`64 KiB`) are transparently written into an anonymous shared-memory region (`memfd_create` on Linux; immediately-unlinked `shm_open` on macOS) and passed out-of-band via `SCM_RIGHTS`.
- **Back-Pressure & Cancellation (`net_ipc_server.rs`):**
  - Max `64` concurrent connections (`MAX_CONCURRENT_NET_IPC_CONNS`) and max `64` concurrent in-flight fetches per connection (`MAX_INFLIGHT_FETCHES_PER_CONN`).
  - Dedicated per-connection writer thread draining a bounded `mpsc::channel(64)` with a `5 s` socket write timeout so a stalled renderer never blocks Tokio runtime workers.
  - `FetchCancel { request_id }` aborts the in-flight Tokio task via its `AbortHandle`.
  - `NetIpcServerConfig::bound_container_id` allows the broker to authoritatively override renderer-supplied `container_id` values on `FetchStart` and `WtOpen`.
  - Ephemeral containers tracked on a connection are evicted from `AltSvcCache` (`clear_container`) via an RAII `ConnectionCleanupGuard` on every disconnect/error path.

---

## 4. Zero-Network-Socket Renderer Sandbox (`SandboxOptions::zero_network()`)

Defined in `crates/browser-ipc/src/sandbox.rs`:
- **Opt-In Companion Struct:** `SandboxOptions { zero_network_sockets: bool }` preserves source compatibility with existing `SandboxConfig` callers via `apply_renderer_sandbox_with_options`.
- **Fail-Closed Validation:** Rejects activation if `proxy_port` or `devtools_port` is set alongside `zero_network_sockets: true`.
- **macOS (Seatbelt SBPL):** Omits every `network-outbound`, `network-inbound`, and `network-bind` rule and appends an explicit `(deny network*)`.
- **Linux (Landlock + Thread-Synced seccomp-bpf):**
  - Creates a Landlock ABI v4+ ruleset with zero `LANDLOCK_RULE_NET_PORT` allow rules.
  - Installs a classic seccomp-bpf filter via `syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)` so enforcement applies atomically across all threads:
    1. Verifies `seccomp_data.arch` matches native `AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64` (rejecting i386 `int 0x80` / foreign ABIs).
    2. Rejects x32 ABI syscalls (`nr & 0x4000_0000 != 0`) on `x86_64`.
    3. Enforces a strict **`AF_UNIX` allowlist** on `SYS_socket` (endian-safe 64-bit `args[0]` check), denying `AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_VSOCK`, `AF_ALG`, etc. with `EACCES`.

---

## 5. Security & Privacy Invariants

1. **No Policy Bypass on H3 or WebTransport:** Both `UnifiedHttpClient` and `WebTransportBroker` invoke `PrivacyBroker::evaluate_request` before any DNS or socket call, resolve hostnames through `DnsUncloaker::resolve_for_container` + `evaluate_dns_chain` (CNAME uncloaking sinkhole) + `is_blocked_cloud_metadata_ip` (SSRF guard), and unconditionally overwrite any renderer-supplied `Host` header with the target URI's authority.
2. **Compressed HTML Safety:** `UnifiedHttpClient` skips `lol_html` filtering whenever `Content-Encoding` is present and not `identity`, and updates `Content-Length` to the exact filtered byte length when filtering runs.
3. **Container & Site Partitioning:** `AltSvcCache` is partitioned by `(ContainerId, top_level_site, scheme, host, port)` and ignores `Alt-Svc` on plaintext `http://` responses.
