# Damascus Unified Pure-Rust Network Process Architecture

> **Status:** Pass 8C — Stream 8C-Network (`privacy-broker` + `browser-ipc`)  
> **License:** `AGPL-3.0-only` (first-party) / `MIT OR Apache-2.0` (third-party pure-Rust crates; zero OpenSSL/BoringSSL)

## 1. Architectural Motivation

Prior to Pass 8C, sandboxed renderer processes (`servo-host` / `engine-host`) reached the network through a loopback HTTP/CONNECT proxy (`PrivacyBrokerProxy` on `127.0.0.1:<port>`). That required granting the renderer loopback TCP/UDP socket rules in Seatbelt/Landlock and limited Servo's `net` stack to HTTP/1.1 + HTTP/2 (no native HTTP/3 QUIC, no WebTransport).

Pass 8C introduces the **Unified Pure-Rust Network Process** inside `PrivacyBroker`, consolidating HTTP/1.1, HTTP/2, HTTP/3 (`quinn` + `h3`), and WebTransport (`wtransport`) behind a typed Unix-domain-socket IPC channel (`browser_ipc::net_ipc`). Renderers can now run with **`zero_network_sockets: true`** — zero TCP/UDP socket capabilities in the OS sandbox — while every protocol inherits the full `PrivacyBroker` privacy and SSRF pipeline.

```mermaid
flowchart LR
    subgraph Renderer["Sandboxed Renderer Process (zero_network_sockets = true)"]
        JS["DOM / Fetch / WebTransport"]
        IPCClient["browser_ipc::net_ipc::NetIpcConnection\n(pre-connected AF_UNIX FD + SHM)"]
        JS --> IPCClient
    end

    subgraph Broker["PrivacyBroker Unified Network Process"]
        IPCServer["PrivacyBroker::start_net_ipc_server\n(0600 socket in 0700 dir, peer UID verified)"]
        Policy["Layer 0 + Layer 1 Privacy Pipeline\n• DnsUncloaker (CNAME depth <= 8)\n• HaGeZi FST Sinkhole\n• adblock-rust + LocalCDN\n• ClearURLs + Sec-GPC/DNT\n• Cloud-Metadata SSRF Guard\n• lol_html Streaming Filter"]
        AltSvc["AltSvcCache\n(Container-Partitioned RFC 7838\n+ DNS HTTPS/SVCB + H3 Cooldown)"]
        H3["UnifiedHttpClient\n• HTTP/3 (quinn + h3)\n• Happy Eyeballs Fallback\n• HTTP/2 + HTTP/1.1 (hyper + rustls)"]
        WT["WebTransportBroker\n• wtransport (QUIC + H3)\n• Bi/Uni Streams + Datagrams\n• serverCertificateHashes Pinning"]

        IPCServer --> Policy
        Policy --> H3
        Policy --> WT
        H3 <--> AltSvc
    end

    IPCClient <== "AF_UNIX + SCM_RIGHTS SHM (>64 KiB)" ==> IPCServer
    H3 -->|"UDP/QUIC (H3) or TCP/TLS (H2/H1.1)"| Internet["Upstream Origin"]
    WT -->|"UDP/QUIC (WebTransport)"| Internet
```

---

## 2. Protocol Stack (Pure-Rust, Zero OpenSSL)

All cryptography and transport state runs on **`rustls 0.23` + `ring` + `webpki-roots`** (zero OpenSSL, zero BoringSSL, zero MITM CA):

| Layer | Crate(s) | Responsibility |
| --- | --- | --- |
| **HTTP/3 & QUIC** | `quinn 0.11` (`rustls-ring`), `h3 0.0.9`, `h3-quinn 0.0.12` | TLS 1.3 QUIC transport, `h3` ALPN framing, streaming request/response bodies |
| **HTTP/2 & HTTP/1.1** | `hyper 1` (`client`, `http1`, `http2`), `hyper-util`, `tokio-rustls` | Automatic fallback & plaintext/TLS TCP transport with ALPN `h2` / `http/1.1` negotiation |
| **WebTransport** | `wtransport 0.7` (`ring`) | W3C WebTransport over HTTP/3: bidirectional streams, unidirectional streams, unreliable QUIC datagrams, `serverCertificateHashes` SHA-256 pinning |
| **H3 Discovery** | `privacy_broker::alt_svc` + `hickory-resolver 0.26` | RFC 7838 `Alt-Svc` header parser (`clear`, `ma=`, `persist=1`, IPv6) + RFC 9460 DNS `HTTPS`/`SVCB` `alpn=h3` record extraction |

### Happy Eyeballs H3 ↔ H2/H1.1 Fallback & Cooldown
1. On HTTPS requests, `UnifiedHttpClient` checks `AltSvcCache::lookup_h3_endpoint` (or `prefer_h3`) for the `(ContainerId, scheme, host, port)` tuple.
2. If an H3 target is present and **not** in cooldown, `UnifiedHttpClient` attempts QUIC/H3 bounded by `h3_connect_timeout` (default `2 s`).
3. If UDP is blocked by a firewall or the QUIC handshake fails/times out, `UnifiedHttpClient` calls `AltSvcCache::mark_h3_failed` (default `120 s` cooldown) and seamlessly retries over TCP TLS (`hyper` HTTP/2 → HTTP/1.1) on the same request.
4. `AltSvcCache` is strictly partitioned by `ContainerId` so `Alt-Svc` advertisements cannot act as a cross-container tracking oracle; ephemeral containers are cleared in memory on teardown.

---

## 3. Typed Network IPC (`browser_ipc::net_ipc`)

Defined in `crates/browser-ipc/src/net_ipc.rs`:
- **Transport:** `AF_UNIX` `SOCK_STREAM` bound at mode `0600` inside a `0700` user-owned directory.
- **Peer Authentication:** Server verifies peer UID matches `geteuid()` (`getpeereid` on macOS, `SO_PEERCRED` on Linux) before completing the `Hello { protocol_version, client_pid, container_id }` → `HelloAck { protocol_version, server_pid }` handshake.
- **Framing & Bounds:** `[u32 BE length][u8 flags][bincode payload]`, hard-capped at `MAX_NET_IPC_FRAME_BYTES = 8 MiB`, `MAX_SHM_PAYLOAD_BYTES = 64 MiB`, `MAX_HEADER_COUNT = 256`, `MAX_CERT_HASHES = 16`.
- **Zero-Copy Large Payload Handoff:** Payloads exceeding `DEFAULT_SHM_HANDOFF_THRESHOLD` (`64 KiB`) are transparently written into an anonymous shared-memory region (`memfd_create` on Linux; immediately-unlinked `shm_open` on macOS) and passed out-of-band via `SCM_RIGHTS`.
- **Message Coverage:**
  - HTTP: `FetchStart`, `FetchCancel`, `ResponseHead { status, version, headers, effective_url }`, `ResponseBody`, `ResponseEnd`, `FetchBlocked`, `FetchError`.
  - WebTransport: `WtOpen`, `WtOpened`, `WtDatagram`, `WtStreamOpen`, `WtIncomingStream`, `WtStreamData`, `WtClose`, `WtError`.

---

## 4. Zero-Network-Socket Renderer Sandbox (`SandboxOptions::zero_network()`)

Defined in `crates/browser-ipc/src/sandbox.rs`:
- **Opt-In Companion Struct:** `SandboxOptions { zero_network_sockets: bool }` preserves 100% source compatibility with existing `SandboxConfig` callers while enabling zero-socket confinement via `apply_renderer_sandbox_with_options`.
- **Fail-Closed Validation:** Rejects activation if `proxy_port` or `devtools_port` is set alongside `zero_network_sockets: true`.
- **macOS (Seatbelt SBPL):** Omits every `network-outbound`, `network-inbound`, and `network-bind` rule and appends an explicit `(deny network*)`.
- **Linux (Landlock + seccomp-bpf):** Creates a Landlock ABI v4+ ruleset with zero `LANDLOCK_RULE_NET_PORT` allow rules **and** installs a classic seccomp-bpf filter denying `SYS_socket(AF_INET | AF_INET6, ..)` with `EACCES` while keeping `AF_UNIX` permitted for `net_ipc`.
- **Verification Helper:** `run_zero_network_probes` verifies loopback TCP, external TCP, TCP listen, and UDP bind all fail with `EPERM`/`EACCES`.

---

## 5. Security & Privacy Invariants

1. **No Policy Bypass on H3 or WebTransport:** Both `UnifiedHttpClient` and `WebTransportBroker` invoke `PrivacyBroker::evaluate_request` before any DNS or socket call, and resolve hostnames through `DnsUncloaker::resolve_for_container` + `evaluate_dns_chain` (CNAME uncloaking sinkhole) + `is_blocked_cloud_metadata_ip` (SSRF guard covering `169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, and IPv4-mapped IPv6).
2. **Container Partitioning:** `AltSvcCache` and `DnsUncloaker` ephemeral caches are isolated per `ContainerId`.
3. **Zero MITM:** Neither HTTP/3 nor HTTP/2/1.1 nor WebTransport installs any self-signed MITM root; test suites inject ephemeral `rcgen` certs exclusively into in-process test clients.
