//! Pass 8C-2A `net.webtransport` end-to-end tests.
//!
//! Every test drives a real `servo-host` engine whose `WebTransport` DOM objects speak
//! `browser_ipc::net_ipc` `Wt*` frames to the real `PrivacyBroker` `net_ipc` server, which
//! opens real QUIC + HTTP/3 WebTransport sessions (`wtransport`) to a real localhost server:
//! - `wt.ready`, bidirectional stream echo (default and BYOB readers), unidirectional streams
//!   in both directions, a server-initiated bidirectional stream, datagram echo and `close()`;
//! - stream aborts in both directions and a session close made by the server;
//! - the W3C `serverCertificateHashes` constraints (unknown digest, validity over 14 days,
//!   a key that is not ECDSA P-256);
//! - receive flow control: a stream the page does not read, and streams the page does not
//!   accept, are held back at the server by QUIC flow control instead of buffering in the
//!   engine, and arrive intact once the page reads;
//! - connection failures (nothing listening, a host the broker refuses) reject `ready` and
//!   `closed` with a `WebTransportError` that does not carry the broker's reason;
//! - constructor validation, and the `net.webtransport` probe of `scripts/compat_audit.py`
//!   run verbatim.

use crate::common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use browser_core::ResolvedTheme;
use common::LiveServoHarness;
use privacy_broker::{
    NetIpcServerConfig, NetIpcServerHandle, PrivacyBroker, WebTransportConfig,
    http3_code_to_webtransport, webtransport_code_to_http3,
};
use wtransport::VarInt;

const PAGE: &str = "<!doctype html><html><body>webtransport</body></html>";

/// What the test server saw, reported back to the test.
#[derive(Debug, PartialEq, Eq)]
enum ServerSaw {
    /// The bytes of a client-initiated unidirectional stream, read to its FIN.
    Uni(Vec<u8>),
    /// The client's reply on the bidirectional stream the server opened, read to its FIN.
    ReplyOnServerStream(Vec<u8>),
    /// The client reset a bidirectional stream the server was reading, with this WebTransport
    /// stream error code (decoded from the HTTP/3 error code on the wire).
    ClientReset(Option<u32>),
    /// The client reset a stream that the server had stopped reading after `hold` (see
    /// `serve_bidi`), with this code, when the server had read this many bytes of it.
    ClientResetWhileHeld { code: Option<u32>, bytes_read: u64 },
    /// A session request arrived with this `Origin` header.
    SessionOrigin(Option<String>),
    /// The client closed the session.
    SessionClosed { code: u64, reason: String },
}

/// How far the server got with the `blast:` and `many:` commands (see `serve_bidi`).
#[derive(Default)]
struct ServerProgress {
    /// Bytes of the `blast:` stream that QUIC flow control let the server write so far.
    blast_bytes_written: AtomicU64,
    /// Streams of the `many:` command the server could open, write and finish so far.
    many_streams_opened: AtomicU64,
}

/// The byte at `offset` of the `blast:` stream.
fn blast_byte(offset: u64) -> u8 {
    (offset % 251) as u8
}

struct Fixture {
    harness: LiveServoHarness,
    port: u16,
    progress: Arc<ServerProgress>,
    /// The SHA-256 digest of the server certificate, as a JS array literal.
    cert_hash_js: String,
    saw: Receiver<ServerSaw>,
    // Dropped after the engine: the net_ipc server, its socket directory, then the runtime.
    _net_ipc: NetIpcServerHandle,
    _socket_dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Fixture {
    /// [`Self::start_with_key`] with an ECDSA P-256 key, the only kind of key that
    /// `serverCertificateHashes` accepts.
    fn start(validity_days: i64) -> Self {
        Self::start_with_key(validity_days, &rcgen::PKCS_ECDSA_P256_SHA256)
    }

    /// A localhost WebTransport server with a certificate for a key of type `key_type` valid
    /// for `validity_days` days, the real `PrivacyBroker` `net_ipc` server in front of it,
    /// and an engine connected to that `net_ipc` socket through `--net-ipc-socket`.
    fn start_with_key(validity_days: i64, key_type: &'static rcgen::SignatureAlgorithm) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (saw_tx, saw) = channel();
        let progress = Arc::new(ServerProgress::default());
        let (port, cert_hash) = runtime.block_on(spawn_server(
            validity_days,
            key_type,
            saw_tx,
            Arc::clone(&progress),
        ));

        let socket_dir = tempfile::tempdir().expect("socket dir");
        // The net_ipc server refuses a socket directory that others can enter.
        std::fs::set_permissions(
            socket_dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("chmod socket dir");
        let socket_path = socket_dir.path().join("net.sock");
        let broker = Arc::new(RwLock::new(PrivacyBroker::with_default_bundled_lists()));
        let net_ipc = PrivacyBroker::start_net_ipc_server(
            broker,
            socket_path.clone(),
            runtime.handle().clone(),
            NetIpcServerConfig {
                // Keeps the test of a server that never answers short.
                webtransport: WebTransportConfig {
                    connect_timeout: Duration::from_secs(2),
                    ..WebTransportConfig::default()
                },
                ..NetIpcServerConfig::default()
            },
        )
        .expect("start net_ipc server");

        let harness = LiveServoHarness::start_with_args(
            PAGE,
            ResolvedTheme::Light,
            &["--net-ipc-socket", socket_path.to_str().expect("utf-8 socket path")],
        );
        let cert_hash_js = format!(
            "[{}]",
            cert_hash
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        Self {
            harness,
            port,
            progress,
            cert_hash_js,
            saw,
            _net_ipc: net_ipc,
            _socket_dir: socket_dir,
            _runtime: runtime,
        }
    }

    /// Evaluate an async JS function body. `URL` and `HASH` name the server and the digest
    /// of its certificate, and `connect()` opens a session pinned to that certificate.
    fn eval(&self, request_id: u64, body: &str) -> serde_json::Value {
        let script = format!(
            r#"(async () => {{
              const URL = "https://127.0.0.1:{port}/wt";
              const HASH = new Uint8Array({hash});
              const enc = new TextEncoder();
              const dec = new TextDecoder();
              const connect = () => new WebTransport(URL, {{
                serverCertificateHashes: [{{ algorithm: "sha-256", value: HASH }}]
              }});
              const readAll = async (readable) => {{
                const reader = readable.getReader();
                const bytes = [];
                for (;;) {{
                  const {{ value, done }} = await reader.read();
                  if (done) break;
                  bytes.push(...value);
                }}
                return dec.decode(new Uint8Array(bytes));
              }};
              const describe = (e) => e && ({{
                isWebTransportError: e instanceof WebTransportError,
                name: e.name,
                message: e.message,
                source: e.source,
                code: e.streamErrorCode === undefined ? "n/a" : e.streamErrorCode,
              }});
              try {{
                {body}
              }} catch (e) {{
                return {{ threw: String(e), stack: String(e && e.stack) }};
              }}
            }})()"#,
            port = self.port,
            hash = self.cert_hash_js,
        );
        self.harness.eval_js(request_id, &script, true)
    }

    fn expect_server_saw(&self, wanted: ServerSaw) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut others = Vec::new();
        while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
            match self.saw.recv_timeout(left) {
                Ok(saw) if saw == wanted => return,
                Ok(saw) => others.push(saw),
                Err(_) => break,
            }
        }
        panic!("the server never saw {wanted:?}; it saw {others:?}");
    }
}

/// Spawns the WebTransport server and returns its port and its certificate's SHA-256 digest.
///
/// Per session the server: echoes datagrams with an `echo:` prefix; opens one bidirectional
/// stream, writes `server-hello` and reports the client's reply; answers each client
/// bidirectional stream (`bi-echo:` + data, or a command, see `serve_bidi`); and answers each
/// client unidirectional stream with a unidirectional stream of its own (`uni-ack:` + data),
/// except that it stops a stream starting with `stop-me` with code 9.
async fn spawn_server(
    validity_days: i64,
    key_type: &'static rcgen::SignatureAlgorithm,
    saw: Sender<ServerSaw>,
    progress: Arc<ServerProgress>,
) -> (u16, [u8; 32]) {
    // The key type is always named: the default of `rcgen` depends on its crypto backend
    // (P-384 with aws-lc-rs), and `serverCertificateHashes` requires ECDSA P-256.
    let key = rcgen::KeyPair::generate_for(key_type).expect("generate key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("certificate params");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = params.not_before + time::Duration::days(validity_days);
    let cert = params.self_signed(&key).expect("self-signed certificate");

    let certificate =
        wtransport::tls::Certificate::from_der(cert.der().to_vec()).expect("wtransport cert");
    let cert_hash: [u8; 32] = *certificate.hash().as_ref();
    let identity = wtransport::Identity::new(
        wtransport::tls::CertificateChain::single(certificate),
        wtransport::tls::PrivateKey::from_der_pkcs8(key.serialize_der()),
    );
    let config = wtransport::ServerConfig::builder()
        .with_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .with_identity(identity)
        .build();
    let endpoint = wtransport::Endpoint::server(config).expect("bind wtransport server");
    let port = endpoint.local_addr().expect("server address").port();

    tokio::spawn(async move {
        loop {
            let incoming = endpoint.accept().await;
            let saw = saw.clone();
            let progress = Arc::clone(&progress);
            tokio::spawn(async move {
                let Ok(request) = incoming.await else {
                    return;
                };
                let _ = saw.send(ServerSaw::SessionOrigin(request.origin().map(str::to_owned)));
                let Ok(connection) = request.accept().await else {
                    return;
                };
                serve_session(Arc::new(connection), saw, progress).await;
            });
        }
    });
    (port, cert_hash)
}

async fn serve_session(
    connection: Arc<wtransport::Connection>,
    saw: Sender<ServerSaw>,
    progress: Arc<ServerProgress>,
) {
    // Datagram echo.
    let datagrams = Arc::clone(&connection);
    tokio::spawn(async move {
        while let Ok(datagram) = datagrams.receive_datagram().await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&datagram.payload());
            let _ = datagrams.send_datagram(&reply);
        }
    });

    // A server-initiated bidirectional stream.
    let opener = Arc::clone(&connection);
    let opener_saw = saw.clone();
    tokio::spawn(async move {
        let Ok(opening) = opener.open_bi().await else {
            return;
        };
        let Ok((mut send, mut recv)) = opening.await else {
            return;
        };
        if send.write_all(b"server-hello").await.is_err() {
            return;
        }
        let mut reply = Vec::new();
        if read_to_end(&mut recv, &mut reply).await.is_ok() {
            let _ = opener_saw.send(ServerSaw::ReplyOnServerStream(reply));
        }
        let _ = send.finish().await;
    });

    // Client-initiated bidirectional streams.
    let bidi = Arc::clone(&connection);
    let bidi_saw = saw.clone();
    tokio::spawn(async move {
        while let Ok((send, recv)) = bidi.accept_bi().await {
            tokio::spawn(serve_bidi(
                Arc::clone(&bidi),
                send,
                recv,
                bidi_saw.clone(),
                Arc::clone(&progress),
            ));
        }
    });

    // Client-initiated unidirectional streams.
    let uni = Arc::clone(&connection);
    let uni_saw = saw.clone();
    tokio::spawn(async move {
        while let Ok(mut recv) = uni.accept_uni().await {
            let uni = Arc::clone(&uni);
            let saw = uni_saw.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 7];
                if recv.read_exact(&mut head).await.is_err() {
                    return;
                }
                if &head == b"stop-me" {
                    // STOP_SENDING: the client's writable must fail with this code.
                    return recv.stop(webtransport_code_to_http3(9));
                }
                let mut data = head.to_vec();
                if read_to_end(&mut recv, &mut data).await.is_err() {
                    return;
                }
                let _ = saw.send(ServerSaw::Uni(data.clone()));
                let Ok(opening) = uni.open_uni().await else {
                    return;
                };
                let Ok(mut send) = opening.await else {
                    return;
                };
                let mut reply = b"uni-ack:".to_vec();
                reply.extend_from_slice(&data);
                let _ = send.write_all(&reply).await;
                let _ = send.finish().await;
            });
        }
    });

    // Report how the session ends when the client ends it.
    if let wtransport::error::ConnectionError::ApplicationClosed(close) = connection.closed().await
    {
        let _ = saw.send(ServerSaw::SessionClosed {
            code: close.code().into_inner(),
            reason: String::from_utf8_lossy(close.reason()).into_owned(),
        });
    }
}

/// Answers one client bidirectional stream. The data up to FIN is echoed with a `bi-echo:`
/// prefix, unless it is one of the commands:
/// - `reset-me`: reset the sending half with code 7;
/// - `close-session`: close the whole session with code 42 and reason `bye`;
/// - `blast:<n>`: open a unidirectional stream and write `n` bytes (`blast_byte`) to it as
/// - `hold`: stop reading the stream for four seconds, then report how it ended;
///   fast as flow control allows, counting them in `ServerProgress::blast_bytes_written`;
/// - `many:<n>`: open `n` unidirectional streams one after the other, write `s<index>` to
///   each and finish it, counting them in `ServerProgress::many_streams_opened`.
///
/// A stream the client resets instead of finishing is reported with its code.
async fn serve_bidi(
    connection: Arc<wtransport::Connection>,
    mut send: wtransport::SendStream,
    mut recv: wtransport::RecvStream,
    saw: Sender<ServerSaw>,
    progress: Arc<ServerProgress>,
) {
    let mut data = Vec::new();
    let mut first = [0u8; 4096];
    match recv.read(&mut first).await {
        Ok(Some(n)) => data.extend_from_slice(&first[..n]),
        Ok(None) => {}
        Err(wtransport::error::StreamReadError::Reset(code)) => {
            let _ = saw.send(ServerSaw::ClientReset(http3_code_to_webtransport(code)));
            return;
        }
        Err(_) => return,
    }
    if data == b"hold" {
        // Stop reading, so that flow control blocks the client, and see how the stream ends.
        // A reset discards what was not read; had the client's reset waited behind its
        // blocked data, all of that data would be read here first.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let mut bytes_read = data.len() as u64;
        let code = loop {
            match recv.read(&mut first).await {
                Ok(Some(n)) => bytes_read += n as u64,
                Ok(None) => return,
                Err(wtransport::error::StreamReadError::Reset(code)) => break code,
                Err(_) => return,
            }
        };
        let _ = saw.send(ServerSaw::ClientResetWhileHeld {
            code: http3_code_to_webtransport(code),
            bytes_read,
        });
        return;
    }
    match read_to_end(&mut recv, &mut data).await {
        Ok(()) => {}
        Err(wtransport::error::StreamReadError::Reset(code)) => {
            let _ = saw.send(ServerSaw::ClientReset(http3_code_to_webtransport(code)));
            return;
        }
        Err(_) => return,
    }
    match data.as_slice() {
        b"reset-me" => {
            let _ = send.reset(webtransport_code_to_http3(7));
        }
        b"close-session" => connection.close(VarInt::from_u32(42), b"bye"),
        command if command.starts_with(b"blast:") => {
            let total: u64 = parse_count(&command[6..]);
            let _ = send.finish().await;
            let Ok(opening) = connection.open_uni().await else {
                return;
            };
            let Ok(mut blast) = opening.await else {
                return;
            };
            let mut offset = 0u64;
            while offset < total {
                let len = (total - offset).min(16 * 1024);
                let chunk: Vec<u8> = (offset..offset + len).map(blast_byte).collect();
                if blast.write_all(&chunk).await.is_err() {
                    return;
                }
                offset += len;
                progress.blast_bytes_written.store(offset, Ordering::SeqCst);
            }
            let _ = blast.finish().await;
        }
        command if command.starts_with(b"many:") => {
            let total: u64 = parse_count(&command[5..]);
            let _ = send.finish().await;
            for index in 0..total {
                let Ok(opening) = connection.open_uni().await else {
                    return;
                };
                let Ok(mut stream) = opening.await else {
                    return;
                };
                if stream.write_all(format!("s{index}").as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.finish().await;
                progress.many_streams_opened.store(index + 1, Ordering::SeqCst);
            }
        }
        _ => {
            let mut reply = b"bi-echo:".to_vec();
            reply.extend_from_slice(&data);
            let _ = send.write_all(&reply).await;
            let _ = send.finish().await;
        }
    }
}

fn parse_count(digits: &[u8]) -> u64 {
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .expect("a decimal count")
}

async fn read_to_end(
    recv: &mut wtransport::RecvStream,
    out: &mut Vec<u8>,
) -> Result<(), wtransport::error::StreamReadError> {
    let mut buf = [0u8; 4096];
    while let Some(n) = recv.read(&mut buf).await? {
        out.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

#[test]
fn webtransport_ready_streams_incoming_streams_datagrams_and_close_end_to_end() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        const out = { reliabilityBefore: wt.reliability, maxDatagramSizeBefore: wt.datagrams.maxDatagramSize };
        await wt.ready;
        out.ready = true;
        out.reliability = wt.reliability;
        out.maxDatagramSize = wt.datagrams.maxDatagramSize;

        // Bidirectional stream echo, written in two chunks and read to FIN.
        const bidi = await wt.createBidirectionalStream();
        out.bidiTypes = bidi instanceof WebTransportBidirectionalStream
          && bidi.readable instanceof WebTransportReceiveStream && bidi.readable instanceof ReadableStream
          && bidi.writable instanceof WebTransportSendStream && bidi.writable instanceof WritableStream;
        const writer = bidi.writable.getWriter();
        await writer.write(enc.encode("hello "));
        await writer.write(enc.encode("quic").buffer);
        await writer.close();
        out.bidiEcho = await readAll(bidi.readable);

        // The receive stream is a byte stream: read a second echo with a BYOB reader.
        const bidi2 = await wt.createBidirectionalStream();
        const writer2 = bidi2.writable.getWriter();
        await writer2.write(enc.encode("byob"));
        await writer2.close();
        const byob = bidi2.readable.getReader({ mode: "byob" });
        let byobText = "";
        for (;;) {
          const { value, done } = await byob.read(new Uint8Array(5));
          if (value) byobText += dec.decode(value, { stream: true });
          if (done) break;
        }
        out.byobEcho = byobText;

        // Unidirectional stream to the server; the server answers on one of its own.
        const uni = await wt.createUnidirectionalStream();
        out.uniTypes = uni instanceof WebTransportSendStream && uni instanceof WritableStream;
        const uniWriter = uni.getWriter();
        await uniWriter.write(enc.encode("one-way"));
        await uniWriter.close();
        const incomingUniReader = wt.incomingUnidirectionalStreams.getReader();
        const incomingUni = await incomingUniReader.read();
        out.incomingUniTypes = incomingUni.value instanceof WebTransportReceiveStream;
        out.uniAck = await readAll(incomingUni.value);

        // The bidirectional stream the server opened.
        const incomingBidi = await wt.incomingBidirectionalStreams.getReader().read();
        const serverStream = incomingBidi.value;
        out.incomingBidiTypes = serverStream instanceof WebTransportBidirectionalStream;
        const serverReader = serverStream.readable.getReader();
        out.serverHello = dec.decode((await serverReader.read()).value);
        const serverWriter = serverStream.writable.getWriter();
        await serverWriter.write(enc.encode("client-reply"));
        await serverWriter.close();
        out.serverStreamDone = (await serverReader.read()).done;

        // Datagram echo. Datagrams are unreliable, so resend until an echo arrives.
        const datagramsWritable = wt.datagrams.createWritable();
        out.datagramTypes = datagramsWritable instanceof WebTransportDatagramsWritable
          && datagramsWritable instanceof WritableStream
          && wt.datagrams.createWritable() !== datagramsWritable;
        const datagramWriter = datagramsWritable.getWriter();
        const datagramReader = wt.datagrams.readable.getReader();
        let echoed = null;
        const echo = datagramReader.read().then((r) => { echoed = r.value; });
        for (let i = 0; i < 50 && echoed === null; i++) {
          await datagramWriter.write(enc.encode("ping"));
          await Promise.race([echo, new Promise((resolve) => setTimeout(resolve, 100))]);
        }
        out.datagramIsBytes = echoed instanceof Uint8Array;
        out.datagramEcho = echoed && dec.decode(echoed);
        // A datagram over the maximum size is dropped, not an error.
        out.oversized = await datagramWriter.write(new Uint8Array(wt.datagrams.maxDatagramSize + 1))
          .then(() => "resolved", (e) => String(e));

        wt.close({ closeCode: 7, reason: "done" });
        const info = await wt.closed;
        out.closeInfo = { closeCode: info.closeCode, reason: info.reason };
        out.afterClose = await wt.createBidirectionalStream().then(() => "resolved", (e) => e.name);
        try { wt.datagrams.createWritable(); out.writableAfterClose = "created"; } catch (e) { out.writableAfterClose = e.name; }
        out.datagramWriteAfterClose = await datagramWriter.write(enc.encode("late")).then(() => "resolved", (e) => e.name);
        out.incomingClosed = (await incomingUniReader.read().catch((e) => ({ done: String(e) }))).done;
        return out;
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["reliabilityBefore"], "pending", "{res}");
    assert_eq!(res["maxDatagramSizeBefore"], 0, "{res}");
    assert_eq!(res["ready"], true, "{res}");
    assert_eq!(res["reliability"], "supports-unreliable", "{res}");
    assert!(res["maxDatagramSize"].as_u64().unwrap_or(0) >= 1000, "{res}");
    assert_eq!(res["bidiTypes"], true, "{res}");
    assert_eq!(res["bidiEcho"], "bi-echo:hello quic", "{res}");
    assert_eq!(res["byobEcho"], "bi-echo:byob", "{res}");
    assert_eq!(res["uniTypes"], true, "{res}");
    assert_eq!(res["incomingUniTypes"], true, "{res}");
    assert_eq!(res["uniAck"], "uni-ack:one-way", "{res}");
    assert_eq!(res["incomingBidiTypes"], true, "{res}");
    assert_eq!(res["serverHello"], "server-hello", "{res}");
    assert_eq!(res["serverStreamDone"], true, "{res}");
    assert_eq!(res["datagramTypes"], true, "{res}");
    assert_eq!(res["writableAfterClose"], "InvalidStateError", "{res}");
    assert_eq!(res["datagramWriteAfterClose"], "AbortError", "{res}");
    assert_eq!(res["datagramIsBytes"], true, "{res}");
    assert_eq!(res["datagramEcho"], "echo:ping", "{res}");
    assert_eq!(res["oversized"], "resolved", "{res}");
    assert_eq!(res["closeInfo"]["closeCode"], 7, "{res}");
    assert_eq!(res["closeInfo"]["reason"], "done", "{res}");
    assert_eq!(res["afterClose"], "InvalidStateError", "{res}");
    assert_eq!(res["incomingClosed"], true, "{res}");

    // The server really received what the page sent, and the page's close code and reason.
    fixture.expect_server_saw(ServerSaw::Uni(b"one-way".to_vec()));
    fixture.expect_server_saw(ServerSaw::ReplyOnServerStream(b"client-reply".to_vec()));
    fixture.expect_server_saw(ServerSaw::SessionClosed {
        code: 7,
        reason: "done".to_owned(),
    });
}

#[test]
fn webtransport_session_request_carries_the_pages_origin() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        await wt.ready;
        wt.close();
        return { origin: location.origin };
        "#,
    );
    let origin = res["origin"].as_str().expect("the page's origin").to_owned();
    assert!(origin.starts_with("http://127.0.0.1:"), "{origin}");
    // The server sees exactly the origin the page has, as the Origin header.
    fixture.expect_server_saw(ServerSaw::SessionOrigin(Some(origin)));
}

#[test]
fn webtransport_stream_aborts_and_server_close_surface_as_webtransport_errors() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        await wt.ready;
        const out = {};

        // The server resets its sending half with code 7.
        const resetStream = await wt.createBidirectionalStream();
        const resetWriter = resetStream.writable.getWriter();
        await resetWriter.write(enc.encode("reset-me"));
        await resetWriter.close();
        out.peerReset = describe(await resetStream.readable.getReader().read().then(() => null, (e) => e));

        // The server stops reading with code 9: the writable side fails with that code.
        const stopped = await wt.createUnidirectionalStream();
        const stoppedWriter = stopped.getWriter();
        await stoppedWriter.write(enc.encode("stop-me"));
        out.peerStop = describe(await stoppedWriter.closed.then(() => null, (e) => e));

        // abort() with a WebTransportError sends RESET_STREAM with its streamErrorCode.
        const aborted = await wt.createBidirectionalStream();
        const abortedWriter = aborted.writable.getWriter();
        await abortedWriter.write(enc.encode("partial"));
        await abortedWriter.abort(new WebTransportError("give up", { streamErrorCode: 5 }));
        out.writeAfterAbort = await abortedWriter.write(enc.encode("x")).then(() => "resolved", () => "rejected");

        // cancel() on a receive stream is accepted, and the session stays usable.
        const cancelled = await wt.createBidirectionalStream();
        await cancelled.readable.cancel(new WebTransportError("not interested", { streamErrorCode: 6 }));
        const still = await wt.createBidirectionalStream();
        const stillWriter = still.writable.getWriter();
        await stillWriter.write(enc.encode("alive"));
        await stillWriter.close();
        out.stillEcho = await readAll(still.readable);

        // datagramsReadableType "bytes": the datagrams are read with a BYOB reader.
        const byteWt = new WebTransport(URL, {
          datagramsReadableType: "bytes",
          serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }],
        });
        await byteWt.ready;
        const byobReader = byteWt.datagrams.readable.getReader({ mode: "byob" });
        const byteWriter = byteWt.datagrams.createWritable().getWriter();
        let byobEcho = null;
        const byobRead = byobReader.read(new Uint8Array(2048)).then((r) => { byobEcho = r.value; });
        for (let i = 0; i < 50 && byobEcho === null; i++) {
          await byteWriter.write(enc.encode("bytes"));
          await Promise.race([byobRead, new Promise((resolve) => setTimeout(resolve, 100))]);
        }
        out.byobDatagram = byobEcho && dec.decode(byobEcho);
        byteWt.close();

        // The server closes the session with code 42 and reason "bye".
        const open = await wt.createBidirectionalStream();
        const closer = await wt.createBidirectionalStream();
        const closerWriter = closer.writable.getWriter();
        await closerWriter.write(enc.encode("close-session"));
        // The server closes the session as soon as it has the FIN, which can be before the
        // close of the stream is reported done: that close may be rejected with the session.
        closerWriter.close().catch(() => {});
        const info = await wt.closed;
        out.closeInfo = { closeCode: info.closeCode, reason: info.reason };
        out.openStreamAfterClose = describe(await open.readable.getReader().read().then(() => null, (e) => e));
        out.datagramsClosed = (await wt.datagrams.readable.getReader().read()).done;
        return out;
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["peerReset"]["isWebTransportError"], true, "{res}");
    assert_eq!(res["peerReset"]["source"], "stream", "{res}");
    assert_eq!(res["peerReset"]["code"], 7, "{res}");
    assert_eq!(res["peerStop"]["isWebTransportError"], true, "{res}");
    assert_eq!(res["peerStop"]["source"], "stream", "{res}");
    assert_eq!(res["peerStop"]["code"], 9, "{res}");
    assert_eq!(res["writeAfterAbort"], "rejected", "{res}");
    assert_eq!(res["stillEcho"], "bi-echo:alive", "{res}");
    assert_eq!(res["byobDatagram"], "echo:bytes", "{res}");
    assert_eq!(res["closeInfo"]["closeCode"], 42, "{res}");
    assert_eq!(res["closeInfo"]["reason"], "bye", "{res}");
    assert_eq!(res["openStreamAfterClose"]["isWebTransportError"], true, "{res}");
    assert_eq!(res["openStreamAfterClose"]["source"], "session", "{res}");
    assert_eq!(res["datagramsClosed"], true, "{res}");

    // The page's abort() reached the server as RESET_STREAM with the page's code.
    fixture.expect_server_saw(ServerSaw::ClientReset(Some(5)));
}

#[test]
fn webtransport_server_certificate_hashes_are_enforced() {
    // A valid pinned certificate (10 days): a wrong digest, a digest of the wrong length and
    // an unknown algorithm must all fail instead of falling back to the Web PKI, and no
    // digest at all must fail too, because the certificate is self-signed.
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const attempt = async (options) => {
          const wt = new WebTransport(URL, options);
          const ready = await wt.ready.then(() => "connected", (e) => describe(e));
          // An established session only ends when it is closed.
          if (ready === "connected") wt.close();
          const closed = await wt.closed.then(() => "closed", (e) => describe(e));
          return { ready, closed };
        };
        const wrong = HASH.slice();
        wrong[0] ^= 0xff;
        return {
          pinned: await attempt({ serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }] }),
          pinnedAmongOthers: await attempt({ serverCertificateHashes: [
            { algorithm: "sha-256", value: wrong },
            { algorithm: "SHA-256", value: HASH.buffer },
          ] }),
          wrongDigest: await attempt({ serverCertificateHashes: [{ algorithm: "sha-256", value: wrong }] }),
          shortDigest: await attempt({ serverCertificateHashes: [{ algorithm: "sha-256", value: HASH.slice(0, 16) }] }),
          unknownAlgorithm: await attempt({ serverCertificateHashes: [{ algorithm: "sha-512", value: HASH }] }),
          noHashes: await attempt({}),
        };
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    for case in ["pinned", "pinnedAmongOthers"] {
        assert_eq!(res[case]["ready"], "connected", "{case}: {res}");
        assert_eq!(res[case]["closed"], "closed", "{case}: {res}");
    }
    for case in ["wrongDigest", "shortDigest", "unknownAlgorithm", "noHashes"] {
        for promise in ["ready", "closed"] {
            assert_eq!(
                res[case][promise]["isWebTransportError"], true,
                "{case}.{promise} must reject with a WebTransportError: {res}"
            );
            assert_eq!(res[case][promise]["source"], "session", "{case}.{promise}: {res}");
        }
    }
}

#[test]
fn webtransport_rejects_pinned_certificate_valid_for_more_than_14_days() {
    // The digest is right, but the certificate is valid for 15 days: the W3C custom
    // certificate requirements cap the validity period at two weeks.
    let fixture = Fixture::start(15);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        return {
          ready: await wt.ready.then(() => "connected", (e) => describe(e)),
          closed: await wt.closed.then(() => "closed", (e) => describe(e)),
        };
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["ready"]["isWebTransportError"], true, "{res}");
    assert_eq!(res["ready"]["source"], "session", "{res}");
    assert_eq!(res["closed"]["isWebTransportError"], true, "{res}");
}

#[test]
fn webtransport_rejects_pinned_certificate_whose_key_is_not_ecdsa_p256() {
    // The digest is right and the validity is short, but the key is ECDSA P-384: the W3C
    // custom certificate requirements only allow ECDSA with the secp256r1 (P-256) group.
    let fixture = Fixture::start_with_key(10, &rcgen::PKCS_ECDSA_P384_SHA384);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        return {
          ready: await wt.ready.then(() => "connected", (e) => describe(e)),
          closed: await wt.closed.then(() => "closed", (e) => describe(e)),
        };
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["ready"]["isWebTransportError"], true, "{res}");
    assert_eq!(res["ready"]["source"], "session", "{res}");
    assert_eq!(res["closed"]["isWebTransportError"], true, "{res}");
}

/// Waits for `counter` to stop changing and returns the value it settled at.
fn settled(counter: &AtomicU64) -> u64 {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut last = counter.load(Ordering::SeqCst);
    loop {
        std::thread::sleep(Duration::from_millis(750));
        let now = counter.load(Ordering::SeqCst);
        if now == last {
            return now;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the server never stopped making progress (at {now})"
        );
        last = now;
    }
}

#[test]
fn webtransport_unread_stream_is_held_back_by_flow_control_and_arrives_intact() {
    const TOTAL: u64 = 16 * 1024 * 1024;
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        &r#"
        const wt = connect();
        await wt.ready;
        const command = await wt.createBidirectionalStream();
        const writer = command.writable.getWriter();
        await writer.write(enc.encode("blast:__TOTAL__"));
        await writer.close();
        // Take the stream, but do not read it.
        const stream = (await wt.incomingUnidirectionalStreams.getReader().read()).value;
        window.blast = { wt, stream };
        return { isReceiveStream: stream instanceof WebTransportReceiveStream };
        "#
        .replace("__TOTAL__", &TOTAL.to_string()),
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["isReceiveStream"], true, "{res}");

    // Nobody reads: the server must stall, far short of the whole stream. What it could
    // write is the engine's receive window plus what QUIC buffers on both ends.
    let stalled_at = settled(&fixture.progress.blast_bytes_written);
    eprintln!("unread stream: the server stalled after writing {stalled_at} of {TOTAL} bytes");
    assert!(
        stalled_at >= u64::from(browser_ipc::net_ipc::WT_STREAM_RECEIVE_WINDOW_BYTES),
        "the server wrote only {stalled_at} bytes"
    );
    assert!(
        stalled_at <= 4 * 1024 * 1024,
        "an unread stream was not held back: the server wrote {stalled_at} of {TOTAL} bytes"
    );
    // The page still does not read, and nothing moves.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        fixture.progress.blast_bytes_written.load(Ordering::SeqCst),
        stalled_at
    );

    // Reading releases the stream, and every byte arrives in order.
    let res = fixture.eval(
        2,
        r#"
        const reader = window.blast.stream.getReader();
        let total = 0;
        let firstBadOffset = -1;
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          for (let i = 0; i < value.length; i++) {
            if (value[i] !== (total + i) % 251 && firstBadOffset < 0) firstBadOffset = total + i;
          }
          total += value.length;
        }
        window.blast.wt.close();
        return { total, firstBadOffset };
        "#,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["total"], TOTAL, "{res}");
    assert_eq!(res["firstBadOffset"], -1, "{res}");
    assert_eq!(
        fixture.progress.blast_bytes_written.load(Ordering::SeqCst),
        TOTAL
    );
}

#[test]
fn webtransport_unaccepted_incoming_streams_are_held_back_and_all_arrive() {
    const TOTAL: u64 = 600;
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        &r#"
        const wt = connect();
        await wt.ready;
        const command = await wt.createBidirectionalStream();
        const writer = command.writable.getWriter();
        await writer.write(enc.encode("many:__TOTAL__"));
        await writer.close();
        // Do not take any stream out of incomingUnidirectionalStreams.
        window.many = { wt };
        return { ok: true };
        "#
        .replace("__TOTAL__", &TOTAL.to_string()),
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");

    // Nobody accepts: the engine takes a bounded number of streams, and QUIC's stream limit
    // stops the server from opening the rest.
    let stalled_at = settled(&fixture.progress.many_streams_opened);
    eprintln!("unaccepted streams: the server stalled after opening {stalled_at} of {TOTAL}");
    assert!(
        stalled_at >= u64::from(browser_ipc::net_ipc::WT_INCOMING_STREAM_WINDOW),
        "the server opened only {stalled_at} streams"
    );
    assert!(
        stalled_at <= 300,
        "unaccepted streams were not held back: the server opened {stalled_at} of {TOTAL}"
    );

    // Accepting releases them: every stream arrives exactly once with its data. (QUIC does
    // not order the arrival of different streams.)
    let res = fixture.eval(
        2,
        &r#"
        const incoming = window.many.wt.incomingUnidirectionalStreams.getReader();
        let count = 0;
        const seen = new Set();
        while (count < __TOTAL__) {
          const { value, done } = await incoming.read();
          if (done) break;
          seen.add(await readAll(value));
          count++;
        }
        let missing = 0;
        for (let i = 0; i < __TOTAL__; i++) if (!seen.has("s" + i)) missing++;
        window.many.wt.close();
        return { count, distinct: seen.size, missing };
        "#
        .replace("__TOTAL__", &TOTAL.to_string()),
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["count"], TOTAL, "{res}");
    assert_eq!(res["distinct"], TOTAL, "{res}");
    assert_eq!(res["missing"], 0, "{res}");
    assert_eq!(
        fixture.progress.many_streams_opened.load(Ordering::SeqCst),
        TOTAL
    );
}

#[test]
fn webtransport_write_to_a_stream_the_peer_does_not_read_stays_pending_and_abort_resets_it() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        await wt.ready;
        const out = {};
        const after = (ms, value) => new Promise((resolve) => setTimeout(() => resolve(value), ms));

        const held = await wt.createBidirectionalStream();
        const writer = held.writable.getWriter();
        await writer.write(enc.encode("hold"));

        // The server does not read: once the flow control windows are full a write stays
        // pending. That pending promise is the stream's backpressure.
        const chunk = new Uint8Array(1024 * 1024);
        let pending = null;
        out.completedWrites = 0;
        for (let i = 0; i < 32; i++) {
          const write = writer.write(chunk).then(() => "written", (e) => e);
          if (await Promise.race([write, after(1500, "pending")]) === "pending") {
            pending = write;
            break;
          }
          out.completedWrites++;
        }
        out.blocked = pending !== null;

        // The blocked stream holds up nothing else of the session: a datagram and another
        // stream both make the round trip.
        const datagramWriter = wt.datagrams.createWritable().getWriter();
        const datagramReader = wt.datagrams.readable.getReader();
        await datagramWriter.write(enc.encode("ping"));
        out.datagram = dec.decode((await Promise.race([datagramReader.read(), after(5000, {})])).value);
        const other = await wt.createBidirectionalStream();
        const otherWriter = other.writable.getWriter();
        await otherWriter.write(enc.encode("meanwhile"));
        await otherWriter.close();
        out.otherStream = await Promise.race([readAll(other.readable), after(5000, "stuck")]);

        // abort() does not wait for the blocked write: it rejects it and resets the stream.
        const reason = new WebTransportError("give up", { streamErrorCode: 11 });
        out.abort = await Promise.race([
          writer.abort(reason).then(() => "resolved", (e) => "rejected: " + e),
          after(3000, "stuck"),
        ]);
        const outcome = await Promise.race([pending, after(3000, "stuck")]);
        out.pendingWriteRejectedWithReason = outcome === reason;
        wt.close();
        return out;
        "#,
    );
    assert_eq!(res["threw"], serde_json::Value::Null, "{res}");
    assert_eq!(res["blocked"], true, "{res}");
    assert_eq!(res["datagram"], "echo:ping", "{res}");
    assert_eq!(res["otherStream"], "bi-echo:meanwhile", "{res}");
    assert_eq!(res["abort"], "resolved", "{res}");
    assert_eq!(res["pendingWriteRejectedWithReason"], true, "{res}");

    // The server gets the reset with the page's code while it still is not reading, having
    // read nothing but the first write.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .expect("the server never saw the stream reset");
        if let ServerSaw::ClientResetWhileHeld { code, bytes_read } = fixture
            .saw
            .recv_timeout(left)
            .expect("the server never saw the stream reset")
        {
            assert_eq!(code, Some(11));
            assert!(
                bytes_read < 1024 * 1024,
                "the reset waited behind {bytes_read} bytes of blocked data"
            );
            break;
        }
    }
}

#[test]
fn webtransport_empty_write_completes_and_does_not_hold_up_the_stream() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        await wt.ready;
        const out = {};
        const after = (ms, value) => new Promise((resolve) => setTimeout(() => resolve(value), ms));
        const settle = (promise) => Promise.race([promise.then(() => "resolved", (e) => "rejected: " + e), after(3000, "stuck")]);

        const stream = await wt.createBidirectionalStream();
        const writer = stream.writable.getWriter();
        out.empty = await settle(writer.write(new Uint8Array(0)));
        out.data = await settle(writer.write(enc.encode("after-empty")));
        out.emptyAgain = await settle(writer.write(new ArrayBuffer(0)));
        out.close = await settle(writer.close());
        out.echo = await Promise.race([readAll(stream.readable), after(3000, "stuck")]);
        wt.close();
        return out;
        "#,
    );
    assert_eq!(res["threw"], serde_json::Value::Null, "{res}");
    assert_eq!(res["empty"], "resolved", "{res}");
    assert_eq!(res["data"], "resolved", "{res}");
    assert_eq!(res["emptyAgain"], "resolved", "{res}");
    assert_eq!(res["close"], "resolved", "{res}");
    // The server received exactly the data, and the FIN.
    assert_eq!(res["echo"], "bi-echo:after-empty", "{res}");
}

#[test]
fn webtransport_outgoing_datagram_queue_limit_and_max_age_are_applied() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        const wt = connect();
        await wt.ready;
        const out = {};
        const datagrams = wt.datagrams;
        const reader = datagrams.readable.getReader();
        const writer = datagrams.createWritable().getWriter();
        const after = (ms, value) => new Promise((resolve) => setTimeout(() => resolve(value), ms));
        const received = [];
        const pump = (async () => {
          for (;;) {
            const { value, done } = await reader.read();
            if (done) return;
            received.push(dec.decode(value));
          }
        })().catch(() => {});

        // Every write of a burst completes, in order, with a queue of one datagram: a write
        // that finds the queue full waits for room instead of growing the queue.
        datagrams.outgoingMaxBufferedDatagrams = 1;
        const burst = [];
        for (let i = 0; i < 20; i++) burst.push(writer.write(enc.encode("b" + i)));
        out.burst = await Promise.race([Promise.all(burst).then(() => "written"), after(5000, "stuck")]);
        await after(500);
        out.burstEchoes = received.filter((d) => d.startsWith("echo:b")).length;
        out.burstInOrder = received.join() === received.slice().sort((a, b) =>
          Number(a.slice(6)) - Number(b.slice(6))).join();

        // Two writables share the queue. With the queue full, the write of each waits, and
        // both complete: neither takes the place of the other.
        const second = datagrams.createWritable().getWriter();
        const shared = [];
        for (let i = 0; i < 6; i++) {
          shared.push(writer.write(enc.encode("w1-" + i)));
          shared.push(second.write(enc.encode("w2-" + i)));
        }
        out.twoWriters = await Promise.race([Promise.all(shared).then(() => "written"), after(5000, "stuck")]);
        await after(500);
        out.firstWriterEchoes = received.filter((d) => d.startsWith("echo:w1-")).length;
        out.secondWriterEchoes = received.filter((d) => d.startsWith("echo:w2-")).length;

        // Datagrams that waited in the queue longer than outgoingMaxAge are dropped, not
        // sent. The script thread is kept busy past that age while they wait.
        datagrams.outgoingMaxBufferedDatagrams = 64;
        datagrams.outgoingMaxAge = 50;
        // Each write completes as soon as its datagram is queued, and the first goes to the
        // transport at once. No task runs between these awaits, so the others are still
        // queued when the busy loop starts.
        for (let i = 0; i < 10; i++) await writer.write(enc.encode("stale" + i));
        const busyUntil = performance.now() + 300;
        while (performance.now() < busyUntil) {}
        out.stale = "written";
        await after(500);
        out.staleEchoes = received.filter((d) => d.startsWith("echo:stale")).length;

        // With no age limit they are all sent again.
        datagrams.outgoingMaxAge = Infinity;
        for (let i = 0; i < 5; i++) await writer.write(enc.encode("fresh" + i));
        await after(500);
        out.freshEchoes = received.filter((d) => d.startsWith("echo:fresh")).length;
        wt.close();
        return out;
        "#,
    );
    assert_eq!(res["threw"], serde_json::Value::Null, "{res}");
    assert_eq!(res["burst"], "written", "{res}");
    assert_eq!(res["burstEchoes"], 20, "{res}");
    assert_eq!(res["burstInOrder"], true, "{res}");
    assert_eq!(res["twoWriters"], "written", "{res}");
    assert_eq!(res["firstWriterEchoes"], 6, "{res}");
    assert_eq!(res["secondWriterEchoes"], 6, "{res}");
    assert_eq!(res["stale"], "written", "{res}");
    // The first of them went to the transport at once; those behind it aged in the queue.
    let stale = res["staleEchoes"].as_u64().expect("a count");
    assert!(stale <= 2, "{stale} datagrams older than outgoingMaxAge were sent: {res}");
    assert_eq!(res["freshEchoes"], 5, "{res}");
}

#[test]
fn webtransport_connection_failures_reject_ready_and_closed_without_the_brokers_reason() {
    // A UDP port nothing listens on: the connection attempt times out in the broker.
    let dead_port = {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.local_addr().expect("address").port()
    };
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        &r#"
        const attempt = async (url) => {
          const wt = new WebTransport(url, {
            serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }],
          });
          const ready = describe(await wt.ready.then(() => null, (e) => e));
          const closed = describe(await wt.closed.then(() => null, (e) => e));
          const stream = await wt.createBidirectionalStream().then(() => "resolved", (e) => e.name);
          return { ready, closed, stream };
        };
        const wrong = HASH.slice();
        wrong[0] ^= 0xff;
        const wrongDigest = new WebTransport(URL, {
          serverCertificateHashes: [{ algorithm: "sha-256", value: wrong }],
        });
        return {
          // Nothing answers on this port.
          nothingListening: await attempt("https://127.0.0.1:__DEAD_PORT__/wt"),
          // The broker refuses this address (cloud metadata) before sending anything.
          refusedByBroker: await attempt("https://169.254.169.254/wt"),
          wrongDigest: describe(await wrongDigest.ready.then(() => null, (e) => e)),
        };
        "#
        .replace("__DEAD_PORT__", &dead_port.to_string()),
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    const GENERIC: &str = "The WebTransport session could not be established";
    for case in ["nothingListening", "refusedByBroker"] {
        for promise in ["ready", "closed"] {
            let error = &res[case][promise];
            assert_eq!(error["isWebTransportError"], true, "{case}.{promise}: {res}");
            assert_eq!(error["name"], "WebTransportError", "{case}.{promise}: {res}");
            assert_eq!(error["source"], "session", "{case}.{promise}: {res}");
            assert!(error["code"].is_null(), "{case}.{promise}: {res}");
            // Nothing of the broker's reason (blocked, metadata, timed out, QUIC, TLS...).
            assert_eq!(error["message"], GENERIC, "{case}.{promise}: {res}");
        }
        assert_eq!(res[case]["stream"], "InvalidStateError", "{case}: {res}");
    }
    assert_eq!(res["wrongDigest"]["message"], GENERIC, "{res}");
}

#[test]
fn webtransport_constructor_validation_and_error_interface() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r##"
        const thrown = (fn) => { try { fn(); return "no-throw"; } catch (e) { return e.name; } };
        const out = {
          http: thrown(() => new WebTransport("http://127.0.0.1:1/wt")),
          wss: thrown(() => new WebTransport("wss://127.0.0.1:1/wt")),
          fragment: thrown(() => new WebTransport(URL + "#frag")),
          emptyFragment: thrown(() => new WebTransport(URL + "#")),
          unparsable: thrown(() => new WebTransport("https://")),
          relative: thrown(() => new WebTransport("/relative")),
          poolingWithHashes: thrown(() => new WebTransport(URL, {
            allowPooling: true,
            serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }],
          })),
          noArguments: thrown(() => new WebTransport()),
        };

        const error = new WebTransportError("boom", { source: "session", streamErrorCode: 12 });
        const plain = new WebTransportError();
        out.error = {
          isDomException: error instanceof DOMException && error instanceof Error,
          name: error.name, message: error.message, code: error.code,
          source: error.source, streamErrorCode: error.streamErrorCode,
          defaultSource: plain.source, defaultCode: plain.streamErrorCode, defaultMessage: plain.message,
        };

        // Datagram tuning attributes.
        const wt = connect();
        const dg = wt.datagrams;
        out.sameDatagrams = wt.datagrams === dg && dg.readable === dg.readable;
        out.defaults = [dg.incomingMaxAge, dg.outgoingMaxAge === Infinity,
          dg.incomingMaxBufferedDatagrams >= 1, dg.outgoingMaxBufferedDatagrams >= 1];
        dg.incomingMaxAge = 250; dg.outgoingMaxAge = 40; dg.incomingMaxBufferedDatagrams = 0; dg.outgoingMaxBufferedDatagrams = 8;
        out.tuned = [dg.incomingMaxAge, dg.outgoingMaxAge, dg.incomingMaxBufferedDatagrams, dg.outgoingMaxBufferedDatagrams];
        dg.incomingMaxAge = 0;
        out.zeroIncomingAge = dg.incomingMaxAge;
        out.negativeAge = thrown(() => { dg.incomingMaxAge = -1; });
        out.zeroOutgoingAge = thrown(() => { dg.outgoingMaxAge = 0; });
        out.nanOutgoingAge = thrown(() => { dg.outgoingMaxAge = NaN; });
        out.hashWithoutValue = thrown(() => new WebTransport(URL, { serverCertificateHashes: [{ algorithm: "sha-256" }] }));
        out.congestionControl = wt.congestionControl;
        out.readyIsSame = wt.ready === wt.ready && wt.closed === wt.closed && wt.draining instanceof Promise;

        // close() before the session is established fails it.
        const queued = wt.createUnidirectionalStream().then(() => "resolved", (e) => e.name);
        wt.close();
        out.readyAfterClose = describe(await wt.ready.then(() => null, (e) => e));
        out.closedAfterClose = describe(await wt.closed.then(() => null, (e) => e));
        out.queuedStream = await queued;
        // A send stream only takes BufferSource chunks.
        const live = connect();
        await live.ready;
        const stream = await live.createUnidirectionalStream();
        out.stringChunk = await stream.getWriter().write("text").then(() => "resolved", (e) => e.name);
        live.close();
        return out;
        "##,
    );
    assert!(res.get("threw").is_none(), "script threw: {res}");
    assert_eq!(res["http"], "SyntaxError", "{res}");
    assert_eq!(res["wss"], "SyntaxError", "{res}");
    assert_eq!(res["fragment"], "SyntaxError", "{res}");
    assert_eq!(res["emptyFragment"], "SyntaxError", "{res}");
    assert_eq!(res["unparsable"], "SyntaxError", "{res}");
    assert_eq!(res["relative"], "SyntaxError", "a relative URL resolves to http: {res}");
    assert_eq!(res["poolingWithHashes"], "NotSupportedError", "{res}");
    assert_eq!(res["noArguments"], "TypeError", "{res}");
    assert_eq!(res["error"]["isDomException"], true, "{res}");
    assert_eq!(res["error"]["name"], "WebTransportError", "{res}");
    assert_eq!(res["error"]["message"], "boom", "{res}");
    assert_eq!(res["error"]["code"], 0, "{res}");
    assert_eq!(res["error"]["source"], "session", "{res}");
    assert_eq!(res["error"]["streamErrorCode"], 12, "{res}");
    assert_eq!(res["error"]["defaultSource"], "stream", "{res}");
    assert!(res["error"]["defaultCode"].is_null(), "{res}");
    assert_eq!(res["error"]["defaultMessage"], "", "{res}");
    assert_eq!(res["sameDatagrams"], true, "{res}");
    assert_eq!(res["defaults"], serde_json::json!([null, true, true, true]), "{res}");
    assert_eq!(res["tuned"], serde_json::json!([250, 40, 1, 8]), "{res}");
    assert!(res["zeroIncomingAge"].is_null(), "{res}");
    assert_eq!(res["negativeAge"], "RangeError", "{res}");
    assert_eq!(res["zeroOutgoingAge"], "RangeError", "{res}");
    assert_eq!(res["nanOutgoingAge"], "RangeError", "{res}");
    assert_eq!(res["hashWithoutValue"], "TypeError", "{res}");
    assert_eq!(res["congestionControl"], "default", "{res}");
    assert_eq!(res["readyIsSame"], true, "{res}");
    for promise in ["readyAfterClose", "closedAfterClose"] {
        assert_eq!(res[promise]["isWebTransportError"], true, "{promise}: {res}");
        assert_eq!(res[promise]["source"], "session", "{promise}: {res}");
    }
    assert_eq!(res["queuedStream"], "InvalidStateError", "{res}");
    assert_eq!(res["stringChunk"], "TypeError", "{res}");
}

/// Extracts the body of the `net.webtransport` probe from `scripts/compat_audit.py`, which
/// holds it inside a Python f-string (so its braces are doubled).
fn compat_audit_probe() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/compat_audit.py");
    let source = std::fs::read_to_string(path).expect("read scripts/compat_audit.py");
    let start = source
        .find(r#"await runProbe("net.webtransport", "realtime_networking", "P2", "behavioral","#)
        .expect("net.webtransport must be a behavioral probe");
    let rest = &source[start..];
    let body_start = rest.find("async () => {{").expect("probe function");
    let body_end = rest.find("\n      }});").expect("end of probe function");
    let function = format!("{}\n      }}}}", &rest[body_start..body_end]);
    function.replace("{{", "{").replace("}}", "}")
}

#[test]
fn webtransport_compat_audit_probe_passes_verbatim() {
    let probe = compat_audit_probe();
    assert!(probe.contains("new WebTransport("), "unexpected probe: {probe}");

    let fixture = Fixture::start(10);
    let script = |wt_fixture: &str| {
        format!(
            r#"(async () => {{
          const pass = (detail) => ({{ status: "PASS", detail }});
          const partial = (detail) => ({{ status: "PARTIAL", detail }});
          const fail = (detail) => ({{ status: "FAIL", detail }});
          const PROBE_TIMEOUT_MS = 2500;
          // What the audit page defines from its echo fixture; this test's server echoes
          // streams and datagrams the same way.
          const WT_FIXTURE = {wt_fixture};
          const probe = {probe};
          try {{ return await probe(); }} catch (e) {{ return fail("exception: " + e); }}
        }})()"#
        )
    };
    let run = |request_id: u64, wt_fixture: String| {
        fixture
            .harness
            .eval_js(request_id, &script(&wt_fixture), true)
    };

    // With a live echo server the probe passes, and says it held a session.
    let res = run(
        1,
        format!(
            r#"{{ url: "https://127.0.0.1:{}/wt", hash: {}, error: "" }}"#,
            fixture.port, fixture.cert_hash_js
        ),
    );
    assert_eq!(res["status"], "PASS", "probe result: {res}");
    assert!(
        res["detail"].as_str().is_some_and(|d| d.contains("live session")),
        "probe result: {res}"
    );

    // Without the fixture the probe fails: it cannot pass on the API surface alone.
    let res = run(2, r#"{ url: "", hash: [], error: "not built" }"#.to_owned());
    assert_eq!(res["status"], "FAIL", "probe result: {res}");

    // With a server that is not there it fails too.
    let res = run(
        3,
        format!(
            r#"{{ url: "https://127.0.0.1:1/wt", hash: {}, error: "" }}"#,
            fixture.cert_hash_js
        ),
    );
    assert_eq!(res["status"], "FAIL", "probe result: {res}");
}

/// Streams that are requested while the session is connecting wait in a list. Their
/// promises, which the page kept no reference to, are all settled when the session is
/// established or fails, while settling each of them allocates.
#[test]
fn webtransport_pending_stream_requests_settle_under_gc_pressure() {
    // A UDP port nothing listens on: the connection attempt times out in the broker.
    let dead_port = {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.local_addr().expect("address").port()
    };
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        &r#"
        const churn = (scale = 1) => {
          let keep = [];
          for (let i = 0; i < 20000 * scale; i++) {
            keep.push({ index: i, text: "x" + i, list: [i, i + 1] });
            if (keep.length > 8000) keep = [];
          }
          for (let i = 0; i < scale; i++) keep.push(new ArrayBuffer(4 << 20));
          return keep.length;
        };
        const nextFrame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
        const request = (wt, count) => {
          const counts = { resolved: 0, rejected: 0 };
          for (let i = 0; i < count; i++) {
            // Nothing keeps the promises.
            const promise = i % 2 ? wt.createBidirectionalStream() : wt.createUnidirectionalStream();
            promise.then(() => {
              counts.resolved++;
              if (counts.resolved % 200 === 0) churn(1);
            }, (error) => {
              counts.rejected++;
              if (counts.rejected % 200 === 0) churn(1);
            });
          }
          return counts;
        };
        // A session that fails: every request is rejected.
        const failing = new WebTransport("https://127.0.0.1:__DEAD_PORT__/wt", {
          serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }],
        });
        const failed = request(failing, 20000);
        churn(8);
        // A session that is established: every request is answered one way or the other.
        const working = connect();
        const worked = request(working, 60);
        churn(8);
        await working.ready;
        await failing.closed.catch(() => {});
        for (let i = 0; i < 6; i++) { churn(4); await nextFrame(); }
        working.close();
        return { failed, worked };
        "#
        .replace("__DEAD_PORT__", &dead_port.to_string()),
    );
    assert_eq!(res["failed"]["rejected"], 20000, "{res}");
    assert_eq!(res["failed"]["resolved"], 0, "{res}");
    let worked = res["worked"]["resolved"].as_u64().expect("resolved") +
        res["worked"]["rejected"].as_u64().expect("rejected");
    assert_eq!(worked, 60, "{res}");
    assert!(res["worked"]["resolved"].as_u64().expect("resolved") > 0, "{res}");
}

/// The pending `createBidirectionalStream()` requests, none of which the page kept, are
/// resolved one after the other once the session is established. Resolving one with its
/// stream reads the stream's `then`, where a getter on `Object.prototype` runs page script
/// that allocates until the collector has run a full collection. Every promise has to stay
/// alive until its turn.
#[test]
fn webtransport_pending_stream_requests_resolve_while_page_script_collects() {
    let fixture = Fixture::start(10);
    let res = fixture.eval(
        1,
        r#"
        let thenHits = 0;
        Object.defineProperty(Object.prototype, "then", {
          configurable: true,
          get() {
            if (thenHits++ < 3) {
              let keep = [];
              for (let k = 0; k < 40; k++) keep.push(new ArrayBuffer(32 * 1024 * 1024));
              keep = null;
              let garbage = [];
              for (let i = 0; i < 200000; i++) garbage.push({ i, s: "x" + i, b: new Uint8Array(64) });
            }
            return undefined;
          },
        });
        try {
          const wt = connect();
          // Nothing keeps the promises.
          for (let i = 0; i < 50; i++) wt.createBidirectionalStream();
          await new Promise((resolve) => setTimeout(resolve, 3000));
          delete Object.prototype.then;
          await wt.ready;
          // The session still works afterwards.
          const stream = await wt.createBidirectionalStream();
          const usable = stream.writable instanceof WritableStream && stream.readable instanceof ReadableStream;
          wt.close();
          return { thenHits, usable };
        } finally {
          delete Object.prototype.then;
        }
        "#,
    );
    // Each of the 50 streams is an object, so that `then` was read for each.
    assert!(res["thenHits"].as_u64().expect("thenHits") >= 50, "{res}");
    assert_eq!(res["usable"], true, "{res}");
}

/// The cleanup of a session rejects a very long list of pending stream requests that the
/// page kept no reference to: once for a session that the server refuses, once for a
/// session that the page closes while it is connecting. The rejections allocate enough for
/// the collector to run in the middle of the list.
#[test]
fn webtransport_cleanup_rejects_400000_unreferenced_stream_requests() {
    // A UDP port nothing listens on: the connection attempt times out in the broker.
    let dead_port = {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        socket.local_addr().expect("address").port()
    };
    for case in ["refused", "closed"] {
        let fixture = Fixture::start(10);
        let res = fixture.eval(
            1,
            &r#"
            addEventListener("unhandledrejection", (event) => event.preventDefault());
            const wt = "__CASE__" === "refused"
              ? new WebTransport("https://127.0.0.1:__DEAD_PORT__/wt", {
                  serverCertificateHashes: [{ algorithm: "sha-256", value: HASH }],
                })
              : connect();
            wt.ready.catch(() => {});
            // Nothing keeps the promises.
            for (let i = 0; i < 400000; i++) wt.createUnidirectionalStream();
            if ("__CASE__" === "closed") wt.close();
            const closed = await wt.closed.then(() => "closed", (error) => error.name);
            await new Promise((resolve) => setTimeout(resolve, 1000));
            // A request that the page does watch is rejected as usual afterwards.
            const late = await wt.createUnidirectionalStream().then(() => "resolved", (error) => error.name);
            return { closed, late };
            "#
            .replace("__DEAD_PORT__", &dead_port.to_string())
            .replace("__CASE__", case),
        );
        // A session that is closed before it is established fails as well.
        assert_eq!(res["closed"], "WebTransportError", "{case}: {res}");
        assert_eq!(res["late"], "InvalidStateError", "{case}: {res}");
    }
}

#[test]
fn webtransport_is_not_exposed_without_a_net_ipc_socket() {
    // Without the network process there is no transport, and the interface is not offered.
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"({ webTransport: typeof WebTransport, error: typeof WebTransportError })"#,
        false,
    );
    assert_eq!(res["webTransport"], "undefined", "{res}");
    assert_eq!(res["error"], "undefined", "{res}");
}
