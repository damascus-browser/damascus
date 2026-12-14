//! End-to-end integration tests for Pass 8C Unified Pure-Rust Network Process:
//! - Real in-process HTTP/3 (`quinn` + `h3`) GET/POST, ClearURLs stripping, adblock/SSRF blocking, `Alt-Svc` caching
//! - Happy Eyeballs automatic H3 -> TCP TLS HTTP/1.1 fallback + H3 failure cooldown
//! - Real in-process WebTransport (`wtransport`) bidirectional stream, unidirectional stream, and QUIC datagram roundtrip + tracker/SSRF blocking
//! - Typed `net_ipc` `0600` Unix-socket end-to-end roundtrip (inline + >64 KiB SHM handoff + blocked tracker + WebTransport) + `zero_network_sockets` sandbox verification

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use browser_core::{ContainerId, ResourceKind, TabId};
use browser_ipc::net_ipc::{
    NetFetchRequest, NetFetchResult, NetHttpVersion, NetIpcConnection, NetIpcMessage,
    WebTransportOpenRequest as NetWtOpenRequest,
};
#[cfg(target_os = "macos")]
use browser_ipc::sandbox::{SandboxConfig, SandboxOptions};
use bytes::{Buf, Bytes};
use hyper::Response;
use privacy_broker::{
    AltSvcCache, DnsUncloaker, MockDnsLookup, NetIpcServerConfig, PrivacyBroker,
    UnifiedFetchOutcome, UnifiedFetchRequest, UnifiedHttpClient, UnifiedHttpConfig,
    WebTransportBroker, WebTransportConfig, WebTransportOpenRequest,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

struct EphemeralCert {
    cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
}

fn generate_ephemeral_localhost_cert() -> EphemeralCert {
    let certified = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .expect("generate self-signed cert");
    let cert_der = certified.cert.der().clone();
    let key_der = certified.signing_key.serialize_der();
    EphemeralCert { cert_der, key_der }
}

fn build_test_broker() -> Arc<RwLock<PrivacyBroker>> {
    let mut broker = PrivacyBroker::with_default_bundled_lists();
    let mock_dns = MockDnsLookup::new();
    mock_dns.add_ip("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST), 300);
    broker.set_dns_uncloaker(DnsUncloaker::new(Arc::new(mock_dns)));
    Arc::new(RwLock::new(broker))
}

/// Spawns a real in-process `quinn` + `h3` HTTP/3 server on `127.0.0.1:0`.
async fn spawn_h3_test_server(
    cert: &EphemeralCert,
) -> (u16, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone())),
        )
        .expect("server cert");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_server_cfg =
        QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));
    let endpoint = quinn::Endpoint::server(
        server_config,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .expect("bind quinn server");
    let port = endpoint.local_addr().expect("local addr").port();

    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let alt_svc_val = format!(r#"h3=":{port}"; ma=600"#);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let alt_svc_val = alt_svc_val.clone();
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut req_body = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            while chunk.has_remaining() {
                                let s = chunk.chunk();
                                req_body.extend_from_slice(s);
                                let len = s.len();
                                chunk.advance(len);
                            }
                        }

                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map_or("/", |pq| pq.as_str());

                        let resp_bytes = if path_and_query == "/large" {
                            // 96 KiB deterministic payload (above 64 KiB SHM threshold).
                            (0..(96 * 1024)).map(|i| (i % 251) as u8).collect::<Vec<u8>>()
                        } else {
                            let body_str = String::from_utf8_lossy(&req_body);
                            format!("{} {} | {}", req.method(), path_and_query, body_str)
                                .into_bytes()
                        };

                        let resp = Response::builder()
                            .status(200)
                            .header("content-type", "text/plain")
                            .header("alt-svc", alt_svc_val)
                            .body(())
                            .expect("build h3 response");
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from(resp_bytes)).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });

    (port, handle)
}

/// Spawns a real in-process HTTPS/TLS HTTP/1.1 TCP server on `127.0.0.1:0` (no UDP/H3).
async fn spawn_https_tcp_only_server(
    cert: &EphemeralCert,
) -> (u16, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone())),
        )
        .expect("tcp server cert");
    server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind tcp listener");
    let port = listener.local_addr().expect("tcp local addr").port();

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut req_buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let pq = req_text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = format!("tcp-fallback:{pq}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (port, handle)
}

/// Spawns a real in-process `wtransport` WebTransport server on `127.0.0.1:0`.
async fn spawn_webtransport_test_server(
    cert: &EphemeralCert,
) -> (
    u16,
    oneshot::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let wcert = wtransport::tls::Certificate::from_der(cert.cert_der.as_ref().to_vec())
        .expect("wtransport cert");
    let wkey = wtransport::tls::PrivateKey::from_der_pkcs8(cert.key_der.clone());
    let identity = wtransport::Identity::new(wtransport::tls::CertificateChain::single(wcert), wkey);

    let cfg = wtransport::ServerConfig::builder()
        .with_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .with_identity(identity)
        .build();
    let endpoint = wtransport::Endpoint::server(cfg).expect("bind wtransport server");
    let port = endpoint.local_addr().expect("wt local addr").port();
    let (uni_tx, uni_rx) = oneshot::channel::<Vec<u8>>();
    let uni_tx = Arc::new(std::sync::Mutex::new(Some(uni_tx)));

    let handle = tokio::spawn(async move {
        loop {
            let incoming = endpoint.accept().await;
            let uni_tx = Arc::clone(&uni_tx);
            tokio::spawn(async move {
                let Ok(session_req) = incoming.await else {
                    return;
                };
                let Ok(conn) = session_req.accept().await else {
                    return;
                };
                let conn = Arc::new(conn);

                // Datagram echo task
                let dg_conn = Arc::clone(&conn);
                tokio::spawn(async move {
                    while let Ok(dgram) = dg_conn.receive_datagram().await {
                        let mut reply = b"echo:".to_vec();
                        reply.extend_from_slice(&dgram.payload());
                        let _ = dg_conn.send_datagram(&reply);
                    }
                });

                // Bidirectional stream echo task
                let bi_conn = Arc::clone(&conn);
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = bi_conn.accept_bi().await {
                        tokio::spawn(async move {
                            let mut buf = Vec::new();
                            let _ = recv.read_to_end(&mut buf).await;
                            let mut reply = b"bi-echo:".to_vec();
                            reply.extend_from_slice(&buf);
                            let _ = send.write_all(&reply).await;
                            let _ = send.finish().await;
                        });
                    }
                });

                // Unidirectional stream receiver task
                let uni_conn = Arc::clone(&conn);
                tokio::spawn(async move {
                    if let Ok(mut recv) = uni_conn.accept_uni().await {
                        let mut buf = Vec::new();
                        let _ = recv.read_to_end(&mut buf).await;
                        if let Some(tx) = uni_tx.lock().unwrap().take() {
                            let _ = tx.send(buf);
                        }
                    }
                });
            });
        }
    });

    (port, uni_rx, handle)
}

#[tokio::test]
async fn http3_get_post_adblock_and_clearurls_end_to_end() {
    let cert = generate_ephemeral_localhost_cert();
    let (h3_port, server_handle) = spawn_h3_test_server(&cert).await;

    let broker = build_test_broker();
    let alt_svc = Arc::new(AltSvcCache::new());
    let client = UnifiedHttpClient::new(
        Arc::clone(&broker),
        Arc::clone(&alt_svc),
        UnifiedHttpConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            ..UnifiedHttpConfig::default()
        },
    )
    .expect("create UnifiedHttpClient");

    let container = ContainerId::default_container();

    // 1. Real HTTP/3 GET with ClearURLs tracking params stripped before hitting H3 server.
    let outcome = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: format!(
                "https://localhost:{h3_port}/echo?keep=1&utm_source=tracker&fbclid=deadbeef"
            ),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: true,
        })
        .await
        .expect("h3 GET fetch");

    match outcome {
        UnifiedFetchOutcome::Response {
            status,
            version,
            body,
            effective_url,
            ..
        } => {
            assert_eq!(status, 200);
            assert_eq!(version, NetHttpVersion::Http3);
            assert!(!effective_url.contains("utm_source"));
            assert!(!effective_url.contains("fbclid"));
            let text = String::from_utf8(body).expect("utf8 body");
            assert_eq!(text, "GET /echo?keep=1 | ");
        }
        UnifiedFetchOutcome::Blocked { reason, rule } => {
            panic!("unexpected block: {reason} ({rule:?})");
        }
    }

    // `Alt-Svc` header from the H3 response was recorded in the `(container, site)` cache!
    assert_eq!(
        alt_svc.lookup_h3_endpoint(&container, "localhost", "https", "localhost", h3_port),
        Some(("localhost".to_owned(), h3_port))
    );

    // 2. Real HTTP/3 POST with body roundtrip (automatically uses cached Alt-Svc even with prefer_h3=false).
    let post_outcome = client
        .fetch(&UnifiedFetchRequest {
            method: "POST".to_owned(),
            url: format!("https://localhost:{h3_port}/submit"),
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"hello-over-quic-h3".to_vec(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: false,
        })
        .await
        .expect("h3 POST fetch");

    match post_outcome {
        UnifiedFetchOutcome::Response {
            status,
            version,
            body,
            ..
        } => {
            assert_eq!(status, 200);
            assert_eq!(version, NetHttpVersion::Http3);
            assert_eq!(
                String::from_utf8(body).expect("utf8"),
                "POST /submit | hello-over-quic-h3"
            );
        }
        UnifiedFetchOutcome::Blocked { reason, rule } => {
            panic!("unexpected POST block: {reason} ({rule:?})");
        }
    }

    // 3. Sinkholed tracker host blocked before any network socket is opened.
    let blocked = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: "https://doubleclick.net/ad.js".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::Script,
            source_url: Some("https://example.org/".to_owned()),
            top_level_url: Some("https://example.org/".to_owned()),
            is_main_frame: false,
            prefer_h3: true,
        })
        .await
        .expect("blocked tracker fetch");
    assert!(
        matches!(blocked, UnifiedFetchOutcome::Blocked { .. }),
        "expected doubleclick.net to be blocked, got {blocked:?}"
    );

    // 4. Cloud-metadata SSRF IP blocked before any network socket is opened.
    let ssrf = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: "https://169.254.169.254/latest/meta-data/".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container,
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: true,
        })
        .await
        .expect("ssrf check");
    assert!(
        matches!(ssrf, UnifiedFetchOutcome::Blocked { .. }),
        "expected cloud-metadata SSRF to be blocked, got {ssrf:?}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn happy_eyeballs_h3_failure_falls_back_to_tcp_http1_and_records_cooldown() {
    let cert = generate_ephemeral_localhost_cert();
    let (tcp_port, tcp_handle) = spawn_https_tcp_only_server(&cert).await;

    let broker = build_test_broker();
    let alt_svc = Arc::new(AltSvcCache::new());
    let container = ContainerId::default_container();

    // Advertise H3 on the TCP-only port (where no UDP/QUIC listener exists).
    alt_svc.record_header(
        &container,
        "localhost",
        "https",
        "localhost",
        tcp_port,
        &format!(r#"h3=":{tcp_port}"; ma=300"#),
    );

    let client = UnifiedHttpClient::new(
        broker,
        Arc::clone(&alt_svc),
        UnifiedHttpConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            h3_connect_timeout: Duration::from_millis(250),
            ..UnifiedHttpConfig::default()
        },
    )
    .expect("create UnifiedHttpClient");

    let outcome = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: format!("https://localhost:{tcp_port}/fallback-check"),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: true,
        })
        .await
        .expect("fallback fetch");

    match outcome {
        UnifiedFetchOutcome::Response {
            status,
            version,
            body,
            ..
        } => {
            assert_eq!(status, 200);
            assert_eq!(version, NetHttpVersion::Http11);
            assert_eq!(
                String::from_utf8(body).expect("utf8"),
                "tcp-fallback:/fallback-check"
            );
        }
        UnifiedFetchOutcome::Blocked { reason, .. } => {
            panic!("unexpected block during fallback: {reason}");
        }
    }

    // Cooldown must now be active so subsequent requests skip QUIC immediately.
    assert!(alt_svc.is_h3_in_cooldown(&container, "localhost", "https", "localhost", tcp_port));
    assert_eq!(
        alt_svc.lookup_h3_endpoint(&container, "localhost", "https", "localhost", tcp_port),
        None
    );

    // P1-8: Non-idempotent POST must NEVER replay over TCP when H3 fails!
    let alt_svc_post = Arc::new(AltSvcCache::new());
    alt_svc_post.record_header(
        &container,
        "localhost",
        "https",
        "localhost",
        tcp_port,
        &format!(r#"h3=":{tcp_port}"; ma=300"#),
    );
    let post_client = UnifiedHttpClient::new(
        build_test_broker(),
        Arc::clone(&alt_svc_post),
        UnifiedHttpConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            h3_connect_timeout: Duration::from_millis(200),
            request_timeout: Duration::from_millis(500),
            ..UnifiedHttpConfig::default()
        },
    )
    .expect("create POST client");
    let post_res = post_client
        .fetch(&UnifiedFetchRequest {
            method: "POST".to_owned(),
            url: format!("https://localhost:{tcp_port}/no-replay"),
            headers: Vec::new(),
            body: b"charge-card-once".to_vec(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: true,
        })
        .await;
    assert!(
        post_res.is_err(),
        "expected non-idempotent POST not to replay over TCP, got {post_res:?}"
    );
    assert!(alt_svc_post.is_h3_in_cooldown(&container, "localhost", "https", "localhost", tcp_port));

    tcp_handle.abort();
}

#[tokio::test]
async fn webtransport_bidi_uni_and_datagram_roundtrip_plus_privacy_block() {
    let cert = generate_ephemeral_localhost_cert();
    let (wt_port, uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;

    let broker = build_test_broker();
    let wt_broker = WebTransportBroker::new(
        broker,
        WebTransportConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            connect_timeout: Duration::from_secs(5),
            // These tests reach localhost servers without a page: fixture mode.
            allow_private_network_fixtures: true,
        },
    );
    let container = ContainerId::default_container();

    // 1. Open real WebTransport session over QUIC/HTTP/3.
    let session = wt_broker
        .open_session(&WebTransportOpenRequest {
            url: format!("https://localhost:{wt_port}/wt"),
            container_id: container.clone(),
            tab_id: TabId::new(),
            source_url: None,
            initiator_origin: None,
            server_certificate_hashes: Vec::new(),
            protocols: Vec::new(),
        })
        .await
        .expect("open WebTransport session");

    // 2. Bidirectional stream roundtrip.
    let (mut bi_send, mut bi_recv) = session.open_bi().await.expect("open_bi");
    bi_send
        .write_all(b"damascus-wt-bidi")
        .await
        .expect("write bi");
    bi_send.finish().await.expect("finish bi");
    let mut bi_reply = Vec::new();
    bi_recv.read_to_end(&mut bi_reply).await.expect("read bi");
    assert_eq!(bi_reply, b"bi-echo:damascus-wt-bidi");

    // 3. Unidirectional stream delivery.
    let mut uni_send = session.open_uni().await.expect("open_uni");
    uni_send
        .write_all(b"damascus-wt-uni")
        .await
        .expect("write uni");
    uni_send.finish().await.expect("finish uni");
    let received_uni = tokio::time::timeout(Duration::from_secs(3), uni_rx)
        .await
        .expect("uni timeout")
        .expect("uni recv");
    assert_eq!(received_uni, b"damascus-wt-uni");

    // 4. Unreliable QUIC datagram roundtrip.
    session
        .send_datagram(b"ping-dgram")
        .expect("send datagram");
    let dg_reply = tokio::time::timeout(Duration::from_secs(3), session.receive_datagram())
        .await
        .expect("datagram timeout")
        .expect("receive datagram");
    assert_eq!(dg_reply, b"echo:ping-dgram");

    session.close(0, b"test_done");

    // 5. Privacy-blocked tracker host is rejected before QUIC connect.
    let blocked_wt = wt_broker
        .open_session(&WebTransportOpenRequest {
            url: "https://doubleclick.net:443/wt".to_owned(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            source_url: Some("https://example.org/".to_owned()),
            initiator_origin: None,
            server_certificate_hashes: Vec::new(),
            protocols: Vec::new(),
        })
        .await;
    assert!(
        blocked_wt.is_err(),
        "expected doubleclick.net WebTransport session to be blocked"
    );

    // 6. Cloud-metadata SSRF IP is rejected by PrivacyBrokerDnsResolver.
    let ssrf_wt = wt_broker
        .open_session(&WebTransportOpenRequest {
            url: "https://169.254.169.254:443/wt".to_owned(),
            container_id: container,
            tab_id: TabId::new(),
            source_url: None,
            initiator_origin: None,
            server_certificate_hashes: Vec::new(),
            protocols: Vec::new(),
        })
        .await;
    assert!(
        ssrf_wt.is_err(),
        "expected cloud-metadata SSRF WebTransport session to be blocked"
    );

    wt_handle.abort();
}

#[tokio::test]
async fn net_ipc_unix_socket_end_to_end_inline_shm_blocked_webtransport_and_zero_net_sbpl() {
    let cert = generate_ephemeral_localhost_cert();
    let (h3_port, h3_handle) = spawn_h3_test_server(&cert).await;
    let (wt_port, _uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;

    let broker = build_test_broker();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let tmp_dir =
        std::env::temp_dir().join(format!("damascus-net-ipc-{}-{unique}", std::process::id()));
    let sock_path = tmp_dir.join("broker-net.sock");

    let mut server = PrivacyBroker::start_net_ipc_server(
        Arc::clone(&broker),
        sock_path.clone(),
        tokio::runtime::Handle::current(),
        NetIpcServerConfig {
            http: UnifiedHttpConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                ..UnifiedHttpConfig::default()
            },
            webtransport: WebTransportConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                connect_timeout: Duration::from_secs(5),
                // These tests reach localhost servers without a page: fixture mode.
                allow_private_network_fixtures: true,
            },
            prefer_h3: true,
            bound_container_id: None,
        },
    )
    .expect("start_net_ipc_server");

    let container = ContainerId::default_container();
    let sock_for_client = sock_path.clone();

    // Run blocking NetIpcConnection client on a blocking thread so the Tokio runtime stays free.
    tokio::task::spawn_blocking(move || {
        let mut conn = NetIpcConnection::connect(&sock_for_client).expect("connect net_ipc");

        // 1. Small inline HTTP/3 fetch over net_ipc.
        let small = conn
            .fetch_blocking(NetFetchRequest {
                request_id: 1,
                tab_id: TabId::new(),
                container_id: container.clone(),
                method: "GET".to_owned(),
                url: format!("https://localhost:{h3_port}/ipc-small?utm_medium=email"),
                headers: Vec::new(),
                top_level_url: None,
                resource_kind: ResourceKind::XhrFetch,
                is_main_frame: false,
                body: Vec::new(),
            })
            .expect("small net_ipc fetch");
        match small {
            NetFetchResult::Response { head, body } => {
                assert_eq!(head.status, 200);
                assert_eq!(head.version, NetHttpVersion::Http3);
                assert_eq!(
                    String::from_utf8(body).expect("utf8"),
                    "GET /ipc-small | "
                );
            }
            other => panic!("expected small response, got {other:?}"),
        }

        // 2. Large (> 64 KiB) SHM-backed HTTP/3 fetch over net_ipc.
        let large = conn
            .fetch_blocking(NetFetchRequest {
                request_id: 2,
                tab_id: TabId::new(),
                container_id: container.clone(),
                method: "GET".to_owned(),
                url: format!("https://localhost:{h3_port}/large"),
                headers: Vec::new(),
                top_level_url: None,
                resource_kind: ResourceKind::XhrFetch,
                is_main_frame: false,
                body: Vec::new(),
            })
            .expect("large net_ipc fetch");
        match large {
            NetFetchResult::Response { head, body } => {
                assert_eq!(head.status, 200);
                assert_eq!(head.version, NetHttpVersion::Http3);
                assert_eq!(body.len(), 96 * 1024);
                assert!(body.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));
                assert!(
                    conn.stats().shm_payloads_received >= 1,
                    "expected SHM handoff for 96 KiB payload"
                );
            }
            other => panic!("expected large response, got {other:?}"),
        }

        // 3. Privacy-blocked tracker fetch over net_ipc.
        let blocked = conn
            .fetch_blocking(NetFetchRequest {
                request_id: 3,
                tab_id: TabId::new(),
                container_id: container.clone(),
                method: "GET".to_owned(),
                url: "https://doubleclick.net/pixel.gif".to_owned(),
                headers: Vec::new(),
                top_level_url: Some("https://example.org/".to_owned()),
                resource_kind: ResourceKind::Image,
                is_main_frame: false,
                body: Vec::new(),
            })
            .expect("blocked net_ipc fetch");
        assert!(
            matches!(blocked, NetFetchResult::Blocked { .. }),
            "expected NetFetchResult::Blocked, got {blocked:?}"
        );

        // 4. WebTransport session + datagram echo over net_ipc.
        conn.send(&NetIpcMessage::WtOpen(NetWtOpenRequest {
            session_id: 42,
            tab_id: TabId::new(),
            container_id: container,
            url: format!("https://localhost:{wt_port}/wt"),
            top_level_url: None,
            initiator_origin: None,
            server_certificate_hashes: Vec::new(),
        }))
        .expect("send WtOpen");

        let opened = conn.recv().expect("recv WtOpened").expect("some msg");
        assert!(
            matches!(opened, NetIpcMessage::WtOpened { session_id: 42, .. }),
            "expected WtOpened, got {opened:?}"
        );

        conn.send(&NetIpcMessage::WtDatagram {
            session_id: 42,
            payload: b"ipc-wt-ping".to_vec(),
        })
        .expect("send WtDatagram");

        let dgram = conn.recv().expect("recv WtDatagram").expect("some msg");
        match dgram {
            NetIpcMessage::WtDatagram {
                session_id: 42,
                payload,
            } => assert_eq!(payload, b"echo:ipc-wt-ping"),
            other => panic!("expected WtDatagram echo, got {other:?}"),
        }

        // P1-14: Immediate WtStreamOpen + WtStreamData back-to-back must NOT drop data!
        conn.send(&NetIpcMessage::WtStreamOpen {
            session_id: 42,
            stream_id: 7,
            bidirectional: true,
        })
        .expect("send WtStreamOpen");
        conn.send(&NetIpcMessage::WtStreamData {
            session_id: 42,
            stream_id: 7,
            data: b"immediate-bidi-payload".to_vec(),
            fin: true,
        })
        .expect("send WtStreamData");

        let mut bi_collected = Vec::new();
        loop {
            match conn.recv().expect("recv WtStreamData").expect("some msg") {
                NetIpcMessage::WtStreamData {
                    session_id: 42,
                    stream_id: 7,
                    data,
                    fin,
                } => {
                    bi_collected.extend_from_slice(&data);
                    if fin {
                        break;
                    }
                }
                // The broker acknowledges the frame once it is with QUIC.
                NetIpcMessage::WtStreamDataAck {
                    session_id: 42,
                    stream_id: 7,
                    bytes: 22,
                } => {}
                other => panic!("expected WtStreamData echo, got {other:?}"),
            }
        }
        assert_eq!(bi_collected, b"bi-echo:immediate-bidi-payload");

        conn.send(&NetIpcMessage::WtClose {
            session_id: 42,
            code: 0,
            reason: "done".to_owned(),
        })
        .expect("send WtClose");
    })
    .await
    .expect("client task joined");

    // 5. Verify `zero_network_sockets` sandbox policy contract.
    #[cfg(target_os = "macos")]
    {
        let sbpl = browser_ipc::sandbox::build_sbpl_profile_with_options(
            &SandboxConfig::default(),
            SandboxOptions::zero_network(),
        )
        .expect("build zero-network SBPL");
        assert!(sbpl.contains("(deny network*)"));
        assert!(!sbpl.contains("network-outbound"));
        assert!(!sbpl.contains("network-inbound"));
        assert!(!sbpl.contains("network-bind"));
    }

    server.shutdown();
    h3_handle.abort();
    wt_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn fable_hardening_bound_container_fetch_cancel_body_cap_and_html_encoding() {
    // Plain HTTP/1.1 test server exposing:
    // - `/oversized`: streams 16 KiB (used to verify incremental body cap at 4 KiB -> P1-6)
    // - `/gzip-html`: returns raw gzip bytes with `Content-Encoding: gzip` (must NOT be filtered -> P1-7)
    // - `/plain-html`: returns uncompressed HTML with `<a ping="https://t.test">` (filtered + Content-Length updated -> P1-7)
    // - `/slow`: sleeps 5 seconds (used to verify FetchCancel aborts immediately -> P1-5)
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind plain http server");
    let http_port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let Ok(n) = tcp.read(&mut req_buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/oversized" => {
                        let body = vec![b'A'; 16 * 1024];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(head.as_bytes()).await;
                        let _ = tcp.write_all(&body).await;
                    }
                    "/gzip-html" => {
                        let fake_gzip: &[u8] = &[0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb, 0xcc, 0xdd];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            fake_gzip.len()
                        );
                        let _ = tcp.write_all(head.as_bytes()).await;
                        let _ = tcp.write_all(fake_gzip).await;
                    }
                    "/plain-html" => {
                        let html = b"<html><body><a href=\"/ok\" ping=\"https://tracker.test\">hi</a></body></html>";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            html.len()
                        );
                        let _ = tcp.write_all(head.as_bytes()).await;
                        let _ = tcp.write_all(html).await;
                    }
                    "/slow" => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let _ = tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
                            .await;
                    }
                    _ => {
                        let _ = tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    }
                }
                let _ = tcp.shutdown().await;
            });
        }
    });

    let broker = build_test_broker();
    let alt_svc = Arc::new(AltSvcCache::new());
    let client = UnifiedHttpClient::new(
        Arc::clone(&broker),
        Arc::clone(&alt_svc),
        UnifiedHttpConfig {
            max_response_body_bytes: 4096,
            ..UnifiedHttpConfig::default()
        },
    )
    .expect("create client");
    let container = ContainerId::default_container();

    // P1-6: Oversized HTTP/1.1 response is rejected incrementally at 4 KiB cap.
    let oversized = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: format!("http://127.0.0.1:{http_port}/oversized"),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::XhrFetch,
            source_url: None,
            top_level_url: None,
            is_main_frame: false,
            prefer_h3: false,
        })
        .await;
    assert!(
        oversized.is_err(),
        "expected oversized response to be rejected, got {oversized:?}"
    );

    // P1-7: Compressed `Content-Encoding: gzip` HTML is passed through untouched.
    let gzip_out = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: format!("http://127.0.0.1:{http_port}/gzip-html"),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::Document,
            source_url: None,
            top_level_url: None,
            is_main_frame: true,
            prefer_h3: false,
        })
        .await
        .expect("gzip html fetch");
    match gzip_out {
        UnifiedFetchOutcome::Response { body, .. } => {
            assert_eq!(body, vec![0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb, 0xcc, 0xdd]);
        }
        other => panic!("expected response, got {other:?}"),
    }

    // P1-7: Uncompressed HTML is filtered and Content-Length is updated to exact filtered length.
    let plain_out = client
        .fetch(&UnifiedFetchRequest {
            method: "GET".to_owned(),
            url: format!("http://127.0.0.1:{http_port}/plain-html"),
            headers: Vec::new(),
            body: Vec::new(),
            container_id: container.clone(),
            tab_id: TabId::new(),
            resource_kind: ResourceKind::Document,
            source_url: None,
            top_level_url: None,
            is_main_frame: true,
            prefer_h3: false,
        })
        .await
        .expect("plain html fetch");
    match plain_out {
        UnifiedFetchOutcome::Response { headers, body, .. } => {
            let text = String::from_utf8(body.clone()).expect("utf8");
            assert!(!text.contains("ping="), "expected ping attribute stripped: {text}");
            let cl = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.as_str());
            assert_eq!(cl, Some(body.len().to_string().as_str()));
        }
        other => panic!("expected response, got {other:?}"),
    }

    // P1-3 (broker-bound container_id) + P1-5 (FetchCancel aborts in-flight fetch).
    let cert = generate_ephemeral_localhost_cert();
    let (h3_port, h3_handle) = spawn_h3_test_server(&cert).await;
    let bound_container = ContainerId::work();
    let spoofed_container = ContainerId::personal();

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let tmp_dir =
        std::env::temp_dir().join(format!("damascus-fable-ipc-{}-{unique}", std::process::id()));
    let sock_path = tmp_dir.join("net.sock");

    let mut server = PrivacyBroker::start_net_ipc_server(
        Arc::clone(&broker),
        sock_path.clone(),
        tokio::runtime::Handle::current(),
        NetIpcServerConfig {
            http: UnifiedHttpConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                ..UnifiedHttpConfig::default()
            },
            webtransport: WebTransportConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                connect_timeout: Duration::from_secs(5),
                // These tests reach localhost servers without a page: fixture mode.
                allow_private_network_fixtures: true,
            },
            prefer_h3: true,
            bound_container_id: Some(bound_container.clone()),
        },
    )
    .expect("start_net_ipc_server");

    let sock_for_client = sock_path.clone();
    let spoofed_clone = spoofed_container.clone();
    tokio::task::spawn_blocking(move || {
        let mut conn = NetIpcConnection::connect(&sock_for_client).expect("connect");

        // Send a request claiming `spoofed_container`; broker MUST bind it to `bound_container`.
        let res = conn
            .fetch_blocking(NetFetchRequest {
                request_id: 100,
                tab_id: TabId::new(),
                container_id: spoofed_clone.clone(),
                method: "GET".to_owned(),
                url: format!("https://localhost:{h3_port}/bound-check"),
                headers: Vec::new(),
                top_level_url: None,
                resource_kind: ResourceKind::XhrFetch,
                is_main_frame: false,
                body: Vec::new(),
            })
            .expect("fetch");
        assert!(matches!(res, NetFetchResult::Response { .. }));

        // P1-5: Start slow request 200, immediately send FetchCancel { request_id: 200 },
        // then send fast request 201 and assert 201 completes quickly without waiting 5s!
        conn.send(&NetIpcMessage::FetchStart(NetFetchRequest {
            request_id: 200,
            tab_id: TabId::new(),
            container_id: spoofed_clone.clone(),
            method: "GET".to_owned(),
            url: format!("http://127.0.0.1:{http_port}/slow"),
            headers: Vec::new(),
            top_level_url: None,
            resource_kind: ResourceKind::XhrFetch,
            is_main_frame: false,
            body: Vec::new(),
        }))
        .expect("send slow");
        conn.send(&NetIpcMessage::FetchCancel { request_id: 200 })
            .expect("send cancel");

        let started = std::time::Instant::now();
        let fast = conn
            .fetch_blocking(NetFetchRequest {
                request_id: 201,
                tab_id: TabId::new(),
                container_id: spoofed_clone,
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{http_port}/fast"),
                headers: Vec::new(),
                top_level_url: None,
                resource_kind: ResourceKind::XhrFetch,
                is_main_frame: false,
                body: Vec::new(),
            })
            .expect("fast fetch after cancel");
        assert!(matches!(fast, NetFetchResult::Response { .. }));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "fast request after FetchCancel took {:?}",
            started.elapsed()
        );
    })
    .await
    .expect("client joined");

    // Verify Alt-Svc was recorded under `bound_container`, NOT `spoofed_container`!
    assert_eq!(
        server
            .alt_svc()
            .lookup_h3_endpoint(&bound_container, "localhost", "https", "localhost", h3_port),
        Some(("localhost".to_owned(), h3_port))
    );
    assert_eq!(
        server.alt_svc().lookup_h3_endpoint(
            &spoofed_container,
            "localhost",
            "https",
            "localhost",
            h3_port
        ),
        None
    );

    server.shutdown();
    h3_handle.abort();
    server_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// The private-network guard, with the guard ON (the default): the destination's address space
/// must not be more private than the initiating page's (public < private < loopback).
#[tokio::test]
async fn webtransport_private_network_guard_refuses_more_private_destinations() {
    let cert = generate_ephemeral_localhost_cert();
    let (wt_port, _uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;

    let guarded = WebTransportBroker::new(
        build_test_broker(),
        WebTransportConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            connect_timeout: Duration::from_secs(5),
            ..WebTransportConfig::default()
        },
    );
    assert!(!WebTransportConfig::default().allow_private_network_fixtures);
    let fixture_mode = WebTransportBroker::new(
        build_test_broker(),
        WebTransportConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            connect_timeout: Duration::from_secs(5),
            allow_private_network_fixtures: true,
        },
    );
    // Opens a session to `url` for a page with this frame origin and top-level URL, and returns
    // the whole error chain when it is refused.
    let open = |broker: WebTransportBroker, url: String, origin: Option<&str>, top: Option<&str>| {
        let req = WebTransportOpenRequest {
            url,
            container_id: ContainerId::default_container(),
            tab_id: TabId::new(),
            source_url: top.map(str::to_owned),
            initiator_origin: origin.map(str::to_owned),
            server_certificate_hashes: Vec::new(),
            protocols: Vec::new(),
        };
        async move {
            match broker.open_session(&req).await {
                Ok(session) => {
                    session.close(0, b"");
                    Ok(())
                }
                Err(err) => Err(format!("{err:#}")),
            }
        }
    };
    let by_name = format!("https://localhost:{wt_port}/wt");
    let by_ipv4 = format!("https://127.0.0.1:{wt_port}/wt");
    let by_mapped_ipv6 = format!("https://[::ffff:127.0.0.1]:{wt_port}/wt");
    const PUBLIC: (Option<&str>, Option<&str>) =
        (Some("https://example.com"), Some("https://example.com/page"));
    const LOOPBACK: (Option<&str>, Option<&str>) =
        (Some("http://localhost:3000"), Some("http://localhost:3000/app"));

    // A public page cannot reach a loopback literal...
    let err = open(guarded.clone(), by_ipv4.clone(), PUBLIC.0, PUBLIC.1)
        .await
        .expect_err("public page -> 127.0.0.1 must be refused");
    assert!(err.contains("private-network guard"), "{err}");
    // ...nor its IPv4-mapped IPv6 form...
    let err = open(guarded.clone(), by_mapped_ipv6.clone(), PUBLIC.0, PUBLIC.1)
        .await
        .expect_err("public page -> ::ffff:127.0.0.1 must be refused");
    assert!(err.contains("private-network guard"), "{err}");
    // ...nor a host name that resolves to a non-public address: the resolved address is what
    // is judged, not the name.
    let err = open(guarded.clone(), by_name.clone(), PUBLIC.0, PUBLIC.1)
        .await
        .expect_err("public page -> name resolving to loopback must be refused");
    assert!(err.contains("no permitted IP addresses resolved"), "{err}");

    // An unknown initiator is public. So is an opaque or `file:` one.
    for (origin, top) in [
        (None, None),
        (Some("null"), Some("https://example.com/")),
        (Some("file://"), Some("file:///tmp/page.html")),
    ] {
        open(guarded.clone(), by_name.clone(), origin, top)
            .await
            .expect_err("an unknown, opaque or file: initiator is public");
    }
    // The less private of frame and top-level document decides.
    open(guarded.clone(), by_name.clone(), LOOPBACK.0, PUBLIC.1)
        .await
        .expect_err("a loopback frame inside a public page is public");
    open(guarded.clone(), by_name.clone(), PUBLIC.0, LOOPBACK.1)
        .await
        .expect_err("a public frame inside a loopback page is public");
    // A page on a private address can reach private and public addresses, not loopback.
    let err = open(
        guarded.clone(),
        by_ipv4.clone(),
        Some("http://192.168.1.20:8080"),
        Some("http://192.168.1.20:8080/"),
    )
    .await
    .expect_err("private page -> loopback must be refused");
    assert!(err.contains("private-network guard"), "{err}");

    // An initiator that is not a serialized origin is refused outright, in either mode: it
    // would otherwise be sent to the server as the Origin header.
    for broker in [&guarded, &fixture_mode] {
        for origin in ["http://localhost:3000/app", "http://localhost\r\nx: y", "localhost"] {
            let err = open(broker.clone(), by_name.clone(), Some(origin), LOOPBACK.1)
                .await
                .expect_err("a malformed origin must be refused");
            assert!(err.contains("not a serialized origin"), "{err}");
        }
    }

    // A loopback page may connect to loopback with the guard on: local development works.
    open(guarded.clone(), by_name.clone(), LOOPBACK.0, LOOPBACK.1)
        .await
        .expect("loopback page -> loopback is allowed without the fixture flag");
    open(
        guarded.clone(),
        by_name.clone(),
        Some("http://127.0.0.1:8000"),
        Some("http://[::1]:8000/"),
    )
    .await
    .expect("loopback literals are loopback origins");

    // The fixture flag restores the behaviour without the guard...
    open(fixture_mode.clone(), by_name.clone(), PUBLIC.0, PUBLIC.1)
        .await
        .expect("fixture mode: public page -> loopback is allowed");
    open(fixture_mode.clone(), by_name.clone(), None, None)
        .await
        .expect("fixture mode: unknown initiator -> loopback is allowed");
    // ...but cloud-metadata addresses stay refused for everyone, before anything is sent.
    for broker in [&guarded, &fixture_mode] {
        let err = open(
            broker.clone(),
            "https://169.254.169.254/wt".to_owned(),
            LOOPBACK.0,
            LOOPBACK.1,
        )
        .await
        .expect_err("cloud metadata must be refused");
        assert!(err.contains("cloud metadata"), "{err}");
    }

    wt_handle.abort();
}

/// The guard as the renderer meets it: over `net_ipc`, with the default server configuration.
#[tokio::test]
async fn net_ipc_webtransport_private_network_guard_uses_the_initiator_sent_in_wt_open() {
    let cert = generate_ephemeral_localhost_cert();
    let (wt_port, _uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let tmp_dir =
        std::env::temp_dir().join(format!("damascus-net-ipc-pna-{}-{unique}", std::process::id()));
    let sock_path = tmp_dir.join("broker-net.sock");
    let mut server = PrivacyBroker::start_net_ipc_server(
        build_test_broker(),
        sock_path.clone(),
        tokio::runtime::Handle::current(),
        NetIpcServerConfig {
            webtransport: WebTransportConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                connect_timeout: Duration::from_secs(5),
                ..WebTransportConfig::default()
            },
            ..NetIpcServerConfig::default()
        },
    )
    .expect("start_net_ipc_server");

    tokio::task::spawn_blocking(move || {
        let mut conn = NetIpcConnection::connect(&sock_path).expect("connect net_ipc");
        let mut open = |session_id: u64, origin: Option<&str>, top: Option<&str>| {
            conn.send(&NetIpcMessage::WtOpen(NetWtOpenRequest {
                session_id,
                tab_id: TabId::new(),
                container_id: ContainerId::default_container(),
                url: format!("https://localhost:{wt_port}/wt"),
                top_level_url: top.map(str::to_owned),
                initiator_origin: origin.map(str::to_owned),
                server_certificate_hashes: Vec::new(),
            }))
            .expect("send WtOpen");
            loop {
                match conn.recv().expect("recv").expect("a reply") {
                    NetIpcMessage::WtOpened { session_id: id, .. } if id == session_id => {
                        break true;
                    }
                    NetIpcMessage::WtError { session_id: id, .. } if id == session_id => {
                        break false;
                    }
                    _ => {}
                }
            }
        };
        assert!(
            !open(1, Some("https://example.com"), Some("https://example.com/")),
            "a public page must not reach a loopback server"
        );
        assert!(!open(2, None, None), "an unknown initiator is public");
        assert!(
            open(3, Some("http://localhost:8080"), Some("http://localhost:8080/")),
            "a loopback page may reach a loopback server"
        );
    })
    .await
    .expect("net_ipc client");

    server.shutdown();
    wt_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Polls `condition` for up to five seconds.
async fn eventually(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    condition()
}

/// File descriptors this process has open.
fn open_fd_count() -> usize {
    std::fs::read_dir("/dev/fd").map_or(0, Iterator::count)
}

fn start_fixture_mode_net_ipc_server(
    cert: &EphemeralCert,
    name: &str,
    connect_timeout: Duration,
) -> (privacy_broker::NetIpcServerHandle, std::path::PathBuf, std::path::PathBuf) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let tmp_dir =
        std::env::temp_dir().join(format!("damascus-net-ipc-{name}-{}-{unique}", std::process::id()));
    let sock_path = tmp_dir.join("broker-net.sock");
    let server = PrivacyBroker::start_net_ipc_server(
        build_test_broker(),
        sock_path.clone(),
        tokio::runtime::Handle::current(),
        NetIpcServerConfig {
            webtransport: WebTransportConfig {
                extra_root_certs: vec![cert.cert_der.clone()],
                connect_timeout,
                // The test reaches localhost servers without a page: fixture mode.
                allow_private_network_fixtures: true,
            },
            ..NetIpcServerConfig::default()
        },
    )
    .expect("start_net_ipc_server");
    (server, sock_path, tmp_dir)
}

fn wt_open(session_id: u64, url: &str) -> NetIpcMessage {
    NetIpcMessage::WtOpen(NetWtOpenRequest {
        session_id,
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: url.to_owned(),
        top_level_url: None,
        initiator_origin: None,
        server_certificate_hashes: Vec::new(),
    })
}

/// A page that loops `new WebTransport(url).close()` against a host that never answers must
/// not pile up sockets in the broker, and sessions are capped per renderer connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn net_ipc_webtransport_close_cancels_the_connect_and_sessions_are_capped() {
    let cert = generate_ephemeral_localhost_cert();
    // A UDP port that takes packets and never answers.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind blackhole");
    let url = format!("https://127.0.0.1:{}/wt", blackhole.local_addr().unwrap().port());
    // A connect that is not cancelled would hold its socket for a minute.
    let (mut server, sock_path, tmp_dir) =
        start_fixture_mode_net_ipc_server(&cert, "cap", Duration::from_secs(60));
    assert_eq!(server.webtransport_sessions(), 0);

    // 1. Rapid open/close cycles leave nothing behind.
    const CYCLES: u64 = 300;
    let fds_before = open_fd_count();
    let cycle_url = url.clone();
    let mut conn = tokio::task::spawn_blocking(move || {
        let mut conn = NetIpcConnection::connect(&sock_path).expect("connect net_ipc");
        for session_id in 1..=CYCLES {
            conn.send(&wt_open(session_id, &cycle_url)).expect("send WtOpen");
            conn.send(&NetIpcMessage::WtClose {
                session_id,
                code: 0,
                reason: String::new(),
            })
            .expect("send WtClose");
        }
        conn
    })
    .await
    .expect("client");
    assert!(
        eventually(|| server.webtransport_sessions() == 0).await,
        "{} sessions still connecting after they were closed",
        server.webtransport_sessions()
    );
    // Each connecting session held a UDP socket. Other tests of this binary open and close
    // descriptors meanwhile, hence the margin; 300 leaked sockets are far beyond it.
    assert!(
        eventually(|| open_fd_count() < fds_before + 100).await,
        "descriptors before: {fds_before}, after: {}",
        open_fd_count()
    );

    // 2. The cap: open + opening sessions per connection.
    let cap = privacy_broker::net_ipc_server::MAX_WT_SESSIONS_PER_CONN as u64;
    let cap_url = url.clone();
    let mut conn = tokio::task::spawn_blocking(move || {
        for session_id in 1000..1000 + cap {
            conn.send(&wt_open(session_id, &cap_url)).expect("send WtOpen");
        }
        // One more is refused at once, while the others are still connecting.
        conn.send(&wt_open(5000, &cap_url)).expect("send WtOpen");
        match conn.recv().expect("recv").expect("a reply") {
            NetIpcMessage::WtError { session_id: 5000, .. } => {}
            other => panic!("expected the session over the cap to be refused, got {other:?}"),
        }
        // A session id that is in use is ignored: the session that has it is not disturbed,
        // and no reply names it. (The next reply is the refusal of 5001.)
        conn.send(&wt_open(1000, &cap_url)).expect("send WtOpen");
        conn.send(&wt_open(5001, &cap_url)).expect("send WtOpen");
        match conn.recv().expect("recv").expect("a reply") {
            NetIpcMessage::WtError { session_id: 5001, .. } => {}
            other => panic!("expected only the refusal of session 5001, got {other:?}"),
        }
        conn
    })
    .await
    .expect("client");
    assert_eq!(server.webtransport_sessions() as u64, cap);

    // 3. Closing them frees the cap, and a disconnect cancels whatever is left.
    let again_url = url.clone();
    let conn = tokio::task::spawn_blocking(move || {
        for session_id in 1000..1000 + cap - 3 {
            conn.send(&NetIpcMessage::WtClose {
                session_id,
                code: 0,
                reason: String::new(),
            })
            .expect("send WtClose");
        }
        conn.send(&wt_open(6000, &again_url)).expect("send WtOpen");
        conn
    })
    .await
    .expect("client");
    assert!(
        eventually(|| server.webtransport_sessions() == 4).await,
        "{} sessions",
        server.webtransport_sessions()
    );
    drop(conn);
    assert!(
        eventually(|| server.webtransport_sessions() == 0).await,
        "{} sessions survive their renderer",
        server.webtransport_sessions()
    );

    server.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// A renderer cannot make the broker hold unbounded streams or stream data, and no stream can
/// stall the thread that reads the renderer's frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn net_ipc_webtransport_streams_are_capped_and_never_block_the_reader() {
    use browser_ipc::net_ipc::WT_STREAM_SEND_WINDOW_BYTES;

    let cert = generate_ephemeral_localhost_cert();
    let (wt_port, _uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;
    let (mut server, sock_path, tmp_dir) =
        start_fixture_mode_net_ipc_server(&cert, "streams", Duration::from_secs(5));

    tokio::task::spawn_blocking(move || {
        let mut conn = NetIpcConnection::connect(&sock_path).expect("connect net_ipc");
        // The next frame about a stream being refused or stopped, skipping everything else.
        fn next_stop(conn: &mut NetIpcConnection) -> u64 {
            loop {
                if let NetIpcMessage::WtStreamStop { stream_id, .. } =
                    conn.recv().expect("recv").expect("a frame")
                {
                    return stream_id;
                }
            }
        }
        conn.send(&wt_open(1, &format!("https://localhost:{wt_port}/wt")))
            .expect("send WtOpen");
        assert!(matches!(
            conn.recv().expect("recv").expect("a reply"),
            NetIpcMessage::WtOpened { session_id: 1, .. }
        ));
        let open = |conn: &mut NetIpcConnection, stream_id: u64| {
            conn.send(&NetIpcMessage::WtStreamOpen {
                session_id: 1,
                stream_id,
                bidirectional: false,
            })
            .expect("send WtStreamOpen");
        };

        // The server allows far fewer concurrent streams than the cap, so most of these wait
        // in the broker to be opened. None is refused...
        let cap = privacy_broker::net_ipc_server::MAX_WT_STREAMS_PER_SESSION as u64;
        for stream_id in 1..=cap {
            open(&mut conn, stream_id);
        }
        // ...but one more is, as if the peer had stopped it.
        open(&mut conn, cap + 1);
        assert_eq!(next_stop(&mut conn), cap + 1);

        // A stream reset while it waits to be opened stops counting against the cap.
        conn.send(&NetIpcMessage::WtStreamReset {
            session_id: 1,
            stream_id: cap,
            code: 0,
        })
        .expect("send WtStreamReset");
        std::thread::sleep(Duration::from_millis(300));
        open(&mut conn, cap + 2);
        open(&mut conn, cap + 3);
        assert_eq!(next_stop(&mut conn), cap + 3, "stream {} took the freed slot", cap + 2);

        // Data for a stream that cannot make progress is held up to the send window. A
        // renderer that sends more loses the stream; the reader thread does not wait for it.
        let waiting = cap - 1;
        let frame = vec![0x5a; 64 * 1024];
        for _ in 0..WT_STREAM_SEND_WINDOW_BYTES as usize / frame.len() {
            conn.send(&NetIpcMessage::WtStreamData {
                session_id: 1,
                stream_id: waiting,
                data: frame.clone(),
                fin: false,
            })
            .expect("send WtStreamData");
        }
        conn.send(&NetIpcMessage::WtStreamData {
            session_id: 1,
            stream_id: waiting,
            data: vec![1],
            fin: false,
        })
        .expect("send WtStreamData");
        assert_eq!(next_stop(&mut conn), waiting);

        // The connection still serves the session: a datagram is echoed.
        conn.send(&NetIpcMessage::WtDatagram {
            session_id: 1,
            payload: b"still-here".to_vec(),
        })
        .expect("send WtDatagram");
        loop {
            if let NetIpcMessage::WtDatagram { payload, .. } =
                conn.recv().expect("recv").expect("a frame")
            {
                assert_eq!(payload, b"echo:still-here");
                break;
            }
        }

        // Data on a stream that is open is acknowledged frame by frame once it is with QUIC.
        conn.send(&NetIpcMessage::WtStreamData {
            session_id: 1,
            stream_id: 1,
            data: b"hello".to_vec(),
            fin: true,
        })
        .expect("send WtStreamData");
        loop {
            if let NetIpcMessage::WtStreamDataAck { stream_id, bytes, .. } =
                conn.recv().expect("recv").expect("a frame")
            {
                assert_eq!((stream_id, bytes), (1, 5));
                break;
            }
        }
    })
    .await
    .expect("net_ipc client");

    assert!(
        eventually(|| server.webtransport_sessions() == 0).await,
        "the session must end with its renderer"
    );
    server.shutdown();
    wt_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Without `serverCertificateHashes` the server's certificate must chain to a trusted root:
/// the self-signed test certificate is refused unless it is configured as one.
#[tokio::test]
async fn webtransport_without_certificate_hashes_requires_a_trusted_certificate() {
    let cert = generate_ephemeral_localhost_cert();
    let (wt_port, _uni_rx, wt_handle) = spawn_webtransport_test_server(&cert).await;
    let request = WebTransportOpenRequest {
        url: format!("https://localhost:{wt_port}/wt"),
        container_id: ContainerId::default_container(),
        tab_id: TabId::new(),
        source_url: None,
        initiator_origin: None,
        server_certificate_hashes: Vec::new(),
        protocols: Vec::new(),
    };

    let web_pki_only = WebTransportBroker::new(
        build_test_broker(),
        WebTransportConfig {
            extra_root_certs: Vec::new(),
            connect_timeout: Duration::from_secs(5),
            allow_private_network_fixtures: true,
        },
    );
    let err = match web_pki_only.open_session(&request).await {
        Ok(_) => panic!("a self-signed certificate must not be accepted"),
        Err(err) => format!("{err:#}"),
    };
    assert!(!err.contains("timed out"), "refused by the handshake, not by a timeout: {err}");

    // The same server is reachable once its certificate is a configured root, so the refusal
    // above was about trust and nothing else.
    let trusting = WebTransportBroker::new(
        build_test_broker(),
        WebTransportConfig {
            extra_root_certs: vec![cert.cert_der.clone()],
            connect_timeout: Duration::from_secs(5),
            allow_private_network_fixtures: true,
        },
    );
    trusting
        .open_session(&request)
        .await
        .expect("trusted certificate")
        .close(0, b"");

    wt_handle.abort();
}
