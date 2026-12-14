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

    // `Alt-Svc` header from the H3 response was recorded in the container-partitioned cache!
    assert_eq!(
        alt_svc.lookup_h3_endpoint(&container, "https", "localhost", h3_port),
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
    assert!(alt_svc.is_h3_in_cooldown(&container, "https", "localhost", tcp_port));
    assert_eq!(
        alt_svc.lookup_h3_endpoint(&container, "https", "localhost", tcp_port),
        None
    );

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
            },
            prefer_h3: true,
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
