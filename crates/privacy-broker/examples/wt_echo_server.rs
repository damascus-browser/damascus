//! A WebTransport echo server for test harnesses (`scripts/compat_audit.py`). It is an
//! example, so it is built only on request and is not part of any shipped binary:
//!
//! ```text
//! cargo build --release -p privacy-broker --example wt_echo_server
//! ```
//!
//! It listens on `127.0.0.1` on a free UDP port with a fresh self-signed certificate that
//! browsers accept through `serverCertificateHashes` (ECDSA P-256, valid for ten days), and
//! prints one line of JSON on stdout: `{"port": <port>, "cert_sha256": "<hex digest>"}`.
//!
//! Per session it echoes every datagram with an `echo:` prefix, and answers every
//! client-initiated bidirectional stream, once the client finishes it, with `bi-echo:`
//! followed by what it received. It exits when its stdin closes, so it never outlives the
//! harness that started it.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// The most a stream may send before the server stops reading it.
const MAX_STREAM_BYTES: usize = 1024 * 1024;

fn identity() -> wtransport::Identity {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("P-256 key");
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .expect("certificate parameters");
    let day = Duration::from_secs(24 * 60 * 60);
    // `serverCertificateHashes` accepts certificates valid for at most 14 days.
    params.not_before = (SystemTime::now() - day).into();
    params.not_after = (SystemTime::now() + 9 * day).into();
    let cert = params.self_signed(&key).expect("self-signed certificate");
    let certificate = wtransport::tls::Certificate::from_der(cert.der().to_vec())
        .expect("certificate for wtransport");
    let private_key = wtransport::tls::PrivateKey::from_der_pkcs8(key.serialize_der());
    wtransport::Identity::new(
        wtransport::tls::CertificateChain::single(certificate),
        private_key,
    )
}

async fn serve(connection: wtransport::Connection) {
    let connection = Arc::new(connection);

    let datagrams = Arc::clone(&connection);
    tokio::spawn(async move {
        while let Ok(datagram) = datagrams.receive_datagram().await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&datagram.payload());
            let _ = datagrams.send_datagram(&reply);
        }
    });

    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        tokio::spawn(async move {
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                received.extend_from_slice(&buf[..n]);
                if received.len() > MAX_STREAM_BYTES {
                    return;
                }
            }
            let mut reply = b"bi-echo:".to_vec();
            reply.extend_from_slice(&received);
            let _ = send.write_all(&reply).await;
            let _ = send.finish().await;
        });
    }
}

fn main() {
    let identity = identity();
    let digest = identity.certificate_chain().as_slice()[0].hash();
    let cert_sha256: String = digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let endpoint = runtime.block_on(async {
        let config = wtransport::ServerConfig::builder()
            .with_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .with_identity(identity)
            .build();
        wtransport::Endpoint::server(config).expect("bind the WebTransport server")
    });
    let port = endpoint.local_addr().expect("server address").port();

    println!("{{\"port\": {port}, \"cert_sha256\": \"{cert_sha256}\"}}");
    std::io::stdout().flush().expect("flush stdout");

    runtime.spawn(async move {
        loop {
            let incoming = endpoint.accept().await;
            tokio::spawn(async move {
                let Ok(request) = incoming.await else {
                    return;
                };
                if let Ok(connection) = request.accept().await {
                    serve(connection).await;
                }
            });
        }
    });

    // Run until the harness goes away or closes our stdin.
    let mut sink = [0u8; 64];
    let mut stdin = std::io::stdin();
    while matches!(stdin.read(&mut sink), Ok(n) if n > 0) {}
}
