//! Pure-Rust WebTransport over HTTP/3 (`wtransport` + `quinn` + `rustls`/`ring`)
//! enforced through `PrivacyBroker`'s DNS/CNAME sinkhole, adblock, and cloud-metadata SSRF guard.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use browser_core::{ContainerId, ResourceKind, TabId};
use rustls::pki_types::CertificateDer;
use url::Url;
use wtransport::config::{DnsLookupFuture, DnsResolver};
use wtransport::tls::Sha256Digest;

use crate::policy::normalize_host;
use crate::proxy::is_blocked_cloud_metadata_ip;
use crate::sinkhole::SinkholeVerdict;
use crate::{EvaluateRequest, PrivacyBroker, PrivacyDecision};

/// Configuration for [`WebTransportBroker`].
#[derive(Clone, Debug)]
pub struct WebTransportConfig {
    /// Additional trusted root CA certificates (used for local integration tests / enterprise roots).
    pub extra_root_certs: Vec<CertificateDer<'static>>,
    /// Upper bound on establishing a WebTransport QUIC/HTTP/3 session.
    pub connect_timeout: Duration,
}

impl Default for WebTransportConfig {
    fn default() -> Self {
        Self {
            extra_root_certs: Vec::new(),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

/// Parameters for opening a WebTransport session through [`WebTransportBroker`].
#[derive(Clone, Debug)]
pub struct WebTransportOpenRequest {
    pub url: String,
    pub container_id: ContainerId,
    pub tab_id: TabId,
    pub source_url: Option<String>,
    /// Optional W3C `WebTransportOptions.serverCertificateHashes` (SHA-256 leaf cert pinning).
    pub server_certificate_hashes: Vec<[u8; 32]>,
    pub protocols: Vec<String>,
}

/// Active WebTransport session backed by `wtransport::Connection` (QUIC + HTTP/3).
pub struct WebTransportSession {
    connection: wtransport::Connection,
}

impl WebTransportSession {
    /// Opens a client-initiated bidirectional WebTransport stream.
    pub async fn open_bi(&self) -> Result<(wtransport::SendStream, wtransport::RecvStream)> {
        let opening = self
            .connection
            .open_bi()
            .await
            .context("WebTransport open_bi failed")?;
        opening
            .await
            .context("WebTransport open_bi stream handshake failed")
    }

    /// Opens a client-initiated unidirectional WebTransport send stream.
    pub async fn open_uni(&self) -> Result<wtransport::SendStream> {
        let opening = self
            .connection
            .open_uni()
            .await
            .context("WebTransport open_uni failed")?;
        opening
            .await
            .context("WebTransport open_uni stream handshake failed")
    }

    /// Accepts a server-initiated bidirectional WebTransport stream.
    pub async fn accept_bi(&self) -> Result<(wtransport::SendStream, wtransport::RecvStream)> {
        self.connection
            .accept_bi()
            .await
            .context("WebTransport accept_bi failed")
    }

    /// Accepts a server-initiated unidirectional WebTransport receive stream.
    pub async fn accept_uni(&self) -> Result<wtransport::RecvStream> {
        self.connection
            .accept_uni()
            .await
            .context("WebTransport accept_uni failed")
    }

    /// Sends an unreliable QUIC datagram over this WebTransport session.
    pub fn send_datagram(&self, payload: &[u8]) -> Result<()> {
        self.connection
            .send_datagram(payload)
            .context("WebTransport send_datagram failed")
    }

    /// Receives the next unreliable QUIC datagram on this WebTransport session.
    pub async fn receive_datagram(&self) -> Result<Vec<u8>> {
        let dgram = self
            .connection
            .receive_datagram()
            .await
            .context("WebTransport receive_datagram failed")?;
        Ok(dgram.payload().to_vec())
    }

    /// Returns the maximum payload size for a single QUIC datagram, if negotiated.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    /// Cleanly closes the WebTransport session with an application error code and reason.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.connection.close(error_code.into(), reason);
    }
}

/// Custom `wtransport` DNS resolver that routes every lookup through `PrivacyBroker`'s
/// `DnsUncloaker`, CNAME sinkhole, and cloud-metadata SSRF IP blocklist.
struct PrivacyBrokerDnsResolver {
    broker: Arc<RwLock<PrivacyBroker>>,
    container_id: ContainerId,
}

impl std::fmt::Debug for PrivacyBrokerDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivacyBrokerDnsResolver")
            .field("container_id", &self.container_id)
            .finish()
    }
}

impl DnsResolver for PrivacyBrokerDnsResolver {
    fn resolve(&self, host: &str) -> Pin<Box<dyn DnsLookupFuture>> {
        let broker = Arc::clone(&self.broker);
        let container_id = self.container_id.clone();
        let host_port = host.to_owned();

        Box::pin(async move {
            let (raw_host, port) = split_host_port(&host_port).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid WebTransport host:port '{host_port}'"),
                )
            })?;

            // Literal IP fast-path (still enforces cloud-metadata SSRF block!).
            if let Ok(ip) = raw_host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
                if is_blocked_cloud_metadata_ip(ip) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("blocked WebTransport connection to cloud metadata IP {ip}"),
                    ));
                }
                return Ok(Some(SocketAddr::new(ip, port)));
            }

            let normalized = normalize_host(&raw_host);
            let uncloaker = {
                let guard = broker
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.dns_uncloaker().clone()
            };

            let resolution = uncloaker
                .resolve_for_container(&normalized, container_id.is_ephemeral())
                .await;

            let chain_refs: Vec<&str> = resolution.chain.iter().map(String::as_str).collect();
            let verdict = {
                let guard = broker
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.evaluate_dns_chain(&chain_refs)
            };
            if let SinkholeVerdict::Blocked {
                matched_rule,
                source_id,
                ..
            } = verdict
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "WebTransport DNS/CNAME blocked by {source_id} ({matched_rule}) for {normalized}"
                    ),
                ));
            }

            for ip in resolution.ips {
                if is_blocked_cloud_metadata_ip(ip) {
                    continue;
                }
                return Ok(Some(SocketAddr::new(ip, port)));
            }

            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("no permitted non-metadata IP addresses resolved for {normalized}"),
            ))
        })
    }
}

fn split_host_port(host_port: &str) -> Option<(String, u16)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((ip.to_owned(), port));
    }
    let (h, p) = host_port.rsplit_once(':')?;
    let port = p.parse::<u16>().ok()?;
    if h.is_empty() {
        return None;
    }
    Some((h.to_owned(), port))
}

/// Broker-side WebTransport over HTTP/3 client enforcing full `PrivacyBroker` policy.
#[derive(Clone)]
pub struct WebTransportBroker {
    broker: Arc<RwLock<PrivacyBroker>>,
    config: WebTransportConfig,
}

impl WebTransportBroker {
    /// Creates a new [`WebTransportBroker`] backed by `broker` and `config`.
    #[must_use]
    pub fn new(broker: Arc<RwLock<PrivacyBroker>>, config: WebTransportConfig) -> Self {
        Self { broker, config }
    }

    /// Evaluates privacy policy and opens a WebTransport over HTTP/3 session to `req.url`.
    pub async fn open_session(&self, req: &WebTransportOpenRequest) -> Result<WebTransportSession> {
        let parsed =
            Url::parse(&req.url).with_context(|| format!("invalid WebTransport URL '{}'", req.url))?;
        if parsed.scheme() != "https" {
            bail!(
                "WebTransport requires https:// URL scheme (got '{}')",
                parsed.scheme()
            );
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("WebTransport URL missing host"))?;
        if host.is_empty() {
            bail!("WebTransport URL host cannot be empty");
        }

        // Enforce Layer 0 + Layer 1 privacy policy before opening any QUIC socket.
        let decision = {
            let guard = self
                .broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.evaluate_request(&EvaluateRequest {
                tab_id: req.tab_id,
                container_id: req.container_id.clone(),
                url: req.url.clone(),
                source_url: req.source_url.clone(),
                top_level_url: req.source_url.clone(),
                resource_kind: ResourceKind::XhrFetch,
                is_main_frame: false,
            })
        };

        let effective_url = match decision {
            PrivacyDecision::Blocked { event } => {
                bail!(
                    "WebTransport blocked by privacy policy ({:?}, rule={:?})",
                    event.decision,
                    event.rule
                );
            }
            PrivacyDecision::RedirectSanitized { sanitized_url, .. } => sanitized_url,
            PrivacyDecision::Allow { .. } | PrivacyDecision::Substitute { .. } => req.url.clone(),
        };

        let dns_resolver = PrivacyBrokerDnsResolver {
            broker: Arc::clone(&self.broker),
            container_id: req.container_id.clone(),
        };

        let client_cfg = if !req.server_certificate_hashes.is_empty() {
            let hashes: Vec<Sha256Digest> = req
                .server_certificate_hashes
                .iter()
                .copied()
                .map(Sha256Digest::new)
                .collect();
            wtransport::ClientConfig::builder()
                .with_bind_default()
                .with_server_certificate_hashes(hashes)
                .dns_resolver(dns_resolver)
                .build()
        } else {
            let tls_config = build_webtransport_tls_config(&self.config.extra_root_certs)?;
            wtransport::ClientConfig::builder()
                .with_bind_default()
                .with_custom_tls(tls_config)
                .dns_resolver(dns_resolver)
                .build()
        };

        let endpoint = wtransport::Endpoint::client(client_cfg)
            .context("failed to initialize wtransport client endpoint")?;

        let connection = tokio::time::timeout(
            self.config.connect_timeout,
            endpoint.connect(&effective_url),
        )
        .await
        .map_err(|_| anyhow!("WebTransport connect timed out for {effective_url}"))?
        .with_context(|| format!("WebTransport connect failed for {effective_url}"))?;

        Ok(WebTransportSession { connection })
    }
}

fn build_webtransport_tls_config(
    extra_root_certs: &[CertificateDer<'static>],
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_root_certs {
        roots
            .add(cert.clone())
            .context("failed to add extra root CA certificate to WebTransport trust store")?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("failed to configure TLS 1.3 for WebTransport")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}
