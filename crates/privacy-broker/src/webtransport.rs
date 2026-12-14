//! Pure-Rust WebTransport over HTTP/3 (`wtransport` + `quinn` + `rustls`/`ring`)
//! enforced through `PrivacyBroker`'s DNS/CNAME sinkhole, adblock, and cloud-metadata SSRF guard.
//!
//! # Private-network guard
//!
//! A session is refused when the address it would connect to lies in a more private
//! [`AddressSpace`] than the page that asked for it (public < private < loopback), as in the
//! browsers' Private Network Access rule: a public page cannot reach private, link-local,
//! loopback, unspecified, multicast or broadcast addresses; a page on a private address can
//! reach private and public ones but not loopback; a loopback page can reach anything.
//!
//! - The destination is judged by the IP address the QUIC connection is made to: the literal
//!   in the URL, or the address this broker resolved and hands to `wtransport`, checked again
//!   on the established connection. A host name that resolves, or rebinds, to a private
//!   address is therefore refused like the address itself.
//! - The initiator is judged by [`WebTransportOpenRequest::initiator_origin`] and
//!   [`WebTransportOpenRequest::source_url`] (the top-level document), taking the less
//!   private of the two; a missing or opaque one counts as public.
//! - [`WebTransportConfig::allow_private_network_fixtures`] turns the guard off. It is `false`
//!   by default; the shell sets it only from `RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES=1`.
//! - Cloud-metadata addresses are refused unconditionally, whatever the initiator.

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

use crate::address_space::{
    AddressSpace, address_space_of_ip, address_space_of_origin, is_serialized_origin,
};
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
    /// Turns the private-network guard off, for test fixtures served from this machine. The
    /// broker never reads the environment itself: the embedder sets this, and the shell does
    /// so only when `RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES=1`. Cloud-metadata addresses stay
    /// blocked either way.
    pub allow_private_network_fixtures: bool,
}

impl Default for WebTransportConfig {
    fn default() -> Self {
        Self {
            extra_root_certs: Vec::new(),
            connect_timeout: Duration::from_secs(10),
            allow_private_network_fixtures: false,
        }
    }
}

/// Parameters for opening a WebTransport session through [`WebTransportBroker`].
#[derive(Clone, Debug)]
pub struct WebTransportOpenRequest {
    pub url: String,
    pub container_id: ContainerId,
    pub tab_id: TabId,
    /// The URL of the top-level document of the page that opens the session.
    pub source_url: Option<String>,
    /// The serialized origin of the document or worker that opens the session: `"null"` when
    /// it is opaque, `None` when no page is involved. It is sent to the server as the `Origin`
    /// header (none when `None`), and together with `source_url` it decides which address
    /// spaces the session may connect to (see the module documentation).
    ///
    /// `open_session` refuses a value that is not a serialized origin. It cannot tell whether
    /// the value is true: over `net_ipc` it comes from the renderer, so a compromised renderer
    /// can name any origin, as a non-browser client could.
    pub initiator_origin: Option<String>,
    /// Optional W3C `WebTransportOptions.serverCertificateHashes` (SHA-256 leaf cert pinning).
    pub server_certificate_hashes: Vec<[u8; 32]>,
    pub protocols: Vec<String>,
}

/// First HTTP/3 error code reserved for WebTransport stream errors.
const WT_APPLICATION_ERROR_FIRST: u64 = 0x52e4_a40f_a8db;
/// Last HTTP/3 error code reserved for WebTransport stream errors.
const WT_APPLICATION_ERROR_LAST: u64 = 0x52e5_ac98_3162;

/// Maps a 32-bit WebTransport stream error code to the HTTP/3 error code that carries it in
/// `RESET_STREAM` and `STOP_SENDING` (WebTransport over HTTP/3, "Resetting Data Streams").
/// The mapping skips the code points HTTP/3 reserves for greasing (`0x1f * N + 0x21`).
#[must_use]
pub fn webtransport_code_to_http3(code: u32) -> wtransport::VarInt {
    let code = u64::from(code);
    let mapped = WT_APPLICATION_ERROR_FIRST + code + code / 0x1e;
    wtransport::VarInt::try_from_u64(mapped).expect("the WebTransport error range fits a varint")
}

/// The inverse of [`webtransport_code_to_http3`]: `None` for an HTTP/3 error code that is not
/// a WebTransport stream error code.
#[must_use]
pub fn http3_code_to_webtransport(code: wtransport::VarInt) -> Option<u32> {
    let code = code.into_inner();
    if !(WT_APPLICATION_ERROR_FIRST..=WT_APPLICATION_ERROR_LAST).contains(&code)
        || (code - 0x21).is_multiple_of(0x1f)
    {
        return None;
    }
    let shifted = code - WT_APPLICATION_ERROR_FIRST;
    u32::try_from(shifted - shifted / 0x1f).ok()
}

/// How a WebTransport session ended, as observed by [`WebTransportSession::closed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebTransportSessionEnd {
    /// The peer closed the session with an application code and reason.
    ClosedByPeer { code: u32, reason: String },
    /// This side closed the session.
    ClosedLocally,
    /// The connection was lost or failed at the transport level.
    Failed(String),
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

    /// Waits for the session to end and reports how it ended.
    pub async fn closed(&self) -> WebTransportSessionEnd {
        use wtransport::error::ConnectionError;

        match self.connection.closed().await {
            ConnectionError::ApplicationClosed(close) => WebTransportSessionEnd::ClosedByPeer {
                code: u32::try_from(close.code().into_inner()).unwrap_or(u32::MAX),
                reason: String::from_utf8_lossy(close.reason()).into_owned(),
            },
            ConnectionError::LocallyClosed => WebTransportSessionEnd::ClosedLocally,
            other => WebTransportSessionEnd::Failed(other.to_string()),
        }
    }

    /// Closes the session with `error_code` and `reason`.
    ///
    /// Known gap: this closes the QUIC connection (`CONNECTION_CLOSE` of the application
    /// kind, carrying `error_code` and `reason`) and does not first send the
    /// `CLOSE_WEBTRANSPORT_SESSION` capsule on the CONNECT stream, as WebTransport over HTTP/3
    /// asks. `wtransport` 0.7 reads that capsule but has no way to send it: the CONNECT
    /// stream belongs to its private driver. A `wtransport` server reports the code and
    /// reason of the connection close as the session's. Any other server sees the connection
    /// go away with no capsule and no FIN on the CONNECT stream, so it reports the session as
    /// ended abruptly, and the page's close code and reason do not reach its application.
    /// Closes made by the server are not affected: a capsule from the peer is honoured.
    pub fn close(&self, error_code: u32, reason: &[u8]) {
        self.connection.close(error_code.into(), reason);
    }
}

/// Custom `wtransport` DNS resolver that routes every lookup through `PrivacyBroker`'s
/// `DnsUncloaker`, CNAME sinkhole, and cloud-metadata SSRF IP blocklist.
struct PrivacyBrokerDnsResolver {
    broker: Arc<RwLock<PrivacyBroker>>,
    container_id: ContainerId,
    guard: DestinationGuard,
}

/// Decides whether a session may connect to an IP address: never to a cloud-metadata address,
/// and, unless the guard is off, never to an address space more private than the initiator's.
#[derive(Clone, Copy, Debug)]
struct DestinationGuard {
    initiator: AddressSpace,
    private_network_guard: bool,
}

impl DestinationGuard {
    fn new(req: &WebTransportOpenRequest, config: &WebTransportConfig) -> Self {
        // Both the frame and its top-level document must be allowed to reach the destination:
        // take the less private of the two. Unknown counts as public.
        let initiator = address_space_of_origin(req.initiator_origin.as_deref())
            .min(address_space_of_origin(req.source_url.as_deref()));
        Self {
            initiator,
            private_network_guard: !config.allow_private_network_fixtures,
        }
    }

    /// `Ok` when the session may connect to `ip`, otherwise the reason for the log.
    fn check(self, ip: IpAddr) -> Result<(), String> {
        if is_blocked_cloud_metadata_ip(ip) {
            return Err(format!(
                "blocked WebTransport connection to cloud metadata IP {ip}"
            ));
        }
        let destination = address_space_of_ip(ip);
        if self.private_network_guard && !destination.is_reachable_from(self.initiator) {
            return Err(format!(
                "blocked WebTransport connection from a {:?} page to {destination:?} address {ip} \
                 (private-network guard)",
                self.initiator
            ));
        }
        Ok(())
    }

    /// [`Self::check`] as an I/O error, logged here because the page is told nothing.
    fn check_io(self, ip: IpAddr) -> std::io::Result<()> {
        self.check(ip).map_err(|reason| {
            tracing::warn!(%reason, "WebTransport destination refused");
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason)
        })
    }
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
        let guard = self.guard;

        Box::pin(async move {
            let (raw_host, port) = split_host_port(&host_port).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid WebTransport host:port '{host_port}'"),
                )
            })?;

            // Literal IP fast-path. (`wtransport` does not ask the resolver about IP literals
            // in a URL; `open_session` checks those itself. This covers any other caller.)
            if let Ok(ip) = raw_host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
                guard.check_io(ip)?;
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

            // The address returned here is the one the connection is made to, so a name that
            // resolves (or is rebound) to a refused address cannot get past the guard.
            for ip in resolution.ips {
                if guard.check_io(ip).is_ok() {
                    return Ok(Some(SocketAddr::new(ip, port)));
                }
            }

            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("no permitted IP addresses resolved for {normalized}"),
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
        if let Some(origin) = req.initiator_origin.as_deref()
            && !is_serialized_origin(origin)
        {
            bail!("WebTransport initiator origin is not a serialized origin");
        }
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

        let guard = DestinationGuard::new(req, &self.config);
        // `wtransport` connects straight to an IP literal without asking the resolver, so a
        // literal destination is checked here, before any packet is sent.
        let effective = Url::parse(&effective_url)
            .with_context(|| format!("invalid WebTransport URL '{effective_url}'"))?;
        let literal_ip = match effective.host() {
            Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            _ => None,
        };
        if let Some(ip) = literal_ip {
            guard.check_io(ip)?;
        }

        let dns_resolver = PrivacyBrokerDnsResolver {
            broker: Arc::clone(&self.broker),
            container_id: req.container_id.clone(),
            guard,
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
        let mut connect_options = wtransport::endpoint::ConnectOptions::builder(&effective_url);
        if let Some(origin) = req.initiator_origin.as_deref() {
            connect_options = connect_options.add_header("origin", origin);
        }
        let connect_options = connect_options.build();

        let connection = tokio::time::timeout(
            self.config.connect_timeout,
            endpoint.connect(connect_options),
        )
        .await
        .map_err(|_| anyhow!("WebTransport connect timed out for {effective_url}"))?
        .with_context(|| format!("WebTransport connect failed for {effective_url}"))?;

        // Belt and braces: the peer the connection really has must pass the same check.
        if let Err(err) = guard.check_io(connection.remote_address().ip()) {
            connection.close(0u32.into(), b"");
            return Err(err.into());
        }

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

#[cfg(test)]
mod error_code_tests {
    use super::*;

    #[test]
    fn webtransport_stream_error_codes_map_to_the_reserved_http3_range_and_back() {
        // The end points given by WebTransport over HTTP/3.
        assert_eq!(webtransport_code_to_http3(0).into_inner(), 0x52e4_a40f_a8db);
        assert_eq!(webtransport_code_to_http3(u32::MAX).into_inner(), 0x52e5_ac98_3162);
        // 0x1e would land on a greasing code point, so it is moved past it.
        assert_eq!(
            webtransport_code_to_http3(0x1e).into_inner(),
            webtransport_code_to_http3(0x1d).into_inner() + 2
        );
        for code in [0, 1, 0x1d, 0x1e, 0x1f, 0x3b, 0x3c, 255, 65_536, u32::MAX - 1, u32::MAX] {
            let mapped = webtransport_code_to_http3(code);
            assert!(
                !(mapped.into_inner() - 0x21).is_multiple_of(0x1f),
                "{code} maps to a grease code"
            );
            assert_eq!(http3_code_to_webtransport(mapped), Some(code));
        }
        // Outside the range, and the greasing code points inside it, are not WebTransport codes.
        for raw in [0u64, 0x10c, 0x52e4_a40f_a8da, 0x52e5_ac98_3163] {
            let raw = wtransport::VarInt::try_from_u64(raw).expect("varint");
            assert_eq!(http3_code_to_webtransport(raw), None);
        }
        let grease = webtransport_code_to_http3(0x1d).into_inner() + 1;
        assert_eq!(
            http3_code_to_webtransport(wtransport::VarInt::try_from_u64(grease).expect("varint")),
            None
        );
    }
}
