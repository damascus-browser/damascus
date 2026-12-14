//! Unified pure-Rust HTTP/1.1 + HTTP/2 + HTTP/3 (`quinn` + `h3` + `hyper` + `rustls`/`ring`)
//! client inside `PrivacyBroker`.
//!
//! Enforces every `PrivacyBroker` layer (DNS/CNAME sinkhole, `adblock-rust`, LocalCDN,
//! ClearURLs, `Sec-GPC`/`DNT`, EFF yellowlist header stripping, cloud-metadata SSRF blocking,
//! and `lol_html` HTML filtering) uniformly across HTTP/1.1, HTTP/2, and HTTP/3 with sequential
//! H3-first + fast-timeout fallback to H2/H1.1 (strictly for idempotent methods) and
//! `(ContainerId, top_level_site)`-partitioned `Alt-Svc` + DNS `HTTPS`/`SVCB` discovery.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use browser_core::{ContainerId, ResourceKind, TabId};
use browser_ipc::net_ipc::NetHttpVersion;
use bytes::{Buf, Bytes};
use hickory_resolver::TokioResolver;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::alt_svc::{AltSvcCache, DEFAULT_H3_FAILURE_COOLDOWN, lookup_https_svcb_h3};
use crate::policy::{TierPreset, is_eff_yellowlist_domain, is_third_party_host, normalize_host};
use crate::proxy::is_blocked_cloud_metadata_ip;
use crate::sinkhole::SinkholeVerdict;
use crate::{EvaluateRequest, PrivacyBroker, PrivacyDecision};

/// Hard cap on a single buffered HTTP response body (32 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound on any single HTTP/3 fallback attempt before switching to TCP.
const MAX_H3_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);

/// Configuration for [`UnifiedHttpClient`].
#[derive(Clone, Debug)]
pub struct UnifiedHttpConfig {
    /// Additional trusted root CA certificates (for local integration tests / enterprise CAs).
    pub extra_root_certs: Vec<CertificateDer<'static>>,
    /// Timeout for QUIC/HTTP/3 connect before falling back to HTTP/2 or HTTP/1.1.
    pub h3_connect_timeout: Duration,
    /// Timeout for TCP/TLS connect on HTTP/2 or HTTP/1.1.
    pub tcp_connect_timeout: Duration,
    /// Total request timeout.
    pub request_timeout: Duration,
    /// Cooldown duration after an HTTP/3 failure before re-attempting QUIC for the same origin.
    pub h3_failure_cooldown: Duration,
    /// Maximum response body size in bytes (defaults to [`MAX_RESPONSE_BODY_BYTES`] = 32 MiB).
    pub max_response_body_bytes: usize,
    /// Master switch for HTTP/3 attempts (defaults to `true`).
    pub enable_h3: bool,
}

impl Default for UnifiedHttpConfig {
    fn default() -> Self {
        Self {
            extra_root_certs: Vec::new(),
            h3_connect_timeout: Duration::from_secs(2),
            tcp_connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            h3_failure_cooldown: DEFAULT_H3_FAILURE_COOLDOWN,
            max_response_body_bytes: MAX_RESPONSE_BODY_BYTES,
            enable_h3: true,
        }
    }
}

/// Request descriptor for [`UnifiedHttpClient::fetch`].
#[derive(Clone, Debug)]
pub struct UnifiedFetchRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub container_id: ContainerId,
    pub tab_id: TabId,
    pub resource_kind: ResourceKind,
    pub source_url: Option<String>,
    pub top_level_url: Option<String>,
    pub is_main_frame: bool,
    /// When `true`, attempts HTTP/3 on HTTPS origins even before an `Alt-Svc` header is cached.
    pub prefer_h3: bool,
}

/// Result of [`UnifiedHttpClient::fetch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedFetchOutcome {
    Response {
        status: u16,
        version: NetHttpVersion,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        effective_url: String,
    },
    Blocked {
        reason: String,
        rule: Option<String>,
    },
}

/// Pure-Rust HTTP/1.1 + HTTP/2 + HTTP/3 client enforcing full `PrivacyBroker` policy.
#[derive(Clone)]
pub struct UnifiedHttpClient {
    broker: Arc<RwLock<PrivacyBroker>>,
    alt_svc: Arc<AltSvcCache>,
    config: UnifiedHttpConfig,
    h3_tls_config: Arc<rustls::ClientConfig>,
    tcp_tls_config: Arc<rustls::ClientConfig>,
    svcb_resolver: Option<Arc<TokioResolver>>,
}

impl UnifiedHttpClient {
    /// Creates a new [`UnifiedHttpClient`] sharing `broker` and `alt_svc`.
    pub fn new(
        broker: Arc<RwLock<PrivacyBroker>>,
        alt_svc: Arc<AltSvcCache>,
        config: UnifiedHttpConfig,
    ) -> Result<Self> {
        let h3_tls_config = Arc::new(build_tls_config(
            &config.extra_root_certs,
            &[b"h3"],
            true,
        )?);
        let tcp_tls_config = Arc::new(build_tls_config(
            &config.extra_root_certs,
            &[b"h2", b"http/1.1"],
            false,
        )?);
        Ok(Self {
            broker,
            alt_svc,
            config,
            h3_tls_config,
            tcp_tls_config,
            svcb_resolver: None,
        })
    }

    /// Attaches an optional [`TokioResolver`] used for RFC 9460 DNS `HTTPS`/`SVCB` HTTP/3 discovery.
    #[must_use]
    pub fn with_svcb_resolver(mut self, resolver: Arc<TokioResolver>) -> Self {
        self.svcb_resolver = Some(resolver);
        self
    }

    /// Returns a handle to the partitioned [`AltSvcCache`].
    #[must_use]
    pub fn alt_svc(&self) -> &Arc<AltSvcCache> {
        &self.alt_svc
    }

    /// Executes an HTTP/1.1, HTTP/2, or HTTP/3 request through the full `PrivacyBroker` pipeline.
    pub async fn fetch(&self, req: &UnifiedFetchRequest) -> Result<UnifiedFetchOutcome> {
        let eval_req = EvaluateRequest {
            tab_id: req.tab_id,
            container_id: req.container_id.clone(),
            url: req.url.clone(),
            source_url: req.source_url.clone(),
            top_level_url: req.top_level_url.clone(),
            resource_kind: req.resource_kind,
            is_main_frame: req.is_main_frame,
        };

        let decision = {
            let guard = self
                .broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.evaluate_request(&eval_req)
        };

        let effective_url = match decision {
            PrivacyDecision::Blocked { event } => {
                return Ok(UnifiedFetchOutcome::Blocked {
                    reason: format!("{:?}", event.decision),
                    rule: event.rule,
                });
            }
            PrivacyDecision::Substitute {
                status,
                headers,
                body,
                ..
            } => {
                return Ok(UnifiedFetchOutcome::Response {
                    status,
                    version: NetHttpVersion::Http11,
                    headers,
                    body,
                    effective_url: req.url.clone(),
                });
            }
            PrivacyDecision::RedirectSanitized { sanitized_url, .. } => sanitized_url,
            PrivacyDecision::Allow { .. } => req.url.clone(),
        };

        let parsed = Url::parse(&effective_url)
            .with_context(|| format!("invalid effective URL '{effective_url}'"))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            bail!("unsupported URL scheme '{scheme}'");
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("URL missing host: {effective_url}"))?
            .to_owned();
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| anyhow!("URL missing port: {effective_url}"))?;

        let site_host = req
            .top_level_url
            .as_deref()
            .or(req.source_url.as_deref())
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(normalize_host))
            .unwrap_or_else(|| normalize_host(&host));
        let normalized_host = normalize_host(&host);
        let tier = {
            let guard = self
                .broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.effective_tier_for_context(&site_host, &normalized_host, &req.container_id)
        };
        let preset = TierPreset::for_tier(tier);

        let sanitized_headers = prepare_request_headers(
            &req.headers,
            &site_host,
            &normalized_host,
            &preset,
        );

        // Layer 0 live DNS resolution + CNAME uncloaking sinkhole + cloud-metadata SSRF block.
        let origin_ips = match self
            .resolve_and_check_host(&host, &req.container_id)
            .await?
        {
            HostCheckOutcome::Allowed(ips) => ips,
            HostCheckOutcome::Blocked { reason, rule } => {
                return Ok(UnifiedFetchOutcome::Blocked { reason, rule });
            }
        };

        // Sequential H3-first with fast bounded timeout + automatic fallback to TCP H2/H1.1
        // ONLY for idempotent methods (`GET`, `HEAD`, `OPTIONS`) so non-idempotent requests
        // (`POST`, `PUT`, `PATCH`, `DELETE`) are never replayed.
        let idempotent = is_idempotent_method(&req.method);
        let h3_budget = self
            .config
            .h3_connect_timeout
            .min(MAX_H3_ATTEMPT_TIMEOUT)
            .min((self.config.request_timeout / 3).max(Duration::from_millis(50)));
        let remaining_tcp_budget = self
            .config
            .request_timeout
            .saturating_sub(h3_budget)
            .max(Duration::from_millis(100));

        let mut response: Option<RawHttpResponse> = None;
        if scheme == "https" && self.config.enable_h3 {
            let mut h3_target = self.alt_svc.lookup_h3_endpoint(
                &req.container_id,
                &site_host,
                &scheme,
                &normalized_host,
                port,
            );

            // Optional RFC 9460 DNS HTTPS/SVCB discovery on cache miss when not in cooldown.
            if h3_target.is_none()
                && !self.alt_svc.is_h3_in_cooldown(
                    &req.container_id,
                    &site_host,
                    &scheme,
                    &normalized_host,
                    port,
                )
                && let Some(ref resolver) = self.svcb_resolver
                && normalized_host != "localhost"
                && normalized_host.parse::<IpAddr>().is_err()
            {
                let discovered = lookup_https_svcb_h3(resolver, &normalized_host, port).await;
                if !discovered.is_empty() {
                    self.alt_svc.record_https_svcb(
                        &req.container_id,
                        &site_host,
                        &normalized_host,
                        port,
                        discovered,
                    );
                    h3_target = self.alt_svc.lookup_h3_endpoint(
                        &req.container_id,
                        &site_host,
                        &scheme,
                        &normalized_host,
                        port,
                    );
                }
            }

            if h3_target.is_none()
                && req.prefer_h3
                && !self.alt_svc.is_h3_in_cooldown(
                    &req.container_id,
                    &site_host,
                    &scheme,
                    &normalized_host,
                    port,
                )
            {
                h3_target = Some((normalized_host.clone(), port));
            }

            if let Some((h3_host, h3_port)) = h3_target {
                let h3_ips = if normalize_host(&h3_host) == normalized_host {
                    Some(origin_ips.clone())
                } else {
                    match self
                        .resolve_and_check_host(&h3_host, &req.container_id)
                        .await
                    {
                        Ok(HostCheckOutcome::Allowed(ips)) => Some(ips),
                        _ => None,
                    }
                };

                if let Some(ips) = h3_ips {
                    let h3_timeout = if idempotent {
                        h3_budget
                    } else {
                        self.config.request_timeout
                    };
                    let h3_res = tokio::time::timeout(
                        h3_timeout,
                        self.send_http3(
                            &req.method,
                            &parsed,
                            &host,
                            &ips,
                            h3_port,
                            &sanitized_headers,
                            &req.body,
                        ),
                    )
                    .await;

                    match h3_res {
                        Ok(Ok(raw)) => {
                            response = Some(raw);
                        }
                        Ok(Err(err)) => {
                            self.alt_svc.mark_h3_failed(
                                &req.container_id,
                                &site_host,
                                &scheme,
                                &normalized_host,
                                port,
                                self.config.h3_failure_cooldown,
                            );
                            if !idempotent {
                                return Err(err).with_context(|| {
                                    format!(
                                        "HTTP/3 {} failed (refusing non-idempotent TCP replay)",
                                        req.method
                                    )
                                });
                            }
                        }
                        Err(_) => {
                            self.alt_svc.mark_h3_failed(
                                &req.container_id,
                                &site_host,
                                &scheme,
                                &normalized_host,
                                port,
                                self.config.h3_failure_cooldown,
                            );
                            if !idempotent {
                                bail!(
                                    "HTTP/3 {} timed out (refusing non-idempotent TCP replay)",
                                    req.method
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut raw = match response {
            Some(r) => r,
            None => {
                tokio::time::timeout(
                    remaining_tcp_budget,
                    self.send_tcp_h2_or_h1(
                        &req.method,
                        &parsed,
                        &scheme,
                        &host,
                        &origin_ips,
                        port,
                        &sanitized_headers,
                        &req.body,
                    ),
                )
                .await
                .map_err(|_| anyhow!("HTTP request timed out for {effective_url}"))??
            }
        };

        // Record `Alt-Svc` headers ONLY from HTTPS responses into `(container, site)` cache.
        if scheme == "https" {
            for (name, value) in &raw.headers {
                if name.eq_ignore_ascii_case("alt-svc") {
                    self.alt_svc.record_header(
                        &req.container_id,
                        &site_host,
                        &scheme,
                        &normalized_host,
                        port,
                        value,
                    );
                }
            }
        }

        // Apply streaming `lol_html` HTML filtering on uncompressed `text/html` when enabled.
        if preset.html_filtering
            && is_html_content_type(&raw.headers)
            && !has_compressed_content_encoding(&raw.headers)
            && !raw.body.is_empty()
        {
            let (filtered, _stripped) = {
                let guard = self
                    .broker
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.filter_html(&parsed, &raw.body)
            };
            raw.body = filtered;
            update_content_length_header(&mut raw.headers, raw.body.len());
        }

        Ok(UnifiedFetchOutcome::Response {
            status: raw.status,
            version: raw.version,
            headers: raw.headers,
            body: raw.body,
            effective_url,
        })
    }

    async fn resolve_and_check_host(
        &self,
        host: &str,
        container_id: &ContainerId,
    ) -> Result<HostCheckOutcome> {
        let stripped = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            if is_blocked_cloud_metadata_ip(ip) {
                return Ok(HostCheckOutcome::Blocked {
                    reason: format!("blocked upstream connection to cloud metadata IP {ip}"),
                    rule: Some("cloud-metadata-ssrf".to_owned()),
                });
            }
            return Ok(HostCheckOutcome::Allowed(vec![ip]));
        }

        let normalized = normalize_host(host);
        let uncloaker = {
            let guard = self
                .broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.dns_uncloaker().clone()
        };

        let resolution = uncloaker
            .resolve_for_container(&normalized, container_id.is_ephemeral())
            .await;

        let chain_refs: Vec<&str> = resolution.chain.iter().map(String::as_str).collect();
        let verdict = {
            let guard = self
                .broker
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.evaluate_dns_chain(&chain_refs)
        };
        if let SinkholeVerdict::Blocked {
            matched_rule,
            source_id,
            cname_uncloaked,
            ..
        } = verdict
        {
            return Ok(HostCheckOutcome::Blocked {
                reason: if cname_uncloaked {
                    format!("CNAME-uncloaked tracker blocked by {source_id}")
                } else {
                    format!("DNS sinkhole blocked by {source_id}")
                },
                rule: Some(matched_rule),
            });
        }

        if resolution.ips.is_empty() {
            bail!("DNS resolution returned no addresses for {normalized}");
        }
        let allowed_ips: Vec<IpAddr> = resolution
            .ips
            .into_iter()
            .filter(|ip| !is_blocked_cloud_metadata_ip(*ip))
            .collect();
        if allowed_ips.is_empty() {
            return Ok(HostCheckOutcome::Blocked {
                reason: format!("blocked upstream connection to cloud metadata IP for {normalized}"),
                rule: Some("cloud-metadata-ssrf".to_owned()),
            });
        }

        Ok(HostCheckOutcome::Allowed(allowed_ips))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_http3(
        &self,
        method: &str,
        url: &Url,
        sni_host: &str,
        ips: &[IpAddr],
        port: u16,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<RawHttpResponse> {
        let target_ip = *ips
            .first()
            .ok_or_else(|| anyhow!("no IP address available for HTTP/3 target"))?;
        let remote_addr = SocketAddr::new(target_ip, port);

        let bind_addr = match target_ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint =
            quinn::Endpoint::client(bind_addr).context("failed to bind QUIC client UDP socket")?;

        let quic_crypto = QuicClientConfig::try_from(Arc::clone(&self.h3_tls_config))
            .context("failed to build Quinn rustls crypto config")?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(15)).expect("valid idle timeout"),
        ));
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(client_cfg);

        let server_name = sni_host.trim_matches(|c| c == '[' || c == ']');
        let connecting = endpoint
            .connect(remote_addr, server_name)
            .with_context(|| format!("QUIC connect init failed for {remote_addr}"))?;
        let conn = tokio::time::timeout(self.config.h3_connect_timeout, connecting)
            .await
            .map_err(|_| anyhow!("QUIC handshake timed out for {remote_addr}"))?
            .with_context(|| format!("QUIC handshake failed for {remote_addr}"))?;

        let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .context("HTTP/3 client handshake failed")?;

        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let http_req = build_http_request(method, url, headers, (), false)?;
        let mut stream = send_request
            .send_request(http_req)
            .await
            .context("HTTP/3 send_request failed")?;

        if !body.is_empty() {
            stream
                .send_data(Bytes::copy_from_slice(body))
                .await
                .context("HTTP/3 send_data failed")?;
        }
        stream.finish().await.context("HTTP/3 stream finish failed")?;

        let resp = stream
            .recv_response()
            .await
            .context("HTTP/3 recv_response failed")?;
        let status = resp.status().as_u16();
        let resp_headers = collect_header_pairs(resp.headers());

        let max_bytes = self.config.max_response_body_bytes;
        let mut resp_body = Vec::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .context("HTTP/3 recv_data failed")?
        {
            let remaining = chunk.remaining();
            if resp_body.len().saturating_add(remaining) > max_bytes {
                drop(send_request);
                driver_task.abort();
                endpoint.close(0u32.into(), b"body_too_large");
                bail!("HTTP/3 response body exceeds {max_bytes} byte limit");
            }
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                resp_body.extend_from_slice(slice);
                let len = slice.len();
                chunk.advance(len);
            }
        }

        drop(send_request);
        driver_task.abort();
        endpoint.close(0u32.into(), b"done");

        Ok(RawHttpResponse {
            status,
            version: NetHttpVersion::Http3,
            headers: resp_headers,
            body: resp_body,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_tcp_h2_or_h1(
        &self,
        method: &str,
        url: &Url,
        scheme: &str,
        sni_host: &str,
        ips: &[IpAddr],
        port: u16,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<RawHttpResponse> {
        let mut last_err: Option<anyhow::Error> = None;
        let mut connected: Option<TcpStream> = None;

        for &ip in ips {
            let addr = SocketAddr::new(ip, port);
            match tokio::time::timeout(self.config.tcp_connect_timeout, TcpStream::connect(addr))
                .await
            {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    connected = Some(stream);
                    break;
                }
                Ok(Err(err)) => {
                    last_err = Some(anyhow!("TCP connect to {addr} failed: {err}"));
                }
                Err(_) => {
                    last_err = Some(anyhow!("TCP connect to {addr} timed out"));
                }
            }
        }

        let tcp = connected.ok_or_else(|| {
            last_err.unwrap_or_else(|| anyhow!("no reachable TCP endpoint for {sni_host}:{port}"))
        })?;

        let req_body = Full::new(Bytes::copy_from_slice(body));
        let max_bytes = self.config.max_response_body_bytes;

        if scheme == "https" {
            let server_name = ServerName::try_from(
                sni_host.trim_matches(|c| c == '[' || c == ']').to_owned(),
            )
            .map_err(|_| anyhow!("invalid TLS SNI server name '{sni_host}'"))?;
            let connector = TlsConnector::from(Arc::clone(&self.tcp_tls_config));
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS handshake failed for {sni_host}:{port}"))?;

            let negotiated_h2 = tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|proto| proto == b"h2");

            if negotiated_h2 {
                let (mut sender, conn) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(tls_stream),
                )
                .await
                .context("HTTP/2 client handshake failed")?;
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let http_req = build_http_request(method, url, headers, req_body, false)?;
                let resp = sender
                    .send_request(http_req)
                    .await
                    .context("HTTP/2 send_request failed")?;
                let raw = collect_hyper_response(resp, NetHttpVersion::Http2, max_bytes).await;
                conn_task.abort();
                return raw;
            }

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .context("HTTP/1.1 TLS handshake failed")?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            let http_req = build_http_request(method, url, headers, req_body, true)?;
            let resp = sender
                .send_request(http_req)
                .await
                .context("HTTP/1.1 TLS send_request failed")?;
            let raw = collect_hyper_response(resp, NetHttpVersion::Http11, max_bytes).await;
            conn_task.abort();
            return raw;
        }

        // Plaintext HTTP/1.1
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .context("HTTP/1.1 handshake failed")?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let http_req = build_http_request(method, url, headers, req_body, true)?;
        let resp = sender
            .send_request(http_req)
            .await
            .context("HTTP/1.1 send_request failed")?;
        let raw = collect_hyper_response(resp, NetHttpVersion::Http11, max_bytes).await;
        conn_task.abort();
        raw
    }
}

enum HostCheckOutcome {
    Allowed(Vec<IpAddr>),
    Blocked { reason: String, rule: Option<String> },
}

struct RawHttpResponse {
    status: u16,
    version: NetHttpVersion,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn is_idempotent_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
}

fn build_tls_config(
    extra_root_certs: &[CertificateDer<'static>],
    alpn_protocols: &[&[u8]],
    tls13_only: bool,
) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_root_certs {
        roots
            .add(cert.clone())
            .context("failed to add extra root CA certificate")?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("failed to select TLS 1.3")?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .context("failed to select default TLS versions")?
    };

    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

fn prepare_request_headers(
    original: &[(String, String)],
    site_host: &str,
    request_host: &str,
    preset: &TierPreset,
) -> Vec<(String, String)> {
    let strip_yellowlist_third_party = preset.eff_yellowlist_cookie_strip
        && is_third_party_host(site_host, request_host)
        && is_eff_yellowlist_domain(request_host);

    let mut out = Vec::with_capacity(original.len() + 2);
    let mut has_gpc = false;
    let mut has_dnt = false;

    for (name, value) in original {
        let lower = name.to_ascii_lowercase();
        if strip_yellowlist_third_party && matches!(lower.as_str(), "cookie" | "referer") {
            continue;
        }
        if lower == "sec-gpc" {
            has_gpc = true;
        } else if lower == "dnt" {
            has_dnt = true;
        }
        out.push((name.clone(), value.clone()));
    }

    if preset.gpc_header && !has_gpc {
        out.push(("sec-gpc".to_owned(), "1".to_owned()));
    }
    if preset.dnt_header && !has_dnt {
        out.push(("dnt".to_owned(), "1".to_owned()));
    }
    out
}

fn build_http_request<B>(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: B,
    origin_form_uri: bool,
) -> Result<Request<B>> {
    let http_method: hyper::Method = method
        .parse()
        .with_context(|| format!("invalid HTTP method '{method}'"))?;
    let uri_str = if origin_form_uri {
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        }
    } else {
        url.as_str().to_owned()
    };
    let uri: hyper::Uri = uri_str
        .parse()
        .with_context(|| format!("invalid HTTP URI '{uri_str}'"))?;

    let mut builder = Request::builder().method(http_method).uri(uri);
    // Unconditionally strip any renderer-supplied `Host` header so a compromised renderer cannot
    // front another hostname on a shared CDN IP.
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(host) = url.host_str() {
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        builder = builder.header("host", host_header);
    }

    builder
        .body(body)
        .context("failed to construct hyper HTTP request")
}

/// Reads an HTTP/1.1 or HTTP/2 response body incrementally, enforcing `max_bytes` as each frame
/// arrives so an oversized upstream body can never exhaust broker memory.
async fn collect_hyper_response(
    resp: hyper::Response<hyper::body::Incoming>,
    version: NetHttpVersion,
    max_bytes: usize,
) -> Result<RawHttpResponse> {
    let status = resp.status().as_u16();
    let headers = collect_header_pairs(resp.headers());
    let mut incoming = resp.into_body();
    let mut body = Vec::new();
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.context("failed to read HTTP response frame")?;
        if let Some(data) = frame.data_ref() {
            if body.len().saturating_add(data.len()) > max_bytes {
                bail!("HTTP response body exceeds {max_bytes} byte limit");
            }
            body.extend_from_slice(data);
        }
    }
    Ok(RawHttpResponse {
        status,
        version,
        headers,
        body,
    })
}

fn collect_header_pairs(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect()
}

fn is_html_content_type(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("text/html")
    })
}

fn has_compressed_content_encoding(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case("identity")
    })
}

fn update_content_length_header(headers: &mut Vec<(String, String)>, new_len: usize) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    headers.push(("content-length".to_owned(), new_len.to_string()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_http_request_overwrites_renderer_supplied_host_header() {
        let url = Url::parse("https://allowed.example:8443/path?a=1").unwrap();
        let req = build_http_request(
            "GET",
            &url,
            &[
                ("Host".to_owned(), "evil-fronted.example".to_owned()),
                ("X-Test".to_owned(), "ok".to_owned()),
            ],
            (),
            true,
        )
        .unwrap();
        assert_eq!(req.headers().get("host").unwrap(), "allowed.example:8443");
        assert_eq!(req.headers().get_all("host").iter().count(), 1);
        assert_eq!(req.headers().get("x-test").unwrap(), "ok");
    }

    #[test]
    fn compressed_content_encoding_and_idempotency_checks() {
        assert!(has_compressed_content_encoding(&[(
            "Content-Encoding".to_owned(),
            "gzip".to_owned()
        )]));
        assert!(has_compressed_content_encoding(&[(
            "content-encoding".to_owned(),
            "br".to_owned()
        )]));
        assert!(!has_compressed_content_encoding(&[(
            "content-encoding".to_owned(),
            "identity".to_owned()
        )]));
        assert!(!has_compressed_content_encoding(&[]));

        assert!(is_idempotent_method("GET"));
        assert!(is_idempotent_method("HEAD"));
        assert!(is_idempotent_method("OPTIONS"));
        assert!(!is_idempotent_method("POST"));
        assert!(!is_idempotent_method("PUT"));
        assert!(!is_idempotent_method("PATCH"));
        assert!(!is_idempotent_method("DELETE"));
    }
}
