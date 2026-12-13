//! Zero-MITM Loopback HTTP/CONNECT Proxy (`PrivacyBrokerProxy`).
//!
//! Binds `127.0.0.1:0` and enforces:
//! - `CONNECT host:port`: Runs `DnsUncloaker` (`hickory-resolver` + CNAME chasing up to 8 hops)
//!   and `FstDomainSinkhole`; blocks CNAME-cloaked trackers with `403 Forbidden` before opening
//!   any upstream TCP socket, and tunnels allowed HTTPS connections end-to-end (zero MITM CA).
//! - Plain HTTP (`GET`/`POST` etc.): Enforces DNS+CNAME sinkhole, `adblock-rust`, LocalCDN
//!   substitution, ClearURLs query/redirector sanitization, `Sec-GPC: 1` / `DNT: 1` headers,
//!   EFF yellowlist third-party `Cookie`/`Set-Cookie`/`Referer` stripping, and streaming
//!   `lol_html` filtering on `text/html` responses.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use browser_core::{ContainerId, ResourceKind, TabId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tracing::{debug, warn};
use url::Url;

use crate::dns::DnsResolution;
use crate::policy::{
    TierPreset, is_eff_yellowlist_domain, is_third_party_host, normalize_host,
};
use crate::sinkhole::SinkholeVerdict;
use crate::{EvaluateRequest, PrivacyBroker, PrivacyDecision};

const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Loopback HTTP/1.1 + HTTPS `CONNECT` proxy enforcing `PrivacyBroker` policies.
pub struct PrivacyBrokerProxy;

impl PrivacyBrokerProxy {
    /// Starts the proxy on `127.0.0.1:0`, spawning its accept loop onto the current Tokio
    /// runtime and returning the bound [`SocketAddr`].
    pub async fn start(broker: Arc<RwLock<PrivacyBroker>>) -> Result<SocketAddr> {
        let (addr, _shutdown_tx) = Self::start_with_shutdown(broker).await?;
        // Keep the shutdown sender alive by forgetting it when caller doesn't need explicit stop.
        std::mem::forget(_shutdown_tx);
        Ok(addr)
    }

    /// Starts the proxy on `127.0.0.1:0` and returns `(SocketAddr, shutdown_tx)`.
    /// Sending on `shutdown_tx` stops accepting new connections.
    pub async fn start_with_shutdown(
        broker: Arc<RwLock<PrivacyBroker>>,
    ) -> Result<(SocketAddr, oneshot::Sender<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind loopback PrivacyBrokerProxy listener")?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("PrivacyBrokerProxy shutting down");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let broker_ref = Arc::clone(&broker);
                                tokio::spawn(async move {
                                    if let Err(err) = handle_client(stream, broker_ref).await {
                                        debug!(?err, "proxy connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(?err, "proxy accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok((local_addr, shutdown_tx))
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn handle_client(mut client: TcpStream, broker: Arc<RwLock<PrivacyBroker>>) -> Result<()> {
    let req = match read_http_request(&mut client).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(err) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = client.shutdown().await;
            return Err(err);
        }
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, &req.target, broker).await
    } else {
        handle_plain_http(client, req, broker).await
    }
}

async fn handle_connect(
    mut client: TcpStream,
    target: &str,
    broker: Arc<RwLock<PrivacyBroker>>,
) -> Result<()> {
    let started = Instant::now();
    let (host, port) = match parse_host_port(target, 443) {
        Ok(hp) => hp,
        Err(err) => {
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\
                 X-Privacy-Error: {err}\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            let _ = client.shutdown().await;
            return Ok(());
        }
    };

    let (cname_uncloaking, dns_uncloaker) = {
        let guard = broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tier = guard.effective_tier(&host);
        let preset = TierPreset::for_tier(tier);
        (preset.cname_uncloaking, guard.dns_uncloaker().clone())
    };

    let resolution = if cname_uncloaking {
        dns_uncloaker.resolve_chain(&host).await
    } else {
        DnsResolution {
            chain: vec![normalize_host(&host)],
            ips: Vec::new(),
            cycle_detected: false,
            from_cache: false,
        }
    };

    let verdict = {
        let guard = broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let chain_refs: Vec<&str> = resolution.chain.iter().map(String::as_str).collect();
        let v = guard.evaluate_dns_chain(&chain_refs);
        let latency_us = started.elapsed().as_micros() as u64;
        guard.record_proxy_dns_verdict(&host, &v, latency_us);
        v
    };

    if let SinkholeVerdict::Blocked {
        matched_rule,
        source_id,
        cname_uncloaked,
        ..
    } = verdict
    {
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\
             X-Privacy-Broker: blocked\r\n\
             X-Privacy-Block-Source: {source_id}\r\n\
             X-Privacy-Block-Rule: {matched_rule}\r\n\
             X-Privacy-Cname-Uncloaked: {cname_uncloaked}\r\n\r\n"
        );
        client.write_all(resp.as_bytes()).await?;
        let _ = client.shutdown().await;
        return Ok(());
    }

    let mut upstream = match connect_upstream(&host, port, &resolution).await {
        Ok(s) => s,
        Err(err) => {
            warn!(%host, port, ?err, "CONNECT upstream connection failed");
            let msg = format!("502 Bad Gateway: {err}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_plain_http(
    mut client: TcpStream,
    req: ParsedHttpRequest,
    broker: Arc<RwLock<PrivacyBroker>>,
) -> Result<()> {
    let raw_url = build_request_url(&req.target, &req.headers)?;
    let parsed_url = Url::parse(&raw_url).context("invalid proxy HTTP URL")?;
    let host = parsed_url
        .host_str()
        .map(normalize_host)
        .unwrap_or_default();
    if host.is_empty() {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }

    let (cname_uncloaking, dns_uncloaker) = {
        let guard = broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tier = guard.effective_tier(&host);
        let preset = TierPreset::for_tier(tier);
        (preset.cname_uncloaking, guard.dns_uncloaker().clone())
    };

    if cname_uncloaking {
        // Populate DNS/CNAME cache before calling synchronous evaluate_request.
        let _ = dns_uncloaker.resolve_chain(&host).await;
    }

    let referer = header_value(&req.headers, "referer").map(str::to_owned);
    let origin = header_value(&req.headers, "origin").map(str::to_owned);
    let top_level_url = referer.clone().or_else(|| origin.clone());
    let resource_kind = infer_resource_kind(&req.headers, &parsed_url);
    let is_main_frame = matches!(resource_kind, ResourceKind::Document);

    let eval_req = EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: parsed_url.to_string(),
        source_url: referer.clone(),
        top_level_url: top_level_url.clone(),
        resource_kind,
        is_main_frame,
    };

    let decision = {
        let mut guard = broker
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.evaluate_request_with_options(&eval_req, false)
    };

    let effective_url = match decision {
        PrivacyDecision::Blocked { event } => {
            let rule = event.rule.unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\n\
                 Content-Length: 0\r\n\
                 Connection: close\r\n\
                 X-Privacy-Broker: blocked\r\n\
                 X-Privacy-Block-Rule: {rule}\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
        PrivacyDecision::Substitute {
            status,
            headers,
            body,
            ..
        } => {
            let mut head = format!("HTTP/1.1 {status} OK\r\n");
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str(&format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ));
            client.write_all(head.as_bytes()).await?;
            client.write_all(&body).await?;
            return Ok(());
        }
        PrivacyDecision::RedirectSanitized { sanitized_url, .. } => {
            let sanitized = Url::parse(&sanitized_url).unwrap_or_else(|_| parsed_url.clone());
            let sanitized_host = sanitized.host_str().map(normalize_host);
            let scheme_changed = sanitized.scheme() != parsed_url.scheme();
            let host_changed = sanitized_host.as_deref() != Some(host.as_str());
            if scheme_changed || host_changed {
                let resp = format!(
                    "HTTP/1.1 307 Temporary Redirect\r\n\
                     Location: {sanitized_url}\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                client.write_all(resp.as_bytes()).await?;
                let _ = client.shutdown().await;
                return Ok(());
            }
            sanitized
        }
        PrivacyDecision::Allow { .. } => parsed_url,
    };

    let target_host = effective_url
        .host_str()
        .map(normalize_host)
        .unwrap_or_else(|| host.clone());
    let target_port = effective_url.port_or_known_default().unwrap_or(80);
    let resolution = dns_uncloaker.resolve_chain(&target_host).await;

    let site_host = top_level_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .and_then(|u| u.host_str().map(normalize_host))
        .unwrap_or_else(|| target_host.clone());

    let preset = {
        let guard = broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TierPreset::for_tier(guard.effective_tier_for_context(
            &site_host,
            &target_host,
            &ContainerId::default_container(),
        ))
    };

    let is_third_party =
        !site_host.is_empty() && is_third_party_host(&target_host, &site_host);
    let strip_yellowlist = preset.eff_yellowlist_cookie_strip
        && is_third_party
        && is_eff_yellowlist_domain(&target_host);

    let mut upstream = match connect_upstream(&target_host, target_port, &resolution).await {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("502 Bad Gateway: {err}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
    };

    // Build sanitized origin-form HTTP/1.1 request
    let mut path_and_query = effective_url.path().to_owned();
    if let Some(q) = effective_url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut out_head = format!("{} {} HTTP/1.1\r\n", req.method, path_and_query);
    let mut has_host = false;
    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "trailer"
                | "upgrade"
                | "sec-gpc"
                | "dnt"
        ) {
            continue;
        }
        if preset.html_filtering && lower == "accept-encoding" {
            // Request plain identity encoding so lol_html can rewrite text/html directly.
            continue;
        }
        if strip_yellowlist && matches!(lower.as_str(), "cookie" | "referer") {
            continue;
        }
        if lower == "host" {
            has_host = true;
            if let Some(port) = effective_url.port() {
                out_head.push_str(&format!("Host: {target_host}:{port}\r\n"));
            } else {
                out_head.push_str(&format!("Host: {target_host}\r\n"));
            }
            continue;
        }
        out_head.push_str(&format!("{k}: {v}\r\n"));
    }

    if !has_host {
        if let Some(port) = effective_url.port() {
            out_head.push_str(&format!("Host: {target_host}:{port}\r\n"));
        } else {
            out_head.push_str(&format!("Host: {target_host}\r\n"));
        }
    }
    if preset.gpc_header {
        out_head.push_str("Sec-GPC: 1\r\n");
    }
    if preset.dnt_header {
        out_head.push_str("DNT: 1\r\n");
    }
    if preset.html_filtering {
        out_head.push_str("Accept-Encoding: identity\r\n");
    }
    out_head.push_str("Connection: close\r\n\r\n");

    upstream.write_all(out_head.as_bytes()).await?;
    if !req.body.is_empty() {
        upstream.write_all(&req.body).await?;
    }

    // Read response head first; only buffer HTML bodies when html_filtering is active,
    // streaming all non-HTML / unfiltered bodies incrementally.
    let (status_code, reason, mut resp_headers, leftover) =
        read_http_response_head(&mut upstream).await?;

    if strip_yellowlist {
        resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
    }

    let has_body = !req.method.eq_ignore_ascii_case("HEAD")
        && status_code != 204
        && status_code != 304
        && !(100..200).contains(&status_code);
    let is_html = header_value(&resp_headers, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/html"));
    let is_uncompressed = header_value(&resp_headers, "content-encoding")
        .is_none_or(|ce| ce.trim().is_empty() || ce.eq_ignore_ascii_case("identity"));

    if has_body && preset.html_filtering && is_html && is_uncompressed {
        let mut resp_body = read_full_http_body(&mut upstream, &resp_headers, leftover).await?;
        if !resp_body.is_empty() {
            let (filtered, _stripped) = {
                let guard = broker
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.filter_html(&effective_url, &resp_body)
            };
            resp_body = filtered;
        }

        let mut client_head = format!("HTTP/1.1 {status_code} {reason}\r\n");
        for (k, v) in resp_headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            client_head.push_str(&format!("{k}: {v}\r\n"));
        }
        client_head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        ));

        client.write_all(client_head.as_bytes()).await?;
        if !resp_body.is_empty() {
            client.write_all(&resp_body).await?;
        }
        let _ = client.shutdown().await;
        return Ok(());
    }

    // Stream non-HTML / unfiltered response directly without buffering entire body in RAM
    let content_len = header_value(&resp_headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    let mut client_head = format!("HTTP/1.1 {status_code} {reason}\r\n");
    for (k, v) in resp_headers {
        if k.eq_ignore_ascii_case("connection") {
            continue;
        }
        client_head.push_str(&format!("{k}: {v}\r\n"));
    }
    client_head.push_str("Connection: close\r\n\r\n");
    client.write_all(client_head.as_bytes()).await?;

    if has_body {
        stream_response_body(&mut upstream, &mut client, leftover, content_len).await?;
    }
    let _ = client.shutdown().await;
    Ok(())
}

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

async fn connect_upstream(
    host: &str,
    port: u16,
    resolution: &DnsResolution,
) -> Result<TcpStream> {
    if !resolution.ips.is_empty() {
        // Order IPv4 and IPv6 addresses so an unreachable/blackholed address family
        // (e.g., IPv6 AAAA on an IPv4-only host) falls through cleanly to all remaining IPs.
        let mut candidates: Vec<IpAddr> = Vec::with_capacity(resolution.ips.len());
        candidates.extend(resolution.ips.iter().copied().filter(IpAddr::is_ipv4));
        candidates.extend(resolution.ips.iter().copied().filter(IpAddr::is_ipv6));

        let mut last_err: Option<anyhow::Error> = None;
        for ip in candidates {
            match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((ip, port)))
                .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => {
                    last_err = Some(
                        anyhow::Error::new(err)
                            .context(format!("failed to connect upstream {ip}:{port}")),
                    );
                }
                Err(_) => {
                    last_err = Some(anyhow::anyhow!(
                        "timed out connecting upstream {ip}:{port}"
                    ));
                }
            }
        }
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting upstream {host}:{port}"))?
        .with_context(|| format!("failed to connect upstream {host}:{port}"))
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let head_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP request headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let mut chunk = [0u8; 2048];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF while reading HTTP request headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers_buf);
    let status = parsed
        .parse(&buf[..head_end])
        .context("malformed HTTP request")?;
    if !status.is_complete() {
        bail!("incomplete HTTP request headers");
    }

    let method = parsed.method.unwrap_or("GET").to_owned();
    let target = parsed.path.unwrap_or("/").to_owned();
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();

    let content_len = header_value(&headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);

    let mut body = buf[head_end..].to_vec();
    while body.len() < content_len {
        let mut chunk = vec![0u8; (content_len - body.len()).min(8192)];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

async fn read_http_response_head(
    stream: &mut TcpStream,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let head_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("upstream HTTP response headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("upstream closed connection before sending headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers_buf);
    let status = parsed
        .parse(&buf[..head_end])
        .context("malformed upstream HTTP response")?;
    if !status.is_complete() {
        bail!("incomplete upstream HTTP response headers");
    }

    let code = parsed.code.unwrap_or(200);
    let reason = parsed.reason.unwrap_or("OK").to_owned();
    let headers: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_owned(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();

    Ok((code, reason, headers, buf[head_end..].to_vec()))
}

async fn read_full_http_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    mut raw_body: Vec<u8>,
) -> Result<Vec<u8>> {
    let is_chunked = header_value(headers, "transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));

    if is_chunked {
        loop {
            if let Some(decoded) = try_decode_chunked(&raw_body) {
                return Ok(decoded);
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&chunk[..n]);
        }
        return Ok(try_decode_chunked(&raw_body).unwrap_or(raw_body));
    }

    if let Some(content_len) = header_value(headers, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        while raw_body.len() < content_len {
            let mut chunk = vec![0u8; (content_len - raw_body.len()).min(8192)];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&chunk[..n]);
        }
        raw_body.truncate(content_len);
        return Ok(raw_body);
    }

    stream.read_to_end(&mut raw_body).await?;
    Ok(raw_body)
}

async fn stream_response_body(
    upstream: &mut TcpStream,
    client: &mut TcpStream,
    leftover: Vec<u8>,
    content_len: Option<usize>,
) -> Result<()> {
    if let Some(expected) = content_len {
        let mut remaining = expected;
        if !leftover.is_empty() && remaining > 0 {
            let to_write = leftover.len().min(remaining);
            client.write_all(&leftover[..to_write]).await?;
            remaining -= to_write;
        }
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = upstream.read(&mut buf[..to_read]).await?;
            if n == 0 {
                break;
            }
            client.write_all(&buf[..n]).await?;
            remaining -= n;
        }
        return Ok(());
    }

    if !leftover.is_empty() {
        client.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy(upstream, client).await?;
    Ok(())
}

fn try_decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_crlf = data[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&data[pos..pos + rel_crlf]).ok()?;
        let size_hex = line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel_crlf + 2;
        if size == 0 {
            return Some(out);
        }
        if pos + size + 2 > data.len() {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn parse_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("empty CONNECT target");
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            bail!("unclosed IPv6 bracket in CONNECT target: {target}");
        };
        let addr = addr.trim();
        if addr.is_empty() || addr.chars().any(char::is_whitespace) {
            bail!("invalid IPv6 host in CONNECT target: {target}");
        }
        if after.is_empty() {
            return Ok((addr.to_owned(), default_port));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            bail!("invalid port delimiter after IPv6 host: {target}");
        };
        let port = port_str
            .parse::<u16>()
            .context("invalid port in IPv6 CONNECT target")?;
        if port == 0 {
            bail!("port 0 is invalid in CONNECT target: {target}");
        }
        return Ok((addr.to_owned(), port));
    }
    if trimmed.contains('[') || trimmed.contains(']') || trimmed.chars().any(char::is_whitespace) {
        bail!("malformed CONNECT target: {target}");
    }
    if let Some((h, p)) = trimmed.split_once(':') {
        if h.is_empty() || p.contains(':') {
            bail!("invalid host:port in CONNECT target: {target}");
        }
        let port = p
            .parse::<u16>()
            .context("invalid port in CONNECT target")?;
        if port == 0 {
            bail!("port 0 is invalid in CONNECT target: {target}");
        }
        return Ok((h.to_owned(), port));
    }
    Ok((trimmed.to_owned(), default_port))
}

fn build_request_url(target: &str, headers: &[(String, String)]) -> Result<String> {
    if target.starts_with("http://") || target.starts_with("https://") {
        return Ok(target.to_owned());
    }
    let host = header_value(headers, "host").context("missing Host header in HTTP request")?;
    let path = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    Ok(format!("http://{host}{path}"))
}

fn infer_resource_kind(headers: &[(String, String)], url: &Url) -> ResourceKind {
    if let Some(dest) = header_value(headers, "sec-fetch-dest") {
        return match dest.to_ascii_lowercase().as_str() {
            "document" => ResourceKind::Document,
            "iframe" | "frame" => ResourceKind::Subdocument,
            "script" => ResourceKind::Script,
            "style" => ResourceKind::Stylesheet,
            "image" => ResourceKind::Image,
            "font" => ResourceKind::Font,
            "audio" | "video" => ResourceKind::Media,
            _ => ResourceKind::Other,
        };
    }
    let path_lower = url.path().to_ascii_lowercase();
    if path_lower.ends_with(".js") {
        ResourceKind::Script
    } else if path_lower.ends_with(".css") {
        ResourceKind::Stylesheet
    } else if path_lower.ends_with(".png")
        || path_lower.ends_with(".jpg")
        || path_lower.ends_with(".gif")
        || path_lower.ends_with(".svg")
    {
        ResourceKind::Image
    } else if header_value(headers, "accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"))
    {
        ResourceKind::Document
    } else {
        ResourceKind::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn connect_upstream_falls_back_across_resolved_ips() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let port = listener.local_addr().expect("local_addr").port();

        // Put an IPv6 address (which will fail on this IPv4-only listener) BEFORE IPv4 localhost.
        let resolution = DnsResolution {
            chain: vec!["example.test".to_owned()],
            ips: vec![IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST)],
            cycle_detected: false,
            from_cache: false,
        };

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let stream = connect_upstream("example.test", port, &resolution)
            .await
            .expect("connect_upstream should fall back to reachable IPv4 address");
        assert_eq!(stream.peer_addr().expect("peer_addr").port(), port);
        accept_task
            .await
            .expect("accept task joined")
            .expect("accepted connection");
    }
}
