use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use browser_core::{ContainerId, ResourceKind, TabId};
use privacy_broker::{
    DnsHopResult, DnsUncloaker, EvaluateRequest, MockDnsLookup, PrivacyBroker, PrivacyBrokerProxy,
    PrivacyDecision, PrivacyPolicy, PrivacyTier, UrlSanitizer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

struct TempDirGuard(std::path::PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn container_proxy_ports_and_auth_tag_enforce_container_overrides_and_ephemeral_dns() {
    let dir = TempDirGuard::new("m2-container-proxy");
    let db_path = dir.0.join("dns_cache.sqlite3");

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let captured_reqs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured_clone = Arc::clone(&captured_reqs);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            let cap = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                cap.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());

                let html = "<html><body><div class=\"ad-banner\">Ad</div><p>Body</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html\r\n\
                     Set-Cookie: y=1; Path=/\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mock = MockDnsLookup::new();
    mock.insert(
        "d1.cloudfront.net",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 120,
        },
    );
    mock.insert(
        "ephemeral-only.example.test",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 120,
        },
    );

    let uncloaker = DnsUncloaker::with_mock_and_cache(mock, Some(db_path.clone()))
        .expect("init persistent dns cache");

    // Global default tier is Strict; `work` container overrides to Balanced.
    let mut broker = PrivacyBroker::new(PrivacyPolicy::with_default_tier(PrivacyTier::Strict));
    broker.set_dns_uncloaker(uncloaker);
    broker.set_container_override(ContainerId::work(), PrivacyTier::Balanced);
    broker.set_container_override(ContainerId::ephemeral(), PrivacyTier::Strict);

    let broker = Arc::new(RwLock::new(broker));
    let (proxy, shared_addr, shutdown_tx) =
        PrivacyBrokerProxy::start_handle(Arc::clone(&broker))
            .await
            .unwrap();

    // 1. Async bind_container_port for `work` (Balanced) + blocking bind_container_port_blocking
    //    for `ephemeral` from a non-Tokio std::thread.
    let work_port = proxy
        .bind_container_port(ContainerId::work())
        .await
        .expect("bind work container port");
    // Idempotent second call returns same port.
    assert_eq!(
        proxy
            .bind_container_port(ContainerId::work())
            .await
            .unwrap(),
        work_port
    );

    let proxy_clone = proxy.clone();
    let eph_port = std::thread::spawn(move || {
        proxy_clone
            .bind_container_port_blocking(ContainerId::ephemeral())
            .expect("bind ephemeral container port blocking")
    })
    .join()
    .expect("std thread joined");

    assert_ne!(work_port, shared_addr.port());
    assert_ne!(eph_port, shared_addr.port());
    assert_ne!(work_port, eph_port);

    // 2. Request via `work_port` uses Balanced tier -> preserves Set-Cookie and skips lol_html,
    //    even if client sends a spoofed Proxy-Authorization header.
    {
        let mut s = TcpStream::connect(("127.0.0.1", work_port)).await.unwrap();
        let spoof_auth = BASE64_STANDARD.encode("ephemeral");
        let req = format!(
            "GET http://d1.cloudfront.net:{}/page.html HTTP/1.1\r\n\
             Host: d1.cloudfront.net:{}\r\n\
             Referer: https://news.test/\r\n\
             Cookie: work_ck=1\r\n\
             Proxy-Authorization: Basic {spoof_auth}\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("Set-Cookie: y=1"));
        assert!(resp_str.contains("ad-banner"));
    }

    // 3. Request via `eph_port` uses Strict tier -> strips yellowlist cookies & filters HTML,
    //    and ephemeral DNS lookup must NOT persist to disk.
    {
        let mut s = TcpStream::connect(("127.0.0.1", eph_port)).await.unwrap();
        let req = format!(
            "GET http://ephemeral-only.example.test:{}/page.html HTTP/1.1\r\n\
             Host: ephemeral-only.example.test:{}\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(!resp_str.contains("ad-banner"));
    }

    // 4. Shared proxy port MUST NOT honor unauthenticated Proxy-Authorization container spoofing
    //    (stays bound to default container = Strict tier, stripping ad-banner & yellowlist cookies)
    //    AND still strips Proxy-Authorization before forwarding upstream.
    {
        let mut s = TcpStream::connect(shared_addr).await.unwrap();
        let work_auth = BASE64_STANDARD.encode("work:");
        let req = format!(
            "GET http://d1.cloudfront.net:{}/shared.html HTTP/1.1\r\n\
             Host: d1.cloudfront.net:{}\r\n\
             Referer: https://news.test/\r\n\
             Cookie: shared_ck=1\r\n\
             Proxy-Authorization: Basic {work_auth}\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            !resp_str.contains("Set-Cookie: y=1"),
            "shared port must ignore spoofed Proxy-Authorization container downgrade and strip yellowlist Set-Cookie: {resp_str}"
        );
        assert!(
            !resp_str.contains("ad-banner"),
            "shared port must stay on default Strict tier and strip ad-banner: {resp_str}"
        );
    }

    // Verify Proxy-Authorization was never leaked upstream, and shared port stripped yellowlist Cookie.
    {
        let reqs = captured_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        for upstream_req in reqs.iter() {
            assert!(
                !upstream_req
                    .to_ascii_lowercase()
                    .contains("proxy-authorization:"),
                "Proxy-Authorization leaked upstream: {upstream_req}"
            );
        }
        assert!(reqs[0].contains("Cookie: work_ck=1"));
        assert!(
            !reqs[2].contains("Cookie: shared_ck=1"),
            "shared port under default Strict tier must strip yellowlist Cookie: {}",
            reqs[2]
        );
    }

    // Flush DNS cache and restart DnsUncloaker to prove `d1.cloudfront.net` (non-ephemeral `work`)
    // persisted on disk while `ephemeral-only.example.test` was excluded.
    broker.read().unwrap().flush_dns_cache().unwrap();
    let _ = shutdown_tx.send(());
    drop(proxy);
    drop(broker);

    let restarted =
        DnsUncloaker::with_mock_and_cache(MockDnsLookup::new(), Some(db_path)).unwrap();
    let t0 = Instant::now();
    let warm = restarted.resolve_chain("d1.cloudfront.net").await;
    assert!(warm.from_cache);
    assert!(t0.elapsed() < Duration::from_millis(1));

    let eph_check = restarted.resolve_chain("ephemeral-only.example.test").await;
    assert!(!eph_check.from_cache);
    assert!(eph_check.ips.is_empty());
}

#[tokio::test]
async fn googlevideo_signed_urls_preserve_lsig_sig_n_sparams_and_siu() {
    let signed_url = "https://rr3---sn-5hnekn7z.googlevideo.com/videoplayback?\
        expire=1765600000&ei=abc123&ip=89.28.87.2&id=o-TestVideo&itag=18&source=youtube&\
        requiressl=yes&mime=video%2Fmp4&c=WEB&sparams=expire%2Cei%2Cip%2Cid%2Citag%2Csource%2Crequiressl%2Cmime&\
        sig=AOq0QJ8wRQIgTestSignature&lsig=AB86z5wRgIhALsigTest&n=TestNParam123&pot=TestPoToken&siu=1";

    // 1. UrlSanitizer (Strict) must NOT strip any googlevideo signed params.
    let sanitizer = UrlSanitizer::new();
    let parsed = Url::parse(signed_url).unwrap();
    let sanitized = sanitizer.sanitize(&parsed, PrivacyTier::Strict);
    assert!(
        !sanitized.was_modified(),
        "googlevideo signed URL was modified: stripped={:?}",
        sanitized.stripped_params
    );
    assert_eq!(sanitized.url.as_str(), signed_url);

    // 2. PrivacyBroker::evaluate_request must Allow without RedirectSanitized.
    let mut broker = PrivacyBroker::with_default_bundled_lists();
    let decision = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: signed_url.to_owned(),
        source_url: Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned()),
        top_level_url: Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ".to_owned()),
        resource_kind: ResourceKind::Media,
        is_main_frame: false,
    });
    assert!(
        matches!(decision, PrivacyDecision::Allow { .. }),
        "expected Allow for googlevideo signed URL, got {decision:?}"
    );

    // 3. PrivacyBrokerProxy forwards signed query parameters verbatim.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let captured_req = Arc::new(std::sync::Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured_req);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = origin.accept().await {
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            *cap_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: 4\r\nConnection: close\r\n\r\nmp4!")
                .await;
        }
    });

    let mock = MockDnsLookup::new();
    mock.add_ip(
        "rr3---sn-5hnekn7z.googlevideo.com",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        120,
    );
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    let http_signed = format!(
        "http://rr3---sn-5hnekn7z.googlevideo.com:{}/videoplayback?expire=1765600000&ip=89.28.87.2&itag=18&c=WEB&sparams=expire%2Cip%2Citag&sig=SigVal&lsig=LsigVal&n=NVal&siu=1",
        origin_addr.port()
    );
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET {http_signed} HTTP/1.1\r\nHost: rr3---sn-5hnekn7z.googlevideo.com:{}\r\nReferer: https://www.youtube.com/\r\n\r\n",
        origin_addr.port()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).ends_with("mp4!"));

    let upstream = captured_req.lock().unwrap().clone();
    for needle in [
        "sig=SigVal",
        "lsig=LsigVal",
        "n=NVal",
        "sparams=expire%2Cip%2Citag",
        "siu=1",
    ] {
        assert!(
            upstream.contains(needle),
            "missing '{needle}' in upstream request: {upstream}"
        );
    }
}

#[tokio::test]
async fn proxy_streams_chunked_keep_alive_non_html_and_reuses_socket() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_clone = Arc::clone(&conns);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            conns_clone.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mock = MockDnsLookup::new();
    mock.add_ip("api.chunked.test", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);
    let mut broker = PrivacyBroker::default();
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    for _ in 0..3 {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://api.chunked.test:{}/data.json HTTP/1.1\r\nHost: api.chunked.test:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("chunked keep-alive must not hang")
            .unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("{\"a\":") && text.contains("1}"));
    }

    assert_eq!(conns.load(Ordering::Relaxed), 1);
}

#[test]
fn filter_html_for_context_respects_container_and_site_tier_overrides() {
    let mut broker = PrivacyBroker::new(PrivacyPolicy::with_default_tier(PrivacyTier::Balanced));
    broker.set_container_override(ContainerId::work(), PrivacyTier::Strict);
    broker
        .policy_mut()
        .set_domain_override("strict-site.example", PrivacyTier::Strict);

    let html = b"<html><body><div class=\"ad-banner\">Ad</div><p>Ok</p></body></html>";
    let url = Url::parse("https://cdn.example/frame.html").unwrap();

    // Default container + non-overridden site -> Balanced (html_filtering = false)
    let (out_bal, stripped_bal) =
        broker.filter_html_for_context(&url, "news.example", &ContainerId::default_container(), html, &[]);
    assert_eq!(stripped_bal, 0);
    assert_eq!(out_bal, html);

    // Work container overridden to Strict -> html_filtering = true
    let (out_work, stripped_work) =
        broker.filter_html_for_context(&url, "news.example", &ContainerId::work(), html, &[]);
    assert!(stripped_work > 0);
    assert!(!String::from_utf8_lossy(&out_work).contains("ad-banner"));

    // Site-level Strict override on third-party frame -> html_filtering = true
    let (out_site, stripped_site) = broker.filter_html_for_context(
        &url,
        "strict-site.example",
        &ContainerId::default_container(),
        html,
        &[],
    );
    assert!(stripped_site > 0);
    assert!(!String::from_utf8_lossy(&out_site).contains("ad-banner"));
}

