use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::thread;

use browser_core::{ContainerId, PrivacyDecisionKind, ResourceKind, TabId};
use browser_ipc::{PrivacyBrokerClient, PrivacyControlServer, PrivacyResponse};
use privacy_broker::policy::{container_partition_key, is_eff_yellowlist_domain};
use privacy_broker::{
    AdblockEngine, DnsHopResult, DnsUncloaker, EvaluateRequest, FstDomainSinkhole,
    MockDnsLookup, PrivacyBroker, PrivacyBrokerProxy, PrivacyDecision, PrivacyPolicy,
    PrivacyTier, spawn_ipc_server,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

fn build_fixture_broker_with_mock_dns(mock: MockDnsLookup) -> PrivacyBroker {
    let hagezi_fixture = r#"
# HaGeZi Multi Pro test fixture
doubleclick.net
eulerian.net
metrics.tracker.test
0.0.0.0 adservice.google.com
||bad-cname.tracker.test^
"#;
    let adblock_fixture = r#"
! EasyList / EasyPrivacy / uBO test fixture
||ads.partner.test^$third-party
||cdn.metrics.test/collect$domain=news.test
@@||ads.partner.test/ok.js$domain=news.test
||evil.bad.test^$important
@@||evil.bad.test^
##div.ad-banner
##ins.adsbygoogle
news.test##.site-promo-box
news.test##+js(abort-on-property-read, adsbygoogle)
clean.test#@#div.ad-banner
@@||quiet.test^$generichide
"#;

    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_fst_sinkhole(FstDomainSinkhole::from_lists([(
        "hagezi-multi-pro",
        hagezi_fixture,
    )]));
    broker.set_adblock(AdblockEngine::from_filter_lists(&[adblock_fixture]));
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    broker
}

#[test]
fn pipeline_evaluates_dns_cname_adblock_localcdn_clearurls_https_only_and_containers() {
    let mock = MockDnsLookup::new();
    let broker_uncloaker = DnsUncloaker::with_mock(mock);
    // Pre-populate DNS cache with a CNAME-cloaked first-party subdomain
    broker_uncloaker.seed_cache(
        "metrics.shop.test",
        vec![
            "metrics.shop.test".to_owned(),
            "shop.edge.eulerian.net".to_owned(),
        ],
        120,
    );

    let mut broker = build_fixture_broker_with_mock_dns(MockDnsLookup::new());
    broker.set_dns_uncloaker(broker_uncloaker);

    let tab_id = TabId::new();
    let default_c = ContainerId::default_container();

    // 1. Cached post-CNAME block -> BlockedCname
    let cname_dec = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "https://metrics.shop.test/event".to_owned(),
        source_url: Some("https://shop.test/".to_owned()),
        top_level_url: Some("https://shop.test/".to_owned()),
        resource_kind: ResourceKind::XhrFetch,
        is_main_frame: false,
    });
    assert!(matches!(
        cname_dec,
        PrivacyDecision::Blocked { ref event }
            if event.decision == PrivacyDecisionKind::BlockedCname
            && event.source_list.as_deref() == Some("hagezi-multi-pro")
    ));

    // 2. Adblock third-party block + @@ exception + $important
    let third_party_block = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "https://ads.partner.test/banner.js".to_owned(),
        source_url: Some("https://news.test/".to_owned()),
        top_level_url: Some("https://news.test/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    assert!(matches!(
        third_party_block,
        PrivacyDecision::Blocked { ref event }
            if event.decision == PrivacyDecisionKind::BlockedAdblock
    ));

    let exception_allow = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "https://ads.partner.test/ok.js".to_owned(),
        source_url: Some("https://news.test/".to_owned()),
        top_level_url: Some("https://news.test/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    assert!(matches!(exception_allow, PrivacyDecision::Allow { .. }));

    let important_block = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "https://evil.bad.test/script.js".to_owned(),
        source_url: Some("https://news.test/".to_owned()),
        top_level_url: Some("https://news.test/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    assert!(matches!(important_block, PrivacyDecision::Blocked { .. }));

    // 3. LocalCDN SRI substitution
    let localcdn_dec = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js".to_owned(),
        source_url: Some("https://news.test/".to_owned()),
        top_level_url: Some("https://news.test/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    match localcdn_dec {
        PrivacyDecision::Substitute {
            status,
            headers,
            body,
            event,
        } => {
            assert_eq!(status, 200);
            assert_eq!(event.decision, PrivacyDecisionKind::SubstitutedLocalCdn);
            assert!(headers.iter().any(|(k, _)| k == "X-LocalCDN-SRI"));
            assert!(String::from_utf8_lossy(&body).contains("jQuery"));
        }
        other => panic!("expected LocalCDN Substitute, got {other:?}"),
    }

    // 4. ClearURLs + HTTPS-Only upgrade (excluding localhost/127.0.0.1)
    let clear_http = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "http://example.org/post?id=7&utm_source=feed&fbclid=xyz".to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert_eq!(
        match clear_http {
            PrivacyDecision::RedirectSanitized { sanitized_url, .. } => sanitized_url,
            other => panic!("expected RedirectSanitized, got {other:?}"),
        },
        "https://example.org/post?id=7"
    );

    let local_http = broker.evaluate_request(&EvaluateRequest {
        tab_id,
        container_id: default_c.clone(),
        url: "http://127.0.0.1:8080/index.html".to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert!(matches!(local_http, PrivacyDecision::Allow { .. }));

    // 5. ContainerId partition key & tier overrides
    let work_container = ContainerId::new("work");
    broker.set_container_override(work_container.clone(), PrivacyTier::Paranoid);
    assert_eq!(
        broker.effective_tier_for_context("example.org", "", &work_container),
        PrivacyTier::Paranoid
    );
    assert_eq!(
        container_partition_key(&work_container, "sub.bank.example", PrivacyTier::Paranoid),
        "work:bank.example:ephemeral"
    );
    assert_eq!(
        container_partition_key(&default_c, "sub.bank.example", PrivacyTier::Strict),
        "default:bank.example"
    );

    // 6. Cosmetic & HTML filter
    let cosmetic = broker.cosmetic_for_url(&Url::parse("https://news.test/home").unwrap());
    assert!(cosmetic.css.contains(".site-promo-box"));
    assert!(!cosmetic.scriptlets.is_empty());

    let stats = broker.stats();
    assert_eq!(stats.cname_uncloaked_blocks, 1);
    assert_eq!(stats.localcdn_substitutions, 1);
    assert!(stats.params_stripped >= 2);
}

#[tokio::test]
async fn proxy_enforces_connect_cname_blocking_and_http_filtering_end_to_end() {
    // Start a tiny local origin HTTP server on 127.0.0.1:0
    let origin_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");

    let captured_headers = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_headers);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
            let captured = Arc::clone(&captured_clone);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]).into_owned();
                if req_str.starts_with("PING_TUNNEL") {
                    let _ = sock.write_all(b"PONG_TUNNEL").await;
                    return;
                }
                *captured.lock().unwrap() = req_str;

                let html = concat!(
                    "<html><body>",
                    "<a href=\"/next\" ping=\"https://doubleclick.net/ping\">Link</a>",
                    "<div class=\"ad-banner\">Ad</div>",
                    "<p>Clean Content</p>",
                    "</body></html>"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html; charset=utf-8\r\n\
                     Set-Cookie: tracker=bad123; Path=/\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Configure MockDnsLookup:
    // - `cloaked.shop.test` -> CNAME `edge.eulerian.net` (blocked!)
    // - `clean.site.test` -> 127.0.0.1 (allowed!)
    // - `d1.cloudfront.net` -> 127.0.0.1 (EFF yellowlist dual-use CDN!)
    let mock = MockDnsLookup::new();
    mock.add_cname("cloaked.shop.test", "edge.eulerian.net", 60);
    mock.insert(
        "clean.site.test",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 60,
        },
    );
    mock.insert(
        "d1.cloudfront.net",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 60,
        },
    );

    let broker = Arc::new(RwLock::new(build_fixture_broker_with_mock_dns(mock)));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::clone(&broker))
        .await
        .expect("start proxy");

    // 1. CONNECT to CNAME-cloaked domain must return 403 Forbidden
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy");
        s.write_all(b"CONNECT cloaked.shop.test:443 HTTP/1.1\r\nHost: cloaked.shop.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp_str.contains("X-Privacy-Cname-Uncloaked: true"));
    }

    // 2. CONNECT to clean domain must return 200 and tunnel bytes end-to-end
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy");
        let connect_req = format!(
            "CONNECT clean.site.test:{} HTTP/1.1\r\nHost: clean.site.test:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(connect_req.as_bytes()).await.unwrap();
        let mut head = [0u8; 64];
        let n = s.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

        s.write_all(b"PING_TUNNEL").await.unwrap();
        let mut pong = [0u8; 32];
        let pn = s.read(&mut pong).await.unwrap();
        assert_eq!(&pong[..pn], b"PONG_TUNNEL");
    }

    // 3. Plain HTTP GET to EFF yellowlist third-party domain:
    //    - strips ClearURLs `utm_source`
    //    - injects `Sec-GPC: 1` and `DNT: 1`
    //    - strips outgoing `Cookie` & `Referer` and incoming `Set-Cookie`
    //    - runs `lol_html` on `text/html` response
    assert!(is_eff_yellowlist_domain("d1.cloudfront.net"));
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy");
        let get_req = format!(
            "GET http://d1.cloudfront.net:{}/widget.html?v=1&utm_source=tracker HTTP/1.1\r\n\
             Host: d1.cloudfront.net:{}\r\n\
             Referer: https://news.test/article\r\n\
             Cookie: session=secret_leak\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(get_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);

        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(!resp_str.to_ascii_lowercase().contains("set-cookie:"));
        assert!(!resp_str.contains("ping="));
        assert!(!resp_str.contains("ad-banner"));
        assert!(resp_str.contains("Clean Content"));

        let upstream_req = captured_headers.lock().unwrap().clone();
        assert!(upstream_req.starts_with("GET /widget.html?v=1 HTTP/1.1"));
        assert!(upstream_req.contains("Sec-GPC: 1"));
        assert!(upstream_req.contains("DNT: 1"));
        assert!(!upstream_req.to_ascii_lowercase().contains("cookie:"));
        assert!(!upstream_req.to_ascii_lowercase().contains("referer:"));
    }

    // 4. Plain HTTP GET to LocalCDN asset returns bundled payload directly
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr)
            .await
            .expect("connect proxy");
        let req = "GET http://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js HTTP/1.1\r\n\
                   Host: cdnjs.cloudflare.com\r\n\r\n";
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("X-LocalCDN-Asset: jquery-3.7.1"));
        assert!(resp_str.contains("jQuery"));
    }
}

#[test]
fn ipc_control_server_and_client_roundtrip_all_request_types() {
    let broker = Arc::new(RwLock::new(PrivacyBroker::with_default_bundled_lists()));
    let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let server_name = server.server_name().to_owned();
    let handle = spawn_ipc_server(server, Arc::clone(&broker));

    let client = PrivacyBrokerClient::connect(&server_name).expect("connect PrivacyBrokerClient");

    let mut workers = Vec::new();
    for i in 0..4 {
        let c = client.clone();
        workers.push(thread::spawn(move || {
            let tab_id = TabId::new();
            let resp = c
                .evaluate_only(
                    tab_id,
                    ContainerId::default_container(),
                    if i % 2 == 0 {
                        "https://doubleclick.net/pixel.js".to_owned()
                    } else {
                        "https://example.org/app.js".to_owned()
                    },
                    Some("https://news.example/".to_owned()),
                    Some("https://news.example/".to_owned()),
                    ResourceKind::Script,
                    false,
                )
                .expect("evaluate_only");

            if i % 2 == 0 {
                assert!(matches!(resp, PrivacyResponse::Blocked { .. }));
            } else {
                assert!(matches!(resp, PrivacyResponse::Allow { .. }));
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    let tab_id = TabId::new();
    let cosmetic = client
        .cosmetic_for_url(tab_id, "https://example.org/".to_owned())
        .expect("cosmetic_for_url");
    assert!(matches!(
        cosmetic,
        PrivacyResponse::CosmeticRules { ref css, .. } if css.contains("ad-banner")
    ));

    let filtered = client
        .filter_html(
            tab_id,
            "https://example.org/".to_owned(),
            b"<a href=\"/\" ping=\"https://doubleclick.net\">x</a><div class=\"ad-banner\">ad</div>".to_vec(),
        )
        .expect("filter_html");
    match filtered {
        PrivacyResponse::FilteredHtml {
            html_bytes,
            stripped_count,
        } => {
            assert_eq!(stripped_count, 2);
            let s = String::from_utf8(html_bytes).unwrap();
            assert!(!s.contains("ping="));
            assert!(!s.contains("ad-banner"));
        }
        other => panic!("expected FilteredHtml, got {other:?}"),
    }

    client.shutdown().expect("shutdown");
    handle.join().expect("ipc thread").expect("ipc server ok");

    let guard = broker.read().unwrap();
    let stats = guard.stats();
    assert_eq!(stats.total_requests, 4);
    assert_eq!(stats.blocked_requests, 2);
    assert_eq!(stats.html_elements_stripped, 2);
    assert!(!guard.recent_events(10).is_empty());
}
