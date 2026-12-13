use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use browser_core::{ContainerId, ResourceKind, TabId};
use privacy_broker::{
    DnsHopResult, DnsUncloaker, EvaluateRequest, FstDomainSinkhole, MockDnsLookup, PrivacyBroker,
    PrivacyBrokerProxy, PrivacyDecision, PrivacyPolicy, PrivacyTier,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn ephemeral_container_plain_http_must_still_block_cname_cloaked_trackers() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });

    let mock = MockDnsLookup::new();
    // `cloak.shop.test` is NOT in FST directly, but its CNAME target `beacon.doubleclick.net` IS!
    mock.add_cname("cloak.shop.test", "beacon.doubleclick.net", 120);
    mock.insert(
        "beacon.doubleclick.net",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 120,
        },
    );

    let mut broker = PrivacyBroker::new(PrivacyPolicy::with_default_tier(PrivacyTier::Strict));
    broker.set_fst_sinkhole(FstDomainSinkhole::from_rules([(
        "doubleclick.net",
        "hagezi-pro",
    )]));
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));

    let broker = Arc::new(RwLock::new(broker));
    let (proxy, shared_addr, shutdown_tx) = PrivacyBrokerProxy::start_handle(Arc::clone(&broker))
        .await
        .unwrap();

    // 1. Control: default container blocks CNAME-cloaked tracker on plain HTTP.
    {
        let mut s = TcpStream::connect(shared_addr).await.unwrap();
        let req = format!(
            "GET http://cloak.shop.test:{}/pixel.js HTTP/1.1\r\nHost: cloak.shop.test:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden"),
            "default container should block CNAME-cloaked plain HTTP, got: {resp_str}"
        );
    }

    // 2. Probe: ephemeral container (`ephemeral-probe`) via dedicated container port MUST ALSO block it!
    // Use a fresh uncloaker cache key by testing a second CNAME-cloaked domain `ephcloak.shop.test`.
    {
        let mock2 = MockDnsLookup::new();
        mock2.add_cname("ephcloak.shop.test", "beacon.doubleclick.net", 120);
        mock2.insert(
            "beacon.doubleclick.net",
            DnsHopResult {
                cnames: Vec::new(),
                ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ttl_secs: 120,
            },
        );
        broker
            .write()
            .unwrap()
            .set_dns_uncloaker(DnsUncloaker::with_mock(mock2));

        let eph_port = proxy
            .bind_container_port_blocking(ContainerId::new("ephemeral-probe"))
            .expect("bind ephemeral container port");

        let mut s = TcpStream::connect(("127.0.0.1", eph_port)).await.unwrap();
        let req = format!(
            "GET http://ephcloak.shop.test:{}/pixel.js HTTP/1.1\r\nHost: ephcloak.shop.test:{}\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden"),
            "ephemeral container must also block CNAME-cloaked plain HTTP, got: {resp_str}"
        );
    }

    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn container_overrides_isolate_connect_and_plain_http_across_containers() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let html = "<html><body><div class=\"ad-banner\">Ad</div><p>Clean</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: ck=1; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mock = MockDnsLookup::new();
    mock.add_ip("d1.cloudfront.net", IpAddr::V4(Ipv4Addr::LOCALHOST), 120);

    let mut broker = PrivacyBroker::with_default_bundled_lists();
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    broker.set_container_override(ContainerId::personal(), PrivacyTier::Balanced);
    // default_container remains Strict

    // Also check PrivacyBroker::evaluate_request directly respects container overrides for ClearURLs `si` (Extended vs Core)
    let url_with_si = "https://example.org/watch?v=1&si=sharetoken";
    let dec_personal = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::personal(),
        url: url_with_si.to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert!(
        matches!(dec_personal, PrivacyDecision::Allow { .. }),
        "Balanced container override must preserve `si`, got {dec_personal:?}"
    );
    let dec_default = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: url_with_si.to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert!(
        matches!(dec_default, PrivacyDecision::RedirectSanitized { ref sanitized_url, .. } if sanitized_url == "https://example.org/watch?v=1"),
        "Strict default container must strip `si`, got {dec_default:?}"
    );

    let broker = Arc::new(RwLock::new(broker));
    let (proxy, shared_addr, shutdown_tx) = PrivacyBrokerProxy::start_handle(Arc::clone(&broker))
        .await
        .unwrap();

    let personal_port = proxy
        .bind_container_port_blocking(ContainerId::personal())
        .expect("bind personal port");

    // Personal (Balanced): keeps yellowlist Set-Cookie and skips lol_html
    {
        let mut s = TcpStream::connect(("127.0.0.1", personal_port)).await.unwrap();
        let req = format!(
            "GET http://d1.cloudfront.net:{}/ HTTP/1.1\r\nHost: d1.cloudfront.net:{}\r\nReferer: https://news.example/\r\nAccept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("Set-Cookie: ck=1"));
        assert!(text.contains("ad-banner"));
    }

    // Default (Strict): strips yellowlist Set-Cookie and removes ad-banner via lol_html
    {
        let mut s = TcpStream::connect(shared_addr).await.unwrap();
        let req = format!(
            "GET http://d1.cloudfront.net:{}/ HTTP/1.1\r\nHost: d1.cloudfront.net:{}\r\nReferer: https://news.example/\r\nAccept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(!text.to_ascii_lowercase().contains("set-cookie:"));
        assert!(!text.contains("ad-banner"));
    }

    let _ = shutdown_tx.send(());
}
