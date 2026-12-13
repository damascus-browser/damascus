use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use browser_core::{ContainerId, PrivacyDecisionKind, ResourceKind, TabId};
use privacy_broker::policy::{is_eff_yellowlist_domain, upgrade_https_only};
use privacy_broker::{
    DnsHopResult, DnsUncloaker, DomainSinkhole, EvaluateRequest, FstDomainSinkhole,
    HtmlRewriterFilter, MAX_CNAME_DEPTH, MockDnsLookup, PrivacyBroker, PrivacyBrokerProxy,
    PrivacyDecision, PrivacyPolicy, PrivacyTier, SinkholeVerdict, UrlSanitizer,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

// ---------------------------------------------------------------------------
// 1. DNS/CNAME & FST Boundary Probes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dns_cname_8_hop_blocks_while_9th_hop_stops_at_depth_limit() {
    let mock = MockDnsLookup::new();
    // 9-hop chain: c0 -> c1 -> ... -> c8 -> c9
    mock.add_cname("c0.shop.example", "c1.edge.example", 60);
    for i in 1..=8 {
        mock.add_cname(
            &format!("c{i}.edge.example"),
            &format!("c{}.edge.example", i + 1),
            60,
        );
    }
    mock.add_cname("c9.edge.example", "tracker.evil.example", 60);

    let uncloaker = DnsUncloaker::with_mock(mock);
    let res = uncloaker.resolve_chain("c0.shop.example").await;

    // Chain starts with queried host + at most MAX_CNAME_DEPTH (8) CNAME hops = 9 entries
    assert!(!res.cycle_detected);
    assert_eq!(res.chain.len(), MAX_CNAME_DEPTH + 1);
    assert_eq!(res.chain[0], "c0.shop.example");
    assert_eq!(res.chain[8], "c8.edge.example");
    assert!(!res.chain.iter().any(|h| h == "c9.edge.example"));

    // If c8 itself is a blocked tracker, 8-hop uncloaking MUST catch and block it
    let fst = FstDomainSinkhole::from_rules([
        ("c8.edge.example", "hagezi-pro"),
        ("tracker.evil.example", "hagezi-pro"),
    ]);
    let refs: Vec<&str> = res.chain.iter().map(String::as_str).collect();
    let verdict = fst.evaluate_chain(&refs);
    assert_eq!(
        verdict,
        SinkholeVerdict::Blocked {
            queried_domain: "c0.shop.example".to_owned(),
            matched_domain: "c8.edge.example".to_owned(),
            matched_rule: "c8.edge.example".to_owned(),
            source_id: "hagezi-pro".to_owned(),
            cname_uncloaked: true,
        }
    );

    // If ONLY c9 (hop 9) is blocked, bounded depth=8 stops before hop 9
    let fst_only_9 = FstDomainSinkhole::from_rules([("c9.edge.example", "hagezi-pro")]);
    assert_eq!(fst_only_9.evaluate_chain(&refs), SinkholeVerdict::Allowed);
}

#[tokio::test]
async fn dns_cname_1_2_3_node_cycles_and_entry_into_cycle_terminate_safely() {
    // 1-node self-loop: a -> a
    let m1 = MockDnsLookup::new();
    m1.add_cname("self.example", "self.example", 60);
    let r1 = DnsUncloaker::with_mock(m1).resolve_chain("self.example").await;
    assert!(r1.cycle_detected);
    assert_eq!(r1.chain, vec!["self.example"]);

    // 2-node cycle: a -> b -> a
    let m2 = MockDnsLookup::new();
    m2.add_cname("a.example", "b.example", 60);
    m2.add_cname("b.example", "a.example", 60);
    let r2 = DnsUncloaker::with_mock(m2).resolve_chain("a.example").await;
    assert!(r2.cycle_detected);
    assert_eq!(r2.chain, vec!["a.example", "b.example"]);

    // 3-node cycle entered after 1 hop: entry -> x -> y -> z -> x
    let m3 = MockDnsLookup::new();
    m3.add_cname("entry.example", "x.example", 60);
    m3.add_cname("x.example", "y.example", 60);
    m3.add_cname("y.example", "z.example", 60);
    m3.add_cname("z.example", "x.example", 60);
    let r3 = DnsUncloaker::with_mock(m3)
        .resolve_chain("entry.example")
        .await;
    assert!(r3.cycle_detected);
    assert_eq!(
        r3.chain,
        vec!["entry.example", "x.example", "y.example", "z.example"]
    );

    // If a node inside the cycle is a tracker, it still blocks cleanly
    let fst = FstDomainSinkhole::from_rules([("y.example", "hagezi-tif")]);
    let refs: Vec<&str> = r3.chain.iter().map(String::as_str).collect();
    assert!(matches!(
        fst.evaluate_chain(&refs),
        SinkholeVerdict::Blocked {
            cname_uncloaked: true,
            ..
        }
    ));
}

#[test]
fn fst_and_domain_sinkhole_differential_case_trailing_dot_punycode_and_label_boundaries() {
    let rules = [
        ("Tracker.Example.", "src-1"),
        ("XN--MNCHEN-3YA.EXAMPLE", "src-idn"),
        ("sub.metrics.test", "src-sub"),
    ];
    let fst = FstDomainSinkhole::from_rules(rules);
    let mut legacy = DomainSinkhole::new();
    for (d, s) in rules {
        legacy.add_domain(d, s);
    }

    let roundtrip_fst = FstDomainSinkhole::from_bytes(&fst.to_bytes()).expect("fst roundtrip");

    let should_block = [
        ("tracker.example", "tracker.example"),
        ("tracker.example.", "tracker.example"),
        ("TRACKER.EXAMPLE.", "tracker.example"),
        ("sub.Tracker.Example.", "tracker.example"),
        ("a.b.c.tracker.example..", "tracker.example"),
        ("xn--mnchen-3ya.example", "xn--mnchen-3ya.example"),
        ("CDN.XN--MNCHEN-3YA.EXAMPLE.", "xn--mnchen-3ya.example"),
        ("deep.sub.metrics.test", "sub.metrics.test"),
    ];
    for (host, expected_rule) in should_block {
        let f = fst.match_domain(host);
        let r = roundtrip_fst.match_domain(host);
        let l = legacy
            .match_domain(host)
            .map(|(rule, src)| (rule.to_owned(), src.to_owned()));
        assert_eq!(f.as_ref().map(|x| x.0.as_str()), Some(expected_rule), "fst {host}");
        assert_eq!(r, f, "fst roundtrip {host}");
        assert_eq!(l, f, "differential legacy vs fst {host}");
    }

    let should_allow = [
        "nottracker.example",
        "mytracker.example.",
        "tracker.example.safe.org",
        "tracker.examples",
        "metrics.test",
        "notsub.metrics.test",
        "example",
        "localhost",
        "localhost.",
        "127.0.0.1",
        "",
        ".",
        "..",
    ];
    for host in should_allow {
        assert_eq!(fst.match_domain(host), None, "fst false positive on {host}");
        assert_eq!(
            roundtrip_fst.match_domain(host),
            None,
            "roundtrip false positive on {host}"
        );
        assert_eq!(
            legacy.match_domain(host),
            None,
            "legacy false positive on {host}"
        );
    }

    // Also verify IDN URL normalization via Url::parse -> punycode -> PrivacyBroker block
    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_fst_sinkhole(fst);
    let dec = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: "https://cdn.münchen.example/beacon.js".to_owned(),
        source_url: Some("https://news.example/".to_owned()),
        top_level_url: Some("https://news.example/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    assert!(matches!(
        dec,
        PrivacyDecision::Blocked { ref event }
            if event.decision == PrivacyDecisionKind::BlockedDns
            && event.rule.as_deref() == Some("xn--mnchen-3ya.example")
    ));
}

#[test]
fn bug_repro_fst_from_bytes_accepts_truncated_payload_and_panics_on_lookup() {
    let valid = FstDomainSinkhole::from_rules([("tracker.example", "src-1")]).to_bytes();
    let truncated = FstDomainSinkhole::from_bytes(&valid[..valid.len() - 4]);
    assert!(
        truncated.is_err(),
        "truncated FST payload must be rejected by from_bytes()"
    );
    if let Ok(s) = truncated {
        let _ = s.match_domain("tracker.example");
    }
}

#[test]
fn fst_from_bytes_rejects_header_and_metadata_truncation() {
    assert!(FstDomainSinkhole::from_bytes(&[]).is_err());
    assert!(FstDomainSinkhole::from_bytes(b"SHORT").is_err());
    assert!(FstDomainSinkhole::from_bytes(b"BADMAGIC00000000").is_err());

    let valid = FstDomainSinkhole::from_rules([("tracker.example", "src-1")]).to_bytes();
    // Truncating inside the source table (first 20 bytes) fails cleanly
    assert!(FstDomainSinkhole::from_bytes(&valid[..20]).is_err());
}

// ---------------------------------------------------------------------------
// 2. HTTP/CONNECT Proxy & Header/HTML Edge Cases
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_connect_8_hop_cname_blocks_and_malformed_connect_targets_behave_safely() {
    let mock = MockDnsLookup::new();
    // 8 hops: cloak0 -> cloak1 -> ... -> cloak7 -> sub.doubleclick.net
    mock.add_cname("cloak0.shop.test", "cloak1.edge.test", 60);
    for i in 1..=6 {
        mock.add_cname(
            &format!("cloak{i}.edge.test"),
            &format!("cloak{}.edge.test", i + 1),
            60,
        );
    }
    mock.add_cname("cloak7.edge.test", "sub.doubleclick.net", 60);

    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_fst_sinkhole(FstDomainSinkhole::from_rules([(
        "doubleclick.net",
        "hagezi-pro",
    )]));
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));

    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .expect("start proxy");

    // 1. 8-hop CNAME-cloaked CONNECT (with uppercase + trailing dot) must return 403 Forbidden
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(b"CONNECT CLOAK0.SHOP.TEST.:443 HTTP/1.1\r\nHost: CLOAK0.SHOP.TEST.:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("timeout")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 403 Forbidden"),
            "unexpected resp: {resp_str}"
        );
        assert!(resp_str.contains("X-Privacy-Cname-Uncloaked: true"));
        assert!(resp_str.contains("X-Privacy-Block-Rule: doubleclick.net"));
    }

    // 2. Malformed CONNECT targets: ensure proxy never hangs/panics
    let malformed_requests = [
        "CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n",
        "CONNECT tracker.test:notaport HTTP/1.1\r\nHost: tracker.test:notaport\r\n\r\n",
        "CONNECT tracker.test:99999 HTTP/1.1\r\nHost: tracker.test:99999\r\n\r\n",
        "CONNECT [::1 HTTP/1.1\r\nHost: [::1\r\n\r\n",
        "CONNECT [::1]:notaport HTTP/1.1\r\nHost: [::1]:notaport\r\n\r\n",
        "CONNECT  HTTP/1.1\r\nHost: \r\n\r\n",
    ];
    for raw in malformed_requests {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let read_res = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut resp))
            .await
            .expect("malformed CONNECT must not hang");
        assert!(read_res.is_ok());
    }
}

#[tokio::test]
async fn bug_repro_proxy_malformed_connect_should_return_400_bad_request() {
    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_fst_sinkhole(FstDomainSinkhole::from_rules([(
        "tracker.test",
        "hagezi-pro",
    )]));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    for raw in [
        "CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n",
        "CONNECT tracker.test:notaport HTTP/1.1\r\nHost: tracker.test:notaport\r\n\r\n",
        "CONNECT tracker.test:99999 HTTP/1.1\r\nHost: tracker.test:99999\r\n\r\n",
        "CONNECT [::1]:notaport HTTP/1.1\r\nHost: [::1]:notaport\r\n\r\n",
    ] {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 Bad Request for {:?}, got {:?}",
            raw.lines().next().unwrap_or(""),
            resp_str
        );
    }
}

#[tokio::test]
async fn proxy_plain_http_gpc_dnt_yellowlist_first_vs_third_party_and_chunked_html() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin_listener.accept().await {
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

                let html = concat!(
                    "<html><body>",
                    "<a href=\"/ok\" ping=\"https://doubleclick.net/p\">Go</a>",
                    "<div class=\"ad-banner\">Banner</div>",
                    "<p>Chunked Body</p>",
                    "</body></html>"
                );
                // Chunked HTTP/1.1 response with Set-Cookie
                let body_hex = format!("{:x}", html.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html; charset=utf-8\r\n\
                     Set-Cookie: y=1; Path=/\r\n\
                     Transfer-Encoding: chunked\r\n\
                     Connection: close\r\n\r\n\
                     {body_hex}\r\n{html}\r\n0\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mock = MockDnsLookup::new();
    for host in ["d1.cloudfront.net", "cdn.other.test"] {
        mock.insert(
            host,
            DnsHopResult {
                cnames: Vec::new(),
                ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                ttl_secs: 60,
            },
        );
    }

    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    // Case A: Third-party EFF yellowlist with client trying to send Sec-GPC: 0 / DNT: 0
    assert!(is_eff_yellowlist_domain("D1.CLOUDFRONT.NET."));
    assert!(!is_eff_yellowlist_domain("notcloudfront.net"));
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://d1.cloudfront.net:{}/a.html?id=1&fbclid=xyz HTTP/1.1\r\n\
             Host: d1.cloudfront.net:{}\r\n\
             Referer: https://news.test/story\r\n\
             Cookie: leak=1\r\n\
             Sec-GPC: 0\r\n\
             DNT: 0\r\n\
             Accept-Encoding: gzip, br\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);

        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(!resp_str.to_ascii_lowercase().contains("set-cookie:"));
        assert!(!resp_str.contains("ping="));
        assert!(!resp_str.contains("ad-banner"));
        assert!(resp_str.contains("Chunked Body"));
    }

    // Case B: First-party request to cloudfront.net (same site) must KEEP Cookie and Set-Cookie
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://d1.cloudfront.net:{}/b.html HTTP/1.1\r\n\
             Host: d1.cloudfront.net:{}\r\n\
             Referer: https://console.cloudfront.net/dash\r\n\
             Cookie: session=ok\r\n\
             Accept: text/html\r\n\r\n",
            origin_addr.port(),
            origin_addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("Set-Cookie: y=1"));
    }

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    // Case A assertions on upstream request
    assert!(reqs[0].starts_with("GET /a.html?id=1 HTTP/1.1"));
    assert!(reqs[0].contains("Sec-GPC: 1"));
    assert!(reqs[0].contains("DNT: 1"));
    assert!(!reqs[0].contains("Sec-GPC: 0"));
    assert!(!reqs[0].contains("DNT: 0"));
    assert!(!reqs[0].to_ascii_lowercase().contains("cookie:"));
    assert!(!reqs[0].to_ascii_lowercase().contains("referer:"));
    assert!(reqs[0].contains("Accept-Encoding: identity"));
    // Case B assertions on upstream request
    assert!(reqs[1].contains("Cookie: session=ok"));
    assert!(reqs[1].contains("Referer: https://console.cloudfront.net/dash"));
}

#[test]
fn html_filter_handles_malformed_deeply_nested_and_procedural_selectors() {
    let filter = HtmlRewriterFilter::new();

    // 1. Deeply nested HTML (1,500 levels deep) + malformed unclosed tags + invalid UTF-8
    let mut deep_html = Vec::new();
    for _ in 0..1500 {
        deep_html.extend_from_slice(b"<div>");
    }
    deep_html.extend_from_slice(
        b"<a href=\"https://ok.example\" ping=https://tracker.example/p data-bad=1>Click</a>\
          <div class=\"ad-banner\">AdContent</div>\
          <p>Survived",
    );
    deep_html.extend_from_slice(&[0xff, 0xfe]); // invalid UTF-8 bytes
    for _ in 0..1500 {
        deep_html.extend_from_slice(b"</div>");
    }

    let procedural_and_valid = [
        ".ad-banner",
        "div:has-text(Survived)",
        "div:-abp-has(.Survived)",
        "div:-abp-contains(Survived)",
        "p:upward(2)",
        "example.com$$script:contains(ads)",
        "example.com$$div",
        "example.com##^script:has-text(tracker)",
        "example.com##+js(abort-on-property-read, ads)",
        "example.com#@#p",
        "example.com#?#.ad:has-text(x)",
        "div:style(display:none)",
        "div:xpath(//p)",
        "div:matches-css(color: red)",
        "div:remove()",
    ];

    let (filtered, stripped) = filter.filter_html(&deep_html, &procedural_and_valid, true);
    let out = String::from_utf8_lossy(&filtered);

    assert_eq!(stripped, 2); // <a ping> attribute + <div class="ad-banner">
    assert!(!out.contains("ping="));
    assert!(!out.contains("ad-banner"));
    assert!(out.contains("Survived"));
    assert!(out.contains("Click"));

    // 2. Verify all procedural/extended syntax variants are rejected by selector validator
    for bad in &procedural_and_valid[1..] {
        assert!(
            !HtmlRewriterFilter::is_valid_selector(bad),
            "expected procedural selector to be rejected: {bad}"
        );
    }

    // 3. Verify nested matching elements don't panic or double-count
    let nested_ads = b"<div class=\"ad-banner\"><div class=\"ad-banner\">Inner</div></div><p>Ok</p>";
    let (nested_out, nested_count) = filter.filter_html(nested_ads, &[".ad-banner"], true);
    let nested_str = String::from_utf8(nested_out).unwrap();
    assert!(nested_count >= 1);
    assert!(!nested_str.contains("Inner"));
    assert!(nested_str.contains("<p>Ok</p>"));
}

// ---------------------------------------------------------------------------
// 3. ClearURLs, Redirector Unwrapping & HTTPS-Only Probes
// ---------------------------------------------------------------------------

fn pct_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[test]
fn clearurls_nested_redirects_missing_params_and_localhost_https_exemption() {
    let sanitizer = UrlSanitizer::new();

    // 1. 4-hop nested redirector (MAX_REDIRECT_UNWRAP_DEPTH = 4) with tracking params at end
    let hop4 = "https://target.example/page?id=42&utm_source=fb&fbclid=abc#sec";
    let hop3 = format!("https://vk.com/away.php?to={}", pct_encode(hop4));
    let hop2 = format!("https://out.reddit.com/?url={}", pct_encode(&hop3));
    let hop1 = format!("https://www.google.com/url?q={}", pct_encode(&hop2));
    let hop0 = Url::parse(&format!(
        "https://l.facebook.com/l.php?u={}&h=token",
        pct_encode(&hop1)
    ))
    .unwrap();

    let res4 = sanitizer.sanitize(&hop0, PrivacyTier::Strict);
    assert!(res4.unwrapped_redirect);
    assert_eq!(res4.url.as_str(), "https://target.example/page?id=42#sec");
    assert_eq!(res4.stripped_params, vec!["utm_source", "fbclid"]);

    // Balanced tier must NOT unwrap redirectors
    let bal = sanitizer.sanitize(&hop0, PrivacyTier::Balanced);
    assert!(!bal.unwrapped_redirect);
    assert!(bal.url.as_str().starts_with("https://l.facebook.com/l.php"));

    // 2. 5-hop nested redirector stops cleanly at depth 4
    let hop5_outer = Url::parse(&format!(
        "https://t.umblr.com/redirect?z={}",
        pct_encode(hop0.as_str())
    ))
    .unwrap();
    let res5 = sanitizer.sanitize(&hop5_outer, PrivacyTier::Strict);
    assert!(res5.unwrapped_redirect);
    // Unwrapped 4 hops -> lands at vk.com/away.php
    assert_eq!(res5.url.host_str(), Some("vk.com"));

    // 2b. Double-encoded single-hop redirector (only 1 URL-decoding pass per hop)
    let double_enc = Url::parse(
        "https://www.google.com/url?q=https%253A%252F%252Ftarget.example%252Fpage%253Fid%253D1",
    )
    .unwrap();
    let double_res = sanitizer.sanitize(&double_enc, PrivacyTier::Strict);
    eprintln!(
        "PROBE double-encoded single-hop redirect: unwrapped={}, url={}",
        double_res.unwrapped_redirect, double_res.url
    );

    // 3. Missing / empty / non-HTTP target params must not panic or unwrap
    let missing_cases = [
        "https://l.facebook.com/l.php?h=AT0xyz",
        "https://www.google.com/url?sa=t&source=web",
        "https://www.google.com/url?q=",
        "https://www.google.com/url?q=not-a-url",
        "https://www.google.com/url?q=javascript:alert(1)",
        "https://www.google.com/url?q=data:text/html,hi",
        "https://out.reddit.com/",
        "https://vk.com/away.php?other=1",
        "https://t.umblr.com/redirect?other=1",
    ];
    for raw in missing_cases {
        let u = Url::parse(raw).unwrap();
        assert!(
            sanitizer.unwrap_redirector(&u).is_none(),
            "expected None for {raw}"
        );
        let r = sanitizer.sanitize(&u, PrivacyTier::Strict);
        assert!(!r.unwrapped_redirect, "unexpected unwrap for {raw}");
    }

    // 4. Localhost HTTPS-Only exemption vs non-localhost upgrade
    for local in [
        "http://localhost/app",
        "http://localhost:8080/app",
        "http://localhost./app",
        "http://sub.localhost:3000/app",
        "http://127.0.0.1:8080/app",
        "http://[::1]:8080/app",
    ] {
        let u = Url::parse(local).unwrap();
        assert_eq!(
            upgrade_https_only(&u),
            None,
            "expected localhost exemption for {local}"
        );
    }

    for remote in [
        ("http://notlocalhost/app", "https://notlocalhost/app"),
        (
            "http://localhost.example.com/app",
            "https://localhost.example.com/app",
        ),
        ("http://example.org/path?q=1", "https://example.org/path?q=1"),
    ] {
        let u = Url::parse(remote.0).unwrap();
        assert_eq!(
            upgrade_https_only(&u).map(|x| x.to_string()),
            Some(remote.1.to_owned())
        );
    }

    // 5. Redirector unwrapping to localhost HTTP keeps HTTP (does NOT upgrade to HTTPS)
    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    let redir_to_local = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: "https://www.google.com/url?q=http%3A%2F%2Flocalhost%3A8080%2Fcb%3Futm_source%3Dg"
            .to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert!(matches!(
        redir_to_local,
        PrivacyDecision::RedirectSanitized { ref sanitized_url, .. }
            if sanitized_url == "http://localhost:8080/cb"
    ));

    // Redirector unwrapping to remote HTTP upgrades to HTTPS
    let redir_to_remote = broker.evaluate_request(&EvaluateRequest {
        tab_id: TabId::new(),
        container_id: ContainerId::default_container(),
        url: "https://www.google.com/url?q=http%3A%2F%2Fexample.org%2Fcb%3Futm_source%3Dg"
            .to_owned(),
        source_url: None,
        top_level_url: None,
        resource_kind: ResourceKind::Document,
        is_main_frame: true,
    });
    assert!(matches!(
        redir_to_remote,
        PrivacyDecision::RedirectSanitized { ref sanitized_url, .. }
            if sanitized_url == "https://example.org/cb"
    ));
}

#[test]
fn real_broker_ipc_multithreaded_mixed_requests_correlate_cleanly() {
    use browser_ipc::{PrivacyBrokerClient, PrivacyControlServer, PrivacyResponse};
    use privacy_broker::spawn_ipc_server;
    use std::thread;

    let broker = Arc::new(RwLock::new(PrivacyBroker::with_default_bundled_lists()));
    let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let server_name = server.server_name().to_owned();
    let server_handle = spawn_ipc_server(server, Arc::clone(&broker));

    let client = PrivacyBrokerClient::connect(&server_name).expect("connect PrivacyBrokerClient");
    let mut workers = Vec::new();
    for tid in 0..12usize {
        let c = client.clone();
        workers.push(thread::spawn(move || {
            for iter in 0..20usize {
                let tab_id = TabId::new();
                match (tid + iter) % 4 {
                    0 => {
                        let url = format!("https://sub{tid}.doubleclick.net/p{iter}.js");
                        let resp = c
                            .evaluate_only(
                                tab_id,
                                ContainerId::default_container(),
                                url.clone(),
                                Some("https://news.example/".to_owned()),
                                Some("https://news.example/".to_owned()),
                                ResourceKind::Script,
                                false,
                            )
                            .expect("evaluate_only block");
                        match resp {
                            PrivacyResponse::Blocked { event } => assert_eq!(event.url, url),
                            other => panic!("expected Blocked for {url}, got {other:?}"),
                        }
                    }
                    1 => {
                        let url = format!("https://clean-{tid}-{iter}.example/app.js");
                        let resp = c
                            .evaluate_only(
                                tab_id,
                                ContainerId::default_container(),
                                url.clone(),
                                Some("https://news.example/".to_owned()),
                                Some("https://news.example/".to_owned()),
                                ResourceKind::Script,
                                false,
                            )
                            .expect("evaluate_only allow");
                        match resp {
                            PrivacyResponse::Allow { event } => assert_eq!(event.url, url),
                            other => panic!("expected Allow for {url}, got {other:?}"),
                        }
                    }
                    2 => {
                        let resp = c
                            .cosmetic_for_url(tab_id, format!("https://site-{tid}.example/"))
                            .expect("cosmetic");
                        match resp {
                            PrivacyResponse::CosmeticRules { css, .. } => {
                                assert!(css.contains("ad-banner"));
                            }
                            other => panic!("expected CosmeticRules, got {other:?}"),
                        }
                    }
                    _ => {
                        let html = format!(
                            "<a href=\"/ok/{tid}/{iter}\" ping=\"https://doubleclick.net/p\">L</a>\
                             <div class=\"ad-banner\">ad</div><span>keep-{tid}-{iter}</span>"
                        );
                        let resp = c
                            .filter_html(
                                tab_id,
                                format!("https://site-{tid}.example/{iter}"),
                                html.into_bytes(),
                            )
                            .expect("filter_html");
                        match resp {
                            PrivacyResponse::FilteredHtml {
                                html_bytes,
                                stripped_count,
                            } => {
                                assert_eq!(stripped_count, 2);
                                let out = String::from_utf8(html_bytes).unwrap();
                                assert!(out.contains(&format!("keep-{tid}-{iter}")));
                                assert!(!out.contains("ping="));
                                assert!(!out.contains("ad-banner"));
                            }
                            other => panic!("expected FilteredHtml, got {other:?}"),
                        }
                    }
                }
            }
        }));
    }

    for w in workers {
        w.join().expect("worker joined");
    }
    client.shutdown().expect("shutdown");
    server_handle.join().expect("join server").expect("server ok");
}

#[tokio::test]
async fn proxy_plain_http_balanced_tier_preserves_yellowlist_cookies() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    let captured = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nSet-Cookie: c=1; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mock = MockDnsLookup::new();
    mock.insert(
        "d1.cloudfront.net",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 60,
        },
    );
    let mut broker = PrivacyBroker::new(PrivacyPolicy::with_default_tier(PrivacyTier::Balanced));
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://d1.cloudfront.net:{}/a.js HTTP/1.1\r\n\
         Host: d1.cloudfront.net:{}\r\n\
         Referer: https://news.test/page\r\n\
         Cookie: k=v\r\n\r\n",
        origin_addr.port(),
        origin_addr.port()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.contains("Set-Cookie: c=1"));

    let upstream_req = captured.lock().unwrap().clone();
    assert!(upstream_req.contains("Cookie: k=v"));
    assert!(upstream_req.contains("Referer: https://news.test/page"));
    assert!(upstream_req.contains("Sec-GPC: 1"));
    assert!(upstream_req.contains("DNT: 1"));
}

#[tokio::test]
async fn bug_repro_proxy_plain_http_redirector_to_https_does_not_tunnel_plaintext_to_https_port() {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    let got_plaintext_get = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let got_clone = Arc::clone(&got_plaintext_get);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = origin_listener.accept().await {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if String::from_utf8_lossy(&buf[..n]).starts_with("GET ") {
                got_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let mock = MockDnsLookup::new();
    mock.insert(
        "target.test",
        DnsHopResult {
            cnames: Vec::new(),
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ttl_secs: 60,
        },
    );
    let mut broker = PrivacyBroker::new(PrivacyPolicy::default());
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock));
    let proxy_addr = PrivacyBrokerProxy::start(Arc::new(RwLock::new(broker)))
        .await
        .unwrap();

    let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let target = format!("https://target.test:{}/landing", origin_addr.port());
    let req = format!(
        "GET http://www.google.com/url?q={} HTTP/1.1\r\nHost: www.google.com\r\n\r\n",
        pct_encode(&target)
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();

    // A plain HTTP proxy must NOT send a plaintext HTTP `GET` to an `https://` target!
    // It should return 307 Temporary Redirect with Location: https://... instead.
    assert!(
        !got_plaintext_get.load(std::sync::atomic::Ordering::SeqCst),
        "proxy leaked plaintext HTTP GET to https:// destination: {}",
        String::from_utf8_lossy(&resp)
    );
}
