use std::time::Instant;

use browser_core::{ContainerId, ResourceKind, TabId};
use privacy_broker::{
    AdblockEngine, DnsUncloaker, EvaluateRequest, FstDomainSinkhole, HtmlRewriterFilter,
    MockDnsLookup, PrivacyBroker, PrivacyPolicy,
};

#[test]
fn benchmark_cold_load_eval_p95_and_html_200kb_budgets() {
    // 1. Build a realistic 100,000-domain HaGeZi-style FST + realistic adblock ruleset
    let mut domain_strings = Vec::with_capacity(100_000);
    for i in 0..100_000usize {
        let tld = match i % 4 {
            0 => "net",
            1 => "com",
            2 => "org",
            _ => "io",
        };
        domain_strings.push(format!("trk{}.{}.hagezi-sample.{tld}", i % 97, i));
    }
    domain_strings[0] = "doubleclick.net".to_owned();
    domain_strings[1] = "eulerian.net".to_owned();

    let fst = FstDomainSinkhole::from_rules(
        domain_strings
            .iter()
            .map(|d| (d.as_str(), "hagezi-multi-pro")),
    );
    assert_eq!(fst.len(), 100_000);
    let fst_bytes = fst.to_bytes();

    let mut ab_rules = String::from(
        "||ads.partner.test^$third-party\n\
         ||telemetry.example.test^$domain=news.test\n\
         @@||ads.partner.test/allowed.js$domain=news.test\n\
         ||evil.bad.test^$important\n\
         ##div.ad-banner\n\
         ##ins.adsbygoogle\n\
         news.test##.promo-slot\n",
    );
    for i in 0..2000usize {
        ab_rules.push_str(&format!("||tracker-{i}.cdn.test^$third-party\n"));
    }
    let ab = AdblockEngine::from_filter_lists(&[&ab_rules]);
    let dat_bytes = ab.serialize();

    // Cold load benchmark (FST 100k domains + adblock .dat)
    let cold_start = Instant::now();
    let mut broker = PrivacyBroker::from_precompiled(&fst_bytes, &dat_bytes, PrivacyPolicy::default())
        .expect("cold load from precompiled FST + .dat");
    let cold_load_ms = cold_start.elapsed().as_secs_f64() * 1000.0;

    // Seed DNS cache so per-request evaluation exercises the cached DNS + CNAME + FST + adblock + ClearURLs path
    let uncloaker = DnsUncloaker::with_mock(MockDnsLookup::new());
    uncloaker.seed_cache(
        "metrics.shop.test",
        vec![
            "metrics.shop.test".to_owned(),
            "edge.eulerian.net".to_owned(),
        ],
        300,
    );
    uncloaker.seed_cache("cdn.news.test", vec!["cdn.news.test".to_owned()], 300);
    uncloaker.seed_cache("sub.doubleclick.net", vec!["sub.doubleclick.net".to_owned()], 300);
    broker.set_dns_uncloaker(uncloaker);

    // 2. Per-request evaluation latency (2,000 mixed requests)
    let tab_id = TabId::new();
    let container_id = ContainerId::default_container();
    let sample_reqs = [
        EvaluateRequest {
            tab_id,
            container_id: container_id.clone(),
            url: "https://cdn.news.test/assets/app.js?v=12&utm_source=feed&fbclid=abc".to_owned(),
            source_url: Some("https://news.test/".to_owned()),
            top_level_url: Some("https://news.test/".to_owned()),
            resource_kind: ResourceKind::Script,
            is_main_frame: false,
        },
        EvaluateRequest {
            tab_id,
            container_id: container_id.clone(),
            url: "https://metrics.shop.test/collect".to_owned(),
            source_url: Some("https://shop.test/".to_owned()),
            top_level_url: Some("https://shop.test/".to_owned()),
            resource_kind: ResourceKind::XhrFetch,
            is_main_frame: false,
        },
        EvaluateRequest {
            tab_id,
            container_id: container_id.clone(),
            url: "https://ads.partner.test/banner.js".to_owned(),
            source_url: Some("https://news.test/".to_owned()),
            top_level_url: Some("https://news.test/".to_owned()),
            resource_kind: ResourceKind::Script,
            is_main_frame: false,
        },
        EvaluateRequest {
            tab_id,
            container_id,
            url: "https://sub.doubleclick.net/pixel.gif".to_owned(),
            source_url: Some("https://news.test/".to_owned()),
            top_level_url: Some("https://news.test/".to_owned()),
            resource_kind: ResourceKind::Image,
            is_main_frame: false,
        },
    ];

    // Warmup
    for req in &sample_reqs {
        let _ = broker.evaluate_request(req);
    }

    let mut eval_latencies_ns = Vec::with_capacity(2000);
    for i in 0..2000usize {
        let req = &sample_reqs[i % sample_reqs.len()];
        let t0 = Instant::now();
        let _ = broker.evaluate_request(req);
        eval_latencies_ns.push(t0.elapsed().as_nanos() as u64);
    }
    eval_latencies_ns.sort_unstable();
    let eval_p50_us = (eval_latencies_ns[eval_latencies_ns.len() / 2] as f64) / 1000.0;
    let eval_p95_us = (eval_latencies_ns[(eval_latencies_ns.len() * 95) / 100] as f64) / 1000.0;
    let eval_p99_us = (eval_latencies_ns[(eval_latencies_ns.len() * 99) / 100] as f64) / 1000.0;

    // 3. lol_html 200 KB HTML pass
    let mut html_200kb = String::with_capacity(205 * 1024);
    html_200kb.push_str("<!doctype html><html><head><title>Perf</title></head><body>");
    let block = concat!(
        "<article class=\"story\"><h2>Headline</h2>",
        "<p>Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor.</p>",
        "<a href=\"/item\" ping=\"https://doubleclick.net/p\">Read</a>",
        "<div class=\"ad-banner\">Promo</div></article>\n"
    );
    while html_200kb.len() < 200 * 1024 {
        html_200kb.push_str(block);
    }
    html_200kb.push_str("</body></html>");
    let html_bytes = html_200kb.into_bytes();
    assert!(html_bytes.len() >= 200 * 1024);

    let html_filter = HtmlRewriterFilter::new();
    let selectors = ["div.ad-banner", "ins.adsbygoogle", "div:has-text(Promo)"];

    // Warmup
    let _ = html_filter.filter_html(&html_bytes, &selectors, true);

    let mut html_latencies_us = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let (out, stripped) = html_filter.filter_html(&html_bytes, &selectors, true);
        let us = t0.elapsed().as_micros() as u64;
        assert!(stripped > 0);
        assert!(!out.is_empty());
        html_latencies_us.push(us);
    }
    html_latencies_us.sort_unstable();
    let html_median_ms = (html_latencies_us[html_latencies_us.len() / 2] as f64) / 1000.0;
    let html_p95_ms = (html_latencies_us[(html_latencies_us.len() * 95) / 100] as f64) / 1000.0;

    println!(
        "PERF_METRICS: fst_100k_bytes={} adblock_dat_bytes={} cold_load_ms={cold_load_ms:.3} \
         eval_p50_us={eval_p50_us:.2} eval_p95_us={eval_p95_us:.2} eval_p99_us={eval_p99_us:.2} \
         html_200kb_bytes={} html_median_ms={html_median_ms:.3} html_p95_ms={html_p95_ms:.3}",
        fst_bytes.len(),
        dat_bytes.len(),
        html_bytes.len()
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(
            cold_load_ms < 20.0,
            "cold load {cold_load_ms:.3} ms exceeded 20 ms budget"
        );
        assert!(
            eval_p95_us < 500.0,
            "evaluate_request p95 {eval_p95_us:.2} us exceeded 500 us (0.5 ms) budget"
        );
        assert!(
            html_p95_ms < 3.0,
            "lol_html 200 KB p95 {html_p95_ms:.3} ms exceeded 3 ms budget"
        );
    }
}
