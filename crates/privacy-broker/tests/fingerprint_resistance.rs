//! Integration tests for Controllable Fingerprint Resistance (Levels `0`–`4`),
//! per-domain override precedence, deterministic per-(session, container, eTLD+1)
//! farbling seed derivation, header sanitization, `fp_scripts` blocking, and
//! `policy_generation()` cache invalidation.

use browser_core::{
    ContainerId, FingerprintLevel, PrivacyDecisionKind, ResourceKind, TabId, derive_farbling_seed,
};
use privacy_broker::{
    EvaluateRequest, FingerprintDefense, PrivacyBroker, PrivacyDecision, REDUCED_USER_AGENT,
    RFP_ACCEPT_LANGUAGE,
};

#[test]
fn all_five_fingerprint_levels_generate_expected_js_defenses() {
    let seed = 0xdead_beef_cafe_1234_u64;

    // Level 0: Off -> zero JS overhead (`None`)
    assert!(FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level0Off, seed).is_none());

    // Level 1: Passive Hygiene -> GPC + DNT only, no Canvas/Audio/WebGL hooks
    let js1 = FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level1Passive, seed)
        .expect("Level 1 JS");
    assert!(js1.contains("globalPrivacyControl"));
    assert!(js1.contains("doNotTrack"));
    assert!(!js1.contains("CanvasRenderingContext2D"));
    assert!(!js1.contains("AudioBuffer"));
    assert!(!js1.contains("WEBGL_debug_renderer_info"));

    // Level 2: Balanced Farbling (Default) -> deterministic Canvas/Audio/WebGL/hw/100us timers,
    // without RFP timezone/scheme spoofing or WebGL disablement.
    let js2 =
        FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level2BalancedFarbling, seed)
            .expect("Level 2 JS");
    assert!(js2.contains("globalPrivacyControl"));
    assert!(js2.contains("CanvasRenderingContext2D"));
    assert!(js2.contains("toDataURL"));
    assert!(js2.contains("AudioBuffer"));
    assert!(js2.contains("AnalyserNode"));
    assert!(js2.contains("hardwareConcurrency"));
    assert!(js2.contains("deviceMemory"));
    assert!(js2.contains("const __q = 0.1;"));
    assert!(!js2.contains("getTimezoneOffset"));
    assert!(!js2.contains("WEBGL_debug_renderer_info"));
    assert!(!js2.contains("FontFace blocked"));

    // Level 3: Strict RFP Uniformity -> adds light color-scheme, UTC timezone, en-US locale,
    // WEBGL_debug_renderer_info stripping, Battery/Gamepads/Speech stubs, 1 ms timers.
    let js3 = FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level3StrictRfp, seed)
        .expect("Level 3 JS");
    assert!(js3.contains("prefers-color-scheme"));
    assert!(js3.contains("timeZone: 'UTC'"));
    assert!(js3.contains("getTimezoneOffset"));
    assert!(js3.contains("en-US"));
    assert!(js3.contains("WEBGL_debug_renderer_info"));
    assert!(js3.contains("getBattery"));
    assert!(js3.contains("getGamepads"));
    assert!(js3.contains("speechSynthesis"));
    assert!(js3.contains("const __q = 1;"));
    assert!(!js3.contains("FontFace blocked"));

    // Level 4: Max Tor-Class Lockdown -> disables WebGL/WebGPU/Audio/WebRTC, blanks Canvas 2D,
    // blocks FontFace, 10 ms timer coarsening.
    let js4 = FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level4MaxLockdown, seed)
        .expect("Level 4 JS");
    assert!(js4.contains("const __q = 10;"));
    assert!(js4.contains("img.data.fill(0)"));
    assert!(js4.contains("t === 'webgl' || t === 'webgl2'"));
    assert!(js4.contains("'webgpu'"));
    assert!(js4.contains("AudioContext"));
    assert!(js4.contains("RTCPeerConnection"));
    assert!(js4.contains("FontFace blocked at FingerprintLevel 4"));
}

#[test]
fn header_sanitization_respects_levels_0_through_4() {
    let base_headers = vec![
        (
            "User-Agent".to_owned(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_3_1) CustomBuild/999.1".to_owned(),
        ),
        (
            "Accept-Language".to_owned(),
            "fr-CA,fr;q=0.9,en-US;q=0.8,de-DE;q=0.7".to_owned(),
        ),
        ("Sec-CH-UA".to_owned(), "\"Chromium\";v=\"158\"".to_owned()),
        ("Sec-CH-UA-Mobile".to_owned(), "?0".to_owned()),
        ("Sec-CH-UA-Platform".to_owned(), "\"macOS\"".to_owned()),
        (
            "Sec-CH-UA-Full-Version-List".to_owned(),
            "\"Chromium\";v=\"158.0.1.2\"".to_owned(),
        ),
        ("Sec-CH-UA-Platform-Version".to_owned(), "\"15.3.1\"".to_owned()),
        ("Sec-CH-UA-Model".to_owned(), "\"Mac16,1\"".to_owned()),
        ("Sec-CH-UA-Arch".to_owned(), "\"arm\"".to_owned()),
        ("Sec-CH-UA-Bitness".to_owned(), "\"64\"".to_owned()),
        ("Device-Memory".to_owned(), "16".to_owned()),
        ("DPR".to_owned(), "2".to_owned()),
        ("Viewport-Width".to_owned(), "1440".to_owned()),
        ("Width".to_owned(), "720".to_owned()),
        ("Accept".to_owned(), "text/html".to_owned()),
    ];

    // Level 0: completely untouched
    let mut h0 = base_headers.clone();
    FingerprintDefense::sanitize_request_headers(FingerprintLevel::Level0Off, &mut h0);
    assert_eq!(h0, base_headers);

    // Level 1 & Level 2: strip high-entropy Client Hints, reduce UA & Accept-Language, add GPC/DNT
    for level in [
        FingerprintLevel::Level1Passive,
        FingerprintLevel::Level2BalancedFarbling,
    ] {
        let mut h = base_headers.clone();
        FingerprintDefense::sanitize_request_headers(level, &mut h);
        let find = |k: &str| {
            h.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("User-Agent"), Some(REDUCED_USER_AGENT));
        assert_eq!(find("Accept-Language"), Some("fr-CA,fr;q=0.5"));
        assert_eq!(find("Sec-GPC"), Some("1"));
        assert_eq!(find("DNT"), Some("1"));
        assert_eq!(find("Accept"), Some("text/html"));
        // Low-entropy Sec-CH-UA preserved at Level 1-2; high-entropy stripped
        assert!(find("Sec-CH-UA").is_some());
        for stripped in [
            "Sec-CH-UA-Full-Version-List",
            "Sec-CH-UA-Platform-Version",
            "Sec-CH-UA-Model",
            "Sec-CH-UA-Arch",
            "Sec-CH-UA-Bitness",
            "Device-Memory",
            "DPR",
            "Viewport-Width",
            "Width",
        ] {
            assert!(
                find(stripped).is_none(),
                "expected {stripped} to be stripped at {level:?}"
            );
        }
    }

    // Level 3 & Level 4: strict RFP Accept-Language & strip all Sec-CH-UA* headers
    for level in [
        FingerprintLevel::Level3StrictRfp,
        FingerprintLevel::Level4MaxLockdown,
    ] {
        let mut h = base_headers.clone();
        FingerprintDefense::sanitize_request_headers(level, &mut h);
        let find = |k: &str| {
            h.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(find("Accept-Language"), Some(RFP_ACCEPT_LANGUAGE));
        assert_eq!(find("User-Agent"), Some(REDUCED_USER_AGENT));
        assert_eq!(find("Sec-GPC"), Some("1"));
        assert_eq!(find("DNT"), Some("1"));
        assert!(find("Sec-CH-UA").is_none());
        assert!(find("Sec-CH-UA-Mobile").is_none());
        assert!(find("Sec-CH-UA-Platform").is_none());
    }
}

#[test]
fn broker_domain_overrides_policy_generation_seeds_and_fp_script_blocking() {
    let mut broker = PrivacyBroker::with_default_bundled_lists();
    broker.set_fingerprint_defense(FingerprintDefense::with_session_secret([0x42u8; 32]));

    // Default global level is Level 2 (Balanced Farbling)
    assert_eq!(
        broker.effective_fingerprint_level("news.example.org"),
        FingerprintLevel::Level2BalancedFarbling
    );

    // Setting domain overrides and global level bumps `policy_generation()`
    let gen0 = broker.policy_generation();
    broker.set_fingerprint_domain_override("trusted.example.org", FingerprintLevel::Level0Off);
    let gen1 = broker.policy_generation();
    assert!(gen1 > gen0);

    broker.set_fingerprint_domain_override(
        "sub.trusted.example.org",
        FingerprintLevel::Level4MaxLockdown,
    );
    let gen2 = broker.policy_generation();
    assert!(gen2 > gen1);

    assert_eq!(
        broker.effective_fingerprint_level("trusted.example.org"),
        FingerprintLevel::Level0Off
    );
    assert_eq!(
        broker.effective_fingerprint_level("app.trusted.example.org"),
        FingerprintLevel::Level0Off
    );
    assert_eq!(
        broker.effective_fingerprint_level("sub.trusted.example.org"),
        FingerprintLevel::Level4MaxLockdown
    );

    // Clearing override bumps `policy_generation()` and restores parent/default
    let cleared = broker.clear_fingerprint_domain_override("sub.trusted.example.org");
    assert_eq!(cleared, Some(FingerprintLevel::Level4MaxLockdown));
    let gen3 = broker.policy_generation();
    assert!(gen3 > gen2);
    assert_eq!(
        broker.effective_fingerprint_level("sub.trusted.example.org"),
        FingerprintLevel::Level0Off
    );

    // Global level mutation bumps `policy_generation()`
    broker.set_fingerprint_level(FingerprintLevel::Level3StrictRfp);
    assert!(broker.policy_generation() > gen3);
    assert_eq!(
        broker.effective_fingerprint_level("news.example.org"),
        FingerprintLevel::Level3StrictRfp
    );

    // Deterministic farbling seeds: same session+container+eTLD+1 match; cross-site / cross-container / cross-session diverge
    let c1 = ContainerId::personal();
    let c2 = ContainerId::work();
    let seed_a = broker.farbling_seed_for_context(&c1, "www.news.example.org");
    let seed_b = broker.farbling_seed_for_context(&c1, "cdn.news.example.org");
    let seed_other_site = broker.farbling_seed_for_context(&c1, "www.shop.example.net");
    let seed_other_container = broker.farbling_seed_for_context(&c2, "www.news.example.org");
    let seed_next_session = derive_farbling_seed(&[0x99u8; 32], &c1, "www.news.example.org");

    assert_eq!(seed_a, seed_b);
    assert_ne!(seed_a, seed_other_site);
    assert_ne!(seed_a, seed_other_container);
    assert_ne!(seed_a, seed_next_session);

    // `fingerprint_js_for_context` returns None at Level 0, Some at Level 3
    assert!(
        broker
            .fingerprint_js_for_context(&c1, "trusted.example.org")
            .is_none()
    );
    let rfp_js = broker
        .fingerprint_js_for_context(&c1, "news.example.org")
        .expect("Level 3 JS");
    assert!(rfp_js.contains("const __fpLevel = 3;"));

    // `fp_scripts` blocking: blocked at Level 1+ (`news.example.org` is Level 3),
    // allowed when site override is Level 0 (`trusted.example.org`).
    let fp_req_blocked = EvaluateRequest {
        tab_id: TabId::new(),
        container_id: c1.clone(),
        url: "https://fpjscdn.net/v4/agent.js".to_owned(),
        source_url: Some("https://news.example.org/".to_owned()),
        top_level_url: Some("https://news.example.org/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    };
    match broker.evaluate_request(&fp_req_blocked) {
        PrivacyDecision::Blocked { event } => {
            assert_eq!(event.decision, PrivacyDecisionKind::BlockedAdblock);
            assert_eq!(event.source_list.as_deref(), Some("fingerprint-defense"));
            assert!(event.rule.as_deref().unwrap_or("").starts_with("fp-script:"));
        }
        other => panic!("expected fp_scripts block at Level 3, got {other:?}"),
    }

    // Also catches path-based fingerprint script signature (`fingerprint2.min.js`)
    let fp_path_req = EvaluateRequest {
        tab_id: TabId::new(),
        container_id: c1.clone(),
        url: "https://cdn.unknown-analytics.example/lib/fingerprint2.min.js".to_owned(),
        source_url: Some("https://news.example.org/".to_owned()),
        top_level_url: Some("https://news.example.org/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    };
    assert!(matches!(
        broker.evaluate_request(&fp_path_req),
        PrivacyDecision::Blocked { .. }
    ));

    // At Level 0 override (`trusted.example.org`), `fp_scripts` defense is disabled
    let fp_req_level0 = EvaluateRequest {
        tab_id: TabId::new(),
        container_id: c1,
        url: "https://fpjscdn.net/v4/agent.js".to_owned(),
        source_url: Some("https://trusted.example.org/".to_owned()),
        top_level_url: Some("https://trusted.example.org/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    };
    assert!(matches!(
        broker.evaluate_request(&fp_req_level0),
        PrivacyDecision::Allow { .. }
    ));
}

#[test]
fn fingerprint_js_hides_seed_and_hooks_canvas_to_blob_and_offscreen_canvas() {
    let seed = 0x1234_5678_9abc_def0_u64;

    // Debug formatting must never leak raw session_secret bytes.
    let defense = FingerprintDefense::with_session_secret([0xabu8; 32]);
    let debug_str = format!("{defense:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("171, 171"));

    for level in [
        FingerprintLevel::Level1Passive,
        FingerprintLevel::Level2BalancedFarbling,
        FingerprintLevel::Level3StrictRfp,
        FingerprintLevel::Level4MaxLockdown,
    ] {
        let js = FingerprintDefense::build_fingerprint_js(level, seed).expect("generated JS");
        assert!(
            !js.contains("__rustBrowserFpInstalled"),
            "level {level:?} must not expose __rustBrowserFpInstalled on globalThis"
        );
        assert!(
            !js.contains("__rustBrowserFpSeed"),
            "level {level:?} must not expose __rustBrowserFpSeed on globalThis"
        );
        assert!(
            !js.contains("__rustFpFarbled"),
            "level {level:?} must not attach detectable string markers onto AudioBuffer arrays"
        );
    }

    // Levels 2 & 3: offscreen non-mutating clone for toDataURL & toBlob + OffscreenCanvas.convertToBlob
    for level in [
        FingerprintLevel::Level2BalancedFarbling,
        FingerprintLevel::Level3StrictRfp,
    ] {
        let js = FingerprintDefense::build_fingerprint_js(level, seed).expect("generated JS");
        assert!(js.contains("__fpClonePerturbedCanvas"));
        assert!(js.contains("HTMLCanvasElement.prototype.toDataURL"));
        assert!(js.contains("HTMLCanvasElement.prototype.toBlob"));
        assert!(js.contains("OffscreenCanvas.prototype.convertToBlob"));
        assert!(js.contains("OffscreenCanvasRenderingContext2D.prototype.getImageData"));
        assert!(
            !js.contains("ctx.getImageData(0, 0, 1, 1)"),
            "toDataURL must not use the bypassed 1x1 in-place getImageData hack"
        );
    }

    // Level 4: blank PNG Blob for toBlob & OffscreenCanvas.convertToBlob + zeroed OffscreenCanvas getImageData
    let js4 = FingerprintDefense::build_fingerprint_js(FingerprintLevel::Level4MaxLockdown, seed)
        .expect("Level 4 JS");
    assert!(js4.contains("HTMLCanvasElement.prototype.toBlob"));
    assert!(js4.contains("OffscreenCanvas.prototype.convertToBlob"));
    assert!(js4.contains("OffscreenCanvasRenderingContext2D.prototype.getImageData"));
    assert!(js4.contains("__makeBlankPngBlob"));
}
