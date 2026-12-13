use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use userscript_engine::{
    BridgeError, CompiledScriptMatcher, GmBridge, GmBridgePolicy, GmBridgeRequest,
    GmBridgeResponse, GmGrant, GmXhrRequest, InjectInto, RunAt, StorageError, UserscriptRegistry,
    UserscriptStorage, build_isolated_world_bundle, is_userscript_navigation, parse_userscript,
    sha256_hex,
};

const FULL_REAL_WORLD_SCRIPT: &str = r#"// ==UserScript==
// @name         GitHub PR Reviewer Helper
// @namespace    https://rust-browser.example/scripts
// @version      1.4.2
// @description  Adds keyboard shortcuts and collapsible diff helpers on GitHub PRs.
// @author       Hays
// @icon         https://github.githubassets.com/favicons/favicon.svg
// @match        *://*.github.com/*
// @match        https://gist.github.com/*
// @include      /https:\/\/gitlab\.example\.org\/.*\/merge_requests\/[0-9]+/i
// @include      https://docs.example.tld/guide/*
// @exclude      https://github.com/settings/*
// @run-at       document-start
// @grant        GM_getValue
// @grant        GM.setValue
// @grant        GM_deleteValue
// @grant        GM_listValues
// @grant        GM_addStyle
// @grant        GM_registerMenuCommand
// @grant        GM_xmlhttpRequest
// @grant        GM_getResourceText
// @grant        GM_getResourceURL
// @grant        unsafeWindow
// @require      https://cdn.example.net/tiny-helper.js#sha256=deadbeef
// @resource     customCss https://cdn.example.net/theme.css#sri=sha256-AAAA
// @connect      api.github.com
// @connect      self
// @inject-into  content
// @noframes
// @updateURL    https://rust-browser.example/scripts/gh-pr.meta.js
// @downloadURL  https://rust-browser.example/scripts/gh-pr.user.js
// ==/UserScript==

(function() {
  const collapsed = GM_getValue("collapsed", false);
  if (collapsed) {
    GM_addStyle(".file-diff { display: none; }");
  }
})();
"#;

#[test]
fn parses_full_userscript_header_and_routes_match_include_exclude_noframes() {
    let parsed = parse_userscript(FULL_REAL_WORLD_SCRIPT).expect("parse real-world script");
    let meta = &parsed.metadata;

    assert_eq!(meta.name, "GitHub PR Reviewer Helper");
    assert_eq!(meta.namespace, "https://rust-browser.example/scripts");
    assert_eq!(meta.version, "1.4.2");
    assert_eq!(meta.author.as_deref(), Some("Hays"));
    assert_eq!(meta.run_at, RunAt::DocumentStart);
    assert_eq!(meta.inject_into, InjectInto::Content);
    assert!(meta.noframes);
    assert_eq!(
        meta.update_url.as_deref(),
        Some("https://rust-browser.example/scripts/gh-pr.meta.js")
    );
    assert_eq!(
        meta.download_url.as_deref(),
        Some("https://rust-browser.example/scripts/gh-pr.user.js")
    );
    assert!(meta.icon.is_some());
    assert!(meta.has_grant(&GmGrant::GetValue));
    assert!(meta.has_grant(&GmGrant::SetValue));
    assert!(meta.has_grant(&GmGrant::XmlHttpRequest));
    assert!(!meta.has_grant(&GmGrant::SetClipboard));
    assert_eq!(meta.requires.len(), 1);
    assert_eq!(meta.requires[0].expected_sha256.as_deref(), Some("deadbeef"));
    assert_eq!(meta.resources.len(), 1);
    assert_eq!(meta.resources[0].name, "customCss");
    assert_eq!(
        meta.resources[0].expected_sha256.as_deref(),
        Some("sri:AAAA")
    );

    let matcher = CompiledScriptMatcher::compile(meta).expect("compile matcher");

    // @match *://*.github.com/* matches apex + subdomains on http/https, rejects ftp.
    assert!(matcher.matches_url("https://github.com/servo/servo", false));
    assert!(matcher.matches_url("http://docs.github.com/en/get-started", false));
    assert!(!matcher.matches_url("ftp://github.com/servo/servo", false));

    // @noframes blocks subframe execution even on matched URL.
    assert!(!matcher.matches_url("https://github.com/servo/servo", true));

    // @exclude wins over @match.
    assert!(!matcher.matches_url("https://github.com/settings/tokens", false));

    // @include /regex/i and .tld glob work.
    assert!(matcher.matches_url("https://gitlab.example.org/team/app/MERGE_REQUESTS/42", false));
    assert!(matcher.matches_url("https://docs.example.co.uk/guide/intro", false));
    assert!(!matcher.matches_url("https://unmatched.example.net/", false));

    // <all_urls> test.
    let all_script = "// ==UserScript==\n// @name All\n// @match <all_urls>\n// ==/UserScript==\n";
    let all_parsed = parse_userscript(all_script).unwrap();
    let all_matcher = CompiledScriptMatcher::compile(&all_parsed.metadata).unwrap();
    assert!(all_matcher.matches_url("https://any.example.org/x", false));
    assert!(all_matcher.matches_url("https://any.example.org/x", true));
    assert!(!all_matcher.matches_url("javascript:alert(1)", false));
}

#[test]
fn persistent_kv_sync_snapshot_and_sha256_asset_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("userscript_storage.sqlite3");

    let req_bytes = b"window.__helper = () => 42;";
    let req_sha = sha256_hex(req_bytes);
    let res_bytes = b"body { background: #111; }";
    let res_sri = format!(
        "sri:{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(res_bytes))
    );

    {
        let storage = UserscriptStorage::open(&db_path).expect("open WAL storage");
        storage
            .gm_set_value("script-a", "theme", &serde_json::json!("dark"))
            .unwrap();
        storage
            .gm_set_value("script-a", "count", &serde_json::json!(7))
            .unwrap();
        storage
            .gm_set_value("script-b", "theme", &serde_json::json!("light"))
            .unwrap();

        // Isolated namespaces + sync snapshot export.
        let snap_a = storage.export_sync_snapshot("script-a").unwrap();
        assert_eq!(snap_a.len(), 2);
        assert_eq!(snap_a["theme"], serde_json::json!("dark"));
        assert_eq!(
            storage.gm_get_value("script-b", "theme").unwrap(),
            Some(serde_json::json!("light"))
        );

        // SHA-256 hex & SRI base64 verification on put.
        storage
            .put_verified_asset(
                "https://cdn.example.net/helper.js",
                "application/javascript",
                req_bytes,
                Some(&req_sha),
            )
            .unwrap();
        storage
            .put_verified_asset(
                "https://cdn.example.net/theme.css",
                "text/css",
                res_bytes,
                Some(&res_sri),
            )
            .unwrap();

        // Wrong digest MUST fail closed.
        let bad = storage.put_verified_asset(
            "https://cdn.example.net/bad.js",
            "application/javascript",
            req_bytes,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        );
        assert!(matches!(bad, Err(StorageError::IntegrityMismatch { .. })));
    }

    // Reopen from disk to prove WAL persistence + integrity re-check on read.
    let reopened = UserscriptStorage::open(&db_path).unwrap();
    assert_eq!(
        reopened.gm_list_values("script-a").unwrap(),
        vec!["count", "theme"]
    );
    assert!(reopened.gm_delete_value("script-a", "count").unwrap());
    assert_eq!(reopened.gm_list_values("script-a").unwrap(), vec!["theme"]);

    let cached_req = reopened
        .get_verified_asset("https://cdn.example.net/helper.js", Some(&req_sha))
        .unwrap()
        .expect("cached helper");
    assert_eq!(cached_req.bytes, req_bytes);
    let wrong_read = reopened.get_verified_asset(
        "https://cdn.example.net/helper.js",
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    );
    assert!(matches!(wrong_read, Err(StorageError::IntegrityMismatch { .. })));
}

async fn drain_http_request(sock: &mut tokio::net::TcpStream) {
    let mut req_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = sock.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(hdr_end) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let hdr_text = String::from_utf8_lossy(&req_buf[..hdr_end]);
            let content_len = hdr_text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            expected_total = Some(hdr_end + 4 + content_len);
        }
        if let Some(total) = expected_total
            && req_buf.len() >= total
        {
            break;
        }
    }
}

#[tokio::test]
async fn gm_bridge_enforces_grants_ssrf_blocks_connect_rules_and_xhr() {
    let parsed = parse_userscript(FULL_REAL_WORLD_SCRIPT).unwrap();
    let meta = &parsed.metadata;

    let storage = Arc::new(Mutex::new(UserscriptStorage::open_in_memory().unwrap()));
    let bridge = GmBridge::new(Arc::clone(&storage), GmBridgePolicy::default());

    // 1. Ungranted API (`GM_setClipboard`) MUST be denied.
    let denied = bridge
        .handle(
            meta,
            GmBridgeRequest::SetClipboard {
                data: "secret".to_owned(),
                mime_type: None,
            },
        )
        .await;
    assert!(matches!(denied, Err(BridgeError::GrantDenied { .. })));

    // 2. Granted APIs (`GM_setValue`, `GM_getValue`, `GM_addStyle`, `GM_registerMenuCommand`, `GM_info`) succeed.
    bridge
        .handle(
            meta,
            GmBridgeRequest::SetValue {
                key: "k1".to_owned(),
                value: serde_json::json!(123),
            },
        )
        .await
        .unwrap();
    match bridge
        .handle(
            meta,
            GmBridgeRequest::GetValue {
                key: "k1".to_owned(),
                default_value: None,
            },
        )
        .await
        .unwrap()
    {
        GmBridgeResponse::Value { value } => assert_eq!(value, serde_json::json!(123)),
        other => panic!("unexpected response: {other:?}"),
    }
    bridge
        .handle(
            meta,
            GmBridgeRequest::RegisterMenuCommand {
                caption: "Toggle PR Diffs".to_owned(),
                access_key: Some("t".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(bridge.menu_commands().len(), 1);

    // 3. Hard SSRF blocks on GM_xmlhttpRequest (loopback, RFC1918, link-local, CGNAT, ULA, metadata, file://).
    for ssrf_url in [
        "http://127.0.0.1:9222/json",
        "http://localhost:11434/api/tags",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.1/admin",
        "http://192.168.1.1/",
        "http://172.16.0.5/",
        "http://100.64.0.1/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "file:///etc/passwd",
    ] {
        let err = bridge
            .handle(
                meta,
                GmBridgeRequest::XmlHttpRequest {
                    page_origin: "https://github.com".to_owned(),
                    request: GmXhrRequest {
                        method: "GET".to_owned(),
                        url: ssrf_url.to_owned(),
                        headers: BTreeMap::new(),
                        body: None,
                        timeout_ms: Some(1000),
                    },
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, BridgeError::SsrfBlocked { .. }),
            "SSRF URL '{ssrf_url}' must be blocked, got {err:?}"
        );
    }

    // 4. Undeclared public host MUST fail `@connect` check.
    let unallowed = bridge
        .handle(
            meta,
            GmBridgeRequest::XmlHttpRequest {
                page_origin: "https://github.com".to_owned(),
                request: GmXhrRequest {
                    method: "GET".to_owned(),
                    url: "https://evil-exfil.example.org/steal".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: Some(1000),
                },
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(unallowed, BridgeError::ConnectDenied { .. }));

    // 5. Wildcard `@connect *` still requires explicit user consent per host!
    let wild_script = parse_userscript(
        "// ==UserScript==\n// @name Wild\n// @match https://example.org/*\n// @grant GM_xmlhttpRequest\n// @connect *\n// ==/UserScript==\n",
    )
    .unwrap();
    let wild_denied = bridge
        .handle(
            &wild_script.metadata,
            GmBridgeRequest::XmlHttpRequest {
                page_origin: "https://example.org".to_owned(),
                request: GmXhrRequest {
                    method: "GET".to_owned(),
                    url: "https://unapproved.example.com/api".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout_ms: Some(1000),
                },
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        wild_denied,
        BridgeError::ConnectDenied {
            requires_user_consent: true,
            ..
        }
    ));

    // 6. End-to-end loopback mock XHR once explicitly allowed via test policy + user host consent.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        drain_http_request(&mut sock).await;
        let body = r#"{"ok":true,"source":"gm-xhr"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        let _ = sock.shutdown().await;
    });

    let mut test_policy = GmBridgePolicy {
        allow_loopback_for_testing: true,
        ..GmBridgePolicy::default()
    };
    test_policy.approve_host(&meta.script_id, "127.0.0.1");
    let test_bridge = GmBridge::new(storage, test_policy);
    let xhr_resp = test_bridge
        .handle(
            meta,
            GmBridgeRequest::XmlHttpRequest {
                page_origin: "https://github.com".to_owned(),
                request: GmXhrRequest {
                    method: "POST".to_owned(),
                    url: format!("http://{addr}/ping"),
                    headers: BTreeMap::from([("X-Test".to_owned(), "1".to_owned())]),
                    body: Some("hello".to_owned()),
                    timeout_ms: Some(3000),
                },
            },
        )
        .await
        .unwrap();
    server.await.unwrap();

    match xhr_resp {
        GmBridgeResponse::Xhr(r) => {
            assert_eq!(r.status, 200);
            assert!(r.response_text.contains("gm-xhr"));
        }
        other => panic!("unexpected XHR response: {other:?}"),
    }
}

#[test]
fn isolated_world_preamble_enforces_least_privilege_and_safe_unsafe_window() {
    // Script with ONLY GM_getValue + unsafeWindow (no GM_xmlhttpRequest, no GM_setClipboard).
    let minimal = parse_userscript(
        r#"// ==UserScript==
// @name Least Privilege Test
// @namespace https://rust-browser.example/test
// @version 1.0.0
// @match https://example.org/*
// @run-at document-start
// @grant GM_getValue
// @grant unsafeWindow
// ==/UserScript==
const val = GM_getValue("flag", true);
"#,
    )
    .unwrap();

    let mut kv = BTreeMap::new();
    kv.insert("flag".to_owned(), serde_json::json!(true));
    let bundle = build_isolated_world_bundle(
        &minimal,
        &kv,
        &["const __helperLoaded = true;".to_owned()],
        &BTreeMap::new(),
    )
    .unwrap();

    assert!(bundle.syntax_warnings.is_empty());
    assert!(bundle.js_source.contains("const GM_getValue ="));
    assert!(bundle.js_source.contains("__helperLoaded"));
    assert!(bundle.js_source.contains("structuredClone"));
    // Ungranted APIs MUST NOT be bound in the isolated world!
    assert!(!bundle.js_source.contains("const GM_xmlhttpRequest ="));
    assert!(!bundle.js_source.contains("const GM_setClipboard ="));
    assert!(!bundle.js_source.contains("const GM_setValue ="));
    // Safe unsafeWindow blocks GM* and __rbPrivateUserscriptDispatch leakage; closure never reads globalThis dispatcher.
    assert!(bundle.js_source.contains("prop.startsWith('GM')"));
    assert!(bundle.js_source.contains("const __freeze = Object.freeze;"));
    assert!(!bundle.js_source.contains("typeof __rbPrivateUserscriptDispatch === 'function'"));
}

#[test]
fn user_js_detector_install_diff_upgrade_disable_rollback_and_uninstall() {
    assert!(is_userscript_navigation(
        "https://greasyfork.org/scripts/123/code/helper.user.js?v=2",
        None,
        None
    ));
    assert!(is_userscript_navigation(
        "https://example.org/raw/script",
        Some("application/javascript"),
        Some("// ==UserScript==\n// @name X\n// ==/UserScript==")
    ));
    assert!(!is_userscript_navigation(
        "https://example.org/app.bundle.js",
        Some("application/javascript"),
        Some("console.log('normal');")
    ));

    let dir = tempfile::tempdir().unwrap();
    let reg_path = dir.path().join("userscripts.sqlite3");
    let mut reg = UserscriptRegistry::open(&reg_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&reg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "userscripts.sqlite3 must have 0600 permissions");
    }

    let v1 = r#"// ==UserScript==
// @name        Focus Reader
// @namespace   https://rust-browser.example/ns
// @version     1.0.0
// @match       https://news.example.org/*
// @grant       GM_addStyle
// ==/UserScript==
GM_addStyle("aside { display: none; }");
"#;

    let (_, install_diff) = reg.preview_install(v1).unwrap();
    assert!(!install_diff.is_upgrade);
    assert!(install_diff.requires_explicit_user_consent);
    assert_eq!(install_diff.added_grants, vec!["GM_addStyle"]);

    let installed_v1 = reg.install_or_upgrade(v1).unwrap();
    assert_eq!(installed_v1.revision_num, 1);

    // Upgrade v2 adds a new origin, GM_xmlhttpRequest, and `@connect api.news.example.org`.
    let v2 = r#"// ==UserScript==
// @name        Focus Reader
// @namespace   https://rust-browser.example/ns
// @version     2.0.0
// @match       https://news.example.org/*
// @match       https://blog.example.org/*
// @grant       GM_addStyle
// @grant       GM_xmlhttpRequest
// @connect     api.news.example.org
// ==/UserScript==
GM_addStyle("aside, .promo { display: none; }");
"#;
    let (_, upgrade_diff) = reg.preview_install(v2).unwrap();
    assert!(upgrade_diff.is_upgrade);
    assert_eq!(upgrade_diff.old_version.as_deref(), Some("1.0.0"));
    assert_eq!(upgrade_diff.new_version, "2.0.0");
    assert_eq!(upgrade_diff.added_matches, vec!["https://blog.example.org/*"]);
    assert_eq!(upgrade_diff.added_grants, vec!["GM_xmlhttpRequest"]);
    assert_eq!(upgrade_diff.added_connects, vec!["api.news.example.org"]);

    let installed_v2 = reg.install_or_upgrade(v2).unwrap();
    assert_eq!(installed_v2.revision_num, 2);
    assert_eq!(
        reg.match_for_url("https://blog.example.org/post", None, false)
            .unwrap()
            .len(),
        1
    );

    // Disable suppresses matching.
    assert!(reg.set_enabled(&installed_v2.script_id, false).unwrap());
    assert!(
        reg.match_for_url("https://blog.example.org/post", None, false)
            .unwrap()
            .is_empty()
    );

    // 1-click rollback restores v1 (which does not match blog.example.org, does match news.example.org).
    let rolled = reg.rollback(&installed_v2.script_id).unwrap();
    assert_eq!(rolled.revision_num, 1);
    assert_eq!(rolled.parsed.metadata.version, "1.0.0");
    assert!(
        reg.match_for_url("https://blog.example.org/post", None, false)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        reg.match_for_url("https://news.example.org/story", None, false)
            .unwrap()
            .len(),
        1
    );

    // Uninstall removes script cleanly.
    assert!(reg.uninstall(&installed_v2.script_id).unwrap());
    assert!(reg.list_installed().unwrap().is_empty());
}

const KV_SCRIPT: &str = "// ==UserScript==\n\
// @name         KV Cache Probe\n\
// @namespace    https://rust-browser.example/kv\n\
// @version      1.0.0\n\
// @match        https://example.org/*\n\
// @grant        GM_getValue\n\
// @grant        GM_setValue\n\
// @grant        GM_deleteValue\n\
// @grant        GM_listValues\n\
// ==/UserScript==\n\
void 0;\n";

#[tokio::test]
async fn gm_kv_is_memory_first_write_behind_and_flushes_in_order() {
    let parsed = parse_userscript(KV_SCRIPT).unwrap();
    let meta = &parsed.metadata;
    let storage = Arc::new(Mutex::new(UserscriptStorage::open_in_memory().unwrap()));
    // Pre-existing persisted value must be visible through the cache (lazy load on first touch).
    storage
        .lock()
        .unwrap()
        .gm_set_value(&meta.script_id, "seed", &serde_json::json!("from-disk"))
        .unwrap();
    let bridge = GmBridge::new(Arc::clone(&storage), GmBridgePolicy::default());

    let set = |key: &str, value: serde_json::Value| GmBridgeRequest::SetValue {
        key: key.to_owned(),
        value,
    };
    bridge.handle(meta, set("a", serde_json::json!(1))).await.unwrap();
    bridge.handle(meta, set("a", serde_json::json!(2))).await.unwrap();
    bridge.handle(meta, set("b", serde_json::json!("x"))).await.unwrap();
    bridge
        .handle(meta, GmBridgeRequest::DeleteValue { key: "b".to_owned() })
        .await
        .unwrap();

    // Reads are served from memory immediately (including unflushed writes + disk-seeded keys).
    match bridge
        .handle(
            meta,
            GmBridgeRequest::GetValue {
                key: "a".to_owned(),
                default_value: None,
            },
        )
        .await
        .unwrap()
    {
        GmBridgeResponse::Value { value } => assert_eq!(value, serde_json::json!(2)),
        other => panic!("unexpected response: {other:?}"),
    }
    match bridge.handle(meta, GmBridgeRequest::ListValues).await.unwrap() {
        GmBridgeResponse::Keys { keys } => assert_eq!(keys, vec!["a", "seed"]),
        other => panic!("unexpected response: {other:?}"),
    }
    assert_eq!(bridge.kv_snapshot(&meta.script_id).unwrap().len(), 2);

    // Hot path never touched SQLite: nothing from this burst is persisted until the flush
    // (single-threaded test runtime => the debounced flush task has not run yet).
    assert_eq!(bridge.kv_pending_len(), 4);
    assert_eq!(
        storage.lock().unwrap().gm_get_value(&meta.script_id, "a").unwrap(),
        None
    );

    // Ordered flush: final state is a=2, b deleted, seed intact.
    assert_eq!(bridge.flush_kv_blocking(), 0);
    assert_eq!(bridge.kv_pending_len(), 0);
    let disk = storage
        .lock()
        .unwrap()
        .export_sync_snapshot(&meta.script_id)
        .unwrap();
    assert_eq!(disk.get("a"), Some(&serde_json::json!(2)));
    assert_eq!(disk.get("seed"), Some(&serde_json::json!("from-disk")));
    assert!(!disk.contains_key("b"));

    // Drop flushes anything still pending (crash-safe shutdown path).
    bridge.handle(meta, set("c", serde_json::json!(true))).await.unwrap();
    drop(bridge);
    assert_eq!(
        storage.lock().unwrap().gm_get_value(&meta.script_id, "c").unwrap(),
        Some(serde_json::json!(true))
    );
}

#[tokio::test]
async fn gm_kv_debounced_background_flush_persists_without_blocking_caller() {
    let parsed = parse_userscript(KV_SCRIPT).unwrap();
    let meta = &parsed.metadata;
    let storage = Arc::new(Mutex::new(UserscriptStorage::open_in_memory().unwrap()));
    let bridge = GmBridge::new(Arc::clone(&storage), GmBridgePolicy::default());
    bridge
        .handle(
            meta,
            GmBridgeRequest::SetValue {
                key: "k".to_owned(),
                value: serde_json::json!(42),
            },
        )
        .await
        .unwrap();
    assert_eq!(bridge.kv_pending_len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(
        userscript_engine::KV_FLUSH_DEBOUNCE_MS + 50,
    ))
    .await;
    // Yield so the spawned flush task completes.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(bridge.kv_pending_len(), 0);
    assert_eq!(
        storage.lock().unwrap().gm_get_value(&meta.script_id, "k").unwrap(),
        Some(serde_json::json!(42))
    );
}
