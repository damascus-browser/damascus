use agent_control::{
    BiDiServerConfig, BusClient, InProcessMcpDispatcher, McpMode, SafetyPolicy, ShellBridge,
    SinkTestAutoPolicy, all_scopes, default_agent_scopes, handle_mcp_line, serve_mcp_streams,
    start_bidi_server, start_bus_server, tools_for_mode,
};
use anyhow::Result;
use async_trait::async_trait;
use browser_core::{
    ActRequest, AgentBannerState, AxNodeSnapshot, BoundingBox, BrowserStatusSnapshot,
    CapabilityScope, ConsoleEntry, ContainerId, CookieRecord, DomAxSnapshot, ElementActionResult,
    ElementRef, EngineKind, NavOp, NavigationState, NetworkEntry, NetworkInterceptRule,
    PrivacyDecisionKind, PrivacyFilterEvent, PrivacyOp, ResourceKind, ScreenshotOutput,
    SetOfMarkLabel, SettledResult, SinkApprovalRequest, SinkDecision, SnapshotDiffOp,
    SnapshotOpts, StorageSnapshot, TabId, TabOp, TabRecord, TrustedFillSummary, WaitSettledOptions,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_tungstenite::tungstenite::Message;

struct MockShellBridge {
    tabs: Mutex<Vec<TabRecord>>,
    active_tab_id: Mutex<Option<TabId>>,
    cookies: Mutex<Vec<CookieRecord>>,
    intercepts: Mutex<Vec<NetworkInterceptRule>>,
    banners: Mutex<Vec<AgentBannerState>>,
    snapshot_seq: Mutex<u64>,
    nav_ops: Mutex<Vec<NavOp>>,
}

impl MockShellBridge {
    fn new() -> Self {
        let initial = TabRecord::new(TabId::new(), ContainerId::default_container(), EngineKind::Servo);
        let id = initial.id;
        Self {
            tabs: Mutex::new(vec![initial]),
            active_tab_id: Mutex::new(Some(id)),
            cookies: Mutex::new(Vec::new()),
            intercepts: Mutex::new(Vec::new()),
            banners: Mutex::new(Vec::new()),
            snapshot_seq: Mutex::new(0),
            nav_ops: Mutex::new(Vec::new()),
        }
    }

    fn first_tab_id(&self) -> TabId {
        self.active_tab_id.lock().unwrap().unwrap()
    }
}

#[async_trait]
impl ShellBridge for MockShellBridge {
    async fn status(&self) -> Result<BrowserStatusSnapshot> {
        Ok(BrowserStatusSnapshot {
            engine: EngineKind::Servo,
            active_tab_id: *self.active_tab_id.lock().unwrap(),
            tabs: self.tabs.lock().unwrap().clone(),
            ..Default::default()
        })
    }

    async fn manage_tab(&self, op: TabOp) -> Result<Value> {
        match op {
            TabOp::List => Ok(serde_json::to_value(self.tabs.lock().unwrap().clone())?),
            TabOp::Create {
                url,
                container_id,
                ephemeral,
                background,
                ..
            } => {
                let cid = if ephemeral {
                    ContainerId::new(format!("ephemeral-agent-{}", uuid::Uuid::new_v4().simple()))
                } else {
                    container_id.unwrap_or_else(ContainerId::default_container)
                };
                let mut tab = TabRecord::new(TabId::new(), cid, EngineKind::Servo);
                if let Some(u) = url {
                    tab.nav.url = u;
                }
                let id = tab.id;
                self.tabs.lock().unwrap().push(tab);
                if !background {
                    *self.active_tab_id.lock().unwrap() = Some(id);
                }
                Ok(json!({ "tab_id": id, "ephemeral": ephemeral }))
            }
            TabOp::Close { tab_id } => {
                self.tabs.lock().unwrap().retain(|t| t.id != tab_id);
                Ok(json!({ "closed": tab_id }))
            }
            TabOp::CloseEphemeralAgentTabs => {
                let mut guard = self.tabs.lock().unwrap();
                let before = guard.len();
                guard.retain(|t| !t.container_id.as_str().starts_with("ephemeral-agent-"));
                Ok(json!({ "closed_count": before - guard.len() }))
            }
            _ => Ok(json!({ "ok": true })),
        }
    }

    async fn manage_privacy(&self, _op: PrivacyOp) -> Result<Value> {
        Ok(json!({ "total_requests": 3, "blocked_requests": 1 }))
    }

    async fn navigate(&self, tab_id: TabId, op: NavOp) -> Result<NavigationState> {
        self.nav_ops.lock().unwrap().push(op.clone());
        let mut tabs = self.tabs.lock().unwrap();
        let tab = tabs
            .iter_mut()
            .find(|t| t.id == tab_id)
            .ok_or_else(|| anyhow::anyhow!("unknown tab {tab_id}"))?;
        if let NavOp::Go { url } = op {
            tab.nav.url = url;
        }
        tab.nav.title = "Mock Page".to_owned();
        tab.nav.is_loading = false;
        Ok(tab.nav.clone())
    }

    async fn snapshot(&self, tab_id: TabId, opts: SnapshotOpts) -> Result<DomAxSnapshot> {
        let mut seq = self.snapshot_seq.lock().unwrap();
        *seq += 1;
        let sid = *seq;
        let url = self
            .tabs
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| t.nav.url.clone())
            .unwrap_or_else(|| "https://example.org/".to_owned());

        let refs = vec![ElementRef {
            ref_id: "e1".to_owned(),
            frame_path: vec![0],
            backend_node_id: 7,
            tag: "button".to_owned(),
            role: "button".to_owned(),
            name: "Submit".to_owned(),
            value: None,
            bbox: BoundingBox {
                x: 20.0,
                y: 40.0,
                width: 100.0,
                height: 32.0,
            },
            interactive: true,
            in_shadow_dom: true,
            visible: true,
        }];

        if opts.diff_from_last || opts.prev_snapshot_id.is_some() {
            return Ok(DomAxSnapshot {
                snapshot_id: sid,
                generation: sid,
                url,
                title: "Mock Page".to_owned(),
                is_diff: true,
                root: None,
                diff_ops: vec![SnapshotDiffOp::Changed {
                    node_key: "dom::1".to_owned(),
                    name: Some("Submit Now".to_owned()),
                    value: None,
                    states: None,
                    bbox: None,
                }],
                refs,
            });
        }

        Ok(DomAxSnapshot {
            snapshot_id: sid,
            generation: sid,
            url,
            title: "Mock Page".to_owned(),
            is_diff: false,
            root: Some(AxNodeSnapshot {
                ref_id: None,
                node_key: "root".to_owned(),
                role: "WebArea".to_owned(),
                name: "Mock Page".to_owned(),
                value: None,
                states: Vec::new(),
                bbox: None,
                children: Vec::new(),
            }),
            diff_ops: Vec::new(),
            refs,
        })
    }

    async fn act(&self, _tab_id: TabId, _req: ActRequest) -> Result<ElementActionResult> {
        Ok(ElementActionResult {
            ok: true,
            error: None,
        })
    }

    async fn wait_settled(&self, _tab_id: TabId, _opts: WaitSettledOptions) -> Result<SettledResult> {
        Ok(SettledResult {
            settled: true,
            inflight_requests: 0,
            elapsed_ms: 15,
        })
    }

    async fn screenshot(&self, _tab_id: TabId, set_of_mark: bool) -> Result<ScreenshotOutput> {
        Ok(ScreenshotOutput {
            png_base64: "iVBORw0KGgo=".to_owned(),
            width: 1200,
            height: 700,
            set_of_mark_labels: if set_of_mark {
                vec![SetOfMarkLabel {
                    ref_id: "e1".to_owned(),
                    bbox: BoundingBox {
                        x: 20.0,
                        y: 40.0,
                        width: 100.0,
                        height: 32.0,
                    },
                    role: "button".to_owned(),
                    label: "[e1] Submit".to_owned(),
                }]
            } else {
                Vec::new()
            },
            cpu_readback_count: 0,
        })
    }

    async fn eval_js(&self, _tab_id: TabId, script: String, _await_promise: bool) -> Result<String> {
        if script.contains("1 + 1") {
            return Ok("2".to_owned());
        }
        Ok("\"ok\"".to_owned())
    }

    async fn query_storage(&self, _tab_id: TabId) -> Result<StorageSnapshot> {
        Ok(StorageSnapshot {
            origin: "https://example.org".to_owned(),
            cookies: self.cookies.lock().unwrap().clone(),
            local_storage: vec![("k".to_owned(), "v".to_owned())],
            session_storage: Vec::new(),
        })
    }

    async fn set_cookie(&self, _tab_id: TabId, _url: String, cookie: CookieRecord) -> Result<()> {
        self.cookies.lock().unwrap().push(cookie);
        Ok(())
    }

    async fn delete_cookies(
        &self,
        _tab_id: TabId,
        _url: Option<String>,
        name: Option<String>,
    ) -> Result<()> {
        self.cookies
            .lock()
            .unwrap()
            .retain(|c| name.as_deref().is_some_and(|n| c.name != n));
        Ok(())
    }

    async fn set_network_intercepts(&self, rules: Vec<NetworkInterceptRule>) -> Result<()> {
        *self.intercepts.lock().unwrap() = rules;
        Ok(())
    }

    async fn trusted_credential_fill(
        &self,
        _tab_id: TabId,
        entry_label: Option<String>,
    ) -> Result<TrustedFillSummary> {
        Ok(TrustedFillSummary {
            filled: true,
            origin: "https://vault.example".to_owned(),
            entry_label,
            username_masked: Some("al***@vault.example".to_owned()),
            filled_password: true,
            filled_totp: true,
            error: None,
        })
    }

    async fn request_sink_approval(&self, _req: SinkApprovalRequest) -> Result<SinkDecision> {
        Ok(SinkDecision::AllowOnce)
    }

    async fn update_agent_banner(&self, state: AgentBannerState) -> Result<()> {
        self.banners.lock().unwrap().push(state);
        Ok(())
    }
}

#[cfg(unix)]
#[tokio::test]
async fn bus_0600_permissions_token_scopes_renewal_and_ctl_cli() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let bridge = Arc::new(MockShellBridge::new());
    let service = Arc::new(agent_control::AgentControlService::new(
        bridge.clone(),
        SafetyPolicy {
            allow_loopback_fixtures: true,
            test_auto_policy: Some(SinkTestAutoPolicy::ApproveNonMetadata),
            ..Default::default()
        },
    ));

    let sock_path = tmp.path().join("instrumentation.sock");
    let (token_path, issued) = service
        .auth()
        .write_bootstrap_token(tmp.path(), "e2e-agent", all_scopes())
        .unwrap();
    let tok_mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(tok_mode, 0o600);

    let bus = start_bus_server(sock_path.clone(), Arc::clone(&service))
        .await
        .unwrap();
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);

    // Valid client call
    let mut client = BusClient::from_token_file(sock_path.clone(), &token_path).unwrap();
    let resp = client.call("browser_status", json!({})).await.unwrap();
    assert!(resp.ok);

    // Invalid token rejected
    let bad_client = BusClient::new(
        sock_path.clone(),
        agent_control::BearerToken::new("rbb_bad.invalid"),
    );
    let bad_resp = bad_client.call("browser_status", json!({})).await.unwrap();
    assert!(!bad_resp.ok);
    assert_eq!(bad_resp.error.unwrap().code, "invalid_token");

    // Read-only scoped token rejected on EvalJs
    let ro_tok = service.auth().issue_token(
        "reader",
        vec![CapabilityScope::ReadInspect],
        None,
        Some(300),
    );
    let ro_client = BusClient::new(sock_path.clone(), ro_tok.token);
    let ro_denied = ro_client
        .call("eval_js", json!({ "script": "1 + 1" }))
        .await
        .unwrap();
    assert!(!ro_denied.ok);
    assert_eq!(ro_denied.error.unwrap().code, "insufficient_scope");

    // Token renewal rotates old token
    client.renew(Some(600)).await.unwrap();
    assert!(
        service
            .auth()
            .authenticate(issued.token.expose_secret())
            .is_err()
    );
    let after_renew = client.call("browser_status", json!({})).await.unwrap();
    assert!(after_renew.ok);

    // `rust-browser-ctl` binary emits single-line JSON and exits 0
    // Re-write current renewed token? Issue a fresh bootstrap token file for CLI test.
    let (cli_tok_path, _) = service
        .auth()
        .write_bootstrap_token(tmp.path(), "ctl-cli", default_agent_scopes())
        .unwrap();
    let ctl_bin = env!("CARGO_BIN_EXE_rust-browser-ctl");
    let output = tokio::process::Command::new(ctl_bin)
        .arg("--bus-socket")
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&cli_tok_path)
        .arg("browser_status")
        .arg("{}")
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "rust-browser-ctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["ok"], true);

    bus.shutdown().await;
}

#[tokio::test]
async fn mcp_standard_16_and_compact_3_stdio_framing_and_live_bridge() {
    let bridge = Arc::new(MockShellBridge::new());
    let service = Arc::new(agent_control::AgentControlService::new(
        bridge.clone(),
        SafetyPolicy {
            allow_loopback_fixtures: true,
            test_auto_policy: Some(SinkTestAutoPolicy::ApproveNonMetadata),
            ..Default::default()
        },
    ));

    let std_tools = tools_for_mode(McpMode::Standard);
    assert_eq!(std_tools.len(), 16);
    let cmp_tools = tools_for_mode(McpMode::Compact);
    assert_eq!(cmp_tools.len(), 3);
    let names: Vec<&str> = cmp_tools.iter().map(|t| t.name).collect();
    assert_eq!(names, vec!["browser_cmd", "browser_inspect", "browser_wait"]);

    let issued = service
        .auth()
        .issue_token("mcp-test", all_scopes(), None, None);
    let dispatcher = Arc::new(InProcessMcpDispatcher {
        service: Arc::clone(&service),
        claims: issued.claims,
    });

    // Test Standard mode duplex stream framing
    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(16384);
    let disp_clone = Arc::clone(&dispatcher);
    let srv_task = tokio::spawn(async move {
        serve_mcp_streams(BufReader::new(server_in), server_out, McpMode::Standard, disp_clone)
            .await
            .unwrap();
    });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"screenshot","arguments":{"set_of_mark":true}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"snapshot","arguments":{"diff_from_last":true}}}),
    ] {
        let mut s = serde_json::to_string(&req).unwrap();
        s.push('\n');
        writer.write_all(s.as_bytes()).await.unwrap();
    }
    drop(writer);

    let mut line = String::new();
    let mut replies = Vec::new();
    while reader.read_line(&mut line).await.unwrap() > 0 {
        replies.push(serde_json::from_str::<Value>(line.trim()).unwrap());
        line.clear();
    }
    srv_task.await.unwrap();
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 16);
    assert_eq!(replies[2]["result"]["content"][0]["type"], "image");
    let snap_text = replies[3]["result"]["content"][0]["text"].as_str().unwrap();
    let snap_val: Value = serde_json::from_str(snap_text).unwrap();
    assert_eq!(snap_val["is_diff"], true);

    // Test Compact mode 3 meta-tools
    let cmp_list = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
        McpMode::Compact,
        dispatcher.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(cmp_list["result"]["tools"].as_array().unwrap().len(), 3);

    let cmp_inspect = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"browser_inspect","arguments":{"kind":"status"}}}"#,
        McpMode::Compact,
        dispatcher.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(cmp_inspect["result"]["isError"], false);

    let cmp_wait = handle_mcp_line(
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"browser_wait","arguments":{"timeout_ms":500}}}"#,
        McpMode::Compact,
        dispatcher.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(cmp_wait["result"]["isError"], false);

    // Spawn real `rust-browser-mcp` binary over stdio <-> 0600 Unix socket
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("instrumentation.sock");
        let (tok_path, _) = service
            .auth()
            .write_bootstrap_token(tmp.path(), "mcp-bin", all_scopes())
            .unwrap();
        let bus = start_bus_server(sock_path.clone(), Arc::clone(&service))
            .await
            .unwrap();

        let mcp_bin = env!("CARGO_BIN_EXE_rust-browser-mcp");
        let mut child = tokio::process::Command::new(mcp_bin)
            .arg("--bus-socket")
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&tok_path)
            .arg("--mode")
            .arg("compact")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let mut c_in = child.stdin.take().unwrap();
        c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"browser_cmd\",\"arguments\":{\"op\":\"eval_js\",\"args\":{\"script\":\"1 + 1\"}}}}\n")
            .await
            .unwrap();
        drop(c_in);

        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success());
        let stdout_str = String::from_utf8(out.stdout).unwrap();
        let out_lines: Vec<&str> = stdout_str.lines().collect();
        assert_eq!(out_lines.len(), 2);
        let r1: Value = serde_json::from_str(out_lines[0]).unwrap();
        assert_eq!(r1["result"]["tools"].as_array().unwrap().len(), 3);
        let r2: Value = serde_json::from_str(out_lines[1]).unwrap();
        assert_eq!(r2["result"]["isError"], false);

        bus.shutdown().await;
    }
}

#[tokio::test]
async fn webdriver_bidi_roundtrips_cookies_intercepts_and_live_events() {
    let bridge = Arc::new(MockShellBridge::new());
    let tab_id = bridge.first_tab_id();
    let service = Arc::new(agent_control::AgentControlService::new(
        bridge.clone(),
        SafetyPolicy {
            allow_loopback_fixtures: true,
            test_auto_policy: Some(SinkTestAutoPolicy::ApproveNonMetadata),
            ..Default::default()
        },
    ));

    // Register privacy event sink push
    let priv_sink = service.ring_buffers().privacy_event_sink();
    priv_sink.on_privacy_event(PrivacyFilterEvent {
        timestamp_ms: 1000,
        url: "https://ads.example.test/pixel.js".to_owned(),
        source_host: "example.org".to_owned(),
        resource_kind: ResourceKind::Script,
        decision: PrivacyDecisionKind::BlockedAdblock,
        rule: Some("||ads.example.test^".to_owned()),
        source_list: Some("easylist".to_owned()),
        latency_us: 12,
    });
    assert_eq!(service.ring_buffers().query_privacy(None, 10).len(), 1);

    let bidi = start_bidi_server(BiDiServerConfig::default(), Arc::clone(&service))
        .await
        .unwrap();

    // Unauthenticated BiDi upgrade MUST be rejected by default (require_auth_token = true).
    assert!(
        tokio_tungstenite::connect_async(bidi.ws_url()).await.is_err(),
        "unauthenticated BiDi upgrade must fail closed"
    );

    let issued = service
        .auth()
        .issue_token("bidi-e2e", all_scopes(), None, Some(60));
    let auth_url = format!("{}?token={}", bidi.ws_url(), issued.token.expose_secret());

    // CSWSH defense: even with a valid token, a cross-origin browser WebSocket upgrade MUST be rejected (403).
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut cswsh_req = auth_url.as_str().into_client_request().unwrap();
    cswsh_req
        .headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    assert!(
        tokio_tungstenite::connect_async(cswsh_req).await.is_err(),
        "CSWSH Origin header must be rejected on BiDi WebSocket upgrade"
    );

    let (mut ws, _) = tokio_tungstenite::connect_async(&auth_url)
        .await
        .unwrap();

    async fn send_cmd(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        let cmd = json!({ "id": id, "method": method, "params": params });
        ws.send(Message::text(cmd.to_string())).await.unwrap();
        loop {
            let msg = ws.next().await.unwrap().unwrap();
            if let Message::Text(txt) = msg {
                let v: Value = serde_json::from_str(&txt).unwrap();
                if v.get("id").and_then(Value::as_u64) == Some(id) {
                    return v;
                }
            }
        }
    }

    let st = send_cmd(&mut ws, 1, "session.status", json!({})).await;
    assert_eq!(st["result"]["ready"], true);

    let sess = send_cmd(&mut ws, 2, "session.new", json!({})).await;
    assert!(sess["result"]["sessionId"].as_str().is_some());

    let sub = send_cmd(
        &mut ws,
        3,
        "session.subscribe",
        json!({ "events": ["log.entryAdded", "network.responseCompleted"] }),
    )
    .await;
    assert_eq!(sub["type"], "success");

    let tree = send_cmd(&mut ws, 4, "browsingContext.getTree", json!({})).await;
    assert_eq!(tree["result"]["contexts"].as_array().unwrap().len(), 1);

    let nav = send_cmd(
        &mut ws,
        5,
        "browsingContext.navigate",
        json!({ "context": tab_id, "url": "https://example.org/app", "wait": "complete" }),
    )
    .await;
    assert_eq!(nav["result"]["url"], "https://example.org/app");

    let eval_res = send_cmd(
        &mut ws,
        6,
        "script.evaluate",
        json!({ "target": { "context": tab_id }, "expression": "1 + 1", "awaitPromise": false }),
    )
    .await;
    assert_eq!(eval_res["result"]["result"]["value"], 2);

    // HttpOnly cookie set & query
    let set_ck = send_cmd(
        &mut ws,
        7,
        "storage.setCookie",
        json!({
            "partition": { "context": tab_id },
            "cookie": {
                "name": "session_id",
                "value": { "type": "string", "value": "secret-cookie-val" },
                "domain": "example.org",
                "path": "/",
                "httpOnly": true,
                "secure": true
            }
        }),
    )
    .await;
    assert_eq!(set_ck["type"], "success");

    let got_ck = send_cmd(
        &mut ws,
        8,
        "storage.getCookies",
        json!({ "partition": { "context": tab_id } }),
    )
    .await;
    let cookies = got_ck["result"]["cookies"].as_array().unwrap();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0]["httpOnly"], true);
    assert_eq!(cookies[0]["value"]["value"], "secret-cookie-val");

    let intercept = send_cmd(
        &mut ws,
        9,
        "network.addIntercept",
        json!({
            "phases": ["beforeRequestSent"],
            "urlPatterns": [{ "type": "pattern", "pattern": "*://tracker.example/*" }],
            "action": "block"
        }),
    )
    .await;
    assert!(intercept["result"]["intercept"].as_str().is_some());
    assert_eq!(bridge.intercepts.lock().unwrap().len(), 1);

    // Trigger live console + network events and verify BiDi subscription delivery
    service.push_console_entry(ConsoleEntry {
        timestamp_ms: 2000,
        tab_id,
        level: "info".to_owned(),
        message: "hello-bidi".to_owned(),
        source: None,
        line: None,
        is_exception: false,
    });
    service.push_network_entry(NetworkEntry {
        id: 99,
        timestamp_ms: 2001,
        tab_id,
        method: "GET".to_owned(),
        url: "https://example.org/data.json".to_owned(),
        resource_kind: ResourceKind::XhrFetch,
        status: Some(200),
        mime_type: Some("application/json".to_owned()),
        size_bytes: Some(42),
        duration_ms: Some(3),
        privacy_decision: Some(PrivacyDecisionKind::Allowed),
        blocked_rule: None,
    });

    let mut seen_methods: HashMap<String, Value> = HashMap::new();
    for _ in 0..4 {
        if let Ok(Some(Ok(Message::Text(txt)))) =
            tokio::time::timeout(std::time::Duration::from_secs(2), ws.next()).await
        {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if v.get("type").and_then(Value::as_str) == Some("event") {
                let m = v["method"].as_str().unwrap().to_owned();
                seen_methods.insert(m, v);
                if seen_methods.len() == 2 {
                    break;
                }
            }
        }
    }
    assert!(seen_methods.contains_key("log.entryAdded"));
    assert!(seen_methods.contains_key("network.responseCompleted"));

    bidi.shutdown().await;
}

#[tokio::test]
async fn bidi_string_unwrapping_prefix_sub_traverse_intercept_merge_and_token_revocation() {
    let bridge = Arc::new(MockShellBridge::new());
    let tab_id = bridge.first_tab_id();
    let service = Arc::new(agent_control::AgentControlService::new(
        bridge.clone(),
        SafetyPolicy {
            allow_loopback_fixtures: true,
            ..Default::default()
        },
    ));
    let bidi = start_bidi_server(
        BiDiServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            require_auth_token: true,
        },
        Arc::clone(&service),
    )
    .await
    .unwrap();

    let tok1 = service
        .auth()
        .issue_token("bidi-s1", all_scopes(), None, Some(60));
    let tok2 = service
        .auth()
        .issue_token("bidi-s2", all_scopes(), None, Some(60));

    let url1 = format!("{}?token={}", bidi.ws_url(), tok1.token.expose_secret());
    let url2 = format!("{}?token={}", bidi.ws_url(), tok2.token.expose_secret());
    let (mut ws1, _) = tokio_tungstenite::connect_async(&url1).await.unwrap();
    let (mut ws2, _) = tokio_tungstenite::connect_async(&url2).await.unwrap();

    async fn send_bidi(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        let req = json!({ "id": id, "method": method, "params": params });
        ws.send(Message::text(req.to_string())).await.unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(txt) = msg {
                let parsed: Value = serde_json::from_str(&txt).unwrap();
                if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                    return parsed;
                }
            }
        }
        panic!("closed before reply for {method}");
    }

    // 1. JS string result `"ok"` unwraps cleanly to `{ type: "string", value: "ok" }` (no double quotes)
    let eval_str = send_bidi(
        &mut ws1,
        1,
        "script.evaluate",
        json!({ "target": { "context": tab_id }, "expression": "'ok'", "awaitPromise": false }),
    )
    .await;
    assert_eq!(eval_str["result"]["result"]["type"], "string");
    assert_eq!(eval_str["result"]["result"]["value"], "ok");

    // 2. Module prefix subscription ("log" matches "log.entryAdded")
    let sub1 = send_bidi(&mut ws1, 2, "session.subscribe", json!({ "events": ["log"] })).await;
    assert_eq!(sub1["type"], "success");
    service.push_console_entry(ConsoleEntry {
        timestamp_ms: 4000,
        tab_id,
        level: "warn".to_owned(),
        message: "prefix-log".to_owned(),
        source: None,
        line: None,
        is_exception: false,
    });
    let mut got_prefix_log = false;
    for _ in 0..3 {
        if let Ok(Some(Ok(Message::Text(txt)))) =
            tokio::time::timeout(std::time::Duration::from_secs(2), ws1.next()).await
        {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if v.get("method").and_then(Value::as_str) == Some("log.entryAdded")
                && v["params"]["text"] == "prefix-log"
            {
                got_prefix_log = true;
                break;
            }
        }
    }
    assert!(got_prefix_log, "module prefix subscription 'log' must receive log.entryAdded");

    // 3. Multi-step traverseHistory
    bridge.nav_ops.lock().unwrap().clear();
    let trav = send_bidi(
        &mut ws1,
        3,
        "browsingContext.traverseHistory",
        json!({ "context": tab_id, "delta": -3 }),
    )
    .await;
    assert_eq!(trav["type"], "success");
    assert_eq!(bridge.nav_ops.lock().unwrap().len(), 3);

    // 4. Per-session network.addIntercept merging & cleanup on session.end / disconnect
    let int1 = send_bidi(
        &mut ws1,
        4,
        "network.addIntercept",
        json!({ "phases": ["beforeRequestSent"], "urlPatterns": [{ "pattern": "*://a.test/*" }], "action": "block" }),
    )
    .await;
    assert_eq!(int1["type"], "success");
    let int2 = send_bidi(
        &mut ws2,
        1,
        "network.addIntercept",
        json!({ "phases": ["beforeRequestSent"], "urlPatterns": [{ "pattern": "*://b.test/*" }], "action": "fail" }),
    )
    .await;
    assert_eq!(int2["type"], "success");
    assert_eq!(bridge.intercepts.lock().unwrap().len(), 2);

    let end1 = send_bidi(&mut ws1, 5, "session.end", json!({})).await;
    assert_eq!(end1["type"], "success");
    {
        let remaining = bridge.intercepts.lock().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].url_pattern, "*://b.test/*");
    }

    // Disconnect ws2 and ensure remaining intercept cleans up
    let _ = ws2.close(None).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(bridge.intercepts.lock().unwrap().len(), 0);

    // 5. Revoking token immediately rejects subsequent commands on active WS connection
    assert!(service.auth().revoke_token(tok1.token.expose_secret()));
    let after_revoke = send_bidi(&mut ws1, 6, "session.status", json!({})).await;
    assert_eq!(after_revoke["type"], "error");
    assert_eq!(after_revoke["error"], "invalid session id");

    bidi.shutdown().await;
}

#[tokio::test]
async fn inspect_console_and_network_enforce_tab_scope_and_taint_returned_tabs() {
    let bridge = Arc::new(MockShellBridge::new());
    let tab_a = bridge.first_tab_id();
    let tab_b_res = bridge
        .manage_tab(TabOp::Create {
            url: Some("https://tab-b.example/".to_owned()),
            background: true,
            ephemeral: false,
            container_id: None,
            group_id: None,
        })
        .await
        .unwrap();
    let tab_b: TabId = serde_json::from_value(tab_b_res["tab_id"].clone()).unwrap();

    let service = Arc::new(agent_control::AgentControlService::new(
        bridge.clone(),
        SafetyPolicy::default(),
    ));
    service.push_console_entry(ConsoleEntry {
        timestamp_ms: 100,
        tab_id: tab_a,
        level: "info".to_owned(),
        message: "secret-a".to_owned(),
        source: None,
        line: None,
        is_exception: false,
    });
    service.push_console_entry(ConsoleEntry {
        timestamp_ms: 101,
        tab_id: tab_b,
        level: "info".to_owned(),
        message: "secret-b".to_owned(),
        source: None,
        line: None,
        is_exception: false,
    });
    service.push_network_entry(NetworkEntry {
        id: 1,
        timestamp_ms: 102,
        tab_id: tab_b,
        method: "GET".to_owned(),
        url: "https://tab-b.example/api".to_owned(),
        resource_kind: ResourceKind::XhrFetch,
        status: Some(200),
        mime_type: None,
        size_bytes: None,
        duration_ms: None,
        privacy_decision: None,
        blocked_rule: None,
    });

    // Token scoped strictly to tab_a with omitted tab_id must NEVER receive tab_b entries
    let scoped_a = service
        .auth()
        .issue_token("scoped-a", vec![CapabilityScope::ReadInspect], Some(tab_a), None)
        .claims;
    let c_a = service
        .dispatch(&scoped_a, "inspect_console", json!({}))
        .await
        .unwrap();
    let c_arr = c_a.as_array().unwrap();
    assert_eq!(c_arr.len(), 1);
    assert_eq!(c_arr[0]["message"], "secret-a");
    let n_a = service
        .dispatch(&scoped_a, "inspect_network", json!({}))
        .await
        .unwrap();
    assert!(n_a.as_array().unwrap().is_empty());

    // Unscoped token with omitted tab_id reads tab_b and MUST mark tab_b tainted
    assert!(!service.safety().is_tainted(tab_b));
    let unscoped = service
        .auth()
        .issue_token("unscoped", vec![CapabilityScope::ReadInspect], None, None)
        .claims;
    let n_all = service
        .dispatch(&unscoped, "inspect_network", json!({}))
        .await
        .unwrap();
    assert_eq!(n_all.as_array().unwrap().len(), 1);
    assert!(service.safety().is_tainted(tab_b));
}
