//! Black-box Pass 2 integration tests for `browser-shell` DevTools, Instrumentation Bus,
//! `rust-browser-ctl`, `rust-browser-mcp`, WebDriver BiDi, Firefox RDP, and ephemeral tabs.

use agent_control::{McpMode, tools_for_mode};
use base64::Engine as _;
use browser_core::{
    BoundingBox, DevtoolsPanelKind, DevtoolsServerInfo, PickedElementInfo,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let short_id = Uuid::new_v4().simple().to_string();
        let base = if cfg!(unix) && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("{prefix}-{}", &short_id[..8]));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct FixtureHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FixtureHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture HTTP server");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking on listener");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 4096];
                            let Ok(n) = stream.read(&mut buf) else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let (title, heading) = match path {
                                "/bidi-page" => ("BiDi Target Page", "BiDi Live Target"),
                                "/persisted-tab" => ("Persisted Normal Tab", "Persisted Tab"),
                                "/ephemeral-agent-secret" => {
                                    ("Ephemeral Secret Tab", "Ephemeral Agent Page")
                                }
                                _ => ("Pass 2 Fixture", "Pass 2 Integration"),
                            };
                            let body = format!(
                                "<!DOCTYPE html><html><head><meta charset='utf-8'>\
                                 <title>{title}</title></head>\
                                 <body><h1>{heading}</h1><p id='msg'>ready</p></body></html>"
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }
}

impl Drop for FixtureHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_agent_bin(name: &str) -> PathBuf {
    let shell_bin = Path::new(env!("CARGO_BIN_EXE_browser-shell"));
    let bin_dir = shell_bin.parent().expect("browser-shell bin dir");
    let candidate = bin_dir.join(name);
    if candidate.is_file() {
        return candidate;
    }

    let is_release = bin_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s == "release");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root())
        .args(["build", "-p", "agent-control", "--bins"]);
    if is_release {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("build agent-control binaries");
    assert!(status.success(), "cargo build -p agent-control --bins failed");
    assert!(
        candidate.is_file(),
        "expected agent-control binary at {}",
        candidate.display()
    );
    candidate
}

fn apply_muted_env(cmd: &mut Command, home_dir: &Path) {
    cmd.env("HOME", home_dir)
        .env("XDG_DATA_HOME", home_dir.join(".local/share"))
        .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("RUST_BROWSER_MUTE_AUDIO", "1")
        .env("RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES", "1")
        .env("NO_COLOR", "1");
}

struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl WsClient {
    fn connect(addr: SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("connect BiDi WebSocket");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("set read timeout");
        let key = base64::engine::general_purpose::STANDARD.encode(Uuid::new_v4().as_bytes());
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .expect("send WS upgrade request");
        stream.flush().expect("flush WS upgrade");

        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).expect("read WS handshake response");
            assert!(n > 0, "EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos + 4]);
                assert!(
                    head.lines().next().unwrap_or("").contains("101"),
                    "expected 101 Switching Protocols, got:\n{head}"
                );
                buf.drain(..pos + 4);
                break;
            }
        }
        Self { stream, buf }
    }

    fn read_exact_bytes(&mut self, n: usize, context: &str) -> Vec<u8> {
        while self.buf.len() < n {
            let mut tmp = [0u8; 4096];
            let got = self
                .stream
                .read(&mut tmp)
                .unwrap_or_else(|e| panic!("read WS frame bytes during {context}: {e}"));
            assert!(got > 0, "unexpected EOF reading WS frame during {context}");
            self.buf.extend_from_slice(&tmp[..got]);
        }
        self.buf.drain(..n).collect()
    }

    fn send_text(&mut self, text: &str) {
        let payload = text.as_bytes();
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81); // FIN + text
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        let mask = [0x12, 0x34, 0x56, 0x78];
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).expect("send WS text frame");
        self.stream.flush().expect("flush WS text frame");
    }

    fn recv_text(&mut self, context: &str) -> String {
        let mut assembled = Vec::new();
        loop {
            let hdr = self.read_exact_bytes(2, context);
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = (hdr[1] & 0x7f) as usize;
            if len == 126 {
                let ext = self.read_exact_bytes(2, context);
                len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            } else if len == 127 {
                let ext = self.read_exact_bytes(8, context);
                len = u64::from_be_bytes(ext.try_into().expect("8 bytes")) as usize;
            }
            let mask = if masked {
                self.read_exact_bytes(4, context)
            } else {
                Vec::new()
            };
            let mut data = self.read_exact_bytes(len, context);
            if masked {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            if opcode == 0x8 {
                panic!("WS closed unexpectedly during {context}");
            }
            if opcode == 0x9 {
                // Ping -> Pong
                let mut pong = vec![0x8A, 0x80];
                pong.extend_from_slice(&[0, 0, 0, 0]);
                let _ = self.stream.write_all(&pong);
                continue;
            }
            if opcode == 0xA {
                continue;
            }
            assembled.extend_from_slice(&data);
            if fin {
                return String::from_utf8(assembled).expect("UTF-8 WS payload");
            }
        }
    }

    fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        let req = json!({ "id": id, "method": method, "params": params });
        self.send_text(&req.to_string());
        loop {
            let raw = self.recv_text(method);
            let msg: Value = serde_json::from_str(&raw).expect("parse BiDi JSON");
            if msg.get("id").and_then(Value::as_u64) == Some(id) {
                assert_eq!(
                    msg.get("type").and_then(Value::as_str),
                    Some("success"),
                    "BiDi {method} failed: {msg}"
                );
                return msg.get("result").cloned().unwrap_or(Value::Null);
            }
        }
    }
}

fn run_ctl(ctl_bin: &Path, sock: &Path, tok: &Path, method: &str, params: Option<&str>) -> Value {
    let mut cmd = Command::new(ctl_bin);
    cmd.arg("--bus-socket")
        .arg(sock)
        .arg("--token-file")
        .arg(tok)
        .arg(method);
    if let Some(p) = params {
        cmd.arg(p);
    }
    let out = cmd.output().expect("execute rust-browser-ctl");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "rust-browser-ctl {method} failed ({:?}):\nstdout: {stdout}\nstderr: {stderr}",
        out.status
    );
    let v: Value = serde_json::from_str(stdout.trim()).expect("parse ctl JSON");
    assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true), "ctl err: {v}");
    v.get("result").cloned().unwrap_or(Value::Null)
}

#[test]
fn devtools_contracts_and_mcp_tool_catalog_invariants() {
    assert_eq!(DevtoolsPanelKind::ALL.len(), 6);
    assert_eq!(DevtoolsPanelKind::Network.label(), "Network");
    assert_eq!(DevtoolsPanelKind::ServoRdp.label(), "Firefox RDP");

    let info = DevtoolsServerInfo {
        host: "127.0.0.1".to_owned(),
        port: 6080,
        token: "tok".to_owned(),
    };
    let round: DevtoolsServerInfo =
        serde_json::from_str(&serde_json::to_string(&info).unwrap()).unwrap();
    assert_eq!(round, info);

    let picked = PickedElementInfo {
        selector: "div#banner.ad-unit".to_owned(),
        tag: "div".to_owned(),
        id: Some("banner".to_owned()),
        classes: vec!["ad-unit".to_owned()],
        bbox: BoundingBox {
            x: 10.0,
            y: 20.0,
            width: 300.0,
            height: 60.0,
        },
        computed_styles: vec![("display".to_owned(), "block".to_owned())],
        outer_html_preview: "<div id=\"banner\"></div>".to_owned(),
    };
    assert!(picked.bbox.is_valid());

    let std_tools = tools_for_mode(McpMode::Standard);
    let cmp_tools = tools_for_mode(McpMode::Compact);
    assert_eq!(std_tools.len(), 16, "Standard MCP must expose 16 tools");
    assert_eq!(cmp_tools.len(), 3, "Compact MCP must expose 3 meta-tools");
}

fn gui_display_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wlr_headless = std::env::var("WLR_BACKENDS")
            .ok()
            .is_some_and(|v| v.contains("headless"));
        has_wayland || has_x11 || has_wlr_headless
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[test]
fn live_bus_ctl_mcp_bidi_rdp_and_ephemeral_agent_tabs_e2e() {
    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for live GPUI Bus/BiDi E2E"
        );
        return;
    }
    let tmp = TempDirGuard::new("rb-m3-devtools");
    let home_dir = tmp.path().join("home");
    let profile_dir = tmp.path().join("profile");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&profile_dir).unwrap();

    let sock_path = profile_dir.join("instrumentation.sock");
    let token_path = profile_dir.join("bus.token");
    let bidi_port = pick_free_port();
    let server = FixtureHttpServer::start();

    let ctl_bin = resolve_agent_bin("rust-browser-ctl");
    let mcp_bin = resolve_agent_bin("rust-browser-mcp");
    let shell_bin = env!("CARGO_BIN_EXE_browser-shell");

    let stdout_log = tmp.path().join("shell.stdout.log");
    let stderr_log = tmp.path().join("shell.stderr.log");
    let stdout_file = fs::File::create(&stdout_log).expect("create shell.stdout.log");
    let stderr_file = fs::File::create(&stderr_log).expect("create shell.stderr.log");

    let mut cmd = Command::new(shell_bin);
    cmd.args(["--engine", "servo", "--mute-audio", "--no-restore"])
        .arg("--profile-dir")
        .arg(&profile_dir)
        .arg("--bus-socket")
        .arg(&sock_path)
        .arg("--bidi-port")
        .arg(bidi_port.to_string())
        .arg("--url")
        .arg(server.url("/init"));
    apply_muted_env(&mut cmd, &home_dir);
    cmd.stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let _shell_guard = ChildGuard::new(cmd.spawn().expect("spawn browser-shell"));

    // Wait for Bus socket + bootstrap token.
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if sock_path.exists()
            && token_path.is_file()
            && !fs::read_to_string(&token_path)
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !sock_path.exists() || !token_path.is_file() {
        let out = fs::read_to_string(&stdout_log).unwrap_or_default();
        let err = fs::read_to_string(&stderr_log).unwrap_or_default();
        panic!(
            "Bus socket or token not created (sock={}, exists={}, token={}, exists={})\nSTDOUT:\n{out}\nSTDERR:\n{err}",
            sock_path.display(),
            sock_path.exists(),
            token_path.display(),
            token_path.is_file(),
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        let tok_mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600, "Bus socket must be 0600");
        assert_eq!(tok_mode, 0o600, "bus.token must be 0600");
    }

    // 1. rust-browser-ctl `browser_status` + wait for Servo DevTools RDP server info.
    let mut status = Value::Null;
    let rdp_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < rdp_deadline {
        status = run_ctl(&ctl_bin, &sock_path, &token_path, "browser_status", None);
        let has_rdp = status
            .get("devtools_info")
            .and_then(|d| d.get("port"))
            .and_then(Value::as_u64)
            .is_some_and(|p| p > 0);
        if has_rdp && status.get("active_tab_id").and_then(Value::as_str).is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(status.get("engine").and_then(Value::as_str), Some("Servo"));
    let rdp_port = status
        .get("devtools_info")
        .and_then(|d| d.get("port"))
        .and_then(Value::as_u64)
        .expect("devtools_info.port > 0") as u16;
    assert!(rdp_port > 0);

    // 2. Verify Servo DevTools RDP server rejects unauthorized connections until DevTools drawer opens.
    //    (Full authorized Firefox RDP handshake is covered in `engines/servo-host/tests/pass2_integration.rs`.)
    {
        let rdp_addr: SocketAddr = ([127, 0, 0, 1], rdp_port).into();
        let mut rdp_stream = TcpStream::connect(rdp_addr).expect("connect Servo RDP TCP");
        rdp_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0u8; 64];
        let read_res = rdp_stream.read(&mut buf);
        match read_res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!(
                "expected Servo RDP port to deny connection while DevTools drawer is closed, got: {:?}",
                String::from_utf8_lossy(&buf[..n])
            ),
        }
    }

    // 3. rust-browser-mcp (`--mode standard` = 16 tools, `--mode compact` = 3 tools, pure stdout JSON-RPC 2.0).
    for (mode, expected_count) in [("standard", 16usize), ("compact", 3usize)] {
        let mut mcp_cmd = Command::new(&mcp_bin);
        mcp_cmd
            .arg("--bus-socket")
            .arg(&sock_path)
            .arg("--token-file")
            .arg(&token_path)
            .arg("--mode")
            .arg(mode)
            .env("RUST_LOG", "info")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut mcp_child = mcp_cmd.spawn().expect("spawn rust-browser-mcp");
        {
            let mut stdin = mcp_child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
            )
            .unwrap();
            let call_payload = if mode == "standard" {
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_status","arguments":{}}})
            } else {
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_inspect","arguments":{"kind":"status"}}})
            };
            writeln!(stdin, "{call_payload}").unwrap();
        }
        let output = mcp_child.wait_with_output().expect("wait mcp");
        assert!(output.status.success(), "mcp {mode} failed");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 mcp stdout");
        let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 3, "expected exactly 3 pure JSON-RPC lines, got:\n{stdout}");
        let init_v: Value = serde_json::from_str(lines[0]).expect("line 0 valid JSON-RPC");
        assert_eq!(init_v["jsonrpc"], "2.0");
        let list_v: Value = serde_json::from_str(lines[1]).expect("line 1 valid JSON-RPC");
        let tools = list_v["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), expected_count, "unexpected tool count for {mode}");
        let call_v: Value = serde_json::from_str(lines[2]).expect("line 2 valid JSON-RPC");
        assert!(call_v.get("result").is_some(), "expected MCP call result: {call_v}");
    }

    // 4. WebDriver BiDi WebSocket handshake & full roundtrip (auth required by default).
    {
        let bidi_addr: SocketAddr = ([127, 0, 0, 1], bidi_port).into();

        // Verify unauthenticated BiDi upgrade is rejected with 401 Unauthorized.
        {
            let mut unauth = TcpStream::connect(bidi_addr).expect("connect BiDi for unauth check");
            unauth
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set read timeout");
            let key = base64::engine::general_purpose::STANDARD.encode(Uuid::new_v4().as_bytes());
            let req = format!(
                "GET /session HTTP/1.1\r\n\
                 Host: {bidi_addr}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            );
            unauth.write_all(req.as_bytes()).expect("send unauth WS req");
            unauth.flush().expect("flush unauth WS req");
            let mut resp = [0u8; 512];
            let n = unauth.read(&mut resp).expect("read unauth WS resp");
            let head = String::from_utf8_lossy(&resp[..n]);
            assert!(
                head.lines().next().unwrap_or("").contains("401"),
                "expected 401 Unauthorized for unauthenticated BiDi upgrade, got:\n{head}"
            );
        }

        let bidi_token = fs::read_to_string(&token_path)
            .expect("read bus.token for BiDi auth")
            .trim()
            .to_owned();
        let mut ws = WsClient::connect(bidi_addr, &format!("/session?token={bidi_token}"));

        let st = ws.call(1, "session.status", json!({}));
        assert_eq!(st["ready"], true);

        let sess = ws.call(2, "session.new", json!({}));
        assert!(sess["sessionId"].as_str().is_some());

        let tree = ws.call(3, "browsingContext.getTree", json!({}));
        let ctx_id = tree["contexts"][0]["context"]
            .as_str()
            .expect("active BiDi browsing context")
            .to_owned();

        let nav_url = server.url("/bidi-page");
        let nav_res = ws.call(
            4,
            "browsingContext.navigate",
            json!({ "context": ctx_id, "url": nav_url, "wait": "complete" }),
        );
        assert!(nav_res["url"].as_str().unwrap_or("").contains("/bidi-page"));

        let eval_res = ws.call(
            5,
            "script.evaluate",
            json!({
                "expression": "document.title",
                "target": { "context": ctx_id },
                "awaitPromise": false
            }),
        );
        assert_eq!(
            eval_res["result"]["value"].as_str(),
            Some("BiDi Target Page"),
            "expected unwrapped BiDi remote string value: {eval_res}"
        );

        ws.call(
            6,
            "storage.setCookie",
            json!({
                "cookie": {
                    "name": "bidi_http_only",
                    "value": { "type": "string", "value": "secret_bidi_123" },
                    "domain": "127.0.0.1",
                    "path": "/",
                    "httpOnly": true,
                    "secure": false
                },
                "partition": { "context": ctx_id }
            }),
        );
        let cookies_res = ws.call(
            7,
            "storage.getCookies",
            json!({
                "filter": { "name": "bidi_http_only" },
                "partition": { "context": ctx_id }
            }),
        );
        let cookies = cookies_res["cookies"].as_array().expect("BiDi cookies array");
        assert!(
            cookies.iter().any(|c| {
                c["name"] == "bidi_http_only"
                    && c["value"]["value"] == "secret_bidi_123"
                    && c["httpOnly"] == true
            }),
            "expected httpOnly BiDi cookie in getCookies: {cookies_res}"
        );

        ws.call(8, "session.end", json!({}));
    }

    // 5. Ephemeral agent tab lifecycle + non-persistence verification.
    let eph_url = server.url("/ephemeral-agent-secret");
    let eph_tab = run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "tab_manage",
        Some(
            &json!({
                "op": "create",
                "url": eph_url,
                "ephemeral": true,
                "background": false
            })
            .to_string(),
        ),
    );
    assert!(eph_tab["tab_id"].as_str().is_some());

    let after_eph = run_ctl(&ctl_bin, &sock_path, &token_path, "browser_status", None);
    assert!(
        after_eph["agent"]["ephemeral_tab_count"].as_u64().unwrap_or(0) >= 1,
        "expected ephemeral_tab_count >= 1: {after_eph}"
    );
    assert!(
        after_eph["tabs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["container_id"].as_str().unwrap_or("").starts_with("ephemeral-agent-")),
        "expected ephemeral-agent-* container tab in status"
    );

    // Wait > 2s then create a normal persistent tab so `maybe_save_session(false)` flushes
    // `session.json` and `browser.sqlite` while the ephemeral tab is open.
    thread::sleep(Duration::from_millis(2200));
    let persist_url = server.url("/persisted-tab");
    let normal_tab = run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "tab_manage",
        Some(
            &json!({
                "op": "create",
                "url": persist_url,
                "ephemeral": false,
                "background": false
            })
            .to_string(),
        ),
    );
    let normal_tab_id = normal_tab["tab_id"].as_str().expect("normal tab_id");
    run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "wait_settled",
        Some(&json!({ "tab_id": normal_tab_id, "timeout_ms": 8000 }).to_string()),
    );
    thread::sleep(Duration::from_millis(2200));
    // Trigger one more `tab_manage` create/close so session save captures the settled normal tab.
    let helper_tab = run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "tab_manage",
        Some(&json!({ "op": "create", "url": server.url("/helper"), "ephemeral": false }).to_string()),
    );
    if let Some(hid) = helper_tab["tab_id"].as_str() {
        let _ = run_ctl(
            &ctl_bin,
            &sock_path,
            &token_path,
            "tab_manage",
            Some(&json!({ "op": "close", "tab_id": hid }).to_string()),
        );
    }

    let session_json_path = profile_dir.join("session.json");
    assert!(
        session_json_path.is_file(),
        "expected session.json to exist at {} (non-vacuous check)",
        session_json_path.display()
    );
    let session_raw = fs::read_to_string(&session_json_path).expect("read session.json");
    assert!(
        !session_raw.contains("ephemeral-agent-"),
        "ephemeral container leaked into session.json:\n{session_raw}"
    );
    assert!(
        !session_raw.contains("/ephemeral-agent-secret"),
        "ephemeral URL leaked into session.json:\n{session_raw}"
    );

    let sqlite_path = profile_dir.join("browser.sqlite");
    assert!(
        sqlite_path.is_file(),
        "expected browser.sqlite to exist at {} (non-vacuous check)",
        sqlite_path.display()
    );
    let conn = rusqlite::Connection::open(&sqlite_path).expect("open browser.sqlite");
    let hist_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM history WHERE url LIKE '%ephemeral-agent-secret%'",
            [],
            |r| r.get(0),
        )
        .expect("query history table");
    assert_eq!(hist_hits, 0, "ephemeral URL leaked into history table");

    let sess_hits: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE snapshot_json LIKE '%ephemeral-agent-%' OR snapshot_json LIKE '%ephemeral-agent-secret%'",
            [],
            |r| r.get(0),
        )
        .expect("query sessions table");
    assert_eq!(sess_hits, 0, "ephemeral tab leaked into sessions table");

    // Close ephemeral agent tabs cleanly and verify count drops to 0.
    let _ = run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "tab_manage",
        Some(&json!({ "op": "close_ephemeral_agent_tabs" }).to_string()),
    );
    let after_close = run_ctl(&ctl_bin, &sock_path, &token_path, "browser_status", None);
    assert_eq!(
        after_close["agent"]["ephemeral_tab_count"].as_u64(),
        Some(0),
        "expected ephemeral_tab_count == 0 after close_ephemeral_agent_tabs: {after_close}"
    );
}

fn ensure_engine_host_bin() {
    let shell_bin = Path::new(env!("CARGO_BIN_EXE_browser-shell"));
    let bin_dir = shell_bin.parent().expect("browser-shell bin dir");
    let engine_host_bin = bin_dir.join("engine-host");
    if !engine_host_bin.is_file() {
        let is_release = bin_dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == "release");
        let mut build = Command::new("cargo");
        build
            .current_dir(workspace_root())
            .args(["build", "-p", "engine-host"]);
        if is_release {
            build.arg("--release");
        }
        let st = build.status().expect("build engine-host");
        assert!(st.success(), "cargo build -p engine-host failed");
    }
}

#[test]
fn browser_shell_mcp_stdio_stdout_is_pure_json_rpc() {
    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for GPUI --mcp-stdio E2E"
        );
        return;
    }
    let tmp = TempDirGuard::new("rb-mcp-stdio");
    let home_dir = tmp.path().join("home");
    let profile_dir = tmp.path().join("profile");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&profile_dir).unwrap();

    // Ensure `engine-host` test-renderer binary exists alongside `browser-shell`.
    ensure_engine_host_bin();
    let shell_bin = Path::new(env!("CARGO_BIN_EXE_browser-shell"));

    let mut cmd = Command::new(shell_bin);
    cmd.args(["--engine", "test-renderer", "--mute-audio", "--no-restore"])
        .arg("--profile-dir")
        .arg(&profile_dir)
        .arg("--mcp-stdio")
        .env("RUST_LOG", "info");
    apply_muted_env(&mut cmd, &home_dir);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn browser-shell --mcp-stdio");
    {
        let mut stdin = child.stdin.take().expect("mcp-stdio stdin");
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"browser_status","arguments":{}}})
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let output = child
        .wait_with_output()
        .expect("wait for browser-shell --mcp-stdio exit");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout from --mcp-stdio");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr from --mcp-stdio");
    assert!(
        output.status.success(),
        "browser-shell --mcp-stdio failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        3,
        "expected exactly 3 pure JSON-RPC lines on stdout (zero child renderer / tracing pollution), got:\n{stdout}\nSTDERR:\n{stderr}"
    );
    for (idx, line) in lines.iter().enumerate() {
        let v: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("stdout line {idx} is not valid JSON-RPC 2.0 ({e}): {line:?}")
        });
        assert_eq!(v["jsonrpc"], "2.0", "line {idx} missing jsonrpc=2.0: {v}");
        assert!(v.get("result").is_some(), "line {idx} missing result: {v}");
    }
    assert_eq!(
        lines[1]
            .parse::<Value>()
            .unwrap()["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        16,
        "default --mcp-stdio mode must expose 16 Standard tools"
    );
}

#[test]
fn live_bus_screenshot_with_and_without_set_of_mark_does_not_crash() {
    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for live GPUI screenshot E2E"
        );
        return;
    }
    let tmp = TempDirGuard::new("rb-m3-shot");
    let home_dir = tmp.path().join("home");
    let profile_dir = tmp.path().join("profile");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&profile_dir).unwrap();

    ensure_engine_host_bin();
    let ctl_bin = resolve_agent_bin("rust-browser-ctl");
    let shell_bin = env!("CARGO_BIN_EXE_browser-shell");

    let sock_path = profile_dir.join("instrumentation.sock");
    let token_path = profile_dir.join("bus.token");
    let stdout_log = tmp.path().join("shell.stdout.log");
    let stderr_log = tmp.path().join("shell.stderr.log");
    let stdout_file = fs::File::create(&stdout_log).expect("create shell.stdout.log");
    let stderr_file = fs::File::create(&stderr_log).expect("create shell.stderr.log");

    let mut cmd = Command::new(shell_bin);
    cmd.args(["--engine", "test-renderer", "--mute-audio", "--no-restore"])
        .arg("--profile-dir")
        .arg(&profile_dir)
        .arg("--bus-socket")
        .arg(&sock_path)
        .arg("--token-file")
        .arg(&token_path);
    apply_muted_env(&mut cmd, &home_dir);
    cmd.stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let mut shell_guard = ChildGuard::new(cmd.spawn().expect("spawn browser-shell"));

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if sock_path.exists()
            && token_path.is_file()
            && !fs::read_to_string(&token_path)
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !sock_path.exists() || !token_path.is_file() {
        let out = fs::read_to_string(&stdout_log).unwrap_or_default();
        let err = fs::read_to_string(&stderr_log).unwrap_or_default();
        panic!(
            "Bus socket or token not created (sock={}, token={})\nSTDOUT:\n{out}\nSTDERR:\n{err}",
            sock_path.display(),
            token_path.display()
        );
    }

    // Wait for active tab readiness, then populate Set-of-Mark labels + AGENT ACTIVE via `snapshot`.
    let status = run_ctl(&ctl_bin, &sock_path, &token_path, "browser_status", None);
    let tab_id = status["active_tab_id"]
        .as_str()
        .expect("active_tab_id in browser_status")
        .to_owned();

    let snap = run_ctl(
        &ctl_bin,
        &sock_path,
        &token_path,
        "snapshot",
        Some(&json!({ "tab_id": tab_id, "include_dom": true, "include_ax": true }).to_string()),
    );
    assert!(snap.get("snapshot_id").is_some(), "expected snapshot result: {snap}");

    for set_of_mark in [true, false] {
        let shot = run_ctl(
            &ctl_bin,
            &sock_path,
            &token_path,
            "screenshot",
            Some(&json!({ "tab_id": tab_id, "set_of_mark": set_of_mark }).to_string()),
        );
        let b64 = shot["png_base64"]
            .as_str()
            .unwrap_or_else(|| panic!("expected string png_base64 (som={set_of_mark}): {shot}"));

        #[cfg(target_os = "macos")]
        {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap_or_else(|e| panic!("invalid base64 png (som={set_of_mark}): {e}"));
            assert!(
                bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
                "decoded screenshot lacks PNG magic header (som={set_of_mark}, len={})",
                bytes.len()
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = b64;
        }
    }

    // Verify shell stays alive after both screenshots (no deferred GPUI double_lease_panic / SIGABRT).
    if let Some(child) = shell_guard.child.as_mut() {
        assert!(
            child.try_wait().expect("poll browser-shell").is_none(),
            "browser-shell exited unexpectedly after screenshot"
        );
    }
    let after = run_ctl(&ctl_bin, &sock_path, &token_path, "browser_status", None);
    assert_eq!(after["active_tab_id"].as_str(), Some(tab_id.as_str()));
}
