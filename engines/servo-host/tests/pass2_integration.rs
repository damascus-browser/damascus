//! End-to-end Pass 2 out-of-process integration tests for `servo-host`:
//! 1. Firefox RDP TCP handshake (`DevtoolsStarted` -> `getRoot` -> `listTabs` -> `getTarget` -> `getWatcher`)
//!    + Element Picker (`SetElementPickerActive`, `PickElementAt`, click-navigation suppression).
//! 2. `CaptureSnapshot` across open Shadow DOM + cross-origin `<iframe>` (two `127.0.0.1` origins),
//!    `ActOnElementRef`, and incremental `diff` (`prev_snapshot_id` -> `is_diff == true`).
//! 3. `SetCookie` (`http_only: true`), `QueryStorage`, `document.cookie` isolation, and `DeleteCookies`.
//! 4. `AutofillFormDetected` + `FillCredential` secret/marker isolation + `WebAuthnRequested` / `ResolveWebAuthn`.

use browser_core::{
    AutofillFillPayload, CookieRecord, ElementAction, EngineKind, FormFieldKind, InputEvent,
    Modifiers, MouseButton, ResolvedTheme, SnapshotDiffOp, TabId, ViewportSize,
    WaitSettledOptions, WebAuthnCeremonyResponse, WebAuthnKind,
};
use browser_ipc::{
    EngineControlServer, EngineToShell, ShellToEngine, UserscriptPayload, UserscriptsBundle,
};
use serde_json::{Value, json};
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn wait_clean(&mut self) -> std::process::ExitStatus {
        let mut child = self.child.take().expect("child already consumed");
        child.wait().expect("wait on servo-host")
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

struct HttpResponseSpec {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

impl HttpResponseSpec {
    fn html(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: 404,
            content_type: "text/plain",
            body: b"not found".to_vec(),
        }
    }
}

struct TestHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> HttpResponseSpec + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test HTTP server");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking on listener");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let handler = handler.clone();
                        thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 8192];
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
                            let spec = handler(path);
                            let status_text = if spec.status == 200 { "OK" } else { "Not Found" };
                            let head = format!(
                                "HTTP/1.1 {} {status_text}\r\n\
                                 Content-Type: {}\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n",
                                spec.status,
                                spec.content_type,
                                spec.body.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&spec.body);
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

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct SpawnedServoHost {
    shell: browser_ipc::ShellControlChannel,
    child: ChildGuard,
}

fn spawn_servo_host_headless() -> SpawnedServoHost {
    let control_server = EngineControlServer::bind().expect("bind EngineControlServer");
    let bin = env!("CARGO_BIN_EXE_servo-host");
    let mut cmd = Command::new(bin);
    cmd.arg("--control-server")
        .arg(control_server.server_name())
        .arg("--headless")
        .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("RUST_BROWSER_MUTE_AUDIO", "1");

    if let Ok(out) = Command::new("pkg-config")
        .args(["--variable=pluginsdir", "gstreamer-1.0"])
        .output()
        && out.status.success()
    {
        let core_dir = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !core_dir.is_empty() {
            let existing = std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0").unwrap_or_default();
            let combined = if existing.is_empty() {
                core_dir
            } else {
                format!("{core_dir}:{existing}")
            };
            cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", combined);
        }
    }

    let child = ChildGuard::new(cmd.spawn().expect("spawn servo-host"));
    let shell = control_server.accept().expect("accept servo-host");

    let ready = shell.rx.recv().expect("recv EngineToShell::Ready");
    match ready {
        EngineToShell::Ready { engine, pid } => {
            assert_eq!(engine, EngineKind::Servo);
            assert_eq!(pid, child.pid());
        }
        other => panic!("expected Ready, got {other:?}"),
    }

    SpawnedServoHost { shell, child }
}

fn wait_for_event_collect<F>(
    shell: &browser_ipc::ShellControlChannel,
    timeout: Duration,
    sink: &mut Vec<EngineToShell>,
    mut pred: F,
) -> Option<EngineToShell>
where
    F: FnMut(&EngineToShell) -> bool,
{
    if let Some(pos) = sink.iter().position(&mut pred) {
        return Some(sink.remove(pos));
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(msg) => {
                if pred(&msg) {
                    return Some(msg);
                }
                sink.push(msg);
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    None
}

fn wait_for_event<F>(
    shell: &browser_ipc::ShellControlChannel,
    timeout: Duration,
    pred: F,
) -> Option<EngineToShell>
where
    F: FnMut(&EngineToShell) -> bool,
{
    let mut ignored = Vec::new();
    wait_for_event_collect(shell, timeout, &mut ignored, pred)
}

fn init_tab(host: &SpawnedServoHost, initial_url: &str) -> TabId {
    let tab_id = TabId::new();
    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id,
            container_id: browser_core::ContainerId::default_container(),
            viewport: ViewportSize::new(1024, 720, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: initial_url.to_owned(),
        })
        .expect("send Init");
    tab_id
}

fn wait_nav_complete(host: &SpawnedServoHost, tab_id: TabId, url_needle: &str) {
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(
                m,
                EngineToShell::NavigationChanged { tab_id: tid, nav }
                    if *tid == tab_id && nav.url.contains(url_needle) && !nav.is_loading
            )
        })
        .is_some(),
        "timed out waiting for nav complete containing '{url_needle}'"
    );
}

fn eval_js_collect(
    host: &SpawnedServoHost,
    request_id: u64,
    tab_id: TabId,
    script: &str,
    sink: &mut Vec<EngineToShell>,
) -> String {
    host.shell
        .tx
        .send(ShellToEngine::EvalJs {
            request_id,
            tab_id,
            script: script.to_owned(),
            await_promise: false,
        })
        .expect("send EvalJs");
    match wait_for_event_collect(&host.shell, Duration::from_secs(10), sink, |m| {
        matches!(
            m,
            EngineToShell::JsEvalResult { request_id: rid, tab_id: tid, .. }
                if *rid == request_id && *tid == tab_id
        )
    }) {
        Some(EngineToShell::JsEvalResult { value_json, .. }) => {
            value_json.expect("JsEvalResult Ok")
        }
        other => panic!("expected JsEvalResult for {request_id}, got {other:?}"),
    }
}

fn eval_js(host: &SpawnedServoHost, request_id: u64, tab_id: TabId, script: &str) -> String {
    let mut ignored = Vec::new();
    eval_js_collect(host, request_id, tab_id, script, &mut ignored)
}

fn shutdown_and_assert_clean(mut host: SpawnedServoHost) {
    host.shell
        .tx
        .send(ShellToEngine::Shutdown)
        .expect("send Shutdown");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(m, EngineToShell::ShutdownAck)
        })
        .is_some(),
        "expected ShutdownAck"
    );
    let status = host.child.wait_clean();
    assert!(status.success(), "servo-host exited with {status:?}");
}

fn encode_rdp_packet(value: &Value) -> Vec<u8> {
    let json_str = serde_json::to_string(value).expect("serialize RDP packet");
    let mut out = format!("{}:", json_str.len()).into_bytes();
    out.extend_from_slice(json_str.as_bytes());
    out
}

fn read_rdp_packet(reader: &mut BufReader<TcpStream>) -> Value {
    let mut len_buf = Vec::new();
    loop {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).expect("read RDP len byte");
        if b[0] == b':' {
            break;
        }
        assert!(b[0].is_ascii_digit(), "invalid RDP len byte");
        len_buf.push(b[0]);
    }
    let len: usize = std::str::from_utf8(&len_buf).unwrap().parse().unwrap();
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).expect("read RDP body");
    serde_json::from_slice(&body).expect("parse RDP JSON")
}

fn rdp_request(
    writer: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    to: &str,
    msg_type: &str,
) -> Value {
    let pkt = encode_rdp_packet(&json!({ "to": to, "type": msg_type }));
    writer.write_all(&pkt).expect("write RDP packet");
    writer.flush().expect("flush RDP packet");
    loop {
        let reply = read_rdp_packet(reader);
        if reply.get("from").and_then(Value::as_str) == Some(to) {
            return reply;
        }
    }
}

#[test]
fn pass2_devtools_rdp_and_element_picker() {
    let server = TestHttpServer::start(|path| match path {
        "/picker" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Picker Page</title>\
             <style>body{margin:0;padding:0}#target-btn{position:absolute;left:20px;top:20px;width:160px;height:44px;background:#2563eb;color:#fff}\
             #nav-link{position:absolute;left:20px;top:90px;width:160px;height:36px;display:block;background:#10b981}</style></head>\
             <body>\
             <button id='target-btn' class='pick-me primary' type='button'>Pick Me</button>\
             <a id='nav-link' href='/clicked'>Navigate Link</a>\
             </body></html>",
        ),
        "/clicked" => HttpResponseSpec::html("<!DOCTYPE html><html><head><title>Clicked</title></head><body>clicked</body></html>"),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let mut early_events = Vec::new();
    let tab_id = init_tab(&host, &server.url("/picker"));

    // 1. Verify DevtoolsStarted emits valid loopback port and enable RDP connections.
    let devtools_ev = wait_for_event_collect(&host.shell, Duration::from_secs(15), &mut early_events, |m| {
        matches!(m, EngineToShell::DevtoolsStarted { .. })
    })
    .expect("expected DevtoolsStarted");
    let rdp_port = match devtools_ev {
        EngineToShell::DevtoolsStarted { info } => {
            assert!(info.port > 0, "expected DevtoolsStarted port > 0");
            info.port
        }
        _ => unreachable!(),
    };
    host.shell
        .tx
        .send(ShellToEngine::EnableDevtools { enabled: true })
        .expect("EnableDevtools");

    let picker_nav_done = early_events.iter().any(|m| {
        matches!(
            m,
            EngineToShell::NavigationChanged { tab_id: tid, nav }
                if *tid == tab_id && nav.url.contains("/picker") && !nav.is_loading
        )
    });
    if !picker_nav_done {
        wait_nav_complete(&host, tab_id, "/picker");
    }

    // 2. Real Firefox RDP TCP handshake against servo-host port.
    {
        let addr: SocketAddr = ([127, 0, 0, 1], rdp_port).into();
        let stream = TcpStream::connect(addr).expect("connect RDP TCP");
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);

        let greeting = read_rdp_packet(&mut reader);
        assert_eq!(greeting["from"], "root");

        let root_reply = rdp_request(&mut writer, &mut reader, "root", "getRoot");
        assert!(root_reply.get("deviceActor").is_some());

        let tabs_reply = rdp_request(&mut writer, &mut reader, "root", "listTabs");
        let tab_actor = tabs_reply["tabs"][0]["actor"]
            .as_str()
            .expect("tab descriptor actor")
            .to_owned();

        let target_reply = rdp_request(&mut writer, &mut reader, &tab_actor, "getTarget");
        assert!(target_reply["frame"]["consoleActor"].as_str().is_some());

        let watcher_reply = rdp_request(&mut writer, &mut reader, &tab_actor, "getWatcher");
        assert!(watcher_reply["actor"].as_str().is_some());
    }

    // 3. Activate Element Picker, inspect #target-btn, and verify click navigation is suppressed.
    host.shell
        .tx
        .send(ShellToEngine::SetElementPickerActive {
            tab_id,
            active: true,
        })
        .expect("SetElementPickerActive(true)");

    host.shell
        .tx
        .send(ShellToEngine::PickElementAt {
            request_id: 77,
            tab_id,
            x: 80.0,
            y: 40.0,
        })
        .expect("PickElementAt");

    let picked_ev = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(
            m,
            EngineToShell::ElementPicked { request_id: Some(77), tab_id: tid, .. } if *tid == tab_id
        )
    })
    .expect("expected ElementPicked");

    match picked_ev {
        EngineToShell::ElementPicked {
            info: Some(info), ..
        } => {
            assert_eq!(info.tag, "button");
            assert_eq!(info.id.as_deref(), Some("target-btn"));
            assert!(info.classes.iter().any(|c| c == "pick-me"));
            assert!(!info.computed_styles.is_empty());
        }
        other => panic!("expected ElementPicked with Some(info), got {other:?}"),
    }

    // Click #nav-link while picker is active: navigation to /clicked MUST be suppressed.
    for down in [true, false] {
        let ev = if down {
            InputEvent::PointerDown {
                x: 80.0,
                y: 105.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            }
        } else {
            InputEvent::PointerUp {
                x: 80.0,
                y: 105.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            }
        };
        host.shell
            .tx
            .send(ShellToEngine::Input { tab_id, event: ev })
            .expect("send suppressed click");
    }
    let unexpected_nav = wait_for_event(&host.shell, Duration::from_millis(600), |m| {
        matches!(
            m,
            EngineToShell::NavigationChanged { tab_id: tid, nav }
                if *tid == tab_id && nav.url.contains("/clicked")
        )
    });
    assert!(
        unexpected_nav.is_none(),
        "click navigation must be suppressed while element picker is active"
    );

    host.shell
        .tx
        .send(ShellToEngine::SetElementPickerActive {
            tab_id,
            active: false,
        })
        .expect("SetElementPickerActive(false)");
    shutdown_and_assert_clean(host);
}

#[test]
fn pass2_snapshot_shadow_dom_cross_origin_iframe_act_and_diff() {
    let iframe_clicked = Arc::new(AtomicBool::new(false));
    let iframe_clicked_srv = Arc::clone(&iframe_clicked);

    let origin_c = TestHttpServer::start(|path| match path {
        "/deep" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Origin C Deep Frame</title></head>\
             <body><button id='deep-btn'>Depth2 Button</button></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });
    let deep_url = origin_c.url("/deep");

    let origin_b = TestHttpServer::start(move |path| match path {
        "/frame" => HttpResponseSpec::html(format!(
            "<!DOCTYPE html><html><head><title>Origin B Frame</title></head>\
             <body>\
               <button id='frame-btn' onclick=\"fetch('/frame-clicked'); document.title='FrameActed';\">CrossOrigin Button</button>\
               <iframe id='deep-frame' src='{deep_url}' style='width:240px;height:90px'></iframe>\
             </body></html>"
        )),
        "/frame-clicked" => {
            iframe_clicked_srv.store(true, Ordering::SeqCst);
            HttpResponseSpec::html("ok")
        }
        "/shadow-frame" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Shadow Iframe</title></head>\
             <body><button id='sf-btn'>ShadowIframe Button</button></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });
    let frame_url = origin_b.url("/frame");
    let shadow_frame_url = origin_b.url("/shadow-frame");

    let origin_a = TestHttpServer::start(move |path| match path {
        "/host" => HttpResponseSpec::html(format!(
            "<!DOCTYPE html><html><head><title>Origin A Host</title></head><body>\
             <button id='parent-1'>Parent One</button>\
             <button id='parent-2'>Parent Two</button>\
             <div id='shadow-host'></div>\
             <iframe id='xframe' src='{frame_url}' style='width:320px;height:180px;border:1px solid #888'></iframe>\
             <div id='mut-zone'></div>\
             <script>\
               const host = document.getElementById('shadow-host');\
               const sr = host.attachShadow({{ mode: 'open' }});\
               const btn = document.createElement('button');\
               btn.id = 'shadow-btn';\
               btn.textContent = 'Shadow Action';\
               btn.addEventListener('click', () => {{ window.__shadowClicked = true; btn.textContent = 'Shadow Clicked'; }});\
               sr.appendChild(btn);\
               const sf = document.createElement('iframe');\
               sf.id = 'shadow-iframe';\
               sf.src = '{shadow_frame_url}';\
               sf.style.width = '240px';\
               sf.style.height = '80px';\
               sr.appendChild(sf);\
             </script>\
             </body></html>"
        )),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let tab_id = init_tab(&host, &origin_a.url("/host"));
    wait_nav_complete(&host, tab_id, "/host");

    // Poll briefly until light-DOM, cross-origin iframe, depth-2 nested iframe, and shadow iframe register.
    let snap_deadline = Instant::now() + Duration::from_secs(6);
    let mut seq = 10u64;
    let snap1 = loop {
        seq += 1;
        let rid = seq;
        host.shell
            .tx
            .send(ShellToEngine::CaptureSnapshot {
                request_id: rid,
                tab_id,
                include_dom: true,
                include_ax: true,
                prev_snapshot_id: None,
            })
            .expect("CaptureSnapshot 1");

        let snap = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::SnapshotCaptured { request_id, .. } if *request_id == rid)
        }) {
            Some(EngineToShell::SnapshotCaptured { snapshot, .. }) => snapshot,
            other => panic!("expected SnapshotCaptured {rid}, got {other:?}"),
        };

        let has_shadow = snap
            .refs
            .iter()
            .any(|r| r.in_shadow_dom && r.name.contains("Shadow Action"));
        let has_xframe = snap
            .refs
            .iter()
            .any(|r| r.frame_path.len() == 1 && r.name.contains("CrossOrigin Button"));
        let has_deep = snap
            .refs
            .iter()
            .any(|r| r.frame_path.len() == 2 && r.name.contains("Depth2 Button"));
        let has_shadow_iframe = snap
            .refs
            .iter()
            .any(|r| !r.frame_path.is_empty() && r.name.contains("ShadowIframe Button"));

        if (has_shadow && has_xframe && has_deep && has_shadow_iframe)
            || Instant::now() >= snap_deadline
        {
            break snap;
        }
        thread::sleep(Duration::from_millis(100));
    };

    assert!(!snap1.is_diff);
    let shadow_ref = snap1
        .refs
        .iter()
        .find(|r| r.in_shadow_dom && r.name.contains("Shadow Action"))
        .unwrap_or_else(|| panic!("expected open Shadow DOM ref in {:?}", snap1.refs))
        .clone();

    let iframe_ref = snap1
        .refs
        .iter()
        .find(|r| r.frame_path.len() == 1 && r.name.contains("CrossOrigin Button"))
        .unwrap_or_else(|| panic!("expected cross-origin iframe ref in {:?}", snap1.refs))
        .clone();
    assert_eq!(iframe_ref.tag, "button");
    assert_ne!(
        iframe_ref.ref_id, "e1",
        "child iframe ref must be remapped past preceding parent elements: {iframe_ref:?}"
    );

    let deep_ref = snap1
        .refs
        .iter()
        .find(|r| r.frame_path.len() == 2 && r.name.contains("Depth2 Button"))
        .unwrap_or_else(|| panic!("expected depth-2 nested cross-origin iframe ref in {:?}", snap1.refs))
        .clone();
    let shadow_iframe_ref = snap1
        .refs
        .iter()
        .find(|r| !r.frame_path.is_empty() && r.name.contains("ShadowIframe Button"))
        .unwrap_or_else(|| panic!("expected shadow-DOM iframe ref in {:?}", snap1.refs))
        .clone();
    assert_ne!(
        iframe_ref.frame_path, shadow_iframe_ref.frame_path,
        "distinct sibling iframes (light vs shadow DOM) must carry distinct frame_paths"
    );
    assert_eq!(deep_ref.frame_path[0], iframe_ref.frame_path[0]);

    // Dispatch ActOnElementRef(Click) on the remapped cross-origin <iframe> [eN] ref.
    host.shell
        .tx
        .send(ShellToEngine::ActOnElementRef {
            request_id: 2,
            tab_id,
            ref_id: iframe_ref.ref_id.clone(),
            frame_path: iframe_ref.frame_path.clone(),
            action: ElementAction::Click,
        })
        .expect("ActOnElementRef on cross-origin iframe button");
    let iframe_act_res = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::ElementActionResult { request_id: 2, .. })
    });
    assert!(
        matches!(iframe_act_res, Some(EngineToShell::ElementActionResult { ok: true, .. })),
        "expected ElementActionResult ok=true on cross-origin iframe ref, got {iframe_act_res:?}"
    );
    let click_deadline = Instant::now() + Duration::from_secs(3);
    while !iframe_clicked.load(Ordering::SeqCst) && Instant::now() < click_deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        iframe_clicked.load(Ordering::SeqCst),
        "expected cross-origin child iframe button to receive ActOnElementRef(Click)"
    );

    // Dispatch ActOnElementRef(Click) on the Shadow DOM [eN] ref.
    host.shell
        .tx
        .send(ShellToEngine::ActOnElementRef {
            request_id: 3,
            tab_id,
            ref_id: shadow_ref.ref_id.clone(),
            frame_path: shadow_ref.frame_path.clone(),
            action: ElementAction::Click,
        })
        .expect("ActOnElementRef on shadow button");
    let act_res = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::ElementActionResult { request_id: 3, .. })
    });
    assert!(
        matches!(act_res, Some(EngineToShell::ElementActionResult { ok: true, .. })),
        "expected ElementActionResult ok=true, got {act_res:?}"
    );
    let clicked = eval_js(&host, 4, tab_id, "Boolean(window.__shadowClicked)");
    assert_eq!(clicked, "true");

    // Mutate DOM and capture incremental diff using `prev_snapshot_id`.
    let _ = eval_js(
        &host,
        5,
        tab_id,
        "(() => { const b = document.createElement('button'); b.textContent = 'Added Dynamic'; document.getElementById('mut-zone').appendChild(b); return true; })()",
    );
    host.shell
        .tx
        .send(ShellToEngine::CaptureSnapshot {
            request_id: 6,
            tab_id,
            include_dom: true,
            include_ax: true,
            prev_snapshot_id: Some(snap1.snapshot_id),
        })
        .expect("CaptureSnapshot diff");

    let snap2 = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::SnapshotCaptured { request_id: 6, .. })
    }) {
        Some(EngineToShell::SnapshotCaptured { snapshot, .. }) => snapshot,
        other => panic!("expected SnapshotCaptured 6, got {other:?}"),
    };
    assert!(snap2.is_diff, "expected is_diff == true on incremental snapshot");
    assert!(
        snap2
            .diff_ops
            .iter()
            .any(|op| matches!(op, SnapshotDiffOp::Added { .. } | SnapshotDiffOp::Changed { .. })),
        "expected non-empty Added/Changed diff_ops, got {:?}",
        snap2.diff_ops
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn pass2_cookies_http_only_query_storage_and_delete() {
    let server = TestHttpServer::start(|path| match path {
        "/storage" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Storage Test</title></head><body>\
             <script>\
               localStorage.setItem('ls_key', 'ls_val');\
               sessionStorage.setItem('ss_key', 'ss_val');\
               document.cookie = 'js_visible=ok; path=/';\
             </script></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let origin_url = server.url("/storage");
    let tab_id = init_tab(&host, &origin_url);
    wait_nav_complete(&host, tab_id, "/storage");

    // 1. Set an HttpOnly cookie via ShellToEngine::SetCookie.
    host.shell
        .tx
        .send(ShellToEngine::SetCookie {
            request_id: 10,
            tab_id,
            url: origin_url.clone(),
            cookie: CookieRecord {
                name: "sid_http_only".to_owned(),
                value: "secret_session_42".to_owned(),
                domain: "127.0.0.1".to_owned(),
                path: "/".to_owned(),
                http_only: true,
                secure: false,
                same_site: Some("Lax".to_owned()),
                expires_epoch_secs: None,
            },
        })
        .expect("SetCookie");
    let set_res = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::CookieOpResult { request_id: 10, .. })
    });
    assert!(
        matches!(set_res, Some(EngineToShell::CookieOpResult { ok: true, .. })),
        "expected CookieOpResult ok=true, got {set_res:?}"
    );

    // 2. Page JS document.cookie must NOT see the HttpOnly cookie.
    let js_cookie = eval_js(&host, 11, tab_id, "document.cookie");
    assert!(!js_cookie.contains("sid_http_only"), "HttpOnly cookie leaked to JS: {js_cookie}");
    assert!(js_cookie.contains("js_visible=ok"));

    // 3. QueryStorage must return both cookies + localStorage + sessionStorage.
    host.shell
        .tx
        .send(ShellToEngine::QueryStorage {
            request_id: 12,
            tab_id,
        })
        .expect("QueryStorage");
    let st1 = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::StorageQueried { request_id: 12, .. })
    }) {
        Some(EngineToShell::StorageQueried { storage, .. }) => storage,
        other => panic!("expected StorageQueried 12, got {other:?}"),
    };
    assert!(
        st1.cookies
            .iter()
            .any(|c| c.name == "sid_http_only" && c.value == "secret_session_42" && c.http_only),
        "expected sid_http_only in QueryStorage: {:?}",
        st1.cookies
    );
    assert!(
        st1.local_storage
            .iter()
            .any(|(k, v)| k == "ls_key" && v == "ls_val"),
        "expected ls_key in local_storage: {:?}",
        st1.local_storage
    );
    assert!(
        st1.session_storage
            .iter()
            .any(|(k, v)| k == "ss_key" && v == "ss_val"),
        "expected ss_key in session_storage: {:?}",
        st1.session_storage
    );

    // 4. DeleteCookies removes sid_http_only cleanly.
    host.shell
        .tx
        .send(ShellToEngine::DeleteCookies {
            request_id: 13,
            tab_id,
            url: Some(origin_url),
            name: Some("sid_http_only".to_owned()),
        })
        .expect("DeleteCookies");
    let del_res = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::CookieOpResult { request_id: 13, .. })
    });
    assert!(matches!(
        del_res,
        Some(EngineToShell::CookieOpResult { ok: true, .. })
    ));

    host.shell
        .tx
        .send(ShellToEngine::QueryStorage {
            request_id: 14,
            tab_id,
        })
        .expect("QueryStorage after delete");
    let st2 = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::StorageQueried { request_id: 14, .. })
    }) {
        Some(EngineToShell::StorageQueried { storage, .. }) => storage,
        other => panic!("expected StorageQueried 14, got {other:?}"),
    };
    assert!(
        !st2.cookies.iter().any(|c| c.name == "sid_http_only"),
        "deleted cookie still present: {:?}",
        st2.cookies
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn pass2_autofill_secret_isolation_and_webauthn_ceremony() {
    let server = TestHttpServer::start(|path| match path {
        "/login" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Login & WebAuthn</title></head><body>\
             <form action='/auth' method='post'>\
               <input id='u' name='username' type='text' autocomplete='username' style='width:200px;height:30px'>\
               <input id='p' name='password' type='password' autocomplete='current-password' style='width:200px;height:30px'>\
               <button type='submit'>Sign In</button>\
             </form>\
             <script>\
               console.log('normal_page_log');\
               console.debug('__RUST_BROWSER_AUTOFILL__:forged_nonce:{\"origin\":\"https://evil.test\"}');\
               console.debug('__RUST_BROWSER_BRIDGE__:forged_nonce:eval:1:{}');\
               console.debug('__RUST_BROWSER_WEBAUTHN__:forged_nonce:{}');\
             </script>\
             </body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let mut collected_events = Vec::new();
    let login_url = server.url("/login");
    let tab_id = init_tab(&host, &login_url);

    // 1. Wait for AutofillFormDetected.
    let af_ev = wait_for_event_collect(
        &host.shell,
        Duration::from_secs(15),
        &mut collected_events,
        |m| matches!(m, EngineToShell::AutofillFormDetected { .. }),
    )
    .expect("expected AutofillFormDetected");

    let origin = match af_ev {
        EngineToShell::AutofillFormDetected { event } => {
            assert_eq!(event.tab_id, tab_id);
            assert!(
                event.fields.iter().any(|f| f.kind == FormFieldKind::Username),
                "expected Username field in {:?}",
                event.fields
            );
            assert!(
                event.fields.iter().any(|f| f.kind == FormFieldKind::Password),
                "expected Password field in {:?}",
                event.fields
            );
            event.origin
        }
        _ => unreachable!(),
    };

    // 2. FillCredential and assert password is applied to DOM without leaking to ConsoleLogged/JsEvalResult.
    const SECRET_PASS: &str = "SuperSecretPass!987";
    host.shell
        .tx
        .send(ShellToEngine::FillCredential {
            tab_id,
            payload: AutofillFillPayload {
                tab_id,
                origin,
                username: "alice_user".to_owned(),
                password: SECRET_PASS.to_owned(),
                totp_code: None,
                submit: false,
            },
        })
        .expect("FillCredential");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut filled_ok = false;
    let mut seq = 20u64;
    while Instant::now() < deadline {
        seq += 1;
        let res = eval_js_collect(
            &host,
            seq,
            tab_id,
            "document.getElementById('u').value === 'alice_user' && document.getElementById('p').value === 'SuperSecretPass!987'",
            &mut collected_events,
        );
        assert!(
            !res.contains(SECRET_PASS),
            "secret password leaked into JsEvalResult: {res}"
        );
        if res == "true" {
            filled_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(filled_ok, "expected FillCredential to populate #u and #p");

    // Verify CaptureSnapshot masks <input type="password"> values after FillCredential.
    host.shell
        .tx
        .send(ShellToEngine::CaptureSnapshot {
            request_id: 90,
            tab_id,
            include_dom: true,
            include_ax: true,
            prev_snapshot_id: None,
        })
        .expect("CaptureSnapshot password masking check");
    let af_snap = match wait_for_event_collect(
        &host.shell,
        Duration::from_secs(10),
        &mut collected_events,
        |m| matches!(m, EngineToShell::SnapshotCaptured { request_id: 90, .. }),
    ) {
        Some(EngineToShell::SnapshotCaptured { snapshot, .. }) => snapshot,
        other => panic!("expected SnapshotCaptured 90, got {other:?}"),
    };
    let snap_serialized = serde_json::to_string(&af_snap).expect("serialize SnapshotCaptured");
    assert!(
        !snap_serialized.contains(SECRET_PASS),
        "secret password leaked into CaptureSnapshot: {snap_serialized}"
    );
    let input_refs: Vec<_> = af_snap
        .refs
        .iter()
        .filter(|r| r.tag == "input")
        .collect();
    assert!(
        input_refs.len() >= 2,
        "expected >= 2 input refs (#u and #p) in {:?}",
        af_snap.refs
    );
    for r in &input_refs {
        assert_ne!(
            r.value.as_deref(),
            Some(SECRET_PASS),
            "password input value must be masked in CaptureSnapshot: {r:?}"
        );
    }

    // 3. Trigger WebAuthn navigator.credentials.create and resolve it via ResolveWebAuthn.
    let _ = eval_js_collect(
        &host,
        100,
        tab_id,
        "(() => {\
            navigator.credentials.create({\
                publicKey: {\
                    challenge: new Uint8Array([1, 2, 3, 4]),\
                    rp: { name: 'TestRP', id: '127.0.0.1' },\
                    user: { id: new Uint8Array([9, 8]), name: 'alice', displayName: 'Alice' },\
                    pubKeyCredParams: [{ type: 'public-key', alg: -7 }]\
                }\
            }).then((cred) => { window.__webauthnResolvedId = cred.id; });\
            return true;\
        })()",
        &mut collected_events,
    );

    let wa_req = match wait_for_event_collect(
        &host.shell,
        Duration::from_secs(10),
        &mut collected_events,
        |m| matches!(m, EngineToShell::WebAuthnRequested { .. }),
    ) {
        Some(EngineToShell::WebAuthnRequested { request }) => request,
        other => panic!("expected WebAuthnRequested, got {other:?}"),
    };
    assert_eq!(wa_req.kind, WebAuthnKind::Create);
    assert_eq!(wa_req.rp_id, "127.0.0.1");

    let cred_json = json!({
        "id": "cred-pass2-xyz",
        "rawId": "Y3JlZC1wYXNzMi14eXo",
        "type": "public-key",
        "response": {
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
            "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVk"
        }
    })
    .to_string();

    host.shell
        .tx
        .send(ShellToEngine::ResolveWebAuthn {
            response: WebAuthnCeremonyResponse {
                request_id: wa_req.request_id,
                credential_json: Ok(cred_json),
            },
        })
        .expect("ResolveWebAuthn");

    let wa_deadline = Instant::now() + Duration::from_secs(5);
    let mut wa_id = String::new();
    while Instant::now() < wa_deadline {
        seq += 1;
        wa_id = eval_js_collect(
            &host,
            seq,
            tab_id,
            "window.__webauthnResolvedId || ''",
            &mut collected_events,
        );
        if wa_id == "\"cred-pass2-xyz\"" {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(wa_id, "\"cred-pass2-xyz\"", "WebAuthn promise did not resolve");

    // 4. Drain any remaining events and verify ConsoleLogged invariants.
    thread::sleep(Duration::from_millis(150));
    while let Ok(ev) = host.shell.rx.try_recv() {
        collected_events.push(ev);
    }
    let console_msgs: Vec<String> = collected_events
        .iter()
        .filter_map(|ev| match ev {
            EngineToShell::ConsoleLogged { entry } => Some(entry.message.clone()),
            _ => None,
        })
        .collect();

    assert!(
        console_msgs.iter().any(|m| m.contains("normal_page_log")),
        "expected normal_page_log in ConsoleLogged: {console_msgs:?}"
    );
    for msg in &console_msgs {
        assert!(
            !msg.contains(SECRET_PASS),
            "password leaked into ConsoleLogged: {msg}"
        );
        assert!(
            !msg.contains("__RUST_BROWSER_AUTOFILL__:")
                && !msg.contains("__RUST_BROWSER_BRIDGE__:")
                && !msg.contains("__RUST_BROWSER_WEBAUTHN__:"),
            "internal bridge marker leaked into ConsoleLogged: {msg}"
        );
    }

    shutdown_and_assert_clean(host);
}

#[test]
fn pass2_wait_settled_and_thenable_hijack_resistance() {
    let server = TestHttpServer::start(|path| match path {
        "/initial" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Initial</title></head><body>ok</body></html>",
        ),
        "/settle-page" => {
            thread::sleep(Duration::from_millis(250));
            HttpResponseSpec::html(
                "<!DOCTYPE html><html><head><title>Settle Page</title></head><body>\
                 <div id='status'>nav-loaded</div>\
                 <script>window.__navLoaded = true;</script>\
                 </body></html>",
            )
        }
        "/slow.json" => {
            thread::sleep(Duration::from_millis(350));
            HttpResponseSpec {
                status: 200,
                content_type: "application/json",
                body: b"{\"settled\":true}".to_vec(),
            }
        }
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let tab_id = init_tab(&host, &server.url("/initial"));
    wait_nav_complete(&host, tab_id, "/initial");

    // 1a. Async navigation: Navigate to delayed /settle-page and WaitSettled immediately.
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id,
            url: server.url("/settle-page"),
        })
        .expect("send Navigate");
    host.shell
        .tx
        .send(ShellToEngine::WaitSettled {
            request_id: 10,
            tab_id,
            options: WaitSettledOptions {
                timeout_ms: 8000,
                network_idle_ms: 100,
                dom_quiet_ms: 50,
                max_inflight: 0,
            },
        })
        .expect("send WaitSettled 10");

    let nav_settled = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::SettledResult { request_id: 10, .. })
    }) {
        Some(EngineToShell::SettledResult { settled, .. }) => settled,
        other => panic!("expected SettledResult 10, got {other:?}"),
    };
    assert!(nav_settled, "WaitSettled 10 failed on async navigation");
    assert_eq!(eval_js(&host, 11, tab_id, "Boolean(window.__navLoaded)"), "true");

    // 1b. Async fetch(): lazy network hooks are now attached on this document; dispatch fetch('/slow.json') and WaitSettled.
    let _ = eval_js(
        &host,
        13,
        tab_id,
        "(() => { fetch('/slow.json').then(r => r.json()).then(d => { window.__slowDone = Boolean(d.settled); document.getElementById('status').textContent = 'settled'; }); return true; })()",
    );
    host.shell
        .tx
        .send(ShellToEngine::WaitSettled {
            request_id: 14,
            tab_id,
            options: WaitSettledOptions {
                timeout_ms: 8000,
                network_idle_ms: 150,
                dom_quiet_ms: 50,
                max_inflight: 0,
            },
        })
        .expect("send WaitSettled 14");

    let fetch_settled = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::SettledResult { request_id: 14, .. })
    }) {
        Some(EngineToShell::SettledResult { settled, .. }) => settled,
        other => panic!("expected SettledResult 14, got {other:?}"),
    };
    assert!(fetch_settled, "WaitSettled 14 failed on async fetch");
    let slow_done = eval_js(&host, 15, tab_id, "Boolean(window.__slowDone)");
    assert_eq!(slow_done, "true", "expected async fetch to settle before WaitSettled completed");

    // 2. EvalJs { await_promise: true } resistance to Object.prototype.then hijack.
    host.shell
        .tx
        .send(ShellToEngine::EvalJs {
            request_id: 12,
            tab_id,
            script: "(() => {\
                Object.defineProperty(Object.prototype, 'then', {\
                    configurable: true,\
                    get() { throw new Error('thenable-hijack'); }\
                });\
                return { normalObject: 123 };\
            })()"
                .to_owned(),
            await_promise: true,
        })
        .expect("send EvalJs await_promise=true with Object.prototype.then");

    let hijack_res = match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::JsEvalResult { request_id: 12, .. })
    }) {
        Some(EngineToShell::JsEvalResult { value_json, .. }) => {
            value_json.expect("Object.prototype.then must not hijack await_promise=true")
        }
        other => panic!("expected JsEvalResult 12, got {other:?}"),
    };
    let parsed: Value = serde_json::from_str(&hijack_res).expect("parse normalObject JSON");
    assert_eq!(parsed["normalObject"], 123);

    shutdown_and_assert_clean(host);
}

#[test]
fn pass6_isolated_spidermonkey_compartment_userscript_gm_ipc_and_adversarial_page() {
    // Adversarial page that aggressively pollutes JS intrinsics before userscripts run and
    // scans `window` / `globalThis` for any leaked GM_* or host-dispatcher globals.
    let server = TestHttpServer::start(|path| match path {
        "/adversarial" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Adversarial Page</title>\
             <script>\
               window.__origStringify = JSON.stringify;\
               Object.prototype.polluted = 'pwned';\
               Promise.prototype.then = function() { throw new Error('page-promise-hijack'); };\
               window.Promise = function() { throw new Error('page-promise-ctor-hijack'); };\
               window.structuredClone = function() { return 'HIJACKED'; };\
               window.JSON = { stringify: () => 'HIJACKED', parse: () => 'HIJACKED' };\
             </script>\
             </head><body><div id='app'>hello</div></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let page_url = server.url("/adversarial");
    let tab_id = init_tab(&host, &page_url);
    wait_nav_complete(&host, tab_id, "/adversarial");

    // Emit an isolated userscript factory matching `userscript_engine::build_isolated_world_bundle`.
    let userscript_source = r#"/* rust-browser isolated userscript world: isolated-e2e */
(function(__rbHostDispatch, __rbSessionNonce) {
  'use strict';
  const __hasOwn = Object.prototype.hasOwnProperty;
  const __clone = (v) => JSON.parse(JSON.stringify(v));
  const __scriptId = "isolated-e2e";
  const __kv = Object.assign(Object.create(null), { "seed_key": "hello-isolated" });
  const __ipc = (payload) => __rbHostDispatch(__scriptId, __rbSessionNonce, payload);
  const GM_getValue = (key, defVal) => (__hasOwn.call(__kv, key) ? __clone(__kv[key]) : defVal);
  const GM_setValue = (key, value) => {
    __kv[String(key)] = __clone(value);
    return __ipc({ op: 'set_value', key: String(key), value });
  };
  const GM_addStyle = (css) => __ipc({ op: 'add_style', css: String(css) });
  const GM_xmlhttpRequest = (details) => __ipc({
    op: 'xml_http_request',
    page_origin: location.origin,
    request: details
  });

  // 1. Verify isolated compartment has its own pristine Object.prototype & Promise (not polluted by page!)
  const protoIsolated = (Object.prototype.polluted === undefined) && (({}).polluted === undefined);
  document.body.setAttribute('data-proto-isolated', String(protoIsolated));
  document.body.setAttribute('data-gm-get', String(GM_getValue('seed_key', 'missing')));

  // 2. Exercise GM_setValue, GM_addStyle, and GM_xmlhttpRequest end-to-end via native IPC bridge.
  GM_setValue('updated_key', 'from-compartment').then(() => {
    document.body.setAttribute('data-gm-set-done', 'true');
  });
  GM_addStyle('body { color: rgb(12, 34, 56); }').then(() => {
    document.body.setAttribute('data-gm-style-done', 'true');
  });
  GM_xmlhttpRequest({
    method: 'GET',
    url: 'https://api.example/data',
    onload: (resp) => {
      document.body.setAttribute('data-gm-xhr', String(resp.responseText || ''));
    },
  });
})"#;

    host.shell
        .tx
        .send(ShellToEngine::SetUserscripts(UserscriptsBundle {
            tab_id,
            scripts: vec![UserscriptPayload {
                script_id: "isolated-e2e".to_owned(),
                name: "Isolated E2E".to_owned(),
                run_at: "document-start".to_owned(),
                inject_into: "content".to_owned(),
                no_frames: true,
                source_js: userscript_source.to_owned(),
            }],
        }))
        .expect("send SetUserscripts");

    // Act as the trusted shell GmBridge responder: verify all 3 outbound GM IPC ops arrive
    // with the authentic `script_id` and reply cleanly over `ShellToEngine::UserscriptGmResponse`.
    let mut seen_ops = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(12);
    while seen_ops.len() < 3 && Instant::now() < deadline {
        if let Some(EngineToShell::UserscriptGmRequest {
            request_id,
            tab_id: req_tab,
            script_id,
            op,
            payload_json,
        }) = wait_for_event(&host.shell, Duration::from_secs(4), |m| {
            matches!(m, EngineToShell::UserscriptGmRequest { .. })
        }) {
            assert_eq!(req_tab, tab_id);
            assert_eq!(script_id, "isolated-e2e");
            let payload: Value = serde_json::from_str(&payload_json).expect("valid payload_json");
            let result_json = match op.as_str() {
                "set_value" => {
                    assert_eq!(payload["key"], "updated_key");
                    assert_eq!(payload["value"], "from-compartment");
                    json!({ "kind": "bool", "ok": true }).to_string()
                }
                "add_style" => {
                    let css = payload["css"].as_str().expect("css string");
                    assert!(css.contains("rgb(12, 34, 56)"));
                    json!({ "kind": "style_injected", "css": css }).to_string()
                }
                "xml_http_request" => {
                    assert_eq!(payload["request"]["url"], "https://api.example/data");
                    json!({
                        "kind": "xhr",
                        "status": 200,
                        "final_url": "https://api.example/data",
                        "response_headers": { "content-type": "text/plain" },
                        "response_text": "secret-api-42"
                    })
                    .to_string()
                }
                other => panic!("unexpected GM op: {other}"),
            };
            seen_ops.push(op);
            host.shell
                .tx
                .send(ShellToEngine::UserscriptGmResponse {
                    request_id,
                    tab_id,
                    ok: true,
                    result_json,
                    error: None,
                })
                .expect("send UserscriptGmResponse");
        }
    }
    assert!(seen_ops.iter().any(|o| o == "set_value"), "missing set_value in {seen_ops:?}");
    assert!(seen_ops.iter().any(|o| o == "add_style"), "missing add_style in {seen_ops:?}");
    assert!(
        seen_ops.iter().any(|o| o == "xml_http_request"),
        "missing xml_http_request in {seen_ops:?}"
    );

    // Poll until all isolated-compartment GM_* Promise callbacks and injected <style> settle.
    let settle_deadline = Instant::now() + Duration::from_secs(8);
    let mut seq = 60u64;
    let mut final_probe = String::new();
    while Instant::now() < settle_deadline {
        seq += 1;
        final_probe = eval_js(
            &host,
            seq,
            tab_id,
            "(() => {\
               const leaked = Reflect.ownKeys(globalThis)\
                 .map(String)\
                 .filter((k) => k.startsWith('GM') || k.includes('__rb') || k.includes('Userscript') || k.includes('HostDispatch'));\
               const styles = Array.from(document.querySelectorAll('style[data-rb-userscript-style]')).map((s) => s.textContent).join('|');\
               return window.__origStringify({\
                 protoIsolated: document.body.getAttribute('data-proto-isolated'),\
                 gmGet: document.body.getAttribute('data-gm-get'),\
                 gmSetDone: document.body.getAttribute('data-gm-set-done'),\
                 gmStyleDone: document.body.getAttribute('data-gm-style-done'),\
                 gmXhr: document.body.getAttribute('data-gm-xhr'),\
                 styles,\
                 leaked,\
                 pagePolluted: Object.prototype.polluted\
               });\
             })()",
        );
        if final_probe.contains("secret-api-42")
            && final_probe.contains("rgb(12, 34, 56)")
            && final_probe.contains("\"gmSetDone\":\"true\"")
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // `eval_js` returns a JSON-encoded string when JS returns a string; unwrap once.
    let probe_str: String = serde_json::from_str(&final_probe).unwrap_or(final_probe.clone());
    let probe: Value = serde_json::from_str(&probe_str)
        .unwrap_or_else(|e| panic!("failed to parse probe JSON ({e}): {probe_str}"));
    assert_eq!(probe["protoIsolated"], "true", "compartment Object.prototype was polluted: {probe}");
    assert_eq!(probe["pagePolluted"], "pwned", "page Object.prototype pollution must stay on page");
    assert_eq!(probe["gmGet"], "hello-isolated");
    assert_eq!(probe["gmSetDone"], "true");
    assert_eq!(probe["gmStyleDone"], "true");
    assert_eq!(probe["gmXhr"], "secret-api-42");
    assert!(
        probe["styles"].as_str().unwrap_or_default().contains("rgb(12, 34, 56)"),
        "expected GM_addStyle <style> in DOM: {probe}"
    );
    assert_eq!(
        probe["leaked"].as_array().map(Vec::len),
        Some(0),
        "adversarial page discovered leaked userscript globals: {probe}"
    );

    shutdown_and_assert_clean(host);
}
