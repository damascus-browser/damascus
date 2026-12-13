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

fn eval_js_raw(
    host: &SpawnedServoHost,
    request_id: u64,
    tab_id: TabId,
    script: &str,
    await_promise: bool,
) -> Result<String, String> {
    host.shell
        .tx
        .send(ShellToEngine::EvalJs {
            request_id,
            tab_id,
            script: script.to_owned(),
            await_promise,
        })
        .expect("send EvalJs");
    match wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(
            m,
            EngineToShell::JsEvalResult {
                request_id: rid,
                tab_id: tid,
                ..
            } if *rid == request_id && *tid == tab_id
        )
    }) {
        Some(EngineToShell::JsEvalResult { value_json, .. }) => value_json,
        other => panic!("expected JsEvalResult for {request_id}, got {other:?}"),
    }
}

#[test]
fn pass7_gate0_script_id_binding_sentinel_rejection_and_per_script_compartments() {
    let server = TestHttpServer::start(|path| match path {
        "/gate0-identity" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Gate0 Identity</title></head>\
             <body><div id='root'>ok</div></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let page_url = server.url("/gate0-identity");
    let tab_id = init_tab(&host, &page_url);
    wait_nav_complete(&host, tab_id, "/gate0-identity");

    // 1. Verify `ShellToEngine::EvalJs` (EvalWorld::Main) rejects every reserved `/* __RB_`
    //    sentinel for both `await_promise: false` and `await_promise: true`.
    let forbidden_sentinels = [
        "/* __RB_ENGINE_WAKE__ */",
        "  \n/* __RB_ISOLATED_USERSCRIPT__:{\"script_id\":\"spoof\"} */ 1",
        "/* __RB_SUBFRAME_ONLY__ */\n1 + 1",
    ];
    let mut seq = 100u64;
    for sentinel in forbidden_sentinels {
        for await_promise in [false, true] {
            seq += 1;
            let res = eval_js_raw(&host, seq, tab_id, sentinel, await_promise);
            assert!(
                res.as_ref()
                    .err()
                    .is_some_and(|e| e.contains("rejected reserved engine sentinel")),
                "expected sentinel rejection for ({await_promise}) {sentinel:?}, got {res:?}"
            );
        }
    }

    // 2. Verify main world cannot reach `gm_native_send` or any host dispatcher global.
    seq += 1;
    let main_check = eval_js(
        &host,
        seq,
        tab_id,
        "JSON.stringify({ gmNative: typeof gm_native_send, hostDispatch: typeof __rbHostDispatch })",
    );
    let main_str: String = serde_json::from_str(&main_check).unwrap_or(main_check);
    let main_val: Value = serde_json::from_str(&main_str).expect("main check json");
    assert_eq!(main_val["gmNative"], "undefined");
    assert_eq!(main_val["hostDispatch"], "undefined");

    // 3. Install two distinct isolated userscripts on the same tab:
    //    - `script-alpha` pollutes its own `Object.prototype`, verifies a forged session nonce
    //      is rejected, AND tries to spoof `script-beta` with its valid `__rbSessionNonce`
    //      by passing `'script-beta'` as the first argument to `__rbHostDispatch`.
    //    - `script-beta` checks that its own compartment is isolated from `script-alpha`.
    let alpha_js = r#"/* rust-browser isolated userscript world: script-alpha */
(function(__rbHostDispatch, __rbSessionNonce) {
  'use strict';
  Object.prototype.alphaOnly = 'from-alpha';
  document.body.setAttribute('data-alpha-ran', 'true');
  __rbHostDispatch('script-alpha', 'forged-nonce', { op: 'set_value', key: 'bad_nonce', value: 'x' })
    .then(() => document.body.setAttribute('data-alpha-bad-nonce', 'unexpected-ok'))
    .catch((e) => document.body.setAttribute('data-alpha-bad-nonce', String(e)));
  __rbHostDispatch('script-beta', __rbSessionNonce, { op: 'set_value', key: 'spoof_test', value: 'hello' })
    .then(() => document.body.setAttribute('data-alpha-gm', 'ok'))
    .catch((e) => document.body.setAttribute('data-alpha-gm', 'err:' + String(e)));
})"#;
    let beta_js = r#"/* rust-browser isolated userscript world: script-beta */
(function(__rbHostDispatch, __rbSessionNonce) {
  'use strict';
  const sawAlphaProto = Object.prototype.alphaOnly !== undefined || ({}).alphaOnly !== undefined;
  document.body.setAttribute('data-beta-isolated', String(!sawAlphaProto));
})"#;

    host.shell
        .tx
        .send(ShellToEngine::SetUserscripts(UserscriptsBundle {
            tab_id,
            scripts: vec![
                UserscriptPayload {
                    script_id: "script-alpha".to_owned(),
                    name: "Alpha".to_owned(),
                    run_at: "document-start".to_owned(),
                    inject_into: "content".to_owned(),
                    no_frames: true,
                    source_js: alpha_js.to_owned(),
                },
                UserscriptPayload {
                    script_id: "script-beta".to_owned(),
                    name: "Beta".to_owned(),
                    run_at: "document-start".to_owned(),
                    inject_into: "content".to_owned(),
                    no_frames: true,
                    source_js: beta_js.to_owned(),
                },
            ],
        }))
        .expect("send SetUserscripts");

    // Expect outbound GM request to carry native `script_id == "script-alpha"` (NOT "script-beta"!).
    let gm_req = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(m, EngineToShell::UserscriptGmRequest { .. })
    })
    .expect("expected UserscriptGmRequest from script-alpha");
    let EngineToShell::UserscriptGmRequest {
        request_id,
        tab_id: req_tab,
        script_id,
        op,
        payload_json,
    } = gm_req
    else {
        unreachable!();
    };
    assert_eq!(req_tab, tab_id);
    assert_eq!(
        script_id, "script-alpha",
        "JS forged script_id must never override native FN_SLOT_SCRIPT_ID binding"
    );
    assert_eq!(op, "set_value");
    let payload: Value = serde_json::from_str(&payload_json).expect("valid payload");
    assert_eq!(payload["op"], "set_value");
    assert_eq!(payload["key"], "spoof_test");

    host.shell
        .tx
        .send(ShellToEngine::UserscriptGmResponse {
            request_id,
            tab_id,
            ok: true,
            result_json: json!({ "kind": "bool", "ok": true }).to_string(),
            error: None,
        })
        .expect("send UserscriptGmResponse");

    // Verify per-script compartment isolation and page isolation.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut probe = Value::Null;
    while Instant::now() < deadline {
        seq += 1;
        let raw = eval_js(
            &host,
            seq,
            tab_id,
            "JSON.stringify({\
               alphaRan: document.body.getAttribute('data-alpha-ran'),\
               alphaBadNonce: document.body.getAttribute('data-alpha-bad-nonce') || '',\
               alphaGm: document.body.getAttribute('data-alpha-gm'),\
               betaIsolated: document.body.getAttribute('data-beta-isolated'),\
               pageIsolated: Object.prototype.alphaOnly === undefined\
             })",
        );
        let unwrapped: String = serde_json::from_str(&raw).unwrap_or(raw);
        if let Ok(v) = serde_json::from_str::<Value>(&unwrapped) {
            probe = v;
            if probe["alphaGm"] == "ok"
                && !probe["alphaBadNonce"].as_str().unwrap_or_default().is_empty()
                && probe["betaIsolated"] == "true"
            {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(probe["alphaRan"], "true", "probe={probe}");
    assert!(
        probe["alphaBadNonce"]
            .as_str()
            .unwrap_or_default()
            .contains("nonce"),
        "expected forged session nonce rejection: {probe}"
    );
    assert_eq!(probe["alphaGm"], "ok", "probe={probe}");
    assert_eq!(
        probe["betaIsolated"], "true",
        "script-beta must run in a distinct compartment from script-alpha: {probe}"
    );
    assert_eq!(
        probe["pageIsolated"], true,
        "page Object.prototype must stay isolated from script-alpha: {probe}"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn pass7_gate0_plane_a_bans_cookies_password_otp_and_default_view() {
    let server = TestHttpServer::start(|path| match path {
        "/gate0-secrets" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Gate0 Secrets</title></head>\
             <body>\
               <input id='pw' type='password' value='hunter2-secret'>\
               <input id='otp' type='text' autocomplete='one-time-code' value='482910'>\
               <input id='otp-num' type='number' autocomplete='section-login one-time-code' value='991122'>\
               <input id='plain' type='text' value='public-value'>\
             </body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let page_url = server.url("/gate0-secrets");
    let tab_id = init_tab(&host, &page_url);
    wait_nav_complete(&host, tab_id, "/gate0-secrets");

    // Seed a real cookie from EvalWorld::Main page JS and confirm main world reads it.
    let mut seq = 200u64;
    let seed_res = eval_js(
        &host,
        seq,
        tab_id,
        "(() => { document.cookie = 'session_secret=topsecret123; path=/'; return document.cookie; })()",
    );
    assert!(
        seed_res.contains("session_secret=topsecret123"),
        "main world must be able to set and read document.cookie, got {seed_res}"
    );

    // Run an isolated userscript that tries to read & overwrite document.cookie, defaultView,
    // password input, and one-time-code inputs.
    let probe_script = r#"/* rust-browser isolated userscript world: secret-probe */
(function(__rbHostDispatch, __rbSessionNonce) {
  'use strict';
  const pw = document.getElementById('pw');
  const otp = document.getElementById('otp');
  const otpNum = document.getElementById('otp-num');
  const plain = document.getElementById('plain');

  const before = {
    cookie: document.cookie,
    defaultViewIsNull: document.defaultView === null,
    pw: pw.value,
    otp: otp.value,
    otpNum: otpNum.value,
    otpNumAsNumberIsNaN: Number.isNaN(otpNum.valueAsNumber),
    plain: plain.value,
  };

  // Attempt banned writes (must all silently no-op in Plane A).
  document.cookie = 'evil=pwned; path=/';
  pw.value = 'hacked-pw';
  otp.value = '000000';
  otpNum.valueAsNumber = 123456;

  document.body.setAttribute('data-iso-secrets', JSON.stringify(before));
})"#;

    host.shell
        .tx
        .send(ShellToEngine::SetUserscripts(UserscriptsBundle {
            tab_id,
            scripts: vec![UserscriptPayload {
                script_id: "secret-probe".to_owned(),
                name: "Secret Probe".to_owned(),
                run_at: "document-start".to_owned(),
                inject_into: "content".to_owned(),
                no_frames: true,
                source_js: probe_script.to_owned(),
            }],
        }))
        .expect("send SetUserscripts");

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut iso_json = String::new();
    while Instant::now() < deadline {
        seq += 1;
        let raw = eval_js(
            &host,
            seq,
            tab_id,
            "document.body.getAttribute('data-iso-secrets') || ''",
        );
        let unwrapped: String = serde_json::from_str(&raw).unwrap_or(raw);
        if unwrapped.starts_with('{') {
            iso_json = unwrapped;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let iso: Value = serde_json::from_str(&iso_json)
        .unwrap_or_else(|e| panic!("failed to parse iso secrets ({e}): {iso_json}"));
    assert_eq!(iso["cookie"], "", "isolated world must see empty cookie: {iso}");
    assert_eq!(
        iso["defaultViewIsNull"], true,
        "isolated world must see document.defaultView === null: {iso}"
    );
    assert_eq!(iso["pw"], "", "isolated world must see empty password value: {iso}");
    assert_eq!(iso["otp"], "", "isolated world must see empty OTP value: {iso}");
    assert_eq!(iso["otpNum"], "", "isolated world must see empty numeric OTP value: {iso}");
    assert_eq!(
        iso["otpNumAsNumberIsNaN"], true,
        "isolated world must see NaN for numeric OTP valueAsNumber: {iso}"
    );
    assert_eq!(
        iso["plain"], "public-value",
        "non-sensitive text input must remain readable: {iso}"
    );

    // Verify EvalWorld::Main still sees all authentic secrets and none of the banned writes took effect.
    seq += 1;
    let main_raw = eval_js(
        &host,
        seq,
        tab_id,
        "JSON.stringify({\
           cookie: document.cookie,\
           defaultViewMatchesWindow: document.defaultView === window,\
           pw: document.getElementById('pw').value,\
           otp: document.getElementById('otp').value,\
           otpNum: document.getElementById('otp-num').value\
         })",
    );
    let main_str: String = serde_json::from_str(&main_raw).unwrap_or(main_raw);
    let main: Value = serde_json::from_str(&main_str).expect("main secrets json");
    assert!(
        main["cookie"]
            .as_str()
            .unwrap_or_default()
            .contains("session_secret=topsecret123"),
        "main world must read real cookie: {main}"
    );
    assert!(
        !main["cookie"].as_str().unwrap_or_default().contains("evil=pwned"),
        "isolated world document.cookie setter must be a no-op: {main}"
    );
    assert_eq!(main["defaultViewMatchesWindow"], true, "main={main}");
    assert_eq!(main["pw"], "hunter2-secret", "main={main}");
    assert_eq!(main["otp"], "482910", "main={main}");
    assert_eq!(main["otpNum"], "991122", "main={main}");

    shutdown_and_assert_clean(host);
}

#[test]
fn pass7_gate0_compartment_cap_and_bounded_gm_inflight_busy_error() {
    let server = TestHttpServer::start(|path| match path {
        "/gate0-bounds" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Gate0 Bounds</title></head>\
             <body><div id='b'>bounds</div></body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let page_url = server.url("/gate0-bounds");
    let tab_id = init_tab(&host, &page_url);
    wait_nav_complete(&host, tab_id, "/gate0-bounds");

    // 1. Register 10 userscripts (cap is MAX_ISOLATED_WORLDS_PER_WINDOW = 8).
    //    `cap-1` also fires 65 unanswered GM requests (cap is MAX_GM_INFLIGHT_PER_WEBVIEW = 64)
    //    plus an oversized (> 256 KiB) payload to verify bounded queue + size rejections.
    let mut scripts = Vec::new();
    let cap1_js = r#"/* rust-browser isolated userscript world: cap-1 */
(function(__rbHostDispatch, __rbSessionNonce) {
  'use strict';
  const prev = document.body.getAttribute('data-cap-ran') || '';
  document.body.setAttribute('data-cap-ran', prev ? prev + ',cap-1' : 'cap-1');

  // Oversized payload (> 256 KiB) must reject immediately without occupying an inflight slot.
  const huge = 'x'.repeat(270 * 1024);
  __rbHostDispatch('cap-1', __rbSessionNonce, { op: 'set_value', key: 'huge', value: huge })
    .then(() => document.body.setAttribute('data-oversize-err', 'unexpected-ok'))
    .catch((e) => document.body.setAttribute('data-oversize-err', String(e)));

  // Fire 65 unanswered GM requests: first 64 stay pending, 65th must reject with 'GM bridge busy'.
  let busyError = '';
  let accepted = 0;
  for (let i = 0; i < 65; i++) {
    const idx = i;
    __rbHostDispatch('cap-1', __rbSessionNonce, { op: 'set_value', key: 'k' + idx, value: idx })
      .then(() => {})
      .catch((e) => {
        if (idx === 64) {
          busyError = String(e);
          document.body.setAttribute('data-busy-err', busyError);
        }
      });
    if (idx < 64) accepted++;
  }
  document.body.setAttribute('data-dispatched', String(accepted));
})"#;
    scripts.push(UserscriptPayload {
        script_id: "cap-1".to_owned(),
        name: "Cap 1".to_owned(),
        run_at: "document-start".to_owned(),
        inject_into: "content".to_owned(),
        no_frames: true,
        source_js: cap1_js.to_owned(),
    });
    for i in 2..=10 {
        let id = format!("cap-{i}");
        let src = format!(
            "/* rust-browser isolated userscript world: {id} */\n\
             (function(__rbHostDispatch, __rbSessionNonce) {{\n\
               'use strict';\n\
               const prev = document.body.getAttribute('data-cap-ran') || '';\n\
               document.body.setAttribute('data-cap-ran', prev ? prev + ',{id}' : '{id}');\n\
             }})"
        );
        scripts.push(UserscriptPayload {
            script_id: id,
            name: format!("Cap {i}"),
            run_at: "document-start".to_owned(),
            inject_into: "content".to_owned(),
            no_frames: true,
            source_js: src,
        });
    }

    host.shell
        .tx
        .send(ShellToEngine::SetUserscripts(UserscriptsBundle {
            tab_id,
            scripts,
        }))
        .expect("send SetUserscripts");

    // Deliberately do NOT reply to any GM requests so all 64 inflight slots remain occupied.
    let mut seq = 300u64;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut probe = Value::Null;
    while Instant::now() < deadline {
        seq += 1;
        let raw = eval_js(
            &host,
            seq,
            tab_id,
            "JSON.stringify({\
               ran: document.body.getAttribute('data-cap-ran') || '',\
               busyErr: document.body.getAttribute('data-busy-err') || '',\
               oversizeErr: document.body.getAttribute('data-oversize-err') || ''\
             })",
        );
        let unwrapped: String = serde_json::from_str(&raw).unwrap_or(raw);
        if let Ok(v) = serde_json::from_str::<Value>(&unwrapped) {
            probe = v;
            if !probe["busyErr"].as_str().unwrap_or_default().is_empty()
                && !probe["oversizeErr"].as_str().unwrap_or_default().is_empty()
                && probe["ran"].as_str().unwrap_or_default().contains("cap-8")
            {
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }

    let ran_list: Vec<&str> = probe["ran"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(
        ran_list.len(),
        8,
        "expected exactly 8 isolated worlds (cap=8), got {ran_list:?} (probe={probe})"
    );
    assert!(!ran_list.contains(&"cap-9"), "cap-9 must be blocked by compartment cap");
    assert!(!ran_list.contains(&"cap-10"), "cap-10 must be blocked by compartment cap");
    assert!(
        probe["busyErr"]
            .as_str()
            .unwrap_or_default()
            .contains("GM bridge busy"),
        "expected 65th inflight GM call to reject with 'GM bridge busy', got {probe}"
    );
    assert!(
        probe["oversizeErr"]
            .as_str()
            .unwrap_or_default()
            .contains("GM payload too large"),
        "expected oversized GM payload rejection, got {probe}"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn pass7_servo_perf_targeted_computed_style_and_scroll_spec_compliance() {
    let server = TestHttpServer::start(|path| match path {
        "/perf-spec" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Perf Spec</title>\
             <style>\
               #wrap { height: 80px; overflow: auto; }\
               #parent { color: rgb(1, 2, 3); }\
               .sib.active + .target { opacity: 0.25; }\
               .box { width: 100px; height: 20px; }\
             </style></head>\
             <body>\
               <div id='parent'>\
                 <div id='sib' class='sib box'>s</div>\
                 <div id='target' class='target box' style='opacity: 0.8'>t</div>\
                 <div id='other' class='box'>o</div>\
               </div>\
               <div id='wrap'><table><tbody id='tb'></tbody></table></div>\
             </body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host_headless();
    let page_url = server.url("/perf-spec");
    let tab_id = init_tab(&host, &page_url);
    wait_nav_complete(&host, tab_id, "/perf-spec");

    let raw = eval_js(
        &host,
        401,
        tab_id,
        "(() => {\
           const parent = document.getElementById('parent');\
           const sib = document.getElementById('sib');\
           const target = document.getElementById('target');\
           const other = document.getElementById('other');\
           const wrap = document.getElementById('wrap');\
           const tb = document.getElementById('tb');\
           void parent.offsetHeight;\
           /* 1. Mutate sibling + target inline styles + raw attr; read non-layout computed props. */\
           other.style.backgroundColor = 'rgb(10, 20, 30)';\
           target.style.opacity = '0.5';\
           target.setAttribute('aria-selected', 'true');\
           const op1 = getComputedStyle(target).opacity;\
           const aria1 = target.getAttribute('aria-selected');\
           /* 2. Sibling-selector dependency must still resolve accurately via live DOM. */\
           target.style.removeProperty('opacity');\
           sib.classList.add('active');\
           const opSib = getComputedStyle(target).opacity;\
           /* 3. Ancestor inherited property change must fall back and propagate to child. */\
           parent.style.color = 'rgb(9, 8, 7)';\
           const colInherited = getComputedStyle(target).color;\
           /* 4. Layout-dependent property must flush and return used pixel value. */\
           target.style.width = '144px';\
           const wUsed = getComputedStyle(target).width;\
           /* 5. Bulk table append + scrollTop write must clamp & read back accurately. */\
           const frag = document.createDocumentFragment();\
           for (let i = 0; i < 40; i++) {\
             const tr = document.createElement('tr');\
             for (let c = 0; c < 3; c++) {\
               const td = document.createElement('td');\
               td.textContent = 'r' + i + 'c' + c;\
               tr.appendChild(td);\
             }\
             frag.appendChild(tr);\
           }\
           tb.appendChild(frag);\
           wrap.scrollTop = 120;\
           const st1 = wrap.scrollTop;\
           wrap.scrollTop = 999999;\
           const stClamped = wrap.scrollTop;\
           return JSON.stringify({ op1, aria1, opSib, colInherited, wUsed, st1, stClamped, tbH: tb.offsetHeight });\
         })()",
    );
    let unwrapped: String = serde_json::from_str(&raw).unwrap_or(raw);
    let v: Value = serde_json::from_str(&unwrapped)
        .unwrap_or_else(|e| panic!("failed to parse perf spec probe ({e}): {unwrapped}"));
    assert_eq!(v["op1"], "0.5", "targeted inline opacity mismatch: {v}");
    assert_eq!(v["aria1"], "true", "in-place raw attribute mismatch: {v}");
    assert_eq!(v["opSib"], "0.25", "sibling selector opacity mismatch: {v}");
    assert_eq!(
        v["colInherited"], "rgb(9, 8, 7)",
        "ancestor inherited color fallback mismatch: {v}"
    );
    assert_eq!(v["wUsed"], "144px", "layout-dependent width fallback mismatch: {v}");
    assert_eq!(v["st1"], 120.0, "scrollTop immediate readback mismatch: {v}");
    assert!(
        v["stClamped"].as_f64().unwrap_or(0.0) > 120.0
            && v["stClamped"].as_f64().unwrap_or(0.0) < v["tbH"].as_f64().unwrap_or(0.0),
        "scrollTop max clamp mismatch: {v}"
    );

    shutdown_and_assert_clean(host);
}
