use browser_core::{
    ContainerId, EngineKind, FindInPageQuery, FindInPageResult, ResolvedTheme, RgbaColor, TabId,
    ViewportSize,
};
use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};
use dpi::PhysicalSize;
use servo::RenderingContext as _;
use servo_host::SurfmanIosurfaceRenderingContext;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceReceiver;

#[test]
fn surfman_rendering_context_zero_and_extreme_resize_must_not_break_present() {
    let tab_id = TabId::new();
    let ctx = SurfmanIosurfaceRenderingContext::new(
        ViewportSize::new(64, 64, 1.0),
        true,
        #[cfg(target_os = "macos")]
        None,
        None,
    )
    .expect("create SurfmanIosurfaceRenderingContext");
    ctx.set_active_tab_metadata(tab_id, 1.0, RgbaColor::DARK_BG);

    // 1. 0x0 resize clamps to 1x1 cleanly.
    ctx.resize(PhysicalSize::new(0, 0));
    assert_eq!(ctx.size(), PhysicalSize::new(1, 1));
    ctx.prepare_for_rendering();
    ctx.present();
    assert_eq!(ctx.compositing_stats(tab_id).frames_presented, 1);

    // 2. Restore normal 64x64.
    ctx.resize(PhysicalSize::new(64, 64));
    assert_eq!(ctx.size(), PhysicalSize::new(64, 64));

    // 3. Extreme resize (e.g. 200_000 x 200_000 or u32::MAX): allocation fails or is clamped,
    //    but MUST NOT leave the context with zero bound surfaces where subsequent present() fails!
    ctx.resize(PhysicalSize::new(200_000, 200_000));
    let before = ctx.compositing_stats(tab_id).frames_presented;
    ctx.prepare_for_rendering();
    ctx.present();
    let after = ctx.compositing_stats(tab_id).frames_presented;
    assert_eq!(
        after,
        before + 1,
        "extreme failed resize must preserve previous swapchain surfaces so present() still succeeds"
    );
}

struct TestHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestHttpServer {
    fn start(html: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let _ = sock.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            html.len(),
                            html
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn wait_find_result(
    label: &str,
    rx: &ipc_channel::ipc::IpcReceiver<EngineToShell>,
    target_tab: TabId,
    timeout: Duration,
) -> FindInPageResult {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(EngineToShell::FindResult { tab_id, result }) if tab_id == target_tab => {
                return result;
            }
            Ok(other) => {
                eprintln!("[find:{label}] saw ipc msg: {other:?}");
            }
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("ipc error waiting for FindResult ({label}): {e:?}"),
        }
    }
    panic!("timed out waiting for FindResult ({label})");
}

#[test]
fn live_servo_find_in_page_handles_quotes_backslashes_script_tags_regex_and_empty_safely() {
    let html = r#"<!DOCTYPE html>
<html>
<head><title>Find Edge Cases</title></head>
<body>
  <p>quote "test" and 'single' here</p>
  <p>backslash a\b\c path</p>
  <p>literal &lt;/script&gt;&lt;script&gt;window.__xss=1&lt;/script&gt; text</p>
  <p>regex .*+?^${}()|[]\ metacharacters</p>
  <p>regex .*+?^${}()|[]\ metacharacters again</p>
</body>
</html>"#;
    let server = TestHttpServer::start(html);
    let url = format!("http://127.0.0.1:{}/", server.addr.port());

    let control_server = EngineControlServer::bind().unwrap();
    #[cfg(target_os = "macos")]
    let surface_receiver = MachSurfaceReceiver::bind().unwrap();

    let bin = env!("CARGO_BIN_EXE_servo-host");
    let mut cmd = Command::new(bin);
    cmd.arg("--control-server")
        .arg(control_server.server_name())
        .arg("--ephemeral")
        .arg("--mute-audio")
        .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("RUST_BROWSER_MUTE_AUDIO", "1");
    #[cfg(target_os = "macos")]
    cmd.arg("--surface-server")
        .arg(surface_receiver.service_name());

    let mut child = cmd.spawn().expect("spawn servo-host");

    #[cfg(target_os = "macos")]
    let surface_stop = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "macos")]
    let surface_handle = {
        let stop = Arc::clone(&surface_stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let _ = surface_receiver.recv_timeout(Some(Duration::from_millis(25)));
            }
        })
    };

    let shell = control_server.accept().expect("accept servo-host");

    match shell.rx.recv().unwrap() {
        EngineToShell::Ready { engine, .. } => assert_eq!(engine, EngineKind::Servo),
        other => panic!("expected Ready, got {other:?}"),
    }

    let tab1 = TabId::new();
    shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::ephemeral(),
            viewport: ViewportSize::new(640, 480, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: url,
        })
        .unwrap();

    // Wait for page load completion.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut loaded = false;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(EngineToShell::NavigationChanged { tab_id, nav })
                if tab_id == tab1 && nav.title == "Find Edge Cases" && !nav.is_loading =>
            {
                loaded = true;
                break;
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("ipc error: {e:?}"),
        }
    }
    assert!(loaded, "page did not finish loading");

    // 1. Quotes (`"test"` and `'single'`)
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: r#""test""#.to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_quote = wait_find_result("quote", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_quote, FindInPageResult { active_match: 1, total_matches: 1 });

    // 2. Backslashes (`a\b\c`)
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: r"a\b\c".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_bs = wait_find_result("backslash", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_bs, FindInPageResult { active_match: 1, total_matches: 1 });

    // 3. `</script>` XSS injection payload
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: "</script><script>window.__xss=1</script>".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_xss = wait_find_result("xss_script", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_xss, FindInPageResult { active_match: 1, total_matches: 1 });

    // Also try breaking out of JS string literal directly
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: "\"; throw new Error('XSS'); //".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_breakout = wait_find_result("breakout", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_breakout, FindInPageResult { active_match: 0, total_matches: 0 });

    // 4. Regex metacharacters (`.*+?^${}()|[]\`) — must match literally (2 occurrences)
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: r".*+?^${}()|[]\".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_regex = wait_find_result("regex", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_regex, FindInPageResult { active_match: 1, total_matches: 2 });

    // 5. Empty query -> 0/0
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: String::new(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    let r_empty = wait_find_result("empty", &shell.rx, tab1, Duration::from_secs(5));
    assert_eq!(r_empty, FindInPageResult { active_match: 0, total_matches: 0 });

    let _ = shell.tx.send(ShellToEngine::Shutdown);
    let status = child.wait().unwrap();
    #[cfg(target_os = "macos")]
    {
        surface_stop.store(true, Ordering::Release);
        let _ = surface_handle.join();
    }
    assert!(status.success());
}
