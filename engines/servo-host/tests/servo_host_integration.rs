//! End-to-end out-of-process integration tests for `servo-host`:
//! 1. Live HTML/CSS/JS webpage render over zero-copy `32BGRA` `IOSurface` + `NavigationChanged` + `CompositingTelemetry` (`cpu_readback_count == 0`).
//! 2. Multi-tab lifecycle (`CreateTab`, `SetActiveTab`, `Navigate`, `GoBack`, `GoForward`, `Reload`, `SetTabSuspended`, `CloseTab`).
//! 3. Network ad blocking + pre-navigation cosmetic CSS hiding + zero cross-site rule leakage via `PrivacyControlServer`.
//! 4. Standard HTML5 audio playback (`media-gstreamer`), `MediaStateChanged`, `SetMuted`, and `MediaAction(Pause)`.
//! 5. Nonce-authenticated EME detection (`NotSupportedError` rejection, `DrmDetected` emission, spoofed console marker rejection).

#[cfg(target_os = "macos")]
use browser_core::CompositingPath;
use browser_core::{
    ContainerId, ContextMenuActionKind, DrmHandoffTarget, DrmTrigger, EngineKind, FindInPageQuery,
    InputEvent, MediaCommand, MediaPlaybackState, Modifiers, MouseButton, PrivacyDecisionKind,
    PrivacyFilterEvent, ResolvedTheme, TabId, ViewportSize,
};
use browser_ipc::privacy_channel::{PrivacyControlServer, PrivacyRequest, PrivacyResponse};
use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{MachSurfaceReceiver, PIXEL_FORMAT_32BGRA, ReceivedSurfaceFrame};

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

struct TestHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, Option<&str>) -> HttpResponseSpec + Send + Sync + 'static,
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
                    Ok((stream, _)) => {
                        let handler = handler.clone();
                        thread::spawn(move || serve_connection(stream, &*handler));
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
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct HttpResponseSpec {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    accept_ranges: bool,
}

impl HttpResponseSpec {
    fn html(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
            accept_ranges: false,
        }
    }

    fn js(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type: "application/javascript; charset=utf-8",
            body: body.into(),
            accept_ranges: false,
        }
    }

    fn png_1x1() -> Self {
        // Minimal valid 1x1 transparent PNG.
        const PNG: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        Self {
            status: 200,
            content_type: "image/png",
            body: PNG.to_vec(),
            accept_ranges: false,
        }
    }

    fn wav(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            content_type: "audio/wav",
            body,
            accept_ranges: true,
        }
    }

    fn not_found() -> Self {
        Self {
            status: 404,
            content_type: "text/plain",
            body: b"not found".to_vec(),
            accept_ranges: false,
        }
    }
}

fn serve_connection<F>(mut stream: TcpStream, handler: &F)
where
    F: Fn(&str, Option<&str>) -> HttpResponseSpec,
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req_str.lines();
    let first_line = lines.next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let range_hdr = lines.find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("range") {
            Some(val.trim().to_owned())
        } else {
            None
        }
    });

    let spec = handler(path, range_hdr.as_deref());
    let total_len = spec.body.len();

    if spec.accept_ranges
        && let Some(range_val) = range_hdr.as_deref()
        && let Some(bytes_spec) = range_val.strip_prefix("bytes=")
    {
        let (start_s, end_s) = bytes_spec.split_once('-').unwrap_or(("0", ""));
        let start = start_s.parse::<usize>().unwrap_or(0).min(total_len.saturating_sub(1));
        let end = if end_s.is_empty() {
            total_len.saturating_sub(1)
        } else {
            end_s
                .parse::<usize>()
                .unwrap_or(total_len.saturating_sub(1))
                .min(total_len.saturating_sub(1))
        };
        let slice = if total_len == 0 || start > end {
            &[][..]
        } else {
            &spec.body[start..=end]
        };
        let header = format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Content-Type: {}\r\n\
             Accept-Ranges: bytes\r\n\
             Content-Range: bytes {start}-{end}/{total_len}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            spec.content_type,
            slice.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(slice);
        return;
    }

    let status_text = match spec.status {
        200 => "OK",
        404 => "Not Found",
        _ => "Status",
    };
    let ranges_line = if spec.accept_ranges {
        "Accept-Ranges: bytes\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {} {status_text}\r\n\
         Content-Type: {}\r\n\
         {ranges_line}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        spec.status, spec.content_type, total_len
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(&spec.body);
}

fn generate_sine_wav(duration_secs: f32, sample_rate: u32) -> Vec<u8> {
    let num_samples = (duration_secs * sample_rate as f32) as usize;
    let data_bytes = (num_samples * 2) as u32;
    let file_len_minus_8 = 36 + data_bytes;
    let mut out = Vec::with_capacity(44 + data_bytes as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&file_len_minus_8.to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..num_samples {
        let t = i as f32 / sample_rate as f32;
        let sample = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 8000.0;
        out.extend_from_slice(&(sample as i16).to_le_bytes());
    }
    out
}

struct SpawnedServoHost {
    shell: browser_ipc::ShellControlChannel,
    #[cfg(target_os = "macos")]
    surface_frames: Option<std::sync::mpsc::Receiver<ReceivedSurfaceFrame>>,
    #[cfg(target_os = "macos")]
    surface_stop: Arc<AtomicBool>,
    #[cfg(target_os = "macos")]
    surface_thread: Option<thread::JoinHandle<()>>,
    child: ChildGuard,
}

impl Drop for SpawnedServoHost {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            self.surface_stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.surface_thread.take() {
                let _ = handle.join();
            }
        }
    }
}

fn spawn_servo_host(with_surface: bool, privacy_server_name: Option<&str>) -> SpawnedServoHost {
    let control_server = EngineControlServer::bind().expect("bind EngineControlServer");

    #[cfg(target_os = "macos")]
    let surface_receiver =
        with_surface.then(|| MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver"));

    let bin = env!("CARGO_BIN_EXE_servo-host");
    let mut cmd = Command::new(bin);
    cmd.arg("--control-server")
        .arg(control_server.server_name());

    #[cfg(target_os = "macos")]
    if let Some(ref rx) = surface_receiver {
        cmd.arg("--surface-server").arg(rx.service_name());
    } else {
        cmd.arg("--headless");
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = with_surface;
        cmd.arg("--headless");
    }

    if let Some(priv_name) = privacy_server_name {
        cmd.arg("--privacy-server").arg(priv_name);
    }

    // Keep automated tests silent on developer speakers.
    // `servo-media-gstreamer` uses `autoaudiosink` directly and ignores `GST_AUDIO_SINK`;
    // ranking `osxaudiosink` to `NONE` and `fakesink` to `MAX` forces silent sink selection.
    cmd.env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("RUST_BROWSER_MUTE_AUDIO", "1");

    // Ensure `libgstcoreelements` (`queue`, etc.) from `gstreamer.out` is on `GST_PLUGIN_SYSTEM_PATH_1_0`
    // even if Nix devShell's `makeSearchPath` picked `gstreamer-bin` instead of `gstreamer.out`.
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

    #[cfg(target_os = "macos")]
    let surface_stop = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "macos")]
    let (surface_frames, surface_thread) = if let Some(rx) = surface_receiver {
        let (tx, frame_rx) = std::sync::mpsc::channel();
        let stop = surface_stop.clone();
        let handle = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match rx.recv_timeout(Some(Duration::from_millis(50))) {
                    Ok(Some(frame)) => {
                        if tx.send(frame).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });
        (Some(frame_rx), Some(handle))
    } else {
        (None, None)
    };

    SpawnedServoHost {
        shell,
        #[cfg(target_os = "macos")]
        surface_frames,
        #[cfg(target_os = "macos")]
        surface_stop,
        #[cfg(target_os = "macos")]
        surface_thread,
        child,
    }
}

fn wait_for_event<F>(
    shell: &browser_ipc::ShellControlChannel,
    timeout: Duration,
    mut pred: F,
) -> Option<EngineToShell>
where
    F: FnMut(&EngineToShell) -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(msg) => {
                if pred(&msg) {
                    return Some(msg);
                }
            }
            Err(ipc_channel::TryRecvError::Empty) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("IPC error waiting for event: {err:?}"),
        }
    }
    None
}

fn drain_pending_frames_and_events(host: &SpawnedServoHost) {
    while host.shell.rx.try_recv().is_ok() {}
    #[cfg(target_os = "macos")]
    if let Some(ref rx) = host.surface_frames {
        while rx.try_recv().is_ok() {}
    }
}

fn wait_for_rendered_frame(host: &SpawnedServoHost, target_tab: TabId, timeout: Duration) -> bool {
    #[cfg(target_os = "macos")]
    if let Some(ref rx) = host.surface_frames {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(frame) if frame.meta.tab_id == target_tab => return true,
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
            }
        }
        return false;
    }

    wait_for_event(&host.shell, timeout, |m| {
        matches!(m, EngineToShell::FrameReady { frame } if frame.tab_id == target_tab)
    })
    .is_some()
}

fn shutdown_and_assert_clean(mut host: SpawnedServoHost) {
    host.shell
        .tx
        .send(ShellToEngine::Shutdown)
        .expect("send Shutdown");

    let mut saw_ack = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match host.shell.rx.try_recv() {
            Ok(EngineToShell::CompositingTelemetry { stats, .. }) => {
                assert_eq!(stats.cpu_readback_count, 0);
            }
            Ok(EngineToShell::ShutdownAck) => {
                saw_ack = true;
                break;
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    assert!(saw_ack, "expected EngineToShell::ShutdownAck");
    let status = host.child.wait_clean();
    assert!(
        status.success(),
        "servo-host exited with non-zero status: {status}"
    );
}

#[cfg(target_os = "macos")]
fn wait_for_iosurface_with_pixel<F>(
    frames_rx: &std::sync::mpsc::Receiver<ReceivedSurfaceFrame>,
    tab_id: TabId,
    timeout: Duration,
    mut pred: F,
) -> bool
where
    F: FnMut(u8, u8, u8, u8) -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(frame) = frames_rx.recv_timeout(Duration::from_millis(100)) {
            assert_eq!(frame.surface.pixel_format(), PIXEL_FORMAT_32BGRA);
            assert!(frame.meta.y_flipped);
            assert_eq!(
                frame.meta.compositing_path,
                CompositingPath::MacOsIosurfaceZeroCopy
            );
            if frame.meta.tab_id != tab_id {
                continue;
            }
            let matched = frame
                .surface
                .with_locked_pixels(|pixels, stride| {
                    let cy = frame.surface.height() / 2;
                    let cx = frame.surface.width() / 2;
                    let off = cy * stride + cx * 4;
                    let b = pixels[off];
                    let g = pixels[off + 1];
                    let r = pixels[off + 2];
                    let a = pixels[off + 3];
                    pred(r, g, b, a)
                })
                .expect("lock IOSurface pixels");
            if matched {
                return true;
            }
        }
    }
    false
}

#[test]
fn test_1_live_render_zero_copy_iosurface_and_telemetry() {
    let server = TestHttpServer::start(|path, _| match path {
        "/live" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>Initial</title></head>
              <body style="margin:0;width:100vw;height:100vh;background:rgb(30,144,255);">
                <script>document.title = 'Live Render OK';</script>
              </body>
            </html>"#,
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(true, None);
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 200, 2.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/live"),
        })
        .expect("send Init");

    let nav_ev = wait_for_event(&host.shell, Duration::from_secs(15), |msg| {
        matches!(
            msg,
            EngineToShell::NavigationChanged { tab_id, nav }
                if *tab_id == tab1 && nav.title == "Live Render OK"
        )
    });
    assert!(
        nav_ev.is_some(),
        "expected NavigationChanged with title 'Live Render OK'"
    );

    #[cfg(target_os = "macos")]
    {
        let frames_rx = host.surface_frames.as_ref().expect("surface_frames");
        let got_blue = wait_for_iosurface_with_pixel(
            frames_rx,
            tab1,
            Duration::from_secs(10),
            |r, g, b, a| r < 60 && g > 110 && g < 180 && b > 220 && a == 255,
        );
        assert!(
            got_blue,
            "expected non-blank 32BGRA IOSurface frame matching rgb(30,144,255)"
        );
    }

    host.shell
        .tx
        .send(ShellToEngine::Shutdown)
        .expect("send Shutdown");

    let mut saw_zero_copy_telemetry = false;
    let mut saw_frame_pacing_telemetry = false;
    let mut saw_ack = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match host.shell.rx.try_recv() {
            Ok(EngineToShell::CompositingTelemetry { tab_id, stats }) if tab_id == tab1 => {
                assert_eq!(stats.cpu_readback_count, 0);
                #[cfg(target_os = "macos")]
                {
                    assert_eq!(stats.active_path, CompositingPath::MacOsIosurfaceZeroCopy);
                    assert!(stats.zero_copy_frames > 0);
                }
                saw_zero_copy_telemetry = true;
            }
            Ok(EngineToShell::FramePacingTelemetry { tab_id, .. }) if tab_id == tab1 => {
                saw_frame_pacing_telemetry = true;
            }
            Ok(EngineToShell::ShutdownAck) => {
                saw_ack = true;
                break;
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    assert!(saw_zero_copy_telemetry, "expected CompositingTelemetry");
    assert!(
        saw_frame_pacing_telemetry,
        "expected FramePacingTelemetry"
    );
    assert!(saw_ack, "expected ShutdownAck");

    let mut host = host;
    let status = host.child.wait_clean();
    assert!(status.success());
}

#[test]
fn test_2_multi_tab_lifecycle_park_wake_and_history() {
    let server = TestHttpServer::start(|path, _| match path {
        "/page1" => HttpResponseSpec::html(
            r#"<!DOCTYPE html><html><title>Page One</title>
               <body style="margin:0;width:100vw;height:100vh;background:rgb(20,180,90);"></body></html>"#,
        ),
        "/page2" => HttpResponseSpec::html(
            r#"<!DOCTYPE html><html><title>Page Two</title>
               <body style="margin:0;width:100vw;height:100vh;background:rgb(220,70,40);"></body></html>"#,
        ),
        "/page3" => HttpResponseSpec::html(
            r#"<!DOCTYPE html><html><title>Page Three</title>
               <body style="margin:0;width:100vw;height:100vh;background:rgb(140,60,220);"></body></html>"#,
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(true, None);
    let tab1 = TabId::new();
    let tab2 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(240, 160, 2.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/page1"),
        })
        .expect("Init tab1");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab1 && nav.title == "Page One")
        })
        .is_some()
    );

    host.shell
        .tx
        .send(ShellToEngine::CreateTab {
            tab_id: tab2,
            container_id: ContainerId::new("work"),
            viewport: ViewportSize::new(240, 160, 2.0),
            theme: ResolvedTheme::Light,
            initial_url: server.url("/page2"),
        })
        .expect("CreateTab tab2");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab2 && nav.title == "Page Two")
        })
        .is_some()
    );

    // Switch to tab2 and confirm its red-orange surface renders.
    host.shell
        .tx
        .send(ShellToEngine::SetActiveTab { tab_id: tab2 })
        .expect("SetActiveTab tab2");

    #[cfg(target_os = "macos")]
    {
        let frames_rx = host.surface_frames.as_ref().expect("surface_frames");
        assert!(
            wait_for_iosurface_with_pixel(frames_rx, tab2, Duration::from_secs(10), |r, g, b, _| {
                r > 190 && g < 100 && b < 80
            }),
            "expected tab2 Page Two orange-red IOSurface"
        );
    }

    // Navigate tab2 -> /page3, then GoBack -> /page2, GoForward -> /page3, Reload -> /page3.
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab2,
            url: server.url("/page3"),
        })
        .expect("Navigate tab2 -> /page3");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab2 && nav.title == "Page Three" && nav.can_go_back)
        })
        .is_some(),
        "expected NavigationChanged for /page3 with can_go_back=true"
    );

    host.shell
        .tx
        .send(ShellToEngine::GoBack { tab_id: tab2 })
        .expect("GoBack tab2");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab2 && nav.title == "Page Two" && nav.can_go_forward)
        })
        .is_some(),
        "expected GoBack to /page2 with can_go_forward=true"
    );

    host.shell
        .tx
        .send(ShellToEngine::GoForward { tab_id: tab2 })
        .expect("GoForward tab2");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab2 && nav.title == "Page Three")
        })
        .is_some(),
        "expected GoForward back to /page3"
    );

    host.shell
        .tx
        .send(ShellToEngine::Reload { tab_id: tab2 })
        .expect("Reload tab2");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab2 && nav.title == "Page Three" && !nav.is_loading)
        })
        .is_some(),
        "expected Reload completion on /page3"
    );

    // Park tab2 while viewing tab1, then wake tab2 and confirm it renders /page3 again.
    host.shell
        .tx
        .send(ShellToEngine::SetActiveTab { tab_id: tab1 })
        .expect("switch to tab1");
    host.shell
        .tx
        .send(ShellToEngine::SetTabSuspended {
            tab_id: tab2,
            suspended: true,
        })
        .expect("park tab2");
    host.shell
        .tx
        .send(ShellToEngine::SetTabSuspended {
            tab_id: tab2,
            suspended: false,
        })
        .expect("wake tab2");
    host.shell
        .tx
        .send(ShellToEngine::SetActiveTab { tab_id: tab2 })
        .expect("activate woken tab2");

    #[cfg(target_os = "macos")]
    {
        let frames_rx = host.surface_frames.as_ref().expect("surface_frames");
        assert!(
            wait_for_iosurface_with_pixel(frames_rx, tab2, Duration::from_secs(10), |r, g, b, _| {
                r > 110 && g < 90 && b > 190
            }),
            "expected woken tab2 Page Three purple IOSurface"
        );
    }

    host.shell
        .tx
        .send(ShellToEngine::CloseTab { tab_id: tab2 })
        .expect("CloseTab tab2");

    shutdown_and_assert_clean(host);
}

#[test]
fn test_3_cosmetic_hiding_no_cross_site_leakage_and_network_ad_blocking() {
    let requested_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let paths_clone = requested_paths.clone();

    let server = TestHttpServer::start(move |path, _| {
        paths_clone.lock().unwrap().push(path.to_owned());
        match path {
            "/ad-page" => HttpResponseSpec::html(
                r#"<!DOCTYPE html>
                <html>
                  <head><title>Pending</title></head>
                  <body style="margin:0;width:100vw;height:100vh;background:rgb(0,200,80);">
                    <div id="ad-banner" style="width:100vw;height:100vh;background:rgb(255,0,0);"></div>
                    <script src="/blocked-tracker.js"></script>
                    <img src="/allowed-pixel.png" width="1" height="1">
                    <script>
                      function reportAdState() {
                        document.title = 'AD:' + getComputedStyle(document.getElementById('ad-banner')).display;
                      }
                      reportAdState();
                      window.addEventListener('load', reportAdState);
                    </script>
                  </body>
                </html>"#,
            ),
            "/clean-page" => HttpResponseSpec::html(
                r#"<!DOCTYPE html>
                <html>
                  <head><title>Pending</title></head>
                  <body style="margin:0;width:100vw;height:100vh;background:rgb(0,200,80);">
                    <div id="ad-banner" style="width:100vw;height:100vh;background:rgb(255,0,0);"></div>
                    <script>
                      function reportCleanState() {
                        document.title = 'CLEAN:' + getComputedStyle(document.getElementById('ad-banner')).display;
                      }
                      reportCleanState();
                      window.addEventListener('load', reportCleanState);
                    </script>
                  </body>
                </html>"#,
            ),
            "/blocked-tracker.js" => HttpResponseSpec::js("window.__trackerLoaded = true;"),
            "/allowed-pixel.png" => HttpResponseSpec::png_1x1(),
            _ => HttpResponseSpec::not_found(),
        }
    });

    let privacy_server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let privacy_name = privacy_server.server_name().to_owned();

    let privacy_thread = thread::spawn(move || {
        let rx = privacy_server.accept().expect("accept privacy client");
        while let Ok(req) = rx.recv() {
            match req {
                PrivacyRequest::EvaluateOnly {
                    url,
                    resource_kind,
                    reply_tx,
                    ..
                } => {
                    let event = PrivacyFilterEvent {
                        timestamp_ms: 0,
                        url: url.clone(),
                        source_host: "127.0.0.1".to_owned(),
                        resource_kind,
                        decision: if url.contains("blocked-tracker.js") {
                            PrivacyDecisionKind::BlockedAdblock
                        } else {
                            PrivacyDecisionKind::Allowed
                        },
                        rule: None,
                        source_list: None,
                        latency_us: 10,
                    };
                    let resp = if url.contains("blocked-tracker.js") {
                        PrivacyResponse::Blocked { event }
                    } else {
                        PrivacyResponse::Allow { event }
                    };
                    let _ = reply_tx.send(resp);
                }
                PrivacyRequest::CosmeticForUrl { url, reply_tx, .. } => {
                    let css = if url.contains("/ad-page") {
                        "#ad-banner { display: none !important; }".to_owned()
                    } else {
                        String::new()
                    };
                    let _ = reply_tx.send(PrivacyResponse::CosmeticRules {
                        css,
                        scriptlets: Vec::new(),
                        generichide: false,
                    });
                }
                PrivacyRequest::FilterHtml {
                    html_bytes,
                    reply_tx,
                    ..
                } => {
                    let _ = reply_tx.send(PrivacyResponse::FilteredHtml {
                        html_bytes,
                        stripped_count: 0,
                    });
                }
                PrivacyRequest::Shutdown => break,
            }
        }
    });

    let host = spawn_servo_host(true, Some(&privacy_name));
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(240, 160, 2.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/ad-page"),
        })
        .expect("Init /ad-page");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab1 && nav.title == "AD:none")
        })
        .is_some(),
        "expected cosmetic rule to hide #ad-banner on /ad-page (title == 'AD:none')"
    );

    #[cfg(target_os = "macos")]
    {
        let frames_rx = host.surface_frames.as_ref().expect("surface_frames");
        assert!(
            wait_for_iosurface_with_pixel(frames_rx, tab1, Duration::from_secs(10), |r, g, b, _| {
                r < 50 && g > 170 && b < 110
            }),
            "expected green body background because #ad-banner was hidden"
        );
    }

    // Confirm /allowed-pixel.png hit the server while /blocked-tracker.js was blocked before HTTP fetch.
    {
        let paths = requested_paths.lock().unwrap();
        assert!(
            paths.iter().any(|p| p == "/allowed-pixel.png"),
            "expected allowed subresource to load, saw: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p == "/blocked-tracker.js"),
            "blocked tracker must not hit origin HTTP server, saw: {paths:?}"
        );
    }

    // Navigate to /clean-page (no cosmetic rules) -> prior site rules MUST NOT leak!
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab1,
            url: server.url("/clean-page"),
        })
        .expect("Navigate -> /clean-page");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(m, EngineToShell::NavigationChanged { tab_id, nav } if *tab_id == tab1 && nav.title == "CLEAN:block")
        })
        .is_some(),
        "expected no cross-site cosmetic leakage on /clean-page (title == 'CLEAN:block')"
    );

    #[cfg(target_os = "macos")]
    {
        let frames_rx = host.surface_frames.as_ref().expect("surface_frames");
        assert!(
            wait_for_iosurface_with_pixel(frames_rx, tab1, Duration::from_secs(10), |r, g, b, _| {
                r > 210 && g < 50 && b < 50
            }),
            "expected red #ad-banner on /clean-page when cosmetic rules were cleanly removed"
        );
    }

    shutdown_and_assert_clean(host);
    let _ = privacy_thread.join();
}

#[test]
fn test_4_html5_audio_playback_mute_and_pause() {
    let wav_bytes = Arc::new(generate_sine_wav(3.0, 22_050));
    let wav_clone = wav_bytes.clone();

    let server = TestHttpServer::start(move |path, _| match path {
        "/media" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>Media Test</title></head>
              <body>
                <audio id="player" src="/tone.wav" loop autoplay muted></audio>
                <script>
                  const player = document.getElementById('player');
                  player.addEventListener('canplay', () => {
                    player.play().catch(() => {});
                  });
                  player.play().catch(() => {});
                </script>
              </body>
            </html>"#,
        ),
        "/tone.wav" => HttpResponseSpec::wav((*wav_clone).clone()),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(false, None);
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 200, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/media"),
        })
        .expect("Init /media");

    let playing = wait_for_event(&host.shell, Duration::from_secs(15), |m| {
        matches!(
            m,
            EngineToShell::MediaStateChanged { tab_id, media }
                if *tab_id == tab1 && media.playback == MediaPlaybackState::Playing && media.muted
        )
    });
    assert!(
        playing.is_some(),
        "expected EngineToShell::MediaStateChanged with MediaPlaybackState::Playing and muted == true"
    );

    host.shell
        .tx
        .send(ShellToEngine::SetMuted {
            tab_id: tab1,
            muted: false,
        })
        .expect("send SetMuted(false)");

    let unmuted_ev = wait_for_event(&host.shell, Duration::from_secs(5), |m| {
        matches!(
            m,
            EngineToShell::MediaStateChanged { tab_id, media }
                if *tab_id == tab1 && !media.muted
        )
    });
    assert!(
        unmuted_ev.is_some(),
        "expected MediaStateChanged with muted == false"
    );

    host.shell
        .tx
        .send(ShellToEngine::SetMuted {
            tab_id: tab1,
            muted: true,
        })
        .expect("send SetMuted(true)");

    let muted_ev = wait_for_event(&host.shell, Duration::from_secs(5), |m| {
        matches!(
            m,
            EngineToShell::MediaStateChanged { tab_id, media }
                if *tab_id == tab1 && media.muted
        )
    });
    assert!(
        muted_ev.is_some(),
        "expected MediaStateChanged with muted == true"
    );

    host.shell
        .tx
        .send(ShellToEngine::MediaAction {
            tab_id: tab1,
            command: MediaCommand::Pause,
        })
        .expect("send MediaAction::Pause");

    let paused_ev = wait_for_event(&host.shell, Duration::from_secs(10), |m| {
        matches!(
            m,
            EngineToShell::MediaStateChanged { tab_id, media }
                if *tab_id == tab1 && media.playback == MediaPlaybackState::Paused
        )
    });
    assert!(
        paused_ev.is_some(),
        "expected MediaStateChanged with MediaPlaybackState::Paused"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn test_5_eme_nonce_authenticated_detection_and_spoof_rejection() {
    let server = TestHttpServer::start(|path, _| match path {
        "/drm" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>DRM Pending</title></head>
              <body>
                <script>
                  // Spoofed attempt without the secret per-tab nonce MUST be ignored.
                  console.debug('__RUST_BROWSER_EME__:spoofed-invalid-nonce:' + JSON.stringify({
                    keySystem: 'com.spoof.drm',
                    url: 'https://spoof.example/watch'
                  }));

                  navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{
                    initDataTypes: ['cenc'],
                    videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }]
                  }]).then(
                    () => { document.title = 'UNEXPECTED_SUCCESS'; },
                    (err) => { document.title = 'EME_ERR:' + (err && err.name ? err.name : 'unknown'); }
                  );
                </script>
              </body>
            </html>"#,
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(false, None);
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 200, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/drm"),
        })
        .expect("Init /drm");

    let mut saw_not_supported = false;
    let mut saw_widevine_drm = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(saw_not_supported && saw_widevine_drm) {
        match host.shell.rx.try_recv() {
            Ok(EngineToShell::NavigationChanged { tab_id, nav })
                if tab_id == tab1 && nav.title == "EME_ERR:NotSupportedError" =>
            {
                saw_not_supported = true;
            }
            Ok(EngineToShell::DrmDetected { info }) => {
                assert_ne!(
                    info.key_system, "com.spoof.drm",
                    "spoofed EME console message without nonce must be ignored"
                );
                assert_eq!(info.tab_id, tab1);
                assert_eq!(info.key_system, "com.widevine.alpha");
                assert_eq!(info.trigger, DrmTrigger::RequestMediaKeySystemAccess);
                assert_eq!(
                    info.recommended_target,
                    DrmHandoffTarget::default_for_current_os()
                );
                saw_widevine_drm = true;
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("IPC error: {err:?}"),
        }
    }

    assert!(
        saw_not_supported,
        "expected requestMediaKeySystemAccess to reject with NotSupportedError"
    );
    assert!(
        saw_widevine_drm,
        "expected nonce-authenticated DrmDetected for com.widevine.alpha"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn test_6_immediate_navigate_after_init_and_create_tab_loads_target() {
    let server = TestHttpServer::start(|path, _| match path {
        "/immediate-init" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Immediate Init OK</title></head><body>init</body></html>",
        ),
        "/immediate-create" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Immediate Create OK</title></head><body>create</body></html>",
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(true, None);
    let tab1 = TabId::new();
    let tab2 = TabId::new();

    // Send Init + immediate Navigate back-to-back without waiting for Constellation readiness.
    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(240, 160, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: "about:blank".to_owned(),
        })
        .expect("Init tab1");
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab1,
            url: server.url("/immediate-init"),
        })
        .expect("immediate Navigate tab1");

    // Also test CreateTab + immediate Navigate back-to-back, then SetActiveTab.
    host.shell
        .tx
        .send(ShellToEngine::CreateTab {
            tab_id: tab2,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(240, 160, 1.0),
            theme: ResolvedTheme::Light,
            initial_url: "about:blank".to_owned(),
        })
        .expect("CreateTab tab2");
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab2,
            url: server.url("/immediate-create"),
        })
        .expect("immediate Navigate tab2");

    let mut saw_tab1 = false;
    let mut saw_tab2 = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(saw_tab1 && saw_tab2) {
        match host.shell.rx.try_recv() {
            Ok(EngineToShell::NavigationChanged { tab_id, nav }) => {
                if tab_id == tab1 && nav.title == "Immediate Init OK" {
                    saw_tab1 = true;
                } else if tab_id == tab2 && nav.title == "Immediate Create OK" {
                    saw_tab2 = true;
                }
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("IPC error: {err:?}"),
        }
    }

    assert!(
        saw_tab1,
        "expected immediate Navigate after Init to load /immediate-init"
    );
    assert!(
        saw_tab2,
        "expected immediate Navigate after CreateTab to load /immediate-create"
    );

    // Also verify SetTabSuspended(true) -> SetTabSuspended(false) + immediate Navigate loads cleanly.
    host.shell
        .tx
        .send(ShellToEngine::SetTabSuspended {
            tab_id: tab1,
            suspended: true,
        })
        .expect("suspend tab1");
    host.shell
        .tx
        .send(ShellToEngine::SetTabSuspended {
            tab_id: tab1,
            suspended: false,
        })
        .expect("wake tab1");
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab1,
            url: server.url("/immediate-create"),
        })
        .expect("immediate Navigate after wake");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |msg| {
            matches!(
                msg,
                EngineToShell::NavigationChanged { tab_id, nav }
                    if *tab_id == tab1 && nav.title == "Immediate Create OK"
            )
        })
        .is_some(),
        "expected immediate Navigate after SetTabSuspended(false) to load /immediate-create"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn test_7_eme_hook_resists_console_debug_wrapper_and_url_forgery() {
    let server = TestHttpServer::start(|path, _| match path {
        "/eme-hardened" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>Pending</title></head>
              <body>
                <script>
                  window.__stolenArgs = [];
                  const origDebug = console.debug;
                  console.debug = function(...args) {
                    window.__stolenArgs.push(args.map(String).join(' '));
                    return origDebug.apply(console, args);
                  };
                  // Attempt forged payload without valid nonce.
                  console.debug('__RUST_BROWSER_EME__:forged:' + JSON.stringify({
                    keySystem: 'com.forged.drm',
                    url: 'https://evil.example/forged'
                  }));
                  navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{
                    initDataTypes: ['cenc'],
                    videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }]
                  }]).then(
                    () => { document.title = 'UNEXPECTED_SUCCESS'; },
                    (err) => {
                      const leaked = window.__stolenArgs.some(
                        (s) => s.includes('__RUST_BROWSER_EME__:') && !s.includes(':forged:')
                      );
                      document.title = 'LEAKED:' + leaked + '|ERR:' + (err && err.name ? err.name : 'unknown');
                    }
                  );
                </script>
              </body>
            </html>"#,
        ),
        _ => HttpResponseSpec::not_found(),
    });

    let expected_url = server.url("/eme-hardened");
    let host = spawn_servo_host(true, None);
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 200, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: expected_url.clone(),
        })
        .expect("Init /eme-hardened");

    let mut saw_title = false;
    let mut saw_drm = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(saw_title && saw_drm) {
        match host.shell.rx.try_recv() {
            Ok(EngineToShell::NavigationChanged { tab_id, nav })
                if tab_id == tab1 && nav.title == "LEAKED:false|ERR:NotSupportedError" =>
            {
                saw_title = true;
            }
            Ok(EngineToShell::DrmDetected { info }) => {
                assert_ne!(info.key_system, "com.forged.drm");
                assert_eq!(info.tab_id, tab1);
                assert_eq!(info.key_system, "com.widevine.alpha");
                assert_eq!(
                    info.url, expected_url,
                    "DrmDetected.url must reflect actual tab URL, never forged page input"
                );
                saw_drm = true;
            }
            Ok(_) => {}
            Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
            Err(err) => panic!("IPC error: {err:?}"),
        }
    }

    assert!(
        saw_title,
        "expected wrapped console.debug not to intercept eme_nonce and EME to reject NotSupportedError"
    );
    assert!(
        saw_drm,
        "expected DrmDetected with real page URL despite console.debug wrapper"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn test_8_zoom_find_in_page_link_hover_context_menu_and_downloads() {
    let download_hits = Arc::new(AtomicUsize::new(0));
    let dl_hits_clone = download_hits.clone();

    let server = TestHttpServer::start(move |path, _| match path {
        "/page" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>Interactive Page</title></head>
              <body style="margin:0;">
                <a id="lnk" href="/target" style="position:fixed;left:10px;top:10px;width:180px;height:40px;display:block;background:rgb(30,90,200);">Visit Link</a>
                <img id="pic" src="/img.png" style="position:fixed;left:10px;top:60px;width:40px;height:40px;">
                <input id="box" type="text" value="hello" style="position:fixed;left:10px;top:110px;width:160px;height:30px;">
                <a id="dllnk" href="/dl/clicked.zip" style="position:fixed;left:200px;top:10px;width:100px;height:40px;display:block;background:rgb(200,90,30);">Download</a>
                <p style="margin-top:160px;">Alpha needle beta needle gamma</p>
              </body>
            </html>"#,
        ),
        "/target" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Target OK</title></head><body>ok</body></html>",
        ),
        "/img.png" => HttpResponseSpec::png_1x1(),
        "/dl/installer.dmg" => {
            dl_hits_clone.fetch_add(1, Ordering::Relaxed);
            HttpResponseSpec::html("binary")
        }
        _ => HttpResponseSpec::not_found(),
    });

    let host = spawn_servo_host(true, None);
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 240, 1.0),
            theme: ResolvedTheme::Light,
            initial_url: server.url("/page"),
        })
        .expect("Init /page");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(
                m,
                EngineToShell::NavigationChanged { tab_id, nav }
                    if *tab_id == tab1 && nav.title == "Interactive Page" && !nav.is_loading
            )
        })
        .is_some(),
        "expected /page load to complete"
    );

    // 1. SetZoom -> ZoomChanged
    host.shell
        .tx
        .send(ShellToEngine::SetZoom {
            tab_id: tab1,
            zoom_factor: 1.5,
        })
        .expect("SetZoom");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::ZoomChanged { tab_id, zoom_factor }
                    if *tab_id == tab1 && (*zoom_factor - 1.5).abs() < 0.01
            )
        })
        .is_some(),
        "expected ZoomChanged(1.5)"
    );

    // Reset zoom to 1.0 so coordinates match layout 1:1.
    host.shell
        .tx
        .send(ShellToEngine::SetZoom {
            tab_id: tab1,
            zoom_factor: 1.0,
        })
        .expect("reset SetZoom");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::ZoomChanged { tab_id, zoom_factor }
                    if *tab_id == tab1 && (*zoom_factor - 1.0).abs() < 0.01
            )
        })
        .is_some()
    );

    // 2. FindInPage + ClearFindInPage
    host.shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: "needle".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .expect("FindInPage #1");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::FindResult { tab_id, result }
                    if *tab_id == tab1 && result.active_match == 1 && result.total_matches == 2
            )
        })
        .is_some(),
        "expected FindResult 1/2"
    );

    host.shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id: tab1,
            query: FindInPageQuery {
                text: "needle".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: true,
            },
        })
        .expect("FindInPage next");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::FindResult { tab_id, result }
                    if *tab_id == tab1 && result.active_match == 2 && result.total_matches == 2
            )
        })
        .is_some(),
        "expected FindResult 2/2"
    );

    host.shell
        .tx
        .send(ShellToEngine::ClearFindInPage { tab_id: tab1 })
        .expect("ClearFindInPage");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::FindResult { tab_id, result }
                    if *tab_id == tab1 && result.active_match == 0 && result.total_matches == 0
            )
        })
        .is_some(),
        "expected FindResult 0/0 after clear"
    );

    // 3. LinkHovered on PointerMove over <a href="/target">
    host.shell
        .tx
        .send(ShellToEngine::Input {
            tab_id: tab1,
            event: InputEvent::PointerMove { x: 50.0, y: 25.0 },
        })
        .expect("PointerMove over link");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::LinkHovered { tab_id, url: Some(u) }
                    if *tab_id == tab1 && u.ends_with("/target")
            )
        })
        .is_some(),
        "expected LinkHovered with /target URL"
    );

    // 4. RequestContextMenu hit-tests (link, image, editable)
    host.shell
        .tx
        .send(ShellToEngine::RequestContextMenu {
            tab_id: tab1,
            x: 50.0,
            y: 25.0,
        })
        .expect("RequestContextMenu link");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::ContextMenuRequested { tab_id, payload }
                    if *tab_id == tab1
                        && payload.link_url.as_deref().is_some_and(|u| u.ends_with("/target"))
            )
        })
        .is_some(),
        "expected ContextMenuRequested with link_url"
    );

    host.shell
        .tx
        .send(ShellToEngine::RequestContextMenu {
            tab_id: tab1,
            x: 25.0,
            y: 75.0,
        })
        .expect("RequestContextMenu image");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::ContextMenuRequested { tab_id, payload }
                    if *tab_id == tab1
                        && payload.media_url.as_deref().is_some_and(|u| u.ends_with("/img.png"))
            )
        })
        .is_some(),
        "expected ContextMenuRequested with media_url"
    );

    host.shell
        .tx
        .send(ShellToEngine::RequestContextMenu {
            tab_id: tab1,
            x: 50.0,
            y: 120.0,
        })
        .expect("RequestContextMenu editable");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::ContextMenuRequested { tab_id, payload }
                    if *tab_id == tab1 && payload.editable
            )
        })
        .is_some(),
        "expected ContextMenuRequested with editable=true"
    );

    // 5. ContextMenuAction (SaveLinkAs + OpenLinkInNewTab)
    host.shell
        .tx
        .send(ShellToEngine::ContextMenuAction {
            tab_id: tab1,
            action: ContextMenuActionKind::SaveLinkAs {
                url: server.url("/dl/archive.zip"),
            },
        })
        .expect("SaveLinkAs");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::DownloadRequested { tab_id, suggested_filename, .. }
                    if *tab_id == tab1 && suggested_filename == "archive.zip"
            )
        })
        .is_some(),
        "expected DownloadRequested for SaveLinkAs"
    );

    host.shell
        .tx
        .send(ShellToEngine::ContextMenuAction {
            tab_id: tab1,
            action: ContextMenuActionKind::OpenLinkInNewTab {
                url: server.url("/target"),
            },
        })
        .expect("OpenLinkInNewTab");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::OpenNewTabRequested { parent_tab_id, url, .. }
                    if *parent_tab_id == tab1 && url.ends_with("/target")
            )
        })
        .is_some(),
        "expected OpenNewTabRequested for OpenLinkInNewTab"
    );

    // 6. Non-renderable download URLs intercepted on both Navigate and link click (request_navigation)
    host.shell
        .tx
        .send(ShellToEngine::Navigate {
            tab_id: tab1,
            url: server.url("/dl/installer.dmg"),
        })
        .expect("Navigate download URL");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::DownloadRequested { tab_id, suggested_filename, .. }
                    if *tab_id == tab1 && suggested_filename == "installer.dmg"
            )
        })
        .is_some(),
        "expected DownloadRequested for /dl/installer.dmg"
    );

    for down in [true, false] {
        let ev = if down {
            InputEvent::PointerDown {
                x: 240.0,
                y: 25.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            }
        } else {
            InputEvent::PointerUp {
                x: 240.0,
                y: 25.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            }
        };
        host.shell
            .tx
            .send(ShellToEngine::Input {
                tab_id: tab1,
                event: ev,
            })
            .expect("click #dllnk");
    }
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(5), |m| {
            matches!(
                m,
                EngineToShell::DownloadRequested { tab_id, suggested_filename, .. }
                    if *tab_id == tab1 && suggested_filename == "clicked.zip"
            )
        })
        .is_some(),
        "expected DownloadRequested for clicked /dl/clicked.zip via request_navigation"
    );
    assert_eq!(
        download_hits.load(Ordering::Relaxed),
        0,
        "download navigation must be cancelled before fetching body in Servo"
    );

    shutdown_and_assert_clean(host);
}

#[test]
fn test_9_window_open_request_create_new_and_privacy_decision_cache() {
    let server = TestHttpServer::start(|path, _| match path {
        "/opener" => HttpResponseSpec::html(
            r#"<!DOCTYPE html>
            <html>
              <head><title>Opener</title></head>
              <body style="margin:0;">
                <button id="btn" style="position:fixed;left:0;top:0;width:240px;height:160px;"
                  onclick="window.open('/popup', '_blank')">Open</button>
                <img src="/cached-pixel.png" width="1" height="1">
              </body>
            </html>"#,
        ),
        "/popup" => HttpResponseSpec::html(
            "<!DOCTYPE html><html><head><title>Popup OK</title></head><body>popup</body></html>",
        ),
        "/cached-pixel.png" => HttpResponseSpec::png_1x1(),
        _ => HttpResponseSpec::not_found(),
    });

    let pixel_eval_count = Arc::new(AtomicUsize::new(0));
    let pixel_eval_clone = pixel_eval_count.clone();

    let privacy_server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let privacy_name = privacy_server.server_name().to_owned();

    let privacy_thread = thread::spawn(move || {
        let rx = privacy_server.accept().expect("accept privacy client");
        while let Ok(req) = rx.recv() {
            match req {
                PrivacyRequest::EvaluateOnly {
                    url,
                    resource_kind,
                    reply_tx,
                    ..
                } => {
                    if url.contains("/cached-pixel.png") {
                        pixel_eval_clone.fetch_add(1, Ordering::Relaxed);
                    }
                    let event = PrivacyFilterEvent {
                        timestamp_ms: 0,
                        url,
                        source_host: "127.0.0.1".to_owned(),
                        resource_kind,
                        decision: PrivacyDecisionKind::Allowed,
                        rule: None,
                        source_list: None,
                        latency_us: 5,
                    };
                    let _ = reply_tx.send(PrivacyResponse::Allow { event });
                }
                PrivacyRequest::CosmeticForUrl { reply_tx, .. } => {
                    let _ = reply_tx.send(PrivacyResponse::CosmeticRules {
                        css: String::new(),
                        scriptlets: Vec::new(),
                        generichide: false,
                    });
                }
                PrivacyRequest::FilterHtml {
                    html_bytes,
                    reply_tx,
                    ..
                } => {
                    let _ = reply_tx.send(PrivacyResponse::FilteredHtml {
                        html_bytes,
                        stripped_count: 0,
                    });
                }
                PrivacyRequest::Shutdown => break,
            }
        }
    });

    let host = spawn_servo_host(true, Some(&privacy_name));
    let tab1 = TabId::new();

    host.shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(240, 160, 1.0),
            theme: ResolvedTheme::Dark,
            initial_url: server.url("/opener"),
        })
        .expect("Init /opener");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(
                m,
                EngineToShell::NavigationChanged { tab_id, nav }
                    if *tab_id == tab1 && nav.title == "Opener" && !nav.is_loading
            )
        })
        .is_some(),
        "expected /opener load to complete"
    );

    assert_eq!(
        pixel_eval_count.load(Ordering::Relaxed),
        1,
        "first load of /cached-pixel.png should query privacy broker once"
    );

    // Reload /opener -> /cached-pixel.png must hit the local privacy decision cache without IPC.
    host.shell
        .tx
        .send(ShellToEngine::Reload { tab_id: tab1 })
        .expect("Reload /opener");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(
                m,
                EngineToShell::NavigationChanged { tab_id, nav }
                    if *tab_id == tab1 && nav.title == "Opener" && !nav.is_loading
            )
        })
        .is_some()
    );
    assert_eq!(
        pixel_eval_count.load(Ordering::Relaxed),
        1,
        "repeated /cached-pixel.png load should use local privacy cache"
    );

    // UpdateCosmeticRules bumps policy_gen and invalidates cache.
    drain_pending_frames_and_events(&host);
    host.shell
        .tx
        .send(ShellToEngine::UpdateCosmeticRules {
            tab_id: tab1,
            css: String::new(),
            scriptlets: Vec::new(),
        })
        .expect("UpdateCosmeticRules");
    host.shell
        .tx
        .send(ShellToEngine::Reload { tab_id: tab1 })
        .expect("Reload after policy gen bump");
    assert!(
        wait_for_event(&host.shell, Duration::from_secs(15), |m| {
            matches!(
                m,
                EngineToShell::NavigationChanged { tab_id, nav }
                    if *tab_id == tab1 && nav.title == "Opener" && !nav.is_loading
            )
        })
        .is_some()
    );
    assert_eq!(
        pixel_eval_count.load(Ordering::Relaxed),
        2,
        "UpdateCosmeticRules must invalidate local privacy cache"
    );

    // Await a rendered frame after reload so layout & WebRender hit-testing for `#btn` are ready
    // even under parallel `cargo test` CPU contention.
    assert!(
        wait_for_rendered_frame(&host, tab1, Duration::from_secs(10)),
        "expected rendered frame after /opener reload before clicking #btn"
    );

    // Click #btn to trigger window.open('/popup', '_blank') -> request_create_new -> OpenNewTabRequested.
    host.shell
        .tx
        .send(ShellToEngine::Input {
            tab_id: tab1,
            event: InputEvent::PointerMove { x: 60.0, y: 40.0 },
        })
        .expect("move onto #btn");
    host.shell
        .tx
        .send(ShellToEngine::Input {
            tab_id: tab1,
            event: InputEvent::PointerDown {
                x: 60.0,
                y: 40.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
        })
        .expect("pointer down #btn");
    thread::sleep(Duration::from_millis(15));
    host.shell
        .tx
        .send(ShellToEngine::Input {
            tab_id: tab1,
            event: InputEvent::PointerUp {
                x: 60.0,
                y: 40.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
        })
        .expect("pointer up #btn");

    assert!(
        wait_for_event(&host.shell, Duration::from_secs(10), |m| {
            matches!(
                m,
                EngineToShell::OpenNewTabRequested {
                    parent_tab_id,
                    child_tab_id: Some(_),
                    url,
                    ..
                } if *parent_tab_id == tab1 && url.ends_with("/popup")
            )
        })
        .is_some(),
        "expected OpenNewTabRequested with child_tab_id for window.open('/popup')"
    );

    shutdown_and_assert_clean(host);
    let _ = privacy_thread.join();
}

#[test]
fn test_10_sandbox_self_test_succeeds_out_of_process() {
    let bin = env!("CARGO_BIN_EXE_servo-host");
    let output = Command::new(bin)
        .args(["--sandbox-self-test", "--proxy-port", "55979"])
        .output()
        .expect("run servo-host --sandbox-self-test");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "servo-host --sandbox-self-test failed: status={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("servo-host sandbox-self-test PASS"),
        "expected PASS line in stdout, got:\n{stdout}"
    );
    #[cfg(target_os = "macos")]
    {
        assert!(stdout.contains("enforced=true"), "stdout:\n{stdout}");
        assert!(stdout.contains("passwd_blocked=true"), "stdout:\n{stdout}");
        assert!(stdout.contains("ssh_blocked=true"), "stdout:\n{stdout}");
        assert!(
            stdout.contains("direct_network_blocked=true"),
            "stdout:\n{stdout}"
        );
    }
}
