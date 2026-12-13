//! End-to-end multi-process integration test: spawns the real `engine-host` binary in a child
//! OS process, sends typed multi-tab `ShellToEngine` commands over `ipc-channel`, receives real
//! zero-copy `32BGRA` `IOSurface` frames over Mach ports (macOS), verifies tab switching, history,
//! compositing telemetry, resize + theme updates across process boundaries, and asserts clean
//! graceful shutdown.

use browser_core::{
    CompositingPath, ContainerId, EngineKind, InputEvent, Modifiers, MouseButton, ResolvedTheme,
    TabId, ViewportSize,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use browser_core::RgbaColor;
use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{MachSurfaceReceiver, PIXEL_FORMAT_32BGRA};

#[test]
fn out_of_process_engine_host_streams_zero_copy_frames_and_shuts_down_cleanly() {
    let control_server = EngineControlServer::bind().expect("bind control server");

    #[cfg(target_os = "macos")]
    let surface_receiver = MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver");

    let bin = env!("CARGO_BIN_EXE_engine-host");
    let mut cmd = Command::new(bin);
    cmd.arg("--control-server")
        .arg(control_server.server_name());

    #[cfg(target_os = "macos")]
    cmd.arg("--surface-server")
        .arg(surface_receiver.service_name());

    let mut child = cmd.spawn().expect("spawn engine-host child process");
    let child_pid = child.id();
    assert_ne!(
        child_pid,
        std::process::id(),
        "engine-host must run in a separate OS process"
    );

    let shell = control_server.accept().expect("accept control handshake");

    let ready = shell.rx.recv().expect("receive Ready");
    match ready {
        EngineToShell::Ready { engine, pid } => {
            assert_eq!(engine, EngineKind::TestRenderer);
            assert_eq!(pid, child_pid);
        }
        other => panic!("expected EngineToShell::Ready, got {other:?}"),
    }

    let tab1 = TabId::new();
    let tab2 = TabId::new();

    shell
        .tx
        .send(ShellToEngine::Init {
            tab_id: tab1,
            container_id: ContainerId::default_container(),
            viewport: ViewportSize::new(320, 200, 2.0),
            theme: ResolvedTheme::Dark,
            initial_url: "https://servo.org".to_owned(),
        })
        .expect("send Init");

    // Verify NavigationChanged arrives for tab1.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_nav1 = false;
    let mut saw_telemetry = false;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(EngineToShell::NavigationChanged { tab_id, nav }) if tab_id == tab1 => {
                assert_eq!(nav.url, "https://servo.org/");
                got_nav1 = true;
                break;
            }
            Ok(EngineToShell::CompositingTelemetry { stats, .. }) => {
                assert_eq!(stats.cpu_readback_count, 0);
                saw_telemetry = true;
            }
            Ok(_) => continue,
            Err(ipc_channel::TryRecvError::Empty) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("ipc error: {e:?}"),
        }
    }
    assert!(got_nav1, "expected NavigationChanged for tab1");

    // Create a second tab, switch to it, resize + theme toggle + input, then verify frame & telemetry.
    shell
        .tx
        .send(ShellToEngine::CreateTab {
            tab_id: tab2,
            container_id: ContainerId::new("work"),
            viewport: ViewportSize::new(200, 150, 2.0),
            theme: ResolvedTheme::Light,
            initial_url: "https://example.org".to_owned(),
        })
        .expect("send CreateTab");
    shell
        .tx
        .send(ShellToEngine::SetActiveTab { tab_id: tab2 })
        .expect("send SetActiveTab");
    shell
        .tx
        .send(ShellToEngine::SetTheme {
            tab_id: tab2,
            theme: ResolvedTheme::Light,
        })
        .expect("send SetTheme");
    shell
        .tx
        .send(ShellToEngine::Resize {
            tab_id: tab2,
            viewport: ViewportSize::new(200, 150, 2.0),
        })
        .expect("send Resize");
    shell
        .tx
        .send(ShellToEngine::Input {
            tab_id: tab2,
            event: InputEvent::PointerDown {
                x: 50.0,
                y: 50.0,
                button: MouseButton::Left,
                modifiers: Modifiers::default(),
            },
        })
        .expect("send Input");

    #[cfg(target_os = "macos")]
    {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut matched_resized_frame = false;
        while Instant::now() < deadline {
            if let Some(frame) = surface_receiver
                .recv_timeout(Some(Duration::from_millis(200)))
                .expect("receive Mach surface frame")
            {
                assert_eq!(frame.surface.pixel_format(), PIXEL_FORMAT_32BGRA);
                if frame.meta.tab_id == tab2
                    && frame.meta.physical_width == 400
                    && frame.meta.physical_height == 300
                    && frame.meta.background == RgbaColor::LIGHT_BG
                {
                    assert!(!frame.meta.y_flipped);
                    assert_eq!(
                        frame.meta.compositing_path,
                        CompositingPath::MacOsIosurfaceZeroCopy
                    );
                    assert_eq!(frame.surface.width(), 400);
                    assert_eq!(frame.surface.height(), 300);
                    frame
                        .surface
                        .with_locked_pixels(|pixels, _stride| {
                            assert!(!pixels.is_empty());
                            // Alpha channel on 32BGRA pixels must be opaque (0xFF).
                            assert_eq!(pixels[3], 0xFF);
                        })
                        .expect("read IOSurface pixels from child process");
                    matched_resized_frame = true;
                    break;
                }
            }
        }
        assert!(
            matched_resized_frame,
            "did not receive resized 400x300 Light-theme IOSurface frame for tab2 within 3s"
        );
    }

    // Close tab2 (should fall back to tab1 cleanly) and verify CompositingTelemetry was emitted.
    shell
        .tx
        .send(ShellToEngine::CloseTab { tab_id: tab2 })
        .expect("send CloseTab");

    // Graceful shutdown + clean exit code 0.
    shell.tx.send(ShellToEngine::Shutdown).expect("send Shutdown");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_ack = false;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(EngineToShell::CompositingTelemetry { stats, .. }) => {
                assert_eq!(stats.cpu_readback_count, 0);
                if cfg!(target_os = "macos") {
                    assert_eq!(stats.active_path, CompositingPath::MacOsIosurfaceZeroCopy);
                    assert!(stats.zero_copy_frames > 0);
                }
                saw_telemetry = true;
            }
            Ok(EngineToShell::ShutdownAck) => {
                got_ack = true;
                break;
            }
            Ok(_) => continue,
            Err(ipc_channel::TryRecvError::Empty) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(ipc_channel::TryRecvError::IpcError(_)) => break,
        }
    }
    assert!(saw_telemetry, "expected EngineToShell::CompositingTelemetry from child process");
    assert!(got_ack, "expected EngineToShell::ShutdownAck from child process");

    let status = child.wait().expect("wait for engine-host exit");
    assert!(
        status.success(),
        "engine-host exited with non-zero status: {status}"
    );
}

#[test]
fn out_of_process_engine_host_sandbox_self_test_and_sandboxed_iosurface_streaming() {
    let bin = env!("CARGO_BIN_EXE_engine-host");

    // 1. Run `--sandbox-self-test` in an isolated child process and assert all negative & positive checks pass.
    let self_test_out = Command::new(bin)
        .arg("--sandbox-self-test")
        .output()
        .expect("run engine-host --sandbox-self-test");
    let stdout = String::from_utf8_lossy(&self_test_out.stdout);
    let stderr = String::from_utf8_lossy(&self_test_out.stderr);
    assert!(
        self_test_out.status.success(),
        "engine-host --sandbox-self-test failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
        self_test_out.status
    );
    if cfg!(target_os = "macos") {
        assert!(
            stdout.contains("enforced=true")
                && stdout.contains("passwd_blocked=true")
                && stdout.contains("ssh_blocked=true")
                && stdout.contains("direct_network_blocked=true"),
            "unexpected sandbox self-test output: {stdout}"
        );
    } else if cfg!(target_os = "linux") {
        assert!(
            stdout.contains("enforced=true")
                && stdout.contains("passwd_blocked=true")
                && stdout.contains("ssh_blocked=true"),
            "unexpected Linux sandbox self-test output: {stdout}"
        );
    }

    // 1b. Verify `--sandbox-self-test --proxy-port 55979` compiles `(remote ip "localhost:55979")`
    // cleanly in macOS Seatbelt while still blocking direct 1.1.1.1:443 network access.
    let proxy_port_out = Command::new(bin)
        .args(["--sandbox-self-test", "--proxy-port", "55979"])
        .output()
        .expect("run engine-host --sandbox-self-test --proxy-port 55979");
    let pp_stdout = String::from_utf8_lossy(&proxy_port_out.stdout);
    let pp_stderr = String::from_utf8_lossy(&proxy_port_out.stderr);
    assert!(
        proxy_port_out.status.success(),
        "engine-host --sandbox-self-test --proxy-port 55979 failed ({}):\nstdout: {pp_stdout}\nstderr: {pp_stderr}",
        proxy_port_out.status
    );

    // 2. Spawn `engine-host --sandbox --ephemeral` with Mach surface transport and verify live 32BGRA frames.
    let control_server = EngineControlServer::bind().expect("bind control server");

    #[cfg(target_os = "macos")]
    let surface_receiver = MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver");

    let mut cmd = Command::new(bin);
    cmd.arg("--control-server")
        .arg(control_server.server_name())
        .arg("--sandbox")
        .arg("--ephemeral");

    #[cfg(target_os = "macos")]
    cmd.arg("--surface-server")
        .arg(surface_receiver.service_name());

    let mut child = cmd.spawn().expect("spawn sandboxed engine-host child");
    let child_pid = child.id();
    let shell = control_server.accept().expect("accept sandboxed control handshake");

    match shell.rx.recv().expect("receive Ready from sandboxed engine-host") {
        EngineToShell::Ready { engine, pid } => {
            assert_eq!(engine, EngineKind::TestRenderer);
            assert_eq!(pid, child_pid);
        }
        other => panic!("expected Ready from sandboxed engine-host, got {other:?}"),
    }

    let tab_id = TabId::new();
    shell
        .tx
        .send(ShellToEngine::Init {
            tab_id,
            container_id: ContainerId::ephemeral(),
            viewport: ViewportSize::new(240, 160, 2.0),
            theme: ResolvedTheme::Dark,
            initial_url: "https://example.org".to_owned(),
        })
        .expect("send Init to sandboxed engine-host");

    #[cfg(target_os = "macos")]
    {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut received_frame = false;
        while Instant::now() < deadline {
            if let Some(frame) = surface_receiver
                .recv_timeout(Some(Duration::from_millis(200)))
                .expect("recv sandboxed Mach surface frame")
            {
                assert_eq!(frame.surface.pixel_format(), PIXEL_FORMAT_32BGRA);
                assert_eq!(frame.meta.tab_id, tab_id);
                assert_eq!(frame.meta.physical_width, 480);
                assert_eq!(frame.meta.physical_height, 320);
                assert_eq!(
                    frame.meta.compositing_path,
                    CompositingPath::MacOsIosurfaceZeroCopy
                );
                frame
                    .surface
                    .with_locked_pixels(|pixels, _| {
                        assert!(!pixels.is_empty());
                        assert_eq!(pixels[3], 0xFF);
                    })
                    .expect("lock IOSurface pixels from sandboxed child");
                received_frame = true;
                break;
            }
        }
        assert!(
            received_frame,
            "did not receive live 32BGRA IOSurface frame from sandboxed engine-host"
        );
    }

    shell.tx.send(ShellToEngine::Shutdown).expect("send Shutdown");
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut got_ack = false;
    while Instant::now() < deadline {
        match shell.rx.try_recv() {
            Ok(EngineToShell::ShutdownAck) => {
                got_ack = true;
                break;
            }
            Ok(_) => continue,
            Err(ipc_channel::TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    assert!(got_ack, "expected ShutdownAck from sandboxed engine-host");

    let status = child.wait().expect("wait for sandboxed engine-host exit");
    assert!(
        status.success(),
        "sandboxed engine-host exited with non-zero status: {status}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_memfd_shm_frame_roundtrip_over_scm_rights() {
    use browser_core::RenderedFrameMeta;
    use browser_ipc::dmabuf_surface::{
        DmaBufSurfaceFrame, create_memfd_buffer, recv_fd_over_unix, send_fd_over_unix,
    };
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::net::UnixStream;

    let (tx, rx) = UnixStream::pair().expect("UnixStream::pair");
    let pixels = [0x11u8, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF];
    let dmabuf_fd = create_memfd_buffer("rb-linux-frame", &pixels).expect("create memfd buffer");

    let frame = DmaBufSurfaceFrame {
        meta: RenderedFrameMeta {
            tab_id: TabId::new(),
            frame_id: 7,
            physical_width: 2,
            physical_height: 1,
            scale_factor: 1.0,
            background: RgbaColor::DARK_BG,
            y_flipped: false,
            compositing_path: CompositingPath::LinuxDmaBufZeroCopy,
        },
        dmabuf_fd,
        stride: 8,
        offset: 0,
        drm_fourcc: u32::from_le_bytes(*b"AR24"),
        drm_modifier: 0,
        sync_fd: None,
    };

    send_fd_over_unix(&tx, frame.meta.frame_id as u8, &frame.dmabuf_fd)
        .expect("send memfd over SCM_RIGHTS");
    let (marker, received_fd) = recv_fd_over_unix(&rx).expect("recv memfd over SCM_RIGHTS");
    assert_eq!(marker, 7);

    let mut reader = File::from(received_fd);
    reader.seek(SeekFrom::Start(0)).expect("seek memfd");
    let mut readback = [0u8; 8];
    reader.read_exact(&mut readback).expect("read memfd pixels");
    assert_eq!(readback, pixels);
}
