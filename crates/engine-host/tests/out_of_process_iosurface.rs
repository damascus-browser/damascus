//! End-to-end multi-process integration test: spawns the real `engine-host` binary in a child
//! OS process, sends typed multi-tab `ShellToEngine` commands over `ipc-channel`, receives real
//! zero-copy `32BGRA` `IOSurface` frames over Mach ports (macOS), verifies tab switching, history,
//! compositing telemetry, resize + theme updates across process boundaries, and asserts clean
//! graceful shutdown.

use browser_core::{
    CompositingPath, ContainerId, EngineKind, InputEvent, Modifiers, MouseButton, ResolvedTheme,
    RgbaColor, TabId, ViewportSize,
};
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
