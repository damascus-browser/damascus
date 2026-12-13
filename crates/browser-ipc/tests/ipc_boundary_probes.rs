use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use browser_core::{
    ContainerId, ContextMenuActionKind, ContextMenuPayload, FindInPageQuery, FindInPageResult,
    FramePacingMetrics, PrivacyDecisionKind, PrivacyFilterEvent, ResourceKind, TabId,
};
#[cfg(target_os = "macos")]
use browser_core::{CompositingPath, RenderedFrameMeta, RgbaColor};
use browser_ipc::sandbox::{
    SandboxAuditResult, SandboxConfig, apply_renderer_sandbox, run_sandbox_self_test_probes,
};
use browser_ipc::{
    EngineControlChannel, EngineControlServer, EngineToShell, PrivacyBrokerClient,
    PrivacyControlServer, PrivacyRequest, PrivacyResponse, ShellToEngine,
};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{
    MachSurfaceReceiver, MachSurfaceSender, PIXEL_FORMAT_32BGRA, SharedIosurface,
};
#[cfg(target_os = "macos")]
use std::time::Duration;

#[test]
fn rapid_multithreaded_privacy_ipc_mixed_requests_have_zero_cross_reply_corruption() {
    let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let name = server.server_name().to_owned();

    let processed = Arc::new(AtomicUsize::new(0));
    let processed_srv = Arc::clone(&processed);

    let server_thread = thread::spawn(move || {
        let rx = server.accept().expect("accept client");
        while let Ok(first) = rx.recv() {
            let mut batch = vec![first];
            // Opportunistically drain any concurrently arriving requests so we reply out-of-order
            // without ever deadlocking on tail threads!
            while batch.len() < 16 {
                match rx.try_recv() {
                    Ok(more) => batch.push(more),
                    Err(_) => break,
                }
            }
            let mut shutdown = false;
            for item in batch.drain(..).rev() {
                if matches!(item, PrivacyRequest::Shutdown) {
                    shutdown = true;
                } else {
                    dispatch_correlated_reply(item, &processed_srv);
                }
            }
            if shutdown {
                break;
            }
        }
    });

    let client = PrivacyBrokerClient::connect(&name).expect("connect PrivacyBrokerClient");
    let threads = 16usize;
    let iters = 25usize; // 400 total mixed requests across 16 concurrent threads

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let c = client.clone();
        handles.push(thread::spawn(move || {
            for iter in 0..iters {
                let tab_id = TabId::new();
                let kind = (tid + iter) % 3;
                match kind {
                    0 => {
                        let url = format!("https://worker-{tid}-req-{iter}.example/script.js");
                        let should_block = (tid + iter).is_multiple_of(2);
                        let url = if should_block {
                            format!("{url}?block=1")
                        } else {
                            url
                        };
                        let resp = c
                            .evaluate_only(
                                tab_id,
                                ContainerId::new(format!("c-{tid}")),
                                url.clone(),
                                Some(format!("https://site-{tid}.example/")),
                                Some(format!("https://site-{tid}.example/")),
                                ResourceKind::Script,
                                false,
                            )
                            .expect("evaluate_only");
                        match (should_block, resp) {
                            (true, PrivacyResponse::Blocked { event }) => {
                                assert_eq!(event.url, url, "EvaluateOnly URL mismatch");
                                assert_eq!(
                                    event.source_host,
                                    format!("tab:{tab_id}"),
                                    "EvaluateOnly TabId cross-reply corruption!"
                                );
                            }
                            (false, PrivacyResponse::Allow { event }) => {
                                assert_eq!(event.url, url, "EvaluateOnly URL mismatch");
                                assert_eq!(
                                    event.source_host,
                                    format!("tab:{tab_id}"),
                                    "EvaluateOnly TabId cross-reply corruption!"
                                );
                            }
                            other => panic!("EvaluateOnly variant mismatch for {tid}/{iter}: {other:?}"),
                        }
                    }
                    1 => {
                        let url = format!("https://cosmetic-{tid}-{iter}.example/page");
                        let resp = c
                            .cosmetic_for_url(tab_id, url.clone())
                            .expect("cosmetic_for_url");
                        match resp {
                            PrivacyResponse::CosmeticRules {
                                css,
                                scriptlets,
                                generichide,
                            } => {
                                assert_eq!(css, format!("/* {tab_id}:{url} */"));
                                assert_eq!(scriptlets, vec![format!("s-{tid}-{iter}")]);
                                assert_eq!(generichide, iter.is_multiple_of(2));
                            }
                            other => panic!("CosmeticForUrl variant mismatch: {other:?}"),
                        }
                    }
                    _ => {
                        let url = format!("https://html-{tid}-{iter}.example/doc");
                        let payload = format!("<div id=\"t-{tid}-{iter}-{tab_id}\">ok</div>").into_bytes();
                        let resp = c
                            .filter_html(tab_id, url, payload.clone())
                            .expect("filter_html");
                        match resp {
                            PrivacyResponse::FilteredHtml {
                                html_bytes,
                                stripped_count,
                            } => {
                                assert_eq!(html_bytes, payload, "FilterHtml payload mismatch");
                                assert_eq!(stripped_count, (tid * 100 + iter) as u64);
                            }
                            other => panic!("FilterHtml variant mismatch: {other:?}"),
                        }
                    }
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    client.shutdown().expect("shutdown");
    server_thread.join().expect("server thread panicked");
    assert_eq!(processed.load(Ordering::SeqCst), threads * iters);
}

fn dispatch_correlated_reply(req: PrivacyRequest, counter: &AtomicUsize) {
    counter.fetch_add(1, Ordering::SeqCst);
    match req {
        PrivacyRequest::EvaluateOnly {
            tab_id,
            url,
            resource_kind,
            reply_tx,
            ..
        } => {
            let blocked = url.contains("block=1");
            let event = PrivacyFilterEvent {
                timestamp_ms: 42,
                url,
                source_host: format!("tab:{tab_id}"),
                resource_kind,
                decision: if blocked {
                    PrivacyDecisionKind::BlockedAdblock
                } else {
                    PrivacyDecisionKind::Allowed
                },
                rule: None,
                source_list: None,
                latency_us: 1,
            };
            let resp = if blocked {
                PrivacyResponse::Blocked { event }
            } else {
                PrivacyResponse::Allow { event }
            };
            reply_tx.send(resp).expect("send EvaluateOnly reply");
        }
        PrivacyRequest::CosmeticForUrl {
            tab_id,
            url,
            reply_tx,
        } => {
            // Extract tid & iter from `https://cosmetic-{tid}-{iter}.example/page`
            let host_part = url
                .strip_prefix("https://cosmetic-")
                .and_then(|s| s.split('.').next())
                .unwrap_or("0-0");
            let iter: usize = host_part
                .split('-')
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            reply_tx
                .send(PrivacyResponse::CosmeticRules {
                    css: format!("/* {tab_id}:{url} */"),
                    scriptlets: vec![format!("s-{host_part}")],
                    generichide: iter.is_multiple_of(2),
                })
                .expect("send CosmeticForUrl reply");
        }
        PrivacyRequest::FilterHtml {
            url,
            html_bytes,
            reply_tx,
            ..
        } => {
            let host_part = url
                .strip_prefix("https://html-")
                .and_then(|s| s.split('.').next())
                .unwrap_or("0-0");
            let mut parts = host_part.split('-');
            let tid: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let iter: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            reply_tx
                .send(PrivacyResponse::FilteredHtml {
                    html_bytes,
                    stripped_count: tid * 100 + iter,
                })
                .expect("send FilterHtml reply");
        }
        PrivacyRequest::Shutdown => {}
    }
}

#[cfg(target_os = "macos")]
#[test]
fn frame_payload_y_flipped_tab_id_bytes_and_compositing_path_edge_roundtrip() {
    let receiver = MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver");
    let sender = MachSurfaceSender::connect(receiver.service_name()).expect("connect sender");
    let surface = SharedIosurface::new_bgra(16, 16).expect("allocate surface");
    assert_eq!(surface.pixel_format(), PIXEL_FORMAT_32BGRA);

    let edge_tab_ids = [
        TabId::from_bytes([0x00; 16]),
        TabId::from_bytes([0xFF; 16]),
        TabId::from_bytes([
            0xAA, 0x55, 0xAA, 0x55, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xFE, 0x01,
        ]),
        TabId::new(),
    ];

    let edge_paths = [
        CompositingPath::MacOsIosurfaceZeroCopy,
        CompositingPath::LinuxDmaBufZeroCopy,
        CompositingPath::HeadlessTest,
        CompositingPath::CpuReadbackFallback,
    ];

    let edge_metas = [
        RenderedFrameMeta {
            tab_id: edge_tab_ids[0],
            frame_id: 0,
            physical_width: 1,
            physical_height: 1,
            scale_factor: 0.5,
            background: RgbaColor::new(0, 0, 0, 0),
            y_flipped: false,
            compositing_path: edge_paths[0],
        },
        RenderedFrameMeta {
            tab_id: edge_tab_ids[1],
            frame_id: u64::MAX,
            physical_width: u32::MAX,
            physical_height: u32::MAX,
            scale_factor: 4.0,
            background: RgbaColor::new(255, 255, 255, 255),
            y_flipped: true,
            compositing_path: edge_paths[1],
        },
        RenderedFrameMeta {
            tab_id: edge_tab_ids[2],
            frame_id: 1 << 63,
            physical_width: 3840,
            physical_height: 2160,
            scale_factor: 1.25,
            background: RgbaColor::new(12, 34, 56, 254),
            y_flipped: false,
            compositing_path: edge_paths[2],
        },
        RenderedFrameMeta {
            tab_id: edge_tab_ids[3],
            frame_id: 42,
            physical_width: 16,
            physical_height: 16,
            scale_factor: 2.0,
            background: RgbaColor::DARK_BG,
            y_flipped: true,
            compositing_path: edge_paths[3],
        },
    ];

    for expected in edge_metas {
        sender
            .send_surface(expected, &surface)
            .expect("send edge FramePayload");
        let received = receiver
            .recv_timeout(Some(Duration::from_secs(2)))
            .expect("recv")
            .expect("frame present");
        assert_eq!(received.meta, expected);
        assert_eq!(received.meta.tab_id.as_bytes(), expected.tab_id.as_bytes());
        assert_eq!(received.meta.y_flipped, expected.y_flipped);
        assert_eq!(received.meta.compositing_path, expected.compositing_path);
    }

    // Exhaustively check CompositingPath::from_u8 for all 256 byte values
    for b in 0..=u8::MAX {
        let decoded = CompositingPath::from_u8(b);
        match b {
            0 => assert_eq!(decoded, CompositingPath::MacOsIosurfaceZeroCopy),
            1 => assert_eq!(decoded, CompositingPath::LinuxDmaBufZeroCopy),
            2 => assert_eq!(decoded, CompositingPath::HeadlessTest),
            _ => assert_eq!(decoded, CompositingPath::CpuReadbackFallback),
        }
    }

    assert!(!surface.is_in_use(), "fresh unpresented IOSurface should not be in use");
}

#[test]
fn new_m0_shell_and_engine_ipc_messages_roundtrip_over_control_channel() {
    let server = EngineControlServer::bind().expect("bind EngineControlServer");
    let name = server.server_name().to_owned();
    let tab_id = TabId::new();
    let child_id = TabId::new();

    let engine_thread = thread::spawn(move || {
        let ch = EngineControlChannel::connect(&name).expect("connect EngineControlChannel");
        let mut received_s2e = Vec::new();
        for _ in 0..6 {
            received_s2e.push(ch.rx.recv().expect("recv ShellToEngine"));
        }

        assert!(matches!(
            received_s2e[0],
            ShellToEngine::SetZoom { tab_id: tid, zoom_factor }
            if tid == tab_id && (zoom_factor - 1.25).abs() < f32::EPSILON
        ));
        assert!(matches!(
            &received_s2e[1],
            ShellToEngine::FindInPage { tab_id: tid, query }
            if *tid == tab_id && query.text == "rust" && !query.case_sensitive && query.forward
        ));
        assert!(matches!(
            received_s2e[2],
            ShellToEngine::ClearFindInPage { tab_id: tid } if tid == tab_id
        ));
        assert!(matches!(
            received_s2e[3],
            ShellToEngine::RequestContextMenu { tab_id: tid, .. } if tid == tab_id
        ));
        assert!(matches!(
            &received_s2e[4],
            ShellToEngine::ContextMenuAction {
                tab_id: tid,
                action: ContextMenuActionKind::SaveLinkAs { url }
            } if *tid == tab_id && url == "https://example.org/file.zip"
        ));
        assert!(matches!(
            &received_s2e[5],
            ShellToEngine::TriggerDownload {
                tab_id: Some(tid),
                url,
                suggested_filename: Some(name)
            } if *tid == tab_id && url == "https://example.org/file.zip" && name == "file.zip"
        ));

        ch.tx
            .send(EngineToShell::LinkHovered {
                tab_id,
                url: Some("https://servo.org/".to_owned()),
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::FindResult {
                tab_id,
                result: FindInPageResult {
                    active_match: 2,
                    total_matches: 5,
                },
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::ZoomChanged {
                tab_id,
                zoom_factor: 1.25,
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::ContextMenuRequested {
                tab_id,
                payload: ContextMenuPayload {
                    x: 100,
                    y: 200,
                    link_url: Some("https://example.org/".to_owned()),
                    media_url: None,
                    selection_text: Some("hello".to_owned()),
                    editable: false,
                    can_go_back: true,
                    can_go_forward: false,
                },
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::OpenNewTabRequested {
                parent_tab_id: tab_id,
                child_tab_id: Some(child_id),
                url: "https://example.org/new".to_owned(),
                background: true,
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::DownloadRequested {
                tab_id,
                url: "https://example.org/archive.tar.gz".to_owned(),
                suggested_filename: "archive.tar.gz".to_owned(),
            })
            .unwrap();
        ch.tx
            .send(EngineToShell::FramePacingTelemetry {
                tab_id,
                metrics: FramePacingMetrics {
                    dropped_busy_frames: 1,
                    triple_buffer_rotations: 120,
                    avg_frame_interval_us: 8_333,
                    p95_frame_interval_us: 9_100,
                },
            })
            .unwrap();
    });

    let shell = server.accept().expect("accept EngineControlServer");
    shell
        .tx
        .send(ShellToEngine::SetZoom {
            tab_id,
            zoom_factor: 1.25,
        })
        .unwrap();
    shell
        .tx
        .send(ShellToEngine::FindInPage {
            tab_id,
            query: FindInPageQuery {
                text: "rust".to_owned(),
                case_sensitive: false,
                forward: true,
                find_next: false,
            },
        })
        .unwrap();
    shell
        .tx
        .send(ShellToEngine::ClearFindInPage { tab_id })
        .unwrap();
    shell
        .tx
        .send(ShellToEngine::RequestContextMenu {
            tab_id,
            x: 10.0,
            y: 20.0,
        })
        .unwrap();
    shell
        .tx
        .send(ShellToEngine::ContextMenuAction {
            tab_id,
            action: ContextMenuActionKind::SaveLinkAs {
                url: "https://example.org/file.zip".to_owned(),
            },
        })
        .unwrap();
    shell
        .tx
        .send(ShellToEngine::TriggerDownload {
            tab_id: Some(tab_id),
            url: "https://example.org/file.zip".to_owned(),
            suggested_filename: Some("file.zip".to_owned()),
        })
        .unwrap();

    let mut events = Vec::new();
    for _ in 0..7 {
        events.push(shell.rx.recv().expect("recv EngineToShell"));
    }

    assert!(matches!(
        &events[0],
        EngineToShell::LinkHovered { tab_id: tid, url: Some(u) }
        if *tid == tab_id && u == "https://servo.org/"
    ));
    assert!(matches!(
        &events[1],
        EngineToShell::FindResult {
            tab_id: tid,
            result: FindInPageResult { active_match: 2, total_matches: 5 }
        } if *tid == tab_id
    ));
    assert!(matches!(
        &events[2],
        EngineToShell::ZoomChanged { tab_id: tid, zoom_factor }
        if *tid == tab_id && (*zoom_factor - 1.25).abs() < f32::EPSILON
    ));
    assert!(matches!(
        &events[3],
        EngineToShell::ContextMenuRequested { tab_id: tid, payload }
        if *tid == tab_id && payload.can_go_back && payload.x == 100 && payload.y == 200
    ));
    assert!(matches!(
        &events[4],
        EngineToShell::OpenNewTabRequested {
            parent_tab_id,
            child_tab_id: Some(cid),
            url,
            background: true
        } if *parent_tab_id == tab_id && *cid == child_id && url == "https://example.org/new"
    ));
    assert!(matches!(
        &events[5],
        EngineToShell::DownloadRequested { tab_id: tid, suggested_filename, .. }
        if *tid == tab_id && suggested_filename == "archive.tar.gz"
    ));
    assert!(matches!(
        &events[6],
        EngineToShell::FramePacingTelemetry { tab_id: tid, metrics }
        if *tid == tab_id && metrics.triple_buffer_rotations == 120
    ));

    engine_thread.join().expect("engine thread joined");
}

#[test]
fn privacy_response_cache_ttl_and_sandbox_contract() {
    if std::env::var_os("RUST_BROWSER_IPC_SANDBOX_CHILD").is_some() {
        let cfg = SandboxConfig::default();
        apply_renderer_sandbox(&cfg).expect("apply_renderer_sandbox in isolated child");
        let audit = run_sandbox_self_test_probes();
        if cfg!(target_os = "macos") {
            assert!(
                audit.enforced && audit.passwd_blocked && audit.ssh_blocked && audit.direct_network_blocked,
                "expected macOS Seatbelt enforcement in child process: {audit:?}"
            );
        } else if cfg!(target_os = "linux") {
            assert!(
                audit.enforced && audit.passwd_blocked && audit.ssh_blocked,
                "expected Linux Landlock enforcement in child process: {audit:?}"
            );
        } else {
            assert!(!audit.enforced);
        }
        return;
    }

    let base_event = PrivacyFilterEvent {
        timestamp_ms: 1,
        url: "https://cdn.example/app.js".to_owned(),
        source_host: "example.org".to_owned(),
        resource_kind: ResourceKind::Script,
        decision: PrivacyDecisionKind::Allowed,
        rule: None,
        source_list: None,
        latency_us: 10,
    };
    assert_eq!(
        PrivacyResponse::Allow {
            event: base_event.clone()
        }
        .cache_ttl_secs(),
        60
    );
    assert_eq!(
        PrivacyResponse::Blocked {
            event: PrivacyFilterEvent {
                decision: PrivacyDecisionKind::BlockedAdblock,
                ..base_event.clone()
            }
        }
        .cache_ttl_secs(),
        60
    );
    assert_eq!(
        PrivacyResponse::RedirectSanitized {
            sanitized_url: "https://example.org/".to_owned(),
            event: PrivacyFilterEvent {
                decision: PrivacyDecisionKind::SanitizedUrl,
                resource_kind: ResourceKind::Document,
                ..base_event
            }
        }
        .cache_ttl_secs(),
        0
    );
    assert_eq!(
        PrivacyResponse::CosmeticRules {
            css: String::new(),
            scriptlets: vec![],
            generichide: false,
        }
        .cache_ttl_secs(),
        0
    );

    // Verify sandbox config & audit contracts in-process without tainting the shared test runner.
    let cfg = SandboxConfig {
        container_dir: Some(std::path::PathBuf::from("/tmp/container")),
        proxy_port: Some(8080),
        devtools_port: None,
        extra_read_paths: vec![std::path::PathBuf::from("/nix/store")],
    };
    assert_eq!(cfg.proxy_port, Some(8080));
    assert_eq!(
        cfg.container_dir.as_deref(),
        Some(std::path::Path::new("/tmp/container"))
    );
    assert_eq!(cfg.extra_read_paths.len(), 1);
    assert_eq!(cfg.clone(), cfg);

    let audit = SandboxAuditResult::default();
    assert!(!audit.enforced);
    assert_eq!(audit.clone(), audit);

    let _sandbox_fn: fn(&SandboxConfig) -> anyhow::Result<()> = apply_renderer_sandbox;

    // Verify irreversible `apply_renderer_sandbox` + negative probes in an isolated child process
    // so sibling IPC/Mach tests in this test binary are never sandboxed.
    let exe = std::env::current_exe().expect("current_exe");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("privacy_response_cache_ttl_and_sandbox_contract")
        .env("RUST_BROWSER_IPC_SANDBOX_CHILD", "1")
        .output()
        .expect("spawn isolated sandbox child test");
    assert!(
        output.status.success(),
        "isolated sandbox child failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
