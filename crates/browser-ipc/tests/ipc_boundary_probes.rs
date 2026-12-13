use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use browser_core::{
    CompositingPath, ContainerId, PrivacyDecisionKind, PrivacyFilterEvent, ResourceKind,
    RgbaColor, RenderedFrameMeta, TabId,
};
use browser_ipc::{PrivacyBrokerClient, PrivacyControlServer, PrivacyRequest, PrivacyResponse};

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
}
