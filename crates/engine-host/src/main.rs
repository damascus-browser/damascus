//! Out-of-process sandboxed renderer daemon (`engine-host`).
//!
//! Spawned by `browser-shell` with:
//! `engine-host --control-server <ipc-name> [--surface-server <mach-name>] [--sandbox] [--container-dir <path>] [--ephemeral] [--proxy-port <u16>]`
//! or `--sandbox-self-test`.

mod test_renderer;

use anyhow::{Context, Result, bail};
use browser_core::{EngineBackend, InputEvent, ResolvedTheme, TabId, ViewportSize};
use browser_ipc::sandbox::{SandboxConfig, apply_renderer_sandbox, run_sandbox_self_test};
use browser_ipc::{EngineControlChannel, EngineToShell, ShellToEngine};
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};
use test_renderer::TestRenderer;
use tracing::{error, info, warn};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceSender;

#[derive(Debug, Default, PartialEq, Eq)]
struct CliArgs {
    control_server: Option<String>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    surface_server: Option<String>,
    sandbox: bool,
    sandbox_self_test: bool,
    container_dir: Option<PathBuf>,
    ephemeral: bool,
    proxy_port: Option<u16>,
}

fn parse_args_from<I>(args: I) -> Result<CliArgs>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut out = CliArgs::default();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--control-server" => {
                out.control_server = Some(
                    iter.next()
                        .context("missing value for --control-server")?,
                );
            }
            "--surface-server" => {
                out.surface_server = Some(
                    iter.next()
                        .context("missing value for --surface-server")?,
                );
            }
            "--sandbox" => out.sandbox = true,
            "--sandbox-self-test" => out.sandbox_self_test = true,
            "--container-dir" => {
                let raw = iter.next().context("missing value for --container-dir")?;
                out.container_dir = Some(PathBuf::from(raw));
            }
            "--ephemeral" => out.ephemeral = true,
            "--proxy-port" => {
                let raw = iter.next().context("missing value for --proxy-port")?;
                let port = raw
                    .parse::<u16>()
                    .with_context(|| format!("invalid --proxy-port value '{raw}'"))?;
                if port == 0 {
                    bail!("--proxy-port cannot be 0");
                }
                out.proxy_port = Some(port);
            }
            other => bail!("unknown engine-host flag: {other}"),
        }
    }

    if !out.sandbox_self_test && out.control_server.is_none() {
        bail!("missing required --control-server <name>");
    }

    Ok(out)
}

enum IpcEvent {
    Command(ShellToEngine),
    Closed,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = parse_args_from(env::args().skip(1))?;

    let sandbox_cfg = SandboxConfig {
        container_dir: if cli.ephemeral {
            None
        } else {
            cli.container_dir.clone()
        },
        proxy_port: cli.proxy_port,
        devtools_port: None,
        extra_read_paths: Vec::new(),
    };

    if cli.sandbox_self_test {
        let audit = run_sandbox_self_test(&sandbox_cfg)?;
        println!(
            "engine-host sandbox-self-test PASS: enforced={} passwd_blocked={} ssh_blocked={} direct_network_blocked={} detail=\"{}\"",
            audit.enforced,
            audit.passwd_blocked,
            audit.ssh_blocked,
            audit.direct_network_blocked,
            audit.detail
        );
        return Ok(());
    }

    let control_server = cli
        .control_server
        .as_deref()
        .context("missing required --control-server <name>")?;

    // Phase 1 (Pre-Sandbox Bootstrap): ensure container dir, connect control & Mach surface IPC.
    if let Some(dir) = &sandbox_cfg.container_dir {
        std::fs::create_dir_all(dir).with_context(|| {
            format!("failed to create container directory '{}'", dir.display())
        })?;
    }

    let control = EngineControlChannel::connect(control_server)?;

    #[cfg(target_os = "macos")]
    let surface_sender = cli
        .surface_server
        .as_deref()
        .map(MachSurfaceSender::connect)
        .transpose()?;

    let mut renderer = TestRenderer::new(ViewportSize::default(), ResolvedTheme::Dark);

    // Phase 2 (Fail-Closed Seatbelt Activation).
    if cli.sandbox {
        apply_renderer_sandbox(&sandbox_cfg)
            .context("fail-closed: engine-host renderer sandbox activation failed")?;
        info!(
            proxy_port = ?sandbox_cfg.proxy_port,
            has_container_dir = sandbox_cfg.container_dir.is_some(),
            "macOS Seatbelt SBPL sandbox activated for engine-host"
        );
    }

    let pid = std::process::id();
    info!(pid, engine = ?renderer.kind(), "engine-host connected to browser-shell");
    control
        .tx
        .send(EngineToShell::Ready {
            engine: renderer.kind(),
            pid,
        })
        .context("failed to send EngineToShell::Ready")?;

    // Bridge blocking IPC reads onto an mpsc channel so the render loop blocks cleanly when idle
    // (0% CPU) and uses `recv_timeout` for 120Hz pacing only while animating.
    let (ipc_tx, ipc_rx) = mpsc::channel::<IpcEvent>();
    let control_rx = control.rx;
    let ipc_reader = thread::Builder::new()
        .name("engine-host-ipc-rx".to_owned())
        .spawn(move || {
            while let Ok(msg) = control_rx.recv() {
                let is_shutdown = matches!(msg, ShellToEngine::Shutdown);
                if ipc_tx.send(IpcEvent::Command(msg)).is_err() || is_shutdown {
                    break;
                }
            }
            let _ = ipc_tx.send(IpcEvent::Closed);
        })
        .context("failed to spawn engine-host IPC reader thread")?;

    let frame_interval = Duration::from_micros(8_333);
    let mut next_tick = Instant::now();
    let mut running = true;
    let mut control_closed_or_shutdown = false;
    let mut needs_present = false;
    let mut animating_frames_left: u32 = 0;
    let mut telemetry_tick: u64 = 0;

    while running {
        let first_event = if needs_present {
            ipc_rx.try_recv().ok()
        } else if animating_frames_left > 0 {
            let now = Instant::now();
            let timeout = next_tick.saturating_duration_since(now);
            match ipc_rx.recv_timeout(timeout) {
                Ok(ev) => Some(ev),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => {
                    control_closed_or_shutdown = true;
                    break;
                }
            }
        } else {
            match ipc_rx.recv() {
                Ok(ev) => Some(ev),
                Err(_) => {
                    control_closed_or_shutdown = true;
                    break;
                }
            }
        };

        // Drain all queued control messages non-blockingly and coalesce rapid Resize events per tab.
        let mut pending_resizes: HashMap<TabId, ViewportSize> = HashMap::new();
        for ev in first_event.into_iter().chain(ipc_rx.try_iter()) {
            match ev {
                IpcEvent::Command(msg) => match msg {
                    ShellToEngine::Init {
                        tab_id,
                        container_id,
                        viewport,
                        theme,
                        initial_url,
                    } => {
                        match renderer.init_tab(tab_id, container_id, viewport, theme, &initial_url)
                        {
                            Ok(nav) => {
                                let _ = control
                                    .tx
                                    .send(EngineToShell::NavigationChanged { tab_id, nav });
                                needs_present = true;
                            }
                            Err(e) => {
                                let _ = control.tx.send(EngineToShell::Error {
                                    tab_id: Some(tab_id),
                                    message: e.to_string(),
                                });
                            }
                        }
                    }
                    ShellToEngine::CreateTab {
                        tab_id,
                        container_id,
                        viewport,
                        theme,
                        initial_url,
                    } => {
                        match renderer.create_tab(
                            tab_id,
                            container_id,
                            viewport,
                            theme,
                            &initial_url,
                            false,
                        ) {
                            Ok(nav) => {
                                let _ = control
                                    .tx
                                    .send(EngineToShell::NavigationChanged { tab_id, nav });
                                needs_present = true;
                            }
                            Err(e) => {
                                let _ = control.tx.send(EngineToShell::Error {
                                    tab_id: Some(tab_id),
                                    message: e.to_string(),
                                });
                            }
                        }
                    }
                    ShellToEngine::CloseTab { tab_id } => {
                        pending_resizes.remove(&tab_id);
                        renderer.close_tab(tab_id);
                        needs_present = true;
                    }
                    ShellToEngine::SetActiveTab { tab_id } => {
                        if let Err(e) = renderer.set_active_tab(tab_id) {
                            let _ = control.tx.send(EngineToShell::Error {
                                tab_id: Some(tab_id),
                                message: e.to_string(),
                            });
                        } else {
                            needs_present = true;
                        }
                    }
                    ShellToEngine::SetTabSuspended { tab_id, suspended } => {
                        renderer.set_tab_suspended(tab_id, suspended);
                        if !suspended {
                            needs_present = true;
                        }
                    }
                    ShellToEngine::Resize { tab_id, viewport } => {
                        pending_resizes.insert(tab_id, viewport);
                        needs_present = true;
                    }
                    ShellToEngine::Navigate { tab_id, url } => {
                        match renderer.navigate_tab(tab_id, &url) {
                            Ok(nav) => {
                                let _ = control
                                    .tx
                                    .send(EngineToShell::NavigationChanged { tab_id, nav });
                                needs_present = true;
                            }
                            Err(e) => {
                                let _ = control.tx.send(EngineToShell::Error {
                                    tab_id: Some(tab_id),
                                    message: e.to_string(),
                                });
                            }
                        }
                    }
                    ShellToEngine::Reload { tab_id } => match renderer.reload_tab(tab_id) {
                        Ok(nav) => {
                            let _ = control
                                .tx
                                .send(EngineToShell::NavigationChanged { tab_id, nav });
                            needs_present = true;
                        }
                        Err(e) => {
                            let _ = control.tx.send(EngineToShell::Error {
                                tab_id: Some(tab_id),
                                message: e.to_string(),
                            });
                        }
                    },
                    ShellToEngine::GoBack { tab_id } => match renderer.go_back_tab(tab_id) {
                        Ok(nav) => {
                            let _ = control
                                .tx
                                .send(EngineToShell::NavigationChanged { tab_id, nav });
                            needs_present = true;
                        }
                        Err(e) => {
                            let _ = control.tx.send(EngineToShell::Error {
                                tab_id: Some(tab_id),
                                message: e.to_string(),
                            });
                        }
                    },
                    ShellToEngine::GoForward { tab_id } => match renderer.go_forward_tab(tab_id) {
                        Ok(nav) => {
                            let _ = control
                                .tx
                                .send(EngineToShell::NavigationChanged { tab_id, nav });
                            needs_present = true;
                        }
                        Err(e) => {
                            let _ = control.tx.send(EngineToShell::Error {
                                tab_id: Some(tab_id),
                                message: e.to_string(),
                            });
                        }
                    },
                    ShellToEngine::SetTheme { tab_id, theme } => {
                        renderer.set_tab_theme(tab_id, theme);
                        needs_present = true;
                    }
                    ShellToEngine::SetMuted { tab_id, muted } => {
                        renderer.set_tab_muted(tab_id, muted);
                    }
                    ShellToEngine::MediaAction { tab_id, command } => {
                        renderer.tab_media_action(tab_id, command);
                    }
                    ShellToEngine::Input { tab_id, event } => {
                        if matches!(event, InputEvent::PointerDown { .. }) {
                            animating_frames_left = 45;
                        }
                        renderer.handle_tab_input(tab_id, event);
                        needs_present = true;
                    }
                    ShellToEngine::UpdateCosmeticRules {
                        tab_id,
                        css,
                        scriptlets,
                    } => {
                        renderer.update_cosmetic_rules(tab_id, css, scriptlets);
                    }
                    ShellToEngine::SetZoom {
                        tab_id,
                        zoom_factor,
                    } => {
                        let clamped = browser_core::clamp_zoom_factor(zoom_factor);
                        let _ = control.tx.send(EngineToShell::ZoomChanged {
                            tab_id,
                            zoom_factor: clamped,
                        });
                        needs_present = true;
                    }
                    ShellToEngine::FindInPage { tab_id, .. } => {
                        let _ = control.tx.send(EngineToShell::FindResult {
                            tab_id,
                            result: browser_core::FindInPageResult::default(),
                        });
                    }
                    ShellToEngine::ClearFindInPage { .. } => {}
                    ShellToEngine::RequestContextMenu { tab_id, x, y } => {
                        let _ = control.tx.send(EngineToShell::ContextMenuRequested {
                            tab_id,
                            payload: browser_core::ContextMenuPayload {
                                x: x.round() as i32,
                                y: y.round() as i32,
                                ..Default::default()
                            },
                        });
                    }
                    ShellToEngine::ContextMenuAction { .. }
                    | ShellToEngine::TriggerDownload { .. }
                    | ShellToEngine::SetNetworkIntercepts { .. }
                    | ShellToEngine::FillCredential { .. }
                    | ShellToEngine::SetElementPickerActive { .. }
                    | ShellToEngine::ResolveWebAuthn { .. }
                    | ShellToEngine::EnableDevtools { .. }
                    | ShellToEngine::SetAccessibilityActive { .. } => {}
                    ShellToEngine::ClearStorage {
                        request_id, tab_id, ..
                    } => {
                        let _ = control.tx.send(EngineToShell::CookieOpResult {
                            request_id,
                            tab_id,
                            ok: false,
                            error: Some("clear storage unsupported in test renderer".to_owned()),
                        });
                    }
                    ShellToEngine::EvalJs {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::JsEvalResult {
                            request_id,
                            tab_id,
                            value_json: Err(
                                "EvalJs is not supported in test-renderer engine-host".to_owned(),
                            ),
                        });
                    }
                    ShellToEngine::CaptureSnapshot {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::SnapshotCaptured {
                            request_id,
                            tab_id,
                            snapshot: browser_core::DomAxSnapshot::default(),
                        });
                    }
                    ShellToEngine::ActOnElementRef {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::ElementActionResult {
                            request_id,
                            tab_id,
                            ok: false,
                            error: Some(
                                "ActOnElementRef is not supported in test-renderer engine-host"
                                    .to_owned(),
                            ),
                        });
                    }
                    ShellToEngine::WaitSettled {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::SettledResult {
                            request_id,
                            tab_id,
                            settled: true,
                            inflight_requests: 0,
                            elapsed_ms: 0,
                        });
                    }
                    ShellToEngine::QueryStorage { request_id, tab_id } => {
                        let _ = control.tx.send(EngineToShell::StorageQueried {
                            request_id,
                            tab_id,
                            storage: browser_core::StorageSnapshot::default(),
                        });
                    }
                    ShellToEngine::SetCookie {
                        request_id,
                        tab_id,
                        ..
                    }
                    | ShellToEngine::DeleteCookies {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::CookieOpResult {
                            request_id,
                            tab_id,
                            ok: false,
                            error: Some(
                                "Cookie operations are not supported in test-renderer engine-host"
                                    .to_owned(),
                            ),
                        });
                    }
                    ShellToEngine::PickElementAt {
                        request_id,
                        tab_id,
                        ..
                    } => {
                        let _ = control.tx.send(EngineToShell::ElementPicked {
                            request_id: Some(request_id),
                            tab_id,
                            info: None,
                        });
                    }
                    ShellToEngine::SetFingerprintConfig(_)
                    | ShellToEngine::SetUserscripts(_)
                    | ShellToEngine::UserscriptGmResponse { .. } => {
                        // Test renderer does not execute JS; acknowledge cleanly.
                    }
                    ShellToEngine::Shutdown => {
                        info!(pid, "engine-host shutting down cleanly");
                        let active = renderer.active_tab_id();
                        if let Some(stats) = renderer.compositing_stats(active) {
                            let _ = control.tx.send(EngineToShell::CompositingTelemetry {
                                tab_id: active,
                                stats,
                            });
                        }
                        if let Some(metrics) = renderer.frame_pacing_metrics(active) {
                            let _ = control.tx.send(EngineToShell::FramePacingTelemetry {
                                tab_id: active,
                                metrics,
                            });
                        }
                        let _ = control.tx.send(EngineToShell::ShutdownAck);
                        control_closed_or_shutdown = true;
                        running = false;
                        break;
                    }
                },
                IpcEvent::Closed => {
                    warn!("control channel closed by shell; exiting engine-host");
                    control_closed_or_shutdown = true;
                    running = false;
                    break;
                }
            }
        }

        if !running {
            break;
        }

        for (tab_id, vp) in pending_resizes {
            if let Err(e) = renderer.resize_tab(tab_id, vp) {
                error!(?e, %tab_id, "resize failed");
                let _ = control.tx.send(EngineToShell::Error {
                    tab_id: Some(tab_id),
                    message: e.to_string(),
                });
            }
        }

        if needs_present || animating_frames_left > 0 {
            needs_present = false;
            animating_frames_left = animating_frames_left.saturating_sub(1);

            match renderer.render_frame() {
                Ok(meta) => {
                    #[cfg(target_os = "macos")]
                    if let (Some(sender), Some(surface)) = (&surface_sender, renderer.front_surface())
                    {
                        match sender.send_surface(meta, surface) {
                            Ok(browser_ipc::mach_surface::SendSurfaceOutcome::Sent) => {}
                            Ok(browser_ipc::mach_surface::SendSurfaceOutcome::TimedOut) => {
                                tracing::debug!("Mach surface queue full; dropped frame cleanly");
                            }
                            Err(e) => {
                                warn!(?e, "surface channel closed; exiting engine-host");
                                break;
                            }
                        }
                    } else {
                        let _ = control.tx.send(EngineToShell::FrameReady { frame: meta });
                    }

                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = control.tx.send(EngineToShell::FrameReady { frame: meta });
                    }

                    telemetry_tick = telemetry_tick.wrapping_add(1);
                    if (telemetry_tick == 1 || telemetry_tick.is_multiple_of(30))
                        && let Some(stats) = renderer.compositing_stats(meta.tab_id)
                    {
                        let _ = control.tx.send(EngineToShell::CompositingTelemetry {
                            tab_id: meta.tab_id,
                            stats,
                        });
                        if let Some(metrics) = renderer.frame_pacing_metrics(meta.tab_id) {
                            let _ = control.tx.send(EngineToShell::FramePacingTelemetry {
                                tab_id: meta.tab_id,
                                metrics,
                            });
                        }
                    }
                }
                Err(e) => {
                    error!(?e, "render_frame failed");
                    let _ = control.tx.send(EngineToShell::Error {
                        tab_id: Some(renderer.active_tab_id()),
                        message: e.to_string(),
                    });
                }
            }

            next_tick = Instant::now() + frame_interval;
        }
    }

    drop(control.tx);
    if control_closed_or_shutdown {
        let _ = ipc_reader.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_sandbox_container_ephemeral_and_proxy_port() {
        let args = parse_args_from([
            "--control-server".to_owned(),
            "ctrl-1".to_owned(),
            "--surface-server".to_owned(),
            "surf-1".to_owned(),
            "--sandbox".to_owned(),
            "--container-dir".to_owned(),
            "/tmp/c1".to_owned(),
            "--proxy-port".to_owned(),
            "41234".to_owned(),
        ])
        .expect("parse engine-host CLI");

        assert_eq!(args.control_server.as_deref(), Some("ctrl-1"));
        assert_eq!(args.surface_server.as_deref(), Some("surf-1"));
        assert!(args.sandbox);
        assert!(!args.sandbox_self_test);
        assert_eq!(args.container_dir, Some(PathBuf::from("/tmp/c1")));
        assert!(!args.ephemeral);
        assert_eq!(args.proxy_port, Some(41234));

        let self_test = parse_args_from(["--sandbox-self-test".to_owned()])
            .expect("parse --sandbox-self-test without --control-server");
        assert!(self_test.sandbox_self_test);
        assert!(self_test.control_server.is_none());

        assert!(parse_args_from(["--sandbox".to_owned()]).is_err());
        assert!(
            parse_args_from([
                "--sandbox-self-test".to_owned(),
                "--proxy-port".to_owned(),
                "0".to_owned()
            ])
            .is_err()
        );
    }
}
