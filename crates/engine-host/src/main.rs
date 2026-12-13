//! Out-of-process sandboxed renderer daemon (`engine-host`).
//!
//! Spawned by `browser-shell` with:
//! `engine-host --control-server <ipc-name> [--surface-server <mach-name>]`

mod test_renderer;

use anyhow::{Context, Result, bail};
use browser_core::{EngineBackend, ResolvedTheme, TabId, ViewportSize};
use browser_ipc::{EngineControlChannel, EngineToShell, ShellToEngine};
use std::collections::HashMap;
use std::env;
use std::time::{Duration, Instant};
use test_renderer::TestRenderer;
use tracing::{error, info, warn};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceSender;

struct CliArgs {
    control_server: String,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    surface_server: Option<String>,
}

fn parse_args() -> Result<CliArgs> {
    let mut args = env::args().skip(1);
    let mut control_server = None;
    let mut surface_server = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--control-server" => {
                control_server = args.next();
            }
            "--surface-server" => {
                surface_server = args.next();
            }
            other => bail!("unknown engine-host flag: {other}"),
        }
    }

    let control_server = control_server.context("missing required --control-server <name>")?;
    Ok(CliArgs {
        control_server,
        surface_server,
    })
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = parse_args()?;
    let control = EngineControlChannel::connect(&cli.control_server)?;

    #[cfg(target_os = "macos")]
    let surface_sender = cli
        .surface_server
        .as_deref()
        .map(MachSurfaceSender::connect)
        .transpose()?;

    let mut renderer = TestRenderer::new(ViewportSize::default(), ResolvedTheme::Dark);
    let pid = std::process::id();

    info!(pid, engine = ?renderer.kind(), "engine-host connected to browser-shell");
    control
        .tx
        .send(EngineToShell::Ready {
            engine: renderer.kind(),
            pid,
        })
        .context("failed to send EngineToShell::Ready")?;

    // Target 120Hz frame pacing (~8.33 ms per frame).
    let frame_interval = Duration::from_micros(8_333);
    let mut next_tick = Instant::now();
    let mut running = true;
    let mut telemetry_tick: u64 = 0;

    while running {
        // Drain all queued control messages non-blockingly and coalesce rapid Resize events per tab.
        let mut pending_resizes: HashMap<TabId, ViewportSize> = HashMap::new();
        loop {
            match control.rx.try_recv() {
                Ok(msg) => match msg {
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
                    }
                    ShellToEngine::SetActiveTab { tab_id } => {
                        if let Err(e) = renderer.set_active_tab(tab_id) {
                            let _ = control.tx.send(EngineToShell::Error {
                                tab_id: Some(tab_id),
                                message: e.to_string(),
                            });
                        }
                    }
                    ShellToEngine::SetTabSuspended { tab_id, suspended } => {
                        renderer.set_tab_suspended(tab_id, suspended);
                    }
                    ShellToEngine::Resize { tab_id, viewport } => {
                        pending_resizes.insert(tab_id, viewport);
                    }
                    ShellToEngine::Navigate { tab_id, url } => {
                        match renderer.navigate_tab(tab_id, &url) {
                            Ok(nav) => {
                                let _ = control
                                    .tx
                                    .send(EngineToShell::NavigationChanged { tab_id, nav });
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
                    }
                    ShellToEngine::SetMuted { tab_id, muted } => {
                        renderer.set_tab_muted(tab_id, muted);
                    }
                    ShellToEngine::MediaAction { tab_id, command } => {
                        renderer.tab_media_action(tab_id, command);
                    }
                    ShellToEngine::Input { tab_id, event } => {
                        renderer.handle_tab_input(tab_id, event);
                    }
                    ShellToEngine::UpdateCosmeticRules {
                        tab_id,
                        css,
                        scriptlets,
                    } => {
                        renderer.update_cosmetic_rules(tab_id, css, scriptlets);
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
                        let _ = control.tx.send(EngineToShell::ShutdownAck);
                        running = false;
                        break;
                    }
                },
                Err(ipc_channel::TryRecvError::Empty) => break,
                Err(ipc_channel::TryRecvError::IpcError(err)) => {
                    warn!(?err, "control channel closed by shell; exiting engine-host");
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

        match renderer.render_frame() {
            Ok(meta) => {
                #[cfg(target_os = "macos")]
                if let (Some(sender), Some(surface)) = (&surface_sender, renderer.front_surface()) {
                    if let Err(e) = sender.send_surface(meta, surface) {
                        warn!(?e, "surface channel closed; exiting engine-host");
                        break;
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

        next_tick += frame_interval;
        let now = Instant::now();
        if next_tick > now {
            std::thread::sleep(next_tick - now);
        } else {
            next_tick = now;
        }
    }

    Ok(())
}
