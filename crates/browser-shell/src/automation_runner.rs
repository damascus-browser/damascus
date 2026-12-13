//! Headless smoke-test driver, JSON scenario runner, benchmark telemetry export, and `--ctl` client.

use crate::automation::{
    BenchTelemetryReport, CaptureScenario, ScenarioStep, ShellCliOptions,
    capture_active_window_png, compute_input_latency_summary, compute_p95_frame_ms,
};
use crate::engine_process::EngineSupervisor;
use crate::storage::default_profile_dir;
use crate::{BrowserWindow, Pass2CliOptions};
use agent_control::default_agent_scopes;
use anyhow::Context as _;
use browser_core::{
    AutofillFormEvent, ContainerId, ContextMenuPayload, DrmDetectionInfo, DrmHandoffTarget,
    DrmTrigger, InputEvent, Modifiers, MouseButton as CoreMouseButton, TabId,
};
use credential_keepassxc::{LoginSummary, VaultStatus};
use gpui::{AnyWindowHandle, Context};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};
use url::Url;

impl BrowserWindow {
    pub(crate) fn spawn_smoke_driver(cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let started = Instant::now();
            let timeout = Duration::from_secs(20);
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(50))
                    .await;

                let state = this.update(cx, |browser, _cx| {
                    let ok_frames = browser.frame_count > 0;
                    let ok_zero_copy = if cfg!(target_os = "macos") {
                        browser.zero_copy_frames > 0 && browser.cpu_readback_count == 0
                    } else {
                        true
                    };
                    (
                        browser.engine_ready && ok_frames && ok_zero_copy,
                        browser.engine_ready,
                        browser.frame_count,
                        browser.zero_copy_frames,
                        browser.cpu_readback_count,
                    )
                });

                match state {
                    Ok((true, _, frames, zc, readbacks)) => {
                        let _ = this.update(cx, |browser, _| {
                            browser.write_bench_report();
                            browser.shutdown_engines_sync();
                        });
                        info!(frames, zc, readbacks, "smoke-test passed");
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                    Ok((false, ready, frames, zc, readbacks)) => {
                        if started.elapsed() >= timeout {
                            let _ = this.update(cx, |browser, _| {
                                browser.shutdown_engines_sync();
                            });
                            error!(
                                ready,
                                frames, zc, readbacks,
                                "smoke-test timed out waiting for zero-copy rendered frame"
                            );
                            std::process::exit(1);
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .detach();
    }

    pub(crate) fn spawn_scenario_driver(
        path: PathBuf,
        window_handle: AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        let scenario = match CaptureScenario::load(&path) {
            Ok(s) => s,
            Err(e) => {
                error!(?e, path = %path.display(), "failed to load capture scenario");
                std::process::exit(2);
            }
        };

        cx.spawn(async move |this, cx| {
            // Brief initial settle for window realization.
            cx.background_executor()
                .timer(Duration::from_millis(250))
                .await;

            for step in scenario.steps {
                match step {
                    ScenarioStep::WaitMs { ms } => {
                        if ms >= 50 {
                            let _ = this.update(cx, |b, _| {
                                b.last_frame_at = None;
                            });
                        }
                        cx.background_executor()
                            .timer(Duration::from_millis(ms))
                            .await;
                    }
                    ScenarioStep::WaitForFrames {
                        min_frames,
                        timeout_ms,
                    } => {
                        let start = Instant::now();
                        let baseline = this
                            .update(cx, |b, cx| {
                                b.process_pending_events_and_inputs(cx);
                                b.drain_and_present_surfaces(cx);
                                b.frame_count
                            })
                            .unwrap_or(0);
                        loop {
                            let cur = this
                                .update(cx, |b, cx| {
                                    b.process_pending_events_and_inputs(cx);
                                    b.drain_and_present_surfaces(cx);
                                    b.frame_count
                                })
                                .unwrap_or(0);
                            if cur >= baseline + min_frames {
                                break;
                            }
                            if start.elapsed() >= Duration::from_millis(timeout_ms) {
                                warn!(cur, baseline, min_frames, "WaitForFrames timed out");
                                break;
                            }
                            cx.background_executor()
                                .timer(Duration::from_millis(25))
                                .await;
                        }
                    }
                    ScenarioStep::Navigate { url } => {
                        let _ = this.update(cx, |b, cx| {
                            b.navigate_active_tab_no_window(&url, cx);
                        });
                    }
                    ScenarioStep::NewTab { url, container } => {
                        let _ = this.update(cx, |b, cx| {
                            let cid = container
                                .map(ContainerId::new)
                                .unwrap_or_else(ContainerId::default_container);
                            b.open_new_tab_with(cid, &url, cx);
                        });
                    }
                    ScenarioStep::OpenContainerTab { container, url } => {
                        let is_ephemeral_agent = container.starts_with("ephemeral-agent-");
                        let _ = this.update(cx, |b, cx| {
                            let cid = ContainerId::new(container);
                            b.open_new_tab_with(cid, &url, cx);
                            if is_ephemeral_agent {
                                let svc = Arc::clone(&b.agent_service);
                                let claims = svc
                                    .auth()
                                    .issue_token("claude-code", default_agent_scopes(), None, None)
                                    .claims;
                                b.tokio_rt.spawn(async move {
                                    let _ = svc
                                        .dispatch(
                                            &claims,
                                            "agent_session",
                                            serde_json::json!({
                                                "op": "start",
                                                "agent_name": "claude-code"
                                            }),
                                        )
                                        .await;
                                });
                            }
                        });
                    }
                    ScenarioStep::SwitchTab { index } => {
                        let _ = this.update(cx, |b, cx| {
                            if let Some(tab) = b.tabs.tabs().get(index).cloned() {
                                b.switch_to_tab(tab.id, cx);
                            }
                        });
                    }
                    ScenarioStep::CreateGroup {
                        title,
                        color,
                        tab_indices,
                    } => {
                        let _ = this.update(cx, |b, cx| {
                            let ids: Vec<TabId> = tab_indices
                                .iter()
                                .filter_map(|&idx| b.tabs.tabs().get(idx).map(|t| t.id))
                                .collect();
                            let _ = b.tabs.create_group(title, color, &ids);
                            cx.notify();
                        });
                    }
                    ScenarioStep::ToggleGroupCollapsed { group_index } => {
                        let _ = this.update(cx, |b, cx| {
                            if let Some(gid) = b.tabs.groups().get(group_index).map(|g| g.id) {
                                let _ = b.tabs.toggle_group_collapsed(gid);
                                cx.notify();
                            }
                        });
                    }
                    ScenarioStep::SetThemeMode { mode } | ScenarioStep::SetTheme { mode } => {
                        let _ = this.update(cx, |b, cx| {
                            b.theme.set_mode(mode);
                            b.apply_theme_to_shell_and_tabs(cx);
                        });
                    }
                    ScenarioStep::SetPrivacyTier { tier } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_global_privacy_tier(tier, cx);
                        });
                    }
                    ScenarioStep::SetShieldPopover { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_shield_popover_open(open);
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetCommandPalette { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.set_command_palette_open(open);
                            cx.notify();
                        });
                    }
                    ScenarioStep::ShowDrmBanner { url, key_system } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.drm_banners.insert(
                                tid,
                                DrmDetectionInfo {
                                    tab_id: tid,
                                    url,
                                    key_system,
                                    trigger: DrmTrigger::RequestMediaKeySystemAccess,
                                    recommended_target: DrmHandoffTarget::default_for_current_os(),
                                },
                            );
                            cx.notify();
                        });
                    }
                    ScenarioStep::Scroll {
                        delta_x,
                        delta_y,
                        x,
                        y,
                    } => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::Scroll {
                                        delta_x,
                                        delta_y,
                                        x,
                                        y,
                                    },
                                );
                            }
                        });
                    }
                    ScenarioStep::Click { x, y } => {
                        let _ = this.update(cx, |b, cx| {
                            if b.has_transient_popovers_open() {
                                b.close_transient_popovers();
                                cx.notify();
                            }
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::PointerDown {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                                sup.send_input(
                                    tid,
                                    InputEvent::PointerUp {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                            }
                        });
                    }
                    ScenarioStep::TypeText { text, submit_enter } => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::ImeCommit { text },
                                );
                                if submit_enter {
                                    sup.send_input(
                                        tid,
                                        InputEvent::KeyDown {
                                            key: "Enter".to_owned(),
                                            modifiers: Modifiers::default(),
                                        },
                                    );
                                    sup.send_input(
                                        tid,
                                        InputEvent::KeyUp {
                                            key: "Enter".to_owned(),
                                            modifiers: Modifiers::default(),
                                        },
                                    );
                                }
                            }
                        });
                    }
                    ScenarioStep::KeyPress {
                        key,
                        platform,
                        shift,
                    } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            if key.eq_ignore_ascii_case("F8") {
                                let next_mode = b.devtools_drawer.dock_mode.next();
                                b.devtools_drawer.set_dock_mode(next_mode);
                                b.status_note = format!("DevTools dock: {}", next_mode.label());
                                cx.notify();
                                return;
                            }
                            if key.eq_ignore_ascii_case("F12") {
                                if shift {
                                    b.cycle_devtools_panel(cx);
                                } else {
                                    b.toggle_devtools(cx);
                                }
                                return;
                            }
                            if key.eq_ignore_ascii_case("F9") {
                                let svc = Arc::clone(&b.agent_service);
                                let claims = svc
                                    .auth()
                                    .issue_token("claude-code", default_agent_scopes(), None, None)
                                    .claims;
                                b.tokio_rt.spawn(async move {
                                    let _ = svc
                                        .dispatch(
                                            &claims,
                                            "snapshot",
                                            serde_json::json!({
                                                "tab_id": tid,
                                                "set_of_mark": true
                                            }),
                                        )
                                        .await;
                                });
                                return;
                            }
                            let modifiers = Modifiers {
                                shift,
                                platform,
                                ..Modifiers::default()
                            };
                            if let Some(sup) = &b.supervisor {
                                sup.send_input(
                                    tid,
                                    InputEvent::KeyDown {
                                        key: key.clone(),
                                        modifiers,
                                    },
                                );
                                sup.send_input(tid, InputEvent::KeyUp { key, modifiers });
                            }
                        });
                    }
                    ScenarioStep::FindInPage {
                        text,
                        case_sensitive,
                        forward,
                    } => {
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.find_bar_open = true;
                                b.find_case_sensitive = case_sensitive;
                                b.find_input.update(cx, |input, cx| {
                                    input.set_text(&text, false, window, cx);
                                });
                                b.dispatch_find_in_page(text, forward, false, cx);
                            });
                        });
                    }
                    ScenarioStep::ToggleFindBar { open } => {
                        let _ = this.update(cx, |b, cx| {
                            if open {
                                b.find_bar_open = true;
                                cx.notify();
                            } else {
                                b.close_find_bar(cx);
                            }
                        });
                    }
                    ScenarioStep::SetZoom { zoom_factor } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.apply_zoom(tid, zoom_factor, cx);
                        });
                    }
                    ScenarioStep::GoBack => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.go_back(tid);
                            }
                        });
                    }
                    ScenarioStep::GoForward => {
                        let _ = this.update(cx, |b, _| {
                            let tid = b.tabs.active_tab_id();
                            if let Some(sup) = &b.supervisor {
                                sup.go_forward(tid);
                            }
                        });
                    }
                    ScenarioStep::OpenOmniboxDropdown { query } => {
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.close_transient_popovers();
                                b.omnibox.update(cx, |input, cx| {
                                    input.set_text(&query, false, window, cx);
                                    input.focus_and_select_all(window, cx);
                                });
                                b.refresh_omnibox_suggestions(&query, cx);
                            });
                        });
                    }
                    ScenarioStep::OpenDownloads { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.close_transient_popovers();
                            b.set_downloads_popover_open(open);
                            cx.notify();
                        });
                    }
                    ScenarioStep::ToggleBookmark => {
                        let _ = this.update(cx, |b, cx| {
                            b.toggle_active_bookmark(cx);
                        });
                    }
                    ScenarioStep::SetBookmarksBar { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.bookmarks_bar_open = open;
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetHistoryPanel { open } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_history_panel_open(open);
                            cx.notify();
                        });
                    }
                    ScenarioStep::TriggerDownload { url, filename } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            let proxy = b.download_proxy_for_tab(Some(tid));
                            let _ = b.downloads.start_download_with_proxy(
                                Some(tid),
                                url,
                                filename,
                                proxy,
                            );
                            cx.notify();
                        });
                    }
                    ScenarioStep::ShowContextMenu {
                        x,
                        y,
                        link_url,
                        selection_text,
                    } => {
                        let _ = this.update(cx, |b, cx| {
                            let tab = b.tabs.active_tab().clone();
                            b.set_page_context_menu(
                                tab.id,
                                ContextMenuPayload {
                                    x,
                                    y,
                                    link_url,
                                    media_url: None,
                                    selection_text,
                                    editable: false,
                                    can_go_back: tab.nav.can_go_back,
                                    can_go_forward: tab.nav.can_go_forward,
                                },
                            );
                            cx.notify();
                        });
                    }
                    ScenarioStep::SimulateLinkHover { url } => {
                        let _ = this.update(cx, |b, cx| {
                            b.hovered_link = url;
                            cx.notify();
                        });
                    }
                    ScenarioStep::MuteTab { muted } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            b.tabs.set_muted_tab(tid, muted);
                            if let Some(sup) = &b.supervisor {
                                sup.set_muted(tid, muted);
                            }
                            cx.notify();
                        });
                    }
                    ScenarioStep::SaveSession => {
                        let _ = this.update(cx, |b, _| {
                            b.maybe_save_session(true);
                        });
                    }
                    ScenarioStep::ShowAutofillDemo { origin, field_rect } => {
                        let _ = this.update(cx, |b, cx| {
                            let tid = b.tabs.active_tab_id();
                            let event = AutofillFormEvent {
                                tab_id: tid,
                                origin: origin.clone(),
                                action_url: None,
                                focused_field_id: Some("password".to_owned()),
                                fields: vec![browser_core::DetectedFormField {
                                    field_id: "password".to_owned(),
                                    kind: browser_core::FormFieldKind::Password,
                                    name: "password".to_owned(),
                                    autocomplete: "current-password".to_owned(),
                                    rect: field_rect,
                                    has_value: false,
                                }],
                            };
                            let parsed_origin = Url::parse(&origin)
                                .unwrap_or_else(|_| Url::parse("https://github.com/").unwrap());
                            let entries = vec![
                                LoginSummary {
                                    id: credential_keepassxc::EntryId("demo-octocat".to_owned()),
                                    title: "GitHub Personal".to_owned(),
                                    username: "octocat@github.com".to_owned(),
                                    origin: parsed_origin.clone(),
                                    has_totp: true,
                                    has_passkey: true,
                                },
                                LoginSummary {
                                    id: credential_keepassxc::EntryId("demo-work".to_owned()),
                                    title: "GitHub Work Admin".to_owned(),
                                    username: "work-admin@github.com".to_owned(),
                                    origin: parsed_origin,
                                    has_totp: false,
                                    has_passkey: false,
                                },
                            ];
                            b.set_active_overlay(crate::popovers::ActiveOverlay::AutofillPopover);
                            b.autofill_popover.open_for_form(
                                &event,
                                VaultStatus::Unlocked {
                                    vault_name: Some("KeePassXC (Personal.kdbx)".to_owned()),
                                },
                                entries,
                            );
                            b.autofill_popover.has_passkey_request = true;
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetForgeOverlay { open, preview } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_active_overlay(if open {
                                crate::popovers::ActiveOverlay::ForgeOverlay
                            } else {
                                crate::popovers::ActiveOverlay::None
                            });
                            if open && preview {
                                let origin = url::Url::parse(&b.tabs.active_tab().nav.url)
                                    .ok()
                                    .map(|u| u.origin().ascii_serialization())
                                    .unwrap_or_else(|| "https://example.org".to_owned());
                                let _ = b.forge_ui.preview_draft_for_origin(&origin);
                            }
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetUserscriptOverlay { open, preview } => {
                        let _ = this.update(cx, |b, cx| {
                            b.set_active_overlay(if open {
                                crate::popovers::ActiveOverlay::UserscriptOverlay
                            } else {
                                crate::popovers::ActiveOverlay::None
                            });
                            if open && preview {
                                let origin = url::Url::parse(&b.tabs.active_tab().nav.url)
                                    .ok()
                                    .map(|u| u.origin().ascii_serialization())
                                    .unwrap_or_else(|| "https://example.org".to_owned());
                                let _ = b.userscript_ui.preview_sample_for_origin(&origin);
                            }
                            cx.notify();
                        });
                    }
                    ScenarioStep::SetDevtoolsOpen { open } => {
                        let _ = this.update(cx, |b, cx| {
                            if b.devtools_drawer.open != open {
                                b.toggle_devtools(cx);
                            }
                        });
                    }
                    ScenarioStep::CaptureWindow { path } => {
                        // Drain any queued engine events/surfaces and force a GPUI frame draw so
                        // `window.render_to_image()` reflects the latest viewport & overlay state.
                        let _ = window_handle.update(cx, |_, window, cx| {
                            let _ = this.update(cx, |b, cx| {
                                b.process_pending_events_and_inputs_with_window(Some(window), cx);
                                b.drain_and_present_surfaces(cx);
                            });
                            window.refresh();
                            window.draw(cx).clear(cx);
                        });
                        cx.background_executor()
                            .timer(Duration::from_millis(80))
                            .await;
                        let capture_res = window_handle.update(cx, |_, window, cx| {
                            window.refresh();
                            window.draw(cx).clear(cx);
                            capture_active_window_png(&path, Some(window))
                        });
                        match capture_res {
                            Ok(Ok(())) => {
                                info!(path = %path.display(), "captured window screenshot");
                            }
                            Ok(Err(e)) | Err(e) => {
                                error!(?e, path = %path.display(), "scenario CaptureWindow failed");
                            }
                        }
                    }
                    ScenarioStep::Quit => {
                        let _ = this.update(cx, |b, _| {
                            b.maybe_save_session(true);
                            b.write_bench_report();
                            b.shutdown_engines_sync();
                        });
                        cx.update(|cx| cx.quit());
                        std::process::exit(0);
                    }
                }
            }

            let _ = this.update(cx, |b, _| {
                b.maybe_save_session(true);
                b.write_bench_report();
                b.shutdown_engines_sync();
            });
            cx.update(|cx| cx.quit());
            std::process::exit(0);
        })
        .detach();
    }


    pub(crate) fn write_bench_report(&self) {
        let Some(ref path) = self.bench_json_path else {
            return;
        };
        let total_elapsed_secs = self.launch_started.elapsed().as_secs_f64().max(0.001);
        let avg_fps = if !self.frame_intervals_us.is_empty() {
            let sum_us: u64 = self.frame_intervals_us.iter().copied().sum();
            if sum_us > 0 {
                let mean_us = (sum_us as f64) / (self.frame_intervals_us.len() as f64);
                1_000_000.0 / mean_us
            } else {
                f64::from(self.measured_fps)
            }
        } else if self.measured_fps > 0.0 {
            f64::from(self.measured_fps)
        } else {
            (self.frame_count as f64) / total_elapsed_secs
        };
        let last_nav_ms = self
            .nav_timings
            .last()
            .map(|n| n.nav_start_to_complete_ms)
            .unwrap_or(0);
        let fcp_ms = self.first_frame_ms.map(|ms| ms as f64);
        let lcp_ms = (last_nav_ms > 0)
            .then_some(last_nav_ms as f64)
            .or(fcp_ms);
        let mut rss_pids = self
            .supervisor
            .as_ref()
            .map(EngineSupervisor::active_pids)
            .unwrap_or_default();
        if let Some(pid) = self.engine_pid
            && !rss_pids.contains(&pid)
        {
            rss_pids.push(pid);
        }
        let report = BenchTelemetryReport {
            engine: self
                .supervisor
                .as_ref()
                .map_or_else(|| "servo".to_owned(), |s| format!("{:?}", s.selection())),
            startup_to_first_frame_ms: self.first_frame_ms.unwrap_or(0),
            nav_start_to_complete_ms: last_nav_ms,
            navigations: self.nav_timings.clone(),
            avg_fps,
            p95_frame_ms: compute_p95_frame_ms(&self.frame_intervals_us),
            total_frames: self.frame_count,
            zero_copy_frames: self.zero_copy_frames,
            dropped_busy_frames: self.dropped_busy_frames,
            cpu_readback_count: self.cpu_readback_count,
            fcp_ms,
            lcp_ms,
            memory_rss_bytes: measure_process_tree_rss_bytes(&rss_pids),
            input_latencies_us: compute_input_latency_summary(&self.input_latencies_us),
            speedometer_score: None,
            motionmark_score: None,
        };
        if let Err(e) = report.write_to(path) {
            error!(?e, path = %path.display(), "failed to write --bench-json report");
        } else {
            info!(path = %path.display(), "wrote --bench-json telemetry report");
        }
    }


}

pub(crate) fn run_ctl_client(pass2: &Pass2CliOptions, cli: &ShellCliOptions) -> anyhow::Result<i32> {
    let raw = pass2
        .ctl_json
        .as_deref()
        .context("missing --ctl payload")?;
    #[cfg(not(unix))]
    {
        let _ = (raw, cli);
        anyhow::bail!("--ctl Unix-socket client requires a Unix platform");
    }
    #[cfg(unix)]
    {
        let payload: serde_json::Value =
            serde_json::from_str(raw).context("invalid JSON passed to --ctl")?;
        let method = payload
            .get("method")
            .and_then(serde_json::Value::as_str)
            .context("missing 'method' string in --ctl JSON")?
            .to_owned();
        let params = payload
            .get("params")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        let socket_path = agent_control::resolve_bus_socket_path(
            pass2.bus_socket.as_deref(),
            cli.profile_dir.as_deref(),
        );
        let token_path = if let Some(ref p) = pass2.token_file {
            p.clone()
        } else if let Some(ref dir) = cli.profile_dir {
            dir.join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        } else if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            parent.join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        } else {
            default_profile_dir().join(agent_control::BOOTSTRAP_TOKEN_FILENAME)
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build Tokio runtime for --ctl")?;
        let resp = rt.block_on(async move {
            let client = agent_control::BusClient::from_token_file(socket_path, &token_path)?;
            client.call(method, params).await
        })?;
        println!("{}", serde_json::to_string(&resp)?);
        Ok(if resp.ok { 0 } else { 1 })
    }
}


pub(crate) fn measure_process_tree_rss_bytes(engine_pids: &[u32]) -> Option<u64> {
    #[cfg(unix)]
    {
        let mut pids = vec![std::process::id().to_string()];
        for pid in engine_pids {
            let s = pid.to_string();
            if !pids.contains(&s) {
                pids.push(s);
            }
        }
        let pid_arg = pids.join(",");
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid_arg])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let kib: u64 = stdout
            .split_whitespace()
            .filter_map(|tok| tok.parse::<u64>().ok())
            .sum();
        Some(kib.saturating_mul(1024))
    }
    #[cfg(not(unix))]
    {
        let _ = engine_pids;
        None
    }
}


