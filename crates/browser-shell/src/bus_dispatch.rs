//! Instrumentation Bus / MCP / WebDriver BiDi command dispatch, KeePassXC autofill,
//! WebAuthn passkeys, and Split-Plane DevTools / Servo RDP wiring.

use crate::autofill_ui::AutofillAction;
#[cfg(target_os = "macos")]
use crate::automation::{
    active_macos_window_number, capture_window_fallback_png, run_screencapture_to_png,
};
use crate::bus_host::{AgentShellUiState, ShellCommandEnvelope};
use crate::devtools_rdp::RdpClient;
use crate::devtools_ui::DevtoolsCallbacks;
use crate::engine_process::EngineSupervisor;
use crate::{AutofillAsyncResult, BrowserWindow, DevtoolsAsyncResult};
#[cfg(target_os = "macos")]
use base64::Engine as _;
use browser_core::{
    AgentStatusSnapshot, AutofillFillPayload, AutofillFormEvent, BrowserStatusSnapshot,
    ContainerId, ContainerProfile, DevtoolsPanelKind, DomainPolicy, ElementAction,
    ElementActionResult, EngineKind, InputEvent, Modifiers, MouseButton as CoreMouseButton, NavOp,
    PrivacyOp, ScreenshotOutput, TabId, TabOp, TrustedFillSummary, WebAuthnCeremonyRequest,
    WebAuthnCeremonyResponse, WebAuthnKind,
};
use browser_ipc::ShellToEngine;
use credential_keepassxc::{
    CredentialProvider as _, PasskeyCreateRequest, PasskeyGetRequest, VaultStatus,
};
use gpui::{Context, Window};
use privacy_broker::PrivacyTier;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

impl BrowserWindow {
    pub(crate) fn handle_shell_command(
        &mut self,
        cmd: ShellCommandEnvelope,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        self.pending_rpcs.prune_stale_or_tab(None);
        match cmd {
            ShellCommandEnvelope::Status { reply } => {
                let mut containers = ContainerProfile::builtins();
                for custom in &self.custom_containers {
                    if !containers.iter().any(|c| c.id == custom.id) {
                        containers.push(custom.clone());
                    }
                }
                let privacy = self
                    .privacy_broker()
                    .map(|b| {
                        b.read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .stats()
                    })
                    .unwrap_or_default();
                let ephemeral_tab_count = self
                    .tabs
                    .tabs()
                    .iter()
                    .filter(|t| t.container_id.as_str().starts_with("ephemeral-agent-"))
                    .count();
                let snapshot = BrowserStatusSnapshot {
                    engine: self
                        .supervisor
                        .as_ref()
                        .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind()),
                    active_tab_id: Some(self.tabs.active_tab_id()),
                    tabs: self.tabs.tabs().to_vec(),
                    groups: self.tabs.groups().to_vec(),
                    containers,
                    privacy,
                    agent: AgentStatusSnapshot {
                        connected: self.agent_ui.banner.active,
                        paused: self.agent_ui.banner.paused,
                        agent_name: (!self.agent_ui.banner.agent_name.is_empty())
                            .then(|| self.agent_ui.banner.agent_name.clone()),
                        active_tab_id: self.agent_ui.banner.active_tab_id,
                        ephemeral_tab_count,
                        tainted_tabs: self.agent_service.safety().tainted_tabs(),
                        last_action: (!self.agent_ui.banner.last_action.is_empty())
                            .then(|| self.agent_ui.banner.last_action.clone()),
                    },
                    devtools_open: self.devtools_drawer.open,
                    devtools_info: self.devtools_drawer.devtools_info.clone(),
                };
                let _ = reply.send(Ok(snapshot));
            }
            ShellCommandEnvelope::ManageTab { op, reply } => {
                let res = self.handle_manage_tab_op(op, cx);
                let _ = reply.send(res);
            }
            ShellCommandEnvelope::ManagePrivacy { op, reply } => {
                let res = self.handle_manage_privacy_op(op, cx);
                let _ = reply.send(res);
            }
            ShellCommandEnvelope::Navigate { tab_id, op, reply } => {
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                match op {
                    NavOp::Go { url } => {
                        self.navigate_tab_by_id(tab_id, &url, cx);
                    }
                    NavOp::Reload => {
                        if let Some(sup) = &self.supervisor {
                            sup.reload(tab_id);
                        }
                    }
                    NavOp::Back => {
                        if let Some(sup) = &self.supervisor {
                            sup.go_back(tab_id);
                        }
                    }
                    NavOp::Forward => {
                        if let Some(sup) = &self.supervisor {
                            sup.go_forward(tab_id);
                        }
                    }
                    NavOp::Stop => {}
                }
                let nav = self
                    .tabs
                    .tab(tab_id)
                    .map(|t| t.nav.clone())
                    .unwrap_or_default();
                let _ = reply.send(Ok(nav));
            }
            ShellCommandEnvelope::Snapshot {
                tab_id,
                opts,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetAccessibilityActive {
                        tab_id,
                        active: opts.include_ax,
                    },
                );
                let req_id = self.pending_rpcs.alloc_id();
                if opts.set_of_mark {
                    self.som_pending_requests.insert(req_id);
                }
                self.pending_rpcs.snapshots.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::CaptureSnapshot {
                        request_id: req_id,
                        tab_id,
                        include_dom: opts.include_dom,
                        include_ax: opts.include_ax,
                        prev_snapshot_id: opts.prev_snapshot_id,
                    },
                );
            }
            ShellCommandEnvelope::Act { tab_id, req, reply } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                if let Some(ref_id) = req.ref_id {
                    let req_id = self.pending_rpcs.alloc_id();
                    self.pending_rpcs.actions.insert(req_id, reply);
                    sup.send_to_tab(
                        tab_id,
                        ShellToEngine::ActOnElementRef {
                            request_id: req_id,
                            tab_id,
                            ref_id,
                            frame_path: req.frame_path,
                            action: req.action,
                        },
                    );
                } else if let (Some(x), Some(y)) = (req.x, req.y) {
                    match req.action {
                        ElementAction::Hover => {
                            sup.send_input(tab_id, InputEvent::PointerMove { x, y });
                        }
                        ElementAction::DoubleClick => {
                            for _ in 0..2 {
                                sup.send_input(
                                    tab_id,
                                    InputEvent::PointerDown {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                                sup.send_input(
                                    tab_id,
                                    InputEvent::PointerUp {
                                        x,
                                        y,
                                        button: CoreMouseButton::Left,
                                        modifiers: Modifiers::default(),
                                    },
                                );
                            }
                        }
                        _ => {
                            sup.send_input(
                                tab_id,
                                InputEvent::PointerDown {
                                    x,
                                    y,
                                    button: CoreMouseButton::Left,
                                    modifiers: Modifiers::default(),
                                },
                            );
                            sup.send_input(
                                tab_id,
                                InputEvent::PointerUp {
                                    x,
                                    y,
                                    button: CoreMouseButton::Left,
                                    modifiers: Modifiers::default(),
                                },
                            );
                        }
                    }
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: true,
                        error: None,
                    }));
                } else if let ElementAction::Press { key, modifiers } = req.action {
                    sup.send_input(
                        tab_id,
                        InputEvent::KeyDown {
                            key: key.clone(),
                            modifiers,
                        },
                    );
                    sup.send_input(tab_id, InputEvent::KeyUp { key, modifiers });
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: true,
                        error: None,
                    }));
                } else {
                    let _ = reply.send(Ok(ElementActionResult {
                        ok: false,
                        error: Some("act requires ref_id or viewport (x, y)".to_owned()),
                    }));
                }
            }
            ShellCommandEnvelope::WaitSettled {
                tab_id,
                opts,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.settled.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::WaitSettled {
                        request_id: req_id,
                        tab_id,
                        options: opts,
                    },
                );
            }
            ShellCommandEnvelope::Screenshot {
                tab_id,
                set_of_mark,
                reply,
            } => {
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let tab_changed = tab_id != self.tabs.active_tab_id();
                if tab_changed {
                    self.switch_to_tab(tab_id, cx);
                }
                let prev_som = self.agent_ui.set_of_mark_visible;
                self.agent_ui.set_of_mark_visible = set_of_mark;
                let labels = if set_of_mark {
                    self.agent_ui.set_of_mark_labels.clone()
                } else {
                    Vec::new()
                };
                let win_handle = window
                    .as_ref()
                    .map(|w| w.window_handle())
                    .unwrap_or(self.window_handle);
                let fallback_w = self.last_viewport.width;
                let fallback_h = self.last_viewport.height;
                let fallback_readback = self.cpu_readback_count;
                cx.notify();

                cx.spawn(async move |this, cx| {
                    // Defer capture outside `BrowserWindow`'s mutable borrow so `win.draw(cx)`
                    // never triggers GPUI's re-entrant `double_lease_panic`.
                    let settle_ms = if tab_changed { 48 } else { 16 };
                    cx.background_executor()
                        .timer(Duration::from_millis(settle_ms))
                        .await;

                    let png_base64 = {
                        #[cfg(target_os = "macos")]
                        {
                            struct TempFileGuard(PathBuf);
                            impl Drop for TempFileGuard {
                                fn drop(&mut self) {
                                    let _ = std::fs::remove_file(&self.0);
                                }
                            }

                            let tmp_path = std::env::temp_dir().join(format!(
                                "rust-browser-shot-{}.png",
                                uuid::Uuid::new_v4().simple()
                            ));
                            let _cleanup_guard = TempFileGuard(tmp_path.clone());

                            let window_number = win_handle
                                .update(cx, |_, win, cx| {
                                    win.refresh();
                                    win.draw(cx).clear(cx);
                                    active_macos_window_number()
                                })
                                .ok()
                                .and_then(Result::ok);

                            // Run `screencapture` + PNG read + base64 encoding off the GPUI UI thread.
                            let bg_captured = if let Some(win_num) = window_number {
                                let bg_path = tmp_path.clone();
                                cx.background_executor()
                                    .spawn(async move {
                                        if run_screencapture_to_png(win_num, &bg_path)
                                            .unwrap_or(false)
                                        {
                                            let bytes =
                                                std::fs::read(&bg_path).unwrap_or_default();
                                            Some(
                                                base64::engine::general_purpose::STANDARD
                                                    .encode(bytes),
                                            )
                                        } else {
                                            None
                                        }
                                    })
                                    .await
                            } else {
                                None
                            };

                            if let Some(encoded) = bg_captured {
                                encoded
                            } else {
                                let fallback_ok = win_handle
                                    .update(cx, |_, win, _| {
                                        capture_window_fallback_png(&tmp_path, Some(win)).is_ok()
                                    })
                                    .unwrap_or_else(|_| {
                                        capture_window_fallback_png(&tmp_path, None).is_ok()
                                    });
                                if fallback_ok {
                                    let bg_path = tmp_path.clone();
                                    cx.background_executor()
                                        .spawn(async move {
                                            let bytes =
                                                std::fs::read(&bg_path).unwrap_or_default();
                                            base64::engine::general_purpose::STANDARD
                                                .encode(bytes)
                                        })
                                        .await
                                } else {
                                    String::new()
                                }
                            }
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            let _ = &win_handle;
                            String::new()
                        }
                    };

                    let mut out_w = fallback_w;
                    let mut out_h = fallback_h;
                    let mut out_readback = fallback_readback;
                    let _ = this.update(cx, |browser, cx| {
                        out_w = browser.last_viewport.width;
                        out_h = browser.last_viewport.height;
                        out_readback = browser.cpu_readback_count;
                        browser.agent_ui.set_of_mark_visible = prev_som;
                        if browser.agent_ui.set_of_mark_visible != set_of_mark {
                            cx.notify();
                        }
                    });
                    let _ = reply.send(Ok(ScreenshotOutput {
                        png_base64,
                        width: out_w,
                        height: out_h,
                        set_of_mark_labels: labels,
                        cpu_readback_count: out_readback,
                    }));
                })
                .detach();
            }
            ShellCommandEnvelope::EvalJs {
                tab_id,
                script,
                await_promise,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.eval_js.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::EvalJs {
                        request_id: req_id,
                        tab_id,
                        script,
                        await_promise,
                    },
                );
            }
            ShellCommandEnvelope::QueryStorage { tab_id, reply } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.storage.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::QueryStorage {
                        request_id: req_id,
                        tab_id,
                    },
                );
            }
            ShellCommandEnvelope::SetCookie {
                tab_id,
                url,
                cookie,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.cookies.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetCookie {
                        request_id: req_id,
                        tab_id,
                        url,
                        cookie,
                    },
                );
            }
            ShellCommandEnvelope::DeleteCookies {
                tab_id,
                url,
                name,
                reply,
            } => {
                let Some(sup) = &self.supervisor else {
                    let _ = reply.send(Err(anyhow::anyhow!("engine supervisor unavailable")));
                    return;
                };
                if self.tabs.tab(tab_id).is_none() {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                }
                let req_id = self.pending_rpcs.alloc_id();
                self.pending_rpcs.cookies.insert(req_id, reply);
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::DeleteCookies {
                        request_id: req_id,
                        tab_id,
                        url,
                        name,
                    },
                );
            }
            ShellCommandEnvelope::SetNetworkIntercepts { rules, reply } => {
                if let Some(sup) = &mut self.supervisor {
                    sup.set_network_intercepts(rules);
                }
                let _ = reply.send(Ok(()));
            }
            ShellCommandEnvelope::TrustedCredentialFill {
                tab_id,
                entry_label,
                reply,
            } => {
                let Some(tab_url) = self.tabs.tab(tab_id).map(|t| t.nav.url.clone()) else {
                    let _ = reply.send(Err(anyhow::anyhow!("unknown tab {tab_id}")));
                    return;
                };
                let Ok(parsed) = Url::parse(&tab_url) else {
                    let _ = reply.send(Ok(TrustedFillSummary {
                        filled: false,
                        origin: tab_url,
                        entry_label,
                        username_masked: None,
                        filled_password: false,
                        filled_totp: false,
                        error: Some("tab URL has no valid origin".to_owned()),
                    }));
                    return;
                };
                let origin = parsed.origin().ascii_serialization();
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    let matches = match kpxc.match_logins(&parsed).await {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: None,
                                summary: TrustedFillSummary {
                                    filled: false,
                                    origin,
                                    entry_label,
                                    username_masked: None,
                                    filled_password: false,
                                    filled_totp: false,
                                    error: Some(e.to_string()),
                                },
                                reply,
                            });
                            if let Some(w) = wake {
                                w.notify();
                            }
                            return;
                        }
                    };
                    let selected = entry_label
                        .as_deref()
                        .and_then(|lbl| {
                            matches.iter().find(|e| {
                                e.title.eq_ignore_ascii_case(lbl)
                                    || e.username.eq_ignore_ascii_case(lbl)
                            })
                        })
                        .or_else(|| matches.first());
                    let Some(entry) = selected.cloned() else {
                        let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                            tab_id,
                            payload: None,
                            summary: TrustedFillSummary {
                                filled: false,
                                origin,
                                entry_label,
                                username_masked: None,
                                filled_password: false,
                                filled_totp: false,
                                error: Some("no matching KeePassXC credentials".to_owned()),
                            },
                            reply,
                        });
                        if let Some(w) = wake {
                            w.notify();
                        }
                        return;
                    };
                    match kpxc.get_secret(&entry.id).await {
                        Ok(secret) => {
                            let masked = mask_username_for_summary(&secret.username);
                            let has_totp = secret.totp_code.is_some();
                            let payload = AutofillFillPayload {
                                tab_id,
                                origin: origin.clone(),
                                username: secret.username,
                                password: secret.password,
                                totp_code: secret.totp_code,
                                submit: false,
                            };
                            let summary = TrustedFillSummary {
                                filled: true,
                                origin,
                                entry_label: Some(entry.title),
                                username_masked: Some(masked),
                                filled_password: true,
                                filled_totp: has_totp,
                                error: None,
                            };
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: Some(payload),
                                summary,
                                reply,
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::TrustedFillCompleted {
                                tab_id,
                                payload: None,
                                summary: TrustedFillSummary {
                                    filled: false,
                                    origin,
                                    entry_label: Some(entry.title),
                                    username_masked: None,
                                    filled_password: false,
                                    filled_totp: false,
                                    error: Some(e.to_string()),
                                },
                                reply,
                            });
                        }
                    }
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            ShellCommandEnvelope::RequestSinkApproval { req, reply } => {
                self.agent_ui.present_sink_prompt(req, reply);
                cx.notify();
            }
            ShellCommandEnvelope::UpdateAgentBanner { state, reply } => {
                let prev_active = self.agent_ui.banner.active;
                if !state.active {
                    self.agent_ui.set_of_mark_visible = false;
                    self.agent_ui.set_of_mark_labels.clear();
                }
                self.agent_ui.banner = state;
                if prev_active != self.agent_ui.banner.active {
                    if let Some(win) = window {
                        self.sync_viewport_size(win);
                    } else {
                        self.pending_viewport_sync = true;
                    }
                }
                cx.notify();
                let _ = reply.send(Ok(()));
            }
        }
    }

    fn handle_manage_tab_op(
        &mut self,
        op: TabOp,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<serde_json::Value> {
        match op {
            TabOp::List => Ok(serde_json::json!({
                "tabs": self.tabs.tabs(),
                "groups": self.tabs.groups(),
                "active_tab_id": self.tabs.active_tab_id(),
            })),
            TabOp::Create {
                url,
                container_id,
                ephemeral,
                background,
                group_id,
            } => {
                let cid = if ephemeral {
                    AgentShellUiState::next_ephemeral_agent_container_id()
                } else {
                    container_id.unwrap_or_else(ContainerId::default_container)
                };
                let target_url = url.unwrap_or_else(|| "about:blank".to_owned());
                self.open_new_tab_with_focus(cid.clone(), &target_url, !background, cx);
                let new_id = if !background {
                    self.tabs.active_tab_id()
                } else {
                    self.tabs
                        .tabs()
                        .last()
                        .map(|t| t.id)
                        .unwrap_or_else(|| self.tabs.active_tab_id())
                };
                if let Some(gid) = group_id {
                    let _ = self.tabs.move_tab_to_group(new_id, gid);
                }
                Ok(serde_json::json!({
                    "tab_id": new_id,
                    "id": new_id,
                    "container_id": cid,
                    "url": target_url,
                }))
            }
            TabOp::Close { tab_id } => {
                self.close_tab_by_id(tab_id, cx);
                Ok(serde_json::json!({
                    "closed": tab_id,
                    "active_tab_id": self.tabs.active_tab_id(),
                }))
            }
            TabOp::Activate { tab_id } => {
                anyhow::ensure!(self.tabs.tab(tab_id).is_some(), "unknown tab {tab_id}");
                self.switch_to_tab(tab_id, cx);
                Ok(serde_json::json!({ "active_tab_id": tab_id }))
            }
            TabOp::SetPinned { tab_id, pinned } => {
                let ok = if pinned {
                    self.tabs.pin_tab(tab_id)
                } else {
                    self.tabs.unpin_tab(tab_id)
                };
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::SetMuted { tab_id, muted } => {
                let ok = self.tabs.set_muted_tab(tab_id, muted);
                if ok && let Some(sup) = &self.supervisor {
                    sup.set_muted(tab_id, muted);
                }
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::SetParked { tab_id, parked } => {
                let ok = if parked {
                    let p = self.tabs.park_tab(tab_id);
                    if p && let Some(sup) = &self.supervisor {
                        sup.set_tab_suspended(tab_id, true);
                    }
                    p
                } else {
                    let w = self.tabs.wake_tab(tab_id);
                    if w && let Some(sup) = &self.supervisor {
                        sup.set_tab_suspended(tab_id, false);
                    }
                    w
                };
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::CreateGroup {
                title,
                color,
                tab_ids,
            } => {
                let gid = self.tabs.create_group(title, color, &tab_ids);
                cx.notify();
                Ok(serde_json::json!({ "group_id": gid }))
            }
            TabOp::SetGroupCollapsed {
                group_id,
                collapsed,
            } => {
                if let Some(g) = self.tabs.group(group_id)
                    && g.collapsed != collapsed
                {
                    let _ = self.tabs.toggle_group_collapsed(group_id);
                }
                cx.notify();
                Ok(serde_json::json!({ "ok": true }))
            }
            TabOp::AddToGroup { tab_id, group_id } => {
                let ok = self.tabs.move_tab_to_group(tab_id, group_id);
                cx.notify();
                Ok(serde_json::json!({ "ok": ok }))
            }
            TabOp::RemoveFromGroup { tab_id } => {
                let prev = self.tabs.ungroup_tab(tab_id);
                cx.notify();
                Ok(serde_json::json!({ "removed_from": prev }))
            }
            TabOp::CreateContainer { profile } => {
                self.custom_containers.retain(|c| c.id != profile.id);
                self.custom_containers.push(profile.clone());
                Ok(serde_json::json!({ "created": profile }))
            }
            TabOp::ListContainers => {
                let mut containers = ContainerProfile::builtins();
                for c in &self.custom_containers {
                    if !containers.iter().any(|existing| existing.id == c.id) {
                        containers.push(c.clone());
                    }
                }
                Ok(serde_json::json!({ "containers": containers }))
            }
            TabOp::CloseEphemeralAgentTabs => {
                let ids: Vec<TabId> = self
                    .tabs
                    .tabs()
                    .iter()
                    .filter(|t| t.container_id.as_str().starts_with("ephemeral-agent-"))
                    .map(|t| t.id)
                    .collect();
                let count = ids.len();
                for tid in ids {
                    self.close_tab_by_id(tid, cx);
                }
                self.agent_ui.set_of_mark_visible = false;
                self.agent_ui.set_of_mark_labels.clear();
                cx.notify();
                Ok(serde_json::json!({ "closed_count": count }))
            }
        }
    }

    fn handle_manage_privacy_op(
        &mut self,
        op: PrivacyOp,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<serde_json::Value> {
        match op {
            PrivacyOp::GetStats => {
                let stats = self
                    .privacy_broker()
                    .map(|b| {
                        b.read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .stats()
                    })
                    .unwrap_or_default();
                Ok(serde_json::to_value(stats)?)
            }
            PrivacyOp::SetTier { tier } => {
                let parsed = match tier.trim().to_ascii_lowercase().as_str() {
                    "balanced" => PrivacyTier::Balanced,
                    "strict" => PrivacyTier::Strict,
                    "paranoid" => PrivacyTier::Paranoid,
                    other => anyhow::bail!("unknown privacy tier '{other}'"),
                };
                self.set_global_privacy_tier(parsed, cx);
                self.devtools_drawer.active_privacy_tier_label = format!("{parsed:?}");
                Ok(serde_json::json!({ "tier": format!("{parsed:?}") }))
            }
            PrivacyOp::SetWebColorScheme { policy } => {
                self.theme.domain_policy = DomainPolicy::new(EngineKind::Servo, policy);
                self.apply_theme_to_shell_and_tabs(cx);
                Ok(serde_json::json!({ "ok": true }))
            }
            PrivacyOp::ClearSiteData { tab_id, origin } => {
                let tid = tab_id.unwrap_or_else(|| self.tabs.active_tab_id());
                if let Some(sup) = &self.supervisor {
                    let req_id = self.pending_rpcs.alloc_id();
                    sup.send_to_tab(
                        tid,
                        ShellToEngine::ClearStorage {
                            request_id: req_id,
                            tab_id: tid,
                            origin,
                        },
                    );
                }
                Ok(serde_json::json!({ "ok": true }))
            }
            PrivacyOp::GetContainers => {
                let mut containers = ContainerProfile::builtins();
                for c in &self.custom_containers {
                    if !containers.iter().any(|existing| existing.id == c.id) {
                        containers.push(c.clone());
                    }
                }
                Ok(serde_json::json!({ "containers": containers }))
            }
            PrivacyOp::SetTabContainer {
                tab_id,
                container_id,
            } => {
                let url = self
                    .tabs
                    .tab(tab_id)
                    .map(|t| t.nav.url.clone())
                    .ok_or_else(|| anyhow::anyhow!("unknown tab {tab_id}"))?;
                let was_active = tab_id == self.tabs.active_tab_id();
                if let Some(tab) = self.tabs.tab_mut(tab_id) {
                    tab.container_id = container_id.clone();
                }
                let tier = self.effective_tier_for_url(&url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&url).ok().as_ref());
                if let Some(sup) = &mut self.supervisor {
                    sup.close_tab(tab_id);
                    sup.spawn_tab(tab_id, container_id, web_theme, url)?;
                    if self.mute_all_audio {
                        sup.set_muted(tab_id, true);
                    }
                    if was_active {
                        sup.set_active_tab(tab_id);
                    }
                }
                self.maybe_save_session(false);
                cx.notify();
                Ok(serde_json::json!({ "ok": true }))
            }
        }
    }

    pub(crate) fn handle_autofill_form_detected(&mut self, event: AutofillFormEvent) {
        self.last_autofill_event = Some(event.clone());
        let Ok(url) = Url::parse(&event.origin) else {
            return;
        };
        let kpxc = Arc::clone(&self.keepassxc);
        let tx = self.autofill_ui_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn(async move {
            let status = kpxc
                .status()
                .await
                .unwrap_or_else(|e| VaultStatus::Unavailable {
                    reason: e.to_string(),
                });
            let entries = match &status {
                VaultStatus::Unlocked { .. } => kpxc.match_logins(&url).await.unwrap_or_default(),
                _ => Vec::new(),
            };
            let _ = tx.send(AutofillAsyncResult::FormMatched {
                event,
                status,
                entries,
            });
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    pub(crate) fn handle_webauthn_requested(&mut self, request: WebAuthnCeremonyRequest) {
        self.pending_webauthn_req = Some(request.clone());
        let maybe_router = self
            .webauthn_router
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(router) = maybe_router else {
            if let Some(sup) = &self.supervisor {
                sup.send_to_tab(
                    request.tab_id,
                    ShellToEngine::ResolveWebAuthn {
                        response: WebAuthnCeremonyResponse {
                            request_id: request.request_id,
                            credential_json: Err("WebAuthnRouter unavailable".to_owned()),
                        },
                    },
                );
            }
            return;
        };
        let tx = self.autofill_ui_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn(async move {
            let tab_id = request.tab_id;
            let req_id = request.request_id;
            let origin_res = Url::parse(&request.origin).map_err(|e| e.to_string());
            let credential_json = match origin_res {
                Ok(origin) => match request.kind {
                    WebAuthnKind::Create => router
                        .passkey_create(PasskeyCreateRequest {
                            origin,
                            rp_id: request.rp_id,
                            public_key_options_json: request.options_json,
                        })
                        .await
                        .map(|att| att.response_json)
                        .map_err(|e| e.to_string()),
                    WebAuthnKind::Get => router
                        .passkey_get(PasskeyGetRequest {
                            origin,
                            rp_id: request.rp_id,
                            public_key_options_json: request.options_json,
                        })
                        .await
                        .map(|ass| ass.response_json)
                        .map_err(|e| e.to_string()),
                },
                Err(e) => Err(format!("invalid WebAuthn origin: {e}")),
            };
            let _ = tx.send(AutofillAsyncResult::WebAuthnResolved {
                tab_id,
                response: WebAuthnCeremonyResponse {
                    request_id: req_id,
                    credential_json,
                },
            });
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    pub(crate) fn handle_autofill_async_result(&mut self, res: AutofillAsyncResult) {
        match res {
            AutofillAsyncResult::KeepassStatusBanner(msg) => {
                self.keepassxc_status = msg;
            }
            AutofillAsyncResult::FormMatched {
                event,
                status,
                entries,
            } => {
                if event.tab_id == self.tabs.active_tab_id() {
                    self.set_active_overlay(crate::popovers::ActiveOverlay::AutofillPopover);
                self.autofill_popover.open_for_form(&event, status, entries);
                }
            }
            AutofillAsyncResult::VaultRefreshed {
                tab_id,
                origin,
                status,
                entries,
                error,
            } => {
                if tab_id == self.tabs.active_tab_id() {
                    if let Some(ev) = self
                        .last_autofill_event
                        .as_ref()
                        .filter(|e| e.tab_id == tab_id && e.origin == origin)
                        .cloned()
                    {
                        self.set_active_overlay(crate::popovers::ActiveOverlay::AutofillPopover);
                        self.autofill_popover.open_for_form(&ev, status, entries);
                    } else {
                        self.set_active_overlay(crate::popovers::ActiveOverlay::AutofillPopover);
                        self.autofill_popover
                            .open_for_passkey(tab_id, origin, status, entries);
                    }
                    self.autofill_popover.error_note = error;
                }
            }
            AutofillAsyncResult::FillCredential { tab_id, payload } => {
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(tab_id, ShellToEngine::FillCredential { tab_id, payload });
                }
                self.close_autofill_overlay();
            }
            AutofillAsyncResult::TrustedFillCompleted {
                tab_id,
                payload,
                summary,
                reply,
            } => {
                if let Some(payload) = payload
                    && let Some(sup) = &self.supervisor
                {
                    sup.send_to_tab(tab_id, ShellToEngine::FillCredential { tab_id, payload });
                }
                let _ = reply.send(Ok(summary));
            }
            AutofillAsyncResult::WebAuthnResolved { tab_id, response } => {
                if self
                    .pending_webauthn_req
                    .as_ref()
                    .is_some_and(|r| r.request_id == response.request_id)
                {
                    self.pending_webauthn_req = None;
                }
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(tab_id, ShellToEngine::ResolveWebAuthn { response });
                }
                self.close_autofill_overlay();
            }
            AutofillAsyncResult::ErrorNote(err) => {
                self.autofill_popover.error_note = Some(err);
            }
        }
    }

    pub(crate) fn handle_autofill_action(&mut self, action: AutofillAction, cx: &mut Context<Self>) {
        match action {
            AutofillAction::Dismiss => {
                self.close_autofill_overlay();
                cx.notify();
            }
            AutofillAction::UnlockVault { tab_id, origin } => {
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    let unlock_err = kpxc.unlock().await.err().map(|e| e.to_string());
                    let status = kpxc
                        .status()
                        .await
                        .unwrap_or_else(|e| VaultStatus::Unavailable {
                            reason: e.to_string(),
                        });
                    let entries = if let Ok(url) = Url::parse(&origin)
                        && matches!(status, VaultStatus::Unlocked { .. })
                    {
                        kpxc.match_logins(&url).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let _ = tx.send(AutofillAsyncResult::VaultRefreshed {
                        tab_id,
                        origin,
                        status,
                        entries,
                        error: unlock_err,
                    });
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            AutofillAction::Fill {
                tab_id,
                origin,
                entry_id,
                include_totp,
            } => {
                let kpxc = Arc::clone(&self.keepassxc);
                let tx = self.autofill_ui_tx.clone();
                let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                self.tokio_rt.spawn(async move {
                    match kpxc.get_secret(&entry_id).await {
                        Ok(secret) => {
                            let payload = AutofillFillPayload {
                                tab_id,
                                origin,
                                username: secret.username,
                                password: secret.password,
                                totp_code: if include_totp { secret.totp_code } else { None },
                                submit: false,
                            };
                            let _ = tx.send(AutofillAsyncResult::FillCredential { tab_id, payload });
                        }
                        Err(e) => {
                            let _ = tx.send(AutofillAsyncResult::ErrorNote(e.to_string()));
                        }
                    }
                    if let Some(w) = wake {
                        w.notify();
                    }
                });
            }
            AutofillAction::UsePasskey { tab_id, origin } => {
                if let Some(req) = self
                    .pending_webauthn_req
                    .as_ref()
                    .filter(|r| r.tab_id == tab_id)
                    .cloned()
                {
                    self.handle_webauthn_requested(req);
                } else {
                    self.autofill_popover.error_note =
                        Some(format!("Click the site's Passkey button on {origin} to begin ceremony."));
                    cx.notify();
                }
            }
        }
    }

    pub(crate) fn toggle_devtools(&mut self, cx: &mut Context<Self>) {
        let open = self.devtools_drawer.toggle_open();
        self.pending_viewport_sync = true;
        let active_tab = self.tabs.active_tab();
        let active_id = active_tab.id;
        self.devtools_drawer.current_page_url = active_tab.nav.url.clone();
        self.devtools_drawer.active_container = active_tab.container_id.clone();
        let tier = self.effective_tier_for_url(&active_tab.nav.url);
        self.devtools_drawer.active_privacy_tier_label = format!("{tier:?}");

        if let Some(sup) = &self.supervisor {
            sup.broadcast(ShellToEngine::EnableDevtools { enabled: open });
            if !open && self.devtools_drawer.picker_active {
                self.devtools_drawer.picker_active = false;
                sup.send_to_tab(
                    active_id,
                    ShellToEngine::SetElementPickerActive {
                        tab_id: active_id,
                        active: false,
                    },
                );
            }
        }
        if open && self.devtools_drawer.active_panel == DevtoolsPanelKind::Storage {
            self.refresh_devtools_storage();
        }
        if open
            && self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
            && !self.devtools_drawer.rdp_connected
            && let Some(info) = self.devtools_drawer.devtools_info.clone()
        {
            self.connect_devtools_rdp(info);
        }
        cx.notify();
    }

    pub(crate) fn cycle_devtools_panel(&mut self, cx: &mut Context<Self>) {
        if !self.devtools_drawer.open {
            self.toggle_devtools(cx);
            return;
        }
        let idx = DevtoolsPanelKind::ALL
            .iter()
            .position(|&p| p == self.devtools_drawer.active_panel)
            .unwrap_or(0);
        let next = DevtoolsPanelKind::ALL[(idx + 1) % DevtoolsPanelKind::ALL.len()];
        self.devtools_drawer.open_panel(next);
        if next == DevtoolsPanelKind::Storage {
            self.refresh_devtools_storage();
        }
        cx.notify();
    }

    fn refresh_devtools_storage(&mut self) {
        let tab_id = self.tabs.active_tab_id();
        if let Some(sup) = &self.supervisor {
            let req_id = self.pending_rpcs.alloc_id();
            self.devtools_storage_requests.insert(req_id);
            sup.send_to_tab(
                tab_id,
                ShellToEngine::QueryStorage {
                    request_id: req_id,
                    tab_id,
                },
            );
        }
    }

    pub(crate) fn eval_devtools_console(&mut self, expr: String, cx: &mut Context<Self>) {
        let tab_id = self.tabs.active_tab_id();
        self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
            timestamp_ms: now_epoch_ms(),
            tab_id,
            level: "info".to_owned(),
            message: format!("> {expr}"),
            source: Some("devtools-repl".to_owned()),
            line: None,
            is_exception: false,
        });
        if self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
            && self.devtools_drawer.rdp_connected
        {
            let rdp_slot = Arc::clone(&self.rdp_client);
            let tx = self.devtools_async_tx.clone();
            let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
            self.tokio_rt.spawn_blocking(move || {
                let mut guard = rdp_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(client) = guard.as_mut() {
                    let msg = match client.evaluate_console(&expr) {
                        Ok(eval) => {
                            if let Some(err) = eval.exception_message {
                                DevtoolsAsyncResult::RdpConsoleEval {
                                    tab_id,
                                    result_text: format!("✖ {err}"),
                                    is_exception: true,
                                }
                            } else {
                                DevtoolsAsyncResult::RdpConsoleEval {
                                    tab_id,
                                    result_text: format!("← {}", eval.result),
                                    is_exception: false,
                                }
                            }
                        }
                        Err(err) => DevtoolsAsyncResult::RdpConsoleEval {
                            tab_id,
                            result_text: format!("✖ RDP eval failed: {err}"),
                            is_exception: true,
                        },
                    };
                    let _ = tx.send(msg);
                    if let Some(w) = wake {
                        w.notify();
                    }
                }
            });
            cx.notify();
            return;
        }
        if let Some(sup) = &self.supervisor {
            let req_id = self.pending_rpcs.alloc_id();
            self.devtools_eval_requests.insert(req_id, tab_id);
            sup.send_to_tab(
                tab_id,
                ShellToEngine::EvalJs {
                    request_id: req_id,
                    tab_id,
                    script: expr,
                    await_promise: true,
                },
            );
        }
        cx.notify();
    }

    pub(crate) fn connect_devtools_rdp(&mut self, info: browser_core::DevtoolsServerInfo) {
        self.devtools_drawer.rdp_status = format!("Connecting to {}:{}…", info.host, info.port);
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let token_opt = (!info.token.is_empty()).then_some(info.token.as_str());
            let res = match RdpClient::connect(&info.host, info.port, token_opt) {
                Ok(mut client) => {
                    let session = client.session().clone();
                    let dom_tree = client.inspect_dom_tree(4).ok();
                    let stylesheets = client.list_stylesheets().unwrap_or_default();
                    *rdp_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(client);
                    DevtoolsAsyncResult::RdpConnected {
                        session: Box::new(session),
                        dom_tree,
                        stylesheets,
                    }
                }
                Err(e) => DevtoolsAsyncResult::RdpConnectFailed(e.to_string()),
            };
            let _ = tx.send(res);
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn refresh_devtools_rdp_dom(&mut self) {
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = rdp_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let res = if let Some(client) = guard.as_mut() {
                let dom_tree = client.inspect_dom_tree(4);
                let stylesheets = client.list_stylesheets().unwrap_or_default();
                let _ = client.poll_events(Duration::from_millis(2));
                let _ = client.drain_events();
                match dom_tree {
                    Ok(tree) => DevtoolsAsyncResult::RdpDomRefreshed {
                        dom_tree: Some(tree),
                        stylesheets,
                        error: None,
                    },
                    Err(e) => DevtoolsAsyncResult::RdpDomRefreshed {
                        dom_tree: None,
                        stylesheets,
                        error: Some(e.to_string()),
                    },
                }
            } else {
                DevtoolsAsyncResult::RdpConnectFailed("RDP client not connected".to_owned())
            };
            let _ = tx.send(res);
            if let Some(w) = wake {
                w.notify();
            }
        });
    }

    fn highlight_devtools_rdp_node(&mut self, actor: String) {
        self.devtools_drawer.selected_rdp_node_actor = Some(actor.clone());
        let rdp_slot = Arc::clone(&self.rdp_client);
        let tx = self.devtools_async_tx.clone();
        let wake = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = rdp_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(client) = guard.as_mut()
                && let Err(e) = client.highlight_node(&actor)
            {
                let _ = tx.send(DevtoolsAsyncResult::StatusNote(format!(
                    "Highlight error: {e}"
                )));
                if let Some(w) = wake {
                    w.notify();
                }
            }
        });
    }

    pub(crate) fn handle_devtools_async_result(&mut self, res: DevtoolsAsyncResult) {
        match res {
            DevtoolsAsyncResult::RdpConnected {
                session,
                dom_tree,
                stylesheets,
            } => {
                self.devtools_drawer.rdp_connected = true;
                self.devtools_drawer.rdp_status = format!("Connected to {}", session.addr);
                self.devtools_drawer.rdp_session = Some(*session);
                self.devtools_drawer.rdp_dom_tree = dom_tree;
                self.devtools_drawer.rdp_stylesheets = stylesheets;
            }
            DevtoolsAsyncResult::RdpConnectFailed(err) => {
                self.devtools_drawer.rdp_connected = false;
                self.devtools_drawer.rdp_status = format!("RDP connect failed: {err}");
            }
            DevtoolsAsyncResult::RdpDomRefreshed {
                dom_tree,
                stylesheets,
                error,
            } => {
                if let Some(tree) = dom_tree {
                    self.devtools_drawer.rdp_dom_tree = Some(tree);
                }
                if !stylesheets.is_empty() {
                    self.devtools_drawer.rdp_stylesheets = stylesheets;
                }
                if let Some(err) = error {
                    self.devtools_drawer.rdp_status = format!("RDP refresh error: {err}");
                }
            }
            DevtoolsAsyncResult::RdpConsoleEval {
                tab_id,
                result_text,
                is_exception,
            } => {
                self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
                    timestamp_ms: now_epoch_ms(),
                    tab_id,
                    level: if is_exception {
                        "error".to_owned()
                    } else {
                        "log".to_owned()
                    },
                    message: result_text,
                    source: Some("servo-rdp".to_owned()),
                    line: None,
                    is_exception,
                });
            }
            DevtoolsAsyncResult::StatusNote(note) => {
                self.devtools_drawer.rdp_status = note;
            }
        }
    }

    pub(crate) fn build_devtools_callbacks(weak: gpui::WeakEntity<Self>) -> DevtoolsCallbacks {
        let w_close = weak.clone();
        let w_panel = weak.clone();
        let w_dock = weak.clone();
        let w_rs = weak.clone();
        let w_rm = weak.clone();
        let w_re = weak.clone();
        let w_adj = weak.clone();
        let w_nf = weak.clone();
        let w_ns = weak.clone();
        let w_nc = weak.clone();
        let w_cf = weak.clone();
        let w_cc = weak.clone();
        let w_ce = weak.clone();
        let w_ss = weak.clone();
        let w_sr = weak.clone();
        let w_sc = weak.clone();
        let w_pf = weak.clone();
        let w_pa = weak.clone();
        let w_pe = weak.clone();
        let w_tp = weak.clone();
        let w_cr = weak.clone();
        let w_rc = weak.clone();
        let w_rd = weak.clone();
        let w_rh = weak;

        DevtoolsCallbacks {
            on_close: Arc::new(move |window, cx| {
                if let Some(ent) = w_close.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.open = false;
                        this.devtools_drawer.picker_active = false;
                        this.devtools_drawer.end_resize();
                        if this.devtools_drawer.rdp_connected {
                            let rdp_slot = Arc::clone(&this.rdp_client);
                            this.tokio_rt.spawn_blocking(move || {
                                if let Some(c) = rdp_slot
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .as_mut()
                                {
                                    let _ = c.hide_highlight();
                                }
                            });
                        }
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.broadcast(ShellToEngine::EnableDevtools { enabled: false });
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::SetElementPickerActive {
                                    tab_id: tid,
                                    active: false,
                                },
                            );
                        }
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_select_panel: Arc::new(move |panel, window, cx| {
                if let Some(ent) = w_panel.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.open_panel(panel);
                        if panel == DevtoolsPanelKind::Storage {
                            this.refresh_devtools_storage();
                        } else if panel == DevtoolsPanelKind::ServoRdp
                            && !this.devtools_drawer.rdp_connected
                            && let Some(info) = this.devtools_drawer.devtools_info.clone()
                        {
                            this.connect_devtools_rdp(info);
                        }
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_set_dock_mode: Arc::new(move |mode, window, cx| {
                if let Some(ent) = w_dock.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.set_dock_mode(mode);
                        this.status_note = format!("DevTools dock: {}", mode.label());
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_resize_start: Arc::new(move |x, y, _, cx| {
                if let Some(ent) = w_rs.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.begin_resize(x, y);
                        cx.notify();
                    });
                }
            }),
            on_resize_move: Arc::new(move |x, y, window, cx| {
                if let Some(ent) = w_rm.upgrade() {
                    ent.update(cx, |this, cx| {
                        if this.devtools_drawer.update_resize(x, y) {
                            this.sync_viewport_size(window);
                            cx.notify();
                        }
                    });
                }
            }),
            on_resize_end: Arc::new(move |window, cx| {
                if let Some(ent) = w_re.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.end_resize();
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_adjust_size: Arc::new(move |delta, window, cx| {
                if let Some(ent) = w_adj.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.adjust_split_size(delta);
                        this.sync_viewport_size(window);
                        cx.notify();
                    });
                }
            }),
            on_network_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_nf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.network_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_select_network_entry: Arc::new(move |id, _, cx| {
                if let Some(ent) = w_ns.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.selected_network_id = id;
                        cx.notify();
                    });
                }
            }),
            on_clear_network: Arc::new(move |_, cx| {
                if let Some(ent) = w_nc.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.network_entries.clear();
                        this.devtools_drawer.selected_network_id = None;
                        cx.notify();
                    });
                }
            }),
            on_console_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_cf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.console_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_clear_console: Arc::new(move |_, cx| {
                if let Some(ent) = w_cc.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.console_entries.clear();
                        cx.notify();
                    });
                }
            }),
            on_eval_console: Arc::new(move |expr, window, cx| {
                if let Some(ent) = w_ce.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.eval_devtools_console(expr, cx);
                        this.devtools_drawer.console_repl_draft.clear();
                        if let Some(ref repl) = this.devtools_drawer.console_repl_input {
                            repl.update(cx, |inp, cx| inp.set_text("", false, window, cx));
                        }
                    });
                }
            }),
            on_storage_subtab: Arc::new(move |sub, _, cx| {
                if let Some(ent) = w_ss.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.storage_subtab = sub;
                        cx.notify();
                    });
                }
            }),
            on_refresh_storage: Arc::new(move |_, cx| {
                if let Some(ent) = w_sr.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.refresh_devtools_storage();
                        cx.notify();
                    });
                }
            }),
            on_clear_site_data: Arc::new(move |origin, _, cx| {
                if let Some(ent) = w_sc.upgrade() {
                    ent.update(cx, |this, cx| {
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            let req_id = this.pending_rpcs.alloc_id();
                            this.devtools_storage_requests.insert(req_id);
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::ClearStorage {
                                    request_id: req_id,
                                    tab_id: tid,
                                    origin,
                                },
                            );
                        }
                        this.devtools_drawer.storage_snapshot = None;
                        this.refresh_devtools_storage();
                        cx.notify();
                    });
                }
            }),
            on_privacy_filter: Arc::new(move |kind, _, cx| {
                if let Some(ent) = w_pf.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.privacy_filter = kind;
                        cx.notify();
                    });
                }
            }),
            on_allow_domain: Arc::new(move |host, _, cx| {
                if let Some(ent) = w_pa.upgrade() {
                    ent.update(cx, |this, cx| {
                        if let Some(broker_arc) = this.privacy_broker().cloned() {
                            {
                                let mut guard = broker_arc
                                    .write()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard
                                    .policy_mut()
                                    .set_domain_override(&host, PrivacyTier::Balanced);
                            }
                            this.refresh_active_tab_cosmetics_and_theme(cx);
                            this.status_note = format!("Allowed {host} (Balanced tier)");
                        }
                        cx.notify();
                    });
                }
            }),
            on_escalate_tier: Arc::new(move |_, cx| {
                if let Some(ent) = w_pe.upgrade() {
                    ent.update(cx, |this, cx| {
                        let next = match this.default_privacy_tier() {
                            PrivacyTier::Balanced => PrivacyTier::Strict,
                            PrivacyTier::Strict => PrivacyTier::Paranoid,
                            PrivacyTier::Paranoid => PrivacyTier::Balanced,
                        };
                        this.set_global_privacy_tier(next, cx);
                        this.devtools_drawer.active_privacy_tier_label = format!("{next:?}");
                    });
                }
            }),
            on_toggle_picker: Arc::new(move |active, _, cx| {
                if let Some(ent) = w_tp.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.devtools_drawer.picker_active = active;
                        if !active {
                            this.devtools_drawer.hovered_element = None;
                            this.hover_pick_in_flight = false;
                        }
                        let tid = this.tabs.active_tab_id();
                        if let Some(sup) = &this.supervisor {
                            sup.send_to_tab(
                                tid,
                                ShellToEngine::SetElementPickerActive {
                                    tab_id: tid,
                                    active,
                                },
                            );
                        }
                        cx.notify();
                    });
                }
            }),
            on_add_cosmetic_rule: Arc::new(move |rule, _, cx| {
                if let Some(ent) = w_cr.upgrade() {
                    ent.update(cx, |this, cx| {
                        let (host, sel) = rule
                            .split_once("##")
                            .map(|(h, s)| (h.trim().to_ascii_lowercase(), s.trim().to_owned()))
                            .unwrap_or_else(|| (String::new(), rule.clone()));
                        if !sel.is_empty() {
                            this.user_cosmetic_rules.entry(host).or_default().push(sel);
                        }
                        this.devtools_drawer.last_generated_rule = Some(rule);
                        this.refresh_active_tab_cosmetics_and_theme(cx);
                    });
                }
            }),
            on_connect_rdp: Arc::new(move |_, cx| {
                if let Some(ent) = w_rc.upgrade() {
                    ent.update(cx, |this, cx| {
                        if let Some(info) = this.devtools_drawer.devtools_info.clone() {
                            this.connect_devtools_rdp(info);
                        } else {
                            this.devtools_drawer.rdp_status =
                                "Servo RDP info not yet emitted by engine".to_owned();
                        }
                        cx.notify();
                    });
                }
            }),
            on_refresh_rdp_dom: Arc::new(move |_, cx| {
                if let Some(ent) = w_rd.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.refresh_devtools_rdp_dom();
                        cx.notify();
                    });
                }
            }),
            on_highlight_rdp_node: Arc::new(move |actor, _, cx| {
                if let Some(ent) = w_rh.upgrade() {
                    ent.update(cx, |this, cx| {
                        this.highlight_devtools_rdp_node(actor);
                        cx.notify();
                    });
                }
            }),
        }
    }
}

pub(crate) fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn mask_username_for_summary(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return "••••".to_owned();
    }
    if let Some((local, domain)) = trimmed.split_once('@') {
        let first = local.chars().next().unwrap_or('*');
        return format!("{first}***@{domain}");
    }
    let first = trimmed.chars().next().unwrap_or('*');
    format!("{first}***")
}


