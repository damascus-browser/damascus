//! Tab lifecycle, closed-tab undo stack, navigation, privacy/policy fan-out, session sync,
//! and renderer event/surface pumping for `BrowserWindow`.

use crate::agent_ui::AGENT_BANNER_HEIGHT;
use crate::automation::NavTimingEntry;
use crate::bus_dispatch::now_epoch_ms;
use crate::engine_process::EngineSupervisor;
use crate::storage::{self, SuggestionSource};
use crate::tabs::TabManager;
use crate::viewport_view::ViewportGesture;
use crate::{
    ACTIVE_FRAME_IDLE_GAP_US, BOOKMARKS_BAR_HEIGHT, BrowserWindow, DRM_BANNER_HEIGHT,
    MAX_FRAME_INTERVAL_SAMPLES, MAX_INPUT_LATENCY_SAMPLES, TITLEBAR_HEIGHT, TOOLBAR_HEIGHT,
};
use browser_core::{
    CompositingPath, ContainerId, DevtoolsPanelKind, EngineKind, FindInPageQuery, FindInPageResult,
    FingerprintLevel, InputEvent, MouseButton as CoreMouseButton, SetOfMarkLabel, SettledResult,
    TabGroupColor, TabGroupId, TabId, TabLifecycleState, TabRecord, ViewportSize,
    normalize_address_input,
};
use browser_ipc::{EngineToShell, FingerprintConfig, ShellToEngine, UserscriptsBundle};
use gpui::{ClipboardItem, Context, PathPromptOptions, SharedString, Window};
use privacy_broker::PrivacyTier;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use url::Url;

impl BrowserWindow {
    pub(crate) fn process_pending_events_and_inputs(&mut self, cx: &mut Context<Self>) {
        self.process_pending_events_and_inputs_with_window(None, cx);
    }

    pub(crate) fn process_pending_events_and_inputs_with_window(
        &mut self,
        mut window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        let mut changed = false;

        if self.pending_omnibox_sync
            && let Some(win) = window.as_deref()
        {
            self.pending_omnibox_sync = false;
            let active_url = self.tabs.active_tab().nav.url.clone();
            self.omnibox.update(cx, |input, cx| {
                input.sync_url(&active_url, false, win, cx);
            });
        }

        // 0. Drain pending ShellBridge commands from Instrumentation Bus / MCP / BiDi.
        while let Ok(cmd) = self.shell_cmd_rx.try_recv() {
            self.handle_shell_command(cmd, window.as_deref_mut(), cx);
            changed = true;
        }

        // 1. Drain native viewport input events and route to active tab (or Element Picker).
        let active_tab = self.tabs.active_tab_id();
        while let Ok(ev) = self.input_rx.try_recv() {
            if self.pending_input_started_at.is_none()
                && matches!(
                    ev,
                    InputEvent::PointerDown { .. }
                        | InputEvent::KeyDown { .. }
                        | InputEvent::Scroll { .. }
                        | InputEvent::ImeCommit { .. }
                )
            {
                self.pending_input_started_at = Some(Instant::now());
            }

            if self.devtools_drawer.picker_active {
                match ev {
                    InputEvent::PointerMove { x, y } => {
                        let due = self
                            .last_hover_pick_sent_at
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(16));
                        if due
                            && !self.hover_pick_in_flight
                            && let Some(sup) = &self.supervisor
                        {
                            self.last_hover_pick_sent_at = Some(Instant::now());
                            self.hover_pick_in_flight = true;
                            let req_id = self.pending_rpcs.alloc_id();
                            sup.send_to_tab(
                                active_tab,
                                ShellToEngine::PickElementAt {
                                    request_id: req_id,
                                    tab_id: active_tab,
                                    x,
                                    y,
                                },
                            );
                        }
                        continue;
                    }
                    InputEvent::PointerDown {
                        x,
                        y,
                        button: CoreMouseButton::Left,
                        ..
                    } => {
                        if let Some(sup) = &self.supervisor {
                            let req_id = self.pending_rpcs.alloc_id();
                            self.lock_pick_requests.insert(req_id);
                            sup.send_to_tab(
                                active_tab,
                                ShellToEngine::PickElementAt {
                                    request_id: req_id,
                                    tab_id: active_tab,
                                    x,
                                    y,
                                },
                            );
                        }
                        if let Some(hovered) = self.devtools_drawer.hovered_element.clone() {
                            self.devtools_drawer.set_picked_element(Some(hovered), true);
                            changed = true;
                        }
                        continue;
                    }
                    InputEvent::PointerUp {
                        button: CoreMouseButton::Left,
                        ..
                    } => {
                        continue;
                    }
                    _ => {}
                }
            }

            if matches!(ev, InputEvent::PointerDown { .. }) && self.has_transient_popovers_open() {
                self.close_transient_popovers();
                changed = true;
            }
            if let Some(sup) = &self.supervisor {
                sup.send_input(active_tab, ev);
            }
        }

        // 2. Drain trackpad two-finger horizontal swipe gestures.
        while let Ok(gesture) = self.gesture_rx.try_recv() {
            if let Some(sup) = &self.supervisor {
                match gesture {
                    ViewportGesture::SwipeBack => sup.go_back(active_tab),
                    ViewportGesture::SwipeForward => sup.go_forward(active_tab),
                }
            }
        }

        // 3. Drain viewport right-click context menu requests.
        while let Ok((x, y)) = self.ctx_menu_rx.try_recv() {
            if let Some(sup) = &self.supervisor {
                sup.request_context_menu(active_tab, x, y);
            }
        }

        let mut events = Vec::new();
        let mut crashed_reports = Vec::new();
        if let Some(sup) = &mut self.supervisor {
            crashed_reports = sup.reap_crashed_containers();
            sup.drain_processes();
            while let Ok(ev) = sup.event_rx.try_recv() {
                events.push(ev);
            }
        }
        let had_crashes = !crashed_reports.is_empty();
        for (cid, affected_tabs, reason) in crashed_reports {
            changed = true;
            self.engine_ready = false;
            self.engine_pid = None;
            for tid in affected_tabs {
                self.crashed_tabs.insert(tid, reason.clone());
                if let Some(tab) = self.tabs.tab_mut(tid) {
                    tab.nav.is_loading = false;
                }
            }
            self.status_note = format!("Tab renderer crashed ({}): {reason}", cid.as_str());
        }
        if had_crashes && let Some(win) = window.as_deref() {
            self.sync_viewport_size(win);
        }

        for ev in events {
            changed = true;
            match ev {
                EngineToShell::Ready { engine, pid } => {
                    self.engine_ready = true;
                    self.engine_pid = Some(pid);
                    self.status_note = format!("{engine:?} PID {pid}");
                    info!(pid, ?engine, "renderer ready");
                }
                EngineToShell::NavigationChanged { tab_id, nav } => {
                    let is_active = tab_id == self.tabs.active_tab_id();
                    let prev_url = self
                        .tabs
                        .tab(tab_id)
                        .map(|t| t.nav.url.clone())
                        .unwrap_or_default();
                    let nav_url = nav.url.clone();
                    let finished_loading = !nav.is_loading;
                    self.tabs.update_navigation(tab_id, nav);
                    let effective_title = self
                        .tabs
                        .tab(tab_id)
                        .map(|t| t.nav.title.clone())
                        .unwrap_or_default();

                    if finished_loading {
                        if let Some(started) = self.nav_started_at.remove(&tab_id) {
                            self.nav_timings.push(NavTimingEntry {
                                url: nav_url.clone(),
                                nav_start_to_complete_ms: started.elapsed().as_millis() as u64,
                            });
                        }
                        if let Some(container_id) =
                            self.tabs.tab(tab_id).map(|t| t.container_id.clone())
                        {
                            let store = self
                                .store
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let _ = store.record_visit(
                                &nav_url,
                                &effective_title,
                                &container_id,
                                false,
                            );
                        }
                        self.maybe_save_session(false);
                    }

                    if self.autofill_popover.open
                        && self.autofill_popover.tab_id == Some(tab_id)
                    {
                        let nav_origin = Url::parse(&nav_url)
                            .ok()
                            .map(|u| u.origin().ascii_serialization())
                            .unwrap_or_default();
                        if nav_origin != self.autofill_popover.origin {
                            self.close_autofill_overlay();
                        }
                    }

                    if is_active {
                        if nav_url != prev_url {
                            self.dismiss_omnibox_dropdown(cx);
                        }
                        self.status_note = nav_url.clone();
                        self.devtools_drawer.current_page_url = nav_url.clone();
                        if let Some(win) = window.as_deref() {
                            self.pending_omnibox_sync = false;
                            self.omnibox.update(cx, |input, cx| {
                                input.sync_url(&nav_url, false, win, cx);
                            });
                        } else {
                            self.pending_omnibox_sync = true;
                        }
                        let tier = self.effective_tier_for_url(&nav_url);
                        let web_theme = self
                            .theme
                            .resolved_web_scheme(tier, Url::parse(&nav_url).ok().as_ref());
                        if let Some(sup) = &mut self.supervisor {
                            sup.set_theme(tab_id, web_theme);
                        }
                    }
                }
                EngineToShell::FaviconChanged { .. } => {}
                EngineToShell::MediaStateChanged { tab_id, media } => {
                    self.tabs.update_media(tab_id, media);
                }
                EngineToShell::DrmDetected { info } => {
                    // Never pop a proactive FairPlay/Safari nag banner on normal navigation or
                    // speculative EME capability probes (e.g. nbc.com / YouTube). External DRM
                    // handoff remains available on demand via the Command Palette (`Cmd+Shift+P`).
                    tracing::debug!(
                        tab = %info.tab_id,
                        key_system = %info.key_system,
                        trigger = ?info.trigger,
                        "suppressed proactive DRM nag banner; external handoff available on demand"
                    );
                }
                EngineToShell::CompositingTelemetry { tab_id, stats } => {
                    self.cpu_readback_count = self
                        .cpu_readback_count
                        .saturating_add(stats.cpu_readback_count);
                    self.compositing_stats.insert(tab_id, stats);
                }
                EngineToShell::LinkHovered { tab_id, url } => {
                    if tab_id == self.tabs.active_tab_id() {
                        self.hovered_link = url.filter(|s| !s.trim().is_empty());
                    }
                }
                EngineToShell::FindResult { tab_id, result } => {
                    if tab_id == self.tabs.active_tab_id() {
                        self.find_result = result;
                    }
                }
                EngineToShell::ZoomChanged {
                    tab_id,
                    zoom_factor,
                } => {
                    let _ = self.tabs.set_zoom(tab_id, zoom_factor);
                }
                EngineToShell::ContextMenuRequested { tab_id, payload } => {
                    self.close_transient_popovers();
                    self.set_page_context_menu(tab_id, payload);
                }
                EngineToShell::OpenNewTabRequested {
                    parent_tab_id,
                    child_tab_id,
                    url,
                    background,
                } => {
                    if let Some(aux_id) = child_tab_id {
                        self.adopt_auxiliary_tab(parent_tab_id, aux_id, &url, !background, cx);
                    } else {
                        let cid = self
                            .tabs
                            .tab(parent_tab_id)
                            .map(|t| t.container_id.clone())
                            .unwrap_or_else(ContainerId::default_container);
                        self.open_new_tab_with_focus(cid, &url, !background, cx);
                    }
                }
                EngineToShell::DownloadRequested {
                    tab_id,
                    url,
                    suggested_filename,
                } => {
                    let proxy = self.download_proxy_for_tab(Some(tab_id));
                    let _ = self.downloads.start_download_with_proxy(
                        Some(tab_id),
                        url,
                        Some(suggested_filename),
                        proxy,
                    );
                    self.set_downloads_popover_open(true);
                }
                EngineToShell::FramePacingTelemetry { tab_id: _, metrics } => {
                    self.dropped_busy_frames = self
                        .dropped_busy_frames
                        .saturating_add(metrics.dropped_busy_frames);
                }
                EngineToShell::FrameReady { frame } => {
                    self.record_frame(frame.frame_id, frame.compositing_path);
                }
                EngineToShell::Error { tab_id, message } => {
                    self.status_note = match tab_id {
                        Some(id) => format!("Tab {id} error: {message}"),
                        None => format!("Engine error: {message}"),
                    };
                }
                EngineToShell::ShutdownAck => {
                    self.status_note = "Engine shut down".to_owned();
                }
                EngineToShell::JsEvalResult {
                    request_id,
                    tab_id,
                    value_json,
                } => {
                    if self.devtools_eval_requests.remove(&request_id).is_some() {
                        let (level, message, is_exception) = match value_json {
                            Ok(val) => ("log".to_owned(), format!("← {val}"), false),
                            Err(err) => ("error".to_owned(), format!("✖ {err}"), true),
                        };
                        self.devtools_drawer.push_console_entry(browser_core::ConsoleEntry {
                            timestamp_ms: now_epoch_ms(),
                            tab_id,
                            level,
                            message,
                            source: Some("devtools-repl".to_owned()),
                            line: None,
                            is_exception,
                        });
                    } else {
                        self.pending_rpcs.resolve_eval_js(request_id, value_json);
                    }
                }
                EngineToShell::SnapshotCaptured {
                    request_id,
                    tab_id: _,
                    snapshot,
                } => {
                    if self.som_pending_requests.remove(&request_id) {
                        self.agent_ui.set_of_mark_labels = snapshot
                            .refs
                            .iter()
                            .filter(|r| r.visible)
                            .map(|r| SetOfMarkLabel {
                                ref_id: r.ref_id.clone(),
                                bbox: r.bbox,
                                role: r.role.clone(),
                                label: r.name.clone(),
                            })
                            .collect();
                        self.agent_ui.set_of_mark_visible = true;
                    }
                    self.pending_rpcs.resolve_snapshot(request_id, snapshot);
                }
                EngineToShell::ElementActionResult {
                    request_id,
                    tab_id: _,
                    ok,
                    error,
                } => {
                    self.pending_rpcs.resolve_action(request_id, ok, error);
                }
                EngineToShell::SettledResult {
                    request_id,
                    tab_id: _,
                    settled,
                    inflight_requests,
                    elapsed_ms,
                } => {
                    self.pending_rpcs.resolve_settled(
                        request_id,
                        SettledResult {
                            settled,
                            inflight_requests,
                            elapsed_ms,
                        },
                    );
                }
                EngineToShell::StorageQueried {
                    request_id,
                    tab_id: _,
                    storage,
                } => {
                    if self.devtools_storage_requests.remove(&request_id) {
                        self.devtools_drawer.storage_snapshot = Some(storage);
                    } else {
                        self.pending_rpcs.resolve_storage(request_id, storage);
                    }
                }
                EngineToShell::CookieOpResult {
                    request_id,
                    tab_id,
                    ok,
                    error,
                } => {
                    if self.devtools_storage_requests.remove(&request_id) {
                        if let Some(sup) = &self.supervisor {
                            let refresh_id = self.pending_rpcs.alloc_id();
                            self.devtools_storage_requests.insert(refresh_id);
                            sup.send_to_tab(
                                tab_id,
                                ShellToEngine::QueryStorage {
                                    request_id: refresh_id,
                                    tab_id,
                                },
                            );
                        }
                    } else {
                        self.pending_rpcs.resolve_cookie_op(request_id, ok, error);
                    }
                }
                EngineToShell::ConsoleLogged { entry } => {
                    self.devtools_drawer.push_console_entry(entry.clone());
                    self.agent_service.push_console_entry(entry);
                }
                EngineToShell::NetworkObserved { entry } => {
                    self.devtools_drawer.push_network_entry(entry.clone());
                    self.agent_service.push_network_entry(entry);
                }
                EngineToShell::AutofillFormDetected { event } => {
                    self.handle_autofill_form_detected(event);
                }
                EngineToShell::WebAuthnRequested { request } => {
                    self.handle_webauthn_requested(request);
                }
                EngineToShell::DevtoolsStarted { info } => {
                    self.devtools_drawer.rdp_status =
                        format!("Servo RDP ready on {}:{}", info.host, info.port);
                    self.devtools_drawer.devtools_info = Some(info.clone());
                    if self.devtools_drawer.open
                        && self.devtools_drawer.active_panel == DevtoolsPanelKind::ServoRdp
                        && !self.devtools_drawer.rdp_connected
                    {
                        self.connect_devtools_rdp(info);
                    }
                }
                EngineToShell::ElementPicked {
                    request_id,
                    tab_id,
                    info,
                } => {
                    self.hover_pick_in_flight = false;
                    let is_lock =
                        request_id.is_some_and(|id| self.lock_pick_requests.remove(&id));
                    if tab_id == self.tabs.active_tab_id() {
                        self.devtools_drawer.set_picked_element(info, is_lock);
                    }
                }
                EngineToShell::UserscriptGmRequest {
                    request_id,
                    tab_id,
                    script_id,
                    op,
                    payload_json,
                } => {
                    self.handle_userscript_gm_request(
                        request_id,
                        tab_id,
                        &script_id,
                        &op,
                        &payload_json,
                    );
                }
            }
        }

        // 4. Drain live PrivacyBroker events for DevTools Privacy panel.
        while let Ok(ev) = self.privacy_event_rx.try_recv() {
            self.devtools_drawer.push_privacy_event(ev);
            changed = true;
        }

        // 5. Drain async KeePassXC / WebAuthn results.
        while let Ok(res) = self.autofill_ui_rx.try_recv() {
            self.handle_autofill_async_result(res);
            changed = true;
        }

        // 6. Drain async Servo RDP results.
        while let Ok(res) = self.devtools_async_rx.try_recv() {
            self.handle_devtools_async_result(res);
            changed = true;
        }

        // 7. Drain async userscript GM_* bridge results and reply to the engine.
        while let Ok(res) = self.gm_async_rx.try_recv() {
            self.handle_userscript_gm_async_result(res, cx);
            changed = true;
        }

        if self.pending_viewport_sync
            && let Some(win) = window.as_deref()
        {
            self.pending_viewport_sync = false;
            self.sync_viewport_size(win);
            changed = true;
        }

        if changed {
            cx.notify();
        }
    }

    pub(crate) fn drain_and_present_surfaces(&mut self, cx: &mut Context<Self>) {
        #[cfg(target_os = "macos")]
        {
            let mut mac_frames = Vec::new();
            if let Some(sup) = &self.supervisor {
                sup.drain_processes();
                while let Ok(frame) = sup.surface_rx.try_recv() {
                    mac_frames.push(frame);
                }
            }
            let mut latest_frame = None;
            for frame in mac_frames {
                self.record_frame(frame.meta.frame_id, frame.meta.compositing_path);
                latest_frame = Some(frame);
            }
            if let (Some(frame), Some(host)) = (latest_frame, &self.viewport_host) {
                let bg_changed = host.present_surface_only(&frame);
                if bg_changed {
                    host.present_frame(&frame, cx);
                }
                // Throttle GPUI chrome relayouts (FPS readout) to <= 2 Hz unless background changed.
                if bg_changed || self.last_fps_notify_at.elapsed() >= Duration::from_millis(500) {
                    self.last_fps_notify_at = Instant::now();
                    cx.notify();
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if self.last_fps_notify_at.elapsed() >= Duration::from_millis(500) {
                self.last_fps_notify_at = Instant::now();
                cx.notify();
            }
        }
    }

    fn record_frame(&mut self, _frame_id: u64, path: CompositingPath) {
        let now = Instant::now();
        if let Some(input_started) = self.pending_input_started_at.take() {
            if self.input_latencies_us.len() >= MAX_INPUT_LATENCY_SAMPLES {
                self.input_latencies_us.remove(0);
            }
            self.input_latencies_us
                .push(now.duration_since(input_started).as_micros() as u64);
        }
        if self.first_frame_ms.is_none() {
            self.first_frame_ms = Some(self.launch_started.elapsed().as_millis() as u64);
        }
        if let Some(prev) = self.last_frame_at {
            let interval_us = now.duration_since(prev).as_micros() as u64;
            if interval_us <= ACTIVE_FRAME_IDLE_GAP_US {
                if self.frame_intervals_us.len() >= MAX_FRAME_INTERVAL_SAMPLES {
                    self.frame_intervals_us.remove(0);
                }
                self.frame_intervals_us.push(interval_us);
            }
        }
        self.last_frame_at = Some(now);

        self.frame_count = self.frame_count.saturating_add(1);
        if path.is_zero_copy() {
            self.zero_copy_frames = self.zero_copy_frames.saturating_add(1);
        } else if path == CompositingPath::CpuReadbackFallback {
            self.cpu_readback_count = self.cpu_readback_count.saturating_add(1);
        }

        self.fps_window_frames += 1;
        let elapsed = self.fps_window_start.elapsed();
        if elapsed >= Duration::from_millis(500) {
            self.measured_fps = (self.fps_window_frames as f32) / elapsed.as_secs_f32();
            self.fps_window_frames = 0;
            self.fps_window_start = now;
        }
    }


    pub(crate) fn shutdown_engines_sync(&mut self) {
        // Persist debounced GM_setValue / GM_deleteValue writes before tearing down engines.
        self.userscript_ui.flush_gm_kv();
        if let Some(sup) = &mut self.supervisor {
            sup.shutdown_all_sync();
        }
    }

    pub(crate) fn maybe_save_session(&mut self, force: bool) {
        if !force && self.last_session_save.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_session_save = Instant::now();
        let persistable = self.tabs.to_persistable_snapshot();
        let store = Arc::clone(&self.store);
        let session_json_path = self.profile_dir.join("session.json");
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());

        let persist = move || {
            {
                let guard = store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Err(err) = guard.save_session_snapshot(&persistable) {
                    warn!(?err, "failed to save session snapshot to SQLite");
                }
            }
            if persistable.tabs.is_empty() {
                if let Err(err) = std::fs::remove_file(&session_json_path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    warn!(
                        ?err,
                        path = %session_json_path.display(),
                        "failed to remove empty session.json"
                    );
                }
            } else {
                let clean_mgr = TabManager::from_snapshot(persistable, engine_kind);
                if let Err(err) = clean_mgr.save_session(&session_json_path) {
                    warn!(
                        ?err,
                        path = %session_json_path.display(),
                        "failed to write session.json"
                    );
                }
            }
        };

        if force {
            persist();
        } else {
            self.tokio_rt.spawn_blocking(persist);
        }
    }

    pub(crate) fn download_proxy_for_tab(&self, tab_id: Option<TabId>) -> Option<SocketAddr> {
        let sup = self.supervisor.as_ref()?;
        let cid = tab_id
            .and_then(|id| self.tabs.tab(id))
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let port = sup.container_proxy_port(&cid);
        Some(port.map_or_else(
            || sup.privacy_proxy_addr(),
            |p| SocketAddr::from(([127, 0, 0, 1], p)),
        ))
    }


    pub(crate) fn refresh_history_cache(&mut self) {
        let guard = self
            .store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.history_entries_cache = guard.recent_history(12).unwrap_or_default();
    }


    pub(crate) fn refresh_omnibox_suggestions(&mut self, query: &str, cx: &mut Context<Self>) {
        if query.trim().is_empty() {
            self.dismiss_omnibox_dropdown(cx);
            return;
        }
        let active_id = self.tabs.active_tab_id();
        let open_tabs = crate::tabs::collect_switchable_open_tabs(self.tabs.tabs(), active_id);
        let items = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store
                .query_omnibox_suggestions(query, &open_tabs, 8)
                .unwrap_or_default()
        };
        self.omnibox_dropdown.set_suggestions(items);
        if self.omnibox_dropdown.open {
            self.active_overlay = crate::popovers::ActiveOverlay::OmniboxDropdown;
        } else if matches!(self.active_overlay, crate::popovers::ActiveOverlay::OmniboxDropdown) {
            self.active_overlay = crate::popovers::ActiveOverlay::None;
        }
        cx.notify();
    }

    pub(crate) fn dismiss_omnibox_dropdown(&mut self, cx: &mut Context<Self>) {
        let was_open = self.omnibox_dropdown.open
            || matches!(
                self.active_overlay,
                crate::popovers::ActiveOverlay::OmniboxDropdown
            );
        self.omnibox_dropdown.dismiss();
        if matches!(
            self.active_overlay,
            crate::popovers::ActiveOverlay::OmniboxDropdown
        ) {
            self.active_overlay = crate::popovers::ActiveOverlay::None;
        }
        if was_open {
            cx.notify();
        }
    }

    pub(crate) fn activate_omnibox_suggestion(
        &mut self,
        suggestion: storage::OmniboxSuggestion,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.dismiss_omnibox_dropdown(cx);
        match suggestion.source {
            SuggestionSource::OpenTab => {
                if let Some(tid) = suggestion.tab_id {
                    self.switch_to_tab(tid, cx);
                    let url = self.tabs.active_tab().nav.url.clone();
                    self.omnibox.update(cx, |input, cx| {
                        input.sync_url(&url, true, window, cx);
                    });
                    return;
                }
                self.navigate_active_tab(&suggestion.url, window, cx);
            }
            SuggestionSource::Bookmark | SuggestionSource::History => {
                self.navigate_active_tab(&suggestion.url, window, cx);
            }
        }
    }

    pub(crate) fn toggle_active_bookmark(&mut self, cx: &mut Context<Self>) {
        let active = self.tabs.active_tab().clone();
        let added = {
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let res = store
                .toggle_bookmark(&active.nav.url, &active.nav.title)
                .unwrap_or(false);
            self.bookmarks_cache = store.list_bookmarks().unwrap_or_default();
            res
        };
        self.status_note = if added {
            format!("Bookmarked {}", active.nav.url)
        } else {
            format!("Removed bookmark {}", active.nav.url)
        };
        cx.notify();
    }

    pub(crate) fn dispatch_find_in_page(
        &mut self,
        text: String,
        forward: bool,
        find_next: bool,
        cx: &mut Context<Self>,
    ) {
        let tid = self.tabs.active_tab_id();
        if text.is_empty() {
            self.find_result = FindInPageResult::default();
            if let Some(sup) = &self.supervisor {
                sup.clear_find_in_page(tid);
            }
            cx.notify();
            return;
        }
        if let Some(sup) = &self.supervisor {
            sup.find_in_page(
                tid,
                FindInPageQuery {
                    text,
                    case_sensitive: self.find_case_sensitive,
                    forward,
                    find_next,
                },
            );
        }
        cx.notify();
    }

    pub(crate) fn close_find_bar(&mut self, cx: &mut Context<Self>) {
        self.find_bar_open = false;
        self.find_result = FindInPageResult::default();
        let tid = self.tabs.active_tab_id();
        if let Some(sup) = &self.supervisor {
            sup.clear_find_in_page(tid);
        }
        cx.notify();
    }

    pub(crate) fn apply_zoom(&mut self, tab_id: TabId, zoom_factor: f32, cx: &mut Context<Self>) {
        if let Some(clamped) = self.tabs.set_zoom(tab_id, zoom_factor) {
            if let Some(sup) = &self.supervisor {
                sup.set_zoom(tab_id, clamped);
            }
            self.status_note = format!("Zoom: {:.0}%", clamped * 100.0);
            cx.notify();
        }
    }

    pub(crate) fn default_privacy_tier(&self) -> PrivacyTier {
        self.privacy_broker()
            .map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .policy()
                    .default_tier
            })
            .unwrap_or(PrivacyTier::Strict)
    }

    pub(crate) fn effective_tier_for_url(&self, raw_url: &str) -> PrivacyTier {
        let host = Url::parse(raw_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default();
        self.privacy_broker()
            .map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .effective_tier(&host)
            })
            .unwrap_or(PrivacyTier::Strict)
    }

    pub(crate) fn privacy_broker(&self) -> Option<&Arc<RwLock<privacy_broker::PrivacyBroker>>> {
        self.supervisor.as_ref().map(EngineSupervisor::privacy_broker)
    }

    pub(crate) fn sanitize_and_normalize(&mut self, raw_input: &str) -> String {
        let Ok(parsed) = normalize_address_input(raw_input) else {
            return raw_input.to_owned();
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return parsed.to_string();
        }
        if let Some(broker_arc) = self.privacy_broker() {
            let sanitized = {
                let guard = broker_arc
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.sanitize_url(&parsed)
            };
            if !sanitized.stripped_params.is_empty() {
                self.status_note = format!(
                    "PrivacyBroker stripped {} param(s)",
                    sanitized.stripped_params.len()
                );
            }
            return sanitized.url.to_string();
        }
        parsed.to_string()
    }

    pub(crate) fn navigate_active_tab(
        &mut self,
        raw_input: &str,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        let tab_id = self.tabs.active_tab_id();
        self.dismiss_omnibox_dropdown(cx);
        let had_crash_banner = self.crashed_tabs.remove(&tab_id).is_some();
        let had_drm_banner = self.drm_banners.remove(&tab_id).is_some();
        if had_crash_banner || had_drm_banner {
            self.sync_viewport_size(window);
        }
        self.hovered_link = None;
        self.find_result = FindInPageResult::default();
        self.nav_started_at.insert(tab_id, Instant::now());
        self.last_frame_at = None;
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            crate::tabs::begin_tab_navigation(tab, &effective_url);
            let cid = tab.container_id.clone();
            let title = tab.nav.title.clone();
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.record_visit(&effective_url, &title, &cid, true);
        }
        if self.mute_all_audio {
            self.tabs.set_muted_tab(tab_id, true);
        }
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&effective_url, true, window, cx);
        });
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_tab(tab_id, &effective_url);
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());
        let cid = self
            .tabs
            .tab(tab_id)
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let is_active_tab = tab_id == self.tabs.active_tab_id();
        if let Some(sup) = &mut self.supervisor {
            let needs_respawn = !sup.has_live_process_for_tab(tab_id);
            if needs_respawn {
                if let Err(err) = sup.spawn_tab(tab_id, cid, web_theme, effective_url.clone()) {
                    self.crashed_tabs.insert(tab_id, err.to_string());
                    self.status_note = format!("Failed to respawn renderer: {err}");
                } else if is_active_tab {
                    sup.set_active_tab(tab_id);
                }
            }
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            if !needs_respawn {
                sup.navigate(tab_id, effective_url);
            }
        }
        self.close_transient_popovers();
        cx.notify();
    }

    pub(crate) fn navigate_active_tab_no_window(&mut self, raw_input: &str, cx: &mut Context<Self>) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        let tab_id = self.tabs.active_tab_id();
        self.dismiss_omnibox_dropdown(cx);
        self.crashed_tabs.remove(&tab_id);
        self.drm_banners.remove(&tab_id);
        self.hovered_link = None;
        self.find_result = FindInPageResult::default();
        self.nav_started_at.insert(tab_id, Instant::now());
        self.last_frame_at = None;
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            crate::tabs::begin_tab_navigation(tab, &effective_url);
            let cid = tab.container_id.clone();
            let title = tab.nav.title.clone();
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.record_visit(&effective_url, &title, &cid, true);
        }
        if self.mute_all_audio {
            self.tabs.set_muted_tab(tab_id, true);
        }
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_tab(tab_id, &effective_url);
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());
        let cid = self
            .tabs
            .tab(tab_id)
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let is_active_tab = tab_id == self.tabs.active_tab_id();
        if let Some(sup) = &mut self.supervisor {
            let needs_respawn = !sup.has_live_process_for_tab(tab_id);
            if needs_respawn {
                if let Err(err) = sup.spawn_tab(tab_id, cid, web_theme, effective_url.clone()) {
                    self.crashed_tabs.insert(tab_id, err.to_string());
                    self.status_note = format!("Failed to respawn renderer: {err}");
                } else if is_active_tab {
                    sup.set_active_tab(tab_id);
                }
            }
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            if !needs_respawn {
                sup.navigate(tab_id, effective_url);
            }
        }
        self.close_transient_popovers();
        cx.notify();
    }

    pub(crate) fn open_new_tab_with(
        &mut self,
        container_id: ContainerId,
        raw_url: &str,
        cx: &mut Context<Self>,
    ) {
        self.open_new_tab_with_focus(container_id, raw_url, true, cx);
    }

    pub(crate) fn open_new_tab_with_focus(
        &mut self,
        container_id: ContainerId,
        raw_url: &str,
        make_active: bool,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_url);
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
        let new_id = self.tabs.new_tab(
            container_id.clone(),
            engine_kind,
            effective_url.clone(),
            make_active,
        );
        if self.mute_all_audio {
            self.tabs.set_muted_tab(new_id, true);
        }
        self.nav_started_at.insert(new_id, Instant::now());
        self.last_frame_at = None;
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());

        if let Some(sup) = &mut self.supervisor {
            if let Err(e) = sup.spawn_tab(new_id, container_id, web_theme, effective_url) {
                error!(?e, "failed to spawn new tab");
                self.status_note = format!("Tab spawn error: {e}");
            } else {
                if self.mute_all_audio {
                    sup.set_muted(new_id, true);
                }
                if make_active {
                    sup.set_active_tab(new_id);
                }
            }
        }
        if make_active {
            self.pending_omnibox_sync = true;
        }
        self.close_transient_popovers();
        self.maybe_save_session(false);
        cx.notify();
    }

    pub(crate) fn adopt_auxiliary_tab(
        &mut self,
        parent_tab_id: TabId,
        aux_id: TabId,
        raw_url: &str,
        make_active: bool,
        cx: &mut Context<Self>,
    ) {
        let effective_url = self.sanitize_and_normalize(raw_url);
        let cid = self
            .tabs
            .tab(parent_tab_id)
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let engine_kind = self
            .supervisor
            .as_ref()
            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());

        if let Some(existing) = self.tabs.tab_mut(aux_id) {
            existing.nav.url = effective_url.clone();
            if self.mute_all_audio {
                existing.muted = true;
                existing.media.muted = true;
            }
            if make_active {
                let _ = self.tabs.switch_tab(aux_id);
            }
        } else {
            let mut record = TabRecord::new(aux_id, cid, engine_kind);
            record.nav.url = effective_url.clone();
            record.nav.title = Url::parse(&effective_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| effective_url.clone());
            if self.mute_all_audio {
                record.muted = true;
                record.media.muted = true;
            }
            let mut snap = self.tabs.to_snapshot();
            snap.tabs.push(record);
            if make_active {
                snap.active_tab_id = Some(aux_id);
            }
            self.tabs = TabManager::from_snapshot(snap, engine_kind);
        }

        self.nav_started_at.insert(aux_id, Instant::now());
        self.last_frame_at = None;
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());

        if let Some(sup) = &mut self.supervisor {
            sup.register_auxiliary_tab(parent_tab_id, aux_id);
            sup.set_theme(aux_id, web_theme);
            if self.mute_all_audio {
                sup.set_muted(aux_id, true);
            }
            if make_active {
                sup.set_active_tab(aux_id);
            }
        }
        if make_active {
            self.pending_omnibox_sync = true;
        }
        self.close_transient_popovers();
        self.maybe_save_session(false);
        cx.notify();
    }

    pub(crate) fn duplicate_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if let Some(dup) = self.tabs.duplicate_tab(tab_id) {
            if self.mute_all_audio {
                self.tabs.set_muted_tab(dup.id, true);
            }
            let tier = self.effective_tier_for_url(&dup.nav.url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&dup.nav.url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor
                && sup
                    .spawn_tab(dup.id, dup.container_id, web_theme, dup.nav.url)
                    .is_ok()
            {
                if self.mute_all_audio {
                    sup.set_muted(dup.id, true);
                }
                sup.set_active_tab(dup.id);
                if (dup.zoom_factor - 1.0).abs() > 0.001 {
                    sup.set_zoom(dup.id, dup.zoom_factor);
                }
            }
            self.pending_omnibox_sync = true;
            self.close_transient_popovers();
            self.maybe_save_session(false);
            cx.notify();
        }
    }

    pub(crate) fn switch_to_tab(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let was_parked = self
            .tabs
            .tab(tab_id)
            .is_some_and(|t| t.lifecycle == TabLifecycleState::Parked);
        if self.tabs.switch_tab(tab_id).is_some() {
            self.hovered_link = None;
            self.find_result = FindInPageResult::default();
            self.close_autofill_overlay();
            self.last_frame_at = None;
            let (tab_url, zoom, cid) = self
                .tabs
                .tab(tab_id)
                .map(|t| (t.nav.url.clone(), t.zoom_factor, t.container_id.clone()))
                .unwrap_or_else(|| (String::new(), 1.0, ContainerId::default_container()));
            self.devtools_drawer.current_page_url = tab_url.clone();
            self.devtools_drawer.active_container = cid;
            let tier = self.effective_tier_for_url(&tab_url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&tab_url).ok().as_ref());
            if let Some(sup) = &mut self.supervisor {
                if was_parked {
                    sup.set_tab_suspended(tab_id, false);
                }
                sup.set_active_tab(tab_id);
                sup.set_theme(tab_id, web_theme);
                if (zoom - 1.0).abs() > 0.001 {
                    sup.set_zoom(tab_id, zoom);
                }
            }
            self.pending_omnibox_sync = true;
            self.maybe_save_session(false);
            cx.notify();
        }
    }

    pub(crate) fn close_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let Some(outcome) = self.tabs.close_tab(tab_id) else {
            return;
        };
        self.drm_banners.remove(&tab_id);
        self.crashed_tabs.remove(&tab_id);
        self.compositing_stats.remove(&tab_id);
        self.nav_started_at.remove(&tab_id);
        self.userscript_ui.forget_tab(tab_id);
        self.devtools_eval_requests.retain(|_, tid| *tid != tab_id);
        self.pending_rpcs.prune_stale_or_tab(Some(tab_id));
        if self.autofill_popover.tab_id == Some(tab_id) {
            self.close_autofill_overlay();
        }
        self.hovered_link = None;

        let default_tier = self.default_privacy_tier();
        if let Some(sup) = &mut self.supervisor {
            sup.close_tab(tab_id);
            if let Some((fresh_id, cid, _kind, url)) = outcome.replacement_tab {
                if self.mute_all_audio {
                    self.tabs.set_muted_tab(fresh_id, true);
                }
                let web_theme = self.theme.resolved_web_scheme(default_tier, None);
                let _ = sup.spawn_tab(fresh_id, cid, web_theme, url);
                if self.mute_all_audio {
                    sup.set_muted(fresh_id, true);
                }
            }
            sup.set_active_tab(outcome.new_active_tab_id);
        }
        self.pending_omnibox_sync = true;
        self.maybe_save_session(false);
        cx.notify();
    }

    pub(crate) fn toggle_mute_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        if let Some(muted) = self.tabs.toggle_mute_tab(tab_id) {
            let _ = self.tabs.set_muted_tab(tab_id, muted);
            if let Some(sup) = &self.supervisor {
                sup.set_muted(tab_id, muted);
            }
            cx.notify();
        }
    }

    pub(crate) fn toggle_park_tab_by_id(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.tab(tab_id) else {
            return;
        };
        let currently_parked = tab.lifecycle == TabLifecycleState::Parked;
        if currently_parked {
            if self.tabs.wake_tab(tab_id)
                && let Some(sup) = &self.supervisor
            {
                sup.set_tab_suspended(tab_id, false);
            }
        } else if self.tabs.park_tab(tab_id)
            && let Some(sup) = &self.supervisor
        {
            sup.set_tab_suspended(tab_id, true);
        }
        cx.notify();
    }

    pub(crate) fn create_group_from_active_tab(&mut self, cx: &mut Context<Self>) {
        let active = self.tabs.active_tab_id();
        if self.tabs.tab(active).is_some_and(|t| t.pinned) {
            self.status_note = "Unpin tab before adding to a group".to_owned();
            cx.notify();
            return;
        }
        let color_idx = self.tabs.groups().len() % TabGroupColor::ALL.len();
        let color = TabGroupColor::ALL[color_idx];
        let title = format!("Group {}", self.tabs.groups().len() + 1);
        let _ = self.tabs.create_group(title, color, &[active]);
        self.close_transient_popovers();
        cx.notify();
    }

    pub(crate) fn cycle_group_color(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        if let Some(group) = self.tabs.group(group_id) {
            let cur_idx = TabGroupColor::ALL
                .iter()
                .position(|&c| c == group.color)
                .unwrap_or(0);
            let next_color = TabGroupColor::ALL[(cur_idx + 1) % TabGroupColor::ALL.len()];
            self.tabs.set_group_color(group_id, next_color);
            cx.notify();
        }
    }

    pub(crate) fn apply_theme_to_shell_and_tabs(&mut self, cx: &mut Context<Self>) {
        let palette = self.theme.palette();
        if let Some(ref host) = self.viewport_host {
            host.set_background(palette.viewport_surface_rgba(), cx);
        }
        self.omnibox.update(cx, |input, cx| {
            input.set_palette(palette);
            cx.notify();
        });
        self.find_input.update(cx, |input, cx| {
            input.set_palette(palette);
            cx.notify();
        });
        if let Some(ref repl_input) = self.devtools_drawer.console_repl_input {
            repl_input.update(cx, |input, cx| {
                input.set_palette(palette);
                cx.notify();
            });
        }

        let live_tab_themes: Vec<(TabId, browser_core::ResolvedTheme)> = self
            .tabs
            .tabs()
            .iter()
            .filter(|tab| tab.lifecycle != TabLifecycleState::Parked)
            .map(|tab| {
                let tier = self.effective_tier_for_url(&tab.nav.url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&tab.nav.url).ok().as_ref());
                (tab.id, web_theme)
            })
            .collect();

        if let Some(sup) = &mut self.supervisor {
            for (tab_id, web_theme) in live_tab_themes {
                sup.set_theme(tab_id, web_theme);
            }
        }
        cx.notify();
    }

    pub(crate) fn set_global_fingerprint_level(&mut self, level: FingerprintLevel, cx: &mut Context<Self>) {
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.set_fingerprint_level(level);
        }
        self.status_note = format!("Fingerprint Resistance (global): {}", level.label());
        self.sync_all_tabs_fingerprint_config();
        cx.notify();
    }

    pub(crate) fn toggle_site_fingerprint_override(&mut self, host: &str, cx: &mut Context<Self>) {
        if host.is_empty() {
            return;
        }
        let status = if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.policy().fingerprint.domain_override_match(host).is_some() {
                guard.clear_fingerprint_domain_override(host);
                format!("Cleared per-site Fingerprint override for {host}")
            } else {
                let current = guard.effective_fingerprint_level(host);
                let next = if current == FingerprintLevel::Level0Off {
                    FingerprintLevel::Level2BalancedFarbling
                } else {
                    FingerprintLevel::Level0Off
                };
                guard.set_fingerprint_domain_override(host, next);
                format!("Fingerprint override for {host}: {}", next.label())
            }
        } else {
            return;
        };
        self.status_note = status;
        self.sync_all_tabs_fingerprint_config();
        cx.notify();
    }

    fn sync_tab_fingerprint_config(&self, tab_id: TabId, container_id: &ContainerId, url: &str) {
        let site_host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let Some(broker_arc) = self.privacy_broker() else {
            return;
        };
        let (level, farbling_seed, script_js) = {
            let guard = broker_arc
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let level = guard.effective_fingerprint_level(&site_host);
            let seed = guard.farbling_seed_for_context(container_id, &site_host);
            let js = guard.fingerprint_js_for_context(container_id, &site_host);
            (level, seed, js)
        };
        if let Some(sup) = &self.supervisor {
            sup.send_to_tab(
                tab_id,
                ShellToEngine::SetFingerprintConfig(FingerprintConfig {
                    tab_id,
                    level,
                    farbling_seed,
                    script_js,
                }),
            );
        }
    }

    pub(crate) fn sync_active_tab_fingerprint_config(&self) {
        let active = self.tabs.active_tab();
        self.sync_tab_fingerprint_config(active.id, &active.container_id, &active.nav.url);
    }

    pub(crate) fn sync_all_tabs_fingerprint_config(&self) {
        for tab in self.tabs.tabs() {
            self.sync_tab_fingerprint_config(tab.id, &tab.container_id, &tab.nav.url);
        }
    }

    pub(crate) fn sync_all_tabs_userscripts(&mut self) {
        let targets: Vec<(TabId, String)> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| (tab.id, tab.nav.url.clone()))
            .collect();
        for (tab_id, url) in targets {
            let scripts = self.userscript_ui.matched_payloads_for_tab(tab_id, &url);
            if let Some(sup) = &self.supervisor {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle { tab_id, scripts }),
                );
            }
        }
    }

    pub(crate) fn set_ml_power_mode(&mut self, mode: ml_filter::PowerMode, cx: &mut Context<Self>) {
        let filter = match self.ml_ui.ensure_filter() {
            Ok(filter) => filter,
            Err(err) => {
                self.status_note = format!("ML Filter unavailable: {err}");
                cx.notify();
                return;
            }
        };
        let status = self.ml_ui.set_power_mode(mode);
        self.agent_service.safety().set_laya_power_mode(mode);
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            let mut guard = broker_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.ml_filter().is_none() {
                guard.set_ml_filter(Some(filter));
            } else {
                guard.bump_policy_generation();
            }
        }
        self.status_note = status;
        cx.notify();
    }

    pub(crate) fn wipe_ml_replay_store(&mut self, cx: &mut Context<Self>) {
        let filter = match self.ml_ui.ensure_filter() {
            Ok(filter) => filter,
            Err(err) => {
                self.status_note = format!("ML Replay Store wipe failed: {err}");
                cx.notify();
                return;
            }
        };
        self.status_note = "Wiping encrypted ML Replay Store…".to_owned();
        cx.notify();

        let (tx, rx) = oneshot::channel();
        self.tokio_rt.spawn_blocking(move || {
            let mut guard = filter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.stats().ok().map_or(0, |s| s.replay_entry_count);
            let res = guard
                .wipe_replay_store()
                .map(|()| before)
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });

        cx.spawn(async move |this, cx| {
            let wipe_res = match rx.await {
                Ok(Ok(wiped)) => Ok(wiped),
                Ok(Err(msg)) => Err(anyhow::anyhow!("{msg}")),
                Err(_) => Err(anyhow::anyhow!("ML replay wipe worker dropped")),
            };
            let _ = this.update(cx, |browser, cx| {
                browser.status_note = browser.ml_ui.record_wipe_result(wipe_res);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn set_global_privacy_tier(&mut self, tier: PrivacyTier, cx: &mut Context<Self>) {
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            {
                let mut guard = broker_arc
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.policy_mut().default_tier = tier;
            }
            self.refresh_all_tabs_cosmetics_and_theme(cx);
        }
        cx.notify();
    }

    pub(crate) fn toggle_site_override(&mut self, host: &str, cx: &mut Context<Self>) {
        if host.is_empty() {
            return;
        }
        if let Some(broker_arc) = self.privacy_broker().cloned() {
            {
                let mut guard = broker_arc
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.policy().domain_override_match(host).is_some() {
                    guard.policy_mut().clear_domain_override(host);
                } else {
                    let next = match guard.policy().default_tier {
                        PrivacyTier::Balanced => PrivacyTier::Strict,
                        PrivacyTier::Strict | PrivacyTier::Paranoid => PrivacyTier::Balanced,
                    };
                    guard.policy_mut().set_domain_override(host, next);
                }
            }
            self.refresh_all_tabs_cosmetics_and_theme(cx);
        }
        cx.notify();
    }

    fn push_tab_cosmetics_and_theme(&mut self, tab_id: TabId, tab_url: &str) {
        let parsed = Url::parse(tab_url).ok();
        let tier = self.effective_tier_for_url(tab_url);
        let web_theme = self.theme.resolved_web_scheme(tier, parsed.as_ref());

        let bundle = parsed.as_ref().and_then(|u| {
            self.privacy_broker().map(|b| {
                b.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .cosmetic_for_url(u)
            })
        });

        let host = parsed
            .as_ref()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let mut user_css = String::new();
        for key in ["", host.as_str()] {
            if let Some(sels) = self.user_cosmetic_rules.get(key) {
                for sel in sels {
                    user_css.push_str(sel);
                    user_css.push_str(" { display: none !important; }\n");
                }
            }
        }

        if let Some(sup) = &mut self.supervisor {
            sup.set_theme(tab_id, web_theme);
            if let Some(mut bundle) = bundle {
                if !user_css.is_empty() {
                    bundle.css.push('\n');
                    bundle.css.push_str(&user_css);
                }
                sup.update_cosmetic_rules(tab_id, bundle.css, bundle.scriptlets);
            } else if !user_css.is_empty() {
                sup.update_cosmetic_rules(tab_id, user_css, Vec::new());
            }
        }
    }

    pub(crate) fn refresh_active_tab_cosmetics_and_theme(&mut self, cx: &mut Context<Self>) {
        let active_id = self.tabs.active_tab_id();
        let active_url = self.tabs.active_tab().nav.url.clone();
        self.push_tab_cosmetics_and_theme(active_id, &active_url);
        cx.notify();
    }

    pub(crate) fn refresh_all_tabs_cosmetics_and_theme(&mut self, cx: &mut Context<Self>) {
        let targets: Vec<(TabId, String)> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| (tab.id, tab.nav.url.clone()))
            .collect();
        for (tab_id, tab_url) in targets {
            self.push_tab_cosmetics_and_theme(tab_id, &tab_url);
        }
        cx.notify();
    }

    pub(crate) fn open_html_file_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Open Local HTML File")),
        });
        let win_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(path) = paths.into_iter().next()
                && let Ok(file_url) = Url::from_file_path(&path)
            {
                let _ = win_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |browser, cx| {
                        browser.navigate_active_tab(file_url.as_str(), window, cx);
                    });
                });
            }
        })
        .detach();
    }

    pub(crate) fn save_session_dialog(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let initial_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&initial_dir, Some("rust-browser-session.json"));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(path))) = rx.await {
                let _ = this.update(cx, |browser, cx| {
                    match browser.tabs.save_session(&path) {
                        Ok(()) => {
                            browser.status_note = format!("Saved session to {}", path.display());
                        }
                        Err(e) => {
                            browser.status_note = format!("Save failed: {e}");
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(crate) fn load_session_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Load Saved Session JSON")),
        });
        let win_handle = window.window_handle();
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(path) = paths.into_iter().next()
            {
                let _ = win_handle.update(cx, |_, window, cx| {
                    let _ = this.update(cx, |browser, cx| {
                        let engine_kind = browser
                            .supervisor
                            .as_ref()
                            .map_or(EngineKind::Servo, |s| s.selection().as_engine_kind());
                        match TabManager::load_session(&path, engine_kind) {
                            Ok(restored) => {
                                browser.restore_session_tabs(restored, window, cx);
                                browser.status_note =
                                    format!("Loaded session from {}", path.display());
                            }
                            Err(e) => {
                                browser.status_note = format!("Load failed: {e}");
                            }
                        }
                        cx.notify();
                    });
                });
            }
        })
        .detach();
    }

    pub(crate) fn restore_session_tabs(
        &mut self,
        restored: TabManager,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let old_ids: Vec<TabId> = self.tabs.tabs().iter().map(|t| t.id).collect();
        self.tabs = restored;
        if self.mute_all_audio {
            let ids: Vec<TabId> = self.tabs.tabs().iter().map(|t| t.id).collect();
            for tid in ids {
                self.tabs.set_muted_tab(tid, true);
            }
        }
        self.drm_banners.clear();
        self.compositing_stats.clear();
        self.last_frame_at = None;

        let spawn_specs: Vec<_> = self
            .tabs
            .tabs()
            .iter()
            .map(|tab| {
                let tier = self.effective_tier_for_url(&tab.nav.url);
                let web_theme = self
                    .theme
                    .resolved_web_scheme(tier, Url::parse(&tab.nav.url).ok().as_ref());
                (
                    tab.id,
                    tab.container_id.clone(),
                    web_theme,
                    tab.nav.url.clone(),
                    tab.lifecycle == TabLifecycleState::Parked,
                )
            })
            .collect();
        let active_tab_id = self.tabs.active_tab_id();

        if let Some(sup) = &mut self.supervisor {
            for old_id in old_ids {
                sup.close_tab(old_id);
            }
            for (tid, cid, web_theme, url, parked) in spawn_specs {
                let _ = sup.spawn_tab(tid, cid, web_theme, url);
                if self.mute_all_audio {
                    sup.set_muted(tid, true);
                }
                if parked {
                    sup.set_tab_suspended(tid, true);
                }
            }
            sup.set_active_tab(active_tab_id);
        }

        let active_url = self.tabs.active_tab().nav.url.clone();
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&active_url, true, window, cx);
        });
    }

    pub(crate) fn sync_viewport_size(&mut self, window: &Window) {
        let active_id = self.tabs.active_tab_id();
        let has_drm_banner = self.drm_banners.contains_key(&active_id)
            || self.crashed_tabs.contains_key(&active_id);
        let chrome_height = TITLEBAR_HEIGHT
            + TOOLBAR_HEIGHT
            + if self.agent_ui.banner.active {
                AGENT_BANNER_HEIGHT
            } else {
                0.0
            }
            + if self.bookmarks_bar_open {
                BOOKMARKS_BAR_HEIGHT
            } else {
                0.0
            }
            + if has_drm_banner {
                DRM_BANNER_HEIGHT
            } else {
                0.0
            };
        let win_bounds = window.viewport_size();
        let content_width = f32::from(win_bounds.width).max(1.0);
        let content_height = (f32::from(win_bounds.height) - chrome_height).max(1.0);
        let (dt_right, dt_bottom) = self
            .devtools_drawer
            .viewport_inset(content_width, content_height);
        let width = (content_width - dt_right).round().max(1.0) as u32;
        let height = (content_height - dt_bottom).round().max(1.0) as u32;
        let next = ViewportSize::new(width, height, window.scale_factor());
        if next != self.last_viewport {
            self.last_viewport = next;
            if let Some(sup) = &mut self.supervisor {
                sup.resize_active(next);
            }
        }
    }


    pub(crate) fn park_idle_tabs_tick(&mut self, cx: &mut Context<Self>) {
        if self.is_bench_mode || self.last_idle_park_check.elapsed() < Duration::from_secs(10) {
            return;
        }
        self.last_idle_park_check = Instant::now();
        let parked = self.tabs.park_idle_tabs();
        if !parked.is_empty() {
            if let Some(sup) = &self.supervisor {
                for tid in parked {
                    sup.set_tab_suspended(tid, true);
                }
            }
            cx.notify();
        }
    }

    pub(crate) fn navigate_tab_by_id(&mut self, tab_id: TabId, raw_input: &str, cx: &mut Context<Self>) {
        let effective_url = self.sanitize_and_normalize(raw_input);
        self.crashed_tabs.remove(&tab_id);
        self.drm_banners.remove(&tab_id);
        self.autofill_popover.close();
        if tab_id == self.tabs.active_tab_id() {
            self.hovered_link = None;
            self.find_result = FindInPageResult::default();
            self.last_frame_at = None;
        }
        self.nav_started_at.insert(tab_id, Instant::now());
        if let Some(tab) = self.tabs.tab_mut(tab_id) {
            crate::tabs::begin_tab_navigation(tab, &effective_url);
            let cid = tab.container_id.clone();
            let title = tab.nav.title.clone();
            let store = self
                .store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = store.record_visit(&effective_url, &title, &cid, true);
        }
        if self.mute_all_audio {
            self.tabs.set_muted_tab(tab_id, true);
        }
        self.sync_active_tab_fingerprint_config();
        let matched_userscripts = self.userscript_ui.matched_payloads_for_tab(tab_id, &effective_url);
        let tier = self.effective_tier_for_url(&effective_url);
        let web_theme = self
            .theme
            .resolved_web_scheme(tier, Url::parse(&effective_url).ok().as_ref());
        let cid = self
            .tabs
            .tab(tab_id)
            .map(|t| t.container_id.clone())
            .unwrap_or_else(ContainerId::default_container);
        let is_active_tab = tab_id == self.tabs.active_tab_id();
        if let Some(sup) = &mut self.supervisor {
            let needs_respawn = !sup.has_live_process_for_tab(tab_id);
            if needs_respawn {
                if let Err(err) = sup.spawn_tab(tab_id, cid, web_theme, effective_url.clone()) {
                    self.crashed_tabs.insert(tab_id, err.to_string());
                    self.status_note = format!("Failed to respawn renderer: {err}");
                } else if is_active_tab {
                    sup.set_active_tab(tab_id);
                }
            }
            if !matched_userscripts.is_empty() {
                sup.send_to_tab(
                    tab_id,
                    ShellToEngine::SetUserscripts(UserscriptsBundle {
                        tab_id,
                        scripts: matched_userscripts,
                    }),
                );
            }
            if self.mute_all_audio {
                sup.set_muted(tab_id, true);
            }
            if !needs_respawn {
                sup.navigate(tab_id, effective_url);
            }
        }
        cx.notify();
    }



    /// Reloads `tab_id`, automatically respawning its out-of-process renderer if it crashed.
    pub(crate) fn reload_or_respawn_tab(&mut self, tab_id: TabId, cx: &mut Context<Self>) {
        let was_crashed = self.crashed_tabs.remove(&tab_id).is_some();
        let Some((url, cid)) = self
            .tabs
            .tab(tab_id)
            .map(|t| (t.nav.url.clone(), t.container_id.clone()))
        else {
            return;
        };
        let needs_respawn = was_crashed
            || self
                .supervisor
                .as_ref()
                .is_some_and(|s| !s.has_live_process_for_tab(tab_id));
        if needs_respawn {
            let tier = self.effective_tier_for_url(&url);
            let web_theme = self
                .theme
                .resolved_web_scheme(tier, Url::parse(&url).ok().as_ref());
            let matched = self.userscript_ui.matched_payloads_for_tab(tab_id, &url);
            if let Some(sup) = &mut self.supervisor {
                match sup.spawn_tab(tab_id, cid, web_theme, url.clone()) {
                    Ok(()) => {
                        if !matched.is_empty() {
                            sup.send_to_tab(
                                tab_id,
                                ShellToEngine::SetUserscripts(UserscriptsBundle {
                                    tab_id,
                                    scripts: matched,
                                }),
                            );
                        }
                        if self.mute_all_audio {
                            sup.set_muted(tab_id, true);
                        }
                        if tab_id == self.tabs.active_tab_id() {
                            sup.set_active_tab(tab_id);
                        }
                        if let Some(tab) = self.tabs.tab_mut(tab_id) {
                            tab.nav.is_loading = true;
                        }
                        self.status_note = format!("Respawned renderer and reloading {url}");
                    }
                    Err(err) => {
                        self.crashed_tabs.insert(tab_id, err.to_string());
                        self.status_note = format!("Failed to respawn renderer: {err}");
                    }
                }
            }
            cx.notify();
            return;
        }
        if let Some(sup) = &self.supervisor {
            sup.reload(tab_id);
        }
    }

    /// Reopens the most recently closed non-ephemeral tab (`Cmd+Shift+T` / `Ctrl+Shift+T`).
    pub(crate) fn reopen_closed_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(closed) = self.tabs.pop_closed_tab() else {
            self.status_note = "No recently closed tab to reopen.".to_owned();
            cx.notify();
            return;
        };
        let target_url = closed.url.clone();
        self.open_new_tab_with(closed.container_id, &target_url, cx);
        let new_id = self.tabs.active_tab_id();
        if closed.pinned {
            let _ = self.tabs.pin_tab(new_id);
        }
        if closed.muted || self.mute_all_audio {
            self.tabs.set_muted_tab(new_id, true);
            if let Some(sup) = &self.supervisor {
                sup.set_muted(new_id, true);
            }
        }
        if (closed.zoom_factor - 1.0).abs() > 0.001 {
            let _ = self.tabs.set_zoom(new_id, closed.zoom_factor);
            self.apply_zoom(new_id, closed.zoom_factor, cx);
        }
        self.omnibox.update(cx, |input, cx| {
            input.sync_url(&target_url, true, window, cx);
        });
        self.status_note = format!("Reopened '{}'", closed.title);
        cx.notify();
    }

    /// Jumps to a 1-based tab slot (`Cmd/Ctrl+1..9`, where `9` activates the last tab).
    pub(crate) fn jump_to_tab_slot(
        &mut self,
        slot_1_based: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tid) = self.tabs.tab_id_for_slot(slot_1_based) {
            self.switch_to_tab(tid, cx);
            let url = self.tabs.active_tab().nav.url.clone();
            self.omnibox.update(cx, |input, cx| {
                input.sync_url(&url, true, window, cx);
            });
        }
    }

    /// Dispatches a live isolated-compartment `GM_*` IPC request off the GPUI UI thread via `GmBridge`.
    fn handle_userscript_gm_request(
        &mut self,
        request_id: u64,
        tab_id: TabId,
        script_id: &str,
        op: &str,
        payload_json: &str,
    ) {
        let committed_url = self
            .tabs
            .tab(tab_id)
            .map(|t| t.nav.url.clone())
            .unwrap_or_default();

        match self.userscript_ui.prepare_gm_dispatch(
            tab_id,
            &committed_url,
            script_id,
            op,
            payload_json,
        ) {
            Ok((bridge, meta, req)) => {
                let clipboard_write = match &req {
                    userscript_engine::GmBridgeRequest::SetClipboard { data, .. } => {
                        Some(data.clone())
                    }
                    _ => None,
                };
                let tx = self.gm_async_tx.clone();
                let wake_tx = self.supervisor.as_ref().map(EngineSupervisor::wake_tx);
                let sid = script_id.to_owned();
                self.tokio_rt.spawn(async move {
                    let response = bridge.handle(&meta, req).await.map_err(|e| e.to_string());
                    let _ = tx.send(crate::UserscriptGmAsyncResult {
                        request_id,
                        tab_id,
                        script_id: sid,
                        clipboard_write,
                        response,
                    });
                    if let Some(wake) = wake_tx {
                        wake.notify();
                    }
                });
            }
            Err(err) => {
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(
                        tab_id,
                        ShellToEngine::UserscriptGmResponse {
                            request_id,
                            tab_id,
                            ok: false,
                            result_json: "null".to_owned(),
                            error: Some(err),
                        },
                    );
                }
            }
        }
    }

    fn handle_userscript_gm_async_result(
        &mut self,
        res: crate::UserscriptGmAsyncResult,
        cx: &mut Context<Self>,
    ) {
        let crate::UserscriptGmAsyncResult {
            request_id,
            tab_id,
            script_id: _,
            clipboard_write,
            response,
        } = res;
        match response {
            Ok(resp) => {
                match &resp {
                    userscript_engine::GmBridgeResponse::StyleInjected { css } => {
                        if let Some(sup) = &self.supervisor {
                            sup.update_cosmetic_rules(tab_id, css.clone(), Vec::new());
                        }
                    }
                    userscript_engine::GmBridgeResponse::MenuCommandRegistered { .. } => {
                        self.userscript_ui.refresh_menu_commands();
                    }
                    userscript_engine::GmBridgeResponse::Bool { ok: true } => {
                        self.userscript_ui.mark_cache_dirty();
                        self.userscript_ui.refresh_menu_commands();
                    }
                    userscript_engine::GmBridgeResponse::ClipboardWritten { .. } => {
                        if let Some(text) = clipboard_write {
                            cx.write_to_clipboard(ClipboardItem::new_string(text));
                        }
                    }
                    userscript_engine::GmBridgeResponse::NotificationQueued(ev) => {
                        self.status_note = format!("[Userscript] {}: {}", ev.title, ev.text);
                    }
                    _ => {}
                }
                let result_json =
                    serde_json::to_string(&resp).unwrap_or_else(|_| "null".to_owned());
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(
                        tab_id,
                        ShellToEngine::UserscriptGmResponse {
                            request_id,
                            tab_id,
                            ok: true,
                            result_json,
                            error: None,
                        },
                    );
                }
            }
            Err(err) => {
                if let Some(sup) = &self.supervisor {
                    sup.send_to_tab(
                        tab_id,
                        ShellToEngine::UserscriptGmResponse {
                            request_id,
                            tab_id,
                            ok: false,
                            result_json: "null".to_owned(),
                            error: Some(err),
                        },
                    );
                }
            }
        }
    }

    /// Cycles to the next (`delta = 1`) or previous (`delta = -1`) tab (`Cmd+Shift+[ / ]`, `Ctrl+Tab`).
    pub(crate) fn cycle_tab(
        &mut self,
        delta: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tid) = self.tabs.adjacent_tab_id(delta) {
            self.switch_to_tab(tid, cx);
            let url = self.tabs.active_tab().nav.url.clone();
            self.omnibox.update(cx, |input, cx| {
                input.sync_url(&url, true, window, cx);
            });
        }
    }

}
