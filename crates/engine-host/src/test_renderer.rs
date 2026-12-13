//! Lightweight multi-tab triple-buffered 120Hz test renderer implementing [`EngineBackend`].
//!
//! On macOS, paints directly into a triple-buffered `32BGRA` `IOSurface` ring checking
//! `IOSurfaceIsInUse()` so `engine-host` proves real out-of-process zero-copy Mach-port
//! compositing into `browser-shell` without tearing or overwriting surfaces held by WindowServer
//! (no `mozjs` build required).

use browser_core::{
    CompositingPath, CompositingStats, ContainerId, EngineBackend, EngineError, EngineKind,
    FramePacingMetrics, InputEvent, MediaCommand, NavigationState, RenderedFrameMeta,
    ResolvedTheme, RgbaColor, TabId, ViewportSize, normalize_address_input,
};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::SharedIosurface;

const SWAPCHAIN_SLOTS: usize = 3;
const FRAME_INTERVAL_WINDOW: usize = 120;

#[derive(Debug)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct ClickRipple {
    x: f32,
    y: f32,
    age: u32,
}

#[derive(Debug)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct TestTabState {
    #[allow(dead_code)]
    container_id: ContainerId,
    viewport: ViewportSize,
    theme: ResolvedTheme,
    history: Vec<NavigationState>,
    history_index: usize,
    muted: bool,
    suspended: bool,
    cosmetic_css: String,
    cosmetic_scriptlets: Vec<String>,
    pointer_x: f32,
    pointer_y: f32,
    scroll_y: f32,
    zoom: f32,
    ripples: Vec<ClickRipple>,
    url_accent: (u8, u8, u8),
    stats: CompositingStats,
    pacing: FramePacingMetrics,
    last_frame_at: Option<Instant>,
    frame_intervals_us: VecDeque<u64>,
    total_present_us: u64,
}

impl TestTabState {
    fn new(
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
    ) -> Self {
        let initial_nav = NavigationState {
            url: "https://servo.org/".to_owned(),
            title: "Servo — Test Renderer".to_owned(),
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        };
        Self {
            container_id,
            viewport,
            theme,
            history: vec![initial_nav],
            history_index: 0,
            muted: false,
            suspended: false,
            cosmetic_css: String::new(),
            cosmetic_scriptlets: Vec::new(),
            pointer_x: (viewport.width as f32) * 0.5,
            pointer_y: (viewport.height as f32) * 0.5,
            scroll_y: 0.0,
            zoom: 1.0,
            ripples: Vec::new(),
            url_accent: accent_for_url("https://servo.org/"),
            stats: CompositingStats {
                active_path: default_compositing_path(),
                ..CompositingStats::default()
            },
            pacing: FramePacingMetrics::default(),
            last_frame_at: None,
            frame_intervals_us: VecDeque::with_capacity(FRAME_INTERVAL_WINDOW),
            total_present_us: 0,
        }
    }

    fn record_frame_interval(&mut self, now: Instant) {
        if let Some(prev) = self.last_frame_at.replace(now) {
            let interval_us = now.duration_since(prev).as_micros() as u64;
            if self.frame_intervals_us.len() >= FRAME_INTERVAL_WINDOW {
                self.frame_intervals_us.pop_front();
            }
            self.frame_intervals_us.push_back(interval_us);
        }
    }

    fn pacing_snapshot(&self) -> FramePacingMetrics {
        let mut metrics = self.pacing;
        if !self.frame_intervals_us.is_empty() {
            let sum: u64 = self.frame_intervals_us.iter().sum();
            let count = self.frame_intervals_us.len() as u64;
            metrics.avg_frame_interval_us = sum / count.max(1);
            let mut sorted: Vec<u64> = self.frame_intervals_us.iter().copied().collect();
            sorted.sort_unstable();
            let p95_idx = ((sorted.len() * 95) / 100).min(sorted.len().saturating_sub(1));
            metrics.p95_frame_interval_us = sorted[p95_idx];
        }
        metrics
    }

    fn current_nav(&self) -> &NavigationState {
        &self.history[self.history_index]
    }

    fn sync_history_flags(&mut self) {
        let len = self.history.len();
        let idx = self.history_index;
        if let Some(entry) = self.history.get_mut(idx) {
            entry.can_go_back = idx > 0;
            entry.can_go_forward = idx + 1 < len;
        }
    }

    fn navigate(&mut self, raw_url: &str) -> Result<NavigationState, EngineError> {
        let parsed = normalize_address_input(raw_url)?;
        let url_str = parsed.to_string();
        let host = parsed.host_str().unwrap_or("blank");
        self.url_accent = accent_for_url(&url_str);
        self.scroll_y = 0.0;

        self.history.truncate(self.history_index + 1);
        self.history.push(NavigationState {
            url: url_str,
            title: format!("{host} — Out-of-Process IOSurface"),
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        });
        self.history_index = self.history.len() - 1;
        self.sync_history_flags();
        Ok(self.current_nav().clone())
    }

    fn reload(&mut self) -> NavigationState {
        self.sync_history_flags();
        self.current_nav().clone()
    }

    fn go_back(&mut self) -> NavigationState {
        if self.history_index > 0 {
            self.history_index -= 1;
            self.url_accent = accent_for_url(&self.current_nav().url);
            self.scroll_y = 0.0;
        }
        self.sync_history_flags();
        self.current_nav().clone()
    }

    fn go_forward(&mut self) -> NavigationState {
        if self.history_index + 1 < self.history.len() {
            self.history_index += 1;
            self.url_accent = accent_for_url(&self.current_nav().url);
            self.scroll_y = 0.0;
        }
        self.sync_history_flags();
        self.current_nav().clone()
    }

    fn background_color(&self) -> RgbaColor {
        match self.theme {
            ResolvedTheme::Dark => RgbaColor::DARK_BG,
            ResolvedTheme::Light => RgbaColor::LIGHT_BG,
        }
    }
}

const fn default_compositing_path() -> CompositingPath {
    if cfg!(target_os = "macos") {
        CompositingPath::MacOsIosurfaceZeroCopy
    } else {
        CompositingPath::HeadlessTest
    }
}

/// Interactive multi-tab triple-buffered 120Hz GPU/IOSurface test renderer.
pub struct TestRenderer {
    tabs: HashMap<TabId, TestTabState>,
    active_tab_id: TabId,
    placeholder_tab_id: Option<TabId>,
    frame_id: u64,
    #[cfg(target_os = "macos")]
    surfaces: Option<[SharedIosurface; SWAPCHAIN_SLOTS]>,
    active_slot: usize,
}

impl TestRenderer {
    /// Creates a new test renderer with an initial placeholder tab for `EngineBackend` usage.
    pub fn new(viewport: ViewportSize, theme: ResolvedTheme) -> Self {
        let initial_id = TabId::new();
        let mut tabs = HashMap::new();
        tabs.insert(
            initial_id,
            TestTabState::new(ContainerId::default_container(), viewport, theme),
        );
        let mut renderer = Self {
            tabs,
            active_tab_id: initial_id,
            placeholder_tab_id: Some(initial_id),
            frame_id: 0,
            #[cfg(target_os = "macos")]
            surfaces: None,
            active_slot: 0,
        };
        let _ = renderer.ensure_surfaces_for_active();
        renderer
    }

    /// Initializes the primary tab from `ShellToEngine::Init`, replacing any initial placeholder tab.
    pub fn init_tab(
        &mut self,
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: &str,
    ) -> Result<NavigationState, EngineError> {
        if let Some(placeholder) = self.placeholder_tab_id.take() {
            self.tabs.remove(&placeholder);
        }
        self.create_tab(tab_id, container_id, viewport, theme, initial_url, true)
    }

    /// Creates a tab and optionally activates it.
    pub fn create_tab(
        &mut self,
        tab_id: TabId,
        container_id: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: &str,
        make_active: bool,
    ) -> Result<NavigationState, EngineError> {
        let mut state = TestTabState::new(container_id, viewport, theme);
        let nav = state.navigate(initial_url)?;
        // Reset initial history so initial load does not start with `can_go_back = true`.
        state.history = vec![NavigationState {
            can_go_back: false,
            can_go_forward: false,
            ..nav.clone()
        }];
        state.history_index = 0;

        self.tabs.insert(tab_id, state);
        if make_active {
            self.active_tab_id = tab_id;
            self.ensure_surfaces_for_active()?;
        }
        Ok(self.tabs[&tab_id].current_nav().clone())
    }

    /// Closes a tab, selecting a remaining tab as active if the active tab was closed.
    pub fn close_tab(&mut self, tab_id: TabId) {
        self.tabs.remove(&tab_id);
        if self.active_tab_id == tab_id {
            if let Some(&next_id) = self.tabs.keys().next() {
                self.active_tab_id = next_id;
                let _ = self.ensure_surfaces_for_active();
            } else {
                let fallback = TabId::new();
                self.tabs.insert(
                    fallback,
                    TestTabState::new(
                        ContainerId::default_container(),
                        ViewportSize::default(),
                        ResolvedTheme::Dark,
                    ),
                );
                self.placeholder_tab_id = Some(fallback);
                self.active_tab_id = fallback;
            }
        }
    }

    /// Switches the active tab and wakes it if suspended.
    pub fn set_active_tab(&mut self, tab_id: TabId) -> Result<(), EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        tab.suspended = false;
        self.active_tab_id = tab_id;
        self.ensure_surfaces_for_active()
    }

    /// Parks or wakes a tab.
    pub fn set_tab_suspended(&mut self, tab_id: TabId, suspended: bool) {
        if let Some(tab) = self.tabs.get_mut(&tab_id) {
            tab.suspended = suspended;
        }
    }

    /// Returns the currently active [`TabId`].
    #[must_use]
    pub fn active_tab_id(&self) -> TabId {
        self.active_tab_id
    }

    /// Returns the number of tracked tabs.
    #[cfg(test)]
    #[must_use]
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    pub fn resize_tab(&mut self, tab_id: TabId, viewport: ViewportSize) -> Result<(), EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        tab.viewport = viewport;
        if tab_id == self.active_tab_id {
            self.ensure_surfaces_for_active()?;
        }
        Ok(())
    }

    pub fn navigate_tab(
        &mut self,
        tab_id: TabId,
        raw_url: &str,
    ) -> Result<NavigationState, EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        tab.navigate(raw_url)
    }

    pub fn reload_tab(&mut self, tab_id: TabId) -> Result<NavigationState, EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        Ok(tab.reload())
    }

    pub fn go_back_tab(&mut self, tab_id: TabId) -> Result<NavigationState, EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        Ok(tab.go_back())
    }

    pub fn go_forward_tab(&mut self, tab_id: TabId) -> Result<NavigationState, EngineError> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| EngineError::Unavailable(format!("unknown tab {tab_id}")))?;
        Ok(tab.go_forward())
    }

    pub fn set_tab_theme(&mut self, tab_id: TabId, theme: ResolvedTheme) {
        if let Some(tab) = self.tabs.get_mut(&tab_id) {
            tab.theme = theme;
        }
    }

    pub fn set_tab_muted(&mut self, tab_id: TabId, muted: bool) {
        if let Some(tab) = self.tabs.get_mut(&tab_id) {
            tab.muted = muted;
        }
    }

    pub fn tab_media_action(&mut self, tab_id: TabId, cmd: MediaCommand) {
        if let Some(tab) = self.tabs.get_mut(&tab_id)
            && let MediaCommand::SetMuted(muted) = cmd
        {
            tab.muted = muted;
        }
    }

    pub fn handle_tab_input(&mut self, tab_id: TabId, event: InputEvent) {
        let Some(tab) = self.tabs.get_mut(&tab_id) else {
            return;
        };
        match event {
            InputEvent::PointerMove { x, y } => {
                tab.pointer_x = x;
                tab.pointer_y = y;
            }
            InputEvent::PointerDown { x, y, .. } => {
                tab.pointer_x = x;
                tab.pointer_y = y;
                tab.ripples.push(ClickRipple { x, y, age: 1 });
                if tab.ripples.len() > 8 {
                    tab.ripples.remove(0);
                }
            }
            InputEvent::Scroll { delta_y, .. } => {
                tab.scroll_y = (tab.scroll_y - delta_y).clamp(-4000.0, 4000.0);
            }
            InputEvent::Pinch { magnification, .. } => {
                tab.zoom = (tab.zoom * (1.0 + magnification)).clamp(0.5, 3.0);
            }
            InputEvent::PointerUp { .. }
            | InputEvent::KeyDown { .. }
            | InputEvent::KeyUp { .. }
            | InputEvent::ImeCommit { .. } => {}
        }
    }

    pub fn update_cosmetic_rules(
        &mut self,
        tab_id: TabId,
        css: String,
        scriptlets: Vec<String>,
    ) {
        if let Some(tab) = self.tabs.get_mut(&tab_id) {
            tab.cosmetic_css = css;
            tab.cosmetic_scriptlets = scriptlets;
        }
    }

    #[must_use]
    pub fn compositing_stats(&self, tab_id: TabId) -> Option<CompositingStats> {
        self.tabs.get(&tab_id).map(|t| t.stats)
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn frame_pacing_metrics(&self, tab_id: TabId) -> Option<FramePacingMetrics> {
        self.tabs.get(&tab_id).map(TestTabState::pacing_snapshot)
    }

    /// Returns the most recently painted `IOSurface` on macOS for zero-copy Mach-port presentation.
    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn front_surface(&self) -> Option<&SharedIosurface> {
        self.surfaces.as_ref().map(|ring| &ring[self.active_slot])
    }

    fn ensure_surfaces_for_active(&mut self) -> Result<(), EngineError> {
        #[cfg(target_os = "macos")]
        {
            let Some(active) = self.tabs.get(&self.active_tab_id) else {
                return Ok(());
            };
            let pw = active.viewport.physical_width();
            let ph = active.viewport.physical_height();
            let needs_alloc = match &self.surfaces {
                Some([a, _, _]) => a.width() != pw as usize || a.height() != ph as usize,
                None => true,
            };
            if needs_alloc {
                let s0 = SharedIosurface::new_bgra(pw, ph)
                    .map_err(|e| EngineError::SurfaceAllocation(e.to_string()))?;
                let s1 = SharedIosurface::new_bgra(pw, ph)
                    .map_err(|e| EngineError::SurfaceAllocation(e.to_string()))?;
                let s2 = SharedIosurface::new_bgra(pw, ph)
                    .map_err(|e| EngineError::SurfaceAllocation(e.to_string()))?;
                self.surfaces = Some([s0, s1, s2]);
                self.active_slot = 0;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn paint_tab_into_surface(
        tab: &TestTabState,
        frame: u64,
        surface: &SharedIosurface,
    ) -> Result<(), EngineError> {
        let width = surface.width();
        let height = surface.height();
        let scale = tab.viewport.scale_factor;
        let bg = tab.background_color();
        let (ar, ag, ab) = tab.url_accent;
        let scroll = tab.scroll_y * scale;
        let ptr_x = (tab.pointer_x * scale) as i32;
        let ptr_y = (tab.pointer_y * scale) as i32;
        let is_dark = tab.theme == ResolvedTheme::Dark;

        let sweep_w = (width / 5).max(48);
        let sweep_x = ((frame * 6) as usize) % width.max(1);

        let grid_step = ((48.0 * scale * tab.zoom).round() as usize).clamp(16, 160);
        let scroll_px = scroll.rem_euclid(grid_step as f32) as usize;
        let card_margin_x = (width / 8).max(24);
        let card_top = ((height / 5) as i32 - (scroll as i32 / 3)).clamp(24, height as i32);
        let card_h = (height / 3).max(80) as i32;

        let grid_color: [u8; 4] = if is_dark {
            [42, 37, 34, 255]
        } else {
            [232, 226, 222, 255]
        };
        let card_color: [u8; 4] = if is_dark {
            [48, 38, 32, 255]
        } else {
            [255, 255, 255, 255]
        };
        let card_border: [u8; 4] = [ab, ag, ar, 255];
        let bg_bgra: [u8; 4] = [bg.b, bg.g, bg.r, bg.a];

        let ripples: Vec<(i32, i32, i32)> = tab
            .ripples
            .iter()
            .map(|r| {
                (
                    (r.x * scale) as i32,
                    (r.y * scale) as i32,
                    ((r.age as f32) * 3.0 * scale) as i32,
                )
            })
            .collect();

        surface
            .with_locked_pixels_mut(|pixels, stride| {
                for y in 0..height {
                    let row = &mut pixels[y * stride..y * stride + width * 4];
                    let y_i32 = y as i32;
                    let is_h_grid = (y + scroll_px).is_multiple_of(grid_step);
                    let in_sweep_band = y < (6.0 * scale).round().max(4.0) as usize;
                    let in_card_y = y_i32 >= card_top && y_i32 < card_top + card_h;
                    let on_card_h_edge = in_card_y
                        && (y_i32 < card_top + 3 || y_i32 >= card_top + card_h - 3);

                    for x in 0..width {
                        let px_offset = x * 4;
                        let mut color = bg_bgra;

                        if is_h_grid || x.is_multiple_of(grid_step) {
                            color = grid_color;
                        }

                        let in_card_x = x >= card_margin_x && x + card_margin_x < width;
                        if in_card_x && in_card_y {
                            let on_v_edge = x < card_margin_x + 3
                                || x + card_margin_x + 3 >= width;
                            if on_card_h_edge || on_v_edge {
                                color = card_border;
                            } else {
                                color = card_color;
                            }
                        }

                        if in_sweep_band {
                            let dist = (x + width - sweep_x) % width;
                            if dist < sweep_w {
                                color = card_border;
                            }
                        }

                        let dx = x as i32 - ptr_x;
                        let dy = y_i32 - ptr_y;
                        let r2 = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
                        let halo_r = (14.0 * scale) as i32;
                        if r2 <= halo_r * halo_r && r2 >= (halo_r - 3).max(0).pow(2) {
                            color = card_border;
                        }

                        for &(rx, ry, rad) in &ripples {
                            let rdx = x as i32 - rx;
                            let rdy = y_i32 - ry;
                            let rr2 = rdx.saturating_mul(rdx).saturating_add(rdy.saturating_mul(rdy));
                            let inner = (rad - 4).max(0);
                            if rr2 <= rad * rad && rr2 >= inner * inner {
                                color = card_border;
                            }
                        }

                        row[px_offset..px_offset + 4].copy_from_slice(&color);
                    }
                }
            })
            .map_err(|e| EngineError::SurfaceAllocation(e.to_string()))
    }
}

impl EngineBackend for TestRenderer {
    fn kind(&self) -> EngineKind {
        EngineKind::TestRenderer
    }

    fn resize(&mut self, viewport: ViewportSize) -> Result<(), EngineError> {
        self.resize_tab(self.active_tab_id, viewport)
    }

    fn navigate(&mut self, raw_url: &str) -> Result<NavigationState, EngineError> {
        self.navigate_tab(self.active_tab_id, raw_url)
    }

    fn reload(&mut self) -> Result<NavigationState, EngineError> {
        self.reload_tab(self.active_tab_id)
    }

    fn go_back(&mut self) -> Result<NavigationState, EngineError> {
        self.go_back_tab(self.active_tab_id)
    }

    fn go_forward(&mut self) -> Result<NavigationState, EngineError> {
        self.go_forward_tab(self.active_tab_id)
    }

    fn set_color_scheme(&mut self, theme: ResolvedTheme) {
        self.set_tab_theme(self.active_tab_id, theme);
    }

    fn set_muted(&mut self, muted: bool) {
        self.set_tab_muted(self.active_tab_id, muted);
    }

    fn media_command(&mut self, cmd: MediaCommand) {
        self.tab_media_action(self.active_tab_id, cmd);
    }

    fn handle_input(&mut self, event: InputEvent) {
        self.handle_tab_input(self.active_tab_id, event);
    }

    fn render_frame(&mut self) -> Result<RenderedFrameMeta, EngineError> {
        let start = Instant::now();
        self.ensure_surfaces_for_active()?;
        self.frame_id = self.frame_id.wrapping_add(1);
        let frame_id = self.frame_id;
        let active_id = self.active_tab_id;

        {
            let tab = self
                .tabs
                .get_mut(&active_id)
                .ok_or_else(|| EngineError::Unavailable("no active tab".to_owned()))?;
            for ripple in &mut tab.ripples {
                ripple.age += 1;
            }
            tab.ripples.retain(|r| r.age < 45);
        }

        #[cfg(target_os = "macos")]
        let mut rotated = false;
        #[cfg(target_os = "macos")]
        let mut dropped_busy = false;
        #[cfg(target_os = "macos")]
        {
            if let Some(ring) = &self.surfaces {
                let in_use = [
                    ring[0].is_in_use(),
                    ring[1].is_in_use(),
                    ring[2].is_in_use(),
                ];
                if let Some(next_slot) = select_next_slot(self.active_slot, in_use) {
                    if let Some(tab) = self.tabs.get(&active_id) {
                        Self::paint_tab_into_surface(tab, frame_id, &ring[next_slot])?;
                    }
                    if next_slot != self.active_slot {
                        rotated = true;
                    }
                    self.active_slot = next_slot;
                } else {
                    dropped_busy = true;
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        let (rotated, dropped_busy) = {
            let next_slot = (self.active_slot + 1) % SWAPCHAIN_SLOTS;
            let did_rotate = next_slot != self.active_slot;
            self.active_slot = next_slot;
            (did_rotate, false)
        };

        let now = Instant::now();
        let elapsed_us = now.duration_since(start).as_micros() as u64;
        let tab = self
            .tabs
            .get_mut(&active_id)
            .ok_or_else(|| EngineError::Unavailable("no active tab".to_owned()))?;
        tab.record_frame_interval(now);
        if rotated {
            tab.pacing.triple_buffer_rotations =
                tab.pacing.triple_buffer_rotations.saturating_add(1);
        }
        if dropped_busy {
            tab.pacing.dropped_busy_frames = tab.pacing.dropped_busy_frames.saturating_add(1);
        } else {
            tab.stats.frames_presented = tab.stats.frames_presented.saturating_add(1);
            if cfg!(target_os = "macos") {
                tab.stats.zero_copy_frames = tab.stats.zero_copy_frames.saturating_add(1);
            }
        }
        tab.stats.cpu_readback_count = 0;
        tab.stats.active_path = default_compositing_path();
        tab.total_present_us = tab.total_present_us.saturating_add(elapsed_us);
        tab.stats.avg_present_us = tab.total_present_us / tab.stats.frames_presented.max(1);

        Ok(RenderedFrameMeta {
            tab_id: active_id,
            frame_id,
            physical_width: tab.viewport.physical_width(),
            physical_height: tab.viewport.physical_height(),
            scale_factor: tab.viewport.scale_factor,
            background: tab.background_color(),
            y_flipped: false,
            compositing_path: tab.stats.active_path,
        })
    }

    fn navigation_state(&self) -> &NavigationState {
        self.tabs[&self.active_tab_id].current_nav()
    }
}

#[cfg(any(target_os = "macos", test))]
const fn select_next_slot(active_slot: usize, in_use: [bool; SWAPCHAIN_SLOTS]) -> Option<usize> {
    let candidates = [
        (active_slot + 1) % SWAPCHAIN_SLOTS,
        (active_slot + 2) % SWAPCHAIN_SLOTS,
        active_slot % SWAPCHAIN_SLOTS,
    ];
    let mut i = 0;
    while i < SWAPCHAIN_SLOTS {
        let idx = candidates[i];
        if !in_use[idx] {
            return Some(idx);
        }
        i += 1;
    }
    None
}

fn accent_for_url(url: &str) -> (u8, u8, u8) {
    let mut hash: u32 = 2_166_136_261;
    for b in url.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(16_777_619);
    }
    let palette: [(u8, u8, u8); 6] = [
        (56, 189, 248),  // sky
        (168, 85, 247),  // violet
        (52, 211, 153),  // emerald
        (251, 146, 60),  // orange
        (244, 114, 182), // pink
        (96, 165, 250),  // blue
    ];
    palette[(hash as usize) % palette.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{Modifiers, MouseButton};

    #[test]
    fn test_renderer_lifecycle_and_double_buffering() {
        let mut renderer = TestRenderer::new(ViewportSize::new(120, 80, 2.0), ResolvedTheme::Dark);
        let nav = renderer.navigate("example.org").expect("navigate");
        assert_eq!(nav.url, "https://example.org/");
        assert!(nav.can_go_back);
        assert!(!nav.can_go_forward);

        let back = renderer.go_back().expect("go_back");
        assert_eq!(back.url, "https://servo.org/");
        assert!(!back.can_go_back);
        assert!(back.can_go_forward);

        let fwd = renderer.go_forward().expect("go_forward");
        assert_eq!(fwd.url, "https://example.org/");

        renderer.handle_input(InputEvent::PointerDown {
            x: 40.0,
            y: 40.0,
            button: MouseButton::Left,
            modifiers: Modifiers::default(),
        });
        let f1 = renderer.render_frame().expect("frame 1");
        assert_eq!(f1.frame_id, 1);
        assert_eq!(f1.tab_id, renderer.active_tab_id());
        assert_eq!(f1.physical_width, 240);
        assert_eq!(f1.physical_height, 160);
        assert_eq!(f1.background, RgbaColor::DARK_BG);
        assert!(!f1.y_flipped);

        renderer.set_color_scheme(ResolvedTheme::Light);
        renderer
            .resize(ViewportSize::new(160, 100, 1.5))
            .expect("resize");
        let f2 = renderer.render_frame().expect("frame 2");
        assert_eq!(f2.frame_id, 2);
        assert_eq!(f2.physical_width, 240);
        assert_eq!(f2.physical_height, 150);
        assert_eq!(f2.background, RgbaColor::LIGHT_BG);
    }

    #[test]
    fn test_renderer_multi_tab_create_switch_park_and_close() {
        let mut renderer = TestRenderer::new(ViewportSize::new(200, 100, 1.0), ResolvedTheme::Dark);
        let tab1 = TabId::new();
        let tab2 = TabId::new();

        renderer
            .init_tab(
                tab1,
                ContainerId::default_container(),
                ViewportSize::new(200, 100, 1.0),
                ResolvedTheme::Dark,
                "https://servo.org/",
            )
            .expect("init tab1");
        assert_eq!(renderer.tab_count(), 1);
        assert_eq!(renderer.active_tab_id(), tab1);

        renderer
            .create_tab(
                tab2,
                ContainerId::new("work"),
                ViewportSize::new(300, 150, 2.0),
                ResolvedTheme::Light,
                "https://example.org/",
                false,
            )
            .expect("create tab2");
        assert_eq!(renderer.tab_count(), 2);
        assert_eq!(renderer.active_tab_id(), tab1);

        let f1 = renderer.render_frame().expect("frame tab1");
        assert_eq!(f1.tab_id, tab1);
        assert_eq!(f1.physical_width, 200);

        renderer.set_tab_suspended(tab2, true);
        renderer.set_active_tab(tab2).expect("switch to tab2");
        assert_eq!(renderer.active_tab_id(), tab2);

        let f2 = renderer.render_frame().expect("frame tab2");
        assert_eq!(f2.tab_id, tab2);
        assert_eq!(f2.physical_width, 600);
        assert_eq!(f2.physical_height, 300);
        assert_eq!(f2.background, RgbaColor::LIGHT_BG);

        let stats = renderer.compositing_stats(tab2).expect("stats for tab2");
        assert_eq!(stats.frames_presented, 1);
        assert_eq!(stats.cpu_readback_count, 0);

        renderer.close_tab(tab2);
        assert_eq!(renderer.tab_count(), 1);
        assert_eq!(renderer.active_tab_id(), tab1);
    }

    #[test]
    fn triple_buffer_slot_selector_skips_in_use_and_detects_all_busy() {
        assert_eq!(select_next_slot(0, [false, false, false]), Some(1));
        assert_eq!(select_next_slot(0, [false, true, false]), Some(2));
        assert_eq!(select_next_slot(0, [false, true, true]), Some(0));
        assert_eq!(select_next_slot(1, [false, true, true]), Some(0));
        assert_eq!(select_next_slot(2, [true, false, true]), Some(1));
        assert_eq!(select_next_slot(0, [true, true, true]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn triple_buffer_skips_real_iosurface_in_use_and_records_telemetry() {
        let mut renderer = TestRenderer::new(ViewportSize::new(64, 64, 1.0), ResolvedTheme::Dark);
        let tab_id = renderer.active_tab_id();

        // Render initial frame -> moves to slot 1.
        renderer.render_frame().expect("frame 1");
        assert_eq!(renderer.active_slot, 1);

        // Hold slot 2 in-use via kernel IOSurfaceIncrementUseCount so slot 2 MUST be skipped.
        let slot2 = renderer.surfaces.as_ref().expect("surfaces")[2].clone();
        slot2.as_ref_cf().increment_use_count();
        assert!(slot2.is_in_use());

        renderer.render_frame().expect("frame 2");
        assert_ne!(
            renderer.active_slot, 2,
            "triple buffer must skip in-use IOSurface slot 2"
        );
        assert_eq!(renderer.active_slot, 0);

        // Now mark ALL 3 slots in use -> dropped_busy_frames increments and front surface stays intact.
        let slot0 = renderer.surfaces.as_ref().expect("surfaces")[0].clone();
        let slot1 = renderer.surfaces.as_ref().expect("surfaces")[1].clone();
        slot0.as_ref_cf().increment_use_count();
        slot1.as_ref_cf().increment_use_count();

        let prev_slot = renderer.active_slot;
        renderer.render_frame().expect("frame 3 busy");
        assert_eq!(renderer.active_slot, prev_slot);

        let pacing = renderer
            .frame_pacing_metrics(tab_id)
            .expect("pacing metrics");
        assert_eq!(pacing.dropped_busy_frames, 1);
        assert!(pacing.triple_buffer_rotations >= 2);
        assert!(pacing.p95_frame_interval_us >= pacing.avg_frame_interval_us);

        let stats = renderer.compositing_stats(tab_id).expect("stats");
        assert_eq!(stats.cpu_readback_count, 0);
        assert_eq!(stats.frames_presented, 2);

        slot0.as_ref_cf().decrement_use_count();
        slot1.as_ref_cf().decrement_use_count();
        slot2.as_ref_cf().decrement_use_count();
    }
}
