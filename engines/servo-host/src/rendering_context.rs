//! Zero-copy Surfman + macOS `IOSurface` [`RenderingContext`] implementation for `servo-host`.
//!
//! Safety & resource-lifecycle invariants:
//! - Maintains a 6-slot ring of `surfman::SurfaceType::Generic` (`32BGRA` `IOSurface` on
//!   macOS, `SurfaceAccess::GPUOnly`) bound to a CGL GL 3.2 Core context (`ALPHA | DEPTH | STENCIL`).
//! - Every `surfman::Surface` is explicitly destroyed via `device.destroy_surface(&mut context, &mut surface)`
//!   in `resize()` before allocating replacements AND in `Drop` before `device.destroy_context(...)`,
//!   preventing `surfman::Surface::drop` panics.
//! - `present()` never performs CPU pixel readback (`glReadPixels`): it unbinds/flushes the rendered
//!   surface, extracts `device.native_surface(&surface).0`, wraps it zero-copy via
//!   `SharedIosurface::from_cf_retained`, sends it atomically over Mach IPC (`MachSurfaceSender`),
//!   checks `IOSurfaceIsInUse()` across the 6 buffer slots, and binds the oldest non-in-use surface.

use browser_core::{
    CompositingPath, CompositingStats, FramePacingMetrics, RenderedFrameMeta, RgbaColor, TabId,
    ViewportSize,
};
use dpi::PhysicalSize;
use euclid::{Size2D, default::Size2D as UntypedSize2D};
use gleam::gl::{self, Gl};
use glow::NativeFramebuffer;
use servo::{RefreshDriver, RenderingContext, RgbaImage};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};
use surfman::{
    Adapter, Connection, Context, ContextAttributeFlags, ContextAttributes, Device, Error, GLApi,
    GLVersion, Surface, SurfaceAccess, SurfaceInfo, SurfaceTexture, SurfaceType,
};
use tracing::{debug, error, warn};
use webrender_api::units::DeviceIntRect;

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{MachSurfaceSender, SendSurfaceOutcome, SharedIosurface};

const SWAPCHAIN_SLOTS: usize = 6;
const REFRESH_INTERVAL_120HZ: Duration = Duration::from_micros(8_333);
const FRAME_INTERVAL_WINDOW: usize = 120;
const MAX_SURFACE_DIMENSION: u32 = 16_384;
const MAX_SURFACE_PIXELS: u64 = 8_192 * 8_192; // 67_108_864 px (256 MiB per 32BGRA surface)

fn validate_surface_size(size: PhysicalSize<u32>) -> Option<PhysicalSize<u32>> {
    let clamped = PhysicalSize::new(
        size.width.clamp(1, MAX_SURFACE_DIMENSION),
        size.height.clamp(1, MAX_SURFACE_DIMENSION),
    );
    let pixels = u64::from(clamped.width).checked_mul(u64::from(clamped.height))?;
    if pixels > MAX_SURFACE_PIXELS {
        return None;
    }
    Some(clamped)
}

#[derive(Copy, Clone, Debug, Default)]
struct TabTelemetryAccum {
    frames_presented: u64,
    zero_copy_frames: u64,
    cpu_readback_count: u64,
    total_present_us: u64,
    active_path: CompositingPath,
}

impl TabTelemetryAccum {
    fn to_stats(self) -> CompositingStats {
        CompositingStats {
            frames_presented: self.frames_presented,
            zero_copy_frames: self.zero_copy_frames,
            cpu_readback_count: self.cpu_readback_count,
            avg_present_us: self
                .total_present_us
                .checked_div(self.frames_presented)
                .unwrap_or(0),
            active_path: self.active_path,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct TabPacingAccum {
    metrics: FramePacingMetrics,
    last_present_at: Option<Instant>,
    frame_intervals_us: VecDeque<u64>,
}

impl TabPacingAccum {
    fn record_frame(&mut self, now: Instant, rotated: bool, dropped_busy: bool) {
        if let Some(prev) = self.last_present_at.replace(now) {
            let interval_us = now.duration_since(prev).as_micros() as u64;
            if self.frame_intervals_us.len() >= FRAME_INTERVAL_WINDOW {
                self.frame_intervals_us.pop_front();
            }
            self.frame_intervals_us.push_back(interval_us);
        }
        if rotated {
            self.metrics.triple_buffer_rotations =
                self.metrics.triple_buffer_rotations.saturating_add(1);
        }
        if dropped_busy {
            self.metrics.dropped_busy_frames = self.metrics.dropped_busy_frames.saturating_add(1);
        }
    }

    fn snapshot(&self) -> FramePacingMetrics {
        let mut out = self.metrics;
        if !self.frame_intervals_us.is_empty() {
            let sum: u64 = self.frame_intervals_us.iter().sum();
            let count = self.frame_intervals_us.len() as u64;
            out.avg_frame_interval_us = sum / count.max(1);
            let mut sorted: Vec<u64> = self.frame_intervals_us.iter().copied().collect();
            sorted.sort_unstable();
            let p95_idx = ((sorted.len() * 95) / 100).min(sorted.len().saturating_sub(1));
            out.p95_frame_interval_us = sorted[p95_idx];
        }
        out
    }
}

pub type HeadlessFrameCallback = Box<dyn Fn(RenderedFrameMeta)>;

type FrameCallback = Box<dyn Fn() + Send + 'static>;

struct PacedDriverState {
    callbacks: Vec<FrameCallback>,
    next_vsync: Option<Instant>,
    quit: bool,
}

struct PacedRefreshDriverInner {
    state: Mutex<PacedDriverState>,
    cvar: Condvar,
}

/// Phase-locked 120.0 Hz [`RefreshDriver`] that anchors frame callbacks onto a steady `8_333 us`
/// grid instead of sleeping a full frame duration after each paint completes.
struct PacedRefreshDriver {
    inner: Arc<PacedRefreshDriverInner>,
    join_handle: Option<std::thread::JoinHandle<()>>,
}

impl PacedRefreshDriver {
    fn try_new() -> std::io::Result<Self> {
        let inner = Arc::new(PacedRefreshDriverInner {
            state: Mutex::new(PacedDriverState {
                callbacks: Vec::new(),
                next_vsync: None,
                quit: false,
            }),
            cvar: Condvar::new(),
        });
        let thread_inner = inner.clone();
        let join_handle = std::thread::Builder::new()
            .name("servo-paced-refresh-120hz".to_owned())
            .spawn(move || {
                let mut state = thread_inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                loop {
                    if state.quit {
                        break;
                    }
                    if state.callbacks.is_empty() {
                        state = thread_inner
                            .cvar
                            .wait(state)
                            .unwrap_or_else(PoisonError::into_inner);
                        continue;
                    }

                    let deadline = state
                        .next_vsync
                        .unwrap_or_else(|| Instant::now() + REFRESH_INTERVAL_120HZ);
                    let now = Instant::now();
                    if now < deadline {
                        let remaining = deadline.saturating_duration_since(now);
                        let (next_state, _) = thread_inner
                            .cvar
                            .wait_timeout(state, remaining)
                            .unwrap_or_else(PoisonError::into_inner);
                        state = next_state;
                        if state.quit || state.callbacks.is_empty() {
                            continue;
                        }
                        // If woken early (spurious wake or new callback), keep waiting until deadline.
                        if Instant::now() < deadline {
                            continue;
                        }
                    }

                    let fire_now = Instant::now();
                    let mut next = deadline + REFRESH_INTERVAL_120HZ;
                    if fire_now.saturating_duration_since(deadline) > REFRESH_INTERVAL_120HZ * 8 {
                        next = fire_now + REFRESH_INTERVAL_120HZ;
                    } else {
                        while next <= fire_now {
                            next += REFRESH_INTERVAL_120HZ;
                        }
                    }
                    state.next_vsync = Some(next);
                    let callbacks = std::mem::take(&mut state.callbacks);
                    drop(state);

                    for cb in callbacks {
                        cb();
                    }

                    state = thread_inner
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                }
            })?;

        Ok(Self {
            inner,
            join_handle: Some(join_handle),
        })
    }
}

impl RefreshDriver for PacedRefreshDriver {
    fn observe_next_frame(&self, start_frame_callback: Box<dyn Fn() + Send + 'static>) {
        let now = Instant::now();
        let mut state = self.inner.state.lock().unwrap_or_else(PoisonError::into_inner);
        let was_empty = state.callbacks.is_empty();
        state.callbacks.push(start_frame_callback);
        let target = match state.next_vsync {
            Some(prev) if prev > now => prev,
            Some(prev) => {
                if now.saturating_duration_since(prev) > REFRESH_INTERVAL_120HZ * 8 {
                    now + REFRESH_INTERVAL_120HZ
                } else {
                    let mut next = prev + REFRESH_INTERVAL_120HZ;
                    while next <= now {
                        next += REFRESH_INTERVAL_120HZ;
                    }
                    next
                }
            }
            None => now + REFRESH_INTERVAL_120HZ,
        };
        state.next_vsync = Some(target);
        if was_empty {
            self.inner.cvar.notify_one();
        }
    }
}

impl Drop for PacedRefreshDriver {
    fn drop(&mut self) {
        if let Ok(mut state) = self.inner.state.lock() {
            state.quit = true;
            state.callbacks.clear();
            self.inner.cvar.notify_all();
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Offscreen 6-slot `surfman` [`RenderingContext`] shared across tabs in `servo-host`.
pub struct SurfmanIosurfaceRenderingContext {
    gleam_gl: Rc<dyn Gl>,
    glow_gl: Arc<glow::Context>,
    device: RefCell<Device>,
    context: RefCell<Context>,
    slot_surfaces: RefCell<[Option<Surface>; SWAPCHAIN_SLOTS]>,
    bound_slot: Cell<usize>,
    size: Cell<PhysicalSize<u32>>,
    headless: bool,
    active_tab_id: Cell<TabId>,
    active_scale_factor: Cell<f32>,
    active_background: Cell<RgbaColor>,
    frame_id: Cell<u64>,
    deferred_present: Cell<bool>,
    telemetry: RefCell<HashMap<TabId, TabTelemetryAccum>>,
    pacing: RefCell<HashMap<TabId, TabPacingAccum>>,
    refresh_driver: Rc<PacedRefreshDriver>,
    #[cfg(target_os = "macos")]
    surface_sender: Option<MachSurfaceSender>,
    on_headless_frame: Option<HeadlessFrameCallback>,
}

impl SurfmanIosurfaceRenderingContext {
    /// Creates a new quad-buffered `surfman` GL context and `IOSurface` swapchain.
    pub fn new(
        viewport: ViewportSize,
        headless: bool,
        #[cfg(target_os = "macos")] surface_sender: Option<MachSurfaceSender>,
        on_headless_frame: Option<HeadlessFrameCallback>,
    ) -> Result<Self, Error> {
        let physical = validate_surface_size(PhysicalSize::new(
            viewport.physical_width(),
            viewport.physical_height(),
        ))
        .unwrap_or_else(|| PhysicalSize::new(1280, 800));

        let connection = Connection::new()?;
        let adapter = if headless {
            connection
                .create_software_adapter()
                .or_else(|_| connection.create_hardware_adapter())?
        } else {
            connection
                .create_hardware_adapter()
                .or_else(|_| connection.create_software_adapter())?
        };
        let device = connection.create_device(&adapter)?;

        let flags = ContextAttributeFlags::ALPHA
            | ContextAttributeFlags::DEPTH
            | ContextAttributeFlags::STENCIL;
        let gl_api = connection.gl_api();
        let version = match &gl_api {
            GLApi::GLES => GLVersion::new(3, 0),
            GLApi::GL => GLVersion::new(3, 2),
        };
        let descriptor = device.create_context_descriptor(&ContextAttributes { flags, version })?;
        let mut context = device.create_context(&descriptor, None)?;

        if let Err(err) = device.make_context_current(&context) {
            let _ = device.destroy_context(&mut context);
            return Err(err);
        }

        #[expect(unsafe_code)]
        let gleam_gl: Rc<dyn Gl> = match gl_api {
            GLApi::GL => unsafe {
                gl::GlFns::load_with(|sym| device.get_proc_address(&context, sym))
            },
            GLApi::GLES => unsafe {
                gl::GlesFns::load_with(|sym| device.get_proc_address(&context, sym))
            },
        };

        #[expect(unsafe_code)]
        let glow_gl = Arc::new(unsafe {
            glow::Context::from_loader_function(|sym| device.get_proc_address(&context, sym))
        });

        let surf_size = Size2D::new(physical.width as i32, physical.height as i32);
        let mut surfaces = match allocate_swapchain_surfaces(&device, &mut context, surf_size) {
            Ok(surfaces) => surfaces.map(Some),
            Err(err) => {
                let _ = device.destroy_context(&mut context);
                return Err(err);
            }
        };

        let Some(s0) = surfaces[0].take() else {
            let _ = device.destroy_context(&mut context);
            return Err(Error::Failed);
        };
        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, s0) {
            let _ = device.destroy_surface(&mut context, &mut leftover);
            for slot in &mut surfaces {
                if let Some(mut spare) = slot.take() {
                    let _ = device.destroy_surface(&mut context, &mut spare);
                }
            }
            let _ = device.destroy_context(&mut context);
            return Err(err);
        }

        let refresh_driver = match PacedRefreshDriver::try_new() {
            Ok(driver) => Rc::new(driver),
            Err(err) => {
                error!(?err, "failed to spawn 120Hz PacedRefreshDriver thread");
                if let Ok(Some(mut bound)) = device.unbind_surface_from_context(&mut context) {
                    let _ = device.destroy_surface(&mut context, &mut bound);
                }
                for slot in &mut surfaces {
                    if let Some(mut spare) = slot.take() {
                        let _ = device.destroy_surface(&mut context, &mut spare);
                    }
                }
                let _ = device.destroy_context(&mut context);
                return Err(Error::Failed);
            }
        };

        let initial_path = Self::initial_path(
            headless,
            #[cfg(target_os = "macos")]
            surface_sender.is_some(),
        );
        let initial_tab = TabId::new();
        let mut telemetry = HashMap::new();
        telemetry.insert(
            initial_tab,
            TabTelemetryAccum {
                active_path: initial_path,
                ..TabTelemetryAccum::default()
            },
        );
        let mut pacing = HashMap::new();
        pacing.insert(initial_tab, TabPacingAccum::default());

        Ok(Self {
            gleam_gl,
            glow_gl,
            device: RefCell::new(device),
            context: RefCell::new(context),
            slot_surfaces: RefCell::new(surfaces),
            bound_slot: Cell::new(0),
            size: Cell::new(physical),
            headless,
            active_tab_id: Cell::new(initial_tab),
            active_scale_factor: Cell::new(viewport.scale_factor),
            active_background: Cell::new(RgbaColor::DARK_BG),
            frame_id: Cell::new(0),
            deferred_present: Cell::new(false),
            telemetry: RefCell::new(telemetry),
            pacing: RefCell::new(pacing),
            refresh_driver,
            #[cfg(target_os = "macos")]
            surface_sender,
            on_headless_frame,
        })
    }

    const fn initial_path(
        headless: bool,
        #[cfg(target_os = "macos")] has_surface_sender: bool,
    ) -> CompositingPath {
        #[cfg(target_os = "macos")]
        {
            if !headless && has_surface_sender {
                CompositingPath::MacOsIosurfaceZeroCopy
            } else {
                CompositingPath::HeadlessTest
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = headless;
            CompositingPath::HeadlessTest
        }
    }

    /// Updates metadata associated with the currently active visible tab.
    pub fn set_active_tab_metadata(
        &self,
        tab_id: TabId,
        scale_factor: f32,
        background: RgbaColor,
    ) {
        self.active_tab_id.set(tab_id);
        self.active_scale_factor.set(scale_factor);
        self.active_background.set(background);
        let default_path = Self::initial_path(
            self.headless,
            #[cfg(target_os = "macos")]
            self.surface_sender.is_some(),
        );
        self.telemetry
            .borrow_mut()
            .entry(tab_id)
            .or_insert(TabTelemetryAccum {
                active_path: default_path,
                ..TabTelemetryAccum::default()
            });
    }

    /// Returns cumulative compositing telemetry for `tab_id`.
    #[must_use]
    pub fn compositing_stats(&self, tab_id: TabId) -> CompositingStats {
        self.telemetry
            .borrow()
            .get(&tab_id)
            .copied()
            .unwrap_or_else(|| TabTelemetryAccum {
                active_path: Self::initial_path(
                    self.headless,
                    #[cfg(target_os = "macos")]
                    self.surface_sender.is_some(),
                ),
                ..TabTelemetryAccum::default()
            })
            .to_stats()
    }

    /// Returns `true` when the last `present()` was deferred due to all spare swapchain slots
    /// being held in-use by WindowServer/receiver (or Mach queue saturation) and should be retried.
    #[must_use]
    pub fn has_deferred_present(&self) -> bool {
        self.deferred_present.get()
    }

    /// Removes accumulated compositing and pacing state for a closed tab.
    pub fn remove_tab(&self, tab_id: TabId) {
        self.telemetry.borrow_mut().remove(&tab_id);
        self.pacing.borrow_mut().remove(&tab_id);
    }

    /// Returns cumulative triple-buffer and frame pacing telemetry for `tab_id`.
    #[must_use]
    pub fn frame_pacing_metrics(&self, tab_id: TabId) -> FramePacingMetrics {
        self.pacing
            .borrow()
            .get(&tab_id)
            .map_or_else(FramePacingMetrics::default, TabPacingAccum::snapshot)
    }

    /// Returns the most recent [`RenderedFrameMeta`] snapshot for the active tab without presenting.
    #[must_use]
    pub fn latest_frame_meta(&self) -> RenderedFrameMeta {
        let size = self.size.get();
        let tab_id = self.active_tab_id.get();
        let active_path = self.compositing_stats(tab_id).active_path;
        RenderedFrameMeta {
            tab_id,
            frame_id: self.frame_id.get(),
            physical_width: size.width,
            physical_height: size.height,
            scale_factor: self.active_scale_factor.get(),
            background: self.active_background.get(),
            y_flipped: true,
            compositing_path: active_path,
        }
    }

    fn framebuffer(&self) -> Option<NativeFramebuffer> {
        let device = self.device.borrow();
        let context = self.context.borrow();
        device
            .context_surface_info(&context)
            .unwrap_or(None)
            .and_then(|info| info.framebuffer_object)
    }
}

impl Drop for SurfmanIosurfaceRenderingContext {
    fn drop(&mut self) {
        let device = self.device.borrow_mut();
        let mut context = self.context.borrow_mut();
        let _ = device.make_context_current(&context);

        if let Ok(Some(mut bound)) = device.unbind_surface_from_context(&mut context) {
            let _ = device.destroy_surface(&mut context, &mut bound);
        }
        for slot in self.slot_surfaces.borrow_mut().iter_mut() {
            if let Some(mut surface) = slot.take() {
                let _ = device.destroy_surface(&mut context, &mut surface);
            }
        }
        let _ = device.destroy_context(&mut context);
    }
}

impl RenderingContext for SurfmanIosurfaceRenderingContext {
    fn prepare_for_rendering(&self) {
        let framebuffer_id = self
            .framebuffer()
            .map_or(0, |framebuffer| framebuffer.0.into());
        self.gleam_gl
            .bind_framebuffer(gl::FRAMEBUFFER, framebuffer_id);
    }

    /// Explicit diagnostic/screenshot readback ONLY — never called during normal presentation.
    fn read_to_image(&self, source_rectangle: DeviceIntRect) -> Option<RgbaImage> {
        let raw_width = source_rectangle.width();
        let raw_height = source_rectangle.height();
        if raw_width <= 0 || raw_height <= 0 {
            return None;
        }
        let width = usize::try_from(raw_width).ok()?;
        let height = usize::try_from(raw_height).ok()?;
        let stride = width.checked_mul(4)?;
        let expected_len = height.checked_mul(stride)?;

        let framebuffer_id = self
            .framebuffer()
            .map_or(0, |framebuffer| framebuffer.0.into());
        self.gleam_gl
            .bind_framebuffer(gl::FRAMEBUFFER, framebuffer_id);
        self.gleam_gl.bind_vertex_array(0);

        let mut pixels = self.gleam_gl.read_pixels(
            source_rectangle.min.x,
            source_rectangle.min.y,
            raw_width,
            raw_height,
            gl::RGBA,
            gl::UNSIGNED_BYTE,
        );
        let gl_error = self.gleam_gl.get_error();
        if gl_error != gl::NO_ERROR {
            warn!("GL error 0x{gl_error:x} after read_to_image");
        }
        if pixels.len() < expected_len {
            warn!(
                actual = pixels.len(),
                expected = expected_len,
                "read_to_image returned truncated pixel buffer"
            );
            return None;
        }

        for y in 0..height / 2 {
            let (top, bottom) = pixels.split_at_mut((height - y - 1) * stride);
            top[y * stride..(y + 1) * stride].swap_with_slice(&mut bottom[..stride]);
        }

        let tab_id = self.active_tab_id.get();
        let mut telemetry = self.telemetry.borrow_mut();
        let entry = telemetry.entry(tab_id).or_default();
        entry.cpu_readback_count = entry.cpu_readback_count.saturating_add(1);

        RgbaImage::from_raw(raw_width as u32, raw_height as u32, pixels)
    }

    fn size(&self) -> PhysicalSize<u32> {
        self.size.get()
    }

    fn resize(&self, size: PhysicalSize<u32>) {
        let Some(new_size) = validate_surface_size(size) else {
            warn!(
                width = size.width,
                height = size.height,
                "ignoring extreme resize exceeding surface bounds; preserving existing swapchain"
            );
            return;
        };
        if self.size.get() == new_size {
            return;
        }

        let device = self.device.borrow();
        let mut context = self.context.borrow_mut();
        if let Err(err) = device.make_context_current(&context) {
            error!(?err, "make_context_current failed during resize");
            return;
        }

        // Allocate all replacement surfaces BEFORE destroying the active swapchain so any
        // allocation failure leaves the existing bound surface & spare slots intact.
        let surf_size = Size2D::new(new_size.width as i32, new_size.height as i32);
        let mut surfaces = match allocate_swapchain_surfaces(&device, &mut context, surf_size) {
            Ok(surfaces) => surfaces.map(Some),
            Err(err) => {
                error!(?err, "failed to allocate replacement swapchain surfaces during resize");
                return;
            }
        };

        let old_bound = match device.unbind_surface_from_context(&mut context) {
            Ok(bound) => bound,
            Err(err) => {
                for slot in &mut surfaces {
                    if let Some(mut surf) = slot.take() {
                        let _ = device.destroy_surface(&mut context, &mut surf);
                    }
                }
                error!(?err, "failed to unbind surface during resize");
                return;
            }
        };

        let Some(s0) = surfaces[0].take() else {
            for slot in &mut surfaces {
                if let Some(mut spare) = slot.take() {
                    let _ = device.destroy_surface(&mut context, &mut spare);
                }
            }
            if let Some(prev) = old_bound
                && let Err((rebind_err, mut prev_leftover)) =
                    device.bind_surface_to_context(&mut context, prev)
            {
                error!(?rebind_err, "failed to restore previous bound surface");
                let _ = device.destroy_surface(&mut context, &mut prev_leftover);
            }
            return;
        };
        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, s0) {
            let _ = device.destroy_surface(&mut context, &mut leftover);
            for slot in &mut surfaces {
                if let Some(mut spare) = slot.take() {
                    let _ = device.destroy_surface(&mut context, &mut spare);
                }
            }
            if let Some(prev) = old_bound
                && let Err((rebind_err, mut prev_leftover)) =
                    device.bind_surface_to_context(&mut context, prev)
            {
                error!(?rebind_err, "failed to restore previous bound surface");
                let _ = device.destroy_surface(&mut context, &mut prev_leftover);
            }
            error!(?err, "failed to bind resized surface to context");
            return;
        }

        if let Some(mut bound) = old_bound
            && let Err(err) = device.destroy_surface(&mut context, &mut bound)
        {
            warn!(?err, "failed to destroy previous bound surface during resize");
        }
        for slot in self.slot_surfaces.borrow_mut().iter_mut() {
            if let Some(mut surf) = slot.take()
                && let Err(err) = device.destroy_surface(&mut context, &mut surf)
            {
                warn!(?err, "failed to destroy previous spare surface during resize");
            }
        }

        *self.slot_surfaces.borrow_mut() = surfaces;
        self.bound_slot.set(0);
        self.deferred_present.set(false);
        self.size.set(new_size);
    }

    fn present(&self) {
        let start = Instant::now();
        let device = self.device.borrow();
        let mut context = self.context.borrow_mut();

        let front_surface = match device.unbind_surface_from_context(&mut context) {
            Ok(Some(surface)) => surface,
            Ok(None) => {
                warn!("present() called with no surface bound to context");
                return;
            }
            Err(err) => {
                warn!(?err, "unbind_surface_from_context failed in present()");
                return;
            }
        };

        let size = self.size.get();
        let tab_id = self.active_tab_id.get();
        let old_slot = self.bound_slot.get() % SWAPCHAIN_SLOTS;

        // Ensure every spare slot exists and locate a non-in-use spare slot BEFORE handing
        // `front_surface` to WindowServer/CALayer. If all spare slots are still in use, drop
        // this frame cleanly and re-bind `front_surface` directly — preserving both invariants:
        // (1) WebRender never paints into an `IOSurface` WindowServer is actively scanning out,
        // (2) the GL context is never left without a bound surface.
        let next_spare = {
            let mut slots = self.slot_surfaces.borrow_mut();
            let surf_size = Size2D::new(size.width as i32, size.height as i32);
            let mut alloc_failed = false;
            for (idx, slot) in slots.iter_mut().enumerate() {
                if idx != old_slot && slot.is_none() {
                    match device.create_surface(
                        &context,
                        SurfaceAccess::GPUOnly,
                        SurfaceType::Generic { size: surf_size },
                    ) {
                        Ok(surface) => *slot = Some(surface),
                        Err(err) => {
                            error!(?err, "failed to allocate missing swapchain surface");
                            alloc_failed = true;
                            break;
                        }
                    }
                }
            }
            if alloc_failed {
                drop(slots);
                rebind_fallback_surface(&device, &mut context, front_surface);
                return;
            }

            let in_use: [bool; SWAPCHAIN_SLOTS] = std::array::from_fn(|i| {
                if i == old_slot {
                    true
                } else {
                    slots[i]
                        .as_ref()
                        .is_none_or(|s| is_surfman_surface_in_use(&device, s))
                }
            });

            select_next_spare_slot(old_slot, in_use)
                .and_then(|idx| slots[idx].take().map(|surface| (idx, surface)))
        };

        let Some((chosen_idx, to_bind)) = next_spare else {
            debug!(%tab_id, old_slot, "all spare swapchain slots in-use; deferring busy frame");
            rebind_fallback_surface(&device, &mut context, front_surface);
            self.bound_slot.set(old_slot);
            self.deferred_present.set(true);
            let _ = device.make_context_current(&context);
            let now = Instant::now();
            self.pacing
                .borrow_mut()
                .entry(tab_id)
                .or_default()
                .record_frame(now, false, true);
            return;
        };

        let next_frame = self.frame_id.get().wrapping_add(1);
        self.frame_id.set(next_frame);

        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut path = CompositingPath::HeadlessTest;
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut sent_zero_copy = false;
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut dropped_by_mach_timeout = false;

        #[cfg(target_os = "macos")]
        if !self.headless
            && let Some(sender) = &self.surface_sender
        {
            let native = device.native_surface(&front_surface);
            let shared = SharedIosurface::from_cf_retained(native.0);
            let meta = RenderedFrameMeta {
                tab_id,
                frame_id: next_frame,
                physical_width: size.width,
                physical_height: size.height,
                scale_factor: self.active_scale_factor.get(),
                background: self.active_background.get(),
                y_flipped: true,
                compositing_path: CompositingPath::MacOsIosurfaceZeroCopy,
            };
            match sender.send_surface(meta, &shared) {
                Ok(SendSurfaceOutcome::Sent) => {
                    debug!(%tab_id, frame = next_frame, old_slot, chosen_idx, "presented IOSurface frame");
                    path = CompositingPath::MacOsIosurfaceZeroCopy;
                    sent_zero_copy = true;
                }
                Ok(SendSurfaceOutcome::TimedOut) => {
                    debug!("Mach surface queue full; dropped frame cleanly");
                    dropped_by_mach_timeout = true;
                }
                Err(err) => {
                    warn!(?err, "MachSurfaceSender::send_surface failed");
                }
            }
        }

        if !sent_zero_copy
            && !dropped_by_mach_timeout
            && let Some(callback) = &self.on_headless_frame
        {
            callback(RenderedFrameMeta {
                tab_id,
                frame_id: next_frame,
                physical_width: size.width,
                physical_height: size.height,
                scale_factor: self.active_scale_factor.get(),
                background: self.active_background.get(),
                y_flipped: true,
                compositing_path: path,
            });
        }

        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, to_bind) {
            error!(?err, "failed to re-bind back surface after present()");
            let _ = device.destroy_surface(&mut context, &mut leftover);
            rebind_fallback_surface(&device, &mut context, front_surface);
            self.bound_slot.set(old_slot);
            return;
        }
        self.slot_surfaces.borrow_mut()[old_slot] = Some(front_surface);
        self.bound_slot.set(chosen_idx);
        self.deferred_present.set(dropped_by_mach_timeout);
        let _ = device.make_context_current(&context);

        let now = Instant::now();
        let elapsed_us = now.duration_since(start).as_micros() as u64;
        if !dropped_by_mach_timeout {
            let mut telemetry = self.telemetry.borrow_mut();
            let entry = telemetry.entry(tab_id).or_default();
            entry.frames_presented = entry.frames_presented.saturating_add(1);
            if sent_zero_copy {
                entry.zero_copy_frames = entry.zero_copy_frames.saturating_add(1);
            }
            entry.active_path = path;
            entry.total_present_us = entry.total_present_us.saturating_add(elapsed_us);
        }
        self.pacing
            .borrow_mut()
            .entry(tab_id)
            .or_default()
            .record_frame(
                now,
                !dropped_by_mach_timeout && chosen_idx != old_slot,
                dropped_by_mach_timeout,
            );
    }

    fn make_current(&self) -> Result<(), Error> {
        let device = self.device.borrow();
        let context = self.context.borrow();
        device.make_context_current(&context)
    }

    fn gleam_gl_api(&self) -> Rc<dyn Gl> {
        self.gleam_gl.clone()
    }

    fn glow_gl_api(&self) -> Arc<glow::Context> {
        self.glow_gl.clone()
    }

    fn create_texture(
        &self,
        surface: Surface,
    ) -> Option<(SurfaceTexture, u32, UntypedSize2D<i32>)> {
        let device = self.device.borrow();
        let mut context = self.context.borrow_mut();
        let SurfaceInfo { size, .. } = device.surface_info(&surface);
        let surface_texture = device.create_surface_texture(&mut context, surface).ok()?;
        let gl_texture = device
            .surface_texture_object(&surface_texture)
            .map(|tex| tex.0.get())
            .unwrap_or(0);
        Some((surface_texture, gl_texture, size))
    }

    fn destroy_texture(&self, surface_texture: SurfaceTexture) -> Option<Surface> {
        let device = self.device.borrow();
        let mut context = self.context.borrow_mut();
        device
            .destroy_surface_texture(&mut context, surface_texture)
            .ok()
    }

    fn connection(&self) -> Option<Connection> {
        Some(self.device.borrow().connection())
    }

    fn adapter(&self) -> Option<Adapter> {
        Some(self.device.borrow().adapter())
    }

    fn refresh_driver(&self) -> Option<Rc<dyn RefreshDriver>> {
        Some(self.refresh_driver.clone())
    }
}

fn allocate_swapchain_surfaces(
    device: &Device,
    context: &mut Context,
    surf_size: UntypedSize2D<i32>,
) -> Result<[Surface; SWAPCHAIN_SLOTS], Error> {
    let mut surfaces: Vec<Surface> = Vec::with_capacity(SWAPCHAIN_SLOTS);
    for _ in 0..SWAPCHAIN_SLOTS {
        match device.create_surface(
            context,
            SurfaceAccess::GPUOnly,
            SurfaceType::Generic { size: surf_size },
        ) {
            Ok(surface) => surfaces.push(surface),
            Err(err) => {
                for mut allocated in surfaces {
                    let _ = device.destroy_surface(context, &mut allocated);
                }
                return Err(err);
            }
        }
    }
    Ok(surfaces
        .try_into()
        .unwrap_or_else(|_| unreachable!("allocated exact SWAPCHAIN_SLOTS surfaces")))
}

fn is_surfman_surface_in_use(device: &Device, surface: &Surface) -> bool {
    #[cfg(target_os = "macos")]
    {
        let native = device.native_surface(surface);
        SharedIosurface::from_cf_retained(native.0).is_in_use()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (device, surface);
        false
    }
}

fn rebind_fallback_surface(device: &Device, context: &mut Context, surface: Surface) {
    if let Err((rebind_err, mut leftover)) = device.bind_surface_to_context(context, surface) {
        error!(?rebind_err, "failed to restore fallback bound surface");
        let _ = device.destroy_surface(context, &mut leftover);
    }
}

/// Selects the oldest non-in-use spare slot strictly different from `active_slot`.
const fn select_next_spare_slot(
    active_slot: usize,
    in_use: [bool; SWAPCHAIN_SLOTS],
) -> Option<usize> {
    let mut offset = 1;
    while offset < SWAPCHAIN_SLOTS {
        let idx = (active_slot + offset) % SWAPCHAIN_SLOTS;
        if !in_use[idx] {
            return Some(idx);
        }
        offset += 1;
    }
    None
}

#[cfg(test)]
const fn select_next_slot(active_slot: usize, in_use: [bool; SWAPCHAIN_SLOTS]) -> Option<usize> {
    let mut offset = 1;
    while offset <= SWAPCHAIN_SLOTS {
        let idx = (active_slot + offset) % SWAPCHAIN_SLOTS;
        if !in_use[idx] {
            return Some(idx);
        }
        offset += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_next_slot_skips_in_use_and_detects_full_busy() {
        assert_eq!(select_next_slot(0, [false, false, false, false, false, false]), Some(1));
        assert_eq!(select_next_slot(0, [false, true, false, false, false, false]), Some(2));
        assert_eq!(select_next_slot(0, [false, true, true, false, false, false]), Some(3));
        assert_eq!(select_next_slot(0, [false, true, true, true, true, false]), Some(5));
        assert_eq!(select_next_slot(0, [false, true, true, true, true, true]), Some(0));
        assert_eq!(select_next_slot(1, [false, true, true, true, true, true]), Some(0));
        assert_eq!(select_next_slot(1, [true, false, true, true, true, true]), Some(1));
        assert_eq!(select_next_slot(0, [true, true, true, true, true, true]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn surfman_triple_buffer_skips_in_use_iosurface_and_preserves_zero_readbacks() {
        let tab_id = TabId::new();
        let ctx = SurfmanIosurfaceRenderingContext::new(
            ViewportSize::new(64, 64, 1.0),
            true,
            None,
            None,
        )
        .expect("create SurfmanIosurfaceRenderingContext");
        ctx.set_active_tab_metadata(tab_id, 1.0, RgbaColor::DARK_BG);

        // First present moves bound_slot from 0 -> 1.
        ctx.prepare_for_rendering();
        ctx.present();
        assert_eq!(ctx.bound_slot.get(), 1);

        // Mark spare slots 2..=5 as in-use via kernel IOSurfaceIncrementUseCount.
        let (held_slot2, held_slot3, held_slot4, held_slot5) = {
            let device = ctx.device.borrow();
            let slots = ctx.slot_surfaces.borrow();
            let s2 = slots[2].as_ref().expect("slot 2 spare surface");
            let s3 = slots[3].as_ref().expect("slot 3 spare surface");
            let s4 = slots[4].as_ref().expect("slot 4 spare surface");
            let s5 = slots[5].as_ref().expect("slot 5 spare surface");
            (
                SharedIosurface::from_cf_retained(device.native_surface(s2).0),
                SharedIosurface::from_cf_retained(device.native_surface(s3).0),
                SharedIosurface::from_cf_retained(device.native_surface(s4).0),
                SharedIosurface::from_cf_retained(device.native_surface(s5).0),
            )
        };
        held_slot2.as_ref_cf().increment_use_count();
        held_slot3.as_ref_cf().increment_use_count();
        held_slot4.as_ref_cf().increment_use_count();
        held_slot5.as_ref_cf().increment_use_count();
        assert!(held_slot2.is_in_use());
        assert!(held_slot3.is_in_use());
        assert!(held_slot4.is_in_use());
        assert!(held_slot5.is_in_use());

        // Second present must skip in-use slots 2..=5 and bind slot 0 instead.
        ctx.prepare_for_rendering();
        ctx.present();
        assert_ne!(
            ctx.bound_slot.get(),
            2,
            "Surfman 6-slot ring must skip in-use IOSurface slot 2"
        );
        assert_ne!(
            ctx.bound_slot.get(),
            3,
            "Surfman 6-slot ring must skip in-use IOSurface slot 3"
        );
        assert_ne!(
            ctx.bound_slot.get(),
            4,
            "Surfman 6-slot ring must skip in-use IOSurface slot 4"
        );
        assert_ne!(
            ctx.bound_slot.get(),
            5,
            "Surfman 6-slot ring must skip in-use IOSurface slot 5"
        );
        assert_eq!(ctx.bound_slot.get(), 0);

        // Now mark ALL 6 surfaces in use -> dropped_busy_frames increments cleanly.
        let (held_slot1, held_slot0) = {
            let device = ctx.device.borrow();
            let mut context = ctx.context.borrow_mut();
            let bound = device
                .unbind_surface_from_context(&mut context)
                .expect("unbind")
                .expect("bound surface");
            let s0_shared = SharedIosurface::from_cf_retained(device.native_surface(&bound).0);
            let _ = device.bind_surface_to_context(&mut context, bound);
            let slots = ctx.slot_surfaces.borrow();
            let s1 = slots[1].as_ref().expect("slot 1 spare surface");
            let s1_shared = SharedIosurface::from_cf_retained(device.native_surface(s1).0);
            (s1_shared, s0_shared)
        };
        held_slot1.as_ref_cf().increment_use_count();
        held_slot0.as_ref_cf().increment_use_count();

        ctx.prepare_for_rendering();
        ctx.present();

        // Must keep slot 0 bound (never force-bind an in-use spare slot!) and drop cleanly.
        assert_eq!(ctx.bound_slot.get(), 0);
        let pacing = ctx.frame_pacing_metrics(tab_id);
        assert_eq!(pacing.dropped_busy_frames, 1);
        assert!(pacing.triple_buffer_rotations >= 2);
        assert!(pacing.p95_frame_interval_us >= pacing.avg_frame_interval_us);

        let stats = ctx.compositing_stats(tab_id);
        assert_eq!(stats.cpu_readback_count, 0);
        assert_eq!(stats.frames_presented, 2);

        held_slot0.as_ref_cf().decrement_use_count();
        held_slot1.as_ref_cf().decrement_use_count();
        held_slot2.as_ref_cf().decrement_use_count();
        held_slot3.as_ref_cf().decrement_use_count();
        held_slot4.as_ref_cf().decrement_use_count();
        held_slot5.as_ref_cf().decrement_use_count();

        // Context remains bound and recovers cleanly once WindowServer releases slots.
        ctx.prepare_for_rendering();
        ctx.present();
        assert_eq!(ctx.compositing_stats(tab_id).frames_presented, 3);

        // `remove_tab` reclaims telemetry and pacing state cleanly.
        ctx.remove_tab(tab_id);
        assert_eq!(ctx.compositing_stats(tab_id).frames_presented, 0);
        assert_eq!(ctx.frame_pacing_metrics(tab_id).dropped_busy_frames, 0);
    }

    #[test]
    fn paced_refresh_driver_fires_all_callbacks_and_stays_phase_locked() {
        use std::sync::mpsc;

        let driver = PacedRefreshDriver::try_new().expect("spawn PacedRefreshDriver");
        let (tx, rx) = mpsc::channel::<(usize, Instant)>();

        // Register two callbacks for the first frame; both must fire together.
        let tx_a = tx.clone();
        driver.observe_next_frame(Box::new(move || {
            let _ = tx_a.send((1, Instant::now()));
        }));
        let tx_b = tx.clone();
        driver.observe_next_frame(Box::new(move || {
            let _ = tx_b.send((2, Instant::now()));
        }));

        let (id_a, t1) = rx.recv_timeout(Duration::from_millis(250)).expect("cb 1");
        let (id_b, _) = rx.recv_timeout(Duration::from_millis(250)).expect("cb 2");
        assert_eq!(id_a + id_b, 3);

        // Simulate 2.5ms of paint work per frame across 3 subsequent frames; phase locking keeps
        // the 3-interval span anchored near 3 * 8.333 ms (~25 ms) rather than accumulating
        // 3 * (2.5 ms + 8.333 ms) = 32.5+ ms.
        let mut last_t = t1;
        for seq in 3..=5 {
            std::thread::sleep(Duration::from_micros(2_500));
            let tx_next = tx.clone();
            driver.observe_next_frame(Box::new(move || {
                let _ = tx_next.send((seq, Instant::now()));
            }));
            let (id, ts) = rx.recv_timeout(Duration::from_millis(250)).expect("cb seq");
            assert_eq!(id, seq);
            last_t = ts;
        }

        let span = last_t.saturating_duration_since(t1);
        assert!(
            span >= Duration::from_millis(16) && span < Duration::from_millis(31),
            "expected 3 phase-locked frames (~25ms) even with 2.5ms/frame work, got {span:?}"
        );
    }
}
