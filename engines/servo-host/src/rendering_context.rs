//! Zero-copy Surfman + macOS `IOSurface` [`RenderingContext`] implementation for `servo-host`.
//!
//! Safety & resource-lifecycle invariants:
//! - Maintains a double-buffered pair of `surfman::SurfaceType::Generic` (`32BGRA` `IOSurface` on
//!   macOS, `SurfaceAccess::GPUOnly`) bound to a CGL GL 3.2 Core context (`ALPHA | DEPTH | STENCIL`).
//! - Every `surfman::Surface` is explicitly destroyed via `device.destroy_surface(&mut context, &mut surface)`
//!   in `resize()` before allocating replacements AND in `Drop` before `device.destroy_context(...)`,
//!   preventing `surfman::Surface::drop` panics.
//! - `present()` never performs CPU pixel readback (`glReadPixels`): it unbinds/flushes the rendered
//!   surface, extracts `device.native_surface(&surface).0`, wraps it zero-copy via
//!   `SharedIosurface::from_cf_retained`, sends it atomically over Mach IPC (`MachSurfaceSender`),
//!   and swaps the front/back surfaces.

use browser_core::{
    CompositingPath, CompositingStats, RenderedFrameMeta, RgbaColor, TabId, ViewportSize,
};
use dpi::PhysicalSize;
use euclid::{Size2D, default::Size2D as UntypedSize2D};
use gleam::gl::{self, Gl};
use glow::NativeFramebuffer;
use servo::{RenderingContext, RgbaImage};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;
use surfman::{
    Adapter, Connection, Context, ContextAttributeFlags, ContextAttributes, Device, Error, GLApi,
    GLVersion, Surface, SurfaceAccess, SurfaceInfo, SurfaceTexture, SurfaceType,
};
use tracing::{error, warn};
use webrender_api::units::DeviceIntRect;

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{MachSurfaceSender, SharedIosurface};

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

pub type HeadlessFrameCallback = Box<dyn Fn(RenderedFrameMeta)>;

/// Offscreen double-buffered `surfman` [`RenderingContext`] shared across tabs in `servo-host`.
pub struct SurfmanIosurfaceRenderingContext {
    gleam_gl: Rc<dyn Gl>,
    glow_gl: Arc<glow::Context>,
    device: RefCell<Device>,
    context: RefCell<Context>,
    back_surface: RefCell<Option<Surface>>,
    size: Cell<PhysicalSize<u32>>,
    headless: bool,
    active_tab_id: Cell<TabId>,
    active_scale_factor: Cell<f32>,
    active_background: Cell<RgbaColor>,
    frame_id: Cell<u64>,
    telemetry: RefCell<HashMap<TabId, TabTelemetryAccum>>,
    #[cfg(target_os = "macos")]
    surface_sender: Option<MachSurfaceSender>,
    on_headless_frame: Option<HeadlessFrameCallback>,
}

impl SurfmanIosurfaceRenderingContext {
    /// Creates a new double-buffered `surfman` GL context and `IOSurface` pair.
    pub fn new(
        viewport: ViewportSize,
        headless: bool,
        #[cfg(target_os = "macos")] surface_sender: Option<MachSurfaceSender>,
        on_headless_frame: Option<HeadlessFrameCallback>,
    ) -> Result<Self, Error> {
        let physical = PhysicalSize::new(
            viewport.physical_width().max(1),
            viewport.physical_height().max(1),
        );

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
        let mut s0 = match device.create_surface(
            &context,
            SurfaceAccess::GPUOnly,
            SurfaceType::Generic { size: surf_size },
        ) {
            Ok(surface) => surface,
            Err(err) => {
                let _ = device.destroy_context(&mut context);
                return Err(err);
            }
        };

        let s1 = match device.create_surface(
            &context,
            SurfaceAccess::GPUOnly,
            SurfaceType::Generic { size: surf_size },
        ) {
            Ok(surface) => surface,
            Err(err) => {
                let _ = device.destroy_surface(&mut context, &mut s0);
                let _ = device.destroy_context(&mut context);
                return Err(err);
            }
        };

        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, s0) {
            let _ = device.destroy_surface(&mut context, &mut leftover);
            let mut s1 = s1;
            let _ = device.destroy_surface(&mut context, &mut s1);
            let _ = device.destroy_context(&mut context);
            return Err(err);
        }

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

        Ok(Self {
            gleam_gl,
            glow_gl,
            device: RefCell::new(device),
            context: RefCell::new(context),
            back_surface: RefCell::new(Some(s1)),
            size: Cell::new(physical),
            headless,
            active_tab_id: Cell::new(initial_tab),
            active_scale_factor: Cell::new(viewport.scale_factor),
            active_background: Cell::new(RgbaColor::DARK_BG),
            frame_id: Cell::new(0),
            telemetry: RefCell::new(telemetry),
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
        if let Some(mut back) = self.back_surface.borrow_mut().take() {
            let _ = device.destroy_surface(&mut context, &mut back);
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
        let framebuffer_id = self
            .framebuffer()
            .map_or(0, |framebuffer| framebuffer.0.into());
        self.gleam_gl
            .bind_framebuffer(gl::FRAMEBUFFER, framebuffer_id);
        self.gleam_gl.bind_vertex_array(0);

        let mut pixels = self.gleam_gl.read_pixels(
            source_rectangle.min.x,
            source_rectangle.min.y,
            source_rectangle.width(),
            source_rectangle.height(),
            gl::RGBA,
            gl::UNSIGNED_BYTE,
        );
        let gl_error = self.gleam_gl.get_error();
        if gl_error != gl::NO_ERROR {
            warn!("GL error 0x{gl_error:x} after read_to_image");
        }

        let rect = source_rectangle.to_usize();
        let stride = rect.width() * 4;
        let height = rect.height();
        for y in 0..height / 2 {
            let (top, bottom) = pixels.split_at_mut((height - y - 1) * stride);
            top[y * stride..(y + 1) * stride].swap_with_slice(&mut bottom[..stride]);
        }

        let tab_id = self.active_tab_id.get();
        let mut telemetry = self.telemetry.borrow_mut();
        let entry = telemetry.entry(tab_id).or_default();
        entry.cpu_readback_count = entry.cpu_readback_count.saturating_add(1);

        RgbaImage::from_raw(rect.width() as u32, rect.height() as u32, pixels)
    }

    fn size(&self) -> PhysicalSize<u32> {
        self.size.get()
    }

    fn resize(&self, size: PhysicalSize<u32>) {
        let new_size = PhysicalSize::new(size.width.max(1), size.height.max(1));
        if self.size.get() == new_size {
            return;
        }

        let device = self.device.borrow();
        let mut context = self.context.borrow_mut();
        if let Err(err) = device.make_context_current(&context) {
            error!(?err, "make_context_current failed during resize");
            return;
        }

        if let Ok(Some(mut bound)) = device.unbind_surface_from_context(&mut context)
            && let Err(err) = device.destroy_surface(&mut context, &mut bound)
        {
            warn!(?err, "failed to destroy bound surface during resize");
        }

        if let Some(mut back) = self.back_surface.borrow_mut().take()
            && let Err(err) = device.destroy_surface(&mut context, &mut back)
        {
            warn!(?err, "failed to destroy back surface during resize");
        }

        let surf_size = Size2D::new(new_size.width as i32, new_size.height as i32);
        let mut s0 = match device.create_surface(
            &context,
            SurfaceAccess::GPUOnly,
            SurfaceType::Generic { size: surf_size },
        ) {
            Ok(surface) => surface,
            Err(err) => {
                error!(?err, "failed to allocate primary surface during resize");
                return;
            }
        };

        let s1 = match device.create_surface(
            &context,
            SurfaceAccess::GPUOnly,
            SurfaceType::Generic { size: surf_size },
        ) {
            Ok(surface) => surface,
            Err(err) => {
                let _ = device.destroy_surface(&mut context, &mut s0);
                error!(?err, "failed to allocate back surface during resize");
                return;
            }
        };

        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, s0) {
            let _ = device.destroy_surface(&mut context, &mut leftover);
            let mut s1 = s1;
            let _ = device.destroy_surface(&mut context, &mut s1);
            error!(?err, "failed to bind resized surface to context");
            return;
        }

        *self.back_surface.borrow_mut() = Some(s1);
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
        let next_frame = self.frame_id.get().wrapping_add(1);
        self.frame_id.set(next_frame);

        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut path = CompositingPath::HeadlessTest;
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut sent_zero_copy = false;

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
            if let Err(err) = sender.send_surface(meta, &shared) {
                warn!(?err, "MachSurfaceSender::send_surface failed");
            } else {
                path = CompositingPath::MacOsIosurfaceZeroCopy;
                sent_zero_copy = true;
            }
        }

        if !sent_zero_copy && let Some(callback) = &self.on_headless_frame {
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

        let next_back = self.back_surface.borrow_mut().replace(front_surface);
        let to_bind = match next_back {
            Some(surface) => surface,
            None => {
                let surf_size = Size2D::new(size.width as i32, size.height as i32);
                match device.create_surface(
                    &context,
                    SurfaceAccess::GPUOnly,
                    SurfaceType::Generic { size: surf_size },
                ) {
                    Ok(surface) => surface,
                    Err(err) => {
                        error!(?err, "failed to allocate back surface during present()");
                        return;
                    }
                }
            }
        };

        if let Err((err, mut leftover)) = device.bind_surface_to_context(&mut context, to_bind) {
            error!(?err, "failed to re-bind back surface after present()");
            let _ = device.destroy_surface(&mut context, &mut leftover);
            return;
        }
        let _ = device.make_context_current(&context);

        let elapsed_us = start.elapsed().as_micros() as u64;
        let mut telemetry = self.telemetry.borrow_mut();
        let entry = telemetry.entry(tab_id).or_default();
        entry.frames_presented = entry.frames_presented.saturating_add(1);
        if sent_zero_copy {
            entry.zero_copy_frames = entry.zero_copy_frames.saturating_add(1);
        }
        entry.active_path = path;
        entry.total_present_us = entry.total_present_us.saturating_add(elapsed_us);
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
}
