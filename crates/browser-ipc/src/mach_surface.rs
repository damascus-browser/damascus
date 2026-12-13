//! Zero-copy macOS `IOSurface` allocation and Mach-port cross-process frame transport.
//!
//! Safety & leak-freedom invariants:
//! - Every Mach send right is wrapped in [`OwnedMachSendPort`] and released via
//!   `mach_port_deallocate` unless explicitly moved into the kernel via `MACH_MSG_TYPE_MOVE_SEND`.
//! - Every Mach receive right is wrapped in [`MachSurfaceReceiver`], which unregisters its
//!   bootstrap service name and releases its receive right on `Drop`.
//! - Received Mach send rights are immediately looked up into a `CFRetained<IOSurfaceRef>` via
//!   `IOSurfaceRef::lookup_from_mach_port` and then deallocated via `OwnedMachSendPort::drop`,
//!   leaving CoreFoundation reference counting as the sole owner of the `IOSurface`.

#![allow(unsafe_code)]

use anyhow::{Context, Result, anyhow, bail};
use browser_core::{CompositingPath, RenderedFrameMeta, RgbaColor, TabId};
use mach2::kern_return::{KERN_SUCCESS, kern_return_t};
use mach2::mach_port::{mach_port_allocate, mach_port_deallocate, mach_port_insert_right, mach_port_mod_refs};
use mach2::message::{
    MACH_MSG_PORT_DESCRIPTOR, MACH_MSG_SUCCESS, MACH_MSG_TIMEOUT_NONE, MACH_MSG_TYPE_MAKE_SEND,
    MACH_MSG_TYPE_MOVE_SEND, MACH_MSGH_BITS, MACH_MSGH_BITS_COMPLEX, MACH_RCV_MSG,
    MACH_RCV_TIMED_OUT, MACH_RCV_TIMEOUT, MACH_SEND_MSG, MACH_SEND_TIMED_OUT, MACH_SEND_TIMEOUT,
    mach_msg, mach_msg_body_t, mach_msg_header_t, mach_msg_port_descriptor_t, mach_msg_size_t,
    mach_msg_trailer_t,
};
use mach2::port::{MACH_PORT_NULL, MACH_PORT_RIGHT_RECEIVE, mach_port_t};
use mach2::task::task_get_special_port;
use mach2::task_special_ports::TASK_BOOTSTRAP_PORT;
use mach2::traps::mach_task_self;
use objc2_core_foundation::{
    CFDictionary, CFNumber, CFRetained, CFString, CFType,
};
use objc2_io_surface::{
    IOSurfaceLockOptions, IOSurfaceRef, kIOSurfaceAllocSize, kIOSurfaceBytesPerElement,
    kIOSurfaceBytesPerRow, kIOSurfaceHeight, kIOSurfacePixelFormat, kIOSurfaceWidth,
};
use std::ffi::{CString, c_char, c_void};
use std::mem::{self, ManuallyDrop};
use std::slice;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use uuid::Uuid;

/// 32-bit BGRA FourCC pixel format (`'BGRA'` / `kCVPixelFormatType_32BGRA`), lossless for crisp text.
pub const PIXEL_FORMAT_32BGRA: u32 = u32::from_be_bytes(*b"BGRA");

const BOOTSTRAP_SUCCESS: kern_return_t = 0;
const SURFACE_FRAME_MSG_ID: i32 = 0x5242_5346; // "RBSF" (Rust Browser Surface Frame)

/// Default Mach send timeout preventing AB/BA cross-process deadlocks when `browser-shell`
/// pauses draining the 5-slot Mach receive queue while awaiting a synchronous control reply.
pub const DEFAULT_MACH_SEND_TIMEOUT: Duration = Duration::from_millis(25);

/// Outcome of a bounded Mach `IOSurface` frame transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SendSurfaceOutcome {
    /// Kernel accepted the frame message into the remote shell's Mach receive queue.
    Sent,
    /// Remote Mach receive queue stayed full past the send timeout; frame was dropped cleanly
    /// and the local Mach send right was deallocated without leaking.
    TimedOut,
}

unsafe extern "C" {
    fn bootstrap_register2(
        bp: mach_port_t,
        service_name: *const c_char,
        sp: mach_port_t,
        flags: u64,
    ) -> kern_return_t;

    fn bootstrap_look_up(
        bp: mach_port_t,
        service_name: *const c_char,
        sp: *mut mach_port_t,
    ) -> kern_return_t;

    fn mach_msg_destroy(msg: *mut mach_msg_header_t);
}

/// RAII wrapper around a Mach send right (`MACH_PORT_RIGHT_SEND`).
/// Automatically calls `mach_port_deallocate` on `Drop` unless consumed via [`Self::into_raw`].
#[derive(Debug)]
struct OwnedMachSendPort(mach_port_t);

impl OwnedMachSendPort {
    /// Takes ownership of an already-acquired Mach send right.
    fn from_raw(port: mach_port_t) -> Result<Self> {
        if port == MACH_PORT_NULL {
            bail!("received MACH_PORT_NULL send right");
        }
        Ok(Self(port))
    }

    fn raw(&self) -> mach_port_t {
        self.0
    }

    /// Transfers ownership out (e.g., after `MACH_MSG_TYPE_MOVE_SEND` succeeds).
    fn into_raw(self) -> mach_port_t {
        let port = self.0;
        let _ = ManuallyDrop::new(self);
        port
    }
}

impl Drop for OwnedMachSendPort {
    fn drop(&mut self) {
        if self.0 != MACH_PORT_NULL {
            // SAFETY: `self.0` is an owned send right in our task's port namespace.
            unsafe {
                let _ = mach_port_deallocate(mach_task_self(), self.0);
            }
        }
    }
}

/// Safe wrapper around an owned macOS `IOSurfaceRef` allocated with lossless `32BGRA` pixels.
///
/// In-process CPU pixel locks are serialized through an [`RwLock`] so cloned handles across
/// threads can never alias `&mut [u8]` slices (since macOS `IOSurfaceLock` is recursive within a
/// single process).
#[derive(Clone, Debug)]
pub struct SharedIosurface {
    inner: CFRetained<IOSurfaceRef>,
    cpu_lock: Arc<RwLock<()>>,
}

// SAFETY: `IOSurfaceRef` is a thread-safe CoreFoundation object backed by kernel-managed shared memory;
// CPU access is synchronized through `IOSurfaceLock`/`IOSurfaceUnlock`.
unsafe impl Send for SharedIosurface {}
unsafe impl Sync for SharedIosurface {}

impl SharedIosurface {
    /// Allocates a new `32BGRA` `IOSurface` with 16-byte aligned row stride.
    pub fn new_bgra(width: u32, height: u32) -> Result<Self> {
        let width = width.max(1) as usize;
        let height = height.max(1) as usize;
        let bytes_per_element: usize = 4;
        let bytes_per_row = (width * bytes_per_element).next_multiple_of(16);
        let alloc_size = bytes_per_row
            .checked_mul(height)
            .ok_or_else(|| anyhow!("IOSurface allocation size overflow"))?;

        let n_width = CFNumber::new_isize(width as isize);
        let n_height = CFNumber::new_isize(height as isize);
        let n_bpe = CFNumber::new_isize(bytes_per_element as isize);
        let n_bpr = CFNumber::new_isize(bytes_per_row as isize);
        let n_alloc = CFNumber::new_isize(alloc_size as isize);
        let n_fmt = CFNumber::new_i32(PIXEL_FORMAT_32BGRA as i32);

        // SAFETY: All `kIOSurface*` keys are valid static `CFString` references and all values are
        // retained `CFNumber` objects live for the duration of `CFDictionary::from_slices`.
        let surface = unsafe {
            let keys: [&CFString; 6] = [
                kIOSurfaceWidth,
                kIOSurfaceHeight,
                kIOSurfaceBytesPerElement,
                kIOSurfaceBytesPerRow,
                kIOSurfaceAllocSize,
                kIOSurfacePixelFormat,
            ];
            let values: [&CFType; 6] = [
                n_width.as_ref(),
                n_height.as_ref(),
                n_bpe.as_ref(),
                n_bpr.as_ref(),
                n_alloc.as_ref(),
                n_fmt.as_ref(),
            ];
            let dict = CFDictionary::<CFString, CFType>::from_slices(&keys, &values);
            IOSurfaceRef::new(dict.as_opaque())
        }
        .ok_or_else(|| anyhow!("IOSurfaceCreate returned null for {width}x{height}"))?;

        Ok(Self {
            inner: surface,
            cpu_lock: Arc::new(RwLock::new(())),
        })
    }

    /// Wraps an existing retained `IOSurfaceRef` (for example from `surfman`'s `native_surface`)
    /// in a zero-copy [`SharedIosurface`] handle.
    #[must_use]
    pub fn from_cf_retained(inner: CFRetained<IOSurfaceRef>) -> Self {
        Self {
            inner,
            cpu_lock: Arc::new(RwLock::new(())),
        }
    }

    /// Returns the underlying `CFRetained<IOSurfaceRef>`.
    #[must_use]
    pub fn as_ref_cf(&self) -> &IOSurfaceRef {
        &self.inner
    }

    /// Returns a raw `*mut c_void` pointer to the underlying `IOSurfaceRef` for `CALayer.setContents`.
    #[must_use]
    pub fn as_raw_ptr(&self) -> *mut c_void {
        CFRetained::as_ptr(&self.inner).as_ptr().cast()
    }

    #[must_use]
    pub fn width(&self) -> usize {
        self.inner.width()
    }

    #[must_use]
    pub fn height(&self) -> usize {
        self.inner.height()
    }

    #[must_use]
    pub fn bytes_per_row(&self) -> usize {
        self.inner.bytes_per_row()
    }

    #[must_use]
    pub fn pixel_format(&self) -> u32 {
        self.inner.pixel_format()
    }

    #[must_use]
    pub fn seed(&self) -> u32 {
        self.inner.seed()
    }

    /// Returns `true` when WindowServer or another process currently holds this `IOSurface` in use.
    #[must_use]
    pub fn is_in_use(&self) -> bool {
        self.inner.is_in_use()
    }

    /// Locks the `IOSurface` for exclusive CPU writes and invokes `f(pixels, bytes_per_row)`.
    /// Holds an in-process write lock and always unlocks on return or panic via an RAII guard.
    pub fn with_locked_pixels_mut<R>(
        &self,
        f: impl FnOnce(&mut [u8], usize) -> R,
    ) -> Result<R> {
        let _cpu_guard = self
            .cpu_lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        struct UnlockGuard<'a>(&'a IOSurfaceRef);
        impl Drop for UnlockGuard<'_> {
            fn drop(&mut self) {
                let mut seed: u32 = 0;
                // SAFETY: Paired with the successful `lock` call below.
                unsafe {
                    let _ = self.0.unlock(IOSurfaceLockOptions::empty(), &mut seed);
                }
            }
        }

        let mut seed: u32 = 0;
        // SAFETY: `self.inner` is a valid retained `IOSurfaceRef`; `seed` is a valid out pointer.
        let kr = unsafe { self.inner.lock(IOSurfaceLockOptions::empty(), &mut seed) };
        if kr != KERN_SUCCESS {
            bail!("IOSurfaceLock(rw) failed with kern_return={kr}");
        }
        let _guard = UnlockGuard(&self.inner);

        let stride = self.inner.bytes_per_row();
        let height = self.inner.height();
        let len = stride.saturating_mul(height);
        let base = self.inner.base_address().as_ptr().cast::<u8>();
        // SAFETY: Exclusive in-process write lock + `IOSurfaceLock` are held; `len <= alloc_size()`.
        let slice = unsafe { slice::from_raw_parts_mut(base, len) };
        Ok(f(slice, stride))
    }

    /// Locks the `IOSurface` read-only and invokes `f(pixels, bytes_per_row)`.
    pub fn with_locked_pixels<R>(&self, f: impl FnOnce(&[u8], usize) -> R) -> Result<R> {
        let _cpu_guard = self
            .cpu_lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        struct UnlockGuard<'a>(&'a IOSurfaceRef);
        impl Drop for UnlockGuard<'_> {
            fn drop(&mut self) {
                let mut seed: u32 = 0;
                // SAFETY: Paired with the successful read-only `lock` call below.
                unsafe {
                    let _ = self.0.unlock(IOSurfaceLockOptions::ReadOnly, &mut seed);
                }
            }
        }

        let mut seed: u32 = 0;
        // SAFETY: `self.inner` is a valid retained `IOSurfaceRef`.
        let kr = unsafe { self.inner.lock(IOSurfaceLockOptions::ReadOnly, &mut seed) };
        if kr != KERN_SUCCESS {
            bail!("IOSurfaceLock(ro) failed with kern_return={kr}");
        }
        let _guard = UnlockGuard(&self.inner);

        let stride = self.inner.bytes_per_row();
        let height = self.inner.height();
        let len = stride.saturating_mul(height);
        let base = self.inner.base_address().as_ptr().cast::<u8>();
        // SAFETY: In-process read lock + read-only `IOSurfaceLock` exclude concurrent mutable borrows.
        let slice = unsafe { slice::from_raw_parts(base, len) };
        Ok(f(slice, stride))
    }
}

/// Inline POD payload carried alongside the `IOSurface` Mach port descriptor in a single `mach_msg`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct FramePayload {
    tab_id_bytes: [u8; 16],
    frame_id: u64,
    physical_width: u32,
    physical_height: u32,
    scale_factor_bits: u32,
    bg_r: u8,
    bg_g: u8,
    bg_b: u8,
    bg_a: u8,
    y_flipped: u8,
    compositing_path: u8,
    _reserved: [u8; 6],
}

impl FramePayload {
    fn from_meta(meta: RenderedFrameMeta) -> Self {
        Self {
            tab_id_bytes: *meta.tab_id.as_bytes(),
            frame_id: meta.frame_id,
            physical_width: meta.physical_width,
            physical_height: meta.physical_height,
            scale_factor_bits: meta.scale_factor.to_bits(),
            bg_r: meta.background.r,
            bg_g: meta.background.g,
            bg_b: meta.background.b,
            bg_a: meta.background.a,
            y_flipped: u8::from(meta.y_flipped),
            compositing_path: meta.compositing_path.to_u8(),
            _reserved: [0; 6],
        }
    }

    fn to_meta(self) -> RenderedFrameMeta {
        RenderedFrameMeta {
            tab_id: TabId::from_bytes(self.tab_id_bytes),
            frame_id: self.frame_id,
            physical_width: self.physical_width,
            physical_height: self.physical_height,
            scale_factor: f32::from_bits(self.scale_factor_bits),
            background: RgbaColor::new(self.bg_r, self.bg_g, self.bg_b, self.bg_a),
            y_flipped: self.y_flipped != 0,
            compositing_path: CompositingPath::from_u8(self.compositing_path),
        }
    }
}

#[repr(C)]
struct SurfaceSendMessage {
    header: mach_msg_header_t,
    body: mach_msg_body_t,
    surface_port: mach_msg_port_descriptor_t,
    payload: FramePayload,
}

#[repr(C)]
struct SurfaceRecvMessage {
    header: mach_msg_header_t,
    body: mach_msg_body_t,
    surface_port: mach_msg_port_descriptor_t,
    payload: FramePayload,
    trailer: mach_msg_trailer_t,
}

/// A received zero-copy `IOSurface` paired atomically with its frame metadata.
#[derive(Clone, Debug)]
pub struct ReceivedSurfaceFrame {
    pub meta: RenderedFrameMeta,
    pub surface: SharedIosurface,
}

/// Shell-side Mach receive port registered in the per-user Mach bootstrap namespace.
pub struct MachSurfaceReceiver {
    receive_port: mach_port_t,
    service_name: String,
    _registered_send_right: OwnedMachSendPort,
}

// SAFETY: `receive_port` is an OS kernel port handle owned exclusively by this receiver.
unsafe impl Send for MachSurfaceReceiver {}

impl MachSurfaceReceiver {
    /// Allocates a Mach receive port and registers it under a unique unguessable bootstrap name.
    pub fn bind() -> Result<Self> {
        let mut receive_port: mach_port_t = MACH_PORT_NULL;
        // SAFETY: Allocates a fresh receive right in our task's port space.
        let kr = unsafe { mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut receive_port) };
        if kr != KERN_SUCCESS {
            bail!("mach_port_allocate(RECEIVE) failed: kern_return={kr}");
        }

        // Insert a send right so we can register it in the bootstrap namespace.
        // SAFETY: `receive_port` is a valid receive right allocated above.
        let kr = unsafe {
            mach_port_insert_right(
                mach_task_self(),
                receive_port,
                receive_port,
                MACH_MSG_TYPE_MAKE_SEND,
            )
        };
        if kr != KERN_SUCCESS {
            unsafe {
                let _ = mach_port_mod_refs(mach_task_self(), receive_port, MACH_PORT_RIGHT_RECEIVE, -1);
            }
            bail!("mach_port_insert_right(MAKE_SEND) failed: kern_return={kr}");
        }
        let send_right = OwnedMachSendPort::from_raw(receive_port)?;

        let bootstrap_port = get_bootstrap_port()?;
        let service_name = format!("com.rust-browser.surface.{}.{}", std::process::id(), Uuid::new_v4());
        let c_name = CString::new(service_name.as_str()).context("invalid bootstrap name")?;

        // SAFETY: Registers `send_right` under `service_name` in the user's session bootstrap server.
        // `bootstrap_port` is an `OwnedMachSendPort` and is automatically deallocated on drop.
        let kr = unsafe {
            bootstrap_register2(bootstrap_port.raw(), c_name.as_ptr(), send_right.raw(), 0)
        };
        if kr != BOOTSTRAP_SUCCESS {
            unsafe {
                let _ = mach_port_mod_refs(mach_task_self(), receive_port, MACH_PORT_RIGHT_RECEIVE, -1);
            }
            bail!("bootstrap_register2('{service_name}') failed: kern_return={kr}");
        }

        Ok(Self {
            receive_port,
            service_name,
            _registered_send_right: send_right,
        })
    }

    /// Returns the bootstrap name to pass to `engine-host --surface-server <name>`.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Receives the next zero-copy `IOSurface` frame, returning `Ok(None)` on timeout.
    pub fn recv_timeout(&self, timeout: Option<Duration>) -> Result<Option<ReceivedSurfaceFrame>> {
        // SAFETY: All-zero initialization is valid for plain C Mach message structs before `mach_msg`.
        let mut msg: SurfaceRecvMessage = unsafe { mem::zeroed() };
        let (options, timeout_ms) = match timeout {
            Some(dur) => (MACH_RCV_MSG | MACH_RCV_TIMEOUT, dur.as_millis().min(u32::MAX as u128) as u32),
            None => (MACH_RCV_MSG, MACH_MSG_TIMEOUT_NONE),
        };

        // SAFETY: `msg` has room for `SurfaceRecvMessage` including `mach_msg_trailer_t`, and
        // `self.receive_port` is a valid owned receive right.
        let kr = unsafe {
            mach_msg(
                &raw mut msg.header,
                options,
                0,
                mem::size_of::<SurfaceRecvMessage>() as mach_msg_size_t,
                self.receive_port,
                timeout_ms,
                MACH_PORT_NULL,
            )
        };

        if kr == MACH_RCV_TIMED_OUT {
            return Ok(None);
        }
        if kr != MACH_MSG_SUCCESS {
            bail!("mach_msg(RCV) failed: kern_return={kr:#x}");
        }

        let is_complex = (msg.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0;
        let expected_size = mem::size_of::<SurfaceSendMessage>();
        if !is_complex
            || (msg.header.msgh_size as usize) < expected_size
            || msg.header.msgh_id != SURFACE_FRAME_MSG_ID
            || msg.body.msgh_descriptor_count != 1
            || msg.surface_port.type_ != MACH_MSG_PORT_DESCRIPTOR as u8
        {
            // SAFETY: Destroys any kernel rights attached to the unexpected/malformed Mach message
            // so we never leak port rights on error paths.
            unsafe {
                mach_msg_destroy(&raw mut msg.header);
            }
            bail!(
                "unexpected Mach surface message (complex={is_complex}, size={}, expected>={expected_size}, id={:#x}, descriptors={})",
                msg.header.msgh_size,
                msg.header.msgh_id,
                if is_complex {
                    msg.body.msgh_descriptor_count
                } else {
                    0
                }
            );
        }

        // Immediately wrap the received send right so it is guaranteed deallocated even on error.
        let received_port = OwnedMachSendPort::from_raw(msg.surface_port.name)?;
        let surface = IOSurfaceRef::lookup_from_mach_port(received_port.raw())
            .ok_or_else(|| anyhow!("IOSurfaceLookupFromMachPort returned null"))?;

        // `received_port` drops here, releasing our Mach send right while `CFRetained<IOSurfaceRef>`
        // keeps the underlying kernel IOSurface object alive!
        drop(received_port);

        Ok(Some(ReceivedSurfaceFrame {
            meta: msg.payload.to_meta(),
            surface: SharedIosurface {
                inner: surface,
                cpu_lock: Arc::new(RwLock::new(())),
            },
        }))
    }
}

impl Drop for MachSurfaceReceiver {
    fn drop(&mut self) {
        if let Ok(bootstrap_port) = get_bootstrap_port()
            && let Ok(c_name) = CString::new(self.service_name.as_str())
        {
            // SAFETY: Unregisters the bootstrap name by binding `MACH_PORT_NULL`.
            // `bootstrap_port` drops immediately after, deallocating the send right.
            unsafe {
                let _ = bootstrap_register2(
                    bootstrap_port.raw(),
                    c_name.as_ptr(),
                    MACH_PORT_NULL,
                    0,
                );
            }
        }
        if self.receive_port != MACH_PORT_NULL {
            // SAFETY: Releases the receive right allocated in `bind`.
            unsafe {
                let _ = mach_port_mod_refs(
                    mach_task_self(),
                    self.receive_port,
                    MACH_PORT_RIGHT_RECEIVE,
                    -1,
                );
            }
        }
    }
}

/// Engine-side sender connected to `browser-shell`'s [`MachSurfaceReceiver`].
pub struct MachSurfaceSender {
    remote_port: OwnedMachSendPort,
}

// SAFETY: `remote_port` is an owned Mach send right handle.
unsafe impl Send for MachSurfaceSender {}

impl MachSurfaceSender {
    /// Looks up the shell's Mach surface port by bootstrap service name.
    pub fn connect(service_name: &str) -> Result<Self> {
        let bootstrap_port = get_bootstrap_port()?;
        let c_name = CString::new(service_name).context("invalid service name")?;
        let mut remote_port: mach_port_t = MACH_PORT_NULL;

        // SAFETY: Looks up the registered send right in the user's bootstrap namespace.
        // `bootstrap_port` drops immediately after, deallocating the send right.
        let kr = unsafe { bootstrap_look_up(bootstrap_port.raw(), c_name.as_ptr(), &mut remote_port) };
        if kr != BOOTSTRAP_SUCCESS {
            bail!("bootstrap_look_up('{service_name}') failed: kern_return={kr}");
        }

        Ok(Self {
            remote_port: OwnedMachSendPort::from_raw(remote_port)?,
        })
    }

    /// Atomically transfers a zero-copy `IOSurface` Mach port + [`RenderedFrameMeta`] to
    /// `browser-shell` with a bounded send timeout ([`DEFAULT_MACH_SEND_TIMEOUT`]).
    ///
    /// Returns [`SendSurfaceOutcome::TimedOut`] instead of blocking indefinitely if the remote
    /// Mach receive queue (`MACH_PORT_QLIMIT_DEFAULT = 5`) is full, preventing AB/BA deadlocks.
    pub fn send_surface(
        &self,
        meta: RenderedFrameMeta,
        surface: &SharedIosurface,
    ) -> Result<SendSurfaceOutcome> {
        self.send_surface_with_timeout(meta, surface, DEFAULT_MACH_SEND_TIMEOUT)
    }

    /// Atomically transfers a zero-copy `IOSurface` Mach port + [`RenderedFrameMeta`] with an
    /// explicit Mach send timeout.
    pub fn send_surface_with_timeout(
        &self,
        meta: RenderedFrameMeta,
        surface: &SharedIosurface,
        timeout: Duration,
    ) -> Result<SendSurfaceOutcome> {
        let raw_surface_port = surface.as_ref_cf().create_mach_port();
        let owned_surface_port = OwnedMachSendPort::from_raw(raw_surface_port)
            .context("IOSurfaceCreateMachPort returned MACH_PORT_NULL")?;

        let mut msg = SurfaceSendMessage {
            header: mach_msg_header_t {
                msgh_bits: MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND_RAW, 0) | MACH_MSGH_BITS_COMPLEX,
                msgh_size: mem::size_of::<SurfaceSendMessage>() as mach_msg_size_t,
                msgh_remote_port: self.remote_port.raw(),
                msgh_local_port: MACH_PORT_NULL,
                msgh_voucher_port: MACH_PORT_NULL,
                msgh_id: SURFACE_FRAME_MSG_ID,
            },
            body: mach_msg_body_t {
                msgh_descriptor_count: 1,
            },
            surface_port: mach_msg_port_descriptor_t::new(
                owned_surface_port.raw(),
                MACH_MSG_TYPE_MOVE_SEND,
            ),
            payload: FramePayload::from_meta(meta),
        };

        let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);

        // SAFETY: `msg` is properly laid out `#[repr(C)]` with 1 port descriptor whose send right
        // (`owned_surface_port`) is moved into the kernel ONLY if `mach_msg` returns `MACH_MSG_SUCCESS`.
        // On `MACH_SEND_TIMED_OUT` (or any other error), the kernel did not consume the send right
        // and `owned_surface_port` drops cleanly, calling `mach_port_deallocate`.
        let kr = unsafe {
            mach_msg(
                &raw mut msg.header,
                MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                mem::size_of::<SurfaceSendMessage>() as mach_msg_size_t,
                0,
                MACH_PORT_NULL,
                timeout_ms,
                MACH_PORT_NULL,
            )
        };

        if kr == MACH_SEND_TIMED_OUT {
            // `owned_surface_port` drops here and deallocates the unsent Mach port cleanly!
            return Ok(SendSurfaceOutcome::TimedOut);
        }

        if kr != MACH_MSG_SUCCESS {
            // `owned_surface_port` drops here and deallocates the unsent Mach port cleanly!
            bail!("mach_msg(SEND) failed: kern_return={kr:#x}");
        }

        // Kernel took ownership of the send right via `MACH_MSG_TYPE_MOVE_SEND`.
        let _ = owned_surface_port.into_raw();
        Ok(SendSurfaceOutcome::Sent)
    }
}

const MACH_MSG_TYPE_COPY_SEND_RAW: u32 = mach2::message::MACH_MSG_TYPE_COPY_SEND;

fn get_bootstrap_port() -> Result<OwnedMachSendPort> {
    let mut bootstrap_port: mach_port_t = MACH_PORT_NULL;
    // SAFETY: Queries the current task's bootstrap special port (increments send-right refcount,
    // which is balanced by `OwnedMachSendPort::drop`).
    let kr = unsafe { task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &mut bootstrap_port) };
    if kr != KERN_SUCCESS || bootstrap_port == MACH_PORT_NULL {
        bail!("task_get_special_port(TASK_BOOTSTRAP_PORT) failed: kern_return={kr}");
    }
    OwnedMachSendPort::from_raw(bootstrap_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iosurface_mach_port_zero_copy_roundtrip() {
        let receiver = MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver");
        let sender = MachSurfaceSender::connect(receiver.service_name()).expect("connect sender");

        let producer = SharedIosurface::new_bgra(64, 32).expect("allocate 32BGRA IOSurface");
        assert_eq!(producer.width(), 64);
        assert_eq!(producer.height(), 32);
        assert_eq!(producer.pixel_format(), PIXEL_FORMAT_32BGRA);

        // Paint a known BGRA sentinel pixel at (0, 0): B=0x11, G=0x22, R=0x33, A=0xFF.
        producer
            .with_locked_pixels_mut(|pixels, _stride| {
                pixels[0] = 0x11;
                pixels[1] = 0x22;
                pixels[2] = 0x33;
                pixels[3] = 0xFF;
            })
            .expect("write pixels");

        let meta = RenderedFrameMeta {
            tab_id: TabId::new(),
            frame_id: 42,
            physical_width: 64,
            physical_height: 32,
            scale_factor: 2.0,
            background: RgbaColor::DARK_BG,
            y_flipped: true,
            compositing_path: CompositingPath::MacOsIosurfaceZeroCopy,
        };
        sender
            .send_surface(meta, &producer)
            .expect("send IOSurface Mach port");

        let received = receiver
            .recv_timeout(Some(Duration::from_secs(2)))
            .expect("recv frame")
            .expect("frame present");

        assert_eq!(received.meta, meta);
        assert_eq!(received.meta.tab_id, meta.tab_id);
        assert!(received.meta.y_flipped);
        assert_eq!(
            received.meta.compositing_path,
            CompositingPath::MacOsIosurfaceZeroCopy
        );
        assert_eq!(received.surface.width(), 64);
        assert_eq!(received.surface.height(), 32);
        assert_eq!(received.surface.pixel_format(), PIXEL_FORMAT_32BGRA);

        received
            .surface
            .with_locked_pixels(|pixels, _stride| {
                assert_eq!(&pixels[0..4], &[0x11, 0x22, 0x33, 0xFF]);
            })
            .expect("read received pixels");

        // Prove true ZERO-COPY shared memory: mutate producer pixel (0, 0) and verify consumer sees it!
        producer
            .with_locked_pixels_mut(|pixels, _stride| {
                pixels[0] = 0xAA;
                pixels[1] = 0xBB;
                pixels[2] = 0xCC;
                pixels[3] = 0xFF;
            })
            .expect("mutate producer pixel");

        received
            .surface
            .with_locked_pixels(|pixels, _stride| {
                assert_eq!(&pixels[0..4], &[0xAA, 0xBB, 0xCC, 0xFF]);
            })
            .expect("read zero-copy updated pixel");

        // Also verify `SharedIosurface::from_cf_retained` wraps an existing retained IOSurface zero-copy.
        use objc2_core_foundation::Type as _;
        let retained_ptr = producer.as_ref_cf().retain();
        let wrapped = SharedIosurface::from_cf_retained(retained_ptr);
        wrapped
            .with_locked_pixels(|pixels, _stride| {
                assert_eq!(&pixels[0..4], &[0xAA, 0xBB, 0xCC, 0xFF]);
            })
            .expect("read via from_cf_retained");
    }

    #[test]
    fn send_surface_times_out_cleanly_when_mach_queue_is_full() {
        let receiver = MachSurfaceReceiver::bind().expect("bind MachSurfaceReceiver");
        let sender = MachSurfaceSender::connect(receiver.service_name()).expect("connect sender");
        let producer = SharedIosurface::new_bgra(16, 16).expect("allocate IOSurface");

        let meta = RenderedFrameMeta {
            tab_id: TabId::new(),
            frame_id: 1,
            physical_width: 16,
            physical_height: 16,
            scale_factor: 1.0,
            background: RgbaColor::DARK_BG,
            y_flipped: true,
            compositing_path: CompositingPath::MacOsIosurfaceZeroCopy,
        };

        // Fill macOS default Mach port queue (MACH_PORT_QLIMIT_DEFAULT = 5) without draining;
        // subsequent send must return `TimedOut` cleanly instead of deadlocking forever.
        let mut saw_timeout = false;
        for seq in 1..=16u64 {
            let mut m = meta;
            m.frame_id = seq;
            match sender
                .send_surface_with_timeout(m, &producer, Duration::from_millis(10))
                .expect("bounded send_surface_with_timeout")
            {
                SendSurfaceOutcome::Sent => {}
                SendSurfaceOutcome::TimedOut => {
                    saw_timeout = true;
                    break;
                }
            }
        }
        assert!(
            saw_timeout,
            "expected Mach queue saturation to return SendSurfaceOutcome::TimedOut"
        );

        // Drain queued frames and confirm subsequent send succeeds again.
        while receiver
            .recv_timeout(Some(Duration::from_millis(5)))
            .expect("drain queued frame")
            .is_some()
        {}

        assert_eq!(
            sender
                .send_surface_with_timeout(meta, &producer, Duration::from_millis(25))
                .expect("send after drain"),
            SendSurfaceOutcome::Sent
        );
    }
}
