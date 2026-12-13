//! Linux Wayland `DMA-BUF` (`SCM_RIGHTS`) zero-copy surface transport scaffold (Milestone 0 Spike 2).

use browser_core::RenderedFrameMeta;
use std::os::fd::OwnedFd;

/// Metadata and file descriptors for a Linux `DMA-BUF` exported by `engine-host`.
#[derive(Debug)]
pub struct DmaBufSurfaceFrame {
    pub meta: RenderedFrameMeta,
    pub dmabuf_fd: OwnedFd,
    pub stride: u32,
    pub offset: u32,
    pub drm_fourcc: u32,
    pub drm_modifier: u64,
    pub sync_fd: Option<OwnedFd>,
}
