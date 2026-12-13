//! Compositing path telemetry and zero-copy frame health contracts.

use serde::{Deserialize, Serialize};

/// Active frame presentation path used by an engine backend.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompositingPath {
    /// Zero-copy `IOSurface` transferred via Mach port to `CALayer`.
    MacOsIosurfaceZeroCopy = 0,
    /// Zero-copy `DMA-BUF` transferred via `SCM_RIGHTS` on Linux Wayland.
    LinuxDmaBufZeroCopy = 1,
    /// Headless / non-Mach IPC frame metadata fallback for tests and CI.
    #[default]
    HeadlessTest = 2,
    /// Unaccelerated CPU pixel readback fallback (must remain unused in macOS production rendering).
    CpuReadbackFallback = 3,
}

impl CompositingPath {
    /// Encodes the compositing path into a wire byte for `FramePayload`.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a wire byte into [`CompositingPath`], mapping unknown values safely to
    /// [`CompositingPath::CpuReadbackFallback`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::MacOsIosurfaceZeroCopy,
            1 => Self::LinuxDmaBufZeroCopy,
            2 => Self::HeadlessTest,
            _ => Self::CpuReadbackFallback,
        }
    }

    /// Returns `true` when this path uses zero-copy GPU surface sharing.
    #[must_use]
    pub const fn is_zero_copy(self) -> bool {
        matches!(
            self,
            Self::MacOsIosurfaceZeroCopy | Self::LinuxDmaBufZeroCopy
        )
    }
}

/// Cumulative runtime compositing and zero-copy verification counters per tab/engine.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositingStats {
    pub frames_presented: u64,
    pub zero_copy_frames: u64,
    pub cpu_readback_count: u64,
    pub avg_present_us: u64,
    pub active_path: CompositingPath,
}

/// Triple-buffered swapchain and display-link frame pacing metrics emitted per tab/engine.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramePacingMetrics {
    pub dropped_busy_frames: u64,
    pub triple_buffer_rotations: u64,
    pub avg_frame_interval_us: u64,
    pub p95_frame_interval_us: u64,
}
