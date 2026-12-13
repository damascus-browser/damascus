# ADR 0002: GPUI Single-Codebase Shell & Out-of-Process Viewport Compositing

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

We need a high-performance (120Hz), visually polished desktop browser UI for **macOS** and **Linux** (Wayland primary, X11 fallback) maintainable by **1–2 Rust engineers**.

Earlier scoping identified a major blocker against GPU-rendered Rust UI shells: hosting macOS `WKWebView` as a child `NSView` causes z-order "airspace" clipping over GPU-drawn overlays (command palettes, autofill popovers, DevTools drawers, AI Set-of-Mark overlays). With ADR 0001 dropping in-tab `WKWebView` and ADR 0003 dropping Apple Passwords/1Password browser extensions, that blocker is removed—and Servo exports raw GPU surfaces (`IOSurface` on macOS, `DMA-BUF` on Linux).

Additionally, we verified GPUI's late-2026 crate source (`gpui 0.3.0`, `gpui_platform 0.3.0`, `gpui_platform_apple 0.3.0`, `gpui_platform_macos 0.3.0`):
- **Official Crate Only (`gpui 0.3.0` + `gpui_platform 0.3.0`):** Official `gpui` (Apache-2.0, Rust edition 2024) provides native macOS `NSMenu`, blurred transparent titlebars (`NSVisualEffectView` via `WindowBackgroundAppearance::Blurred`), native `NSOpenPanel`/`NSSavePanel`, 120Hz ProMotion, `NSTextInputClient` IME, AccessKit → VoiceOver, and Linux native Wayland, fractional HiDPI (`cosmic-text`), `ashpd` XDG Desktop Portals, `zwp_text_input_v3` IME, and AccessKit → AT-SPI. **Important dependency constraint:** `gpui-component` / `gpui-kit 0.13.0` pin Longbridge's fork (`gpui-pre = "=0.3.16"`), which is incompatible with official `gpui 0.3.0`; we therefore depend strictly on official `gpui` + `gpui_platform`.
- **macOS `paint_surface` vs. `gpui::NativeView` (Source-Verified):** In `gpui_platform_apple-0.3.0/src/metal_renderer.rs`, `Window::paint_surface` strictly enforces `kCVPixelFormatType_420YpCbCr8BiPlanarFullRange` (NV12 `420f`/`420v`) and rejects `32BGRA` surfaces (converting webpage text to 4:2:0 YUV would degrade subpixel text fidelity). However, `gpui_platform_macos 0.3.0` ships a first-class **`gpui::NativeView`** API that **composites a platform `NSView` *beneath* GPUI's transparent Metal content layer**, allowing lossless `32BGRA` `CALayer` presentation with GPUI overlays cleanly above it and **zero patches to `gpui 0.3.0`**.
- **Linux `wgpu` Renderer:** **GPUI replaced `blade-graphics` with `wgpu` on Linux in early 2026**, running Metal on macOS and `wgpu` on Linux (Wayland/X11). Upstream GPUI does not yet ship a turnkey Linux `DMA-BUF` surface API, making Linux zero-copy `DMA-BUF` import our primary Week-1 engineering spike.

## Decision

1. **Adopt official `gpui 0.3.0` + `gpui_platform 0.3.0` as the single-codebase Rust UI shell** (`browser-shell`)—without `gpui-component`/`gpui-kit 0.13.0` (`gpui-pre` fork).
2. **Enforce Out-of-Process Zero-Copy Surface Transfer from Milestone 0:**
   - **macOS (Metal — Lossless `32BGRA` via `gpui::NativeView`, Zero GPUI Patch):** `engine-host` renders to a lossless **`32BGRA` `IOSurface`** → exports a Mach port (`IOSurfaceCreateMachPort`) over IPC to `browser-shell` → imported zero-copy (`IOSurfaceLookupFromMachPort`) and assigned directly to a layer-backed `NSView`'s **`CALayer.setContents(iosurface)`** hosted inside **`gpui::NativeView`** (*beneath* GPUI's transparent Metal content layer, so command palettes, autofill popovers, and Set-of-Mark overlays render cleanly on top).
     - *Mandatory correctness rules:* Properly balance Mach port (`mach_port_deallocate`) and `IOSurface` retention lifetimes, use double-buffering in `engine-host` to prevent 120Hz recycling corruption, and coalesce resize requests once per vsync (preserving the last committed frame + background catch-up strip during live drags).
   - **Linux Wayland (`wgpu` — Staged Spike Gate):** `engine-host` exports `DMA-BUF` FD + DRM format modifiers + `sync_file` fence over Unix socket `SCM_RIGHTS`.
     - **Path A (Target):** Focused `wgpu-hal` Vulkan external-memory import (`VK_KHR_external_memory_fd` + `VK_EXT_image_drm_format_modifier`) sampling Servo's DMA-BUF directly in GPUI's render pass—preserving pure GPUI z-ordering for all popovers and overlays.
     - **Path B (Fallback if Spike 2 hits excessive GPUI coupling):** Synchronized Wayland `wl_subsurface` + `zwp_linux_dmabuf_v1`, routing overlapping chrome popovers through Wayland `xdg_popup`.
     - **Path C (Bring-up / Legacy X11 only):** SHM CPU upload to `gpui::RenderImage`.
3. **Theming & Input Ergonomics:**
   - Live OS Dark/Light auto-detection (`NSAppearance` KVO on macOS; `org.freedesktop.portal.Settings` via `ashpd` on Linux) drives chrome theme independently of web `prefers-color-scheme` (supporting Standard OS-mirror + per-site override, or Paranoid RFP `light` spoofing).
   - Implement macOS two-finger back/forward swipe and elastic overscroll explicitly in our input router; provide a clean CSD/SSD titlebar toggle on Linux for KDE and tiling-WM users.

## Consequences

- **Positive:**
  - One Rust UI codebase across macOS and Linux with Zed/Arc-caliber 120Hz responsiveness and native top menus, vibrancy, file dialogs, IME, and screen-reader integration.
  - **Zero-patch macOS compositing:** `gpui::NativeView` + `CALayer.setContents(iosurface)` delivers lossless 32-bit BGRA / Display P3 at 120Hz while keeping GPUI popovers, autofill sheets, command palettes, and Set-of-Mark overlays cleanly above web content.
- **Negative / Risks:**
  - Chrome looks like a sleek custom app (Zed/Arc) rather than strict OS-native HIG widgets (Safari/GNOME Epiphany); without `gpui-component`, we build a lean set of focused browser chrome primitives directly on official `gpui 0.3.0`.
  - Linux Path A requires maintaining a small `wgpu-hal` Vulkan DMA-BUF import patch against upstream GPUI until upstream supports external Linux textures natively.
  - macOS OS updates occasionally tweak `NSVisualEffectView` / Liquid Glass vibrancy behavior, requiring minor blur-layer tuning.

## Alternatives Considered

- **Dual Thin Native Shells (AppKit/Swift via `objc2`/UniFFI + GTK4/libadwaita):** Highest native HIG fidelity and turnkey Linux `GdkDmabufTexture`, but doubles UI engineering/maintenance effort for a 1–2 person team once `WKWebView` is out of scope.
- **Iced / Slint / Floem / Makepad / egui:** Iced trails GPUI on macOS native integration; Slint has GPLv3/commercial dual-licensing friction; Floem/Xilem are too immature; egui lacks daily-driver browser polish.
- **HTML-in-Servo Chrome (Verso pattern):** Couples browser chrome reliability and security to web-engine rendering and loses native macOS menus/vibrancy polish.
