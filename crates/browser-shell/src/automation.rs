//! CLI parsing, `--smoke-test` verification, and `--capture-scenario` autonomous UI driver.

use crate::engine_process::EngineSelection;
use anyhow::{Context, Result, bail};
use browser_core::{TabGroupColor, ThemeMode};
use privacy_broker::PrivacyTier;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Parsed CLI options for `browser-shell`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellCliOptions {
    pub engine: Option<EngineSelection>,
    pub initial_url: Option<String>,
    pub capture_scenario: Option<PathBuf>,
    pub smoke_test: bool,
}

impl ShellCliOptions {
    /// Parses CLI arguments from an iterator (typically `std::env::args().skip(1)`).
    pub fn parse_from<I>(args: I) -> Result<Self>
    where
        I: IntoIterator<Item = String>,
    {
        let mut out = Self::default();
        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--engine" => {
                    let raw = iter.next().context("missing value for --engine")?;
                    out.engine = Some(EngineSelection::parse(&raw)?);
                }
                "--url" => {
                    let raw = iter.next().context("missing value for --url")?;
                    out.initial_url = Some(raw);
                }
                "--capture-scenario" => {
                    let raw = iter
                        .next()
                        .context("missing value for --capture-scenario")?;
                    out.capture_scenario = Some(PathBuf::from(raw));
                }
                "--smoke-test" => {
                    out.smoke_test = true;
                }
                other => bail!("unknown browser-shell flag: {other}"),
            }
        }
        Ok(out)
    }

    #[must_use]
    pub fn resolve_engine(&self) -> EngineSelection {
        if let Some(sel) = self.engine {
            return sel;
        }
        EngineSelection::from_env_or_cli(None).unwrap_or(EngineSelection::Servo)
    }
}

/// Deterministic UI automation scenario loaded via `--capture-scenario <file.json>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaptureScenario {
    pub steps: Vec<ScenarioStep>,
}

impl CaptureScenario {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("failed to read capture scenario '{}'", path.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse capture scenario '{}'", path.display()))
    }
}

/// Individual scripted action executed by the shell automation driver.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ScenarioStep {
    WaitMs {
        ms: u64,
    },
    WaitForFrames {
        min_frames: u64,
        #[serde(default = "default_wait_timeout_ms")]
        timeout_ms: u64,
    },
    Navigate {
        url: String,
    },
    NewTab {
        url: String,
        #[serde(default)]
        container: Option<String>,
    },
    SwitchTab {
        index: usize,
    },
    CreateGroup {
        title: String,
        color: TabGroupColor,
        tab_indices: Vec<usize>,
    },
    ToggleGroupCollapsed {
        group_index: usize,
    },
    SetThemeMode {
        mode: ThemeMode,
    },
    SetPrivacyTier {
        tier: PrivacyTier,
    },
    SetShieldPopover {
        open: bool,
    },
    SetCommandPalette {
        open: bool,
    },
    ShowDrmBanner {
        url: String,
        key_system: String,
    },
    CaptureWindow {
        path: PathBuf,
    },
    Quit,
}

const fn default_wait_timeout_ms() -> u64 {
    10_000
}

/// Captures the active `browser-shell` macOS window to a PNG file via `screencapture -x -o -l <id>`,
/// falling back to compositing `gpui::Window::render_to_image()` (GPUI's `CAMetalLayer` chrome,
/// tabs, omnibox, and popovers) over AppKit's `NSView::cacheDisplayInRect:toBitmapImageRep:`
/// (traffic lights + `IOSurface` `CALayer` viewport) when Screen Recording TCC is unavailable.
#[cfg(target_os = "macos")]
pub fn capture_active_window_png(path: &Path, gpui_window: Option<&gpui::Window>) -> Result<()> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSBitmapFormat, NSBitmapImageFileType};
    use objc2_foundation::{NSDictionary, NSString};

    let mtm = MainThreadMarker::new()
        .ok_or_else(|| anyhow::anyhow!("capture_active_window_png must run on macOS main thread"))?;
    let app = NSApplication::sharedApplication(mtm);
    let win = app
        .keyWindow()
        .or_else(|| app.mainWindow())
        .or_else(|| app.windows().iter().next())
        .ok_or_else(|| anyhow::anyhow!("no active NSWindow available for capture"))?;
    let window_number = win.windowNumber();
    if window_number <= 0 {
        bail!("invalid NSWindow windowNumber={window_number}");
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let status = Command::new("screencapture")
        .args(["-x", "-o", "-l", &window_number.to_string()])
        .arg(path)
        .status()
        .context("failed to execute macOS screencapture")?;

    if status.success() && path.is_file() {
        return Ok(());
    }

    // Fallback when macOS Screen Recording TCC blocks `screencapture` in automated subshells.
    let target_view = win
        .contentView()
        // SAFETY: `cv` is a live `NSView` owned by `win` on the macOS main thread.
        .and_then(|cv| unsafe { cv.superview() })
        .or_else(|| win.contentView())
        .ok_or_else(|| anyhow::anyhow!("NSWindow has no contentView for fallback capture"))?;
    let bounds = target_view.bounds();
    let rep = target_view
        .bitmapImageRepForCachingDisplayInRect(bounds)
        .ok_or_else(|| anyhow::anyhow!("bitmapImageRepForCachingDisplayInRect returned nil"))?;
    target_view.cacheDisplayInRect_toBitmapImageRep(bounds, &rep);

    if let Some(window) = gpui_window
        && let Ok(gpui_img) = window.render_to_image()
    {
        let appkit_w = rep.pixelsWide().max(0) as usize;
        let appkit_h = rep.pixelsHigh().max(0) as usize;
        let stride = rep.bytesPerRow().max(0) as usize;
        let bpp = rep.bitsPerPixel();
        let spp = rep.samplesPerPixel();
        let fmt = rep.bitmapFormat();
        let data_ptr = rep.bitmapData();

        if !data_ptr.is_null() && bpp == 32 && spp == 4 && stride >= appkit_w * 4 {
            let gpui_w = gpui_img.width() as usize;
            let gpui_h = gpui_img.height() as usize;
            let gpui_raw = gpui_img.as_raw();
            let y_offset = appkit_h.saturating_sub(gpui_h);

            let is_alpha_first = fmt.contains(NSBitmapFormat::AlphaFirst);
            let is_little_endian = fmt.contains(NSBitmapFormat::ThirtyTwoBitLittleEndian);

            // SAFETY: `data_ptr` points to `appkit_h * stride` mutable bytes owned by `rep`.
            let dst = unsafe { std::slice::from_raw_parts_mut(data_ptr, appkit_h * stride) };

            let copy_w = appkit_w.min(gpui_w);
            let copy_h = appkit_h.saturating_sub(y_offset).min(gpui_h);
            for y in 0..copy_h {
                let dst_y = y_offset + y;
                let dst_row = &mut dst[dst_y * stride..dst_y * stride + copy_w * 4];
                let src_row = &gpui_raw[y * gpui_w * 4..(y * gpui_w + copy_w) * 4];
                for x in 0..copy_w {
                    let s_off = x * 4;
                    let d_off = x * 4;
                    let sr = src_row[s_off];
                    let sg = src_row[s_off + 1];
                    let sb = src_row[s_off + 2];
                    let sa = src_row[s_off + 3];
                    if sa == 0 {
                        continue;
                    }

                    let (dr, dg, db, da) = match (is_alpha_first, is_little_endian) {
                        (true, true) => (
                            dst_row[d_off + 2],
                            dst_row[d_off + 1],
                            dst_row[d_off],
                            dst_row[d_off + 3],
                        ),
                        (true, false) => (
                            dst_row[d_off + 1],
                            dst_row[d_off + 2],
                            dst_row[d_off + 3],
                            dst_row[d_off],
                        ),
                        (false, true) => (
                            dst_row[d_off + 3],
                            dst_row[d_off + 2],
                            dst_row[d_off + 1],
                            dst_row[d_off],
                        ),
                        (false, false) => (
                            dst_row[d_off],
                            dst_row[d_off + 1],
                            dst_row[d_off + 2],
                            dst_row[d_off + 3],
                        ),
                    };

                    // Preserve macOS traffic-light buttons painted into `NSThemeFrame` above GPUI.
                    let inv_a = 255u16 - u16::from(sa);
                    let out_r = sr.saturating_add(((u16::from(dr) * inv_a + 127) / 255) as u8);
                    let out_g = sg.saturating_add(((u16::from(dg) * inv_a + 127) / 255) as u8);
                    let out_b = sb.saturating_add(((u16::from(db) * inv_a + 127) / 255) as u8);
                    let out_a = sa.saturating_add(((u16::from(da) * inv_a + 127) / 255) as u8);

                    match (is_alpha_first, is_little_endian) {
                        (true, true) => {
                            dst_row[d_off] = out_b;
                            dst_row[d_off + 1] = out_g;
                            dst_row[d_off + 2] = out_r;
                            dst_row[d_off + 3] = out_a;
                        }
                        (true, false) => {
                            dst_row[d_off] = out_a;
                            dst_row[d_off + 1] = out_r;
                            dst_row[d_off + 2] = out_g;
                            dst_row[d_off + 3] = out_b;
                        }
                        (false, true) => {
                            dst_row[d_off] = out_a;
                            dst_row[d_off + 1] = out_b;
                            dst_row[d_off + 2] = out_g;
                            dst_row[d_off + 3] = out_r;
                        }
                        (false, false) => {
                            dst_row[d_off] = out_r;
                            dst_row[d_off + 1] = out_g;
                            dst_row[d_off + 2] = out_b;
                            dst_row[d_off + 3] = out_a;
                        }
                    }
                }
            }
        }
    }

    let props: objc2::rc::Retained<NSDictionary<NSString, objc2::runtime::AnyObject>> =
        NSDictionary::new();
    let png_data = unsafe {
        rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &props)
    }
    .ok_or_else(|| anyhow::anyhow!("NSBitmapImageRep PNG encoding failed"))?;
    let bytes = unsafe { png_data.as_bytes_unchecked() };
    fs::write(path, bytes).with_context(|| format!("failed to write PNG '{}'", path.display()))?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn capture_active_window_png(path: &Path, _gpui_window: Option<&gpui::Window>) -> Result<()> {
    bail!(
        "window PNG capture to '{}' is only implemented on macOS",
        path.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_options_parse_engine_url_scenario_and_smoke() {
        let opts = ShellCliOptions::parse_from([
            "--engine".to_owned(),
            "test-renderer".to_owned(),
            "--url".to_owned(),
            "http://127.0.0.1:8080/".to_owned(),
            "--capture-scenario".to_owned(),
            "/tmp/scenario.json".to_owned(),
            "--smoke-test".to_owned(),
        ])
        .expect("parse cli options");

        assert_eq!(opts.engine, Some(EngineSelection::TestRenderer));
        assert_eq!(
            opts.initial_url.as_deref(),
            Some("http://127.0.0.1:8080/")
        );
        assert_eq!(
            opts.capture_scenario.as_deref(),
            Some(Path::new("/tmp/scenario.json"))
        );
        assert!(opts.smoke_test);

        assert!(ShellCliOptions::parse_from(["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn scenario_json_deserializes_all_steps() {
        let json = r#"{
            "steps": [
                {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 5000},
                {"action": "new_tab", "url": "https://example.org/", "container": "work"},
                {"action": "create_group", "title": "Docs", "color": "Teal", "tab_indices": [0, 1]},
                {"action": "toggle_group_collapsed", "group_index": 0},
                {"action": "set_theme_mode", "mode": "Light"},
                {"action": "set_privacy_tier", "tier": "paranoid"},
                {"action": "set_shield_popover", "open": true},
                {"action": "show_drm_banner", "url": "https://drm.example/", "key_system": "com.widevine.alpha"},
                {"action": "capture_window", "path": "/tmp/out.png"},
                {"action": "quit"}
            ]
        }"#;
        let parsed: CaptureScenario = serde_json::from_str(json).expect("parse scenario");
        assert_eq!(parsed.steps.len(), 10);
    }
}
