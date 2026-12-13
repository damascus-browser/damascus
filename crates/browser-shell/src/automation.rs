//! CLI parsing, `--smoke-test` verification, and `--capture-scenario` autonomous UI driver.

use crate::engine_process::EngineSelection;
use anyhow::{Context, Result, bail};
use browser_core::{BoundingBox, TabGroupColor, ThemeMode};
use privacy_broker::PrivacyTier;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

/// Parsed CLI options for `browser-shell`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellCliOptions {
    pub engine: Option<EngineSelection>,
    pub initial_url: Option<String>,
    pub capture_scenario: Option<PathBuf>,
    pub bench_json: Option<PathBuf>,
    pub profile_dir: Option<PathBuf>,
    pub downloads_dir: Option<PathBuf>,
    pub no_restore: bool,
    pub no_sandbox: bool,
    pub mute_audio: bool,
    pub smoke_test: bool,
    pub safe_mode: bool,
    pub window_size: Option<(u32, u32)>,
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
                "--bench-json" => {
                    let raw = iter.next().context("missing value for --bench-json")?;
                    out.bench_json = Some(PathBuf::from(raw));
                }
                "--profile-dir" => {
                    let raw = iter.next().context("missing value for --profile-dir")?;
                    out.profile_dir = Some(PathBuf::from(raw));
                }
                "--downloads-dir" => {
                    let raw = iter.next().context("missing value for --downloads-dir")?;
                    out.downloads_dir = Some(PathBuf::from(raw));
                }
                "--no-restore" => {
                    out.no_restore = true;
                }
                "--no-sandbox" => {
                    out.no_sandbox = true;
                }
                "--mute-audio" => {
                    out.mute_audio = true;
                }
                "--smoke-test" => {
                    out.smoke_test = true;
                }
                "--safe-mode" => {
                    out.safe_mode = true;
                }
                "--window-size" => {
                    let raw = iter.next().context("missing WxH value for --window-size")?;
                    let (w_str, h_str) = raw
                        .split_once('x')
                        .or_else(|| raw.split_once('X'))
                        .with_context(|| format!("invalid --window-size '{raw}'; expected WxH"))?;
                    let w: u32 = w_str.parse().context("invalid window width")?;
                    let h: u32 = h_str.parse().context("invalid window height")?;
                    if w < 320 || h < 240 {
                        bail!("--window-size must be at least 320x240, got {w}x{h}");
                    }
                    out.window_size = Some((w, h));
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

    /// Returns `true` when crash-safe session auto-restore should run on startup.
    #[must_use]
    pub fn should_auto_restore(&self) -> bool {
        !self.smoke_test
            && self.capture_scenario.is_none()
            && self.initial_url.is_none()
            && !self.no_restore
            && self.bench_json.is_none()
    }
}

/// Per-navigation load latency telemetry recorded for `--bench-json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NavTimingEntry {
    pub url: String,
    pub nav_start_to_complete_ms: u64,
}

/// Percentile summary (in microseconds) for interactive input-to-paint latency.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputLatencySummary {
    #[serde(default)]
    pub p50_us: u64,
    #[serde(default)]
    pub p95_us: u64,
    #[serde(default)]
    pub p99_us: u64,
}

/// Machine-readable performance telemetry emitted to `--bench-json <path>`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BenchTelemetryReport {
    pub engine: String,
    pub startup_to_first_frame_ms: u64,
    pub nav_start_to_complete_ms: u64,
    pub navigations: Vec<NavTimingEntry>,
    pub avg_fps: f64,
    pub p95_frame_ms: f64,
    pub total_frames: u64,
    pub zero_copy_frames: u64,
    pub dropped_busy_frames: u64,
    pub cpu_readback_count: u64,
    #[serde(default)]
    pub fcp_ms: Option<f64>,
    #[serde(default)]
    pub lcp_ms: Option<f64>,
    #[serde(default)]
    pub memory_rss_bytes: Option<u64>,
    #[serde(default)]
    pub input_latencies_us: InputLatencySummary,
    #[serde(default)]
    pub speedometer_score: Option<f64>,
    #[serde(default)]
    pub motionmark_score: Option<f64>,
}

impl BenchTelemetryReport {
    /// Writes this benchmark report atomically as pretty JSON.
    pub fn write_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &json)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Computes the 95th-percentile frame interval in milliseconds from microsecond samples.
#[must_use]
pub fn compute_p95_frame_ms(intervals_us: &[u64]) -> f64 {
    if intervals_us.is_empty() {
        return 0.0;
    }
    let mut sorted = intervals_us.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    (sorted[clamped] as f64) / 1000.0
}

/// Computes `p50`/`p95`/`p99` input-to-paint latency summary in microseconds.
#[must_use]
#[allow(dead_code)] // M4 helper ready for M5 main.rs telemetry wiring
pub fn compute_input_latency_summary(samples_us: &[u64]) -> InputLatencySummary {
    if samples_us.is_empty() {
        return InputLatencySummary::default();
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let pick = |pct: f64| -> u64 {
        let idx = ((sorted.len() as f64) * pct).ceil() as usize;
        let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
        sorted[clamped]
    };
    InputLatencySummary {
        p50_us: pick(0.50),
        p95_us: pick(0.95),
        p99_us: pick(0.99),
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
    SetTheme {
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
    Scroll {
        delta_x: f32,
        delta_y: f32,
        #[serde(default = "default_pointer_x")]
        x: f32,
        #[serde(default = "default_pointer_y")]
        y: f32,
    },
    Click {
        x: f32,
        y: f32,
    },
    TypeText {
        text: String,
        #[serde(default)]
        submit_enter: bool,
    },
    KeyPress {
        key: String,
        #[serde(default)]
        platform: bool,
        #[serde(default)]
        shift: bool,
    },
    FindInPage {
        text: String,
        #[serde(default)]
        case_sensitive: bool,
        #[serde(default = "default_true")]
        forward: bool,
    },
    ToggleFindBar {
        open: bool,
    },
    SetZoom {
        zoom_factor: f32,
    },
    GoBack,
    GoForward,
    OpenOmniboxDropdown {
        #[serde(default)]
        query: String,
    },
    OpenDownloads {
        open: bool,
    },
    ToggleBookmark,
    SetBookmarksBar {
        open: bool,
    },
    SetHistoryPanel {
        open: bool,
    },
    OpenContainerTab {
        container: String,
        url: String,
    },
    TriggerDownload {
        url: String,
        #[serde(default)]
        filename: Option<String>,
    },
    ShowContextMenu {
        #[serde(default = "default_ctx_x")]
        x: i32,
        #[serde(default = "default_ctx_y")]
        y: i32,
        #[serde(default)]
        link_url: Option<String>,
        #[serde(default)]
        selection_text: Option<String>,
    },
    SimulateLinkHover {
        #[serde(default)]
        url: Option<String>,
    },
    MuteTab {
        #[serde(default = "default_true")]
        muted: bool,
    },
    SaveSession,
    ShowAutofillDemo {
        origin: String,
        field_rect: BoundingBox,
    },
    SetForgeOverlay {
        open: bool,
        #[serde(default)]
        preview: bool,
    },
    SetUserscriptOverlay {
        open: bool,
        #[serde(default)]
        preview: bool,
    },
    SetDevtoolsOpen {
        open: bool,
    },
    CaptureWindow {
        path: PathBuf,
    },
    Quit,
}

const fn default_wait_timeout_ms() -> u64 {
    10_000
}

const fn default_pointer_x() -> f32 {
    400.0
}

const fn default_pointer_y() -> f32 {
    300.0
}

const fn default_ctx_x() -> i32 {
    360
}

const fn default_ctx_y() -> i32 {
    260
}

const fn default_true() -> bool {
    true
}

/// Extracts the active macOS `NSWindow::windowNumber` on the main thread so `screencapture`
/// can execute off the GPUI UI thread without blocking 120Hz compositing or input dispatch.
#[cfg(target_os = "macos")]
pub fn active_macos_window_number() -> Result<isize> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;

    let mtm = MainThreadMarker::new()
        .ok_or_else(|| anyhow::anyhow!("active_macos_window_number must run on macOS main thread"))?;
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
    Ok(window_number)
}

/// Runs `screencapture -x -o -l <window_number> <path>` off the UI thread, returning `Ok(true)`
/// when a non-empty PNG was written (or `Ok(false)` when Screen Recording TCC blocked capture).
#[cfg(target_os = "macos")]
pub fn run_screencapture_to_png(window_number: isize, path: &Path) -> Result<bool> {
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
        return Ok(true);
    }
    let _ = fs::remove_file(path);
    Ok(false)
}

/// Main-thread fallback capture compositing GPUI chrome over AppKit's `NSView` bitmap when
/// macOS Screen Recording TCC blocks `screencapture`.
#[cfg(target_os = "macos")]
pub fn capture_window_fallback_png(path: &Path, gpui_window: Option<&gpui::Window>) -> Result<()> {
    use objc2::MainThreadMarker;
    #[cfg(any(test, feature = "test-support"))]
    use objc2_app_kit::NSBitmapFormat;
    use objc2_app_kit::{NSApplication, NSBitmapImageFileType};
    use objc2_foundation::{NSDictionary, NSString};

    let mtm = MainThreadMarker::new()
        .ok_or_else(|| anyhow::anyhow!("capture_window_fallback_png must run on macOS main thread"))?;
    let app = NSApplication::sharedApplication(mtm);
    let win = app
        .keyWindow()
        .or_else(|| app.mainWindow())
        .or_else(|| app.windows().iter().next())
        .ok_or_else(|| anyhow::anyhow!("no active NSWindow available for capture"))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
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

    #[cfg(not(any(test, feature = "test-support")))]
    let _ = gpui_window;

    #[cfg(any(test, feature = "test-support"))]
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

/// Captures the active window into a PNG file at `path`, preferring `screencapture` and falling
/// back to in-process AppKit/GPUI compositing when Screen Recording TCC is unavailable.
#[cfg(target_os = "macos")]
pub fn capture_active_window_png(path: &Path, gpui_window: Option<&gpui::Window>) -> Result<()> {
    let window_number = active_macos_window_number()?;
    if run_screencapture_to_png(window_number, path)? {
        return Ok(());
    }
    capture_window_fallback_png(path, gpui_window)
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
            "--bench-json".to_owned(),
            "/tmp/bench.json".to_owned(),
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
        assert_eq!(
            opts.bench_json.as_deref(),
            Some(Path::new("/tmp/bench.json"))
        );
        assert!(opts.smoke_test);
        assert!(!opts.should_auto_restore());

        let restore_opts = ShellCliOptions::parse_from(Vec::<String>::new()).unwrap();
        assert!(restore_opts.should_auto_restore());

        let no_restore_opts = ShellCliOptions::parse_from([
            "--no-restore".to_owned(),
            "--no-sandbox".to_owned(),
            "--mute-audio".to_owned(),
            "--profile-dir".to_owned(),
            "/tmp/prof".to_owned(),
        ])
        .unwrap();
        assert!(!no_restore_opts.should_auto_restore());
        assert!(no_restore_opts.no_sandbox);
        assert!(no_restore_opts.mute_audio);
        assert_eq!(
            no_restore_opts.profile_dir.as_deref(),
            Some(Path::new("/tmp/prof"))
        );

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
                {"action": "set_theme", "mode": "Dark"},
                {"action": "set_privacy_tier", "tier": "paranoid"},
                {"action": "set_shield_popover", "open": true},
                {"action": "show_drm_banner", "url": "https://drm.example/", "key_system": "com.widevine.alpha"},
                {"action": "scroll", "delta_x": 0.0, "delta_y": -120.0},
                {"action": "click", "x": 150.0, "y": 200.0},
                {"action": "type_text", "text": "rust", "submit_enter": true},
                {"action": "find_in_page", "text": "Servo", "case_sensitive": false},
                {"action": "toggle_find_bar", "open": true},
                {"action": "set_zoom", "zoom_factor": 1.25},
                {"action": "go_back"},
                {"action": "go_forward"},
                {"action": "open_omnibox_dropdown", "query": "servo"},
                {"action": "open_downloads", "open": true},
                {"action": "toggle_bookmark"},
                {"action": "set_bookmarks_bar", "open": true},
                {"action": "set_history_panel", "open": true},
                {"action": "open_container_tab", "container": "shopping", "url": "https://shop.example/"},
                {"action": "mute_tab"},
                {"action": "mute_tab", "muted": false},
                {"action": "capture_window", "path": "/tmp/out.png"},
                {"action": "quit"}
            ]
        }"#;
        let parsed: CaptureScenario = serde_json::from_str(json).expect("parse scenario");
        assert_eq!(parsed.steps.len(), 27);

        let p95 = compute_p95_frame_ms(&[8000, 8200, 8500, 16000, 8100]);
        assert!((p95 - 16.0).abs() < 0.01);

        let lat = compute_input_latency_summary(&[1200, 800, 950, 2400, 1100]);
        assert_eq!(lat.p50_us, 1100);
        assert_eq!(lat.p95_us, 2400);
        assert_eq!(lat.p99_us, 2400);

        // Pass 1 `--bench-json` format without Pass 2 fields must deserialize cleanly.
        let legacy_json = r#"{
            "engine": "Servo",
            "startup_to_first_frame_ms": 120,
            "nav_start_to_complete_ms": 32,
            "navigations": [],
            "avg_fps": 120.0,
            "p95_frame_ms": 8.5,
            "total_frames": 240,
            "zero_copy_frames": 240,
            "dropped_busy_frames": 0,
            "cpu_readback_count": 0
        }"#;
        let legacy_report: BenchTelemetryReport =
            serde_json::from_str(legacy_json).expect("deserialize legacy BenchTelemetryReport");
        assert_eq!(legacy_report.fcp_ms, None);
        assert_eq!(legacy_report.lcp_ms, None);
        assert_eq!(legacy_report.memory_rss_bytes, None);
        assert_eq!(
            legacy_report.input_latencies_us,
            InputLatencySummary::default()
        );
        assert_eq!(legacy_report.speedometer_score, None);
        assert_eq!(legacy_report.motionmark_score, None);

        let safe_cli = ShellCliOptions::parse_from([
            "--safe-mode".to_owned(),
            "--mute-audio".to_owned(),
        ])
        .expect("parse --safe-mode");
        assert!(safe_cli.safe_mode);
        assert!(safe_cli.mute_audio);
    }
}
