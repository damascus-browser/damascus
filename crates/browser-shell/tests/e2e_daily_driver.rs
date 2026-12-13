//! Black-box E2E acceptance, media/adblock/tab-group verification, and Vision UI screenshot
//! capture tests for `browser-shell`.

use browser_core::{
    CompositingPath, ContainerId, ContainerProfile, ContextMenuActionKind, ContextMenuPayload,
    DownloadItem, DownloadState, DrmDetectionInfo, DrmHandoffTarget, DrmTrigger, EngineKind,
    FindInPageQuery, FindInPageResult, FramePacingMetrics, MediaPlaybackState, PrivacyDecisionKind,
    RenderedFrameMeta, ResourceKind, RgbaColor, SessionSnapshot, TabGroup, TabGroupColor, TabId,
    TabLifecycleState, TabMediaState, TabRecord, clamp_zoom_factor,
};
use browser_ipc::{EngineToShell, PrivacyBrokerClient, PrivacyControlServer, PrivacyResponse, ShellToEngine};
use privacy_broker::{
    DnsUncloaker, EvaluateRequest, MockDnsLookup, PrivacyBroker, PrivacyDecision,
};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use url::Url;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root from CARGO_MANIFEST_DIR")
        .to_path_buf()
}

fn wait_child_with_timeout(mut child: Child, timeout: Duration, label: &str) -> (i32, String, String) {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait child") {
            Some(status) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_string(&mut stderr);
                }
                return (status.code().unwrap_or(-1), stdout, stderr);
            }
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let output = child.wait_with_output().expect("wait killed child");
                    panic!(
                        "{label} timed out after {:?}\nstdout:\n{}\nstderr:\n{}",
                        timeout,
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Returns `true` when a desktop compositor is available for GPUI window creation.
/// On headless Linux CI/SSH sessions (`WAYLAND_DISPLAY` and `DISPLAY` both unset and
/// `WLR_BACKENDS` not set to `headless`), GUI window tests run pure-Rust/engine checks instead.
fn gui_display_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wlr_headless = std::env::var("WLR_BACKENDS")
            .ok()
            .is_some_and(|v| v.contains("headless"));
        has_wayland || has_x11 || has_wlr_headless
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

fn run_browser_shell(args: &[&str], timeout: Duration, label: &str) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_browser-shell");
    let child = Command::new(bin)
        .args(args)
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .env("RUST_BROWSER_MUTE_AUDIO", "1")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {bin} ({label}): {e}"));
    wait_child_with_timeout(child, timeout, label)
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for esc_c in chars.by_ref() {
                    if ('@'..='~').contains(&esc_c) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn extract_u64_field(text: &str, key: &str) -> Option<u64> {
    let needle = format!("{key}=");
    let idx = text.rfind(&needle)?;
    let rest = &text[idx + needle.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

/// Generates a valid 44-byte RIFF PCM WAV + 0.5 second 440Hz mono audio sample.
fn build_test_wav_bytes() -> Vec<u8> {
    let sample_rate: u32 = 8_000;
    let num_samples: u32 = sample_rate / 2;
    let data_len = num_samples * 2;
    let riff_len = 36 + data_len;

    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // byte rate
    out.extend_from_slice(&2u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());

    for i in 0..num_samples {
        let t = (i as f32) / (sample_rate as f32);
        let sample = ((t * 440.0 * std::f32::consts::TAU).sin() * 8_000.0) as i16;
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

struct LocalFixtureServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalFixtureServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture TcpListener");
        let addr = listener.local_addr().expect("fixture local_addr");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking fixture listener");

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let wav_bytes = Arc::new(build_test_wav_bytes());

        let handle = thread::Builder::new()
            .name("e2e-fixture-http".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let wav = Arc::clone(&wav_bytes);
                            thread::spawn(move || handle_fixture_conn(stream, &wav));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("spawn fixture server");

        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for LocalFixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_fixture_conn(mut stream: TcpStream, wav_bytes: &[u8]) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req_str.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut range_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("range")
        {
            range_header = Some(v.trim().to_owned());
        }
    }

    match path {
        "/page1.html" => {
            let body = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Rust Browser E2E — Dark Workspace</title>
<style>
  :root { color-scheme: dark; }
  body {
    margin: 0; padding: 36px 44px;
    background: linear-gradient(145deg, #101521 0%, #1a2234 100%);
    color: #eef3ff; font-family: -apple-system, BlinkMacSystemFont, sans-serif;
  }
  .hero {
    padding: 28px 32px; border-radius: 16px;
    background: #1d263b; border: 1px solid #334263;
    margin-bottom: 24px;
  }
  .hero h1 { margin: 0 0 10px 0; font-size: 30px; color: #7dd3fc; }
  .hero p { margin: 0; font-size: 16px; color: #cbd5e1; }
  .grid { display: flex; gap: 18px; }
  .card {
    flex: 1; padding: 20px; border-radius: 12px;
    background: #232d45; border: 1px solid #3b4b70;
  }
  .card h2 { margin: 0 0 8px 0; font-size: 18px; color: #38d9c0; }
  .card p { margin: 0; font-size: 14px; color: #b8c4dc; line-height: 1.45; }
  a.cta {
    display: inline-block; margin-top: 16px; padding: 9px 14px;
    border-radius: 8px; background: #0e7490; color: #ffffff;
    text-decoration: none; font-weight: 600; font-size: 14px;
  }
</style>
</head>
<body>
  <section class="hero">
    <h1>Daily-Driver Servo + Zero-Copy IOSurface</h1>
    <p>Multi-tab rendering, colored tab groups, PrivacyBroker adblock, and hardware GPU presentation.</p>
    <a class="cta" href="/target?utm_source=test" ping="/ping">Open Sanitized Target Link</a>
  </section>
  <div id="ad-banner" class="ad-banner" data-ad-slot="top">Ad Banner Fixture</div>
  <section class="grid">
    <article class="card">
      <h2>Layer 0 + Layer 1 Privacy</h2>
      <p>HaGeZi FST DNS sinkhole, CNAME uncloaking, ClearURLs stripping, and cosmetic filtering active.</p>
    </article>
    <article class="card">
      <h2>Research Tab Group</h2>
      <p>Tabs organized into collapsible color-coded groups with atomic SessionSnapshot persistence.</p>
    </article>
  </section>
  <script src="/ads/doubleclick-tracker.js"></script>
  <script src="http://tracker.example.test/ads/doubleclick-tracker.js"></script>
</body>
</html>"##;
            write_http_response(&mut stream, 200, "OK", "text/html; charset=utf-8", &[], body.as_bytes(), method);
        }
        "/ads/doubleclick-tracker.js" => {
            let js = b"window.__adScriptExecuted = true;\n";
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                &[],
                js,
                method,
            );
        }
        "/page2.html" => {
            let body = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Rust Browser E2E — Light Media Lab</title>
<style>
  :root { color-scheme: light; }
  body {
    margin: 0; padding: 36px 44px;
    background: linear-gradient(145deg, #f4f7fb 0%, #e5ecf7 100%);
    color: #161d2b; font-family: -apple-system, BlinkMacSystemFont, sans-serif;
  }
  .panel {
    padding: 26px 30px; border-radius: 16px;
    background: #ffffff; border: 1px solid #cbd5e1;
    margin-bottom: 22px;
  }
  .panel h1 { margin: 0 0 8px 0; font-size: 28px; color: #0f4c81; }
  .panel p { margin: 0 0 16px 0; font-size: 15px; color: #334155; }
  .cards { display: flex; gap: 16px; }
  .card {
    flex: 1; padding: 18px; border-radius: 12px;
    background: #f8fafc; border: 1px solid #cbd5e1;
  }
  .card h2 { margin: 0 0 6px 0; font-size: 17px; color: #0e7490; }
  .card p { margin: 0; font-size: 14px; color: #475569; }
</style>
</head>
<body>
  <section class="panel">
    <h1>Light Mode &amp; HTML5 Media Fixture</h1>
    <p>Standard HTML5 audio element backed by HTTP byte-range WAV fixture and GStreamer pipeline.</p>
    <audio id="test-audio" controls preload="metadata">
      <source src="/audio.wav" type="audio/wav">
    </audio>
  </section>
  <section class="cards">
    <article class="card">
      <h2>Appearance Sync</h2>
      <p>Light chrome palette paired with crisp text contrast and non-overlapping traffic lights.</p>
    </article>
    <article class="card">
      <h2>Media Range Serving</h2>
      <p>Local HTTP fixture supports Accept-Ranges: bytes and 206 Partial Content responses.</p>
    </article>
  </section>
</body>
</html>"##;
            write_http_response(&mut stream, 200, "OK", "text/html; charset=utf-8", &[], body.as_bytes(), method);
        }
        "/audio.wav" => {
            let total = wav_bytes.len();
            if let Some(range) = range_header
                && let Some(spec) = range.strip_prefix("bytes=")
                && let Some((start_s, end_s)) = spec.split_once('-')
                && let Ok(start) = start_s.parse::<usize>()
                && start < total
            {
                let end = end_s
                    .parse::<usize>()
                    .ok()
                    .map(|e| e.min(total - 1))
                    .unwrap_or(total - 1);
                if start <= end {
                    let slice = &wav_bytes[start..=end];
                    let content_range = format!("bytes {start}-{end}/{total}");
                    write_http_response(
                        &mut stream,
                        206,
                        "Partial Content",
                        "audio/wav",
                        &[
                            ("Accept-Ranges", "bytes"),
                            ("Content-Range", &content_range),
                        ],
                        slice,
                        method,
                    );
                    return;
                }
            }
            write_http_response(
                &mut stream,
                200,
                "OK",
                "audio/wav",
                &[("Accept-Ranges", "bytes")],
                wav_bytes,
                method,
            );
        }
        "/drm.html" => {
            let body = r##"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>EME DRM Test</title></head>
<body>
  <h1>Protected Stream Check</h1>
  <p id="status">Checking EME...</p>
  <script>
    if (navigator.requestMediaKeySystemAccess) {
      navigator.requestMediaKeySystemAccess("com.widevine.alpha", [{
        initDataTypes: ["cenc"],
        videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }]
      }]).catch(function(err) {
        document.getElementById("status").textContent = "DRM handoff triggered: " + err.name;
      });
    }
  </script>
</body>
</html>"##;
            write_http_response(&mut stream, 200, "OK", "text/html; charset=utf-8", &[], body.as_bytes(), method);
        }
        "/target" => {
            let body = b"<!DOCTYPE html><html><body><h1>Target Reached</h1></body></html>";
            write_http_response(&mut stream, 200, "OK", "text/html; charset=utf-8", &[], body, method);
        }
        "/download.zip" => {
            let payload = b"PK\x03\x04rust-browser-e2e-download-artifact-payload";
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/zip",
                &[("Content-Disposition", "attachment; filename=\"artifact.zip\"")],
                payload,
                method,
            );
        }
        _ => {
            let body = b"Not Found";
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], body, method);
        }
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    method: &str,
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !method.eq_ignore_ascii_case("HEAD") {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

/// Validates PNG signature, IHDR dimensions >= 800x500, size > 20 KB, and decoded pixel
/// color variance / non-uniformity, returning mean RGB luminance in [0.0, 255.0].
fn inspect_and_verify_png(path: &Path) -> f64 {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("failed to read PNG '{}': {e}", path.display()));
    assert!(
        bytes.len() > 20 * 1024,
        "PNG '{}' too small ({} bytes <= 20 KB)",
        path.display(),
        bytes.len()
    );
    assert!(
        bytes.len() >= 33 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n",
        "invalid PNG signature in '{}'",
        path.display()
    );
    assert_eq!(
        &bytes[12..16],
        b"IHDR",
        "missing IHDR chunk in '{}'",
        path.display()
    );
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    assert!(
        width >= 800 && height >= 500,
        "PNG '{}' dimensions {}x{} below 800x500",
        path.display(),
        width,
        height
    );

    // Decode IDAT pixel stream via stdlib Python `zlib` (available on macOS and Linux) to
    // compute exact pixel color variance and verify non-blank rendering.
    let py_script = r#"
import sys, struct, zlib

with open(sys.argv[1], "rb") as f:
    data = f.read()

pos = 8
w = h = bit_depth = color_type = 0
idat = bytearray()
while pos + 8 <= len(data):
    length, ctype = struct.unpack(">I4s", data[pos:pos+8])
    chunk = data[pos+8:pos+8+length]
    if ctype == b"IHDR":
        w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk)
    elif ctype == b"IDAT":
        idat.extend(chunk)
    elif ctype == b"IEND":
        break
    pos += 12 + length

assert bit_depth == 8 and color_type in (2, 6), f"unexpected PNG format bit_depth={bit_depth} color_type={color_type}"
bpp = 3 if color_type == 2 else 4
raw = zlib.decompress(bytes(idat))
stride = w * bpp
assert len(raw) >= h * (1 + stride)

def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c

prev = bytearray(stride)
sample_rgbs = set()
lums = []
row_step = max(1, h // 64)
col_step = max(1, w // 64)

for y in range(h):
    fbyte = raw[y * (1 + stride)]
    row = bytearray(raw[y * (1 + stride) + 1 : (y + 1) * (1 + stride)])
    if fbyte == 1:
        for i in range(bpp, stride):
            row[i] = (row[i] + row[i - bpp]) & 0xff
    elif fbyte == 2:
        for i in range(stride):
            row[i] = (row[i] + prev[i]) & 0xff
    elif fbyte == 3:
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            row[i] = (row[i] + ((a + prev[i]) >> 1)) & 0xff
    elif fbyte == 4:
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            row[i] = (row[i] + paeth(a, b, c)) & 0xff
    prev = row
    if y % row_step == 0:
        for x in range(0, w, col_step):
            off = x * bpp
            r, g, b = row[off], row[off + 1], row[off + 2]
            sample_rgbs.add((r >> 2, g >> 2, b >> 2))
            lums.append(0.2126 * r + 0.7152 * g + 0.0722 * b)

mean_lum = sum(lums) / len(lums)
var_lum = sum((v - mean_lum) ** 2 for v in lums) / len(lums)
print(f"{w} {h} {len(sample_rgbs)} {mean_lum:.2f} {var_lum:.2f}")
"#;

    let output = Command::new("python3")
        .args(["-c", py_script])
        .arg(path)
        .output()
        .expect("run python3 PNG pixel analyzer");
    assert!(
        output.status.success(),
        "PNG pixel analysis failed for '{}': {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let cols: Vec<&str> = stdout.split_whitespace().collect();
    assert_eq!(cols.len(), 5, "unexpected analyzer output: {stdout}");
    let unique_colors: usize = cols[2].parse().expect("unique colors");
    let mean_lum: f64 = cols[3].parse().expect("mean luminance");
    let var_lum: f64 = cols[4].parse().expect("luminance variance");

    assert!(
        unique_colors >= 16 && var_lum > 20.0,
        "PNG '{}' appears uniform/blank (unique_colors={}, mean_lum={:.2}, var_lum={:.2})",
        path.display(),
        unique_colors,
        mean_lum,
        var_lum
    );
    mean_lum
}

#[test]
fn smoke_test_servo_and_test_renderer_zero_copy() {
    let root = workspace_root();
    let servo_debug = root.join("engines/servo-host/target/debug/servo-host");
    let servo_release = root.join("engines/servo-host/target/release/servo-host");
    assert!(
        servo_debug.is_file() || servo_release.is_file(),
        "expected servo-host binary at '{}' or '{}'",
        servo_debug.display(),
        servo_release.display()
    );

    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for GPUI GUI smoke-test; verified servo-host binary exists"
        );
        return;
    }

    // 1. Milestone-0 test-renderer smoke test
    let (code_tr, out_tr, err_tr) = run_browser_shell(
        &["--engine", "test-renderer", "--smoke-test"],
        Duration::from_secs(30),
        "test-renderer --smoke-test",
    );
    let log_tr = strip_ansi(&format!("{out_tr}\n{err_tr}"));
    assert_eq!(code_tr, 0, "test-renderer smoke-test failed:\n{log_tr}");
    assert!(
        log_tr.contains("smoke-test passed") && extract_u64_field(&log_tr, "readbacks") == Some(0),
        "expected zero-readback smoke-test telemetry for test-renderer, got:\n{log_tr}"
    );
    assert!(
        extract_u64_field(&log_tr, "frames").unwrap_or(0) > 0
            && extract_u64_field(&log_tr, "zc").unwrap_or(0) > 0,
        "expected frames>0 and zc>0 for test-renderer, got:\n{log_tr}"
    );

    // 2. Servo zero-copy smoke test
    let (code_sv, out_sv, err_sv) = run_browser_shell(
        &[
            "--engine",
            "servo",
            "--url",
            "data:text/html,<h1>Smoke</h1>",
            "--smoke-test",
        ],
        Duration::from_secs(30),
        "servo --smoke-test",
    );
    let log_sv = strip_ansi(&format!("{out_sv}\n{err_sv}"));
    assert_eq!(code_sv, 0, "servo smoke-test failed:\n{log_sv}");
    assert!(
        log_sv.contains("smoke-test passed") && extract_u64_field(&log_sv, "readbacks") == Some(0),
        "expected zero-readback smoke-test telemetry for servo, got:\n{log_sv}"
    );
    assert!(
        extract_u64_field(&log_sv, "frames").unwrap_or(0) > 0
            && extract_u64_field(&log_sv, "zc").unwrap_or(0) > 0,
        "expected frames>0 and zc>0 for servo, got:\n{log_sv}"
    );
}

#[test]
fn e2e_live_render_tab_groups_adblock_and_vision_capture() {
    let server = LocalFixtureServer::start();
    let base = server.base_url();

    // Verify local media HTTP Range fixture works end-to-end before launching UI.
    {
        let mut conn = TcpStream::connect(server.addr).expect("connect local audio fixture");
        conn.write_all(
            b"GET /audio.wav HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=0-43\r\nConnection: close\r\n\r\n",
        )
        .expect("send range request");
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw).expect("read 206 audio response");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 206 Partial Content"), "expected 206, got: {text}");
        assert!(text.contains("Accept-Ranges: bytes"));
        assert!(text.contains("RIFF"));
    }

    // Verify PrivacyBroker pipeline directly against our exact page1/target fixtures.
    {
        let broker = PrivacyBroker::with_default_bundled_lists();
        let tracker_decision = broker.evaluate_request(&EvaluateRequest {
            tab_id: TabId::new(),
            container_id: ContainerId::default_container(),
            url: "http://tracker.example.test/ads/doubleclick-tracker.js".to_owned(),
            source_url: Some(format!("{base}/page1.html")),
            top_level_url: Some(format!("{base}/page1.html")),
            resource_kind: ResourceKind::Script,
            is_main_frame: false,
        });
        assert!(matches!(tracker_decision, PrivacyDecision::Blocked { .. }));

        let cosmetic = broker.cosmetic_for_url(&Url::parse(&format!("{base}/page1.html")).unwrap());
        assert!(
            cosmetic.css.contains("ad-banner") || cosmetic.css.contains("data-ad-slot"),
            "expected cosmetic hiding rules for ad-banner/data-ad-slot, got: {}",
            cosmetic.css
        );

        let page1_html = br#"<div id="ad-banner" class="ad-banner">Ad</div><a href="/target?utm_source=test" ping="/ping">Link</a><p>Keep</p>"#;
        let (filtered, stripped) =
            broker.filter_html(&Url::parse(&format!("{base}/page1.html")).unwrap(), page1_html);
        let filtered_str = String::from_utf8(filtered).expect("utf8 filtered html");
        assert!(stripped >= 2, "expected >=2 stripped HTML items, got {stripped}");
        assert!(!filtered_str.contains("ad-banner"));
        assert!(!filtered_str.contains("ping="));
        assert!(filtered_str.contains("Keep"));

        let link_decision = broker.evaluate_request(&EvaluateRequest {
            tab_id: TabId::new(),
            container_id: ContainerId::default_container(),
            url: format!("{base}/target?utm_source=test"),
            source_url: Some(format!("{base}/page1.html")),
            top_level_url: Some(format!("{base}/page1.html")),
            resource_kind: ResourceKind::Document,
            is_main_frame: true,
        });
        match link_decision {
            PrivacyDecision::RedirectSanitized { sanitized_url, .. } => {
                assert_eq!(sanitized_url, format!("{base}/target"));
            }
            other => panic!("expected RedirectSanitized for utm_source link, got {other:?}"),
        }
    }

    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for live GPUI Vision capture E2E; HTTP Range + PrivacyBroker checks verified"
        );
        return;
    }

    let tmp = TempDirGuard::new("rust-browser-e2e");
    let dark_png = tmp.path().join("dark_groups.png");
    let light_png = tmp.path().join("light_servo.png");
    let popover_png = tmp.path().join("popover_drm.png");
    let palette_png = tmp.path().join("command_palette.png");
    let scenario_path = tmp.path().join("scenario.json");

    let scenario = json!({
        "steps": [
            { "action": "set_theme_mode", "mode": "Dark" },
            { "action": "wait_for_frames", "min_frames": 2, "timeout_ms": 12000 },
            { "action": "wait_ms", "ms": 350 },
            { "action": "new_tab", "url": format!("{base}/page2.html") },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000 },
            { "action": "wait_ms", "ms": 350 },
            { "action": "create_group", "title": "Research", "color": "Teal", "tab_indices": [0, 1] },
            { "action": "new_tab", "url": "data:text/html,<h1>Tab 3</h1>" },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000 },
            { "action": "switch_tab", "index": 0 },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000 },
            { "action": "wait_ms", "ms": 350 },
            { "action": "capture_window", "path": dark_png },
            { "action": "switch_tab", "index": 1 },
            { "action": "set_theme_mode", "mode": "Light" },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000 },
            { "action": "wait_ms", "ms": 400 },
            { "action": "capture_window", "path": light_png },
            { "action": "set_shield_popover", "open": true },
            { "action": "show_drm_banner", "url": format!("{base}/drm.html"), "key_system": "com.widevine.alpha" },
            { "action": "wait_ms", "ms": 200 },
            { "action": "capture_window", "path": popover_png },
            { "action": "set_command_palette", "open": true },
            { "action": "wait_ms", "ms": 200 },
            { "action": "capture_window", "path": palette_png },
            { "action": "quit" }
        ]
    });
    fs::write(
        &scenario_path,
        serde_json::to_vec_pretty(&scenario).expect("serialize scenario"),
    )
    .expect("write scenario JSON");

    let scenario_str = scenario_path.to_string_lossy().into_owned();
    let page1_url = format!("{base}/page1.html");
    let (code, stdout, stderr) = run_browser_shell(
        &[
            "--engine",
            "servo",
            "--url",
            &page1_url,
            "--capture-scenario",
            &scenario_str,
        ],
        Duration::from_secs(60),
        "e2e capture scenario",
    );
    let combined = format!("{stdout}\n{stderr}");
    assert_eq!(code, 0, "capture scenario exited {code}:\n{combined}");

    let captures = [
        ("dark_groups.png", &dark_png),
        ("light_servo.png", &light_png),
        ("popover_drm.png", &popover_png),
        ("command_palette.png", &palette_png),
    ];

    if let Ok(dest_dir) = std::env::var("RUST_BROWSER_SAVE_SCREENSHOTS_DIR")
        && !dest_dir.trim().is_empty()
    {
        let dest = PathBuf::from(dest_dir);
        fs::create_dir_all(&dest).expect("create RUST_BROWSER_SAVE_SCREENSHOTS_DIR");
        for (name, src) in &captures {
            let target = dest.join(name);
            fs::copy(src, &target).unwrap_or_else(|e| {
                panic!("failed to copy '{}' -> '{}': {e}", src.display(), target.display())
            });
        }
    }

    let dark_lum = inspect_and_verify_png(&dark_png);
    let light_lum = inspect_and_verify_png(&light_png);
    let _popover_lum = inspect_and_verify_png(&popover_png);
    let _palette_lum = inspect_and_verify_png(&palette_png);

    assert!(
        light_lum > dark_lum + 30.0,
        "expected Light mode screenshot (mean_lum={light_lum:.2}) to be noticeably brighter than Dark mode (mean_lum={dark_lum:.2})"
    );
}

#[test]
fn cross_platform_linux_structural_checks() {
    // 1. Linux DMA-BUF zero-copy struct verification (compiled on Linux, path & telemetry checked everywhere).
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::OwnedFd;
        // Verify `DmaBufSurfaceFrame` struct fields & types match IPC contract.
        fn _assert_dmabuf_shape(
            meta: RenderedFrameMeta,
            dmabuf_fd: OwnedFd,
            sync_fd: Option<OwnedFd>,
        ) -> browser_ipc::dmabuf_surface::DmaBufSurfaceFrame {
            browser_ipc::dmabuf_surface::DmaBufSurfaceFrame {
                meta,
                dmabuf_fd,
                stride: 4800,
                offset: 0,
                drm_fourcc: 0x3432_5241, // AR24
                drm_modifier: 0,
                sync_fd,
            }
        }
    }

    assert_eq!(CompositingPath::LinuxDmaBufZeroCopy.to_u8(), 1);
    assert_eq!(
        CompositingPath::from_u8(1),
        CompositingPath::LinuxDmaBufZeroCopy
    );
    assert!(CompositingPath::LinuxDmaBufZeroCopy.is_zero_copy());
    assert!(!CompositingPath::CpuReadbackFallback.is_zero_copy());

    assert_ne!(DrmHandoffTarget::FirefoxApp, DrmHandoffTarget::SafariWebApp);
    assert_ne!(DrmHandoffTarget::ChromiumApp, DrmHandoffTarget::SafariWebApp);

    let frame_meta = RenderedFrameMeta {
        tab_id: TabId::new(),
        frame_id: 42,
        physical_width: 1920,
        physical_height: 1080,
        scale_factor: 1.5,
        background: RgbaColor::DARK_BG,
        y_flipped: true,
        compositing_path: CompositingPath::LinuxDmaBufZeroCopy,
    };
    let meta_json = serde_json::to_string(&frame_meta).expect("serialize RenderedFrameMeta");
    let meta_back: RenderedFrameMeta =
        serde_json::from_str(&meta_json).expect("deserialize RenderedFrameMeta");
    assert_eq!(meta_back, frame_meta);

    // 2. TabGroup & SessionSnapshot JSON persistence + normalization invariants
    let t1 = TabRecord::new(TabId::new(), ContainerId::default_container(), EngineKind::Servo);
    let mut t2 = TabRecord::new(TabId::new(), ContainerId::new("work"), EngineKind::Servo);
    t2.lifecycle = TabLifecycleState::Parked;
    t2.media = TabMediaState {
        playback: MediaPlaybackState::Paused,
        title: Some("Audio".to_owned()),
        artist: None,
        duration_secs: Some(10.0),
        position_secs: Some(2.0),
        muted: true,
        has_audio: true,
    };
    let mut t3_pinned = TabRecord::new(TabId::new(), ContainerId::default_container(), EngineKind::Servo);
    t3_pinned.pinned = true;

    let mut group = TabGroup::new("Research", TabGroupColor::Teal, vec![t1.id, t2.id, t3_pinned.id]);
    group.collapsed = true;
    let gid = group.id;

    let snapshot = SessionSnapshot {
        tabs: vec![t1.clone(), t2.clone(), t3_pinned.clone()],
        groups: vec![group],
        active_tab_id: Some(t1.id),
    }
    .normalized();

    assert_eq!(snapshot.groups.len(), 1);
    assert_eq!(snapshot.groups[0].tab_ids, vec![t1.id, t2.id]);
    assert_eq!(snapshot.tabs[0].group_id, Some(gid));
    assert_eq!(snapshot.tabs[1].group_id, Some(gid));
    assert_eq!(snapshot.tabs[2].group_id, None);

    let snap_json = serde_json::to_string_pretty(&snapshot).expect("serialize SessionSnapshot");
    let snap_roundtrip: SessionSnapshot =
        serde_json::from_str(&snap_json).expect("deserialize SessionSnapshot");
    assert_eq!(snap_roundtrip, snapshot);

    let drm_info = DrmDetectionInfo {
        tab_id: t1.id,
        url: "https://media.example.org/watch".to_owned(),
        key_system: "com.widevine.alpha".to_owned(),
        trigger: DrmTrigger::RequestMediaKeySystemAccess,
        recommended_target: DrmHandoffTarget::FirefoxApp,
    };
    let drm_back: DrmDetectionInfo =
        serde_json::from_str(&serde_json::to_string(&drm_info).unwrap()).unwrap();
    assert_eq!(drm_back, drm_info);

    // 3. PrivacyBroker E2E filtering + IPC channel correlation invariants
    let mock_dns = MockDnsLookup::new();
    mock_dns.add_cname("metrics.example.com", "beacon.doubleclick.net", 300);
    let mut broker = PrivacyBroker::with_default_bundled_lists();
    broker.set_dns_uncloaker(DnsUncloaker::with_mock(mock_dns));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let resolved = rt.block_on(broker.dns_uncloaker().resolve_chain("metrics.example.com"));
    assert_eq!(resolved.chain, vec!["metrics.example.com", "beacon.doubleclick.net"]);

    let cname_decision = broker.evaluate_request(&EvaluateRequest {
        tab_id: t1.id,
        container_id: ContainerId::default_container(),
        url: "https://metrics.example.com/collect.js".to_owned(),
        source_url: Some("https://example.com/".to_owned()),
        top_level_url: Some("https://example.com/".to_owned()),
        resource_kind: ResourceKind::Script,
        is_main_frame: false,
    });
    match cname_decision {
        PrivacyDecision::Blocked { event } => {
            assert_eq!(event.decision, PrivacyDecisionKind::BlockedCname);
        }
        other => panic!("expected BlockedCname, got {other:?}"),
    }

    // IPC roundtrip via PrivacyControlServer / PrivacyBrokerClient
    let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
    let server_name = server.server_name().to_owned();
    let worker = thread::spawn(move || {
        let rx = server.accept().expect("accept privacy client");
        while let Ok(req) = rx.recv() {
            if !broker.handle_ipc_request(req) {
                break;
            }
        }
        broker.stats()
    });

    let client = PrivacyBrokerClient::connect(&server_name).expect("connect PrivacyBrokerClient");
    let mut seen_decisions = HashSet::new();
    let resp = client
        .evaluate_only(
            t1.id,
            ContainerId::default_container(),
            "https://ads.example.test/banner.js".to_owned(),
            Some("https://news.example/".to_owned()),
            Some("https://news.example/".to_owned()),
            ResourceKind::Script,
            false,
        )
        .expect("IPC evaluate_only");
    assert!(matches!(resp, PrivacyResponse::Blocked { .. }));
    seen_decisions.insert("blocked");

    let clean_resp = client
        .evaluate_only(
            t1.id,
            ContainerId::default_container(),
            "https://news.example/article?fbclid=abc123".to_owned(),
            None,
            Some("https://news.example/".to_owned()),
            ResourceKind::Document,
            true,
        )
        .expect("IPC sanitize");
    match clean_resp {
        PrivacyResponse::RedirectSanitized { sanitized_url, .. } => {
            assert_eq!(sanitized_url, "https://news.example/article");
            seen_decisions.insert("sanitized");
        }
        other => panic!("expected RedirectSanitized, got {other:?}"),
    }

    let _ = client.shutdown();
    let stats = worker.join().expect("join privacy worker");
    assert!(stats.blocked_requests >= 2);
    assert!(stats.cname_uncloaked_blocks >= 1);
    assert!(stats.params_stripped >= 1);
    assert_eq!(seen_decisions.len(), 2);

    // 4. M3 daily-driver cross-platform contracts (FindInPage, ContextMenu, Downloads, Containers, Zoom, Pacing)
    let builtins = ContainerProfile::builtins();
    assert_eq!(builtins.len(), 4);
    assert!(builtins.iter().any(|c| c.id.is_ephemeral() && c.ephemeral));
    assert!(builtins.iter().any(|c| c.id == ContainerId::personal() && !c.ephemeral));
    assert!(builtins.iter().any(|c| c.id == ContainerId::work() && !c.ephemeral));
    assert!(builtins.iter().any(|c| c.id == ContainerId::shopping() && !c.ephemeral));

    assert_eq!(clamp_zoom_factor(1.25), 1.25);
    assert_eq!(clamp_zoom_factor(99.0), 5.0);
    assert_eq!(clamp_zoom_factor(0.01), 0.25);
    assert_eq!(clamp_zoom_factor(f32::NAN), 1.0);

    let find_q = FindInPageQuery {
        text: "Servo".to_owned(),
        case_sensitive: true,
        forward: true,
        find_next: false,
    };
    let find_r = FindInPageResult {
        active_match: 2,
        total_matches: 5,
    };
    let ctx_payload = ContextMenuPayload {
        x: 240,
        y: 180,
        link_url: Some("https://example.org/file.zip".to_owned()),
        media_url: None,
        selection_text: Some("Servo".to_owned()),
        editable: false,
        can_go_back: true,
        can_go_forward: false,
    };
    let dl = DownloadItem {
        id: 7,
        tab_id: Some(t1.id),
        url: "https://example.org/file.zip".to_owned(),
        filename: "file.zip".to_owned(),
        dest_path: "/tmp/file.zip".to_owned(),
        mime_type: "application/zip".to_owned(),
        received_bytes: 512,
        total_bytes: Some(1024),
        state: DownloadState::InProgress,
        error: None,
    };
    let dl_back: DownloadItem = serde_json::from_str(&serde_json::to_string(&dl).unwrap()).unwrap();
    assert_eq!(dl_back, dl);

    let pacing = FramePacingMetrics {
        dropped_busy_frames: 1,
        triple_buffer_rotations: 120,
        avg_frame_interval_us: 8_333,
        p95_frame_interval_us: 9_100,
    };
    let shell_msgs = vec![
        ShellToEngine::SetZoom { tab_id: t1.id, zoom_factor: 1.25 },
        ShellToEngine::FindInPage { tab_id: t1.id, query: find_q },
        ShellToEngine::ClearFindInPage { tab_id: t1.id },
        ShellToEngine::RequestContextMenu { tab_id: t1.id, x: 100.0, y: 120.0 },
        ShellToEngine::ContextMenuAction {
            tab_id: t1.id,
            action: ContextMenuActionKind::SaveLinkAs {
                url: "https://example.org/file.zip".to_owned(),
            },
        },
        ShellToEngine::TriggerDownload {
            tab_id: Some(t1.id),
            url: "https://example.org/file.zip".to_owned(),
            suggested_filename: Some("file.zip".to_owned()),
        },
    ];
    for msg in shell_msgs {
        let encoded = serde_json::to_string(&msg).unwrap();
        let _: ShellToEngine = serde_json::from_str(&encoded).unwrap();
    }
    let engine_msgs = vec![
        EngineToShell::LinkHovered { tab_id: t1.id, url: Some("https://servo.org/".to_owned()) },
        EngineToShell::FindResult { tab_id: t1.id, result: find_r },
        EngineToShell::ZoomChanged { tab_id: t1.id, zoom_factor: 1.25 },
        EngineToShell::ContextMenuRequested { tab_id: t1.id, payload: ctx_payload },
        EngineToShell::OpenNewTabRequested {
            parent_tab_id: t1.id,
            child_tab_id: None,
            url: "https://servo.org/".to_owned(),
            background: false,
        },
        EngineToShell::DownloadRequested {
            tab_id: t1.id,
            url: "https://example.org/file.zip".to_owned(),
            suggested_filename: "file.zip".to_owned(),
        },
        EngineToShell::FramePacingTelemetry { tab_id: t1.id, metrics: pacing },
    ];
    for msg in engine_msgs {
        let encoded = serde_json::to_string(&msg).unwrap();
        let _: EngineToShell = serde_json::from_str(&encoded).unwrap();
    }

    // 5. Verify all M3 source modules exist and viewport_view includes non-macOS Linux stubs.
    let shell_src = workspace_root().join("crates/browser-shell/src");
    for rel in ["storage.rs", "downloads.rs", "omnibox.rs", "viewport_view.rs", "tabs.rs", "theme.rs", "automation.rs"] {
        assert!(shell_src.join(rel).is_file(), "expected M3 module {rel}");
    }
    let viewport_src = fs::read_to_string(shell_src.join("viewport_view.rs")).unwrap();
    assert!(viewport_src.contains("#[cfg(not(target_os = \"macos\"))]"));
    assert!(viewport_src.contains("SwipeTracker"));
    assert!(viewport_src.contains("ViewportGesture"));
}

#[test]
fn e2e_m3_daily_driver_ux_bench_and_session_restore() {
    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for M3 GUI scenario E2E"
        );
        return;
    }
    let server = LocalFixtureServer::start();
    let base = server.base_url();
    let tmp = TempDirGuard::new("rust-browser-m3-e2e");
    let profile_dir = tmp.path().join("profile");
    let downloads_dir = tmp.path().join("downloads");
    let bench_path = tmp.path().join("bench.json");
    let dark_dd_png = tmp.path().join("m3_dark_daily_driver.png");
    let light_dd_png = tmp.path().join("m3_light_daily_driver.png");
    let scenario_path = tmp.path().join("m3_scenario.json");

    let scenario = json!({
        "steps": [
            { "action": "set_theme", "mode": "Dark" },
            { "action": "wait_for_frames", "min_frames": 2, "timeout_ms": 12000 },
            { "action": "toggle_bookmark" },
            { "action": "set_bookmarks_bar", "open": true },
            { "action": "set_zoom", "zoom_factor": 1.25 },
            { "action": "open_container_tab", "container": "work", "url": format!("{base}/page2.html") },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000 },
            { "action": "open_container_tab", "container": "ephemeral", "url": format!("{base}/target") },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000 },
            { "action": "switch_tab", "index": 0 },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000 },
            { "action": "toggle_find_bar", "open": true },
            { "action": "find_in_page", "text": "Servo", "case_sensitive": false, "forward": true },
            { "action": "simulate_link_hover", "url": format!("{base}/target") },
            { "action": "trigger_download", "url": format!("{base}/download.zip"), "filename": "artifact.zip" },
            { "action": "wait_ms", "ms": 400 },
            { "action": "open_downloads", "open": true },
            { "action": "open_omnibox_dropdown", "query": "page" },
            { "action": "wait_ms", "ms": 200 },
            { "action": "capture_window", "path": dark_dd_png },
            { "action": "set_theme", "mode": "Light" },
            { "action": "open_downloads", "open": false },
            { "action": "show_context_menu", "x": 320, "y": 240, "link_url": format!("{base}/download.zip"), "selection_text": "Daily-Driver" },
            { "action": "wait_ms", "ms": 200 },
            { "action": "capture_window", "path": light_dd_png },
            { "action": "save_session" },
            { "action": "quit" }
        ]
    });
    fs::write(&scenario_path, serde_json::to_vec_pretty(&scenario).unwrap()).unwrap();

    let page1_url = format!("{base}/page1.html");
    let profile_str = profile_dir.to_string_lossy().into_owned();
    let downloads_str = downloads_dir.to_string_lossy().into_owned();
    let bench_str = bench_path.to_string_lossy().into_owned();
    let scenario_str = scenario_path.to_string_lossy().into_owned();

    let (code, stdout, stderr) = run_browser_shell(
        &[
            "--engine",
            "servo",
            "--url",
            &page1_url,
            "--profile-dir",
            &profile_str,
            "--downloads-dir",
            &downloads_str,
            "--bench-json",
            &bench_str,
            "--capture-scenario",
            &scenario_str,
        ],
        Duration::from_secs(60),
        "m3 daily driver scenario",
    );
    assert_eq!(code, 0, "m3 scenario failed:\n{stdout}\n{stderr}");

    if let Ok(dest_dir) = std::env::var("RUST_BROWSER_SAVE_SCREENSHOTS_DIR")
        && !dest_dir.trim().is_empty()
    {
        let dest = PathBuf::from(dest_dir);
        fs::create_dir_all(&dest).expect("create RUST_BROWSER_SAVE_SCREENSHOTS_DIR");
        for (name, src) in [
            ("m3_dark_daily_driver.png", &dark_dd_png),
            ("m3_light_daily_driver.png", &light_dd_png),
        ] {
            let target = dest.join(name);
            fs::copy(src, &target).unwrap();
        }
    }

    // 1. Verify Dark & Light daily-driver screenshots.
    let dark_lum = inspect_and_verify_png(&dark_dd_png);
    let light_lum = inspect_and_verify_png(&light_dd_png);
    assert!(
        light_lum > dark_lum + 20.0,
        "expected Light M3 capture ({light_lum:.2}) brighter than Dark ({dark_lum:.2})"
    );

    // 2. Verify live download completed via PrivacyBrokerProxy into downloads_dir.
    let downloaded_file = downloads_dir.join("artifact.zip");
    assert!(
        downloaded_file.is_file(),
        "expected downloaded file at '{}'",
        downloaded_file.display()
    );
    assert_eq!(
        fs::read(&downloaded_file).unwrap(),
        b"PK\x03\x04rust-browser-e2e-download-artifact-payload"
    );

    // 3. Verify --bench-json telemetry report.
    let bench_raw = fs::read_to_string(&bench_path).expect("read bench.json");
    let bench_val: serde_json::Value = serde_json::from_str(&bench_raw).expect("parse bench.json");
    assert!(bench_val["total_frames"].as_u64().unwrap_or(0) > 0);
    assert!(bench_val["zero_copy_frames"].as_u64().unwrap_or(0) > 0);
    assert_eq!(bench_val["cpu_readback_count"].as_u64(), Some(0));
    assert!(bench_val["avg_fps"].as_f64().unwrap_or(0.0) > 0.0);

    // 4. Verify crash-safe session persistence excluded the ephemeral tab while keeping personal & work tabs.
    let session_json_path = profile_dir.join("session.json");
    assert!(session_json_path.is_file(), "expected session.json backup");
    let session_raw = fs::read(&session_json_path).unwrap();
    let snap: SessionSnapshot = serde_json::from_slice(&session_raw).unwrap();
    assert_eq!(snap.tabs.len(), 2, "expected 2 non-ephemeral tabs, got: {snap:?}");
    assert!(snap.tabs.iter().all(|t| !t.container_id.is_ephemeral()));
    assert!(snap.tabs.iter().any(|t| t.container_id == ContainerId::work()));

    // 5. Verify SQLite browser.sqlite exists and excluded ephemeral URL from history.
    let db_path = profile_dir.join("browser.sqlite");
    assert!(db_path.is_file(), "expected WAL browser.sqlite");
    let conn = rusqlite::Connection::open(&db_path).expect("open browser.sqlite");
    let target_url = format!("{base}/target");
    let ephem_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM history WHERE url = ?1",
            [&target_url],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ephem_count, 0, "ephemeral URL leaked into SQLite history!");

    // 6. Verify SQLite `sessions` table matches `session.json` and excludes ephemeral tabs.
    let sql_session_raw: String = conn
        .query_row("SELECT snapshot_json FROM sessions WHERE id = 1", [], |r| r.get(0))
        .expect("load session row from SQLite");
    let sql_snap: SessionSnapshot = serde_json::from_str(&sql_session_raw).unwrap();
    assert_eq!(sql_snap.tabs.len(), 2);
    assert!(sql_snap.tabs.iter().all(|t| !t.container_id.is_ephemeral()));
}
