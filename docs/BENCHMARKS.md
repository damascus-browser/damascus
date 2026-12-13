# Benchmarks: `rust-browser` (`--engine servo`) vs. Firefox

This report summarizes the repeatable automated benchmark suite comparing tuned `--release` builds of `rust-browser` (`target/release/browser-shell` + `engines/servo-host/target/release/servo-host`, Seatbelt SBPL enabled and audio muted) against locally installed Firefox (`Mozilla Firefox 153.9.0esr`).

---

## 1. How to Reproduce

Build tuned `--release` binaries and execute the automated Python 3 (stdlib-only) harness inside `nix develop`:

```zsh
nix develop -c zsh -c '
  cargo build --release --workspace &&
  cargo build --release --manifest-path engines/servo-host/Cargo.toml &&
  python3 scripts/bench_vs_firefox.py --runs 5
'
```

Optional flags:
- `--include-live`: Also benchmarks live `https://example.com` and `https://www.youtube.com` loads.
- `--json-out <path>`: Emits per-run and aggregated median/p95 telemetry JSON.
- `--allow-missing-firefox`: Runs `rust-browser` telemetry standalone if Firefox is not installed.

---

## 2. Methodology

- **Deterministic Local Fixture (`127.0.0.1:0`)**: Serves a multi-asset page (`/bench.html` referencing 5 stylesheets, 5 JavaScript modules, and 8 SVG images) with `Cache-Control: public, max-age=300`, `ETag`, and `Expires` headers plus a simulated `12 ms` cold-miss network RTT so HTTP cache hits produce realistic, network-jitter-free speedup measurements.
- **Silent / Muted Automation**: Passes `--mute-audio` + `ScenarioStep::MuteTab` + `GST_AUDIO_SINK=fakesink` + `RUST_BROWSER_MUTE_AUDIO=1` for `rust-browser`, and sets `user_pref("media.volume_scale", "0.0");` for Firefox.
- **Fresh Isolated Profiles**: Each iteration creates a temporary profile directory (`--profile-dir` + `HOME` for `rust-browser`; `-no-remote -profile <tmp> --marionette` for Firefox).
- **Warmup & Aggregation**: `1` warmup iteration is discarded, followed by `N = 5` measured iterations reporting **median** and **p95**.
- **Metrics Collected**:
  1. **Startup to First Frame**: Launch-to-first-zero-copy `IOSurface` frame (`startup_to_first_frame_ms`) vs. Firefox launch-to-Marionette `WebDriver:NewSession` ready latency.
  2. **Cold vs. Warm Cached Page Load**: Full multi-asset `/bench.html` navigation latency (`nav_start_to_complete_ms` vs. Firefox `window.performance.timing.loadEventEnd - navigationStart`).
  3. **Animation + Scroll Frame Pacing**: Continuous CSS + `requestAnimationFrame` + scroll loop on `/anim.html`, verifying `avg_fps`, active-frame `p95_frame_ms`, triple-buffered `IOSurfaceIsInUse()` `dropped_busy_frames`, and `cpu_readback_count == 0`.

---

## 3. Measured Results (macOS arm64, Release Builds, 5 Measured Runs)

| Metric | `rust-browser` (Median / p95) | Firefox 153.9.0esr (Median / p95) | Notes |
|---|---|---|---|
| **Startup to First Frame** | **127.0 ms / 132.4 ms** | 1413.2 ms / 1532.2 ms | ~11.1× faster cold shell-to-first-frame launch |
| **Cold Page Load (`/bench.html`)** | **32.0 ms / 40.0 ms** | 77.0 ms / 86.8 ms | Multi-asset HTML + CSS + JS + SVG via `PrivacyBrokerProxy` |
| **Warm Cached Load (`/bench.html`)** | **3.0 ms / 6.4 ms** | 10.0 ms / 20.4 ms | Served from HTTP cache (`0` origin requests on warm pass) |
| **Warm Cache Speedup** | **90.6% / 93.1%** | 86.3% / 88.6% | Cold-to-warm latency reduction |
| **Animation + Scroll Avg FPS** | **102.0 fps / 102.9 fps** | 120.0 fps / 120.1 fps | `CVDisplayLink` + `WakeRx` coalescing (~218 zero-copy frames/run) |
| **Frame Interval p95 (active)** | **33.35 ms / 33.35 ms** | 9.12 ms / 9.26 ms | Active-frame interval p95 over scroll + rAF loop |
| **Dropped Busy Frames (3-buf)** | **227 / 239** | — | Triple-buffered `IOSurfaceIsInUse()` backpressure counter |
| **CPU Readbacks** | **0** | — | Strictly zero-copy Mach `IOSurface` presentation |

---

## 4. Scenario Suites (`scripts/scenarios/`)

Reproducible `--capture-scenario` suites live under `scripts/scenarios/` (all configured with `mute_tab` defense-in-depth alongside automatic scenario muting):
- `scripts/scenarios/bench_local.json`: Offline local HTML/scroll benchmark scenario (`18` steps).
- `scripts/scenarios/daily_driver_dark.json` & `scripts/scenarios/daily_driver_light.json`: Dark and Light mode daily-driver verification (`31` steps each: Bookmarks bar, Zoom `125%`, Container Tabs, Tab Groups, Find-in-Page, Link-hover pill, Downloads popover, Omnibox frecency dropdown, Context Menu, and crash-safe Session Save).
- `scripts/scenarios/youtube_ux.json`, `scripts/scenarios/youtube_ux_dark.json`, & `scripts/scenarios/youtube_ux_light.json`: End-to-end live YouTube UX workflows (`31` steps each: muted Home Feed -> Search `rust programming` -> Watch Page playback & scroll -> Back/Forward -> muted New Tab).
