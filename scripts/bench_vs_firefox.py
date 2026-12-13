#!/usr/bin/env python3
"""Automated, repeatable benchmark suite comparing `rust-browser` (`browser-shell --engine servo`)
against locally installed Firefox across startup latency, cold vs. warm cached page load,
and vsync/animation frame pacing.

Uses Python 3 standard library only (zero third-party pip dependencies).
"""

from __future__ import annotations

import argparse
import email.utils
import http.server
import json
import math
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BROWSER_SHELL = REPO_ROOT / "target" / "release" / "browser-shell"

# ---------------------------------------------------------------------------
# Deterministic Local Multi-Asset HTTP/1.1 Fixture Server
# ---------------------------------------------------------------------------

def _build_fixture_assets() -> Dict[str, Tuple[bytes, str]]:
    """Builds realistic multi-asset HTML/CSS/JS/SVG fixture responses."""
    css_links = "\n".join(
        f'<link rel="stylesheet" href="/assets/theme_{i}.css">' for i in range(4)
    )
    script_tags = "\n".join(
        f'<script src="/assets/mod_{i}.js"></script>' for i in range(4)
    )
    img_tags = "\n".join(
        f'<img class="thumb" src="/assets/thumb_{i}.svg" width="160" height="90" alt="Thumb {i}">'
        for i in range(8)
    )

    bench_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Rust Browser Benchmark Fixture</title>
  <link rel="stylesheet" href="/assets/base.css">
  {css_links}
</head>
<body>
  <header class="topbar">
    <h1>Multi-Asset Benchmark Page</h1>
    <span id="status">Loading...</span>
  </header>
  <section class="thumbs">{img_tags}</section>
  <main id="feed" class="grid"></main>
  {script_tags}
  <script src="/assets/app.js"></script>
</body>
</html>
""".encode("utf-8")

    warmup_html = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Warmup</title></head>
<body><p>Engine bootstrap ready.</p></body>
</html>
"""

    anim_cards = "\n".join(
        f'<div class="tile" style="background:hsl({(i * 19) % 360}, 65%, 45%)">Card #{i}</div>'
        for i in range(180)
    )
    anim_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Frame Pacing Benchmark</title>
  <style>
    html, body {{ margin: 0; padding: 0; background: #111827; color: #f9fafb; font-family: sans-serif; }}
    .stage {{ position: sticky; top: 0; padding: 16px; background: rgba(17,24,39,0.92); z-index: 2; display: flex; align-items: center; gap: 16px; }}
    .spinner {{ width: 48px; height: 48px; border-radius: 10px; background: linear-gradient(135deg, #38bdf8, #818cf8); will-change: transform; }}
    .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; padding: 16px; }}
    .tile {{ height: 110px; border-radius: 10px; padding: 12px; font-weight: 600; display: flex; align-items: flex-end; }}
  </style>
</head>
<body>
  <div class="stage">
    <div id="spinner" class="spinner"></div>
    <div>
      <div><strong>Vsync / Scroll Pacing Loop</strong></div>
      <div id="raf-counter">frame=0</div>
    </div>
  </div>
  <div class="grid">{anim_cards}</div>
  <script>
    (function() {{
      const el = document.getElementById("spinner");
      const counter = document.getElementById("raf-counter");
      let frame = 0;
      function tick(ts) {{
        frame++;
        const angle = (frame * 6) % 360;
        const tx = Math.sin(ts * 0.008) * 140;
        el.style.transform = "translateX(" + tx.toFixed(1) + "px) rotate(" + angle + "deg)";
        if (frame % 4 === 0) counter.textContent = "frame=" + frame;
        window.requestAnimationFrame(tick);
      }}
      window.requestAnimationFrame(tick);
    }})();
  </script>
</body>
</html>
""".encode("utf-8")

    assets: Dict[str, Tuple[bytes, str]] = {
        "/warmup.html": (warmup_html, "text/html; charset=utf-8"),
        "/bench.html": (bench_html, "text/html; charset=utf-8"),
        "/anim.html": (anim_html, "text/html; charset=utf-8"),
        "/assets/base.css": (
            (
                "body{margin:0;padding:24px;font-family:-apple-system,BlinkMacSystemFont,sans-serif;"
                "background:#0f172a;color:#e2e8f0;}\n"
                ".topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;}\n"
                ".thumbs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px;}\n"
                ".thumb{border-radius:8px;border:1px solid #334155;}\n"
                ".grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;}\n"
                ".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:12px;height:84px;}\n"
                + ("/* pad */\n" * 200)
            ).encode("utf-8"),
            "text/css; charset=utf-8",
        ),
        "/assets/app.js": (
            (
                "(() => {\n"
                "  const feed = document.getElementById('feed');\n"
                "  const status = document.getElementById('status');\n"
                "  const frag = document.createDocumentFragment();\n"
                "  for (let i = 0; i < 96; i++) {\n"
                "    const card = document.createElement('article');\n"
                "    card.className = 'card';\n"
                "    card.textContent = 'Item #' + i + ' — deterministic benchmark payload';\n"
                "    frag.appendChild(card);\n"
                "  }\n"
                "  feed.appendChild(frag);\n"
                "  status.textContent = 'Ready (' + (window.__modCount || 0) + ' modules)';\n"
                "})();\n"
            ).encode("utf-8"),
            "application/javascript; charset=utf-8",
        ),
    }

    for i in range(4):
        assets[f"/assets/theme_{i}.css"] = (
            (
                f".card:nth-child(4n+{i+1}){{border-color:hsl({i*70},70%,55%);}}\n"
                + (f"/* theme-{i} rule */\n" * 180)
            ).encode("utf-8"),
            "text/css; charset=utf-8",
        )
        assets[f"/assets/mod_{i}.js"] = (
            (
                f"window.__modCount = (window.__modCount || 0) + 1;\n"
                + (f"// padding line {i}\n" * 250)
            ).encode("utf-8"),
            "application/javascript; charset=utf-8",
        )

    for i in range(8):
        hue = (i * 42) % 360
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="160" height="90" viewBox="0 0 160 90">'
            f'<defs><linearGradient id="g{i}" x1="0" y1="0" x2="1" y2="1">'
            f'<stop offset="0%" stop-color="hsl({hue},75%,50%)"/>'
            f'<stop offset="100%" stop-color="hsl({(hue+60)%360},75%,35%)"/>'
            f"</linearGradient></defs>"
            f'<rect width="160" height="90" rx="8" fill="url(#g{i})"/>'
            f'<text x="14" y="52" fill="#fff" font-size="18" font-family="sans-serif">Asset {i}</text>'
            f"</svg>"
        ).encode("utf-8")
        assets[f"/assets/thumb_{i}.svg"] = (svg, "image/svg+xml")

    return assets


class FixtureServer:
    """In-process deterministic HTTP/1.1 fixture server with `Cache-Control: max-age=300`
    and realistic cold-miss RTT (12 ms) so cache hits produce measurable speedup without
    external internet jitter.
    """

    def __init__(self, network_rtt_ms: float = 12.0) -> None:
        assets = _build_fixture_assets()
        request_counts: Dict[str, int] = {}
        lock = threading.Lock()
        rtt_s = max(0.0, network_rtt_ms / 1000.0)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/":
                    path = "/bench.html"
                item = assets.get(path)
                if item is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "9")
                    self.end_headers()
                    self.wfile.write(b"Not Found")
                    return

                with lock:
                    request_counts[path] = request_counts.get(path, 0) + 1

                if rtt_s > 0.0 and path != "/warmup.html":
                    time.sleep(rtt_s)

                body, content_type = item
                now = time.time()
                etag = f'"{abs(hash(body))}"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("Date", email.utils.formatdate(now, usegmt=True))
                    self.send_header("Expires", email.utils.formatdate(now + 300, usegmt=True))
                    self.send_header("Cache-Control", "public, max-age=300")
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                self.send_response(200)
                self.send_header("Date", email.utils.formatdate(now, usegmt=True))
                self.send_header("Expires", email.utils.formatdate(now + 300, usegmt=True))
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "public, max-age=300")
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.request_counts = request_counts
        self._lock = lock
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="fixture-http", daemon=True
        )
        self._thread.start()

    def reset_counts(self) -> None:
        with self._lock:
            self.request_counts.clear()

    def total_hits_for_bench(self) -> int:
        with self._lock:
            return sum(
                v for k, v in self.request_counts.items()
                if k == "/bench.html" or k.startswith("/assets/")
            )

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


# ---------------------------------------------------------------------------
# Statistics Helpers
# ---------------------------------------------------------------------------

def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (len(ordered) - 1) * pct
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(ordered[lo])
    frac = rank - lo
    return float(ordered[lo] * (1.0 - frac) + ordered[hi] * frac)


def summarize(values: List[float]) -> Dict[str, float]:
    if not values:
        return {"median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0}
    return {
        "median": float(statistics.median(values)),
        "p95": percentile(values, 0.95),
        "min": float(min(values)),
        "max": float(max(values)),
    }


# ---------------------------------------------------------------------------
# Firefox Discovery & Stdlib Marionette Client
# ---------------------------------------------------------------------------

def find_firefox_binary(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    candidates = [
        Path("/Applications/Firefox.app/Contents/MacOS/firefox"),
        Path("/usr/bin/firefox"),
        Path("/usr/local/bin/firefox"),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    which = shutil.which("firefox")
    return Path(which) if which else None


def pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class MarionetteClient:
    """Minimal stdlib client for Firefox's length-prefixed JSON Marionette TCP protocol."""

    def __init__(self, host: str, port: int, timeout_s: float = 20.0) -> None:
        deadline = time.perf_counter() + timeout_s
        last_err: Optional[Exception] = None
        sock: Optional[socket.socket] = None
        while time.perf_counter() < deadline:
            try:
                sock = socket.create_connection((host, port), timeout=5.0)
                sock.settimeout(timeout_s)
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.02)
        if sock is None:
            raise RuntimeError(f"Failed to connect to Firefox Marionette on {host}:{port}: {last_err}")
        self._sock = sock
        self._buf = bytearray()
        self._next_id = 1
        hello = self._recv_packet()
        if not isinstance(hello, dict) or "marionetteProtocol" not in hello:
            raise RuntimeError(f"Unexpected Marionette handshake: {hello!r}")

    def _recv_exact_into_buf(self, min_bytes: int) -> None:
        while len(self._buf) < min_bytes:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("Marionette socket closed unexpectedly")
            self._buf.extend(chunk)

    def _recv_packet(self) -> Any:
        while b":" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("Marionette socket closed while reading length prefix")
            self._buf.extend(chunk)
        colon_idx = self._buf.index(b":")
        length = int(self._buf[:colon_idx].decode("ascii"))
        del self._buf[: colon_idx + 1]
        self._recv_exact_into_buf(length)
        raw = bytes(self._buf[:length])
        del self._buf[:length]
        return json.loads(raw.decode("utf-8"))

    def command(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        msg_id = self._next_id
        self._next_id += 1
        payload = json.dumps([0, msg_id, method, params or {}]).encode("utf-8")
        frame = f"{len(payload)}:".encode("ascii") + payload
        self._sock.sendall(frame)
        while True:
            resp = self._recv_packet()
            if isinstance(resp, list) and len(resp) == 4 and resp[1] == msg_id:
                err = resp[2]
                if err is not None:
                    raise RuntimeError(f"Marionette {method} error: {err}")
                return resp[3]

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


def _write_firefox_user_js(profile_dir: Path, port: int) -> None:
    profile_dir.mkdir(parents=True, exist_ok=True)
    (profile_dir / "user.js").write_text(
        f"""
user_pref("marionette.port", {port});
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.startup.page", 0);
user_pref("browser.cache.disk.enable", true);
user_pref("browser.cache.disk.capacity", 262144);
user_pref("browser.cache.memory.enable", true);
user_pref("media.volume_scale", "0.0");
""",
        encoding="utf-8",
    )


def benchmark_firefox_iteration(
    firefox_bin: Path,
    base_url: str,
    include_live: bool,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rb-ff-bench-") as td:
        ff_prof = Path(td) / "ff_profile"
        port = pick_ephemeral_port()
        _write_firefox_user_js(ff_prof, port)

        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [
                str(firefox_bin),
                "-no-remote",
                "-profile",
                str(ff_prof),
                "--marionette",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        client: Optional[MarionetteClient] = None
        try:
            client = MarionetteClient("127.0.0.1", port, timeout_s=25.0)
            client.command("WebDriver:NewSession", {"capabilities": {}})
            startup_ms = (time.perf_counter() - t0) * 1000.0

            def nav_and_time(url: str) -> float:
                assert client is not None
                client.command("WebDriver:Navigate", {"url": url})
                res = client.command(
                    "WebDriver:ExecuteScript",
                    {
                        "script": """
                          const t = window.performance.timing;
                          const navStart = t.navigationStart || 0;
                          const end = t.loadEventEnd > 0 ? t.loadEventEnd : t.domComplete;
                          return Math.max(0, end - navStart);
                        """,
                        "args": [],
                    },
                )
                return float(res.get("value", 0.0))

            client.command("WebDriver:Navigate", {"url": f"{base_url}/warmup.html"})
            cold_nav_ms = nav_and_time(f"{base_url}/bench.html")
            client.command("WebDriver:Navigate", {"url": f"{base_url}/warmup.html"})
            warm_nav_ms = nav_and_time(f"{base_url}/bench.html")

            live_navs: Dict[str, float] = {}
            if include_live:
                for live_url in ("https://example.com", "https://www.youtube.com"):
                    t_live = time.perf_counter()
                    client.command("WebDriver:Navigate", {"url": live_url})
                    live_navs[live_url] = (time.perf_counter() - t_live) * 1000.0

            client.command("WebDriver:Navigate", {"url": f"{base_url}/anim.html"})
            client.command(
                "WebDriver:ExecuteScript",
                {
                    "script": """
                      window.__benchFrames = [];
                      window.__benchDone = false;
                      let last = null;
                      const start = performance.now();
                      function step(now) {
                        if (last !== null) {
                          window.__benchFrames.push(now - last);
                        }
                        last = now;
                        window.scrollBy(0, 18);
                        if (now - start < 1200) {
                          requestAnimationFrame(step);
                        } else {
                          window.__benchDone = true;
                        }
                      }
                      requestAnimationFrame(step);
                    """,
                    "args": [],
                },
            )
            deadline = time.perf_counter() + 6.0
            deltas: List[float] = []
            while time.perf_counter() < deadline:
                done_res = client.command(
                    "WebDriver:ExecuteScript",
                    {
                        "script": "return window.__benchDone ? window.__benchFrames : null;",
                        "args": [],
                    },
                )
                val = done_res.get("value")
                if isinstance(val, list) and len(val) > 0:
                    deltas = [float(x) for x in val]
                    break
                time.sleep(0.05)
            if not deltas:
                raise RuntimeError("Firefox requestAnimationFrame pacing loop timed out")
            total_s = sum(deltas) / 1000.0
            avg_fps = (len(deltas) / total_s) if total_s > 0 else 0.0
            p95_ms = percentile(deltas, 0.95)

            try:
                client.command("Marionette:Quit", {})
            except Exception:
                pass
            client.close()
            client = None
            proc.wait(timeout=10)

            return {
                "startup_ms": startup_ms,
                "cold_nav_ms": cold_nav_ms,
                "warm_nav_ms": warm_nav_ms,
                "avg_fps": avg_fps,
                "p95_frame_ms": p95_ms,
                "live_navs": live_navs,
            }
        finally:
            if client is not None:
                client.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# `browser-shell` Driver
# ---------------------------------------------------------------------------

def _run_browser_shell_scenario(
    browser_shell: Path,
    home_dir: Path,
    profile_dir: Path,
    initial_url: str,
    steps: List[Dict[str, Any]],
    timeout_s: float = 60.0,
) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rb-shell-io-") as io_dir:
        io_path = Path(io_dir)
        scen_path = io_path / "scenario.json"
        bench_path = io_path / "bench.json"
        scen_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

        env = dict(os.environ)
        env["HOME"] = str(home_dir)
        env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
        env["GST_AUDIO_SINK"] = "fakesink"
        env["GST_PLUGIN_FEATURE_RANK"] = "osxaudiosink:NONE,fakesink:MAX"
        env["RUST_BROWSER_MUTE_AUDIO"] = "1"

        cmd = [
            str(browser_shell),
            "--engine",
            "servo",
            "--no-restore",
            "--mute-audio",
            "--profile-dir",
            str(profile_dir),
            "--url",
            initial_url,
            "--capture-scenario",
            str(scen_path),
            "--bench-json",
            str(bench_path),
        ]
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
            raise RuntimeError(
                f"browser-shell timed out after {timeout_s}s:\n"
                f"STDOUT:\n{stdout[-1500:]}\nSTDERR:\n{stderr[-1500:]}"
            )
        if proc.returncode != 0:
            raise RuntimeError(
                f"browser-shell exited with {proc.returncode}:\n"
                f"STDOUT:\n{stdout[-1500:]}\nSTDERR:\n{stderr[-1500:]}"
            )
        if not bench_path.is_file():
            raise RuntimeError(f"browser-shell did not write --bench-json at {bench_path}")
        report = json.loads(bench_path.read_text(encoding="utf-8"))
        readbacks = int(report.get("cpu_readback_count", 0))
        if readbacks > 0:
            raise RuntimeError(
                f"Zero-copy invariant violated: cpu_readback_count={readbacks} (expected 0)"
            )
        return report


def _extract_bench_navs(report: Dict[str, Any], needle: str) -> List[float]:
    return [
        float(entry.get("nav_start_to_complete_ms", 0))
        for entry in report.get("navigations", [])
        if needle in str(entry.get("url", ""))
    ]


def benchmark_browser_shell_iteration(
    browser_shell: Path,
    fixture: FixtureServer,
    include_live: bool,
) -> Dict[str, Any]:
    base_url = fixture.base_url
    root = Path(tempfile.mkdtemp(prefix="rb-servo-bench-"))
    try:
        home_dir = root / "home"
        profile_dir = root / "profile"
        home_dir.mkdir(parents=True, exist_ok=True)
        profile_dir.mkdir(parents=True, exist_ok=True)

        steps: List[Dict[str, Any]] = [
            # Mute audio immediately as defense-in-depth alongside --mute-audio.
            {"action": "mute_tab", "muted": True},
            # Bootstrap & capture startup_to_first_frame_ms (allow initial /warmup.html to finish).
            {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 15000},
            {"action": "wait_ms", "ms": 700},
            # 1. Cold navigation to multi-asset /bench.html.
            {"action": "navigate", "url": f"{base_url}/bench.html"},
            {"action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000},
            {"action": "wait_ms", "ms": 800},
            # Navigate away so the next /bench.html load is a full navigation (avoid LoadStatus overlap).
            {"action": "navigate", "url": f"{base_url}/warmup.html"},
            {"action": "wait_for_frames", "min_frames": 1, "timeout_ms": 8000},
            {"action": "wait_ms", "ms": 500},
            # 2. Warm cached navigation to /bench.html.
            {"action": "navigate", "url": f"{base_url}/bench.html"},
            {"action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000},
            {"action": "wait_ms", "ms": 500},
            # 3. Frame pacing & scroll smoothness on /anim.html (~1.8s active loop -> >200 frames so p95 reflects vsync pacing).
            {"action": "navigate", "url": f"{base_url}/anim.html"},
            {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 10000},
        ]
        for _ in range(220):
            steps.append({"action": "scroll", "delta_x": 0.0, "delta_y": -18.0})
            steps.append({"action": "wait_ms", "ms": 8})

        if include_live:
            for live_url in ("https://example.com", "https://www.youtube.com"):
                steps.append({"action": "navigate", "url": live_url})
                steps.append({"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 20000})
                steps.append({"action": "wait_ms", "ms": 400})

        steps.append({"action": "quit"})

        fixture.reset_counts()
        report = _run_browser_shell_scenario(
            browser_shell=browser_shell,
            home_dir=home_dir,
            profile_dir=profile_dir,
            initial_url=f"{base_url}/warmup.html",
            steps=steps,
            timeout_s=75.0 if include_live else 45.0,
        )

        navs = report.get("navigations", [])
        # Chronological navigation sequence on Tab 0:
        #   navs[0]: initial /warmup.html
        #   navs[1]: cold /bench.html
        #   navs[2]: /warmup.html
        #   navs[3]: warm cached /bench.html
        #   navs[4]: /anim.html
        if len(navs) >= 4:
            cold_nav_ms = float(navs[1].get("nav_start_to_complete_ms", 0))
            warm_nav_ms = float(navs[3].get("nav_start_to_complete_ms", 0))
        else:
            bench_navs = _extract_bench_navs(report, "/bench.html")
            if len(bench_navs) < 2:
                raise RuntimeError(
                    f"Expected >= 4 chronological navigations (or >= 2 /bench.html), got {navs}"
                )
            cold_nav_ms = bench_navs[0]
            warm_nav_ms = bench_navs[1]

        live_navs: Dict[str, float] = {}
        if include_live:
            live_list = ["https://example.com", "https://www.youtube.com"]
            if len(navs) >= 5 + len(live_list):
                for offset, live_url in enumerate(live_list):
                    idx = len(navs) - len(live_list) + offset
                    live_navs[live_url] = float(navs[idx].get("nav_start_to_complete_ms", 0))
            else:
                for live_url in live_list:
                    host = live_url.split("://", 1)[1].split("/", 1)[0]
                    vals = _extract_bench_navs(report, host)
                    if vals:
                        live_navs[live_url] = vals[-1]

        return {
            "startup_ms": float(report.get("startup_to_first_frame_ms", 0)),
            "cold_nav_ms": cold_nav_ms,
            "warm_nav_ms": warm_nav_ms,
            "avg_fps": float(report.get("avg_fps", 0.0)),
            "p95_frame_ms": float(report.get("p95_frame_ms", 0.0)),
            "dropped_busy_frames": float(report.get("dropped_busy_frames", 0)),
            "zero_copy_frames": float(report.get("zero_copy_frames", 0)),
            "total_frames": float(report.get("total_frames", 0)),
            "cpu_readback_count": int(report.get("cpu_readback_count", 0)),
            "fcp_ms": report.get("fcp_ms"),
            "lcp_ms": report.get("lcp_ms"),
            "memory_rss_bytes": report.get("memory_rss_bytes"),
            "input_latencies_us": report.get("input_latencies_us"),
            "live_navs": live_navs,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Aggregation & Formatting
# ---------------------------------------------------------------------------

def aggregate_browser_runs(runs: List[Dict[str, Any]], include_live: bool) -> Dict[str, Any]:
    startup = summarize([r["startup_ms"] for r in runs])
    cold = summarize([r["cold_nav_ms"] for r in runs])
    warm = summarize([r["warm_nav_ms"] for r in runs])
    speedups = [
        ((r["cold_nav_ms"] - r["warm_nav_ms"]) / r["cold_nav_ms"] * 100.0)
        if r["cold_nav_ms"] > 0
        else 0.0
        for r in runs
    ]
    fps = summarize([r["avg_fps"] for r in runs])
    p95_frame = summarize([r["p95_frame_ms"] for r in runs])

    out: Dict[str, Any] = {
        "runs_measured": len(runs),
        "startup_ms": startup,
        "cold_nav_ms": cold,
        "warm_nav_ms": warm,
        "warm_speedup_pct": summarize(speedups),
        "avg_fps": fps,
        "p95_frame_ms": p95_frame,
    }
    if "dropped_busy_frames" in runs[0]:
        out["dropped_busy_frames"] = summarize([r["dropped_busy_frames"] for r in runs])
        out["max_cpu_readback_count"] = max(r["cpu_readback_count"] for r in runs)
        out["zero_copy_frames"] = summarize([r["zero_copy_frames"] for r in runs])
    if include_live:
        live_summary: Dict[str, Dict[str, float]] = {}
        for url in ("https://example.com", "https://www.youtube.com"):
            vals = [r["live_navs"][url] for r in runs if url in r.get("live_navs", {})]
            if vals:
                live_summary[url] = summarize(vals)
        out["live_nav_ms"] = live_summary
    return out


def format_table(
    rust_summary: Dict[str, Any],
    ff_summary: Optional[Dict[str, Any]],
) -> str:
    lines: List[str] = []
    header = f"{'Metric':<34} | {'rust-browser (med / p95)':<26} | {'Firefox (med / p95)':<26}"
    lines.append(header)
    lines.append("-" * len(header))

    def fmt_pair(summary: Optional[Dict[str, Any]], key: str, unit: str, decimals: int = 1) -> str:
        if summary is None or key not in summary:
            return "N/A (skipped)"
        m = summary[key]["median"]
        p = summary[key]["p95"]
        return f"{m:.{decimals}f}{unit} / {p:.{decimals}f}{unit}"

    rows = [
        ("Startup to First Frame", "startup_ms", " ms", 1),
        ("Cold Page Load (/bench.html)", "cold_nav_ms", " ms", 1),
        ("Warm Cached Load (/bench.html)", "warm_nav_ms", " ms", 1),
        ("Warm Cache Speedup", "warm_speedup_pct", "%", 1),
        ("Animation+Scroll Avg FPS", "avg_fps", " fps", 1),
        ("Frame Interval p95", "p95_frame_ms", " ms", 2),
    ]
    for label, key, unit, dec in rows:
        rb = fmt_pair(rust_summary, key, unit, dec)
        ff = fmt_pair(ff_summary, key, unit, dec)
        lines.append(f"{label:<34} | {rb:<26} | {ff:<26}")

    dropped_med = rust_summary.get("dropped_busy_frames", {}).get("median", 0.0)
    dropped_p95 = rust_summary.get("dropped_busy_frames", {}).get("p95", 0.0)
    readbacks = rust_summary.get("max_cpu_readback_count", 0)
    lines.append(
        f"{'Dropped Busy Frames (4-buf)':<34} | {f'{dropped_med:.0f} / {dropped_p95:.0f}':<26} | {'-':<26}"
    )
    lines.append(
        f"{'CPU Readbacks (must be 0)':<34} | {f'{readbacks}':<26} | {'-':<26}"
    )

    if "live_nav_ms" in rust_summary:
        for url, rb_stats in rust_summary["live_nav_ms"].items():
            ff_stats = (
                ff_summary.get("live_nav_ms", {}).get(url) if ff_summary else None
            )
            rb_str = f"{rb_stats['median']:.1f} ms / {rb_stats['p95']:.1f} ms"
            ff_str = (
                f"{ff_stats['median']:.1f} ms / {ff_stats['p95']:.1f} ms"
                if ff_stats
                else "N/A"
            )
            lines.append(f"{f'Live Load ({url})':<34} | {rb_str:<26} | {ff_str:<26}")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated benchmark comparing rust-browser (--engine servo) vs Firefox."
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of measured runs (excluding 1 discarded warmup run). Default: 5.",
    )
    parser.add_argument(
        "--browser-shell",
        type=Path,
        default=DEFAULT_BROWSER_SHELL,
        help=f"Path to release browser-shell binary (default: {DEFAULT_BROWSER_SHELL}).",
    )
    parser.add_argument(
        "--firefox-bin",
        type=str,
        default=None,
        help="Optional explicit path to Firefox binary.",
    )
    parser.add_argument(
        "--allow-missing-firefox",
        action="store_true",
        help="Skip Firefox comparison gracefully if Firefox is not installed.",
    )
    parser.add_argument(
        "--include-live",
        action="store_true",
        help="Also benchmark live https://example.com and https://www.youtube.com navigations.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write full machine-readable benchmark JSON results.",
    )
    args = parser.parse_args()

    if args.runs < 1:
        print("--runs must be >= 1", file=sys.stderr)
        return 2

    if not args.browser_shell.is_file():
        print(
            f"Error: release browser-shell binary not found at '{args.browser_shell}'. "
            "Build with `cargo build --release --workspace` first.",
            file=sys.stderr,
        )
        return 1

    firefox_bin = find_firefox_binary(args.firefox_bin)
    if firefox_bin is None and not args.allow_missing_firefox:
        print(
            "Error: Firefox binary not found (checked /Applications/Firefox.app, /usr/bin/firefox, PATH). "
            "Pass --firefox-bin or --allow-missing-firefox.",
            file=sys.stderr,
        )
        return 1

    fixture = FixtureServer(network_rtt_ms=12.0)
    total_iters = args.runs + 1  # 1 warmup + N measured
    rust_runs: List[Dict[str, Any]] = []
    ff_runs: List[Dict[str, Any]] = []

    try:
        print(
            f"Benchmarking rust-browser ({args.browser_shell}) vs Firefox ({firefox_bin or 'skipped'}) "
            f"[1 warmup + {args.runs} measured runs, fixture={fixture.base_url}]",
            flush=True,
        )

        for idx in range(total_iters):
            label = "warmup" if idx == 0 else f"run {idx}/{args.runs}"
            print(f"  [{label}] running rust-browser...", flush=True)
            rb_res = benchmark_browser_shell_iteration(
                browser_shell=args.browser_shell,
                fixture=fixture,
                include_live=args.include_live,
            )
            if idx > 0:
                rust_runs.append(rb_res)

            if firefox_bin is not None:
                print(f"  [{label}] running Firefox...", flush=True)
                ff_res = benchmark_firefox_iteration(
                    firefox_bin=firefox_bin,
                    base_url=fixture.base_url,
                    include_live=args.include_live,
                )
                if idx > 0:
                    ff_runs.append(ff_res)
    finally:
        fixture.close()

    rust_summary = aggregate_browser_runs(rust_runs, include_live=args.include_live)
    ff_summary = (
        aggregate_browser_runs(ff_runs, include_live=args.include_live)
        if ff_runs
        else None
    )

    print()
    print(format_table(rust_summary, ff_summary))
    print()

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "browser_shell": str(args.browser_shell),
            "firefox_bin": str(firefox_bin) if firefox_bin else None,
            "runs_measured": args.runs,
            "warmup_discarded": 1,
            "include_live": args.include_live,
            "rust_browser": {
                "summary": rust_summary,
                "runs": rust_runs,
            },
            "firefox": (
                {"summary": ff_summary, "runs": ff_runs}
                if ff_summary is not None
                else None
            ),
        }
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote JSON benchmark report to {args.json_out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
