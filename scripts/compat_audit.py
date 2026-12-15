#!/usr/bin/env python3
"""Repeatable 4-browser Web Standards Completeness Gap Audit (`rust-browser` vs.
Apple Safari, Mozilla Firefox, and windowed Google Chrome).

Runs ~157 concrete behavioral & capability conformance probes across 14 real-world
categories against an offline deterministic `http://localhost:<port>` server
(including a COOP+COEP cross-origin-isolated subpage, local RFC 6455 WebSocket
echo server, SSE stream, Service Worker, Web Workers, CSP iframe, and real
hand-assembled `.wasm` binaries).

All 4 browsers are strictly muted during every run (`--mute-audio`, GStreamer
`fakesink`, `RUST_BROWSER_MUTE_AUDIO=1`, Firefox `media.volume_scale="0.0"`,
Safari audio-mute patch, and `OfflineAudioContext` for WebAudio probes).

Uses Python 3 standard library only (zero third-party pip dependencies).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import http.server
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BROWSER_SHELL = REPO_ROOT / "target" / "release" / "browser-shell"
DEFAULT_SAFARI_APP = Path("/Applications/Safari.app")
DEFAULT_SAFARIDRIVER = Path("/usr/bin/safaridriver")
DEFAULT_FIREFOX_BIN = Path("/Applications/Firefox.app/Contents/MacOS/firefox")
DEFAULT_CHROME_BIN = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
DEFAULT_MD_OUT = REPO_ROOT / "docs" / "COMPATIBILITY_GAP.md"
DEFAULT_JSON_OUT = REPO_ROOT / "docs" / "compat_audit.json"

ALL_BROWSERS = ("rust_browser", "safari", "firefox", "chrome")
BROWSER_LABELS = {
    "rust_browser": "Damascus (Servo)",
    "safari": "Safari (WebKit)",
    "firefox": "Firefox (Gecko)",
    "chrome": "Chrome (Blink)",
}

CATEGORIES: List[Tuple[str, str]] = [
    ("html5_forms_popovers", "1. HTML5, Forms, Popovers & Dialogs"),
    ("dom_web_components", "2. DOM, Observers & Web Components"),
    ("css_layout", "3. CSS Layout & Responsive"),
    ("css_modern", "4. Modern CSS, Color & Animations"),
    ("web_apis_fetch_streams", "5. Core Web APIs, Fetch & Streams"),
    ("js_intl_crypto", "6. JS Built-ins, Intl & Web Crypto"),
    ("storage_offline", "7. Storage, Caching & Offline"),
    ("workers_concurrency", "8. Workers & Concurrency"),
    ("media_audio_drm", "9. Media, Audio & DRM Surface"),
    ("canvas2d_svg_fonts", "10. Canvas 2D, SVG & Web Fonts"),
    ("graphics_webgl_webgpu", "11. 3D Graphics: WebGL & WebGPU"),
    ("realtime_networking", "12. Real-Time & Networking"),
    ("security_input_a11y", "13. Security, Input, Clipboard & A11y"),
    ("wasm", "14. WebAssembly (WASM)"),
]

# Minimal valid WebAssembly MVP module exporting `add(i32, i32) -> i32`.
WASM_ADD_BYTES = bytes(
    [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,  # magic + v1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,  # type (i32,i32)->i32
        0x03, 0x02, 0x01, 0x00,  # func 0
        0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,  # export "add"
        0x0A, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B,  # body
    ]
)


def muted_env(home_dir: Optional[Path] = None) -> Dict[str, str]:
    env = dict(os.environ)
    if home_dir is not None:
        env["HOME"] = str(home_dir)
        env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["GST_PLUGIN_FEATURE_RANK"] = "osxaudiosink:NONE,fakesink:MAX"
    env["GST_AUDIO_SINK"] = "fakesink"
    env["RUST_BROWSER_MUTE_AUDIO"] = "1"
    env["RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES"] = "1"
    return env


def pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_process_pids_by_name(substr: str) -> set[int]:
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,comm="], text=True, timeout=5)
    except Exception:
        return set()
    pids: set[int] = set()
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and substr in parts[1]:
            try:
                pids.add(int(parts[0]))
            except ValueError:
                pass
    return pids


# ---------------------------------------------------------------------------
# Companion Stdlib RFC 6455 WebSocket Echo Server (for live behavioral WS probe)
# ---------------------------------------------------------------------------

class WsEchoServer:
    """Minimal stdlib RFC 6455 WebSocket echo server bound to localhost:0."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.25)
        self.port = int(self._sock.getsockname()[1])
        self.url = f"ws://localhost:{self.port}/ws"
        self._thread = threading.Thread(target=self._serve, name="compat-ws-echo", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("ws eof")
            buf.extend(chunk)
        return bytes(buf)

    @staticmethod
    def _send_text(conn: socket.socket, payload: bytes) -> None:
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        conn.sendall(bytes(header) + payload)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            req = bytearray()
            while b"\r\n\r\n" not in req and len(req) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req.extend(chunk)
            text = req.decode("latin1", errors="replace")
            ws_key = ""
            for line in text.splitlines():
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
                    break
            if not ws_key:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            conn.sendall(resp.encode("ascii"))

            while not self._stop.is_set():
                b1, b2 = self._recv_exact(conn, 2)
                opcode = b1 & 0x0F
                masked = (b2 & 0x80) != 0
                length = b2 & 0x7F
                if length == 126:
                    length = struct.unpack("!H", self._recv_exact(conn, 2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self._recv_exact(conn, 8))[0]
                mask = self._recv_exact(conn, 4) if masked else b""
                data = self._recv_exact(conn, length)
                if masked:
                    data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                if opcode == 0x8:  # close
                    conn.sendall(b"\x88\x00")
                    break
                if opcode == 0x9:  # ping -> pong
                    conn.sendall(bytes([0x8A, len(data)]) + data)
                    continue
                if opcode == 0x1:  # text echo
                    self._send_text(conn, b"echo:" + data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Companion WebTransport Echo Server (for the live behavioral WebTransport probe)
# ---------------------------------------------------------------------------

WT_ECHO_SERVER_EXAMPLE = "wt_echo_server"
DEFAULT_WT_ECHO_SERVER = REPO_ROOT / "target" / "release" / "examples" / WT_ECHO_SERVER_EXAMPLE
# Longest the audit waits for the fixture to be built when it is missing.
WT_ECHO_SERVER_BUILD_TIMEOUT_S = 300


class WtEchoServer:
    """The `wt_echo_server` example of `privacy-broker`, run as a child process.

    It is a test fixture: a Cargo example, built on request and never bundled with the app.
    `fixture` is what the page gets: `{"url", "hash"}` when the server runs, `{"error"}` when
    it does not. The probe FAILs on an error; it never passes without a live session.
    """

    def __init__(self, build_if_missing: bool = True) -> None:
        self._proc: Optional[subprocess.Popen[str]] = None
        self.fixture: Dict[str, Any] = {"url": "", "hash": [], "error": "not started"}
        try:
            binary = self._locate(build_if_missing)
            self._proc = subprocess.Popen(
                [str(binary)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            assert self._proc.stdout is not None
            ready, _, _ = select.select([self._proc.stdout], [], [], 10.0)
            if not ready:
                raise RuntimeError("the server did not report its port within 10 s")
            info = json.loads(self._proc.stdout.readline())
            self.fixture = {
                # The server listens on IPv4 loopback only; `localhost` may resolve to `::1` first.
                "url": f"https://127.0.0.1:{int(info['port'])}/echo",
                "hash": list(bytes.fromhex(info["cert_sha256"])),
                "error": "",
            }
        except Exception as exc:  # The probe reports this text and fails.
            self.close()
            self.fixture = {"url": "", "hash": [], "error": f"{type(exc).__name__}: {exc}"}

    @staticmethod
    def _locate(build_if_missing: bool) -> Path:
        override = os.environ.get("DAMASCUS_WT_ECHO_SERVER")
        if override:
            if not Path(override).is_file():
                raise FileNotFoundError(f"DAMASCUS_WT_ECHO_SERVER={override} is not a file")
            return Path(override)
        if DEFAULT_WT_ECHO_SERVER.is_file():
            return DEFAULT_WT_ECHO_SERVER
        if not build_if_missing:
            raise FileNotFoundError(f"{DEFAULT_WT_ECHO_SERVER} is not built")
        command = ["cargo", "build", "--release", "-p", "privacy-broker", "--example", WT_ECHO_SERVER_EXAMPLE]
        print(f"[fixture] building the WebTransport echo server: {' '.join(command)}", file=sys.stderr)
        try:
            built = subprocess.run(
                command,
                cwd=REPO_ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=WT_ECHO_SERVER_BUILD_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"building the fixture took longer than {WT_ECHO_SERVER_BUILD_TIMEOUT_S} s; "
                f"build it first with: {' '.join(command)}"
            ) from None
        if built.returncode != 0:
            tail = "\n".join(built.stderr.strip().splitlines()[-15:])
            print(f"[fixture] the build failed:\n{tail}", file=sys.stderr)
            last = tail.splitlines()[-1] if tail else "no output"
            raise RuntimeError(f"building the fixture failed (exit {built.returncode}): {last}")
        if not DEFAULT_WT_ECHO_SERVER.is_file():
            raise FileNotFoundError(f"{DEFAULT_WT_ECHO_SERVER} was not produced by the build")
        return DEFAULT_WT_ECHO_SERVER

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            # The server exits when its stdin closes.
            if proc.stdin is not None:
                proc.stdin.close()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
            proc.wait(timeout=3)


# ---------------------------------------------------------------------------
# In-Page Conformance Probe Suites (`/compat_main.html` + `/compat_isolated.html`)
# ---------------------------------------------------------------------------

def _build_main_html(ws_url: str, wt_fixture: Optional[Dict[str, Any]] = None) -> bytes:
    """Builds the main Secure-Context conformance page (152 probes across 14 categories).

    Five additional cross-origin-isolated probes run on `/compat_isolated.html`
    (total = 157 concrete probes).
    """
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Web Standards Completeness Gap Audit (Main)</title>
  <style>
    body {{ margin: 0; padding: 16px; font-family: sans-serif; }}
    .grid-box {{ display: grid; grid-template-columns: 100px 1fr; width: 300px; }}
    .grid-box > div {{ height: 20px; }}
    .subgrid-outer {{ display: grid; grid-template-columns: 80px 120px; width: 200px; }}
    .subgrid-inner {{ grid-column: 1 / -1; display: grid; grid-template-columns: subgrid; }}
    .flex-box {{ display: flex; gap: 20px; width: 200px; }}
    .flex-a {{ order: 2; width: 40px; height: 20px; }}
    .flex-b {{ order: 1; width: 40px; height: 20px; }}
    .cq-wrap {{ container-type: inline-size; width: 150px; }}
    .cq-child {{ color: rgb(1, 2, 3); width: 50cqw; }}
    @container (min-width: 200px) {{
      .cq-child {{ color: rgb(10, 20, 30); }}
    }}
    .aspect-box {{ width: 120px; aspect-ratio: 2 / 1; }}
    .multicol-box {{ column-count: 2; width: 200px; }}
    .logical-box {{ margin-inline-start: 24px; }}
    .clamp-box {{ width: clamp(50px, 100px, 150px); height: calc(10px + 1rem); }}
    .has-parent {{ color: rgb(5, 5, 5); }}
    .has-parent:has(> .hit) {{ color: rgb(20, 40, 60); }}
    .nest-parent {{
      color: rgb(1, 1, 1);
      & > .nest-child {{ color: rgb(33, 66, 99); }}
    }}
    @layer base, override;
    @layer override {{ .layer-target {{ color: rgb(77, 88, 99); }} }}
    @layer base {{ .layer-target {{ color: rgb(11, 22, 33); }} }}
    @scope (.scope-root) {{ .scope-item {{ color: rgb(44, 55, 66); }} }}
    :root {{ --audit-color: rgb(12, 34, 56); }}
    .var-box {{ color: var(--audit-color, rgb(9, 9, 9)); }}
    .sticky-box {{ position: sticky; top: 10px; }}
    .backdrop-box {{ backdrop-filter: blur(4px); -webkit-backdrop-filter: blur(4px); }}
    .oklch-box {{ color: color-mix(in srgb, rgb(200, 0, 0) 50%, rgb(0, 0, 200)); }}
    .ld-box {{ color-scheme: light; color: light-dark(rgb(12, 13, 14), rgb(200, 201, 202)); }}
    @keyframes auditSpin {{ from {{ opacity: 0.2; }} to {{ opacity: 1; }} }}
    .anim-box {{ animation: auditSpin 0.1s linear; }}
    .trans-box {{ transition: opacity 10ms linear; opacity: 1; }}
  </style>
</head>
<body>
  <div id="sandbox" style="position:relative; width:400px;">
    <div id="grid" class="grid-box"><div id="g1"></div><div id="g2"></div></div>
    <div id="subgrid" class="subgrid-outer">
      <div class="subgrid-inner"><div id="sg1"></div><div id="sg2"></div></div>
    </div>
    <div id="flex" class="flex-box"><div id="fa" class="flex-a"></div><div id="fb" class="flex-b"></div></div>
    <div id="cqWrap" class="cq-wrap"><div id="cqChild" class="cq-child">cq</div></div>
    <div id="aspectBox" class="aspect-box"></div>
    <div id="multiCol" class="multicol-box">a b c d e f g h</div>
    <div id="logicalBox" class="logical-box"></div>
    <div id="clampBox" class="clamp-box"></div>
    <div id="stickyBox" class="sticky-box"></div>
    <div id="hasParent" class="has-parent"><span class="hit">x</span></div>
    <div id="nestParent" class="nest-parent"><span id="nestChild" class="nest-child">y</span></div>
    <div id="layerTarget" class="layer-target">z</div>
    <div class="scope-root"><span id="scopeItem" class="scope-item">s</span></div>
    <div id="varBox" class="var-box">v</div>
    <div id="backdropBox" class="backdrop-box">b</div>
    <div id="oklchBox" class="oklch-box">o</div>
    <div id="ldBox" class="ld-box">ld</div>
    <div id="animBox" class="anim-box">a</div>
    <div id="transBox" class="trans-box">t</div>
    <div id="dsdHost"><template shadowrootmode="open"><span id="dsdInner">dsd-ok</span></template></div>
    <svg id="svgProbe" width="60" height="40" viewBox="0 0 60 40">
      <defs>
        <filter id="svgFilter"><feGaussianBlur id="svgBlur" stdDeviation="2"></feGaussianBlur></filter>
      </defs>
      <rect id="svgRect" x="5" y="5" width="30" height="20" fill="#3b82f6" filter="url(#svgFilter)">
        <animate id="svgAnim" attributeName="x" from="5" to="10" dur="1s" repeatCount="1"></animate>
      </rect>
    </svg>
  </div>
  <pre id="out">running...</pre>
  <script>
  (async function () {{
    const WS_URL = {json.dumps(ws_url)};
    // The WebTransport echo fixture: its URL and certificate digest, or why it is not running.
    const WT_FIXTURE = {json.dumps(wt_fixture or {"url": "", "hash": [], "error": "no fixture configured"})};
    const PROBE_TIMEOUT_MS = 2500;
    const results = [];

    function pass(detail) {{ return {{ status: "PASS", detail: detail || "ok" }}; }}
    function partial(detail) {{ return {{ status: "PARTIAL", detail: detail || "partial" }}; }}
    function fail(detail) {{ return {{ status: "FAIL", detail: detail || "failed" }}; }}

    async function runProbe(id, category, severity, probeType, impact, fn) {{
      const t0 = performance.now();
      let timer = null;
      try {{
        const p = Promise.resolve().then(() => fn());
        const res = await Promise.race([
          p,
          new Promise((resolve) => {{
            timer = setTimeout(() => resolve({{ status: "TIMEOUT", detail: "exceeded " + PROBE_TIMEOUT_MS + "ms" }}), PROBE_TIMEOUT_MS);
          }})
        ]);
        if (timer) clearTimeout(timer);
        const out = (res && typeof res === "object" && res.status)
          ? res
          : (res ? pass("true") : fail("falsy"));
        results.push({{
          id,
          category,
          severity,
          probe_type: probeType,
          impact,
          status: out.status,
          detail: String(out.detail || ""),
          duration_ms: Math.round((performance.now() - t0) * 100) / 100
        }});
      }} catch (err) {{
        if (timer) clearTimeout(timer);
        results.push({{
          id,
          category,
          severity,
          probe_type: probeType,
          impact,
          status: "FAIL",
          detail: "exception: " + (err && err.message ? err.message : String(err)),
          duration_ms: Math.round((performance.now() - t0) * 100) / 100
        }});
      }}
    }}

    // Helper: tiny valid wasm modules
    const WASM_ADD = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,
      0x03,0x02,0x01,0x00,
      0x07,0x07,0x01,0x03,0x61,0x64,0x64,0x00,0x00,
      0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x6a,0x0b
    ]);
    const WASM_I64 = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x07,0x01,0x60,0x02,0x7e,0x7e,0x01,0x7e,
      0x03,0x02,0x01,0x00,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x7c,0x0b
    ]);
    const WASM_MULTIVAL = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x06,0x01,0x60,0x00,0x02,0x7f,0x7f,
      0x03,0x02,0x01,0x00,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x08,0x01,0x06,0x00,0x41,0x07,0x41,0x09,0x0b
    ]);
    const WASM_BULK_MEM = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x05,0x01,0x60,0x00,0x01,0x7f,
      0x03,0x02,0x01,0x00,
      0x05,0x03,0x01,0x00,0x01,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x12,0x01,0x10,0x00,0x41,0x00,0x41,0x2a,0x41,0x04,0xfc,0x0b,0x00,0x41,0x03,0x2d,0x00,0x00,0x0b
    ]);
    const WASM_REFTYPES = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x06,0x01,0x60,0x01,0x6f,0x01,0x6f,
      0x03,0x02,0x01,0x00,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x06,0x01,0x04,0x00,0x20,0x00,0x0b
    ]);
    const WASM_SIMD = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x05,0x01,0x60,0x00,0x01,0x7f,
      0x03,0x02,0x01,0x00,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x12,0x01,0x10,0x00,
      0x41,0x0a,0xfd,0x11,
      0x41,0x20,0xfd,0x11,
      0xfd,0xae,0x01,
      0xfd,0x1b,0x00,
      0x0b
    ]);
    const WASM_GC = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x09,0x02,0x5f,0x01,0x7f,0x00,0x60,0x00,0x01,0x7f,
      0x03,0x02,0x01,0x01,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x0d,0x01,0x0b,0x00,0x41,0x2a,0xfb,0x00,0x00,0xfb,0x02,0x00,0x00,0x0b
    ]);

    // =========================================================================
    // 1. HTML5, Forms, Popovers & Dialogs (12 probes)
    // =========================================================================
    await runProbe("html.dialog_modal", "html5_forms_popovers", "P0", "behavioral",
      "Modern modal dialogs (GitHub, Linear, Stripe, Radix UI)", () => {{
        const d = document.createElement("dialog");
        if (typeof d.showModal !== "function") return fail("showModal missing");
        document.body.appendChild(d);
        try {{
          d.showModal();
          const openOk = d.open === true;
          d.close("confirmed");
          const closeOk = d.open === false && d.returnValue === "confirmed";
          return (openOk && closeOk) ? pass("showModal/close/returnValue ok") : partial("open=" + openOk + " close=" + closeOk);
        }} finally {{ d.remove(); }}
      }});

    await runProbe("html.popover_api", "html5_forms_popovers", "P0", "behavioral",
      "Native dropdowns, tooltips & menus without z-index hacks", () => {{
        const el = document.createElement("div");
        el.setAttribute("popover", "auto");
        document.body.appendChild(el);
        try {{
          if (typeof el.showPopover !== "function") return fail("showPopover missing");
          el.showPopover();
          const matched = el.matches(":popover-open");
          el.hidePopover();
          const closed = !el.matches(":popover-open");
          return (matched && closed) ? pass("show/hide/:popover-open ok") : partial("matched=" + matched + " closed=" + closed);
        }} finally {{ el.remove(); }}
      }});

    await runProbe("html.inert_attribute", "html5_forms_popovers", "P1", "behavioral",
      "Modal focus trapping & accessible background disabling", () => {{
        const d = document.createElement("div");
        if (!("inert" in d)) return fail("HTMLElement.inert missing");
        d.inert = true;
        return (d.hasAttribute("inert") && d.inert === true) ? pass("inert property reflects") : partial("inert reflection mismatch");
      }});

    await runProbe("html.details_exclusive_name", "html5_forms_popovers", "P1", "behavioral",
      "Native CSS/HTML accordions (<details name=...>) ", () => {{
        const d1 = document.createElement("details");
        const d2 = document.createElement("details");
        d1.name = "grp"; d2.name = "grp";
        document.body.append(d1, d2);
        try {{
          d1.open = true;
          d2.open = true;
          if (!("name" in d1)) return fail("HTMLDetailsElement.name missing");
          return (!d1.open && d2.open) ? pass("exclusive group closes sibling") : partial("name prop present but sibling stayed open");
        }} finally {{ d1.remove(); d2.remove(); }}
      }});

    await runProbe("html.template_element", "html5_forms_popovers", "P0", "behavioral",
      "Client-side templating & Web Components", () => {{
        const t = document.createElement("template");
        t.innerHTML = "<span class='t'>hello</span>";
        if (!t.content) return fail("template.content missing");
        const clone = t.content.cloneNode(true);
        const span = clone.querySelector("span.t");
        return (span && span.textContent === "hello") ? pass("DocumentFragment clone ok") : fail("clone failed");
      }});

    await runProbe("html.constraint_validation", "html5_forms_popovers", "P0", "behavioral",
      "HTML form validation across checkout, login & SaaS forms", () => {{
        const f = document.createElement("form");
        const i = document.createElement("input");
        i.type = "email"; i.required = true; i.value = "not-an-email";
        f.appendChild(i);
        document.body.appendChild(f);
        try {{
          const bad = i.checkValidity() === false && i.validity.typeMismatch === true;
          i.value = "a@b.com";
          const good = i.checkValidity() === true;
          i.setCustomValidity("custom");
          const customBad = i.checkValidity() === false && i.validity.customError === true;
          return (bad && good && customBad) ? pass("checkValidity + customValidity ok") : partial("bad=" + bad + " good=" + good + " custom=" + customBad);
        }} finally {{ f.remove(); }}
      }});

    await runProbe("html.formdata_event", "html5_forms_popovers", "P0", "behavioral",
      "Multipart form uploads & JS form submission", () => {{
        const f = document.createElement("form");
        const i = document.createElement("input");
        i.name = "k"; i.value = "v";
        f.appendChild(i);
        let fired = false;
        f.addEventListener("formdata", (e) => {{ fired = true; e.formData.append("extra", "1"); }});
        const fd = new FormData(f);
        return (fd.get("k") === "v" && fired && fd.get("extra") === "1")
          ? pass("FormData + formdata event ok")
          : (fd.get("k") === "v" ? partial("FormData works, formdata event did not fire") : fail("FormData broken"));
      }});

    await runProbe("html.input_modern_types", "html5_forms_popovers", "P1", "behavioral",
      "Date, color & range pickers in dashboards and forms", () => {{
        const types = ["date", "color", "range", "number", "email"];
        const kept = types.filter((t) => {{
          const el = document.createElement("input");
          el.type = t;
          return el.type === t;
        }});
        return kept.length === types.length ? pass("all 5 types retained") : partial("kept=" + kept.join(","));
      }});

    await runProbe("html.datalist_element", "html5_forms_popovers", "P1", "behavioral",
      "Native autocomplete combo boxes", () => {{
        const dl = document.createElement("datalist");
        dl.id = "audit-dl";
        const opt = document.createElement("option");
        opt.value = "rust";
        dl.appendChild(opt);
        const inp = document.createElement("input");
        inp.setAttribute("list", "audit-dl");
        document.body.append(dl, inp);
        try {{
          return (inp.list === dl && dl.options && dl.options.length === 1)
            ? pass("input.list links to datalist")
            : fail("datalist linkage failed");
        }} finally {{ dl.remove(); inp.remove(); }}
      }});

    await runProbe("html.img_lazy_loading", "html5_forms_popovers", "P1", "behavioral",
      "Image lazy loading on content-heavy sites & feeds", () => {{
        const img = document.createElement("img");
        if (!("loading" in img)) return fail("HTMLImageElement.loading missing");
        img.loading = "lazy";
        return img.loading === "lazy" ? pass("img.loading='lazy' ok") : partial("got " + img.loading);
      }});

    await runProbe("html.document_all_annex_b", "html5_forms_popovers", "P1", "behavioral",
      "Legacy enterprise & older web scripts checking `if (document.all)`", () => {{
        const hasAll = "all" in document;
        if (!hasAll) return fail("document.all missing");
        const ok = (typeof document.all === "undefined") && (!document.all) && (document.all == null) && (document.all !== null) && (document.all.length > 0);
        return ok ? pass("Annex-B IsHTMLDDA semantics ok") : partial("typeof=" + typeof document.all + " falsy=" + (!document.all));
      }});

    await runProbe("html.domparser_xmlserializer", "html5_forms_popovers", "P0", "behavioral",
      "HTML/SVG/XML parsing in rich text editors & RSS/SOAP apps", () => {{
        const doc = new DOMParser().parseFromString("<div><p id='a'>hi</p></div>", "text/html");
        const p = doc.getElementById("a");
        const ser = new XMLSerializer().serializeToString(p);
        return (p && p.textContent === "hi" && ser.includes("hi")) ? pass("DOMParser + XMLSerializer ok") : fail("round-trip failed");
      }});

    // =========================================================================
    // 2. DOM, Observers & Web Components (13 probes)
    // =========================================================================
    await runProbe("dom.shadow_dom_v1_slots", "dom_web_components", "P0", "behavioral",
      "YouTube, GitHub, Reddit, Lit, Shoelace, Salesforce LWC", () => {{
        const host = document.createElement("div");
        if (typeof host.attachShadow !== "function") return fail("attachShadow missing");
        const sr = host.attachShadow({{ mode: "open" }});
        sr.innerHTML = "<slot name='a'></slot>";
        const child = document.createElement("span");
        child.slot = "a";
        host.appendChild(child);
        document.body.appendChild(host);
        try {{
          const slot = sr.querySelector("slot");
          const assigned = slot && typeof slot.assignedNodes === "function" ? slot.assignedNodes() : [];
          return (assigned.length === 1 && assigned[0] === child) ? pass("open shadow + slot distribution ok") : partial("assigned=" + assigned.length);
        }} finally {{ host.remove(); }}
      }});

    await runProbe("dom.shadow_dom_closed", "dom_web_components", "P1", "behavioral",
      "Encapsulated widgets & embeddable components", () => {{
        const host = document.createElement("div");
        const sr = host.attachShadow({{ mode: "closed" }});
        return (sr && sr.mode === "closed" && host.shadowRoot === null) ? pass("closed shadowRoot hidden") : fail("closed mode broken");
      }});

    await runProbe("dom.declarative_shadow_dom", "dom_web_components", "P1", "behavioral",
      "SSR Web Components (shadowrootmode='open' in HTML parser)", () => {{
        const host = document.getElementById("dsdHost");
        const sr = host && host.shadowRoot;
        const inner = sr && sr.getElementById("dsdInner");
        return (inner && inner.textContent === "dsd-ok") ? pass("Declarative Shadow DOM parsed") : fail("shadowrootmode template not upgraded");
      }});

    await runProbe("dom.custom_elements_v1", "dom_web_components", "P0", "behavioral",
      "YouTube Polymer, GitHub Catalyst, Reddit, Lit apps", () => {{
        if (!window.customElements || typeof customElements.define !== "function") return fail("customElements missing");
        let connected = false;
        let attrChanged = false;
        class AuditEl extends HTMLElement {{
          static get observedAttributes() {{ return ["data-x"]; }}
          connectedCallback() {{ connected = true; }}
          attributeChangedCallback(n, o, v) {{ if (n === "data-x" && v === "42") attrChanged = true; }}
        }}
        customElements.define("audit-ce-probe", AuditEl);
        const el = document.createElement("audit-ce-probe");
        el.setAttribute("data-x", "42");
        document.body.appendChild(el);
        try {{
          return (connected && attrChanged) ? pass("connected + attributeChanged callbacks ok") : partial("conn=" + connected + " attr=" + attrChanged);
        }} finally {{ el.remove(); }}
      }});

    await runProbe("dom.customized_builtins", "dom_web_components", "P2", "behavioral",
      "Web Components extending native HTML elements (`is=...`)", () => {{
        if (!window.customElements) return fail("customElements missing");
        class AuditBtn extends HTMLButtonElement {{}}
        customElements.define("audit-btn-ext", AuditBtn, {{ extends: "button" }});
        const b = document.createElement("button", {{ is: "audit-btn-ext" }});
        return (b instanceof AuditBtn && b instanceof HTMLButtonElement) ? pass("customized built-in upgraded") : fail("did not upgrade");
      }});

    await runProbe("dom.adopted_stylesheets", "dom_web_components", "P0", "behavioral",
      "Lit, Angular, Fast, modern CSS-in-JS & Shadow DOM styling", () => {{
        if (typeof CSSStyleSheet !== "function" || !("adoptedStyleSheets" in document)) return fail("adoptedStyleSheets missing");
        const sheet = new CSSStyleSheet();
        sheet.replaceSync("#adoptedProbe {{ color: rgb(123, 45, 67); }}");
        const el = document.createElement("div");
        el.id = "adoptedProbe";
        document.body.appendChild(el);
        const prev = document.adoptedStyleSheets;
        try {{
          document.adoptedStyleSheets = [...prev, sheet];
          const col = getComputedStyle(el).color;
          return col === "rgb(123, 45, 67)" ? pass("adoptedStyleSheets applied") : partial("sheet attached, computed=" + col);
        }} finally {{
          document.adoptedStyleSheets = prev;
          el.remove();
        }}
      }});

    await runProbe("dom.mutation_observer", "dom_web_components", "P0", "behavioral",
      "React/Vue/Angular tooling, editors, password managers, extensions", async () => {{
        const target = document.createElement("div");
        document.body.appendChild(target);
        try {{
          const hit = await new Promise((resolve) => {{
            const mo = new MutationObserver((recs) => {{ mo.disconnect(); resolve(recs.length > 0); }});
            mo.observe(target, {{ childList: true, attributes: true }});
            target.setAttribute("data-m", "1");
          }});
          return hit ? pass("MutationObserver delivered record") : fail("no record");
        }} finally {{ target.remove(); }}
      }});

    await runProbe("dom.resize_observer", "dom_web_components", "P0", "behavioral",
      "Charts, virtual lists, Figma/Notion/Slack responsive panes", async () => {{
        if (typeof ResizeObserver !== "function") return fail("ResizeObserver missing");
        const box = document.createElement("div");
        box.style.cssText = "width:50px;height:30px;";
        document.body.appendChild(box);
        try {{
          const w = await new Promise((resolve) => {{
            const ro = new ResizeObserver((entries) => {{
              ro.disconnect();
              resolve(entries[0] ? entries[0].contentRect.width : 0);
            }});
            ro.observe(box);
          }});
          return w >= 49 ? pass("ResizeObserver contentRect.width=" + w) : partial("width=" + w);
        }} finally {{ box.remove(); }}
      }});

    await runProbe("dom.intersection_observer", "dom_web_components", "P0", "behavioral",
      "Infinite scroll, lazy media, analytics, virtualized feeds", async () => {{
        if (typeof IntersectionObserver !== "function") return fail("IntersectionObserver missing");
        const box = document.createElement("div");
        box.style.cssText = "width:40px;height:40px;background:#0f0;";
        document.body.appendChild(box);
        try {{
          const seen = await new Promise((resolve) => {{
            const io = new IntersectionObserver((entries) => {{
              io.disconnect();
              resolve(entries.length > 0 && typeof entries[0].isIntersecting === "boolean");
            }});
            io.observe(box);
          }});
          return seen ? pass("IntersectionObserver delivered entry") : fail("no entry");
        }} finally {{ box.remove(); }}
      }});

    await runProbe("dom.range_selection", "dom_web_components", "P0", "behavioral",
      "Rich text editors (Google Docs, Notion, ProseMirror, Slate)", () => {{
        const p = document.createElement("p");
        p.textContent = "abcdef";
        document.body.appendChild(p);
        try {{
          const r = document.createRange();
          r.setStart(p.firstChild, 1);
          r.setEnd(p.firstChild, 4);
          const sel = window.getSelection();
          sel.removeAllRanges();
          sel.addRange(r);
          return (r.toString() === "bcd" && sel.toString() === "bcd") ? pass("Range + Selection ok") : partial("r=" + r.toString() + " sel=" + sel.toString());
        }} finally {{ p.remove(); }}
      }});

    await runProbe("dom.selectors_is_where_closest", "dom_web_components", "P0", "behavioral",
      "Modern CSS/DOM query libraries & component frameworks", () => {{
        const a = document.getElementById("hasParent");
        const c = a.querySelector(":is(.hit, .nope)");
        const w = document.querySelector(":where(#hasParent) > .hit");
        const cl = c && c.closest("#hasParent");
        return (c && w === c && cl === a) ? pass(":is/:where/closest ok") : fail("selector match failed");
      }});

    await runProbe("dom.check_visibility", "dom_web_components", "P1", "behavioral",
      "UI testing, focus management & accessibility visibility checks", () => {{
        const el = document.createElement("div");
        el.style.display = "none";
        document.body.appendChild(el);
        try {{
          if (typeof el.checkVisibility !== "function") return fail("Element.checkVisibility missing");
          const hidden = el.checkVisibility() === false;
          el.style.display = "block";
          const shown = el.checkVisibility() === true;
          return (hidden && shown) ? pass("checkVisibility true/false ok") : partial("hidden=" + hidden + " shown=" + shown);
        }} finally {{ el.remove(); }}
      }});

    await runProbe("dom.domrect_geometry", "dom_web_components", "P0", "behavioral",
      "Popovers, tooltips, drag-and-drop & canvas coordinate math", () => {{
        if (typeof DOMRect !== "function") return fail("DOMRect missing");
        const r = new DOMRect(10, 20, 30, 40);
        const br = document.getElementById("aspectBox").getBoundingClientRect();
        return (r.right === 40 && r.bottom === 60 && br.width > 0) ? pass("DOMRect + getBoundingClientRect ok") : fail("geometry mismatch");
      }});

    // =========================================================================
    // 3. CSS Layout & Responsive (12 probes)
    // =========================================================================
    await runProbe("css.grid_layout_tracks", "css_layout", "P0", "behavioral",
      "Core modern page & dashboard layout", () => {{
        const r1 = document.getElementById("g1").getBoundingClientRect();
        const r2 = document.getElementById("g2").getBoundingClientRect();
        const ok = Math.abs(r1.width - 100) < 2 && Math.abs(r2.width - 200) < 2 && Math.abs((r2.left - r1.left) - 100) < 2;
        return ok ? pass("100px + 1fr(200px) verified") : fail("r1.w=" + r1.width + " r2.w=" + r2.width);
      }});

    await runProbe("css.subgrid", "css_layout", "P1", "behavioral",
      "Aligned card grids & multi-column design systems", () => {{
        const sup = window.CSS && CSS.supports("grid-template-columns", "subgrid");
        const r1 = document.getElementById("sg1").getBoundingClientRect();
        const r2 = document.getElementById("sg2").getBoundingClientRect();
        const aligned = Math.abs(r1.width - 80) < 2 && Math.abs(r2.width - 120) < 2;
        if (aligned) return pass("subgrid tracks 80px/120px verified");
        return sup ? partial("CSS.supports=true but layout r1=" + r1.width + " r2=" + r2.width) : fail("subgrid unsupported");
      }});

    await runProbe("css.flexbox_gap_order", "css_layout", "P0", "behavioral",
      "Virtually all modern web apps & toolbars", () => {{
        const ra = document.getElementById("fa").getBoundingClientRect();
        const rb = document.getElementById("fb").getBoundingClientRect();
        const ok = rb.left < ra.left && Math.abs((ra.left - rb.right) - 20) < 2;
        return ok ? pass("flex order + 20px gap verified") : fail("ra.left=" + ra.left + " rb.right=" + rb.right);
      }});

    await runProbe("css.position_sticky", "css_layout", "P0", "behavioral",
      "Sticky headers, sidebars, data tables", () => {{
        const pos = getComputedStyle(document.getElementById("stickyBox")).position;
        return (pos === "sticky" || pos === "-webkit-sticky") ? pass("position=" + pos) : fail("got " + pos);
      }});

    await runProbe("css.container_queries", "css_layout", "P0", "behavioral",
      "Component-level responsive design (Tailwind v4, modern UI kits)", () => {{
        const wrap = document.getElementById("cqWrap");
        const child = document.getElementById("cqChild");
        const cSmall = getComputedStyle(child).color;
        wrap.style.width = "260px";
        const cBig = getComputedStyle(child).color;
        wrap.style.width = "150px";
        const sup = window.CSS && CSS.supports("container-type", "inline-size");
        if (cSmall === "rgb(1, 2, 3)" && cBig === "rgb(10, 20, 30)") return pass("@container live flip verified");
        return sup ? partial("supports=true but cSmall=" + cSmall + " cBig=" + cBig) : fail("container queries unsupported");
      }});

    await runProbe("css.container_query_units", "css_layout", "P1", "behavioral",
      "Fluid component typography & sizing (cqw/cqh)", () => {{
        const w = document.getElementById("cqChild").getBoundingClientRect().width;
        const sup = window.CSS && CSS.supports("width", "50cqw");
        if (Math.abs(w - 75) < 3) return pass("50cqw of 150px = " + w + "px");
        return sup ? partial("supports=true, width=" + w) : fail("cqw unsupported");
      }});

    await runProbe("css.aspect_ratio", "css_layout", "P0", "behavioral",
      "Responsive video/image cards without layout shift (CLS)", () => {{
        const r = document.getElementById("aspectBox").getBoundingClientRect();
        return (Math.abs(r.width - 120) < 2 && Math.abs(r.height - 60) < 2) ? pass("120x60 (2/1) verified") : fail("got " + r.width + "x" + r.height);
      }});

    await runProbe("css.multicol", "css_layout", "P1", "behavioral",
      "Article/documentation newspaper columns", () => {{
        const cc = getComputedStyle(document.getElementById("multiCol")).columnCount;
        return cc === "2" ? pass("column-count=2") : fail("got " + cc);
      }});

    await runProbe("css.logical_properties", "css_layout", "P0", "behavioral",
      "Internationalized RTL/LTR layouts & Tailwind logical utilities", () => {{
        const ml = getComputedStyle(document.getElementById("logicalBox")).marginLeft;
        return ml === "24px" ? pass("margin-inline-start -> marginLeft=24px") : fail("got " + ml);
      }});

    await runProbe("css.math_clamp_minmax", "css_layout", "P0", "behavioral",
      "Fluid spacing & responsive typography", () => {{
        const r = document.getElementById("clampBox").getBoundingClientRect();
        return Math.abs(r.width - 100) < 2 ? pass("clamp() width=100px") : fail("got " + r.width);
      }});

    await runProbe("css.calc_mixed_units", "css_layout", "P0", "behavioral",
      "Universal CSS sizing math", () => {{
        const r = document.getElementById("clampBox").getBoundingClientRect();
        return r.height >= 24 && r.height <= 30 ? pass("calc(10px + 1rem)=" + r.height + "px") : fail("got " + r.height);
      }});

    await runProbe("css.anchor_positioning", "css_layout", "P2", "behavioral",
      "CSS-only positioned tooltips & menus (emerging 2025/2026)", () => {{
        const sup = !!(window.CSS && CSS.supports("anchor-name", "--a") && CSS.supports("position-anchor", "--a"));
        if (!sup) return fail("unsupported");
        const wrap = document.createElement("div");
        wrap.style.cssText = "position:relative;width:300px;height:120px;";
        const anc = document.createElement("div");
        anc.style.cssText = "position:absolute;left:20px;top:10px;width:80px;height:40px;anchor-name:--audit-a;";
        const tgt = document.createElement("div");
        tgt.style.cssText = "position:absolute;position-anchor:--audit-a;left:anchor(right);top:anchor(top);width:50px;height:30px;";
        wrap.append(anc, tgt);
        document.body.appendChild(wrap);
        try {{
          const ar = anc.getBoundingClientRect();
          const tr = tgt.getBoundingClientRect();
          const aligned = ar.width > 0 && Math.abs(tr.left - ar.right) <= 2 && Math.abs(tr.top - ar.top) <= 2;
          return aligned
            ? pass("anchor(right)=" + Math.round(tr.left) + "px aligns with anchor.right=" + Math.round(ar.right) + "px")
            : partial("CSS.supports ok but layout did not position target (target.left=" + Math.round(tr.left) + " vs anchor.right=" + Math.round(ar.right) + ")");
        }} finally {{ wrap.remove(); }}
      }});

    // =========================================================================
    // 4. Modern CSS, Color & Animations (14 probes)
    // =========================================================================
    await runProbe("css.has_selector", "css_modern", "P0", "behavioral",
      "Parent/sibling conditional styling across modern sites", () => {{
        const col = getComputedStyle(document.getElementById("hasParent")).color;
        return col === "rgb(20, 40, 60)" ? pass(":has(> .hit) computed color verified") : fail("got " + col);
      }});

    await runProbe("css.nesting", "css_modern", "P1", "behavioral",
      "Native CSS nesting without Sass/PostCSS", () => {{
        const col = getComputedStyle(document.getElementById("nestChild")).color;
        return col === "rgb(33, 66, 99)" ? pass("native & nesting verified") : fail("got " + col);
      }});

    await runProbe("css.cascade_layers", "css_modern", "P0", "behavioral",
      "Tailwind v4, Bootstrap, enterprise design-system resets (@layer)", () => {{
        const col = getComputedStyle(document.getElementById("layerTarget")).color;
        return col === "rgb(77, 88, 99)" ? pass("@layer precedence verified") : fail("got " + col);
      }});

    await runProbe("css.at_scope", "css_modern", "P2", "behavioral",
      "Component-scoped stylesheets (@scope)", () => {{
        const col = getComputedStyle(document.getElementById("scopeItem")).color;
        return col === "rgb(44, 55, 66)" ? pass("@scope verified") : fail("got " + col);
      }});

    await runProbe("css.custom_properties", "css_modern", "P0", "behavioral",
      "Theming, dark mode & design tokens (--var)", () => {{
        const col = getComputedStyle(document.getElementById("varBox")).color;
        return col === "rgb(12, 34, 56)" ? pass("var(--audit-color) resolved") : fail("got " + col);
      }});

    await runProbe("css.register_property", "css_modern", "P1", "behavioral",
      "Animatable typed custom properties (@property / Houdini)", () => {{
        if (!window.CSS || typeof CSS.registerProperty !== "function") return fail("CSS.registerProperty missing");
        CSS.registerProperty({{ name: "--audit-num", syntax: "<number>", inherits: false, initialValue: "7" }});
        const v = getComputedStyle(document.body).getPropertyValue("--audit-num").trim();
        return v === "7" ? pass("CSS.registerProperty initialValue=7") : partial("registered, got '" + v + "'");
      }});

    await runProbe("css.backdrop_filter", "css_modern", "P1", "behavioral",
      "Frosted-glass toolbars, modals & translucent chrome", () => {{
        const cs = getComputedStyle(document.getElementById("backdropBox"));
        const bf = cs.backdropFilter || cs.webkitBackdropFilter || "";
        return bf.includes("blur") ? pass("backdrop-filter=" + bf) : fail("got '" + bf + "'");
      }});

    await runProbe("css.oklch_color_mix", "css_modern", "P1", "behavioral",
      "Tailwind v4 OKLCH palettes & dynamic color-mix() themes", () => {{
        const supOklch = !!(window.CSS && CSS.supports("color", "oklch(0.6 0.15 240)"));
        const col = getComputedStyle(document.getElementById("oklchBox")).color;
        const mixOk = (col.includes("100") && col.includes("0")) || (col.startsWith("color(srgb ") && col.includes("0.39"));
        if (supOklch && mixOk) return pass("oklch + color-mix=" + col);
        return (supOklch || mixOk) ? partial("oklch=" + supOklch + " mix=" + col) : fail("unsupported");
      }});

    await runProbe("css.light_dark_fn", "css_modern", "P2", "behavioral",
      "Single-line light/dark theme tokens", () => {{
        const col = getComputedStyle(document.getElementById("ldBox")).color;
        return col === "rgb(12, 13, 14)" ? pass("light-dark() resolved light branch") : fail("got " + col);
      }});

    await runProbe("css.waapi_element_animate", "css_modern", "P0", "behavioral",
      "Framer Motion, Material/Radix transitions, smooth UI motion", () => {{
        const el = document.getElementById("animBox");
        if (typeof el.animate !== "function") return fail("Element.animate missing");
        const anim = el.animate([{{ opacity: 0.5 }}, {{ opacity: 1 }}], {{ duration: 50 }});
        const ok = anim && typeof anim.cancel === "function" && anim.playState !== undefined;
        if (anim && anim.cancel) anim.cancel();
        return ok ? pass("WAAPI Animation created") : fail("animate() failed");
      }});

    await runProbe("css.transitions_event", "css_modern", "P0", "behavioral",
      "Interactive state transitions & modal unmount hooks", () => {{
        const cs = getComputedStyle(document.getElementById("transBox"));
        const dur = cs.transitionDuration || "";
        return (dur.includes("0.01s") || dur.includes("10ms")) ? pass("transitionDuration=" + dur) : fail("got " + dur);
      }});

    await runProbe("css.view_transitions", "css_modern", "P2", "behavioral",
      "SPA / MPA native animated page transitions", async () => {{
        if (typeof document.startViewTransition !== "function") return fail("missing");
        const hasPseudo = !!(window.CSS && CSS.supports("selector(::view-transition-old(root))"));
        const marker = document.createElement("div");
        marker.textContent = "before";
        document.body.appendChild(marker);
        try {{
          let cbRan = false;
          const vt = document.startViewTransition(() => {{
            cbRan = true;
            marker.textContent = "after";
          }});
          const promisesOk = !!(
            vt &&
            vt.updateCallbackDone && typeof vt.updateCallbackDone.then === "function" &&
            vt.ready && typeof vt.ready.then === "function" &&
            vt.finished && typeof vt.finished.then === "function"
          );
          if (!promisesOk) return fail("ViewTransition missing lifecycle Promises");
          vt.ready.catch(() => {{}});
          vt.finished.catch(() => {{}});
          await Promise.race([
            vt.updateCallbackDone.catch(() => {{}}),
            new Promise((r) => setTimeout(r, 300)),
          ]);
          // Once the transition is ready its pseudo-element tree is there, with the old
          // image fading out. A transition that is skipped before that has no tree to show.
          const ready = await Promise.race([
            vt.ready.then(() => true, () => false),
            new Promise((r) => setTimeout(() => r(false), 1000)),
          ]);
          let hasTree = null;
          if (ready) {{
            try {{
              hasTree = /fade-out/.test(getComputedStyle(
                document.documentElement, "::view-transition-old(root)").animationName);
            }} catch (_) {{ hasTree = false; }}
          }}
          try {{ if (typeof vt.skipTransition === "function") vt.skipTransition(); }} catch (_) {{}}
          const mutated = cbRan && marker.textContent === "after";
          if (mutated && hasPseudo && hasTree === false)
            return partial("lifecycle ok but no ::view-transition-old(root) pseudo-element after ready");
          if (mutated && hasPseudo) return pass("startViewTransition lifecycle + ::view-transition-old(root) ok");
          if (mutated) return partial("JS lifecycle ok but ::view-transition-old(root) pseudo-element unsupported");
          return fail("startViewTransition callback did not execute");
        }} finally {{ marker.remove(); }}
      }});

    await runProbe("css.scroll_driven_animations", "css_modern", "P2", "behavioral",
      "Compositor-driven scroll parallax & reading progress bars", async () => {{
        const sup = !!(window.CSS && CSS.supports("animation-timeline", "scroll()"));
        if (!sup) return fail("unsupported");
        const st = document.createElement("style");
        st.textContent =
          "@keyframes auditScrollFade {{ from {{ opacity: 0; }} to {{ opacity: 1; }} }}" +
          "#auditScrollTarget {{ width:40px;height:40px;background:#38bdf8;opacity:0;" +
          "animation: auditScrollFade 1s linear both; animation-timeline: scroll(nearest); }}";
        const scroller = document.createElement("div");
        scroller.style.cssText = "position:relative;width:100px;height:100px;overflow-y:scroll;";
        const spacer = document.createElement("div");
        spacer.style.cssText = "height:400px;width:100%;";
        const target = document.createElement("div");
        target.id = "auditScrollTarget";
        spacer.appendChild(target);
        scroller.appendChild(spacer);
        document.head.appendChild(st);
        document.body.appendChild(scroller);
        try {{
          const waitFrame = () => new Promise((resolve) => {{
            let done = false;
            const fin = () => {{ if (!done) {{ done = true; resolve(); }} }};
            setTimeout(fin, 80);
            if (typeof requestAnimationFrame === "function") {{
              requestAnimationFrame(() => requestAnimationFrame(fin));
            }}
          }});
          scroller.scrollTop = 0;
          await waitFrame();
          const opStart = parseFloat(getComputedStyle(target).opacity);
          scroller.scrollTop = scroller.scrollHeight - scroller.clientHeight;
          await waitFrame();
          const opEnd = parseFloat(getComputedStyle(target).opacity);
          if (!Number.isNaN(opStart) && !Number.isNaN(opEnd) && opEnd > opStart + 0.25) {{
            return pass("scroll-driven opacity " + opStart.toFixed(2) + "->" + opEnd.toFixed(2));
          }}
          return partial("CSS.supports ok but scrolling did not advance animation (" + opStart.toFixed(2) + "->" + opEnd.toFixed(2) + ")");
        }} finally {{
          scroller.remove();
          st.remove();
        }}
      }});

    await runProbe("css.starting_style", "css_modern", "P2", "capability",
      "Animating display:none -> block & popover/dialog entry", () => {{
        const ok = typeof window.CSSStartingStyleRule === "function" || (window.CSS && CSS.supports("selector(:popover-open)") && (() => {{
          const s = document.createElement("style");
          s.textContent = "@starting-style {{ .ss {{ opacity: 0; }} }}";
          document.head.appendChild(s);
          const len = s.sheet && s.sheet.cssRules ? s.sheet.cssRules.length : 0;
          s.remove();
          return len > 0;
        }})());
        return ok ? pass("@starting-style parsed") : fail("unsupported");
      }});

    // =========================================================================
    // 5. Core Web APIs, Fetch & Streams (14 probes)
    // =========================================================================
    await runProbe("api.fetch_json_headers", "web_apis_fetch_streams", "P0", "behavioral",
      "Universal web networking (REST, GraphQL, SPAs)", async () => {{
        const r = await fetch("/api/echo", {{ headers: {{ "X-Audit": "ok" }} }});
        const j = await r.json();
        const r404 = await fetch("/api/missing");
        return (r.ok && j.ok === true && j.hdr === "ok" && r404.status === 404)
          ? pass("fetch 200+header+JSON+404 ok")
          : fail("unexpected fetch response");
      }});

    await runProbe("api.abort_controller_signal", "web_apis_fetch_streams", "P0", "behavioral",
      "Request cancellation, React Query, SWR, timeouts", () => {{
        if (typeof AbortController !== "function") return fail("AbortController missing");
        const ac = new AbortController();
        let aborted = false;
        ac.signal.addEventListener("abort", () => {{ aborted = true; }});
        ac.abort("done");
        const hasTimeout = typeof AbortSignal.timeout === "function";
        const hasAny = typeof AbortSignal.any === "function";
        if (aborted && hasTimeout && hasAny) return pass("AbortController + timeout + any ok");
        return aborted ? partial("AbortController ok; timeout=" + hasTimeout + " any=" + hasAny) : fail("abort failed");
      }});

    await runProbe("api.readable_stream", "web_apis_fetch_streams", "P0", "behavioral",
      "AI LLM token streaming (ChatGPT/Claude), streaming fetch", async () => {{
        if (typeof ReadableStream !== "function") return fail("ReadableStream missing");
        const rs = new ReadableStream({{
          start(c) {{ c.enqueue("a"); c.enqueue("b"); c.close(); }}
        }});
        const reader = rs.getReader();
        let out = "";
        while (true) {{
          const {{ done, value }} = await reader.read();
          if (done) break;
          out += value;
        }}
        return out === "ab" ? pass("ReadableStream reader='ab'") : fail("got " + out);
      }});

    await runProbe("api.writable_stream_pipeto", "web_apis_fetch_streams", "P0", "behavioral",
      "Streaming file/upload/download pipelines", async () => {{
        if (typeof WritableStream !== "function") return fail("WritableStream missing");
        const chunks = [];
        const rs = new ReadableStream({{ start(c) {{ c.enqueue(1); c.enqueue(2); c.close(); }} }});
        const ws = new WritableStream({{ write(ch) {{ chunks.push(ch); }} }});
        await rs.pipeTo(ws);
        return (chunks.length === 2 && chunks[0] === 1 && chunks[1] === 2) ? pass("pipeTo ok") : fail("chunks=" + chunks);
      }});

    await runProbe("api.transform_stream", "web_apis_fetch_streams", "P0", "behavioral",
      "Streaming decoders, SSE parsers, LLM chunk transforms", async () => {{
        if (typeof TransformStream !== "function") return fail("TransformStream missing");
        const rs = new ReadableStream({{ start(c) {{ c.enqueue("hi"); c.close(); }} }});
        const ts = new TransformStream({{ transform(ch, ctl) {{ ctl.enqueue(ch.toUpperCase()); }} }});
        const r = rs.pipeThrough(ts).getReader();
        const {{ value }} = await r.read();
        return value === "HI" ? pass("TransformStream pipeThrough='HI'") : fail("got " + value);
      }});

    await runProbe("api.compression_stream", "web_apis_fetch_streams", "P1", "behavioral",
      "In-browser gzip/deflate (telemetry, archives, editors)", async () => {{
        if (typeof CompressionStream !== "function" || typeof DecompressionStream !== "function") return fail("CompressionStream missing");
        const src = new Blob(["rust-browser-compression-test-".repeat(20)]).stream();
        const roundtrip = await new Response(src.pipeThrough(new CompressionStream("gzip")).pipeThrough(new DecompressionStream("gzip"))).text();
        return roundtrip.startsWith("rust-browser-compression-test-") ? pass("gzip round-trip ok") : fail("mismatch");
      }});

    await runProbe("api.url_canparse", "web_apis_fetch_streams", "P0", "behavioral",
      "Routing, query parsing & safe URL validation", () => {{
        const u = new URL("https://example.com/a?x=1&y=2");
        const basic = u.searchParams.get("x") === "1" && u.pathname === "/a";
        const cp = typeof URL.canParse === "function" && URL.canParse("https://a.test") && !URL.canParse("not a url");
        if (basic && cp) return pass("URL + URLSearchParams + URL.canParse ok");
        return basic ? partial("URL ok, URL.canParse missing") : fail("URL broken");
      }});

    await runProbe("api.url_pattern", "web_apis_fetch_streams", "P1", "behavioral",
      "SPA routers & Service Worker route matching", () => {{
        if (typeof URLPattern !== "function") return fail("URLPattern missing");
        const p = new URLPattern({{ pathname: "/books/:id" }});
        const m = p.exec("https://example.com/books/42");
        return (m && m.pathname.groups.id === "42") ? pass("URLPattern matched id=42") : fail("match failed");
      }});

    await runProbe("api.structured_clone", "web_apis_fetch_streams", "P0", "behavioral",
      "Deep cloning state, Worker messaging & IndexedDB", () => {{
        if (typeof structuredClone !== "function") return fail("structuredClone missing");
        const obj = {{ m: new Map([["a", 1]]), buf: new Uint8Array([9, 8]).buffer }};
        obj.self = obj;
        const c = structuredClone(obj);
        return (c !== obj && c.self === c && c.m.get("a") === 1 && new Uint8Array(c.buf)[0] === 9) ? pass("cyclic + Map + ArrayBuffer ok") : fail("clone mismatch");
      }});

    await runProbe("api.broadcast_channel", "web_apis_fetch_streams", "P1", "behavioral",
      "Multi-tab auth logout sync & state broadcast (Slack, Discord, SaaS)", async () => {{
        if (typeof BroadcastChannel !== "function") return fail("BroadcastChannel missing");
        const a = new BroadcastChannel("audit-bc");
        const b = new BroadcastChannel("audit-bc");
        try {{
          const msg = await new Promise((resolve) => {{
            b.onmessage = (e) => resolve(e.data);
            a.postMessage("ping-bc");
          }});
          return msg === "ping-bc" ? pass("BroadcastChannel round-trip ok") : fail("got " + msg);
        }} finally {{ a.close(); b.close(); }}
      }});

    await runProbe("api.message_channel", "web_apis_fetch_streams", "P0", "behavioral",
      "React scheduler (MessageChannel), iframe/worker RPC", async () => {{
        if (typeof MessageChannel !== "function") return fail("MessageChannel missing");
        const mc = new MessageChannel();
        const v = await new Promise((resolve) => {{
          mc.port2.onmessage = (e) => resolve(e.data);
          mc.port1.postMessage(99);
        }});
        return v === 99 ? pass("MessageChannel port1->port2 ok") : fail("got " + v);
      }});

    await runProbe("api.text_encoder_decoder", "web_apis_fetch_streams", "P0", "behavioral",
      "Binary protocol decoding, crypto, WASM string interop", () => {{
        const enc = new TextEncoder().encode("héllo🦀");
        const dec = new TextDecoder("utf-8").decode(enc);
        return dec === "héllo🦀" ? pass("UTF-8 emoji round-trip ok") : fail("got " + dec);
      }});

    await runProbe("api.performance_observer", "web_apis_fetch_streams", "P0", "behavioral",
      "RUM telemetry, Core Web Vitals, app profiling", async () => {{
        if (typeof PerformanceObserver !== "function") return fail("PerformanceObserver missing");
        const got = await new Promise((resolve) => {{
          const po = new PerformanceObserver((list) => {{
            const names = list.getEntries().map((e) => e.name);
            if (names.includes("audit-mark")) {{ po.disconnect(); resolve(true); }}
          }});
          po.observe({{ type: "mark", buffered: true }});
          performance.mark("audit-mark");
        }});
        return got ? pass("PerformanceObserver mark received") : fail("no mark");
      }});

    await runProbe("api.microtask_idle_scheduler", "web_apis_fetch_streams", "P1", "behavioral",
      "Framework task scheduling (React/Vue/Angular)", async () => {{
        const hasQm = typeof queueMicrotask === "function";
        const hasRic = typeof requestIdleCallback === "function";
        const hasSched = !!(window.scheduler && typeof window.scheduler.postTask === "function");
        let qmRan = false;
        if (hasQm) await new Promise((r) => queueMicrotask(() => {{ qmRan = true; r(); }}));
        if (qmRan && hasRic) return pass("queueMicrotask + rIC ok (scheduler=" + hasSched + ")");
        return qmRan ? partial("queueMicrotask ok; rIC=" + hasRic + " scheduler=" + hasSched) : fail("queueMicrotask failed");
      }});

    // =========================================================================
    // 6. JS Built-ins, Intl & Web Crypto (11 probes)
    // =========================================================================
    await runProbe("crypto.subtle_sha256", "js_intl_crypto", "P0", "behavioral",
      "OAuth PKCE, Passkeys, E2EE web apps (Proton, Signal, 1Password, GitHub)", async () => {{
        if (!window.crypto || !crypto.subtle) return fail("crypto.subtle missing (isSecureContext=" + window.isSecureContext + ")");
        const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc"));
        const hex = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
        return hex === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
          ? pass("SHA-256 exact match")
          : fail("bad digest " + hex);
      }});

    await runProbe("crypto.subtle_aes_gcm", "js_intl_crypto", "P0", "behavioral",
      "Client-side vault & E2EE messaging (Bitwarden, Proton, Matrix)", async () => {{
        if (!window.crypto || !crypto.subtle) return fail("crypto.subtle missing");
        const key = await crypto.subtle.generateKey({{ name: "AES-GCM", length: 256 }}, false, ["encrypt", "decrypt"]);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const pt = new TextEncoder().encode("secret-payload");
        const ct = await crypto.subtle.encrypt({{ name: "AES-GCM", iv }}, key, pt);
        const dec = new TextDecoder().decode(await crypto.subtle.decrypt({{ name: "AES-GCM", iv }}, key, ct));
        return dec === "secret-payload" ? pass("AES-256-GCM round-trip ok") : fail("mismatch");
      }});

    await runProbe("crypto.subtle_ecdsa", "js_intl_crypto", "P0", "behavioral",
      "JWT verification, WebAuthn/DPoP client signing, wallets", async () => {{
        if (!window.crypto || !crypto.subtle) return fail("crypto.subtle missing");
        const kp = await crypto.subtle.generateKey({{ name: "ECDSA", namedCurve: "P-256" }}, false, ["sign", "verify"]);
        const msg = new TextEncoder().encode("verify-me");
        const sig = await crypto.subtle.sign({{ name: "ECDSA", hash: "SHA-256" }}, kp.privateKey, msg);
        const ok = await crypto.subtle.verify({{ name: "ECDSA", hash: "SHA-256" }}, kp.publicKey, sig, msg);
        return ok ? pass("ECDSA P-256 sign+verify ok") : fail("verify returned false");
      }});

    await runProbe("crypto.random_uuid", "js_intl_crypto", "P0", "behavioral",
      "Session/request/entity ID generation across modern JS apps", () => {{
        if (!window.crypto || typeof crypto.randomUUID !== "function") return fail("crypto.randomUUID missing");
        const u = crypto.randomUUID();
        return /^[0-9a-f]{{8}}-[0-9a-f]{{4}}-4[0-9a-f]{{3}}-[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}$/i.test(u) ? pass(u) : fail("bad uuid " + u);
      }});

    await runProbe("js.intl_core_segmenter", "js_intl_crypto", "P0", "behavioral",
      "Localized dates, currencies & Unicode grapheme segmentation", () => {{
        const d = new Intl.DateTimeFormat("en-US", {{ timeZone: "UTC" }}).format(new Date(0));
        const n = new Intl.NumberFormat("en-US", {{ style: "currency", currency: "USD" }}).format(12.5);
        const hasSeg = typeof Intl.Segmenter === "function";
        const segLen = hasSeg ? Array.from(new Intl.Segmenter("en", {{ granularity: "grapheme" }}).segment("a👨‍👩‍👧‍👦b")).length : -1;
        if (d.includes("1970") && n.includes("12.50") && segLen === 3) return pass("DateTime/Number/Segmenter ok");
        return (d.includes("1970") && n.includes("12.50")) ? partial("core Intl ok; Segmenter=" + hasSeg + " len=" + segLen) : fail("Intl broken");
      }});

    await runProbe("js.intl_duration_format", "js_intl_crypto", "P2", "behavioral",
      "Human-readable localized durations (ES2025/Intl)", () => {{
        if (typeof Intl.DurationFormat !== "function") return fail("Intl.DurationFormat missing");
        const s = new Intl.DurationFormat("en", {{ style: "short" }}).format({{ hours: 1, minutes: 30 }});
        return s.includes("1") && s.includes("30") ? pass(s) : fail("got " + s);
      }});

    await runProbe("js.temporal_api", "js_intl_crypto", "P2", "behavioral",
      "Modern date/time replacement (TC39 Stage 3/4 Temporal)", () => {{
        if (typeof globalThis.Temporal !== "object" || !Temporal.PlainDate) return fail("Temporal missing");
        const d = Temporal.PlainDate.from("2026-12-13").add({{ days: 7 }});
        return d.toString() === "2026-12-20" ? pass("Temporal.PlainDate.add ok") : fail("got " + d);
      }});

    await runProbe("js.es2024_2025_builtins", "js_intl_crypto", "P0", "behavioral",
      "Modern JS apps using Object.groupBy, Promise.withResolvers, Set methods, Iterator helpers", () => {{
        const gOk = typeof Object.groupBy === "function" && Object.groupBy([1, 2, 3], (x) => x % 2)["1"].length === 2;
        const pOk = typeof Promise.withResolvers === "function" && typeof Promise.withResolvers().resolve === "function";
        const sOk = typeof Set.prototype.union === "function" && new Set([1]).union(new Set([2])).size === 2;
        const iOk = typeof Iterator !== "undefined" && typeof Iterator.prototype.map === "function" && [1, 2].values().map((x) => x * 2).toArray().join(",") === "2,4";
        if (gOk && pOk && sOk && iOk) return pass("groupBy+withResolvers+Set+Iterator ok");
        return (gOk || pOk || sOk) ? partial("groupBy=" + gOk + " withResolvers=" + pOk + " set=" + sOk + " iter=" + iOk) : fail("all missing");
      }});

    await runProbe("js.regexp_unicode_lookbehind", "js_intl_crypto", "P0", "behavioral",
      "Markdown/code parsers, form validators & i18n regexes", () => {{
        const re1 = new RegExp("(?<=foo)bar");
        const re2 = new RegExp("\\\\p{{Script=Greek}}+", "u");
        return (re1.test("foobar") && !re1.test("bazbar") && re2.test("αβγ")) ? pass("lookbehind + \\p{{Script}} ok") : fail("regex failed");
      }});

    await runProbe("js.weakref_finalization", "js_intl_crypto", "P1", "behavioral",
      "WASM/Canvas/framework memory caches & resource cleanup", () => {{
        if (typeof WeakRef !== "function" || typeof FinalizationRegistry !== "function") return fail("missing");
        const o = {{ x: 1 }};
        const wr = new WeakRef(o);
        const fr = new FinalizationRegistry(() => {{}});
        fr.register(o, "tok");
        return wr.deref() === o ? pass("WeakRef + FinalizationRegistry ok") : fail("deref failed");
      }});

    await runProbe("js.error_iserror_promise_try", "js_intl_crypto", "P2", "behavioral",
      "ES2025 ergonomics (Error.isError, Promise.try)", () => {{
        const eOk = typeof Error.isError === "function" && Error.isError(new TypeError("x")) && !Error.isError({{}});
        const pOk = typeof Promise.try === "function";
        if (eOk && pOk) return pass("Error.isError + Promise.try ok");
        return (eOk || pOk) ? partial("Error.isError=" + eOk + " Promise.try=" + pOk) : fail("both missing");
      }});

    // =========================================================================
    // 7. Storage, Caching & Offline (10 probes)
    // =========================================================================
    await runProbe("storage.web_storage", "storage_offline", "P0", "behavioral",
      "App preferences, auth tokens & session state", () => {{
        localStorage.setItem("audit_k", "v1");
        sessionStorage.setItem("audit_s", "v2");
        const ok = localStorage.getItem("audit_k") === "v1" && sessionStorage.getItem("audit_s") === "v2";
        localStorage.removeItem("audit_k");
        sessionStorage.removeItem("audit_s");
        return ok ? pass("localStorage + sessionStorage ok") : fail("round-trip failed");
      }});

    await runProbe("storage.document_cookie", "storage_offline", "P0", "behavioral",
      "Session auth, CSRF tokens, site preferences", () => {{
        document.cookie = "audit_c=ok123; path=/; SameSite=Lax";
        const ok = document.cookie.includes("audit_c=ok123");
        document.cookie = "audit_c=; path=/; max-age=0";
        return ok ? pass("document.cookie set/read ok") : fail("cookie not persisted");
      }});

    await runProbe("storage.cookie_store_api", "storage_offline", "P1", "behavioral",
      "Async cookie management in PWAs & Service Workers", async () => {{
        if (!window.cookieStore || typeof cookieStore.set !== "function") return fail("cookieStore missing");
        await cookieStore.set("audit_cs", "val9");
        const got = await cookieStore.get("audit_cs");
        await cookieStore.delete("audit_cs");
        return (got && got.value === "val9") ? pass("CookieStore set/get/delete ok") : fail("got " + JSON.stringify(got));
      }});

    await runProbe("storage.indexeddb", "storage_offline", "P0", "behavioral",
      "Notion, Slack, Gmail, Discord, Figma, Firebase/LocalForage offline DB", async () => {{
        if (!window.indexedDB) return fail("indexedDB missing");
        const dbName = "audit_idb_" + Date.now();
        const val = await new Promise((resolve, reject) => {{
          const req = indexedDB.open(dbName, 1);
          req.onupgradeneeded = () => req.result.createObjectStore("kv");
          req.onerror = () => reject(req.error || new Error("open failed"));
          req.onsuccess = () => {{
            const db = req.result;
            const tx = db.transaction("kv", "readwrite");
            tx.objectStore("kv").put("hello-idb", "k1");
            tx.oncomplete = () => {{
              const tx2 = db.transaction("kv", "readonly");
              const g = tx2.objectStore("kv").get("k1");
              g.onsuccess = () => {{ db.close(); indexedDB.deleteDatabase(dbName); resolve(g.result); }};
              g.onerror = () => reject(g.error);
            }};
            tx.onerror = () => reject(tx.error);
          }};
        }});
        return val === "hello-idb" ? pass("IndexedDB open/put/get ok") : fail("got " + val);
      }});

    await runProbe("storage.cache_api", "storage_offline", "P0", "behavioral",
      "PWAs, offline assets, AI model/WASM caching", async () => {{
        if (!window.caches || typeof caches.open !== "function") return fail("caches API missing");
        const c = await caches.open("audit-cache-v1");
        await c.put("/audit-cached", new Response("cached-body"));
        const m = await c.match("/audit-cached");
        const txt = m ? await m.text() : "";
        await caches.delete("audit-cache-v1");
        return txt === "cached-body" ? pass("Cache API put/match/delete ok") : fail("got '" + txt + "'");
      }});

    await runProbe("storage.service_worker", "storage_offline", "P0", "behavioral",
      "PWAs, offline apps (Google Docs/Notion/Linear), push & background sync", async () => {{
        if (!navigator.serviceWorker || typeof navigator.serviceWorker.register !== "function") return fail("navigator.serviceWorker missing");
        const reg = await navigator.serviceWorker.register("/sw.js", {{ scope: "/" }});
        await navigator.serviceWorker.ready;
        const ok = !!reg;
        await reg.unregister();
        return ok ? pass("ServiceWorker register + ready + unregister ok") : fail("register returned falsy");
      }});

    await runProbe("storage.storage_manager", "storage_offline", "P1", "behavioral",
      "Quota estimation for offline apps & local AI caches", async () => {{
        if (!navigator.storage || typeof navigator.storage.estimate !== "function") return fail("navigator.storage.estimate missing");
        const est = await navigator.storage.estimate();
        return (typeof est.quota === "number" && est.quota > 0) ? pass("quota=" + est.quota) : partial("estimate=" + JSON.stringify(est));
      }});

    await runProbe("storage.opfs", "storage_offline", "P1", "behavioral",
      "High-speed Origin Private File System (SQLite-WASM, VS Code Web, DuckDB)", async () => {{
        if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") return fail("storage.getDirectory missing");
        const root = await navigator.storage.getDirectory();
        const fh = await root.getFileHandle("audit.txt", {{ create: true }});
        await root.removeEntry("audit.txt");
        return fh && fh.name === "audit.txt" ? pass("OPFS getDirectory/getFileHandle ok") : fail("OPFS handle failed");
      }});

    await runProbe("storage.file_system_access", "storage_offline", "P2", "capability",
      "Direct local disk editing (VS Code Web, Photopea, Excalidraw)", () => {{
        return typeof window.showOpenFilePicker === "function" ? pass("showOpenFilePicker present") : fail("missing");
      }});

    await runProbe("storage.blob_filereader", "storage_offline", "P0", "behavioral",
      "File uploads, client downloads & drag-and-drop attachments", async () => {{
        const b = new Blob(["abc123"], {{ type: "text/plain" }});
        const txt = await b.text();
        const ab = await b.arrayBuffer();
        return (txt === "abc123" && ab.byteLength === 6 && typeof FileReader === "function") ? pass("Blob text/arrayBuffer + FileReader ok") : fail("Blob failed");
      }});

    // =========================================================================
    // 8. Workers & Concurrency (5 main probes + 3 isolated probes = 8 total)
    // =========================================================================
    await runProbe("workers.dedicated_classic", "workers_concurrency", "P0", "behavioral",
      "Off-main-thread compute (Figma, VS Code Web, editors, crypto)", async () => {{
        if (typeof Worker !== "function") return fail("Worker missing");
        const w = new Worker("/worker.js");
        try {{
          const reply = await new Promise((resolve, reject) => {{
            w.onmessage = (e) => resolve(e.data);
            w.onerror = (e) => reject(new Error(e.message || "worker error"));
            w.postMessage("hello");
          }});
          return reply === "worker:hello" ? pass("classic Worker round-trip ok") : fail("got " + reply);
        }} finally {{ w.terminate(); }}
      }});

    await runProbe("workers.dedicated_module", "workers_concurrency", "P1", "behavioral",
      "Modern ES-module Vite/Webpack bundled Web Workers", async () => {{
        if (typeof Worker !== "function") return fail("Worker missing");
        const w = new Worker("/worker_mod.js", {{ type: "module" }});
        try {{
          const reply = await new Promise((resolve, reject) => {{
            w.onmessage = (e) => resolve(e.data);
            w.onerror = (e) => reject(new Error(e.message || "mod worker error"));
            w.postMessage("esm");
          }});
          return reply === "mod:esm" ? pass("module Worker round-trip ok") : fail("got " + reply);
        }} finally {{ w.terminate(); }}
      }});

    await runProbe("workers.blob_url", "workers_concurrency", "P0", "behavioral",
      "Inline bundled workers (Monaco, PDF.js, Three.js, Vite)", async () => {{
        const url = URL.createObjectURL(new Blob(["onmessage=e=>postMessage('blob:'+e.data);"], {{ type: "application/javascript" }}));
        const w = new Worker(url);
        try {{
          const reply = await new Promise((resolve, reject) => {{
            w.onmessage = (e) => resolve(e.data);
            w.onerror = (e) => reject(new Error(e.message || "blob worker error"));
            w.postMessage("ok");
          }});
          return reply === "blob:ok" ? pass("Blob URL Worker ok") : fail("got " + reply);
        }} finally {{ w.terminate(); URL.revokeObjectURL(url); }}
      }});

    await runProbe("workers.shared_worker", "workers_concurrency", "P1", "behavioral",
      "Cross-tab shared SQLite/WebSocket coordinators", async () => {{
        if (typeof SharedWorker !== "function") return fail("SharedWorker missing");
        const sw = new SharedWorker("/shared_worker.js");
        const reply = await new Promise((resolve, reject) => {{
          sw.port.onmessage = (e) => resolve(e.data);
          sw.onerror = (e) => reject(new Error(e.message || "shared worker error"));
          sw.port.start();
          sw.port.postMessage("sh");
        }});
        return reply === "shared:sh" ? pass("SharedWorker round-trip ok") : fail("got " + reply);
      }});

    await runProbe("workers.offscreen_canvas", "workers_concurrency", "P1", "behavioral",
      "Off-thread 2D/WebGL rendering (maps, charts, video effects)", () => {{
        if (typeof OffscreenCanvas !== "function") return fail("OffscreenCanvas missing");
        const oc = new OffscreenCanvas(16, 16);
        const ctx = oc.getContext("2d");
        if (!ctx) return partial("OffscreenCanvas exists, 2d context null");
        ctx.fillStyle = "#ff0000";
        ctx.fillRect(0, 0, 16, 16);
        const px = ctx.getImageData(4, 4, 1, 1).data;
        return px[0] === 255 && px[3] === 255 ? pass("OffscreenCanvas 2D draw+read ok") : fail("pixel=" + Array.from(px));
      }});

    // =========================================================================
    // 9. Media, Audio & DRM Surface (11 probes — strictly muted!)
    // =========================================================================
    await runProbe("media.html5_codecs_canplay", "media_audio_drm", "P0", "behavioral",
      "HTML5 video/audio playback (YouTube, X, news, podcasts)", () => {{
        const v = document.createElement("video");
        v.muted = true; v.volume = 0;
        const a = document.createElement("audio");
        a.muted = true; a.volume = 0;
        const h264 = v.canPlayType('video/mp4; codecs="avc1.42E01E"');
        const vp9 = v.canPlayType('video/webm; codecs="vp9"');
        const opus = a.canPlayType('audio/webm; codecs="opus"');
        const av1 = v.canPlayType('video/mp4; codecs="av01.0.04M.08"');
        const info = "h264=" + (h264 || "no") + " vp9=" + (vp9 || "no") + " av1=" + (av1 || "no") + " opus=" + (opus || "no");
        if (h264 && (vp9 || av1) && opus) return pass(info);
        return (h264 || vp9 || opus) ? partial(info) : fail(info);
      }});

    await runProbe("media.mse_mediasource", "media_audio_drm", "P0", "behavioral",
      "Adaptive streaming (YouTube, Twitch, Vimeo, DASH/HLS.js)", () => {{
        const MS = window.MediaSource;
        if (typeof MS !== "function") return fail("MediaSource missing");
        const h264 = MS.isTypeSupported('video/mp4; codecs="avc1.42E01E"');
        const webm = MS.isTypeSupported('video/webm; codecs="vp9"');
        return (h264 || webm) ? pass("MediaSource h264=" + h264 + " vp9=" + webm) : partial("MediaSource present, codecs false");
      }});

    await runProbe("media.managed_mediasource", "media_audio_drm", "P2", "capability",
      "Power-efficient streaming MSE (Safari/iOS)", () => {{
        return typeof window.ManagedMediaSource === "function" ? pass("ManagedMediaSource present") : fail("missing");
      }});

    await runProbe("media.webaudio_offline_render", "media_audio_drm", "P0", "behavioral",
      "Web games, voice/meeting apps, DAWs, audio visualizers (silent OfflineAudioContext)", async () => {{
        const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (typeof OAC !== "function") return fail("OfflineAudioContext missing");
        const ctx = new OAC(1, 1024, 44100);
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        gain.gain.value = 0.5;
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(0);
        const rendered = await ctx.startRendering();
        const ch = rendered.getChannelData(0);
        let maxAbs = 0;
        for (let i = 0; i < ch.length; i++) maxAbs = Math.max(maxAbs, Math.abs(ch[i]));
        return maxAbs > 0.1 ? pass("OfflineAudioContext rendered peak=" + maxAbs.toFixed(2)) : fail("silent output");
      }});

    await runProbe("media.webaudio_worklet", "media_audio_drm", "P1", "behavioral",
      "Low-latency audio DSP & noise suppression (Discord, Meet, Zoom)", async () => {{
        const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (typeof OAC !== "function") return fail("OfflineAudioContext missing");
        if (typeof window.AudioWorkletNode !== "function") return partial("OfflineAudioContext present, AudioWorkletNode missing");
        const ctx = new OAC(1, 512, 44100);
        if (!ctx.audioWorklet || typeof ctx.audioWorklet.addModule !== "function") return partial("AudioWorkletNode present, BaseAudioContext.audioWorklet missing");
        const source = 'registerProcessor("audit-saw", class extends AudioWorkletProcessor {{' +
          ' constructor() {{ super(); this.port.onmessage = (e) => this.port.postMessage({{ echo: e.data, sampleRate }}); }}' +
          ' process(inputs, outputs, parameters) {{' +
          '   const out = outputs[0][0];' +
          '   for (let i = 0; i < out.length; i++) out[i] = ((currentFrame + i) % 64) / 64 * parameters.level[0];' +
          '   return true; }}' +
          ' static get parameterDescriptors() {{ return [{{ name: "level", defaultValue: 1, automationRate: "k-rate" }}]; }} }});';
        const url = URL.createObjectURL(new Blob([source], {{ type: "application/javascript" }}));
        try {{
          await ctx.audioWorklet.addModule(url);
          const node = new AudioWorkletNode(ctx, "audit-saw", {{ numberOfInputs: 0, parameterData: {{ level: 0.5 }} }});
          if (!(node.parameters.get("level") instanceof AudioParam)) return fail("AudioWorkletNode.parameters has no AudioParam");
          const reply = new Promise((resolve) => {{
            node.port.onmessage = (e) => resolve(e.data);
            setTimeout(() => resolve(null), 2000);
          }});
          node.port.postMessage("ping");
          node.connect(ctx.destination);
          const rendered = await ctx.startRendering();
          const ch = rendered.getChannelData(0);
          let wrong = 0;
          let peak = 0;
          for (let i = 0; i < ch.length; i++) {{
            // The shell's fingerprint protection perturbs getChannelData() by a few 1e-6; a wrong sample is off by at least 1/128.
            if (Math.abs(ch[i] - (i % 64) / 128) > 1e-5) wrong++;
            peak = Math.max(peak, Math.abs(ch[i]));
          }}
          if (peak === 0) return fail("AudioWorkletProcessor.process() rendered silence");
          if (wrong > 0) return fail("rendered PCM differs from what process() wrote at " + wrong + " of " + ch.length + " frames");
          const message = await reply;
          if (!message || message.echo !== "ping" || message.sampleRate !== 44100) return fail("no MessagePort reply from the processor");
          return pass("process() rendered " + ch.length + " exact frames (peak=" + peak.toFixed(3) + "), port + AudioParam ok");
        }} finally {{
          URL.revokeObjectURL(url);
        }}
      }});

    await runProbe("media.webcodecs", "media_audio_drm", "P1", "behavioral",
      "Browser video editors, low-latency cloud gaming & streaming", async () => {{
        const names = ["VideoFrame", "AudioData", "EncodedVideoChunk", "EncodedAudioChunk", "ImageDecoder",
          "VideoDecoder", "VideoEncoder", "AudioDecoder", "AudioEncoder"];
        const missing = names.filter((n) => typeof window[n] !== "function");
        if (missing.length === names.length) return fail("WebCodecs missing");
        if (missing.length) return partial("missing: " + missing.join(","));

        // VideoFrame owns a copy of its pixels, reads them back exactly, and is unusable after close().
        const px = new Uint8Array([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 9, 8, 7, 255]);
        const frame = new VideoFrame(px, {{ format: "RGBA", codedWidth: 2, codedHeight: 2, timestamp: 7 }});
        const expectedFrame = Array.from(px);
        px.fill(0);
        const copied = new Uint8Array(frame.allocationSize());
        await frame.copyTo(copied);
        const clone = frame.clone();
        frame.close();
        let closedThrows = false;
        try {{ frame.allocationSize(); }} catch (e) {{ closedThrows = e.name === "InvalidStateError"; }}
        const cloneAlive = clone.codedWidth === 2 && clone.timestamp === 7;
        clone.close();
        const frameOk = copied.length === 16 && expectedFrame.every((v, i) => copied[i] === v) && closedThrows && cloneAlive;

        // ImageDecoder decodes a 2x2 PNG with semi-transparent pixels to exact straight-alpha RGBA.
        const png = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAF0lEQVR4nGP4z8DwHwgbGIC0A5eIHCMAN8IE+mPC/yEAAAAASUVORK5CYII="), (c) => c.charCodeAt(0));
        const imageDecoder = new ImageDecoder({{ type: "image/png", data: png }});
        const image = (await imageDecoder.decode({{ frameIndex: 0 }})).image;
        const rgba = new Uint8Array(image.allocationSize({{ format: "RGBA" }}));
        await image.copyTo(rgba, {{ format: "RGBA" }});
        const expectedImage = [255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 64, 10, 20, 30, 1];
        const imageOk = image instanceof VideoFrame && image.codedWidth === 2 && image.codedHeight === 2 &&
          imageDecoder.tracks.length === 1 && expectedImage.every((v, i) => rgba[i] === v);
        image.close();
        imageDecoder.close();

        // isConfigSupported() answers for the codecs that are really there, and says no to unknown ones.
        const supported = async (codec, config) => (await codec.isConfigSupported(config)).supported === true;
        const audio = {{ sampleRate: 48000, numberOfChannels: 2 }};
        const videoCodecs = [];
        for (const [name, codec] of [["vp8", "vp8"], ["vp9", "vp09.00.10.08"], ["h264", "avc1.42001f"]]) {{
          if (await supported(VideoEncoder, {{ codec, width: 64, height: 48 }}) && await supported(VideoDecoder, {{ codec }})) videoCodecs.push(name);
        }}
        const opus = await supported(AudioEncoder, {{ codec: "opus", ...audio }}) && await supported(AudioDecoder, {{ codec: "opus", ...audio }});
        const bogus = await supported(VideoDecoder, {{ codec: "bogus-codec" }}) || await supported(VideoEncoder, {{ codec: "bogus-codec", width: 64, height: 48 }}) ||
          await supported(AudioDecoder, {{ codec: "bogus-codec", ...audio }}) || await supported(AudioEncoder, {{ codec: "bogus-codec", ...audio }});
        let invalidRejects = false;
        try {{ await VideoDecoder.isConfigSupported({{ codec: "" }}); }} catch (e) {{ invalidRejects = e instanceof TypeError; }}
        const configOk = videoCodecs.length > 0 && opus && !bogus && invalidRejects;

        const detail = "VideoFrame=" + frameOk + " ImageDecoder=" + imageOk + " video=[" + videoCodecs.join(",") + "] opus=" + opus +
          " bogus=" + bogus + " invalidRejects=" + invalidRejects;
        return (frameOk && imageOk && configOk) ? pass(detail) : partial(detail);
      }});

    await runProbe("media.eme_api_surface", "media_audio_drm", "P0", "capability",
      "DRM streaming (Netflix, Disney+, Spotify, Prime Video, Apple TV+)", () => {{
        const fn = typeof navigator.requestMediaKeySystemAccess === "function";
        const mk = typeof window.MediaKeys === "function";
        return (fn && mk) ? pass("EME requestMediaKeySystemAccess + MediaKeys present") : fail("EME API missing");
      }});

    await runProbe("media.eme_clearkey", "media_audio_drm", "P1", "behavioral",
      "W3C baseline EME key-system handshake (`org.w3c.clearkey`)", async () => {{
        if (typeof navigator.requestMediaKeySystemAccess !== "function") return fail("EME missing");
        const access = await navigator.requestMediaKeySystemAccess("org.w3c.clearkey", [
          {{
            initDataTypes: ["keyids"],
            videoCapabilities: [{{ contentType: 'video/webm; codecs="vp9"' }}],
          }},
          {{
            initDataTypes: ["cenc"],
            videoCapabilities: [{{ contentType: 'video/mp4; codecs="avc1.42E01E"' }}],
          }},
          {{
            initDataTypes: ["webm"],
            audioCapabilities: [{{ contentType: 'audio/webm; codecs="opus"' }}],
          }},
        ]);
        const keys = await access.createMediaKeys();
        return keys ? pass("ClearKey MediaKeys created") : fail("createMediaKeys null");
      }});

    await runProbe("media.picture_in_picture", "media_audio_drm", "P1", "capability",
      "Floating video playback (YouTube, Meet, Twitch)", () => {{
        const std = "pictureInPictureEnabled" in document;
        const wk = typeof HTMLVideoElement.prototype.webkitSetPresentationMode === "function";
        return (std || wk) ? pass("std=" + std + " webkit=" + wk) : fail("PiP missing");
      }});

    await runProbe("media.mediarecorder", "media_audio_drm", "P1", "behavioral",
      "In-browser screen/voice recording (Loom, Slack clips, Discord)", async () => {{
        if (typeof window.MediaRecorder !== "function" || typeof window.BlobEvent !== "function") return fail("MediaRecorder missing");
        if (typeof HTMLCanvasElement.prototype.captureStream !== "function") return fail("canvas.captureStream missing");
        if (MediaRecorder.isTypeSupported("video/x-not-a-container")) return fail("isTypeSupported accepts anything");
        const type = ["video/webm", "video/webm;codecs=vp8", "video/x-matroska"].find((t) => MediaRecorder.isTypeSupported(t));
        if (!type) return fail("no recordable video container");
        const canvas = document.createElement("canvas");
        canvas.width = 64; canvas.height = 48;
        const ctx = canvas.getContext("2d");
        let frame = 0, painting = true;
        const paint = () => {{
          if (!painting) return;
          ctx.fillStyle = (frame++ % 2) ? "#e02020" : "#2020e0";
          ctx.fillRect(0, 0, 64, 48);
          requestAnimationFrame(paint);
        }};
        paint();
        const recorder = new MediaRecorder(canvas.captureStream(30), {{ mimeType: type }});
        if (recorder.state !== "inactive") return fail("initial state " + recorder.state);
        const order = [];
        const chunks = [];
        recorder.onstart = () => order.push("start");
        recorder.ondataavailable = (e) => {{ order.push("data"); if (e instanceof BlobEvent && e.data.size > 0) chunks.push(e.data); }};
        const stopped = new Promise((resolve) => {{ recorder.onstop = () => {{ order.push("stop"); resolve(); }}; }});
        recorder.start();
        if (recorder.state !== "recording") return fail("state after start " + recorder.state);
        await new Promise((resolve) => setTimeout(resolve, 450));
        recorder.stop();
        painting = false;
        if (recorder.state !== "inactive") return fail("state after stop " + recorder.state);
        await stopped;
        if (order.join(",") !== "start,data,stop") return fail("event order " + order.join(","));
        const blob = new Blob(chunks, {{ type: recorder.mimeType }});
        if (blob.size === 0) return fail("empty recording");
        const head = new Uint8Array(await blob.slice(0, 4).arrayBuffer());
        const hex = Array.from(head, (b) => b.toString(16).padStart(2, "0")).join("");
        const container = hex === "1a45dfa3" ? "WebM/EBML" : hex === "4f676753" ? "Ogg" : null;
        if (!container) return fail("bad container magic " + hex);
        return pass(container + " " + blob.size + "B " + recorder.mimeType);
      }});

    await runProbe("media.mediasession", "media_audio_drm", "P1", "behavioral",
      "OS media keys & Now Playing controls (macOS/Linux MPRIS)", () => {{
        if (!("mediaSession" in navigator) || typeof MediaMetadata !== "function") return fail("MediaSession missing");
        navigator.mediaSession.metadata = new MediaMetadata({{ title: "Audit" }});
        return navigator.mediaSession.metadata && navigator.mediaSession.metadata.title === "Audit" ? pass("MediaSession metadata set") : partial("set failed");
      }});

    // =========================================================================
    // 10. Canvas 2D, SVG & Web Fonts (9 probes)
    // =========================================================================
    await runProbe("gfx2d.canvas_pixel_readback", "canvas2d_svg_fonts", "P0", "behavioral",
      "Charts, diagrams, PDF.js, Excalidraw, games", () => {{
        const c = document.createElement("canvas");
        c.width = 16; c.height = 16;
        const ctx = c.getContext("2d");
        ctx.fillStyle = "rgb(17, 136, 221)";
        ctx.fillRect(0, 0, 16, 16);
        const px = ctx.getImageData(8, 8, 1, 1).data;
        return (px[0] === 17 && px[1] === 136 && px[2] === 221 && px[3] === 255) ? pass("exact RGBA readback ok") : fail("px=" + Array.from(px));
      }});

    await runProbe("gfx2d.canvas_path2d_roundrect_conic", "canvas2d_svg_fonts", "P1", "behavioral",
      "Modern Canvas UI kits & data visualization", () => {{
        const c = document.createElement("canvas");
        const ctx = c.getContext("2d");
        const pOk = typeof Path2D === "function" && !!new Path2D("M0 0 L10 10");
        const rrOk = typeof ctx.roundRect === "function";
        const cgOk = typeof ctx.createConicGradient === "function";
        if (pOk && rrOk && cgOk) return pass("Path2D + roundRect + conicGradient ok");
        return pOk ? partial("Path2D=" + pOk + " roundRect=" + rrOk + " conic=" + cgOk) : fail("missing");
      }});

    await runProbe("gfx2d.create_image_bitmap", "canvas2d_svg_fonts", "P0", "behavioral",
      "Async off-thread image decode for feeds, Figma, WebGL textures", async () => {{
        if (typeof createImageBitmap !== "function") return fail("createImageBitmap missing");
        const c = document.createElement("canvas");
        c.width = 8; c.height = 8;
        const bmp = await createImageBitmap(c);
        const ok = bmp && bmp.width === 8 && bmp.height === 8;
        if (bmp && bmp.close) bmp.close();
        return ok ? pass("createImageBitmap 8x8 ok") : fail("decode failed");
      }});

    await runProbe("gfx2d.svg_inline_getbbox", "canvas2d_svg_fonts", "P0", "behavioral",
      "Icons, D3/Mermaid charts, diagrams, vector illustrations", () => {{
        const rect = document.getElementById("svgRect");
        if (!rect || typeof rect.getBBox !== "function") return fail("SVG getBBox missing");
        const bb = rect.getBBox();
        return (Math.abs(bb.width - 30) < 0.05 && Math.abs(bb.height - 20) < 0.05) ? pass("SVG getBBox 30x20 ok") : partial("bb=" + bb.width + "x" + bb.height);
      }});

    await runProbe("gfx2d.svg_filters", "canvas2d_svg_fonts", "P1", "behavioral",
      "SVG blur/glow/color effects", () => {{
        const f = document.getElementById("svgBlur");
        return (typeof window.SVGFEGaussianBlurElement === "function" && f instanceof SVGFEGaussianBlurElement)
          ? pass("SVGFEGaussianBlurElement ok")
          : fail("SVG filter element unsupported");
      }});

    await runProbe("gfx2d.svg_smil", "canvas2d_svg_fonts", "P2", "behavioral",
      "Declarative SVG <animate> spinners & vector graphics", async () => {{
        const a = document.getElementById("svgAnim");
        if (typeof window.SVGAnimateElement !== "function" || !(a instanceof SVGAnimateElement)) {{
          return fail("SVG SMIL unsupported");
        }}
        if (typeof a.beginElement !== "function" || typeof a.getSimpleDuration !== "function") {{
          return partial("SVGAnimateElement present but timing methods missing");
        }}
        const ns = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(ns, "svg");
        svg.setAttribute("width", "60");
        svg.setAttribute("height", "30");
        const rFreeze = document.createElementNS(ns, "rect");
        rFreeze.setAttribute("width", "10");
        rFreeze.setAttribute("height", "10");
        const aFreeze = document.createElementNS(ns, "animate");
        aFreeze.setAttribute("attributeName", "width");
        aFreeze.setAttribute("from", "10");
        aFreeze.setAttribute("to", "50");
        aFreeze.setAttribute("dur", "0.04s");
        aFreeze.setAttribute("fill", "freeze");
        aFreeze.setAttribute("begin", "indefinite");
        rFreeze.appendChild(aFreeze);

        const rRemove = document.createElementNS(ns, "rect");
        rRemove.setAttribute("width", "10");
        rRemove.setAttribute("height", "10");
        const aRemove = document.createElementNS(ns, "animate");
        aRemove.setAttribute("attributeName", "width");
        aRemove.setAttribute("from", "10");
        aRemove.setAttribute("to", "50");
        aRemove.setAttribute("dur", "0.04s");
        aRemove.setAttribute("fill", "remove");
        aRemove.setAttribute("begin", "indefinite");
        rRemove.appendChild(aRemove);

        svg.append(rFreeze, rRemove);
        document.body.appendChild(svg);
        try {{
          const dur = aFreeze.getSimpleDuration();
          aFreeze.beginElement();
          aRemove.beginElement();
          await new Promise((r) => setTimeout(r, 120));
          const readWidth = (el) => (
            el.width && el.width.animVal && typeof el.width.animVal.value === "number"
              ? el.width.animVal.value
              : parseFloat(el.getAttribute("width") || "0")
          );
          const wFreeze = readWidth(rFreeze);
          const wRemove = readWidth(rRemove);
          const freezeOk = wFreeze >= 40;
          const removeOk = Math.abs(wRemove - 10) <= 1;
          if (dur > 0 && freezeOk && removeOk) {{
            return pass("SMIL freeze=" + Math.round(wFreeze) + " remove=" + Math.round(wRemove) + " dur=" + dur.toFixed(2) + "s");
          }}
          return partial("SMIL dur=" + dur + " freeze=" + Math.round(wFreeze) + " remove=" + Math.round(wRemove));
        }} finally {{ svg.remove(); }}
      }});

    await runProbe("gfx2d.fontface_loading_api", "canvas2d_svg_fonts", "P0", "behavioral",
      "Web font loading, icon fonts, Figma/Google Docs typography", async () => {{
        if (typeof FontFace !== "function" || !document.fonts) return fail("FontFace/document.fonts missing");
        await document.fonts.ready;
        return pass("FontFace + document.fonts.ready ok");
      }});

    await runProbe("gfx2d.variable_fonts", "canvas2d_svg_fonts", "P1", "capability",
      "Modern variable typography (Inter, Geist, San Francisco)", () => {{
        const ok = !!(window.CSS && CSS.supports("font-variation-settings", '"wght" 550'));
        return ok ? pass("font-variation-settings supported") : fail("unsupported");
      }});

    await runProbe("gfx2d.canvas_filter", "canvas2d_svg_fonts", "P1", "behavioral",
      "Canvas blur/drop-shadow rendering (image editors, games)", () => {{
        const ctx = document.createElement("canvas").getContext("2d");
        if (!("filter" in ctx)) return fail("ctx.filter missing");
        ctx.filter = "blur(2px)";
        return ctx.filter === "blur(2px)" ? pass("ctx.filter='blur(2px)'") : partial("got " + ctx.filter);
      }});

    // =========================================================================
    // 11. 3D Graphics: WebGL & WebGPU (8 probes)
    // =========================================================================
    await runProbe("gfx3d.webgl1_draw_readpixels", "graphics_webgl_webgpu", "P0", "behavioral",
      "Maps (Mapbox/Google Maps), 3D previews, Three.js fallback", () => {{
        const c = document.createElement("canvas");
        c.width = 16; c.height = 16;
        const gl = c.getContext("webgl") || c.getContext("experimental-webgl");
        if (!gl) return fail("webgl context null");
        gl.clearColor(0.0, 1.0, 0.0, 1.0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        const px = new Uint8Array(4);
        gl.readPixels(8, 8, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
        return (px[1] >= 250 && px[3] >= 250) ? pass("WebGL1 clear+readPixels ok") : fail("px=" + Array.from(px));
      }});

    await runProbe("gfx3d.webgl2_vao_glsl300", "graphics_webgl_webgpu", "P0", "behavioral",
      "Figma, Google Earth, Three.js, Unity WebGL, Spline", () => {{
        const c = document.createElement("canvas");
        c.width = 16; c.height = 16;
        const gl = c.getContext("webgl2");
        if (!gl) return fail("webgl2 context null");
        const vao = gl.createVertexArray();
        const vs = gl.createShader(gl.VERTEX_SHADER);
        gl.shaderSource(vs, "#version 300 es\\nvoid main() {{ gl_Position = vec4(0.0); }}");
        gl.compileShader(vs);
        const compiled = gl.getShaderParameter(vs, gl.COMPILE_STATUS);
        return (vao && compiled) ? pass("WebGL2 VAO + GLSL ES 3.00 ok") : fail("vao=" + !!vao + " compiled=" + compiled);
      }});

    await runProbe("gfx3d.webgl_extensions", "graphics_webgl_webgpu", "P1", "behavioral",
      "HDR/float textures & instanced 3D rendering", () => {{
        const gl = document.createElement("canvas").getContext("webgl2");
        if (!gl) return fail("webgl2 null");
        const exts = gl.getSupportedExtensions() || [];
        const hasFloat = !!gl.getExtension("EXT_color_buffer_float");
        return (exts.length > 5 && hasFloat) ? pass(exts.length + " exts, EXT_color_buffer_float ok") : partial("exts=" + exts.length + " float=" + hasFloat);
      }});

    await runProbe("gfx3d.webgpu_surface", "graphics_webgl_webgpu", "P0", "capability",
      "Next-gen GPU compute, WebLLM/ONNX-Web, Babylon/Three WebGPU", () => {{
        return (navigator.gpu && typeof navigator.gpu.requestAdapter === "function") ? pass("navigator.gpu exposed") : fail("navigator.gpu missing");
      }});

    await runProbe("gfx3d.webgpu_adapter", "graphics_webgl_webgpu", "P0", "behavioral",
      "WebGPU hardware adapter negotiation", async () => {{
        if (!navigator.gpu) return fail("navigator.gpu missing");
        const adapter = await navigator.gpu.requestAdapter();
        return adapter ? pass("GPUAdapter acquired") : fail("requestAdapter returned null");
      }});

    await runProbe("gfx3d.webgpu_compute_readback", "graphics_webgl_webgpu", "P0", "behavioral",
      "End-to-end WGSL compute shader execution & GPU->CPU buffer readback", async () => {{
        if (!navigator.gpu) return fail("navigator.gpu missing");
        const adapter = await navigator.gpu.requestAdapter();
        if (!adapter) return fail("no GPUAdapter");
        const device = await adapter.requestDevice();
        const module = device.createShaderModule({{
          code: "@group(0) @binding(0) var<storage, read_write> out: array<u32>; @compute @workgroup_size(1) fn main() {{ out[0] = 42u; }}"
        }});
        const storage = device.createBuffer({{ size: 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC }});
        const readback = device.createBuffer({{ size: 4, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ }});
        const pipeline = device.createComputePipeline({{ layout: "auto", compute: {{ module, entryPoint: "main" }} }});
        const bg = device.createBindGroup({{ layout: pipeline.getBindGroupLayout(0), entries: [{{ binding: 0, resource: {{ buffer: storage }} }}] }});
        const enc = device.createCommandEncoder();
        const passEnc = enc.beginComputePass();
        passEnc.setPipeline(pipeline);
        passEnc.setBindGroup(0, bg);
        passEnc.dispatchWorkgroups(1);
        passEnc.end();
        enc.copyBufferToBuffer(storage, 0, readback, 0, 4);
        device.queue.submit([enc.finish()]);
        await readback.mapAsync(GPUMapMode.READ);
        const val = new Uint32Array(readback.getMappedRange())[0];
        readback.unmap();
        return val === 42 ? pass("WGSL compute output=42") : fail("got " + val);
      }});

    await runProbe("gfx3d.offscreen_webgl", "graphics_webgl_webgpu", "P1", "behavioral",
      "Worker-thread WebGL rendering (maps, 3D editors)", () => {{
        if (typeof OffscreenCanvas !== "function") return fail("OffscreenCanvas missing");
        const gl = new OffscreenCanvas(8, 8).getContext("webgl2");
        return gl ? pass("OffscreenCanvas webgl2 ok") : fail("webgl2 context null");
      }});

    await runProbe("gfx3d.webgl2_ubo", "graphics_webgl_webgpu", "P1", "behavioral",
      "Modern 3D engines using Uniform Buffer Objects", () => {{
        const gl = document.createElement("canvas").getContext("webgl2");
        if (!gl) return fail("webgl2 null");
        const buf = gl.createBuffer();
        gl.bindBuffer(gl.UNIFORM_BUFFER, buf);
        gl.bufferData(gl.UNIFORM_BUFFER, new Float32Array([1, 2, 3, 4]), gl.STATIC_DRAW);
        return (buf && gl.getError() === gl.NO_ERROR) ? pass("WebGL2 UBO bind+upload ok") : fail("gl err=" + gl.getError());
      }});

    // =========================================================================
    // 12. Real-Time & Networking (8 probes)
    // =========================================================================
    await runProbe("net.websocket_echo", "realtime_networking", "P0", "behavioral",
      "Slack, Discord, GitHub live updates, trading/collab apps, HMR", async () => {{
        if (typeof WebSocket !== "function") return fail("WebSocket missing");
        const msg = await new Promise((resolve, reject) => {{
          const ws = new WebSocket(WS_URL);
          ws.onopen = () => ws.send("ping");
          ws.onmessage = (e) => {{ ws.close(); resolve(e.data); }};
          ws.onerror = () => reject(new Error("WebSocket error"));
        }});
        return msg === "echo:ping" ? pass("live WebSocket echo='echo:ping'") : fail("got " + msg);
      }});

    await runProbe("net.eventsource_sse", "realtime_networking", "P0", "behavioral",
      "AI chat streaming, live feeds, build logs (SSE)", async () => {{
        if (typeof EventSource !== "function") return fail("EventSource missing");
        const msg = await new Promise((resolve, reject) => {{
          const es = new EventSource("/sse");
          es.onmessage = (e) => {{ es.close(); resolve(e.data); }};
          es.onerror = () => {{ es.close(); reject(new Error("SSE error")); }};
        }});
        return msg === "sse-ok" ? pass("live EventSource='sse-ok'") : fail("got " + msg);
      }});

    await runProbe("net.webrtc_peerconnection", "realtime_networking", "P0", "behavioral",
      "Google Meet, Discord voice/video, Zoom Web, Slack Huddles, Jitsi", async () => {{
        if (typeof RTCPeerConnection !== "function") return fail("RTCPeerConnection missing");
        const pc = new RTCPeerConnection();
        try {{
          pc.createDataChannel("probe");
          const offer = await pc.createOffer();
          return (offer && offer.type === "offer" && offer.sdp && offer.sdp.includes("v=0"))
            ? pass("RTCPeerConnection createOffer SDP ok")
            : partial("offer incomplete");
        }} finally {{ pc.close(); }}
      }});

    await runProbe("net.webrtc_datachannel_loopback", "realtime_networking", "P0", "behavioral",
      "End-to-end WebRTC ICE/SDP/SCTP peer data exchange", async () => {{
        if (typeof RTCPeerConnection !== "function") return fail("RTCPeerConnection missing");
        const pc1 = new RTCPeerConnection();
        const pc2 = new RTCPeerConnection();
        try {{
          const received = await new Promise(async (resolve, reject) => {{
            const qForPc2 = [];
            const qForPc1 = [];
            let pc2RemoteReady = false;
            let pc1RemoteReady = false;
            pc1.onicecandidate = (e) => {{
              if (!e.candidate) return;
              if (pc2RemoteReady) pc2.addIceCandidate(e.candidate).catch(() => {{}});
              else qForPc2.push(e.candidate);
            }};
            pc2.onicecandidate = (e) => {{
              if (!e.candidate) return;
              if (pc1RemoteReady) pc1.addIceCandidate(e.candidate).catch(() => {{}});
              else qForPc1.push(e.candidate);
            }};
            pc2.ondatachannel = (e) => {{ e.channel.onmessage = (m) => resolve(m.data); }};
            const dc = pc1.createDataChannel("audit");
            dc.onopen = () => dc.send("rtc-ok");
            const offer = await pc1.createOffer();
            await pc1.setLocalDescription(offer);
            await pc2.setRemoteDescription(offer);
            pc2RemoteReady = true;
            for (const c of qForPc2.splice(0)) {{ await pc2.addIceCandidate(c).catch(() => {{}}); }}
            const ans = await pc2.createAnswer();
            await pc2.setLocalDescription(ans);
            await pc1.setRemoteDescription(ans);
            pc1RemoteReady = true;
            for (const c of qForPc1.splice(0)) {{ await pc1.addIceCandidate(c).catch(() => {{}}); }}
          }});
          return received === "rtc-ok" ? pass("loopback RTCDataChannel='rtc-ok'") : fail("got " + received);
        }} finally {{ pc1.close(); pc2.close(); }}
      }});

    await runProbe("net.media_devices", "realtime_networking", "P0", "capability",
      "Camera/microphone/screen capture API surface for video calls", () => {{
        const md = navigator.mediaDevices;
        if (!md) return fail("navigator.mediaDevices missing");
        const gum = typeof md.getUserMedia === "function";
        const gdm = typeof md.getDisplayMedia === "function";
        return (gum && gdm) ? pass("getUserMedia + getDisplayMedia present") : partial("gum=" + gum + " gdm=" + gdm);
      }});

    await runProbe("net.webtransport", "realtime_networking", "P2", "behavioral",
      "HTTP/3 QUIC low-latency streams & datagrams", async () => {{
        if (typeof WebTransport !== "function") return fail("WebTransport missing");
        const thrown = (fn) => {{ try {{ fn(); return "no-throw"; }} catch (e) {{ return e.name; }} }};
        // URL validation: https only, no fragment; pinned certificates need a dedicated connection.
        const httpErr = thrown(() => new WebTransport("http://localhost:1/wt"));
        const fragErr = thrown(() => new WebTransport("https://localhost:1/wt#frag"));
        const poolErr = thrown(() => new WebTransport("https://localhost:1/wt", {{
          allowPooling: true,
          serverCertificateHashes: [{{ algorithm: "sha-256", value: new Uint8Array(32) }}]
        }}));
        if (httpErr !== "SyntaxError" || fragErr !== "SyntaxError" || poolErr !== "NotSupportedError") {{
          return fail("validation: http=" + httpErr + " fragment=" + fragErr + " pooling+hashes=" + poolErr);
        }}
        const err = new WebTransportError("probe", {{ source: "stream", streamErrorCode: 3 }});
        if (!(err instanceof DOMException) || err.name !== "WebTransportError" || err.source !== "stream" || err.streamErrorCode !== 3) {{
          return fail("WebTransportError: name=" + err.name + " source=" + err.source + " code=" + err.streamErrorCode);
        }}
        // Real construction. Nothing is awaited from the network: the session is closed while
        // it is still connecting, which the spec defines without any server involved.
        const wt = new WebTransport("https://localhost:1/wt");
        const dg = wt.datagrams;
        const surface = {{
          promises: wt.ready instanceof Promise && wt.closed instanceof Promise,
          datagrams: dg instanceof WebTransportDatagramDuplexStream
            && dg.readable instanceof ReadableStream && typeof dg.maxDatagramSize === "number"
            // Editor's Draft: createWritable(); older shipped surface: a single writable.
            && (typeof dg.createWritable === "function" ? dg.createWritable() : dg.writable) instanceof WritableStream,
          incoming: wt.incomingBidirectionalStreams instanceof ReadableStream
            && wt.incomingUnidirectionalStreams instanceof ReadableStream,
          create: typeof wt.createBidirectionalStream === "function"
            && typeof wt.createUnidirectionalStream === "function"
        }};
        const missing = Object.keys(surface).filter((k) => !surface[k]);
        if (missing.length) {{ wt.close(); return fail("surface missing: " + missing.join(",")); }}
        dg.incomingMaxAge = 250;
        const maxAge = dg.incomingMaxAge;
        wt.close();
        const readyErr = await wt.ready.then(() => null, (e) => e);
        const closedErr = await wt.closed.then(() => null, (e) => e);
        const sessionErr = (e) => e instanceof WebTransportError && e.source === "session";
        if (!sessionErr(readyErr) || !sessionErr(closedErr)) {{
          return fail("close() while connecting: ready=" + (readyErr && readyErr.name) + " closed=" + (closedErr && closedErr.name));
        }}
        const afterClose = await wt.createBidirectionalStream().then(() => "resolved", (e) => e.name);
        if (afterClose !== "InvalidStateError") return fail("createBidirectionalStream after close: " + afterClose);
        if (maxAge !== 250) return partial("incomingMaxAge=" + maxAge);

        // A real session with the echo fixture: without it there is nothing to pass.
        if (!WT_FIXTURE.url) return fail("WebTransport echo fixture is not running: " + WT_FIXTURE.error);
        // The whole exchange gets less time than a probe has, so that a session that hangs
        // is reported here, with the step it hung at, and not as a bare probe timeout.
        const liveDeadline = performance.now() + Math.max(500, PROBE_TIMEOUT_MS - 700);
        const within = (promise, what) => Promise.race([promise, new Promise((_, reject) =>
          setTimeout(() => reject(new Error("timed out waiting for " + what)),
            Math.max(0, liveDeadline - performance.now())))]);
        const enc = new TextEncoder(), dec = new TextDecoder();
        const live = new WebTransport(WT_FIXTURE.url, {{
          serverCertificateHashes: [{{ algorithm: "sha-256", value: new Uint8Array(WT_FIXTURE.hash) }}]
        }});
        try {{
          await within(live.ready, "ready");
          // A bidirectional stream: write, finish, and read the echo to its end.
          const bidi = await within(live.createBidirectionalStream(), "createBidirectionalStream");
          const streamWriter = bidi.writable.getWriter();
          await within(streamWriter.write(enc.encode("audit-stream")), "stream write");
          await within(streamWriter.close(), "stream close");
          const streamReader = bidi.readable.getReader();
          let echoed = "";
          for (;;) {{
            const {{ value, done }} = await within(streamReader.read(), "stream read");
            if (done) break;
            echoed += dec.decode(value, {{ stream: true }});
          }}
          if (echoed !== "bi-echo:audit-stream") return fail("stream echo: " + JSON.stringify(echoed));
          // A datagram: unreliable, so it is sent again until its echo arrives.
          const liveDg = live.datagrams;
          const dgWriter = (typeof liveDg.createWritable === "function" ? liveDg.createWritable() : liveDg.writable).getWriter();
          const dgReader = liveDg.readable.getReader();
          let dgEcho = null;
          const dgRead = dgReader.read().then((r) => {{ dgEcho = r.value ? dec.decode(r.value) : ""; }});
          for (let i = 0; i < 40 && dgEcho === null; i++) {{
            await within(dgWriter.write(enc.encode("audit-datagram")), "datagram write");
            await Promise.race([dgRead, new Promise((resolve) => setTimeout(resolve, 100))]);
          }}
          if (dgEcho !== "echo:audit-datagram") return fail("datagram echo: " + JSON.stringify(dgEcho));
          live.close({{ closeCode: 7, reason: "audit done" }});
          const info = await within(live.closed, "closed");
          if (info.closeCode !== 7 || info.reason !== "audit done") {{
            return fail("closed: code=" + info.closeCode + " reason=" + info.reason);
          }}
        }} catch (e) {{
          try {{ live.close(); }} catch (_) {{}}
          return fail("live session: " + e);
        }}
        return pass("URL validation + WebTransportError + surface + close() semantics + live session: stream echo, datagram echo, close code");
      }});

    await runProbe("net.send_beacon", "realtime_networking", "P1", "behavioral",
      "Reliable unload analytics & session flush", () => {{
        if (typeof navigator.sendBeacon !== "function") return fail("sendBeacon missing");
        return navigator.sendBeacon("/api/beacon", "ok") === true ? pass("sendBeacon queued") : fail("returned false");
      }});

    await runProbe("net.xhr_arraybuffer", "realtime_networking", "P0", "behavioral",
      "Legacy apps & upload progress bars (XMLHttpRequest)", async () => {{
        const len = await new Promise((resolve, reject) => {{
          const xhr = new XMLHttpRequest();
          xhr.open("GET", "/api/echo");
          xhr.responseType = "arraybuffer";
          xhr.onload = () => resolve(xhr.response ? xhr.response.byteLength : 0);
          xhr.onerror = () => reject(new Error("xhr error"));
          xhr.send();
        }});
        return len > 5 ? pass("XHR arraybuffer bytes=" + len) : fail("len=" + len);
      }});

    // =========================================================================
    // 13. Security, Input, Clipboard & A11y (15 main + 1 isolated = 16 probes)
    // =========================================================================
    await runProbe("sec.csp_inline_blocking", "security_input_a11y", "P0", "behavioral",
      "XSS defense (Content-Security-Policy enforcement)", async () => {{
        const ifr = document.createElement("iframe");
        ifr.style.display = "none";
        document.body.appendChild(ifr);
        try {{
          const res = await new Promise((resolve) => {{
            const onMsg = (e) => {{
              if (e.data && e.data.type === "csp-probe") {{
                window.removeEventListener("message", onMsg);
                resolve(e.data);
              }}
            }};
            window.addEventListener("message", onMsg);
            ifr.src = "/csp_probe.html";
          }});
          return (res.inlineRan === false) ? pass("inline script blocked (violationEvent=" + res.violationFired + ")") : fail("CSP FAILED: inline script executed!");
        }} finally {{ ifr.remove(); }}
      }});

    await runProbe("sec.trusted_types", "security_input_a11y", "P2", "behavioral",
      "DOM XSS mitigation (Google Workspace, Gmail, YouTube)", () => {{
        if (!window.trustedTypes || typeof trustedTypes.createPolicy !== "function") return fail("trustedTypes missing");
        const p = trustedTypes.createPolicy("audit-tt", {{ createHTML: (s) => s }});
        return String(p.createHTML("<b>x</b>")) === "<b>x</b>" ? pass("TrustedTypes createPolicy ok") : fail("policy failed");
      }});

    await runProbe("sec.is_secure_context", "security_input_a11y", "P0", "behavioral",
      "Secure Context gating on localhost/HTTPS (Crypto, SW, WebGPU, WebAuthn)", () => {{
        return window.isSecureContext === true ? pass("isSecureContext=true on localhost") : fail("isSecureContext=" + window.isSecureContext);
      }});

    await runProbe("sec.permissions_api", "security_input_a11y", "P1", "behavioral",
      "Pre-flight permission status checks (camera, mic, clipboard, notifications)", async () => {{
        if (!navigator.permissions || typeof navigator.permissions.query !== "function") return fail("navigator.permissions missing");
        const st = await navigator.permissions.query({{ name: "notifications" }});
        return (st && typeof st.state === "string") ? pass("notifications.state=" + st.state) : fail("bad status");
      }});

    await runProbe("sec.webauthn_passkeys", "security_input_a11y", "P0", "capability",
      "Passkeys & hardware security keys (GitHub, Google, Apple, 1Password, banking)", async () => {{
        if (!navigator.credentials || typeof window.PublicKeyCredential !== "function") return fail("WebAuthn/PublicKeyCredential missing");
        const hasUvpa = typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function";
        const uvpa = hasUvpa ? await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable() : false;
        return pass("PublicKeyCredential present (platformAuth=" + uvpa + ")");
      }});

    await runProbe("sec.sanitizer_sethtml", "security_input_a11y", "P2", "capability",
      "Built-in HTML Sanitizer API (`Element.prototype.setHTML`)", () => {{
        return typeof Element.prototype.setHTML === "function" ? pass("Element.setHTML present") : fail("missing");
      }});

    await runProbe("sec.sri_integrity_attr", "security_input_a11y", "P1", "capability",
      "Subresource Integrity (`<script integrity=...>`) ", () => {{
        const s = document.createElement("script");
        return ("integrity" in s) ? pass("script.integrity supported") : fail("missing");
      }});

    await runProbe("sec.referrer_policy_attr", "security_input_a11y", "P1", "behavioral",
      "Privacy-preserving referrer trimming on links/fetch", () => {{
        const a = document.createElement("a");
        if (!("referrerPolicy" in a)) return fail("referrerPolicy missing");
        a.referrerPolicy = "no-referrer";
        return a.referrerPolicy === "no-referrer" ? pass("referrerPolicy reflects") : partial("got " + a.referrerPolicy);
      }});

    await runProbe("input.pointer_events", "security_input_a11y", "P0", "behavioral",
      "Unified mouse/pen/trackpad/touch drag & canvas interactions (Figma, Miro, maps)", () => {{
        if (typeof window.PointerEvent !== "function") return fail("PointerEvent missing");
        const ev = new PointerEvent("pointerdown", {{ pointerId: 1, pointerType: "mouse", pressure: 0.5 }});
        return (ev.pointerId === 1 && ev.pointerType === "mouse") ? pass("PointerEvent constructed") : fail("props mismatch");
      }});

    await runProbe("input.wheel_event", "security_input_a11y", "P0", "behavioral",
      "Smooth trackpad scroll & pinch-zoom canvas controls", () => {{
        if (typeof window.WheelEvent !== "function") return fail("WheelEvent missing");
        const ev = new WheelEvent("wheel", {{ deltaY: -120, deltaMode: 0 }});
        return ev.deltaY === -120 ? pass("WheelEvent ok") : fail("mismatch");
      }});

    await runProbe("input.async_clipboard_api", "security_input_a11y", "P0", "capability",
      "Copy-code buttons, Figma/Docs/Notion rich copy & paste", () => {{
        const c = navigator.clipboard;
        if (!c) return fail("navigator.clipboard missing");
        const ok = typeof c.writeText === "function" && typeof c.readText === "function";
        const hasItem = typeof window.ClipboardItem === "function";
        if (ok && hasItem) return pass("clipboard writeText/readText + ClipboardItem present");
        return ok ? partial("text clipboard present, ClipboardItem missing") : fail("methods missing");
      }});

    await runProbe("input.fullscreen_api", "security_input_a11y", "P0", "capability",
      "Video players, presentations, cloud games", () => {{
        const std = typeof Element.prototype.requestFullscreen === "function" && "fullscreenElement" in document;
        const wk = typeof Element.prototype.webkitRequestFullscreen === "function";
        return (std || wk) ? pass("std=" + std + " webkit=" + wk) : fail("Fullscreen API missing");
      }});

    await runProbe("input.visual_viewport", "security_input_a11y", "P1", "behavioral",
      "Pinch-zoom & floating toolbar positioning", () => {{
        const vv = window.visualViewport;
        return (vv && typeof vv.width === "number" && vv.width > 0) ? pass("visualViewport=" + Math.round(vv.width) + "x" + Math.round(vv.height)) : fail("visualViewport missing");
      }});

    await runProbe("input.navigation_api", "security_input_a11y", "P2", "behavioral",
      "Modern SPA History replacement (`window.navigation`)", async () => {{
        if (!window.navigation || typeof window.navigation.navigate !== "function" || typeof window.navigation.entries !== "function") {{
          return fail("missing");
        }}
        const origUrl = location.pathname + location.search + location.hash;
        const beforeLen = navigation.entries().length;
        let eventFired = false;
        let intercepted = false;
        const onNav = (e) => {{
          if (e && e.destination && e.destination.url && e.destination.url.includes("#nav-audit-2")) {{
            eventFired = true;
            if (e.canIntercept && typeof e.intercept === "function") {{
              e.intercept({{ handler: async () => {{ intercepted = true; }} }});
            }}
          }}
        }};
        navigation.addEventListener("navigate", onNav);
        try {{
          history.pushState({{ p: 1 }}, "", "#nav-audit-1");
          const afterPush = navigation.entries();
          const pushSynced = afterPush.length > beforeLen && afterPush.some((e) => e && e.url && e.url.includes("#nav-audit-1"));
          const res = navigation.navigate("#nav-audit-2");
          if (res && res.committed) res.committed.catch(() => {{}});
          if (res && res.finished) {{
            await Promise.race([
              res.finished.catch(() => {{}}),
              new Promise((r) => setTimeout(r, 250)),
            ]);
          }}
          if (pushSynced && eventFired && intercepted) {{
            return pass("pushState synced + navigate/intercept ok");
          }}
          if (pushSynced || eventFired) {{
            return partial("pushSynced=" + pushSynced + " eventFired=" + eventFired + " intercepted=" + intercepted);
          }}
          return fail("window.navigation disconnected from history/navigate");
        }} finally {{
          navigation.removeEventListener("navigate", onNav);
          try {{ history.replaceState(null, "", origUrl); }} catch (_) {{}}
        }}
      }});

    await runProbe("a11y.aria_reflection", "security_input_a11y", "P1", "behavioral",
      "Screen readers, VoiceOver/AT-SPI & accessible web components (ARIA reflection)", () => {{
        const d = document.createElement("div");
        if (!("role" in d) || !("ariaLabel" in d)) return fail("ARIA reflection (element.role/ariaLabel) missing");
        d.role = "button";
        d.ariaLabel = "Save";
        return (d.getAttribute("role") === "button" && d.getAttribute("aria-label") === "Save") ? pass("role + ariaLabel reflection ok") : partial("reflection mismatch");
      }});

    // =========================================================================
    // 14. WebAssembly (10 main probes + 1 isolated threads probe = 11 total)
    // =========================================================================
    await runProbe("wasm.core_mvp", "wasm", "P0", "behavioral",
      "All WebAssembly apps (Figma, Photoshop Web, games, codecs)", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_ADD);
        return instance.exports.add(2, 3) === 5 ? pass("add(2,3)=5") : fail("bad result");
      }});

    await runProbe("wasm.instantiate_streaming", "wasm", "P0", "behavioral",
      "Fast streaming compilation of large .wasm bundles", async () => {{
        if (typeof WebAssembly.instantiateStreaming !== "function") return fail("instantiateStreaming missing");
        const {{ instance }} = await WebAssembly.instantiateStreaming(fetch("/wasm/add.wasm"));
        return instance.exports.add(20, 22) === 42 ? pass("streaming add(20,22)=42") : fail("bad result");
      }});

    await runProbe("wasm.bigint_i64", "wasm", "P0", "behavioral",
      "Rust/Go/C++ 64-bit integer interop (wasm-bindgen, SQLite-WASM)", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_I64);
        return instance.exports.f(10n, 32n) === 42n ? pass("i64 add(10n,32n)=42n") : fail("bad result");
      }});

    await runProbe("wasm.multi_value", "wasm", "P1", "behavioral",
      "Modern LLVM/Rust multi-return ABI", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_MULTIVAL);
        const r = instance.exports.f();
        return (Array.isArray(r) && r[0] === 7 && r[1] === 9) ? pass("multi-value [7,9] ok") : fail("got " + r);
      }});

    await runProbe("wasm.bulk_memory", "wasm", "P0", "behavioral",
      "Modern Rust/Emscripten memcpy/memset compiled modules", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_BULK_MEM);
        return instance.exports.f() === 42 ? pass("memory.fill -> 42 ok") : fail("bad result");
      }});

    await runProbe("wasm.reference_types", "wasm", "P0", "behavioral",
      "wasm-bindgen externref JS-object passing without table glue", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_REFTYPES);
        const obj = {{ marker: 1 }};
        return instance.exports.f(obj) === obj ? pass("externref identity preserved") : fail("mismatch");
      }});

    await runProbe("wasm.exception_handling", "wasm", "P1", "behavioral",
      "C++/Emscripten/Kotlin zero-overhead WASM exceptions", () => {{
        if (typeof WebAssembly.Tag !== "function" || typeof WebAssembly.Exception !== "function") return fail("WebAssembly.Tag/Exception missing");
        const tag = new WebAssembly.Tag({{ parameters: ["i32"] }});
        const ex = new WebAssembly.Exception(tag, [42]);
        return (ex.is(tag) && ex.getArg(tag, 0) === 42) ? pass("Tag + Exception ok") : fail("arg mismatch");
      }});

    await runProbe("wasm.simd_128", "wasm", "P0", "behavioral",
      "In-browser ML/codecs/image editors/games (v128 SIMD)", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_SIMD);
        return instance.exports.f() === 42 ? pass("i32x4.add -> 42 ok") : fail("bad result");
      }});

    await runProbe("wasm.gc", "wasm", "P1", "behavioral",
      "Dart/Flutter Web, Kotlin/Wasm, Java/Wasm GC-managed modules", async () => {{
        const {{ instance }} = await WebAssembly.instantiate(WASM_GC);
        return instance.exports.f() === 42 ? pass("struct.new + struct.get -> 42 ok") : fail("bad result");
      }});

    await runProbe("wasm.jspi", "wasm", "P2", "capability",
      "Async stack-switching JS Promise Integration (emerging 2025/2026)", () => {{
        const ok = typeof WebAssembly.Suspending === "function" && typeof WebAssembly.promising === "function";
        return ok ? pass("WebAssembly.Suspending + promising present") : fail("missing");
      }});

    const summary = {{
      page: "main",
      user_agent: navigator.userAgent,
      is_secure_context: window.isSecureContext,
      cross_origin_isolated: !!window.crossOriginIsolated,
      total: results.length,
      results
    }};
    window.__compatAudit = summary;
    document.getElementById("out").textContent = "DONE:" + results.length;
  }})();
  </script>
</body>
</html>
"""
    return html.encode("utf-8")


def _build_isolated_html() -> bytes:
    """Builds `/compat_isolated.html` served with COOP+COEP headers (5 probes)."""
    return b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Web Standards Completeness Gap Audit (COOP/COEP Isolated)</title>
</head>
<body>
  <pre id="out">running isolated...</pre>
  <script>
  (async function () {
    const results = [];
    function pass(detail) { return { status: "PASS", detail: detail || "ok" }; }
    function fail(detail) { return { status: "FAIL", detail: detail || "failed" }; }

    async function runProbe(id, category, severity, probeType, impact, fn) {
      const t0 = performance.now();
      try {
        const res = await Promise.resolve().then(() => fn());
        const out = (res && typeof res === "object" && res.status) ? res : (res ? pass("true") : fail("falsy"));
        results.push({
          id, category, severity, probe_type: probeType, impact,
          status: out.status, detail: String(out.detail || ""),
          duration_ms: Math.round((performance.now() - t0) * 100) / 100
        });
      } catch (err) {
        results.push({
          id, category, severity, probe_type: probeType, impact,
          status: "FAIL", detail: "exception: " + (err && err.message ? err.message : String(err)),
          duration_ms: Math.round((performance.now() - t0) * 100) / 100
        });
      }
    }

    // Minimal WASM module importing shared memory env.m and executing i32.atomic.rmw.add(0, 5)
    const WASM_ATOMIC = new Uint8Array([
      0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
      0x01,0x05,0x01,0x60,0x00,0x01,0x7f,
      0x02,0x09,0x01,0x01,0x65,0x01,0x6d,0x02,0x03,0x01,0x01,
      0x03,0x02,0x01,0x00,
      0x07,0x05,0x01,0x01,0x66,0x00,0x00,
      0x0a,0x0c,0x01,0x0a,0x00,0x41,0x00,0x41,0x05,0xfe,0x1e,0x02,0x00,0x0b
    ]);

    await runProbe("sec.coop_coep_isolation", "security_input_a11y", "P0", "behavioral",
      "Cross-Origin Isolation (COOP/COEP) gating SharedArrayBuffer & high-res timers", () => {
        return window.crossOriginIsolated === true
          ? pass("crossOriginIsolated=true under COOP+COEP")
          : fail("crossOriginIsolated=" + window.crossOriginIsolated);
      });

    await runProbe("workers.cross_origin_isolated", "workers_concurrency", "P0", "behavioral",
      "Multi-threaded web apps (Zoom Web, Photoshop, FFmpeg.wasm, WebContainers)", () => {
        return window.crossOriginIsolated === true ? pass("crossOriginIsolated=true") : fail("false");
      });

    await runProbe("workers.shared_array_buffer", "workers_concurrency", "P0", "behavioral",
      "Shared-memory multithreading (FFmpeg.wasm, StackBlitz WebContainers, Figma, Zoom)", () => {
        if (typeof SharedArrayBuffer !== "function") return fail("SharedArrayBuffer missing");
        const sab = new SharedArrayBuffer(16);
        const view = new Int32Array(sab);
        view[0] = 1234;
        return view[0] === 1234 ? pass("SharedArrayBuffer 16B ok") : fail("readback mismatch");
      });

    await runProbe("workers.atomics_ops", "workers_concurrency", "P0", "behavioral",
      "Lock-free synchronization across Web Workers", () => {
        if (typeof SharedArrayBuffer !== "function" || typeof Atomics !== "object") return fail("Atomics/SAB missing");
        const view = new Int32Array(new SharedArrayBuffer(16));
        Atomics.store(view, 0, 10);
        const prev = Atomics.add(view, 0, 32);
        const cur = Atomics.load(view, 0);
        const cas = Atomics.compareExchange(view, 0, 42, 99);
        return (prev === 10 && cur === 42 && cas === 42 && Atomics.load(view, 0) === 99)
          ? pass("Atomics store/add/load/CAS ok")
          : fail("atomics mismatch");
      });

    await runProbe("wasm.threads_shared_memory", "wasm", "P0", "behavioral",
      "Multi-threaded Rust/C++ WASM (pthreads, FFmpeg.wasm, Photoshop Web, ONNX)", async () => {
        if (typeof SharedArrayBuffer !== "function") return fail("SharedArrayBuffer unavailable");
        const mem = new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true });
        if (!(mem.buffer instanceof SharedArrayBuffer)) return fail("shared memory buffer not SAB");
        const { instance } = await WebAssembly.instantiate(WASM_ATOMIC, { e: { m: mem } });
        const r1 = instance.exports.f();
        const r2 = instance.exports.f();
        const finalVal = Atomics.load(new Int32Array(mem.buffer), 0);
        return (r1 === 0 && r2 === 5 && finalVal === 10)
          ? pass("WASM shared memory + i32.atomic.rmw.add ok")
          : fail("r1=" + r1 + " r2=" + r2 + " final=" + finalVal);
      });

    window.__compatAuditIsolated = {
      page: "isolated",
      cross_origin_isolated: !!window.crossOriginIsolated,
      total: results.length,
      results
    };
    document.getElementById("out").textContent = "ISOLATED_DONE:" + results.length;
  })();
  </script>
</body>
</html>
"""


class CompatAuditServer:
    """Deterministic offline HTTP/1.1 + WebSocket fixture server on localhost:0."""

    def __init__(self, build_wt_fixture: bool = True) -> None:
        self.ws_server = WsEchoServer()
        self.wt_server = WtEchoServer(build_if_missing=build_wt_fixture)
        if self.wt_server.fixture["error"]:
            print(
                f"[fixture] WebTransport echo server is not running ({self.wt_server.fixture['error']}); "
                "the net.webtransport probe will FAIL",
                file=sys.stderr,
            )
        main_html = _build_main_html(self.ws_server.url, self.wt_server.fixture)
        isolated_html = _build_isolated_html()
        warmup_html = b"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Audit Warmup</title></head><body>ok</body></html>"
        worker_js = b"self.onmessage = (e) => self.postMessage('worker:' + e.data);\n"
        worker_mod_js = b"import { tag } from '/worker_helper.js';\nself.onmessage = (e) => self.postMessage(tag + e.data);\n"
        worker_helper_js = b"export const tag = 'mod:';\n"
        shared_worker_js = b"self.onconnect = (ev) => { const p = ev.ports[0]; p.onmessage = (e) => p.postMessage('shared:' + e.data); };\n"
        sw_js = b"self.addEventListener('install', () => self.skipWaiting());\nself.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));\n"
        csp_probe_html = b"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><script src="/csp_helper.js"></script></head>
<body><script>window.__inlineRan = true;</script></body></html>
"""
        csp_helper_js = b"""
window.__inlineRan = false;
window.__violationFired = false;
document.addEventListener("securitypolicyviolation", () => { window.__violationFired = true; });
window.addEventListener("load", () => {
  setTimeout(() => {
    parent.postMessage({ type: "csp-probe", inlineRan: !!window.__inlineRan, violationFired: !!window.__violationFired }, "*");
  }, 30);
});
"""

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

            def _send(
                self,
                status: int,
                content_type: str,
                body: bytes,
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    _ = self.rfile.read(length)
                if self.path.split("?", 1)[0] == "/api/beacon":
                    self._send(204, "text/plain", b"")
                    return
                self._send(200, "application/json", b'{"ok":true}')

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/warmup.html":
                    self._send(200, "text/html; charset=utf-8", warmup_html)
                elif path == "/compat_main.html":
                    self._send(200, "text/html; charset=utf-8", main_html)
                elif path == "/compat_isolated.html":
                    self._send(
                        200,
                        "text/html; charset=utf-8",
                        isolated_html,
                        {
                            "Cross-Origin-Opener-Policy": "same-origin",
                            "Cross-Origin-Embedder-Policy": "require-corp",
                        },
                    )
                elif path == "/worker.js":
                    self._send(200, "application/javascript; charset=utf-8", worker_js)
                elif path == "/worker_mod.js":
                    self._send(200, "application/javascript; charset=utf-8", worker_mod_js)
                elif path == "/worker_helper.js":
                    self._send(200, "application/javascript; charset=utf-8", worker_helper_js)
                elif path == "/shared_worker.js":
                    self._send(200, "application/javascript; charset=utf-8", shared_worker_js)
                elif path == "/sw.js":
                    self._send(
                        200,
                        "application/javascript; charset=utf-8",
                        sw_js,
                        {"Service-Worker-Allowed": "/"},
                    )
                elif path == "/csp_probe.html":
                    self._send(
                        200,
                        "text/html; charset=utf-8",
                        csp_probe_html,
                        {"Content-Security-Policy": "script-src 'self'"},
                    )
                elif path == "/csp_helper.js":
                    self._send(200, "application/javascript; charset=utf-8", csp_helper_js)
                elif path == "/wasm/add.wasm":
                    self._send(200, "application/wasm", WASM_ADD_BYTES)
                elif path == "/sse":
                    body = b"data: sse-ok\n\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/api/echo":
                    payload = json.dumps({"ok": True, "hdr": self.headers.get("X-Audit", "")}).encode("utf-8")
                    self._send(200, "application/json; charset=utf-8", payload)
                elif path == "/api/missing":
                    self._send(404, "application/json; charset=utf-8", b'{"error":"not_found"}')
                else:
                    self._send(404, "text/plain; charset=utf-8", b"Not Found")

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://localhost:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, name="compat-http", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self.ws_server.close()
        self.wt_server.close()


# ---------------------------------------------------------------------------
# Stdlib Browser Protocol Clients (reused patterns from bench_4browser.py)
# ---------------------------------------------------------------------------

class BusClient:
    """NDJSON Unix-socket client for `rust-browser`'s Instrumentation Bus."""

    def __init__(self, sock_path: Path, token: str, timeout_s: float = 25.0) -> None:
        deadline = time.perf_counter() + timeout_s
        sock: Optional[socket.socket] = None
        last_err: Optional[Exception] = None
        while time.perf_counter() < deadline:
            if sock_path.exists():
                try:
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(timeout_s)
                    sock.connect(str(sock_path))
                    break
                except OSError as exc:
                    last_err = exc
                    if sock is not None:
                        sock.close()
                        sock = None
            time.sleep(0.03)
        if sock is None:
            raise RuntimeError(f"Failed to connect to Instrumentation Bus at {sock_path}: {last_err}")
        self._sock = sock
        self._file = sock.makefile("r", encoding="utf-8")
        self._token = token
        self._seq = 1

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        req_id = str(self._seq)
        self._seq += 1
        frame = json.dumps(
            {"id": req_id, "token": self._token, "method": method, "params": params or {}}
        ) + "\n"
        self._sock.sendall(frame.encode("utf-8"))
        while True:
            line = self._file.readline()
            if not line:
                raise EOFError("Instrumentation Bus socket closed")
            msg = json.loads(line)
            if str(msg.get("id", "")) == req_id:
                if msg.get("ok") is False or msg.get("error"):
                    raise RuntimeError(f"Bus {method} error: {msg.get('error')}")
                return msg.get("result")

    def eval_js(self, tab_id: str, script: str, await_promise: bool = False) -> Any:
        raw = self.call(
            "eval_js",
            {"tab_id": tab_id, "script": script, "await_promise": await_promise},
        )
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, str):
                    try:
                        return json.loads(parsed)
                    except json.JSONDecodeError:
                        return parsed
                return parsed
            except json.JSONDecodeError:
                return raw
        return raw

    def close(self) -> None:
        for obj in (self._file, self._sock):
            try:
                obj.close()
            except OSError:
                pass


class MarionetteClient:
    def __init__(self, host: str, port: int, timeout_s: float = 25.0) -> None:
        deadline = time.perf_counter() + timeout_s
        sock: Optional[socket.socket] = None
        last_err: Optional[Exception] = None
        while time.perf_counter() < deadline:
            try:
                sock = socket.create_connection((host, port), timeout=5.0)
                sock.settimeout(timeout_s)
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.03)
        if sock is None:
            raise RuntimeError(f"Failed to connect to Firefox Marionette on {host}:{port}: {last_err}")
        self._sock = sock
        self._buf = bytearray()
        self._next_id = 1
        hello = self._recv_packet()
        if not isinstance(hello, dict) or "marionetteProtocol" not in hello:
            raise RuntimeError(f"Unexpected Marionette handshake: {hello!r}")

    def _recv_exact(self, n: int) -> None:
        while len(self._buf) < n:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("Marionette socket closed")
            self._buf.extend(chunk)

    def _recv_packet(self) -> Any:
        while b":" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("Marionette socket closed")
            self._buf.extend(chunk)
        colon = self._buf.index(b":")
        length = int(self._buf[:colon].decode("ascii"))
        del self._buf[: colon + 1]
        self._recv_exact(length)
        raw = bytes(self._buf[:length])
        del self._buf[:length]
        return json.loads(raw.decode("utf-8"))

    def command(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        msg_id = self._next_id
        self._next_id += 1
        payload = json.dumps([0, msg_id, method, params or {}]).encode("utf-8")
        self._sock.sendall(f"{len(payload)}:".encode("ascii") + payload)
        while True:
            resp = self._recv_packet()
            if isinstance(resp, list) and len(resp) == 4 and resp[1] == msg_id:
                if resp[2] is not None:
                    raise RuntimeError(f"Marionette {method} error: {resp[2]}")
                return resp[3]

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class CdpWebSocket:
    def __init__(self, host: str, port: int, path: str, timeout_s: float = 25.0) -> None:
        self._sock = socket.create_connection((host, port), timeout=timeout_s)
        self._sock.settimeout(timeout_s)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(req.encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("CDP WebSocket handshake closed")
            buf.extend(chunk)
        head_end = buf.index(b"\r\n\r\n") + 4
        head = buf[:head_end].decode("latin1")
        if "101 " not in head.splitlines()[0]:
            raise RuntimeError(f"CDP WebSocket handshake failed: {head}")
        self._buf = bytearray(buf[head_end:])
        self._next_id = 1

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(8192)
            if not chunk:
                raise EOFError("CDP WebSocket closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> Dict[str, Any]:
        chunks: List[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise EOFError("CDP WebSocket closed")
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            chunks.append(data)
            if fin:
                return json.loads(b"".join(chunks).decode("utf-8"))

    def call(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
    ) -> Any:
        msg_id = self._next_id
        self._next_id += 1
        req: Dict[str, Any] = {"id": msg_id, "method": method, "params": params or {}}
        if session_id is not None:
            req["sessionId"] = session_id
        self._send_frame(0x1, json.dumps(req).encode("utf-8"))
        while True:
            msg = self._recv_message()
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class WebDriverHttpClient:
    def __init__(self, host: str, port: int, timeout_s: float = 25.0) -> None:
        self.base = f"http://{host}:{port}"
        self.timeout_s = timeout_s
        self.session_id: Optional[str] = None

    def _req(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8")).get("value")
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"WebDriver HTTP {err.code} on {method} {path}: {detail}") from err

    def new_session(self) -> str:
        val = self._req("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}})
        self.session_id = val["sessionId"]
        return self.session_id

    def navigate(self, url: str) -> None:
        assert self.session_id is not None
        self._req("POST", f"/session/{self.session_id}/url", {"url": url})

    def execute_script(self, script: str) -> Any:
        assert self.session_id is not None
        return self._req("POST", f"/session/{self.session_id}/execute/sync", {"script": script, "args": []})

    def window_handles(self) -> List[str]:
        assert self.session_id is not None
        res = self._req("GET", f"/session/{self.session_id}/window/handles")
        return list(res) if isinstance(res, list) else []

    def close_window(self, handle: str) -> None:
        assert self.session_id is not None
        self._req("POST", f"/session/{self.session_id}/window", {"handle": handle})
        self._req("DELETE", f"/session/{self.session_id}/window")

    def close_session(self) -> None:
        if self.session_id is not None:
            try:
                self._req("DELETE", f"/session/{self.session_id}")
            except Exception:
                pass
            self.session_id = None


def check_safari_preflight() -> Tuple[bool, str]:
    if not DEFAULT_SAFARI_APP.exists() or not DEFAULT_SAFARIDRIVER.is_file():
        return False, "Safari.app or /usr/bin/safaridriver not installed."
    port = pick_ephemeral_port()
    proc = subprocess.Popen(
        [str(DEFAULT_SAFARIDRIVER), "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    client = WebDriverHttpClient("127.0.0.1", port, timeout_s=8.0)
    try:
        deadline = time.perf_counter() + 5.0
        while time.perf_counter() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)
        try:
            client.new_session()
            client.close_session()
            return True, "safaridriver ready"
        except Exception as exc:
            return False, f"safaridriver unavailable ({exc}); enable Safari -> Settings -> Developer -> Allow Remote Automation."
    finally:
        client.close_session()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


# ---------------------------------------------------------------------------
# Per-Browser Audit Runners (strictly muted!)
# ---------------------------------------------------------------------------

def _merge_page_payloads(main_data: Dict[str, Any], iso_data: Dict[str, Any]) -> Dict[str, Any]:
    merged = list(main_data.get("results", [])) + list(iso_data.get("results", []))
    return {
        "user_agent": main_data.get("user_agent", ""),
        "is_secure_context": main_data.get("is_secure_context", False),
        "cross_origin_isolated": iso_data.get("cross_origin_isolated", False),
        "total": len(merged),
        "results": merged,
    }


def audit_rust_browser(browser_shell: Path, base_url: str, timeout_s: float = 60.0) -> Dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="rb-compat-servo-"))
    proc: Optional[subprocess.Popen[str]] = None
    bus: Optional[BusClient] = None
    try:
        home_dir = root / "home"
        profile_dir = root / "profile"
        home_dir.mkdir(parents=True, exist_ok=True)
        profile_dir.mkdir(parents=True, exist_ok=True)
        sock_path = profile_dir / "instrumentation.sock"
        token_path = profile_dir / "bus.token"

        cmd = [
            str(browser_shell),
            "--engine", "servo",
            "--no-restore",
            "--mute-audio",
            "--profile-dir", str(profile_dir),
            "--bus-socket", str(sock_path),
            "--url", f"{base_url}/warmup.html",
        ]
        proc = subprocess.Popen(
            cmd,
            env=muted_env(home_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )

        deadline = time.perf_counter() + 25.0
        while time.perf_counter() < deadline:
            if token_path.is_file() and sock_path.exists():
                token = token_path.read_text(encoding="utf-8").strip()
                if token:
                    break
            if proc.poll() is not None:
                _, err = proc.communicate()
                raise RuntimeError(f"rust-browser exited prematurely ({proc.returncode}): {err[-1000:]}")
            time.sleep(0.03)
        else:
            raise RuntimeError(f"Timed out waiting for {sock_path} / {token_path}")

        token = token_path.read_text(encoding="utf-8").strip()
        bus = BusClient(sock_path, token, timeout_s=timeout_s)
        status = bus.call("browser_status")
        tab_id = status["active_tab_id"]
        try:
            bus.call(
                "wait_settled",
                {"tab_id": tab_id, "timeout_ms": 15000, "network_idle_ms": 100, "dom_quiet_ms": 100},
            )
        except Exception:
            pass

        def run_page(path: str, global_var: str) -> Dict[str, Any]:
            assert bus is not None
            bus.call("navigate", {"tab_id": tab_id, "op": "go", "url": f"{base_url}{path}"})
            try:
                bus.call(
                    "wait_settled",
                    {"tab_id": tab_id, "timeout_ms": 15000, "network_idle_ms": 120, "dom_quiet_ms": 100},
                )
            except Exception:
                pass
            dl = time.perf_counter() + timeout_s
            last_err: Optional[Exception] = None
            while time.perf_counter() < dl:
                try:
                    # Note: script intentionally contains zero HITL keywords (no "clipboard"/"post").
                    val = bus.eval_js(
                        tab_id,
                        f"(location.pathname === '{path}' ? (window.{global_var} || null) : null)",
                        await_promise=False,
                    )
                    if isinstance(val, dict) and isinstance(val.get("results"), list):
                        return val
                except Exception as exc:
                    last_err = exc
                time.sleep(0.15)
            raise RuntimeError(
                f"rust-browser timed out waiting for {global_var} on {path} (last_err={last_err})"
            )

        main_data = run_page("/compat_main.html", "__compatAudit")
        iso_data = run_page("/compat_isolated.html", "__compatAuditIsolated")
        return _merge_page_payloads(main_data, iso_data)
    finally:
        if bus is not None:
            bus.close()
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                except Exception:
                    pass
        shutil.rmtree(root, ignore_errors=True)


def audit_chrome(chrome_bin: Path, base_url: str, timeout_s: float = 60.0) -> Dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="rb-compat-chrome-"))
    user_data = root / "profile"
    user_data.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [
            str(chrome_bin),
            "--mute-audio",
            "--remote-debugging-port=0",
            f"--user-data-dir={user_data}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
            "--disable-background-timer-throttling",
            "--window-size=1280,840",
            f"{base_url}/warmup.html",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    ws: Optional[CdpWebSocket] = None
    try:
        dt_port_file = user_data / "DevToolsActivePort"
        deadline = time.perf_counter() + 20.0
        while time.perf_counter() < deadline:
            if dt_port_file.is_file():
                lines = dt_port_file.read_text(encoding="utf-8").splitlines()
                if len(lines) >= 2 and lines[0].strip().isdigit():
                    break
            time.sleep(0.05)
        if not dt_port_file.is_file():
            raise RuntimeError("Chrome did not write DevToolsActivePort")
        lines = dt_port_file.read_text(encoding="utf-8").splitlines()
        ws = CdpWebSocket("127.0.0.1", int(lines[0].strip()), lines[1].strip(), timeout_s=timeout_s)
        targets = ws.call("Target.getTargets").get("targetInfos", [])
        page_target = next((t for t in targets if t.get("type") == "page"), None)
        tid = page_target["targetId"] if page_target else ws.call("Target.createTarget", {"url": f"{base_url}/warmup.html"})["targetId"]
        sid = ws.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
        ws.call("Page.enable", session_id=sid)
        ws.call("Runtime.enable", session_id=sid)

        def run_page(path: str, global_var: str) -> Dict[str, Any]:
            assert ws is not None
            ws.call("Page.navigate", {"url": f"{base_url}{path}"}, session_id=sid)
            dl = time.perf_counter() + timeout_s
            while time.perf_counter() < dl:
                res = ws.call(
                    "Runtime.evaluate",
                    {
                        "expression": f"(location.pathname === '{path}' ? (window.{global_var} || null) : null)",
                        "returnByValue": True,
                    },
                    session_id=sid,
                )
                val = res.get("result", {}).get("value")
                if isinstance(val, dict) and isinstance(val.get("results"), list):
                    return val
                time.sleep(0.1)
            raise RuntimeError(f"Chrome timed out waiting for {global_var} on {path}")

        main_data = run_page("/compat_main.html", "__compatAudit")
        iso_data = run_page("/compat_isolated.html", "__compatAuditIsolated")
        return _merge_page_payloads(main_data, iso_data)
    finally:
        if ws is not None:
            ws.close()
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass
        shutil.rmtree(root, ignore_errors=True)


def audit_firefox(firefox_bin: Path, base_url: str, timeout_s: float = 60.0) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rb-compat-ff-") as td:
        ff_prof = Path(td) / "profile"
        ff_prof.mkdir(parents=True, exist_ok=True)
        port = pick_ephemeral_port()
        (ff_prof / "user.js").write_text(
            f"""
user_pref("marionette.port", {port});
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.startup.page", 0);
user_pref("media.volume_scale", "0.0");
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [str(firefox_bin), "-no-remote", "-profile", str(ff_prof), "--marionette"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        client: Optional[MarionetteClient] = None
        try:
            client = MarionetteClient("127.0.0.1", port, timeout_s=25.0)
            client.command("WebDriver:NewSession", {"capabilities": {}})

            def run_page(path: str, global_var: str) -> Dict[str, Any]:
                assert client is not None
                client.command("WebDriver:Navigate", {"url": f"{base_url}{path}"})
                dl = time.perf_counter() + timeout_s
                while time.perf_counter() < dl:
                    val = client.command(
                        "WebDriver:ExecuteScript",
                        {
                            "script": f"return (location.pathname === '{path}' ? (window.{global_var} || null) : null);",
                            "args": [],
                        },
                    ).get("value")
                    if isinstance(val, dict) and isinstance(val.get("results"), list):
                        return val
                    time.sleep(0.1)
                raise RuntimeError(f"Firefox timed out waiting for {global_var} on {path}")

            main_data = run_page("/compat_main.html", "__compatAudit")
            iso_data = run_page("/compat_isolated.html", "__compatAuditIsolated")
            return _merge_page_payloads(main_data, iso_data)
        finally:
            if client is not None:
                client.close()
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=5)
                except Exception:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except Exception:
                        pass


def audit_safari(base_url: str, timeout_s: float = 60.0) -> Dict[str, Any]:
    port = pick_ephemeral_port()
    safari_was_running = bool(find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"))
    proc = subprocess.Popen(
        [str(DEFAULT_SAFARIDRIVER), "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = WebDriverHttpClient("127.0.0.1", port, timeout_s=timeout_s)
    try:
        deadline = time.perf_counter() + 8.0
        while time.perf_counter() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)
        client.new_session()

        def run_page(path: str, global_var: str) -> Dict[str, Any]:
            client.navigate(f"{base_url}{path}")
            dl = time.perf_counter() + timeout_s
            while time.perf_counter() < dl:
                val = client.execute_script(
                    f"return (location.pathname === '{path}' ? (window.{global_var} || null) : null);"
                )
                if isinstance(val, dict) and isinstance(val.get("results"), list):
                    return val
                time.sleep(0.1)
            raise RuntimeError(f"Safari timed out waiting for {global_var} on {path}")

        main_data = run_page("/compat_main.html", "__compatAudit")
        iso_data = run_page("/compat_isolated.html", "__compatAuditIsolated")
        return _merge_page_payloads(main_data, iso_data)
    finally:
        if client.session_id is not None:
            try:
                for handle in client.window_handles():
                    try:
                        client.close_window(handle)
                    except Exception:
                        pass
            except Exception:
                pass
        client.close_session()
        if not safari_was_running:
            try:
                subprocess.run(
                    ["osascript", "-e", 'tell application "Safari" to quit'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


# ---------------------------------------------------------------------------
# Analysis, Gap Classification & Markdown Report Generation
# ---------------------------------------------------------------------------

def _index_results(browser_data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {str(r["id"]): r for r in browser_data.get("results", [])}


def _remediation_bucket(probe_id: str) -> Tuple[str, str]:
    """Classifies each gap into the 5-tier Servo patchability & rebase-cost buckets."""
    # Bucket 5: Institutional / Vendor Wall
    if probe_id.startswith("media.eme"):
        return (
            "5. Institutional / Vendor Wall",
            "Commercial DRM attestation (Widevine VMP signing on macOS; FairPlay Apple entitlements). Linux L3 EME needs Servo MSE+EME+CDM host.",
        )

    # Bucket 1: Trivial / Config (<1 day)
    if probe_id.startswith("gfx3d.webgpu") or probe_id in (
        "media.mse_mediasource",
        "html.popover_api",
    ):
        return (
            "1. Trivial / Config (<1 day)",
            "Already implemented or partially gated behind Servo prefs (`dom_webgpu_enabled`, `media-source`, layout/DOM prefs) or minor `servo-host` config wiring.",
        )

    # Bucket 4: Large Engine Epic (multi-quarter, high rebase cost out-of-tree)
    if (
        probe_id.startswith("net.webrtc")
        or probe_id.startswith("net.media_devices")
        or probe_id.startswith("net.webtransport")
        or probe_id.startswith("storage.service_worker")
        or probe_id.startswith("storage.cache_api")
        or probe_id.startswith("storage.file_system_access")
        or probe_id.startswith("media.webcodecs")
        or probe_id.startswith("media.mediarecorder")
        or probe_id in (
            "css.view_transitions",
            "css.scroll_driven_animations",
            "css.anchor_positioning",
            "css.at_scope",
            "input.navigation_api",
            "sec.trusted_types",
            "sec.sanitizer_sethtml",
            "wasm.jspi",
        )
    ):
        return (
            "4. Large Engine Epic (multi-quarter, high rebase cost)",
            "Full standalone browser subsystem (WebRTC, Service Workers/Cache, WebCodecs, View Transitions); too large to carry out-of-tree long-term.",
        )

    # Bucket 3: Medium Subsystem Patch (2-6 weeks, moderate rebase risk)
    if (
        probe_id.startswith("storage.indexeddb")
        or probe_id.startswith("storage.opfs")
        or probe_id.startswith("storage.storage_manager")
        or probe_id.startswith("workers.shared_worker")
        or probe_id.startswith("workers.offscreen_canvas")
        or probe_id.startswith("workers.shared_array_buffer")
        or probe_id.startswith("workers.atomics")
        or probe_id.startswith("workers.cross_origin_isolated")
        or probe_id.startswith("sec.coop_coep")
        or probe_id.startswith("sec.webauthn")
        or probe_id.startswith("sec.csp_")
        or probe_id.startswith("wasm.threads")
        or probe_id.startswith("media.webaudio")
        or probe_id.startswith("media.picture_in_picture")
        or probe_id.startswith("input.async_clipboard")
        or probe_id.startswith("input.fullscreen")
        or probe_id.startswith("gfx2d.svg_filters")
        or probe_id.startswith("gfx3d.offscreen_webgl")
        or probe_id in (
            "css.subgrid",
            "css.container_queries",
            "css.container_query_units",
            "css.backdrop_filter",
            "css.waapi_element_animate",
            "dom.resize_observer",
            "dom.intersection_observer",
        )
    ):
        return (
            "3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk)",
            "Deeper single-subsystem work (COOP/COEP + SAB/WASM Threads, IndexedDB, WebAuthn/Clipboard/Fullscreen embedder bridge, WebAudio, Container Queries/Subgrid).",
        )

    # Bucket 2: Small Clean Rust Patch (1-5 days, low rebase risk)
    return (
        "2. Small Clean Rust Patch (1-5 days, low rebase risk)",
        "Isolated WebIDL/DOM/CSS/JS binding in `components/script` or `components/style` (clean to maintain in `[patch.crates-io]` and upstream to `servo/servo`).",
    )


def compute_analysis(raw_by_browser: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    browsers = [b for b in ALL_BROWSERS if b in raw_by_browser]
    indexed = {b: _index_results(raw_by_browser[b]) for b in browsers}

    # Build canonical probe catalog preserving order from the first available browser
    catalog: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    for b in browsers:
        for r in raw_by_browser[b].get("results", []):
            pid = str(r["id"])
            if pid not in seen_ids:
                seen_ids.add(pid)
                catalog.append(
                    {
                        "id": pid,
                        "category": str(r["category"]),
                        "severity": str(r["severity"]),
                        "probe_type": str(r["probe_type"]),
                        "impact": str(r["impact"]),
                    }
                )

    overall: Dict[str, Dict[str, Any]] = {}
    per_category: Dict[str, Dict[str, Dict[str, Any]]] = {}

    for b in browsers:
        rows = indexed[b]
        p = sum(1 for c in catalog if rows.get(c["id"], {}).get("status") == "PASS")
        pt = sum(1 for c in catalog if rows.get(c["id"], {}).get("status") == "PARTIAL")
        f = len(catalog) - p - pt
        overall[b] = {
            "total": len(catalog),
            "pass": p,
            "partial": pt,
            "fail": f,
            "pass_rate_pct": round((p / len(catalog) * 100.0) if catalog else 0.0, 1),
        }

    for cat_key, _ in CATEGORIES:
        cat_probes = [c for c in catalog if c["category"] == cat_key]
        per_category[cat_key] = {}
        for b in browsers:
            rows = indexed[b]
            p = sum(1 for c in cat_probes if rows.get(c["id"], {}).get("status") == "PASS")
            pt = sum(1 for c in cat_probes if rows.get(c["id"], {}).get("status") == "PARTIAL")
            f = len(cat_probes) - p - pt
            per_category[cat_key][b] = {
                "total": len(cat_probes),
                "pass": p,
                "partial": pt,
                "fail": f,
                "pass_rate_pct": round((p / len(cat_probes) * 100.0) if cat_probes else 0.0, 1),
            }

    incumbents = [b for b in ("safari", "firefox", "chrome") if b in browsers]
    baseline_gaps: List[Dict[str, Any]] = []
    two_of_three_gaps: List[Dict[str, Any]] = []
    rb_all_gaps: List[Dict[str, Any]] = []

    if "rust_browser" in indexed:
        rb_rows = indexed["rust_browser"]
        for c in catalog:
            pid = c["id"]
            rb_rec = rb_rows.get(pid, {"status": "FAIL", "detail": "not executed"})
            rb_status = str(rb_rec.get("status", "FAIL"))
            if rb_status == "PASS":
                continue
            inc_statuses = {b: str(indexed[b].get(pid, {}).get("status", "FAIL")) for b in incumbents}
            inc_pass_count = sum(1 for s in inc_statuses.values() if s == "PASS")
            bucket, note = _remediation_bucket(pid)
            entry = {
                **c,
                "rust_browser_status": rb_status,
                "rust_browser_detail": str(rb_rec.get("detail", "")),
                "incumbent_statuses": inc_statuses,
                "incumbent_pass_count": inc_pass_count,
                "remediation_bucket": bucket,
                "remediation_note": note,
            }
            rb_all_gaps.append(entry)
            if incumbents and inc_pass_count == len(incumbents):
                baseline_gaps.append(entry)
            elif len(incumbents) >= 3 and inc_pass_count == 2:
                two_of_three_gaps.append(entry)

    return {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "browsers_tested": browsers,
        "total_probes": len(catalog),
        "overall": overall,
        "per_category": per_category,
        "baseline_gaps_all_incumbents_pass": baseline_gaps,
        "two_of_three_incumbent_gaps": two_of_three_gaps,
        "all_rust_browser_non_pass": rb_all_gaps,
        "catalog": catalog,
    }


def render_markdown_report(analysis: Dict[str, Any], raw_by_browser: Dict[str, Dict[str, Any]]) -> str:
    browsers: List[str] = analysis["browsers_tested"]
    overall = analysis["overall"]
    per_cat = analysis["per_category"]
    baseline_gaps = analysis["baseline_gaps_all_incumbents_pass"]
    two_of_three = analysis["two_of_three_incumbent_gaps"]

    p0_base = [g for g in baseline_gaps if g["severity"] == "P0"]
    p1_base = [g for g in baseline_gaps if g["severity"] == "P1"]
    p2_base = [g for g in baseline_gaps if g["severity"] == "P2"]

    p0_2of3 = [g for g in two_of_three if g["severity"] == "P0"]
    p1_2of3 = [g for g in two_of_three if g["severity"] == "P1"]

    lines: List[str] = []
    lines.append("# Web Standards Completeness Gap Audit (Damascus vs. Safari, Firefox & Chrome)")
    lines.append("")
    lines.append(f"- **Generated (UTC):** `{analysis['generated_at_utc']}`")
    lines.append(f"- **Command:** `python3 scripts/compat_audit.py` (offline deterministic `http://localhost:<port>`, strictly muted across all 4 browsers)")
    lines.append(f"- **Total Conformance Probes:** **{analysis['total_probes']}** concrete behavioral & capability checks across **14 categories** (`/compat_main.html` + COOP/COEP `/compat_isolated.html`)")
    lines.append("")

    lines.append("## 1. Executive Summary — Overall Pass Rates")
    lines.append("")
    lines.append("| Browser | Pass | Partial | Fail / Timeout | Total | Pass Rate | User-Agent |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |")
    for b in browsers:
        ov = overall[b]
        ua = str(raw_by_browser[b].get("user_agent", "")).replace("|", "\\|")
        lines.append(
            f"| **{BROWSER_LABELS.get(b, b)}** | {ov['pass']} | {ov['partial']} | {ov['fail']} | {ov['total']} | **{ov['pass_rate_pct']:.1f}%** | `{ua}` |"
        )
    lines.append("")

    rb_ov = overall.get("rust_browser")
    if rb_ov:
        lines.append("### Headline Gap Summary")
        lines.append(
            f"- **3-of-3 Incumbent Baseline Parity Gap** (Safari + Firefox + Chrome all `PASS`, Damascus `FAIL`/`PARTIAL`): **{len(baseline_gaps)} probes** "
            f"(**{len(p0_base)} P0 Daily-Driver Blockers**, **{len(p1_base)} P1 Modern Baseline**, **{len(p2_base)} P2 Niche**)."
        )
        lines.append(
            f"- **2-of-3 Incumbent Gap** (2 of Safari/Firefox/Chrome `PASS`, Damascus `FAIL`/`PARTIAL`): **{len(two_of_three)} probes** "
            f"(**{len(p0_2of3)} P0**, **{len(p1_2of3)} P1**)."
        )
        lines.append("")

    lines.append("## 2. Per-Category Conformance Matrix (`PASS / PARTIAL / FAIL`)")
    lines.append("")
    header = "| Category | Probes | " + " | ".join(BROWSER_LABELS.get(b, b) for b in browsers) + " |"
    sep = "| :--- | ---: | " + " | ".join("---:" for _ in browsers) + " |"
    lines.append(header)
    lines.append(sep)
    for cat_key, cat_title in CATEGORIES:
        cat_stats = per_cat.get(cat_key, {})
        total = cat_stats[browsers[0]]["total"] if browsers else 0
        cells = []
        for b in browsers:
            st = cat_stats[b]
            cells.append(f"**{st['pass_rate_pct']:.0f}%** ({st['pass']}/{st['partial']}/{st['fail']})")
        lines.append(f"| {cat_title} | {total} | " + " | ".join(cells) + " |")
    lines.append("")

    def _emit_gap_table(title: str, subtitle: str, items: List[Dict[str, Any]], show_incumbents: bool = False) -> None:
        lines.append(f"## {title}")
        lines.append("")
        lines.append(subtitle)
        lines.append("")
        if not items:
            lines.append("_None — zero gaps in this tier._")
            lines.append("")
            return
        if show_incumbents:
            lines.append("| Probe ID | Category | Damascus | Safari / Firefox / Chrome | Observed Detail | Real-World Impact | Remediation Bucket |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        else:
            lines.append("| Probe ID | Category | Damascus | Observed Detail | Real-World Impact | Remediation Bucket |")
            lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for g in items:
            detail = g["rust_browser_detail"].replace("|", "\\|").replace("\n", " ")[:90]
            impact = g["impact"].replace("|", "\\|")
            bucket = g["remediation_bucket"].replace("|", "\\|")
            if show_incumbents:
                inc = g["incumbent_statuses"]
                inc_str = f"{inc.get('safari', '-')}/{inc.get('firefox', '-')}/{inc.get('chrome', '-')}"
                lines.append(f"| `{g['id']}` | `{g['category']}` | **{g['rust_browser_status']}** | {inc_str} | `{detail}` | {impact} | {bucket} |")
            else:
                lines.append(f"| `{g['id']}` | `{g['category']}` | **{g['rust_browser_status']}** | `{detail}` | {impact} | {bucket} |")
        lines.append("")

    _emit_gap_table(
        f"3. P0 Daily-Driver Blockers ({len(p0_base)} probes — All 3 Incumbents PASS)",
        "Missing or failing these APIs directly breaks mainstream daily-driver sites (video meetings, Google Docs/Notion/Figma, E2EE/passkey login, streaming DRM, offline PWAs, or threaded WASM).",
        p0_base,
    )
    _emit_gap_table(
        f"4. P1 Modern Baseline Gaps ({len(p1_base)} probes — All 3 Incumbents PASS)",
        "Modern Baseline features supported by Safari, Firefox, and Chrome that are missing or partial in `rust-browser`.",
        p1_base,
    )
    _emit_gap_table(
        f"5. P2 Niche / Emerging Gaps ({len(p2_base)} probes — All 3 Incumbents PASS)",
        "Lower-priority or specialized standards supported by all 3 incumbents.",
        p2_base,
    )
    _emit_gap_table(
        f"6. 2-of-3 Incumbent Gaps ({len(two_of_three)} probes — 2 of Safari/Firefox/Chrome PASS)",
        "Features where two major engines already ship support (often Chrome + Firefox or Chrome + Safari) and `rust-browser` does not yet pass.",
        two_of_three,
        show_incumbents=True,
    )

    # Section 7: Evidence-backed Engine Strategy & Servo Patchset Assessment
    lines.append("## 7. Evidence-Backed Engine Strategy & Servo Patchset Assessment")
    lines.append("")

    # Bucket P0 & P1 blockers by patchability & rebase cost
    all_p0 = p0_base + p0_2of3
    all_p1 = p1_base + p1_2of3
    bucket_order = [
        "1. Trivial / Config (<1 day)",
        "2. Small Clean Rust Patch (1-5 days, low rebase risk)",
        "3. Medium Subsystem Patch (2-6 weeks, moderate rebase risk)",
        "4. Large Engine Epic (multi-quarter, high rebase cost)",
        "5. Institutional / Vendor Wall",
    ]
    p0_by_bucket: Dict[str, List[Dict[str, Any]]] = {b: [] for b in bucket_order}
    p1_by_bucket: Dict[str, List[Dict[str, Any]]] = {b: [] for b in bucket_order}
    for g in all_p0:
        p0_by_bucket.setdefault(g["remediation_bucket"], []).append(g)
    for g in all_p1:
        p1_by_bucket.setdefault(g["remediation_bucket"], []).append(g)

    lines.append("### P0 & P1 Gap Breakdown by Servo Patchability & Rebase Cost")
    lines.append("")
    lines.append("| Patchability & Rebase-Cost Bucket | P0 Count | P1 Count | Affected P0 Probes | Engineering / Rebase Reality |")
    lines.append("| :--- | ---: | ---: | :--- | :--- |")
    for bucket in bucket_order:
        p0_items = p0_by_bucket.get(bucket, [])
        p1_items = p1_by_bucket.get(bucket, [])
        if not p0_items and not p1_items:
            continue
        probe_list = ", ".join(f"`{x['id']}`" for x in p0_items) if p0_items else "_None_"
        note = (p0_items[0]["remediation_note"] if p0_items else p1_items[0]["remediation_note"])
        lines.append(f"| **{bucket}** | {len(p0_items)} | {len(p1_items)} | {probe_list} | {note} |")
    lines.append("")

    rb_pct = rb_ov["pass_rate_pct"] if rb_ov else 0.0
    sf_pct = overall.get("safari", {}).get("pass_rate_pct", 0.0)
    ff_pct = overall.get("firefox", {}).get("pass_rate_pct", 0.0)
    ch_pct = overall.get("chrome", {}).get("pass_rate_pct", 0.0)

    b12_p0 = len(p0_by_bucket[bucket_order[0]]) + len(p0_by_bucket[bucket_order[1]])
    b3_p0 = len(p0_by_bucket[bucket_order[2]])
    b45_p0 = len(p0_by_bucket[bucket_order[3]]) + len(p0_by_bucket[bucket_order[4]])

    lines.append("### Three-Way Engine Strategy Comparison (Measured Data)")
    lines.append("")
    lines.append(
        f"Across **{analysis['total_probes']} real behavioral & capability probes**, "
        f"**Damascus** (Servo) scores **{rb_pct:.1f}%** vs. **Safari {sf_pct:.1f}%**, **Firefox {ff_pct:.1f}%**, and **Chrome {ch_pct:.1f}%** "
        f"(**{len(p0_base)} P0 Daily-Driver Blockers** where all 3 incumbents pass + **{len(p0_2of3)} P0** where 2 of 3 pass)."
    )
    lines.append("")
    lines.append("| Strategy | P0 Gaps Closed Quickly | Remaining Unclosed Gaps | Rebase / Maintenance Tax | Verdict |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    lines.append(
        f"| **A. Stock Servo + Per-Domain Handoff (Profile C+)** | 0 in-engine; routes broken domains cleanly to Safari/Firefox/Chrome app windows | All {len(all_p0)} P0 gaps until upstream Servo lands them | **Lowest** (zero out-of-tree Servo patches; zero Chromium CI farm) | **Best v1 baseline** if occasional external app-window handoff is acceptable |"
    )
    lines.append(
        f"| **B. Disciplined Upstream-First Servo Patchset + Handoff (RECOMMENDED)** | **{b12_p0} Trivial/Small P0** (<1 wk each) + select **{b3_p0} Medium P0** (2–6 wks each) closed directly in Rust! | Only **{b45_p0} Large-Epic / Vendor-Wall P0** (e.g., WebRTC, Service Workers, DRM/VMP) delegated to per-domain handoff | **Low–Moderate** if capped at Bucket 1–2 + targeted Bucket 3 patches and upstreamed to `servo/servo` PR-by-PR | **Best long-term Rust-native path:** steadily drives Servo toward >90% parity without forking Chromium |"
    )
    lines.append(
        f"| **C. Dual-Engine Embedded Fallback (Profile B: Servo + CEF Alloy)** | **100% of non-DRM P0 gaps** closed *in-tab* immediately via CEF/Blink | Widevine VMP on macOS still requires paid CWIP signing | **Very High** (+200–400 MB binary, 32–64 core Chromium build farm for codecs, bi-weekly CVE rebases, CEF Alloy lacks extensions) | Only justified if *in-tab* WebRTC + Service Workers + threaded WASM are hard v1 requirements |"
    )
    lines.append("")

    lines.append("### Disciplined Servo Patchset Hygiene (pinned `damascus-main` revs of the `damascus-browser/servo` + `damascus-browser/stylo` forks)")
    lines.append("")
    lines.append("If we adopt **Strategy B (Upstream-First Servo Patchset)**, enforce four strict guardrails so the patchset never becomes an unmaintainable fork:")
    lines.append("1. **Workspace Plumbing:** Pin Servo to an immutable fork revision in `engines/servo-host/Cargo.toml` and isolate local fixes as atomic topic commits on the `damascus-main` branches of the `damascus-browser/servo` and `damascus-browser/stylo` forks (pinned by immutable `rev`, rebased onto `servo/main`), targeting only `components/script`, `components/style`, `components/net`, or embedder glue.")
    lines.append("2. **Patch Budget Rule (Carry Only Buckets 1–2 + Select Bucket 3):** Never carry Bucket 4 multi-quarter epics (WebRTC, Service Workers) as private forks — contribute those upstream directly or wait for Servo releases. Keep the out-of-tree queue `<15` small, atomic commits and open an upstream `servo/servo` PR for every patch so it drops out of our patchset on the next monthly rebase.")
    lines.append("3. **License Compatibility (`MPL-2.0` ↔ `AGPL-3.0-only`):** Servo is licensed under **`MPL-2.0`** (file-level weak copyleft). Under MPL-2.0 Section 3.3, combining MPL-2.0 code into an **`AGPL-3.0-only`** Larger Work is **explicitly permitted and license-clean**, provided modified Servo source files retain their MPL-2.0 notices (which also makes upstreaming PRs to `servo/servo` frictionless!).")
    lines.append("4. **Automated Rebase & Regression Gate:** On every monthly Servo bump, gate the rebase in CI on `python3 scripts/compat_audit.py --browsers rust_browser`, `python3 scripts/wpt_runner.py`, and `python3 scripts/check_licenses.py` so every carried patch has a live behavioral probe proving it still works and automatically detects when upstream lands a native fix.")
    lines.append("")
    lines.append("### Reproducibility")
    lines.append("")
    lines.append("```bash")
    lines.append("# Validate fixture server, WebSocket echo, COOP/COEP headers, and scoring logic (<1s, no browsers launched)")
    lines.append("python3 scripts/compat_audit.py --self-test")
    lines.append("")
    lines.append("# The net.webtransport probe needs the echo fixture; the audit builds it when it is missing")
    lines.append("cargo build --release -p privacy-broker --example wt_echo_server")
    lines.append("")
    lines.append("# Run full 4-browser muted conformance audit and regenerate this report")
    lines.append("python3 scripts/compat_audit.py --md-out docs/COMPATIBILITY_GAP.md --json-out docs/compat_audit.json")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Self-Test (Zero Browsers Launched)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    srv = CompatAuditServer(build_wt_fixture=False)
    try:
        for path in (
            "/warmup.html",
            "/compat_main.html",
            "/compat_isolated.html",
            "/worker.js",
            "/worker_mod.js",
            "/worker_helper.js",
            "/shared_worker.js",
            "/sw.js",
            "/csp_probe.html",
            "/csp_helper.js",
            "/wasm/add.wasm",
            "/sse",
            "/api/echo",
        ):
            with urllib.request.urlopen(f"{srv.base_url}{path}", timeout=5) as resp:
                assert resp.status == 200, f"{path} returned {resp.status}"
                body = resp.read()
                assert len(body) > 0, f"{path} returned empty body"
                if path == "/compat_isolated.html":
                    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
                    assert resp.headers.get("Cross-Origin-Embedder-Policy") == "require-corp"
                if path == "/csp_probe.html":
                    assert "script-src 'self'" in (resp.headers.get("Content-Security-Policy") or "")
                if path == "/wasm/add.wasm":
                    assert resp.headers.get("Content-Type") == "application/wasm"
                    assert body[:4] == b"\x00asm"

        # Verify live RFC 6455 WebSocket echo
        ws = CdpWebSocket("127.0.0.1", srv.ws_server.port, "/ws", timeout_s=5.0)
        try:
            ws._send_frame(0x1, b"selftest")
            b1, b2 = ws._recv_exact(2)
            assert (b1 & 0x0F) == 0x1
            payload = ws._recv_exact(b2 & 0x7F)
            assert payload == b"echo:selftest", f"unexpected ws echo: {payload!r}"
        finally:
            ws.close()

        # Verify probe count in generated HTML matches expectations (120..200)
        main_src = _build_main_html(srv.ws_server.url).decode("utf-8")
        iso_src = _build_isolated_html().decode("utf-8")
        main_count = main_src.count("await runProbe(")
        iso_count = iso_src.count("await runProbe(")
        total = main_count + iso_count
        assert 120 <= total <= 200, f"expected 120..200 probes, found {total}"

        # Verify analysis & markdown generator with synthetic mock data
        mock = {
            "rust_browser": {
                "user_agent": "Servo/test",
                "results": [
                    {"id": "net.webrtc_peerconnection", "category": "realtime_networking", "severity": "P0", "probe_type": "behavioral", "impact": "Video calls", "status": "FAIL", "detail": "missing"},
                    {"id": "wasm.core_mvp", "category": "wasm", "severity": "P0", "probe_type": "behavioral", "impact": "WASM", "status": "PASS", "detail": "ok"},
                ],
            },
            "safari": {
                "user_agent": "Safari/test",
                "results": [
                    {"id": "net.webrtc_peerconnection", "category": "realtime_networking", "severity": "P0", "probe_type": "behavioral", "impact": "Video calls", "status": "PASS", "detail": "ok"},
                    {"id": "wasm.core_mvp", "category": "wasm", "severity": "P0", "probe_type": "behavioral", "impact": "WASM", "status": "PASS", "detail": "ok"},
                ],
            },
            "firefox": {
                "user_agent": "Firefox/test",
                "results": [
                    {"id": "net.webrtc_peerconnection", "category": "realtime_networking", "severity": "P0", "probe_type": "behavioral", "impact": "Video calls", "status": "PASS", "detail": "ok"},
                    {"id": "wasm.core_mvp", "category": "wasm", "severity": "P0", "probe_type": "behavioral", "impact": "WASM", "status": "PASS", "detail": "ok"},
                ],
            },
            "chrome": {
                "user_agent": "Chrome/test",
                "results": [
                    {"id": "net.webrtc_peerconnection", "category": "realtime_networking", "severity": "P0", "probe_type": "behavioral", "impact": "Video calls", "status": "PASS", "detail": "ok"},
                    {"id": "wasm.core_mvp", "category": "wasm", "severity": "P0", "probe_type": "behavioral", "impact": "WASM", "status": "PASS", "detail": "ok"},
                ],
            },
        }
        analysis = compute_analysis(mock)
        assert len(analysis["baseline_gaps_all_incumbents_pass"]) == 1
        md = render_markdown_report(analysis, mock)
        assert "net.webrtc_peerconnection" in md
        assert "P0 Daily-Driver Blockers" in md

        print(
            f"compat_audit self-test PASS: http={srv.base_url} ws={srv.ws_server.url} "
            f"probes={total} (main={main_count}, isolated={iso_count})"
        )
        return 0
    finally:
        srv.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Repeatable 4-browser Web Standards Completeness Gap Audit (strictly muted)."
    )
    parser.add_argument("--browser-shell", type=Path, default=DEFAULT_BROWSER_SHELL)
    parser.add_argument("--firefox-bin", type=Path, default=DEFAULT_FIREFOX_BIN)
    parser.add_argument("--chrome-bin", type=Path, default=DEFAULT_CHROME_BIN)
    parser.add_argument(
        "--browsers",
        nargs="+",
        choices=list(ALL_BROWSERS),
        default=list(ALL_BROWSERS),
        help="Subset of browsers to audit (default: all 4).",
    )
    parser.add_argument("--allow-missing-safari", action="store_true")
    parser.add_argument("--allow-missing-browsers", action="store_true")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Markdown output path (defaults to docs/WEB_STANDARDS_AUDIT.md only when auditing all 4 browsers).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="JSON output path (defaults to docs/WEB_STANDARDS_AUDIT.json only when auditing all 4 browsers).",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    selected = list(dict.fromkeys(args.browsers))
    if "rust_browser" in selected and not args.browser_shell.is_file():
        print(f"Error: release browser-shell not found at '{args.browser_shell}'", file=sys.stderr)
        return 1

    if "safari" in selected:
        safari_ok, safari_diag = check_safari_preflight()
        if not safari_ok:
            if args.allow_missing_safari or args.allow_missing_browsers:
                print(f"[preflight] Skipping Safari: {safari_diag}", file=sys.stderr)
                selected.remove("safari")
            else:
                print(f"Error: {safari_diag}", file=sys.stderr)
                return 1

    if "firefox" in selected and not args.firefox_bin.is_file():
        if args.allow_missing_browsers:
            print(f"[preflight] Skipping Firefox (not found at {args.firefox_bin})", file=sys.stderr)
            selected.remove("firefox")
        else:
            print(f"Error: Firefox not found at '{args.firefox_bin}'", file=sys.stderr)
            return 1

    if "chrome" in selected and not args.chrome_bin.is_file():
        if args.allow_missing_browsers:
            print(f"[preflight] Skipping Chrome (not found at {args.chrome_bin})", file=sys.stderr)
            selected.remove("chrome")
        else:
            print(f"Error: Chrome not found at '{args.chrome_bin}'", file=sys.stderr)
            return 1

    srv = CompatAuditServer()
    raw_results: Dict[str, Dict[str, Any]] = {}
    try:
        for b in selected:
            print(f"[compat-audit] Running {BROWSER_LABELS[b]}...", flush=True)
            t0 = time.perf_counter()
            if b == "rust_browser":
                raw_results[b] = audit_rust_browser(args.browser_shell, srv.base_url, timeout_s=args.timeout)
            elif b == "safari":
                raw_results[b] = audit_safari(srv.base_url, timeout_s=args.timeout)
            elif b == "firefox":
                raw_results[b] = audit_firefox(args.firefox_bin, srv.base_url, timeout_s=args.timeout)
            elif b == "chrome":
                raw_results[b] = audit_chrome(args.chrome_bin, srv.base_url, timeout_s=args.timeout)
            dt_s = time.perf_counter() - t0
            passed = sum(1 for r in raw_results[b]["results"] if r["status"] == "PASS")
            total = len(raw_results[b]["results"])
            print(f"  -> {BROWSER_LABELS[b]}: {passed}/{total} PASS ({dt_s:.1f}s)", flush=True)
    finally:
        srv.close()

    analysis = compute_analysis(raw_results)
    md = render_markdown_report(analysis, raw_results)

    is_full_matrix = set(selected) == set(ALL_BROWSERS)
    md_out = args.md_out if args.md_out is not None else (DEFAULT_MD_OUT if is_full_matrix else None)
    json_out = args.json_out if args.json_out is not None else (DEFAULT_JSON_OUT if is_full_matrix else None)

    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(md, encoding="utf-8")
        print(f"Wrote Markdown report to {md_out}")

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps({"analysis": analysis, "raw": raw_results}, indent=2),
            encoding="utf-8",
        )
        print(f"Wrote JSON snapshot to {json_out}")

    if md_out is None and json_out is None:
        print(
            "[compat-audit] Partial browser subset run; skipped overwriting docs/WEB_STANDARDS_AUDIT.* "
            "(pass --md-out / --json-out explicitly to write files)."
        )

    print()
    for b in analysis["browsers_tested"]:
        ov = analysis["overall"][b]
        print(
            f"  {BROWSER_LABELS[b]:<24} PASS={ov['pass']:>3} PARTIAL={ov['partial']:>2} "
            f"FAIL={ov['fail']:>3} ({ov['pass_rate_pct']:>5.1f}%)"
        )
    p0_base = [g for g in analysis["baseline_gaps_all_incumbents_pass"] if g["severity"] == "P0"]
    print(f"  Baseline Parity Gap (all incumbents PASS): {len(analysis['baseline_gaps_all_incumbents_pass'])} total ({len(p0_base)} P0 blockers)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
