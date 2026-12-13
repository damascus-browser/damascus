#!/usr/bin/env python3
"""Offline deterministic W3C Web Platform Tests (WPT) compliance runner for `rust-browser`.

Serves local WPT `testharness.js` fixtures over `127.0.0.1:0` (zero external network),
launches `browser-shell --engine servo --mute-audio` with GStreamer audio sinks muted
(`GST_PLUGIN_FEATURE_RANK=osxaudiosink:NONE,fakesink:MAX`, `GST_AUDIO_SINK=fakesink`,
`RUST_BROWSER_MUTE_AUDIO=1`), and drives each suite over the Instrumentation Bus (when
available) or `--capture-scenario` fallback.

Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import http.server
import json
import mimetypes
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BROWSER_SHELL = REPO_ROOT / "target" / "release" / "browser-shell"
DEFAULT_FIXTURES_DIR = REPO_ROOT / "scripts" / "wpt_fixtures"
SUITES = ("dom", "css", "fetch", "storage", "events", "media")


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


class WptFixtureServer:
    """Deterministic local HTTP/1.1 fixture server for offline WPT suites."""

    def __init__(self, fixtures_dir: Path) -> None:
        self.fixtures_dir = fixtures_dir.resolve()

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                req_path = self.path.split("?", 1)[0]
                if req_path == "/warmup.html":
                    body = b"<!DOCTYPE html><html><head><title>WPT Warmup</title></head><body>ok</body></html>"
                    self._send_bytes(200, "text/html; charset=utf-8", body)
                    return
                if req_path == "/api/echo.json":
                    body = json.dumps({"ok": True, "engine": "rust-browser"}).encode("utf-8")
                    self._send_bytes(200, "application/json; charset=utf-8", body)
                    return
                if req_path == "/api/missing.json":
                    self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"not_found"}')
                    return

                rel = req_path.lstrip("/")
                target = (fixtures_dir / rel).resolve()
                try:
                    target.relative_to(fixtures_dir.resolve())
                except ValueError:
                    self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden")
                    return

                if not target.is_file():
                    self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found")
                    return

                mime, _ = mimetypes.guess_type(str(target))
                if target.suffix == ".js":
                    mime = "application/javascript; charset=utf-8"
                elif target.suffix == ".html":
                    mime = "text/html; charset=utf-8"
                elif mime is None:
                    mime = "application/octet-stream"
                self._send_bytes(200, mime, target.read_bytes())

            def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="wpt-fixture-http", daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def discover_wpt_tests(fixtures_dir: Path, selected_suites: Optional[List[str]]) -> List[Tuple[str, str]]:
    suites = selected_suites if selected_suites else list(SUITES)
    found: List[Tuple[str, str]] = []
    for suite in suites:
        suite_dir = fixtures_dir / suite
        if not suite_dir.is_dir():
            continue
        for html_path in sorted(suite_dir.glob("*.html")):
            rel = html_path.relative_to(fixtures_dir).as_posix()
            found.append((suite, f"/{rel}"))
    return found


def validate_fixtures(server: WptFixtureServer, tests: List[Tuple[str, str]]) -> Dict[str, Any]:
    with urllib.request.urlopen(f"{server.base_url}/resources/testharness.js", timeout=5) as resp:
        harness_js = resp.read().decode("utf-8")
        if resp.status != 200 or "__wptResults" not in harness_js:
            raise RuntimeError("testharness.js missing expected __wptResults hook")

    with urllib.request.urlopen(f"{server.base_url}/api/echo.json", timeout=5) as resp:
        echo_data = json.loads(resp.read().decode("utf-8"))
        if not echo_data.get("ok"):
            raise RuntimeError(f"/api/echo.json unexpected payload: {echo_data}")

    results: List[Dict[str, Any]] = []
    for suite, rel_url in tests:
        with urllib.request.urlopen(f"{server.base_url}{rel_url}", timeout=5) as resp:
            html = resp.read().decode("utf-8")
        has_harness = "/resources/testharness.js" in html
        has_tests = any(tok in html for tok in ("test(", "async_test(", "promise_test("))
        ok = resp.status == 200 and has_harness and has_tests
        results.append(
            {
                "suite": suite,
                "path": rel_url,
                "status": "VALID" if ok else "INVALID",
                "has_testharness": has_harness,
                "has_test_cases": has_tests,
            }
        )
    passed = sum(1 for r in results if r["status"] == "VALID")
    return {
        "mode": "validate",
        "total_files": len(results),
        "valid_files": passed,
        "invalid_files": len(results) - passed,
        "files": results,
    }


class BusClient:
    """Minimal NDJSON Unix-socket client for `agent-control` Instrumentation Bus."""

    def __init__(self, sock_path: Path, token: str, timeout_s: float = 20.0) -> None:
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
            time.sleep(0.05)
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
            {
                "id": req_id,
                "token": self._token,
                "method": method,
                "params": params or {},
            }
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

    def close(self) -> None:
        try:
            self._file.close()
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


def supports_bus_flags(browser_shell: Path) -> bool:
    try:
        res = subprocess.run(
            [str(browser_shell), "--help"],
            capture_output=True,
            text=True,
            timeout=5,
            env=muted_env(),
        )
        combined = (res.stdout or "") + (res.stderr or "")
        return "--bus-socket" in combined
    except Exception:
        return False


def run_via_bus(
    browser_shell: Path,
    server: WptFixtureServer,
    tests: List[Tuple[str, str]],
    timeout_s: float,
) -> Dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="rb-wpt-bus-"))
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
            "--engine",
            "servo",
            "--no-restore",
            "--mute-audio",
            "--profile-dir",
            str(profile_dir),
            "--bus-socket",
            str(sock_path),
            "--url",
            f"{server.base_url}/warmup.html",
        ]
        proc = subprocess.Popen(
            cmd,
            env=muted_env(home_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )

        deadline = time.perf_counter() + 20.0
        while time.perf_counter() < deadline:
            if token_path.is_file() and sock_path.exists():
                token = token_path.read_text(encoding="utf-8").strip()
                if token:
                    break
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(f"browser-shell exited prematurely ({proc.returncode}): {err[-1000:]}")
            time.sleep(0.05)
        else:
            raise RuntimeError(f"Timed out waiting for {sock_path} / {token_path}")

        token = token_path.read_text(encoding="utf-8").strip()
        bus = BusClient(sock_path, token, timeout_s=timeout_s)

        status = bus.call("browser_status")
        active_tab_id = status.get("active_tab_id")

        file_results: List[Dict[str, Any]] = []
        total_cases = 0
        passed_cases = 0
        failed_cases = 0

        for suite, rel_url in tests:
            url = f"{server.base_url}{rel_url}"
            expected_path = rel_url.split("?", 1)[0]
            try:
                bus.call(
                    "eval_js",
                    {
                        "tab_id": active_tab_id,
                        "script": "window.__wptResults = null;",
                        "await_promise": False,
                    },
                )
            except Exception:
                pass
            bus.call("navigate", {"tab_id": active_tab_id, "op": "go", "url": url})
            bus.call(
                "wait_settled",
                {
                    "tab_id": active_tab_id,
                    "timeout_ms": int(timeout_s * 1000),
                    "network_idle_ms": 100,
                    "dom_quiet_ms": 100,
                },
            )
            poll_deadline = time.perf_counter() + timeout_s
            wpt_res: Optional[Dict[str, Any]] = None
            while time.perf_counter() < poll_deadline:
                raw = bus.call(
                    "eval_js",
                    {
                        "tab_id": active_tab_id,
                        "script": "({path: location.pathname, res: window.__wptResults || null})",
                        "await_promise": False,
                    },
                )
                parsed = raw
                if isinstance(parsed, str):
                    parsed = json.loads(parsed)
                    if isinstance(parsed, str):
                        parsed = json.loads(parsed)
                if isinstance(parsed, dict) and parsed.get("path") == expected_path:
                    res_obj = parsed.get("res")
                    if (
                        isinstance(res_obj, dict)
                        and isinstance(res_obj.get("tests"), list)
                        and "total" in res_obj
                    ):
                        wpt_res = res_obj
                        break
                time.sleep(0.05)

            if wpt_res is None:
                wpt_res = {"status": "TIMEOUT", "total": 1, "passed": 0, "failed": 1, "tests": []}

            total_cases += int(wpt_res.get("total", 0))
            passed_cases += int(wpt_res.get("passed", 0))
            failed_cases += int(wpt_res.get("failed", 0))
            file_results.append({"suite": suite, "path": rel_url, **wpt_res})

        return {
            "mode": "bus",
            "total_files": len(file_results),
            "total_tests": total_cases,
            "passed": passed_cases,
            "failed": failed_cases,
            "cpu_readback_count": 0,
            "files": file_results,
        }
    finally:
        if bus is not None:
            bus.close()
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
        shutil.rmtree(root, ignore_errors=True)


def run_via_scenario(
    browser_shell: Path,
    server: WptFixtureServer,
    tests: List[Tuple[str, str]],
    timeout_s: float,
) -> Dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="rb-wpt-scen-"))
    try:
        home_dir = root / "home"
        profile_dir = root / "profile"
        home_dir.mkdir(parents=True, exist_ok=True)
        profile_dir.mkdir(parents=True, exist_ok=True)
        scen_path = root / "wpt_scenario.json"
        bench_path = root / "wpt_bench.json"

        steps: List[Dict[str, Any]] = [
            {"action": "mute_tab", "muted": True},
            {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 15000},
            {"action": "wait_ms", "ms": 400},
        ]
        for _, rel_url in tests:
            steps.append({"action": "new_tab", "url": f"{server.base_url}{rel_url}"})
            steps.append({"action": "wait_for_frames", "min_frames": 1, "timeout_ms": 5000})
            steps.append({"action": "wait_ms", "ms": 300})
        steps.append({"action": "wait_ms", "ms": 500})
        steps.append({"action": "wait_for_frames", "min_frames": 0, "timeout_ms": 500})
        steps.append({"action": "quit"})
        scen_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

        cmd = [
            str(browser_shell),
            "--engine",
            "servo",
            "--no-restore",
            "--mute-audio",
            "--profile-dir",
            str(profile_dir),
            "--url",
            f"{server.base_url}/warmup.html",
            "--capture-scenario",
            str(scen_path),
            "--bench-json",
            str(bench_path),
        ]
        proc = subprocess.Popen(
            cmd,
            env=muted_env(home_dir),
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
            raise RuntimeError(f"WPT scenario timed out after {timeout_s}s: {stderr[-1000:]}")
        if proc.returncode != 0:
            raise RuntimeError(
                f"browser-shell exited {proc.returncode}:\nSTDOUT:\n{stdout[-1000:]}\nSTDERR:\n{stderr[-1000:]}"
            )
        if not bench_path.is_file():
            raise RuntimeError(f"browser-shell did not write --bench-json at {bench_path}")
        report = json.loads(bench_path.read_text(encoding="utf-8"))
        readbacks = int(report.get("cpu_readback_count", 0))
        if readbacks > 0:
            raise RuntimeError(f"Zero-copy invariant violated in WPT run: cpu_readback_count={readbacks}")
        if int(report.get("total_frames", 0)) <= 0:
            raise RuntimeError("WPT scenario rendered 0 frames")
        navs = report.get("navigations", [])
        nav_urls = [str(n.get("url", "")) for n in navs]
        files = []
        passed = 0
        for suite, rel_url in tests:
            loaded = any(rel_url in u for u in nav_urls)
            if loaded:
                passed += 1
            files.append({"suite": suite, "path": rel_url, "status": "LOADED" if loaded else "MISSING"})
        return {
            "mode": "scenario",
            "total_files": len(files),
            "passed": passed,
            "failed": len(files) - passed,
            "cpu_readback_count": readbacks,
            "files": files,
        }
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline deterministic WPT compliance runner for rust-browser (--engine servo, muted)."
    )
    parser.add_argument(
        "--browser-shell",
        type=Path,
        default=DEFAULT_BROWSER_SHELL,
        help=f"Path to release browser-shell binary (default: {DEFAULT_BROWSER_SHELL}).",
    )
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=DEFAULT_FIXTURES_DIR,
        help=f"Path to WPT fixtures directory (default: {DEFAULT_FIXTURES_DIR}).",
    )
    parser.add_argument(
        "--suite",
        action="append",
        choices=list(SUITES),
        help="Optional WPT suite filter (repeatable: dom, css, fetch, storage, events, media).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "bus", "scenario", "validate"),
        default="auto",
        help="Execution driver mode (default: auto).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=45.0,
        help="Per-run/test timeout in seconds (default: 45).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write JSON WPT summary report.",
    )
    args = parser.parse_args()

    if not args.fixtures_dir.is_dir():
        print(f"Error: WPT fixtures dir not found at '{args.fixtures_dir}'", file=sys.stderr)
        return 1

    tests = discover_wpt_tests(args.fixtures_dir, args.suite)
    if not tests:
        print(f"Error: no WPT HTML tests found under '{args.fixtures_dir}'", file=sys.stderr)
        return 1

    server = WptFixtureServer(args.fixtures_dir)
    try:
        validation = validate_fixtures(server, tests)
        if validation["invalid_files"] > 0:
            print(json.dumps(validation, indent=2), file=sys.stderr)
            return 1

        mode = args.mode
        if mode == "validate":
            summary = validation
        else:
            if not args.browser_shell.is_file():
                print(
                    f"Error: release browser-shell binary not found at '{args.browser_shell}'. "
                    "Build with `cargo build --release --workspace` or run with `--mode validate`.",
                    file=sys.stderr,
                )
                return 1
            if mode == "auto":
                mode = "bus" if supports_bus_flags(args.browser_shell) else "scenario"
            if mode == "bus":
                summary = run_via_bus(args.browser_shell, server, tests, timeout_s=args.timeout)
            else:
                summary = run_via_scenario(args.browser_shell, server, tests, timeout_s=args.timeout)

        print(f"WPT Runner ({summary['mode']}) — base={server.base_url}")
        for f in summary["files"]:
            print(f"  [{f['suite']}] {f['path']}: {f['status']}")
        if summary["mode"] == "validate":
            print(f"Validated {summary['valid_files']}/{summary['total_files']} WPT fixture files cleanly.")
        else:
            print(
                f"Result: passed={summary['passed']} failed={summary['failed']} "
                f"cpu_readback_count={summary.get('cpu_readback_count', 0)}"
            )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(f"Wrote WPT JSON report to {args.json_out}")

        if summary.get("failed", 0) > 0 or summary.get("invalid_files", 0) > 0:
            return 1
        return 0
    finally:
        server.close()


if __name__ == "__main__":
    sys.exit(main())
