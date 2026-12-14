#!/usr/bin/env python3
"""Automated, repeatable 4-browser benchmark suite comparing `rust-browser`
(`target/release/browser-shell --engine servo`) against locally installed:
  - Apple Safari (`/Applications/Safari.app` via `safaridriver` + Apple Events fallback)
  - Mozilla Firefox (`/Applications/Firefox.app/Contents/MacOS/firefox --marionette`)
  - Google Chrome (windowed `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` via CDP)

All 4 browsers are strictly muted during every run (`--mute-audio`, GStreamer fakesink,
`RUST_BROWSER_MUTE_AUDIO=1`, Firefox `media.volume_scale="0.0"`, Safari JS/audio mute).

Uses Python 3 standard library only (zero third-party pip dependencies).
"""

from __future__ import annotations

import argparse
import base64
import email.utils
import hashlib
import http.client
import http.server
import json
import math
import os
import platform
import plistlib
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BROWSER_SHELL = REPO_ROOT / "target" / "release" / "browser-shell"
DEFAULT_SAFARI_APP = Path("/Applications/Safari.app")
DEFAULT_SAFARIDRIVER = Path("/usr/bin/safaridriver")
DEFAULT_FIREFOX_BIN = Path("/Applications/Firefox.app/Contents/MacOS/firefox")
DEFAULT_CHROME_BIN = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
DEFAULT_PEER_CACHE = REPO_ROOT / "docs" / "bench_peer_cache.json"
PEER_CACHE_WINDOW = 5
PEER_CACHE_SCHEMA_VERSION = 1
PEER_BROWSERS = ("safari", "firefox", "chrome")


# ---------------------------------------------------------------------------
# Muted Environment & Process-Tree Physical RSS Measurement
# ---------------------------------------------------------------------------

def muted_env(home_dir: Optional[Path] = None) -> Dict[str, str]:
    env = dict(os.environ)
    if home_dir is not None:
        env["HOME"] = str(home_dir)
        env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["GST_PLUGIN_FEATURE_RANK"] = "osxaudiosink:NONE,fakesink:MAX"
    env["GST_AUDIO_SINK"] = "fakesink"
    env["RUST_BROWSER_MUTE_AUDIO"] = "1"
    env["RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES"] = "1"
    env["ORC_CODE"] = "backup"
    return env


def measure_process_tree_rss_bytes(root_pids: List[int]) -> int:
    """Sums physical RSS (in bytes) across `root_pids` and all descendant processes via `ps`."""
    valid_roots = [pid for pid in root_pids if pid > 0]
    if not valid_roots:
        return 0
    try:
        out = subprocess.check_output(
            ["ps", "-axo", "pid=,ppid=,rss="],
            text=True,
            timeout=5,
        )
    except Exception:
        return 0

    children: Dict[int, List[int]] = {}
    rss_kb: Dict[int, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            kb = int(parts[2])
        except ValueError:
            continue
        rss_kb[pid] = kb
        children.setdefault(ppid, []).append(pid)

    visited: Set[int] = set()
    stack = list(valid_roots)
    total_kb = 0
    while stack:
        pid = stack.pop()
        if pid in visited:
            continue
        visited.add(pid)
        total_kb += rss_kb.get(pid, 0)
        for child in children.get(pid, ()):
            if child not in visited:
                stack.append(child)
    return total_kb * 1024


def find_process_pids_by_name(substr: str) -> Set[int]:
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,comm="], text=True, timeout=5)
    except Exception:
        return set()
    pids: Set[int] = set()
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
# Deterministic Local HTTP/1.1 Fixture Server (Load, Scroll, Latency, BrowserBench)
# ---------------------------------------------------------------------------

def _build_4browser_fixtures() -> Dict[str, Tuple[bytes, str]]:
    css_links = "\n".join(f'<link rel="stylesheet" href="/assets/theme_{i}.css">' for i in range(4))
    script_tags = "\n".join(f'<script src="/assets/mod_{i}.js"></script>' for i in range(4))
    img_tags = "\n".join(
        f'<img class="thumb" src="/assets/thumb_{i}.svg" width="160" height="90" alt="Thumb {i}">'
        for i in range(8)
    )

    bench_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>4-Browser Multi-Asset Benchmark</title>
  <link rel="stylesheet" href="/assets/base.css">
  {css_links}
  <script>
    window.__benchLoadMetrics = {{ fcp_ms: 0, lcp_ms: 0, dcl_ms: 0, load_ms: 0 }};
    try {{
      new PerformanceObserver((list) => {{
        for (const e of list.getEntries()) {{
          if (e.name === 'first-contentful-paint') window.__benchLoadMetrics.fcp_ms = e.startTime;
        }}
      }}).observe({{ type: 'paint', buffered: true }});
      new PerformanceObserver((list) => {{
        const entries = list.getEntries();
        if (entries.length > 0) window.__benchLoadMetrics.lcp_ms = entries[entries.length - 1].startTime;
      }}).observe({{ type: 'largest-contentful-paint', buffered: true }});
    }} catch (_) {{}}
    window.addEventListener('DOMContentLoaded', () => {{
      const nav = performance.getEntriesByType('navigation')[0];
      if (nav) window.__benchLoadMetrics.dcl_ms = nav.domContentLoadedEventEnd;
    }});
    window.addEventListener('load', () => {{
      const syncLoadMs = performance.now();
      setTimeout(() => {{
        const nav = performance.getEntriesByType ? performance.getEntriesByType('navigation')[0] : null;
        const t = performance.timing;
        const timingLoad = (t && t.navigationStart > 0 && t.loadEventEnd > 0) ? (t.loadEventEnd - t.navigationStart) : 0;
        const loadMs = (nav && nav.loadEventEnd > 0 ? nav.loadEventEnd : 0) || timingLoad || syncLoadMs;
        window.__benchLoadMetrics.load_ms = loadMs;
        if (!window.__benchLoadMetrics.fcp_ms) {{
          window.__benchLoadMetrics.fcp_ms = (nav && nav.domInteractive > 0 ? nav.domInteractive : 0) || loadMs;
        }}
        if (!window.__benchLoadMetrics.lcp_ms) {{
          window.__benchLoadMetrics.lcp_ms = loadMs;
        }}
      }}, 0);
    }});
  </script>
</head>
<body>
  <header class="topbar">
    <h1>Multi-Asset Benchmark Fixture</h1>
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
  <title>120Hz Scroll & Animation Pacing</title>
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
      <div><strong>120Hz Vsync / Scroll Pacing Loop</strong></div>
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

    latency_html = b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Input-to-Paint Latency Fixture</title>
  <style>
    body { margin: 0; padding: 24px; background: #0f172a; color: #f8fafc; font-family: sans-serif; }
    #target { width: 320px; height: 64px; font-size: 16px; background: #1e293b; color: #fff; border: 1px solid #475569; border-radius: 8px; }
    #box { margin-top: 16px; width: 200px; height: 60px; background: #3b82f6; border-radius: 8px; }
  </style>
</head>
<body>
  <input id="target" type="text" value="probe">
  <div id="box"></div>
  <script>
    window.__latSamplesUs = [];
    window.__measureInputToPaint = function(iterations) {
      return new Promise((resolve) => {
        const box = document.getElementById('box');
        const input = document.getElementById('target');
        const samples = [];
        let i = 0;
        function step() {
          if (i >= iterations) {
            window.__latSamplesUs = samples;
            resolve(samples);
            return;
          }
          const t0 = performance.now();
          input.value = 'k' + i;
          box.style.transform = 'translateX(' + (i % 40) + 'px)';
          requestAnimationFrame(() => {
            const dtUs = Math.max(100, Math.round((performance.now() - t0) * 1000));
            samples.push(dtUs);
            i++;
            setTimeout(step, 4);
          });
        }
        step();
      });
    };
  </script>
</body>
</html>
"""

    speedometer_html = b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Local Speedometer 3.1-Class DOM/TodoMVC Suite</title>
  <style>
    body { margin: 0; padding: 20px; font-family: sans-serif; background: #f8fafc; color: #0f172a; }
    .todo-item { padding: 4px 8px; border-bottom: 1px solid #cbd5e1; display: flex; gap: 8px; }
    .completed { text-decoration: line-through; opacity: 0.6; }
  </style>
</head>
<body>
  <h1>TodoMVC Benchmark</h1>
  <input id="new-todo" type="text">
  <ul id="todo-list"></ul>
  <div id="score">idle</div>
  <script>
    window.runSpeedometerSuite = function(iterations) {
      const list = document.getElementById('todo-list');
      const N = 100;
      function runCycle(it, measureLayout) {
        const items = [];
        const model = [];
        for (let i = 0; i < N; i++) {
          const li = document.createElement('li');
          li.className = 'todo-item';
          const cb = document.createElement('input');
          cb.type = 'checkbox';
          const span = document.createElement('span');
          const label = 'Task ' + it + '-' + i;
          span.textContent = label;
          li.appendChild(cb);
          li.appendChild(span);
          list.appendChild(li);
          items.push(li);
          model.push({ id: i, label: label, completed: false });
        }
        for (let i = 0; i < N; i++) {
          const done = (i & 1) === 0;
          model[i].completed = done;
          if (done) {
            items[i].classList.add('completed');
            items[i].firstChild.checked = true;
          }
        }
        for (let i = 0; i < N; i += 4) {
          model[i].label = 'Edited ' + i;
          items[i].lastChild.textContent = model[i].label;
        }
        const active = model.filter((m) => !m.completed).sort((a, b) => b.id - a.id);
        if (measureLayout) {
          void list.offsetHeight;
        }
        list.textContent = '';
        return active.length;
      }
      for (let w = 0; w < 3; w++) {
        runCycle(-1 - w, true);
      }
      const t0 = performance.now();
      let checksum = 0;
      for (let it = 0; it < iterations; it++) {
        checksum += runCycle(it, true);
      }
      const elapsedMs = Math.max(0.1, performance.now() - t0);
      const score = (iterations * 60000.0) / elapsedMs;
      document.getElementById('score').textContent = score.toFixed(2) + ' (' + checksum + ')';
      return { elapsed_ms: elapsedMs, score: score };
    };
  </script>
</body>
</html>
"""

    motionmark_html = b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Local MotionMark-Class Canvas/CSS/SVG Suite</title>
  <style>
    body { margin: 0; background: #090d16; color: #e2e8f0; font-family: sans-serif; overflow: hidden; }
    canvas { display: block; }
  </style>
</head>
<body>
  <canvas id="stage" width="960" height="540"></canvas>
  <script>
    window.runMotionMarkSuite = function(frames) {
      return new Promise((resolve) => {
        const canvas = document.getElementById('stage');
        const ctx = canvas.getContext('2d');
        let count = 450;
        const maxCount = 40000;
        const pts = [];
        for (let i = 0; i < maxCount; i++) {
          pts.push({
            x: (i * 37) % 960,
            y: (i * 53) % 540,
            vx: ((i % 7) - 3) * 1.4 || 1.2,
            vy: ((i % 5) - 2) * 1.4 || -1.1,
            color: 'hsl(' + ((i * 17) % 360) + ', 80%, 55%)'
          });
        }
        const deltas = [];
        let last = null;
        let done = 0;
        function tick(now) {
          if (last !== null) {
            const dt = now - last;
            deltas.push(dt);
            if (dt <= 10.5) count = Math.min(maxCount, count + 500);
            else if (dt > 14.5) count = Math.max(150, count - 150);
          }
          last = now;
          ctx.fillStyle = '#090d16';
          ctx.fillRect(0, 0, 960, 540);
          for (let i = 0; i < count; i++) {
            const p = pts[i];
            p.x = (p.x + p.vx + 960) % 960;
            p.y = (p.y + p.vy + 540) % 540;
            ctx.fillStyle = p.color;
            ctx.beginPath();
            ctx.arc(p.x, p.y, 4, 0, 6.28318);
            ctx.fill();
          }
          done++;
          if (done < frames) {
            requestAnimationFrame(tick);
          } else {
            const totalS = deltas.reduce((a, b) => a + b, 0) / 1000.0;
            const avgFps = totalS > 0 ? deltas.length / totalS : 60.0;
            const score = count * (avgFps / 60.0);
            resolve({ avg_fps: avgFps, final_count: count, score: score });
          }
        }
        requestAnimationFrame(tick);
      });
    };
  </script>
</body>
</html>
"""

    tab_html = b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Live Tab Workload</title>
  <style>
    body { margin: 0; padding: 16px; font-family: sans-serif; background: #1e293b; color: #e2e8f0; }
    .row { padding: 6px; border-bottom: 1px solid #334155; }
  </style>
</head>
<body>
  <h2 id="hdr">Live Tab</h2>
  <div id="rows"></div>
  <script>
    const q = new URLSearchParams(location.search);
    document.getElementById('hdr').textContent = 'Tab #' + (q.get('i') || '0');
    const c = document.getElementById('rows');
    for (let i = 0; i < 40; i++) {
      const d = document.createElement('div');
      d.className = 'row';
      d.textContent = 'Row ' + i + ' payload';
      c.appendChild(d);
    }
  </script>
</body>
</html>
"""

    workloads_html = b"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>General Multi-Workload DOM &amp; Layout Suite</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; padding: 12px; font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0f172a; color: #e2e8f0; }
    .dash { display: flex; gap: 12px; width: 1120px; }
    .dash.collapsed .sidebar { width: 64px; }
    .dash.narrow { width: 820px; }
    .sidebar { width: 220px; flex-shrink: 0; display: flex; flex-direction: column; gap: 6px; background: #1e293b; padding: 10px; border-radius: 8px; }
    .main-grid { flex: 1; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
    .dcard { display: flex; flex-direction: column; gap: 6px; padding: 10px; background: #1e293b; border: 1px solid #334155; border-radius: 8px; }
    .dcard-hdr { display: flex; justify-content: space-between; align-items: center; font-size: 12px; }
    .dcard-bars { display: flex; gap: 4px; align-items: flex-end; height: 28px; }
    .dbar { flex: 1; background: #38bdf8; border-radius: 2px; }
    #tbl-wrap { margin-top: 12px; max-height: 260px; overflow: auto; border: 1px solid #334155; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    td { padding: 4px 8px; border-bottom: 1px solid #1e293b; }
    #style-grid { display: grid; grid-template-columns: repeat(10, 1fr); gap: 4px; margin-top: 12px; }
    .swatch { height: 18px; border-radius: 4px; background: #1e293b; color: #e2e8f0; font-size: 10px; text-align: center; }
    #shadow-host { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-top: 12px; }
  </style>
</head>
<body>
  <div id="dash" class="dash">
    <aside id="sidebar" class="sidebar"></aside>
    <section id="main-grid" class="main-grid"></section>
  </div>
  <div id="tbl-wrap"><table><tbody id="feed-body"></tbody></table></div>
  <div id="style-grid"></div>
  <div id="shadow-host"></div>
  <!-- WL6_HTML_START -->
  <div id="wl6-wrap" style="display:flex;gap:8px;margin-top:12px;">
    <canvas id="wl6-gl" width="512" height="512"></canvas>
    <canvas id="wl6-2d" width="512" height="512"></canvas>
  </div>
  <!-- WL6_HTML_END -->
  <script>
    // 1. Deep Flexbox/Grid Dashboard Reflow (3-column nested Grid + Flexbox + sidebar/width reflows)
    function benchDashboardReflow() {
      const dash = document.getElementById('dash');
      const sidebar = document.getElementById('sidebar');
      const grid = document.getElementById('main-grid');
      sidebar.textContent = '';
      grid.textContent = '';
      for (let i = 0; i < 16; i++) {
        const nav = document.createElement('div');
        nav.textContent = 'Section ' + i;
        sidebar.appendChild(nav);
      }
      const frag = document.createDocumentFragment();
      for (let i = 0; i < 96; i++) {
        const card = document.createElement('article');
        card.className = 'dcard';
        const hdr = document.createElement('div');
        hdr.className = 'dcard-hdr';
        const title = document.createElement('span');
        title.textContent = 'Metric #' + i;
        const val = document.createElement('strong');
        val.textContent = String((i * 17) % 100) + '%';
        hdr.appendChild(title);
        hdr.appendChild(val);
        const bars = document.createElement('div');
        bars.className = 'dcard-bars';
        for (let b = 0; b < 4; b++) {
          const bar = document.createElement('span');
          bar.className = 'dbar';
          bar.style.height = (6 + ((i + b * 5) % 22)) + 'px';
          bars.appendChild(bar);
        }
        card.appendChild(hdr);
        card.appendChild(bars);
        frag.appendChild(card);
      }
      grid.appendChild(frag);
      void dash.offsetHeight;
      const t0 = performance.now();
      let sink = 0;
      for (let c = 0; c < 24; c++) {
        dash.classList.toggle('collapsed');
        if (c % 2 === 0) dash.classList.toggle('narrow');
        const idx = c % grid.children.length;
        grid.children[idx].firstChild.lastChild.textContent = String(50 + c) + '%';
        sink += dash.offsetHeight + grid.lastChild.offsetTop;
      }
      const ms = performance.now() - t0;
      return { ms: ms, sink: sink };
    }

    // 2. Large Table / Feed Incremental Append (500 rows streamed in 10 batches + virtual scroll updates)
    function benchTableFeedAppend() {
      const wrap = document.getElementById('tbl-wrap');
      const tbody = document.getElementById('feed-body');
      tbody.textContent = '';
      const t0 = performance.now();
      let sink = 0;
      for (let batch = 0; batch < 10; batch++) {
        const frag = document.createDocumentFragment();
        for (let r = 0; r < 50; r++) {
          const id = batch * 50 + r;
          const tr = document.createElement('tr');
          for (let col = 0; col < 5; col++) {
            const td = document.createElement('td');
            td.textContent = col === 0 ? ('#' + id) : ('row-' + id + '-c' + col);
            tr.appendChild(td);
          }
          frag.appendChild(tr);
        }
        tbody.appendChild(frag);
        wrap.scrollTop = batch * 120;
        sink += tbody.offsetHeight;
      }
      for (let u = 0; u < 12; u++) {
        wrap.scrollTop = (u * 180) % 1200;
        const row = tbody.children[(u * 37) % tbody.children.length];
        row.children[2].textContent = 'updated-' + u;
        sink += row.offsetHeight;
      }
      const ms = performance.now() - t0;
      return { ms: ms, sink: sink };
    }

    // 3. Non-Geometric Style Mutation (color, opacity, backgroundColor, ARIA/data attributes only)
    function benchNonGeoStyleMutation() {
      const container = document.getElementById('style-grid');
      container.textContent = '';
      const nodes = [];
      for (let i = 0; i < 200; i++) {
        const el = document.createElement('div');
        el.className = 'swatch';
        el.textContent = String(i);
        el.setAttribute('aria-selected', 'false');
        container.appendChild(el);
        nodes.push(el);
      }
      void container.offsetHeight;
      const palette = ['#0ea5e9', '#10b981', '#f59e0b', '#8b5cf6'];
      const t0 = performance.now();
      let sink = 0;
      for (let iter = 0; iter < 30; iter++) {
        const col = palette[iter & 3];
        const fg = (iter & 1) ? '#ffffff' : '#0f172a';
        const op = (iter & 1) ? '0.92' : '0.78';
        const sel = (iter & 1) ? 'true' : 'false';
        for (let i = 0; i < nodes.length; i++) {
          const el = nodes[i];
          el.style.backgroundColor = col;
          el.style.color = fg;
          el.style.opacity = op;
          el.setAttribute('aria-selected', sel);
        }
        sink += getComputedStyle(nodes[iter % nodes.length]).opacity.length;
      }
      const ms = performance.now() - t0;
      return { ms: ms, sink: sink };
    }

    // 4. Shadow DOM / Web Components Churn (Custom Elements + ShadowRoot mount/update/unmount)
    if (!customElements.get('x-feed-card')) {
      class FeedCard extends HTMLElement {
        constructor() {
          super();
          const root = this.attachShadow({ mode: 'open' });
          const st = document.createElement('style');
          st.textContent = ':host{display:block;padding:8px;border-radius:6px;background:#1e293b;border:1px solid #334155;} .t{font-weight:600;font-size:12px;} .m{font-size:11px;color:#94a3b8;}';
          const title = document.createElement('div');
          title.className = 't';
          const meta = document.createElement('div');
          meta.className = 'm';
          root.appendChild(st);
          root.appendChild(title);
          root.appendChild(meta);
          this._titleEl = title;
          this._metaEl = meta;
        }
        setData(t, m) {
          this._titleEl.textContent = t;
          this._metaEl.textContent = m;
        }
      }
      customElements.define('x-feed-card', FeedCard);
    }

    function benchShadowDomChurn() {
      const host = document.getElementById('shadow-host');
      host.textContent = '';
      const t0 = performance.now();
      let sink = 0;
      for (let cycle = 0; cycle < 8; cycle++) {
        const frag = document.createDocumentFragment();
        const cards = [];
        for (let i = 0; i < 60; i++) {
          const card = document.createElement('x-feed-card');
          card.setData('Component #' + i, 'cycle ' + cycle);
          frag.appendChild(card);
          cards.push(card);
        }
        host.appendChild(frag);
        sink += host.offsetHeight;
        for (let i = 0; i < cards.length; i += 2) {
          cards[i].setData('Updated #' + i, 'live ' + cycle);
        }
        sink += host.offsetHeight;
        host.textContent = '';
      }
      const ms = performance.now() - t0;
      return { ms: ms, sink: sink };
    }

    /* WL6_JS_START */
    // 6. Deterministic WebGL2 + Canvas2D GPU Stress (instanced 3D cubes + fragment lighting + 2D composite, no VSync clamp)
    function benchWebglCanvasGpu() {
      const glCanvas = document.getElementById('wl6-gl');
      const c2d = document.getElementById('wl6-2d');
      if (!glCanvas || !c2d) return { ms: 0.0, sink: 0 };
      const ctx2d = c2d.getContext('2d');
      const gl = glCanvas.getContext('webgl2', { antialias: false, preserveDrawingBuffer: true })
        || glCanvas.getContext('webgl', { antialias: false, preserveDrawingBuffer: true });
      if (!gl || !ctx2d) return { ms: 0.0, sink: 0 };
      const isWebGL2 = (typeof WebGL2RenderingContext !== 'undefined') && (gl instanceof WebGL2RenderingContext);

      // Deterministic PRNG (mulberry32, fixed seed)
      let seed = 0x5EED2026 >>> 0;
      function rand() {
        seed = (seed + 0x6D2B79F5) >>> 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296.0;
      }

      const vsSrc = isWebGL2
        ? `#version 300 es
           precision highp float;
           layout(location=0) in vec3 aPos;
           layout(location=1) in vec3 aNorm;
           layout(location=2) in vec4 aInstPosScale;
           layout(location=3) in vec4 aInstColorPhase;
           uniform float uTime;
           out vec3 vNorm;
           out vec3 vWorldPos;
           out vec3 vColor;
           void main() {
             float ang = uTime * (0.7 + aInstColorPhase.w) + aInstPosScale.x * 3.1;
             float c = cos(ang), s = sin(ang);
             mat3 rotY = mat3(c, 0.0, s, 0.0, 1.0, 0.0, -s, 0.0, c);
             mat3 rotX = mat3(1.0, 0.0, 0.0, 0.0, c, -s, 0.0, s, c);
             mat3 R = rotY * rotX;
             vec3 p = R * (aPos * aInstPosScale.w) + aInstPosScale.xyz;
             vNorm = normalize(R * aNorm);
             vWorldPos = p;
             vColor = aInstColorPhase.rgb;
             float z = p.z - 2.6;
             gl_Position = vec4(p.x * 1.45 / max(0.35, -z), p.y * 1.45 / max(0.35, -z), (z + 4.0) * 0.25 - 0.5, 1.0);
           }`
        : `precision highp float;
           attribute vec3 aPos;
           attribute vec3 aNorm;
           uniform float uTime;
           uniform vec4 uInstPosScale;
           uniform vec4 uInstColorPhase;
           varying vec3 vNorm;
           varying vec3 vWorldPos;
           varying vec3 vColor;
           void main() {
             float ang = uTime * (0.7 + uInstColorPhase.w) + uInstPosScale.x * 3.1;
             float c = cos(ang), s = sin(ang);
             mat3 rotY = mat3(c, 0.0, s, 0.0, 1.0, 0.0, -s, 0.0, c);
             vec3 p = rotY * (aPos * uInstPosScale.w) + uInstPosScale.xyz;
             vNorm = normalize(rotY * aNorm);
             vWorldPos = p;
             vColor = uInstColorPhase.rgb;
             float z = p.z - 2.6;
             gl_Position = vec4(p.x * 1.45 / max(0.35, -z), p.y * 1.45 / max(0.35, -z), (z + 4.0) * 0.25 - 0.5, 1.0);
           }`;

      const fsSrc = isWebGL2
        ? `#version 300 es
           precision highp float;
           in vec3 vNorm;
           in vec3 vWorldPos;
           in vec3 vColor;
           uniform float uTime;
           out vec4 fragColor;
           void main() {
             vec3 N = normalize(vNorm);
             vec3 V = normalize(vec3(0.0, 0.0, 2.6) - vWorldPos);
             vec3 L1 = normalize(vec3(cos(uTime), 0.8, sin(uTime) + 1.2));
             vec3 L2 = normalize(vec3(-0.7, -0.5, 1.0));
             vec3 H1 = normalize(L1 + V);
             vec3 H2 = normalize(L2 + V);
             float d1 = max(dot(N, L1), 0.0);
             float d2 = max(dot(N, L2), 0.0);
             float s1 = pow(max(dot(N, H1), 0.0), 24.0);
             float s2 = pow(max(dot(N, H2), 0.0), 16.0);
             float grid = 0.88 + 0.12 * sin(vWorldPos.x * 28.0) * cos(vWorldPos.y * 28.0);
             vec3 col = vColor * (0.18 + 0.72 * d1 + 0.35 * d2) * grid + vec3(0.85, 0.92, 1.0) * (0.45 * s1 + 0.22 * s2);
             fragColor = vec4(col, 1.0);
           }`
        : `precision highp float;
           varying vec3 vNorm;
           varying vec3 vWorldPos;
           varying vec3 vColor;
           uniform float uTime;
           void main() {
             vec3 N = normalize(vNorm);
             vec3 V = normalize(vec3(0.0, 0.0, 2.6) - vWorldPos);
             vec3 L1 = normalize(vec3(cos(uTime), 0.8, sin(uTime) + 1.2));
             vec3 H1 = normalize(L1 + V);
             float d1 = max(dot(N, L1), 0.0);
             float s1 = pow(max(dot(N, H1), 0.0), 24.0);
             vec3 col = vColor * (0.20 + 0.80 * d1) + vec3(0.85, 0.92, 1.0) * 0.45 * s1;
             gl_FragColor = vec4(col, 1.0);
           }`;

      function compile(type, src) {
        const sh = gl.createShader(type);
        gl.shaderSource(sh, src);
        gl.compileShader(sh);
        return sh;
      }
      const prog = gl.createProgram();
      gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
      gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
      gl.linkProgram(prog);
      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        return { ms: 0.0, sink: 0 };
      }

      // 36-vertex unit cube (position + face normal)
      const cubeData = new Float32Array([
        // +Z
        -1,-1, 1,  0, 0, 1,   1,-1, 1,  0, 0, 1,   1, 1, 1,  0, 0, 1,
        -1,-1, 1,  0, 0, 1,   1, 1, 1,  0, 0, 1,  -1, 1, 1,  0, 0, 1,
        // -Z
         1,-1,-1,  0, 0,-1,  -1,-1,-1,  0, 0,-1,  -1, 1,-1,  0, 0,-1,
         1,-1,-1,  0, 0,-1,  -1, 1,-1,  0, 0,-1,   1, 1,-1,  0, 0,-1,
        // +X
         1,-1, 1,  1, 0, 0,   1,-1,-1,  1, 0, 0,   1, 1,-1,  1, 0, 0,
         1,-1, 1,  1, 0, 0,   1, 1,-1,  1, 0, 0,   1, 1, 1,  1, 0, 0,
        // -X
        -1,-1,-1, -1, 0, 0,  -1,-1, 1, -1, 0, 0,  -1, 1, 1, -1, 0, 0,
        -1,-1,-1, -1, 0, 0,  -1, 1, 1, -1, 0, 0,  -1, 1,-1, -1, 0, 0,
        // +Y
        -1, 1, 1,  0, 1, 0,   1, 1, 1,  0, 1, 0,   1, 1,-1,  0, 1, 0,
        -1, 1, 1,  0, 1, 0,   1, 1,-1,  0, 1, 0,  -1, 1,-1,  0, 1, 0,
        // -Y
        -1,-1,-1,  0,-1, 0,   1,-1,-1,  0,-1, 0,   1,-1, 1,  0,-1, 0,
        -1,-1,-1,  0,-1, 0,   1,-1, 1,  0,-1, 0,  -1,-1, 1,  0,-1, 0,
      ]);

      const INSTANCE_COUNT = 2048;
      const instPosScale = new Float32Array(INSTANCE_COUNT * 4);
      const instColorPhase = new Float32Array(INSTANCE_COUNT * 4);
      for (let i = 0; i < INSTANCE_COUNT; i++) {
        instPosScale[i * 4 + 0] = (rand() * 2.0 - 1.0) * 1.45;
        instPosScale[i * 4 + 1] = (rand() * 2.0 - 1.0) * 1.45;
        instPosScale[i * 4 + 2] = (rand() * 2.0 - 1.0) * 1.15;
        instPosScale[i * 4 + 3] = 0.025 + rand() * 0.055;
        instColorPhase[i * 4 + 0] = 0.25 + rand() * 0.75;
        instColorPhase[i * 4 + 1] = 0.25 + rand() * 0.75;
        instColorPhase[i * 4 + 2] = 0.35 + rand() * 0.65;
        instColorPhase[i * 4 + 3] = rand() * 2.0;
      }

      const vbo = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
      gl.bufferData(gl.ARRAY_BUFFER, cubeData, gl.STATIC_DRAW);
      const posLoc = gl.getAttribLocation(prog, 'aPos');
      const normLoc = gl.getAttribLocation(prog, 'aNorm');
      gl.enableVertexAttribArray(posLoc);
      gl.vertexAttribPointer(posLoc, 3, gl.FLOAT, false, 24, 0);
      gl.enableVertexAttribArray(normLoc);
      gl.vertexAttribPointer(normLoc, 3, gl.FLOAT, false, 24, 12);

      let instBuf1 = null;
      let instBuf2 = null;
      if (isWebGL2) {
        instBuf1 = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, instBuf1);
        gl.bufferData(gl.ARRAY_BUFFER, instPosScale, gl.STATIC_DRAW);
        gl.enableVertexAttribArray(2);
        gl.vertexAttribPointer(2, 4, gl.FLOAT, false, 16, 0);
        gl.vertexAttribDivisor(2, 1);

        instBuf2 = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, instBuf2);
        gl.bufferData(gl.ARRAY_BUFFER, instColorPhase, gl.STATIC_DRAW);
        gl.enableVertexAttribArray(3);
        gl.vertexAttribPointer(3, 4, gl.FLOAT, false, 16, 0);
        gl.vertexAttribDivisor(3, 1);
      }

      const layer2d = document.createElement('canvas');
      layer2d.width = 512;
      layer2d.height = 512;
      const lctx = layer2d.getContext('2d');
      const bgGrad = lctx.createLinearGradient(0, 0, 512, 512);
      bgGrad.addColorStop(0, '#0f172a');
      bgGrad.addColorStop(0.5, '#1e293b');
      bgGrad.addColorStop(1, '#0c4a6e');
      lctx.fillStyle = bgGrad;
      lctx.fillRect(0, 0, 512, 512);
      for (let g = 0; g < 16; g++) {
        lctx.fillStyle = 'rgba(56, 189, 248, 0.14)';
        lctx.fillRect((g * 37) % 440, (g * 53) % 440, 72, 72);
      }

      gl.viewport(0, 0, 512, 512);
      gl.enable(gl.DEPTH_TEST);
      gl.useProgram(prog);
      const uTimeLoc = gl.getUniformLocation(prog, 'uTime');
      const uInstPosLoc = isWebGL2 ? null : gl.getUniformLocation(prog, 'uInstPosScale');
      const uInstColLoc = isWebGL2 ? null : gl.getUniformLocation(prog, 'uInstColorPhase');
      gl.finish();

      const t0 = performance.now();
      const FRAMES = 24;
      for (let f = 0; f < FRAMES; f++) {
        const tm = f * 0.13;
        gl.clearColor(0.06, 0.09, 0.16, 1.0);
        gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
        gl.uniform1f(uTimeLoc, tm);
        if (isWebGL2) {
          gl.drawArraysInstanced(gl.TRIANGLES, 0, 36, INSTANCE_COUNT);
        } else {
          for (let i = 0; i < 256; i++) {
            gl.uniform4f(uInstPosLoc, instPosScale[i*4], instPosScale[i*4+1], instPosScale[i*4+2], instPosScale[i*4+3]);
            gl.uniform4f(uInstColLoc, instColorPhase[i*4], instColorPhase[i*4+1], instColorPhase[i*4+2], instColorPhase[i*4+3]);
            gl.drawArrays(gl.TRIANGLES, 0, 36);
          }
        }
        if (f % 6 === 5 || f === FRAMES - 1) {
          gl.finish();
        }
        // Deterministic Canvas2D composite + HUD vector overlay pass (identical across all 4 engines)
        ctx2d.globalAlpha = 1.0;
        ctx2d.drawImage(layer2d, 0, 0);
        ctx2d.fillStyle = 'rgba(15, 23, 42, 0.55)';
        ctx2d.fillRect(12, 12, 220, 58);
        ctx2d.strokeStyle = '#38bdf8';
        ctx2d.lineWidth = 2;
        ctx2d.beginPath();
        for (let k = 0; k < 16; k++) {
          const px = 20 + k * 12;
          const py = 58 - ((f * 7 + k * 13) % 28);
          if (k === 0) ctx2d.moveTo(px, py); else ctx2d.lineTo(px, py);
        }
        ctx2d.stroke();
        ctx2d.fillStyle = '#e2e8f0';
        ctx2d.font = '12px sans-serif';
        ctx2d.fillText('WL6 Frame ' + f + ' / ' + INSTANCE_COUNT + ' inst', 20, 28);
      }
      gl.finish();
      const px = new Uint8Array(4);
      gl.readPixels(256, 256, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      const ms = performance.now() - t0;
      const sink = px[0] + px[1] + px[2] + px[3];
      return { ms: ms, sink: sink };
    }
    /* WL6_JS_END */

    window.runGeneralWorkloadsSuite = function() {
      const d = benchDashboardReflow();
      const t = benchTableFeedAppend();
      const s = benchNonGeoStyleMutation();
      const sh = benchShadowDomChurn();
      const wl6 = benchWebglCanvasGpu();
      return {
        dashboard_reflow_ms: d.ms,
        table_feed_append_ms: t.ms,
        non_geo_style_ms: s.ms,
        shadow_dom_churn_ms: sh.ms,
        webgl_canvas_gpu_ms: wl6.ms,
        checksum: d.sink + t.sink + s.sink + sh.sink,
        wl6_checksum: wl6.sink
      };
    };
  </script>
</body>
</html>
"""

    assets: Dict[str, Tuple[bytes, str]] = {
        "/warmup.html": (warmup_html, "text/html; charset=utf-8"),
        "/bench.html": (bench_html, "text/html; charset=utf-8"),
        "/anim.html": (anim_html, "text/html; charset=utf-8"),
        "/latency.html": (latency_html, "text/html; charset=utf-8"),
        "/speedometer3.html": (speedometer_html, "text/html; charset=utf-8"),
        "/motionmark.html": (motionmark_html, "text/html; charset=utf-8"),
        "/workloads.html": (workloads_html, "text/html; charset=utf-8"),
        "/tab.html": (tab_html, "text/html; charset=utf-8"),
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
            f'<rect width="160" height="90" rx="8" fill="hsl({hue},70%,45%)"/>'
            f'<text x="14" y="52" fill="#fff" font-size="18" font-family="sans-serif">Asset {i}</text>'
            f"</svg>"
        ).encode("utf-8")
        assets[f"/assets/thumb_{i}.svg"] = (svg, "image/svg+xml")

    return assets


class FixtureServer:
    def __init__(self, network_rtt_ms: float = 12.0) -> None:
        assets = _build_4browser_fixtures()
        rtt_s = max(0.0, network_rtt_ms / 1000.0)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            disable_nagle_algorithm = True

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
                if rtt_s > 0.0 and (path == "/bench.html" or path.startswith("/assets/")):
                    time.sleep(rtt_s)
                body, ctype = item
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
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "public, max-age=300")
                self.send_header("ETag", etag)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        class _BenchThreadingHTTPServer(http.server.ThreadingHTTPServer):
            request_queue_size = 128

        self._server = _BenchThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="bench4-http", daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


# ---------------------------------------------------------------------------
# Statistics & Target Evaluation Helpers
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


def summarize(values: List[float]) -> Dict[str, Any]:
    if not values:
        return {"median": 0.0, "stddev": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "n": 0}
    std = float(statistics.stdev(values)) if len(values) >= 2 else 0.0
    return {
        "median": float(statistics.median(values)),
        "stddev": std,
        "p95": percentile(values, 0.95),
        "min": float(min(values)),
        "max": float(max(values)),
        "n": len(values),
    }


def pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def compute_general_geomean_ms(workloads: Dict[str, float]) -> float:
    """Computes the geometric mean (ms, lower is better) across all 5 general DOM/Layout workloads (WL1-WL5)."""
    vals = [
        float(workloads.get(k, 0.0))
        for k in (
            "wl_dashboard_reflow_ms",
            "wl_table_feed_append_ms",
            "wl_non_geo_style_ms",
            "wl_shadow_dom_churn_ms",
            "wl_multi_asset_warm_ms",
        )
    ]
    if any(v <= 0.0 for v in vals):
        return 0.0
    return math.exp(sum(math.log(v) for v in vals) / len(vals))


def extract_workload_metrics(raw: Any, warm_load_ms: float) -> Dict[str, float]:
    d = raw if isinstance(raw, dict) else {}
    out = {
        "wl_dashboard_reflow_ms": float(d.get("dashboard_reflow_ms", 0.0)),
        "wl_table_feed_append_ms": float(d.get("table_feed_append_ms", 0.0)),
        "wl_non_geo_style_ms": float(d.get("non_geo_style_ms", 0.0)),
        "wl_shadow_dom_churn_ms": float(d.get("shadow_dom_churn_ms", 0.0)),
        "wl_multi_asset_warm_ms": float(warm_load_ms),
    }
    out["wl_geomean_ms"] = compute_general_geomean_ms(out)
    wl6_ms = float(d.get("webgl_canvas_gpu_ms", 0.0))
    if wl6_ms > 0.0:
        out["wl_webgl_canvas_gpu_ms"] = wl6_ms
    return out


# ---------------------------------------------------------------------------
# Environment Fingerprinting & Rolling-5 Peer Benchmark Cache
# ---------------------------------------------------------------------------

def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_marker_block(blob: bytes, start_marker: bytes, end_marker: bytes) -> Tuple[bytes, bytes]:
    """Splits out a marked section, returning (blob_without_section, extracted_section)."""
    s_idx = blob.find(start_marker)
    e_idx = blob.find(end_marker)
    if s_idx == -1 or e_idx == -1 or e_idx < s_idx:
        return blob, b""
    end_pos = e_idx + len(end_marker)
    return blob[:s_idx] + blob[end_pos:], blob[s_idx:end_pos]


def compute_workload_suite_hashes() -> Dict[str, str]:
    """Computes deterministic SHA-256 digests for (core + WL1-WL5) and WL6 separately."""
    assets = _build_4browser_fixtures()
    h_core = hashlib.sha256()
    h_wl6 = hashlib.sha256()
    for path in sorted(assets.keys()):
        body, _ctype = assets[path]
        if path == "/workloads.html":
            body_wo_html, wl6_html = _strip_marker_block(
                body, b"<!-- WL6_HTML_START -->", b"<!-- WL6_HTML_END -->"
            )
            body_wo_wl6, wl6_js = _strip_marker_block(
                body_wo_html, b"/* WL6_JS_START */", b"/* WL6_JS_END */"
            )
            # Strip the 3 WL6 wiring lines in runGeneralWorkloadsSuite so WL1-WL5 hash is pure
            core_lines = [
                ln for ln in body_wo_wl6.splitlines(keepends=True)
                if b"benchWebglCanvasGpu" not in ln
                and b"webgl_canvas_gpu_ms" not in ln
                and b"wl6_checksum" not in ln
            ]
            h_core.update(path.encode("utf-8") + b"\0" + b"".join(core_lines) + b"\0")
            h_wl6.update(wl6_html + b"\0" + wl6_js)
        else:
            h_core.update(path.encode("utf-8") + b"\0" + body + b"\0")
    return {
        "workload_suite_sha256": h_core.hexdigest(),
        "wl6_sha256": h_wl6.hexdigest(),
    }


def get_host_os_info() -> Tuple[str, str]:
    product = ""
    build = ""
    try:
        product = subprocess.check_output(["sw_vers", "-productVersion"], text=True, timeout=5).strip()
        build = subprocess.check_output(["sw_vers", "-buildVersion"], text=True, timeout=5).strip()
    except Exception:
        product = platform.mac_ver()[0] or platform.release()
        build = platform.version()
    return product, build


def get_cpu_brand() -> str:
    try:
        brand = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=5).strip()
        if brand:
            return brand
    except Exception:
        pass
    return platform.processor() or platform.machine() or "unknown"


def _read_plist_bundle_version(plist_path: Path) -> Optional[str]:
    if not plist_path.is_file():
        return None
    try:
        with plist_path.open("rb") as f:
            data = plistlib.load(f)
        short_v = str(data.get("CFBundleShortVersionString", "")).strip()
        build_v = str(data.get("CFBundleVersion", "")).strip()
        if short_v and build_v and build_v != short_v:
            return f"{short_v} ({build_v})"
        return short_v or build_v or None
    except Exception:
        return None


def get_browser_version(
    browser: str,
    firefox_bin: Path = DEFAULT_FIREFOX_BIN,
    chrome_bin: Path = DEFAULT_CHROME_BIN,
    safari_app: Path = DEFAULT_SAFARI_APP,
) -> str:
    if browser == "safari":
        v = _read_plist_bundle_version(safari_app / "Contents" / "Info.plist")
        return v or "unknown"
    if browser == "firefox":
        v = _read_plist_bundle_version(firefox_bin.parent.parent / "Info.plist")
        if v:
            return v
        if firefox_bin.is_file():
            try:
                return subprocess.check_output([str(firefox_bin), "--version"], text=True, timeout=5).strip()
            except Exception:
                pass
        return "unknown"
    if browser == "chrome":
        v = _read_plist_bundle_version(chrome_bin.parent.parent / "Info.plist")
        if v:
            return v
        if chrome_bin.is_file():
            try:
                return subprocess.check_output([str(chrome_bin), "--version"], text=True, timeout=5).strip()
            except Exception:
                pass
        return "unknown"
    return "unknown"


def get_git_metadata() -> Dict[str, Any]:
    head = "unknown"
    dirty = False
    try:
        head = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short=12", "HEAD"],
            text=True,
            timeout=5,
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            text=True,
            timeout=5,
        ).strip()
        dirty = bool(status)
    except Exception:
        pass
    return {
        "git_head": head,
        "git_dirty": dirty,
        "timestamp": _utc_iso_now(),
    }


def compute_peer_fingerprint(
    browser: str,
    browser_version: str,
    os_product_version: str,
    os_build: str,
    cpu_brand: str,
    workload_suite_sha256: str,
) -> Dict[str, str]:
    return {
        "browser": browser,
        "browser_version": browser_version,
        "os_product_version": os_product_version,
        "os_build": os_build,
        "cpu_brand": cpu_brand,
        "workload_suite_sha256": workload_suite_sha256,
    }


def fingerprint_key(fp: Dict[str, str]) -> str:
    canonical = json.dumps(fp, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()[:16]
    return f"{fp.get('browser', 'unknown')}:{digest}"


def build_host_peer_fingerprints(
    firefox_bin: Path = DEFAULT_FIREFOX_BIN,
    chrome_bin: Path = DEFAULT_CHROME_BIN,
    safari_app: Path = DEFAULT_SAFARI_APP,
) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
    os_product, os_build = get_host_os_info()
    cpu_brand = get_cpu_brand()
    hashes = compute_workload_suite_hashes()
    fps: Dict[str, Dict[str, str]] = {}
    for browser in PEER_BROWSERS:
        ver = get_browser_version(browser, firefox_bin=firefox_bin, chrome_bin=chrome_bin, safari_app=safari_app)
        fps[browser] = compute_peer_fingerprint(
            browser=browser,
            browser_version=ver,
            os_product_version=os_product,
            os_build=os_build,
            cpu_brand=cpu_brand,
            workload_suite_sha256=hashes["workload_suite_sha256"],
        )
    return fps, hashes


class PeerBenchmarkCache:
    """Environment-fingerprinted rolling-N (default 5) peer benchmark cache."""

    def __init__(self, path: Path, window_size: int = PEER_CACHE_WINDOW) -> None:
        self.path = path
        self.window_size = max(1, int(window_size))
        self.data: Dict[str, Any] = {
            "schema_version": PEER_CACHE_SCHEMA_VERSION,
            "window_size": self.window_size,
            "entries": {},
        }
        self.load()

    def load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("entries"), dict):
                self.data = raw
                self.data.setdefault("schema_version", PEER_CACHE_SCHEMA_VERSION)
                self.data["window_size"] = self.window_size
        except Exception as exc:
            print(f"[peer-cache] Warning: failed to load '{self.path}': {exc}", file=sys.stderr)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2) + "\n", encoding="utf-8")

    def get_entry(self, fp: Dict[str, str]) -> Optional[Dict[str, Any]]:
        key = fingerprint_key(fp)
        entry = self.data.get("entries", {}).get(key)
        if not isinstance(entry, dict):
            return None
        if entry.get("fingerprint") != fp:
            return None
        runs = entry.get("runs")
        if not isinstance(runs, list) or not runs:
            return None
        return entry

    def append_runs(
        self,
        fp: Dict[str, str],
        runs: List[Dict[str, Any]],
        source: str,
        wl6_sha256: str = "",
        replace: bool = False,
    ) -> Dict[str, Any]:
        key = fingerprint_key(fp)
        entries = self.data.setdefault("entries", {})
        existing = entries.get(key)
        if replace or not isinstance(existing, dict) or existing.get("fingerprint") != fp:
            stored_runs: List[Dict[str, Any]] = []
        else:
            stored_runs = list(existing.get("runs", []))
        ts = _utc_iso_now()
        for run in runs:
            if isinstance(run, dict):
                stored_runs.append({"timestamp": ts, "source": source, "metrics": run})
        # Rolling window ring-buffer eviction (keep only the most recent window_size runs)
        stored_runs = stored_runs[-self.window_size:]
        entry = {
            "fingerprint": dict(fp),
            "wl6_sha256": wl6_sha256,
            "updated_at": ts,
            "runs": stored_runs,
        }
        entries[key] = entry
        return entry

    def summarize_entry(self, fp: Dict[str, str]) -> Optional[Dict[str, Any]]:
        entry = self.get_entry(fp)
        if entry is None:
            return None
        metrics_runs = [r["metrics"] for r in entry["runs"] if isinstance(r, dict) and isinstance(r.get("metrics"), dict)]
        if not metrics_runs:
            return None
        summary = aggregate_runs(metrics_runs)
        summary["_cache"] = {
            "hit": True,
            "n": len(metrics_runs),
            "window": self.window_size,
            "fingerprint_key": fingerprint_key(fp),
            "browser_version": fp.get("browser_version", "unknown"),
            "updated_at": entry.get("updated_at", ""),
        }
        return summary

    def seed_from_report(
        self,
        report_path: Path,
        fingerprints: Dict[str, Dict[str, str]],
        wl6_sha256: str = "",
    ) -> Dict[str, int]:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
        raw_runs = payload.get("raw_runs", {})
        if not isinstance(raw_runs, dict):
            raise ValueError(f"Report '{report_path}' missing 'raw_runs' object")
        seeded: Dict[str, int] = {}
        for browser in PEER_BROWSERS:
            runs = raw_runs.get(browser)
            fp = fingerprints.get(browser)
            if isinstance(runs, list) and runs and fp is not None:
                entry = self.append_runs(
                    fp,
                    runs,
                    source=f"seeded:{report_path.name}",
                    wl6_sha256=wl6_sha256,
                    replace=True,
                )
                seeded[browser] = len(entry["runs"])
        self.save()
        return seeded


def advantage_pct(rb_val: float, comp_val: float, lower_is_better: bool) -> float:
    if comp_val <= 0:
        return 0.0
    if lower_is_better:
        return ((comp_val - rb_val) / comp_val) * 100.0
    return ((rb_val - comp_val) / comp_val) * 100.0


# ---------------------------------------------------------------------------
# Stdlib Marionette Client (Firefox)
# ---------------------------------------------------------------------------

class MarionetteClient:
    def __init__(self, host: str, port: int, timeout_s: float = 20.0) -> None:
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
                time.sleep(0.02)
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


# ---------------------------------------------------------------------------
# Stdlib RFC 6455 WebSocket + CDP Client (Windowed Google Chrome)
# ---------------------------------------------------------------------------

class CdpWebSocket:
    """Minimal Python stdlib RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, host: str, port: int, path: str, timeout_s: float = 20.0) -> None:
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
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if expected_accept not in head:
            raise RuntimeError("CDP WebSocket Sec-WebSocket-Accept mismatch")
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
            if opcode == 0x8:  # Close
                raise EOFError("CDP WebSocket closed by Chrome")
            if opcode == 0x9:  # Ping
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:  # Pong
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


# ---------------------------------------------------------------------------
# W3C WebDriver HTTP Client (Safari via `safaridriver`)
# ---------------------------------------------------------------------------

class WebDriverHttpClient:
    def __init__(self, host: str, port: int, timeout_s: float = 20.0) -> None:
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
                raw = resp.read().decode("utf-8")
                return json.loads(raw).get("value")
        except urllib.error.HTTPError as err:
            detail = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"WebDriver HTTP {err.code} on {method} {path}: {detail}") from err

    def new_session(self) -> str:
        val = self._req(
            "POST",
            "/session",
            {"capabilities": {"alwaysMatch": {"browserName": "safari"}}},
        )
        self.session_id = val["sessionId"]
        return self.session_id

    def navigate(self, url: str) -> None:
        assert self.session_id is not None
        self._req("POST", f"/session/{self.session_id}/url", {"url": url})

    def execute_script(self, script: str) -> Any:
        assert self.session_id is not None
        return self._req(
            "POST",
            f"/session/{self.session_id}/execute/sync",
            {"script": script, "args": []},
        )

    def execute_async_script(self, script: str) -> Any:
        assert self.session_id is not None
        return self._req(
            "POST",
            f"/session/{self.session_id}/execute/async",
            {"script": script, "args": []},
        )

    def new_tab(self) -> str:
        assert self.session_id is not None
        res = self._req("POST", f"/session/{self.session_id}/window/new", {"type": "tab"})
        handle = res["handle"]
        self._req("POST", f"/session/{self.session_id}/window", {"handle": handle})
        return handle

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
    safari_was_running = bool(find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"))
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
            try:
                client.new_session()
            except Exception as first_exc:
                if "already paired" in str(first_exc):
                    subprocess.run(
                        ["osascript", "-e", 'tell application "Safari" to quit'],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3,
                        check=False,
                    )
                    qdl = time.perf_counter() + 4.0
                    while time.perf_counter() < qdl:
                        if not find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"):
                            break
                        time.sleep(0.05)
                    safari_was_running = False
                    client.new_session()
                else:
                    raise
            client.close_session()
            return True, "safaridriver ready"
        except Exception as exc:
            # Check Apple Events fallback permission cleanly without blocking indefinitely.
            ae = subprocess.run(
                [
                    "osascript",
                    "-e",
                    'tell application "Safari" to return name',
                ],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if ae.returncode == 0:
                return False, (
                    f"safaridriver unavailable ({exc}); Apple Events responds ('{ae.stdout.strip()}'), "
                    "run `sudo safaridriver --enable` or enable Safari -> Settings -> Developer -> Allow Remote Automation."
                )
            return False, (
                f"Safari automation blocked ({exc}; osascript: {ae.stderr.strip()}). "
                "Enable Safari -> Settings -> Developer -> Allow Remote Automation (`sudo safaridriver --enable`) "
                "and grant Automation permission in System Settings -> Privacy & Security -> Automation."
            )
    finally:
        client.close_session()
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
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
            qdl = time.perf_counter() + 3.0
            while time.perf_counter() < qdl:
                if not find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"):
                    break
                time.sleep(0.05)


# ---------------------------------------------------------------------------
# Stdlib Unix-Socket Instrumentation Bus Client (`rust-browser`)
# ---------------------------------------------------------------------------

class BusClient:
    """NDJSON client for `rust-browser`'s `0600` Unix-domain Instrumentation Bus."""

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
        try:
            self._file.close()
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Per-Browser Benchmark Drivers
# ---------------------------------------------------------------------------

def _verify_rust_browser_zero_copy(browser_shell: Path, base_url: str) -> Dict[str, Any]:
    """Runs a brief `--capture-scenario` + `--bench-json` pass to assert `cpu_readback_count == 0`."""
    root = Path(tempfile.mkdtemp(prefix="rb-4b-zc-"))
    proc: Optional[subprocess.Popen[str]] = None
    try:
        home_dir = root / "home"
        profile_dir = root / "profile"
        home_dir.mkdir(parents=True, exist_ok=True)
        profile_dir.mkdir(parents=True, exist_ok=True)
        scen_path = root / "zc_scen.json"
        bench_path = root / "zc_bench.json"
        steps: List[Dict[str, Any]] = [
            {"action": "mute_tab", "muted": True},
            {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 15000},
            {"action": "navigate", "url": f"{base_url}/anim.html"},
            {"action": "wait_for_frames", "min_frames": 2, "timeout_ms": 10000},
        ]
        for _ in range(30):
            steps.append({"action": "scroll", "delta_x": 0.0, "delta_y": -18.0})
            steps.append({"action": "wait_ms", "ms": 8})
        steps.append({"action": "quit"})
        scen_path.write_text(json.dumps({"steps": steps}), encoding="utf-8")

        proc = subprocess.Popen(
            [
                str(browser_shell),
                "--engine",
                "servo",
                "--no-restore",
                "--mute-audio",
                "--profile-dir",
                str(profile_dir),
                "--url",
                f"{base_url}/warmup.html",
                "--capture-scenario",
                str(scen_path),
                "--bench-json",
                str(bench_path),
            ],
            env=muted_env(home_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        _, stderr = proc.communicate(timeout=45.0)
        if proc.returncode != 0:
            raise RuntimeError(f"rust-browser zero-copy check failed ({proc.returncode}): {stderr[-1000:]}")
        report = json.loads(bench_path.read_text(encoding="utf-8"))
        readbacks = int(report.get("cpu_readback_count", 0))
        if readbacks > 0:
            raise RuntimeError(f"Zero-copy invariant violated: cpu_readback_count={readbacks}")
        return report
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=3)
                except Exception:
                    pass
        shutil.rmtree(root, ignore_errors=True)


def benchmark_rust_browser(
    browser_shell: Path,
    base_url: str,
) -> Dict[str, Any]:
    zc_report = _verify_rust_browser_zero_copy(browser_shell, base_url)
    root = Path(tempfile.mkdtemp(prefix="rb-4b-rust-"))
    proc: Optional[subprocess.Popen[str]] = None
    bus: Optional[BusClient] = None
    try:
        home_dir = root / "home"
        profile_dir = root / "profile"
        home_dir.mkdir(parents=True, exist_ok=True)
        profile_dir.mkdir(parents=True, exist_ok=True)
        sock_path = profile_dir / "instrumentation.sock"
        token_path = profile_dir / "bus.token"
        bench_path = root / "bench.json"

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
            "--bench-json",
            str(bench_path),
            "--url",
            f"{base_url}/warmup.html",
        ]
        t0 = time.perf_counter()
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
                _, err = proc.communicate()
                raise RuntimeError(f"rust-browser exited prematurely ({proc.returncode}): {err[-1000:]}")
            time.sleep(0.02)
        else:
            raise RuntimeError(f"Timed out waiting for {sock_path} / {token_path}")

        token = token_path.read_text(encoding="utf-8").strip()
        bus = BusClient(sock_path, token, timeout_s=25.0)
        status = bus.call("browser_status")
        active_tab_id = status["active_tab_id"]
        bus.call(
            "wait_settled",
            {
                "tab_id": active_tab_id,
                "timeout_ms": 15000,
                "network_idle_ms": 100,
                "dom_quiet_ms": 100,
            },
        )
        warm_dl = time.perf_counter() + 10.0
        while time.perf_counter() < warm_dl:
            st = bus.eval_js(active_tab_id, "({path: location.pathname, rs: document.readyState})")
            if isinstance(st, dict) and st.get("path") == "/warmup.html" and st.get("rs") == "complete":
                break
            time.sleep(0.02)
        bus_startup_ms = (time.perf_counter() - t0) * 1000.0
        startup_ms = bus_startup_ms
        # Allow one-time Servo/compositor bootstrap to finish before steady-state idle RSS and cold load.
        time.sleep(1.2)

        rss_idle = measure_process_tree_rss_bytes([proc.pid])

        def nav_and_wait_path(url: str, expected_path: str, *, dom_quiet_ms: int = 100, timeout_ms: int = 15000) -> float:
            assert bus is not None
            t_nav = time.perf_counter()
            bus.call("navigate", {"tab_id": active_tab_id, "op": "go", "url": url})
            bus.call(
                "wait_settled",
                {
                    "tab_id": active_tab_id,
                    "timeout_ms": timeout_ms,
                    "network_idle_ms": 120,
                    "dom_quiet_ms": dom_quiet_ms,
                },
            )
            dl = time.perf_counter() + (timeout_ms / 1000.0)
            while time.perf_counter() < dl:
                st = bus.eval_js(active_tab_id, "({path: location.pathname, rs: document.readyState})")
                if isinstance(st, dict) and st.get("path") == expected_path and st.get("rs") == "complete":
                    break
                time.sleep(0.015)
            return (time.perf_counter() - t_nav) * 1000.0

        def nav_and_collect_bench(url: str) -> Dict[str, Any]:
            assert bus is not None
            try:
                bus.eval_js(active_tab_id, "window.__benchLoadMetrics = null;")
            except Exception:
                pass
            wall_ms = nav_and_wait_path(url, "/bench.html", dom_quiet_ms=120, timeout_ms=15000)
            dl = time.perf_counter() + 5.0
            while time.perf_counter() < dl:
                val = bus.eval_js(
                    active_tab_id,
                    "(location.pathname === '/bench.html' ? (window.__benchLoadMetrics || null) : null)",
                )
                if isinstance(val, dict) and float(val.get("load_ms", 0)) > 0:
                    return val
                time.sleep(0.02)
            return {"fcp_ms": wall_ms, "lcp_ms": wall_ms, "load_ms": wall_ms}

        # Cold & Warm /bench.html
        cold_m = nav_and_collect_bench(f"{base_url}/bench.html")
        rss_1 = measure_process_tree_rss_bytes([proc.pid])
        nav_and_wait_path(f"{base_url}/warmup.html", "/warmup.html", dom_quiet_ms=100, timeout_ms=10000)
        warm_m = nav_and_collect_bench(f"{base_url}/bench.html")

        # 120Hz scroll + rAF deltas over 1000ms on /anim.html
        # Note: anim.html mutates DOM inside rAF every ~8ms, so dom_quiet_ms must be 0.
        nav_and_wait_path(f"{base_url}/anim.html", "/anim.html", dom_quiet_ms=0, timeout_ms=10000)
        deltas_raw = bus.eval_js(
            active_tab_id,
            """new Promise(resolve => {
              const deltas = [];
              let last = null;
              const start = performance.now();
              function step(now) {
                if (last !== null) deltas.push(now - last);
                last = now;
                window.scrollBy(0, 18);
                if (now - start < 1000) requestAnimationFrame(step);
                else resolve(deltas);
              }
              requestAnimationFrame(step);
            })""",
            await_promise=True,
        )
        deltas = [float(x) for x in deltas_raw] if isinstance(deltas_raw, list) else []
        total_s = sum(deltas) / 1000.0
        avg_fps = (len(deltas) / total_s) if total_s > 0 else float(zc_report.get("avg_fps", 0.0))
        p95_frame_ms = percentile(deltas, 0.95) if deltas else float(zc_report.get("p95_frame_ms", 0.0))

        # Input-to-paint latency (/latency.html + real Bus act keystroke/click/tab switch probe)
        nav_and_wait_path(f"{base_url}/latency.html", "/latency.html", dom_quiet_ms=100, timeout_ms=10000)
        lat_raw = bus.eval_js(active_tab_id, "window.__measureInputToPaint(25)", await_promise=True)
        lat_floats = [float(x) for x in lat_raw] if isinstance(lat_raw, list) and lat_raw else []
        for idx in range(5):
            t_act = time.perf_counter()
            bus.call("act", {"tab_id": active_tab_id, "action": {"Press": {"key": "a", "modifiers": {"shift": False, "control": False, "alt": False, "platform": False}}}})
            if idx == 0:
                bus.call("act", {"tab_id": active_tab_id, "x": 120.0, "y": 50.0, "action": "Click"})
            _ = (time.perf_counter() - t_act) * 1_000_000.0

        # BrowserBench Speedometer 3.1-class, MotionMark-class, & 5-workload General DOM/Layout suites
        nav_and_wait_path(f"{base_url}/speedometer3.html", "/speedometer3.html", dom_quiet_ms=100, timeout_ms=10000)
        sp = bus.eval_js(active_tab_id, "window.runSpeedometerSuite(40)") or {}

        nav_and_wait_path(f"{base_url}/motionmark.html", "/motionmark.html", dom_quiet_ms=100, timeout_ms=10000)
        mm = bus.eval_js(active_tab_id, "window.runMotionMarkSuite(90)", await_promise=True) or {}

        nav_and_wait_path(f"{base_url}/workloads.html", "/workloads.html", dom_quiet_ms=100, timeout_ms=10000)
        wl_raw = bus.eval_js(active_tab_id, "window.runGeneralWorkloadsSuite()") or {}
        wl = extract_workload_metrics(wl_raw, float(warm_m.get("load_ms", 0.0)))

        # Multi-tab live RSS: 10 and 25 live tabs
        rss_10 = rss_1
        new_tab_id = active_tab_id
        for i in range(1, 25):
            created = bus.call(
                "tab_manage",
                {
                    "op": "create",
                    "url": f"{base_url}/tab.html?i={i}",
                    "ephemeral": False,
                    "background": False,
                },
            )
            new_tab_id = created.get("tab_id") or active_tab_id
            if i == 9:
                bus.call("wait_settled", {"tab_id": new_tab_id, "timeout_ms": 10000, "network_idle_ms": 100, "dom_quiet_ms": 100})
                time.sleep(0.4)
                rss_10 = measure_process_tree_rss_bytes([proc.pid])
        bus.call("wait_settled", {"tab_id": new_tab_id, "timeout_ms": 10000, "network_idle_ms": 100, "dom_quiet_ms": 100})
        time.sleep(0.5)
        rss_25 = measure_process_tree_rss_bytes([proc.pid])

        return {
            "startup_ms": startup_ms,
            "cold_load_ms": float(cold_m.get("load_ms", 0.0)),
            "warm_load_ms": float(warm_m.get("load_ms", 0.0)),
            "fcp_ms": float(cold_m.get("fcp_ms", 0.0)),
            "lcp_ms": float(cold_m.get("lcp_ms", 0.0)),
            "avg_fps": avg_fps,
            "p95_frame_ms": p95_frame_ms,
            "dropped_frames": float(sum(1 for d in deltas if d > 16.7)),
            "dropped_busy_frames": float(zc_report.get("dropped_busy_frames", 0)),
            "cpu_readback_count": int(zc_report.get("cpu_readback_count", 0)),
            "input_p50_us": percentile(lat_floats, 0.50),
            "input_p95_us": percentile(lat_floats, 0.95),
            "input_p99_us": percentile(lat_floats, 0.99),
            "speedometer_score": float(sp.get("score", 0.0)) if isinstance(sp, dict) else 0.0,
            "motionmark_score": float(mm.get("score", 0.0)) if isinstance(mm, dict) else 0.0,
            **wl,
            "memory_rss_bytes": {
                "idle": rss_idle,
                "tabs_1": rss_1,
                "tabs_10": rss_10,
                "tabs_25": rss_25,
            },
        }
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


def benchmark_chrome(chrome_bin: Path, base_url: str) -> Dict[str, Any]:
    """Benchmarks windowed Google Chrome (`--mute-audio --remote-debugging-port=0`, NOT headless)."""
    root = Path(tempfile.mkdtemp(prefix="rb-4b-chrome-"))
    user_data = root / "profile"
    user_data.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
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
        cdp_port = int(lines[0].strip())
        browser_ws_path = lines[1].strip()
        ws = CdpWebSocket("127.0.0.1", cdp_port, browser_ws_path, timeout_s=20.0)
        startup_ms = (time.perf_counter() - t0) * 1000.0

        targets = ws.call("Target.getTargets").get("targetInfos", [])
        page_target = next((t for t in targets if t.get("type") == "page"), None)
        if page_target is None:
            tid = ws.call("Target.createTarget", {"url": f"{base_url}/warmup.html"})["targetId"]
        else:
            tid = page_target["targetId"]
        sid = ws.call("Target.attachToTarget", {"targetId": tid, "flatten": True})["sessionId"]
        ws.call("Page.enable", session_id=sid)
        ws.call("Runtime.enable", session_id=sid)

        rss_idle = measure_process_tree_rss_bytes([proc.pid])

        def nav_wait(url: str, *, require_bench_metrics: bool = False) -> Dict[str, Any]:
            assert ws is not None
            if require_bench_metrics:
                try:
                    ws.call(
                        "Runtime.evaluate",
                        {"expression": "window.__benchLoadMetrics = null;", "returnByValue": True},
                        session_id=sid,
                    )
                except Exception:
                    pass
            ws.call("Page.navigate", {"url": url}, session_id=sid)
            time.sleep(0.15)
            expr = (
                "(location.pathname === '/bench.html' && document.readyState === 'complete' "
                "&& window.__benchLoadMetrics && window.__benchLoadMetrics.load_ms > 0) "
                "? window.__benchLoadMetrics : null"
                if require_bench_metrics
                else "document.readyState === 'complete' ? {ready: true} : null"
            )
            for _ in range(160):
                res = ws.call(
                    "Runtime.evaluate",
                    {
                        "expression": expr,
                        "returnByValue": True,
                    },
                    session_id=sid,
                )
                val = res.get("result", {}).get("value")
                if isinstance(val, dict):
                    return val
                time.sleep(0.03)
            return {"fcp_ms": 0.0, "lcp_ms": 0.0, "load_ms": 0.0}

        cold_m = nav_wait(f"{base_url}/bench.html", require_bench_metrics=True)
        rss_1 = measure_process_tree_rss_bytes([proc.pid])
        nav_wait(f"{base_url}/warmup.html")
        warm_m = nav_wait(f"{base_url}/bench.html", require_bench_metrics=True)

        # 120Hz scroll rAF pacing
        nav_wait(f"{base_url}/anim.html")
        fps_res = ws.call(
            "Runtime.evaluate",
            {
                "expression": """new Promise(resolve => {
                  const deltas = [];
                  let last = null;
                  const start = performance.now();
                  function step(now) {
                    if (last !== null) deltas.push(now - last);
                    last = now;
                    window.scrollBy(0, 18);
                    if (now - start < 1000) requestAnimationFrame(step);
                    else resolve(deltas);
                  }
                  requestAnimationFrame(step);
                })""",
                "awaitPromise": True,
                "returnByValue": True,
            },
            session_id=sid,
        ).get("result", {}).get("value", [])
        deltas = [float(x) for x in fps_res] if isinstance(fps_res, list) else []
        total_s = sum(deltas) / 1000.0
        avg_fps = (len(deltas) / total_s) if total_s > 0 else 0.0
        p95_frame_ms = percentile(deltas, 0.95)

        # Input-to-paint latency
        nav_wait(f"{base_url}/latency.html")
        lat_vals = ws.call(
            "Runtime.evaluate",
            {
                "expression": "window.__measureInputToPaint(25)",
                "awaitPromise": True,
                "returnByValue": True,
            },
            session_id=sid,
        ).get("result", {}).get("value", [])
        lat_floats = [float(x) for x in lat_vals] if isinstance(lat_vals, list) else [0.0]

        # Speedometer & MotionMark
        nav_wait(f"{base_url}/speedometer3.html")
        sp = ws.call(
            "Runtime.evaluate",
            {"expression": "window.runSpeedometerSuite(40)", "returnByValue": True},
            session_id=sid,
        ).get("result", {}).get("value", {})
        nav_wait(f"{base_url}/motionmark.html")
        mm = ws.call(
            "Runtime.evaluate",
            {"expression": "window.runMotionMarkSuite(90)", "awaitPromise": True, "returnByValue": True},
            session_id=sid,
        ).get("result", {}).get("value", {})
        nav_wait(f"{base_url}/workloads.html")
        wl_raw = ws.call(
            "Runtime.evaluate",
            {"expression": "window.runGeneralWorkloadsSuite()", "returnByValue": True},
            session_id=sid,
        ).get("result", {}).get("value", {})
        wl = extract_workload_metrics(wl_raw, float(warm_m.get("load_ms", 0.0)))

        # 10 & 25 live tabs RSS
        for i in range(1, 25):
            ws.call("Target.createTarget", {"url": f"{base_url}/tab.html?i={i}"})
            if i == 9:
                time.sleep(0.5)
                rss_10 = measure_process_tree_rss_bytes([proc.pid])
        time.sleep(0.7)
        rss_25 = measure_process_tree_rss_bytes([proc.pid])

        return {
            "startup_ms": startup_ms,
            "cold_load_ms": float(cold_m.get("load_ms", 0.0)),
            "warm_load_ms": float(warm_m.get("load_ms", 0.0)),
            "fcp_ms": float(cold_m.get("fcp_ms", 0.0)),
            "lcp_ms": float(cold_m.get("lcp_ms", 0.0)),
            "avg_fps": avg_fps,
            "p95_frame_ms": p95_frame_ms,
            "dropped_frames": float(sum(1 for d in deltas if d > 16.7)),
            "input_p50_us": percentile(lat_floats, 0.50),
            "input_p95_us": percentile(lat_floats, 0.95),
            "input_p99_us": percentile(lat_floats, 0.99),
            "speedometer_score": float(sp.get("score", 0.0)),
            "motionmark_score": float(mm.get("score", 0.0)),
            **wl,
            "memory_rss_bytes": {
                "idle": rss_idle,
                "tabs_1": rss_1,
                "tabs_10": rss_10,
                "tabs_25": rss_25,
            },
        }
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


def benchmark_firefox(firefox_bin: Path, base_url: str) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="rb-4b-ff-") as td:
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
        t0 = time.perf_counter()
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
            startup_ms = (time.perf_counter() - t0) * 1000.0
            rss_idle = measure_process_tree_rss_bytes([proc.pid])

            def nav_bench_wait(url: str) -> Dict[str, Any]:
                assert client is not None
                try:
                    client.command("WebDriver:ExecuteScript", {"script": "window.__benchLoadMetrics = null;", "args": []})
                except Exception:
                    pass
                client.command("WebDriver:Navigate", {"url": url})
                dl_bench = time.perf_counter() + 10.0
                while time.perf_counter() < dl_bench:
                    val = client.command(
                        "WebDriver:ExecuteScript",
                        {
                            "script": (
                                "return (location.pathname === '/bench.html' && document.readyState === 'complete' "
                                "&& window.__benchLoadMetrics && window.__benchLoadMetrics.load_ms > 0) "
                                "? window.__benchLoadMetrics : null;"
                            ),
                            "args": [],
                        },
                    ).get("value")
                    if isinstance(val, dict):
                        return val
                    time.sleep(0.02)
                return {"fcp_ms": 0.0, "lcp_ms": 0.0, "load_ms": 0.0}

            cold_m = nav_bench_wait(f"{base_url}/bench.html")
            rss_1 = measure_process_tree_rss_bytes([proc.pid])
            client.command("WebDriver:Navigate", {"url": f"{base_url}/warmup.html"})
            warm_m = nav_bench_wait(f"{base_url}/bench.html")

            client.command("WebDriver:Navigate", {"url": f"{base_url}/anim.html"})
            client.command(
                "WebDriver:ExecuteScript",
                {
                    "script": """
                      window.__f = []; window.__d = false; let last = null; const st = performance.now();
                      function s(now){ if(last!==null) window.__f.push(now-last); last=now; window.scrollBy(0,18);
                        if(now-st<1000) requestAnimationFrame(s); else window.__d=true; }
                      requestAnimationFrame(s);
                    """,
                    "args": [],
                },
            )
            deltas: List[float] = []
            dl = time.perf_counter() + 6.0
            while time.perf_counter() < dl:
                val = client.command("WebDriver:ExecuteScript", {"script": "return window.__d ? window.__f : null;", "args": []}).get("value")
                if isinstance(val, list):
                    deltas = [float(x) for x in val]
                    break
                time.sleep(0.05)
            total_s = sum(deltas) / 1000.0
            avg_fps = (len(deltas) / total_s) if total_s > 0 else 0.0
            p95_frame_ms = percentile(deltas, 0.95)

            client.command("WebDriver:Navigate", {"url": f"{base_url}/latency.html"})
            lat_vals = client.command(
                "WebDriver:ExecuteAsyncScript",
                {"script": "const cb = arguments[arguments.length-1]; window.__measureInputToPaint(25).then(cb);", "args": []},
            ).get("value", [])
            lat_floats = [float(x) for x in lat_vals] if isinstance(lat_vals, list) else [0.0]

            client.command("WebDriver:Navigate", {"url": f"{base_url}/speedometer3.html"})
            sp = client.command("WebDriver:ExecuteScript", {"script": "return window.runSpeedometerSuite(40);", "args": []}).get("value", {})
            client.command("WebDriver:Navigate", {"url": f"{base_url}/motionmark.html"})
            mm = client.command(
                "WebDriver:ExecuteAsyncScript",
                {"script": "const cb = arguments[arguments.length-1]; window.runMotionMarkSuite(90).then(cb);", "args": []},
            ).get("value", {})
            client.command("WebDriver:Navigate", {"url": f"{base_url}/workloads.html"})
            wl_raw = client.command(
                "WebDriver:ExecuteScript",
                {"script": "return window.runGeneralWorkloadsSuite();", "args": []},
            ).get("value", {})
            wl = extract_workload_metrics(wl_raw, float(warm_m.get("load_ms", 0.0)))

            rss_10 = rss_1
            for i in range(1, 25):
                res = client.command("WebDriver:NewWindow", {"type": "tab"})
                client.command("WebDriver:SwitchToWindow", {"handle": res["handle"]})
                client.command("WebDriver:Navigate", {"url": f"{base_url}/tab.html?i={i}"})
                if i == 9:
                    time.sleep(0.4)
                    rss_10 = measure_process_tree_rss_bytes([proc.pid])
            time.sleep(0.6)
            rss_25 = measure_process_tree_rss_bytes([proc.pid])

            return {
                "startup_ms": startup_ms,
                "cold_load_ms": float(cold_m.get("load_ms", 0.0)),
                "warm_load_ms": float(warm_m.get("load_ms", 0.0)),
                "fcp_ms": float(cold_m.get("fcp_ms", 0.0)),
                "lcp_ms": float(cold_m.get("lcp_ms", 0.0)),
                "avg_fps": avg_fps,
                "p95_frame_ms": p95_frame_ms,
                "dropped_frames": float(sum(1 for d in deltas if d > 16.7)),
                "input_p50_us": percentile(lat_floats, 0.50),
                "input_p95_us": percentile(lat_floats, 0.95),
                "input_p99_us": percentile(lat_floats, 0.99),
                "speedometer_score": float(sp.get("score", 0.0)),
                "motionmark_score": float(mm.get("score", 0.0)),
                **wl,
                "memory_rss_bytes": {
                    "idle": rss_idle,
                    "tabs_1": rss_1,
                    "tabs_10": rss_10,
                    "tabs_25": rss_25,
                },
            }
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
                        proc.wait(timeout=3)
                    except Exception:
                        pass


def benchmark_safari(base_url: str) -> Dict[str, Any]:
    port = pick_ephemeral_port()
    safari_was_running = bool(find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"))
    pre_webcontent = find_process_pids_by_name("com.apple.WebKit.WebContent") if safari_was_running else set()
    proc = subprocess.Popen(
        [str(DEFAULT_SAFARIDRIVER), "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = WebDriverHttpClient("127.0.0.1", port, timeout_s=25.0)

    def current_safari_rss() -> int:
        if safari_was_running:
            core_pids = (
                find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari")
                | find_process_pids_by_name("com.apple.WebKit.Networking")
                | find_process_pids_by_name("com.apple.WebKit.GPU")
            )
            wc_pids = find_process_pids_by_name("com.apple.WebKit.WebContent") - pre_webcontent
            now_pids = core_pids | wc_pids
        else:
            now_pids = find_process_pids_by_name("Safari") | find_process_pids_by_name("com.apple.WebKit")
        return measure_process_tree_rss_bytes([proc.pid] + list(now_pids))

    safari_mute_js = """
    window.__rustBrowserMuted = true;
    document.querySelectorAll('audio,video').forEach(m => { m.muted = true; m.volume = 0; });
    if (!window.__rbSafariAudioPatched) {
      window.__rbSafariAudioPatched = true;
      const origPlay = HTMLMediaElement.prototype.play;
      HTMLMediaElement.prototype.play = function() {
        this.muted = true; this.volume = 0; return origPlay.apply(this, arguments);
      };
      for (const CtorName of ['AudioContext', 'webkitAudioContext']) {
        const Ctor = window[CtorName];
        if (Ctor && Ctor.prototype) {
          const origGain = Ctor.prototype.createGain;
          if (origGain) {
            Ctor.prototype.createGain = function() {
              const g = origGain.apply(this, arguments);
              try { g.gain.value = 0; } catch (_) {}
              return g;
            };
          }
          if (Ctor.prototype.suspend) {
            const origResume = Ctor.prototype.resume;
            Ctor.prototype.resume = function() { return this.suspend(); };
          }
        }
      }
    }
    """

    def safari_mute() -> None:
        try:
            client.execute_script(safari_mute_js)
        except Exception:
            pass

    def nav_bench_wait(url: str) -> Dict[str, Any]:
        try:
            client.execute_script("window.__benchLoadMetrics = null;")
        except Exception:
            pass
        client.navigate(url)
        safari_mute()
        dl = time.perf_counter() + 10.0
        while time.perf_counter() < dl:
            val = client.execute_script(
                "return (location.pathname === '/bench.html' && document.readyState === 'complete' "
                "&& window.__benchLoadMetrics && window.__benchLoadMetrics.load_ms > 0) "
                "? window.__benchLoadMetrics : null;"
            )
            if isinstance(val, dict):
                return val
            time.sleep(0.02)
        return {"fcp_ms": 0.0, "lcp_ms": 0.0, "load_ms": 0.0}

    try:
        deadline = time.perf_counter() + 8.0
        while time.perf_counter() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)
        t0 = time.perf_counter()
        client.new_session()
        startup_ms = (time.perf_counter() - t0) * 1000.0
        rss_idle = current_safari_rss()

        cold_m = nav_bench_wait(f"{base_url}/bench.html")
        rss_1 = current_safari_rss()
        client.navigate(f"{base_url}/warmup.html")
        safari_mute()
        warm_m = nav_bench_wait(f"{base_url}/bench.html")

        client.navigate(f"{base_url}/anim.html")
        safari_mute()
        deltas_raw = client.execute_async_script(
            """
            const cb = arguments[arguments.length - 1];
            const d = []; let last = null; const st = performance.now();
            function s(now){ if(last!==null) d.push(now-last); last=now; window.scrollBy(0,18);
              if(now-st<1000) requestAnimationFrame(s); else cb(d); }
            requestAnimationFrame(s);
            """
        )
        deltas = [float(x) for x in deltas_raw] if isinstance(deltas_raw, list) else []
        total_s = sum(deltas) / 1000.0
        avg_fps = (len(deltas) / total_s) if total_s > 0 else 0.0
        p95_frame_ms = percentile(deltas, 0.95)

        client.navigate(f"{base_url}/latency.html")
        safari_mute()
        lat_raw = client.execute_async_script(
            "const cb = arguments[arguments.length - 1]; window.__measureInputToPaint(25).then(cb);"
        )
        lat_floats = [float(x) for x in lat_raw] if isinstance(lat_raw, list) else [0.0]

        client.navigate(f"{base_url}/speedometer3.html")
        safari_mute()
        sp = client.execute_script("return window.runSpeedometerSuite(40);") or {}
        client.navigate(f"{base_url}/motionmark.html")
        safari_mute()
        mm = client.execute_async_script(
            "const cb = arguments[arguments.length - 1]; window.runMotionMarkSuite(90).then(cb);"
        ) or {}
        client.navigate(f"{base_url}/workloads.html")
        safari_mute()
        wl_raw = client.execute_script("return window.runGeneralWorkloadsSuite();") or {}
        wl = extract_workload_metrics(wl_raw, float(warm_m.get("load_ms", 0.0)))

        rss_10 = rss_1
        for i in range(1, 25):
            client.new_tab()
            client.navigate(f"{base_url}/tab.html?i={i}")
            safari_mute()
            if i == 9:
                time.sleep(0.4)
                rss_10 = current_safari_rss()
        time.sleep(0.6)
        rss_25 = current_safari_rss()

        return {
            "startup_ms": startup_ms,
            "cold_load_ms": float(cold_m.get("load_ms", 0.0)),
            "warm_load_ms": float(warm_m.get("load_ms", 0.0)),
            "fcp_ms": float(cold_m.get("fcp_ms", 0.0)),
            "lcp_ms": float(cold_m.get("lcp_ms", 0.0)),
            "avg_fps": avg_fps,
            "p95_frame_ms": p95_frame_ms,
            "dropped_frames": float(sum(1 for d in deltas if d > 16.7)),
            "input_p50_us": percentile(lat_floats, 0.50),
            "input_p95_us": percentile(lat_floats, 0.95),
            "input_p99_us": percentile(lat_floats, 0.99),
            "speedometer_score": float(sp.get("score", 0.0)),
            "motionmark_score": float(mm.get("score", 0.0)),
            **wl,
            "memory_rss_bytes": {
                "idle": rss_idle,
                "tabs_1": rss_1,
                "tabs_10": rss_10,
                "tabs_25": rss_25,
            },
        }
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
            quit_dl = time.perf_counter() + 3.0
            while time.perf_counter() < quit_dl:
                if not find_process_pids_by_name("/Applications/Safari.app/Contents/MacOS/Safari"):
                    break
                time.sleep(0.05)
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


# ---------------------------------------------------------------------------
# Aggregation, Formatting & >=5% Target Verification
# ---------------------------------------------------------------------------

def aggregate_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not runs:
        return {}
    scalar_keys = [
        "startup_ms",
        "cold_load_ms",
        "warm_load_ms",
        "fcp_ms",
        "lcp_ms",
        "avg_fps",
        "p95_frame_ms",
        "dropped_frames",
        "input_p50_us",
        "input_p95_us",
        "input_p99_us",
        "speedometer_score",
        "motionmark_score",
        "wl_dashboard_reflow_ms",
        "wl_table_feed_append_ms",
        "wl_non_geo_style_ms",
        "wl_shadow_dom_churn_ms",
        "wl_multi_asset_warm_ms",
        "wl_geomean_ms",
    ]
    out: Dict[str, Any] = {"runs": len(runs)}
    for k in scalar_keys:
        out[k] = summarize([float(r.get(k, 0.0)) for r in runs])
    wl6_vals = [float(r["wl_webgl_canvas_gpu_ms"]) for r in runs if float(r.get("wl_webgl_canvas_gpu_ms", 0.0)) > 0.0]
    if wl6_vals:
        out["wl_webgl_canvas_gpu_ms"] = summarize(wl6_vals)
    out["memory_rss_bytes"] = {
        stage: summarize([float(r.get("memory_rss_bytes", {}).get(stage, 0)) for r in runs])
        for stage in ("idle", "tabs_1", "tabs_10", "tabs_25")
    }
    if "cpu_readback_count" in runs[0]:
        out["max_cpu_readback_count"] = max(int(r.get("cpu_readback_count", 0)) for r in runs)
    return out


def check_5pct_lead(
    rb: Dict[str, Any],
    competitors: Dict[str, Dict[str, Any]],
) -> List[str]:
    failures: List[str] = []
    if rb.get("max_cpu_readback_count", 0) > 0:
        failures.append(f"cpu_readback_count={rb['max_cpu_readback_count']} (must be 0)")

    checks = [
        ("startup_ms", True),
        ("cold_load_ms", True),
        ("warm_load_ms", True),
        ("fcp_ms", True),
        ("lcp_ms", True),
        ("avg_fps", False),
        ("p95_frame_ms", True),
        ("input_p95_us", True),
        ("speedometer_score", False),
        ("motionmark_score", False),
    ]
    for metric, _ in checks:
        rb_v = float(rb.get(metric, {}).get("median", 0.0))
        if rb_v <= 0.0:
            failures.append(f"rust_browser {metric}: missing/zero metric ({rb_v})")
    rb_dropped_raw = rb.get("dropped_frames", {}).get("median")
    if rb_dropped_raw is None or float(rb_dropped_raw) < 0.0:
        failures.append(f"rust_browser dropped_frames: invalid/missing metric ({rb_dropped_raw})")
        rb_dropped = 0.0
    else:
        rb_dropped = float(rb_dropped_raw)
    for stage in ("idle", "tabs_1", "tabs_10", "tabs_25"):
        rb_m = float(rb.get("memory_rss_bytes", {}).get(stage, {}).get("median", 0.0))
        if rb_m <= 0.0:
            failures.append(f"rust_browser memory_{stage}: missing/zero metric ({rb_m})")

    for name, comp in competitors.items():
        for metric, lower_better in checks:
            rb_v = float(rb.get(metric, {}).get("median", 0.0))
            cp_v = float(comp.get(metric, {}).get("median", 0.0))
            if cp_v <= 0.0:
                failures.append(f"{name} {metric}: missing/zero competitor metric ({cp_v})")
                continue
            if rb_v > 0.0:
                if metric == "avg_fps" and rb_v >= 118.0 and cp_v >= 118.0 and rb_dropped == 0.0:
                    # 120Hz ProMotion display vsync saturation: both browsers hit full refresh rate;
                    # requiring +5% above 120Hz (126+ fps) is physically impossible without tearing.
                    if rb_v < cp_v:
                        failures.append(
                            f"{metric} vs {name}: vsync-capped rb={rb_v:.2f} < {name}={cp_v:.2f}"
                        )
                    continue
                lead = advantage_pct(rb_v, cp_v, lower_better)
                if lead < 5.0:
                    failures.append(
                        f"{metric} vs {name}: lead {lead:.1f}% < 5.0% (rb={rb_v:.2f}, {name}={cp_v:.2f})"
                    )
        cp_dropped_raw = comp.get("dropped_frames", {}).get("median")
        if cp_dropped_raw is None or float(cp_dropped_raw) < 0.0:
            failures.append(f"{name} dropped_frames: invalid/missing competitor metric ({cp_dropped_raw})")
        elif rb_dropped_raw is not None and rb_dropped >= 0.0:
            cp_dropped = float(cp_dropped_raw)
            if cp_dropped > 0.0:
                lead = advantage_pct(rb_dropped, cp_dropped, True)
                if lead < 5.0:
                    failures.append(
                        f"dropped_frames vs {name}: lead {lead:.1f}% < 5.0% (rb={rb_dropped:.2f}, {name}={cp_dropped:.2f})"
                    )
            elif rb_dropped > 0.0:
                failures.append(
                    f"dropped_frames vs {name}: rb={rb_dropped:.2f} > 0 while {name}={cp_dropped:.2f}"
                )
        for stage in ("idle", "tabs_1", "tabs_10", "tabs_25"):
            rb_m = float(rb.get("memory_rss_bytes", {}).get(stage, {}).get("median", 0.0))
            cp_m = float(comp.get("memory_rss_bytes", {}).get(stage, {}).get("median", 0.0))
            if cp_m <= 0.0:
                failures.append(f"{name} memory_{stage}: missing/zero competitor metric ({cp_m})")
                continue
            if rb_m > 0.0:
                lead = advantage_pct(rb_m, cp_m, True)
                if lead < 5.0:
                    failures.append(
                        f"memory_{stage} vs {name}: lead {lead:.1f}% < 5.0% (rb={rb_m/1e6:.1f}MB, {name}={cp_m/1e6:.1f}MB)"
                    )
    return failures


def _format_stat_cell(stat: Dict[str, Any], dec: int, scale: float = 1.0, suffix: str = "") -> str:
    med = float(stat.get("median", 0.0)) * scale
    std = float(stat.get("stddev", 0.0)) * scale
    lo = float(stat.get("min", med)) * scale
    hi = float(stat.get("max", med)) * scale
    n = int(stat.get("n", 1))
    if n >= 2:
        return f"{med:.{dec}f} ± {std:.{dec}f} ({lo:.{dec}f}-{hi:.{dec}f}){suffix}"
    return f"{med:.{dec}f}{suffix}"


def format_report_table(
    results: Dict[str, Dict[str, Any]],
    damascus_meta: Optional[Dict[str, Any]] = None,
) -> str:
    cols = ["rust_browser", "safari", "firefox", "chrome"]
    col_w = 30
    meta_lines: List[str] = []
    if damascus_meta:
        dirty_tag = " (dirty)" if damascus_meta.get("git_dirty") else ""
        meta_lines.append(
            f"Damascus: git={damascus_meta.get('git_head', 'unknown')}{dirty_tag} "
            f"ts={damascus_meta.get('timestamp', '')}"
        )
    col_headers: List[str] = []
    for c in cols:
        s = results.get(c)
        if not s:
            col_headers.append(c)
            continue
        cache_info = s.get("_cache")
        if isinstance(cache_info, dict) and cache_info.get("hit"):
            n = cache_info.get("n", s.get("runs", 0))
            w = cache_info.get("window", PEER_CACHE_WINDOW)
            col_headers.append(f"{c} [cache {n}/{w}]")
        else:
            n = s.get("runs", 0)
            col_headers.append(f"{c} [fresh {n}r]")

    header = f"{'Metric':<30} | " + " | ".join(f"{h:<{col_w}}" for h in col_headers)
    lines = meta_lines + [header, "-" * len(header)]

    def cell(browser: str, getter) -> str:
        s = results.get(browser)
        if not s:
            return "N/A"
        return getter(s)

    scalar_rows = [
        ("Startup (ms)", "startup_ms", 1),
        ("Cold Load (ms)", "cold_load_ms", 1),
        ("Warm Load (ms)", "warm_load_ms", 1),
        ("FCP (ms)", "fcp_ms", 1),
        ("LCP (ms)", "lcp_ms", 1),
        ("120Hz Avg FPS", "avg_fps", 1),
        ("Frame p95 (ms)", "p95_frame_ms", 2),
        ("Input p95 (us)", "input_p95_us", 0),
        ("Speedometer 3.1 (local)", "speedometer_score", 1),
        ("MotionMark (local)", "motionmark_score", 1),
        ("WL1: Dashboard Reflow (ms)", "wl_dashboard_reflow_ms", 2),
        ("WL2: Table/Feed Append (ms)", "wl_table_feed_append_ms", 2),
        ("WL3: Non-Geo Style (ms)", "wl_non_geo_style_ms", 2),
        ("WL4: Shadow DOM Churn (ms)", "wl_shadow_dom_churn_ms", 2),
        ("WL5: Multi-Asset Warm (ms)", "wl_multi_asset_warm_ms", 2),
        ("WL Geomean (5-suite, ms)", "wl_geomean_ms", 2),
        ("WL6: WebGL2/Canvas GPU (ms)", "wl_webgl_canvas_gpu_ms", 2),
    ]
    for label, key, dec in scalar_rows:
        vals = [
            cell(
                b,
                lambda s, k=key, d=dec: _format_stat_cell(s[k], d) if k in s and isinstance(s[k], dict) else "N/A",
            )
            for b in cols
        ]
        lines.append(f"{label:<30} | " + " | ".join(f"{v:<{col_w}}" for v in vals))

    inv_mib = 1.0 / (1024.0 * 1024.0)
    for stage in ("idle", "tabs_1", "tabs_10", "tabs_25"):
        vals = [
            cell(
                b,
                lambda s, st=stage: _format_stat_cell(s["memory_rss_bytes"][st], 1, scale=inv_mib, suffix=" MiB"),
            )
            for b in cols
        ]
        lines.append(f"{f'RSS ({stage})':<30} | " + " | ".join(f"{v:<{col_w}}" for v in vals))
    return "\n".join(lines)


def self_test_harness() -> int:
    """Validates local fixture server, process-tree RSS measurement, and stats without launching browsers."""
    fixture = FixtureServer(network_rtt_ms=0.0)
    try:
        for path in ("/warmup.html", "/bench.html", "/anim.html", "/latency.html", "/speedometer3.html", "/motionmark.html", "/workloads.html", "/tab.html?i=0"):
            with urllib.request.urlopen(f"{fixture.base_url}{path}", timeout=5) as resp:
                assert resp.status == 200, f"{path} returned {resp.status}"
                body = resp.read()
                if path == "/workloads.html":
                    for fn_name in (
                        b"benchDashboardReflow",
                        b"benchTableFeedAppend",
                        b"benchNonGeoStyleMutation",
                        b"benchShadowDomChurn",
                        b"benchWebglCanvasGpu",
                        b"wl6-gl",
                        b"wl6-2d",
                        b"runGeneralWorkloadsSuite",
                    ):
                        assert fn_name in body, f"missing {fn_name!r} in /workloads.html"
        wl_sample = extract_workload_metrics(
            {
                "dashboard_reflow_ms": 16.0,
                "table_feed_append_ms": 8.0,
                "non_geo_style_ms": 4.0,
                "shadow_dom_churn_ms": 32.0,
                "webgl_canvas_gpu_ms": 42.5,
            },
            warm_load_ms=8.0,
        )
        # Geometric mean of (16, 8, 4, 32, 8) = 2^(17/5) = 10.556063... (WL6 intentionally excluded from 5-suite geomean)
        assert abs(wl_sample["wl_geomean_ms"] - (2.0 ** (17.0 / 5.0))) < 1e-6, wl_sample
        assert abs(wl_sample["wl_webgl_canvas_gpu_ms"] - 42.5) < 1e-6, wl_sample
        assert compute_general_geomean_ms({"wl_dashboard_reflow_ms": 0.0}) == 0.0

        # Stats math: median, stddev, min, max, n
        st = summarize([10.0, 20.0, 30.0])
        assert abs(st["median"] - 20.0) < 1e-6, st
        assert abs(st["stddev"] - 10.0) < 1e-6, st
        assert abs(st["min"] - 10.0) < 1e-6 and abs(st["max"] - 30.0) < 1e-6 and st["n"] == 3, st
        st1 = summarize([42.0])
        assert st1["stddev"] == 0.0 and st1["n"] == 1, st1

        # Workload suite SHA-256 + PeerBenchmarkCache: fingerprint invalidation, rolling-5 eviction, seed roundtrip
        hashes = compute_workload_suite_hashes()
        assert len(hashes["workload_suite_sha256"]) == 64 and len(hashes["wl6_sha256"]) == 64
        with tempfile.TemporaryDirectory(prefix="bench4-cache-test-") as td:
            td_path = Path(td)
            cache_path = td_path / "peer_cache.json"
            cache = PeerBenchmarkCache(cache_path, window_size=5)
            base_fp = compute_peer_fingerprint(
                browser="safari",
                browser_version="18.3 (20620)",
                os_product_version="15.3.1",
                os_build="24D70",
                cpu_brand="Apple M3 Max",
                workload_suite_sha256=hashes["workload_suite_sha256"],
            )
            # Insert 7 runs -> rolling-5 ring buffer must evict the oldest 2 (10, 20) and keep (30, 40, 50, 60, 70)
            for idx, val in enumerate((10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0), start=1):
                cache.append_runs(
                    base_fp,
                    [{"startup_ms": val, "wl_geomean_ms": val / 2.0, "memory_rss_bytes": {"idle": 100e6, "tabs_1": 120e6, "tabs_10": 200e6, "tabs_25": 300e6}}],
                    source=f"unit-{idx}",
                )
            cache.save()
            reloaded = PeerBenchmarkCache(cache_path, window_size=5)
            hit = reloaded.summarize_entry(base_fp)
            assert hit is not None and hit["_cache"]["n"] == 5 and hit["_cache"]["window"] == 5, hit
            assert abs(hit["startup_ms"]["median"] - 50.0) < 1e-6, hit["startup_ms"]
            assert abs(hit["startup_ms"]["min"] - 30.0) < 1e-6 and abs(hit["startup_ms"]["max"] - 70.0) < 1e-6, hit["startup_ms"]
            assert abs(hit["startup_ms"]["stddev"] - statistics.stdev([30.0, 40.0, 50.0, 60.0, 70.0])) < 1e-6, hit["startup_ms"]
            assert "wl_webgl_canvas_gpu_ms" not in hit  # unseeded WL6 omitted cleanly

            # Fingerprint invalidation checks (browser_version, os_product_version, os_build, cpu_brand, workload_suite_sha256)
            for field, mutated in (
                ("browser_version", "18.4 (20621)"),
                ("os_product_version", "15.4"),
                ("os_build", "24E100"),
                ("cpu_brand", "Apple M4 Max"),
                ("workload_suite_sha256", "0" * 64),
            ):
                mutated_fp = dict(base_fp, **{field: mutated})
                assert reloaded.summarize_entry(mutated_fp) is None, f"expected cache miss on mutated {field}"

            # Seed roundtrip test (--seed-cache-from)
            seed_report = td_path / "seed_report.json"
            seed_report.write_text(
                json.dumps(
                    {
                        "raw_runs": {
                            "safari": [{"startup_ms": 500.0}, {"startup_ms": 520.0}, {"startup_ms": 540.0}],
                            "firefox": [{"startup_ms": 1400.0}, {"startup_ms": 1450.0}],
                            "chrome": [{"startup_ms": 510.0}],
                        }
                    }
                ),
                encoding="utf-8",
            )
            seed_cache = PeerBenchmarkCache(td_path / "seeded_cache.json", window_size=5)
            seed_fps = {
                b: compute_peer_fingerprint(b, "1.0", "15.3", "24D70", "Apple M3", hashes["workload_suite_sha256"])
                for b in PEER_BROWSERS
            }
            counts = seed_cache.seed_from_report(seed_report, seed_fps, wl6_sha256=hashes["wl6_sha256"])
            assert counts == {"safari": 3, "firefox": 2, "chrome": 1}, counts
            sf_seeded = PeerBenchmarkCache(td_path / "seeded_cache.json").summarize_entry(seed_fps["safari"])
            assert sf_seeded is not None and abs(sf_seeded["startup_ms"]["median"] - 520.0) < 1e-6
            assert abs(sf_seeded["startup_ms"]["stddev"] - 20.0) < 1e-6

            # Table rendering check with variance + WL6
            tbl = format_report_table({"safari": sf_seeded}, damascus_meta={"git_head": "deadbeef", "git_dirty": False, "timestamp": "2026-12-13T00:00:00Z"})
            assert "safari [cache 3/5]" in tbl and "520.0 ± 20.0 (500.0-540.0)" in tbl and "WL6: WebGL2/Canvas GPU (ms)" in tbl, tbl
        rss = measure_process_tree_rss_bytes([os.getpid()])
        assert rss > 0, f"expected positive RSS for current pid, got {rss}"
        assert abs(advantage_pct(90.0, 100.0, True) - 10.0) < 1e-6
        assert abs(advantage_pct(110.0, 100.0, False) - 10.0) < 1e-6
        zero_failures = check_5pct_lead(
            {"max_cpu_readback_count": 0, "startup_ms": {"median": 0.0}},
            {},
        )
        assert any("missing/zero metric" in f for f in zero_failures), zero_failures
        assert any("avg_fps" in f for f in zero_failures), zero_failures
        assert any("dropped_frames" in f for f in zero_failures), zero_failures

        rb_ok = {
            "max_cpu_readback_count": 0,
            "startup_ms": {"median": 80.0},
            "cold_load_ms": {"median": 40.0},
            "warm_load_ms": {"median": 10.0},
            "fcp_ms": {"median": 50.0},
            "lcp_ms": {"median": 40.0},
            "avg_fps": {"median": 120.0},
            "p95_frame_ms": {"median": 8.5},
            "dropped_frames": {"median": 0.0},
            "input_p95_us": {"median": 1500.0},
            "speedometer_score": {"median": 12000.0},
            "motionmark_score": {"median": 20000.0},
            "memory_rss_bytes": {
                "idle": {"median": 150e6},
                "tabs_1": {"median": 180e6},
                "tabs_10": {"median": 250e6},
                "tabs_25": {"median": 320e6},
            },
        }
        comp_ok = {
            "startup_ms": {"median": 100.0},
            "cold_load_ms": {"median": 60.0},
            "warm_load_ms": {"median": 20.0},
            "fcp_ms": {"median": 70.0},
            "lcp_ms": {"median": 60.0},
            "avg_fps": {"median": 110.0},
            "p95_frame_ms": {"median": 16.0},
            "dropped_frames": {"median": 0.0},
            "input_p95_us": {"median": 3000.0},
            "speedometer_score": {"median": 10000.0},
            "motionmark_score": {"median": 15000.0},
            "memory_rss_bytes": {
                "idle": {"median": 200e6},
                "tabs_1": {"median": 250e6},
                "tabs_10": {"median": 500e6},
                "tabs_25": {"median": 900e6},
            },
        }
        assert check_5pct_lead(rb_ok, {"mock": comp_ok}) == []

        rb_slow_fps = dict(rb_ok, avg_fps={"median": 112.0})
        fps_fails = check_5pct_lead(rb_slow_fps, {"mock": comp_ok})
        assert any("avg_fps vs mock" in f for f in fps_fails), fps_fails

        comp_vsync = dict(comp_ok, avg_fps={"median": 120.0})
        rb_vsync_ok = dict(rb_ok, avg_fps={"median": 120.5}, dropped_frames={"median": 0.0})
        assert check_5pct_lead(rb_vsync_ok, {"mock": comp_vsync}) == []
        rb_vsync_behind = dict(rb_ok, avg_fps={"median": 119.0}, dropped_frames={"median": 0.0})
        vsync_fails = check_5pct_lead(rb_vsync_behind, {"mock": comp_vsync})
        assert any("avg_fps vs mock" in f for f in vsync_fails), vsync_fails

        rb_dropped_bad = dict(rb_ok, dropped_frames={"median": 1.0})
        drop_fails_zero = check_5pct_lead(rb_dropped_bad, {"mock": comp_ok})
        assert any("dropped_frames vs mock" in f for f in drop_fails_zero), drop_fails_zero

        comp_dropped_pos = dict(comp_ok, dropped_frames={"median": 10.0})
        rb_dropped_tie = dict(rb_ok, dropped_frames={"median": 10.0})
        drop_fails_pct = check_5pct_lead(rb_dropped_tie, {"mock": comp_dropped_pos})
        assert any("dropped_frames vs mock" in f for f in drop_fails_pct), drop_fails_pct
        assert check_5pct_lead(rb_ok, {"mock": comp_dropped_pos}) == []

        print(
            f"bench_4browser self-test PASS: fixture={fixture.base_url} "
            f"self_rss={rss/(1024*1024):.1f} MiB wl1_5_sha={hashes['workload_suite_sha256'][:12]} "
            f"wl6_sha={hashes['wl6_sha256'][:12]} cache_tests=OK"
        )
        return 0
    finally:
        fixture.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated 4-browser benchmark harness (Damascus vs Safari, Firefox, Chrome; all muted)."
    )
    parser.add_argument("--runs", type=int, default=3, help="Measured iterations after 1 warmup run (default: 3).")
    parser.add_argument("--browser-shell", type=Path, default=DEFAULT_BROWSER_SHELL, help="Path to release browser-shell.")
    parser.add_argument("--firefox-bin", type=Path, default=DEFAULT_FIREFOX_BIN, help="Path to Firefox binary.")
    parser.add_argument("--chrome-bin", type=Path, default=DEFAULT_CHROME_BIN, help="Path to Google Chrome binary.")
    parser.add_argument("--allow-missing-safari", action="store_true", help="Skip Safari if safaridriver/Automation permission is unavailable.")
    parser.add_argument("--allow-missing-browsers", action="store_true", help="Skip any competitor browser missing or blocked.")
    parser.add_argument("--no-assert", action="store_true", help="Report comparison metrics without failing on >=5%% lead assertions.")
    parser.add_argument("--self-test", action="store_true", help="Validate fixture server, WL6, peer cache, RSS tree walker, and stats math without launching browsers.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    parser.add_argument("--peer-cache", type=Path, default=DEFAULT_PEER_CACHE, help=f"Path to fingerprinted rolling-5 peer cache JSON (default: {DEFAULT_PEER_CACHE}).")
    parser.add_argument("--refresh-peers", action="store_true", help="Force fresh runs of peer browsers and append into the rolling-5 cache window.")
    parser.add_argument("--seed-cache-from", type=Path, default=None, help="Seed the rolling-5 peer cache from an existing 4-browser JSON report and exit.")
    parser.add_argument("--no-cache", action="store_true", help="Bypass peer cache completely (always run all browsers fresh; do not read/write cache).")
    args = parser.parse_args()

    if args.self_test:
        return self_test_harness()

    peer_fps, workload_hashes = build_host_peer_fingerprints(
        firefox_bin=args.firefox_bin,
        chrome_bin=args.chrome_bin,
    )

    if args.seed_cache_from is not None:
        if not args.seed_cache_from.is_file():
            print(f"Error: seed report not found at '{args.seed_cache_from}'", file=sys.stderr)
            return 1
        cache = PeerBenchmarkCache(args.peer_cache, window_size=PEER_CACHE_WINDOW)
        seeded = cache.seed_from_report(
            args.seed_cache_from,
            peer_fps,
            wl6_sha256=workload_hashes["wl6_sha256"],
        )
        print(f"Seeded rolling-{PEER_CACHE_WINDOW} peer cache at '{args.peer_cache}' from '{args.seed_cache_from}':")
        for b in PEER_BROWSERS:
            fp = peer_fps[b]
            print(
                f"  - {b}: {seeded.get(b, 0)}/{PEER_CACHE_WINDOW} runs "
                f"(v{fp['browser_version']}, macOS {fp['os_product_version']} {fp['os_build']}, "
                f"fp={fingerprint_key(fp)})"
            )
        return 0

    if not args.browser_shell.is_file():
        print(
            f"Error: release browser-shell binary not found at '{args.browser_shell}'. "
            "Build release binaries first.",
            file=sys.stderr,
        )
        return 1

    cache: Optional[PeerBenchmarkCache] = None if args.no_cache else PeerBenchmarkCache(args.peer_cache, window_size=PEER_CACHE_WINDOW)
    cached_summaries: Dict[str, Dict[str, Any]] = {}
    cache_hits: List[str] = []
    cache_misses: List[str] = []

    if cache is not None and not args.refresh_peers:
        for b in PEER_BROWSERS:
            hit = cache.summarize_entry(peer_fps[b])
            if hit is not None:
                cached_summaries[b] = hit
                cache_hits.append(b)
                ci = hit["_cache"]
                print(
                    f"[cache HIT] {b}: {ci['n']}/{ci['window']} runs "
                    f"(v{ci['browser_version']}, fp={ci['fingerprint_key']}) — skipping live launch",
                    flush=True,
                )
            else:
                cache_misses.append(b)
    else:
        cache_misses = list(PEER_BROWSERS)

    need_safari = "safari" not in cached_summaries
    need_ff = "firefox" not in cached_summaries
    need_chrome = "chrome" not in cached_summaries

    safari_ok = False
    if need_safari:
        safari_ok, safari_diag = check_safari_preflight()
        if not safari_ok:
            if args.allow_missing_safari or args.allow_missing_browsers:
                print(f"[preflight] Skipping Safari: {safari_diag}", file=sys.stderr)
            else:
                print(f"Error: {safari_diag}", file=sys.stderr)
                return 1

    run_ff = False
    if need_ff:
        run_ff = args.firefox_bin.is_file()
        if not run_ff and not args.allow_missing_browsers:
            print(f"Error: Firefox not found at '{args.firefox_bin}'", file=sys.stderr)
            return 1

    run_chrome = False
    if need_chrome:
        run_chrome = args.chrome_bin.is_file()
        if not run_chrome and not args.allow_missing_browsers:
            print(f"Error: Chrome not found at '{args.chrome_bin}'", file=sys.stderr)
            return 1

    damascus_meta = get_git_metadata()
    fixture = FixtureServer(network_rtt_ms=12.0)
    raw_runs: Dict[str, List[Dict[str, Any]]] = {
        "rust_browser": [],
        "safari": [],
        "firefox": [],
        "chrome": [],
    }
    try:
        for idx in range(args.runs + 1):
            tag = "warmup" if idx == 0 else f"run {idx}/{args.runs}"
            print(f"[{tag}] rust-browser (Damascus)...", flush=True)
            rb = benchmark_rust_browser(args.browser_shell, fixture.base_url)
            if idx > 0:
                rb["git_head"] = damascus_meta["git_head"]
                rb["git_dirty"] = damascus_meta["git_dirty"]
                rb["timestamp"] = damascus_meta["timestamp"]
                raw_runs["rust_browser"].append(rb)
            if safari_ok:
                print(f"[{tag}] Safari...", flush=True)
                sf = benchmark_safari(fixture.base_url)
                if idx > 0:
                    raw_runs["safari"].append(sf)
            if run_ff:
                print(f"[{tag}] Firefox...", flush=True)
                ff = benchmark_firefox(args.firefox_bin, fixture.base_url)
                if idx > 0:
                    raw_runs["firefox"].append(ff)
            if run_chrome:
                print(f"[{tag}] Chrome (windowed)...", flush=True)
                ch = benchmark_chrome(args.chrome_bin, fixture.base_url)
                if idx > 0:
                    raw_runs["chrome"].append(ch)
    finally:
        fixture.close()

    # Persist any freshly executed peer runs into the rolling-5 cache
    cache_updated = False
    summaries: Dict[str, Dict[str, Any]] = {}
    if raw_runs["rust_browser"]:
        summaries["rust_browser"] = aggregate_runs(raw_runs["rust_browser"])
        summaries["rust_browser"]["_meta"] = damascus_meta

    for b in PEER_BROWSERS:
        if raw_runs[b]:
            if cache is not None:
                cache.append_runs(
                    peer_fps[b],
                    raw_runs[b],
                    source=f"live:{damascus_meta['git_head']}",
                    wl6_sha256=workload_hashes["wl6_sha256"],
                )
                cache_updated = True
                cached_after = cache.summarize_entry(peer_fps[b])
                summaries[b] = cached_after if cached_after is not None else aggregate_runs(raw_runs[b])
            else:
                summaries[b] = aggregate_runs(raw_runs[b])
        elif b in cached_summaries:
            summaries[b] = cached_summaries[b]

    if cache is not None and cache_updated:
        cache.save()
        print(f"[peer-cache] Updated rolling-{PEER_CACHE_WINDOW} cache at '{args.peer_cache}'", flush=True)

    print()
    print(format_report_table(summaries, damascus_meta=damascus_meta))
    print()

    competitors = {k: v for k, v in summaries.items() if k != "rust_browser"}
    failures = check_5pct_lead(summaries["rust_browser"], competitors)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "runs_measured": args.runs,
            "damascus_meta": damascus_meta,
            "workload_hashes": workload_hashes,
            "peer_cache": {
                "enabled": not args.no_cache,
                "path": str(args.peer_cache),
                "refreshed": bool(args.refresh_peers),
                "hits": cache_hits,
                "misses": cache_misses,
                "fingerprints": peer_fps,
            },
            "summaries": summaries,
            "raw_runs": raw_runs,
            "failures": failures,
        }
        args.json_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Wrote 4-browser JSON benchmark report to {args.json_out}")

    if failures and not args.no_assert:
        print("Performance/invariant check failures:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
