#!/usr/bin/env python3
"""Deterministically generate THIRD_PARTY_NOTICES.md from Cargo metadata and bundled assets."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

FIRST_PARTY_CRATES: Set[str] = {
    "agent-control",
    "browser-core",
    "browser-ipc",
    "browser-shell",
    "credential-keepassxc",
    "engine-host",
    "ml-filter",
    "plugin-forge",
    "privacy-broker",
    "servo-host",
    "userscript-engine",
}


def load_metadata(manifest_path: Path | None = None) -> Dict[str, Any]:
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked"]
    if manifest_path is not None:
        cmd.extend(["--manifest-path", str(manifest_path)])
    raw = subprocess.check_output(cmd, cwd=REPO_ROOT, text=True)
    return json.loads(raw)


def normalize_authors(authors: List[str]) -> str:
    if not authors:
        return "—"
    cleaned = [a.replace("|", "\\|").strip() for a in authors if a.strip()]
    if len(cleaned) > 3:
        return ", ".join(cleaned[:3]) + f" (+{len(cleaned) - 3} more)"
    return ", ".join(cleaned) if cleaned else "—"


def format_source(pkg: Dict[str, Any]) -> str:
    repo = pkg.get("repository") or pkg.get("homepage")
    if repo:
        return str(repo).replace("|", "\\|")
    src = pkg.get("source")
    if src and "crates.io" in str(src):
        return f"https://crates.io/crates/{pkg['name']}"
    return "—"


def collect_packages(
    metadata: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], Counter]:
    pkgs = []
    counts: Counter = Counter()
    for pkg in metadata["packages"]:
        lic = pkg.get("license") or "NONE"
        counts[lic] += 1
        pkgs.append(pkg)
    return pkgs, counts


def build_notices_markdown() -> str:
    root_meta = load_metadata(None)
    servo_meta = load_metadata(REPO_ROOT / "engines" / "servo-host" / "Cargo.toml")

    root_pkgs, root_counts = collect_packages(root_meta)
    servo_pkgs, servo_counts = collect_packages(servo_meta)

    # Deduplicated third-party crates across both manifests keyed by (name, version, license)
    combined_third_party: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    scope_map: Dict[Tuple[str, str, str], Set[str]] = defaultdict(set)

    for scope_label, pkgs in [("workspace", root_pkgs), ("servo-host", servo_pkgs)]:
        for pkg in pkgs:
            if pkg["name"] in FIRST_PARTY_CRATES and pkg.get("source") is None:
                continue
            key = (pkg["name"], pkg["version"], pkg.get("license") or "NONE")
            combined_third_party[key] = pkg
            scope_map[key].add(scope_label)

    unique_third_party_counts: Counter = Counter()
    for (_, _, lic) in combined_third_party:
        unique_third_party_counts[lic] += 1

    all_expressions = sorted(
        set(root_counts.keys()) | set(servo_counts.keys()),
        key=lambda s: (-unique_third_party_counts.get(s, 0), s),
    )

    lines: List[str] = []
    lines.append("# Third-Party Notices & Attributions")
    lines.append("")
    lines.append(
        "The Rust Browser main project (`agent-control`, `browser-core`, `browser-ipc`, `browser-shell`, "
        "`engine-host`, `ml-filter`, `plugin-forge`, `userscript-engine`, `privacy-broker`, `credential-keepassxc`, and `servo-host`) is licensed "
        "under the **GNU Affero General Public License, Version 3 (`AGPL-3.0-only`)**. "
        "See [`LICENSE`](LICENSE) for the complete license text."
    )
    lines.append("")
    lines.append(
        "This document attributes all third-party Rust crates across both the root Cargo "
        "workspace (`Cargo.toml`) and the isolated Servo engine package "
        "(`engines/servo-host/Cargo.toml`), as well as major upstream engines, bundled assets, "
        "and runtime media/filter components."
    )
    lines.append("")
    lines.append(
        "> Generated deterministically from `cargo metadata --format-version 1` via "
        "`scripts/generate_notices.py` and verified by `scripts/check_licenses.py`."
    )
    lines.append("")

    # Section 1: Summary table
    lines.append("## 1. SPDX License Summary")
    lines.append("")
    lines.append(
        f"- **Root Workspace (`Cargo.toml`)**: {len(root_pkgs)} total resolved packages "
        f"({len(root_counts)} unique SPDX expressions)"
    )
    lines.append(
        f"- **Isolated Servo Package (`engines/servo-host/Cargo.toml`)**: {len(servo_pkgs)} "
        f"total resolved packages ({len(servo_counts)} unique SPDX expressions)"
    )
    lines.append(
        f"- **Deduplicated Third-Party Crate Versions**: {len(combined_third_party)} packages"
    )
    lines.append("")
    lines.append(
        "| SPDX License Expression | Root Workspace | `servo-host` | Unique Third-Party Crates |"
    )
    lines.append("|---|---:|---:|---:|")
    for expr in all_expressions:
        lines.append(
            f"| `{expr}` | {root_counts.get(expr, 0)} | {servo_counts.get(expr, 0)} | "
            f"{unique_third_party_counts.get(expr, 0)} |"
        )
    lines.append("")

    # Section 2: Major Upstream Engines & Frameworks
    lines.append("## 2. Major Upstream Engines & Frameworks")
    lines.append("")
    lines.append(
        "| Component | Role | License | Upstream / Copyright |"
    )
    lines.append("|---|---|---|---|")
    upstream_rows = [
        (
            "Servo (`servo 0.9.0`)",
            "HTML/CSS/DOM/Layout/WebGPU rendering engine (`engines/servo-host`)",
            "`MPL-2.0`",
            "The Servo Project Developers — https://github.com/servo/servo",
        ),
        (
            "SpiderMonkey (`mozjs` / `mozjs_sys`)",
            "ECMAScript / WebAssembly runtime inside Servo",
            "`MPL-2.0`",
            "Mozilla & The Servo Project Developers — https://github.com/servo/mozjs/",
        ),
        (
            "WebRender (`webrender` / `webrender_api`)",
            "GPU-accelerated 2D compositor used by Servo",
            "`MPL-2.0`",
            "Mozilla & Servo Developers — https://github.com/servo/webrender",
        ),
        (
            "GPUI (`gpui 0.3.0`, `gpui_platform`)",
            "GPU-accelerated native desktop UI shell (`crates/browser-shell`)",
            "`Apache-2.0`",
            "Zed Industries — https://github.com/zed-industries/gpui",
        ),
        (
            "`adblock-rust` (`adblock`)",
            "EasyList/uBO network, cosmetic CSS, and scriptlet filtering engine",
            "`MPL-2.0`",
            "Brave Software — https://github.com/brave/adblock-rust/",
        ),
        (
            "`lol-html` (`lol_html`)",
            "Streaming HTML rewriter for cosmetic element & `<a ping>` stripping",
            "`BSD-3-Clause`",
            "Cloudflare — https://github.com/cloudflare/lol-html",
        ),
        (
            "Hickory DNS (`hickory-resolver`)",
            "DNS resolution & bounded CNAME uncloaking (`privacy-broker` Layer 0)",
            "`MIT OR Apache-2.0`",
            "Hickory DNS Contributors — https://github.com/hickory-dns/hickory-dns",
        ),
        (
            "`fst`",
            "Finite State Transducer map for compact HaGeZi domain sinkhole lookups",
            "`Unlicense/MIT`",
            "Andrew Gallant (BurntSushi) — https://github.com/BurntSushi/fst",
        ),
        (
            "`surfman`",
            "Cross-process OpenGL / `IOSurface` rendering surface bridge",
            "`MIT OR Apache-2.0 OR MPL-2.0`",
            "The Servo Project Developers — https://github.com/servo/surfman",
        ),
        (
            "`objc2` ecosystem",
            "Safe Rust Objective-C / AppKit / CoreFoundation / `IOSurface` / QuartzCore bindings",
            "`MIT`",
            "Mads Marquart & contributors — https://github.com/madsmtm/objc2",
        ),
        (
            "`ipc-channel`",
            "Multi-process typed IPC transport (Mach ports on macOS, Unix sockets on Linux)",
            "`MIT OR Apache-2.0`",
            "The Servo Project Developers — https://github.com/servo/ipc-channel",
        ),
    ]
    for comp, role, lic, upstream in upstream_rows:
        lines.append(f"| {comp} | {role} | {lic} | {upstream} |")
    lines.append("")

    # Section 3: Non-Cargo Bundled & Runtime Components
    lines.append("## 3. Non-Cargo Bundled Assets, Filter Lists & Runtime Components")
    lines.append("")
    lines.append(
        "The following non-Cargo open-source projects, rule catalogs, bundled asset stubs, "
        "wire protocol specifications, and system runtime plugins are integrated or referenced:"
    )
    lines.append("")
    lines.append(
        "- **GStreamer & Plugins (`gstreamer`, `gst-plugins-base`, `gst-plugins-good`, "
        "`gst-plugins-bad`)** — *License:* `LGPL-2.1-or-later` (core/base/good/bad) with optional "
        "`GPL-2.0-or-later` plugins provided dynamically at runtime via Nix `GST_PLUGIN_SYSTEM_PATH_1_0` "
        "for Servo `media-gstreamer` HTML5 audio/video playback (`https://gstreamer.freedesktop.org/`)."
    )
    lines.append(
        "- **HaGeZi DNS Blocklists** — *License:* `GPL-3.0` — Referenced format and baseline domain "
        "blocking fixture in `crates/privacy-broker` (`https://github.com/hagezi/dns-blocklists`)."
    )
    lines.append(
        "- **EasyList / EasyPrivacy / uBlock Origin Filter Lists** — *License:* `CC-BY-SA-3.0` / "
        "`GPL-3.0` — Referenced filter syntax and baseline network/cosmetic rules evaluated by "
        "`adblock-rust` (`https://easylist.to/`, `https://github.com/uBlockOrigin/uAssets`)."
    )
    lines.append(
        "- **ClearURLs Rule Catalog & Format** — *License:* `LGPL-3.0` — Referenced tracking query "
        "parameter and redirect-unwrapping rules implemented in `crates/privacy-broker/src/sanitizer.rs` "
        "(`https://github.com/ClearURLs/Rules`)."
    )
    lines.append(
        "- **LocalCDN Bundled Libraries (`crates/privacy-broker/src/localcdn.rs`)** — Clean-room "
        "API-compatible local substitution bundles verified via SHA-256 Subresource Integrity (SRI):\n"
        "  - **jQuery 3.7.1** API-compatible bundle — `MIT` (OpenJS Foundation)\n"
        "  - **Bootstrap 5.3.3** CSS/JS bundle — `MIT` (The Bootstrap Authors)\n"
        "  - **Font Awesome Free 6.5.1** CSS bundle — `SIL OFL 1.1` / `CC-BY-4.0` (icons/fonts) + `MIT` (CSS/code) (Fonticons, Inc.)\n"
        "  - **Lodash 4.17.21** API-compatible bundle — `MIT` (OpenJS Foundation)"
    )
    lines.append(
        "- **KeePassXC Browser Protocol Reference (`crates/credential-keepassxc`)** — *License:* "
        "`GPL-3.0` — Clean-room Rust DTOs and Unix-socket NaCl `crypto_box` client implementing the "
        "documented `keepassxc-browser` JSON protocol (`https://github.com/keepassxreboot/keepassxc`)."
    )
    lines.append("")

    # Section 4: Complete Cargo Crate Appendix
    lines.append("## 4. Complete Third-Party Cargo Crate Appendix")
    lines.append("")
    lines.append(
        f"All **{len(combined_third_party)}** third-party Cargo crate versions resolved across "
        "`Cargo.toml` and `engines/servo-host/Cargo.toml`:"
    )
    lines.append("")
    lines.append("| Crate | Version | SPDX License | Scope | Authors | Repository / Source |")
    lines.append("|---|---|---|---|---|---|")

    for (name, version, lic) in sorted(
        combined_third_party.keys(), key=lambda k: (k[0].lower(), k[1], k[2])
    ):
        pkg = combined_third_party[(name, version, lic)]
        scopes = ", ".join(sorted(scope_map[(name, version, lic)]))
        authors = normalize_authors(pkg.get("authors") or [])
        source = format_source(pkg)
        lines.append(
            f"| `{name}` | `{version}` | `{lic}` | {scopes} | {authors} | {source} |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    md = build_notices_markdown()
    out_path = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    out_path.write_text(md, encoding="utf-8")
    print(f"Wrote {out_path} ({len(md.splitlines())} lines, {len(md)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
