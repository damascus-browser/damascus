#!/usr/bin/env python3
"""Deterministic AGPL-3.0-only license, SPDX compatibility, and attribution verifier."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

FIRST_PARTY_CRATES: Set[str] = {
    "agent-control",
    "browser-core",
    "browser-ipc",
    "browser-shell",
    "cdm-host",
    "credential-keepassxc",
    "engine-host",
    "ml-filter",
    "plugin-forge",
    "privacy-broker",
    "servo-host",
    "userscript-engine",
}

# Licenses recognized as compatible with combining/distributing under AGPL-3.0-only.
# Standalone GPL-2.0-only, GPL-2.0, LGPL-2.1-only, NONE, NOASSERTION, and proprietary
# licenses are intentionally excluded.
AGPL3_COMPATIBLE_LICENSES: Set[str] = {
    "0BSD",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "Apache-2.0",
    "Artistic-2.0",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-2-Clause-Patent",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "GPL-2.0-or-later",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "ISC",
    "LGPL-2.1-or-later",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "MIT",
    "MIT-0",
    "MPL-2.0",
    "NCSA",
    "PostgreSQL",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "WTFPL",
    "X11",
    "Zlib",
    "bzip2-1.0.6",
    "curl",
}

COMPATIBLE_EXCEPTIONS: Set[str] = {
    "Autoconf-exception-3.0",
    "Bison-exception-2.2",
    "Classpath-exception-2.0",
    "GCC-exception-3.1",
    "LLVM-exception",
    "Unicode-TOU",
}

TOKEN_RE = re.compile(r"\s*([()]|/|[A-Za-z0-9.\-+]+)\s*")


class SpdxParseError(ValueError):
    """Raised when an SPDX expression is malformed."""


class SpdxParser:
    """Recursive-descent SPDX expression parser with AGPL-3.0-only compatibility evaluator."""

    def __init__(self, expr: str) -> None:
        self.expr = expr
        self.tokens = self._tokenize(expr)
        self.pos = 0

    @staticmethod
    def _tokenize(expr: str) -> List[str]:
        tokens: List[str] = []
        idx = 0
        n = len(expr)
        while idx < n:
            if expr[idx].isspace():
                idx += 1
                continue
            m = TOKEN_RE.match(expr, idx)
            if not m:
                raise SpdxParseError(f"unexpected character at index {idx} in {expr!r}")
            tok = m.group(1)
            # Legacy Cargo '/' separator means OR.
            tokens.append("OR" if tok == "/" else tok)
            idx = m.end()
        return tokens

    def peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def evaluate(self) -> Tuple[bool, List[str]]:
        if not self.tokens:
            return False, ["<empty>"]
        ok, reasons = self._parse_or()
        if self.peek() is not None:
            raise SpdxParseError(
                f"unexpected trailing token {self.peek()!r} in {self.expr!r}"
            )
        return ok, reasons

    def _parse_or(self) -> Tuple[bool, List[str]]:
        left_ok, left_reasons = self._parse_and()
        branches_ok = [left_ok]
        all_reasons = list(left_reasons)
        while self.peek() == "OR":
            self.consume()
            right_ok, right_reasons = self._parse_and()
            branches_ok.append(right_ok)
            all_reasons.extend(right_reasons)
        if any(branches_ok):
            return True, []
        return False, all_reasons

    def _parse_and(self) -> Tuple[bool, List[str]]:
        left_ok, left_reasons = self._parse_atom()
        all_ok = left_ok
        failed_reasons = list(left_reasons) if not left_ok else []
        while self.peek() == "AND":
            self.consume()
            right_ok, right_reasons = self._parse_atom()
            if not right_ok:
                all_ok = False
                failed_reasons.extend(right_reasons)
        return all_ok, failed_reasons

    def _parse_atom(self) -> Tuple[bool, List[str]]:
        tok = self.peek()
        if tok is None:
            raise SpdxParseError(f"unexpected end of expression in {self.expr!r}")
        if tok == "(":
            self.consume()
            ok, reasons = self._parse_or()
            if self.peek() != ")":
                raise SpdxParseError(f"missing closing ')' in {self.expr!r}")
            self.consume()
            return ok, reasons
        if tok in (")", "AND", "OR", "WITH"):
            raise SpdxParseError(f"unexpected operator/token {tok!r} in {self.expr!r}")

        lic_id = self.consume()
        if self.peek() == "WITH":
            self.consume()
            exc_id = self.peek()
            if exc_id is None or exc_id in ("(", ")", "AND", "OR", "WITH"):
                raise SpdxParseError(f"missing exception after WITH in {self.expr!r}")
            self.consume()
            if lic_id in AGPL3_COMPATIBLE_LICENSES and exc_id in COMPATIBLE_EXCEPTIONS:
                return True, []
            return False, [f"{lic_id} WITH {exc_id}"]

        if lic_id in ("NONE", "NOASSERTION"):
            return False, [lic_id]
        if lic_id in AGPL3_COMPATIBLE_LICENSES:
            return True, []
        return False, [lic_id]


def is_spdx_agpl3_compatible(expr: Optional[str]) -> Tuple[bool, List[str]]:
    if expr is None or not expr.strip():
        return False, ["<missing>"]
    try:
        return SpdxParser(expr).evaluate()
    except SpdxParseError as exc:
        return False, [f"parse error: {exc}"]


def run_parser_self_tests() -> None:
    cases = [
        ("MIT", True),
        ("AGPL-3.0-only", True),
        ("GPL-2.0-only", False),
        ("Apache-2.0 OR GPL-2.0-only", True),
        ("GPL-2.0-only AND MIT", False),
        ("(MIT OR Apache-2.0) AND BSD-3-Clause", True),
        ("(GPL-2.0-only OR Proprietary) AND MIT", False),
        ("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT", True),
        ("GPL-2.0-only WITH Classpath-exception-2.0", False),
        ("MIT/Apache-2.0", True),
        ("GPL-2.0-only/MIT", True),
        ("GPL-2.0-only / Proprietary", False),
        ("NONE", False),
        ("NOASSERTION", False),
        ("", False),
        (None, False),
        (
            "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause "
            "AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)",
            True,
        ),
    ]
    for expr, expected in cases:
        actual, reasons = is_spdx_agpl3_compatible(expr)
        if actual != expected:
            raise AssertionError(
                f"SPDX self-test failed for {expr!r}: expected {expected}, "
                f"got {actual} (reasons={reasons})"
            )


def load_cargo_metadata(manifest_path: Optional[Path] = None) -> Dict[str, Any]:
    cmd = ["cargo", "metadata", "--format-version", "1"]
    if manifest_path is not None:
        cmd.extend(["--manifest-path", str(manifest_path)])
    raw = subprocess.check_output(cmd, cwd=REPO_ROOT, text=True)
    return json.loads(raw)


def check_license_file(errors: List[str]) -> None:
    license_path = REPO_ROOT / "LICENSE"
    if not license_path.is_file():
        errors.append("Missing root LICENSE file")
        return
    text = license_path.read_text(encoding="utf-8")
    required_phrases = [
        "GNU AFFERO GENERAL PUBLIC LICENSE",
        "Version 3, 19 November 2007",
        "13. Remote Network Interaction",
    ]
    for phrase in required_phrases:
        if phrase not in text:
            errors.append(f"LICENSE is missing required AGPL-3.0 text: {phrase!r}")


def check_notices_file(
    errors: List[str], third_party_pkgs: Dict[Tuple[str, str], str]
) -> None:
    notices_path = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
    if not notices_path.is_file():
        errors.append("Missing THIRD_PARTY_NOTICES.md")
        return
    text = notices_path.read_text(encoding="utf-8")

    required_non_cargo = [
        "GStreamer",
        "gst-plugins-base",
        "gst-plugins-good",
        "gst-plugins-bad",
        "HaGeZi",
        "EasyList",
        "EasyPrivacy",
        "uBlock Origin",
        "ClearURLs",
        "LocalCDN",
        "jQuery",
        "Bootstrap",
        "Font Awesome",
        "Lodash",
        "KeePassXC",
    ]
    for item in required_non_cargo:
        if item not in text:
            errors.append(
                f"THIRD_PARTY_NOTICES.md missing non-Cargo component notice: {item!r}"
            )

    required_upstream = [
        "Servo",
        "SpiderMonkey",
        "WebRender",
        "GPUI",
        "adblock",
        "lol_html",
        "hickory-resolver",
        "fst",
        "surfman",
        "objc2",
        "ipc-channel",
    ]
    for item in required_upstream:
        if item not in text:
            errors.append(
                f"THIRD_PARTY_NOTICES.md missing upstream engine/framework notice: {item!r}"
            )

    missing_crates = []
    for (name, version) in sorted(third_party_pkgs.keys()):
        if f"| `{name}` | `{version}` |" not in text:
            missing_crates.append(f"{name}@{version}")
    if missing_crates:
        sample = ", ".join(missing_crates[:10])
        errors.append(
            f"THIRD_PARTY_NOTICES.md is missing {len(missing_crates)} Cargo packages "
            f"(e.g., {sample}); re-run scripts/generate_notices.py"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify AGPL-3.0-only licensing, SPDX compatibility, and attributions."
    )
    parser.add_argument(
        "--self-test-only",
        action="store_true",
        help="Run built-in SPDX expression parser self-tests only.",
    )
    args = parser.parse_args()

    run_parser_self_tests()
    if args.self_test_only:
        print("SPDX parser self-tests passed.")
        return 0

    errors: List[str] = []
    seen_first_party: Dict[str, Set[str]] = {}
    third_party_pkgs: Dict[Tuple[str, str], str] = {}

    manifests: List[Tuple[str, Optional[Path]]] = [
        ("root workspace (Cargo.toml)", None),
        (
            "servo-host (engines/servo-host/Cargo.toml)",
            REPO_ROOT / "engines" / "servo-host" / "Cargo.toml",
        ),
    ]

    for label, manifest in manifests:
        meta = load_cargo_metadata(manifest)
        pkgs = meta["packages"]
        for pkg in pkgs:
            name = pkg["name"]
            version = pkg["version"]
            lic = pkg.get("license")
            is_local = pkg.get("source") is None

            if name in FIRST_PARTY_CRATES and is_local:
                seen_first_party.setdefault(name, set()).add(str(lic))
                if lic != "AGPL-3.0-only":
                    errors.append(
                        f"[{label}] First-party crate {name}@{version} has license "
                        f"{lic!r}, expected 'AGPL-3.0-only'"
                    )
                continue

            third_party_pkgs[(name, version)] = lic or "NONE"
            ok, reasons = is_spdx_agpl3_compatible(lic)
            if not ok:
                errors.append(
                    f"[{label}] Incompatible/missing license for {name}@{version}: "
                    f"{lic!r} (failed clauses: {reasons})"
                )

    missing_first_party = FIRST_PARTY_CRATES - set(seen_first_party.keys())
    if missing_first_party:
        errors.append(
            f"Expected first-party crates missing from cargo metadata: "
            f"{sorted(missing_first_party)}"
        )

    check_license_file(errors)
    check_notices_file(errors, third_party_pkgs)

    if errors:
        print("LICENSE CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"License & attribution check PASSED: "
        f"{len(seen_first_party)} first-party crates verified as AGPL-3.0-only; "
        f"{len(third_party_pkgs)} third-party crate versions verified AGPL-3.0-compatible; "
        f"LICENSE and THIRD_PARTY_NOTICES.md verified."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
