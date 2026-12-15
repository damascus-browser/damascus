#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Run Servo's `crown` rooting lint over the Servo fork that `engines/servo-host` builds.
#
# Crown is a custom rustc driver from the Servo tree (`support/crown`). It reports DOM
# objects, promises and JS values that are held outside of storage the garbage collector
# traces (`crown::unrooted_must_root`, `crown::trace_in_no_trace`), plus a few style lints.
# Upstream Servo builds with it in CI; the fork has to stay clean under it as well.
#
# What this script does, all under one cache directory and without touching `target/`:
#   1. finds the Servo checkout that Cargo resolves for `engines/servo-host` (a path or a git
#      dependency);
#   2. builds the Rust toolchain that this Servo revision pins, with `rustc-dev`, through
#      Nix (crown links the compiler's own libraries, so the versions must match exactly),
#      or uses the one given with CROWN_TOOLCHAIN;
#   3. builds crown from that checkout;
#   4. compiles a small file with a known finding, the way Cargo compiles a git dependency,
#      and stops if the finding is not reported;
#   5. runs `cargo check` on `engines/servo-host` with crown as the compiler and lists the
#      findings. Cargo silences the lints of git dependencies (`--cap-lints`); for the
#      crates of the Servo checkout that is undone. "No findings" is only reported if crown
#      has compiled the crates in LINTED_CRATES from that checkout with its lints in force.
#
# Usage: scripts/crown_check.sh [--servo <path to a servo checkout>] [--warn] [--json <file>]
#
#   --servo  The Servo checkout that is expected to be checked. It is an error if Cargo
#            resolves another one.
#   --warn   Report the rooting lints as warnings and keep going, to see every finding of a
#            tree that is not clean. Without it the first crate with a finding stops the
#            check, as in upstream CI.
#   --json   Also keep cargo's JSON messages in <file>.
#
# Environment:
#   CROWN_CACHE_DIR   Where the toolchain link, crown and the check's target directory go.
#                     Default: ${XDG_CACHE_HOME:-$HOME/.cache}/damascus-crown (about 5 GB).
#                     There is a target directory for every version of crown and of this
#                     script's compiler wrapper; old ones can be deleted.
#   CROWN_TOOLCHAIN   A Rust toolchain directory (with bin/ and lib/) of the pinned version
#                     that has the `rustc-dev` and `llvm-tools` components, for machines
#                     without Nix, for example a rustup toolchain directory.
#
# Exit status: 0 when crown reports nothing, 1 when it reports findings or the check does
# not compile, 2 when something this script needs is missing, or when the Servo crates were
# not actually linted.
#
# The first run downloads the toolchain (about 2.5 GiB) and checks every crate, which takes
# a few minutes. Later runs only check what changed.

set -euo pipefail

# The toolchain that the Servo fork pins in `rust-toolchain.toml`, and the hash of its
# channel manifest for fenix. Update both when the fork moves to another Rust version.
CROWN_CHANNEL="1.99.1"
CROWN_CHANNEL_SHA256="sha256-+xUr6Al1wZSqX8aEsq7DpuFOK4Ve/i+qTl+K5uWQ9GM="

# The crates that the result is about. Without crown having compiled these, it is void.
LINTED_CRATES="script_bindings script"

die() {
  echo "crown_check: $*" >&2
  exit 2
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST="$REPO_ROOT/engines/servo-host/Cargo.toml"
SERVO_DIR=""
WARN=0
JSON_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --servo) SERVO_DIR="${2:-}"; [ -n "$SERVO_DIR" ] || die "--servo needs a path"; shift 2 ;;
    --warn) WARN=1; shift ;;
    --json) JSON_OUT="${2:-}"; [ -n "$JSON_OUT" ] || die "--json needs a file"; shift 2 ;;
    -h|--help) sed -n '3,48p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

# The script may have been called from any directory, and changes it below.
case "$SERVO_DIR" in ""|/*) ;; *) SERVO_DIR="$PWD/$SERVO_DIR" ;; esac
case "$JSON_OUT" in ""|/*) ;; *) JSON_OUT="$PWD/$JSON_OUT" ;; esac

# The check needs the same native libraries as a normal build of servo-host, which the
# repository's Nix shell provides.
if [ -z "${IN_NIX_SHELL:-}" ] && command -v nix >/dev/null 2>&1; then
  ARGS=()
  [ -n "$SERVO_DIR" ] && ARGS+=(--servo "$SERVO_DIR")
  [ "$WARN" = 1 ] && ARGS+=(--warn)
  [ -n "$JSON_OUT" ] && ARGS+=(--json "$JSON_OUT")
  cd "$REPO_ROOT"
  exec nix develop --command "$REPO_ROOT/scripts/crown_check.sh" ${ARGS[@]+"${ARGS[@]}"}
fi

command -v cargo >/dev/null 2>&1 || die "cargo is not on PATH; run this from the repository's 'nix develop' shell"
command -v python3 >/dev/null 2>&1 || die "python3 is not on PATH; it is used to read Cargo's metadata and messages"

CACHE="${CROWN_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/damascus-crown}"
mkdir -p "$CACHE"

# 1. The Servo checkout.
RESOLVED_DIR="$(cargo metadata --format-version 1 --locked --manifest-path "$MANIFEST" 2>"$CACHE/metadata.stderr" | python3 -c '
import json, os, sys
metadata = json.load(sys.stdin)
for package in metadata["packages"]:
    if package["name"] == "servo-script":
        # <servo>/components/script/Cargo.toml
        print(os.path.dirname(os.path.dirname(os.path.dirname(package["manifest_path"]))))
        break
')" || true
[ -n "$RESOLVED_DIR" ] || die "could not find the Servo checkout through 'cargo metadata' (see $CACHE/metadata.stderr)"
if [ -n "$SERVO_DIR" ]; then
  [ -d "$SERVO_DIR" ] || die "$SERVO_DIR does not exist"
  if [ "$(cd "$SERVO_DIR" && pwd -P)" != "$(cd "$RESOLVED_DIR" && pwd -P)" ]; then
    die "engines/servo-host builds the Servo checkout $RESOLVED_DIR, not $SERVO_DIR; point its Cargo.toml at that checkout to check it"
  fi
fi
SERVO_DIR="$RESOLVED_DIR"
[ -f "$SERVO_DIR/support/crown/Cargo.toml" ] || die "$SERVO_DIR is not a Servo checkout: support/crown/Cargo.toml is missing"

PINNED="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$SERVO_DIR/rust-toolchain.toml" | head -n 1)"
if [ "$PINNED" != "$CROWN_CHANNEL" ]; then
  die "the Servo checkout pins Rust $PINNED but this script is set up for $CROWN_CHANNEL; update CROWN_CHANNEL and CROWN_CHANNEL_SHA256 at the top of scripts/crown_check.sh"
fi

# 2. The toolchain with rustc-dev.
TOOLCHAIN="${CROWN_TOOLCHAIN:-}"
if [ -z "$TOOLCHAIN" ]; then
  TOOLCHAIN="$CACHE/toolchain-$CROWN_CHANNEL"
  if [ ! -x "$TOOLCHAIN/bin/rustc" ]; then
    command -v nix >/dev/null 2>&1 || die "Rust $CROWN_CHANNEL with the rustc-dev component is needed. Install Nix, or install that toolchain yourself (for example 'rustup toolchain install $CROWN_CHANNEL --component rustc-dev --component llvm-tools') and set CROWN_TOOLCHAIN to its directory"
    FENIX_REV="$(python3 -c '
import json, sys
print(json.load(open(sys.argv[1]))["nodes"]["fenix"]["locked"]["rev"])
' "$REPO_ROOT/flake.lock")" || die "could not read the fenix revision from flake.lock"
    echo "crown_check: building Rust $CROWN_CHANNEL with rustc-dev (first run only)" >&2
    nix build --impure -o "$TOOLCHAIN" --expr "
      let fenix = builtins.getFlake \"github:nix-community/fenix/$FENIX_REV\";
      in (fenix.packages.\${builtins.currentSystem}.toolchainOf {
        channel = \"$CROWN_CHANNEL\";
        sha256 = \"$CROWN_CHANNEL_SHA256\";
      }).withComponents [ \"rustc\" \"cargo\" \"rust-std\" \"rustc-dev\" \"llvm-tools\" ]
    " || die "could not build the Rust $CROWN_CHANNEL toolchain with Nix"
  fi
fi
[ -x "$TOOLCHAIN/bin/rustc" ] && [ -x "$TOOLCHAIN/bin/cargo" ] || die "$TOOLCHAIN is not a Rust toolchain (bin/rustc and bin/cargo are missing)"
ls "$TOOLCHAIN"/lib/librustc_driver* >/dev/null 2>&1 || die "$TOOLCHAIN has no librustc_driver; the rustc-dev component is missing"

# 3. Crown, built by that toolchain. It is rebuilt when its sources change.
echo "crown_check: building crown from $SERVO_DIR/support/crown" >&2
(
  cd "$SERVO_DIR/support/crown"
  PATH="$TOOLCHAIN/bin:$PATH" RUSTC_BOOTSTRAP=1 CARGO_TARGET_DIR="$CACHE/crown-build" \
    cargo build --release --locked >"$CACHE/crown-build.log" 2>&1
) || die "crown did not build; see $CACHE/crown-build.log"
CROWN_BIN="$CACHE/crown-build/release/crown"
[ -x "$CROWN_BIN" ] || die "crown was not built at $CROWN_BIN"

# Crown has no rpath to the compiler's libraries, and the dynamic linker variables do not
# survive Cargo starting a script, so the wrapper sets them itself.
#
# For the crates of the Servo checkout (CROWN_SERVO_DIR), the wrapper removes the lint cap
# that Cargo sets for dependencies that are not path dependencies: with it crown runs, and
# reports nothing. Each of these crates that crown has compiled is recorded in
# CROWN_EVIDENCE_DIR.
WRAPPER_NEW="$CACHE/crown-rustc.sh.new"
{
  echo '#!/usr/bin/env bash'
  echo "CROWN_BIN=\"$CROWN_BIN\""
  echo "TOOLCHAIN=\"$TOOLCHAIN\""
  cat <<'WRAPPER_BODY'
export DYLD_FALLBACK_LIBRARY_PATH="$TOOLCHAIN/lib${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$TOOLCHAIN/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
case "${CARGO_MANIFEST_DIR:-}/" in
  "${CROWN_SERVO_DIR:?}"/*) ;;
  *) exec "$CROWN_BIN" "$@" ;;
esac
ARGS=()
CRATE=""
PREVIOUS=""
for ARG in "$@"; do
  if [ "$PREVIOUS" = "--cap-lints" ]; then
    PREVIOUS=""
    continue
  fi
  [ "$PREVIOUS" = "--crate-name" ] && CRATE="$ARG"
  PREVIOUS="$ARG"
  case "$ARG" in
    --cap-lints|--cap-lints=*) ;;
    *) ARGS+=("$ARG") ;;
  esac
done
if [ "${CROWN_WARN:-0}" = 1 ]; then
  # Only the crates that register the `crown` tool know these lints.
  case "$CRATE" in
    script|script_bindings|script_webcrypto|script_webgpu)
      ARGS+=(-W crown::unrooted_must_root -W crown::trace_in_no_trace) ;;
  esac
fi
"$CROWN_BIN" "${ARGS[@]}"
STATUS=$?
if [ -n "$CRATE" ] && [ "$CRATE" != "build_script_build" ]; then
  echo "$CARGO_MANIFEST_DIR" >"${CROWN_EVIDENCE_DIR:?}/$CRATE"
fi
exit "$STATUS"
WRAPPER_BODY
} >"$WRAPPER_NEW"

# Cargo does not notice when crown or the wrapper change, and would repeat the results of
# the old ones, so the target directory depends on them.
KEY="$(python3 -c '
import hashlib, sys
digest = hashlib.sha256()
for path in sys.argv[1:]:
    with open(path, "rb") as file:
        digest.update(file.read())
print(digest.hexdigest()[:12])
' "$WRAPPER_NEW" "$CROWN_BIN")"
WRAPPER="$CACHE/crown-rustc-$KEY.sh"
mv "$WRAPPER_NEW" "$WRAPPER"
chmod +x "$WRAPPER"
TARGET="$CACHE/target-$KEY"
# What was compiled is recorded per checkout, next to the results that Cargo repeats.
EVIDENCE="$TARGET/crown-evidence/$(printf '%s' "$SERVO_DIR" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')"
mkdir -p "$EVIDENCE"
export CROWN_SERVO_DIR="$SERVO_DIR" CROWN_WARN="$WARN"

# 4. The canary: a finding that has to be reported, in spite of a lint cap.
CANARY="$CACHE/canary"
mkdir -p "$CANARY"
cat >"$CANARY/canary.rs" <<'CANARY_SOURCE'
#[crown::unrooted_must_root_lint::must_root]
pub struct MustRoot(i32);
pub struct Holder(MustRoot);
CANARY_SOURCE
RUSTC_BOOTSTRAP=1 CARGO_MANIFEST_DIR="$SERVO_DIR/canary" CROWN_EVIDENCE_DIR="$CANARY" \
  "$WRAPPER" --crate-name crown_canary --crate-type lib --emit=metadata --edition 2024 \
  --cap-lints allow --error-format=json --out-dir "$CANARY" \
  "-Zcrate-attr=feature(register_tool)" "-Zcrate-attr=register_tool(crown)" \
  "$CANARY/canary.rs" >"$CANARY/output" 2>&1 || true
grep -q '"code":"crown::unrooted_must_root"' "$CANARY/output" ||
  die "crown did not report the known finding in $CANARY/canary.rs, so it would not report real ones either; see $CANARY/output"

# 5. The check. The crown feature turns on the lint attributes in mozjs, and the crates that
# use the unstable `register_tool` attribute for crown are allowed to on a stable compiler.
# Without `-vv` Cargo drops the warnings of git dependencies.
JSON="${JSON_OUT:-$CACHE/check.json}"
echo "crown_check: checking $SERVO_DIR with crown, through engines/servo-host (target directory $TARGET)" >&2
set +e
PATH="$TOOLCHAIN/bin:$PATH" \
  CARGO_BUILD_RUSTC="$WRAPPER" \
  CARGO_TARGET_DIR="$TARGET" \
  CROWN_EVIDENCE_DIR="$EVIDENCE" \
  RUSTC_BOOTSTRAP="crown,script,script_webcrypto,script_webgpu,script_bindings,style_tests,mozjs,mozjs_sys" \
  MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}" \
  cargo check --locked --ignore-rust-version --keep-going -vv \
    --manifest-path "$MANIFEST" --features servo-script/crown \
    --message-format=json >"$JSON" 2>"$CACHE/check.stderr"
CARGO_STATUS=$?

python3 - "$JSON" "$SERVO_DIR" <<'PY'
import collections
import json
import sys

seen = set()
findings = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if message.get("reason") != "compiler-message":
        continue
    # Not the crates from elsewhere that happen to trip a lint, such as mozjs.
    if not message["manifest_path"].startswith(sys.argv[2] + "/"):
        continue
    diagnostic = message["message"]
    code = (diagnostic.get("code") or {}).get("code") or ""
    if not code.startswith("crown::"):
        continue
    spans = [span for span in diagnostic["spans"] if span.get("is_primary")] or diagnostic["spans"]
    if not spans:
        continue
    span = spans[0]
    key = (code, span["file_name"], span["line_start"], span["column_start"])
    if key in seen:
        continue
    seen.add(key)
    findings.append((span["file_name"], span["line_start"], code, diagnostic["level"], diagnostic["message"]))

findings.sort()
for file_name, line, code, level, text in findings:
    print(f"{file_name}:{line}: {level}: {code}: {text}")
if not findings:
    # Whether that means anything is decided by the caller.
    sys.exit(0)
counts = collections.Counter(code for _, _, code, _, _ in findings)
summary = ", ".join(f"{count} {code}" for code, count in sorted(counts.items()))
print(f"crown findings: {len(findings)} ({summary})")
sys.exit(1)
PY
FINDINGS_STATUS=$?
set -e

if [ "$CARGO_STATUS" -ne 0 ]; then
  echo "crown_check: cargo check failed (exit $CARGO_STATUS); the end of its output:" >&2
  tail -n 30 "$CACHE/check.stderr" >&2
  exit 1
fi
[ "$FINDINGS_STATUS" -eq 0 ] || exit 1

# No findings: make sure that this is because crown looked and found none.
for CRATE in $LINTED_CRATES; do
  case "$(cat "$EVIDENCE/$CRATE" 2>/dev/null || true)" in
    "$SERVO_DIR"/*) ;;
    *) die "crown reported nothing, but it did not compile the crate '$CRATE' of $SERVO_DIR: nothing was checked" ;;
  esac
done
echo "crown findings: 0 (none; crown compiled $LINTED_CRATES from $SERVO_DIR)"
