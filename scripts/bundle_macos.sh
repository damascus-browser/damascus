#!/usr/bin/env bash
# Package, sign (Developer ID / ad-hoc), and optionally notarize `Damascus.app`.
#
# Layout produced under `<output>/Damascus.app`:
#   Contents/
#     Info.plist
#     MacOS/browser-shell
#     Helpers/servo-host
#     Helpers/engine-host
#     Helpers/cdm-host
#     Frameworks/          (optional: non-system dylibs when --bundle-dylibs is passed)
#     Frameworks/gstreamer/ (optional: GStreamer plugins when --bundle-dylibs is passed; dot-free for codesign)
#
# Signing order is strictly inside-out with Hardened Runtime (`--options runtime --timestamp`):
#   1. Bundled dylibs/plugins (if any)
#   2. Contents/Helpers/engine-host & cdm-host (entitlements-shell.plist — NO JIT)
#   3. Contents/Helpers/servo-host  (entitlements-servo-host.plist — scoped JIT)
#   4. Contents/MacOS/browser-shell & outer Damascus.app (entitlements-shell.plist — NO JIT)
#
# Never echoes or stores credentials; notarization uses an existing `notarytool` keychain profile.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUTPUT_DIR="${REPO_ROOT}/dist"
APP_NAME="Damascus.app"
SIGN_MODE="none" # none | dev-id | ad-hoc
DO_BUILD=0
BUNDLE_DYLIBS=0
DO_NOTARIZE=0
DO_DMG=0
DRY_RUN=0
KEYCHAIN_PROFILE=""
SIGN_IDENTITY="${APPLE_SIGN_IDENTITY:-}"

PLIST_SRC="${REPO_ROOT}/packaging/macos/Info.plist"
SHELL_ENTITLEMENTS="${REPO_ROOT}/packaging/macos/entitlements-shell.plist"
SERVO_ENTITLEMENTS="${REPO_ROOT}/packaging/macos/entitlements-servo-host.plist"
SERVO_ENTITLEMENTS_STRICT="${REPO_ROOT}/packaging/macos/entitlements-servo-host-strict.plist"

SHELL_BIN="${REPO_ROOT}/target/release/browser-shell"
ENGINE_HOST_BIN="${REPO_ROOT}/target/release/engine-host"
CDM_HOST_BIN="${REPO_ROOT}/target/release/cdm-host"
SERVO_HOST_BIN="${REPO_ROOT}/engines/servo-host/target/release/servo-host"

usage() {
    cat <<'EOF'
Usage: scripts/bundle_macos.sh [OPTIONS]

Options:
  --build                        Build release binaries first (browser-shell, engine-host, cdm-host, servo-host)
  --bundle-dylibs                Copy non-system (/nix/store, Homebrew) dylibs + GStreamer plugins
                                 into the .app and rewrite install names via otool/install_name_tool
  --sign                         Sign with $APPLE_SIGN_IDENTITY or auto-discovered
                                 "Developer ID Application" certificate (Hardened Runtime + timestamp)
  --identity "<name-or-hash>"    Explicit codesign identity (implies --sign)
  --ad-hoc                       Sign with ad-hoc identity ("-") for local development
  --notarize                     Submit signed .app to Apple Notary Service and staple ticket
                                 (requires --sign and --keychain-profile)
  --keychain-profile <name>      Keychain profile name created with `xcrun notarytool store-credentials`
  --dmg                          Also produce <output>/Damascus.dmg via hdiutil
  --output <dir>                 Output directory (default: dist)
  --dry-run                      Validate plists, inspect paths/identities, and print plan without mutating disk
  -h, --help                     Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)
            DO_BUILD=1
            shift
            ;;
        --bundle-dylibs)
            BUNDLE_DYLIBS=1
            shift
            ;;
        --sign)
            SIGN_MODE="dev-id"
            shift
            ;;
        --identity)
            [[ $# -ge 2 ]] || { echo "error: --identity requires an argument" >&2; exit 2; }
            SIGN_MODE="dev-id"
            SIGN_IDENTITY="$2"
            shift 2
            ;;
        --ad-hoc)
            SIGN_MODE="ad-hoc"
            shift
            ;;
        --notarize)
            DO_NOTARIZE=1
            shift
            ;;
        --keychain-profile)
            [[ $# -ge 2 ]] || { echo "error: --keychain-profile requires an argument" >&2; exit 2; }
            KEYCHAIN_PROFILE="$2"
            shift 2
            ;;
        --dmg)
            DO_DMG=1
            shift
            ;;
        --output)
            [[ $# -ge 2 ]] || { echo "error: --output requires an argument" >&2; exit 2; }
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: scripts/bundle_macos.sh must be run on macOS (Darwin)" >&2
    exit 1
fi

if [[ "${DO_NOTARIZE}" -eq 1 ]]; then
    if [[ "${SIGN_MODE}" != "dev-id" ]]; then
        echo "error: --notarize requires --sign (Developer ID Application)" >&2
        exit 2
    fi
    if [[ -z "${KEYCHAIN_PROFILE}" ]]; then
        echo "error: --notarize requires --keychain-profile <profile>" >&2
        exit 2
    fi
fi

# 1. Validate XML plists upfront (runs in both normal and --dry-run modes).
for plist in "${PLIST_SRC}" "${SHELL_ENTITLEMENTS}" "${SERVO_ENTITLEMENTS}" "${SERVO_ENTITLEMENTS_STRICT}"; do
    if [[ ! -f "${plist}" ]]; then
        echo "error: missing required plist: ${plist}" >&2
        exit 1
    fi
    plutil -lint "${plist}" >/dev/null
done

# Use strict entitlements (no `disable-library-validation`) when bundling + Team-ID signing!
ACTIVE_SERVO_ENTITLEMENTS="${SERVO_ENTITLEMENTS}"
if [[ "${BUNDLE_DYLIBS}" -eq 1 && "${SIGN_MODE}" == "dev-id" ]]; then
    ACTIVE_SERVO_ENTITLEMENTS="${SERVO_ENTITLEMENTS_STRICT}"
fi

discover_dev_id() {
    if [[ -n "${SIGN_IDENTITY}" ]]; then
        printf '%s\n' "${SIGN_IDENTITY}"
        return 0
    fi
    local line
    line="$(security find-identity -v -p codesigning 2>/dev/null | grep "Developer ID Application" | head -n 1 || true)"
    if [[ -z "${line}" ]]; then
        return 1
    fi
    # Extract the quoted common name ("Developer ID Application: ...")
    printf '%s\n' "${line}" | sed -E 's/.*"([^"]+)".*/\1/'
}

APP_BUNDLE="${OUTPUT_DIR}/${APP_NAME}"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
HELPERS_DIR="${CONTENTS_DIR}/Helpers"
FRAMEWORKS_DIR="${CONTENTS_DIR}/Frameworks"
GST_PLUGINS_DIR="${CONTENTS_DIR}/Frameworks/gstreamer"

if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] Plists validated cleanly with plutil -lint:"
    echo "  - ${PLIST_SRC}"
    echo "  - ${SHELL_ENTITLEMENTS}"
    echo "  - ${SERVO_ENTITLEMENTS}"
    echo "  - ${SERVO_ENTITLEMENTS_STRICT}"
    echo "[dry-run] Selected servo-host entitlements: ${ACTIVE_SERVO_ENTITLEMENTS}"
    echo "[dry-run] Target app bundle: ${APP_BUNDLE}"
    echo "[dry-run] Planned binaries:"
    for b in "${SHELL_BIN}" "${ENGINE_HOST_BIN}" "${CDM_HOST_BIN}" "${SERVO_HOST_BIN}"; do
        if [[ -x "${b}" ]]; then
            echo "  [present] ${b}"
        else
            echo "  [missing — pass --build or build release first] ${b}"
        fi
    done
    echo "[dry-run] Options: build=${DO_BUILD} bundle_dylibs=${BUNDLE_DYLIBS} sign_mode=${SIGN_MODE} notarize=${DO_NOTARIZE} dmg=${DO_DMG}"
    if [[ "${SIGN_MODE}" == "dev-id" ]]; then
        if discovered="$(discover_dev_id)"; then
            echo "[dry-run] Resolved Developer ID identity: ${discovered}"
        else
            echo "[dry-run] No Developer ID Application identity detected in keychain (set APPLE_SIGN_IDENTITY or --identity)."
        fi
    fi
    echo "[dry-run] Signing order: dylibs/plugins -> Helpers/engine-host & cdm-host (no-JIT) -> Helpers/servo-host (scoped-JIT) -> MacOS/browser-shell & outer .app (no-JIT)."
    exit 0
fi

# 2. Optional release build.
if [[ "${DO_BUILD}" -eq 1 ]]; then
    echo "==> Building release binaries (browser-shell, engine-host, cdm-host, servo-host)..."
    if command -v nix >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/flake.nix" ]]; then
        nix develop "${REPO_ROOT}" --command cargo build --release --manifest-path "${REPO_ROOT}/Cargo.toml" -p browser-shell -p engine-host -p cdm-host
        nix develop "${REPO_ROOT}" --command cargo build --release --manifest-path "${REPO_ROOT}/engines/servo-host/Cargo.toml"
    else
        cargo build --release --manifest-path "${REPO_ROOT}/Cargo.toml" -p browser-shell -p engine-host -p cdm-host
        cargo build --release --manifest-path "${REPO_ROOT}/engines/servo-host/Cargo.toml"
    fi
fi

# 3. Verify binaries exist.
for bin in "${SHELL_BIN}" "${ENGINE_HOST_BIN}" "${CDM_HOST_BIN}" "${SERVO_HOST_BIN}"; do
    if [[ ! -x "${bin}" ]]; then
        echo "error: release binary not found or not executable: ${bin}" >&2
        echo "hint: re-run with --build or build release targets first." >&2
        exit 1
    fi
done

# 4. Assemble clean `.app` bundle.
echo "==> Creating ${APP_BUNDLE}..."
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${HELPERS_DIR}"

cp "${PLIST_SRC}" "${CONTENTS_DIR}/Info.plist"
cp "${SHELL_BIN}" "${MACOS_DIR}/browser-shell"
cp "${ENGINE_HOST_BIN}" "${HELPERS_DIR}/engine-host"
cp "${CDM_HOST_BIN}" "${HELPERS_DIR}/cdm-host"
cp "${SERVO_HOST_BIN}" "${HELPERS_DIR}/servo-host"
chmod 755 "${MACOS_DIR}/browser-shell" "${HELPERS_DIR}/engine-host" "${HELPERS_DIR}/cdm-host" "${HELPERS_DIR}/servo-host"

# 5. Optional relocatable non-system dylib & GStreamer bundling via otool + install_name_tool.
is_non_system_dylib() {
    local dep="$1"
    case "${dep}" in
        /System/*|/usr/lib/*|@executable_path/*|@loader_path/*|@rpath/*)
            return 1
            ;;
        /*.dylib|/*.dylib.*|/*.so|/*.so.*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

bundle_binary_dylibs() {
    local target="$1"
    local rpath_prefix="$2"
    local dep base dest target_base

    while IFS= read -r dep; do
        [[ -z "${dep}" ]] && continue
        if ! is_non_system_dylib "${dep}"; then
            continue
        fi
        if [[ ! -f "${dep}" ]]; then
            echo "warning: referenced dylib not found on disk: ${dep}" >&2
            continue
        fi
        base="$(basename "${dep}")"
        target_base="${base}"
        dest="${FRAMEWORKS_DIR}/${target_base}"
        # Disambiguate Nix GNU libiconv (exports `_libiconv`, used by libidn2/libunistring) from
        # Apple-compat Nix libiconv (exports `_iconv`) so both ABIs coexist cleanly in Frameworks/.
        if [[ "${base}" == "libiconv.2.dylib" && -f "${dest}" ]]; then
            if nm -gU "${dep}" 2>/dev/null | grep -q " _libiconv$" \
                && ! nm -gU "${dest}" 2>/dev/null | grep -q " _libiconv$"; then
                target_base="libiconv-gnu.2.dylib"
                dest="${FRAMEWORKS_DIR}/${target_base}"
            fi
        fi
        if [[ ! -f "${dest}" ]]; then
            cp -L "${dep}" "${dest}"
            chmod 755 "${dest}"
            install_name_tool -id "@rpath/${target_base}" "${dest}"
            # Recursively bundle transitive non-system dependencies of this dylib.
            bundle_binary_dylibs "${dest}" "@loader_path"
        fi
        install_name_tool -change "${dep}" "${rpath_prefix}/${target_base}" "${target}"
    done < <(otool -L "${target}" | tail -n +2 | awk '{print $1}')
}

strip_external_rpaths_and_set_bundle_rpath() {
    local target="$1"
    local new_rpath="$2"
    local rpath
    while IFS= read -r rpath; do
        [[ -z "${rpath}" ]] && continue
        case "${rpath}" in
            /nix/store/*|/opt/homebrew/*|/usr/local/*)
                install_name_tool -delete_rpath "${rpath}" "${target}" 2>/dev/null || true
                ;;
        esac
    done < <(otool -l "${target}" | awk '/cmd LC_RPATH/{f=1} f && /path /{print $2; f=0}')
    install_name_tool -add_rpath "${new_rpath}" "${target}" 2>/dev/null || true
}

if [[ "${BUNDLE_DYLIBS}" -eq 1 ]]; then
    echo "==> Bundling non-system dylibs into Contents/Frameworks/ and sanitizing LC_RPATHs..."
    mkdir -p "${FRAMEWORKS_DIR}"
    bundle_binary_dylibs "${MACOS_DIR}/browser-shell" "@executable_path/../Frameworks"
    bundle_binary_dylibs "${HELPERS_DIR}/engine-host" "@executable_path/../Frameworks"
    bundle_binary_dylibs "${HELPERS_DIR}/cdm-host" "@executable_path/../Frameworks"
    bundle_binary_dylibs "${HELPERS_DIR}/servo-host" "@executable_path/../Frameworks"
    strip_external_rpaths_and_set_bundle_rpath "${MACOS_DIR}/browser-shell" "@executable_path/../Frameworks"
    strip_external_rpaths_and_set_bundle_rpath "${HELPERS_DIR}/engine-host" "@executable_path/../Frameworks"
    strip_external_rpaths_and_set_bundle_rpath "${HELPERS_DIR}/cdm-host" "@executable_path/../Frameworks"
    strip_external_rpaths_and_set_bundle_rpath "${HELPERS_DIR}/servo-host" "@executable_path/../Frameworks"

    GST_SOURCES="${GST_PLUGIN_SYSTEM_PATH_1_0:-}"
    if [[ -z "${GST_SOURCES}" ]] && command -v nix >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/flake.nix" ]]; then
        GST_SOURCES="$(nix develop "${REPO_ROOT}" --command printenv GST_PLUGIN_SYSTEM_PATH_1_0 2>/dev/null || true)"
    fi
    if [[ -z "${GST_SOURCES}" ]] && command -v pkg-config >/dev/null 2>&1; then
        GST_SOURCES="$(pkg-config --variable=pluginsdir gstreamer-1.0 2>/dev/null || true)"
    fi
    if [[ -z "${GST_SOURCES}" ]]; then
        for fallback in /opt/homebrew/lib/gstreamer-1.0 /usr/local/lib/gstreamer-1.0; do
            [[ -d "${fallback}" ]] && GST_SOURCES="${fallback}" && break
        done
    fi

    if [[ -n "${GST_SOURCES}" ]]; then
        echo "==> Bundling GStreamer plugins into Contents/Frameworks/gstreamer/..."
        mkdir -p "${GST_PLUGINS_DIR}"
        SCANNER_SRC="${GST_PLUGIN_SCANNER_1_0:-}"
        IFS=':' read -r -a gst_dirs <<< "${GST_SOURCES}"
        for gdir in "${gst_dirs[@]}"; do
            [[ -d "${gdir}" ]] || continue
            if [[ -z "${SCANNER_SRC}" ]]; then
                cand_scanner="$(cd "${gdir}/../.." 2>/dev/null && pwd)/libexec/gstreamer-1.0/gst-plugin-scanner"
                [[ -x "${cand_scanner}" ]] && SCANNER_SRC="${cand_scanner}"
            fi
            for plugin in "${gdir}"/*.dylib "${gdir}"/*.so; do
                [[ -f "${plugin}" ]] || continue
                pbase="$(basename "${plugin}")"
                pdest="${GST_PLUGINS_DIR}/${pbase}"
                if [[ ! -f "${pdest}" ]]; then
                    cp -L "${plugin}" "${pdest}"
                    chmod 755 "${pdest}"
                    install_name_tool -id "@rpath/${pbase}" "${pdest}"
                    bundle_binary_dylibs "${pdest}" "@loader_path/.."
                    strip_external_rpaths_and_set_bundle_rpath "${pdest}" "@loader_path/.."
                fi
            done
        done
        if [[ -z "${SCANNER_SRC}" ]]; then
            for cand in /opt/homebrew/libexec/gstreamer-1.0/gst-plugin-scanner /usr/local/libexec/gstreamer-1.0/gst-plugin-scanner; do
                [[ -x "${cand}" ]] && SCANNER_SRC="${cand}" && break
            done
        fi
        if [[ -n "${SCANNER_SRC}" && -x "${SCANNER_SRC}" ]]; then
            echo "==> Bundling gst-plugin-scanner into Contents/Helpers/..."
            cp -L "${SCANNER_SRC}" "${HELPERS_DIR}/gst-plugin-scanner"
            chmod 755 "${HELPERS_DIR}/gst-plugin-scanner"
            bundle_binary_dylibs "${HELPERS_DIR}/gst-plugin-scanner" "@executable_path/../Frameworks"
            strip_external_rpaths_and_set_bundle_rpath "${HELPERS_DIR}/gst-plugin-scanner" "@executable_path/../Frameworks"
        fi
        bundled_count="$(find "${GST_PLUGINS_DIR}" -maxdepth 1 -type f \( -name '*.dylib' -o -name '*.so' \) | wc -l | tr -d ' ')"
        echo "  [gstreamer] bundled ${bundled_count} plugins into Contents/Frameworks/gstreamer/"
        missing_codecs=()
        for key in coreelements playback isomp4 matroska vpx opus libav nice x264 videoconvertscale audioconvert audioresample app typefindfunctions autodetect; do
            if ! find "${GST_PLUGINS_DIR}" -maxdepth 1 -name "libgst${key}.*" -print -quit | grep -q .; then
                missing_codecs+=("${key}")
            fi
        done
        if [[ "${#missing_codecs[@]}" -gt 0 ]]; then
            echo "  [gstreamer] note: optional/missing core plugins: ${missing_codecs[*]}" >&2
        fi
    else
        echo "warning: no GStreamer plugin directories found; audio/video codecs will not be bundled." >&2
    fi
else
    echo "==> Checking external non-system dylib dependencies (pass --bundle-dylibs to relocate):"
    for target in "${MACOS_DIR}/browser-shell" "${HELPERS_DIR}/engine-host" "${HELPERS_DIR}/cdm-host" "${HELPERS_DIR}/servo-host"; do
        non_sys="$(otool -L "${target}" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/System/|/usr/lib/|@)' || true)"
        if [[ -n "${non_sys}" ]]; then
            echo "  [note] $(basename "${target}") links non-system dylibs (relocate with --bundle-dylibs before distributing):"
            printf '%s\n' "${non_sys}" | sed 's/^/    - /'
        fi
    done
fi

# 6. Inside-out Code Signing (Hardened Runtime + scoped entitlements).
sign_item() {
    local identity="$1"
    local entitlements="$2"
    local target="$3"
    local -a args=(--force --sign "${identity}")

    if [[ "${SIGN_MODE}" == "dev-id" ]]; then
        args+=(--options runtime --timestamp)
    fi
    if [[ -n "${entitlements}" ]]; then
        args+=(--entitlements "${entitlements}")
    fi
    codesign "${args[@]}" "${target}"
}

if [[ "${SIGN_MODE}" != "none" ]]; then
    RESOLVED_ID="-"
    if [[ "${SIGN_MODE}" == "dev-id" ]]; then
        if ! RESOLVED_ID="$(discover_dev_id)"; then
            echo "error: no 'Developer ID Application' certificate found in keychain." >&2
            echo "hint: set APPLE_SIGN_IDENTITY, pass --identity \"...\", or use --ad-hoc for local testing." >&2
            exit 1
        fi
        echo "==> Signing with Developer ID: ${RESOLVED_ID}"
    else
        echo "==> Signing with ad-hoc identity (-)"
    fi

    # 6a. Sign bundled dylibs and GStreamer plugins first (Contents/Frameworks/** covers gstreamer/).
    if [[ -d "${FRAMEWORKS_DIR}" ]]; then
        while IFS= read -r -d '' dylib; do
            sign_item "${RESOLVED_ID}" "" "${dylib}"
        done < <(find "${FRAMEWORKS_DIR}" -type f \( -name '*.dylib' -o -name '*.dylib.*' -o -name '*.so' -o -name '*.so.*' \) -print0)
    fi

    # 6b. Sign inner helpers with role-scoped entitlements.
    if [[ -x "${HELPERS_DIR}/gst-plugin-scanner" ]]; then
        sign_item "${RESOLVED_ID}" "${SHELL_ENTITLEMENTS}" "${HELPERS_DIR}/gst-plugin-scanner"
    fi
    sign_item "${RESOLVED_ID}" "${SHELL_ENTITLEMENTS}" "${HELPERS_DIR}/engine-host"
    sign_item "${RESOLVED_ID}" "${SHELL_ENTITLEMENTS}" "${HELPERS_DIR}/cdm-host"
    sign_item "${RESOLVED_ID}" "${ACTIVE_SERVO_ENTITLEMENTS}" "${HELPERS_DIR}/servo-host"

    # 6c. Sign main shell binary & outer .app bundle (NO JIT entitlements).
    sign_item "${RESOLVED_ID}" "${SHELL_ENTITLEMENTS}" "${MACOS_DIR}/browser-shell"
    sign_item "${RESOLVED_ID}" "${SHELL_ENTITLEMENTS}" "${APP_BUNDLE}"

    echo "==> Verifying signature (codesign --verify --deep --strict)..."
    codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

    if [[ "${SIGN_MODE}" == "dev-id" ]]; then
        spctl --assess --type execute --verbose "${APP_BUNDLE}" || \
            echo "note: spctl reported unnotarized bundle (expected until --notarize is run)."
    fi
fi

# 7. Optional Apple Notarization + Stapling.
if [[ "${DO_NOTARIZE}" -eq 1 ]]; then
    echo "==> Packaging zip for Apple Notary Service..."
    NOTARY_TMPDIR="$(mktemp -d -t damascus-notary)"
    trap 'rm -rf "${NOTARY_TMPDIR}"' EXIT
    NOTARY_ZIP="${NOTARY_TMPDIR}/Damascus.zip"
    ditto -c -k --keepParent "${APP_BUNDLE}" "${NOTARY_ZIP}"

    echo "==> Submitting to Apple Notary Service (keychain profile: ${KEYCHAIN_PROFILE})..."
    xcrun notarytool submit "${NOTARY_ZIP}" \
        --keychain-profile "${KEYCHAIN_PROFILE}" \
        --wait

    echo "==> Stapling notarization ticket..."
    xcrun stapler staple "${APP_BUNDLE}"
    xcrun stapler validate "${APP_BUNDLE}"
    spctl --assess --type execute --verbose "${APP_BUNDLE}"
fi

# 8. Optional DMG packaging.
if [[ "${DO_DMG}" -eq 1 ]]; then
    DMG_PATH="${OUTPUT_DIR}/Damascus.dmg"
    echo "==> Creating ${DMG_PATH}..."
    rm -f "${DMG_PATH}"
    hdiutil create -volname "Damascus" -srcfolder "${APP_BUNDLE}" -ov -format UDZO "${DMG_PATH}"
    if [[ "${SIGN_MODE}" == "dev-id" ]]; then
        codesign --force --sign "${RESOLVED_ID}" --timestamp "${DMG_PATH}"
        codesign --verify --verbose=2 "${DMG_PATH}"
    fi
fi

echo "==> Done: ${APP_BUNDLE}"
