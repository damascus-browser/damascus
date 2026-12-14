# Damascus DRM & Isolated Content Decryption Module (`cdm-host`) Architecture

**Status:** Implemented (`Pass 8B` — `crates/cdm-host`)  
**License:** `AGPL-3.0-only` (Damascus source & binaries strictly separated from any proprietary third-party CDM binary)  
**Bundle Identifier:** `org.damascus-browser.Damascus`

---

## 1. Threat Model & Design Principles

Digital Rights Management (DRM) modules such as Google Widevine L3 are closed-source native binaries that parse untrusted media metadata and cryptographic payloads. Running a CDM inside the browser shell or renderer process would weaken Damascus's privacy, sandboxing, and `AGPL-3.0-only` copyleft guarantees.

Damascus adopts the **Firefox Gecko Media Plugin (GMP)** process-isolation model via a dedicated, first-party helper crate and binary (`crates/cdm-host`):

1. **Zero Network Access Inside `cdm-host`:** The CDM process **never** opens TCP/UDP sockets or performs DNS lookups. Every W3C EME license HTTP/HTTPS exchange executes strictly inside page JavaScript through Damascus's `PrivacyBroker` (which enforces tracker blocking, per-container cookies, and TLS isolation).
2. **Zero Filesystem Write Access:** `cdm-host` activates OS-level sandboxing (`Seatbelt` on macOS, `Landlock` on Linux) via `browser_ipc::sandbox::apply_renderer_sandbox` with `container_dir = None`, `proxy_port = None`, and `devtools_port = None`.
3. **Fail-Closed Binary Loading & Path Hygiene:** Before `dlopen`ing an opt-in Widevine binary (`libwidevinecdm.dylib` / `libwidevinecdm.so`), `cdm-host` verifies that the path is absolute, matches the expected platform basename, is a regular file (never a symlink), and neither the binary nor its parent directory is world-writable (`mode & 0o002 == 0`). If no Widevine binary is installed, all probes fail closed with `CdmError::ModuleNotInstalled`.
4. **Memory-Wiped Key Material:** All ClearKey AES-128 content keys are wrapped in `ClearKeyMaterial` (`#[derive(Zeroize, ZeroizeOnDrop)]`) with redacted `Debug` formatting and are immediately wiped when sessions close or the process exits.
5. **Clean `AGPL-3.0-only` Legal Boundary:** Damascus never embeds, links, or redistributes proprietary Widevine binaries. `crates/cdm-host` declares only clean-room C ABI structs/vtables matching Chromium's public `CDM_10/11` interface (`widevine_abi.rs`) and communicates exclusively over a `0600` Unix domain socket.

---

## 2. Process & Sandbox Boundary

```mermaid
flowchart LR
    subgraph Shell["Damascus Browser Shell (GPUI)"]
        UX["Reactive DRM Opt-In Sheet<br/>(Firefox-style, off by default)"]
    end

    subgraph Renderer["Renderer Process (servo-host / Sandbox)"]
        JS["Page JS (W3C EME API)<br/>requestMediaKeySystemAccess / MediaKeys"]
        GSt["GStreamer Media Pipeline<br/>Demux -> Decrypt -> Decode"]
    end

    subgraph Broker["PrivacyBroker (HTTPS Only)"]
        Net["License Server HTTPS<br/>(Cookies, TLS, Tracker Guard)"]
    end

    subgraph CDM["Isolated cdm-host Process (Zero-Network Sandbox)"]
        IPC["0600 Unix Socket<br/>CDM1 Length-Prefixed Framing (<=16 MiB)"]
        CK["Built-In W3C ClearKey<br/>org.w3.clearkey (AES-128-CTR CENC)"]
        WV["Opt-In Widevine L3 Loader<br/>com.widevine.alpha (CDM_10/11 ABI)"]
    end

    UX -. "User consent & on-demand install" .-> Shell
    JS -- "License Challenge / Response<br/>(HTTPS via fetch/XHR)" --> Net
    JS -- "CreateSession / UpdateSession / CloseSession" --> IPC
    GSt -- "DecryptSample (key_id, IV, subsamples, ciphertext)" --> IPC
    IPC --> CK
    IPC --> WV
```

### Two-Phase Startup Sequence (`crates/cdm-host/src/main.rs`)

1. **Phase 1 (Pre-Sandbox Bootstrap):**
   - Parse `--socket <path>` and optional `--widevine-path <path>`.
   - Probe configured CDM search paths (failing closed with `MODULE_NOT_INSTALLED` if Widevine is absent).
   - Bind the Unix domain socket and immediately enforce `chmod 0600` so only the owning UID can connect.
2. **Phase 2 (Irreversible Zero-Network OS Sandbox):**
   - Call `cdm_host::apply_cdm_sandbox(widevine_path)`, which constructs `SandboxConfig { container_dir: None, proxy_port: None, devtools_port: None, extra_read_paths: [optional_widevine_path] }` and invokes `browser_ipc::sandbox::apply_renderer_sandbox`.
   - On **macOS**, Seatbelt (`(version 1) (deny default)`) blocks `/etc/passwd`, `$HOME` reads/writes, `/tmp` writes, and all inbound/outbound network sockets (`1.1.1.1:443` fails with `EPERM`).
   - On **Linux**, `PR_SET_NO_NEW_PRIVS` + Landlock deny-default ruleset restricts filesystem access to read-only system/binary paths and permits zero TCP ports.
   - Enter the `CDM1` framed IPC loop (`MAX_IPC_FRAME_BYTES = 16 MiB`).

---

## 3. ClearKey (`org.w3.clearkey`) vs Widevine L3 (`com.widevine.alpha`) Flow

```mermaid
sequenceDiagram
    participant Media as HTMLMediaElement / GStreamer
    participant Page as Page JS (EME)
    participant Broker as PrivacyBroker (HTTPS)
    participant Host as Isolated cdm-host (Zero-Network)

    Media->>Page: encrypted event (initDataType, initData)
    Page->>Host: IPC CreateSession(key_system, session_type, init_data)
    alt org.w3.clearkey (Built-in Rust)
        Host->>Host: Parse cenc PSSH / keyids JSON / 16B webm KID
        Host-->>Page: SessionCreated(session_id, W3C JSON license request)
    else com.widevine.alpha (Opt-in CDM_10/11)
        Host->>Host: Verify path safety + dlopen libwidevinecdm + CDM_10/11
        Host-->>Page: SessionCreated(session_id, Widevine challenge) or MODULE_NOT_INSTALLED
    end
    Page->>Broker: fetch(licenseUrl, { method: "POST", body: challenge })
    Broker-->>Page: License response (ClearKey JWK Set or Widevine license)
    Page->>Host: IPC UpdateSession(session_id, license_response)
    Host->>Host: Validate JWK/license & store Zeroize-protected keys
    Host-->>Page: SessionUpdated(key_statuses = ["usable"])
    loop Per Encrypted Sample
        Media->>Host: IPC DecryptSample(session_id, key_id, iv, ciphertext, subsamples)
        Host->>Host: AES-128-CTR CENC (or CDM_10/11 Decrypt)
        Host-->>Media: SampleDecrypted(plaintext)
    end
    Page->>Host: IPC CloseSession(session_id)
    Host->>Host: Drop & Zeroize session key table
    Host-->>Page: SessionClosed
```

### Supported Key Systems & Capabilities

| Key System | Implementation | License | Network Access | Decryption Schemes | Installed by Default? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `org.w3.clearkey` | First-party pure-Rust (`aes` 0.8 + `zeroize`) | `AGPL-3.0-only` | None (JS handles HTTP) | ISO/IEC 23001-7 `cenc` (AES-128-CTR, 8-byte & 16-byte IV, full-sample & subsamples) | **Yes** |
| `com.widevine.alpha` | Chromium `CDM_10`/`CDM_11` dynamic loader (`libloading`) | Proprietary binary fetched only on user opt-in | None (JS handles HTTP) | `cenc`, `cbcs` (via Widevine L3) | **No** (fails closed with `MODULE_NOT_INSTALLED`) |

### `CDM1` Framed IPC Protocol (`crates/cdm-host/src/ipc.rs`)

Every IPC frame uses an 8-byte binary prefix (`b"CDM1"` + big-endian `u32` payload length, max `16 MiB`) followed by UTF-8 JSON for one of six typed operations:

- `query_capabilities` → `capabilities` (key system availability, interface versions, `sandbox_enforced`, `network_isolated: true`)
- `create_session` → `session_created` (`session_id`, `license_request_b64`, `key_ids_hex`)
- `update_session` → `session_updated` (`key_statuses`)
- `decrypt_sample` → `sample_decrypted` (`plaintext_b64`)
- `close_session` → `session_closed` (wipes key material immediately)
- `shutdown` → `shutdown_ack` (wipes all sessions and exits cleanly)

---

## 4. Firefox-Style Reactive *"Play DRM-Controlled Content"* UX Contract

Damascus follows Mozilla Firefox's privacy-first DRM consent model and **never** displays proactive domain-list nag banners (e.g., no automatic Safari/FairPlay prompts when simply loading `nbc.com` or `youtube.com`):

1. **Off by Default (`enable_drm_cdm = false`):** Clean installations ship with zero proprietary CDM binaries. Only open-standard W3C ClearKey (`org.w3.clearkey`) is active out of the box.
2. **Strictly Reactive Prompt:** The shell surfaces a quiet, dismissible info bar — *"This page requires DRM-controlled playback. Enable Widevine CDM?"* — **only** when a page explicitly calls `navigator.requestMediaKeySystemAccess("com.widevine.alpha", ...)` (or dispatches an unplayable encrypted-media error) and `cdm-host` returns `MODULE_NOT_INSTALLED`.
3. **Explicit User Consent & Per-Origin Control:**
   - Global setting: **Settings → Privacy & Security → Play DRM-controlled content** (categorized as human-only — AI Co-Pilot Mode 1 cannot toggle DRM on without direct human action).
   - Per-origin permission gate: sites requesting persistent identifiers or `com.widevine.alpha` require visible user consent and are isolated per browser container (`ContainerId`).
4. **On-Demand User-Space Installation:** Enabling Widevine downloads the platform CDM binary into the user's private `0700` data directory:
   - **macOS:** `~/Library/Application Support/Damascus/CDM/WidevineCdm/libwidevinecdm.dylib`
   - **Linux:** `$XDG_DATA_HOME/damascus/cdm/widevine/libwidevinecdm.so`
   - Damascus **never** silently scrapes or imports Widevine binaries from Chrome, Firefox, or Brave profiles.
5. **Safe Mode (`--safe-mode`):** Launching Damascus in Safe Mode disables third-party CDM loading while keeping ClearKey diagnostic testing available.

---

## 5. Google Widevine CWIP & VMP Host-Signing Onboarding (`org.damascus-browser.Damascus`)

While `crates/cdm-host` already implements the Chromium `CDM_10/11` ABI and `VerifyCdmHost_0` signature hook, major commercial streaming services (Netflix, Disney+, Max, Peacock, Spotify Web) require **Widevine VMP (Verified Media Path)** attestation so the Widevine CDM can cryptographically verify the hosting browser binaries before issuing content keys.

### Step-by-Step Onboarding Checklist

1. **Apply for a Google Widevine CWIP / Browser License Agreement:**
   - Register the legal entity publishing Damascus (`org.damascus-browser.Damascus`) with Google Widevine (`https://www.widevine.com/contact` / CWIP portal).
   - Request a **Desktop Browser L3 (Software CDM) License** covering macOS (`arm64`/`x86_64`) and Linux (`x86_64`/`aarch64`).
   - Confirm distribution model: user-initiated on-demand download from Google's CDN (or licensed mirror) into user-space `Application Support` / `$XDG_DATA_HOME`, keeping the Damascus repository 100% `AGPL-3.0-only`.
2. **Acquire VMP Signing Keys & Generate `.sig` Sidecar Files:**
   - Obtain the Widevine-issued VMP signing certificate and private key (stored exclusively in hardware HSM / CI KMS — **never** in git or developer workstations).
   - During release packaging, generate `.sig` files (Chromium `signature_generator` format) for:
     - `Damascus.app/Contents/MacOS/Damascus` (`browser-shell`)
     - `Damascus.app/Contents/Helpers/cdm-host`
     - `Damascus.app/Contents/Helpers/servo-host`
     - `libwidevinecdm.dylib` / `libwidevinecdm.so` (signed by Google)
   - On macOS, sign all Mach-O binaries with Apple Developer ID + Hardened Runtime (`codesign --options runtime --timestamp`) **before** computing VMP `.sig` hashes, then notarize the `.app` bundle via `xcrun notarytool`.
3. **Wire `VerifyCdmHost_0` in `cdm-host`:**
   - Open read-only file descriptors (`O_RDONLY | O_CLOEXEC`) to the signed host binaries and their corresponding `.sig` files during Phase 1 pre-sandbox startup.
   - Populate `CdmHostFile { file_path, file, sig_file }` descriptors and invoke the Widevine binary's exported `VerifyCdmHost_0` symbol **before** `InitializeCdmModule_4()`.
   - Fail closed if `VerifyCdmHost_0` returns `false` or any `.sig` file is missing/tampered.
4. **Widevine Compliance & Robustness Verification:**
   - Run Widevine's Shaka Player / EME Conformance test suite (`cenc`, `cbcs`, key rotation, multi-key, license renewal, persistent-license rejection in ephemeral containers).
   - Verify `cdm-host --sandbox-self-test` passes on every release artifact (`passwd_blocked = true`, `ssh_blocked = true`, `direct_network_blocked = true`).

---

## 6. Verification Commands

```bash
# Unit & integration tests (ClearKey NIST AES-128-CTR KAT, JWK validation, Widevine fail-closed, 0600 IPC, sandbox self-test)
nix develop --command cargo test -p cdm-host --offline

# Zero-warning Clippy verification
nix develop --command cargo clippy -p cdm-host --all-targets --offline -- -D warnings

# Direct CLI capability & sandbox probes
nix develop --command cargo run -p cdm-host --offline -- --probe-capabilities
nix develop --command cargo run -p cdm-host --offline -- --sandbox-self-test

# License & attribution gate (12/12 first-party AGPL-3.0-only crates)
python3 scripts/check_licenses.py
```
