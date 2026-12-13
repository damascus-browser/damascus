# ADR 0003: Direct KeePassXC Vault Integration & Native Cross-Platform Passkeys

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Local audit of the user's active Firefox Developer Edition and Zen profiles showed that 7–8 of 10 active extensions can be cleanly replaced by built-in Rust features, leaving **1Password** as the single biggest pressure to build a complex MV2/MV3 WebExtensions runtime.

Deep verification revealed hard proprietary walls around both Apple Passwords and 1Password in a Servo-first browser:
- **Apple Passwords:** `ASAuthorizationPasswordProvider` only serves first-party Associated Domains (not arbitrary websites); `PasswordManagerBrowserExtensionHelper.app` enforces a hardcoded Apple bundle-ID/signature allowlist (breaking Zen and Orion); and `ASAuthorizationWebBrowserPlatformPublicKeyCredentialProvider` covers **Passkeys only** behind Apple's restricted entitlement `com.apple.developer.web-browser.public-key-credential` (requiring manual Apple approval).
- **1Password:** Running the official MV2 Firefox extension (`{d634138d-c276-4fc8-924b-40a0ea21d284}`) in Servo requires 4–9 months of WebExtensions runtime work plus perpetual maintenance against closed-source updates and macOS Developer ID / Linux `/etc/1password/custom_allowed_browsers` gates. Falling back to `op` CLI v2 hits per-process Touch ID/Polkit popup storms, strict 10-minute timeouts, and a documented 1Password desktop IPC sleep/wake hang bug.

By pivoting to **open-source password vaults**, the browser can integrate directly in pure Rust with zero browser extensions and full cross-platform Passkeys.

## Decision

1. **Drop proprietary 1Password integration and WebExtensions credential shims.**
2. **Define a pluggable Rust `CredentialProvider` trait** (`credential-keepassxc`) decoupling autofill and WebAuthn from any specific vault backend:
   - Native isolated-world Servo form detector locates `<input autocomplete="username|current-password|new-password|one-time-code">` fields and sends bounding rects to the GPUI shell, which renders an **unspoofable native chrome autofill/TOTP/save popover**.
3. **Lock KeePassXC Desktop as the v1 Primary Backend:**
   - Speak the open **`keepassxc-browser` protocol directly over the local Unix domain socket** (`$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer` on Linux; `$TMPDIR/org.keepassxc.KeePassXC.BrowserServer` on macOS) encrypted with **NaCl `crypto_box` (`curve25519xsalsa20poly1305`)**—no `keepassxc-proxy` subprocess required.
   - Supports logins (`get-logins`, `set-login`), TOTP (`get-totp`), and full native **Passkeys (`passkeys-register`, `passkeys-get` in KeePassXC 2.7.7+)** identically on macOS and Linux.
4. **Ship Native Cross-Platform WebAuthn (`WebAuthnRouter`) Without Apple Restricted Entitlements:**
   - Wire Servo's `navigator.credentials.create()` / `get()` into **`passkey-rs`** (`passkey-client` + `passkey-authenticator`, **MIT/Apache-2.0 pure Rust**, WebAuthn Level 3 + CTAP2) for software Passkeys delegated to the active `CredentialProvider` and gated by OS biometrics (`LAContext` Touch ID on macOS; Polkit/`fprintd` on Linux).
   - Mount Mozilla's **`authenticator-rs`** (Rust CTAP1/CTAP2 USB HID) in parallel inside `WebAuthnRouter` for hardware FIDO2 security keys (e.g., YubiKey) on macOS and Linux.
5. **Preserve Clean Pluggable Slots for Secondary Open-Source Vaults:**
   - **Direct KDBX4 (`.kdbx`) in pure Rust (v1.5 companion):** `keepass` / `kdbx-core` (Argon2id + ChaCha20) + `totp-rs` + `passkey-rs` using the open **`KPEX_PASSKEY_*`** custom-field standard (100% file-compatible with KeePassXC, Strongbox, KeePassium, and KeePassDX; zero external daemon required).
   - **Bitwarden / Vaultwarden (v2):** Native Rust client over open `/api/sync` + OAuth2 (`openwarden` / `rbw`-style in-memory agent) + `login.fido2Credentials` Passkeys for real-time self-hosted/cloud multi-device sync.
   - **Unix `pass` / `passage` (optional bonus):** ~200 LoC `age`/`gpg` reader for power users (passwords + `otpauth://`, no Passkeys).
6. **Document 1Password Migration:** Both KeePassXC (2.7.7+) and Bitwarden/Vaultwarden natively import 1Password `.1pux` exports (import locally, securely shred the plaintext `.1pux`, and verify/re-enroll existing passkeys).

## Consequences

- **Positive:**
  - Completely eliminates the need for a Firefox/Chrome WebExtensions runtime in the browser.
  - Delivers first-class passwords, TOTP, software Passkeys, AND USB hardware security keys identically across **macOS and Linux** with zero vendor allowlists or Apple restricted entitlements.
  - Secrets stay strictly inside `CredentialProvider` (also enabling "trusted credential fill" for AI agents where raw passwords never enter LLM context).
- **Negative / Risks:**
  - Users migrating from 1Password must move vaults to KeePassXC (or Bitwarden/Vaultwarden in v2) and manage `.kdbx` sync (Syncthing, iCloud Drive, Nextcloud) for mobile clients (Strongbox/KeePassium/KeePassDX).
  - Linux Flatpak packaging restricts direct access to `$XDG_RUNTIME_DIR` KeePassXC sockets unless explicitly exposed; native packages and Nix remain the primary Linux distribution path.
  - Direct KDBX4 (v1.5) requires careful atomic file-watching and entry-level merge handling if a `.kdbx` file is edited concurrently on mobile and desktop.

## Alternatives Considered

- **1Password Firefox MV2 WebExtension Bridge in Servo:** Rejected (4–9 months build + perpetual closed-source break-fix tax + binary signing allowlists).
- **1Password `op` CLI v2 Biometric Bridge:** Rejected after Round 2 verification exposed per-process Touch ID popup storms, 10-minute session expiry friction, and sleep/wake IPC hangs.
- **Proton Pass (`proton-pass-common` / `pass-cli`):** Rejected — no public third-party sync/auth REST API (closed SRP/CAPTCHA wall); wrapping `pass-cli` recreates `op` CLI friction and lacks Passkey signing.
- **Apple Passwords (`AuthenticationServices`):** Rejected as primary because Apple provides no public API for arbitrary-website password autofill outside `WKWebView`/Safari.
