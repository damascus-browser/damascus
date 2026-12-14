//! OS-level renderer sandbox enforcement and negative/positive self-test probes.
//!
//! Renderer processes (`engine-host`, `servo-host`) follow a strict two-phase startup:
//! 1. **Phase 1 (Pre-Sandbox Bootstrap)**: Connect `EngineControlChannel`, frame transport
//!    (`MachSurfaceSender` on macOS), and `PrivacyBrokerClient` (plus optional container dir /
//!    graphics / GStreamer init).
//! 2. **Phase 2 (Fail-Closed Sandbox Activation)**: Call [`apply_renderer_sandbox`]:
//!    - On **macOS**, compiles and activates a `(version 1) (deny default)` Seatbelt SBPL policy
//!      via `sandbox_init`.
//!    - On **Linux**, activates `PR_SET_NO_NEW_PRIVS` and a deny-default Landlock LSM ruleset
//!      (ABI v1+ filesystem allowlist, plus ABI v4+ TCP bind/connect port restriction) via raw
//!      `libc::syscall` with zero extra crate dependencies.
//!
//! On unsupported platforms, [`apply_renderer_sandbox`] fails closed.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Configuration parameters applied when activating a renderer process sandbox.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Optional per-container profile directory granted read/write access when non-ephemeral.
    pub container_dir: Option<PathBuf>,
    /// Optional loopback `PrivacyBrokerProxy` port (`127.0.0.1:<port>`) permitted for outbound TCP.
    pub proxy_port: Option<u16>,
    /// Optional loopback DevTools RDP server port (`localhost:<port>`) permitted for inbound TCP.
    #[serde(default)]
    pub devtools_port: Option<u16>,
    /// Additional read-only directories (e.g., app bundle `Helpers`/`Resources` or Nix store paths).
    pub extra_read_paths: Vec<PathBuf>,
}

/// Outcome of negative/positive sandbox self-tests (`--sandbox-self-test`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxAuditResult {
    pub enforced: bool,
    pub passwd_blocked: bool,
    pub ssh_blocked: bool,
    pub direct_network_blocked: bool,
    pub detail: String,
}

/// Additional hardening options layered on top of [`SandboxConfig`].
///
/// Kept as a companion struct (instead of new `SandboxConfig` fields) so every existing
/// `SandboxConfig { .. }` struct literal across `engine-host`, `servo-host`, and `cdm-host`
/// stays source-compatible; callers opt in through [`apply_renderer_sandbox_with_options`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxOptions {
    /// Deny **all** network sockets: no TCP/UDP bind, connect, listen, or send — not even to the
    /// loopback `PrivacyBrokerProxy`, DevTools, or localhost UDP. The renderer must reach the
    /// broker exclusively through IPC handles connected **before** activation (the
    /// [`crate::net_ipc`] Unix socket, Mach ports, `ipc-channel`).
    ///
    /// - **macOS:** the Seatbelt profile omits every `network-*` allow rule and appends an explicit
    ///   `(deny network*)`.
    /// - **Linux:** Landlock (ABI v4+) handles TCP bind/connect with zero port rules, and a
    ///   seccomp-bpf filter makes `socket(AF_INET | AF_INET6, ..)` fail with `EACCES` (covering
    ///   UDP/QUIC and kernels older than Landlock ABI v4).
    ///
    /// Activation fails closed if `proxy_port` or `devtools_port` is also set.
    #[serde(default)]
    pub zero_network_sockets: bool,
}

impl SandboxOptions {
    /// Returns options enforcing zero TCP/UDP socket capabilities in the renderer process.
    #[must_use]
    pub const fn zero_network() -> Self {
        Self {
            zero_network_sockets: true,
        }
    }
}

/// Results of [`run_zero_network_probes`] executed inside a sandboxed process.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroNetworkAudit {
    /// Outbound TCP to a live loopback listener was denied with `EPERM`/`EACCES`.
    pub tcp_loopback_blocked: bool,
    /// Outbound TCP to a public address (`1.1.1.1:443`) was denied with `EPERM`/`EACCES`.
    pub tcp_external_blocked: bool,
    /// Binding a TCP listener on loopback was denied.
    pub tcp_listen_blocked: bool,
    /// Creating/binding/sending on a UDP socket was denied.
    pub udp_blocked: bool,
    pub detail: String,
}

impl ZeroNetworkAudit {
    /// `true` when every network probe was denied by the OS sandbox.
    #[must_use]
    pub fn all_blocked(&self) -> bool {
        self.tcp_loopback_blocked
            && self.tcp_external_blocked
            && self.tcp_listen_blocked
            && self.udp_blocked
    }
}

/// Classic BPF instruction (`struct sock_filter`) for Linux `seccomp(SECCOMP_SET_MODE_FILTER)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompBpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Linux `AUDIT_ARCH_X86_64` constant (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
/// Linux `AUDIT_ARCH_AARCH64` constant (`EM_AARCH64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
pub const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
/// x86_64 x32 ABI syscall bit (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Builds a strict seccomp-bpf filter for Linux `zero_network_sockets` confinement:
/// 1. Verifies `seccomp_data.arch == expected_arch` (rejects i386 `int 0x80` / foreign ABIs).
/// 2. When `reject_x32_bit` is `true`, rejects x32 ABI syscalls (`nr & X32_SYSCALL_BIT != 0`).
/// 3. Intercepts `SYS_socket` and enforces a strict `AF_UNIX` allowlist (checking both 32-bit
///    halves of `args[0]` endian-safely, denying `AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_VSOCK`,
///    `AF_ALG`, etc. with `EACCES`).
#[must_use]
pub fn build_zero_network_seccomp_bpf(
    expected_arch: u32,
    reject_x32_bit: bool,
    sys_socket: u32,
    af_unix: u32,
    eacces: u32,
    little_endian: bool,
) -> Vec<SeccompBpfInsn> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const OFFSET_NR: u32 = 0;
    const OFFSET_ARCH: u32 = 4;
    let (arg0_lo_offset, arg0_hi_offset) = if little_endian { (16, 20) } else { (20, 16) };
    let deny_eacces = SECCOMP_RET_ERRNO | (eacces & 0x0000_ffff);
    let x32_mask = if reject_x32_bit { X32_SYSCALL_BIT } else { 0 };

    vec![
        // 0: load seccomp_data.arch
        SeccompBpfInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARCH,
        },
        // 1: if arch == expected_arch -> 2; else -> 9 (DENY)
        SeccompBpfInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 7,
            k: expected_arch,
        },
        // 2: load seccomp_data.nr
        SeccompBpfInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_NR,
        },
        // 3: if (nr & x32_mask) != 0 -> 9 (DENY); else -> 4
        SeccompBpfInsn {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 5,
            jf: 0,
            k: x32_mask,
        },
        // 4: if nr == SYS_socket -> 5; else -> 10 (ALLOW)
        SeccompBpfInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: sys_socket,
        },
        // 5: load upper 32 bits of args[0] (socket domain)
        SeccompBpfInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: arg0_hi_offset,
        },
        // 6: if upper32 == 0 -> 7; else -> 9 (DENY)
        SeccompBpfInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 2,
            k: 0,
        },
        // 7: load lower 32 bits of args[0] (socket domain)
        SeccompBpfInsn {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: arg0_lo_offset,
        },
        // 8: if domain == AF_UNIX -> 10 (ALLOW); else -> 9 (DENY)
        SeccompBpfInsn {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: af_unix,
        },
        // 9: DENY with EACCES
        SeccompBpfInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: deny_eacces,
        },
        // 10: ALLOW
        SeccompBpfInsn {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]
}

fn validate_sandbox_options(config: &SandboxConfig, options: &SandboxOptions) -> Result<()> {
    if options.zero_network_sockets {
        if config.proxy_port.is_some() {
            anyhow::bail!(
                "SandboxOptions.zero_network_sockets forbids SandboxConfig.proxy_port; route traffic through net_ipc instead"
            );
        }
        if config.devtools_port.is_some() {
            anyhow::bail!("SandboxOptions.zero_network_sockets forbids SandboxConfig.devtools_port");
        }
    }
    Ok(())
}

fn is_os_permission_denied(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::PermissionDenied)
        || err
            .raw_os_error()
            .is_some_and(|code| code == libc_eperm() || code == libc_eacces())
}

#[cfg(unix)]
fn libc_eperm() -> i32 {
    libc::EPERM
}
#[cfg(unix)]
fn libc_eacces() -> i32 {
    libc::EACCES
}
#[cfg(not(unix))]
fn libc_eperm() -> i32 {
    1
}
#[cfg(not(unix))]
fn libc_eacces() -> i32 {
    13
}

/// Runs std-only negative network probes in the **current** (already sandboxed) process.
///
/// `loopback_listener_port` should be a TCP listener bound **before** sandbox activation so a
/// successful connect proves the loopback path is open (rather than merely refused).
#[must_use]
pub fn run_zero_network_probes(loopback_listener_port: Option<u16>) -> ZeroNetworkAudit {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::time::Duration;

    let mut details = Vec::new();
    let mut probe_connect = |label: &str, addr: SocketAddr| -> bool {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
            Ok(_) => {
                details.push(format!("FAIL: {label} {addr} connected"));
                false
            }
            Err(err) if is_os_permission_denied(&err) => {
                details.push(format!("PASS: {label} {addr} denied ({err})"));
                true
            }
            Err(err) => {
                details.push(format!("FAIL: {label} {addr} not denied by sandbox ({err})"));
                false
            }
        }
    };

    let tcp_loopback_blocked = match loopback_listener_port {
        Some(port) => probe_connect(
            "tcp-loopback",
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        ),
        None => probe_connect("tcp-loopback", SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
    };
    let tcp_external_blocked =
        probe_connect("tcp-external", SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)));

    let tcp_listen_blocked = match TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) {
        Ok(listener) => {
            details.push(format!(
                "FAIL: tcp-listen bound {:?}",
                listener.local_addr().ok()
            ));
            false
        }
        Err(err) if is_os_permission_denied(&err) => {
            details.push(format!("PASS: tcp-listen denied ({err})"));
            true
        }
        Err(err) => {
            details.push(format!("FAIL: tcp-listen not denied by sandbox ({err})"));
            false
        }
    };

    let udp_blocked = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
        Ok(sock) => match sock.send_to(b"probe", (Ipv4Addr::LOCALHOST, 9)) {
            Ok(_) => {
                details.push("FAIL: udp bind+send allowed".to_owned());
                false
            }
            Err(err) if is_os_permission_denied(&err) => {
                details.push(format!("PASS: udp send denied ({err})"));
                true
            }
            Err(err) => {
                details.push(format!("FAIL: udp send not denied by sandbox ({err})"));
                false
            }
        },
        Err(err) if is_os_permission_denied(&err) => {
            details.push(format!("PASS: udp socket/bind denied ({err})"));
            true
        }
        Err(err) => {
            details.push(format!("FAIL: udp bind not denied by sandbox ({err})"));
            false
        }
    };

    ZeroNetworkAudit {
        tcp_loopback_blocked,
        tcp_external_blocked,
        tcp_listen_blocked,
        udp_blocked,
        detail: details.join("; "),
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{SandboxAuditResult, SandboxConfig, SandboxOptions, validate_sandbox_options};
    use crate::mach_surface::{MachSurfaceReceiver, MachSurfaceSender, PIXEL_FORMAT_32BGRA, SharedIosurface};
    use anyhow::{Context, Result, anyhow, bail};
    use browser_core::{CompositingPath, RenderedFrameMeta, RgbaColor, TabId};
    use std::collections::BTreeSet;
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::fs::{self, File, OpenOptions};
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
    use std::path::{Component, Path, PathBuf};
    use std::ptr;
    use std::time::Duration;

    unsafe extern "C" {
        fn sandbox_init(
            profile: *const c_char,
            flags: u64,
            errorbuf: *mut *mut c_char,
        ) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    /// Rejects any path characters that could escape or inject SBPL S-expressions.
    pub(super) fn validate_sbpl_path_str(raw: &str) -> Result<()> {
        if raw.is_empty() {
            bail!("SBPL path cannot be empty");
        }
        if raw.chars().any(|c| matches!(c, '\\' | '"' | '(' | ')' | '\n' | '\r' | '\0')) {
            bail!("SBPL path contains forbidden character: {raw:?}");
        }
        Ok(())
    }

    /// Canonicalizes existing prefix of `path` (resolving `/var` -> `/private/var`,
    /// `/tmp` -> `/private/tmp`, etc.) while preserving non-existent trailing segments.
    fn canonicalize_for_sbpl(path: &Path) -> Result<String> {
        let raw = path
            .to_str()
            .ok_or_else(|| anyhow!("non-UTF-8 path cannot be used in SBPL: {}", path.display()))?;
        validate_sbpl_path_str(raw)?;

        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .context("failed to read current_dir for relative SBPL path")?
                .join(path)
        };

        let mut existing = abs.as_path();
        let mut suffix: Vec<std::ffi::OsString> = Vec::new();
        while !existing.exists() {
            let Some(file_name) = existing.file_name() else {
                break;
            };
            suffix.push(file_name.to_os_string());
            let Some(parent) = existing.parent() else {
                break;
            };
            existing = parent;
        }

        let mut resolved = if existing.exists() {
            fs::canonicalize(existing).with_context(|| {
                format!("failed to canonicalize SBPL path ancestor '{}'", existing.display())
            })?
        } else {
            existing.to_path_buf()
        };

        for part in suffix.into_iter().rev() {
            if part == "." {
                continue;
            }
            if part == ".." {
                resolved.pop();
                continue;
            }
            resolved.push(part);
        }

        // Normalize `.` / `..` components if `existing` didn't exist.
        let mut clean = PathBuf::new();
        for comp in resolved.components() {
            match comp {
                Component::RootDir | Component::Prefix(_) => clean.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    clean.pop();
                }
                Component::Normal(seg) => clean.push(seg),
            }
        }

        let out = clean
            .to_str()
            .ok_or_else(|| anyhow!("canonicalized SBPL path is not valid UTF-8"))?
            .to_owned();
        validate_sbpl_path_str(&out)?;
        if !out.starts_with('/') {
            bail!("canonicalized SBPL path must be absolute: {out:?}");
        }
        Ok(out)
    }

    fn darwin_user_cache_dir() -> Option<PathBuf> {
        if let Some(val) = std::env::var_os("DARWIN_USER_CACHE_DIR")
            && !val.is_empty()
        {
            return Some(PathBuf::from(val));
        }

        // SAFETY: Querying `_CS_DARWIN_USER_CACHE_DIR` with a stack buffer via POSIX `confstr`.
        let mut buf = [0u8; libc::PATH_MAX as usize];
        let needed = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_CACHE_DIR,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len(),
            )
        };
        if needed == 0 || needed > buf.len() {
            return None;
        }
        // `confstr` includes the trailing NUL in `needed`.
        let bytes = &buf[..needed.saturating_sub(1)];
        let s = std::str::from_utf8(bytes).ok()?.trim_end_matches('\0');
        if s.is_empty() {
            None
        } else {
            Some(PathBuf::from(s))
        }
    }

    /// Generates the `(version 1) (deny default)` macOS Seatbelt SBPL profile string with options.
    pub(super) fn build_sbpl_profile_with_options(
        config: &SandboxConfig,
        options: SandboxOptions,
    ) -> Result<String> {
        validate_sandbox_options(config, &options)?;
        let mut read_subpaths: BTreeSet<String> = BTreeSet::new();
        for base in [
            "/System",
            "/usr/lib",
            "/usr/share",
            "/Library/Fonts",
            "/Library/GPUBundles",
            "/private/var/db/timezone",
        ] {
            read_subpaths.insert(base.to_owned());
        }

        if Path::new("/nix/store").exists() {
            read_subpaths.insert("/nix/store".to_owned());
        }

        if let Ok(exe_path) = std::env::current_exe()
            && let Some(exe_dir) = exe_path.parent()
        {
            read_subpaths.insert(canonicalize_for_sbpl(exe_dir)?);
            if let Some(contents_dir) = exe_dir.parent() {
                for bundle_sub in ["Helpers", "Resources"] {
                    let candidate = contents_dir.join(bundle_sub);
                    if candidate.is_dir() {
                        read_subpaths.insert(canonicalize_for_sbpl(&candidate)?);
                    }
                }
            }
        }

        let mut read_literals: BTreeSet<String> = BTreeSet::new();
        read_literals.insert("/dev/urandom".to_owned());

        for extra in &config.extra_read_paths {
            let canon = canonicalize_for_sbpl(extra)?;
            if extra.is_file() {
                read_literals.insert(canon);
            } else {
                read_subpaths.insert(canon);
            }
        }

        let mut rw_subpaths: BTreeSet<String> = BTreeSet::new();
        if let Some(container_dir) = &config.container_dir {
            rw_subpaths.insert(canonicalize_for_sbpl(container_dir)?);
            if let Some(cache_root) = darwin_user_cache_dir() {
                for sub in ["rust-browser", "com.apple.metal", "com.apple.opengl"] {
                    let app_cache = cache_root.join(sub);
                    rw_subpaths.insert(canonicalize_for_sbpl(&app_cache)?);
                }
            }
        }

        if let Some(port) = config.proxy_port
            && port == 0
        {
            bail!("SandboxConfig.proxy_port cannot be 0");
        }
        if let Some(port) = config.devtools_port
            && port == 0
        {
            bail!("SandboxConfig.devtools_port cannot be 0");
        }

        let mut sbpl = String::with_capacity(2048);
        sbpl.push_str("(version 1)\n");
        sbpl.push_str("(deny default)\n");
        sbpl.push_str("(allow process-info* (target self))\n");
        sbpl.push_str("(allow sysctl-read)\n");
        sbpl.push_str("(allow system-info)\n");
        sbpl.push_str("(allow file-read-metadata)\n");

        sbpl.push_str("(allow file-read*\n");
        for sub in &read_subpaths {
            sbpl.push_str(&format!("  (subpath \"{sub}\")\n"));
        }
        for lit in &read_literals {
            sbpl.push_str(&format!("  (literal \"{lit}\")\n"));
        }
        sbpl.push_str(")\n");
        sbpl.push_str("(allow file-read* file-write* (literal \"/dev/null\"))\n");

        if !rw_subpaths.is_empty() {
            sbpl.push_str("(allow file-read* file-write*\n");
            for sub in &rw_subpaths {
                sbpl.push_str(&format!("  (subpath \"{sub}\")\n"));
            }
            sbpl.push_str(")\n");
        }

        sbpl.push_str(
            "(allow iokit-open\n\
               (iokit-user-client-class \"IOSurfaceRootUserClient\")\n\
               (iokit-user-client-class \"AGXDeviceUserClient\")\n\
               (iokit-user-client-class \"IOAccelerator\"))\n",
        );

        sbpl.push_str(
            "(allow mach-lookup\n\
               (global-name \"com.apple.windowserver.active\")\n\
               (global-name \"com.apple.CoreServices.coreservicesd\")\n\
               (global-name \"com.apple.FontObjectsServer\")\n\
               (global-name \"com.apple.fonts\")\n\
               (global-name \"com.apple.MTLCompilerService\")\n\
               (global-name-prefix \"com.apple.MTLCompiler\")\n\
               (global-name \"com.apple.metalfe\")\n\
               (global-name \"com.apple.gpusw\")\n\
               (global-name \"com.apple.gpuinfo\")\n\
               (global-name \"com.apple.audio.coreaudiod\")\n\
               (global-name \"com.apple.audio.audiohald\")\n\
               (global-name \"com.apple.audio.AudioComponentRegistrar\")\n\
               (global-name \"com.apple.audio.AudioQueueServer\")\n\
               (global-name \"com.apple.audio.SandboxHelper\")\n\
               (global-name \"com.apple.vtdecoder.xpc\")\n\
               (global-name-prefix \"com.apple.coremedia.\")\n\
               (global-name \"com.apple.trustd\")\n\
               (global-name \"com.apple.trustd.agent\")\n\
               (global-name \"com.apple.SecurityServer\")\n\
               (global-name \"com.apple.cfprefsd.agent\")\n\
               (global-name \"com.apple.cfprefsd.daemon\")\n\
               (global-name \"com.apple.bsd.dirhelper\")\n\
               (global-name \"com.apple.distributed_notifications@Uv3\")\n\
               (global-name \"com.apple.diagnosticd\")\n\
               (global-name-prefix \"org.rust-lang.ipc-channel.\"))\n",
        );

        if options.zero_network_sockets {
            // Unified Network Process mode: renderer has zero TCP/UDP sockets; all network traffic
            // flows over the pre-connected `net_ipc` Unix domain socket FD.
            sbpl.push_str("(deny network*)\n");
        } else {
            if let Some(port) = config.proxy_port {
                sbpl.push_str(&format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
                ));
                // Strictly localhost-only UDP for in-process WebRTC loopback ICE/DTLS/SCTP (`libnice`),
                // while keeping all external TCP/UDP destinations denied (`direct_network_blocked = true`).
                sbpl.push_str("(allow network-bind (local udp \"localhost:*\"))\n");
                sbpl.push_str("(allow network-inbound (local udp \"localhost:*\"))\n");
                sbpl.push_str("(allow network-outbound (remote udp \"localhost:*\"))\n");
            }

            if let Some(port) = config.devtools_port {
                sbpl.push_str(&format!(
                    "(allow network-inbound (local ip \"localhost:{port}\"))\n"
                ));
            }
        }

        Ok(sbpl)
    }

    /// Generates the default macOS Seatbelt SBPL profile string.
    #[cfg(test)]
    pub(super) fn build_sbpl_profile(config: &SandboxConfig) -> Result<String> {
        build_sbpl_profile_with_options(config, SandboxOptions::default())
    }

    pub(super) fn apply_renderer_sandbox_with_options(
        config: &SandboxConfig,
        options: SandboxOptions,
    ) -> Result<()> {
        let sbpl = build_sbpl_profile_with_options(config, options)?;
        let c_profile =
            CString::new(sbpl).context("SBPL profile unexpectedly contained NUL byte")?;
        let mut err_buf: *mut c_char = ptr::null_mut();

        // SAFETY: `c_profile` is a valid NUL-terminated SBPL profile string and `err_buf` is a
        // valid out pointer. If `sandbox_init` populates `err_buf`, we copy and free it via
        // `sandbox_free_error` before returning.
        let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut err_buf) };
        if rc != 0 {
            let err_msg = if !err_buf.is_null() {
                // SAFETY: `sandbox_init` sets `err_buf` to a valid NUL-terminated C string on error.
                let msg = unsafe { CStr::from_ptr(err_buf) }
                    .to_string_lossy()
                    .into_owned();
                // SAFETY: `err_buf` was allocated by `sandbox_init`.
                unsafe { sandbox_free_error(err_buf) };
                msg
            } else {
                format!("errno={}", std::io::Error::last_os_error())
            };
            bail!("macOS Seatbelt sandbox_init failed (rc={rc}): {err_msg}");
        }

        if !err_buf.is_null() {
            // SAFETY: Defensive cleanup if `sandbox_init` populated `err_buf` despite rc==0.
            unsafe { sandbox_free_error(err_buf) };
        }
        Ok(())
    }

    pub(super) fn apply_renderer_sandbox(config: &SandboxConfig) -> Result<()> {
        apply_renderer_sandbox_with_options(config, SandboxOptions::default())
    }

    fn is_permission_denied(err: &std::io::Error) -> bool {
        matches!(err.kind(), ErrorKind::PermissionDenied)
            || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
    }

    pub(super) fn run_sandbox_self_test_probes() -> SandboxAuditResult {
        let mut details = Vec::new();

        // 1. Negative filesystem probe: /etc/passwd must fail with EPERM/EACCES.
        let passwd_blocked = match File::open("/etc/passwd") {
            Ok(_) => {
                details.push("FAIL: /etc/passwd opened unexpectedly".to_owned());
                false
            }
            Err(err) if is_permission_denied(&err) => {
                details.push(format!("PASS: /etc/passwd blocked ({err})"));
                true
            }
            Err(err) => {
                details.push(format!("FAIL: /etc/passwd unexpected error: {err}"));
                false
            }
        };

        // 2. Negative $HOME/.ssh read + $HOME & /tmp canary write probes.
        let mut ssh_blocked = true;
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from) {
            let id_path = home.join(".ssh/id_ed25519");
            match File::open(&id_path) {
                Ok(_) => {
                    details.push(format!("FAIL: {} opened unexpectedly", id_path.display()));
                    ssh_blocked = false;
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: {} read blocked ({err})", id_path.display()));
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    // File may not exist on CI runners; canary write below still enforces EPERM.
                    details.push(format!(
                        "INFO: {} not present (checking canary write)",
                        id_path.display()
                    ));
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: {} unexpected error: {err}",
                        id_path.display()
                    ));
                    ssh_blocked = false;
                }
            }

            let home_canary = home.join(format!(".rust-browser-sandbox-canary-{}", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&home_canary) {
                Ok(_) => {
                    let _ = fs::remove_file(&home_canary);
                    details.push(format!(
                        "FAIL: canary write in {} succeeded unexpectedly",
                        home_canary.display()
                    ));
                    ssh_blocked = false;
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: $HOME canary write blocked ({err})"));
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: $HOME canary write unexpected error: {err}"
                    ));
                    ssh_blocked = false;
                }
            }
        } else {
            details.push("INFO: HOME unset (checking /tmp canary write)".to_owned());
        }

        let tmp_canary = PathBuf::from(format!(
            "/tmp/outside_sandbox_test_{}",
            std::process::id()
        ));
        match OpenOptions::new().write(true).create_new(true).open(&tmp_canary) {
            Ok(_) => {
                let _ = fs::remove_file(&tmp_canary);
                details.push(format!(
                    "FAIL: /tmp canary write {} succeeded unexpectedly",
                    tmp_canary.display()
                ));
                ssh_blocked = false;
            }
            Err(err) if is_permission_denied(&err) => {
                details.push(format!("PASS: /tmp canary write blocked ({err})"));
            }
            Err(err) => {
                details.push(format!("FAIL: /tmp canary write unexpected error: {err}"));
                ssh_blocked = false;
            }
        }

        // 3. Negative network probe: direct outbound TCP to 1.1.1.1:443 must fail with EPERM/EACCES.
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let direct_network_blocked =
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(_) => {
                    details.push("FAIL: TcpStream::connect(1.1.1.1:443) succeeded".to_owned());
                    false
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: direct network 1.1.1.1:443 blocked ({err})"));
                    true
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: direct network 1.1.1.1:443 unexpected error: {err}"
                    ));
                    false
                }
            };

        // 4. Positive IOSurface allocation & pixel access probe inside sandbox.
        let iosurface_ok = match SharedIosurface::new_bgra(16, 16) {
            Ok(surface) => match surface.with_locked_pixels_mut(|px, _| {
                if px.len() >= 4 {
                    px[0] = 0x11;
                    px[1] = 0x22;
                    px[2] = 0x33;
                    px[3] = 0xFF;
                }
            }) {
                Ok(()) => match surface.with_locked_pixels(|px, _| {
                    px.len() >= 4 && px[0..4] == [0x11, 0x22, 0x33, 0xFF]
                }) {
                    Ok(true) => {
                        details.push("PASS: SharedIosurface 32BGRA create/lock succeeded".to_owned());
                        true
                    }
                    Ok(false) => {
                        details.push("FAIL: SharedIosurface pixel roundtrip mismatch".to_owned());
                        false
                    }
                    Err(err) => {
                        details.push(format!("FAIL: SharedIosurface ro lock failed: {err}"));
                        false
                    }
                },
                Err(err) => {
                    details.push(format!("FAIL: SharedIosurface rw lock failed: {err}"));
                    false
                }
            },
            Err(err) => {
                details.push(format!("FAIL: SharedIosurface::new_bgra failed: {err}"));
                false
            }
        };

        let enforced = passwd_blocked && ssh_blocked && direct_network_blocked && iosurface_ok;
        SandboxAuditResult {
            enforced,
            passwd_blocked,
            ssh_blocked,
            direct_network_blocked,
            detail: details.join("; "),
        }
    }

    pub(super) fn run_sandbox_self_test(config: &SandboxConfig) -> Result<SandboxAuditResult> {
        // Phase 1: Bind Mach surface receiver & connect sender BEFORE activating Seatbelt.
        let receiver =
            MachSurfaceReceiver::bind().context("self-test Phase 1: MachSurfaceReceiver::bind")?;
        let sender = MachSurfaceSender::connect(receiver.service_name())
            .context("self-test Phase 1: MachSurfaceSender::connect")?;

        // Phase 2: Fail-closed Seatbelt enforcement.
        apply_renderer_sandbox(config)
            .context("self-test Phase 2: apply_renderer_sandbox failed")?;

        // Phase 3: Run negative FS/network probes + positive zero-copy Mach IOSurface frame transfer.
        let mut audit = run_sandbox_self_test_probes();
        if !audit.enforced {
            bail!("sandbox self-test probes failed: {}", audit.detail);
        }

        let surface = SharedIosurface::new_bgra(64, 32)
            .context("self-test Phase 3: SharedIosurface::new_bgra failed")?;
        surface
            .with_locked_pixels_mut(|pixels, _stride| {
                pixels[0] = 0x44;
                pixels[1] = 0x55;
                pixels[2] = 0x66;
                pixels[3] = 0xFF;
            })
            .context("self-test Phase 3: write 32BGRA pixels")?;

        let meta = RenderedFrameMeta {
            tab_id: TabId::new(),
            frame_id: 1,
            physical_width: 64,
            physical_height: 32,
            scale_factor: 2.0,
            background: RgbaColor::DARK_BG,
            y_flipped: false,
            compositing_path: CompositingPath::MacOsIosurfaceZeroCopy,
        };
        let outcome = sender
            .send_surface(meta, &surface)
            .context("self-test Phase 3: MachSurfaceSender::send_surface failed inside sandbox")?;
        if outcome != crate::mach_surface::SendSurfaceOutcome::Sent {
            bail!("self-test Phase 3: MachSurfaceSender::send_surface timed out unexpectedly");
        }

        let received = receiver
            .recv_timeout(Some(Duration::from_secs(2)))
            .context("self-test Phase 3: MachSurfaceReceiver::recv_timeout failed")?
            .ok_or_else(|| anyhow!("self-test Phase 3: timed out waiting for IOSurface frame"))?;

        if received.surface.pixel_format() != PIXEL_FORMAT_32BGRA {
            bail!(
                "self-test Phase 3: unexpected pixel format {:#x}",
                received.surface.pixel_format()
            );
        }
        received
            .surface
            .with_locked_pixels(|pixels, _stride| {
                if pixels.len() < 4 || pixels[0..4] != [0x44, 0x55, 0x66, 0xFF] {
                    bail!("self-test Phase 3: zero-copy IOSurface pixel mismatch");
                }
                Ok(())
            })
            .context("self-test Phase 3: lock received IOSurface")??;

        audit
            .detail
            .push_str("; PASS: MachSurfaceSender 32BGRA IOSurface transfer succeeded");

        if let Some(port) = config.proxy_port {
            let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            match TcpStream::connect_timeout(&loopback, Duration::from_millis(300)) {
                Ok(_) => {
                    audit.detail.push_str(&format!(
                        "; PASS: loopback proxy 127.0.0.1:{port} permitted"
                    ));
                }
                Err(err) if !is_permission_denied(&err) => {
                    // `ConnectionRefused` confirms Seatbelt permitted the socket connect to 127.0.0.1:<port>.
                    audit.detail.push_str(&format!(
                        "; PASS: loopback proxy 127.0.0.1:{port} permitted by Seatbelt ({err})"
                    ));
                }
                Err(err) => {
                    bail!(
                        "self-test Phase 3: Seatbelt blocked loopback proxy 127.0.0.1:{port}: {err}"
                    );
                }
            }
        }

        Ok(audit)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{SandboxAuditResult, SandboxConfig, SandboxOptions, validate_sandbox_options};
    use anyhow::{Context, Result, anyhow, bail};
    use std::collections::BTreeSet;
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    // Linux unified Landlock syscall numbers (identical on x86_64, aarch64, riscv64, etc.).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    /// Access bits valid on regular files / device nodes (directory-only bits cause `EINVAL`).
    const FILE_ACCESS_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_TRUNCATE;

    const READ_ONLY_DIR_ACCESS: u64 =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

    const READ_ONLY_FILE_ACCESS: u64 = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: libc::c_int,
    }

    #[repr(C)]
    struct LandlockNetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    static ENFORCED_LANDLOCK_ABI: AtomicU32 = AtomicU32::new(0);

    fn probe_landlock_abi() -> Result<u32> {
        // SAFETY: `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` returns the
        // highest supported Landlock ABI version (>= 1) or -1 with errno.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            bail!("Linux Landlock is unavailable on this kernel ({err}); failing closed");
        }
        Ok(rc as u32)
    }

    fn handled_fs_for_abi(abi: u32) -> u64 {
        let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            mask |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        mask
    }

    fn add_path_rule(
        ruleset_fd: libc::c_int,
        path: &Path,
        dir_access: u64,
        file_access: u64,
        handled_fs: u64,
    ) -> Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .with_context(|| format!("Landlock path contains NUL byte: {}", path.display()))?;
        // SAFETY: Opening with `O_PATH | O_CLOEXEC` acquires a path reference without reading data.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::NotFound {
                return Ok(());
            }
            return Err(err)
                .with_context(|| format!("failed to open Landlock path '{}'", path.display()));
        }
        // SAFETY: `raw_fd` is a valid newly opened file descriptor.
        let parent = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fstat` on a valid `O_PATH` fd checks whether it is a directory.
        let is_dir = unsafe { libc::fstat(parent.as_raw_fd(), &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let allowed_access = if is_dir {
            dir_access & handled_fs
        } else {
            file_access & FILE_ACCESS_MASK & handled_fs
        };
        if allowed_access == 0 {
            return Ok(());
        }

        let rule = LandlockPathBeneathAttr {
            allowed_access,
            parent_fd: parent.as_raw_fd(),
        };
        // SAFETY: `ruleset_fd` and `parent_fd` are open valid fds; `rule` has exact kernel layout.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "landlock_add_rule(PATH_BENEATH, '{}') failed: {err}",
                path.display()
            );
        }
        Ok(())
    }

    fn add_net_port_rule(ruleset_fd: libc::c_int, port: u16, access: u64) -> Result<()> {
        let rule = LandlockNetPortAttr {
            allowed_access: access,
            port: u64::from(port),
        };
        // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd and `rule` matches kernel ABI v4+.
        let rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_NET_PORT,
                &rule as *const LandlockNetPortAttr,
                0u32,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            bail!("landlock_add_rule(NET_PORT, port={port}) failed: {err}");
        }
        Ok(())
    }

    /// Installs a thread-synchronized (`SECCOMP_FILTER_FLAG_TSYNC`) seccomp-bpf filter that
    /// verifies `seccomp_data.arch`, rejects x32 syscalls on x86_64, and enforces a strict
    /// `AF_UNIX` allowlist on `SYS_socket` (denying `AF_INET`, `AF_INET6`, `AF_NETLINK`,
    /// `AF_VSOCK`, `AF_ALG`, etc. with `EACCES`).
    fn install_zero_network_seccomp_filter() -> Result<()> {
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const super::SeccompBpfInsn,
        }

        const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
        const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1 << 0;

        #[cfg(target_arch = "x86_64")]
        let (expected_arch, reject_x32) = (super::AUDIT_ARCH_X86_64, true);
        #[cfg(target_arch = "aarch64")]
        let (expected_arch, reject_x32) = (super::AUDIT_ARCH_AARCH64, false);
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        bail!("zero_network_sockets seccomp-bpf arch constant unsupported on this Linux target");

        let filter = super::build_zero_network_seccomp_bpf(
            expected_arch,
            reject_x32,
            libc::SYS_socket as u32,
            libc::AF_UNIX as u32,
            libc::EACCES as u32,
            cfg!(target_endian = "little"),
        );

        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        // SAFETY: `PR_SET_NO_NEW_PRIVS` was already set; `prog` points to a valid `SeccompBpfInsn` slice.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                &prog as *const SockFprog,
            )
        };
        if rc != 0 {
            if rc > 0 {
                bail!(
                    "seccomp(SECCOMP_SET_MODE_FILTER | TSYNC) failed to synchronize thread tid={rc}"
                );
            }
            let err = std::io::Error::last_os_error();
            bail!("seccomp(SECCOMP_SET_MODE_FILTER | TSYNC) failed: {err}");
        }
        Ok(())
    }

    pub(super) fn apply_renderer_sandbox_with_options(
        config: &SandboxConfig,
        options: SandboxOptions,
    ) -> Result<()> {
        validate_sandbox_options(config, &options)?;
        if let Some(port) = config.proxy_port
            && port == 0
        {
            bail!("SandboxConfig.proxy_port cannot be 0");
        }
        if let Some(port) = config.devtools_port
            && port == 0
        {
            bail!("SandboxConfig.devtools_port cannot be 0");
        }

        let abi = probe_landlock_abi()?;
        let handled_fs = handled_fs_for_abi(abi);
        let handled_net = if abi >= 4 {
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        let attr_size = if abi >= 4 {
            std::mem::size_of::<LandlockRulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };
        // SAFETY: `attr` matches kernel `landlock_ruleset_attr` for the probed ABI version.
        let raw_ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0u32,
            )
        };
        if raw_ruleset_fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!("landlock_create_ruleset(abi={abi}) failed: {err}");
        }
        // SAFETY: `raw_ruleset_fd` is a newly created ruleset fd.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw_ruleset_fd as libc::c_int) };

        let mut ro_paths: BTreeSet<PathBuf> = BTreeSet::new();
        for base in [
            "/usr",
            "/lib",
            "/lib64",
            "/nix/store",
            "/run/opengl-driver",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/fonts",
            "/etc/ld.so.cache",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/localtime",
            "/proc/self",
            "/sys/devices",
            "/sys/dev",
            "/dev/dri",
            "/dev/urandom",
            "/dev/zero",
        ] {
            ro_paths.insert(PathBuf::from(base));
        }

        if let Ok(exe_path) = std::env::current_exe()
            && let Some(exe_dir) = exe_path.parent()
        {
            ro_paths.insert(exe_dir.to_path_buf());
        }
        for extra in &config.extra_read_paths {
            ro_paths.insert(extra.clone());
        }

        for path in &ro_paths {
            add_path_rule(
                ruleset.as_raw_fd(),
                path,
                READ_ONLY_DIR_ACCESS,
                READ_ONLY_FILE_ACCESS,
                handled_fs,
            )?;
        }

        // `/dev/null` is permitted read/write for stdout/stderr redirection and GStreamer fakesink.
        add_path_rule(
            ruleset.as_raw_fd(),
            Path::new("/dev/null"),
            0,
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            handled_fs,
        )?;

        if let Some(container_dir) = &config.container_dir {
            add_path_rule(
                ruleset.as_raw_fd(),
                container_dir,
                handled_fs,
                LANDLOCK_ACCESS_FS_READ_FILE
                    | LANDLOCK_ACCESS_FS_WRITE_FILE
                    | LANDLOCK_ACCESS_FS_TRUNCATE,
                handled_fs,
            )?;
        }

        if abi >= 4 && !options.zero_network_sockets {
            if let Some(port) = config.proxy_port {
                add_net_port_rule(ruleset.as_raw_fd(), port, LANDLOCK_ACCESS_NET_CONNECT_TCP)?;
            }
            if let Some(port) = config.devtools_port {
                add_net_port_rule(ruleset.as_raw_fd(), port, LANDLOCK_ACCESS_NET_BIND_TCP)?;
            }
        }

        // Required before `landlock_restrict_self`; permanently prevents privilege escalation.
        // SAFETY: Standard `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            bail!("prctl(PR_SET_NO_NEW_PRIVS) failed: {err}");
        }

        // SAFETY: `ruleset` is a valid populated Landlock ruleset fd; enforcement is irreversible.
        if unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) } != 0 {
            let err = std::io::Error::last_os_error();
            bail!("landlock_restrict_self(abi={abi}) failed: {err}");
        }

        if options.zero_network_sockets {
            install_zero_network_seccomp_filter()?;
        }

        ENFORCED_LANDLOCK_ABI.store(abi, Ordering::SeqCst);
        Ok(())
    }

    pub(super) fn apply_renderer_sandbox(config: &SandboxConfig) -> Result<()> {
        apply_renderer_sandbox_with_options(config, SandboxOptions::default())
    }

    fn is_permission_denied(err: &std::io::Error) -> bool {
        matches!(err.kind(), ErrorKind::PermissionDenied)
            || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
    }

    pub(super) fn run_sandbox_self_test_probes() -> SandboxAuditResult {
        let abi = ENFORCED_LANDLOCK_ABI.load(Ordering::SeqCst);
        let mut details = vec![format!("INFO: Linux Landlock ABI v{abi}")];

        // 1. Negative filesystem probe: /etc/passwd must fail with EACCES/EPERM.
        let passwd_blocked = match File::open("/etc/passwd") {
            Ok(_) => {
                details.push("FAIL: /etc/passwd opened unexpectedly".to_owned());
                false
            }
            Err(err) if is_permission_denied(&err) => {
                details.push(format!("PASS: /etc/passwd blocked ({err})"));
                true
            }
            Err(err) => {
                details.push(format!("FAIL: /etc/passwd unexpected error: {err}"));
                false
            }
        };

        // 2. Negative $HOME/.ssh read + $HOME & /tmp canary write probes.
        let mut ssh_blocked = true;
        if let Some(home) = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
        {
            let id_path = home.join(".ssh/id_ed25519");
            match File::open(&id_path) {
                Ok(_) => {
                    details.push(format!("FAIL: {} opened unexpectedly", id_path.display()));
                    ssh_blocked = false;
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: {} read blocked ({err})", id_path.display()));
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    details.push(format!(
                        "INFO: {} not present (checking canary write)",
                        id_path.display()
                    ));
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: {} unexpected error: {err}",
                        id_path.display()
                    ));
                    ssh_blocked = false;
                }
            }

            let home_canary =
                home.join(format!(".rust-browser-sandbox-canary-{}", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&home_canary)
            {
                Ok(_) => {
                    let _ = fs::remove_file(&home_canary);
                    details.push(format!(
                        "FAIL: canary write in {} succeeded unexpectedly",
                        home_canary.display()
                    ));
                    ssh_blocked = false;
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: $HOME canary write blocked ({err})"));
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: $HOME canary write unexpected error: {err}"
                    ));
                    ssh_blocked = false;
                }
            }
        }

        let tmp_canary = PathBuf::from(format!(
            "/tmp/outside_sandbox_test_{}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_canary)
        {
            Ok(_) => {
                let _ = fs::remove_file(&tmp_canary);
                details.push(format!(
                    "FAIL: /tmp canary write {} succeeded unexpectedly",
                    tmp_canary.display()
                ));
                ssh_blocked = false;
            }
            Err(err) if is_permission_denied(&err) => {
                details.push(format!("PASS: /tmp canary write blocked ({err})"));
            }
            Err(err) => {
                details.push(format!("FAIL: /tmp canary write unexpected error: {err}"));
                ssh_blocked = false;
            }
        }

        // 3. Negative network probe: under Landlock ABI v4+, direct outbound TCP to 1.1.1.1:443
        //    must fail with EACCES/EPERM.
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let direct_network_blocked = if abi >= 4 {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(_) => {
                    details.push("FAIL: TcpStream::connect(1.1.1.1:443) succeeded".to_owned());
                    false
                }
                Err(err) if is_permission_denied(&err) => {
                    details.push(format!("PASS: direct network 1.1.1.1:443 blocked ({err})"));
                    true
                }
                Err(err) => {
                    details.push(format!(
                        "FAIL: direct network 1.1.1.1:443 unexpected error: {err}"
                    ));
                    false
                }
            }
        } else {
            details.push("INFO: Landlock ABI < 4; TCP port restriction unavailable".to_owned());
            false
        };

        // 4. Positive anonymous `memfd_create` probe inside sandbox (used for zero-copy SHM frames).
        let memfd_ok = match (|| -> Result<()> {
            let name = CString::new("rb-sandbox-probe").expect("valid cstr");
            // SAFETY: Standard Linux `memfd_create` with `MFD_CLOEXEC`.
            let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
            if fd < 0 {
                return Err(anyhow!(
                    "memfd_create failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // SAFETY: `fd` is a valid owned file descriptor from `memfd_create`.
            let mut file = unsafe { File::from_raw_fd(fd) };
            let payload = [0x11u8, 0x22, 0x33, 0xFF];
            file.write_all(&payload)?;
            file.seek(SeekFrom::Start(0))?;
            let mut readback = [0u8; 4];
            file.read_exact(&mut readback)?;
            if readback != payload {
                bail!("memfd pixel roundtrip mismatch");
            }
            Ok(())
        })() {
            Ok(()) => {
                details.push("PASS: memfd_create 32BGRA buffer roundtrip succeeded".to_owned());
                true
            }
            Err(err) => {
                details.push(format!("FAIL: memfd_create probe failed: {err}"));
                false
            }
        };

        let net_ok = abi < 4 || direct_network_blocked;
        let enforced = abi >= 1 && passwd_blocked && ssh_blocked && net_ok && memfd_ok;
        SandboxAuditResult {
            enforced,
            passwd_blocked,
            ssh_blocked,
            direct_network_blocked,
            detail: details.join("; "),
        }
    }

    pub(super) fn run_sandbox_self_test(config: &SandboxConfig) -> Result<SandboxAuditResult> {
        apply_renderer_sandbox(config)
            .context("self-test Phase 2: apply_renderer_sandbox failed")?;
        let mut audit = run_sandbox_self_test_probes();
        if !audit.enforced {
            bail!("sandbox self-test probes failed: {}", audit.detail);
        }

        let abi = ENFORCED_LANDLOCK_ABI.load(Ordering::SeqCst);
        if abi >= 4
            && let Some(port) = config.proxy_port
        {
            let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            match TcpStream::connect_timeout(&loopback, Duration::from_millis(300)) {
                Ok(_) => {
                    audit.detail.push_str(&format!(
                        "; PASS: loopback proxy 127.0.0.1:{port} permitted"
                    ));
                }
                Err(err) if !is_permission_denied(&err) => {
                    audit.detail.push_str(&format!(
                        "; PASS: loopback proxy 127.0.0.1:{port} permitted by Landlock ({err})"
                    ));
                }
                Err(err) => {
                    bail!(
                        "self-test Phase 3: Landlock blocked loopback proxy 127.0.0.1:{port}: {err}"
                    );
                }
            }
        }

        Ok(audit)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use super::{SandboxAuditResult, SandboxConfig, SandboxOptions, validate_sandbox_options};
    use anyhow::{Result, bail};

    pub(super) fn apply_renderer_sandbox_with_options(
        config: &SandboxConfig,
        options: SandboxOptions,
    ) -> Result<()> {
        validate_sandbox_options(config, &options)?;
        bail!(
            "OS-level renderer sandboxing is not yet implemented on this platform; failing closed"
        )
    }

    pub(super) fn apply_renderer_sandbox(config: &SandboxConfig) -> Result<()> {
        apply_renderer_sandbox_with_options(config, SandboxOptions::default())
    }

    pub(super) fn run_sandbox_self_test_probes() -> SandboxAuditResult {
        SandboxAuditResult {
            enforced: false,
            passwd_blocked: false,
            ssh_blocked: false,
            direct_network_blocked: false,
            detail: "OS renderer sandbox enforcement is not yet implemented on this platform"
                .to_owned(),
        }
    }

    pub(super) fn run_sandbox_self_test(config: &SandboxConfig) -> Result<SandboxAuditResult> {
        apply_renderer_sandbox(config)?;
        Ok(run_sandbox_self_test_probes())
    }
}

/// Activates OS-level sandboxing for the current renderer process.
///
/// Must be called **after** pre-sandbox IPC bootstrap (`EngineControlChannel::connect`,
/// `MachSurfaceSender::connect`, `PrivacyBrokerClient::connect`) and **fails closed** on error.
pub fn apply_renderer_sandbox(config: &SandboxConfig) -> Result<()> {
    imp::apply_renderer_sandbox(config)
}

/// Activates OS-level sandboxing for the current renderer process with explicit [`SandboxOptions`].
///
/// When `options.zero_network_sockets == true`, the renderer is granted **zero** TCP/UDP socket
/// capabilities (macOS Seatbelt `(deny network*)`, Linux Landlock ABI v4+ with zero port rules +
/// seccomp-bpf `AF_INET`/`AF_INET6` `EACCES`), requiring all networking to flow over a
/// pre-connected [`crate::net_ipc`] Unix domain socket FD.
pub fn apply_renderer_sandbox_with_options(
    config: &SandboxConfig,
    options: SandboxOptions,
) -> Result<()> {
    imp::apply_renderer_sandbox_with_options(config, options)
}

/// Generates the macOS Seatbelt SBPL profile string for `config` and `options` without applying it.
#[cfg(target_os = "macos")]
pub fn build_sbpl_profile_with_options(
    config: &SandboxConfig,
    options: SandboxOptions,
) -> Result<String> {
    imp::build_sbpl_profile_with_options(config, options)
}

/// Runs negative filesystem/network probes and positive `SharedIosurface` checks in the current process.
#[must_use]
pub fn run_sandbox_self_test_probes() -> SandboxAuditResult {
    imp::run_sandbox_self_test_probes()
}

/// Executes the full two-phase `--sandbox-self-test` suite:
/// Phase 1 Mach surface connect -> Phase 2 `apply_renderer_sandbox` -> Phase 3 negative probes +
/// zero-copy `32BGRA` `IOSurface` transfer over Mach port.
pub fn run_sandbox_self_test(config: &SandboxConfig) -> Result<SandboxAuditResult> {
    imp::run_sandbox_self_test(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_config_and_audit_types_work_cross_platform() {
        let cfg = SandboxConfig {
            container_dir: Some(PathBuf::from("/tmp/container")),
            proxy_port: Some(8080),
            devtools_port: Some(9222),
            extra_read_paths: vec![PathBuf::from("/nix/store")],
        };
        assert_eq!(cfg.proxy_port, Some(8080));
        assert_eq!(cfg.devtools_port, Some(9222));

        let audit = SandboxAuditResult {
            enforced: false,
            passwd_blocked: false,
            ssh_blocked: false,
            direct_network_blocked: false,
            detail: "stub".to_owned(),
        };
        assert_eq!(audit.detail, "stub");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sbpl_generator_rejects_injection_and_gates_writable_and_network_rules() {
        // Reject SBPL injection characters.
        for bad in [
            r#"/tmp/bad"path"#,
            r"/tmp/bad\path",
            "/tmp/bad(path",
            "/tmp/bad)path",
            "/tmp/bad\npath",
        ] {
            let bad_cfg = SandboxConfig {
                container_dir: Some(PathBuf::from(bad)),
                proxy_port: None,
                devtools_port: None,
                extra_read_paths: Vec::new(),
            };
            assert!(
                imp::build_sbpl_profile(&bad_cfg).is_err(),
                "expected rejection for path {bad:?}"
            );
        }

        // Ephemeral / probe config: no container_dir, proxy_port, or devtools_port -> only /dev/null writable, no container/cache writes, and no network rules.
        let minimal = SandboxConfig::default();
        let minimal_sbpl = imp::build_sbpl_profile(&minimal).expect("build minimal SBPL");
        assert!(minimal_sbpl.contains("(version 1)"));
        assert!(minimal_sbpl.contains("(deny default)"));
        assert!(minimal_sbpl.contains("(allow file-read* file-write* (literal \"/dev/null\"))"));
        assert_eq!(minimal_sbpl.matches("file-write*").count(), 1);
        assert!(!minimal_sbpl.contains("com.apple.metal\""));
        assert!(!minimal_sbpl.contains("network-outbound"));
        assert!(!minimal_sbpl.contains("network-inbound"));
        assert!(!minimal_sbpl.contains("/etc"));

        // Persistent container + proxy port + devtools port: grants container_dir + cache rw and exact localhost ports.
        let tmp_dir = std::env::temp_dir().join(format!("rb-sbpl-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let full = SandboxConfig {
            container_dir: Some(tmp_dir.clone()),
            proxy_port: Some(41234),
            devtools_port: Some(41235),
            extra_read_paths: Vec::new(),
        };
        let full_sbpl = imp::build_sbpl_profile(&full).expect("build full SBPL");
        assert!(full_sbpl.contains("file-write*"));
        assert!(full_sbpl.contains("rust-browser"));
        assert!(full_sbpl.contains("com.apple.metal"));
        assert!(full_sbpl.contains("com.apple.MTLCompilerService"));
        assert!(full_sbpl.contains("(allow network-outbound (remote ip \"localhost:41234\"))"));
        assert!(full_sbpl.contains("(allow network-bind (local udp \"localhost:*\"))"));
        assert!(full_sbpl.contains("(allow network-inbound (local udp \"localhost:*\"))"));
        assert!(full_sbpl.contains("(allow network-outbound (remote udp \"localhost:*\"))"));
        assert!(full_sbpl.contains("(allow network-inbound (local ip \"localhost:41235\"))"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_self_test_enforces_in_isolated_child_process() {
        // Note: `sandbox_init` is irreversible for the calling process, so we verify live enforcement
        // in an isolated child process (`engine-host --sandbox-self-test`) in `engine-host` tests,
        // and verify `validate_sbpl_path_str` + non-zero port validation here without tainting the test runner.
        assert!(imp::validate_sbpl_path_str("/System/Library").is_ok());
        assert!(imp::validate_sbpl_path_str("").is_err());

        let zero_port = SandboxConfig {
            container_dir: None,
            proxy_port: Some(0),
            devtools_port: None,
            extra_read_paths: Vec::new(),
        };
        assert!(imp::build_sbpl_profile(&zero_port).is_err());

        let zero_devtools_port = SandboxConfig {
            container_dir: None,
            proxy_port: None,
            devtools_port: Some(0),
            extra_read_paths: Vec::new(),
        };
        assert!(imp::build_sbpl_profile(&zero_devtools_port).is_err());
    }

    #[test]
    fn zero_network_sockets_validation_rejects_tcp_ports() {
        let with_proxy = SandboxConfig {
            proxy_port: Some(8080),
            ..SandboxConfig::default()
        };
        assert!(validate_sandbox_options(&with_proxy, &SandboxOptions::zero_network()).is_err());

        let with_devtools = SandboxConfig {
            devtools_port: Some(9222),
            ..SandboxConfig::default()
        };
        assert!(validate_sandbox_options(&with_devtools, &SandboxOptions::zero_network()).is_err());

        assert!(
            validate_sandbox_options(&SandboxConfig::default(), &SandboxOptions::zero_network())
                .is_ok()
        );
    }

    #[test]
    fn seccomp_bpf_enforces_arch_x32_and_strict_af_unix_allowlist() {
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const EACCES: u32 = 13;
        const DENY_EACCES: u32 = 0x0005_0000 | EACCES;
        const SYS_SOCKET_X64: u32 = 41;
        const AF_UNIX: u64 = 1;
        const AF_INET: u64 = 2;
        const AF_INET6: u64 = 10;
        const AF_NETLINK: u64 = 16;
        const AF_VSOCK: u64 = 40;

        fn eval_bpf(prog: &[SeccompBpfInsn], data: &[u8]) -> u32 {
            let mut pc = 0usize;
            let mut acc = 0u32;
            loop {
                let insn = prog[pc];
                match insn.code {
                    0x20 => {
                        let off = insn.k as usize;
                        acc = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
                        pc += 1;
                    }
                    0x15 => {
                        pc += 1 + usize::from(if acc == insn.k { insn.jt } else { insn.jf });
                    }
                    0x45 => {
                        pc += 1 + usize::from(if (acc & insn.k) != 0 { insn.jt } else { insn.jf });
                    }
                    0x06 => return insn.k,
                    other => panic!("unexpected BPF opcode {other:#x}"),
                }
            }
        }

        fn make_seccomp_data(nr: u32, arch: u32, arg0: u64) -> [u8; 64] {
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&nr.to_ne_bytes());
            buf[4..8].copy_from_slice(&arch.to_ne_bytes());
            buf[16..24].copy_from_slice(&arg0.to_ne_bytes());
            buf
        }

        let prog = build_zero_network_seccomp_bpf(
            AUDIT_ARCH_X86_64,
            true,
            SYS_SOCKET_X64,
            AF_UNIX as u32,
            EACCES,
            cfg!(target_endian = "little"),
        );

        // Wrong architecture (e.g. i386 int 0x80) -> DENY.
        assert_eq!(
            eval_bpf(&prog, &make_seccomp_data(102, 0x4000_0003, AF_UNIX)),
            DENY_EACCES
        );
        // x32 syscall bit set -> DENY.
        assert_eq!(
            eval_bpf(
                &prog,
                &make_seccomp_data(SYS_SOCKET_X64 | X32_SYSCALL_BIT, AUDIT_ARCH_X86_64, AF_UNIX)
            ),
            DENY_EACCES
        );
        // Non-socket syscall -> ALLOW.
        assert_eq!(
            eval_bpf(&prog, &make_seccomp_data(0, AUDIT_ARCH_X86_64, 0)),
            SECCOMP_RET_ALLOW
        );
        // socket(AF_UNIX) -> ALLOW.
        assert_eq!(
            eval_bpf(
                &prog,
                &make_seccomp_data(SYS_SOCKET_X64, AUDIT_ARCH_X86_64, AF_UNIX)
            ),
            SECCOMP_RET_ALLOW
        );
        // socket(AF_INET / AF_INET6 / AF_NETLINK / AF_VSOCK / high-bits spoofed AF_UNIX) -> DENY.
        for blocked_domain in [AF_INET, AF_INET6, AF_NETLINK, AF_VSOCK, (1u64 << 32) | AF_UNIX] {
            assert_eq!(
                eval_bpf(
                    &prog,
                    &make_seccomp_data(SYS_SOCKET_X64, AUDIT_ARCH_X86_64, blocked_domain)
                ),
                DENY_EACCES,
                "expected socket domain {blocked_domain:#x} to be denied"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn zero_network_sockets_sbpl_denies_all_network() {
        let sbpl = build_sbpl_profile_with_options(
            &SandboxConfig::default(),
            SandboxOptions::zero_network(),
        )
        .expect("build zero-network SBPL");
        assert!(sbpl.contains("(deny default)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(!sbpl.contains("network-outbound"));
        assert!(!sbpl.contains("network-inbound"));
        assert!(!sbpl.contains("network-bind"));
    }
}
