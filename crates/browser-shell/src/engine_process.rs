//! Supervises out-of-process renderer daemons (`servo-host` / `engine-host`), hosts the
//! shared `PrivacyBroker` IPC channel + loopback HTTP/CONNECT proxy, and routes multi-tab
//! and per-`ContainerId` lifecycle/control/input messages.

use anyhow::{Context, Result};
use browser_core::{
    ContainerId, ContextMenuActionKind, EngineKind, FindInPageQuery, InputEvent, MediaCommand,
    NetworkInterceptRule, ResolvedTheme, TabId, ViewportSize,
};
use browser_ipc::{
    EngineControlServer, EngineToShell, PrivacyControlServer, ShellControlChannel, ShellToEngine,
};
use privacy_broker::{NetIpcServerConfig, NetIpcServerHandle, PrivacyBroker, PrivacyBrokerProxy};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
#[cfg(target_os = "macos")]
use tracing::debug;
use tracing::{info, warn};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::{MachSurfaceReceiver, ReceivedSurfaceFrame};

/// Engine binary selection configured via `--engine` CLI flag or `RUST_BROWSER_ENGINE`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum EngineSelection {
    /// Default production rendering engine (`servo-host`).
    #[default]
    Servo,
    /// Fast Milestone-0 test renderer (`engine-host`).
    TestRenderer,
}

impl EngineSelection {
    #[must_use]
    pub fn as_engine_kind(self) -> EngineKind {
        match self {
            Self::Servo => EngineKind::Servo,
            Self::TestRenderer => EngineKind::TestRenderer,
        }
    }

    /// Parses CLI/env engine selector string (`servo` or `test-renderer`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "servo" | "servo-host" => Ok(Self::Servo),
            "test-renderer" | "test" | "engine-host" => Ok(Self::TestRenderer),
            other => anyhow::bail!("unknown engine selection '{other}' (expected 'servo' or 'test-renderer')"),
        }
    }

    /// Resolves selection from CLI override or `RUST_BROWSER_ENGINE` environment variable.
    pub fn from_env_or_cli(cli_override: Option<&str>) -> Result<Self> {
        if let Some(raw) = cli_override {
            return Self::parse(raw);
        }
        if let Ok(env_val) = std::env::var("RUST_BROWSER_ENGINE")
            && !env_val.trim().is_empty()
        {
            return Self::parse(&env_val);
        }
        Ok(Self::Servo)
    }
}

/// Shared privacy supervision services (`PrivacyBroker` + loopback `PrivacyBrokerProxy`).
pub struct PrivacyRuntime {
    pub broker: Arc<RwLock<PrivacyBroker>>,
    pub proxy: PrivacyBrokerProxy,
    pub proxy_addr: SocketAddr,
    /// One `net_ipc` server per container, each bound broker-side to that container, so the
    /// engine process of a container cannot claim another container's identity.
    container_net_ipc: std::sync::Mutex<HashMap<ContainerId, NetIpcServerHandle>>,
    /// Numbers the socket files, so a name is never reused while its old server winds down.
    next_net_ipc_socket: std::sync::atomic::AtomicU64,
    /// The proxy runtime, on which the per-container `net_ipc` servers run.
    net_ipc_runtime: Option<tokio::runtime::Handle>,
    net_ipc_dir: Option<tempfile::TempDir>,
    proxy_shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    proxy_thread: Option<JoinHandle<()>>,
}

impl PrivacyRuntime {
    /// Initializes `PrivacyBroker::with_default_bundled_lists()` and starts the loopback
    /// HTTP/CONNECT proxy on a background Tokio runtime thread (in-memory DNS cache only).
    #[allow(dead_code)]
    pub fn start_default() -> Result<Self> {
        Self::start_with_profile(None)
    }

    /// Initializes `PrivacyBroker::with_default_bundled_lists()`, enables persistent
    /// `<profile_dir>/dns_cache.sqlite3` when `profile_dir` is `Some`, and starts the loopback
    /// HTTP/CONNECT proxy.
    pub fn start_with_profile(profile_dir: Option<&Path>) -> Result<Self> {
        let mut broker = PrivacyBroker::with_default_bundled_lists();
        if let Some(dir) = profile_dir {
            if let Err(err) = std::fs::create_dir_all(dir) {
                warn!(
                    ?err,
                    dir = %dir.display(),
                    "failed to create profile directory for persistent DNS cache"
                );
            } else {
                let dns_cache_path = dir.join("dns_cache.sqlite3");
                if let Err(err) = broker.enable_dns_cache(dns_cache_path.clone()) {
                    warn!(
                        ?err,
                        path = %dns_cache_path.display(),
                        "failed to enable persistent DNS cache"
                    );
                }
            }
        }
        Self::start_with_broker(Arc::new(RwLock::new(broker)))
    }

    /// Starts the loopback proxy backed by a caller-supplied `Arc<RwLock<PrivacyBroker>>`,
    /// alongside the unified `0600` Unix-socket `net_ipc` server (with graceful fallback).
    pub fn start_with_broker(broker: Arc<RwLock<PrivacyBroker>>) -> Result<Self> {
        let net_ipc_dir = match tempfile::Builder::new()
            .prefix("damascus-net-ipc-")
            .tempdir()
        {
            Ok(dir) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        dir.path(),
                        std::fs::Permissions::from_mode(0o700),
                    );
                }
                Some(dir)
            }
            Err(err) => {
                warn!(
                    ?err,
                    "failed to create 0700 runtime directory for PrivacyBroker net_ipc socket"
                );
                None
            }
        };
        type ProxyInitResult = Result<(
            PrivacyBrokerProxy,
            SocketAddr,
            tokio::runtime::Handle,
        )>;
        let (addr_tx, addr_rx) = mpsc::channel::<ProxyInitResult>();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let broker_for_proxy = Arc::clone(&broker);

        let proxy_thread = thread::Builder::new()
            .name("privacy-broker-proxy".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = addr_tx.send(Err(e.into()));
                        return;
                    }
                };

                rt.block_on(async move {
                    match PrivacyBrokerProxy::start_handle(broker_for_proxy).await {
                        Ok((proxy, addr, inner_shutdown)) => {
                            let _ = addr_tx.send(Ok((
                                proxy,
                                addr,
                                tokio::runtime::Handle::current(),
                            )));
                            let _ = (&mut stop_rx).await;
                            let _ = inner_shutdown.send(());
                        }
                        Err(e) => {
                            let _ = addr_tx.send(Err(e));
                        }
                    }
                });
            })
            .context("failed to spawn privacy-broker-proxy thread")?;

        let (proxy, proxy_addr, net_ipc_runtime) = addr_rx
            .recv()
            .context("privacy-broker-proxy thread exited before binding")??;

        info!(%proxy_addr, "PrivacyBroker loopback HTTP/CONNECT proxy started");

        Ok(Self {
            broker,
            proxy,
            proxy_addr,
            container_net_ipc: std::sync::Mutex::new(HashMap::new()),
            next_net_ipc_socket: std::sync::atomic::AtomicU64::new(0),
            net_ipc_runtime: Some(net_ipc_runtime),
            net_ipc_dir,
            proxy_shutdown_tx: Some(stop_tx),
            proxy_thread: Some(proxy_thread),
        })
    }

    /// Starts (or returns the existing) `net_ipc` server dedicated to `container_id` and returns
    /// its `0600` socket path. The server is bound to the container: whatever container an
    /// engine connected to this socket names in `FetchStart` or `WtOpen`, the broker uses
    /// `container_id`. There is no unbound socket: every engine process gets its container's.
    pub fn bind_container_net_ipc_socket(&self, container_id: &ContainerId) -> Result<PathBuf> {
        let mut servers = self
            .container_net_ipc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(handle) = servers.get(container_id) {
            return Ok(handle.socket_path().to_path_buf());
        }
        let dir = self
            .net_ipc_dir
            .as_ref()
            .context("no runtime directory for net_ipc sockets")?;
        let runtime = self
            .net_ipc_runtime
            .clone()
            .context("the net_ipc runtime is gone")?;
        // The container id is not used in the file name: it is not a safe path component.
        let socket_path = dir.path().join(format!(
            "net-ipc-c{}.sock",
            self.next_net_ipc_socket.fetch_add(1, Ordering::Relaxed)
        ));
        let mut config = net_ipc_server_config();
        config.bound_container_id = Some(container_id.clone());
        let handle = PrivacyBroker::start_net_ipc_server(
            Arc::clone(&self.broker),
            socket_path.clone(),
            runtime,
            config,
        )?;
        servers.insert(container_id.clone(), handle);
        Ok(socket_path)
    }

    /// Stops the `net_ipc` server of a container whose engine process is gone, and removes its
    /// socket. Without this every ephemeral container would leave a server behind.
    pub fn release_container_net_ipc_socket(&self, container_id: &ContainerId) {
        let server = self
            .container_net_ipc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(container_id);
        // Dropped outside the lock: it joins the server's accept thread.
        drop(server);
    }

    /// Binds (or returns the existing) isolated loopback proxy address dedicated to `container_id`.
    pub fn bind_container_proxy_addr(&self, container_id: ContainerId) -> Result<SocketAddr> {
        let port = self.proxy.bind_container_port_blocking(container_id)?;
        Ok(SocketAddr::from(([127, 0, 0, 1], port)))
    }
}

impl Drop for PrivacyRuntime {
    fn drop(&mut self) {
        // Shut down the net_ipc accept loop and unlink the socket while the proxy Tokio runtime is alive.
        self.container_net_ipc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.net_ipc_runtime = None;
        if let Ok(guard) = self.broker.read() {
            let _ = guard.flush_dns_cache();
        }
        if let Some(tx) = self.proxy_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.proxy_thread.take() {
            let _ = handle.join();
        }
        drop(self.net_ipc_dir.take());
    }
}

/// Async wake sender signaled immediately by `engine-control-rx` and `engine-surface-rx`.
#[derive(Clone, Debug)]
pub struct WakeTx(tokio::sync::mpsc::UnboundedSender<()>);

impl WakeTx {
    /// Signals the shell event loop that new IPC events or zero-copy frames are ready.
    pub fn notify(&self) {
        let _ = self.0.send(());
    }
}

/// Async wake receiver awaited by `browser-shell`'s display-link presentation loop.
#[derive(Debug)]
#[allow(dead_code)] // M0 frozen interface for M3
pub struct WakeRx(tokio::sync::mpsc::UnboundedReceiver<()>);

#[allow(dead_code)] // M0 frozen interface for M3
impl WakeRx {
    /// Waits asynchronously until at least one engine IPC event or surface frame arrives.
    pub async fn recv(&mut self) -> Option<()> {
        self.0.recv().await
    }

    /// Drains any coalesced extra wakeups without blocking.
    pub fn try_recv(
        &mut self,
    ) -> std::result::Result<(), tokio::sync::mpsc::error::TryRecvError> {
        self.0.try_recv()
    }
}

/// Allocates a paired [`WakeTx`] and [`WakeRx`] for event-driven shell wakeup.
#[must_use]
pub fn wake_channel() -> (WakeTx, WakeRx) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (WakeTx(tx), WakeRx(rx))
}

/// Parameters for spawning an out-of-process renderer daemon.
#[derive(Clone)]
pub struct EngineSpawnConfig {
    pub selection: EngineSelection,
    pub container_id: ContainerId,
    pub tab_id: TabId,
    pub viewport: ViewportSize,
    pub theme: ResolvedTheme,
    pub initial_url: String,
    pub profile_dir: Option<PathBuf>,
    pub privacy_broker: Option<Arc<RwLock<PrivacyBroker>>>,
    pub privacy_proxy_addr: Option<SocketAddr>,
    pub net_ipc_socket_path: Option<PathBuf>,
    pub wake_tx: Option<WakeTx>,
}

/// Handle to a single live out-of-process renderer daemon (`servo-host` or `engine-host`).
pub struct EngineProcess {
    child: Option<Child>,
    control_tx: ipc_channel::ipc::IpcSender<ShellToEngine>,
    pub event_rx: Receiver<EngineToShell>,
    #[cfg(target_os = "macos")]
    pub surface_rx: Receiver<ReceivedSurfaceFrame>,
    stop: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    event_thread: Option<JoinHandle<()>>,
    #[cfg(target_os = "macos")]
    surface_thread: Option<JoinHandle<()>>,
    privacy_thread: Option<JoinHandle<()>>,
    privacy_connected: Arc<AtomicBool>,
    ephemeral_dir: Option<tempfile::TempDir>,
}

/// Whether `RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES` is set (tests, the compat audit and the
/// benchmark serve their fixtures from this machine). Parsed as in `main.rs`.
fn loopback_fixtures_allowed() -> bool {
    std::env::var("RUST_BROWSER_ALLOW_LOOPBACK_FIXTURES")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// The `net_ipc` server configuration of the shell: the defaults, with the WebTransport
/// private-network guard turned off only for loopback fixtures.
fn net_ipc_server_config() -> NetIpcServerConfig {
    let mut config = NetIpcServerConfig::default();
    config.webtransport.allow_private_network_fixtures = loopback_fixtures_allowed();
    config
}

fn apply_net_ipc_socket_to_command(
    cmd: &mut Command,
    selection: EngineSelection,
    socket_path: Option<&Path>,
) {
    if selection == EngineSelection::Servo
        && let Some(path) = socket_path
    {
        cmd.arg("--net-ipc-socket").arg(path);
        cmd.env("DAMASCUS_NET_IPC_SOCKET", path);
    }
}

fn should_enable_sandbox() -> bool {
    if let Ok(val) = std::env::var("RUST_BROWSER_NO_SANDBOX")
        && (val == "1" || val.eq_ignore_ascii_case("true"))
    {
        return false;
    }
    !std::env::args().any(|arg| arg == "--no-sandbox")
}

fn should_mute_audio(explicit_mute: bool) -> bool {
    if explicit_mute {
        return true;
    }
    if let Ok(val) = std::env::var("RUST_BROWSER_MUTE_AUDIO") {
        if val == "0" || val.eq_ignore_ascii_case("false") {
            return false;
        }
        if val == "1" || val.eq_ignore_ascii_case("true") {
            return true;
        }
    }
    if cfg!(test) {
        return true;
    }
    std::env::args().any(|arg| {
        matches!(
            arg.as_str(),
            "--mute-audio" | "--smoke-test" | "--capture-scenario" | "--bench-json"
        )
    })
}

fn default_app_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join("Library/Application Support/rust-browser");
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("rust-browser");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join(".local/share/rust-browser");
        }
    }
    std::env::temp_dir().join("rust-browser-data")
}

fn sanitize_container_dir_name(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "default".to_owned()
    } else {
        sanitized
    }
}

fn container_profile_dir(app_data_dir: &Path, container_id: &ContainerId) -> PathBuf {
    app_data_dir
        .join("containers")
        .join(sanitize_container_dir_name(container_id.as_str()))
}

fn push_unique_existing_dir(out: &mut Vec<String>, candidate: &Path) {
    if candidate.is_dir() {
        let s = candidate.to_string_lossy().into_owned();
        if !out.iter().any(|p| p == &s) {
            out.push(s);
        }
    }
}

/// Resolves `GST_PLUGIN_SYSTEM_PATH_1_0` and `GST_PLUGIN_SCANNER_1_0` for `servo-host`,
/// prioritizing self-contained `.app` bundle plugins (`Contents/PlugIns/gstreamer-1.0` and
/// `Contents/Helpers/gst-plugin-scanner`) so `env -i` launches work without `nix develop`.
fn resolve_gstreamer_env_for_exes(
    shell_exe: Option<&Path>,
    servo_exe: &Path,
    runtime_plugin_path: Option<&str>,
    runtime_scanner: Option<&str>,
) -> (Option<String>, Option<PathBuf>) {
    let mut gst_paths: Vec<String> = Vec::new();
    let mut scanner_path: Option<PathBuf> = None;

    // 1. Self-contained macOS `.app` bundle (`Contents/Frameworks/gstreamer` [codesign-compliant],
    //    legacy `Contents/PlugIns/gstreamer-1.0` fallback, and `Contents/Helpers/gst-plugin-scanner`).
    for exe in shell_exe.into_iter().chain(std::iter::once(servo_exe)) {
        if let Some(contents_dir) = exe.parent().and_then(Path::parent) {
            push_unique_existing_dir(&mut gst_paths, &contents_dir.join("Frameworks/gstreamer"));
            push_unique_existing_dir(&mut gst_paths, &contents_dir.join("PlugIns/gstreamer-1.0"));
            if scanner_path.is_none() {
                let bundled_scanner = contents_dir.join("Helpers/gst-plugin-scanner");
                if bundled_scanner.is_file() {
                    scanner_path = Some(bundled_scanner);
                }
            }
        }
    }

    // 2. Runtime environment override (`GST_PLUGIN_SYSTEM_PATH_1_0` / `GST_PLUGIN_SCANNER_1_0`)
    if let Some(existing) = runtime_plugin_path {
        for part in existing.split(':').filter(|s| !s.trim().is_empty()) {
            let p = Path::new(part.trim());
            push_unique_existing_dir(&mut gst_paths, p);
        }
    }
    if scanner_path.is_none()
        && let Some(raw_scanner) = runtime_scanner
        && !raw_scanner.trim().is_empty()
    {
        let p = PathBuf::from(raw_scanner.trim());
        if p.is_file() {
            scanner_path = Some(p);
        }
    }

    // 3. `pkg-config` fallback (only when neither bundle nor runtime env supplied plugins)
    if gst_paths.is_empty()
        && let Some(core_dir) = cached_pkgconfig_gst_plugins_dir()
    {
        push_unique_existing_dir(&mut gst_paths, Path::new(core_dir));
    }

    // 4. Build-time Nix / devShell plugin & scanner paths (still existing on disk)
    if let Some(build_paths) = option_env!("BUILD_GST_PLUGIN_PATH") {
        for part in build_paths.split(':').filter(|s| !s.trim().is_empty()) {
            push_unique_existing_dir(&mut gst_paths, Path::new(part.trim()));
        }
    }
    if scanner_path.is_none()
        && let Some(build_scanner) = option_env!("BUILD_GST_PLUGIN_SCANNER")
    {
        let p = PathBuf::from(build_scanner.trim());
        if p.is_file() {
            scanner_path = Some(p);
        }
    }

    // 5. Standard macOS Homebrew & Linux system GStreamer fallback directories
    for fallback in [
        "/opt/homebrew/lib/gstreamer-1.0",
        "/usr/local/lib/gstreamer-1.0",
        "/usr/lib/gstreamer-1.0",
        "/usr/lib/x86_64-linux-gnu/gstreamer-1.0",
        "/usr/lib/aarch64-linux-gnu/gstreamer-1.0",
    ] {
        push_unique_existing_dir(&mut gst_paths, Path::new(fallback));
    }
    if scanner_path.is_none() {
        for fallback in [
            "/opt/homebrew/libexec/gstreamer-1.0/gst-plugin-scanner",
            "/usr/local/libexec/gstreamer-1.0/gst-plugin-scanner",
            "/usr/libexec/gstreamer-1.0/gst-plugin-scanner",
        ] {
            let p = PathBuf::from(fallback);
            if p.is_file() {
                scanner_path = Some(p);
                break;
            }
        }
    }

    let plugin_env = (!gst_paths.is_empty()).then(|| gst_paths.join(":"));
    (plugin_env, scanner_path)
}

fn cached_pkgconfig_gst_plugins_dir() -> Option<&'static str> {
    static DIR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        // Skip spawning `pkg-config` when GST_PLUGIN_SYSTEM_PATH_1_0 is already configured.
        if std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return None;
        }
        Command::new("pkg-config")
            .args(["--variable=pluginsdir", "gstreamer-1.0"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
    })
    .as_deref()
}

fn accept_control_channel_with_timeout(
    control_server: EngineControlServer,
    child: &mut Child,
    timeout: Duration,
) -> Result<ShellControlChannel> {
    let (tx, rx) = mpsc::channel();
    let _accept_thread = thread::Builder::new()
        .name("engine-control-accept".to_owned())
        .spawn(move || {
            let _ = tx.send(control_server.accept());
        })
        .context("failed to spawn control accept helper")?;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(res) => return res,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                anyhow::bail!("control IPC accept helper exited unexpectedly");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(status)) = child.try_wait() {
                    anyhow::bail!(
                        "renderer process exited prematurely ({status}) before control IPC handshake"
                    );
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    anyhow::bail!(
                        "timed out after {}s waiting for renderer control IPC handshake",
                        timeout.as_secs()
                    );
                }
            }
        }
    }
}

impl EngineProcess {
    /// Binds IPC servers, spawns `servo-host` (or `engine-host`), completes the control
    /// handshake, starts per-process privacy IPC supervision, and sends `ShellToEngine::Init`.
    #[allow(dead_code)]
    pub fn spawn(cfg: EngineSpawnConfig) -> Result<Self> {
        Self::spawn_with_audio_mute(cfg, false)
    }

    pub(crate) fn spawn_with_audio_mute(cfg: EngineSpawnConfig, mute_audio: bool) -> Result<Self> {
        let EngineSpawnConfig {
            selection,
            container_id,
            tab_id,
            viewport,
            theme,
            initial_url,
            profile_dir,
            privacy_broker,
            privacy_proxy_addr,
            net_ipc_socket_path,
            wake_tx,
        } = cfg;
        let control_server = EngineControlServer::bind()?;

        #[cfg(target_os = "macos")]
        let surface_receiver = MachSurfaceReceiver::bind()?;

        let exe_path = resolve_engine_binary(selection);
        let mut cmd = Command::new(&exe_path);
        cmd.stdout(std::process::Stdio::null());
        cmd.arg("--control-server")
            .arg(control_server.server_name());

        #[cfg(target_os = "macos")]
        cmd.arg("--surface-server")
            .arg(surface_receiver.service_name());

        let sandbox_enabled = should_enable_sandbox();
        if sandbox_enabled {
            cmd.arg("--sandbox");
        }

        let muted = should_mute_audio(mute_audio);
        if muted {
            cmd.env("GST_AUDIO_SINK", "fakesink");
            cmd.env(
                "GST_PLUGIN_FEATURE_RANK",
                "osxaudiosink:NONE,openalsink:NONE,fakesink:MAX",
            );
            cmd.env("RUST_BROWSER_MUTE_AUDIO", "1");
        }

        let ephemeral_dir = if container_id.is_ephemeral() {
            let temp_dir = tempfile::Builder::new()
                .prefix("rust-browser-ephemeral-")
                .tempdir()
                .context("failed to create ephemeral container temp dir")?;
            cmd.arg("--ephemeral");
            cmd.arg("--container-dir").arg(temp_dir.path());
            Some(temp_dir)
        } else {
            let base_dir = profile_dir.unwrap_or_else(default_app_data_dir);
            let dir = container_profile_dir(&base_dir, &container_id);
            std::fs::create_dir_all(&dir).with_context(|| {
                format!("failed to create container directory '{}'", dir.display())
            })?;
            cmd.arg("--container-dir").arg(&dir);
            None
        };

        // Propagate GStreamer plugin & scanner paths for `servo-host` media playback
        // (works in self-contained `.app` bundles even under `env -i` outside `nix develop`).
        if selection == EngineSelection::Servo {
            let shell_exe = std::env::current_exe().ok();
            let runtime_plugins = std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0").ok();
            let runtime_scanner = std::env::var("GST_PLUGIN_SCANNER_1_0").ok();
            let (plugin_env, scanner_path) = resolve_gstreamer_env_for_exes(
                shell_exe.as_deref(),
                &exe_path,
                runtime_plugins.as_deref(),
                runtime_scanner.as_deref(),
            );
            if let Some(paths) = plugin_env {
                cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", paths);
            }
            if let Some(scanner) = scanner_path {
                cmd.env("GST_PLUGIN_SCANNER_1_0", scanner);
            }
            // Avoid ORC JIT mmap failures inside no-JIT `gst-plugin-scanner` on macOS Hardened Runtime.
            #[cfg(target_os = "macos")]
            if std::env::var_os("ORC_CODE").is_none() {
                cmd.env("ORC_CODE", "backup");
            }
        }
        for var in ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
            if let Ok(val) = std::env::var(var)
                && !val.is_empty()
            {
                cmd.env(var, val);
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let privacy_connected = Arc::new(AtomicBool::new(false));
        let mut privacy_thread = None;
        if selection == EngineSelection::Servo
            && let Some(broker) = privacy_broker
        {
            let privacy_server = PrivacyControlServer::bind()?;
            cmd.arg("--privacy-server")
                .arg(privacy_server.server_name());
            let stop_for_privacy = Arc::clone(&stop);
            let connected_for_privacy = Arc::clone(&privacy_connected);
            let handle = thread::Builder::new()
                .name(format!("privacy-ipc-{}", container_id.as_str()))
                .spawn(move || {
                    let Ok(rx) = privacy_server.accept() else {
                        return;
                    };
                    connected_for_privacy.store(true, Ordering::Release);
                    while !stop_for_privacy.load(Ordering::Acquire) {
                        match rx.recv() {
                            Ok(req) => {
                                let guard = broker
                                    .read()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if !guard.handle_ipc_request(req) {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                })
                .context("failed to spawn privacy IPC thread")?;
            privacy_thread = Some(handle);
        }
        if let Some(addr) = privacy_proxy_addr {
            cmd.arg("--proxy-port").arg(addr.port().to_string());
            if selection == EngineSelection::Servo {
                cmd.arg("--privacy-proxy").arg(addr.to_string());
            }
        }
        apply_net_ipc_socket_to_command(&mut cmd, selection, net_ipc_socket_path.as_deref());

        info!(
            binary = %exe_path.display(),
            ?selection,
            container = container_id.as_str(),
            "spawning out-of-process renderer"
        );
        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn {:?} at '{}'",
                selection,
                exe_path.display()
            )
        })?;

        let ShellControlChannel {
            tx: control_tx,
            rx: control_rx,
        } = accept_control_channel_with_timeout(
            control_server,
            &mut child,
            Duration::from_secs(15),
        )?;

        control_tx
            .send(ShellToEngine::Init {
                tab_id,
                container_id,
                viewport,
                theme,
                initial_url,
            })
            .context("failed to send ShellToEngine::Init")?;
        if muted {
            let _ = control_tx.send(ShellToEngine::SetMuted {
                tab_id,
                muted: true,
            });
        }

        let (event_tx, event_rx) = mpsc::channel();
        let control_wake_tx = wake_tx.clone();
        let disconnected = Arc::new(AtomicBool::new(false));
        let event_stop = Arc::clone(&stop);
        let event_disconnected = Arc::clone(&disconnected);
        let event_thread = thread::Builder::new()
            .name("engine-control-rx".into())
            .spawn(move || {
                let mut clean_shutdown = false;
                while let Ok(msg) = control_rx.recv() {
                    let is_shutdown = matches!(msg, EngineToShell::ShutdownAck);
                    let send_err = event_tx.send(msg).is_err();
                    if let Some(ref wake) = control_wake_tx {
                        wake.notify();
                    }
                    if is_shutdown {
                        clean_shutdown = true;
                        break;
                    }
                    if send_err {
                        break;
                    }
                }
                if !clean_shutdown && !event_stop.load(Ordering::Acquire) {
                    event_disconnected.store(true, Ordering::Release);
                    if let Some(ref wake) = control_wake_tx {
                        wake.notify();
                    }
                }
            })
            .context("failed to spawn engine-control-rx thread")?;

        #[cfg(target_os = "macos")]
        let (surface_tx, surface_rx) = mpsc::channel();
        #[cfg(target_os = "macos")]
        let surface_stop = Arc::clone(&stop);
        #[cfg(target_os = "macos")]
        let surface_wake_tx = wake_tx;
        #[cfg(target_os = "macos")]
        let surface_thread = thread::Builder::new()
            .name("engine-surface-rx".into())
            .spawn(move || {
                while !surface_stop.load(Ordering::Acquire) {
                    match surface_receiver.recv_timeout(Some(Duration::from_millis(100))) {
                        Ok(Some(frame)) => {
                            let send_err = surface_tx.send(frame).is_err();
                            if let Some(ref wake) = surface_wake_tx {
                                wake.notify();
                            }
                            if send_err {
                                break;
                            }
                        }
                        Ok(None) => {
                            if surface_stop.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(?e, "Mach surface receiver exiting");
                            break;
                        }
                    }
                }
            })
            .context("failed to spawn engine-surface-rx thread")?;

        Ok(Self {
            child: Some(child),
            control_tx,
            event_rx,
            #[cfg(target_os = "macos")]
            surface_rx,
            stop,
            disconnected,
            event_thread: Some(event_thread),
            #[cfg(target_os = "macos")]
            surface_thread: Some(surface_thread),
            privacy_thread,
            privacy_connected,
            ephemeral_dir,
        })
    }

    pub fn send(&self, msg: ShellToEngine) {
        let _ = self.control_tx.send(msg);
    }

    /// Returns a crash reason if the renderer process exited or dropped its control IPC unexpectedly.
    pub fn check_crashed(&mut self) -> Option<String> {
        if self.stop.load(Ordering::Acquire) {
            return None;
        }
        if let Some(child) = self.child.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            self.child = None;
            return Some(format!("renderer exited unexpectedly ({status})"));
        }
        if self.disconnected.load(Ordering::Acquire) {
            return Some("renderer IPC channel disconnected unexpectedly".to_owned());
        }
        None
    }
    /// Synchronously terminates the child renderer process and cleans up ephemeral state.
    /// Used right before explicit process exit (`--smoke-test`, `ScenarioStep::Quit`, `Drop`)
    /// so child processes never outlive `browser-shell` or hold stdout/stderr pipes open.
    pub fn shutdown_sync(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.control_tx.send(ShellToEngine::Shutdown);
        if let Some(mut child) = self.child.take() {
            let mut exited = false;
            for _ in 0..5 {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(handle) = self.surface_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.event_thread.take() {
            let _ = handle.join();
        }
        if self.privacy_connected.load(Ordering::Acquire)
            && let Some(handle) = self.privacy_thread.take()
        {
            let _ = handle.join();
        }
        let _ = self.ephemeral_dir.take();
    }
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.control_tx.send(ShellToEngine::Shutdown);

        let child = self.child.take();
        #[cfg(target_os = "macos")]
        let surface_thread = self.surface_thread.take();
        let event_thread = self.event_thread.take();
        let privacy_thread = self.privacy_thread.take();
        let privacy_connected = Arc::clone(&self.privacy_connected);
        let ephemeral_dir = self.ephemeral_dir.take();

        if child.is_none()
            && event_thread.is_none()
            && privacy_thread.is_none()
            && ephemeral_dir.is_none()
        {
            #[cfg(target_os = "macos")]
            if surface_thread.is_none() {
                return;
            }
            #[cfg(not(target_os = "macos"))]
            return;
        }

        // Offload child wait/kill and IPC thread joins off the GPUI UI thread to avoid
        // up to 250ms main-thread stalls on container tab close, while guaranteeing clean
        // process reaping and never deadlocking on an unconnected `privacy_server.accept()`.
        let reap = move || {
            if let Some(mut child) = child {
                let mut exited = false;
                for _ in 0..10 {
                    if let Ok(Some(_)) = child.try_wait() {
                        exited = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
                if !exited {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(handle) = surface_thread {
                let _ = handle.join();
            }
            if let Some(handle) = event_thread {
                let _ = handle.join();
            }
            // Only join `privacy_thread` if the child actually connected; otherwise the
            // blocking IPC accept exits once the OS drops the server or process ends.
            if privacy_connected.load(Ordering::Acquire)
                && let Some(handle) = privacy_thread
            {
                let _ = handle.join();
            }
            drop(ephemeral_dir);
        };

        if thread::Builder::new()
            .name("engine-reaper".to_owned())
            .spawn(reap)
            .is_err()
        {
            // Fallback only if thread spawning fails under extreme OS pressure.
            // Cannot invoke moved `reap`; child will already have received Shutdown.
        }
    }
}

/// Supervises per-`ContainerId` renderer processes and multiplexes multi-tab commands/frames.
pub struct EngineSupervisor {
    selection: EngineSelection,
    profile_dir: Option<PathBuf>,
    privacy: PrivacyRuntime,
    processes: HashMap<ContainerId, EngineProcess>,
    container_proxy_ports: HashMap<ContainerId, u16>,
    tab_containers: HashMap<TabId, ContainerId>,
    network_intercepts: Vec<NetworkInterceptRule>,
    active_tab_id: TabId,
    viewport: ViewportSize,
    theme: ResolvedTheme,
    mute_audio: bool,
    event_tx: Sender<EngineToShell>,
    pub event_rx: Receiver<EngineToShell>,
    #[cfg(target_os = "macos")]
    surface_tx: Sender<ReceivedSurfaceFrame>,
    #[cfg(target_os = "macos")]
    pub surface_rx: Receiver<ReceivedSurfaceFrame>,
    wake_tx: WakeTx,
    #[allow(dead_code)] // M0 frozen interface for M3
    wake_rx: Option<WakeRx>,
}

impl EngineSupervisor {
    /// Starts the shared [`PrivacyRuntime`] (with default profile DNS cache) and spawns the initial renderer process.
    #[allow(dead_code)]
    pub fn start(
        selection: EngineSelection,
        initial_tab: TabId,
        initial_container: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    ) -> Result<Self> {
        let default_profile = default_app_data_dir().join("profile");
        Self::start_with_profile(
            selection,
            initial_tab,
            initial_container,
            viewport,
            theme,
            initial_url,
            Some(&default_profile),
            false,
        )
    }

    /// Starts [`PrivacyRuntime`] with an explicit profile directory (enabling `<profile_dir>/dns_cache.sqlite3`
    /// when `Some`), optional headless audio muting (`GST_AUDIO_SINK=fakesink`), and spawns the initial renderer process.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_profile(
        selection: EngineSelection,
        initial_tab: TabId,
        initial_container: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
        profile_dir: Option<&Path>,
        mute_audio: bool,
    ) -> Result<Self> {
        let privacy = PrivacyRuntime::start_with_profile(profile_dir)?;
        let (event_tx, event_rx) = mpsc::channel();
        #[cfg(target_os = "macos")]
        let (surface_tx, surface_rx) = mpsc::channel();
        let (wake_tx, wake_rx) = wake_channel();

        let mut supervisor = Self {
            selection,
            profile_dir: profile_dir.map(Path::to_path_buf),
            privacy,
            processes: HashMap::new(),
            container_proxy_ports: HashMap::new(),
            tab_containers: HashMap::new(),
            network_intercepts: Vec::new(),
            active_tab_id: initial_tab,
            viewport,
            theme,
            mute_audio: should_mute_audio(mute_audio),
            event_tx,
            event_rx,
            #[cfg(target_os = "macos")]
            surface_tx,
            #[cfg(target_os = "macos")]
            surface_rx,
            wake_tx,
            wake_rx: Some(wake_rx),
        };

        supervisor.spawn_tab(initial_tab, initial_container, theme, initial_url)?;
        Ok(supervisor)
    }

    /// Returns the loopback proxy port bound for `container_id`, binding one on demand if needed.
    #[must_use]
    pub fn container_proxy_port(&self, container_id: &ContainerId) -> Option<u16> {
        if let Some(&port) = self.container_proxy_ports.get(container_id) {
            return Some(port);
        }
        self.privacy
            .bind_container_proxy_addr(container_id.clone())
            .ok()
            .map(|addr| addr.port())
            .or(Some(self.privacy.proxy_addr.port()))
    }

    /// Associates an auxiliary `WebView` (`child_tab_id`) created inside `parent_tab_id`'s renderer
    /// process with the parent's [`ContainerId`] so subsequent commands route to it cleanly.
    pub fn register_auxiliary_tab(&mut self, parent_tab_id: TabId, child_tab_id: TabId) {
        if let Some(cid) = self.tab_containers.get(&parent_tab_id).cloned() {
            self.tab_containers.insert(child_tab_id, cid);
        } else {
            warn!(
                %parent_tab_id,
                %child_tab_id,
                "register_auxiliary_tab called with unknown parent_tab_id"
            );
        }
    }

    /// Controls whether spawned renderer processes silence audio via `GST_AUDIO_SINK=fakesink`
    /// and `RUST_BROWSER_MUTE_AUDIO=1` (and updates active tabs).
    pub fn set_mute_audio(&mut self, mute: bool) {
        self.mute_audio = mute;
        let tab_ids: Vec<TabId> = self.tab_containers.keys().copied().collect();
        for tab_id in tab_ids {
            self.set_muted(tab_id, mute);
        }
    }

    /// Takes ownership of the [`WakeRx`] signaled whenever an engine control event or frame arrives.
    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn take_wake_rx(&mut self) -> Option<WakeRx> {
        self.wake_rx.take()
    }

    /// Returns a clone of the [`WakeTx`] notifier wired to all supervised child processes.
    #[must_use]
    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn wake_tx(&self) -> WakeTx {
        self.wake_tx.clone()
    }

    #[must_use]
    pub fn selection(&self) -> EngineSelection {
        self.selection
    }

    #[must_use]
    pub fn privacy_broker(&self) -> &Arc<RwLock<PrivacyBroker>> {
        &self.privacy.broker
    }

    #[must_use]
    pub fn privacy_proxy_addr(&self) -> SocketAddr {
        self.privacy.proxy_addr
    }

    #[must_use]
    pub fn container_process_count(&self) -> usize {
        self.processes.len()
    }

    /// Creates a tab inside an existing process for `container_id`, or spawns an isolated
    /// process when `container_id` is new.
    pub fn spawn_tab(
        &mut self,
        tab_id: TabId,
        container_id: ContainerId,
        theme: ResolvedTheme,
        initial_url: String,
    ) -> Result<()> {
        if let Some(proc) = self.processes.get(&container_id) {
            proc.send(ShellToEngine::CreateTab {
                tab_id,
                container_id: container_id.clone(),
                viewport: self.viewport,
                theme,
                initial_url,
            });
            if self.mute_audio {
                proc.send(ShellToEngine::SetMuted {
                    tab_id,
                    muted: true,
                });
            }
        } else {
            let container_proxy_addr = match self
                .privacy
                .bind_container_proxy_addr(container_id.clone())
            {
                Ok(addr) => addr,
                Err(err) => {
                    warn!(
                        ?err,
                        container = container_id.as_str(),
                        "failed to bind per-container proxy port; falling back to shared proxy port"
                    );
                    self.privacy.proxy_addr
                }
            };
            self.container_proxy_ports
                .insert(container_id.clone(), container_proxy_addr.port());
            // Fail closed: without a socket bound to this container the engine gets none (it
            // then uses the per-container proxy port, and WebTransport stays disabled).
            let container_net_ipc_socket = match self
                .privacy
                .bind_container_net_ipc_socket(&container_id)
            {
                Ok(path) => Some(path),
                Err(err) => {
                    warn!(
                        ?err,
                        container = container_id.as_str(),
                        "failed to start the container-bound net_ipc server"
                    );
                    None
                }
            };
            let proc = EngineProcess::spawn_with_audio_mute(
                EngineSpawnConfig {
                    selection: self.selection,
                    container_id: container_id.clone(),
                    tab_id,
                    viewport: self.viewport,
                    theme,
                    initial_url,
                    profile_dir: self.profile_dir.clone(),
                    privacy_broker: Some(Arc::clone(&self.privacy.broker)),
                    privacy_proxy_addr: Some(container_proxy_addr),
                    net_ipc_socket_path: container_net_ipc_socket,
                    wake_tx: Some(self.wake_tx.clone()),
                },
                self.mute_audio,
            )?;
            if !self.network_intercepts.is_empty() {
                proc.send(ShellToEngine::SetNetworkIntercepts {
                    rules: self.network_intercepts.clone(),
                });
            }
            self.processes.insert(container_id.clone(), proc);
        }
        self.tab_containers.insert(tab_id, container_id);
        Ok(())
    }

    /// Activates `tab_id` in its owning container process.
    pub fn set_active_tab(&mut self, tab_id: TabId) {
        self.active_tab_id = tab_id;
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::Resize {
                tab_id,
                viewport: self.viewport,
            });
            proc.send(ShellToEngine::SetActiveTab { tab_id });
        }
    }

    /// Closes `tab_id` in its container process (shutting down container process if empty).
    pub fn close_tab(&mut self, tab_id: TabId) {
        let Some(cid) = self.tab_containers.remove(&tab_id) else {
            return;
        };
        if let Some(proc) = self.processes.get(&cid) {
            proc.send(ShellToEngine::CloseTab { tab_id });
        }
        let container_still_used = self.tab_containers.values().any(|c| c == &cid);
        if !container_still_used {
            self.processes.remove(&cid);
            self.privacy.release_container_net_ipc_socket(&cid);
        }
    }

    pub fn set_tab_suspended(&self, tab_id: TabId, suspended: bool) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::SetTabSuspended { tab_id, suspended });
        }
    }

    pub fn resize_active(&mut self, viewport: ViewportSize) {
        self.viewport = viewport;
        if let Some(proc) = self.process_for_tab(self.active_tab_id) {
            proc.send(ShellToEngine::Resize {
                tab_id: self.active_tab_id,
                viewport,
            });
        }
    }

    pub fn navigate(&self, tab_id: TabId, url: impl Into<String>) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::Navigate {
                tab_id,
                url: url.into(),
            });
        }
    }

    pub fn reload(&self, tab_id: TabId) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::Reload { tab_id });
        }
    }

    pub fn go_back(&self, tab_id: TabId) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::GoBack { tab_id });
        }
    }

    pub fn go_forward(&self, tab_id: TabId) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::GoForward { tab_id });
        }
    }

    pub fn set_theme(&mut self, tab_id: TabId, theme: ResolvedTheme) {
        self.theme = theme;
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::SetTheme { tab_id, theme });
        }
    }

    pub fn set_muted(&self, tab_id: TabId, muted: bool) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::SetMuted { tab_id, muted });
        }
    }

    pub fn media_action(&self, tab_id: TabId, command: MediaCommand) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::MediaAction { tab_id, command });
        }
    }

    pub fn update_cosmetic_rules(&self, tab_id: TabId, css: String, scriptlets: Vec<String>) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::UpdateCosmeticRules {
                tab_id,
                css,
                scriptlets,
            });
        }
    }

    pub fn send_input(&self, tab_id: TabId, event: InputEvent) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::Input { tab_id, event });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn set_zoom(&self, tab_id: TabId, zoom_factor: f32) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::SetZoom {
                tab_id,
                zoom_factor,
            });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn find_in_page(&self, tab_id: TabId, query: FindInPageQuery) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::FindInPage { tab_id, query });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn clear_find_in_page(&self, tab_id: TabId) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::ClearFindInPage { tab_id });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn request_context_menu(&self, tab_id: TabId, x: f32, y: f32) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::RequestContextMenu { tab_id, x, y });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn context_menu_action(&self, tab_id: TabId, action: ContextMenuActionKind) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(ShellToEngine::ContextMenuAction { tab_id, action });
        }
    }

    #[allow(dead_code)] // M0 frozen interface for M3
    pub fn trigger_download(
        &self,
        tab_id: Option<TabId>,
        url: impl Into<String>,
        suggested_filename: Option<String>,
    ) {
        let target_proc = tab_id
            .and_then(|id| self.process_for_tab(id))
            .or_else(|| self.process_for_tab(self.active_tab_id))
            .or_else(|| self.processes.values().next());
        if let Some(proc) = target_proc {
            proc.send(ShellToEngine::TriggerDownload {
                tab_id,
                url: url.into(),
                suggested_filename,
            });
        }
    }

    /// Returns the OS PIDs of all currently live container renderer processes.
    #[must_use]
    pub fn active_pids(&self) -> Vec<u32> {
        self.processes
            .values()
            .filter_map(|p| p.child.as_ref().map(Child::id))
            .collect()
    }

    /// Sends a Pass 2 [`ShellToEngine`] control/inspection message to the process owning `tab_id`.
    pub fn send_to_tab(&self, tab_id: TabId, msg: ShellToEngine) {
        if let Some(proc) = self.process_for_tab(tab_id) {
            proc.send(msg);
        }
    }

    /// Broadcasts a [`ShellToEngine`] message to every active container renderer process.
    pub fn broadcast(&self, msg: ShellToEngine) {
        for proc in self.processes.values() {
            proc.send(msg.clone());
        }
    }

    /// Installs synchronous network intercept rules across all active and future container processes.
    pub fn set_network_intercepts(&mut self, rules: Vec<NetworkInterceptRule>) {
        self.network_intercepts = rules.clone();
        self.broadcast(ShellToEngine::SetNetworkIntercepts { rules });
    }

    /// Drains IPC events and zero-copy surface frames from all container processes into the
    /// supervisor's unified channels, filtering stale background frames.
    pub fn drain_processes(&self) {
        for proc in self.processes.values() {
            while let Ok(ev) = proc.event_rx.try_recv() {
                let _ = self.event_tx.send(ev);
            }
            #[cfg(target_os = "macos")]
            while let Ok(frame) = proc.surface_rx.try_recv() {
                if frame.meta.tab_id == self.active_tab_id {
                    let _ = self.surface_tx.send(frame);
                } else {
                    debug!(
                        frame_tab = %frame.meta.tab_id,
                        active_tab = %self.active_tab_id,
                        "dropping stale frame from background tab"
                    );
                }
            }
        }
    }

    /// Detects unexpectedly exited or IPC-disconnected renderer processes, removes their dead
    /// supervisor handles so Reload/Navigate can cleanly respawn them, and returns affected tabs.
    pub fn reap_crashed_containers(&mut self) -> Vec<(ContainerId, Vec<TabId>, String)> {
        let mut crashed: Vec<(ContainerId, String)> = Vec::new();
        for (cid, proc) in &mut self.processes {
            if let Some(reason) = proc.check_crashed() {
                crashed.push((cid.clone(), reason));
            }
        }
        let mut reports = Vec::with_capacity(crashed.len());
        for (cid, reason) in crashed {
            warn!(container = cid.as_str(), %reason, "reaping crashed container renderer");
            self.processes.remove(&cid);
            // A respawn gets a fresh server; the crashed engine's connection dies with it.
            self.privacy.release_container_net_ipc_socket(&cid);
            let affected_tabs: Vec<TabId> = self
                .tab_containers
                .iter()
                .filter_map(|(&tid, c)| (c == &cid).then_some(tid))
                .collect();
            reports.push((cid, affected_tabs, reason));
        }
        reports
    }

    /// Returns `true` if `tab_id` currently has a live container renderer process.
    #[must_use]
    pub fn has_live_process_for_tab(&self, tab_id: TabId) -> bool {
        self.process_for_tab(tab_id).is_some()
    }

    /// Synchronously shuts down and reaps all supervised renderer child processes.
    pub fn shutdown_all_sync(&mut self) {
        for (_, mut proc) in self.processes.drain() {
            proc.shutdown_sync();
        }
        self.tab_containers.clear();
    }

    fn process_for_tab(&self, tab_id: TabId) -> Option<&EngineProcess> {
        let cid = self.tab_containers.get(&tab_id)?;
        self.processes.get(cid)
    }
}

/// Resolves the renderer executable path (`servo-host` by default; `engine-host` when selected).
///
/// Checks:
/// 1. macOS `.app` bundle helper `<exe_dir>/../Helpers/<bin>`
/// 2. Sibling next to `current_exe()` (`<exe_dir>/<bin>`)
/// 3. Workspace sibling `engines/servo-host/target/{debug,release}/servo-host` or
///    `target/{debug,release}/engine-host`
/// 4. Fallback to binary name on `PATH`
#[must_use]
pub fn resolve_engine_binary(selection: EngineSelection) -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    resolve_engine_binary_with_roots(selection, exe_dir.as_deref(), Path::new(env!("CARGO_MANIFEST_DIR")))
}

fn resolve_engine_binary_with_roots(
    selection: EngineSelection,
    exe_dir: Option<&Path>,
    manifest_dir: &Path,
) -> PathBuf {
    let bin_name = match (selection, cfg!(windows)) {
        (EngineSelection::Servo, true) => "servo-host.exe",
        (EngineSelection::Servo, false) => "servo-host",
        (EngineSelection::TestRenderer, true) => "engine-host.exe",
        (EngineSelection::TestRenderer, false) => "engine-host",
    };

    if let Some(dir) = exe_dir {
        if let Some(contents_dir) = dir.parent() {
            let bundle_helper = contents_dir.join("Helpers").join(bin_name);
            if bundle_helper.is_file() {
                return bundle_helper;
            }
        }
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return sibling;
        }
    }

    // Walk up from `crates/browser-shell` (or exe_dir) to repo root.
    // Match the active build profile (`release` first for release builds or binaries launched
    // from a `release` directory; `debug` first for debug builds), falling back to the other.
    let prefer_release = !cfg!(debug_assertions)
        || exe_dir
            .and_then(Path::file_name)
            .is_some_and(|name| name == "release");
    let (primary_profile, fallback_profile) = if prefer_release {
        ("release", "debug")
    } else {
        ("debug", "release")
    };

    if let Some(workspace_root) = manifest_dir.parent().and_then(Path::parent) {
        let base = match selection {
            EngineSelection::Servo => workspace_root.join("engines/servo-host/target"),
            EngineSelection::TestRenderer => workspace_root.join("target"),
        };
        for profile in [primary_profile, fallback_profile] {
            let candidate = base.join(profile).join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    PathBuf::from(bin_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn engine_selection_parses_servo_and_test_renderer() {
        assert_eq!(EngineSelection::parse("servo").unwrap(), EngineSelection::Servo);
        assert_eq!(
            EngineSelection::parse("test-renderer").unwrap(),
            EngineSelection::TestRenderer
        );
        assert!(EngineSelection::parse("unknown").is_err());
    }

    #[test]
    fn resolve_engine_binary_checks_sibling_and_servo_target_dirs() {
        let tmp = std::env::temp_dir().join(format!("rust-browser-binres-{}", Uuid::new_v4()));
        let crate_dir = tmp.join("crates/browser-shell");
        let servo_debug = tmp.join("engines/servo-host/target/debug");
        let exe_dir = tmp.join("bin");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&servo_debug).unwrap();
        fs::create_dir_all(&exe_dir).unwrap();

        let servo_bin_name = if cfg!(windows) {
            "servo-host.exe"
        } else {
            "servo-host"
        };
        let servo_bin = servo_debug.join(servo_bin_name);
        fs::write(&servo_bin, b"stub").unwrap();

        let resolved = resolve_engine_binary_with_roots(
            EngineSelection::Servo,
            Some(&exe_dir),
            &crate_dir,
        );
        assert_eq!(resolved, servo_bin);

        // Sibling next to current_exe takes priority when present.
        let sibling_servo = exe_dir.join(servo_bin_name);
        fs::write(&sibling_servo, b"sibling").unwrap();
        let resolved_sibling = resolve_engine_binary_with_roots(
            EngineSelection::Servo,
            Some(&exe_dir),
            &crate_dir,
        );
        assert_eq!(resolved_sibling, sibling_servo);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_engine_binary_prefers_release_profile_for_release_exe() {
        let tmp = std::env::temp_dir().join(format!("rust-browser-binres-rel-{}", Uuid::new_v4()));
        let crate_dir = tmp.join("crates/browser-shell");
        let servo_debug = tmp.join("engines/servo-host/target/debug");
        let servo_release = tmp.join("engines/servo-host/target/release");
        let release_exe_dir = tmp.join("target/release");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&servo_debug).unwrap();
        fs::create_dir_all(&servo_release).unwrap();
        fs::create_dir_all(&release_exe_dir).unwrap();

        let servo_bin_name = if cfg!(windows) {
            "servo-host.exe"
        } else {
            "servo-host"
        };
        let debug_bin = servo_debug.join(servo_bin_name);
        let release_bin = servo_release.join(servo_bin_name);
        fs::write(&debug_bin, b"debug-stub").unwrap();
        fs::write(&release_bin, b"release-stub").unwrap();

        let resolved = resolve_engine_binary_with_roots(
            EngineSelection::Servo,
            Some(&release_exe_dir),
            &crate_dir,
        );
        assert_eq!(resolved, release_bin);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn privacy_runtime_starts_loopback_proxy_and_serves_broker() {
        let runtime = PrivacyRuntime::start_default().expect("start PrivacyRuntime");
        assert_eq!(runtime.proxy_addr.ip().to_string(), "127.0.0.1");
        assert_ne!(runtime.proxy_addr.port(), 0);
        let work_addr = runtime
            .bind_container_proxy_addr(ContainerId::work())
            .expect("bind per-container proxy port");
        assert_eq!(work_addr.ip().to_string(), "127.0.0.1");
        assert_ne!(work_addr.port(), 0);
        assert_ne!(work_addr.port(), runtime.proxy_addr.port());
        let stats = runtime.broker.read().unwrap().stats();
        assert_eq!(stats.total_requests, 0);
    }

    #[test]
    fn privacy_runtime_start_with_profile_enables_persistent_dns_cache() {
        let tmp = std::env::temp_dir().join(format!("rust-browser-dnscache-{}", Uuid::new_v4()));
        let runtime = PrivacyRuntime::start_with_profile(Some(&tmp))
            .expect("start PrivacyRuntime with profile");
        assert!(
            tmp.join("dns_cache.sqlite3").exists(),
            "expected persistent dns_cache.sqlite3 to be created in profile dir"
        );
        drop(runtime);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_engine_binary_prioritizes_app_bundle_helpers_dir() {
        let tmp = std::env::temp_dir().join(format!("rust-browser-bundle-{}", Uuid::new_v4()));
        let crate_dir = tmp.join("crates/browser-shell");
        let macos_dir = tmp.join("RustBrowser.app/Contents/MacOS");
        let helpers_dir = tmp.join("RustBrowser.app/Contents/Helpers");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&macos_dir).unwrap();
        fs::create_dir_all(&helpers_dir).unwrap();

        let servo_bin_name = if cfg!(windows) {
            "servo-host.exe"
        } else {
            "servo-host"
        };
        let sibling_bin = macos_dir.join(servo_bin_name);
        let helper_bin = helpers_dir.join(servo_bin_name);
        fs::write(&sibling_bin, b"sibling").unwrap();
        fs::write(&helper_bin, b"helper").unwrap();

        let resolved = resolve_engine_binary_with_roots(
            EngineSelection::Servo,
            Some(&macos_dir),
            &crate_dir,
        );
        assert_eq!(resolved, helper_bin);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn container_dir_sanitization_blocks_traversal() {
        let base = Path::new("/tmp/app-data");
        let dir = container_profile_dir(base, &ContainerId::new("../../etc/passwd"));
        assert_eq!(dir, Path::new("/tmp/app-data/containers/______etc_passwd"));
        let default_dir = container_profile_dir(base, &ContainerId::new(""));
        assert_eq!(default_dir, Path::new("/tmp/app-data/containers/default"));
    }

    #[test]
    fn wake_channel_signals_and_drains_cleanly() {
        let (tx, mut rx) = wake_channel();
        assert!(rx.try_recv().is_err());
        tx.notify();
        tx.notify();
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn resolve_gstreamer_env_prefers_app_bundle_plugins_and_scanner() {
        let tmp = std::env::temp_dir().join(format!("rb-gst-bundle-{}", uuid::Uuid::new_v4()));
        let macos_dir = tmp.join("RustinetExplorer.app/Contents/MacOS");
        let helpers_dir = tmp.join("RustinetExplorer.app/Contents/Helpers");
        let plugins_dir = tmp.join("RustinetExplorer.app/Contents/Frameworks/gstreamer");
        fs::create_dir_all(&macos_dir).unwrap();
        fs::create_dir_all(&helpers_dir).unwrap();
        fs::create_dir_all(&plugins_dir).unwrap();

        let shell_exe = macos_dir.join("browser-shell");
        let servo_exe = helpers_dir.join("servo-host");
        let scanner_exe = helpers_dir.join("gst-plugin-scanner");
        fs::write(&shell_exe, b"shell").unwrap();
        fs::write(&servo_exe, b"servo").unwrap();
        fs::write(&scanner_exe, b"scanner").unwrap();

        let (plugin_env, scanner) =
            resolve_gstreamer_env_for_exes(Some(&shell_exe), &servo_exe, None, None);
        let plugins_str = plugin_env.expect("bundled plugin path");
        assert!(
            plugins_str.starts_with(plugins_dir.to_str().unwrap()),
            "expected bundled Frameworks/gstreamer first, got: {plugins_str}"
        );
        assert_eq!(scanner.as_deref(), Some(scanner_exe.as_path()));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unexpected_renderer_disconnect_marks_container_crashed_and_allows_respawn() {
        let (control_tx, _control_rx) = ipc_channel::ipc::channel::<ShellToEngine>().unwrap();
        let (_event_tx, event_rx) = mpsc::channel::<EngineToShell>();
        #[cfg(target_os = "macos")]
        let (_surface_tx, surface_rx) = mpsc::channel::<ReceivedSurfaceFrame>();
        let stop = Arc::new(AtomicBool::new(false));
        let disconnected = Arc::new(AtomicBool::new(false));

        let mut proc = EngineProcess {
            child: None,
            control_tx,
            event_rx,
            #[cfg(target_os = "macos")]
            surface_rx,
            stop: Arc::clone(&stop),
            disconnected: Arc::clone(&disconnected),
            event_thread: None,
            #[cfg(target_os = "macos")]
            surface_thread: None,
            privacy_thread: None,
            privacy_connected: Arc::new(AtomicBool::new(false)),
            ephemeral_dir: None,
        };

        // Healthy process reports no crash.
        assert!(proc.check_crashed().is_none());

        // Unexpected IPC disconnect while `stop == false` is immediately detected.
        disconnected.store(true, Ordering::Release);
        let reason = proc.check_crashed().expect("disconnect must trigger crash");
        assert!(reason.contains("disconnected"), "{reason}");

        // Intentional shutdown (`stop == true`) is NOT misclassified as a crash.
        stop.store(true, Ordering::Release);
        assert!(proc.check_crashed().is_none());
    }

    #[test]
    fn privacy_runtime_starts_net_ipc_0600_socket_and_propagates_to_servo_cmd() {
        let rt = PrivacyRuntime::start_default().expect("PrivacyRuntime should start");
        let sock_path = rt
            .bind_container_net_ipc_socket(&ContainerId::default_container())
            .expect("PrivacyRuntime must start a container-bound net_ipc Unix socket");
        assert!(sock_path.exists(), "net_ipc socket file must exist");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(sock_mode, 0o600, "net_ipc socket must be 0600");
            let parent_mode = std::fs::metadata(sock_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "net_ipc runtime dir must be 0700");
        }

        let mut servo_cmd = Command::new("servo-host");
        apply_net_ipc_socket_to_command(&mut servo_cmd, EngineSelection::Servo, Some(&sock_path));
        let args: Vec<&std::ffi::OsStr> = servo_cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                std::ffi::OsStr::new("--net-ipc-socket"),
                sock_path.as_os_str(),
            ]
        );
        let has_env = servo_cmd.get_envs().any(|(k, v)| {
            k == std::ffi::OsStr::new("DAMASCUS_NET_IPC_SOCKET")
                && v == Some(sock_path.as_os_str())
        });
        assert!(has_env, "DAMASCUS_NET_IPC_SOCKET env must be set");

        let mut test_renderer_cmd = Command::new("engine-host");
        apply_net_ipc_socket_to_command(
            &mut test_renderer_cmd,
            EngineSelection::TestRenderer,
            Some(&sock_path),
        );
        assert!(test_renderer_cmd.get_args().next().is_none());
        assert!(test_renderer_cmd.get_envs().next().is_none());

        // Each container gets its own socket, reused on a second request.
        let work = ContainerId::new("work");
        let work_sock = rt.bind_container_net_ipc_socket(&work).expect("bound socket");
        let other_sock = rt
            .bind_container_net_ipc_socket(&ContainerId::new("../other"))
            .expect("bound socket");
        assert_ne!(work_sock, sock_path);
        assert_ne!(work_sock, other_sock);
        assert_eq!(other_sock.parent(), sock_path.parent());
        assert_eq!(rt.bind_container_net_ipc_socket(&work).unwrap(), work_sock);
        assert!(work_sock.exists() && other_sock.exists());

        // A container that is gone takes its server and socket with it; one that comes back
        // gets a new socket.
        rt.release_container_net_ipc_socket(&work);
        assert!(!work_sock.exists() && other_sock.exists());
        let work_again = rt.bind_container_net_ipc_socket(&work).expect("bound socket");
        assert_ne!(work_again, work_sock);
        assert!(work_again.exists());
        let work_sock = work_again;

        drop(rt);
        assert!(!work_sock.exists() && !other_sock.exists());
        assert!(
            !sock_path.exists(),
            "net_ipc socket must be cleaned up on PrivacyRuntime drop"
        );
    }
}
