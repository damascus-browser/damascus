//! Supervises out-of-process renderer daemons (`servo-host` / `engine-host`), hosts the
//! shared `PrivacyBroker` IPC channel + loopback HTTP/CONNECT proxy, and routes multi-tab
//! and per-`ContainerId` lifecycle/control/input messages.

use anyhow::{Context, Result};
use browser_core::{
    ContainerId, EngineKind, InputEvent, MediaCommand, ResolvedTheme, TabId, ViewportSize,
};
use browser_ipc::{
    EngineControlServer, EngineToShell, PrivacyControlServer, ShellControlChannel, ShellToEngine,
};
use privacy_broker::{PrivacyBroker, PrivacyBrokerProxy};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::{debug, info, warn};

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
    pub proxy_addr: SocketAddr,
    proxy_shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    proxy_thread: Option<JoinHandle<()>>,
}

impl PrivacyRuntime {
    /// Initializes `PrivacyBroker::with_default_bundled_lists()` and starts the loopback
    /// HTTP/CONNECT proxy on a background Tokio runtime thread.
    pub fn start_default() -> Result<Self> {
        let broker = Arc::new(RwLock::new(PrivacyBroker::with_default_bundled_lists()));
        Self::start_with_broker(broker)
    }

    /// Starts the loopback proxy backed by a caller-supplied `Arc<RwLock<PrivacyBroker>>`.
    pub fn start_with_broker(broker: Arc<RwLock<PrivacyBroker>>) -> Result<Self> {
        let (addr_tx, addr_rx) = mpsc::channel::<Result<SocketAddr>>();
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
                    match PrivacyBrokerProxy::start_with_shutdown(broker_for_proxy).await {
                        Ok((addr, inner_shutdown)) => {
                            let _ = addr_tx.send(Ok(addr));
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

        let proxy_addr = addr_rx
            .recv()
            .context("privacy-broker-proxy thread exited before binding")??;

        info!(%proxy_addr, "PrivacyBroker loopback HTTP/CONNECT proxy started");

        Ok(Self {
            broker,
            proxy_addr,
            proxy_shutdown_tx: Some(stop_tx),
            proxy_thread: Some(proxy_thread),
        })
    }
}

impl Drop for PrivacyRuntime {
    fn drop(&mut self) {
        if let Some(tx) = self.proxy_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.proxy_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Parameters for spawning an out-of-process renderer daemon.
pub struct EngineSpawnConfig {
    pub selection: EngineSelection,
    pub container_id: ContainerId,
    pub tab_id: TabId,
    pub viewport: ViewportSize,
    pub theme: ResolvedTheme,
    pub initial_url: String,
    pub privacy_broker: Option<Arc<RwLock<PrivacyBroker>>>,
    pub privacy_proxy_addr: Option<SocketAddr>,
}

/// Handle to a single live out-of-process renderer daemon (`servo-host` or `engine-host`).
pub struct EngineProcess {
    child: Child,
    control_tx: ipc_channel::ipc::IpcSender<ShellToEngine>,
    pub event_rx: Receiver<EngineToShell>,
    #[cfg(target_os = "macos")]
    pub surface_rx: Receiver<ReceivedSurfaceFrame>,
    stop: Arc<AtomicBool>,
    event_thread: Option<JoinHandle<()>>,
    #[cfg(target_os = "macos")]
    surface_thread: Option<JoinHandle<()>>,
    privacy_thread: Option<JoinHandle<()>>,
}

impl EngineProcess {
    /// Binds IPC servers, spawns `servo-host` (or `engine-host`), completes the control
    /// handshake, starts per-process privacy IPC supervision, and sends `ShellToEngine::Init`.
    pub fn spawn(cfg: EngineSpawnConfig) -> Result<Self> {
        let EngineSpawnConfig {
            selection,
            container_id,
            tab_id,
            viewport,
            theme,
            initial_url,
            privacy_broker,
            privacy_proxy_addr,
        } = cfg;
        let control_server = EngineControlServer::bind()?;

        #[cfg(target_os = "macos")]
        let surface_receiver = MachSurfaceReceiver::bind()?;

        let exe_path = resolve_engine_binary(selection);
        let mut cmd = Command::new(&exe_path);
        cmd.arg("--control-server")
            .arg(control_server.server_name());

        #[cfg(target_os = "macos")]
        cmd.arg("--surface-server")
            .arg(surface_receiver.service_name());

        // Propagate GStreamer plugin & dynamic library paths for `servo-host` media playback.
        if selection == EngineSelection::Servo {
            let mut gst_paths: Vec<String> = Vec::new();
            if let Ok(out) = Command::new("pkg-config")
                .args(["--variable=pluginsdir", "gstreamer-1.0"])
                .output()
                && out.status.success()
            {
                let core_dir = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !core_dir.is_empty() {
                    gst_paths.push(core_dir);
                }
            }
            if let Ok(existing) = std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0")
                && !existing.is_empty()
            {
                for part in existing.split(':').filter(|s| !s.is_empty()) {
                    if !gst_paths.iter().any(|p| p == part) {
                        gst_paths.push(part.to_owned());
                    }
                }
            }
            if !gst_paths.is_empty() {
                cmd.env("GST_PLUGIN_SYSTEM_PATH_1_0", gst_paths.join(":"));
            }
        }
        for var in ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
            if let Ok(val) = std::env::var(var)
                && !val.is_empty()
            {
                cmd.env(var, val);
            }
        }

        let mut privacy_thread = None;
        if selection == EngineSelection::Servo {
            if let Some(broker) = privacy_broker {
                let privacy_server = PrivacyControlServer::bind()?;
                cmd.arg("--privacy-server")
                    .arg(privacy_server.server_name());
                let stop_flag = Arc::new(AtomicBool::new(false));
                let _stop_clone = Arc::clone(&stop_flag);
                let handle = thread::Builder::new()
                    .name(format!("privacy-ipc-{}", container_id.as_str()))
                    .spawn(move || {
                        let Ok(rx) = privacy_server.accept() else {
                            return;
                        };
                        while let Ok(req) = rx.recv() {
                            let mut guard = broker
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !guard.handle_ipc_request(req) {
                                break;
                            }
                        }
                    })
                    .context("failed to spawn privacy IPC thread")?;
                privacy_thread = Some(handle);
            }
            if let Some(addr) = privacy_proxy_addr {
                cmd.arg("--privacy-proxy").arg(addr.to_string());
            }
        }

        info!(
            binary = %exe_path.display(),
            ?selection,
            container = container_id.as_str(),
            "spawning out-of-process renderer"
        );
        let child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn {:?} at '{}'",
                selection,
                exe_path.display()
            )
        })?;

        let ShellControlChannel {
            tx: control_tx,
            rx: control_rx,
        } = control_server.accept()?;

        control_tx
            .send(ShellToEngine::Init {
                tab_id,
                container_id,
                viewport,
                theme,
                initial_url,
            })
            .context("failed to send ShellToEngine::Init")?;

        let stop = Arc::new(AtomicBool::new(false));
        let (event_tx, event_rx) = mpsc::channel();
        let event_thread = thread::Builder::new()
            .name("engine-control-rx".into())
            .spawn(move || {
                while let Ok(msg) = control_rx.recv() {
                    let is_shutdown = matches!(msg, EngineToShell::ShutdownAck);
                    if event_tx.send(msg).is_err() || is_shutdown {
                        break;
                    }
                }
            })
            .context("failed to spawn engine-control-rx thread")?;

        #[cfg(target_os = "macos")]
        let (surface_tx, surface_rx) = mpsc::channel();
        #[cfg(target_os = "macos")]
        let surface_stop = Arc::clone(&stop);
        #[cfg(target_os = "macos")]
        let surface_thread = thread::Builder::new()
            .name("engine-surface-rx".into())
            .spawn(move || {
                while !surface_stop.load(Ordering::Acquire) {
                    match surface_receiver.recv_timeout(Some(Duration::from_millis(100))) {
                        Ok(Some(frame)) => {
                            if surface_tx.send(frame).is_err() {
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
            child,
            control_tx,
            event_rx,
            #[cfg(target_os = "macos")]
            surface_rx,
            stop,
            event_thread: Some(event_thread),
            #[cfg(target_os = "macos")]
            surface_thread: Some(surface_thread),
            privacy_thread,
        })
    }

    pub fn send(&self, msg: ShellToEngine) {
        let _ = self.control_tx.send(msg);
    }
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.control_tx.send(ShellToEngine::Shutdown);

        let mut exited = false;
        for _ in 0..10 {
            if let Ok(Some(_)) = self.child.try_wait() {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if !exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }

        #[cfg(target_os = "macos")]
        if let Some(handle) = self.surface_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.event_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.privacy_thread.take() {
            let _ = handle.join();
        }
    }
}

/// Supervises per-`ContainerId` renderer processes and multiplexes multi-tab commands/frames.
pub struct EngineSupervisor {
    selection: EngineSelection,
    privacy: PrivacyRuntime,
    processes: HashMap<ContainerId, EngineProcess>,
    tab_containers: HashMap<TabId, ContainerId>,
    active_tab_id: TabId,
    viewport: ViewportSize,
    theme: ResolvedTheme,
    event_tx: Sender<EngineToShell>,
    pub event_rx: Receiver<EngineToShell>,
    #[cfg(target_os = "macos")]
    surface_tx: Sender<ReceivedSurfaceFrame>,
    #[cfg(target_os = "macos")]
    pub surface_rx: Receiver<ReceivedSurfaceFrame>,
}

impl EngineSupervisor {
    /// Starts the shared [`PrivacyRuntime`] and spawns the initial renderer process.
    pub fn start(
        selection: EngineSelection,
        initial_tab: TabId,
        initial_container: ContainerId,
        viewport: ViewportSize,
        theme: ResolvedTheme,
        initial_url: String,
    ) -> Result<Self> {
        let privacy = PrivacyRuntime::start_default()?;
        let (event_tx, event_rx) = mpsc::channel();
        #[cfg(target_os = "macos")]
        let (surface_tx, surface_rx) = mpsc::channel();

        let mut supervisor = Self {
            selection,
            privacy,
            processes: HashMap::new(),
            tab_containers: HashMap::new(),
            active_tab_id: initial_tab,
            viewport,
            theme,
            event_tx,
            event_rx,
            #[cfg(target_os = "macos")]
            surface_tx,
            #[cfg(target_os = "macos")]
            surface_rx,
        };

        supervisor.spawn_tab(initial_tab, initial_container, theme, initial_url)?;
        Ok(supervisor)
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
        } else {
            let proc = EngineProcess::spawn(EngineSpawnConfig {
                selection: self.selection,
                container_id: container_id.clone(),
                tab_id,
                viewport: self.viewport,
                theme,
                initial_url,
                privacy_broker: Some(Arc::clone(&self.privacy.broker)),
                privacy_proxy_addr: Some(self.privacy.proxy_addr),
            })?;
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

    fn process_for_tab(&self, tab_id: TabId) -> Option<&EngineProcess> {
        let cid = self.tab_containers.get(&tab_id)?;
        self.processes.get(cid)
    }
}

/// Resolves the renderer executable path (`servo-host` by default; `engine-host` when selected).
///
/// Checks:
/// 1. Sibling next to `current_exe()`
/// 2. Workspace sibling `engines/servo-host/target/{debug,release}/servo-host` or
///    `target/{debug,release}/engine-host`
/// 3. Fallback to binary name on `PATH`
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
        let stats = runtime.broker.read().unwrap().stats();
        assert_eq!(stats.total_requests, 0);
    }
}
