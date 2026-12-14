//! Typed cross-process IPC control plane (`ipc-channel`) and zero-copy GPU surface transport
//! (macOS Mach-port `IOSurface`; Linux `SCM_RIGHTS` DMA-BUF stub).

pub mod messages;
pub mod net_ipc;
pub mod privacy_channel;
pub mod sandbox;

#[cfg(target_os = "macos")]
pub mod mach_surface;

#[cfg(target_os = "linux")]
pub mod dmabuf_surface;

use anyhow::{Context, Result};
use ipc_channel::ipc::{self, IpcOneShotServer, IpcReceiver, IpcSender};
use serde::{Deserialize, Serialize};

pub use messages::{
    EngineToShell, EvalWorld, FingerprintConfig, ShellToEngine, UserscriptPayload,
    UserscriptsBundle, is_reserved_engine_sentinel,
};
pub use privacy_channel::{
    PrivacyBrokerClient, PrivacyControlServer, PrivacyRequest, PrivacyResponse,
};

/// Bootstrap message sent by `engine-host` back to `browser-shell` over the one-shot server
/// to establish full-duplex typed control channels.
#[derive(Debug, Serialize, Deserialize)]
struct ControlHandshake {
    engine_to_shell_tx: IpcSender<ShellToEngine>,
    shell_to_engine_rx: IpcReceiver<EngineToShell>,
}

/// Shell-side bootstrap handle waiting for an `engine-host` child process to connect.
pub struct EngineControlServer {
    server: IpcOneShotServer<ControlHandshake>,
    server_name: String,
}

/// Shell-side established full-duplex control channel to an `engine-host` process.
pub struct ShellControlChannel {
    pub tx: IpcSender<ShellToEngine>,
    pub rx: IpcReceiver<EngineToShell>,
}

/// Engine-side established full-duplex control channel back to `browser-shell`.
pub struct EngineControlChannel {
    pub tx: IpcSender<EngineToShell>,
    pub rx: IpcReceiver<ShellToEngine>,
}

impl EngineControlServer {
    /// Creates a new one-shot IPC bootstrap server whose name is passed to the spawned `engine-host`.
    pub fn bind() -> Result<Self> {
        let (server, server_name) =
            IpcOneShotServer::<ControlHandshake>::new().context("failed to bind IpcOneShotServer")?;
        Ok(Self {
            server,
            server_name,
        })
    }

    /// Returns the OS bootstrap name to pass to `engine-host --control-server <name>`.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Waits for `engine-host` to connect and completes the bidirectional control channel handshake.
    pub fn accept(self) -> Result<ShellControlChannel> {
        let (_rx, handshake) = self
            .server
            .accept()
            .context("engine-host control handshake failed")?;
        Ok(ShellControlChannel {
            tx: handshake.engine_to_shell_tx,
            rx: handshake.shell_to_engine_rx,
        })
    }
}

impl EngineControlChannel {
    /// Connects from `engine-host` to `browser-shell`'s bootstrap name and returns full-duplex channels.
    pub fn connect(server_name: &str) -> Result<Self> {
        let bootstrap = IpcSender::<ControlHandshake>::connect(server_name.to_owned())
            .with_context(|| format!("failed to connect to control server '{server_name}'"))?;

        let (s2e_tx, s2e_rx) =
            ipc::channel::<ShellToEngine>().context("failed to allocate ShellToEngine channel")?;
        let (e2s_tx, e2s_rx) =
            ipc::channel::<EngineToShell>().context("failed to allocate EngineToShell channel")?;

        bootstrap
            .send(ControlHandshake {
                engine_to_shell_tx: s2e_tx,
                shell_to_engine_rx: e2s_rx,
            })
            .context("failed to send ControlHandshake")?;

        Ok(Self {
            tx: e2s_tx,
            rx: s2e_rx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{ContainerId, EngineKind, ResolvedTheme, TabId, ViewportSize};
    use std::thread;

    #[test]
    fn control_channel_full_duplex_roundtrip() {
        let server = EngineControlServer::bind().expect("bind server");
        let name = server.server_name().to_owned();

        let child = thread::spawn(move || {
            let engine = EngineControlChannel::connect(&name).expect("connect engine");
            engine
                .tx
                .send(EngineToShell::Ready {
                    engine: EngineKind::TestRenderer,
                    pid: std::process::id(),
                })
                .expect("send Ready");

            let msg = engine.rx.recv().expect("recv Init");
            assert!(matches!(msg, ShellToEngine::Init { .. }));
            engine
                .tx
                .send(EngineToShell::ShutdownAck)
                .expect("send ack");
        });

        let shell = server.accept().expect("accept handshake");
        let ready = shell.rx.recv().expect("recv ready");
        assert!(matches!(
            ready,
            EngineToShell::Ready {
                engine: EngineKind::TestRenderer,
                ..
            }
        ));

        shell
            .tx
            .send(ShellToEngine::Init {
                tab_id: TabId::new(),
                container_id: ContainerId::default_container(),
                viewport: ViewportSize::default(),
                theme: ResolvedTheme::Dark,
                initial_url: "https://servo.org".to_owned(),
            })
            .expect("send init");

        let ack = shell.rx.recv().expect("recv ack");
        assert!(matches!(ack, EngineToShell::ShutdownAck));
        child.join().expect("child thread joined");
    }
}
