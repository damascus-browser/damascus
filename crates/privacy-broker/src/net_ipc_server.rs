//! Unified Network Process IPC Server (`PrivacyBroker::start_net_ipc_server`).
//!
//! Accepts renderer connections over a `0600` Unix domain socket inside a `0700` user-owned
//! directory, verifies peer UID (`getpeereid` / `SO_PEERCRED`), completes the `Hello`/`HelloAck`
//! handshake, and dispatches:
//! - `FetchStart` -> [`UnifiedHttpClient`] (HTTP/1.1, HTTP/2, HTTP/3 + full privacy pipeline,
//!   returning `ResponseHead` + `ResponseBody` [SHM handoff above 64 KiB] + `ResponseEnd`, or
//!   `FetchBlocked` / `FetchError`).
//! - `WtOpen` / `WtDatagram` / `WtStreamOpen` / `WtStreamData` / `WtClose` ->
//!   [`WebTransportBroker`] (QUIC + HTTP/3 WebTransport streams & datagrams).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};
use browser_ipc::net_ipc::{
    NetIpcConnection, NetIpcMessage, NetResponseHead, accept_handshake, bind_net_ipc_listener,
    verify_peer_is_same_user,
};
use tokio::sync::mpsc;

use crate::PrivacyBroker;
use crate::alt_svc::AltSvcCache;
use crate::h3_client::{
    UnifiedFetchOutcome, UnifiedFetchRequest, UnifiedHttpClient, UnifiedHttpConfig,
};
use crate::webtransport::{
    WebTransportBroker, WebTransportConfig, WebTransportOpenRequest, WebTransportSession,
};

/// Configuration for [`NetIpcServerHandle`] started via [`PrivacyBroker::start_net_ipc_server`].
#[derive(Clone, Debug, Default)]
pub struct NetIpcServerConfig {
    pub http: UnifiedHttpConfig,
    pub webtransport: WebTransportConfig,
    /// When `true`, attempts HTTP/3 on HTTPS origins even before an `Alt-Svc` header is cached.
    pub prefer_h3: bool,
}

/// Running handle for the `PrivacyBroker` unified network IPC server.
///
/// Dropping the handle signals graceful shutdown, removes the Unix socket file, and joins the
/// accept thread.
pub struct NetIpcServerHandle {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    alt_svc: Arc<AltSvcCache>,
}

impl NetIpcServerHandle {
    /// Returns the `0600` Unix domain socket path that renderers connect to before sandboxing.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a reference to the shared container-partitioned [`AltSvcCache`].
    #[must_use]
    pub fn alt_svc(&self) -> &Arc<AltSvcCache> {
        &self.alt_svc
    }

    /// Signals the accept loop to stop and cleans up the Unix socket file.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for NetIpcServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts the typed `net_ipc` Unix-socket server backed by `broker` and `runtime`.
pub fn start_net_ipc_server(
    broker: Arc<RwLock<PrivacyBroker>>,
    socket_path: PathBuf,
    runtime: tokio::runtime::Handle,
    config: NetIpcServerConfig,
) -> Result<NetIpcServerHandle> {
    let listener = bind_net_ipc_listener(&socket_path)
        .with_context(|| format!("failed to bind net_ipc listener at {}", socket_path.display()))?;
    listener
        .set_nonblocking(true)
        .context("failed to set net_ipc listener non-blocking")?;

    let alt_svc = Arc::new(AltSvcCache::new());
    let http_client = UnifiedHttpClient::new(Arc::clone(&broker), Arc::clone(&alt_svc), config.http)?;
    let wt_broker = WebTransportBroker::new(Arc::clone(&broker), config.webtransport);
    let prefer_h3 = config.prefer_h3;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let accept_thread = thread::Builder::new()
        .name("privacy-net-ipc-accept".to_owned())
        .spawn(move || {
            while !shutdown_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        if shutdown_loop.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let http = http_client.clone();
                        let wt = wt_broker.clone();
                        let rt = runtime.clone();
                        let _ = thread::Builder::new()
                            .name("privacy-net-ipc-conn".to_owned())
                            .spawn(move || {
                                let _ = handle_connection(stream, http, wt, rt, prefer_h3);
                            });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        if shutdown_loop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        })
        .context("failed to spawn privacy-net-ipc-accept thread")?;

    Ok(NetIpcServerHandle {
        socket_path,
        shutdown,
        accept_thread: Some(accept_thread),
        alt_svc,
    })
}

type WtSendStreamMap = Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<(Vec<u8>, bool)>>>>;

struct ActiveWtSession {
    session: Arc<WebTransportSession>,
    send_streams: WtSendStreamMap,
}

fn handle_connection(
    stream: std::os::unix::net::UnixStream,
    http_client: UnifiedHttpClient,
    wt_broker: WebTransportBroker,
    runtime: tokio::runtime::Handle,
    prefer_h3: bool,
) -> Result<()> {
    verify_peer_is_same_user(&stream)?;
    let mut reader = NetIpcConnection::from_stream(stream);
    accept_handshake(&mut reader)?;
    let writer = Arc::new(Mutex::new(reader.try_clone()?));
    let wt_sessions: Arc<Mutex<HashMap<u64, ActiveWtSession>>> =
        Arc::new(Mutex::new(HashMap::new()));

    while let Some(msg) = reader.recv()? {
        match msg {
            NetIpcMessage::FetchStart(req) => {
                let request_id = req.request_id;
                let http = http_client.clone();
                let writer = Arc::clone(&writer);
                let fetch_req = UnifiedFetchRequest {
                    method: req.method,
                    url: req.url,
                    headers: req.headers,
                    body: req.body,
                    container_id: req.container_id,
                    tab_id: req.tab_id,
                    resource_kind: req.resource_kind,
                    source_url: req.top_level_url.clone(),
                    top_level_url: req.top_level_url,
                    is_main_frame: req.is_main_frame,
                    prefer_h3,
                };
                runtime.spawn(async move {
                    match http.fetch(&fetch_req).await {
                        Ok(UnifiedFetchOutcome::Blocked { reason, rule }) => {
                            let full_reason = match rule {
                                Some(r) => format!("{reason} ({r})"),
                                None => reason,
                            };
                            let _ = send_locked(
                                &writer,
                                &NetIpcMessage::FetchBlocked {
                                    request_id,
                                    reason: full_reason,
                                },
                            );
                        }
                        Ok(UnifiedFetchOutcome::Response {
                            status,
                            version,
                            headers,
                            body,
                            effective_url,
                        }) => {
                            let head_ok = send_locked(
                                &writer,
                                &NetIpcMessage::ResponseHead(NetResponseHead {
                                    request_id,
                                    status,
                                    version,
                                    final_url: effective_url,
                                    headers,
                                }),
                            )
                            .is_ok();
                            if head_ok && !body.is_empty() {
                                let _ = send_locked(
                                    &writer,
                                    &NetIpcMessage::ResponseBody {
                                        request_id,
                                        data: body,
                                    },
                                );
                            }
                            if head_ok {
                                let _ = send_locked(
                                    &writer,
                                    &NetIpcMessage::ResponseEnd { request_id },
                                );
                            }
                        }
                        Err(err) => {
                            let _ = send_locked(
                                &writer,
                                &NetIpcMessage::FetchError {
                                    request_id,
                                    message: err.to_string(),
                                },
                            );
                        }
                    }
                });
            }
            NetIpcMessage::FetchCancel { .. } => {}
            NetIpcMessage::WtOpen(req) => {
                let session_id = req.session_id;
                let wt = wt_broker.clone();
                let writer = Arc::clone(&writer);
                let sessions = Arc::clone(&wt_sessions);
                let rt = runtime.clone();
                let open_req = WebTransportOpenRequest {
                    url: req.url,
                    container_id: req.container_id,
                    tab_id: req.tab_id,
                    source_url: req.top_level_url,
                    server_certificate_hashes: req.server_certificate_hashes,
                    protocols: Vec::new(),
                };
                runtime.spawn(async move {
                    match wt.open_session(&open_req).await {
                        Ok(session) => {
                            let max_datagram_size =
                                session.max_datagram_size().unwrap_or(0) as u32;
                            let session = Arc::new(session);
                            let active = ActiveWtSession {
                                session: Arc::clone(&session),
                                send_streams: Arc::new(Mutex::new(HashMap::new())),
                            };
                            {
                                let mut guard = sessions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.insert(session_id, active);
                            }

                            let _ = send_locked(
                                &writer,
                                &NetIpcMessage::WtOpened {
                                    session_id,
                                    max_datagram_size,
                                },
                            );

                            // Spawn datagram receive pump for this session.
                            let dg_session = Arc::clone(&session);
                            let dg_writer = Arc::clone(&writer);
                            rt.spawn(async move {
                                while let Ok(payload) = dg_session.receive_datagram().await {
                                    if send_locked(
                                        &dg_writer,
                                        &NetIpcMessage::WtDatagram {
                                            session_id,
                                            payload,
                                        },
                                    )
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            let _ = send_locked(
                                &writer,
                                &NetIpcMessage::WtError {
                                    session_id,
                                    message: err.to_string(),
                                },
                            );
                        }
                    }
                });
            }
            NetIpcMessage::WtDatagram {
                session_id,
                payload,
            } => {
                let session = {
                    let guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.get(&session_id).map(|s| Arc::clone(&s.session))
                };
                if let Some(session) = session
                    && let Err(err) = session.send_datagram(&payload)
                {
                    let _ = send_locked(
                        &writer,
                        &NetIpcMessage::WtError {
                            session_id,
                            message: err.to_string(),
                        },
                    );
                }
            }
            NetIpcMessage::WtStreamOpen {
                session_id,
                stream_id,
                bidirectional,
            } => {
                let entry = {
                    let guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard
                        .get(&session_id)
                        .map(|s| (Arc::clone(&s.session), Arc::clone(&s.send_streams)))
                };
                if let Some((session, send_streams)) = entry {
                    let writer = Arc::clone(&writer);
                    let rt = runtime.clone();
                    runtime.spawn(async move {
                        let (tx, mut rx) = mpsc::unbounded_channel::<(Vec<u8>, bool)>();
                        {
                            let mut guard = send_streams
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.insert(stream_id, tx);
                        }

                        if bidirectional {
                            match session.open_bi().await {
                                Ok((mut send, mut recv)) => {
                                    rt.spawn(async move {
                                        while let Some((data, fin)) = rx.recv().await {
                                            if !data.is_empty()
                                                && send.write_all(&data).await.is_err()
                                            {
                                                break;
                                            }
                                            if fin {
                                                let _ = send.finish().await;
                                                break;
                                            }
                                        }
                                    });
                                    let mut buf = vec![0u8; 16 * 1024];
                                    loop {
                                        match recv.read(&mut buf).await {
                                            Ok(Some(n)) if n > 0 => {
                                                if send_locked(
                                                    &writer,
                                                    &NetIpcMessage::WtStreamData {
                                                        session_id,
                                                        stream_id,
                                                        data: buf[..n].to_vec(),
                                                        fin: false,
                                                    },
                                                )
                                                .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            Ok(_) => {
                                                let _ = send_locked(
                                                    &writer,
                                                    &NetIpcMessage::WtStreamData {
                                                        session_id,
                                                        stream_id,
                                                        data: Vec::new(),
                                                        fin: true,
                                                    },
                                                );
                                                break;
                                            }
                                            Err(err) => {
                                                let _ = send_locked(
                                                    &writer,
                                                    &NetIpcMessage::WtError {
                                                        session_id,
                                                        message: err.to_string(),
                                                    },
                                                );
                                                break;
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = send_locked(
                                        &writer,
                                        &NetIpcMessage::WtError {
                                            session_id,
                                            message: err.to_string(),
                                        },
                                    );
                                }
                            }
                        } else {
                            match session.open_uni().await {
                                Ok(mut send) => {
                                    while let Some((data, fin)) = rx.recv().await {
                                        if !data.is_empty() && send.write_all(&data).await.is_err() {
                                            break;
                                        }
                                        if fin {
                                            let _ = send.finish().await;
                                            break;
                                        }
                                    }
                                }
                                Err(err) => {
                                    let _ = send_locked(
                                        &writer,
                                        &NetIpcMessage::WtError {
                                            session_id,
                                            message: err.to_string(),
                                        },
                                    );
                                }
                            }
                        }
                    });
                }
            }
            NetIpcMessage::WtStreamData {
                session_id,
                stream_id,
                data,
                fin,
            } => {
                let tx = {
                    let guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.get(&session_id).and_then(|s| {
                        let streams = s
                            .send_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        streams.get(&stream_id).cloned()
                    })
                };
                if let Some(tx) = tx {
                    let _ = tx.send((data, fin));
                }
            }
            NetIpcMessage::WtClose {
                session_id,
                code,
                reason,
            } => {
                let removed = {
                    let mut guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.remove(&session_id)
                };
                if let Some(active) = removed {
                    active.session.close(code, reason.as_bytes());
                }
            }
            _ => {}
        }
    }

    let remaining: Vec<ActiveWtSession> = {
        let mut guard = wt_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.drain().map(|(_, v)| v).collect()
    };
    for active in remaining {
        active.session.close(0, b"ipc_disconnected");
    }

    Ok(())
}

fn send_locked(writer: &Arc<Mutex<NetIpcConnection>>, msg: &NetIpcMessage) -> Result<()> {
    let mut guard = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.send(msg)
}
