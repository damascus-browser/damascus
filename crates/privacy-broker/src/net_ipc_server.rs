//! Unified Network Process IPC Server (`PrivacyBroker::start_net_ipc_server`).
//!
//! Accepts renderer connections over a `0600` Unix domain socket inside a `0700` user-owned
//! directory, verifies peer UID (`getpeereid` / `SO_PEERCRED`), completes the `Hello`/`HelloAck`
//! handshake, and dispatches:
//! - `FetchStart` / `FetchCancel` -> [`UnifiedHttpClient`] (HTTP/1.1, HTTP/2, HTTP/3 + full
//!   privacy pipeline, with per-connection concurrency caps, real abort on `FetchCancel`, and
//!   bounded non-blocking outbound writer queue).
//! - `WtOpen` / `WtDatagram` / `WtStreamOpen` / `WtStreamData` / `WtClose` ->
//!   [`WebTransportBroker`] (QUIC + HTTP/3 WebTransport bidi/uni streams, incoming peer streams
//!   via `WtIncomingStream`, and unreliable datagrams).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};
use browser_core::ContainerId;
use browser_ipc::net_ipc::{
    NetIpcConnection, NetIpcMessage, NetResponseHead, accept_handshake, bind_net_ipc_listener,
    verify_peer_is_same_user,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;

use crate::PrivacyBroker;
use crate::alt_svc::AltSvcCache;
use crate::h3_client::{
    UnifiedFetchOutcome, UnifiedFetchRequest, UnifiedHttpClient, UnifiedHttpConfig,
};
use crate::webtransport::{
    WebTransportBroker, WebTransportConfig, WebTransportOpenRequest, WebTransportSession,
};

/// Hard cap on simultaneous renderer `net_ipc` connections accepted by a broker instance.
pub const MAX_CONCURRENT_NET_IPC_CONNS: usize = 64;
/// Hard cap on simultaneous in-flight HTTP fetches per renderer connection.
pub const MAX_INFLIGHT_FETCHES_PER_CONN: usize = 64;
/// Bounded outbound IPC message queue depth per renderer connection.
const OUTBOUND_QUEUE_CAPACITY: usize = 64;
/// Bounded outbound WebTransport stream data queue depth per stream.
const WT_STREAM_QUEUE_CAPACITY: usize = 64;
/// Write timeout for draining outbound IPC frames to a renderer (disconnects stalled peers).
const WRITER_TIMEOUT: Duration = Duration::from_secs(5);
/// High bit marking broker-assigned incoming WebTransport stream IDs to avoid client collisions.
const INCOMING_WT_STREAM_ID_FLAG: u64 = 1 << 63;

/// Configuration for [`NetIpcServerHandle`] started via [`PrivacyBroker::start_net_ipc_server`].
#[derive(Clone, Debug, Default)]
pub struct NetIpcServerConfig {
    pub http: UnifiedHttpConfig,
    pub webtransport: WebTransportConfig,
    /// When `true`, attempts HTTP/3 on HTTPS origins even before an `Alt-Svc` header is cached.
    pub prefer_h3: bool,
    /// When `Some`, binds every accepted connection to this authoritative [`ContainerId`] on the
    /// broker side, unconditionally overriding renderer-supplied `container_id` fields in
    /// `FetchStart` and `WtOpen`.
    pub bound_container_id: Option<ContainerId>,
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

    /// Returns a reference to the shared partitioned [`AltSvcCache`].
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

struct ConnSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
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
    let bound_container_id = config.bound_container_id;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let alt_svc_for_accept = Arc::clone(&alt_svc);

    let accept_thread = thread::Builder::new()
        .name("privacy-net-ipc-accept".to_owned())
        .spawn(move || {
            while !shutdown_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        if shutdown_loop.load(Ordering::SeqCst) {
                            break;
                        }
                        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_CONCURRENT_NET_IPC_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            drop(stream);
                            continue;
                        }
                        let slot = ConnSlotGuard {
                            active: Arc::clone(&active_conns),
                        };
                        let _ = stream.set_nonblocking(false);
                        let http = http_client.clone();
                        let wt = wt_broker.clone();
                        let rt = runtime.clone();
                        let bound = bound_container_id.clone();
                        let alt_svc = Arc::clone(&alt_svc_for_accept);
                        let _ = thread::Builder::new()
                            .name("privacy-net-ipc-conn".to_owned())
                            .spawn(move || {
                                let _slot = slot;
                                let _ = handle_connection(stream, http, wt, alt_svc, rt, prefer_h3, bound);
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

type WtSendStreamMap = Arc<Mutex<HashMap<u64, mpsc::Sender<(Vec<u8>, bool)>>>>;

struct ActiveWtSession {
    session: Arc<WebTransportSession>,
    send_streams: WtSendStreamMap,
    pump_handles: Arc<Mutex<Vec<AbortHandle>>>,
}

impl ActiveWtSession {
    fn shutdown(&self, code: u32, reason: &[u8]) {
        self.session.close(code, reason);
        let handles: Vec<AbortHandle> = {
            let mut guard = self
                .pump_handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain(..).collect()
        };
        for h in handles {
            h.abort();
        }
        let mut streams = self
            .send_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.clear();
    }
}

struct ConnectionCleanupGuard {
    disconnected: Arc<AtomicBool>,
    inflight_fetches: Arc<Mutex<HashMap<u64, AbortHandle>>>,
    wt_sessions: Arc<Mutex<HashMap<u64, ActiveWtSession>>>,
    ephemeral_containers: Arc<Mutex<HashSet<ContainerId>>>,
    alt_svc: Arc<AltSvcCache>,
}

impl Drop for ConnectionCleanupGuard {
    fn drop(&mut self) {
        self.disconnected.store(true, Ordering::SeqCst);

        let fetches: Vec<AbortHandle> = {
            let mut guard = self
                .inflight_fetches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in fetches {
            handle.abort();
        }

        let sessions: Vec<ActiveWtSession> = {
            let mut guard = self
                .wt_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().map(|(_, s)| s).collect()
        };
        for active in sessions {
            active.shutdown(0, b"ipc_disconnected");
        }

        let ephemerals: Vec<ContainerId> = {
            let mut guard = self
                .ephemeral_containers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().collect()
        };
        for container in ephemerals {
            self.alt_svc.clear_container(&container);
        }
    }
}

async fn enqueue_outbound(tx: &mpsc::Sender<NetIpcMessage>, msg: NetIpcMessage) -> bool {
    tokio::time::timeout(WRITER_TIMEOUT, tx.send(msg))
        .await
        .is_ok_and(|res| res.is_ok())
}

fn handle_connection(
    stream: std::os::unix::net::UnixStream,
    http_client: UnifiedHttpClient,
    wt_broker: WebTransportBroker,
    alt_svc: Arc<AltSvcCache>,
    runtime: tokio::runtime::Handle,
    prefer_h3: bool,
    bound_container_id: Option<ContainerId>,
) -> Result<()> {
    verify_peer_is_same_user(&stream)?;
    let writer_raw = stream
        .try_clone()
        .context("failed to clone net_ipc stream for writer thread")?;
    let _ = writer_raw.set_write_timeout(Some(WRITER_TIMEOUT));

    let mut reader = NetIpcConnection::from_stream(stream);
    accept_handshake(&mut reader)?;

    let disconnected = Arc::new(AtomicBool::new(false));
    let inflight_fetches: Arc<Mutex<HashMap<u64, AbortHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let wt_sessions: Arc<Mutex<HashMap<u64, ActiveWtSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let ephemeral_containers: Arc<Mutex<HashSet<ContainerId>>> =
        Arc::new(Mutex::new(HashSet::new()));

    // RAII cleanup runs on EVERY return path (normal EOF or error).
    let _cleanup = ConnectionCleanupGuard {
        disconnected: Arc::clone(&disconnected),
        inflight_fetches: Arc::clone(&inflight_fetches),
        wt_sessions: Arc::clone(&wt_sessions),
        ephemeral_containers: Arc::clone(&ephemeral_containers),
        alt_svc,
    };

    // Dedicated OS writer thread draining a bounded mpsc channel so Tokio workers NEVER block
    // on socket writes and a stalled renderer is disconnected cleanly on timeout.
    let (out_tx, mut out_rx) = mpsc::channel::<NetIpcMessage>(OUTBOUND_QUEUE_CAPACITY);
    let writer_disconnected = Arc::clone(&disconnected);
    let writer_thread = thread::Builder::new()
        .name("privacy-net-ipc-writer".to_owned())
        .spawn(move || {
            let mut writer_conn = NetIpcConnection::from_stream(writer_raw);
            while let Some(msg) = out_rx.blocking_recv() {
                if writer_disconnected.load(Ordering::SeqCst) {
                    break;
                }
                if writer_conn.send(&msg).is_err() {
                    writer_disconnected.store(true, Ordering::SeqCst);
                    break;
                }
            }
        })
        .context("failed to spawn privacy-net-ipc-writer thread")?;

    let fetch_semaphore = Arc::new(Semaphore::new(MAX_INFLIGHT_FETCHES_PER_CONN));
    let next_incoming_wt_stream = Arc::new(AtomicU64::new(1));

    while !disconnected.load(Ordering::SeqCst) {
        let Some(msg) = reader.recv()? else {
            break;
        };
        match msg {
            NetIpcMessage::FetchStart(req) => {
                let request_id = req.request_id;
                let effective_container = bound_container_id
                    .clone()
                    .unwrap_or(req.container_id);
                if effective_container.is_ephemeral() {
                    ephemeral_containers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(effective_container.clone());
                }

                let http = http_client.clone();
                let out_tx = out_tx.clone();
                let sem = Arc::clone(&fetch_semaphore);
                let inflight_map = Arc::clone(&inflight_fetches);
                let fetch_req = UnifiedFetchRequest {
                    method: req.method,
                    url: req.url,
                    headers: req.headers,
                    body: req.body,
                    container_id: effective_container,
                    tab_id: req.tab_id,
                    resource_kind: req.resource_kind,
                    source_url: req.top_level_url.clone(),
                    top_level_url: req.top_level_url,
                    is_main_frame: req.is_main_frame,
                    prefer_h3,
                };

                let inflight_cleanup = Arc::clone(&inflight_map);
                let handle = runtime.spawn(async move {
                    let _permit = match sem.acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return,
                    };
                    match http.fetch(&fetch_req).await {
                        Ok(UnifiedFetchOutcome::Blocked { reason, rule }) => {
                            let full_reason = match rule {
                                Some(r) => format!("{reason} ({r})"),
                                None => reason,
                            };
                            let _ = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::FetchBlocked {
                                    request_id,
                                    reason: full_reason,
                                },
                            )
                            .await;
                        }
                        Ok(UnifiedFetchOutcome::Response {
                            status,
                            version,
                            headers,
                            body,
                            effective_url,
                        }) => {
                            let head_ok = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::ResponseHead(NetResponseHead {
                                    request_id,
                                    status,
                                    version,
                                    final_url: effective_url,
                                    headers,
                                }),
                            )
                            .await;
                            if head_ok && !body.is_empty() {
                                let _ = enqueue_outbound(
                                    &out_tx,
                                    NetIpcMessage::ResponseBody {
                                        request_id,
                                        data: body,
                                    },
                                )
                                .await;
                            }
                            if head_ok {
                                let _ = enqueue_outbound(
                                    &out_tx,
                                    NetIpcMessage::ResponseEnd { request_id },
                                )
                                .await;
                            }
                        }
                        Err(err) => {
                            let _ = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::FetchError {
                                    request_id,
                                    message: err.to_string(),
                                },
                            )
                            .await;
                        }
                    }
                    inflight_cleanup
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&request_id);
                });

                inflight_map
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(request_id, handle.abort_handle());
            }
            NetIpcMessage::FetchCancel { request_id } => {
                if let Some(abort_handle) = inflight_fetches
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&request_id)
                {
                    abort_handle.abort();
                }
            }
            NetIpcMessage::WtOpen(req) => {
                let session_id = req.session_id;
                let effective_container = bound_container_id
                    .clone()
                    .unwrap_or(req.container_id);
                if effective_container.is_ephemeral() {
                    ephemeral_containers
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(effective_container.clone());
                }

                let wt = wt_broker.clone();
                let out_tx = out_tx.clone();
                let sessions = Arc::clone(&wt_sessions);
                let disc = Arc::clone(&disconnected);
                let incoming_seq = Arc::clone(&next_incoming_wt_stream);
                let rt = runtime.clone();
                let open_req = WebTransportOpenRequest {
                    url: req.url,
                    container_id: effective_container,
                    tab_id: req.tab_id,
                    source_url: req.top_level_url,
                    server_certificate_hashes: req.server_certificate_hashes,
                    protocols: Vec::new(),
                };

                runtime.spawn(async move {
                    match wt.open_session(&open_req).await {
                        Ok(session) => {
                            // Never leak a session completed after the renderer disconnected.
                            if disc.load(Ordering::SeqCst) {
                                session.close(0, b"ipc_disconnected");
                                return;
                            }
                            let max_datagram_size =
                                session.max_datagram_size().unwrap_or(0) as u32;
                            let session = Arc::new(session);
                            let send_streams: WtSendStreamMap =
                                Arc::new(Mutex::new(HashMap::new()));
                            let pump_handles = Arc::new(Mutex::new(Vec::new()));

                            // 1. Datagram receive pump.
                            let dg_session = Arc::clone(&session);
                            let dg_tx = out_tx.clone();
                            let dg_handle = rt.spawn(async move {
                                while let Ok(payload) = dg_session.receive_datagram().await {
                                    if !enqueue_outbound(
                                        &dg_tx,
                                        NetIpcMessage::WtDatagram {
                                            session_id,
                                            payload,
                                        },
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                            });

                            // 2. Server-initiated bidirectional stream accept pump (`WtIncomingStream`).
                            let bi_session = Arc::clone(&session);
                            let bi_tx = out_tx.clone();
                            let bi_send_map = Arc::clone(&send_streams);
                            let bi_seq = Arc::clone(&incoming_seq);
                            let bi_rt = rt.clone();
                            let bi_handle = rt.spawn(async move {
                                while let Ok((mut send, recv)) = bi_session.accept_bi().await {
                                    let stream_id = INCOMING_WT_STREAM_ID_FLAG
                                        | bi_seq.fetch_add(1, Ordering::Relaxed);
                                    let (stx, mut srx) =
                                        mpsc::channel::<(Vec<u8>, bool)>(WT_STREAM_QUEUE_CAPACITY);
                                    bi_send_map
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .insert(stream_id, stx);

                                    if !enqueue_outbound(
                                        &bi_tx,
                                        NetIpcMessage::WtIncomingStream {
                                            session_id,
                                            stream_id,
                                            bidirectional: true,
                                        },
                                    )
                                    .await
                                    {
                                        break;
                                    }

                                    bi_rt.spawn(async move {
                                        while let Some((data, fin)) = srx.recv().await {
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

                                    let read_tx = bi_tx.clone();
                                    bi_rt.spawn(async move {
                                        pump_wt_recv(recv, session_id, stream_id, read_tx).await;
                                    });
                                }
                            });

                            // 3. Server-initiated unidirectional stream accept pump (`WtIncomingStream`).
                            let uni_session = Arc::clone(&session);
                            let uni_tx = out_tx.clone();
                            let uni_seq = Arc::clone(&incoming_seq);
                            let uni_rt = rt.clone();
                            let uni_handle = rt.spawn(async move {
                                while let Ok(recv) = uni_session.accept_uni().await {
                                    let stream_id = INCOMING_WT_STREAM_ID_FLAG
                                        | uni_seq.fetch_add(1, Ordering::Relaxed);
                                    if !enqueue_outbound(
                                        &uni_tx,
                                        NetIpcMessage::WtIncomingStream {
                                            session_id,
                                            stream_id,
                                            bidirectional: false,
                                        },
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    let read_tx = uni_tx.clone();
                                    uni_rt.spawn(async move {
                                        pump_wt_recv(recv, session_id, stream_id, read_tx).await;
                                    });
                                }
                            });

                            {
                                let mut handles = pump_handles
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                handles.push(dg_handle.abort_handle());
                                handles.push(bi_handle.abort_handle());
                                handles.push(uni_handle.abort_handle());
                            }

                            let active = ActiveWtSession {
                                session,
                                send_streams,
                                pump_handles,
                            };

                            {
                                let mut guard = sessions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if disc.load(Ordering::SeqCst) {
                                    active.shutdown(0, b"ipc_disconnected");
                                    return;
                                }
                                guard.insert(session_id, active);
                            }

                            let _ = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::WtOpened {
                                    session_id,
                                    max_datagram_size,
                                },
                            )
                            .await;
                        }
                        Err(err) => {
                            let _ = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::WtError {
                                    session_id,
                                    message: err.to_string(),
                                },
                            )
                            .await;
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
                    let _ = out_tx.try_send(NetIpcMessage::WtError {
                        session_id,
                        message: err.to_string(),
                    });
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
                    guard.get(&session_id).map(|s| {
                        (
                            Arc::clone(&s.session),
                            Arc::clone(&s.send_streams),
                            Arc::clone(&s.pump_handles),
                        )
                    })
                };
                if let Some((session, send_streams, pump_handles)) = entry {
                    // Register bounded outbound channel SYNCHRONOUSLY before spawning so immediate
                    // `WtStreamData` frames sent right after `WtStreamOpen` are never dropped!
                    let (stx, mut srx) =
                        mpsc::channel::<(Vec<u8>, bool)>(WT_STREAM_QUEUE_CAPACITY);
                    {
                        let mut guard = send_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.insert(stream_id, stx);
                    }

                    let out_tx = out_tx.clone();
                    let rt = runtime.clone();
                    let handle = runtime.spawn(async move {
                        if bidirectional {
                            match session.open_bi().await {
                                Ok((mut send, recv)) => {
                                    rt.spawn(async move {
                                        while let Some((data, fin)) = srx.recv().await {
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
                                    pump_wt_recv(recv, session_id, stream_id, out_tx).await;
                                }
                                Err(err) => {
                                    let _ = enqueue_outbound(
                                        &out_tx,
                                        NetIpcMessage::WtError {
                                            session_id,
                                            message: err.to_string(),
                                        },
                                    )
                                    .await;
                                }
                            }
                        } else {
                            match session.open_uni().await {
                                Ok(mut send) => {
                                    while let Some((data, fin)) = srx.recv().await {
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
                                    let _ = enqueue_outbound(
                                        &out_tx,
                                        NetIpcMessage::WtError {
                                            session_id,
                                            message: err.to_string(),
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                    });
                    pump_handles
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(handle.abort_handle());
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
                    let _ = tx.blocking_send((data, fin));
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
                    active.shutdown(code, reason.as_bytes());
                }
            }
            _ => {}
        }
    }

    drop(out_tx);
    let _ = writer_thread.join();
    Ok(())
}

async fn pump_wt_recv(
    mut recv: wtransport::RecvStream,
    session_id: u64,
    stream_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) if n > 0 => {
                if !enqueue_outbound(
                    &out_tx,
                    NetIpcMessage::WtStreamData {
                        session_id,
                        stream_id,
                        data: buf[..n].to_vec(),
                        fin: false,
                    },
                )
                .await
                {
                    break;
                }
            }
            Ok(_) => {
                let _ = enqueue_outbound(
                    &out_tx,
                    NetIpcMessage::WtStreamData {
                        session_id,
                        stream_id,
                        data: Vec::new(),
                        fin: true,
                    },
                )
                .await;
                break;
            }
            Err(err) => {
                let _ = enqueue_outbound(
                    &out_tx,
                    NetIpcMessage::WtError {
                        session_id,
                        message: err.to_string(),
                    },
                )
                .await;
                break;
            }
        }
    }
}
