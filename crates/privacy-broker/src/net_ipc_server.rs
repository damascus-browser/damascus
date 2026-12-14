//! Unified Network Process IPC Server (`PrivacyBroker::start_net_ipc_server`).
//!
//! Accepts renderer connections over a `0600` Unix domain socket inside a `0700` user-owned
//! directory, verifies peer UID (`getpeereid` / `SO_PEERCRED`), completes the `Hello`/`HelloAck`
//! handshake, and dispatches:
//! - `FetchStart` / `FetchCancel` -> [`UnifiedHttpClient`] (HTTP/1.1, HTTP/2, HTTP/3 + full
//!   privacy pipeline, with per-connection concurrency caps, real abort on `FetchCancel`, and
//!   bounded non-blocking outbound writer queue).
//! - `WtOpen` / `WtDatagram` / `WtStreamOpen` / `WtStreamData` / `WtStreamReset` / `WtStreamStop` /
//!   `WtClose` -> [`WebTransportBroker`] (QUIC + HTTP/3 WebTransport bidi/uni streams, incoming
//!   peer streams via `WtIncomingStream`, unreliable datagrams, per-stream `RESET_STREAM` /
//!   `STOP_SENDING` in both directions, and peer-initiated session close reported as `WtClose`).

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
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::AbortHandle;

use crate::PrivacyBroker;
use crate::alt_svc::AltSvcCache;
use crate::h3_client::{
    UnifiedFetchOutcome, UnifiedFetchRequest, UnifiedHttpClient, UnifiedHttpConfig,
};
use crate::webtransport::{
    WebTransportBroker, WebTransportConfig, WebTransportOpenRequest, WebTransportSession,
    WebTransportSessionEnd,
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

/// A command for the task that owns the sending half of a WebTransport stream.
enum WtSendCmd {
    /// Write `data`, then finish the stream when `fin` is set.
    Data(Vec<u8>, bool),
    /// Abandon the stream with `RESET_STREAM(code)`.
    Reset(u32),
}

type WtSendStreamMap = Arc<Mutex<HashMap<u64, mpsc::Sender<WtSendCmd>>>>;
/// Per-stream one-shot channels that make the receive pump send `STOP_SENDING(code)`.
type WtRecvStopMap = Arc<Mutex<HashMap<u64, oneshot::Sender<u32>>>>;

struct ActiveWtSession {
    session: Arc<WebTransportSession>,
    send_streams: WtSendStreamMap,
    recv_stops: WtRecvStopMap,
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
        self.recv_stops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// Registers the `STOP_SENDING` trigger for the receiving half of `stream_id`.
fn register_recv_stop(recv_stops: &WtRecvStopMap, stream_id: u64) -> oneshot::Receiver<u32> {
    let (tx, rx) = oneshot::channel();
    recv_stops
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(stream_id, tx);
    rx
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

    // Ids of the WebTransport sessions whose `WtOpen` is still connecting. A `WtClose` that
    // arrives meanwhile takes the id out, and the open then discards its session.
    let opening_wt_sessions: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::new()));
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

                let opening = Arc::clone(&opening_wt_sessions);
                opening
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(session_id);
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
                    let opened = wt.open_session(&open_req).await;
                    let still_wanted = opening
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&session_id);
                    match opened {
                        // The renderer closed the session while it was connecting.
                        Ok(session) if !still_wanted => session.close(0, b""),
                        Err(_) if !still_wanted => {}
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
                            let recv_stops: WtRecvStopMap = Arc::new(Mutex::new(HashMap::new()));
                            let pump_handles = Arc::new(Mutex::new(Vec::new()));

                            // The pumps below wait behind this gate until `WtOpened` is queued,
                            // so the renderer never sees a datagram, an incoming stream or a
                            // close of a session it has not been told is open.
                            let (opened_tx, opened_rx) = tokio::sync::watch::channel(false);

                            // 1. Datagram receive pump.
                            let dg_session = Arc::clone(&session);
                            let dg_tx = out_tx.clone();
                            let mut dg_gate = opened_rx.clone();
                            let dg_handle = rt.spawn(async move {
                                if dg_gate.wait_for(|opened| *opened).await.is_err() {
                                    return;
                                }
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
                            let bi_stop_map = Arc::clone(&recv_stops);
                            let bi_seq = Arc::clone(&incoming_seq);
                            let bi_rt = rt.clone();
                            let mut bi_gate = opened_rx.clone();
                            let bi_handle = rt.spawn(async move {
                                if bi_gate.wait_for(|opened| *opened).await.is_err() {
                                    return;
                                }
                                while let Ok((send, recv)) = bi_session.accept_bi().await {
                                    let stream_id = INCOMING_WT_STREAM_ID_FLAG
                                        | bi_seq.fetch_add(1, Ordering::Relaxed);
                                    let (stx, srx) =
                                        mpsc::channel::<WtSendCmd>(WT_STREAM_QUEUE_CAPACITY);
                                    bi_send_map
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .insert(stream_id, stx);
                                    let stop_rx = register_recv_stop(&bi_stop_map, stream_id);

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

                                    let write_tx = bi_tx.clone();
                                    bi_rt.spawn(async move {
                                        pump_wt_send(send, srx, session_id, stream_id, write_tx)
                                            .await;
                                    });

                                    let read_tx = bi_tx.clone();
                                    bi_rt.spawn(async move {
                                        pump_wt_recv(recv, stop_rx, session_id, stream_id, read_tx)
                                            .await;
                                    });
                                }
                            });

                            // 3. Server-initiated unidirectional stream accept pump (`WtIncomingStream`).
                            let uni_session = Arc::clone(&session);
                            let uni_tx = out_tx.clone();
                            let uni_seq = Arc::clone(&incoming_seq);
                            let uni_stop_map = Arc::clone(&recv_stops);
                            let uni_rt = rt.clone();
                            let mut uni_gate = opened_rx.clone();
                            let uni_handle = rt.spawn(async move {
                                if uni_gate.wait_for(|opened| *opened).await.is_err() {
                                    return;
                                }
                                while let Ok(recv) = uni_session.accept_uni().await {
                                    let stream_id = INCOMING_WT_STREAM_ID_FLAG
                                        | uni_seq.fetch_add(1, Ordering::Relaxed);
                                    let stop_rx = register_recv_stop(&uni_stop_map, stream_id);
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
                                        pump_wt_recv(recv, stop_rx, session_id, stream_id, read_tx)
                                            .await;
                                    });
                                }
                            });

                            // 4. Session end watcher: a close made by the peer is reported as
                            //    `WtClose` (with its code and reason), a lost connection as
                            //    `WtError`. A close made by this side aborts the watcher first.
                            let end_session = Arc::clone(&session);
                            let end_tx = out_tx.clone();
                            let end_sessions = Arc::clone(&sessions);
                            let mut end_gate = opened_rx;
                            let end_handle = rt.spawn(async move {
                                if end_gate.wait_for(|opened| *opened).await.is_err() {
                                    return;
                                }
                                let msg = match end_session.closed().await {
                                    WebTransportSessionEnd::ClosedByPeer { code, reason } => {
                                        NetIpcMessage::WtClose {
                                            session_id,
                                            code,
                                            reason,
                                        }
                                    }
                                    WebTransportSessionEnd::ClosedLocally => return,
                                    WebTransportSessionEnd::Failed(message) => {
                                        NetIpcMessage::WtError {
                                            session_id,
                                            message,
                                        }
                                    }
                                };
                                let removed = end_sessions
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .remove(&session_id);
                                let _ = enqueue_outbound(&end_tx, msg).await;
                                // Shut down last: it aborts this very task.
                                if let Some(active) = removed {
                                    active.shutdown(0, b"");
                                }
                            });

                            {
                                let mut handles = pump_handles
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                handles.push(dg_handle.abort_handle());
                                handles.push(bi_handle.abort_handle());
                                handles.push(uni_handle.abort_handle());
                                handles.push(end_handle.abort_handle());
                            }

                            let active = ActiveWtSession {
                                session,
                                send_streams,
                                recv_stops,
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
                            let _ = opened_tx.send(true);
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
                            Arc::clone(&s.recv_stops),
                            Arc::clone(&s.pump_handles),
                        )
                    })
                };
                if let Some((session, send_streams, recv_stops, pump_handles)) = entry {
                    // Register bounded outbound channel SYNCHRONOUSLY before spawning so immediate
                    // `WtStreamData` frames sent right after `WtStreamOpen` are never dropped!
                    let (stx, srx) = mpsc::channel::<WtSendCmd>(WT_STREAM_QUEUE_CAPACITY);
                    {
                        let mut guard = send_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.insert(stream_id, stx);
                    }
                    let stop_rx = bidirectional.then(|| register_recv_stop(&recv_stops, stream_id));

                    let out_tx = out_tx.clone();
                    let rt = runtime.clone();
                    let handle = runtime.spawn(async move {
                        if bidirectional {
                            match session.open_bi().await {
                                Ok((send, recv)) => {
                                    let write_tx = out_tx.clone();
                                    rt.spawn(async move {
                                        pump_wt_send(send, srx, session_id, stream_id, write_tx)
                                            .await;
                                    });
                                    let (_keep, never) = oneshot::channel();
                                    let stop_rx = stop_rx.unwrap_or(never);
                                    pump_wt_recv(recv, stop_rx, session_id, stream_id, out_tx)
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
                        } else {
                            match session.open_uni().await {
                                Ok(send) => {
                                    pump_wt_send(send, srx, session_id, stream_id, out_tx).await;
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
                    let _ = tx.blocking_send(WtSendCmd::Data(data, fin));
                }
            }
            NetIpcMessage::WtStreamReset {
                session_id,
                stream_id,
                code,
            } => {
                // The stream takes no more data: forget it, then tell its writer to reset.
                let tx = {
                    let guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.get(&session_id).and_then(|s| {
                        s.send_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&stream_id)
                    })
                };
                if let Some(tx) = tx {
                    let _ = tx.blocking_send(WtSendCmd::Reset(code));
                }
            }
            NetIpcMessage::WtStreamStop {
                session_id,
                stream_id,
                code,
            } => {
                let stop = {
                    let guard = wt_sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.get(&session_id).and_then(|s| {
                        s.recv_stops
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&stream_id)
                    })
                };
                if let Some(stop) = stop {
                    let _ = stop.send(code);
                }
            }
            NetIpcMessage::WtClose {
                session_id,
                code,
                reason,
            } => {
                opening_wt_sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&session_id);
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

/// The WebTransport stream error code a peer's `RESET_STREAM` or `STOP_SENDING` carries. A peer
/// that used an HTTP/3 error code outside the WebTransport range gave no application code,
/// which the IPC protocol reports as 0.
fn wt_code_to_u32(code: wtransport::VarInt) -> u32 {
    crate::webtransport::http3_code_to_webtransport(code).unwrap_or(0)
}

/// Owns the sending half of a stream: writes queued data, finishes or resets it on request, and
/// reports a peer `STOP_SENDING` to the renderer as `WtStreamStop`.
async fn pump_wt_send(
    mut send: wtransport::SendStream,
    mut srx: mpsc::Receiver<WtSendCmd>,
    session_id: u64,
    stream_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
) {
    use wtransport::error::StreamWriteError;

    let stopped = loop {
        tokio::select! {
            cmd = srx.recv() => match cmd {
                Some(WtSendCmd::Data(data, fin)) => {
                    if !data.is_empty()
                        && let Err(err) = send.write_all(&data).await
                    {
                        break Some(err);
                    }
                    if fin {
                        let _ = send.finish().await;
                        break None;
                    }
                }
                Some(WtSendCmd::Reset(code)) => {
                    let _ = send.reset(crate::webtransport::webtransport_code_to_http3(code));
                    break None;
                }
                None => break None,
            },
            err = send.stopped() => break Some(err),
        }
    };
    if let Some(StreamWriteError::Stopped(code)) = stopped {
        let _ = enqueue_outbound(
            &out_tx,
            NetIpcMessage::WtStreamStop {
                session_id,
                stream_id,
                code: wt_code_to_u32(code),
            },
        )
        .await;
    }
}

/// Owns the receiving half of a stream: forwards its bytes and FIN, reports a peer
/// `RESET_STREAM` as `WtStreamReset`, and sends `STOP_SENDING` when `stop_rx` fires.
///
/// A read that fails because the whole session went away is not reported here: the session end
/// watcher reports that once, with the close code and reason when there is one.
async fn pump_wt_recv(
    mut recv: wtransport::RecvStream,
    mut stop_rx: oneshot::Receiver<u32>,
    session_id: u64,
    stream_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
) {
    use wtransport::error::StreamReadError;

    let mut buf = vec![0u8; 16 * 1024];
    let mut stop_armed = true;
    loop {
        let read = tokio::select! {
            code = &mut stop_rx, if stop_armed => {
                match code {
                    Ok(code) => {
                        recv.stop(crate::webtransport::webtransport_code_to_http3(code));
                        return;
                    }
                    // The trigger was dropped without firing; keep reading.
                    Err(_) => {
                        stop_armed = false;
                        continue;
                    }
                }
            }
            read = recv.read(&mut buf) => read,
        };
        match read {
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
            Ok(Some(_)) => {}
            Ok(None) => {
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
            Err(StreamReadError::Reset(code)) => {
                let _ = enqueue_outbound(
                    &out_tx,
                    NetIpcMessage::WtStreamReset {
                        session_id,
                        stream_id,
                        code: wt_code_to_u32(code),
                    },
                )
                .await;
                break;
            }
            Err(_) => break,
        }
    }
}
