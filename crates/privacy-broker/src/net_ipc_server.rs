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
//! - `WtStreamCredit` / `WtIncomingStreamCredit` -> receive flow control: the broker reads a
//!   stream from the network, and accepts peer-initiated streams, only within the credit the
//!   renderer granted, so an idle page makes QUIC flow control push back on the peer.
//! - `WtStreamDataAck` (to the renderer) -> send flow control: the broker acknowledges each
//!   `WtStreamData` frame once its bytes are with QUIC, and a renderer keeps at most
//!   [`WT_STREAM_SEND_WINDOW_BYTES`] of a stream unacknowledged. The reader thread never waits
//!   for a stream: a renderer that sends beyond the window has that stream reset.
//!
//! What one renderer connection can make the broker hold is bounded: at most
//! [`MAX_WT_SESSIONS_PER_CONN`] sessions (open or connecting, each with its own UDP socket),
//! [`MAX_WT_STREAMS_PER_SESSION`] renderer-opened streams per session, one send window of
//! queued bytes per stream and [`MAX_WT_QUEUED_SEND_BYTES_PER_CONN`] overall.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};
use browser_core::ContainerId;
use browser_ipc::net_ipc::{
    NetIpcConnection, NetIpcMessage, NetResponseHead, WT_INCOMING_STREAM_WINDOW,
    WT_STREAM_RECEIVE_WINDOW_BYTES, WT_STREAM_SEND_WINDOW_BYTES, accept_handshake,
    bind_net_ipc_listener, verify_peer_is_same_user,
};
use tokio::sync::{Notify, Semaphore, mpsc};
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
/// Hard cap on the WebTransport sessions, open or still connecting, of one renderer
/// connection. Each holds a UDP socket and a QUIC endpoint in the broker.
pub const MAX_WT_SESSIONS_PER_CONN: usize = 64;
/// Hard cap on the streams of one session that the renderer opened and that are not finished.
pub const MAX_WT_STREAMS_PER_SESSION: usize = 256;
/// Hard cap on the stream bytes of one renderer connection waiting in the broker for QUIC.
pub const MAX_WT_QUEUED_SEND_BYTES_PER_CONN: usize = 64 * 1024 * 1024;
/// `WtStreamData` frames of one stream that may wait in the broker for QUIC. A renderer that
/// keeps to the send window has at most a handful.
const WT_STREAM_SEND_QUEUE_FRAMES: usize = 64;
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
    wt_sessions: Arc<AtomicUsize>,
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

    /// How many WebTransport sessions, open or still connecting, the server holds right now
    /// over all renderer connections. Each holds a UDP socket.
    #[must_use]
    pub fn webtransport_sessions(&self) -> usize {
        self.wt_sessions.load(Ordering::Acquire)
    }

    /// Signals the accept loop to stop and cleans up the Unix socket file.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // The accept thread blocks in `accept`: a connection wakes it. If it cannot be woken
        // it is left to end with the process, not joined.
        let woken = std::os::unix::net::UnixStream::connect(&self.socket_path).is_ok();
        if let Some(handle) = self.accept_thread.take()
            && woken
        {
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
    // The accept loop blocks in `accept`; `NetIpcServerHandle::shutdown` wakes it by connecting.
    listener
        .set_nonblocking(false)
        .context("failed to set net_ipc listener blocking")?;

    let alt_svc = Arc::new(AltSvcCache::new());
    let http_client = UnifiedHttpClient::new(Arc::clone(&broker), Arc::clone(&alt_svc), config.http)?;
    let wt_broker = WebTransportBroker::new(Arc::clone(&broker), config.webtransport);
    let prefer_h3 = config.prefer_h3;
    let bound_container_id = config.bound_container_id;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let alt_svc_for_accept = Arc::clone(&alt_svc);
    let wt_sessions = Arc::new(AtomicUsize::new(0));
    let wt_sessions_for_accept = Arc::clone(&wt_sessions);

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
                        let wt_gauge = Arc::clone(&wt_sessions_for_accept);
                        let _ = thread::Builder::new()
                            .name("privacy-net-ipc-conn".to_owned())
                            .spawn(move || {
                                let _slot = slot;
                                let _ = handle_connection(
                                    stream,
                                    http,
                                    (wt, wt_gauge),
                                    alt_svc,
                                    rt,
                                    prefer_h3,
                                    bound,
                                );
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
        wt_sessions,
    })
}

/// The sending half of a WebTransport stream, as the connection's reader thread and the task
/// that owns the QUIC stream share it: the frames waiting to be written, and a reset request.
///
/// The reader thread only ever takes the lock briefly. It never waits for the stream.
struct WtSendCtl {
    state: Mutex<WtSendState>,
    changed: Notify,
    /// Bytes waiting in the broker for QUIC, over every stream of the connection.
    conn_queued_bytes: Arc<AtomicUsize>,
}

#[derive(Default)]
struct WtSendState {
    queue: std::collections::VecDeque<(Vec<u8>, bool)>,
    /// Bytes queued or being written, until `written` releases them.
    queued_bytes: usize,
    /// `WtStreamData` frames not yet acknowledged.
    queued_frames: usize,
    fin_queued: bool,
    reset: Option<u32>,
    /// The task that owns the stream ended: nothing more is accepted.
    ended: bool,
}

/// What the stream's task should do next.
enum WtSendNext {
    Write(Vec<u8>, bool),
    Reset(u32),
    Wait,
}

/// The renderer sent more than the send window allows.
#[derive(Debug)]
struct WtSendOverflow;

/// What became of a `WtStreamData` frame.
#[derive(Debug, PartialEq, Eq)]
enum WtSendPush {
    /// The stream's task writes it and acknowledges it.
    Queued,
    /// It was dropped; the caller acknowledges it, so the renderer does not wait for it.
    Dropped,
}

/// Subtracts from a gauge without ever wrapping below zero.
fn gauge_sub(gauge: &AtomicUsize, amount: usize) {
    let _ = gauge.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_sub(amount))
    });
}

impl WtSendCtl {
    fn new(conn_queued_bytes: &Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WtSendState::default()),
            changed: Notify::new(),
            conn_queued_bytes: Arc::clone(conn_queued_bytes),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WtSendState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues a `WtStreamData` frame. Frames after the FIN, after a reset or for an ended
    /// stream are dropped, like frames without content.
    fn push(&self, data: Vec<u8>, fin: bool) -> Result<WtSendPush, WtSendOverflow> {
        {
            let mut state = self.lock();
            if state.ended || state.fin_queued || state.reset.is_some() {
                return Ok(WtSendPush::Dropped);
            }
            if data.is_empty() && !fin {
                return Ok(WtSendPush::Dropped);
            }
            let len = data.len();
            if state.queued_frames >= WT_STREAM_SEND_QUEUE_FRAMES
                || state.queued_bytes + len > WT_STREAM_SEND_WINDOW_BYTES as usize
                || self.conn_queued_bytes.load(Ordering::Relaxed) + len
                    > MAX_WT_QUEUED_SEND_BYTES_PER_CONN
            {
                return Err(WtSendOverflow);
            }
            state.queued_bytes += len;
            state.queued_frames += 1;
            state.fin_queued = fin;
            self.conn_queued_bytes.fetch_add(len, Ordering::Relaxed);
            state.queue.push_back((data, fin));
        }
        self.changed.notify_one();
        Ok(WtSendPush::Queued)
    }

    /// Asks the stream's task to abandon the stream with `RESET_STREAM(code)`. What is queued
    /// is discarded.
    fn reset(&self, code: u32) {
        {
            let mut state = self.lock();
            if state.reset.is_none() {
                state.reset = Some(code);
            }
        }
        self.changed.notify_one();
    }

    fn reset_requested(&self) -> Option<u32> {
        self.lock().reset
    }

    /// Waits until a reset is requested.
    async fn reset_wanted(&self) {
        loop {
            let changed = self.changed.notified();
            if self.reset_requested().is_some() {
                return;
            }
            changed.await;
        }
    }

    fn next(&self) -> WtSendNext {
        let mut state = self.lock();
        if let Some(code) = state.reset {
            return WtSendNext::Reset(code);
        }
        match state.queue.pop_front() {
            Some((data, fin)) => WtSendNext::Write(data, fin),
            None => WtSendNext::Wait,
        }
    }

    /// A frame of `len` bytes is with QUIC.
    fn written(&self, len: usize) {
        let mut state = self.lock();
        // `end` may already have released everything (the session was shut down while this
        // frame was being written): release only what this stream still holds.
        let released = len.min(state.queued_bytes);
        state.queued_bytes -= released;
        state.queued_frames = state.queued_frames.saturating_sub(1);
        gauge_sub(&self.conn_queued_bytes, released);
    }

    /// The stream's task ended: release what was never written.
    fn end(&self) {
        let mut state = self.lock();
        state.ended = true;
        state.queue.clear();
        let left = std::mem::take(&mut state.queued_bytes);
        state.queued_frames = 0;
        gauge_sub(&self.conn_queued_bytes, left);
    }
}

type WtSendStreamMap = Arc<Mutex<HashMap<u64, Arc<WtSendCtl>>>>;

/// Registers the sending half of `stream_id`.
fn register_send_stream(
    send_streams: &WtSendStreamMap,
    stream_id: u64,
    conn_queued_bytes: &Arc<AtomicUsize>,
) -> Arc<WtSendCtl> {
    let ctl = WtSendCtl::new(conn_queued_bytes);
    send_streams
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(stream_id, Arc::clone(&ctl));
    ctl
}

/// Ends the sending half of a stream whose task ended, and forgets it.
fn forget_send_stream(send_streams: &WtSendStreamMap, stream_id: u64, ctl: &Arc<WtSendCtl>) {
    ctl.end();
    let mut guard = send_streams
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard
        .get(&stream_id)
        .is_some_and(|current| Arc::ptr_eq(current, ctl))
    {
        guard.remove(&stream_id);
    }
}

/// The tasks of one WebTransport session. A task leaves the set when it ends, so the set does
/// not grow with the number of streams the session ever had; `abort_all` stops the rest.
#[derive(Default)]
struct WtTaskSet {
    state: Mutex<WtTaskSetState>,
}

#[derive(Default)]
struct WtTaskSetState {
    next_key: u64,
    tasks: HashMap<u64, AbortHandle>,
    aborted: bool,
}

impl WtTaskSet {
    fn lock(&self) -> std::sync::MutexGuard<'_, WtTaskSetState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs `task` as part of the session. Does nothing once the session is shut down.
    fn spawn<F>(self: &Arc<Self>, runtime: &tokio::runtime::Handle, task: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        // The lock is held across the spawn, so the task cannot leave the set before it is in.
        let mut state = self.lock();
        if state.aborted {
            return;
        }
        let key = state.next_key;
        state.next_key += 1;
        let set = Arc::clone(self);
        let handle = runtime.spawn(async move {
            task.await;
            set.lock().tasks.remove(&key);
        });
        state.tasks.insert(key, handle.abort_handle());
    }

    fn abort_all(&self) {
        let tasks: Vec<AbortHandle> = {
            let mut state = self.lock();
            state.aborted = true;
            state.tasks.drain().map(|(_, handle)| handle).collect()
        };
        for task in tasks {
            task.abort();
        }
    }
}

/// Counts one thing in a gauge for as long as it lives.
struct GaugeSlot(Arc<AtomicUsize>);

impl GaugeSlot {
    fn new(gauge: &Arc<AtomicUsize>) -> Self {
        gauge.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(gauge))
    }
}

impl Drop for GaugeSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What the renderer allows a pump to take from the network: a credit counter that the pump
/// spends and the renderer refills, never above `window`.
///
/// The state is a counter, not a queue, so a renderer cannot grow broker memory by sending
/// credit frames faster than the pump runs.
struct WtCredit {
    state: Mutex<WtCreditState>,
    changed: Notify,
    window: u32,
}

struct WtCreditState {
    credit: u32,
    /// Set by `WtStreamStop`: the pump sends `STOP_SENDING` with this code and ends.
    stop: Option<u32>,
}

impl WtCredit {
    fn new(window: u32) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WtCreditState {
                credit: window,
                stop: None,
            }),
            changed: Notify::new(),
            window,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, WtCreditState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The renderer returned credit. Credit beyond the window is ignored.
    fn grant(&self, amount: u32) {
        {
            let mut state = self.lock();
            state.credit = state.credit.saturating_add(amount).min(self.window);
        }
        self.changed.notify_one();
    }

    /// The renderer refuses the rest of the stream.
    fn stop(&self, code: u32) {
        self.lock().stop = Some(code);
        self.changed.notify_one();
    }

    fn spend(&self, amount: u32) {
        let mut state = self.lock();
        state.credit = state.credit.saturating_sub(amount);
    }

    /// Waits until there is credit and returns it, or returns `Err(code)` once stopped.
    async fn available(&self) -> Result<u32, u32> {
        loop {
            let changed = self.changed.notified();
            {
                let state = self.lock();
                if let Some(code) = state.stop {
                    return Err(code);
                }
                if state.credit > 0 {
                    return Ok(state.credit);
                }
            }
            changed.await;
        }
    }
}

/// Receive flow control of every stream of a session the renderer reads from, by stream id.
type WtRecvCreditMap = Arc<Mutex<HashMap<u64, Arc<WtCredit>>>>;

struct ActiveWtSession {
    session: Arc<WebTransportSession>,
    send_streams: WtSendStreamMap,
    recv_credits: WtRecvCreditMap,
    /// Credit for accepting peer-initiated bidirectional streams.
    accept_bi_credit: Arc<WtCredit>,
    /// Credit for accepting peer-initiated unidirectional streams.
    accept_uni_credit: Arc<WtCredit>,
    tasks: Arc<WtTaskSet>,
    /// Renderer-opened streams that are not finished, against [`MAX_WT_STREAMS_PER_SESSION`].
    outgoing_streams: Arc<AtomicUsize>,
    /// Counts the session in the server's gauge of live sessions.
    _slot: GaugeSlot,
}

impl ActiveWtSession {
    fn shutdown(&self, code: u32, reason: &[u8]) {
        self.session.close(code, reason);
        self.tasks.abort_all();
        let streams: Vec<Arc<WtSendCtl>> = self
            .send_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, ctl)| ctl)
            .collect();
        // The stream tasks were aborted: release the bytes they still held.
        for ctl in streams {
            ctl.end();
        }
        self.recv_credits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// The WebTransport sessions of one renderer connection.
#[derive(Default)]
struct WtSessionTable {
    /// Sessions whose `WtOpen` is still connecting, with the handle that cancels the connect.
    opening: HashMap<u64, AbortHandle>,
    open: HashMap<u64, ActiveWtSession>,
}

type WtSessions = Arc<Mutex<WtSessionTable>>;

fn lock_sessions(sessions: &WtSessions) -> std::sync::MutexGuard<'_, WtSessionTable> {
    sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Registers the receive flow control of the receiving half of `stream_id`, with a full window.
fn register_recv_credit(recv_credits: &WtRecvCreditMap, stream_id: u64) -> Arc<WtCredit> {
    let credit = WtCredit::new(WT_STREAM_RECEIVE_WINDOW_BYTES);
    recv_credits
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(stream_id, Arc::clone(&credit));
    credit
}

/// Forgets the receive flow control of a stream whose receive pump ended.
fn forget_recv_credit(recv_credits: &WtRecvCreditMap, stream_id: u64, credit: &Arc<WtCredit>) {
    let mut guard = recv_credits
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // A renderer may reuse a stream id: only remove the entry this pump registered.
    if guard
        .get(&stream_id)
        .is_some_and(|current| Arc::ptr_eq(current, credit))
    {
        guard.remove(&stream_id);
    }
}

struct ConnectionCleanupGuard {
    disconnected: Arc<AtomicBool>,
    inflight_fetches: Arc<Mutex<HashMap<u64, AbortHandle>>>,
    wt_sessions: WtSessions,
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

        let (opening, sessions): (Vec<AbortHandle>, Vec<ActiveWtSession>) = {
            let mut guard = lock_sessions(&self.wt_sessions);
            (
                guard.opening.drain().map(|(_, h)| h).collect(),
                guard.open.drain().map(|(_, s)| s).collect(),
            )
        };
        // Cancelling a connect drops its QUIC endpoint, and with it the UDP socket.
        for handle in opening {
            handle.abort();
        }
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
    // The WebTransport broker, and the server's gauge of live WebTransport sessions.
    (wt_broker, wt_session_gauge): (WebTransportBroker, Arc<AtomicUsize>),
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
    let wt_sessions: WtSessions = Arc::new(Mutex::new(WtSessionTable::default()));
    let wt_queued_send_bytes = Arc::new(AtomicUsize::new(0));
    let ephemeral_containers: Arc<Mutex<HashSet<ContainerId>>> =
        Arc::new(Mutex::new(HashSet::new()));

    // RAII cleanup runs on EVERY return path (normal EOF or error).
    let cleanup = ConnectionCleanupGuard {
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

                // The table stays locked until the connect task is in it, so the task cannot
                // finish, and a `WtClose` cannot be handled, before its handle is there.
                let mut table = lock_sessions(&wt_sessions);
                if table.opening.contains_key(&session_id) || table.open.contains_key(&session_id)
                {
                    // A renderer that reuses a live session id gets nothing: the session that
                    // has the id keeps it.
                    tracing::warn!(session_id, "net_ipc: duplicate WebTransport session id");
                    continue;
                }
                if table.opening.len() + table.open.len() >= MAX_WT_SESSIONS_PER_CONN {
                    drop(table);
                    tracing::warn!(session_id, "net_ipc: too many WebTransport sessions");
                    let out_tx = out_tx.clone();
                    runtime.spawn(async move {
                        let _ = enqueue_outbound(
                            &out_tx,
                            NetIpcMessage::WtError {
                                session_id,
                                message: "too many WebTransport sessions".to_owned(),
                            },
                        )
                        .await;
                    });
                    continue;
                }
                let open = WtOpenTask {
                    wt: wt_broker.clone(),
                    request: WebTransportOpenRequest {
                        url: req.url,
                        container_id: effective_container,
                        tab_id: req.tab_id,
                        source_url: req.top_level_url,
                        initiator_origin: req.initiator_origin,
                        server_certificate_hashes: req.server_certificate_hashes,
                        protocols: Vec::new(),
                    },
                    session_id,
                    out_tx: out_tx.clone(),
                    sessions: Arc::clone(&wt_sessions),
                    disconnected: Arc::clone(&disconnected),
                    incoming_seq: Arc::clone(&next_incoming_wt_stream),
                    queued_send_bytes: Arc::clone(&wt_queued_send_bytes),
                    runtime: runtime.clone(),
                    slot: GaugeSlot::new(&wt_session_gauge),
                };
                let handle = runtime.spawn(open.run());
                table.opening.insert(session_id, handle.abort_handle());
            }
            NetIpcMessage::WtDatagram {
                session_id,
                payload,
            } => {
                let session = lock_sessions(&wt_sessions)
                    .open
                    .get(&session_id)
                    .map(|s| Arc::clone(&s.session));
                // Datagrams are unreliable: one that cannot be sent (too large for the path,
                // or the session is going away) is dropped, and the session is not failed.
                if let Some(session) = session
                    && let Err(err) = session.send_datagram(&payload)
                {
                    tracing::debug!(session_id, %err, "net_ipc: WebTransport datagram dropped");
                }
            }
            NetIpcMessage::WtStreamOpen {
                session_id,
                stream_id,
                bidirectional,
            } => {
                let entry = lock_sessions(&wt_sessions).open.get(&session_id).map(|s| {
                    (
                        Arc::clone(&s.session),
                        Arc::clone(&s.send_streams),
                        Arc::clone(&s.recv_credits),
                        Arc::clone(&s.tasks),
                        Arc::clone(&s.outgoing_streams),
                    )
                });
                let Some((session, send_streams, recv_credits, tasks, outgoing_streams)) = entry
                else {
                    continue;
                };
                let in_use = send_streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains_key(&stream_id)
                    || recv_credits
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(&stream_id);
                if in_use || stream_id & INCOMING_WT_STREAM_ID_FLAG != 0 {
                    tracing::warn!(session_id, stream_id, "net_ipc: WebTransport stream id in use");
                    continue;
                }
                if outgoing_streams.load(Ordering::Acquire) >= MAX_WT_STREAMS_PER_SESSION {
                    // Refuse the stream as a peer would: both halves end with an error.
                    tracing::warn!(session_id, stream_id, "net_ipc: too many WebTransport streams");
                    let out_tx = out_tx.clone();
                    runtime.spawn(async move {
                        let _ = enqueue_outbound(
                            &out_tx,
                            NetIpcMessage::WtStreamStop {
                                session_id,
                                stream_id,
                                code: 0,
                            },
                        )
                        .await;
                        if bidirectional {
                            let _ = enqueue_outbound(
                                &out_tx,
                                NetIpcMessage::WtStreamReset {
                                    session_id,
                                    stream_id,
                                    code: 0,
                                },
                            )
                            .await;
                        }
                    });
                    continue;
                }
                // Both halves are registered before the stream is opened, so `WtStreamData`
                // sent right after `WtStreamOpen` is queued, not lost.
                let slot = GaugeSlot::new(&outgoing_streams);
                let ctl = register_send_stream(&send_streams, stream_id, &wt_queued_send_bytes);
                let credit = bidirectional.then(|| register_recv_credit(&recv_credits, stream_id));

                let out_tx = out_tx.clone();
                let rt = runtime.clone();
                let stream_tasks = Arc::clone(&tasks);
                tasks.spawn(&runtime, async move {
                    // The slot is released when the last half of the stream is done.
                    let slot = Arc::new(slot);
                    // Opening waits for the peer's stream limit. A stream the renderer resets
                    // meanwhile is given up at once, so it stops counting against the cap.
                    let opened = tokio::select! {
                        () = ctl.reset_wanted() => None,
                        opened = async {
                            if bidirectional {
                                session
                                    .open_bi()
                                    .await
                                    .ok()
                                    .map(|(send, recv)| (send, Some(recv)))
                            } else {
                                session.open_uni().await.ok().map(|send| (send, None))
                            }
                        } => opened,
                    };
                    // `None`: reset before it was open, or the session is going away (its
                    // end is reported once, elsewhere).
                    let Some((send, recv)) = opened else {
                        forget_send_stream(&send_streams, stream_id, &ctl);
                        if let Some(credit) = &credit {
                            forget_recv_credit(&recv_credits, stream_id, credit);
                        }
                        return;
                    };
                    let write_tx = out_tx.clone();
                    let write_slot = Arc::clone(&slot);
                    stream_tasks.spawn(&rt, async move {
                        pump_wt_send(send, &ctl, session_id, stream_id, write_tx).await;
                        forget_send_stream(&send_streams, stream_id, &ctl);
                        drop(write_slot);
                    });
                    if let (Some(recv), Some(credit)) = (recv, credit) {
                        pump_wt_recv(recv, &credit, session_id, stream_id, out_tx).await;
                        forget_recv_credit(&recv_credits, stream_id, &credit);
                    }
                    drop(slot);
                });
            }
            NetIpcMessage::WtStreamCredit {
                session_id,
                stream_id,
                bytes,
            } => {
                let credit = lock_sessions(&wt_sessions)
                    .open
                    .get(&session_id)
                    .and_then(|s| {
                        s.recv_credits
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&stream_id)
                            .cloned()
                    });
                if let Some(credit) = credit {
                    credit.grant(bytes);
                }
            }
            NetIpcMessage::WtIncomingStreamCredit {
                session_id,
                bidirectional,
                count,
            } => {
                let credit = lock_sessions(&wt_sessions).open.get(&session_id).map(|s| {
                    Arc::clone(if bidirectional {
                        &s.accept_bi_credit
                    } else {
                        &s.accept_uni_credit
                    })
                });
                if let Some(credit) = credit {
                    credit.grant(count);
                }
            }
            NetIpcMessage::WtStreamData {
                session_id,
                stream_id,
                data,
                fin,
            } => {
                let streams = lock_sessions(&wt_sessions)
                    .open
                    .get(&session_id)
                    .map(|s| Arc::clone(&s.send_streams));
                let Some(streams) = streams else {
                    continue;
                };
                let ctl = streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&stream_id)
                    .cloned();
                // This thread never waits for a stream. A renderer that keeps to the send
                // window always has room; one that does not loses the stream.
                let Some(ctl) = ctl else {
                    continue;
                };
                let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let pushed = ctl.push(data, fin);
                if pushed.as_ref().is_ok_and(|pushed| *pushed == WtSendPush::Dropped) {
                    // Nothing will be written for this frame. Acknowledge it all the same, so
                    // a renderer that counts on one acknowledgement per frame is not stuck.
                    let _ = out_tx.try_send(NetIpcMessage::WtStreamDataAck {
                        session_id,
                        stream_id,
                        bytes: len,
                    });
                }
                if pushed.is_err() {
                    tracing::warn!(
                        session_id,
                        stream_id,
                        "net_ipc: WebTransport stream data beyond the send window; stream reset"
                    );
                    streams
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&stream_id);
                    ctl.reset(0);
                    let _ = out_tx.try_send(NetIpcMessage::WtStreamStop {
                        session_id,
                        stream_id,
                        code: 0,
                    });
                }
            }
            NetIpcMessage::WtStreamReset {
                session_id,
                stream_id,
                code,
            } => {
                // The stream takes no more data: forget it, then tell its task to reset it.
                let ctl = lock_sessions(&wt_sessions)
                    .open
                    .get(&session_id)
                    .and_then(|s| {
                        s.send_streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&stream_id)
                    });
                if let Some(ctl) = ctl {
                    ctl.reset(code);
                }
            }
            NetIpcMessage::WtStreamStop {
                session_id,
                stream_id,
                code,
            } => {
                let stop = lock_sessions(&wt_sessions)
                    .open
                    .get(&session_id)
                    .and_then(|s| {
                        s.recv_credits
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&stream_id)
                    });
                if let Some(stop) = stop {
                    stop.stop(code);
                }
            }
            NetIpcMessage::WtClose {
                session_id,
                code,
                reason,
            } => {
                let (opening, open) = {
                    let mut table = lock_sessions(&wt_sessions);
                    (
                        table.opening.remove(&session_id),
                        table.open.remove(&session_id),
                    )
                };
                // Closed while connecting: cancel the connect. That drops its QUIC endpoint
                // and frees the UDP socket now, not when the connect would have timed out.
                if let Some(opening) = opening {
                    opening.abort();
                }
                if let Some(active) = open {
                    active.shutdown(code, reason.as_bytes());
                }
            }
            _ => {}
        }
    }

    // Clean up before waiting for the writer: it runs until every task that can still send
    // a frame is gone, and a connect that is not cancelled could keep it for a long time.
    drop(cleanup);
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

/// Everything the task that connects one WebTransport session needs.
struct WtOpenTask {
    wt: WebTransportBroker,
    request: WebTransportOpenRequest,
    session_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
    sessions: WtSessions,
    disconnected: Arc<AtomicBool>,
    incoming_seq: Arc<AtomicU64>,
    queued_send_bytes: Arc<AtomicUsize>,
    runtime: tokio::runtime::Handle,
    slot: GaugeSlot,
}

impl WtOpenTask {
    /// Connects the session, starts its pumps and reports `WtOpened`, or reports `WtError`.
    ///
    /// The task is aborted when the renderer closes the session, or disconnects, while it is
    /// connecting. Dropping the connect future drops the QUIC endpoint and its UDP socket.
    async fn run(self) {
        let Self {
            wt,
            request,
            session_id,
            out_tx,
            sessions,
            disconnected,
            incoming_seq,
            queued_send_bytes,
            runtime: rt,
            slot,
        } = self;

        let session = match wt.open_session(&request).await {
            Ok(session) => session,
            Err(err) => {
                let wanted = lock_sessions(&sessions).opening.remove(&session_id).is_some();
                if wanted {
                    let _ = enqueue_outbound(
                        &out_tx,
                        NetIpcMessage::WtError {
                            session_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
                return;
            }
        };

        let max_datagram_size = session.max_datagram_size().unwrap_or(0) as u32;
        let session = Arc::new(session);
        let send_streams: WtSendStreamMap = Arc::new(Mutex::new(HashMap::new()));
        let recv_credits: WtRecvCreditMap = Arc::new(Mutex::new(HashMap::new()));
        let accept_bi_credit = WtCredit::new(WT_INCOMING_STREAM_WINDOW);
        let accept_uni_credit = WtCredit::new(WT_INCOMING_STREAM_WINDOW);
        let tasks = Arc::new(WtTaskSet::default());

        // The pumps below wait behind this gate until `WtOpened` is queued, so the renderer
        // never sees a datagram, an incoming stream or a close of a session it has not been
        // told is open.
        let (opened_tx, opened_rx) = tokio::sync::watch::channel(false);

        // 1. Datagram receive pump.
        let dg_session = Arc::clone(&session);
        let dg_tx = out_tx.clone();
        let mut dg_gate = opened_rx.clone();
        tasks.spawn(&rt, async move {
            if dg_gate.wait_for(|opened| *opened).await.is_err() {
                return;
            }
            while let Ok(payload) = dg_session.receive_datagram().await {
                let msg = NetIpcMessage::WtDatagram {
                    session_id,
                    payload,
                };
                match tokio::time::timeout(WRITER_TIMEOUT, dg_tx.send(msg)).await {
                    Ok(Ok(())) => {}
                    // The renderer is gone.
                    Ok(Err(_)) => break,
                    // The renderer is not taking frames. Datagrams are unreliable: drop this
                    // one and keep the pump alive, so they flow again once the renderer does.
                    Err(_) => {
                        tracing::debug!(session_id, "net_ipc: WebTransport datagram dropped");
                    }
                }
            }
        });

        // 2. Server-initiated bidirectional stream accept pump (`WtIncomingStream`).
        let bi_session = Arc::clone(&session);
        let bi_tx = out_tx.clone();
        let bi_send_map = Arc::clone(&send_streams);
        let bi_credit_map = Arc::clone(&recv_credits);
        let bi_accept = Arc::clone(&accept_bi_credit);
        let bi_seq = Arc::clone(&incoming_seq);
        let bi_rt = rt.clone();
        let bi_tasks = Arc::clone(&tasks);
        let bi_queued = Arc::clone(&queued_send_bytes);
        let mut bi_gate = opened_rx.clone();
        tasks.spawn(&rt, async move {
            if bi_gate.wait_for(|opened| *opened).await.is_err() {
                return;
            }
            // A stream is only accepted while the renderer has room for its announcement; the
            // rest stay with QUIC, whose stream limit then pushes back on the peer.
            while bi_accept.available().await.is_ok()
                && let Ok((send, recv)) = bi_session.accept_bi().await
            {
                bi_accept.spend(1);
                let stream_id =
                    INCOMING_WT_STREAM_ID_FLAG | bi_seq.fetch_add(1, Ordering::Relaxed);
                let ctl = register_send_stream(&bi_send_map, stream_id, &bi_queued);
                let credit = register_recv_credit(&bi_credit_map, stream_id);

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
                let send_map = Arc::clone(&bi_send_map);
                bi_tasks.spawn(&bi_rt, async move {
                    pump_wt_send(send, &ctl, session_id, stream_id, write_tx).await;
                    forget_send_stream(&send_map, stream_id, &ctl);
                });

                let read_tx = bi_tx.clone();
                let credit_map = Arc::clone(&bi_credit_map);
                bi_tasks.spawn(&bi_rt, async move {
                    pump_wt_recv(recv, &credit, session_id, stream_id, read_tx).await;
                    forget_recv_credit(&credit_map, stream_id, &credit);
                });
            }
        });

        // 3. Server-initiated unidirectional stream accept pump (`WtIncomingStream`).
        let uni_session = Arc::clone(&session);
        let uni_tx = out_tx.clone();
        let uni_seq = Arc::clone(&incoming_seq);
        let uni_credit_map = Arc::clone(&recv_credits);
        let uni_accept = Arc::clone(&accept_uni_credit);
        let uni_rt = rt.clone();
        let uni_tasks = Arc::clone(&tasks);
        let mut uni_gate = opened_rx.clone();
        tasks.spawn(&rt, async move {
            if uni_gate.wait_for(|opened| *opened).await.is_err() {
                return;
            }
            while uni_accept.available().await.is_ok()
                && let Ok(recv) = uni_session.accept_uni().await
            {
                uni_accept.spend(1);
                let stream_id =
                    INCOMING_WT_STREAM_ID_FLAG | uni_seq.fetch_add(1, Ordering::Relaxed);
                let credit = register_recv_credit(&uni_credit_map, stream_id);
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
                let credit_map = Arc::clone(&uni_credit_map);
                uni_tasks.spawn(&uni_rt, async move {
                    pump_wt_recv(recv, &credit, session_id, stream_id, read_tx).await;
                    forget_recv_credit(&credit_map, stream_id, &credit);
                });
            }
        });

        // 4. Session end watcher: a close made by the peer is reported as `WtClose` (with its
        //    code and reason), a lost connection as `WtError`. A close made by this side
        //    aborts the watcher first.
        let end_session = Arc::clone(&session);
        let end_tx = out_tx.clone();
        let end_sessions = Arc::clone(&sessions);
        let mut end_gate = opened_rx;
        tasks.spawn(&rt, async move {
            if end_gate.wait_for(|opened| *opened).await.is_err() {
                return;
            }
            let msg = match end_session.closed().await {
                WebTransportSessionEnd::ClosedByPeer { code, reason } => NetIpcMessage::WtClose {
                    session_id,
                    code,
                    reason,
                },
                WebTransportSessionEnd::ClosedLocally => return,
                WebTransportSessionEnd::Failed(message) => NetIpcMessage::WtError {
                    session_id,
                    message,
                },
            };
            let removed = lock_sessions(&end_sessions).open.remove(&session_id);
            let _ = enqueue_outbound(&end_tx, msg).await;
            // Shut down last: it aborts this very task.
            if let Some(active) = removed {
                active.shutdown(0, b"");
            }
        });

        let active = ActiveWtSession {
            session,
            send_streams,
            recv_credits,
            accept_bi_credit,
            accept_uni_credit,
            tasks,
            outgoing_streams: Arc::new(AtomicUsize::new(0)),
            _slot: slot,
        };

        {
            let mut table = lock_sessions(&sessions);
            // Closed, or the renderer went away, while this was connecting.
            if table.opening.remove(&session_id).is_none()
                || disconnected.load(Ordering::SeqCst)
            {
                drop(table);
                active.shutdown(0, b"");
                return;
            }
            table.open.insert(session_id, active);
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
}

/// Owns the sending half of a stream: writes the queued frames and acknowledges each with
/// `WtStreamDataAck` once its bytes are with QUIC, finishes or resets the stream on request,
/// and reports a peer `STOP_SENDING` to the renderer as `WtStreamStop`.
///
/// A reset is acted on at once, also while a write is blocked by the peer's flow control.
async fn pump_wt_send(
    mut send: wtransport::SendStream,
    ctl: &WtSendCtl,
    session_id: u64,
    stream_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
) {
    use wtransport::error::StreamWriteError;

    let reset = |send: &mut wtransport::SendStream, code: u32| {
        let _ = send.reset(crate::webtransport::webtransport_code_to_http3(code));
    };

    let stopped = 'stream: loop {
        // Wait for a frame, a reset, or the peer stopping the stream.
        let (data, fin) = loop {
            match ctl.next() {
                WtSendNext::Write(data, fin) => break (data, fin),
                WtSendNext::Reset(code) => {
                    reset(&mut send, code);
                    break 'stream None;
                }
                WtSendNext::Wait => {
                    tokio::select! {
                        () = ctl.changed.notified() => {}
                        err = send.stopped() => break 'stream Some(err),
                    }
                }
            }
        };

        // Write it, giving up as soon as a reset is requested. A dropped `write` has written
        // nothing, so nothing is lost or repeated by polling it again.
        let mut written = 0;
        while written < data.len() {
            if let Some(code) = ctl.reset_requested() {
                reset(&mut send, code);
                break 'stream None;
            }
            tokio::select! {
                () = ctl.changed.notified() => {}
                result = send.write(&data[written..]) => match result {
                    Ok(n) => written += n,
                    Err(err) => break 'stream Some(err),
                },
            }
        }
        if fin {
            tokio::select! {
                _ = send.finish() => {}
                () = ctl.reset_wanted() => {
                    if let Some(code) = ctl.reset_requested() {
                        reset(&mut send, code);
                    }
                    break None;
                }
            }
        }
        ctl.written(data.len());
        if !enqueue_outbound(
            &out_tx,
            NetIpcMessage::WtStreamDataAck {
                session_id,
                stream_id,
                bytes: u32::try_from(data.len()).unwrap_or(u32::MAX),
            },
        )
        .await
            || fin
        {
            break None;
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

/// Owns the receiving half of a stream: forwards its bytes and FIN within the credit the
/// renderer granted, reports a peer `RESET_STREAM` as `WtStreamReset`, and sends `STOP_SENDING`
/// when the renderer stops the stream.
///
/// While the stream has no credit it is not read at all, so its QUIC receive window fills and
/// the peer is blocked by flow control. At most [`WT_STREAM_RECEIVE_WINDOW_BYTES`] of a stream
/// are ever on their way to, or waiting in, the renderer.
///
/// A read that fails because the whole session went away is not reported here: the session end
/// watcher reports that once, with the close code and reason when there is one.
async fn pump_wt_recv(
    mut recv: wtransport::RecvStream,
    credit: &WtCredit,
    session_id: u64,
    stream_id: u64,
    out_tx: mpsc::Sender<NetIpcMessage>,
) {
    use wtransport::error::StreamReadError;

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let allowed = match credit.available().await {
            Ok(allowed) => (allowed as usize).min(buf.len()),
            Err(code) => {
                recv.stop(crate::webtransport::webtransport_code_to_http3(code));
                return;
            }
        };
        let read = tokio::select! {
            // Credit or a stop arrived: look at the state again. Dropping the read is safe,
            // it takes nothing from the stream until it completes.
            () = credit.changed.notified() => continue,
            read = recv.read(&mut buf[..allowed]) => read,
        };
        match read {
            Ok(Some(n)) if n > 0 => {
                credit.spend(u32::try_from(n).unwrap_or(u32::MAX));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_ctl_accounts_for_queued_bytes_and_never_releases_them_twice() {
        let conn = Arc::new(AtomicUsize::new(0));
        let ctl = WtSendCtl::new(&conn);
        let other = WtSendCtl::new(&conn);

        assert_eq!(ctl.push(vec![0; 1000], false).unwrap(), WtSendPush::Queued);
        assert_eq!(other.push(vec![0; 10], false).unwrap(), WtSendPush::Queued);
        assert_eq!(conn.load(Ordering::Relaxed), 1010);

        // The stream's task took the frame and is writing it when the session is shut down:
        // `end` releases the stream's bytes, and the `written` that follows releases nothing.
        assert!(matches!(ctl.next(), WtSendNext::Write(data, false) if data.len() == 1000));
        ctl.end();
        assert_eq!(conn.load(Ordering::Relaxed), 10);
        ctl.written(1000);
        assert_eq!(conn.load(Ordering::Relaxed), 10, "released twice");
        ctl.end();
        assert_eq!(conn.load(Ordering::Relaxed), 10);

        // The other stream of the connection is unaffected and still has its whole window.
        let window = WT_STREAM_SEND_WINDOW_BYTES as usize;
        assert_eq!(other.push(vec![0; window - 10], false).unwrap(), WtSendPush::Queued);
        assert!(other.push(vec![0; 1], false).is_err(), "beyond the window");
        other.written(10);
        assert_eq!(conn.load(Ordering::Relaxed), window - 10);

        // A gauge never wraps below zero.
        gauge_sub(&conn, usize::MAX);
        assert_eq!(conn.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn send_ctl_drops_frames_that_cannot_be_written_and_says_so() {
        let conn = Arc::new(AtomicUsize::new(0));
        let ctl = WtSendCtl::new(&conn);
        // An empty frame that is not a FIN carries nothing.
        assert_eq!(ctl.push(Vec::new(), false).unwrap(), WtSendPush::Dropped);
        assert_eq!(ctl.push(Vec::new(), true).unwrap(), WtSendPush::Queued);
        // Nothing follows a FIN, a reset or the end of the stream.
        assert_eq!(ctl.push(vec![1], false).unwrap(), WtSendPush::Dropped);
        let reset = WtSendCtl::new(&conn);
        reset.reset(3);
        assert_eq!(reset.push(vec![1], false).unwrap(), WtSendPush::Dropped);
        assert!(matches!(reset.next(), WtSendNext::Reset(3)));
        let ended = WtSendCtl::new(&conn);
        ended.end();
        assert_eq!(ended.push(vec![1], true).unwrap(), WtSendPush::Dropped);
        assert_eq!(conn.load(Ordering::Relaxed), 0);
    }
}
