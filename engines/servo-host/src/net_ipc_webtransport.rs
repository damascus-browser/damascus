//! The `WebTransport` transport of `servo-host`: Servo's script layer asks this backend for
//! sessions, and the backend carries them as `browser_ipc::net_ipc` `Wt*` frames to the
//! `PrivacyBroker` network process, which owns the QUIC sockets and the privacy policy.
//!
//! The Unix socket is connected once, before the renderer sandbox is applied. One thread
//! reads frames and routes them to their session's event sink; one thread writes, so the
//! script thread never blocks on the socket.
//!
//! Receive flow control is the broker's: it sends at most
//! `browser_ipc::net_ipc::WT_STREAM_RECEIVE_WINDOW_BYTES` of a stream, and announces at most
//! `WT_INCOMING_STREAM_WINDOW` peer-initiated streams of a kind, ahead of the credit that
//! script returns through this backend as the page reads.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::thread;

use anyhow::{Context, Result};
use browser_core::{ContainerId, TabId};
use browser_ipc::net_ipc::{NetIpcConnection, NetIpcMessage, WebTransportOpenRequest};
use script::{
    WebTransportBackend, WebTransportConnectRequest, WebTransportEventSink,
    WebTransportSendCallback, WebTransportSession, WebTransportSessionEvent,
};
use servo::WebViewId;
use tracing::warn;

/// Largest slice of stream data put in one `WtStreamData` frame. Larger writes are split so
/// that every frame stays inline: a shared-memory handoff would need `shm_open`, which the
/// renderer sandbox does not have to allow.
const MAX_STREAM_CHUNK_BYTES: usize = browser_ipc::net_ipc::DEFAULT_SHM_HANDOFF_THRESHOLD;

/// Which tab and container each `WebView` belongs to, for attributing sessions to them.
#[derive(Clone, Default)]
pub struct WebViewDirectory(Arc<RwLock<HashMap<WebViewId, (TabId, ContainerId)>>>);

impl WebViewDirectory {
    pub fn insert(&self, webview_id: WebViewId, tab_id: TabId, container_id: ContainerId) {
        if let Ok(mut map) = self.0.write() {
            map.insert(webview_id, (tab_id, container_id));
        }
    }

    pub fn remove(&self, webview_id: WebViewId) {
        if let Ok(mut map) = self.0.write() {
            map.remove(&webview_id);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.0.write() {
            map.clear();
        }
    }

    fn lookup(&self, webview_id: Option<WebViewId>) -> Option<(TabId, ContainerId)> {
        let map = self.0.read().ok()?;
        map.get(&webview_id?).cloned()
    }
}

/// A frame for the writer thread, with the callback to run once it is on the socket.
struct Outgoing {
    message: NetIpcMessage,
    done: Option<WebTransportSendCallback>,
}

struct Shared {
    /// `None` once the connection to the network process is lost.
    writer: Mutex<Option<mpsc::Sender<Outgoing>>>,
    sessions: Mutex<HashMap<u64, Arc<WebTransportEventSink>>>,
    next_session_id: AtomicU64,
    webviews: WebViewDirectory,
}

impl Shared {
    /// Queue a frame. Without a connection, `done` is told so at once.
    fn send(&self, message: NetIpcMessage, done: Option<WebTransportSendCallback>) {
        let rejected = {
            let writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
            match writer.as_ref() {
                Some(tx) => tx.send(Outgoing { message, done }).err().map(|e| e.0.done),
                None => Some(done),
            }
        };
        if let Some(Some(done)) = rejected {
            done(Err("the network process connection is closed".to_owned()));
        }
    }

    fn sink(&self, session_id: u64) -> Option<Arc<WebTransportEventSink>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .cloned()
    }

    fn remove_sink(&self, session_id: u64) -> Option<Arc<WebTransportEventSink>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id)
    }

    /// Deliver an event to a session that stays open.
    fn emit(&self, session_id: u64, event: WebTransportSessionEvent) {
        if let Some(sink) = self.sink(session_id) {
            sink(event);
        }
    }

    /// Deliver the last event of a session and forget the session.
    fn emit_final(&self, session_id: u64, event: WebTransportSessionEvent) {
        if let Some(sink) = self.remove_sink(session_id) {
            sink(event);
        }
    }

    /// Route one frame from the network process to its session.
    fn dispatch(&self, message: NetIpcMessage) {
        match message {
            NetIpcMessage::WtOpened {
                session_id,
                max_datagram_size,
            } => self.emit(
                session_id,
                WebTransportSessionEvent::Opened { max_datagram_size },
            ),
            NetIpcMessage::WtDatagram {
                session_id,
                payload,
            } => self.emit(session_id, WebTransportSessionEvent::Datagram(payload)),
            NetIpcMessage::WtIncomingStream {
                session_id,
                stream_id,
                bidirectional,
            } => self.emit(
                session_id,
                WebTransportSessionEvent::IncomingStream {
                    stream_id,
                    bidirectional,
                },
            ),
            NetIpcMessage::WtStreamData {
                session_id,
                stream_id,
                data,
                fin,
            } => self.emit(
                session_id,
                WebTransportSessionEvent::StreamData {
                    stream_id,
                    data,
                    fin,
                },
            ),
            NetIpcMessage::WtStreamReset {
                session_id,
                stream_id,
                code,
            } => self.emit(
                session_id,
                WebTransportSessionEvent::StreamReset { stream_id, code },
            ),
            NetIpcMessage::WtStreamStop {
                session_id,
                stream_id,
                code,
            } => self.emit(
                session_id,
                WebTransportSessionEvent::StreamStopped { stream_id, code },
            ),
            NetIpcMessage::WtClose {
                session_id,
                code,
                reason,
            } => self.emit_final(session_id, WebTransportSessionEvent::Closed { code, reason }),
            NetIpcMessage::WtError {
                session_id,
                message,
            } => {
                // The broker's reason (a privacy block, a TLS or QUIC error) is for this log.
                // Script tells the page only that the session failed.
                warn!(session_id, %message, "WebTransport session failed");
                self.emit_final(session_id, WebTransportSessionEvent::Failed { message });
            }
            // Fetch frames and handshake frames are not part of WebTransport.
            _ => {}
        }
    }

    /// The connection is gone: stop accepting frames and fail every session.
    fn connection_lost(&self, reason: &str) {
        self.writer.lock().unwrap_or_else(|e| e.into_inner()).take();
        let sinks: Vec<Arc<WebTransportEventSink>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, sink)| sink)
            .collect();
        for sink in sinks {
            sink(WebTransportSessionEvent::Failed {
                message: format!("the network process connection was lost: {reason}"),
            });
        }
    }
}

/// A [`WebTransportBackend`] that speaks `net_ipc` to the `PrivacyBroker` network process.
pub struct NetIpcWebTransportBackend {
    shared: Arc<Shared>,
}

impl NetIpcWebTransportBackend {
    /// Connect to the network process socket and complete the `net_ipc` handshake.
    ///
    /// Call this before the renderer sandbox is applied: the sandbox forbids `connect(2)`.
    pub fn connect(socket_path: &Path, webviews: WebViewDirectory) -> Result<Self> {
        let mut reader = NetIpcConnection::connect(socket_path)?;
        let mut writer = reader
            .try_clone()
            .context("failed to clone the net-ipc socket for the WebTransport writer")?;
        let (tx, rx) = mpsc::channel::<Outgoing>();
        let shared = Arc::new(Shared {
            writer: Mutex::new(Some(tx)),
            sessions: Mutex::new(HashMap::new()),
            next_session_id: AtomicU64::new(1),
            webviews,
        });

        let writer_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name("wt-net-ipc-writer".to_owned())
            .spawn(move || {
                while let Ok(Outgoing { message, done }) = rx.recv() {
                    let result = writer.send(&message).map_err(|err| format!("{err:#}"));
                    let failed = result.clone().err();
                    if let Some(done) = done {
                        done(result);
                    }
                    if let Some(reason) = failed {
                        writer_shared.connection_lost(&reason);
                        break;
                    }
                }
                // Whatever is still queued will never be written.
                for Outgoing { done, .. } in rx.try_iter() {
                    if let Some(done) = done {
                        done(Err("the network process connection is closed".to_owned()));
                    }
                }
            })
            .context("failed to spawn the WebTransport net-ipc writer thread")?;

        let reader_shared = Arc::clone(&shared);
        thread::Builder::new()
            .name("wt-net-ipc-reader".to_owned())
            .spawn(move || {
                let reason = loop {
                    match reader.recv() {
                        Ok(Some(message)) => reader_shared.dispatch(message),
                        Ok(None) => break "end of stream".to_owned(),
                        Err(err) => break format!("{err:#}"),
                    }
                };
                reader_shared.connection_lost(&reason);
            })
            .context("failed to spawn the WebTransport net-ipc reader thread")?;

        Ok(Self { shared })
    }
}

impl WebTransportBackend for NetIpcWebTransportBackend {
    fn connect(
        &self,
        request: WebTransportConnectRequest,
        events: WebTransportEventSink,
    ) -> Box<dyn WebTransportSession> {
        let session_id = self.shared.next_session_id.fetch_add(1, Ordering::Relaxed);
        let session = Box::new(NetIpcSession {
            shared: Arc::clone(&self.shared),
            session_id,
            next_stream_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        });
        let connected = self
            .shared
            .writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !connected {
            events(WebTransportSessionEvent::Failed {
                message: "the network process connection is closed".to_owned(),
            });
            session.closed.store(true, Ordering::Release);
            return session;
        }
        // Fail closed when the client cannot be attributed to a tab and container (a service
        // worker has no `WebView`): the broker applies per-container privacy policy, and a
        // guessed container would apply the wrong one.
        let Some((tab_id, container_id)) = self.shared.webviews.lookup(request.webview_id) else {
            events(WebTransportSessionEvent::Failed {
                message: "WebTransport is not available in this context".to_owned(),
            });
            session.closed.store(true, Ordering::Release);
            return session;
        };
        self.shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id, Arc::new(events));
        self.shared.send(
            NetIpcMessage::WtOpen(WebTransportOpenRequest {
                session_id,
                tab_id,
                container_id,
                url: request.url,
                top_level_url: request.top_level_url,
                initiator_origin: Some(request.origin),
                server_certificate_hashes: request.server_certificate_hashes,
            }),
            None,
        );
        session
    }
}

struct NetIpcSession {
    shared: Arc<Shared>,
    session_id: u64,
    /// Ids of the streams this side opens. The broker marks the peer's streams with the
    /// top bit, so the two never collide.
    next_stream_id: AtomicU64,
    closed: AtomicBool,
}

impl WebTransportSession for NetIpcSession {
    fn open_stream(&self, bidirectional: bool) -> u64 {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        self.shared.send(
            NetIpcMessage::WtStreamOpen {
                session_id: self.session_id,
                stream_id,
                bidirectional,
            },
            None,
        );
        stream_id
    }

    fn send_stream_data(
        &self,
        stream_id: u64,
        data: Vec<u8>,
        fin: bool,
        done: WebTransportSendCallback,
    ) {
        let session_id = self.session_id;
        if data.len() <= MAX_STREAM_CHUNK_BYTES {
            return self.shared.send(
                NetIpcMessage::WtStreamData {
                    session_id,
                    stream_id,
                    data,
                    fin,
                },
                Some(done),
            );
        }
        // Only the last slice carries `fin` and reports back.
        let mut done = Some(done);
        let mut chunks = data.chunks(MAX_STREAM_CHUNK_BYTES).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            self.shared.send(
                NetIpcMessage::WtStreamData {
                    session_id,
                    stream_id,
                    data: chunk.to_vec(),
                    fin: fin && last,
                },
                if last { done.take() } else { None },
            );
        }
    }

    fn reset_stream(&self, stream_id: u64, code: u32) {
        self.shared.send(
            NetIpcMessage::WtStreamReset {
                session_id: self.session_id,
                stream_id,
                code,
            },
            None,
        );
    }

    fn stop_sending(&self, stream_id: u64, code: u32) {
        self.shared.send(
            NetIpcMessage::WtStreamStop {
                session_id: self.session_id,
                stream_id,
                code,
            },
            None,
        );
    }

    fn grant_stream_credit(&self, stream_id: u64, bytes: u32) {
        self.shared.send(
            NetIpcMessage::WtStreamCredit {
                session_id: self.session_id,
                stream_id,
                bytes,
            },
            None,
        );
    }

    fn grant_incoming_stream_credit(&self, bidirectional: bool, count: u32) {
        self.shared.send(
            NetIpcMessage::WtIncomingStreamCredit {
                session_id: self.session_id,
                bidirectional,
                count,
            },
            None,
        );
    }

    fn send_datagram(&self, payload: Vec<u8>, done: WebTransportSendCallback) {
        self.shared.send(
            NetIpcMessage::WtDatagram {
                session_id: self.session_id,
                payload,
            },
            Some(done),
        );
    }

    fn close(&self, code: u32, reason: String) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // Forget the sink first: nothing is reported for a close made by this side.
        self.shared.remove_sink(self.session_id);
        self.shared.send(
            NetIpcMessage::WtClose {
                session_id: self.session_id,
                code,
                reason,
            },
            None,
        );
    }
}

impl Drop for NetIpcSession {
    fn drop(&mut self) {
        self.close(0, String::new());
    }
}
