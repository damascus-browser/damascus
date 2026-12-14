//! Typed Network Process IPC (`servo-net` ⇄ `PrivacyBroker`) over a `0600` Unix domain socket.
//!
//! This protocol replaces the loopback TCP `CONNECT` double-hop between the sandboxed renderer
//! and `PrivacyBrokerProxy`: the renderer connects **once, before sandbox activation**, and then
//! issues typed fetch / WebTransport requests over the already-connected socket, so the renderer
//! can run with **zero network sockets** (see [`crate::sandbox::SandboxOptions`]).
//!
//! # Security properties
//! - The listening socket lives in a `0700` directory owned by the current user and is `chmod`ed
//!   to `0600` immediately after `bind()`; stale paths are only removed when they are sockets owned
//!   by the current user (never symlinks or foreign files).
//! - Every accepted (and every connecting) peer is verified to run as the same UID via
//!   `getpeereid` (macOS) / `SO_PEERCRED` (Linux).
//! - All frames are bounded ([`MAX_NET_IPC_FRAME_BYTES`], [`MAX_SHM_PAYLOAD_BYTES`],
//!   [`MAX_HEADER_COUNT`]) and strictly validated (UTF-8, enum tags, lengths) before allocation.
//!
//! # Shared-memory payload handoff
//! Payloads larger than the connection's SHM threshold ([`DEFAULT_SHM_HANDOFF_THRESHOLD`]) are
//! written into an anonymous shared-memory object (`memfd_create` on Linux, an immediately
//! unlinked `shm_open` object on macOS) and the file descriptor is passed out-of-band with
//! `SCM_RIGHTS` on the frame's first byte, so multi-megabyte bodies never traverse the socket
//! byte stream in 8 KiB chunks.
//!
//! # Wire format (all integers big-endian)
//! ```text
//! frame   := u32 body_len | u8 kind | u8 flags | body[body_len]
//! flags   := bit0 = SHM payload attached (exactly one fd via SCM_RIGHTS)
//! string  := u32 len | utf8
//! payload := u32 len | bytes          (inline)
//!          | u64 len                  (flags bit0 set: bytes live in the attached fd)
//! ```

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use browser_core::{ContainerId, ResourceKind, TabId};

/// Protocol version negotiated in the [`NetIpcMessage::Hello`] / [`NetIpcMessage::HelloAck`] handshake.
pub const NET_IPC_PROTOCOL_VERSION: u8 = 3;

/// Bytes of one WebTransport stream the broker may send the client ahead of
/// [`NetIpcMessage::WtStreamCredit`]. Every receiving stream starts with this much credit, and
/// the broker never holds more than this for a stream.
pub const WT_STREAM_RECEIVE_WINDOW_BYTES: u32 = 256 * 1024;

/// Bytes of one WebTransport stream the client may have sent the broker without a
/// [`NetIpcMessage::WtStreamDataAck`] for them. The broker resets a stream whose client sends
/// more, so that a stream the peer does not read cannot fill the broker's memory.
pub const WT_STREAM_SEND_WINDOW_BYTES: u32 = 256 * 1024;

/// Peer-initiated WebTransport streams of one kind (bidirectional or unidirectional) the broker
/// may announce to the client ahead of [`NetIpcMessage::WtIncomingStreamCredit`]. Every session
/// starts with this much credit per kind, and the broker never holds more than this.
pub const WT_INCOMING_STREAM_WINDOW: u32 = 16;
/// Maximum size of a single inline frame body (larger payloads must use SHM handoff).
pub const MAX_NET_IPC_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum size of a single shared-memory payload handed off via `SCM_RIGHTS`.
pub const MAX_SHM_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Default payload size above which bodies are handed off through shared memory.
pub const DEFAULT_SHM_HANDOFF_THRESHOLD: usize = 64 * 1024;
/// Maximum number of header pairs accepted in a single request/response head.
pub const MAX_HEADER_COUNT: usize = 256;
/// Maximum number of WebTransport `serverCertificateHashes` accepted per session.
pub const MAX_CERT_HASHES: usize = 16;

const FRAME_HEADER_LEN: usize = 6;
const FLAG_SHM_PAYLOAD: u8 = 0b0000_0001;

/// HTTP protocol version that served a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetHttpVersion {
    /// HTTP/1.1 over TCP (TLS or cleartext).
    Http11,
    /// HTTP/2 over TLS (`h2` ALPN).
    Http2,
    /// HTTP/3 over QUIC (`h3` ALPN).
    Http3,
    /// Response synthesized locally by the privacy pipeline (e.g. LocalCDN substitution).
    LocalSubstitute,
}

impl NetHttpVersion {
    fn to_wire(self) -> u8 {
        match self {
            Self::Http11 => 1,
            Self::Http2 => 2,
            Self::Http3 => 3,
            Self::LocalSubstitute => 4,
        }
    }

    fn from_wire(tag: u8) -> Result<Self> {
        Ok(match tag {
            1 => Self::Http11,
            2 => Self::Http2,
            3 => Self::Http3,
            4 => Self::LocalSubstitute,
            other => bail!("invalid NetHttpVersion tag {other}"),
        })
    }

    /// Returns the conventional ALPN / display string (`http/1.1`, `h2`, `h3`, `local`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http11 => "http/1.1",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
            Self::LocalSubstitute => "local",
        }
    }
}

/// Encodes a [`ResourceKind`] as a stable single-byte wire tag.
#[must_use]
pub fn resource_kind_to_wire(kind: ResourceKind) -> u8 {
    match kind {
        ResourceKind::Document => 0,
        ResourceKind::Subdocument => 1,
        ResourceKind::Script => 2,
        ResourceKind::Stylesheet => 3,
        ResourceKind::Image => 4,
        ResourceKind::Font => 5,
        ResourceKind::XhrFetch => 6,
        ResourceKind::Media => 7,
        ResourceKind::WebSocket => 8,
        ResourceKind::Ping => 9,
        ResourceKind::Other => 10,
    }
}

/// Decodes a stable single-byte wire tag into a [`ResourceKind`].
pub fn resource_kind_from_wire(tag: u8) -> Result<ResourceKind> {
    Ok(match tag {
        0 => ResourceKind::Document,
        1 => ResourceKind::Subdocument,
        2 => ResourceKind::Script,
        3 => ResourceKind::Stylesheet,
        4 => ResourceKind::Image,
        5 => ResourceKind::Font,
        6 => ResourceKind::XhrFetch,
        7 => ResourceKind::Media,
        8 => ResourceKind::WebSocket,
        9 => ResourceKind::Ping,
        10 => ResourceKind::Other,
        other => bail!("invalid ResourceKind tag {other}"),
    })
}

/// A renderer-originated fetch routed through the broker's privacy pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetFetchRequest {
    pub request_id: u64,
    pub tab_id: TabId,
    pub container_id: ContainerId,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub top_level_url: Option<String>,
    pub resource_kind: ResourceKind,
    pub is_main_frame: bool,
    pub body: Vec<u8>,
}

/// Response status line + headers for a [`NetFetchRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetResponseHead {
    pub request_id: u64,
    pub status: u16,
    pub version: NetHttpVersion,
    /// Final URL actually fetched (after ClearURLs sanitization / HTTPS-only upgrades).
    pub final_url: String,
    pub headers: Vec<(String, String)>,
}

/// Request to open a WebTransport session through the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebTransportOpenRequest {
    pub session_id: u64,
    pub tab_id: TabId,
    pub container_id: ContainerId,
    pub url: String,
    pub top_level_url: Option<String>,
    /// The serialized origin of the document or worker that opens the session (`"null"` when
    /// it is opaque). The broker sends it as the `Origin` header of the session request, and
    /// its private-network guard uses it, with `top_level_url`, to decide which address
    /// spaces the session may connect to; a missing origin counts as public. The broker
    /// refuses a value that is not a serialized origin, but it cannot check that the value
    /// is true: it is supplied by the renderer.
    pub initiator_origin: Option<String>,
    /// W3C `serverCertificateHashes` (SHA-256 of the DER certificate) for pinned self-signed servers.
    pub server_certificate_hashes: Vec<[u8; 32]>,
}

/// Every message exchanged over the network-process IPC socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetIpcMessage {
    /// Client → broker handshake.
    Hello { version: u8 },
    /// Broker → client handshake acknowledgement.
    HelloAck { version: u8 },
    /// Client → broker: start a fetch.
    FetchStart(NetFetchRequest),
    /// Client → broker: abandon an in-flight fetch.
    FetchCancel { request_id: u64 },
    /// Broker → client: response head.
    ResponseHead(NetResponseHead),
    /// Broker → client: response body chunk.
    ResponseBody { request_id: u64, data: Vec<u8> },
    /// Broker → client: response complete.
    ResponseEnd { request_id: u64 },
    /// Broker → client: blocked by the privacy pipeline (never left the device).
    FetchBlocked { request_id: u64, reason: String },
    /// Broker → client: transport / protocol failure.
    FetchError { request_id: u64, message: String },
    /// Client → broker: open a WebTransport session.
    WtOpen(WebTransportOpenRequest),
    /// Broker → client: session established.
    WtOpened { session_id: u64, max_datagram_size: u32 },
    /// Either direction: unreliable QUIC datagram.
    WtDatagram { session_id: u64, payload: Vec<u8> },
    /// Client → broker: open an outgoing stream with a client-chosen id.
    WtStreamOpen {
        session_id: u64,
        stream_id: u64,
        bidirectional: bool,
    },
    /// Broker → client: a peer-initiated stream arrived (broker-chosen id).
    WtIncomingStream {
        session_id: u64,
        stream_id: u64,
        bidirectional: bool,
    },
    /// Either direction: stream data, optionally finishing the sending half.
    WtStreamData {
        session_id: u64,
        stream_id: u64,
        data: Vec<u8>,
        fin: bool,
    },
    /// Either direction: close a session.
    WtClose {
        session_id: u64,
        code: u32,
        reason: String,
    },
    /// Broker → client: session-level failure (including privacy blocks).
    WtError { session_id: u64, message: String },
    /// Either direction: the sender of a stream's data abandons it (QUIC `RESET_STREAM`).
    ///
    /// Client → broker resets the client's sending half; broker → client reports that the peer
    /// reset the half the client reads from. No further `WtStreamData` follows in that direction.
    WtStreamReset {
        session_id: u64,
        stream_id: u64,
        code: u32,
    },
    /// Either direction: the reader of a stream's data refuses the rest (QUIC `STOP_SENDING`).
    ///
    /// Client → broker stops the half the client reads from; broker → client reports that the peer
    /// stopped the client's sending half.
    WtStreamStop {
        session_id: u64,
        stream_id: u64,
        code: u32,
    },
    /// Client → broker: the client consumed `bytes` bytes of the half of a stream it reads from,
    /// and the broker may send that many more.
    ///
    /// The broker stops reading a stream from the network while the stream has no credit, so
    /// QUIC flow control pushes back on the peer instead of data piling up in the client.
    WtStreamCredit {
        session_id: u64,
        stream_id: u64,
        bytes: u32,
    },
    /// Broker → client: one `WtStreamData` frame of `bytes` bytes (possibly none, for a bare
    /// FIN) that the client sent is with QUIC. Frames are acknowledged in order, one
    /// acknowledgement each, and the client keeps at most [`WT_STREAM_SEND_WINDOW_BYTES`] of a
    /// stream unacknowledged.
    WtStreamDataAck {
        session_id: u64,
        stream_id: u64,
        bytes: u32,
    },
    /// Client → broker: the client consumed `count` `WtIncomingStream` announcements of one
    /// kind, and the broker may accept and announce that many more peer-initiated streams.
    WtIncomingStreamCredit {
        session_id: u64,
        bidirectional: bool,
        count: u32,
    },
}

mod kind {
    pub const HELLO: u8 = 0x01;
    pub const HELLO_ACK: u8 = 0x02;
    pub const FETCH_START: u8 = 0x10;
    pub const FETCH_CANCEL: u8 = 0x11;
    pub const RESPONSE_HEAD: u8 = 0x20;
    pub const RESPONSE_BODY: u8 = 0x21;
    pub const RESPONSE_END: u8 = 0x22;
    pub const FETCH_BLOCKED: u8 = 0x23;
    pub const FETCH_ERROR: u8 = 0x24;
    pub const WT_OPEN: u8 = 0x30;
    pub const WT_OPENED: u8 = 0x31;
    pub const WT_DATAGRAM: u8 = 0x32;
    pub const WT_STREAM_OPEN: u8 = 0x33;
    pub const WT_INCOMING_STREAM: u8 = 0x34;
    pub const WT_STREAM_DATA: u8 = 0x35;
    pub const WT_CLOSE: u8 = 0x36;
    pub const WT_ERROR: u8 = 0x37;
    pub const WT_STREAM_RESET: u8 = 0x38;
    pub const WT_STREAM_STOP: u8 = 0x39;
    pub const WT_STREAM_CREDIT: u8 = 0x3a;
    pub const WT_INCOMING_STREAM_CREDIT: u8 = 0x3b;
    pub const WT_STREAM_DATA_ACK: u8 = 0x3c;
}

/// Message fields encoded ahead of an optional trailing bulk payload.
struct EncodedFrame<'a> {
    kind: u8,
    fields: Vec<u8>,
    /// Trailing bulk payload eligible for SHM handoff.
    payload: Option<&'a [u8]>,
}

#[derive(Default)]
struct Enc(Vec<u8>);

impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, v: &[u8]) -> Result<()> {
        let len = u32::try_from(v.len()).context("field exceeds u32 length")?;
        self.u32(len);
        self.0.extend_from_slice(v);
        Ok(())
    }
    fn str(&mut self, v: &str) -> Result<()> {
        self.bytes(v.as_bytes())
    }
    fn opt_str(&mut self, v: Option<&str>) -> Result<()> {
        match v {
            Some(s) => {
                self.u8(1);
                self.str(s)
            }
            None => {
                self.u8(0);
                Ok(())
            }
        }
    }
    fn headers(&mut self, headers: &[(String, String)]) -> Result<()> {
        if headers.len() > MAX_HEADER_COUNT {
            bail!("too many headers ({} > {MAX_HEADER_COUNT})", headers.len());
        }
        self.u32(headers.len() as u32);
        for (k, v) in headers {
            self.str(k)?;
            self.str(v)?;
        }
        Ok(())
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow!("frame offset overflow"))?;
        if end > self.buf.len() {
            bail!("truncated net-ipc frame (need {end} bytes, have {})", self.buf.len());
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => bail!("invalid bool tag {other}"),
        }
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(b);
        Ok(u64::from_be_bytes(arr))
    }
    fn bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn str(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let raw = self.take(len)?;
        Ok(std::str::from_utf8(raw)
            .context("non-UTF-8 string in net-ipc frame")?
            .to_owned())
    }
    fn opt_str(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            other => bail!("invalid option tag {other}"),
        }
    }
    fn headers(&mut self) -> Result<Vec<(String, String)>> {
        let count = self.u32()? as usize;
        if count > MAX_HEADER_COUNT {
            bail!("too many headers ({count} > {MAX_HEADER_COUNT})");
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let k = self.str()?;
            let v = self.str()?;
            out.push((k, v));
        }
        Ok(out)
    }
    fn tab_id(&mut self) -> Result<TabId> {
        let raw = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(raw);
        Ok(TabId::from_bytes(arr))
    }
    fn finish(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            bail!(
                "trailing {} bytes in net-ipc frame",
                self.buf.len() - self.pos
            );
        }
        Ok(())
    }
}

fn encode_message(msg: &NetIpcMessage) -> Result<EncodedFrame<'_>> {
    let mut e = Enc::default();
    let (kind, payload): (u8, Option<&[u8]>) = match msg {
        NetIpcMessage::Hello { version } => {
            e.u8(*version);
            (kind::HELLO, None)
        }
        NetIpcMessage::HelloAck { version } => {
            e.u8(*version);
            (kind::HELLO_ACK, None)
        }
        NetIpcMessage::FetchStart(req) => {
            e.u64(req.request_id);
            e.0.extend_from_slice(req.tab_id.as_bytes());
            e.str(req.container_id.as_str())?;
            e.str(&req.method)?;
            e.str(&req.url)?;
            e.headers(&req.headers)?;
            e.opt_str(req.top_level_url.as_deref())?;
            e.u8(resource_kind_to_wire(req.resource_kind));
            e.bool(req.is_main_frame);
            (kind::FETCH_START, Some(req.body.as_slice()))
        }
        NetIpcMessage::FetchCancel { request_id } => {
            e.u64(*request_id);
            (kind::FETCH_CANCEL, None)
        }
        NetIpcMessage::ResponseHead(head) => {
            e.u64(head.request_id);
            e.u16(head.status);
            e.u8(head.version.to_wire());
            e.str(&head.final_url)?;
            e.headers(&head.headers)?;
            (kind::RESPONSE_HEAD, None)
        }
        NetIpcMessage::ResponseBody { request_id, data } => {
            e.u64(*request_id);
            (kind::RESPONSE_BODY, Some(data.as_slice()))
        }
        NetIpcMessage::ResponseEnd { request_id } => {
            e.u64(*request_id);
            (kind::RESPONSE_END, None)
        }
        NetIpcMessage::FetchBlocked { request_id, reason } => {
            e.u64(*request_id);
            e.str(reason)?;
            (kind::FETCH_BLOCKED, None)
        }
        NetIpcMessage::FetchError {
            request_id,
            message,
        } => {
            e.u64(*request_id);
            e.str(message)?;
            (kind::FETCH_ERROR, None)
        }
        NetIpcMessage::WtOpen(req) => {
            if req.server_certificate_hashes.len() > MAX_CERT_HASHES {
                bail!("too many serverCertificateHashes");
            }
            e.u64(req.session_id);
            e.0.extend_from_slice(req.tab_id.as_bytes());
            e.str(req.container_id.as_str())?;
            e.str(&req.url)?;
            e.opt_str(req.top_level_url.as_deref())?;
            e.opt_str(req.initiator_origin.as_deref())?;
            e.u8(req.server_certificate_hashes.len() as u8);
            for hash in &req.server_certificate_hashes {
                e.0.extend_from_slice(hash);
            }
            (kind::WT_OPEN, None)
        }
        NetIpcMessage::WtOpened {
            session_id,
            max_datagram_size,
        } => {
            e.u64(*session_id);
            e.u32(*max_datagram_size);
            (kind::WT_OPENED, None)
        }
        NetIpcMessage::WtDatagram {
            session_id,
            payload,
        } => {
            e.u64(*session_id);
            e.bytes(payload)?;
            (kind::WT_DATAGRAM, None)
        }
        NetIpcMessage::WtStreamOpen {
            session_id,
            stream_id,
            bidirectional,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.bool(*bidirectional);
            (kind::WT_STREAM_OPEN, None)
        }
        NetIpcMessage::WtIncomingStream {
            session_id,
            stream_id,
            bidirectional,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.bool(*bidirectional);
            (kind::WT_INCOMING_STREAM, None)
        }
        NetIpcMessage::WtStreamData {
            session_id,
            stream_id,
            data,
            fin,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.bool(*fin);
            (kind::WT_STREAM_DATA, Some(data.as_slice()))
        }
        NetIpcMessage::WtClose {
            session_id,
            code,
            reason,
        } => {
            e.u64(*session_id);
            e.u32(*code);
            e.str(reason)?;
            (kind::WT_CLOSE, None)
        }
        NetIpcMessage::WtError {
            session_id,
            message,
        } => {
            e.u64(*session_id);
            e.str(message)?;
            (kind::WT_ERROR, None)
        }
        NetIpcMessage::WtStreamReset {
            session_id,
            stream_id,
            code,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.u32(*code);
            (kind::WT_STREAM_RESET, None)
        }
        NetIpcMessage::WtStreamStop {
            session_id,
            stream_id,
            code,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.u32(*code);
            (kind::WT_STREAM_STOP, None)
        }
        NetIpcMessage::WtStreamCredit {
            session_id,
            stream_id,
            bytes,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.u32(*bytes);
            (kind::WT_STREAM_CREDIT, None)
        }
        NetIpcMessage::WtStreamDataAck {
            session_id,
            stream_id,
            bytes,
        } => {
            e.u64(*session_id);
            e.u64(*stream_id);
            e.u32(*bytes);
            (kind::WT_STREAM_DATA_ACK, None)
        }
        NetIpcMessage::WtIncomingStreamCredit {
            session_id,
            bidirectional,
            count,
        } => {
            e.u64(*session_id);
            e.bool(*bidirectional);
            e.u32(*count);
            (kind::WT_INCOMING_STREAM_CREDIT, None)
        }
    };
    Ok(EncodedFrame {
        kind,
        fields: e.0,
        payload,
    })
}

/// Decodes a frame body. `shm_payload` carries the out-of-band payload when the SHM flag was set.
fn decode_message(kind: u8, body: &[u8], shm_payload: Option<Vec<u8>>) -> Result<NetIpcMessage> {
    let mut d = Dec::new(body);
    let mut shm_payload = shm_payload;
    let mut take_payload = |d: &mut Dec<'_>| -> Result<Vec<u8>> {
        match shm_payload.take() {
            Some(data) => {
                let declared = d.u64()?;
                if declared != data.len() as u64 {
                    bail!(
                        "SHM payload length mismatch (declared {declared}, mapped {})",
                        data.len()
                    );
                }
                Ok(data)
            }
            None => d.bytes(),
        }
    };
    let msg = match kind {
        kind::HELLO => NetIpcMessage::Hello { version: d.u8()? },
        kind::HELLO_ACK => NetIpcMessage::HelloAck { version: d.u8()? },
        kind::FETCH_START => {
            let request_id = d.u64()?;
            let tab_id = d.tab_id()?;
            let container_id = ContainerId::new(d.str()?);
            let method = d.str()?;
            let url = d.str()?;
            let headers = d.headers()?;
            let top_level_url = d.opt_str()?;
            let resource_kind = resource_kind_from_wire(d.u8()?)?;
            let is_main_frame = d.bool()?;
            let body = take_payload(&mut d)?;
            NetIpcMessage::FetchStart(NetFetchRequest {
                request_id,
                tab_id,
                container_id,
                method,
                url,
                headers,
                top_level_url,
                resource_kind,
                is_main_frame,
                body,
            })
        }
        kind::FETCH_CANCEL => NetIpcMessage::FetchCancel {
            request_id: d.u64()?,
        },
        kind::RESPONSE_HEAD => {
            let request_id = d.u64()?;
            let status = d.u16()?;
            let version = NetHttpVersion::from_wire(d.u8()?)?;
            let final_url = d.str()?;
            let headers = d.headers()?;
            NetIpcMessage::ResponseHead(NetResponseHead {
                request_id,
                status,
                version,
                final_url,
                headers,
            })
        }
        kind::RESPONSE_BODY => {
            let request_id = d.u64()?;
            let data = take_payload(&mut d)?;
            NetIpcMessage::ResponseBody { request_id, data }
        }
        kind::RESPONSE_END => NetIpcMessage::ResponseEnd {
            request_id: d.u64()?,
        },
        kind::FETCH_BLOCKED => NetIpcMessage::FetchBlocked {
            request_id: d.u64()?,
            reason: d.str()?,
        },
        kind::FETCH_ERROR => NetIpcMessage::FetchError {
            request_id: d.u64()?,
            message: d.str()?,
        },
        kind::WT_OPEN => {
            let session_id = d.u64()?;
            let tab_id = d.tab_id()?;
            let container_id = ContainerId::new(d.str()?);
            let url = d.str()?;
            let top_level_url = d.opt_str()?;
            let initiator_origin = d.opt_str()?;
            let count = d.u8()? as usize;
            if count > MAX_CERT_HASHES {
                bail!("too many serverCertificateHashes ({count})");
            }
            let mut hashes = Vec::with_capacity(count);
            for _ in 0..count {
                let raw = d.take(32)?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(raw);
                hashes.push(arr);
            }
            NetIpcMessage::WtOpen(WebTransportOpenRequest {
                session_id,
                tab_id,
                container_id,
                url,
                top_level_url,
                initiator_origin,
                server_certificate_hashes: hashes,
            })
        }
        kind::WT_OPENED => NetIpcMessage::WtOpened {
            session_id: d.u64()?,
            max_datagram_size: d.u32()?,
        },
        kind::WT_DATAGRAM => NetIpcMessage::WtDatagram {
            session_id: d.u64()?,
            payload: d.bytes()?,
        },
        kind::WT_STREAM_OPEN => NetIpcMessage::WtStreamOpen {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            bidirectional: d.bool()?,
        },
        kind::WT_INCOMING_STREAM => NetIpcMessage::WtIncomingStream {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            bidirectional: d.bool()?,
        },
        kind::WT_STREAM_DATA => {
            let session_id = d.u64()?;
            let stream_id = d.u64()?;
            let fin = d.bool()?;
            let data = take_payload(&mut d)?;
            NetIpcMessage::WtStreamData {
                session_id,
                stream_id,
                data,
                fin,
            }
        }
        kind::WT_CLOSE => NetIpcMessage::WtClose {
            session_id: d.u64()?,
            code: d.u32()?,
            reason: d.str()?,
        },
        kind::WT_ERROR => NetIpcMessage::WtError {
            session_id: d.u64()?,
            message: d.str()?,
        },
        kind::WT_STREAM_RESET => NetIpcMessage::WtStreamReset {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            code: d.u32()?,
        },
        kind::WT_STREAM_STOP => NetIpcMessage::WtStreamStop {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            code: d.u32()?,
        },
        kind::WT_STREAM_CREDIT => NetIpcMessage::WtStreamCredit {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            bytes: d.u32()?,
        },
        kind::WT_STREAM_DATA_ACK => NetIpcMessage::WtStreamDataAck {
            session_id: d.u64()?,
            stream_id: d.u64()?,
            bytes: d.u32()?,
        },
        kind::WT_INCOMING_STREAM_CREDIT => NetIpcMessage::WtIncomingStreamCredit {
            session_id: d.u64()?,
            bidirectional: d.bool()?,
            count: d.u32()?,
        },
        other => bail!("unknown net-ipc frame kind 0x{other:02x}"),
    };
    if shm_payload.is_some() {
        bail!("SHM payload attached to a frame kind that does not carry a bulk payload");
    }
    d.finish()?;
    Ok(msg)
}

/// Counters describing traffic over a [`NetIpcConnection`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetIpcStats {
    pub frames_sent: u64,
    pub frames_received: u64,
    pub shm_payloads_sent: u64,
    pub shm_payloads_received: u64,
    pub shm_bytes_sent: u64,
    pub shm_bytes_received: u64,
}

/// Outcome of a blocking [`NetIpcConnection::fetch_blocking`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetFetchResult {
    /// The broker fetched the resource.
    Response { head: NetResponseHead, body: Vec<u8> },
    /// The privacy pipeline blocked the request before any network traffic.
    Blocked { reason: String },
    /// Transport or protocol failure.
    Failed { message: String },
}

/// A full-duplex typed network-process IPC connection over a Unix domain socket.
pub struct NetIpcConnection {
    stream: UnixStream,
    shm_threshold: usize,
    stats: NetIpcStats,
}

impl std::fmt::Debug for NetIpcConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetIpcConnection")
            .field("fd", &self.stream.as_raw_fd())
            .field("shm_threshold", &self.shm_threshold)
            .field("stats", &self.stats)
            .finish()
    }
}

impl NetIpcConnection {
    /// Connects to the broker's net-ipc socket, verifies the broker runs as the same UID, and
    /// completes the protocol handshake.
    ///
    /// Call this **before** [`crate::sandbox::apply_renderer_sandbox_with_options`] so the renderer
    /// never needs `connect(2)` permissions after sandbox activation.
    pub fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("failed to connect to net-ipc socket '{}'", path.display()))?;
        verify_peer_is_same_user(&stream)?;
        let mut conn = Self::from_stream(stream);
        conn.send(&NetIpcMessage::Hello {
            version: NET_IPC_PROTOCOL_VERSION,
        })?;
        match conn.recv()? {
            Some(NetIpcMessage::HelloAck { version }) if version == NET_IPC_PROTOCOL_VERSION => {
                Ok(conn)
            }
            Some(NetIpcMessage::HelloAck { version }) => {
                bail!("net-ipc protocol version mismatch (broker {version}, client {NET_IPC_PROTOCOL_VERSION})")
            }
            Some(other) => bail!("unexpected net-ipc handshake reply: {other:?}"),
            None => bail!("net-ipc broker closed the connection during handshake"),
        }
    }

    /// Wraps an already-connected stream (no handshake performed).
    #[must_use]
    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            shm_threshold: DEFAULT_SHM_HANDOFF_THRESHOLD,
            stats: NetIpcStats::default(),
        }
    }

    /// Clones the underlying socket so reading and writing can happen on separate threads.
    pub fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            stream: self
                .stream
                .try_clone()
                .context("failed to clone net-ipc socket")?,
            shm_threshold: self.shm_threshold,
            stats: NetIpcStats::default(),
        })
    }

    /// Overrides the payload size above which bodies are handed off through shared memory.
    pub fn set_shm_threshold(&mut self, threshold: usize) {
        self.shm_threshold = threshold;
    }

    /// Returns traffic counters for this connection handle.
    #[must_use]
    pub fn stats(&self) -> NetIpcStats {
        self.stats
    }

    /// Returns the underlying socket (e.g. for read timeouts or shutdown).
    #[must_use]
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// Encodes and sends one message, handing off large payloads through shared memory.
    pub fn send(&mut self, msg: &NetIpcMessage) -> Result<()> {
        let frame = encode_message(msg)?;
        let mut body = frame.fields;
        let mut flags = 0u8;
        let mut shm_fd: Option<OwnedFd> = None;
        if let Some(payload) = frame.payload {
            if payload.len() > self.shm_threshold {
                let len = payload.len() as u64;
                if len > MAX_SHM_PAYLOAD_BYTES {
                    bail!("net-ipc payload of {len} bytes exceeds {MAX_SHM_PAYLOAD_BYTES}");
                }
                shm_fd = Some(shm::create_with_contents(payload)?);
                body.extend_from_slice(&len.to_be_bytes());
                flags |= FLAG_SHM_PAYLOAD;
            } else {
                let len = u32::try_from(payload.len()).context("payload exceeds u32 length")?;
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(payload);
            }
        }
        if body.len() > MAX_NET_IPC_FRAME_BYTES {
            bail!(
                "net-ipc frame of {} bytes exceeds {MAX_NET_IPC_FRAME_BYTES}",
                body.len()
            );
        }
        let mut wire = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.push(frame.kind);
        wire.push(flags);
        wire.extend_from_slice(&body);
        match &shm_fd {
            Some(fd) => {
                send_with_fd(&self.stream, &wire, fd.as_raw_fd())
                    .context("failed to send net-ipc frame with SHM fd")?;
                self.stats.shm_payloads_sent += 1;
                self.stats.shm_bytes_sent += frame.payload.map_or(0, |p| p.len() as u64);
            }
            None => (&self.stream)
                .write_all(&wire)
                .context("failed to write net-ipc frame")?,
        }
        self.stats.frames_sent += 1;
        Ok(())
    }

    /// Receives one message, or `None` on a clean end-of-stream at a frame boundary.
    pub fn recv(&mut self) -> Result<Option<NetIpcMessage>> {
        let mut header = [0u8; FRAME_HEADER_LEN];
        let Some(received_fd) = recv_header_with_fd(&self.stream, &mut header)? else {
            return Ok(None);
        };
        let body_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = header[4];
        let flags = header[5];
        if body_len > MAX_NET_IPC_FRAME_BYTES {
            bail!("net-ipc frame of {body_len} bytes exceeds {MAX_NET_IPC_FRAME_BYTES}");
        }
        if flags & !FLAG_SHM_PAYLOAD != 0 {
            bail!("unknown net-ipc frame flags 0x{flags:02x}");
        }
        let mut body = vec![0u8; body_len];
        (&self.stream)
            .read_exact(&mut body)
            .context("truncated net-ipc frame body")?;

        let shm_payload = if flags & FLAG_SHM_PAYLOAD != 0 {
            let fd = received_fd
                .ok_or_else(|| anyhow!("net-ipc frame flagged SHM payload but carried no fd"))?;
            if body.len() < 8 {
                bail!("net-ipc SHM frame missing declared length");
            }
            let mut len_bytes = [0u8; 8];
            len_bytes.copy_from_slice(&body[body.len() - 8..]);
            let declared = u64::from_be_bytes(len_bytes);
            if declared > MAX_SHM_PAYLOAD_BYTES {
                bail!("net-ipc SHM payload of {declared} bytes exceeds {MAX_SHM_PAYLOAD_BYTES}");
            }
            let data = shm::read_contents(&fd, declared)?;
            self.stats.shm_payloads_received += 1;
            self.stats.shm_bytes_received += declared;
            Some(data)
        } else {
            if received_fd.is_some() {
                bail!("unexpected fd attached to a non-SHM net-ipc frame");
            }
            None
        };
        let msg = decode_message(kind, &body, shm_payload)?;
        self.stats.frames_received += 1;
        Ok(Some(msg))
    }

    /// Sends a [`NetFetchRequest`] and blocks until its response completes.
    ///
    /// Intended for sequential callers; frames belonging to other request ids are rejected.
    pub fn fetch_blocking(&mut self, req: NetFetchRequest) -> Result<NetFetchResult> {
        let request_id = req.request_id;
        self.send(&NetIpcMessage::FetchStart(req))?;
        let mut head: Option<NetResponseHead> = None;
        let mut body = Vec::new();
        loop {
            let msg = self
                .recv()?
                .ok_or_else(|| anyhow!("net-ipc broker closed connection mid-response"))?;
            match msg {
                NetIpcMessage::ResponseHead(h) if h.request_id == request_id => head = Some(h),
                NetIpcMessage::ResponseBody { request_id: id, data } if id == request_id => {
                    if body.len() + data.len() > MAX_SHM_PAYLOAD_BYTES as usize {
                        bail!("net-ipc response body exceeds {MAX_SHM_PAYLOAD_BYTES} bytes");
                    }
                    body.extend_from_slice(&data);
                }
                NetIpcMessage::ResponseEnd { request_id: id } if id == request_id => {
                    let head = head.ok_or_else(|| anyhow!("ResponseEnd without ResponseHead"))?;
                    return Ok(NetFetchResult::Response { head, body });
                }
                NetIpcMessage::FetchBlocked {
                    request_id: id,
                    reason,
                } if id == request_id => return Ok(NetFetchResult::Blocked { reason }),
                NetIpcMessage::FetchError {
                    request_id: id,
                    message,
                } if id == request_id => return Ok(NetFetchResult::Failed { message }),
                other => bail!("unexpected net-ipc frame during fetch {request_id}: {other:?}"),
            }
        }
    }
}

/// Completes the broker side of the handshake on a freshly accepted connection.
pub fn accept_handshake(conn: &mut NetIpcConnection) -> Result<()> {
    match conn.recv()? {
        Some(NetIpcMessage::Hello { version }) if version == NET_IPC_PROTOCOL_VERSION => {
            conn.send(&NetIpcMessage::HelloAck {
                version: NET_IPC_PROTOCOL_VERSION,
            })
        }
        Some(NetIpcMessage::Hello { version }) => {
            bail!("net-ipc client protocol version {version} unsupported")
        }
        Some(other) => bail!("expected net-ipc Hello, got {other:?}"),
        None => bail!("net-ipc client disconnected before handshake"),
    }
}

/// Binds a `0600` net-ipc listening socket inside a `0700` directory owned by the current user.
pub fn bind_net_ipc_listener(path: &Path) -> Result<UnixListener> {
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("net-ipc socket path '{}' has no parent", path.display()))?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create '{}'", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        bail!("net-ipc socket parent '{}' must be a real directory", parent.display());
    }
    if parent_meta.uid() != euid {
        bail!(
            "net-ipc socket parent '{}' is not owned by the current user",
            parent.display()
        );
    }
    if parent_meta.mode() & 0o077 != 0 {
        bail!(
            "net-ipc socket parent '{}' has overly permissive mode {:o} (must be 0700); refusing to chmod existing directory",
            parent.display(),
            parent_meta.mode() & 0o777
        );
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() || meta.uid() != euid {
                bail!(
                    "refusing to replace '{}': not a socket owned by the current user",
                    path.display()
                );
            }
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind net-ipc socket '{}'", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Verifies that the peer of a connected Unix socket runs as the current effective UID.
pub fn verify_peer_is_same_user(stream: &UnixStream) -> Result<()> {
    let peer_uid = peer_uid(stream)?;
    // SAFETY: `geteuid` has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if peer_uid != euid {
        bail!("net-ipc peer UID {peer_uid} does not match current UID {euid}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred`/`len` are valid out pointers sized for `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("SO_PEERCRED failed");
    }
    Ok(cred.uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SAFETY: `uid`/`gid` are valid out pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("getpeereid failed");
    }
    Ok(uid)
}

fn send_with_fd(stream: &UnixStream, data: &[u8], fd: RawFd) -> io::Result<()> {
    let fd_size = std::mem::size_of::<RawFd>() as libc::c_uint;
    // SAFETY: `CMSG_SPACE` is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
    let mut cmsg_buf = vec![0u8; space];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: zero-initialized `msghdr` is a valid starting state.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` points at a control buffer large enough for one `SCM_RIGHTS` fd, and `iov`
    // references `data` which outlives the `sendmsg` call.
    let sent = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_size) as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            fd_size as usize,
        );
        libc::sendmsg(stream.as_raw_fd(), &msg, 0)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let sent = sent as usize;
    if sent < data.len() {
        (&*stream).write_all(&data[sent..])?;
    }
    Ok(())
}

/// Reads exactly `header.len()` bytes, capturing at most one `SCM_RIGHTS` fd attached to them.
/// Returns `Ok(None)` on a clean EOF before any header byte.
fn recv_header_with_fd(stream: &UnixStream, header: &mut [u8]) -> Result<Option<Option<OwnedFd>>> {
    let fd_size = std::mem::size_of::<RawFd>() as libc::c_uint;
    // SAFETY: `CMSG_SPACE` is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(fd_size) } as usize;
    let mut filled = 0usize;
    let mut received: Option<OwnedFd> = None;
    while filled < header.len() {
        let mut cmsg_buf = vec![0u8; space];
        let mut iov = libc::iovec {
            iov_base: header[filled..].as_mut_ptr().cast(),
            iov_len: header.len() - filled,
        };
        // SAFETY: zero-initialized `msghdr` is a valid starting state.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg` references valid iov/control buffers for the duration of the call.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("net-ipc recvmsg failed");
        }
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            bail!("net-ipc peer closed mid-frame header");
        }
        // SAFETY: `msg` was populated by `recvmsg`; we only read cmsg headers within
        // `msg_controllen` and copy at most one fd out of a well-formed `SCM_RIGHTS` cmsg.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                {
                    let mut raw: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cmsg),
                        (&mut raw as *mut RawFd).cast::<u8>(),
                        fd_size as usize,
                    );
                    if raw >= 0 {
                        let owned = OwnedFd::from_raw_fd(raw);
                        libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                        if received.is_some() {
                            bail!("net-ipc frame carried more than one fd");
                        }
                        received = Some(owned);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            bail!("net-ipc control message truncated");
        }
        filled += n as usize;
    }
    Ok(Some(received))
}

/// Anonymous shared-memory objects for out-of-band payload handoff.
mod shm {
    use super::*;

    static SHM_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(target_os = "linux")]
    fn create_anonymous(len: usize) -> Result<OwnedFd> {
        let name = c"damascus-net-ipc";
        // SAFETY: `name` is a valid NUL-terminated C string.
        let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error()).context("memfd_create failed");
        }
        let _ = SHM_COUNTER.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `raw` is a freshly created, owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        truncate(&fd, len)?;
        Ok(fd)
    }

    #[cfg(not(target_os = "linux"))]
    fn create_anonymous(len: usize) -> Result<OwnedFd> {
        // macOS `PSHMNAMLEN` is 31 bytes: keep names short and unique per process.
        let seq = SHM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = std::ffi::CString::new(format!("/dnip{}.{seq}", std::process::id()))
            .context("invalid shm name")?;
        // SAFETY: `name` is a valid NUL-terminated C string; `O_EXCL` guarantees a fresh object.
        let raw = unsafe {
            libc::shm_open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600 as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error()).context("shm_open failed");
        }
        // Unlink immediately: the object stays alive only through file descriptors.
        // SAFETY: `name` is valid; unlinking a just-created name we own.
        unsafe {
            libc::shm_unlink(name.as_ptr());
        }
        // SAFETY: `raw` is a freshly created, owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: setting close-on-exec on an owned fd.
        unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
        truncate(&fd, len)?;
        Ok(fd)
    }

    fn truncate(fd: &OwnedFd, len: usize) -> Result<()> {
        let len = libc::off_t::try_from(len).context("shm length overflow")?;
        // SAFETY: `fd` is a valid owned shm/memfd descriptor.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len) } != 0 {
            return Err(io::Error::last_os_error()).context("ftruncate on shm object failed");
        }
        Ok(())
    }

    struct Mapping {
        ptr: *mut libc::c_void,
        len: usize,
    }

    impl Mapping {
        fn new(fd: &OwnedFd, len: usize, writable: bool) -> Result<Self> {
            let prot = if writable {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_READ
            };
            // SAFETY: mapping `len` bytes of a valid shm fd that is at least `len` bytes long.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    prot,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error()).context("mmap of shm object failed");
            }
            Ok(Self { ptr, len })
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: unmapping exactly the region returned by `mmap`.
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }

    /// Creates an anonymous shared-memory object containing `payload`.
    pub(super) fn create_with_contents(payload: &[u8]) -> Result<OwnedFd> {
        let fd = create_anonymous(payload.len())?;
        if !payload.is_empty() {
            let map = Mapping::new(&fd, payload.len(), true)?;
            // SAFETY: `map` is a writable mapping of exactly `payload.len()` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), map.ptr.cast::<u8>(), payload.len());
            }
        }
        Ok(fd)
    }

    /// Copies `declared` bytes out of a received shared-memory object after validating its size.
    pub(super) fn read_contents(fd: &OwnedFd, declared: u64) -> Result<Vec<u8>> {
        // SAFETY: zeroed `stat` is a valid out buffer for `fstat`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is a valid owned descriptor and `st` a valid out pointer.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error()).context("fstat on shm object failed");
        }
        let actual = u64::try_from(st.st_size).unwrap_or(0);
        if actual < declared {
            bail!("SHM object is {actual} bytes but frame declared {declared}");
        }
        let len = usize::try_from(declared).context("SHM length overflow")?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let map = Mapping::new(fd, len, false)?;
        let mut out = vec![0u8; len];
        // SAFETY: `map` is a readable mapping of at least `len` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(map.ptr.cast::<u8>(), out.as_mut_ptr(), len);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn sample_fetch(body: Vec<u8>) -> NetFetchRequest {
        NetFetchRequest {
            request_id: 7,
            tab_id: TabId::new(),
            container_id: ContainerId::work(),
            method: "POST".to_owned(),
            url: "https://example.test/api?utm_source=x".to_owned(),
            headers: vec![
                ("Accept".to_owned(), "application/json".to_owned()),
                ("X-Unicode".to_owned(), "héllo".to_owned()),
            ],
            top_level_url: Some("https://example.test/".to_owned()),
            resource_kind: ResourceKind::XhrFetch,
            is_main_frame: false,
            body,
        }
    }

    fn all_messages(big: Vec<u8>) -> Vec<NetIpcMessage> {
        vec![
            NetIpcMessage::Hello { version: 1 },
            NetIpcMessage::HelloAck { version: 1 },
            NetIpcMessage::FetchStart(sample_fetch(b"{\"a\":1}".to_vec())),
            NetIpcMessage::FetchStart(sample_fetch(big.clone())),
            NetIpcMessage::FetchCancel { request_id: 9 },
            NetIpcMessage::ResponseHead(NetResponseHead {
                request_id: 7,
                status: 200,
                version: NetHttpVersion::Http3,
                final_url: "https://example.test/api".to_owned(),
                headers: vec![("Alt-Svc".to_owned(), "h3=\":443\"; ma=60".to_owned())],
            }),
            NetIpcMessage::ResponseBody {
                request_id: 7,
                data: big.clone(),
            },
            NetIpcMessage::ResponseBody {
                request_id: 7,
                data: Vec::new(),
            },
            NetIpcMessage::ResponseEnd { request_id: 7 },
            NetIpcMessage::FetchBlocked {
                request_id: 8,
                reason: "adblock: ||tracker.example.test^".to_owned(),
            },
            NetIpcMessage::FetchError {
                request_id: 8,
                message: "timeout".to_owned(),
            },
            NetIpcMessage::WtOpen(WebTransportOpenRequest {
                session_id: 3,
                tab_id: TabId::new(),
                container_id: ContainerId::ephemeral(),
                url: "https://wt.example.test:4433/echo".to_owned(),
                top_level_url: None,
                initiator_origin: Some("https://frame.example.test".to_owned()),
                server_certificate_hashes: vec![[0xab; 32], [0x01; 32]],
            }),
            NetIpcMessage::WtOpened {
                session_id: 3,
                max_datagram_size: 1200,
            },
            NetIpcMessage::WtDatagram {
                session_id: 3,
                payload: b"ping".to_vec(),
            },
            NetIpcMessage::WtStreamOpen {
                session_id: 3,
                stream_id: 4,
                bidirectional: true,
            },
            NetIpcMessage::WtIncomingStream {
                session_id: 3,
                stream_id: 1 << 62,
                bidirectional: false,
            },
            NetIpcMessage::WtStreamData {
                session_id: 3,
                stream_id: 4,
                data: big,
                fin: true,
            },
            NetIpcMessage::WtClose {
                session_id: 3,
                code: 0,
                reason: "done".to_owned(),
            },
            NetIpcMessage::WtError {
                session_id: 3,
                message: "blocked".to_owned(),
            },
            NetIpcMessage::WtStreamReset {
                session_id: 3,
                stream_id: 4,
                code: 7,
            },
            NetIpcMessage::WtStreamStop {
                session_id: 3,
                stream_id: 1 << 63,
                code: u32::MAX,
            },
            NetIpcMessage::WtStreamCredit {
                session_id: 3,
                stream_id: 1 << 63,
                bytes: 16 * 1024,
            },
            NetIpcMessage::WtIncomingStreamCredit {
                session_id: 3,
                bidirectional: true,
                count: 2,
            },
            NetIpcMessage::WtStreamDataAck {
                session_id: 3,
                stream_id: 7,
                bytes: 64 * 1024,
            },
        ]
    }

    #[test]
    fn every_message_roundtrips_inline_and_over_shm() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let messages = all_messages(big);
        let (a, b) = UnixStream::pair().expect("socketpair");
        let expected = messages.clone();
        let writer = thread::spawn(move || {
            let mut tx = NetIpcConnection::from_stream(a);
            for msg in &messages {
                tx.send(msg).expect("send");
            }
            tx.stats()
        });
        let mut rx = NetIpcConnection::from_stream(b);
        for want in &expected {
            let got = rx.recv().expect("recv").expect("message");
            assert_eq!(&got, want);
        }
        let tx_stats = writer.join().expect("writer joined");
        // FetchStart(big), ResponseBody(big), WtStreamData(big) cross the SHM threshold.
        assert_eq!(tx_stats.shm_payloads_sent, 3);
        assert_eq!(rx.stats().shm_payloads_received, 3);
        assert_eq!(rx.stats().shm_bytes_received, 3 * 300_000);
        assert_eq!(rx.stats().frames_received, expected.len() as u64);
        drop(rx);
    }

    #[test]
    fn clean_eof_returns_none_and_malformed_frames_are_rejected() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        drop(a);
        let mut rx = NetIpcConnection::from_stream(b);
        assert!(rx.recv().expect("eof ok").is_none());

        // Oversized declared body length.
        let (a, b) = UnixStream::pair().expect("socketpair");
        let mut raw = Vec::new();
        raw.extend_from_slice(&((MAX_NET_IPC_FRAME_BYTES as u32) + 1).to_be_bytes());
        raw.extend_from_slice(&[kind::RESPONSE_END, 0]);
        (&a).write_all(&raw).unwrap();
        let mut rx = NetIpcConnection::from_stream(b);
        assert!(rx.recv().is_err());

        // Unknown kind, invalid UTF-8, trailing bytes, and SHM flag without fd.
        for (kind_byte, flags, body) in [
            (0x7fu8, 0u8, vec![0u8; 8]),
            (kind::FETCH_BLOCKED, 0, {
                let mut v = 1u64.to_be_bytes().to_vec();
                v.extend_from_slice(&2u32.to_be_bytes());
                v.extend_from_slice(&[0xff, 0xfe]);
                v
            }),
            (kind::RESPONSE_END, 0, {
                let mut v = 1u64.to_be_bytes().to_vec();
                v.push(0);
                v
            }),
            (kind::RESPONSE_BODY, FLAG_SHM_PAYLOAD, {
                let mut v = 1u64.to_be_bytes().to_vec();
                v.extend_from_slice(&4u64.to_be_bytes());
                v
            }),
        ] {
            let (a, b) = UnixStream::pair().expect("socketpair");
            let mut raw = (body.len() as u32).to_be_bytes().to_vec();
            raw.push(kind_byte);
            raw.push(flags);
            raw.extend_from_slice(&body);
            (&a).write_all(&raw).unwrap();
            let mut rx = NetIpcConnection::from_stream(b);
            assert!(rx.recv().is_err(), "kind 0x{kind_byte:02x} should be rejected");
        }
    }

    #[test]
    fn listener_is_0600_in_0700_dir_and_handshake_verifies_peer_uid() {
        let dir = std::env::temp_dir().join(format!("dnip-test-{}", uuid::Uuid::new_v4()));
        let path = dir.join("net.sock");
        let listener = bind_net_ipc_listener(&path).expect("bind listener");
        let sock_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);
        assert_eq!(dir_mode, 0o700);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            verify_peer_is_same_user(&stream).expect("same uid");
            let mut conn = NetIpcConnection::from_stream(stream);
            accept_handshake(&mut conn).expect("handshake");
            let msg = conn.recv().unwrap().unwrap();
            let NetIpcMessage::FetchStart(req) = msg else {
                panic!("expected FetchStart");
            };
            conn.send(&NetIpcMessage::ResponseHead(NetResponseHead {
                request_id: req.request_id,
                status: 204,
                version: NetHttpVersion::Http2,
                final_url: req.url.clone(),
                headers: Vec::new(),
            }))
            .unwrap();
            conn.send(&NetIpcMessage::ResponseEnd {
                request_id: req.request_id,
            })
            .unwrap();
        });

        let mut client = NetIpcConnection::connect(&path).expect("client connect");
        let result = client
            .fetch_blocking(sample_fetch(Vec::new()))
            .expect("fetch");
        match result {
            NetFetchResult::Response { head, body } => {
                assert_eq!(head.status, 204);
                assert_eq!(head.version, NetHttpVersion::Http2);
                assert!(body.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
        server.join().unwrap();

        // Rebinding replaces our own stale socket, but refuses to clobber a regular file.
        drop(bind_net_ipc_listener(&path).expect("rebind over stale socket"));
        let file_path = dir.join("not-a-socket");
        fs::write(&file_path, b"x").unwrap();
        assert!(bind_net_ipc_listener(&file_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_net_ipc_listener_refuses_loose_existing_parent_without_chmod() {
        let dir = std::env::temp_dir().join(format!("rb-net-ipc-loose-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let sock = dir.join("net.sock");
        let err = bind_net_ipc_listener(&sock).expect_err("must reject 0755 parent dir");
        assert!(
            err.to_string().contains("overly permissive"),
            "unexpected error: {err}"
        );
        // Verify we did NOT mutate the pre-existing directory's permissions!
        let mode = fs::symlink_metadata(&dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }
}
