//! Async HTTP/1.1 + `tokio-rustls` streaming Downloads Manager routed through
//! `PrivacyBrokerProxy` (`CONNECT` for HTTPS, proxy-GET for HTTP), persisted to SQLite.

use crate::engine_process::WakeTx;
use crate::storage::BrowserStore;
use anyhow::{Context, Result, bail};
use browser_core::{DownloadItem, DownloadState, TabId};
use http::StatusCode;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{info, warn};
use url::Url;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_HEADER_BYTES: usize = 4 * 1024;
const MAX_REDIRECTS: usize = 5;

trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

/// Returns the default user Downloads directory (`~/Downloads`, falling back to temp dir).
#[must_use]
pub fn default_downloads_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join("Downloads");
    }
    std::env::temp_dir().join("rust-browser-downloads")
}

struct CancelSignal {
    cancelled: AtomicBool,
    tx: tokio::sync::watch::Sender<bool>,
}

impl CancelSignal {
    fn new() -> (Arc<Self>, tokio::sync::watch::Receiver<bool>) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        (
            Arc::new(Self {
                cancelled: AtomicBool::new(false),
                tx,
            }),
            rx,
        )
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.tx.send(true);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

struct SharedDownloadsState {
    items: Vec<DownloadItem>,
    cancel_signals: HashMap<u64, Arc<CancelSignal>>,
    next_id: u64,
}

/// Manages concurrent file downloads routed through `PrivacyBrokerProxy`.
pub struct DownloadManager {
    downloads_dir: PathBuf,
    proxy_addr: Option<SocketAddr>,
    store: Arc<Mutex<BrowserStore>>,
    state: Arc<Mutex<SharedDownloadsState>>,
    wake_tx: Option<WakeTx>,
    tls_connector: TlsConnector,
    runtime: tokio::runtime::Runtime,
}

impl DownloadManager {
    /// Creates a new `DownloadManager` hydrated with persisted history from `store`.
    pub fn new(
        downloads_dir: PathBuf,
        proxy_addr: Option<SocketAddr>,
        store: Arc<Mutex<BrowserStore>>,
        wake_tx: Option<WakeTx>,
    ) -> Result<Self> {
        let (persisted, next_id) = {
            let guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut list = guard.list_downloads(100).unwrap_or_default();
            // Any download left InProgress/Queued from an unexpected crash becomes Failed.
            for item in &mut list {
                if matches!(item.state, DownloadState::Queued | DownloadState::InProgress) {
                    item.state = DownloadState::Failed;
                    item.error = Some("Interrupted by browser restart".to_owned());
                    let _ = guard.upsert_download(item);
                }
            }
            let nid = guard.next_download_id().unwrap_or(1);
            (list, nid)
        };

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(ring_provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure rustls TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();
        let tls_connector = TlsConnector::from(Arc::new(tls_cfg));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("browser-downloads")
            .enable_all()
            .build()
            .context("failed to start download Tokio runtime")?;

        Ok(Self {
            downloads_dir,
            proxy_addr,
            store,
            state: Arc::new(Mutex::new(SharedDownloadsState {
                items: persisted,
                cancel_signals: HashMap::new(),
                next_id,
            })),
            wake_tx,
            tls_connector,
            runtime,
        })
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn downloads_dir(&self) -> &Path {
        &self.downloads_dir
    }

    /// Returns a snapshot of all downloads (newest first).
    #[must_use]
    pub fn items(&self) -> Vec<DownloadItem> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .items
            .clone()
    }

    /// Returns the number of currently active (`Queued` or `InProgress`) downloads.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .items
            .iter()
            .filter(|i| matches!(i.state, DownloadState::Queued | DownloadState::InProgress))
            .count()
    }

    /// Starts streaming `url` to `downloads_dir` using the default configured proxy, returning the allocated download ID.
    #[allow(dead_code)]
    pub fn start_download(
        &self,
        tab_id: Option<TabId>,
        url: impl Into<String>,
        suggested_filename: Option<String>,
    ) -> u64 {
        self.start_download_with_proxy(tab_id, url, suggested_filename, None)
    }

    /// Starts streaming `url` to `downloads_dir` routed through `proxy_override` (falling back to
    /// `self.proxy_addr`; failing closed if neither is available), returning the allocated download ID.
    pub fn start_download_with_proxy(
        &self,
        tab_id: Option<TabId>,
        url: impl Into<String>,
        suggested_filename: Option<String>,
        proxy_override: Option<SocketAddr>,
    ) -> u64 {
        let url_str = url.into();
        let fallback_name = suggested_filename
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(sanitize_filename)
            .unwrap_or_else(|| filename_from_url(&url_str));

        let (cancel_signal, cancel_rx) = CancelSignal::new();
        let item = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = guard.next_id;
            guard.next_id = id.saturating_add(1);
            let item = DownloadItem {
                id,
                tab_id,
                url: url_str.clone(),
                filename: fallback_name.clone(),
                dest_path: self
                    .downloads_dir
                    .join(&fallback_name)
                    .to_string_lossy()
                    .into_owned(),
                mime_type: "application/octet-stream".to_owned(),
                received_bytes: 0,
                total_bytes: None,
                state: DownloadState::Queued,
                error: None,
            };
            guard.items.insert(0, item.clone());
            guard.cancel_signals.insert(id, Arc::clone(&cancel_signal));
            item
        };

        persist_item(&self.store, &item);
        if let Some(ref w) = self.wake_tx {
            w.notify();
        }

        let id = item.id;
        let downloads_dir = self.downloads_dir.clone();
        let proxy_addr = proxy_override.or(self.proxy_addr);
        let store = Arc::clone(&self.store);
        let state = Arc::clone(&self.state);
        let wake_tx = self.wake_tx.clone();
        let tls = self.tls_connector.clone();
        let cancel_for_task = Arc::clone(&cancel_signal);

        self.runtime.spawn(async move {
            let res = run_download_task(
                id,
                url_str,
                suggested_filename,
                downloads_dir,
                proxy_addr,
                tls,
                cancel_for_task,
                cancel_rx,
                Arc::clone(&state),
                Arc::clone(&store),
                wake_tx.clone(),
            )
            .await;

            if let Err(err) = res {
                let is_cancelled =
                    cancel_signal.is_cancelled() || err.to_string().contains("download cancelled");
                let final_state = if is_cancelled {
                    DownloadState::Cancelled
                } else {
                    DownloadState::Failed
                };
                update_item(&state, &store, wake_tx.as_ref(), id, |it| {
                    it.state = final_state;
                    if !is_cancelled {
                        it.error = Some(err.to_string());
                    }
                });
                warn!(download_id = id, ?err, "download ended with non-ok state");
            }

            state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cancel_signals
                .remove(&id);
        });

        id
    }

    /// Cancels an active download by ID.
    pub fn cancel_download(&self, id: u64) -> bool {
        let signal = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cancel_signals
            .get(&id)
            .cloned();
        if let Some(sig) = signal {
            sig.cancel();
            update_item(&self.state, &self.store, self.wake_tx.as_ref(), id, |it| {
                it.state = DownloadState::Cancelled;
            });
            true
        } else {
            false
        }
    }

    /// Opens a completed downloaded file with the OS default handler.
    pub fn open_download(&self, id: u64) -> Result<()> {
        let dest = self
            .items()
            .into_iter()
            .find(|i| i.id == id)
            .map(|i| PathBuf::from(i.dest_path))
            .context("download not found")?;
        if !dest.exists() {
            bail!("downloaded file '{}' no longer exists", dest.display());
        }
        #[cfg(target_os = "macos")]
        {
            Command::new("open").arg(&dest).spawn()?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            Command::new("xdg-open").arg(&dest).spawn()?;
        }
        Ok(())
    }

    /// Reveals a downloaded file in Finder (macOS) or file manager (Linux).
    pub fn reveal_in_finder(&self, id: u64) -> Result<()> {
        let dest = self
            .items()
            .into_iter()
            .find(|i| i.id == id)
            .map(|i| PathBuf::from(i.dest_path))
            .context("download not found")?;
        #[cfg(target_os = "macos")]
        {
            if dest.exists() {
                Command::new("open").args(["-R"]).arg(&dest).spawn()?;
            } else if let Some(parent) = dest.parent() {
                Command::new("open").arg(parent).spawn()?;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let target = dest.parent().unwrap_or(&self.downloads_dir);
            Command::new("xdg-open").arg(target).spawn()?;
        }
        Ok(())
    }

    /// Clears non-active (`Completed`, `Failed`, `Cancelled`) entries from memory.
    pub fn clear_finished(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .items
            .retain(|i| matches!(i.state, DownloadState::Queued | DownloadState::InProgress));
        if let Some(ref w) = self.wake_tx {
            w.notify();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_download_task(
    id: u64,
    initial_url: String,
    suggested_filename: Option<String>,
    downloads_dir: PathBuf,
    proxy_addr: Option<SocketAddr>,
    tls: TlsConnector,
    cancel_signal: Arc<CancelSignal>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    state: Arc<Mutex<SharedDownloadsState>>,
    store: Arc<Mutex<BrowserStore>>,
    wake_tx: Option<WakeTx>,
) -> Result<()> {
    fs::create_dir_all(&downloads_dir).with_context(|| {
        format!(
            "failed to create downloads directory '{}'",
            downloads_dir.display()
        )
    })?;

    let mut current_url = Url::parse(&initial_url)
        .with_context(|| format!("invalid download URL '{initial_url}'"))?;
    let mut redirects = 0usize;

    let (mut stream, resp_head, initial_body) = loop {
        if cancel_signal.is_cancelled() {
            bail!("download cancelled");
        }
        if !matches!(current_url.scheme(), "http" | "https") {
            bail!("unsupported download URL scheme '{}'", current_url.scheme());
        }

        let (mut stream, req_bytes) =
            open_http_stream(&current_url, proxy_addr, &tls, &cancel_signal, &mut cancel_rx)
                .await?;
        stream.write_all(&req_bytes).await?;
        stream.flush().await?;

        let (head, leftover) =
            read_http_response_head(&mut *stream, &cancel_signal, &mut cancel_rx).await?;
        let status = head.status;
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if redirects >= MAX_REDIRECTS {
                bail!("too many HTTP redirects ({MAX_REDIRECTS})");
            }
            let loc = head
                .header("location")
                .context("redirect response missing Location header")?;
            current_url = current_url
                .join(loc)
                .with_context(|| format!("invalid redirect location '{loc}'"))?;
            redirects += 1;
            continue;
        }

        if !status.is_success() {
            bail!(
                "HTTP {} {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or("Error")
            );
        }

        break (stream, head, leftover);
    };

    let resolved_name = resp_head
        .header("content-disposition")
        .and_then(parse_content_disposition_filename)
        .map(|s| sanitize_filename(&s))
        .or_else(|| {
            suggested_filename
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(sanitize_filename)
        })
        .unwrap_or_else(|| filename_from_url(current_url.as_str()));

    let dest_path = allocate_unique_path(&downloads_dir, &resolved_name);
    let final_filename = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&resolved_name)
        .to_owned();
    let part_path = dest_path.with_file_name(format!("{final_filename}.part.{id}"));

    let mime_type = resp_head
        .header("content-type")
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "application/octet-stream".to_owned());

    let is_chunked = resp_head
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let total_bytes = if is_chunked {
        None
    } else {
        resp_head
            .header("content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
    };

    update_item(&state, &store, wake_tx.as_ref(), id, |it| {
        it.url = current_url.to_string();
        it.filename = final_filename.clone();
        it.dest_path = dest_path.to_string_lossy().into_owned();
        it.mime_type = mime_type.clone();
        it.total_bytes = total_bytes;
        it.state = DownloadState::InProgress;
    });

    let mut file = File::create(&part_path)
        .with_context(|| format!("failed to create part file '{}'", part_path.display()))?;

    let mut received: u64 = 0;
    let mut last_notify = Instant::now();
    let mut last_persisted_bytes: u64 = 0;

    let stream_res: Result<()> = if is_chunked {
        stream_chunked_body(
            &mut *stream,
            initial_body,
            &mut file,
            &cancel_signal,
            &mut cancel_rx,
            &mut received,
            |bytes| {
                if bytes > 0
                    && (last_persisted_bytes == 0
                        || bytes.saturating_sub(last_persisted_bytes) >= 64 * 1024
                        || last_notify.elapsed() >= Duration::from_millis(100))
                {
                    last_persisted_bytes = bytes;
                    last_notify = Instant::now();
                    update_item(&state, &store, wake_tx.as_ref(), id, |it| {
                        it.received_bytes = bytes;
                    });
                }
            },
        )
        .await
    } else {
        stream_fixed_or_eof_body(
            &mut *stream,
            initial_body,
            total_bytes,
            &mut file,
            &cancel_signal,
            &mut cancel_rx,
            &mut received,
            |bytes| {
                if bytes > 0
                    && (last_persisted_bytes == 0
                        || bytes.saturating_sub(last_persisted_bytes) >= 64 * 1024
                        || last_notify.elapsed() >= Duration::from_millis(100))
                {
                    last_persisted_bytes = bytes;
                    last_notify = Instant::now();
                    update_item(&state, &store, wake_tx.as_ref(), id, |it| {
                        it.received_bytes = bytes;
                    });
                }
            },
        )
        .await
    };

    drop(file);
    if let Err(err) = stream_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }
    if cancel_signal.is_cancelled() {
        let _ = fs::remove_file(&part_path);
        bail!("download cancelled");
    }

    fs::rename(&part_path, &dest_path).with_context(|| {
        let _ = fs::remove_file(&part_path);
        format!(
            "failed to finalize download '{}' -> '{}'",
            part_path.display(),
            dest_path.display()
        )
    })?;

    update_item(&state, &store, wake_tx.as_ref(), id, |it| {
        it.received_bytes = received;
        it.total_bytes = Some(it.total_bytes.unwrap_or(received).max(received));
        it.state = DownloadState::Completed;
        it.error = None;
    });
    info!(download_id = id, path = %dest_path.display(), bytes = received, "download completed");
    Ok(())
}

/// Converts a URL `host_str()` (stripping `[...]` brackets on IPv6 literals) into a `rustls` [`ServerName`].
fn tls_server_name(host: &str) -> Result<ServerName<'static>> {
    let stripped = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(stripped.to_owned())
        .map_err(|_| anyhow::anyhow!("invalid TLS server name '{host}'"))
}

async fn connect_proxy_with_cancel(
    proxy: SocketAddr,
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<TcpStream> {
    if cancel_signal.is_cancelled() || *cancel_rx.borrow() {
        bail!("download cancelled");
    }
    let connect_fut = TcpStream::connect(proxy);
    tokio::pin!(connect_fut);
    loop {
        tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if cancel_signal.is_cancelled() || *cancel_rx.borrow() || res.is_err() {
                    bail!("download cancelled");
                }
            }
            res = &mut connect_fut => {
                return res.with_context(|| format!("failed to connect to PrivacyBrokerProxy {proxy}"));
            }
        }
    }
}

async fn read_with_cancel<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    buf: &mut [u8],
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<usize> {
    if cancel_signal.is_cancelled() || *cancel_rx.borrow() {
        bail!("download cancelled");
    }
    loop {
        tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if cancel_signal.is_cancelled() || *cancel_rx.borrow() || res.is_err() {
                    bail!("download cancelled");
                }
            }
            res = stream.read(buf) => {
                return Ok(res?);
            }
        }
    }
}

async fn open_http_stream(
    url: &Url,
    proxy_addr: Option<SocketAddr>,
    tls: &TlsConnector,
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(Box<dyn AsyncByteStream>, Vec<u8>)> {
    let proxy = proxy_addr.context(
        "download refused: PrivacyBrokerProxy is unavailable (fail-closed; unproxied downloads are disabled)",
    )?;
    let host = url
        .host_str()
        .context("download URL has no host")?
        .to_owned();
    let is_https = url.scheme() == "https";
    let port = url
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{}", url.path(), q),
        None => url.path().to_owned(),
    };

    if is_https {
        let mut tcp = connect_proxy_with_cancel(proxy, cancel_signal, cancel_rx).await?;
        let connect_req =
            format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        tcp.write_all(connect_req.as_bytes()).await?;
        tcp.flush().await?;
        let (connect_head, _) =
            read_http_response_head(&mut tcp, cancel_signal, cancel_rx).await?;
        if !connect_head.status.is_success() {
            let reason = connect_head
                .header("x-privacy-block-rule")
                .map(|r| format!(" (blocked by rule: {r})"))
                .unwrap_or_default();
            bail!(
                "PrivacyBrokerProxy CONNECT rejected with {}{reason}",
                connect_head.status.as_u16()
            );
        }
        let server_name = tls_server_name(&host)?;
        if cancel_signal.is_cancelled() || *cancel_rx.borrow() {
            bail!("download cancelled");
        }
        let tls_fut = tls.connect(server_name, tcp);
        tokio::pin!(tls_fut);
        let tls_stream = loop {
            tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if cancel_signal.is_cancelled() || *cancel_rx.borrow() || res.is_err() {
                        bail!("download cancelled");
                    }
                }
                res = &mut tls_fut => {
                    break res.with_context(|| format!("TLS handshake failed for '{host}'"))?;
                }
            }
        };
        let req = format!(
            "GET {path_and_query} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: Mozilla/5.0\r\n\
             Accept: */*\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\r\n"
        );
        Ok((Box::new(tls_stream), req.into_bytes()))
    } else {
        let tcp = connect_proxy_with_cancel(proxy, cancel_signal, cancel_rx).await?;
        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: Mozilla/5.0\r\n\
             Accept: */*\r\n\
             Accept-Encoding: identity\r\n\
             Connection: close\r\n\r\n",
            url.as_str()
        );
        Ok((Box::new(tcp), req.into_bytes()))
    }
}

struct HttpResponseHead {
    status: StatusCode,
    headers: Vec<(String, String)>,
}

impl HttpResponseHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_response_head<R: AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(HttpResponseHead, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP response headers exceeded {MAX_HEADER_BYTES} bytes");
        }
        let n = read_with_cancel(stream, &mut tmp, cancel_signal, cancel_rx).await?;
        if n == 0 {
            bail!("unexpected EOF while reading HTTP response headers");
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();
    let head_text = String::from_utf8_lossy(head_bytes);
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next().context("missing HTTP version")?;
    let code_str = parts.next().context("missing HTTP status code")?;
    let code: u16 = code_str.parse().context("invalid HTTP status code")?;
    let status = StatusCode::from_u16(code).context("unknown HTTP status code")?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }

    Ok((HttpResponseHead { status, headers }, leftover))
}

#[allow(clippy::too_many_arguments)]
async fn stream_fixed_or_eof_body<R, F>(
    stream: &mut R,
    initial_body: Vec<u8>,
    content_length: Option<u64>,
    file: &mut File,
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
    received: &mut u64,
    mut on_progress: F,
) -> Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    F: FnMut(u64),
{
    if content_length == Some(0) {
        file.flush()?;
        return Ok(());
    }

    if !initial_body.is_empty() {
        if cancel_signal.is_cancelled() {
            bail!("download cancelled");
        }
        let to_write = match content_length {
            Some(len) => (initial_body.len() as u64).min(len) as usize,
            None => initial_body.len(),
        };
        file.write_all(&initial_body[..to_write])?;
        *received += to_write as u64;
        on_progress(*received);
        if content_length.is_some_and(|len| *received >= len) {
            file.flush()?;
            return Ok(());
        }
    }

    let mut buf = [0u8; 32 * 1024];
    loop {
        if cancel_signal.is_cancelled() {
            bail!("download cancelled");
        }
        let n = read_with_cancel(stream, &mut buf, cancel_signal, cancel_rx).await?;
        if n == 0 {
            if let Some(expected) = content_length
                && *received < expected
            {
                bail!(
                    "unexpected EOF: received {} of {} bytes",
                    *received,
                    expected
                );
            }
            break;
        }
        let to_write = match content_length {
            Some(len) => ((len.saturating_sub(*received)) as usize).min(n),
            None => n,
        };
        if to_write > 0 {
            file.write_all(&buf[..to_write])?;
            *received += to_write as u64;
            on_progress(*received);
        }
        if content_length.is_some_and(|len| *received >= len) {
            break;
        }
    }
    file.flush()?;
    Ok(())
}

async fn stream_chunked_body<R, F>(
    stream: &mut R,
    initial_body: Vec<u8>,
    file: &mut File,
    cancel_signal: &CancelSignal,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
    received: &mut u64,
    mut on_progress: F,
) -> Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    F: FnMut(u64),
{
    let mut pending = initial_body;
    let mut tmp = [0u8; 32 * 1024];

    loop {
        if cancel_signal.is_cancelled() {
            bail!("download cancelled");
        }

        // Read chunk-size line (`<hex>[;ext]\r\n`), capped at 4 KiB to prevent unbounded buffering.
        let line_end = loop {
            let search_len = pending.len().min(MAX_CHUNK_HEADER_BYTES);
            if let Some(pos) = pending[..search_len].windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if pending.len() >= MAX_CHUNK_HEADER_BYTES {
                bail!("HTTP chunk size line exceeded {MAX_CHUNK_HEADER_BYTES} bytes");
            }
            let n = read_with_cancel(stream, &mut tmp, cancel_signal, cancel_rx).await?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP chunk header");
            }
            pending.extend_from_slice(&tmp[..n]);
        };
        let size_line = String::from_utf8_lossy(&pending[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk length '{size_hex}'"))?;
        pending.drain(..line_end + 2);

        if chunk_len == 0 {
            break;
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if cancel_signal.is_cancelled() {
                bail!("download cancelled");
            }
            if pending.is_empty() {
                let n = read_with_cancel(stream, &mut tmp, cancel_signal, cancel_rx).await?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunk payload");
                }
                pending.extend_from_slice(&tmp[..n]);
            }
            let take = remaining.min(pending.len());
            file.write_all(&pending[..take])?;
            pending.drain(..take);
            remaining -= take;
            *received += take as u64;
            on_progress(*received);
        }

        // Consume trailing `\r\n` after chunk payload.
        while pending.len() < 2 {
            let n = read_with_cancel(stream, &mut tmp, cancel_signal, cancel_rx).await?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP chunk terminator");
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        if &pending[..2] != b"\r\n" {
            bail!("missing CRLF after HTTP chunk");
        }
        pending.drain(..2);
    }

    file.flush()?;
    Ok(())
}

fn update_item<F>(
    state: &Arc<Mutex<SharedDownloadsState>>,
    store: &Arc<Mutex<BrowserStore>>,
    wake_tx: Option<&WakeTx>,
    id: u64,
    f: F,
) where
    F: FnOnce(&mut DownloadItem),
{
    let snapshot = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(item) = guard.items.iter_mut().find(|i| i.id == id) {
            f(item);
            Some(item.clone())
        } else {
            None
        }
    };
    if let Some(item) = snapshot {
        persist_item(store, &item);
    }
    if let Some(w) = wake_tx {
        w.notify();
    }
}

fn persist_item(store: &Arc<Mutex<BrowserStore>>, item: &DownloadItem) {
    let guard = store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(err) = guard.upsert_download(item) {
        warn!(download_id = item.id, ?err, "failed to persist download row");
    }
}

/// Extracts filename from `Content-Disposition` (`filename*=UTF-8''...` prioritized over
/// `filename="..."`, matched case-insensitively).
#[must_use]
pub fn parse_content_disposition_filename(header: &str) -> Option<String> {
    let mut ext_filename: Option<String> = None;
    let mut plain_filename: Option<String> = None;

    for part in header.split(';').map(str::trim) {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("filename*") {
            let decoded = if let Some((_charset, rest)) = val.split_once('\'') {
                if let Some((_lang, actual)) = rest.split_once('\'') {
                    actual
                } else {
                    val
                }
            } else {
                val
            };
            if !decoded.is_empty() && ext_filename.is_none() {
                ext_filename = Some(decoded.to_owned());
            }
        } else if key.eq_ignore_ascii_case("filename")
            && !val.is_empty()
            && plain_filename.is_none()
        {
            plain_filename = Some(val.to_owned());
        }
    }

    ext_filename.or(plain_filename)
}

/// Derives a safe fallback filename from a URL path.
#[must_use]
pub fn filename_from_url(raw_url: &str) -> String {
    if let Ok(parsed) = Url::parse(raw_url)
        && let Some(seg) = parsed
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.trim().is_empty())
    {
        return sanitize_filename(seg);
    }
    "download.bin".to_owned()
}

/// Sanitizes a filename so path traversal and invalid OS characters cannot escape `downloads_dir`.
#[must_use]
pub fn sanitize_filename(raw: &str) -> String {
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() || raw_trimmed == "." || raw_trimmed == ".." {
        return "download.bin".to_owned();
    }
    let cleaned: String = raw_trimmed
        .replace("..", "_")
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' => '_',
            _ if c.is_control() => '_',
            _ => c,
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.').trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "download.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Allocates a collision-free destination path inside `dir` (`name.ext`, `name (1).ext`, ...).
#[must_use]
pub fn allocate_unique_path(dir: &Path, filename: &str) -> PathBuf {
    let clean = sanitize_filename(filename);
    let candidate = dir.join(&clean);
    if !candidate.exists() {
        return candidate;
    }

    let path = Path::new(&clean);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    let ext = path.extension().and_then(|s| s.to_str());

    for n in 1..10_000 {
        let next_name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({n}).{e}"),
            _ => format!("{stem} ({n})"),
        };
        let next_path = dir.join(next_name);
        if !next_path.exists() {
            return next_path;
        }
    }
    dir.join(format!("{clean}.{}", uuid::Uuid::new_v4()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use privacy_broker::{DnsUncloaker, MockDnsLookup, PrivacyBroker, PrivacyBrokerProxy};
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::RwLock;
    use uuid::Uuid;

    #[test]
    fn sanitize_and_unique_filename_prevent_traversal_and_overwrite() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "____etc_passwd");
        assert_eq!(sanitize_filename(".."), "download.bin");
        assert_eq!(
            parse_content_disposition_filename("attachment; filename=\"installer.dmg\""),
            Some("installer.dmg".to_owned())
        );

        let dir = std::env::temp_dir().join(format!("rust-browser-dl-uniq-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let first = allocate_unique_path(&dir, "report.pdf");
        fs::write(&first, b"one").unwrap();
        let second = allocate_unique_path(&dir, "report.pdf");
        assert_eq!(
            second.file_name().unwrap().to_str().unwrap(),
            "report (1).pdf"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streams_downloads_through_privacy_broker_proxy_including_chunked_and_blocking() {
        // Start local HTTP server serving both fixed-length and chunked files.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test http");
        let server_addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let _server = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains("/bundle.zip") {
                            let payload = b"PK\x03\x04test-zip-bytes-0123456789";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/zip\r\n\
                                 Content-Disposition: attachment; filename=\"bundle.zip\"\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = sock.write_all(resp.as_bytes());
                            let _ = sock.write_all(payload);
                        } else if req.contains("/chunked.bin") {
                            let resp = "HTTP/1.1 200 OK\r\n\
                                        Content-Type: application/octet-stream\r\n\
                                        Transfer-Encoding: chunked\r\n\
                                        Connection: close\r\n\r\n\
                                        5\r\nhello\r\n\
                                        6\r\n world\r\n\
                                        0\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // Start PrivacyBrokerProxy on a background Tokio thread with offline mock DNS.
        let mut raw_broker = PrivacyBroker::with_default_bundled_lists();
        raw_broker.set_dns_uncloaker(DnsUncloaker::with_mock(MockDnsLookup::new()));
        let broker = Arc::new(RwLock::new(raw_broker));
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (stop_proxy_tx, stop_proxy_rx) = tokio::sync::oneshot::channel::<()>();
        let _proxy_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (addr, inner_stop) = PrivacyBrokerProxy::start_with_shutdown(broker)
                    .await
                    .unwrap();
                let _ = addr_tx.send(addr);
                let _ = stop_proxy_rx.await;
                let _ = inner_stop.send(());
            });
        });
        let proxy_addr = addr_rx.recv().unwrap();

        let dl_dir = std::env::temp_dir().join(format!("rust-browser-dl-test-{}", Uuid::new_v4()));
        let store = Arc::new(Mutex::new(BrowserStore::open_in_memory().unwrap()));
        let mgr = DownloadManager::new(dl_dir.clone(), Some(proxy_addr), Arc::clone(&store), None)
            .expect("DownloadManager::new");

        let id1 = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/bundle.zip", server_addr.port()),
            None,
        );
        let id2 = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/chunked.bin", server_addr.port()),
            Some("streamed.txt".to_owned()),
        );
        // Blocked ad/tracker domain should fail via PrivacyBrokerProxy.
        let id3 = mgr.start_download(
            None,
            "http://ads.example.test/malware.exe",
            Some("malware.exe".to_owned()),
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let items = mgr.items();
            let done1 = items.iter().any(|i| i.id == id1 && i.state == DownloadState::Completed);
            let done2 = items.iter().any(|i| i.id == id2 && i.state == DownloadState::Completed);
            let fail3 = items.iter().any(|i| i.id == id3 && i.state == DownloadState::Failed);
            if done1 && done2 && fail3 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for downloads: {items:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let items = mgr.items();
        let i1 = items.iter().find(|i| i.id == id1).unwrap();
        assert_eq!(fs::read(&i1.dest_path).unwrap(), b"PK\x03\x04test-zip-bytes-0123456789");
        assert_eq!(i1.mime_type, "application/zip");

        let i2 = items.iter().find(|i| i.id == id2).unwrap();
        assert_eq!(fs::read(&i2.dest_path).unwrap(), b"hello world");

        // Verify persisted into SQLite `downloads` table.
        let persisted = store.lock().unwrap().list_downloads(10).unwrap();
        assert_eq!(persisted.len(), 3);

        stop.store(true, Ordering::Release);
        let _ = stop_proxy_tx.send(());
        let _ = fs::remove_dir_all(&dl_dir);
    }

    fn start_test_proxy() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let mut raw_broker = PrivacyBroker::with_default_bundled_lists();
        raw_broker.set_dns_uncloaker(DnsUncloaker::with_mock(MockDnsLookup::new()));
        let broker = Arc::new(RwLock::new(raw_broker));
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (stop_proxy_tx, stop_proxy_rx) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (addr, inner_stop) = PrivacyBrokerProxy::start_with_shutdown(broker)
                    .await
                    .unwrap();
                let _ = addr_tx.send(addr);
                let _ = stop_proxy_rx.await;
                let _ = inner_stop.send(());
            });
        });
        (addr_rx.recv().unwrap(), stop_proxy_tx)
    }

    #[test]
    fn fails_closed_when_proxy_is_none() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind unused http");
        let server_addr = listener.local_addr().unwrap();
        let dl_dir = std::env::temp_dir().join(format!("rust-browser-dl-noproxy-{}", Uuid::new_v4()));
        let store = Arc::new(Mutex::new(BrowserStore::open_in_memory().unwrap()));
        let mgr = DownloadManager::new(dl_dir.clone(), None, store, None).unwrap();

        let id = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/secret.bin", server_addr.port()),
            Some("secret.bin".to_owned()),
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let items = mgr.items();
            if let Some(it) = items.iter().find(|i| i.id == id && i.state == DownloadState::Failed) {
                assert!(
                    it.error
                        .as_deref()
                        .is_some_and(|e| e.contains("PrivacyBrokerProxy")),
                    "expected fail-closed proxy error, got {:?}",
                    it.error
                );
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for fail-closed download");
            std::thread::sleep(Duration::from_millis(10));
        }

        let _ = fs::remove_dir_all(&dl_dir);
    }

    #[test]
    fn truncated_fixed_length_eof_fails_and_cd_precedence_and_stalled_cancel() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test http");
        let server_addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let _server = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let stop_inner = Arc::clone(&stop_flag);
                        std::thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let mut buf = [0u8; 4096];
                            let n = sock.read(&mut buf).unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            if req.contains("/truncated") {
                                let resp = "HTTP/1.1 200 OK\r\n\
                                            Content-Length: 100\r\n\
                                            Connection: close\r\n\r\n\
                                            partial10!";
                                let _ = sock.write_all(resp.as_bytes());
                            } else if req.contains("/cd-override") {
                                let body = b"CD-WINNER";
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\n\
                                     Content-Disposition: attachment; FILENAME=\"fallback.bin\"; FileName*=UTF-8'en'release.dmg\r\n\
                                     Content-Length: {}\r\n\
                                     Connection: close\r\n\r\n",
                                    body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes());
                                let _ = sock.write_all(body);
                            } else if req.contains("/bad-chunk-hdr") {
                                let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
                                resp.extend(vec![b'A'; 5000]);
                                let _ = sock.write_all(&resp);
                            } else if req.contains("/stalled") {
                                let resp = "HTTP/1.1 200 OK\r\n\
                                            Content-Length: 10000\r\n\
                                            Connection: close\r\n\r\n\
                                            first-byte";
                                let _ = sock.write_all(resp.as_bytes());
                                let _ = sock.flush();
                                while !stop_inner.load(Ordering::Acquire) {
                                    std::thread::sleep(Duration::from_millis(25));
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let (proxy_addr, stop_proxy_tx) = start_test_proxy();
        let dl_dir = std::env::temp_dir().join(format!("rust-browser-dl-edge-{}", Uuid::new_v4()));
        let store = Arc::new(Mutex::new(BrowserStore::open_in_memory().unwrap()));
        let mgr = DownloadManager::new(dl_dir.clone(), Some(proxy_addr), store, None).unwrap();

        let id_trunc = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/truncated", server_addr.port()),
            Some("truncated.bin".to_owned()),
        );
        let id_cd = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/cd-override?download=1", server_addr.port()),
            Some("download".to_owned()),
        );
        let id_chunk_hdr = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/bad-chunk-hdr", server_addr.port()),
            Some("bad.bin".to_owned()),
        );
        let id_stall = mgr.start_download(
            None,
            format!("http://127.0.0.1:{}/stalled", server_addr.port()),
            Some("stalled.bin".to_owned()),
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let items = mgr.items();
            let trunc_done = items.iter().any(|i| i.id == id_trunc && i.state == DownloadState::Failed);
            let cd_done = items.iter().any(|i| i.id == id_cd && i.state == DownloadState::Completed);
            let chunk_done = items.iter().any(|i| i.id == id_chunk_hdr && i.state == DownloadState::Failed);
            let stall_started = items
                .iter()
                .any(|i| i.id == id_stall && i.state == DownloadState::InProgress && i.received_bytes > 0);
            if trunc_done && cd_done && chunk_done && stall_started {
                break;
            }
            assert!(Instant::now() < deadline, "timed out: {items:?}");
            std::thread::sleep(Duration::from_millis(15));
        }

        // Cancel stalled download and verify it aborts immediately without hanging on read().
        assert!(mgr.cancel_download(id_stall));
        let cancel_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let items = mgr.items();
            let cancelled = items.iter().any(|i| i.id == id_stall && i.state == DownloadState::Cancelled);
            if cancelled {
                break;
            }
            assert!(Instant::now() < cancel_deadline, "cancel did not abort stalled download");
            std::thread::sleep(Duration::from_millis(15));
        }

        let items = mgr.items();
        let cd_item = items.iter().find(|i| i.id == id_cd).unwrap();
        assert_eq!(cd_item.filename, "release.dmg");
        assert_eq!(fs::read(&cd_item.dest_path).unwrap(), b"CD-WINNER");
        assert!(!dl_dir.join("truncated.bin").exists());

        stop.store(true, Ordering::Release);
        let _ = stop_proxy_tx.send(());
        let _ = fs::remove_dir_all(&dl_dir);
    }

    #[test]
    fn content_disposition_case_insensitive_and_ipv6_tls_host_stripping() {
        assert_eq!(
            parse_content_disposition_filename("ATTACHMENT; FILENAME=\"Report.PDF\""),
            Some("Report.PDF".to_owned())
        );
        assert_eq!(
            parse_content_disposition_filename(
                "attachment; filename=\"fallback.zip\"; FILENAME*=utf-8''Preferred.tar.gz"
            ),
            Some("Preferred.tar.gz".to_owned())
        );
        assert_eq!(
            parse_content_disposition_filename("attachment; FileName*=UTF-8'en'guide.txt"),
            Some("guide.txt".to_owned())
        );

        let v6 = tls_server_name("[::1]").expect("strip IPv6 brackets for ::1");
        assert!(matches!(v6, ServerName::IpAddress(_)));
        let v6_full = tls_server_name("[2001:db8::1]").expect("strip IPv6 brackets");
        assert!(matches!(v6_full, ServerName::IpAddress(_)));
        let dns = tls_server_name("example.com").expect("DNS ServerName");
        assert!(matches!(dns, ServerName::DnsName(_)));
    }
}
