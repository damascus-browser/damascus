//! Local `0600` Unix-domain socket Instrumentation Bus server and client
//! using newline-delimited JSON (`BusRequest` / `BusResponse` / `BusEvent`).

use crate::auth::{AuthError, BearerToken, DEFAULT_TOKEN_TTL_SECS, read_token_file, scope_for_method};
use crate::{AgentControlService, DispatchError};
use anyhow::{Context, Result};
use browser_core::TabId;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, oneshot};
use tracing::{debug, info, warn};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Default socket filename placed inside `<profile_dir>`.
pub const BUS_SOCKET_FILENAME: &str = "instrumentation.sock";

/// Hard upper bound (4 MiB) for a single NDJSON line over the Instrumentation Bus.
pub const MAX_NDJSON_LINE_BYTES: u64 = 4 * 1024 * 1024;

/// Resolves the Instrumentation Bus Unix socket path from explicit `--bus-socket`,
/// `<profile_dir>/instrumentation.sock`, or a private per-PID `$TMPDIR/rust-browser-<pid>/instrumentation.sock`.
#[must_use]
pub fn resolve_bus_socket_path(
    explicit: Option<&Path>,
    profile_dir: Option<&Path>,
) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(dir) = profile_dir {
        return dir.join(BUS_SOCKET_FILENAME);
    }
    std::env::temp_dir()
        .join(format!("rust-browser-{}", std::process::id()))
        .join(BUS_SOCKET_FILENAME)
}

/// Reads a single newline-delimited line capped at `MAX_NDJSON_LINE_BYTES` to prevent OOM DoS.
pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut String,
) -> Result<usize> {
    buf.clear();
    let n = reader.take(MAX_NDJSON_LINE_BYTES + 1).read_line(buf).await?;
    if n as u64 > MAX_NDJSON_LINE_BYTES && !buf.ends_with('\n') {
        anyhow::bail!("NDJSON frame exceeded maximum allowed size ({MAX_NDJSON_LINE_BYTES} bytes)");
    }
    Ok(n)
}

/// NDJSON request envelope sent over the `0600` Instrumentation Bus socket.
#[derive(Clone, Serialize, Deserialize)]
pub struct BusRequest {
    #[serde(deserialize_with = "deserialize_flexible_id")]
    pub id: String,
    pub token: String,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

fn deserialize_flexible_id<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    struct FlexibleIdVisitor;

    impl de::Visitor<'_> for FlexibleIdVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a string or integer request id")
        }

        fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_owned())
        }

        fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v)
        }

        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_string())
        }

        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_string())
        }

        fn visit_i128<E>(self, v: i128) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_string())
        }

        fn visit_u128<E>(self, v: u128) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(v.to_string())
        }
    }

    deserializer.deserialize_any(FlexibleIdVisitor)
}

impl fmt::Debug for BusRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusRequest")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .field("method", &self.method)
            .field("params", &self.params)
            .finish()
    }
}

/// Structured error payload inside [`BusResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusError {
    pub code: String,
    pub message: String,
}

/// NDJSON response envelope returned by the Instrumentation Bus server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BusResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BusError>,
}

impl BusResponse {
    #[must_use]
    pub fn ok(id: impl Into<String>, result: serde_json::Value) -> Self {
        Self {
            id: id.into(),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: impl Into<String>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: false,
            result: None,
            error: Some(BusError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

/// Live NDJSON event pushed to subscribed Instrumentation Bus clients.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BusEvent {
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_id: Option<TabId>,
    pub timestamp_ms: u64,
    pub data: serde_json::Value,
}

/// Handle to a running `0600` Unix-domain socket Instrumentation Bus server.
pub struct BusServerHandle {
    pub socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl BusServerHandle {
    /// Signals graceful shutdown and awaits server task completion.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for BusServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Starts the local Unix-domain socket Instrumentation Bus server with `0600` permissions.
#[cfg(unix)]
pub async fn start_bus_server(
    socket_path: PathBuf,
    service: Arc<AgentControlService>,
) -> Result<BusServerHandle> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        crate::auth::ensure_private_dir_0700(parent)
            .with_context(|| format!("create socket parent dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind UnixListener at {}", socket_path.display()))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("chmod 0600 on {}", socket_path.display()))?;

    info!(socket = %socket_path.display(), "Instrumentation Bus listening (0600)");

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let path_clone = socket_path.clone();

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    debug!(socket = %path_clone.display(), "Instrumentation Bus shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let svc = Arc::clone(&service);
                            tokio::spawn(async move {
                                if let Err(err) = handle_unix_connection(stream, svc).await {
                                    debug!(?err, "bus client connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(?err, "bus UnixListener accept failed");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(BusServerHandle {
        socket_path,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

#[cfg(unix)]
async fn handle_unix_connection(
    stream: UnixStream,
    service: Arc<AgentControlService>,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut event_rx: Option<broadcast::Receiver<BusEvent>> = None;

    loop {
        line.clear();
        tokio::select! {
            read_res = read_bounded_line(&mut reader, &mut line) => {
                let n = read_res?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<BusRequest>(trimmed) {
                    Ok(req) => {
                        let is_subscribe = req.method == "bus.subscribe";
                        let response = process_bus_request(&service, req).await;
                        if is_subscribe && response.ok && event_rx.is_none() {
                            event_rx = Some(service.subscribe_events());
                        }
                        response
                    }
                    Err(err) => BusResponse::err("", "invalid_json", format!("malformed request: {err}")),
                };
                let mut encoded = serde_json::to_string(&resp)?;
                encoded.push('\n');
                write_half.write_all(encoded.as_bytes()).await?;
                write_half.flush().await?;
            }
            ev_res = async {
                match event_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match ev_res {
                    Ok(ev) => {
                        let mut encoded = serde_json::to_string(&ev)?;
                        encoded.push('\n');
                        write_half.write_all(encoded.as_bytes()).await?;
                        write_half.flush().await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        debug!(skipped, "bus subscriber lagged behind live events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    Ok(())
}

/// Processes a single [`BusRequest`] against [`AgentControlService`] (used by both the
/// `0600` Unix socket server and in-process `browser-shell --ctl <json>`).
pub async fn process_bus_request(
    service: &AgentControlService,
    req: BusRequest,
) -> BusResponse {
    if req.method == "bus.renew_token" {
        let ttl = req
            .params
            .get("ttl_secs")
            .and_then(serde_json::Value::as_u64)
            .or(Some(DEFAULT_TOKEN_TTL_SECS));
        return match service.auth().renew_token(&req.token, ttl) {
            Ok(issued) => BusResponse::ok(
                req.id,
                serde_json::json!({
                    "token": issued.token.expose_secret(),
                    "claims": issued.claims,
                }),
            ),
            Err(err) => auth_error_response(req.id, err),
        };
    }

    let target_tab = extract_tab_id(&req.params);
    let required_scope = scope_for_method(&req.method);
    let claims = match service
        .auth()
        .verify(&req.token, required_scope, target_tab)
    {
        Ok(c) => c,
        Err(err) => return auth_error_response(req.id, err),
    };

    if req.method == "bus.subscribe" {
        return BusResponse::ok(req.id, serde_json::json!({ "subscribed": true }));
    }

    match service.dispatch(&claims, &req.method, req.params).await {
        Ok(val) => BusResponse::ok(req.id, val),
        Err(err) => dispatch_error_response(req.id, err),
    }
}

fn auth_error_response(id: String, err: AuthError) -> BusResponse {
    let code = match &err {
        AuthError::MissingToken => "missing_token",
        AuthError::InvalidToken => "invalid_token",
        AuthError::ExpiredToken => "expired_token",
        AuthError::InsufficientScope { .. } => "insufficient_scope",
        AuthError::TabScopeMismatch { .. } => "tab_scope_mismatch",
    };
    BusResponse::err(id, code, err.to_string())
}

fn dispatch_error_response(id: String, err: DispatchError) -> BusResponse {
    let code = match &err {
        DispatchError::Auth(_) => "unauthorized",
        DispatchError::Safety(_) => "safety_blocked",
        DispatchError::Paused => "agent_paused",
        DispatchError::InvalidParams(_) => "invalid_params",
        DispatchError::UnknownMethod(_) => "unknown_method",
        DispatchError::Bridge(_) => "bridge_error",
    };
    BusResponse::err(id, code, err.to_string())
}

fn extract_tab_id(params: &serde_json::Value) -> Option<TabId> {
    params
        .get("tab_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| serde_json::from_value::<TabId>(serde_json::Value::String(s.to_owned())).ok())
}

/// Client for sending NDJSON requests over the `0600` Unix-domain Instrumentation Bus socket.
#[derive(Clone)]
pub struct BusClient {
    socket_path: PathBuf,
    token: BearerToken,
}

impl fmt::Debug for BusClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusClient")
            .field("socket_path", &self.socket_path)
            .field("token", &self.token)
            .finish()
    }
}

impl BusClient {
    /// Creates a client using an explicit socket path and bearer token.
    #[must_use]
    pub fn new(socket_path: PathBuf, token: BearerToken) -> Self {
        Self { socket_path, token }
    }

    /// Creates a client loading the bearer token from `token_file`.
    pub fn from_token_file(socket_path: PathBuf, token_file: &Path) -> Result<Self> {
        let token = read_token_file(token_file)?;
        Ok(Self { socket_path, token })
    }

    /// Sends one NDJSON [`BusRequest`] and awaits its correlated [`BusResponse`].
    #[cfg(unix)]
    pub async fn call(
        &self,
        method: impl Into<String>,
        params: serde_json::Value,
    ) -> Result<BusResponse> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| format!("connect to Instrumentation Bus {}", self.socket_path.display()))?;
        let (read_half, mut write_half) = stream.into_split();
        let req_id = uuid::Uuid::new_v4().to_string();
        let req = BusRequest {
            id: req_id.clone(),
            token: self.token.expose_secret().to_owned(),
            method: method.into(),
            params,
        };
        let mut payload = serde_json::to_string(&req)?;
        payload.push('\n');
        write_half.write_all(payload.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            let n = read_bounded_line(&mut reader, &mut line).await?;
            anyhow::ensure!(n > 0, "Instrumentation Bus closed connection before reply");
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(resp) = serde_json::from_str::<BusResponse>(trimmed)
                && resp.id == req_id
            {
                return Ok(resp);
            }
        }
    }

    /// Issues a token renewal request (`bus.renew_token`) and updates this client's token.
    #[cfg(unix)]
    pub async fn renew(&mut self, ttl_secs: Option<u64>) -> Result<()> {
        let resp = self
            .call(
                "bus.renew_token",
                serde_json::json!({ "ttl_secs": ttl_secs }),
            )
            .await?;
        anyhow::ensure!(
            resp.ok,
            "token renewal failed: {}",
            resp.error.map_or_else(String::new, |e| e.message)
        );
        if let Some(new_tok) = resp
            .result
            .as_ref()
            .and_then(|v| v.get("token"))
            .and_then(serde_json::Value::as_str)
        {
            self.token = BearerToken::new(new_tok);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_request_deserializes_string_and_integer_ids() {
        let req_str: BusRequest = serde_json::from_str(
            r#"{"id":"req-42","token":"tok","method":"browser_status","params":{}}"#,
        )
        .expect("string id");
        assert_eq!(req_str.id, "req-42");

        let req_int: BusRequest = serde_json::from_str(
            r#"{"id":1,"token":"tok","method":"browser_status","params":{}}"#,
        )
        .expect("unsigned integer id");
        assert_eq!(req_int.id, "1");

        let req_neg: BusRequest = serde_json::from_str(
            r#"{"id":-7,"token":"tok","method":"browser_status"}"#,
        )
        .expect("signed integer id");
        assert_eq!(req_neg.id, "-7");

        assert!(
            serde_json::from_str::<BusRequest>(
                r#"{"id":true,"token":"tok","method":"browser_status"}"#
            )
            .is_err()
        );
    }
}
