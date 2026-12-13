//! W3C WebDriver BiDi WebSocket server (`127.0.0.1:<port>`) over `tokio-tungstenite`.
//!
//! Implements core BiDi modules (`session.*`, `browsingContext.*`, `script.*`, `input.*`,
//! `network.addIntercept`, `storage.*`, `log.entryAdded`) atop [`AgentControlService`].

use crate::auth::{AuthError, DEFAULT_TOKEN_TTL_SECS, all_scopes, now_epoch_ms};
use crate::bus::BusEvent;
use crate::{AgentControlService, DispatchError};
use anyhow::{Context, Result};
use browser_core::{
    CapabilityScope, CapabilityTokenClaims, InterceptAction, NetworkInterceptRule, TabId,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, broadcast, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tracing::{debug, info, warn};
use url::Url;
use uuid::Uuid;

/// Configuration for [`start_bidi_server`].
#[derive(Clone, Debug)]
pub struct BiDiServerConfig {
    pub bind_addr: SocketAddr,
    /// When `true`, WebSocket upgrades must supply a valid bearer token via
    /// `?token=<token>` or `Authorization: Bearer <token>`.
    pub require_auth_token: bool,
}

impl Default for BiDiServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            require_auth_token: true,
        }
    }
}

/// Handle to a running WebDriver BiDi WebSocket server.
pub struct BiDiServerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl BiDiServerHandle {
    /// Returns the `ws://127.0.0.1:<port>/session` endpoint URL.
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("ws://{}/session", self.local_addr)
    }

    /// Gracefully shuts down the BiDi WebSocket listener.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for BiDiServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Debug, Deserialize)]
struct BiDiCommand {
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct BiDiSuccess {
    id: Value,
    #[serde(rename = "type")]
    kind: &'static str,
    result: Value,
}

#[derive(Debug, Serialize)]
struct BiDiErrorReply {
    id: Value,
    #[serde(rename = "type")]
    kind: &'static str,
    error: String,
    message: String,
}

struct BiDiSessionState {
    conn_id: Uuid,
    session_id: Option<String>,
    subscribed_events: HashSet<String>,
}

impl Default for BiDiSessionState {
    fn default() -> Self {
        Self {
            conn_id: Uuid::new_v4(),
            session_id: None,
            subscribed_events: HashSet::new(),
        }
    }
}

type SharedBiDiIntercepts = Arc<RwLock<HashMap<Uuid, HashMap<Uuid, Vec<NetworkInterceptRule>>>>>;

/// Starts the WebDriver BiDi WebSocket server bound to `config.bind_addr`.
pub async fn start_bidi_server(
    config: BiDiServerConfig,
    service: Arc<AgentControlService>,
) -> Result<BiDiServerHandle> {
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("bind WebDriver BiDi listener on {}", config.bind_addr))?;
    let local_addr = listener.local_addr()?;
    info!(%local_addr, "WebDriver BiDi WebSocket server listening");

    let shared_intercepts: SharedBiDiIntercepts = Arc::new(RwLock::new(HashMap::new()));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    debug!(%local_addr, "WebDriver BiDi server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer)) => {
                            let svc = Arc::clone(&service);
                            let req_auth = config.require_auth_token;
                            let intercepts = Arc::clone(&shared_intercepts);
                            tokio::spawn(async move {
                                if let Err(err) = handle_bidi_connection(stream, svc, req_auth, intercepts).await {
                                    debug!(?err, %peer, "BiDi connection ended");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(?err, "BiDi TcpListener accept error");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(BiDiServerHandle {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        join_handle: Some(join_handle),
    })
}

async fn handle_bidi_connection(
    stream: TcpStream,
    service: Arc<AgentControlService>,
    require_auth: bool,
    shared_intercepts: SharedBiDiIntercepts,
) -> Result<()> {
    let extracted_token = Arc::new(std::sync::Mutex::new(None::<String>));
    let token_slot = Arc::clone(&extracted_token);
    let auth_ref = Arc::clone(service.auth());

    let ws_stream = tokio_tungstenite::accept_hdr_async(stream, move |req: &Request, resp: Response| {
        // CSWSH defense: reject any WebSocket upgrade carrying a non-empty `Origin` header
        // (web browsers always attach `Origin` on cross-site WebSocket handshakes; local
        // WebDriver/CLI clients omit it).
        if let Some(origin) = req.headers().get(http::header::ORIGIN)
            && !origin.as_bytes().is_empty()
        {
            let mut err = ErrorResponse::new(Some(
                "cross-origin WebSocket upgrades are forbidden (CSWSH defense)".to_owned(),
            ));
            *err.status_mut() = http::StatusCode::FORBIDDEN;
            return Err(err);
        }

        let candidate = extract_upgrade_token(req);
        if require_auth {
            let Some(tok) = candidate.as_deref() else {
                let mut err = ErrorResponse::new(Some("missing bearer token".to_owned()));
                *err.status_mut() = http::StatusCode::UNAUTHORIZED;
                return Err(err);
            };
            if auth_ref.authenticate(tok).is_err() {
                let mut err = ErrorResponse::new(Some("invalid or expired bearer token".to_owned()));
                *err.status_mut() = http::StatusCode::UNAUTHORIZED;
                return Err(err);
            }
        }
        *token_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = candidate;
        Ok(resp)
    })
    .await
    .context("BiDi WebSocket handshake failed")?;

    let token_opt = extracted_token
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();

    let raw_token = match token_opt {
        Some(tok) => {
            if service.auth().authenticate(&tok).is_err() {
                anyhow::bail!("invalid or expired BiDi bearer token");
            }
            tok
        }
        None if !require_auth => {
            // Never auto-mint high-privilege AdminSink or TrustedCredentialFill on
            // unauthenticated sockets even when auth is explicitly opted out.
            let unauth_scopes: Vec<CapabilityScope> = all_scopes()
                .into_iter()
                .filter(|s| {
                    !matches!(
                        s,
                        CapabilityScope::AdminSink | CapabilityScope::TrustedCredentialFill
                    )
                })
                .collect();
            let issued = service.auth().issue_token(
                "webdriver-bidi",
                unauth_scopes,
                None,
                Some(DEFAULT_TOKEN_TTL_SECS),
            );
            issued.token.expose_secret().to_owned()
        }
        None => anyhow::bail!("missing BiDi session token"),
    };

    let session = Arc::new(RwLock::new(BiDiSessionState::default()));
    let conn_id = session.read().await.conn_id;
    let (mut ws_write, mut ws_read) = ws_stream.split();
    let mut event_rx = service.subscribe_events();

    let loop_result: Result<()> = async {
        loop {
            tokio::select! {
                msg_res = ws_read.next() => {
                    let Some(msg_res) = msg_res else { break; };
                    let msg = msg_res?;
                    match msg {
                        Message::Text(text) => {
                            let reply = process_bidi_text(
                                &text,
                                &service,
                                &raw_token,
                                &session,
                                &shared_intercepts,
                            )
                            .await;
                            ws_write.send(Message::text(reply)).await?;
                        }
                        Message::Ping(payload) => {
                            ws_write.send(Message::Pong(payload)).await?;
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                ev_res = event_rx.recv() => {
                    match ev_res {
                        Ok(ev) => {
                            if let Some(bidi_ev) = map_bus_event_to_bidi(&ev, &session).await {
                                let text = serde_json::to_string(&bidi_ev)?;
                                ws_write.send(Message::text(text)).await?;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            debug!(skipped, "BiDi event subscriber lagged");
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    // Clean up any intercepts registered by this BiDi session upon disconnect.
    let had_intercepts = {
        let mut reg = shared_intercepts.write().await;
        reg.remove(&conn_id).is_some_and(|m| !m.is_empty())
    };
    if had_intercepts {
        let merged = collect_merged_intercepts(&shared_intercepts).await;
        let _ = service.bridge().set_network_intercepts(merged).await;
    }

    loop_result
}

fn extract_upgrade_token(req: &Request) -> Option<String> {
    if let Some(auth_val) = req.headers().get(http::header::AUTHORIZATION)
        && let Ok(s) = auth_val.to_str()
        && let Some(bearer) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer "))
    {
        let trimmed = bearer.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    let raw_uri = req.uri().to_string();
    let full = if raw_uri.starts_with("http://") || raw_uri.starts_with("ws://") {
        raw_uri
    } else {
        format!("http://127.0.0.1{raw_uri}")
    };
    Url::parse(&full).ok().and_then(|u| {
        u.query_pairs()
            .find(|(k, _)| k == "token")
            .map(|(_, v)| v.into_owned())
    })
}

async fn process_bidi_text(
    raw: &str,
    service: &AgentControlService,
    raw_token: &str,
    session: &RwLock<BiDiSessionState>,
    shared_intercepts: &SharedBiDiIntercepts,
) -> String {
    let cmd: BiDiCommand = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(err) => {
            return serde_json::to_string(&BiDiErrorReply {
                id: Value::Null,
                kind: "error",
                error: "invalid argument".to_owned(),
                message: format!("malformed BiDi command: {err}"),
            })
            .unwrap_or_else(|_| "{}".to_owned());
        }
    };

    let id = cmd.id.clone();
    let claims = match service.auth().authenticate(raw_token) {
        Ok(c) if !c.is_expired(now_epoch_ms()) => c,
        Ok(_) => {
            let (error, message) = map_dispatch_error(DispatchError::Auth(AuthError::ExpiredToken));
            return serde_json::to_string(&BiDiErrorReply {
                id,
                kind: "error",
                error,
                message,
            })
            .unwrap_or_else(|_| "{}".to_owned());
        }
        Err(err) => {
            let (error, message) = map_dispatch_error(DispatchError::Auth(err));
            return serde_json::to_string(&BiDiErrorReply {
                id,
                kind: "error",
                error,
                message,
            })
            .unwrap_or_else(|_| "{}".to_owned());
        }
    };

    match execute_bidi_command(cmd, service, &claims, session, shared_intercepts).await {
        Ok(result) => serde_json::to_string(&BiDiSuccess {
            id,
            kind: "success",
            result,
        })
        .unwrap_or_else(|_| "{}".to_owned()),
        Err((error, message)) => serde_json::to_string(&BiDiErrorReply {
            id,
            kind: "error",
            error,
            message,
        })
        .unwrap_or_else(|_| "{}".to_owned()),
    }
}

async fn execute_bidi_command(
    cmd: BiDiCommand,
    service: &AgentControlService,
    claims: &CapabilityTokenClaims,
    session: &RwLock<BiDiSessionState>,
    shared_intercepts: &SharedBiDiIntercepts,
) -> std::result::Result<Value, (String, String)> {
    let params = cmd.params;
    match cmd.method.as_str() {
        "session.status" => Ok(json!({
            "ready": true,
            "message": "rust-browser WebDriver BiDi ready"
        })),
        "session.new" => {
            let sid = Uuid::new_v4().to_string();
            session.write().await.session_id = Some(sid.clone());
            Ok(json!({
                "sessionId": sid,
                "capabilities": {
                    "browserName": "rust-browser",
                    "browserVersion": env!("CARGO_PKG_VERSION"),
                    "platformName": std::env::consts::OS,
                    "webSocketUrl": true
                }
            }))
        }
        "session.end" => {
            let conn_id = {
                let mut s = session.write().await;
                s.session_id = None;
                s.subscribed_events.clear();
                s.conn_id
            };
            let had_intercepts = {
                let mut reg = shared_intercepts.write().await;
                reg.remove(&conn_id).is_some_and(|m| !m.is_empty())
            };
            if had_intercepts {
                let merged = collect_merged_intercepts(shared_intercepts).await;
                let _ = call_service(
                    service,
                    claims,
                    "set_network_intercepts",
                    json!({ "rules": merged }),
                )
                .await?;
            }
            Ok(json!({}))
        }
        "session.subscribe" => {
            let events = params
                .get("events")
                .and_then(Value::as_array)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'events' array".to_owned()))?;
            let mut s = session.write().await;
            for ev in events {
                if let Some(name) = ev.as_str() {
                    s.subscribed_events.insert(name.to_owned());
                }
            }
            Ok(json!({}))
        }
        "session.unsubscribe" => {
            let events = params
                .get("events")
                .and_then(Value::as_array)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'events' array".to_owned()))?;
            let mut s = session.write().await;
            for ev in events {
                if let Some(name) = ev.as_str() {
                    s.subscribed_events.retain(|existing| {
                        existing != name
                            && !existing
                                .strip_prefix(name)
                                .is_some_and(|rest| rest.starts_with('.'))
                    });
                }
            }
            Ok(json!({}))
        }
        "browsingContext.getTree" => {
            let status = call_service(service, claims, "browser_status", json!({})).await?;
            let tabs = status
                .get("tabs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let filter_root = params.get("root").and_then(Value::as_str);
            let contexts: Vec<Value> = tabs
                .into_iter()
                .filter_map(|t| {
                    let id = t.get("id")?.as_str()?.to_owned();
                    if let Some(root) = filter_root
                        && id != root
                    {
                        return None;
                    }
                    let url = t
                        .get("nav")
                        .and_then(|n| n.get("url"))
                        .and_then(Value::as_str)
                        .unwrap_or("about:blank");
                    Some(json!({
                        "context": id,
                        "url": url,
                        "children": [],
                        "parent": Value::Null,
                        "userContext": t.get("container_id").cloned().unwrap_or(json!("default"))
                    }))
                })
                .collect();
            Ok(json!({ "contexts": contexts }))
        }
        "browsingContext.create" => {
            let background = params
                .get("background")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ephemeral = params
                .get("userContext")
                .and_then(Value::as_str)
                .is_some_and(|c| c == "ephemeral" || c.starts_with("ephemeral-"));
            let res = call_service(
                service,
                claims,
                "tab_manage",
                json!({
                    "op": "create",
                    "background": background,
                    "ephemeral": ephemeral
                }),
            )
            .await?;
            let context = res
                .get("tab_id")
                .or_else(|| res.get("id"))
                .cloned()
                .unwrap_or(Value::Null);
            Ok(json!({ "context": context }))
        }
        "browsingContext.close" => {
            let context = require_context_str(&params)?;
            call_service(
                service,
                claims,
                "tab_manage",
                json!({ "op": "close", "tab_id": context }),
            )
            .await?;
            Ok(json!({}))
        }
        "browsingContext.navigate" => {
            let context = require_context_str(&params)?;
            let url = params
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'url'".to_owned()))?;
            let nav_res = call_service(
                service,
                claims,
                "navigate",
                json!({ "tab_id": context, "op": "go", "url": url }),
            )
            .await?;
            if params.get("wait").and_then(Value::as_str) == Some("complete") {
                let _ = call_service(
                    service,
                    claims,
                    "wait_settled",
                    json!({ "tab_id": context }),
                )
                .await?;
            }
            Ok(json!({
                "navigation": Uuid::new_v4().to_string(),
                "url": nav_res.get("url").and_then(Value::as_str).unwrap_or(url)
            }))
        }
        "browsingContext.reload" => {
            let context = require_context_str(&params)?;
            let nav_res = call_service(
                service,
                claims,
                "navigate",
                json!({ "tab_id": context, "op": "reload" }),
            )
            .await?;
            Ok(json!({
                "navigation": Uuid::new_v4().to_string(),
                "url": nav_res.get("url").cloned().unwrap_or(json!("about:blank"))
            }))
        }
        "browsingContext.traverseHistory" => {
            let context = require_context_str(&params)?;
            let delta = params.get("delta").and_then(Value::as_i64).unwrap_or(0);
            let op = if delta < 0 { "back" } else { "forward" };
            let steps = delta.unsigned_abs().min(64);
            for _ in 0..steps {
                let _ = call_service(
                    service,
                    claims,
                    "navigate",
                    json!({ "tab_id": context, "op": op }),
                )
                .await?;
            }
            Ok(json!({}))
        }
        "browsingContext.captureScreenshot" => {
            let context = require_context_str(&params)?;
            let shot = call_service(
                service,
                claims,
                "screenshot",
                json!({ "tab_id": context, "set_of_mark": false }),
            )
            .await?;
            Ok(json!({
                "data": shot.get("png_base64").and_then(Value::as_str).unwrap_or("")
            }))
        }
        "script.evaluate" => {
            let tab_id = extract_target_context(&params)?;
            let expr = params
                .get("expression")
                .and_then(Value::as_str)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'expression'".to_owned()))?;
            let await_promise = params
                .get("awaitPromise")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let val = call_service(
                service,
                claims,
                "eval_js",
                json!({
                    "tab_id": tab_id,
                    "script": expr,
                    "await_promise": await_promise
                }),
            )
            .await?;
            Ok(json!({
                "type": "success",
                "realm": "default",
                "result": to_bidi_remote_value(&val)
            }))
        }
        "script.callFunction" => {
            let tab_id = extract_target_context(&params)?;
            let decl = params
                .get("functionDeclaration")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (
                        "invalid argument".to_owned(),
                        "missing 'functionDeclaration'".to_owned(),
                    )
                })?;
            let await_promise = params
                .get("awaitPromise")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let args: Vec<Value> = params
                .get("arguments")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|a| a.get("value").cloned().unwrap_or(Value::Null))
                        .collect()
                })
                .unwrap_or_default();
            let args_json = serde_json::to_string(&args).unwrap_or_else(|_| "[]".to_owned());
            let script = format!("({decl}).apply(null, {args_json})");
            let val = call_service(
                service,
                claims,
                "eval_js",
                json!({
                    "tab_id": tab_id,
                    "script": script,
                    "await_promise": await_promise
                }),
            )
            .await?;
            Ok(json!({
                "type": "success",
                "realm": "default",
                "result": to_bidi_remote_value(&val)
            }))
        }
        "input.performActions" => {
            let context = require_context_str(&params)?;
            let actions = params
                .get("actions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for source in actions {
                let kind = source.get("type").and_then(Value::as_str).unwrap_or("");
                let items = source
                    .get("actions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut cur_x = 0.0f32;
                let mut cur_y = 0.0f32;
                for item in items {
                    let sub_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                    match (kind, sub_type) {
                        ("pointer", "pointerMove") => {
                            cur_x = item.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32;
                            cur_y = item.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32;
                            let _ = call_service(
                                service,
                                claims,
                                "act",
                                json!({ "tab_id": context, "action": "Hover", "x": cur_x, "y": cur_y }),
                            )
                            .await?;
                        }
                        ("pointer", "pointerDown") => {
                            let _ = call_service(
                                service,
                                claims,
                                "act",
                                json!({ "tab_id": context, "action": "Click", "x": cur_x, "y": cur_y }),
                            )
                            .await?;
                        }
                        ("key", "keyDown") => {
                            if let Some(val) = item.get("value").and_then(Value::as_str) {
                                let _ = call_service(
                                    service,
                                    claims,
                                    "act",
                                    json!({
                                        "tab_id": context,
                                        "action": { "Press": { "key": val, "modifiers": {} } }
                                    }),
                                )
                                .await?;
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(json!({}))
        }
        "input.releaseActions" => Ok(json!({})),
        "network.addIntercept" => {
            let phases = params
                .get("phases")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let _ = phases;
            let action = match params.get("action").and_then(Value::as_str) {
                Some("fail") => InterceptAction::Fail,
                Some("allow") => InterceptAction::Allow,
                _ => InterceptAction::Block,
            };
            let url_patterns = params
                .get("urlPatterns")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut patterns: Vec<String> = url_patterns
                .iter()
                .filter_map(|p| {
                    p.get("pattern")
                        .and_then(Value::as_str)
                        .or_else(|| p.as_str())
                        .map(str::to_owned)
                })
                .collect();
            if patterns.is_empty() {
                patterns.push("*".to_owned());
            }
            let intercept_id = Uuid::new_v4();
            let rules_for_id: Vec<NetworkInterceptRule> = patterns
                .into_iter()
                .map(|url_pattern| NetworkInterceptRule {
                    intercept_id,
                    url_pattern,
                    action,
                })
                .collect();
            let conn_id = session.read().await.conn_id;
            {
                let mut reg = shared_intercepts.write().await;
                reg.entry(conn_id).or_default().insert(intercept_id, rules_for_id);
            }
            let merged = collect_merged_intercepts(shared_intercepts).await;
            if let Err(err) = call_service(
                service,
                claims,
                "set_network_intercepts",
                json!({ "rules": merged }),
            )
            .await
            {
                let mut reg = shared_intercepts.write().await;
                if let Some(map) = reg.get_mut(&conn_id) {
                    map.remove(&intercept_id);
                }
                return Err(err);
            }
            Ok(json!({ "intercept": intercept_id.to_string() }))
        }
        "network.removeIntercept" => {
            let id_str = params
                .get("intercept")
                .and_then(Value::as_str)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'intercept'".to_owned()))?;
            let uuid = Uuid::parse_str(id_str)
                .map_err(|_| ("no such intercept".to_owned(), format!("invalid intercept {id_str}")))?;
            let conn_id = session.read().await.conn_id;
            let removed = {
                let mut reg = shared_intercepts.write().await;
                reg.get_mut(&conn_id).and_then(|map| map.remove(&uuid))
            };
            let Some(prev_rules) = removed else {
                return Err((
                    "no such intercept".to_owned(),
                    format!("intercept {uuid} not found in session"),
                ));
            };
            let merged = collect_merged_intercepts(shared_intercepts).await;
            if let Err(err) = call_service(
                service,
                claims,
                "set_network_intercepts",
                json!({ "rules": merged }),
            )
            .await
            {
                let mut reg = shared_intercepts.write().await;
                reg.entry(conn_id).or_default().insert(uuid, prev_rules);
                return Err(err);
            }
            Ok(json!({}))
        }
        "storage.getCookies" => {
            let tab_id = params
                .get("partition")
                .and_then(|p| p.get("context"))
                .and_then(Value::as_str);
            let storage = call_service(
                service,
                claims,
                "inspect_storage",
                match tab_id {
                    Some(tid) => json!({ "tab_id": tid }),
                    None => json!({}),
                },
            )
            .await?;
            let filter_name = params
                .get("filter")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str);
            let cookies: Vec<Value> = storage
                .get("cookies")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|c| {
                    filter_name.is_none_or(|n| c.get("name").and_then(Value::as_str) == Some(n))
                })
                .map(|c| {
                    json!({
                        "name": c.get("name").cloned().unwrap_or(json!("")),
                        "value": { "type": "string", "value": c.get("value").cloned().unwrap_or(json!("")) },
                        "domain": c.get("domain").cloned().unwrap_or(json!("")),
                        "path": c.get("path").cloned().unwrap_or(json!("/")),
                        "httpOnly": c.get("http_only").cloned().unwrap_or(json!(false)),
                        "secure": c.get("secure").cloned().unwrap_or(json!(false)),
                        "sameSite": c.get("same_site").cloned().unwrap_or(Value::Null),
                        "expiry": c.get("expires_epoch_secs").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect();
            Ok(json!({
                "cookies": cookies,
                "partitionKey": {}
            }))
        }
        "storage.setCookie" => {
            let cookie = params
                .get("cookie")
                .ok_or_else(|| ("invalid argument".to_owned(), "missing 'cookie'".to_owned()))?;
            let name = cookie
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| ("invalid argument".to_owned(), "missing cookie 'name'".to_owned()))?;
            let val_obj = cookie.get("value");
            let value = val_obj
                .and_then(|v| v.get("value").and_then(Value::as_str))
                .or_else(|| val_obj.and_then(Value::as_str))
                .unwrap_or("");
            let domain = cookie
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("localhost");
            let path = cookie.get("path").and_then(Value::as_str).unwrap_or("/");
            let secure = cookie
                .get("secure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let http_only = cookie
                .get("httpOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let same_site = cookie.get("sameSite").and_then(Value::as_str);
            let expiry = cookie.get("expiry").and_then(Value::as_i64);
            let scheme = if secure { "https" } else { "http" };
            let url = format!("{scheme}://{}{path}", domain.trim_start_matches('.'));
            let tab_id = params
                .get("partition")
                .and_then(|p| p.get("context"))
                .and_then(Value::as_str);
            let mut body = json!({
                "url": url,
                "cookie": {
                    "name": name,
                    "value": value,
                    "domain": domain,
                    "path": path,
                    "http_only": http_only,
                    "secure": secure,
                    "same_site": same_site,
                    "expires_epoch_secs": expiry
                }
            });
            if let Some(tid) = tab_id {
                body.as_object_mut()
                    .expect("json object")
                    .insert("tab_id".to_owned(), json!(tid));
            }
            call_service(service, claims, "set_cookie", body).await?;
            Ok(json!({ "partitionKey": {} }))
        }
        "storage.deleteCookies" => {
            let name = params
                .get("filter")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str);
            let domain = params
                .get("filter")
                .and_then(|f| f.get("domain"))
                .and_then(Value::as_str);
            let url = domain.map(|d| format!("https://{}/", d.trim_start_matches('.')));
            let tab_id = params
                .get("partition")
                .and_then(|p| p.get("context"))
                .and_then(Value::as_str);
            let mut body = json!({ "url": url, "name": name });
            if let Some(tid) = tab_id {
                body.as_object_mut()
                    .expect("json object")
                    .insert("tab_id".to_owned(), json!(tid));
            }
            call_service(service, claims, "delete_cookies", body).await?;
            Ok(json!({ "partitionKey": {} }))
        }
        other => Err((
            "unknown command".to_owned(),
            format!("unsupported BiDi method '{other}'"),
        )),
    }
}

async fn call_service(
    service: &AgentControlService,
    claims: &CapabilityTokenClaims,
    method: &str,
    params: Value,
) -> std::result::Result<Value, (String, String)> {
    service
        .dispatch(claims, method, params)
        .await
        .map_err(map_dispatch_error)
}

fn map_dispatch_error(err: DispatchError) -> (String, String) {
    let code = match &err {
        DispatchError::Auth(AuthError::InsufficientScope { .. }) => "unable to execute command",
        DispatchError::Auth(_) => "invalid session id",
        DispatchError::Safety(_) => "invalid argument",
        DispatchError::Paused => "unable to execute command",
        DispatchError::InvalidParams(_) => "invalid argument",
        DispatchError::UnknownMethod(_) => "unknown command",
        DispatchError::Bridge(_) => "unknown error",
    };
    (code.to_owned(), err.to_string())
}

fn require_context_str(params: &Value) -> std::result::Result<&str, (String, String)> {
    params
        .get("context")
        .and_then(Value::as_str)
        .ok_or_else(|| ("invalid argument".to_owned(), "missing 'context'".to_owned()))
}

fn extract_target_context(params: &Value) -> std::result::Result<TabId, (String, String)> {
    let ctx_str = params
        .get("target")
        .and_then(|t| t.get("context"))
        .and_then(Value::as_str)
        .or_else(|| params.get("context").and_then(Value::as_str))
        .ok_or_else(|| ("invalid argument".to_owned(), "missing 'target.context'".to_owned()))?;
    serde_json::from_value::<TabId>(Value::String(ctx_str.to_owned()))
        .map_err(|_| ("no such frame".to_owned(), format!("invalid context '{ctx_str}'")))
}

async fn collect_merged_intercepts(
    shared_intercepts: &SharedBiDiIntercepts,
) -> Vec<NetworkInterceptRule> {
    let reg = shared_intercepts.read().await;
    reg.values()
        .flat_map(|per_session| per_session.values())
        .flat_map(|rules| rules.iter().cloned())
        .collect()
}

fn to_bidi_remote_value(val: &Value) -> Value {
    match val {
        Value::Null => json!({ "type": "null" }),
        Value::Bool(b) => json!({ "type": "boolean", "value": b }),
        Value::Number(n) => json!({ "type": "number", "value": n }),
        Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                return match parsed {
                    Value::String(inner) => json!({ "type": "string", "value": inner }),
                    other => to_bidi_remote_value(&other),
                };
            }
            json!({ "type": "string", "value": s })
        }
        Value::Array(items) => json!({
            "type": "array",
            "value": items.iter().map(to_bidi_remote_value).collect::<Vec<_>>()
        }),
        Value::Object(map) => json!({
            "type": "object",
            "value": map.iter().map(|(k, v)| json!([k, to_bidi_remote_value(v)])).collect::<Vec<_>>()
        }),
    }
}

async fn map_bus_event_to_bidi(
    ev: &BusEvent,
    session: &RwLock<BiDiSessionState>,
) -> Option<Value> {
    let bidi_method = match ev.event.as_str() {
        "console.logged" | "log.entryAdded" => "log.entryAdded",
        "network.beforeRequestSent" => "network.beforeRequestSent",
        "network.observed" | "network.responseCompleted" => "network.responseCompleted",
        _ => return None,
    };
    let subscribed = {
        let s = session.read().await;
        s.subscribed_events.iter().any(|pat| {
            pat == bidi_method
                || bidi_method
                    .strip_prefix(pat.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    };
    if !subscribed {
        return None;
    }

    let params = match bidi_method {
        "log.entryAdded" => {
            let level = ev
                .data
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("info");
            let text = ev
                .data
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("");
            let is_exc = ev
                .data
                .get("is_exception")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            json!({
                "type": if is_exc { "javascript" } else { "console" },
                "level": level,
                "method": level,
                "source": {
                    "realm": "default",
                    "context": ev.tab_id
                },
                "text": text,
                "timestamp": ev.timestamp_ms
            })
        }
        "network.beforeRequestSent" | "network.responseCompleted" => {
            json!({
                "context": ev.tab_id,
                "timestamp": ev.timestamp_ms,
                "request": {
                    "request": ev.data.get("id").map(|v| v.to_string()).unwrap_or_default(),
                    "url": ev.data.get("url").cloned().unwrap_or(json!("")),
                    "method": ev.data.get("method").cloned().unwrap_or(json!("GET")),
                },
                "response": {
                    "status": ev.data.get("status").cloned().unwrap_or(Value::Null),
                    "mimeType": ev.data.get("mime_type").cloned().unwrap_or(Value::Null),
                }
            })
        }
        _ => return None,
    };

    Some(json!({
        "type": "event",
        "method": bidi_method,
        "params": params
    }))
}
