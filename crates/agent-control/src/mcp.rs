//! Native Model Context Protocol (MCP) JSON-RPC 2.0 server supporting both
//! `McpMode::Standard` (16 curated tools) and `McpMode::Compact` (3 Pi meta-tools).
//!
//! Stdio invariant: [`init_stdio_tracing`] directs all `tracing` logs strictly to
//! `std::io::stderr()` so `stdout` carries 100% pure newline-delimited JSON-RPC 2.0 frames.

use crate::auth::{AuthError, scope_for_method};
use crate::bus::{BusClient, read_bounded_line};
use crate::{AgentControlService, DispatchError};
use anyhow::Result;
use async_trait::async_trait;
use browser_core::CapabilityTokenClaims;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tracing::debug;

/// MCP tool surface mode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpMode {
    /// Full 16 curated browser control, DOM/AX, telemetry, and safety tools.
    #[default]
    Standard,
    /// Ultra-compact 3 meta-tools (`browser_cmd`, `browser_inspect`, `browser_wait`).
    Compact,
}

impl FromStr for McpMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" | "std" | "full" => Ok(Self::Standard),
            "compact" | "pi" | "minimal" => Ok(Self::Compact),
            other => anyhow::bail!("unknown MCP mode '{other}' (expected 'standard' or 'compact')"),
        }
    }
}

/// Initializes `tracing_subscriber` strictly to `stderr` for `--mcp-stdio` / `rust-browser-mcp`.
pub fn init_stdio_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

/// Backend target for executing MCP tool calls (in-process [`AgentControlService`] or
/// out-of-process [`BusClient`] over the `0600` Unix socket).
#[async_trait]
pub trait McpDispatcher: Send + Sync {
    async fn call_method(&self, method: &str, params: Value) -> Result<Value, String>;
}

/// In-process dispatcher bound to a pre-authenticated [`CapabilityTokenClaims`].
pub struct InProcessMcpDispatcher {
    pub service: Arc<AgentControlService>,
    pub claims: CapabilityTokenClaims,
}

#[async_trait]
impl McpDispatcher for InProcessMcpDispatcher {
    async fn call_method(&self, method: &str, params: Value) -> Result<Value, String> {
        let required = scope_for_method(method);
        if !self.claims.has_scope(required) {
            return Err(AuthError::InsufficientScope { required }.to_string());
        }
        self.service
            .dispatch(&self.claims, method, params)
            .await
            .map_err(|e: DispatchError| e.to_string())
    }
}

#[cfg(unix)]
#[async_trait]
impl McpDispatcher for BusClient {
    async fn call_method(&self, method: &str, params: Value) -> Result<Value, String> {
        let resp = self
            .call(method, params)
            .await
            .map_err(|e| format!("bus error: {e}"))?;
        if resp.ok {
            Ok(resp.result.unwrap_or(Value::Null))
        } else {
            let err = resp
                .error
                .map_or_else(|| "unknown error".to_owned(), |e| format!("{}: {}", e.code, e.message));
            Err(err)
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// Definition of an MCP tool exposed by `tools/list`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Returns the tool catalog for the requested [`McpMode`].
#[must_use]
pub fn tools_for_mode(mode: McpMode) -> Vec<McpToolSpec> {
    match mode {
        McpMode::Standard => standard_tools(),
        McpMode::Compact => compact_tools(),
    }
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP server loop over `reader` and `writer`.
pub async fn serve_mcp_streams<R, W, D>(
    mut reader: R,
    mut writer: W,
    mode: McpMode,
    dispatcher: Arc<D>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    D: McpDispatcher + ?Sized,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = read_bounded_line(&mut reader, &mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_mcp_line(trimmed, mode, dispatcher.as_ref()).await {
            let mut out = serde_json::to_string(&reply)?;
            out.push('\n');
            writer.write_all(out.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 MCP request line, returning `None` for notifications.
pub async fn handle_mcp_line<D: McpDispatcher + ?Sized>(
    raw_line: &str,
    mode: McpMode,
    dispatcher: &D,
) -> Option<Value> {
    let req: JsonRpcRequest = match serde_json::from_str(raw_line) {
        Ok(r) => r,
        Err(err) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {err}") }
            }));
        }
    };

    let _ = req.jsonrpc.as_deref();
    let Some(id) = req.id else {
        debug!(method = %req.method, "received MCP notification");
        return None;
    };

    let resp = match req.method.as_str() {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "rust-browser-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                    "mode": mode,
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => {
            let tools = tools_for_mode(mode);
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": tools }
            })
        }
        "tools/call" => handle_tools_call(id, req.params, mode, dispatcher).await,
        "resources/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resources": [
                    {
                        "uri": "browser://status",
                        "name": "Browser Status",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "browser://console",
                        "name": "Console Ring Buffer",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "browser://network",
                        "name": "Network Ring Buffer",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "browser://privacy",
                        "name": "Privacy Filter Events",
                        "mimeType": "application/json"
                    }
                ]
            }
        }),
        "resources/read" => handle_resources_read(id, req.params, dispatcher).await,
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        }),
    };

    Some(resp)
}

async fn handle_tools_call<D: McpDispatcher + ?Sized>(
    id: Value,
    params: Value,
    mode: McpMode,
    dispatcher: &D,
) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "missing tool 'name'" }
        });
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mapped: Result<(&str, Value), String> = match mode {
        McpMode::Standard => {
            if !is_standard_tool(name) {
                Err(format!("unknown standard tool '{name}'"))
            } else {
                Ok((name, arguments))
            }
        }
        McpMode::Compact => map_compact_tool(name, arguments),
    };

    match mapped {
        Ok((method, bus_params)) => match dispatcher.call_method(method, bus_params).await {
            Ok(val) => {
                let mut content = Vec::new();
                if method == "screenshot"
                    && let Some(png_b64) = val.get("png_base64").and_then(Value::as_str)
                    && !png_b64.is_empty()
                {
                    content.push(json!({
                        "type": "image",
                        "data": png_b64,
                        "mimeType": "image/png"
                    }));
                }
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                content.push(json!({ "type": "text", "text": text }));
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": content,
                        "isError": false
                    }
                })
            }
            Err(err_msg) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": err_msg }],
                    "isError": true
                }
            }),
        },
        Err(err_msg) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": err_msg }
        }),
    }
}

async fn handle_resources_read<D: McpDispatcher + ?Sized>(
    id: Value,
    params: Value,
    dispatcher: &D,
) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "missing resource 'uri'" }
        });
    };

    let (method, call_params) = match uri {
        "browser://status" => ("browser_status", json!({})),
        "browser://console" => ("inspect_console", json!({ "limit": 200 })),
        "browser://network" => ("inspect_network", json!({ "limit": 200 })),
        "browser://privacy" => ("inspect_privacy", json!({ "limit": 200 })),
        _ => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": format!("unknown resource '{uri}'") }
            });
        }
    };

    match dispatcher.call_method(method, call_params).await {
        Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned())
                }]
            }
        }),
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": err }
        }),
    }
}

fn map_compact_tool(name: &str, arguments: Value) -> Result<(&'static str, Value), String> {
    match name {
        "browser_cmd" => {
            let op = arguments
                .get("op")
                .and_then(Value::as_str)
                .ok_or_else(|| "browser_cmd requires 'op'".to_owned())?;
            let mut merged = arguments
                .get("args")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Some(tab_id) = arguments.get("tab_id")
                && let Some(obj) = merged.as_object_mut()
            {
                obj.entry("tab_id").or_insert_with(|| tab_id.clone());
            }
            let method = match op {
                "tab_manage" | "manage_tab" => "tab_manage",
                "container_privacy" | "manage_privacy" => "container_privacy",
                "navigate" => "navigate",
                "act" => "act",
                "eval_js" => "eval_js",
                "set_cookie" => "set_cookie",
                "delete_cookies" => "delete_cookies",
                "set_network_intercepts" => "set_network_intercepts",
                "trusted_credential_fill" => "trusted_credential_fill",
                "agent_session" => "agent_session",
                "sink_policy" => "sink_policy",
                other => return Err(format!("unsupported browser_cmd op '{other}'")),
            };
            Ok((method, merged))
        }
        "browser_inspect" => {
            let kind = arguments
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(|| "browser_inspect requires 'kind'".to_owned())?;
            let mut merged = arguments
                .get("args")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Some(tab_id) = arguments.get("tab_id")
                && let Some(obj) = merged.as_object_mut()
            {
                obj.entry("tab_id").or_insert_with(|| tab_id.clone());
            }
            let method = match kind {
                "status" | "browser_status" => "browser_status",
                "snapshot" => "snapshot",
                "screenshot" => "screenshot",
                "console" | "inspect_console" => "inspect_console",
                "network" | "inspect_network" => "inspect_network",
                "storage" | "inspect_storage" => "inspect_storage",
                "privacy" | "inspect_privacy" => "inspect_privacy",
                other => return Err(format!("unsupported browser_inspect kind '{other}'")),
            };
            Ok((method, merged))
        }
        "browser_wait" => Ok(("wait_settled", arguments)),
        other => Err(format!("unknown compact tool '{other}'")),
    }
}

fn is_standard_tool(name: &str) -> bool {
    matches!(
        name,
        "browser_status"
            | "tab_manage"
            | "container_privacy"
            | "navigate"
            | "snapshot"
            | "act"
            | "wait_settled"
            | "screenshot"
            | "eval_js"
            | "inspect_console"
            | "inspect_network"
            | "inspect_storage"
            | "inspect_privacy"
            | "trusted_credential_fill"
            | "agent_session"
            | "sink_policy"
    )
}

fn compact_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "browser_cmd",
            description: "Execute browser action (navigate, act, eval_js, tab_manage, agent_session, trusted_credential_fill, container_privacy, sink_policy)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string" },
                    "tab_id": { "type": "string" },
                    "args": { "type": "object" }
                },
                "required": ["op"]
            }),
        },
        McpToolSpec {
            name: "browser_inspect",
            description: "Inspect browser state (status, snapshot, screenshot, console, network, storage, privacy)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string" },
                    "tab_id": { "type": "string" },
                    "args": { "type": "object" }
                },
                "required": ["kind"]
            }),
        },
        McpToolSpec {
            name: "browser_wait",
            description: "Wait for tab network idle and DOM settle",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "timeout_ms": { "type": "integer" },
                    "network_idle_ms": { "type": "integer" },
                    "dom_quiet_ms": { "type": "integer" }
                }
            }),
        },
    ]
}

fn standard_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "browser_status",
            description: "Get active engine, tabs, tab groups, containers, privacy stats, and agent session status",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "tab_manage",
            description: "Create, close, activate, pin, mute, park, group, or container-assign browser tabs (supports ephemeral agent tabs)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["list", "create", "close", "activate", "set_pinned", "set_muted", "set_parked", "create_group", "set_group_collapsed", "add_to_group", "remove_from_group", "create_container", "list_containers", "close_ephemeral_agent_tabs"] },
                    "tab_id": { "type": "string" },
                    "url": { "type": "string" },
                    "ephemeral": { "type": "boolean" },
                    "background": { "type": "boolean" }
                },
                "required": ["op"]
            }),
        },
        McpToolSpec {
            name: "container_privacy",
            description: "Query or update PrivacyBroker tiers, per-container policies, WebColorSchemePolicy, or site data",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["get_stats", "set_tier", "set_web_color_scheme", "clear_site_data", "get_containers", "set_tab_container"] }
                },
                "required": ["op"]
            }),
        },
        McpToolSpec {
            name: "navigate",
            description: "Navigate a tab (go, reload, back, forward, stop) with SSRF/cloud-metadata safety enforcement",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "op": { "type": "string", "enum": ["go", "reload", "back", "forward", "stop"] },
                    "url": { "type": "string" }
                },
                "required": ["op"]
            }),
        },
        McpToolSpec {
            name: "snapshot",
            description: "Capture DOM + AccessKit accessibility snapshot or incremental diff with [eN] refs across Shadow DOM and iframes",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "include_dom": { "type": "boolean" },
                    "include_ax": { "type": "boolean" },
                    "diff_from_last": { "type": "boolean" },
                    "prev_snapshot_id": { "type": "integer" },
                    "set_of_mark": { "type": "boolean" }
                }
            }),
        },
        McpToolSpec {
            name: "act",
            description: "Interact with an indexed [eN] element ref (plus frame_path) or viewport coordinates (click, fill, type, select, press, scroll_into_view)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "ref_id": { "type": "string" },
                    "frame_path": { "type": "array", "items": { "type": "integer" } },
                    "action": { "oneOf": [{ "type": "string" }, { "type": "object" }] },
                    "x": { "type": "number" },
                    "y": { "type": "number" }
                },
                "required": ["action"]
            }),
        },
        McpToolSpec {
            name: "wait_settled",
            description: "Wait for page loads, inflight network requests, and DOM mutations to settle",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "timeout_ms": { "type": "integer" },
                    "network_idle_ms": { "type": "integer" },
                    "dom_quiet_ms": { "type": "integer" },
                    "max_inflight": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "screenshot",
            description: "Capture compositor screenshot with optional Set-of-Mark [eN] overlay metadata (zero CPU readbacks in normal render)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "set_of_mark": { "type": "boolean" }
                }
            }),
        },
        McpToolSpec {
            name: "eval_js",
            description: "Evaluate JavaScript in a tab (subject to taint tracking and capability sink checks)",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "script": { "type": "string" },
                    "await_promise": { "type": "boolean" }
                },
                "required": ["script"]
            }),
        },
        McpToolSpec {
            name: "inspect_console",
            description: "Query bounded 1024-entry console logs and uncaught JS exceptions",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "since_ms": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "exceptions_only": { "type": "boolean" }
                }
            }),
        },
        McpToolSpec {
            name: "inspect_network",
            description: "Query bounded 1024-entry network observations correlated with PrivacyBroker verdicts",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "since_ms": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "inspect_storage",
            description: "Inspect cookies, localStorage, and sessionStorage for a tab's active origin",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "inspect_privacy",
            description: "Query live PrivacyFilterEvent stream pushed from PrivacyBroker",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "since_ms": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "trusted_credential_fill",
            description: "Fill KeePassXC credentials directly into active form via HITL confirmation without disclosing secrets to the agent",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tab_id": { "type": "string" },
                    "entry_label": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "agent_session",
            description: "Control the Agent Active pause/takeover banner and ephemeral agent tab lifecycle",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["status", "pause", "resume", "take_over", "stop_and_close_tabs"] },
                    "agent_name": { "type": "string" }
                },
                "required": ["op"]
            }),
        },
        McpToolSpec {
            name: "sink_policy",
            description: "Inspect or configure SafetyPolicy, taint status, and HITL sink gating rules",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "enum": ["get", "set", "check_url", "taint_status"] },
                    "tab_id": { "type": "string" },
                    "url": { "type": "string" },
                    "policy": { "type": "object" }
                },
                "required": ["op"]
            }),
        },
    ]
}
