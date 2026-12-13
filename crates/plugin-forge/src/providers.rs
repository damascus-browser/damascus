//! Three equal LLM providers for `plugin-forge`:
//! 1. **ACP Local CLI Delegation** (`claude-agent-acp`, `codex-acp`, `gemini --acp`,
//!    `copilot --acp --stdio`, `pi`, `agy`) — ToS-compliant use of existing consumer subscriptions.
//! 2. **BYOK HTTPS API** (Anthropic Messages, OpenAI Chat Completions, OpenRouter) via
//!    already-cached `tokio-rustls` + `rustls` + `webpki-roots` + `http` + `httparse`.
//! 3. **Local Ollama / MLX HTTP** (`127.0.0.1` / `localhost`, zero cloud egress).

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio_rustls::TlsConnector;
use url::Url;

/// Identifies which of the 3 equal provider classes is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeProviderKind {
    AcpLocalCli,
    ByokApi,
    LocalModel,
}

/// Request sent to any of the 3 equal LLM providers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgePromptRequest {
    pub system_prompt: String,
    pub user_prompt: String,
    pub max_tokens: u32,
}

/// Response returned by an LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForgePromptResponse {
    pub provider_kind: ForgeProviderKind,
    pub provider_label: String,
    pub text: String,
}

/// Common trait implemented equally by ACP CLI, BYOK API, and Local Ollama/MLX providers.
#[async_trait]
pub trait ForgeLlmProvider: Send + Sync {
    fn kind(&self) -> ForgeProviderKind;
    fn label(&self) -> &str;
    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse>;
}

// ============================================================================
// 1. ACP Local CLI Provider (claude-agent-acp, codex-acp, gemini, copilot, pi, agy)
// ============================================================================

/// Known local CLI harnesses supporting ACP (Agent Client Protocol) over `stdio`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpCliSpec {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub detected_path: Option<PathBuf>,
}

/// Discovers installed ACP-capable local CLI harnesses on the user's `PATH`.
#[must_use]
pub fn discover_acp_clis() -> Vec<AcpCliSpec> {
    let candidates: &[(&str, &str, &[&str])] = &[
        ("Claude Code (ACP)", "claude-agent-acp", &[]),
        ("OpenAI Codex (ACP)", "codex-acp", &[]),
        ("Gemini CLI (ACP)", "gemini", &["--acp"]),
        ("GitHub Copilot CLI (ACP)", "copilot", &["--acp", "--stdio"]),
        ("Pi Agent Harness (ACP)", "pi-acp", &[]),
        ("Antigravity CLI (ACP)", "agy", &["--acp"]),
    ];

    candidates
        .iter()
        .map(|&(name, bin, args)| AcpCliSpec {
            name: name.to_owned(),
            binary: bin.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            detected_path: which::which(bin).ok(),
        })
        .collect()
}

/// Provider delegating generation via ACP JSON-RPC 2.0 over `stdio` to an installed local CLI.
#[derive(Debug, Clone)]
pub struct AcpCliProvider {
    pub label: String,
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl AcpCliProvider {
    #[must_use]
    pub fn new(label: impl Into<String>, binary: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            label: label.into(),
            binary: binary.into(),
            args,
            timeout: Duration::from_secs(60),
        }
    }
}

#[async_trait]
impl ForgeLlmProvider for AcpCliProvider {
    fn kind(&self) -> ForgeProviderKind {
        ForgeProviderKind::AcpLocalCli
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse> {
        let mut child = Command::new(&self.binary)
            .args(&self.args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning ACP CLI '{}'", self.binary.display()))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing stdin on ACP child"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing stdout on ACP child"))?;
        let mut reader = BufReader::new(stdout);

        let rpc_flow = async {
            // 1. ACP `initialize`
            let init_msg = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": 1,
                    "clientInfo": { "name": "rust-browser-plugin-forge", "version": "0.1.0" }
                }
            });
            write_json_line(&mut stdin, &init_msg).await?;
            let _ = read_json_response(&mut reader, 1).await?;

            // 2. ACP `session/new`
            let session_msg = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": ".", "mcpServers": [] }
            });
            write_json_line(&mut stdin, &session_msg).await?;
            let sess_resp = read_json_response(&mut reader, 2).await?;
            let session_id = sess_resp
                .pointer("/result/sessionId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("default")
                .to_owned();

            // 3. ACP `session/prompt`
            let prompt_msg = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [
                        { "type": "text", "text": format!("{}\n\n{}", req.system_prompt, req.user_prompt) }
                    ]
                }
            });
            write_json_line(&mut stdin, &prompt_msg).await?;
            let prompt_resp = read_json_response(&mut reader, 3).await?;

            let text = prompt_resp
                .pointer("/result/text")
                .or_else(|| prompt_resp.pointer("/result/output"))
                .or_else(|| prompt_resp.pointer("/result/content/0/text"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("ACP session/prompt returned no text field: {prompt_resp}"))?
                .to_owned();

            drop(stdin);
            let _ = child.wait().await;
            Ok::<String, anyhow::Error>(text)
        };

        let text = tokio::time::timeout(self.timeout, rpc_flow)
            .await
            .context("ACP CLI request timed out")??;

        Ok(ForgePromptResponse {
            provider_kind: ForgeProviderKind::AcpLocalCli,
            provider_label: self.label.clone(),
            text,
        })
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(w: &mut W, val: &serde_json::Value) -> Result<()> {
    let mut line = serde_json::to_string(val)?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

async fn read_json_response<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    expected_id: u64,
) -> Result<serde_json::Value> {
    let mut line = String::new();
    for _ in 0..64 {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            bail!("ACP CLI closed stdout before answering id={expected_id}");
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .with_context(|| format!("invalid JSON-RPC line from ACP CLI: {trimmed}"))?;
        if val.get("id").and_then(serde_json::Value::as_u64) == Some(expected_id) {
            if let Some(err) = val.get("error") {
                bail!("ACP JSON-RPC error for id={expected_id}: {err}");
            }
            return Ok(val);
        }
    }
    bail!("exceeded notification limit waiting for ACP id={expected_id}");
}

// ============================================================================
// 2. BYOK API Provider (Anthropic / OpenAI / OpenRouter via tokio-rustls)
// ============================================================================

/// Wire dialect for BYOK cloud API endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByokDialect {
    AnthropicMessages,
    OpenAiChat,
    OpenRouterChat,
}

/// BYOK API provider (keys zeroized on drop and redacted from `Debug`).
#[derive(Clone)]
pub struct ByokApiProvider {
    pub label: String,
    pub dialect: ByokDialect,
    pub endpoint: String,
    pub model: String,
    api_key: zeroize::Zeroizing<String>,
    pub timeout: Duration,
}

impl std::fmt::Debug for ByokApiProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByokApiProvider")
            .field("label", &self.label)
            .field("dialect", &self.dialect)
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &"<redacted>")
            .finish()
    }
}

impl ByokApiProvider {
    #[must_use]
    pub fn new(
        dialect: ByokDialect,
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Self {
        let label = match dialect {
            ByokDialect::AnthropicMessages => "byok-anthropic",
            ByokDialect::OpenAiChat => "byok-openai",
            ByokDialect::OpenRouterChat => "byok-openrouter",
        };
        Self {
            label: label.to_owned(),
            dialect,
            endpoint: endpoint.into(),
            model: model.into(),
            api_key: zeroize::Zeroizing::new(api_key.into()),
            timeout: Duration::from_secs(60),
        }
    }
}

#[async_trait]
impl ForgeLlmProvider for ByokApiProvider {
    fn kind(&self) -> ForgeProviderKind {
        ForgeProviderKind::ByokApi
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse> {
        let (headers, payload) = match self.dialect {
            ByokDialect::AnthropicMessages => (
                vec![
                    ("x-api-key".to_owned(), (*self.api_key).clone()),
                    ("anthropic-version".to_owned(), "2023-06-01".to_owned()),
                ],
                serde_json::json!({
                    "model": self.model,
                    "max_tokens": req.max_tokens,
                    "system": req.system_prompt,
                    "messages": [{ "role": "user", "content": req.user_prompt }],
                }),
            ),
            ByokDialect::OpenAiChat | ByokDialect::OpenRouterChat => (
                vec![(
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.api_key.as_str()),
                )],
                serde_json::json!({
                    "model": self.model,
                    "max_tokens": req.max_tokens,
                    "messages": [
                        { "role": "system", "content": req.system_prompt },
                        { "role": "user", "content": req.user_prompt }
                    ],
                }),
            ),
        };

        let resp_json = post_json_http_or_https(&self.endpoint, &headers, &payload, self.timeout)
            .await?;

        let text = match self.dialect {
            ByokDialect::AnthropicMessages => resp_json
                .pointer("/content/0/text")
                .and_then(serde_json::Value::as_str),
            ByokDialect::OpenAiChat | ByokDialect::OpenRouterChat => resp_json
                .pointer("/choices/0/message/content")
                .and_then(serde_json::Value::as_str),
        }
        .ok_or_else(|| anyhow!("BYOK API response missing assistant text: {resp_json}"))?
        .to_owned();

        Ok(ForgePromptResponse {
            provider_kind: ForgeProviderKind::ByokApi,
            provider_label: self.label.clone(),
            text,
        })
    }
}

// ============================================================================
// 3. Local Model Provider (Ollama / MLX / llama.cpp on loopback)
// ============================================================================

/// Wire dialect for local private model servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalModelDialect {
    OllamaChat,
    OpenAiCompatibleMlx,
}

/// Local Ollama / MLX HTTP provider (strictly loopback-only by default for privacy).
#[derive(Debug, Clone)]
pub struct LocalModelProvider {
    pub label: String,
    pub dialect: LocalModelDialect,
    pub endpoint: String,
    pub model: String,
    pub timeout: Duration,
}

impl LocalModelProvider {
    #[must_use]
    pub fn ollama(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            label: "local-ollama".to_owned(),
            dialect: LocalModelDialect::OllamaChat,
            endpoint: endpoint.into(),
            model: model.into(),
            timeout: Duration::from_secs(60),
        }
    }

    #[must_use]
    pub fn mlx_openai(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            label: "local-mlx".to_owned(),
            dialect: LocalModelDialect::OpenAiCompatibleMlx,
            endpoint: endpoint.into(),
            model: model.into(),
            timeout: Duration::from_secs(60),
        }
    }
}

#[async_trait]
impl ForgeLlmProvider for LocalModelProvider {
    fn kind(&self) -> ForgeProviderKind {
        ForgeProviderKind::LocalModel
    }

    fn label(&self) -> &str {
        &self.label
    }

    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse> {
        let parsed = Url::parse(&self.endpoint).context("invalid local model endpoint URL")?;
        let host = parsed.host_str().unwrap_or("");
        if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
            bail!("LocalModelProvider refuses non-loopback host '{host}'");
        }

        let payload = match self.dialect {
            LocalModelDialect::OllamaChat => serde_json::json!({
                "model": self.model,
                "stream": false,
                "messages": [
                    { "role": "system", "content": req.system_prompt },
                    { "role": "user", "content": req.user_prompt }
                ]
            }),
            LocalModelDialect::OpenAiCompatibleMlx => serde_json::json!({
                "model": self.model,
                "max_tokens": req.max_tokens,
                "messages": [
                    { "role": "system", "content": req.system_prompt },
                    { "role": "user", "content": req.user_prompt }
                ]
            }),
        };

        let resp_json =
            post_json_http_or_https(&self.endpoint, &[], &payload, self.timeout).await?;

        let text = match self.dialect {
            LocalModelDialect::OllamaChat => resp_json
                .pointer("/message/content")
                .and_then(serde_json::Value::as_str),
            LocalModelDialect::OpenAiCompatibleMlx => resp_json
                .pointer("/choices/0/message/content")
                .and_then(serde_json::Value::as_str),
        }
        .ok_or_else(|| anyhow!("local model response missing text: {resp_json}"))?
        .to_owned();

        Ok(ForgePromptResponse {
            provider_kind: ForgeProviderKind::LocalModel,
            provider_label: self.label.clone(),
            text,
        })
    }
}

// ============================================================================
// Minimal zero-reqwest HTTP/1.1 + rustls JSON POST helper
// ============================================================================

async fn post_json_http_or_https(
    endpoint: &str,
    extra_headers: &[(String, String)],
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value> {
    let parsed = Url::parse(endpoint).with_context(|| format!("parsing URL '{endpoint}'"))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        bail!("unsupported scheme '{scheme}'");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in URL"))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("missing port"))?;
    let mut path_and_query = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let body = serde_json::to_vec(payload)?;
    let mut head = format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            bail!("CRLF injection rejected in LLM HTTP header");
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut req_wire = Vec::with_capacity(head.len() + body.len());
    req_wire.extend_from_slice(head.as_bytes());
    req_wire.extend_from_slice(&body);

    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host)
        .to_owned();

    const MAX_LLM_HTTP_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
    let raw_response = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect((connect_host.as_str(), port))
            .await
            .with_context(|| format!("connecting to {host}:{port}"))?;
        let mut buf = Vec::new();
        if scheme == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = rustls::pki_types::ServerName::try_from(connect_host.clone())
                .map_err(|_| anyhow!("invalid TLS server name '{host}'"))?;
            let mut tls = connector.connect(server_name, tcp).await?;
            tls.write_all(&req_wire).await?;
            tls.flush().await?;
            tls.take(MAX_LLM_HTTP_RESPONSE_BYTES + 1)
                .read_to_end(&mut buf)
                .await?;
        } else {
            let mut stream = tcp;
            stream.write_all(&req_wire).await?;
            stream.flush().await?;
            stream
                .take(MAX_LLM_HTTP_RESPONSE_BYTES + 1)
                .read_to_end(&mut buf)
                .await?;
        }
        if buf.len() as u64 > MAX_LLM_HTTP_RESPONSE_BYTES {
            bail!("LLM HTTP response exceeded {MAX_LLM_HTTP_RESPONSE_BYTES} byte cap");
        }
        Ok::<Vec<u8>, anyhow::Error>(buf)
    })
    .await
    .context("HTTP LLM request timed out")??;

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let body_offset = match resp.parse(&raw_response)? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => bail!("truncated HTTP response from '{endpoint}'"),
    };
    let status = resp.code.unwrap_or(500);
    let resp_body = &raw_response[body_offset..];
    if !(200..300).contains(&status) {
        let preview = String::from_utf8_lossy(resp_body);
        bail!("HTTP {status} from '{endpoint}': {preview}");
    }
    let val: serde_json::Value = serde_json::from_slice(resp_body)
        .context("decoding JSON response from LLM provider")?;
    Ok(val)
}
