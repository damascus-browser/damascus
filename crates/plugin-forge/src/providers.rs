//! Three equal LLM providers for `plugin-forge` (ADR-0008 v2 §2.6):
//! 1. **BYOK HTTPS API** (Anthropic Messages, OpenAI Chat Completions, OpenRouter) — the
//!    recommended default. HTTPS is mandatory (loopback excepted), vendor hosts are pinned,
//!    redirects are never followed, and API keys stay in zeroized buffers through the wire.
//! 2. **Local Ollama / MLX HTTP** (`127.0.0.1` / `localhost`, zero cloud egress) — the
//!    recommended privacy-max default and the only backend for local-only origins.
//! 3. **ACP Local CLI Delegation** (see [`crate::acp`]) — opt-in / experimental, fully
//!    contained (OS sandbox, cleared env, temp cwd, rejected permissions).

use crate::origin_policy::is_loopback_host;
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

pub use crate::acp::{
    AcpCliProvider, AcpCliSpec, AcpSandboxBackend, AcpSandboxPolicy, AcpSessionTranscript,
    discover_acp_clis,
};

/// Maximum response bytes accepted from any LLM HTTP endpoint.
pub const MAX_LLM_HTTP_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;

/// Deterministic Gate-0 security rejections surfaced by `plugin-forge`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ForgeSecurityError {
    /// A tool-bearing agent was offered as the Pass-1 quarantined reader.
    #[error("quarantine violation: {0}")]
    QuarantineViolation(String),
    /// Upstream OSS license is unknown, proprietary, or AGPL-3.0-incompatible.
    #[error("license rejected: {0}")]
    LicenseRejected(String),
    /// BYOK endpoint failed HTTPS / host-pinning / credential rules.
    #[error("LLM endpoint rejected: {0}")]
    EndpointRejected(String),
    /// No OS sandbox is available for a sandbox-required ACP CLI.
    #[error("sandbox unavailable: {0}")]
    SandboxUnavailable(String),
}

/// Identifies which of the 3 equal provider classes is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeProviderKind {
    AcpLocalCli,
    ByokApi,
    LocalModel,
}

/// Whether a provider is a plain completion endpoint or a full agent with its own tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderToolCapability {
    /// Stateless text completion (BYOK HTTPS API, local Ollama/MLX). Eligible as Pass-1 reader.
    NoTools,
    /// Agent with its own filesystem / shell / MCP tools (ACP CLIs). Never a Pass-1 reader.
    ToolBearingAgent,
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
    /// Tool surface of the provider; tool-bearing agents are refused as Pass-1 readers.
    fn tool_capability(&self) -> ProviderToolCapability {
        ProviderToolCapability::NoTools
    }
    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse>;
}

// ============================================================================
// 1. BYOK API Provider (Anthropic / OpenAI / OpenRouter via tokio-rustls)
// ============================================================================

/// Wire dialect for BYOK cloud API endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByokDialect {
    AnthropicMessages,
    OpenAiChat,
    OpenRouterChat,
}

impl ByokDialect {
    /// The single vendor host a key-bearing request may be sent to (loopback excepted).
    #[must_use]
    pub const fn pinned_host(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "api.anthropic.com",
            Self::OpenAiChat => "api.openai.com",
            Self::OpenRouterChat => "openrouter.ai",
        }
    }
}

/// Validates a BYOK endpoint: HTTPS to the pinned vendor host on port 443, or plain/TLS
/// HTTP to loopback (local proxies, test doubles). Embedded credentials are rejected.
pub fn validate_byok_endpoint(dialect: ByokDialect, endpoint: &str) -> std::result::Result<Url, ForgeSecurityError> {
    let url = Url::parse(endpoint)
        .map_err(|e| ForgeSecurityError::EndpointRejected(format!("invalid URL: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ForgeSecurityError::EndpointRejected(
            "credentials embedded in endpoint URL".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ForgeSecurityError::EndpointRejected("missing host".to_owned()))?;
    let loopback = is_loopback_host(host);
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => {
            return Err(ForgeSecurityError::EndpointRejected(format!(
                "plain http:// is forbidden for key-bearing requests to '{host}' (HTTPS required)"
            )));
        }
        other => {
            return Err(ForgeSecurityError::EndpointRejected(format!(
                "unsupported scheme '{other}'"
            )));
        }
    }
    if !loopback {
        let pinned = dialect.pinned_host();
        if !host.eq_ignore_ascii_case(pinned) {
            return Err(ForgeSecurityError::EndpointRejected(format!(
                "host '{host}' is not the pinned vendor host '{pinned}'"
            )));
        }
        if url.port().is_some_and(|p| p != 443) {
            return Err(ForgeSecurityError::EndpointRejected(
                "non-443 port for vendor endpoint".to_owned(),
            ));
        }
    }
    Ok(url)
}

/// BYOK API provider (keys zeroized on drop and redacted from `Debug`).
#[derive(Clone)]
pub struct ByokApiProvider {
    pub label: String,
    pub dialect: ByokDialect,
    pub endpoint: String,
    pub model: String,
    api_key: Zeroizing<String>,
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
    /// Creates a provider. The endpoint is validated on every request; prefer
    /// [`Self::try_new`] to surface endpoint errors at configuration time.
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
            api_key: Zeroizing::new(api_key.into()),
            timeout: Duration::from_secs(60),
        }
    }

    /// Creates a provider after validating HTTPS + vendor host pinning.
    pub fn try_new(
        dialect: ByokDialect,
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> std::result::Result<Self, ForgeSecurityError> {
        let endpoint = endpoint.into();
        validate_byok_endpoint(dialect, &endpoint)?;
        Ok(Self::new(dialect, endpoint, model, api_key))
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
        validate_byok_endpoint(self.dialect, &self.endpoint)?;
        let (headers, payload): (Vec<(String, Zeroizing<String>)>, serde_json::Value) =
            match self.dialect {
                ByokDialect::AnthropicMessages => (
                    vec![
                        ("x-api-key".to_owned(), Zeroizing::new(self.api_key.to_string())),
                        (
                            "anthropic-version".to_owned(),
                            Zeroizing::new("2023-06-01".to_owned()),
                        ),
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
                        Zeroizing::new(format!("Bearer {}", self.api_key.as_str())),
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

        let resp_json = post_json(&self.endpoint, &headers, &payload, self.timeout).await?;

        let text = match self.dialect {
            ByokDialect::AnthropicMessages => resp_json
                .pointer("/content/0/text")
                .and_then(serde_json::Value::as_str),
            ByokDialect::OpenAiChat | ByokDialect::OpenRouterChat => resp_json
                .pointer("/choices/0/message/content")
                .and_then(serde_json::Value::as_str),
        }
        .ok_or_else(|| anyhow!("BYOK API response missing assistant text"))?
        .to_owned();

        Ok(ForgePromptResponse {
            provider_kind: ForgeProviderKind::ByokApi,
            provider_label: self.label.clone(),
            text,
        })
    }
}

// ============================================================================
// 2. Local Model Provider (Ollama / MLX / llama.cpp on loopback)
// ============================================================================

/// Wire dialect for local private model servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalModelDialect {
    OllamaChat,
    OpenAiCompatibleMlx,
}

/// Local Ollama / MLX HTTP provider (strictly loopback-only).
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
        if !is_loopback_host(host) {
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

        let resp_json = post_json(&self.endpoint, &[], &payload, self.timeout).await?;

        let text = match self.dialect {
            LocalModelDialect::OllamaChat => resp_json
                .pointer("/message/content")
                .and_then(serde_json::Value::as_str),
            LocalModelDialect::OpenAiCompatibleMlx => resp_json
                .pointer("/choices/0/message/content")
                .and_then(serde_json::Value::as_str),
        }
        .ok_or_else(|| anyhow!("local model response missing text"))?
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

fn shared_tls_connector() -> Result<TlsConnector> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(TlsConnector::from(Arc::clone(cfg)));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let cfg = CONFIG.get_or_init(|| Arc::new(cfg));
    Ok(TlsConnector::from(Arc::clone(cfg)))
}

/// POSTs JSON and returns the decoded JSON body. Plain `http://` is only permitted to
/// loopback; 3xx responses are rejected (redirects are never followed); header values and
/// the serialized request are held in zeroized buffers.
async fn post_json(
    endpoint: &str,
    extra_headers: &[(String, Zeroizing<String>)],
    payload: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value> {
    let parsed = Url::parse(endpoint).with_context(|| format!("parsing URL '{endpoint}'"))?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in URL"))?
        .to_owned();
    match scheme {
        "https" => {}
        "http" if is_loopback_host(&host) => {}
        "http" => bail!("plain http:// is only permitted to loopback hosts"),
        other => bail!("unsupported scheme '{other}'"),
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("missing port"))?;
    let mut path_and_query = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let body = serde_json::to_vec(payload)?;
    let mut head = Zeroizing::new(format!(
        "POST {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    ));
    for (k, v) in extra_headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            bail!("CRLF injection rejected in LLM HTTP header");
        }
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut req_wire = Zeroizing::new(Vec::with_capacity(head.len() + body.len()));
    req_wire.extend_from_slice(head.as_bytes());
    req_wire.extend_from_slice(&body);
    drop(head);

    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host)
        .to_owned();

    let raw_response = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect((connect_host.as_str(), port))
            .await
            .with_context(|| format!("connecting to {host}:{port}"))?;
        let mut buf = Vec::new();
        if scheme == "https" {
            let connector = shared_tls_connector()?;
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
    drop(req_wire);

    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_buf);
    let body_offset = match resp.parse(&raw_response)? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => bail!("truncated HTTP response from LLM endpoint"),
    };
    let status = resp.code.unwrap_or(500);
    let resp_body = &raw_response[body_offset..];
    if (300..400).contains(&status) {
        bail!("HTTP {status} redirect from LLM endpoint refused (redirects are disabled)");
    }
    if !(200..300).contains(&status) {
        let preview: String = String::from_utf8_lossy(resp_body).chars().take(512).collect();
        bail!("HTTP {status} from LLM endpoint: {preview}");
    }
    let val: serde_json::Value = serde_json::from_slice(resp_body)
        .context("decoding JSON response from LLM provider")?;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byok_endpoint_requires_https_pinned_host_or_loopback() {
        assert!(validate_byok_endpoint(ByokDialect::AnthropicMessages, "https://api.anthropic.com/v1/messages").is_ok());
        assert!(validate_byok_endpoint(ByokDialect::OpenAiChat, "https://api.openai.com/v1/chat/completions").is_ok());
        assert!(validate_byok_endpoint(ByokDialect::OpenRouterChat, "https://openrouter.ai/api/v1/chat/completions").is_ok());
        assert!(validate_byok_endpoint(ByokDialect::AnthropicMessages, "http://127.0.0.1:8080/v1/messages").is_ok());
        assert!(validate_byok_endpoint(ByokDialect::AnthropicMessages, "http://[::1]:8080/v1/messages").is_ok());

        for (dialect, bad) in [
            (ByokDialect::AnthropicMessages, "http://api.anthropic.com/v1/messages"),
            (ByokDialect::AnthropicMessages, "https://api.openai.com/v1/messages"),
            (ByokDialect::AnthropicMessages, "https://evil.example/v1/messages"),
            (ByokDialect::OpenAiChat, "https://api.openai.com.evil.example/v1"),
            (ByokDialect::OpenAiChat, "https://user:pw@api.openai.com/v1"),
            (ByokDialect::OpenAiChat, "https://api.openai.com:8443/v1"),
            (ByokDialect::OpenRouterChat, "ftp://openrouter.ai/"),
        ] {
            assert!(
                matches!(validate_byok_endpoint(dialect, bad), Err(ForgeSecurityError::EndpointRejected(_))),
                "{bad} must be rejected"
            );
        }
        assert!(ByokApiProvider::try_new(ByokDialect::OpenAiChat, "http://api.openai.com/v1", "m", "k").is_err());
    }
}
