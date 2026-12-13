//! Contained ACP (Agent Client Protocol) local CLI delegation — ADR-0008 v2 §2.6 (P0-4 / Q5).
//!
//! Delegated CLIs (`claude-agent-acp`, `codex-acp`, `gemini --acp`, `copilot --acp`,
//! `pi-acp`, `agy --acp`) are full coding agents with their own filesystem, shell, and MCP
//! tools. Rust Browser therefore treats them as untrusted, tool-bearing processes:
//!
//! 1. **Process hygiene:** `env_clear()` plus a minimal allowlist (no `SSH_AUTH_SOCK`, cloud
//!    credentials, tokens, or unrelated variables); a fresh empty `0700` temp `cwd` (never
//!    the browser's working directory, so no `CLAUDE.md` / `AGENTS.md` / `GEMINI.md` is
//!    loaded); own process group, killed on timeout or drop.
//! 2. **OS sandbox (required by default):** macOS Seatbelt (`sandbox-exec`, deny-default
//!    profile) or Linux bubblewrap. Reads are limited to system runtime paths, the CLI's
//!    own install directories, explicit vendor credential files, and the temp `cwd`; writes
//!    are limited to the temp `cwd`; outbound network is limited to a loopback vendor-host
//!    allowlist proxy (macOS). If no sandbox is available the provider fails closed unless
//!    the user explicitly opted out.
//! 3. **Protocol lock-down:** advertises `clientCapabilities { fs: false, terminal: false }`,
//!    passes `mcpServers: []`, rejects every `session/request_permission`, rejects every
//!    `fs/*` / `terminal/*` client request, and parses real `session/update` streaming.
//!
//! ACP providers report [`ProviderToolCapability::ToolBearingAgent`] and are refused as the
//! Pass-1 quarantined OSS reader.

use crate::origin_policy::{is_forbidden_ip, validate_public_hostname};
use crate::providers::{
    ForgeLlmProvider, ForgePromptRequest, ForgePromptResponse, ForgeProviderKind,
    ForgeSecurityError, ProviderToolCapability,
};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::JoinSet;

/// Maximum bytes accepted for one NDJSON line from an ACP agent.
pub const MAX_ACP_LINE_BYTES: usize = 1024 * 1024;
/// Maximum total stdout bytes accepted from one ACP session.
pub const MAX_ACP_TOTAL_STDOUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum assistant text accumulated from `agent_message_chunk` updates.
pub const MAX_ACP_RESPONSE_TEXT_BYTES: usize = 1024 * 1024;
/// Maximum JSON-RPC messages processed in one session.
pub const MAX_ACP_MESSAGES: usize = 20_000;
/// macOS Seatbelt launcher.
pub const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

const ACP_PROTOCOL_VERSION: u64 = 1;
const PROXY_HEAD_LIMIT: usize = 8 * 1024;

/// Whether an OS sandbox is mandatory for the delegated CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AcpSandboxPolicy {
    /// Require macOS Seatbelt or Linux bubblewrap; fail closed when unavailable (default).
    #[default]
    Required,
    /// Explicit, user-acknowledged opt-out (development / unsupported platforms). Env
    /// scrubbing, temp `cwd`, permission rejection, and disabled client capabilities still apply.
    UnsandboxedOptIn,
}

/// OS sandbox backend actually used for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AcpSandboxBackend {
    MacosSeatbelt,
    LinuxBubblewrap,
    #[default]
    None,
}

/// Known local CLI harnesses supporting ACP over `stdio`, with containment defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpCliSpec {
    pub name: String,
    pub binary: String,
    pub args: Vec<String>,
    pub detected_path: Option<PathBuf>,
    /// Exact vendor API hosts reachable through the egress proxy (port 443 only).
    pub vendor_hosts: Vec<String>,
    /// Vendor credential files/dirs the CLI may read (read-only). Settings files that
    /// configure user-level MCP servers are deliberately NOT listed.
    pub credential_paths: Vec<PathBuf>,
    /// Single vendor auth environment variable forwarded when present (e.g. an API key).
    pub auth_env_vars: Vec<String>,
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn home_join(rel: &str) -> Vec<PathBuf> {
    home_dir().map(|h| vec![h.join(rel)]).unwrap_or_default()
}

/// Discovers installed ACP-capable local CLI harnesses on the user's `PATH`.
///
/// Subscription-login delegation (notably Claude Pro/Max via `claude-agent-acp`) is an
/// **opt-in, experimental** path that remains the user's responsibility under each vendor's
/// terms; BYOK API keys and local models are the recommended defaults.
#[must_use]
pub fn discover_acp_clis() -> Vec<AcpCliSpec> {
    struct Candidate {
        name: &'static str,
        bin: &'static str,
        args: &'static [&'static str],
        hosts: &'static [&'static str],
        creds: Vec<PathBuf>,
        auth_env: &'static [&'static str],
    }
    let candidates = vec![
        Candidate {
            name: "Claude Code (ACP, experimental subscription delegation)",
            bin: "claude-agent-acp",
            args: &[],
            hosts: &["api.anthropic.com", "console.anthropic.com"],
            creds: home_join(".claude/.credentials.json"),
            auth_env: &["ANTHROPIC_API_KEY"],
        },
        Candidate {
            name: "OpenAI Codex (ACP)",
            bin: "codex-acp",
            args: &[],
            hosts: &["api.openai.com", "auth.openai.com", "chatgpt.com"],
            creds: home_join(".codex/auth.json"),
            auth_env: &["OPENAI_API_KEY"],
        },
        Candidate {
            name: "Gemini CLI (ACP)",
            bin: "gemini",
            args: &["--acp"],
            hosts: &[
                "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "oauth2.googleapis.com",
            ],
            creds: home_join(".gemini/oauth_creds.json"),
            auth_env: &["GEMINI_API_KEY"],
        },
        Candidate {
            name: "GitHub Copilot CLI (ACP)",
            bin: "copilot",
            args: &["--acp", "--stdio"],
            hosts: &["api.githubcopilot.com", "api.github.com"],
            creds: home_join(".config/github-copilot/apps.json"),
            auth_env: &[],
        },
        Candidate {
            name: "Pi Agent Harness (ACP)",
            bin: "pi-acp",
            args: &[],
            hosts: &[],
            creds: Vec::new(),
            auth_env: &[],
        },
        Candidate {
            name: "Antigravity CLI (ACP)",
            bin: "agy",
            args: &["--acp"],
            hosts: &[
                "generativelanguage.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "oauth2.googleapis.com",
            ],
            creds: Vec::new(),
            auth_env: &["GEMINI_API_KEY"],
        },
    ];

    candidates
        .into_iter()
        .map(|c| AcpCliSpec {
            name: c.name.to_owned(),
            binary: c.bin.to_owned(),
            args: c.args.iter().map(|s| (*s).to_owned()).collect(),
            detected_path: which::which(c.bin).ok(),
            vendor_hosts: c.hosts.iter().map(|s| (*s).to_owned()).collect(),
            credential_paths: c.creds,
            auth_env_vars: c.auth_env.iter().map(|s| (*s).to_owned()).collect(),
        })
        .collect()
}

/// Provider delegating generation via ACP JSON-RPC 2.0 over `stdio` to a contained local CLI.
#[derive(Debug, Clone)]
pub struct AcpCliProvider {
    pub label: String,
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub sandbox_policy: AcpSandboxPolicy,
    pub vendor_hosts: Vec<String>,
    pub credential_paths: Vec<PathBuf>,
    pub auth_env_vars: Vec<String>,
    /// Additional read+exec paths (e.g. a Node.js runtime directory) for the sandbox profile.
    pub extra_read_paths: Vec<PathBuf>,
}

/// Structured result of one contained ACP session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcpSessionTranscript {
    pub text: String,
    pub stop_reason: Option<String>,
    pub permission_requests_rejected: u32,
    pub client_capability_requests_rejected: u32,
    pub unknown_requests_rejected: u32,
    pub tool_call_updates_observed: u32,
    pub sandbox_backend: AcpSandboxBackend,
    pub working_directory: PathBuf,
}

impl AcpCliProvider {
    /// Creates a provider with the fail-closed defaults: OS sandbox required, no vendor
    /// hosts reachable, no credential files readable.
    #[must_use]
    pub fn new(label: impl Into<String>, binary: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            label: label.into(),
            binary: binary.into(),
            args,
            timeout: Duration::from_secs(60),
            sandbox_policy: AcpSandboxPolicy::Required,
            vendor_hosts: Vec::new(),
            credential_paths: Vec::new(),
            auth_env_vars: Vec::new(),
            extra_read_paths: Vec::new(),
        }
    }

    /// Builds a provider from a discovered [`AcpCliSpec`] (requires `detected_path`).
    #[must_use]
    pub fn from_spec(spec: &AcpCliSpec) -> Option<Self> {
        let path = spec.detected_path.clone()?;
        Some(
            Self::new(spec.name.clone(), path, spec.args.clone())
                .with_vendor_hosts(spec.vendor_hosts.clone())
                .with_credential_paths(spec.credential_paths.clone())
                .with_auth_env_vars(spec.auth_env_vars.clone()),
        )
    }

    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: AcpSandboxPolicy) -> Self {
        self.sandbox_policy = policy;
        self
    }

    #[must_use]
    pub fn with_vendor_hosts(mut self, hosts: Vec<String>) -> Self {
        self.vendor_hosts = hosts;
        self
    }

    #[must_use]
    pub fn with_credential_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.credential_paths = paths;
        self
    }

    #[must_use]
    pub fn with_auth_env_vars(mut self, vars: Vec<String>) -> Self {
        self.auth_env_vars = vars;
        self
    }

    #[must_use]
    pub fn with_extra_read_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.extra_read_paths = paths;
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The OS sandbox backend available on this host for the configured policy.
    #[must_use]
    pub fn available_sandbox_backend() -> AcpSandboxBackend {
        if cfg!(target_os = "macos") && Path::new(SANDBOX_EXEC_PATH).exists() {
            AcpSandboxBackend::MacosSeatbelt
        } else if cfg!(target_os = "linux") && which::which("bwrap").is_ok() {
            AcpSandboxBackend::LinuxBubblewrap
        } else {
            AcpSandboxBackend::None
        }
    }

    /// Runs one contained ACP session and returns the full transcript.
    pub async fn run_session(&self, req: &ForgePromptRequest) -> Result<AcpSessionTranscript> {
        let resolved_bin = if self.binary.is_absolute() {
            self.binary.clone()
        } else {
            which::which(&self.binary)
                .with_context(|| format!("ACP CLI '{}' not found on PATH", self.binary.display()))?
        };

        let backend = match (self.sandbox_policy, Self::available_sandbox_backend()) {
            (_, b @ (AcpSandboxBackend::MacosSeatbelt | AcpSandboxBackend::LinuxBubblewrap)) => b,
            (AcpSandboxPolicy::UnsandboxedOptIn, AcpSandboxBackend::None) => AcpSandboxBackend::None,
            (AcpSandboxPolicy::Required, AcpSandboxBackend::None) => {
                return Err(ForgeSecurityError::SandboxUnavailable(
                    "no OS sandbox (Seatbelt / bubblewrap) available for ACP CLI delegation"
                        .to_owned(),
                )
                .into());
            }
        };

        let workdir = PrivateTempDir::create()?;
        let cwd = workdir.path().to_path_buf();

        let allowed_hosts: Vec<String> = self
            .vendor_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| validate_public_hostname(h).is_ok())
            .collect();
        let proxy = EgressProxy::start(allowed_hosts).await?;

        let read_exec_paths = self.read_exec_paths(&resolved_bin);
        let env = self.child_env(&cwd, &read_exec_paths, proxy.port);

        let mut cmd = match backend {
            AcpSandboxBackend::MacosSeatbelt => {
                let profile = build_seatbelt_profile(
                    &cwd,
                    &read_exec_paths,
                    &self.credential_paths,
                    proxy.port,
                );
                let mut c = Command::new(SANDBOX_EXEC_PATH);
                c.arg("-p").arg(profile).arg(&resolved_bin).args(&self.args);
                c
            }
            AcpSandboxBackend::LinuxBubblewrap => {
                let bwrap = which::which("bwrap").context("bubblewrap disappeared")?;
                let mut c = Command::new(bwrap);
                c.args(build_bwrap_args(&cwd, &read_exec_paths, &self.credential_paths))
                    .arg(&resolved_bin)
                    .args(&self.args);
                c
            }
            AcpSandboxBackend::None => {
                let mut c = Command::new(&resolved_bin);
                c.args(&self.args);
                c
            }
        };
        cmd.env_clear()
            .envs(env)
            .current_dir(&cwd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .process_group(0);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning contained ACP CLI '{}'", resolved_bin.display()))?;
        let _group_guard = ProcessGroupGuard(child.id());

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("missing stdin on ACP child"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing stdout on ACP child"))?;
        let mut session = AcpWire {
            reader: BufReader::new(stdout),
            total_bytes: 0,
            messages: 0,
            transcript: AcpSessionTranscript {
                sandbox_backend: backend,
                working_directory: cwd.clone(),
                ..AcpSessionTranscript::default()
            },
        };

        let flow = async {
            let init = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {
                        "fs": { "readTextFile": false, "writeTextFile": false },
                        "terminal": false
                    },
                    "clientInfo": { "name": "rust-browser-plugin-forge", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            write_json_line(&mut stdin, &init).await?;
            session.await_response(&mut stdin, 1).await?;

            let new_session = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": cwd.to_string_lossy(), "mcpServers": [] }
            });
            write_json_line(&mut stdin, &new_session).await?;
            let sess = session.await_response(&mut stdin, 2).await?;
            let session_id = sess
                .get("sessionId")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("ACP session/new returned no sessionId"))?
                .to_owned();

            let prompt = serde_json::json!({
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
            write_json_line(&mut stdin, &prompt).await?;
            let done = session.await_response(&mut stdin, 3).await?;
            session.transcript.stop_reason = done
                .get("stopReason")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            drop(stdin);
            Ok::<(), anyhow::Error>(())
        };

        tokio::time::timeout(self.timeout, flow)
            .await
            .context("ACP CLI request timed out")??;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        drop(proxy);

        let mut transcript = session.transcript;
        transcript.text = transcript.text.trim_end().to_owned();
        Ok(transcript)
    }

    fn read_exec_paths(&self, resolved_bin: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut push = |p: PathBuf| {
            if !out.contains(&p) {
                out.push(p);
            }
        };
        if let Some(dir) = resolved_bin.parent() {
            push(dir.to_path_buf());
        }
        if let Ok(canon) = std::fs::canonicalize(resolved_bin) {
            // Node/npm CLIs symlink `bin/x` -> `lib/node_modules/<pkg>/dist/x.js`; grant the
            // package root (two levels up) so the CLI can load its own modules.
            if let Some(pkg_root) = canon.parent().and_then(Path::parent) {
                push(pkg_root.to_path_buf());
            }
        }
        if let Ok(node) = which::which("node")
            && let Some(dir) = node.parent()
        {
            push(dir.to_path_buf());
        }
        for p in &self.extra_read_paths {
            push(p.clone());
        }
        out
    }

    fn child_env(
        &self,
        cwd: &Path,
        read_exec_paths: &[PathBuf],
        proxy_port: u16,
    ) -> Vec<(OsString, OsString)> {
        let mut path_entries: Vec<String> = read_exec_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        path_entries.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(str::to_owned));
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let mut env: Vec<(OsString, OsString)> = vec![
            ("PATH".into(), path_entries.join(":").into()),
            ("TMPDIR".into(), cwd.as_os_str().to_owned()),
            ("TERM".into(), "dumb".into()),
            ("NO_COLOR".into(), "1".into()),
            ("HTTPS_PROXY".into(), proxy_url.clone().into()),
            ("https_proxy".into(), proxy_url.clone().into()),
            ("HTTP_PROXY".into(), proxy_url.clone().into()),
            ("http_proxy".into(), proxy_url.clone().into()),
            ("ALL_PROXY".into(), proxy_url.into()),
            ("NO_PROXY".into(), "".into()),
            ("NODE_USE_ENV_PROXY".into(), "1".into()),
        ];
        if let Some(home) = home_dir() {
            env.push(("HOME".into(), home.into_os_string()));
        }
        for key in ["LANG", "LC_ALL", "USER", "LOGNAME"] {
            if let Some(v) = std::env::var_os(key) {
                env.push((key.into(), v));
            }
        }
        for key in &self.auth_env_vars {
            if let Some(v) = std::env::var_os(key) {
                env.push((key.into(), v));
            }
        }
        env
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

    fn tool_capability(&self) -> ProviderToolCapability {
        ProviderToolCapability::ToolBearingAgent
    }

    async fn complete(&self, req: &ForgePromptRequest) -> Result<ForgePromptResponse> {
        let transcript = self.run_session(req).await?;
        if transcript.text.is_empty() {
            bail!(
                "ACP session ended (stopReason={:?}) without any agent_message_chunk text",
                transcript.stop_reason
            );
        }
        Ok(ForgePromptResponse {
            provider_kind: ForgeProviderKind::AcpLocalCli,
            provider_label: self.label.clone(),
            text: transcript.text,
        })
    }
}

// ============================================================================
// ACP wire handling (bounded NDJSON, request rejection, session/update streaming)
// ============================================================================

struct AcpWire<R> {
    reader: BufReader<R>,
    total_bytes: usize,
    messages: usize,
    transcript: AcpSessionTranscript,
}

impl<R: tokio::io::AsyncRead + Unpin> AcpWire<R> {
    async fn read_message(&mut self) -> Result<serde_json::Value> {
        loop {
            let mut buf = Vec::new();
            let n = (&mut self.reader)
                .take((MAX_ACP_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf)
                .await?;
            if n == 0 {
                bail!("ACP CLI closed stdout before completing the session");
            }
            if buf.len() > MAX_ACP_LINE_BYTES {
                bail!("ACP NDJSON line exceeded {MAX_ACP_LINE_BYTES} bytes");
            }
            self.total_bytes = self.total_bytes.saturating_add(n);
            if self.total_bytes > MAX_ACP_TOTAL_STDOUT_BYTES {
                bail!("ACP session exceeded {MAX_ACP_TOTAL_STDOUT_BYTES} stdout bytes");
            }
            self.messages += 1;
            if self.messages > MAX_ACP_MESSAGES {
                bail!("ACP session exceeded {MAX_ACP_MESSAGES} JSON-RPC messages");
            }
            let line = String::from_utf8_lossy(&buf);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            return serde_json::from_str(trimmed)
                .with_context(|| "invalid JSON-RPC line from ACP CLI".to_owned());
        }
    }

    /// Reads until the response for `expected_id`, servicing agent requests and
    /// `session/update` notifications in between.
    async fn await_response<W: AsyncWriteExt + Unpin>(
        &mut self,
        stdin: &mut W,
        expected_id: u64,
    ) -> Result<serde_json::Value> {
        loop {
            let msg = self.read_message().await?;
            if let Some(method) = msg.get("method").and_then(serde_json::Value::as_str) {
                let method = method.to_owned();
                match msg.get("id").cloned() {
                    Some(id) if !id.is_null() => {
                        let reply = self.reject_agent_request(&method, id, msg.get("params"));
                        write_json_line(stdin, &reply).await?;
                    }
                    _ => {
                        if method == "session/update" {
                            self.apply_session_update(msg.get("params"));
                        }
                    }
                }
                continue;
            }
            if msg.get("id").and_then(serde_json::Value::as_u64) == Some(expected_id) {
                if let Some(err) = msg.get("error") {
                    bail!("ACP JSON-RPC error for id={expected_id}: {err}");
                }
                return Ok(msg.get("result").cloned().unwrap_or(serde_json::Value::Null));
            }
        }
    }

    fn reject_agent_request(
        &mut self,
        method: &str,
        id: serde_json::Value,
        params: Option<&serde_json::Value>,
    ) -> serde_json::Value {
        if method == "session/request_permission" {
            self.transcript.permission_requests_rejected += 1;
            let reject_option = params
                .and_then(|p| p.get("options"))
                .and_then(serde_json::Value::as_array)
                .and_then(|opts| {
                    opts.iter().find(|o| {
                        matches!(
                            o.get("kind").and_then(serde_json::Value::as_str),
                            Some("reject_once" | "reject_always")
                        )
                    })
                })
                .and_then(|o| o.get("optionId").cloned());
            let outcome = match reject_option {
                Some(option_id) => serde_json::json!({ "outcome": "selected", "optionId": option_id }),
                None => serde_json::json!({ "outcome": "cancelled" }),
            };
            return serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": { "outcome": outcome } });
        }
        let (code, message) = if method.starts_with("fs/") || method.starts_with("terminal/") {
            self.transcript.client_capability_requests_rejected += 1;
            (
                -32000,
                "client capability disabled by Rust Browser ACP containment",
            )
        } else {
            self.transcript.unknown_requests_rejected += 1;
            (-32601, "method not supported by Rust Browser ACP client")
        };
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        })
    }

    fn apply_session_update(&mut self, params: Option<&serde_json::Value>) {
        let Some(update) = params.and_then(|p| p.get("update")) else {
            return;
        };
        match update.get("sessionUpdate").and_then(serde_json::Value::as_str) {
            Some("agent_message_chunk") => {
                let content = update.get("content");
                let is_text = content
                    .and_then(|c| c.get("type"))
                    .and_then(serde_json::Value::as_str)
                    == Some("text");
                if let (true, Some(text)) = (
                    is_text,
                    content
                        .and_then(|c| c.get("text"))
                        .and_then(serde_json::Value::as_str),
                ) {
                    let remaining =
                        MAX_ACP_RESPONSE_TEXT_BYTES.saturating_sub(self.transcript.text.len());
                    let end = text.floor_char_boundary(text.len().min(remaining));
                    self.transcript.text.push_str(&text[..end]);
                }
            }
            Some("tool_call" | "tool_call_update") => {
                self.transcript.tool_call_updates_observed += 1;
            }
            _ => {}
        }
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(w: &mut W, val: &serde_json::Value) -> Result<()> {
    let mut line = serde_json::to_string(val)?;
    line.push('\n');
    w.write_all(line.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

// ============================================================================
// Process group, temp dir, and egress proxy guards
// ============================================================================

struct ProcessGroupGuard(Option<u32>);

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0
            && let Ok(pgid) = i32::try_from(pid)
            && pgid > 1
        {
            // SAFETY: `killpg` only sends a signal to the process group we created with
            // `process_group(0)` for this child; it does not touch Rust-managed memory.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

/// Fresh `0700` temp directory (canonicalized so Seatbelt `subpath` rules match `/private/var`).
struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    fn create() -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::env::temp_dir().join(format!("rb-acp-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .with_context(|| format!("creating ACP temp dir {}", base.display()))?;
        let path = std::fs::canonicalize(&base).unwrap_or(base);
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Loopback HTTP `CONNECT` proxy that only tunnels to exact vendor hosts on port 443,
/// re-validating every resolved IP (DNS-rebinding defense). Aborted (with all tunnels) on drop.
struct EgressProxy {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl EgressProxy {
    async fn start(allowed_hosts: Vec<String>) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .context("binding ACP egress proxy")?;
        let port = listener.local_addr()?.port();
        let allowed = Arc::new(allowed_hosts);
        let task = tokio::spawn(async move {
            let mut tunnels = JoinSet::new();
            while let Ok((sock, _)) = listener.accept().await {
                let allowed = Arc::clone(&allowed);
                tunnels.spawn(async move {
                    let _ = handle_proxy_connection(sock, &allowed).await;
                });
            }
        });
        Ok(Self { port, task })
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Decides whether a `CONNECT host:port` target is permitted by the vendor allowlist.
#[must_use]
pub fn proxy_target_allowed(target: &str, allowed_hosts: &[String]) -> Option<String> {
    let (host, port) = target.rsplit_once(':')?;
    if port != "443" {
        return None;
    }
    let host = host.trim().to_ascii_lowercase();
    if validate_public_hostname(&host).is_err() {
        return None;
    }
    allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host))
        .then_some(host)
}

async fn handle_proxy_connection(mut client: TcpStream, allowed: &[String]) -> Result<()> {
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = client.read(&mut chunk).await?;
            if n == 0 {
                bail!("proxy client closed before sending CONNECT");
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if head.len() > PROXY_HEAD_LIMIT {
                bail!("proxy request head too large");
            }
        }
    })
    .await
    .context("proxy CONNECT head timed out")??;

    let head_text = String::from_utf8_lossy(&head[..header_end]).into_owned();
    let mut parts = head_text.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let decision = if method.eq_ignore_ascii_case("CONNECT") {
        proxy_target_allowed(target, allowed)
    } else {
        None
    };
    let Some(host) = decision else {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };

    let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), 443)).await?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    }
    let mut upstream = TcpStream::connect(addrs[0]).await?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if head.len() > header_end {
        upstream.write_all(&head[header_end..]).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

// ============================================================================
// Sandbox profile builders (pure functions, unit-tested on every platform)
// ============================================================================

fn sbpl_quote(path: &Path) -> String {
    let s = path.to_string_lossy();
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// System runtime locations readable (and executable) by delegated CLIs. User home content
/// is NOT included; vendor credentials are granted per-file via `credential_paths`.
const SYSTEM_READ_EXEC_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Apple",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents",
    "/opt/homebrew",
    "/usr/local",
    "/nix/store",
    "/run/current-system/sw",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/select",
    "/dev",
];

const SYSTEM_READ_LITERALS: &[&str] = &[
    "/",
    "/etc",
    "/tmp",
    "/var",
    "/private",
    "/private/var/db/xcode_select_link",
];

const ALLOWED_MACH_SERVICES: &[&str] = &[
    // Keychain / securityd (vendor CLIs such as Claude Code store credentials in Keychain)
    "com.apple.securityd.xpc",
    "com.apple.SecurityServer",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    // libinfo (getpwuid), notifications, logging
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.notification_center",
    "com.apple.system.logger",
    "com.apple.logd",
];

/// Builds the deny-default macOS Seatbelt (SBPL) profile for a contained ACP CLI.
#[must_use]
pub fn build_seatbelt_profile(
    cwd: &Path,
    read_exec_paths: &[PathBuf],
    credential_paths: &[PathBuf],
    proxy_port: u16,
) -> String {
    let mut p = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-fork)\n\
         (allow signal (target self))\n\
         (allow process-info* (target self))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n\
         (allow ipc-posix-shm-read* (ipc-posix-name-prefix \"apple.shm.\"))\n",
    );

    let mut read_exec: Vec<String> = SYSTEM_READ_EXEC_PATHS
        .iter()
        .map(|s| sbpl_quote(Path::new(s)))
        .collect();
    read_exec.extend(read_exec_paths.iter().map(|p| sbpl_quote(p)));
    let subpaths: String = read_exec
        .iter()
        .map(|q| format!(" (subpath {q})"))
        .collect();
    p.push_str(&format!("(allow file-read*{subpaths})\n"));
    p.push_str(&format!("(allow file-map-executable{subpaths})\n"));
    p.push_str(&format!("(allow process-exec{subpaths})\n"));

    let literals: String = SYSTEM_READ_LITERALS
        .iter()
        .map(|s| format!(" (literal {})", sbpl_quote(Path::new(s))))
        .collect();
    p.push_str(&format!("(allow file-read*{literals})\n"));

    if !credential_paths.is_empty() {
        let creds: String = credential_paths
            .iter()
            .map(|c| {
                if c.is_dir() {
                    format!(" (subpath {})", sbpl_quote(c))
                } else {
                    format!(" (literal {})", sbpl_quote(c))
                }
            })
            .collect();
        p.push_str(&format!("(allow file-read*{creds})\n"));
    }

    let cwd_q = sbpl_quote(cwd);
    p.push_str(&format!("(allow file-read* (subpath {cwd_q}))\n"));
    p.push_str(&format!(
        "(allow file-write* (subpath {cwd_q}) (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n"
    ));
    p.push_str("(allow file-ioctl (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))\n");

    let services: String = ALLOWED_MACH_SERVICES
        .iter()
        .map(|s| format!(" (global-name \"{s}\")"))
        .collect();
    p.push_str(&format!("(allow mach-lookup{services})\n"));

    // Only the loopback vendor-allowlist proxy is reachable; no DNS, no other loopback
    // services (agent-control BiDi / MCP / bus), no direct internet.
    p.push_str(&format!(
        "(allow network-outbound (remote ip \"localhost:{proxy_port}\"))\n"
    ));
    p
}

/// Builds Linux bubblewrap arguments for a contained ACP CLI (everything before the binary).
///
/// Network namespacing (`--unshare-net` + a slirp/pasta vendor proxy) lands with the Pass 7
/// Linux stage; until then outbound traffic is steered through the proxy env vars only.
#[must_use]
pub fn build_bwrap_args(
    cwd: &Path,
    read_exec_paths: &[PathBuf],
    credential_paths: &[PathBuf],
) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    for sys in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/nix/store",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/localtime",
    ] {
        a.push(OsString::from("--ro-bind-try"));
        a.push(OsString::from(sys));
        a.push(OsString::from(sys));
    }
    for p in read_exec_paths.iter().chain(credential_paths) {
        a.push(OsString::from("--ro-bind-try"));
        a.push(p.as_os_str().to_owned());
        a.push(p.as_os_str().to_owned());
    }
    a.push(OsString::from("--bind"));
    a.push(cwd.as_os_str().to_owned());
    a.push(cwd.as_os_str().to_owned());
    a.push(OsString::from("--chdir"));
    a.push(cwd.as_os_str().to_owned());
    a.push(OsString::from("--"));
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_is_deny_default_and_scoped() {
        let profile = build_seatbelt_profile(
            Path::new("/private/var/folders/x/rb-acp-1"),
            &[PathBuf::from("/opt/homebrew/lib/node_modules/@zed/claude")],
            &[PathBuf::from("/Users/me/.codex/auth.json")],
            41234,
        );
        assert!(profile.starts_with("(version 1)\n(deny default)"));
        assert!(profile.contains("(remote ip \"localhost:41234\")"));
        assert!(profile.contains("(literal \"/Users/me/.codex/auth.json\")"));
        assert!(profile.contains("(allow file-write* (subpath \"/private/var/folders/x/rb-acp-1\")"));
        assert!(profile.contains("com.apple.securityd.xpc"));
        assert!(!profile.contains("(subpath \"/Users/me\")"));
        assert!(!profile.contains("network-outbound (remote ip \"localhost:*\")"));
        assert!(!profile.contains("(allow network*)"));
    }

    #[test]
    fn bwrap_args_bind_cwd_and_end_with_separator() {
        let args = build_bwrap_args(
            Path::new("/tmp/rb-acp-1"),
            &[PathBuf::from("/usr/lib/node_modules/x")],
            &[],
        );
        let joined: Vec<String> = args.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert_eq!(joined.last().map(String::as_str), Some("--"));
        assert!(joined.windows(3).any(|w| w == ["--bind", "/tmp/rb-acp-1", "/tmp/rb-acp-1"]));
        assert!(joined.windows(2).any(|w| w == ["--chdir", "/tmp/rb-acp-1"]));
        assert!(joined.windows(3).any(|w| w == ["--ro-bind-try", "/usr", "/usr"]));
        assert!(joined.iter().any(|s| s == "--unshare-pid"));
    }

    #[test]
    fn proxy_allows_only_exact_vendor_hosts_on_443() {
        let allowed = vec!["api.anthropic.com".to_owned()];
        assert_eq!(
            proxy_target_allowed("api.anthropic.com:443", &allowed).as_deref(),
            Some("api.anthropic.com")
        );
        assert!(proxy_target_allowed("API.ANTHROPIC.COM:443", &allowed).is_some());
        assert!(proxy_target_allowed("api.anthropic.com:80", &allowed).is_none());
        assert!(proxy_target_allowed("evil.example:443", &allowed).is_none());
        assert!(proxy_target_allowed("169.254.169.254:443", &allowed).is_none());
        assert!(proxy_target_allowed("127.0.0.1:443", &["127.0.0.1".to_owned()]).is_none());
    }
}
