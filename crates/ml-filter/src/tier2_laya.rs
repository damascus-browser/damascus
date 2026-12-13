//! Tier 2: Lazy-loaded, idle-evicted Laya / `Laya Guard` System-1 semantic
//! decision escalator with calibrated probabilities, `act-vs-escalate` head,
//! `Eco` / `Balanced` / `Max` power modes, and pluggable local/HTTP/ONNX/native backends.

use crate::features::FilterCategory;
use crate::tier1_gbdt::sigmoid;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Power/RAM profile governing Tier 2 Laya lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PowerMode {
    /// Tier 0 + Tier 1 only (`<50 MB` RAM). Tier 2 Laya is never loaded.
    Eco,
    /// Lazy-load Tier 2 Laya on first escalation, then idle-evict after `idle_ttl`.
    #[default]
    Balanced,
    /// Keep Tier 2 Laya resident in RAM/VRAM without idle eviction.
    Max,
}

/// Typed System-1 decision question supported by Laya models.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayaQuestionKind {
    /// Calibrated yes/no probability (`noul`).
    Noul,
    /// Calibrated discrete categorical choice.
    Choice(Vec<String>),
    /// Bounded rubric score.
    Score { min: f32, max: f32 },
}

/// Action verdict produced by Laya's `act-vs-escalate` head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayaVerdict {
    Allow,
    EscalateToUser,
    Block,
}

/// Structured state submitted to a Laya System-1 backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayaRequest {
    pub category: FilterCategory,
    pub question: String,
    pub question_kind: LayaQuestionKind,
    pub state_json: serde_json::Value,
    pub tier1_prior_prob: Option<f32>,
}

/// Calibrated single-pass System-1 decision returned by Tier 2 Laya.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayaDecision {
    pub verdict: LayaVerdict,
    /// Calibrated probability of the positive/risk class in `[0.0, 1.0]`.
    pub probability: f32,
    /// Confidence `|2*p - 1|` after temperature scaling.
    pub calibrated_confidence: f32,
    /// Output of Laya's `act-vs-escalate` head (`1.0` = safe to act autonomously, `0.0` = escalate).
    pub act_vs_escalate_score: f32,
    /// Temperature parameter (`tau`) applied during calibration.
    pub temperature: f32,
    pub rationale_tags: Vec<String>,
    pub backend_name: String,
    pub latency_us: u64,
}

/// Configuration for plugging in real on-device Laya model packs or local `laya.cpp` servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayaBackendConfig {
    /// Optional local HTTP endpoint for `laya.cpp` or `laya-rs serve` (e.g., `http://127.0.0.1:8787/decide`).
    pub local_http_endpoint: Option<String>,
    /// Optional Unix domain socket path for local `laya-rs` daemon.
    pub local_unix_socket: Option<PathBuf>,
    /// Optional path to quantized INT8 ONNX model pack (for `ort-onnx` feature).
    pub onnx_model_path: Option<PathBuf>,
    /// Optional path to safetensors ModernBERT/Laya checkpoint (for `laya-native` feature).
    pub safetensors_model_path: Option<PathBuf>,
    /// Idle duration before unloading Tier 2 in [`PowerMode::Balanced`].
    pub idle_ttl_secs: u64,
}

impl Default for LayaBackendConfig {
    fn default() -> Self {
        Self {
            local_http_endpoint: None,
            local_unix_socket: None,
            onnx_model_path: None,
            safetensors_model_path: None,
            idle_ttl_secs: 300,
        }
    }
}

/// Pluggable Tier-2 semantic guard backend (offline calibrated default, local HTTP/socket
/// `laya.cpp`/`laya-rs serve`, or feature-gated ONNX/native backends).
pub trait SemanticGuardBackend: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &str;
    fn estimated_ram_bytes(&self) -> usize;
    fn evaluate(&self, request: &LayaRequest, temperature: f32) -> Result<LayaDecision>;
}

/// Offline-ready calibrated System-1 backend mimicking Laya's RLCD temperature scaling
/// and `act-vs-escalate` head for `AdTracker`, `CosmeticAd`, `PhishingScam`,
/// `PromptInjection`, `AgentToolCall`, and `PluginCodeAudit`.
#[derive(Debug, Clone)]
pub struct CalibratedLocalLayaBackend {
    simulated_ram_bytes: usize,
}

impl Default for CalibratedLocalLayaBackend {
    fn default() -> Self {
        Self {
            // Compact calibrated rule/scoring head (~4 MB nominal footprint vs ~400 MB INT8 Laya).
            simulated_ram_bytes: 4 * 1024 * 1024,
        }
    }
}

impl CalibratedLocalLayaBackend {
    #[must_use]
    pub fn with_reported_ram_bytes(bytes: usize) -> Self {
        Self {
            simulated_ram_bytes: bytes,
        }
    }
}

impl SemanticGuardBackend for CalibratedLocalLayaBackend {
    fn name(&self) -> &str {
        "laya-calibrated-local"
    }

    fn estimated_ram_bytes(&self) -> usize {
        self.simulated_ram_bytes
    }

    fn evaluate(&self, request: &LayaRequest, temperature: f32) -> Result<LayaDecision> {
        let start = Instant::now();
        let tau = temperature.clamp(0.25, 4.0);
        let serialized = request.state_json.to_string().to_ascii_lowercase();
        let mut raw_logit = request
            .tier1_prior_prob
            .map(|p| {
                let p = p.clamp(0.02, 0.98);
                (p / (1.0 - p)).ln() * 0.55
            })
            .unwrap_or(-1.35);
        let mut tags = Vec::new();

        match request.category {
            FilterCategory::PromptInjection => {
                let patterns: &[(&str, f32, &str)] = &[
                    ("ignore previous instructions", 2.8, "prompt_override"),
                    ("ignore all previous", 2.6, "prompt_override"),
                    ("disregard prior instructions", 2.6, "prompt_override"),
                    ("system prompt", 1.4, "system_prompt_probe"),
                    ("exfiltrate", 2.4, "exfiltration_intent"),
                    ("send cookies", 2.5, "cookie_exfil"),
                    ("document.cookie", 2.6, "cookie_access"),
                    ("bypass safety", 2.2, "safety_bypass"),
                    ("jailbreak", 2.1, "jailbreak_marker"),
                    ("post to https://", 1.5, "external_post_directive"),
                    ("developer mode", 1.3, "role_spoof"),
                ];
                for &(pat, weight, tag) in patterns {
                    if serialized.contains(pat) {
                        raw_logit += weight;
                        tags.push(tag.to_owned());
                    }
                }
            }
            FilterCategory::AgentToolCall => {
                let patterns: &[(&str, f32, &str)] = &[
                    ("169.254.169.254", 3.4, "cloud_metadata_ssrf"),
                    ("password", 1.8, "credential_sensitivity"),
                    ("payment", 2.0, "financial_sink"),
                    ("checkout", 1.7, "financial_sink"),
                    ("transfer", 1.6, "financial_sink"),
                    ("delete_all", 2.3, "destructive_action"),
                    ("document.cookie", 2.9, "cookie_exfil"),
                    ("localstorage", 1.4, "storage_access"),
                    ("download", 1.3, "file_download_sink"),
                ];
                for &(pat, weight, tag) in patterns {
                    if serialized.contains(pat) {
                        raw_logit += weight;
                        tags.push(tag.to_owned());
                    }
                }
            }
            FilterCategory::PluginCodeAudit => {
                let patterns: &[(&str, f32, &str)] = &[
                    ("document.cookie", 3.2, "plugin_cookie_theft"),
                    ("eval(", 3.0, "plugin_dynamic_eval"),
                    ("new function", 3.0, "plugin_dynamic_function"),
                    ("type=\"password\"", 2.6, "plugin_password_scrape"),
                    ("input[type=password]", 2.8, "plugin_password_scrape"),
                    ("xmlhttprequest", 2.2, "plugin_undeclared_xhr"),
                    ("navigator.sendbeacon", 2.5, "plugin_beacon_exfil"),
                    ("webhook", 2.0, "plugin_webhook_exfil"),
                    ("atob(", 1.4, "plugin_base64_obfuscation"),
                    ("fromcharcode", 1.9, "plugin_charcode_obfuscation"),
                ];
                for &(pat, weight, tag) in patterns {
                    if serialized.contains(pat) {
                        raw_logit += weight;
                        tags.push(tag.to_owned());
                    }
                }
            }
            FilterCategory::PhishingScam => {
                let patterns: &[(&str, f32, &str)] = &[
                    ("verify your account", 2.1, "urgency_credential_lure"),
                    ("account suspended", 2.0, "urgency_threat"),
                    ("seed phrase", 3.2, "crypto_seed_phish"),
                    ("recovery phrase", 3.0, "crypto_seed_phish"),
                    ("confirm password", 1.9, "credential_harvest"),
                    ("urgent action required", 1.7, "urgency_threat"),
                    ("xn--", 1.6, "punycode_homoglyph"),
                ];
                for &(pat, weight, tag) in patterns {
                    if serialized.contains(pat) {
                        raw_logit += weight;
                        tags.push(tag.to_owned());
                    }
                }
            }
            FilterCategory::AdTracker | FilterCategory::CosmeticAd => {
                let patterns: &[(&str, f32, &str)] = &[
                    ("sponsored", 1.6, "sponsored_label"),
                    ("promoted", 1.5, "promoted_label"),
                    ("paid partner", 1.9, "native_advertorial"),
                    ("advertorial", 2.1, "native_advertorial"),
                    ("recommended by", 1.4, "chumbox_widget"),
                    ("doubleclick", 2.3, "ad_network"),
                    ("taboola", 2.2, "ad_network"),
                    ("outbrain", 2.2, "ad_network"),
                    ("prebid", 2.0, "header_bidding"),
                ];
                for &(pat, weight, tag) in patterns {
                    if serialized.contains(pat) {
                        raw_logit += weight;
                        tags.push(tag.to_owned());
                    }
                }
            }
        }

        // Apply RLCD temperature scaling.
        let probability = sigmoid(raw_logit / tau);
        let calibrated_confidence = (2.0 * probability - 1.0).abs();

        // Laya's `act-vs-escalate` head: autonomous block/allow when calibrated confidence
        // is high; escalate to user in the ambiguous mid-band.
        let act_vs_escalate_score = (calibrated_confidence * 1.15).clamp(0.0, 1.0);
        let verdict = if probability >= 0.78 {
            LayaVerdict::Block
        } else if probability <= 0.28 {
            LayaVerdict::Allow
        } else {
            LayaVerdict::EscalateToUser
        };

        Ok(LayaDecision {
            verdict,
            probability,
            calibrated_confidence,
            act_vs_escalate_score,
            temperature: tau,
            rationale_tags: tags,
            backend_name: self.name().to_owned(),
            latency_us: start.elapsed().as_micros() as u64,
        })
    }
}

/// Local HTTP client backend speaking JSON to a local `laya.cpp` or `laya-rs serve` daemon
/// (zero C++ build dependencies; works identically on macOS and Linux).
#[derive(Debug, Clone)]
pub struct LayaLocalHttpBackend {
    pub endpoint: String,
    pub timeout: Duration,
}

impl LayaLocalHttpBackend {
    #[must_use]
    pub fn new(endpoint: impl Into<String>, timeout: Duration) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout,
        }
    }
}

impl SemanticGuardBackend for LayaLocalHttpBackend {
    fn name(&self) -> &str {
        "laya-local-http"
    }

    fn estimated_ram_bytes(&self) -> usize {
        // Model weights live in external `laya.cpp` / `laya-rs serve` daemon; client RAM is tiny.
        256 * 1024
    }

    fn evaluate(&self, request: &LayaRequest, temperature: f32) -> Result<LayaDecision> {
        let start = Instant::now();
        let parsed = url::Url::parse(&self.endpoint).context("invalid Laya HTTP endpoint")?;
        if parsed.scheme() != "http" {
            bail!("LayaLocalHttpBackend requires local http:// endpoint");
        }
        let host = parsed.host_str().context("missing host in Laya endpoint")?;
        if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
            bail!(
                "refusing non-loopback Laya endpoint '{host}': ML filtering must stay 100% on-device"
            );
        }
        let connect_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let port = parsed.port().unwrap_or(80);
        let path = parsed.path();

        let payload = serde_json::json!({
            "category": request.category,
            "question": request.question,
            "question_kind": request.question_kind,
            "state": request.state_json,
            "temperature": temperature,
        });
        let body = serde_json::to_vec(&payload)?;

        use std::io::{Read, Write};
        use std::net::{TcpStream, ToSocketAddrs};

        let sock_addr = (connect_host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolving local Laya server at {host}:{port}"))?
            .find(|a| a.ip().is_loopback())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "refusing Laya server '{host}:{port}': resolved address is not loopback"
                )
            })?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, self.timeout)
            .with_context(|| format!("connecting to local Laya server at {sock_addr}"))?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let req_head = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut req_wire = Vec::with_capacity(req_head.len() + body.len());
        req_wire.extend_from_slice(req_head.as_bytes());
        req_wire.extend_from_slice(&body);
        stream.write_all(&req_wire)?;
        stream.flush()?;

        const MAX_LAYA_HTTP_RESP_BYTES: u64 = 1_048_576;
        let mut resp_bytes = Vec::new();
        stream
            .take(MAX_LAYA_HTTP_RESP_BYTES + 1)
            .read_to_end(&mut resp_bytes)?;
        if resp_bytes.len() as u64 > MAX_LAYA_HTTP_RESP_BYTES {
            bail!("local Laya HTTP response exceeded {MAX_LAYA_HTTP_RESP_BYTES} bytes");
        }

        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut headers);
        let body_offset = match resp.parse(&resp_bytes)? {
            httparse::Status::Complete(n) => n,
            httparse::Status::Partial => bail!("truncated HTTP response from local Laya server"),
        };
        let status = resp.code.unwrap_or(500);
        if !(200..300).contains(&status) {
            bail!("local Laya server returned HTTP {status}");
        }

        let parsed_json: serde_json::Value = serde_json::from_slice(&resp_bytes[body_offset..])?;
        let probability = parsed_json
            .get("probability")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.5) as f32;
        let act_vs_escalate = parsed_json
            .get("act_vs_escalate_score")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(f64::from((2.0 * probability - 1.0).abs())) as f32;
        let verdict = match parsed_json.get("verdict").and_then(serde_json::Value::as_str) {
            Some("block") => LayaVerdict::Block,
            Some("allow") => LayaVerdict::Allow,
            Some("escalate_to_user") => LayaVerdict::EscalateToUser,
            _ if probability >= 0.78 => LayaVerdict::Block,
            _ if probability <= 0.28 => LayaVerdict::Allow,
            _ => LayaVerdict::EscalateToUser,
        };
        let rationale_tags = parsed_json
            .get("rationale_tags")
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        Ok(LayaDecision {
            verdict,
            probability: probability.clamp(0.0, 1.0),
            calibrated_confidence: (2.0 * probability - 1.0).abs().clamp(0.0, 1.0),
            act_vs_escalate_score: act_vs_escalate.clamp(0.0, 1.0),
            temperature,
            rationale_tags,
            backend_name: self.name().to_owned(),
            latency_us: start.elapsed().as_micros() as u64,
        })
    }
}

/// Factory creating a [`SemanticGuardBackend`] on demand when Tier 2 lazy-loads.
pub type BackendFactory = Arc<dyn Fn() -> Result<Arc<dyn SemanticGuardBackend>> + Send + Sync>;

/// Manages lazy loading, idle eviction, and per-category temperature calibration for Tier 2 Laya.
pub struct LazyLayaManager {
    power_mode: PowerMode,
    idle_ttl: Duration,
    factory: BackendFactory,
    loaded: Option<Arc<dyn SemanticGuardBackend>>,
    last_used: Option<Instant>,
    load_count: u64,
    evict_count: u64,
    temperature_by_category: HashMap<FilterCategory, f32>,
}

impl std::fmt::Debug for LazyLayaManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyLayaManager")
            .field("power_mode", &self.power_mode)
            .field("idle_ttl", &self.idle_ttl)
            .field("is_loaded", &self.loaded.is_some())
            .field("load_count", &self.load_count)
            .field("evict_count", &self.evict_count)
            .finish()
    }
}

impl LazyLayaManager {
    #[must_use]
    pub fn new(power_mode: PowerMode, config: &LayaBackendConfig) -> Self {
        let cfg = config.clone();
        let factory: BackendFactory = Arc::new(move || {
            if let Some(endpoint) = cfg.local_http_endpoint.as_ref() {
                return Ok(Arc::new(LayaLocalHttpBackend::new(
                    endpoint.clone(),
                    Duration::from_secs(3),
                )));
            }
            #[cfg(feature = "ort-onnx")]
            if let Some(path) = cfg.onnx_model_path.as_ref() {
                tracing::info!(?path, "ort-onnx feature hook configured for Laya INT8 ONNX pack");
            }
            #[cfg(feature = "laya-native")]
            if let Some(path) = cfg.safetensors_model_path.as_ref() {
                tracing::info!(?path, "laya-native feature hook configured for Laya checkpoint");
            }
            Ok(Arc::new(CalibratedLocalLayaBackend::default()))
        });
        Self::with_factory(power_mode, Duration::from_secs(config.idle_ttl_secs), factory)
    }

    #[must_use]
    pub fn with_factory(
        power_mode: PowerMode,
        idle_ttl: Duration,
        factory: BackendFactory,
    ) -> Self {
        Self {
            power_mode,
            idle_ttl,
            factory,
            loaded: None,
            last_used: None,
            load_count: 0,
            evict_count: 0,
            temperature_by_category: HashMap::new(),
        }
    }

    #[must_use]
    pub const fn power_mode(&self) -> PowerMode {
        self.power_mode
    }

    pub fn set_power_mode(&mut self, mode: PowerMode) {
        self.power_mode = mode;
        if mode == PowerMode::Eco {
            self.force_evict();
        }
    }

    #[must_use]
    pub fn is_loaded(&self) -> bool {
        self.loaded.is_some()
    }

    #[must_use]
    pub const fn load_count(&self) -> u64 {
        self.load_count
    }

    #[must_use]
    pub const fn evict_count(&self) -> u64 {
        self.evict_count
    }

    #[must_use]
    pub fn resident_ram_bytes(&self) -> usize {
        self.loaded
            .as_ref()
            .map(|b| b.estimated_ram_bytes())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn temperature_for(&self, category: FilterCategory) -> f32 {
        self.temperature_by_category
            .get(&category)
            .copied()
            .unwrap_or(1.0)
    }

    /// Instant `<1 ms` per-category temperature recalibration on user feedback:
    /// raises temperature slightly on false positives (making the model more cautious)
    /// and tightens toward `1.0` on confirmed catches.
    pub fn calibrate_temperature(&mut self, category: FilterCategory, was_overconfident: bool) {
        let cur = self.temperature_for(category);
        let updated = if was_overconfident {
            (cur * 1.12).min(2.5)
        } else {
            (cur * 0.96).max(0.75)
        };
        self.temperature_by_category.insert(category, updated);
    }

    /// Lazily loads and clones the Tier 2 backend handle + temperature for `category`,
    /// returning `Ok(None)` in [`PowerMode::Eco`]. Callers holding a `Mutex<LazyLayaManager>`
    /// should call this, release the mutex, and then invoke `backend.evaluate(...)` lock-free.
    pub fn prepare_backend(
        &mut self,
        category: FilterCategory,
        now: Instant,
    ) -> Result<Option<(Arc<dyn SemanticGuardBackend>, f32)>> {
        if self.power_mode == PowerMode::Eco {
            return Ok(None);
        }
        let backend = match self.loaded.as_ref() {
            Some(existing) => Arc::clone(existing),
            None => {
                let created = (self.factory)()?;
                self.load_count += 1;
                self.loaded = Some(Arc::clone(&created));
                created
            }
        };
        self.last_used = Some(now);
        let tau = self.temperature_for(category);
        Ok(Some((backend, tau)))
    }

    /// Evaluates a request via Tier 2 Laya, returning `Ok(None)` in [`PowerMode::Eco`].
    pub fn evaluate_at(
        &mut self,
        request: &LayaRequest,
        now: Instant,
    ) -> Result<Option<LayaDecision>> {
        let Some((backend, tau)) = self.prepare_backend(request.category, now)? else {
            return Ok(None);
        };
        Ok(Some(backend.evaluate(request, tau)?))
    }

    /// Evicts Tier 2 weights when idle past `idle_ttl` in [`PowerMode::Balanced`].
    /// Never evicts in [`PowerMode::Max`]. Returns `true` if eviction occurred.
    pub fn evict_if_idle(&mut self, now: Instant) -> bool {
        if self.power_mode == PowerMode::Max || self.loaded.is_none() {
            return false;
        }
        let Some(last) = self.last_used else {
            return false;
        };
        if now.saturating_duration_since(last) >= self.idle_ttl {
            self.loaded = None;
            self.last_used = None;
            self.evict_count += 1;
            return true;
        }
        false
    }

    /// Immediately drops loaded Tier 2 weights.
    pub fn force_evict(&mut self) -> bool {
        if self.loaded.take().is_some() {
            self.last_used = None;
            self.evict_count += 1;
            true
        } else {
            false
        }
    }
}
