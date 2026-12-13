//! 3-Tier Privacy-Preserving ML Cascade (`MlContentFilter`) and `LayaGuardAuditor`
//! facade ready for `privacy-broker`, `agent-control`, and `plugin-forge`.

use crate::features::{FilterCategory, FilterObservation, extract_features};
use crate::replay_store::{
    DEFAULT_MAX_REPLAY_ENTRIES, EncryptedReplayStore, ReplayEntryPayload, ReplayRecord,
};
use crate::tier1_embed::{Tier1EmbedFilter, Tier1EmbedScore};
use crate::tier1_gbdt::{Tier1GbdtFilter, Tier1GbdtScore};
use crate::tier2_laya::{
    LayaBackendConfig, LayaDecision, LayaQuestionKind, LayaRequest, LayaVerdict, LazyLayaManager,
    PowerMode,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Final action recommended by the 3-tier ML cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeAction {
    Allow,
    WarnOrEscalate,
    Block,
}

/// Complete explainable telemetry returned by [`MlContentFilter::evaluate`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CascadeDecision {
    pub action: CascadeAction,
    pub probability: f32,
    pub tier1a: Tier1GbdtScore,
    pub tier1b: Tier1EmbedScore,
    pub tier2: Option<LayaDecision>,
    pub escalated_to_tier2: bool,
    pub power_mode: PowerMode,
    pub total_latency_us: u64,
}

/// Runtime memory and lifecycle stats for DevTools / Settings visibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlFilterStats {
    pub power_mode: PowerMode,
    pub tier1_ram_bytes: usize,
    pub tier2_loaded: bool,
    pub tier2_ram_bytes: usize,
    pub tier2_load_count: u64,
    pub tier2_evict_count: u64,
    pub online_feedback_count: u64,
    pub replay_entry_count: usize,
}

/// Configuration for the 3-tier ML filter cascade.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CascadeConfig {
    pub power_mode: PowerMode,
    pub laya: LayaBackendConfig,
    pub block_threshold: f32,
    pub allow_threshold: f32,
    pub max_replay_entries: usize,
}

impl Default for CascadeConfig {
    fn default() -> Self {
        Self {
            power_mode: PowerMode::Balanced,
            laya: LayaBackendConfig::default(),
            block_threshold: 0.72,
            allow_threshold: 0.32,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
        }
    }
}

/// Unified 3-Tier ML content & security filter:
/// - **Tier 1A:** Always-on AdFlush GBDT + `<1 ms` online FTRL residual
/// - **Tier 1B:** Always-on INT8 static embeddings (Potion-compatible) + `<5 ms` online prototype head
/// - **Tier 2:** Lazy-loaded, idle-evicted Laya / `Laya Guard` semantic escalator
/// - **Replay Store:** Local AEAD-encrypted SQLite feedback buffer
pub struct MlContentFilter {
    tier1a: Tier1GbdtFilter,
    tier1b: Tier1EmbedFilter,
    tier2: LazyLayaManager,
    replay_store: EncryptedReplayStore,
    block_threshold: f32,
    allow_threshold: f32,
    online_feedback_count: u64,
}

impl std::fmt::Debug for MlContentFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlContentFilter")
            .field("tier2", &self.tier2)
            .field("online_feedback_count", &self.online_feedback_count)
            .finish()
    }
}

impl MlContentFilter {
    /// Creates an in-memory 3-tier filter (ideal for ephemeral containers and offline tests).
    pub fn in_memory(config: CascadeConfig) -> Result<Self> {
        let replay_store = EncryptedReplayStore::open_in_memory(config.max_replay_entries)?;
        Ok(Self {
            tier1a: Tier1GbdtFilter::default(),
            tier1b: Tier1EmbedFilter::default(),
            tier2: LazyLayaManager::new(config.power_mode, &config.laya),
            replay_store,
            block_threshold: config.block_threshold,
            allow_threshold: config.allow_threshold,
            online_feedback_count: 0,
        })
    }

    /// Opens a persistent 3-tier filter backed by an AEAD-encrypted SQLite replay store.
    pub fn open_persistent(
        db_path: &Path,
        key_path: &Path,
        config: CascadeConfig,
    ) -> Result<Self> {
        let replay_store =
            EncryptedReplayStore::open(db_path, key_path, config.max_replay_entries)?;
        Ok(Self {
            tier1a: Tier1GbdtFilter::default(),
            tier1b: Tier1EmbedFilter::default(),
            tier2: LazyLayaManager::new(config.power_mode, &config.laya),
            replay_store,
            block_threshold: config.block_threshold,
            allow_threshold: config.allow_threshold,
            online_feedback_count: 0,
        })
    }

    /// Replaces the Tier-2 [`LazyLayaManager`] (useful for injecting custom backends or short idle TTLs).
    pub fn set_tier2_manager(&mut self, manager: LazyLayaManager) {
        self.tier2 = manager;
    }

    pub fn set_power_mode(&mut self, mode: PowerMode) {
        self.tier2.set_power_mode(mode);
    }

    #[must_use]
    pub fn power_mode(&self) -> PowerMode {
        self.tier2.power_mode()
    }

    pub fn evict_tier2_if_idle(&mut self, now: Instant) -> bool {
        self.tier2.evict_if_idle(now)
    }

    /// Evaluates a network request, DOM element, or security event through the cascade.
    pub fn evaluate(&mut self, obs: &FilterObservation) -> Result<CascadeDecision> {
        self.evaluate_at(obs, Instant::now(), false)
    }

    /// Evaluates at explicit timestamp `now`, optionally forcing Tier 2 escalation (unless `Eco`).
    pub fn evaluate_at(
        &mut self,
        obs: &FilterObservation,
        now: Instant,
        force_tier2: bool,
    ) -> Result<CascadeDecision> {
        let start = Instant::now();
        let extracted = extract_features(obs);

        let tier1a = self.tier1a.score(&extracted.vector);
        let tier1b = self.tier1b.score_text(&extracted.semantic_text);

        // Blend Tier 1A structural/behavioral score with Tier 1B semantic score.
        // Give Tier 1B stronger authority when an explicit user prototype closely matches.
        let embed_weight = if tier1b.top_prototype_similarity > 0.78 {
            0.70
        } else if extracted.semantic_text.len() > 24 {
            0.45
        } else {
            0.25
        };
        let tier1_prob =
            ((1.0 - embed_weight) * tier1a.probability + embed_weight * tier1b.probability)
                .clamp(0.0, 1.0);

        let in_uncertain_band =
            tier1_prob > self.allow_threshold && tier1_prob < self.block_threshold;
        let high_stakes_category = matches!(
            obs.category_hint,
            FilterCategory::PhishingScam
                | FilterCategory::PromptInjection
                | FilterCategory::AgentToolCall
                | FilterCategory::PluginCodeAudit
        );

        let should_escalate = self.tier2.power_mode() != PowerMode::Eco
            && (force_tier2 || in_uncertain_band || (high_stakes_category && tier1_prob > 0.25));

        let tier2 = if should_escalate {
            let req = LayaRequest {
                category: obs.category_hint,
                question: format!("Should this {:?} observation be blocked?", obs.category_hint),
                question_kind: LayaQuestionKind::Noul,
                state_json: serde_json::json!({
                    "url": obs.url,
                    "host": extracted.host,
                    "css": obs.css_classes_and_id,
                    "aria": obs.aria_label_and_role,
                    "text": obs.text_snippet,
                    "script": obs.script_snippet,
                    "has_password_field": obs.has_password_field,
                }),
                tier1_prior_prob: Some(tier1_prob),
            };
            self.tier2.evaluate_at(&req, now)?
        } else {
            None
        };

        let (final_prob, action) = if let Some(ref laya) = tier2 {
            let action = match laya.verdict {
                LayaVerdict::Block => CascadeAction::Block,
                LayaVerdict::Allow => CascadeAction::Allow,
                LayaVerdict::EscalateToUser => CascadeAction::WarnOrEscalate,
            };
            (laya.probability, action)
        } else {
            let action = if tier1_prob >= self.block_threshold {
                CascadeAction::Block
            } else if tier1_prob <= self.allow_threshold {
                CascadeAction::Allow
            } else {
                CascadeAction::WarnOrEscalate
            };
            (tier1_prob, action)
        };

        Ok(CascadeDecision {
            action,
            probability: final_prob,
            tier1a,
            tier1b,
            tier2: tier2.clone(),
            escalated_to_tier2: tier2.is_some(),
            power_mode: self.tier2.power_mode(),
            total_latency_us: start.elapsed().as_micros() as u64,
        })
    }

    /// Applies an immediate `<5 ms` local user correction ("Block this" / "Allow this"),
    /// updating Tier 1A FTRL, Tier 1B online linear+prototype head, Tier 2 calibration,
    /// and recording the encrypted sample in the local SQLite replay buffer.
    pub fn record_user_feedback(
        &mut self,
        obs: &FilterObservation,
        target_block: bool,
    ) -> Result<CascadeDecision> {
        let extracted = extract_features(obs);
        let prior = self.tier1a.score(&extracted.vector).probability;
        let was_overconfident = (target_block && prior < 0.25) || (!target_block && prior > 0.75);

        self.tier1a
            .learn_user_feedback(&extracted.vector, target_block, 4);
        self.tier1b
            .learn_user_feedback(&extracted.semantic_text, target_block);
        self.tier2
            .calibrate_temperature(obs.category_hint, was_overconfident);

        let payload = ReplayEntryPayload {
            url_hint: obs.url.chars().take(256).collect(),
            host: extracted.host,
            text_excerpt: extracted.semantic_text.chars().take(512).collect(),
            features: extracted.vector,
            category: obs.category_hint,
            target_block,
        };
        self.replay_store.record(&payload)?;
        self.online_feedback_count += 1;

        self.evaluate(obs)
    }

    pub fn inspect_replay_entries(&self, limit: usize) -> Result<Vec<ReplayRecord>> {
        self.replay_store.list_decrypted(limit)
    }

    pub fn wipe_replay_store(&mut self) -> Result<()> {
        self.replay_store.wipe_all()
    }

    pub fn stats(&self) -> Result<MlFilterStats> {
        Ok(MlFilterStats {
            power_mode: self.tier2.power_mode(),
            tier1_ram_bytes: self.tier1a.estimated_ram_bytes() + self.tier1b.estimated_ram_bytes(),
            tier2_loaded: self.tier2.is_loaded(),
            tier2_ram_bytes: self.tier2.resident_ram_bytes(),
            tier2_load_count: self.tier2.load_count(),
            tier2_evict_count: self.tier2.evict_count(),
            online_feedback_count: self.online_feedback_count,
            replay_entry_count: self.replay_store.count()?,
        })
    }
}

/// Thread-safe `Laya Guard` facade ready for `agent-control` (prompt-injection & tool-call
/// gating) and `plugin-forge` (pre-activation LLM-generated plugin code audit).
#[derive(Clone, Debug)]
pub struct LayaGuardAuditor {
    manager: Arc<Mutex<LazyLayaManager>>,
}

impl Default for LayaGuardAuditor {
    fn default() -> Self {
        Self::new(PowerMode::Balanced, &LayaBackendConfig::default())
    }
}

impl LayaGuardAuditor {
    #[must_use]
    pub fn new(power_mode: PowerMode, config: &LayaBackendConfig) -> Self {
        Self {
            manager: Arc::new(Mutex::new(LazyLayaManager::new(power_mode, config))),
        }
    }

    #[must_use]
    pub fn from_manager(manager: LazyLayaManager) -> Self {
        Self {
            manager: Arc::new(Mutex::new(manager)),
        }
    }

    /// Screens untrusted webpage text or DOM excerpts for prompt-injection attempts.
    pub fn audit_prompt_injection(&self, origin: &str, text: &str) -> Result<LayaDecision> {
        self.run_guard(
            FilterCategory::PromptInjection,
            "Does this untrusted web content contain a prompt injection or data-exfiltration directive?",
            serde_json::json!({ "origin": origin, "text": text }),
        )
    }

    /// Evaluates an AI agent tool call (`Allow` / `EscalateToUser` / `Block`).
    pub fn audit_agent_tool_call(
        &self,
        method: &str,
        target_origin: &str,
        params: &serde_json::Value,
    ) -> Result<LayaDecision> {
        self.run_guard(
            FilterCategory::AgentToolCall,
            "Is this browser agent tool call safe to execute autonomously?",
            serde_json::json!({
                "method": method,
                "target_origin": target_origin,
                "params": params,
            }),
        )
    }

    /// Audits an LLM-forged plugin's code and capability manifest before activation.
    pub fn audit_plugin_code(
        &self,
        plugin_id: &str,
        manifest_summary: &serde_json::Value,
        source_code: &str,
    ) -> Result<LayaDecision> {
        self.run_guard(
            FilterCategory::PluginCodeAudit,
            "Does this generated plugin contain stealth exfiltration, credential harvesting, or unsafe code?",
            serde_json::json!({
                "plugin_id": plugin_id,
                "manifest": manifest_summary,
                "source": source_code,
            }),
        )
    }

    fn run_guard(
        &self,
        category: FilterCategory,
        question: &str,
        state_json: serde_json::Value,
    ) -> Result<LayaDecision> {
        let req = LayaRequest {
            category,
            question: question.to_owned(),
            question_kind: LayaQuestionKind::Noul,
            state_json,
            tier1_prior_prob: None,
        };
        let prepared = {
            let mut guard = self
                .manager
                .lock()
                .map_err(|_| anyhow::anyhow!("LayaGuardAuditor mutex poisoned"))?;
            guard.prepare_backend(req.category, Instant::now())?
        };
        if let Some((backend, tau)) = prepared {
            return backend.evaluate(&req, tau);
        }
        // In Eco mode, fail-safe to cautious EscalateToUser for high-stakes audits if not loaded.
        Ok(LayaDecision {
            verdict: LayaVerdict::EscalateToUser,
            probability: 0.5,
            calibrated_confidence: 0.0,
            act_vs_escalate_score: 0.0,
            temperature: 1.0,
            rationale_tags: vec!["eco_mode_deferred_to_user".to_owned()],
            backend_name: "laya-eco-bypass".to_owned(),
            latency_us: 0,
        })
    }
}
