//! Pass 7 Core Browser Co-Pilot Engine (ADR-0008 v2.1 §2.5):
//!
//! 1. **Mode 1 Atomic Config-Diff Engine:**
//!    - [`ConfigDiffProposal`], [`ConfigDiffEntry`], [`ConfigGeneration`], and [`ConfigDiffLedger`].
//!    - Persists `>= 20` rollback generations in memory + atomic `0600` JSON file (`temp + rename`).
//!    - Enforces all 10 permanently human-only setting categories, monotonic privacy rules
//!      (plugins cosmetic/stricter-only; Mode-1 weakening requires untainted session + explicit
//!      red confirmation), optimistic concurrency via `base_generation`, transactional rollback
//!      via `undo_to_generation`, and the mandatory `"AI explanation (unverified)"` label.
//!
//! 2. **Mode 2 → Mode 3 Typed Handoff (`TypedDebugHandoff`):**
//!    - Browser-regenerated CSS selector (`^[A-Za-z0-9_-]{1,32}$` tokens only — never raw selector
//!      strings from page DOM or LLM prose).
//!    - Strictly allowlisted typed [`SafeCssRule`] enum (zero `url()`, zero custom properties,
//!      zero raw CSS strings).
//!    - [`TaintLineage`] enforcement forcing any Mode-2-derived customization to
//!      `@grant none | GM_addStyle`, current origin only, and zero `@connect` / `@require`.

use crate::origin_policy::validate_match_origin_pattern;
use crate::wit_host::strip_bidi_and_zw_controls;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

/// Mandatory disclaimer attached to every AI/plugin config-diff explanation (ADR-0008 v2 §2.5.D).
pub const AI_EXPLANATION_LABEL: &str = "AI explanation (unverified)";
/// Minimum rollback generations guaranteed by ADR-0008 v2 §2.5.D.
pub const MIN_ROLLBACK_GENERATIONS: usize = 20;
/// Maximum retained config generations (ring-trimmed only above this cap).
pub const MAX_STORED_GENERATIONS: usize = 32;

// ============================================================================
// 1. Mode 1 Atomic Config-Diff Engine
// ============================================================================

/// Who originated a [`ConfigDiffProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSource {
    /// Interactive Co-Pilot Mode 1 ("Configure") invoked directly by the user.
    CopilotMode1,
    /// A Plane B plugin calling `config-diff::propose-config-diff`.
    Plugin,
}

/// Classification of a configuration key under ADR-0008 v2 §2.5.D.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingPolicyClass {
    /// Permanently human-only: never proposable by Co-Pilot or plugins.
    HumanOnly,
    /// Pure cosmetic / UX preference: allowed for both Mode 1 and plugins.
    Cosmetic,
    /// Privacy/security dial with an explicit strictness ordering (`0 < 1 < ...`).
    MonotonicPrivacy,
}

/// Errors returned when validating, applying, or rolling back a [`ConfigDiffProposal`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigDiffError {
    #[error("proposal contains no setting changes")]
    EmptyProposal,
    #[error("setting '{key}' is permanently human-only ({category}) and cannot be proposed by AI or plugins")]
    HumanOnlySetting { key: String, category: &'static str },
    #[error("setting '{key}' is not on the Co-Pilot config-diff allowlist")]
    UnknownSettingKey { key: String },
    #[error("invalid value '{value}' for setting '{key}': {reason}")]
    InvalidSettingValue {
        key: String,
        value: String,
        reason: &'static str,
    },
    #[error("plugins may only propose cosmetic or stricter-privacy settings ('{key}': '{from}' -> '{to}' weakens protection)")]
    NonMonotonicPluginWeakening {
        key: String,
        from: String,
        to: String,
    },
    #[error("tainted Co-Pilot session cannot propose protection-weakening change on '{key}'")]
    TaintedWeakeningForbidden { key: String },
    #[error("protection-weakening proposal requires explicit red-sheet confirmation")]
    RedConfirmationRequired,
    #[error("stale config generation: expected base_generation={expected}, got {provided}")]
    StaleGeneration { expected: u64, provided: u64 },
    #[error("target rollback generation {0} not found in ledger")]
    GenerationNotFound(u64),
    #[error("persisting config ledger failed: {0}")]
    Persistence(String),
}

/// One proposed setting change inside a [`ConfigDiffProposal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffEntry {
    pub key: String,
    pub new_value: String,
    pub rationale: String,
    /// Always stamped with [`AI_EXPLANATION_LABEL`] when constructed or validated.
    pub explanation_label: String,
}

impl ConfigDiffEntry {
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        new_value: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            new_value: new_value.into(),
            rationale: strip_bidi_and_zw_controls(&rationale.into()),
            explanation_label: AI_EXPLANATION_LABEL.to_owned(),
        }
    }
}

/// A validated or candidate multi-key configuration diff proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffProposal {
    pub base_generation: u64,
    pub source: ProposalSource,
    pub tainted: bool,
    pub entries: Vec<ConfigDiffEntry>,
    /// Mandatory label displayed above all AI/plugin rationales.
    pub explanation_label: String,
    /// `true` whenever any entry weakens a monotonic privacy/security setting (Mode 1 untainted only).
    pub requires_red_confirmation: bool,
    /// Keys that weaken protection (populated during validation).
    pub weakening_keys: Vec<String>,
}

impl ConfigDiffProposal {
    /// Builds a new proposal with the mandatory `"AI explanation (unverified)"` label.
    #[must_use]
    pub fn new(
        base_generation: u64,
        source: ProposalSource,
        tainted: bool,
        entries: Vec<ConfigDiffEntry>,
    ) -> Self {
        let entries = entries
            .into_iter()
            .map(|mut e| {
                e.rationale = strip_bidi_and_zw_controls(&e.rationale);
                e.explanation_label = AI_EXPLANATION_LABEL.to_owned();
                e
            })
            .collect();
        Self {
            base_generation,
            source,
            tainted,
            entries,
            explanation_label: AI_EXPLANATION_LABEL.to_owned(),
            requires_red_confirmation: false,
            weakening_keys: Vec::new(),
        }
    }
}

/// One immutable snapshot in the [`ConfigDiffLedger`] rollback history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGeneration {
    pub generation: u64,
    pub settings: BTreeMap<String, String>,
    pub summary: String,
    pub explanation_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLedger {
    current_generation: u64,
    generations: Vec<ConfigGeneration>,
}

/// Checks whether `key` belongs to any of the 10 permanently human-only setting categories
/// (ADR-0008 v2 §2.5.D) and returns the category name if blocked.
#[must_use]
pub fn human_only_category_for_key(key: &str) -> Option<&'static str> {
    let k = key.trim().to_ascii_lowercase();
    // 1. LLM endpoints / provider config / ACP binaries
    if k.starts_with("llm.")
        || k.starts_with("copilot.endpoint")
        || k.starts_with("copilot.provider")
        || k.starts_with("copilot.acp")
        || k.ends_with(".endpoint")
        || k.ends_with(".acp_binary")
    {
        return Some("llm-endpoints-and-acp-binaries");
    }
    // 2. API keys / credentials / KeePassXC / passkeys
    if k.contains("api_key")
        || k.contains("secret")
        || k.contains("password")
        || k.contains("token")
        || k.starts_with("credentials.")
        || k.starts_with("keepassxc.")
        || k.starts_with("passkeys.")
    {
        return Some("api-keys-and-credentials");
    }
    // 3. MCP / BiDi enablement, scopes, and sink_policy
    if k.starts_with("mcp.")
        || k.starts_with("bidi.")
        || k.starts_with("agent.")
        || k.contains("sink_policy")
        || k.contains("require_auth")
    {
        return Some("mcp-bidi-scopes-and-sink-policy");
    }
    // 4. Plugin & userscript grants or installs
    if k.starts_with("plugins.") || k.starts_with("userscripts.") || k.starts_with("forge.") {
        return Some("plugin-and-userscript-grants");
    }
    // 5. Proxy, DoH resolver, and TLS/cert settings
    if k.starts_with("proxy.")
        || k.starts_with("doh.")
        || k.starts_with("dns.")
        || k.starts_with("tls.")
        || k.starts_with("certs.")
    {
        return Some("proxy-doh-and-tls");
    }
    // 6. Search engine
    if k.starts_with("search.") || k == "omnibox.search_engine" {
        return Some("search-engine");
    }
    // 7. Homepage & new-tab URL
    if k == "homepage"
        || k == "new_tab_url"
        || k.starts_with("startup.homepage")
        || k.starts_with("startup.new_tab")
    {
        return Some("homepage-and-new-tab-url");
    }
    // 8. Download directory
    if k.starts_with("downloads.") || k == "download_dir" {
        return Some("download-directory");
    }
    // 9. Safe mode
    if k == "safe_mode" || k == "security.safe_mode" || k.ends_with(".safe_mode") {
        return Some("safe-mode");
    }
    // 10. Update channel, sync/telemetry endpoints, and approve/deny keybindings
    if k.starts_with("update.")
        || k.starts_with("sync.")
        || k.starts_with("telemetry.")
        || k.starts_with("keybindings.approve")
        || k.starts_with("keybindings.deny")
    {
        return Some("update-channel-sync-telemetry-and-security-keybindings");
    }
    None
}

/// Classifies an allowlisted key and validates/ranks its value.
/// Returns `(SettingPolicyClass, Option<strictness_rank>)`.
fn classify_and_validate_setting(
    key: &str,
    value: &str,
) -> Result<(SettingPolicyClass, Option<u8>), ConfigDiffError> {
    if let Some(category) = human_only_category_for_key(key) {
        return Err(ConfigDiffError::HumanOnlySetting {
            key: key.to_owned(),
            category,
        });
    }
    let k = key.trim();
    let v = value.trim();
    match k {
        // Cosmetic preferences
        "theme.mode" => match v {
            "system" | "light" | "dark" => Ok((SettingPolicyClass::Cosmetic, None)),
            _ => Err(ConfigDiffError::InvalidSettingValue {
                key: k.to_owned(),
                value: v.to_owned(),
                reason: "expected 'system', 'light', or 'dark'",
            }),
        },
        "chrome.bookmarks_bar"
        | "chrome.compact_tabs"
        | "chrome.reduced_motion"
        | "chrome.high_contrast" => match v {
            "true" | "false" => Ok((SettingPolicyClass::Cosmetic, None)),
            _ => Err(ConfigDiffError::InvalidSettingValue {
                key: k.to_owned(),
                value: v.to_owned(),
                reason: "expected 'true' or 'false'",
            }),
        },
        "font.scale" => {
            let parsed: f32 = v
                .parse()
                .map_err(|_| ConfigDiffError::InvalidSettingValue {
                    key: k.to_owned(),
                    value: v.to_owned(),
                    reason: "expected float in 0.75..=2.0",
                })?;
            if parsed.is_finite() && (0.75..=2.0).contains(&parsed) {
                Ok((SettingPolicyClass::Cosmetic, None))
            } else {
                Err(ConfigDiffError::InvalidSettingValue {
                    key: k.to_owned(),
                    value: v.to_owned(),
                    reason: "expected float in 0.75..=2.0",
                })
            }
        }
        // Monotonic privacy/security dials (higher rank = stricter protection)
        "privacy.tier" => match v {
            "balanced" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(1))),
            "strict" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(2))),
            "paranoid" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(3))),
            _ => Err(ConfigDiffError::InvalidSettingValue {
                key: k.to_owned(),
                value: v.to_owned(),
                reason: "expected 'balanced', 'strict', or 'paranoid'",
            }),
        },
        "fingerprint.level" => match v {
            "0" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(0))),
            "1" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(1))),
            "2" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(2))),
            "3" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(3))),
            "4" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(4))),
            _ => Err(ConfigDiffError::InvalidSettingValue {
                key: k.to_owned(),
                value: v.to_owned(),
                reason: "expected '0'..'4'",
            }),
        },
        "ml.power_mode" => match v {
            "eco" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(1))),
            "balanced" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(2))),
            "max" => Ok((SettingPolicyClass::MonotonicPrivacy, Some(3))),
            _ => Err(ConfigDiffError::InvalidSettingValue {
                key: k.to_owned(),
                value: v.to_owned(),
                reason: "expected 'eco', 'balanced', or 'max'",
            }),
        },
        _ => Err(ConfigDiffError::UnknownSettingKey { key: k.to_owned() }),
    }
}

/// Default initial browser configuration baseline for a new [`ConfigDiffLedger`].
#[must_use]
pub fn default_copilot_settings() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("theme.mode".to_owned(), "system".to_owned()),
        ("chrome.bookmarks_bar".to_owned(), "false".to_owned()),
        ("chrome.compact_tabs".to_owned(), "false".to_owned()),
        ("chrome.reduced_motion".to_owned(), "false".to_owned()),
        ("chrome.high_contrast".to_owned(), "false".to_owned()),
        ("font.scale".to_owned(), "1.0".to_owned()),
        ("privacy.tier".to_owned(), "strict".to_owned()),
        ("fingerprint.level".to_owned(), "2".to_owned()),
        ("ml.power_mode".to_owned(), "balanced".to_owned()),
    ])
}

/// Transactional, generation-versioned configuration ledger retaining `>= 20` rollback snapshots
/// in memory and (optionally) in an atomic `0600` JSON file.
#[derive(Debug, Clone)]
pub struct ConfigDiffLedger {
    current_generation: u64,
    generations: Vec<ConfigGeneration>,
    persist_path: Option<PathBuf>,
}

impl ConfigDiffLedger {
    /// Creates an in-memory ledger initialized with `initial_settings` at generation `0`.
    #[must_use]
    pub fn in_memory(initial_settings: BTreeMap<String, String>) -> Self {
        Self {
            current_generation: 0,
            generations: vec![ConfigGeneration {
                generation: 0,
                settings: initial_settings,
                summary: "Initial configuration baseline".to_owned(),
                explanation_label: AI_EXPLANATION_LABEL.to_owned(),
            }],
            persist_path: None,
        }
    }

    /// Opens or creates a file-backed ledger persisted atomically via temp-file + rename (`0600`).
    pub fn open_file(
        path: impl AsRef<Path>,
        initial_settings: BTreeMap<String, String>,
    ) -> Result<Self, ConfigDiffError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| ConfigDiffError::Persistence(format!("reading {}: {e}", path.display())))?;
            let persisted: PersistedLedger = serde_json::from_str(&raw)
                .map_err(|e| ConfigDiffError::Persistence(format!("parsing {}: {e}", path.display())))?;
            if persisted.generations.is_empty() {
                return Err(ConfigDiffError::Persistence(
                    "persisted config ledger has zero generations".to_owned(),
                ));
            }
            return Ok(Self {
                current_generation: persisted.current_generation,
                generations: persisted.generations,
                persist_path: Some(path),
            });
        }
        let ledger = Self {
            persist_path: Some(path),
            ..Self::in_memory(initial_settings)
        };
        ledger.persist_atomic()?;
        Ok(ledger)
    }

    #[must_use]
    pub const fn current_generation(&self) -> u64 {
        self.current_generation
    }

    #[must_use]
    pub fn current_settings(&self) -> &BTreeMap<String, String> {
        self.generations
            .iter()
            .rev()
            .find(|g| g.generation == self.current_generation)
            .or_else(|| self.generations.last())
            .map(|g| &g.settings)
            .expect("ConfigDiffLedger always has at least one generation")
    }

    #[must_use]
    pub fn history(&self) -> &[ConfigGeneration] {
        &self.generations
    }

    /// Validates a proposal against the current generation, monotonic privacy rules, taint
    /// constraints, and the 10 permanently human-only categories, returning a normalized copy
    /// with `requires_red_confirmation` and `weakening_keys` populated.
    pub fn validate_proposal(
        &self,
        proposal: &ConfigDiffProposal,
    ) -> Result<ConfigDiffProposal, ConfigDiffError> {
        if proposal.entries.is_empty() {
            return Err(ConfigDiffError::EmptyProposal);
        }
        if proposal.base_generation != self.current_generation {
            return Err(ConfigDiffError::StaleGeneration {
                expected: self.current_generation,
                provided: proposal.base_generation,
            });
        }

        let current = self.current_settings();
        let mut normalized = proposal.clone();
        normalized.explanation_label = AI_EXPLANATION_LABEL.to_owned();
        normalized.requires_red_confirmation = false;
        normalized.weakening_keys.clear();

        for entry in &mut normalized.entries {
            entry.rationale = strip_bidi_and_zw_controls(&entry.rationale);
            entry.explanation_label = AI_EXPLANATION_LABEL.to_owned();

            let (class, new_rank) = classify_and_validate_setting(&entry.key, &entry.new_value)?;
            if class == SettingPolicyClass::MonotonicPrivacy {
                let old_val = current
                    .get(&entry.key)
                    .map(String::as_str)
                    .unwrap_or_default();
                let old_rank = if old_val.is_empty() {
                    None
                } else {
                    classify_and_validate_setting(&entry.key, old_val)
                        .ok()
                        .and_then(|(_, r)| r)
                };
                if let (Some(old_r), Some(new_r)) = (old_rank, new_rank)
                    && new_r < old_r
                {
                    match proposal.source {
                        ProposalSource::Plugin => {
                            return Err(ConfigDiffError::NonMonotonicPluginWeakening {
                                key: entry.key.clone(),
                                from: old_val.to_owned(),
                                to: entry.new_value.clone(),
                            });
                        }
                        ProposalSource::CopilotMode1 => {
                            if proposal.tainted {
                                return Err(ConfigDiffError::TaintedWeakeningForbidden {
                                    key: entry.key.clone(),
                                });
                            }
                            normalized.requires_red_confirmation = true;
                            normalized.weakening_keys.push(entry.key.clone());
                        }
                    }
                }
            }
        }

        Ok(normalized)
    }

    /// Atomically applies a validated proposal, incrementing `current_generation` and retaining
    /// up to [`MAX_STORED_GENERATIONS`] (`>= 20`) snapshots.
    ///
    /// If the proposal weakens protection (`requires_red_confirmation`), `red_confirmation_ack`
    /// MUST be `true`.
    pub fn apply_proposal(
        &mut self,
        proposal: &ConfigDiffProposal,
        red_confirmation_ack: bool,
    ) -> Result<ConfigGeneration, ConfigDiffError> {
        let validated = self.validate_proposal(proposal)?;
        if validated.requires_red_confirmation && !red_confirmation_ack {
            return Err(ConfigDiffError::RedConfirmationRequired);
        }

        let mut next_settings = self.current_settings().clone();
        let mut changed_keys = Vec::with_capacity(validated.entries.len());
        for entry in &validated.entries {
            next_settings.insert(entry.key.clone(), entry.new_value.clone());
            changed_keys.push(format!("{}={}", entry.key, entry.new_value));
        }

        let next_gen = self.current_generation.saturating_add(1);
        let snapshot = ConfigGeneration {
            generation: next_gen,
            settings: next_settings,
            summary: format!("Applied: {}", changed_keys.join(", ")),
            explanation_label: AI_EXPLANATION_LABEL.to_owned(),
        };

        let mut next_history = self.generations.clone();
        next_history.push(snapshot.clone());
        if next_history.len() > MAX_STORED_GENERATIONS {
            let excess = next_history.len() - MAX_STORED_GENERATIONS;
            next_history.drain(0..excess);
        }

        // Persist before committing in-memory state so persistence failure leaves ledger untouched.
        let prev_gen = self.current_generation;
        let prev_history = std::mem::replace(&mut self.generations, next_history);
        self.current_generation = next_gen;
        if let Err(err) = self.persist_atomic() {
            self.current_generation = prev_gen;
            self.generations = prev_history;
            return Err(err);
        }
        Ok(snapshot)
    }

    /// Rolls back to any retained historical `target_generation` by creating a new monotonic
    /// generation carrying that snapshot's exact settings (never loses audit history).
    pub fn undo_to_generation(
        &mut self,
        target_generation: u64,
    ) -> Result<ConfigGeneration, ConfigDiffError> {
        let target = self
            .generations
            .iter()
            .find(|g| g.generation == target_generation)
            .cloned()
            .ok_or(ConfigDiffError::GenerationNotFound(target_generation))?;

        let next_gen = self.current_generation.saturating_add(1);
        let restored = ConfigGeneration {
            generation: next_gen,
            settings: target.settings,
            summary: format!("Rolled back to generation {target_generation}"),
            explanation_label: AI_EXPLANATION_LABEL.to_owned(),
        };

        let prev_gen = self.current_generation;
        let mut next_history = self.generations.clone();
        next_history.push(restored.clone());
        if next_history.len() > MAX_STORED_GENERATIONS {
            let excess = next_history.len() - MAX_STORED_GENERATIONS;
            next_history.drain(0..excess);
        }
        let prev_history = std::mem::replace(&mut self.generations, next_history);
        self.current_generation = next_gen;
        if let Err(err) = self.persist_atomic() {
            self.current_generation = prev_gen;
            self.generations = prev_history;
            return Err(err);
        }
        Ok(restored)
    }

    fn persist_atomic(&self) -> Result<(), ConfigDiffError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ConfigDiffError::Persistence(format!("creating {}: {e}", parent.display()))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let data = serde_json::to_vec_pretty(&PersistedLedger {
            current_generation: self.current_generation,
            generations: self.generations.clone(),
        })
        .map_err(|e| ConfigDiffError::Persistence(format!("serializing ledger: {e}")))?;

        let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| ConfigDiffError::Persistence(format!("opening temp file: {e}")))?;
            f.write_all(&data)
                .and_then(|()| f.sync_all())
                .map_err(|e| ConfigDiffError::Persistence(format!("writing temp file: {e}")))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp, &data)
                .map_err(|e| ConfigDiffError::Persistence(format!("writing temp file: {e}")))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| ConfigDiffError::Persistence(format!("atomic rename: {e}")))?;
        Ok(())
    }
}

// ============================================================================
// 2. Mode 2 -> Mode 3 Typed Handoff & Taint Lineage Capping (ADR-0008 v2 Q1)
// ============================================================================

/// Tracks whether a Mode-3 customization descended from a tainted Mode-2 debugging session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLineage {
    /// Fresh user-only session with no ingested page content.
    Untainted,
    /// Descended from Mode 2 ("Debug This Page") on `source_origin`: hard-capped to
    /// `@grant none | GM_addStyle`, `source_origin` only, zero `@connect` / `@require`.
    TaintedFromMode2 { source_origin: String },
}

/// Errors returned when validating a [`TypedDebugHandoff`] or derived script grants.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HandoffError {
    #[error("invalid selector token '{0}': must match ^[A-Za-z0-9_-]{{1,32}}$")]
    InvalidSelectorToken(String),
    #[error("invalid HTML tag '{0}': must be lowercase ASCII [a-z][a-z0-9-]{{0,31}}")]
    InvalidTagName(String),
    #[error("selector must have between 1 and 8 segments")]
    InvalidSelectorDepth,
    #[error("invalid CSS hex color '{0}': expected #RGB or #RRGGBB")]
    InvalidHexColor(String),
    #[error("invalid handoff origin '{0}': {1}")]
    InvalidOrigin(String, String),
    #[error("tainted Mode-2 lineage forbids grant '{0}' (only 'none' or 'GM_addStyle' allowed)")]
    TaintedGrantForbidden(String),
    #[error("tainted Mode-2 lineage forbids origin '{requested}' (must stay on '{allowed}')")]
    TaintedOriginEscape { requested: String, allowed: String },
    #[error("tainted Mode-2 lineage forbids @connect and @require directives")]
    TaintedExternalDependencyForbidden,
}

/// Validates a single CSS `id` or `class` token strictly against `^[A-Za-z0-9_-]{1,32}$`.
pub fn validate_selector_ident(token: &str) -> Result<(), HandoffError> {
    if token.is_empty()
        || token.len() > 32
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(HandoffError::InvalidSelectorToken(token.to_owned()));
    }
    Ok(())
}

/// One structured segment of a browser-regenerated CSS selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectorSegment {
    pub tag: String,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub nth_of_type: Option<u32>,
}

/// Browser-regenerated CSS selector — cannot carry arbitrary raw CSS, attributes, or strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegeneratedSelector {
    segments: Vec<SelectorSegment>,
}

impl RegeneratedSelector {
    /// Validates and constructs a [`RegeneratedSelector`] from structured DOM segments.
    pub fn try_new(segments: Vec<SelectorSegment>) -> Result<Self, HandoffError> {
        if segments.is_empty() || segments.len() > 8 {
            return Err(HandoffError::InvalidSelectorDepth);
        }
        for seg in &segments {
            if seg.tag.is_empty()
                || seg.tag.len() > 32
                || !seg.tag.as_bytes()[0].is_ascii_lowercase()
                || !seg
                    .tag
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(HandoffError::InvalidTagName(seg.tag.clone()));
            }
            if let Some(ref id) = seg.id {
                validate_selector_ident(id)?;
            }
            if seg.classes.len() > 4 {
                return Err(HandoffError::InvalidSelectorToken(
                    "more than 4 classes on one segment".to_owned(),
                ));
            }
            for cls in &seg.classes {
                validate_selector_ident(cls)?;
            }
            if seg.nth_of_type == Some(0) {
                return Err(HandoffError::InvalidSelectorToken(
                    "nth-of-type must be >= 1".to_owned(),
                ));
            }
        }
        Ok(Self { segments })
    }

    /// Renders a clean, canonical CSS selector string guaranteed free of arbitrary CSS syntax.
    #[must_use]
    pub fn to_css(&self) -> String {
        self.segments
            .iter()
            .map(|seg| {
                let mut part = seg.tag.clone();
                if let Some(ref id) = seg.id {
                    part.push('#');
                    part.push_str(id);
                }
                for cls in &seg.classes {
                    part.push('.');
                    part.push_str(cls);
                }
                if let Some(n) = seg.nth_of_type {
                    part.push_str(&format!(":nth-of-type({n})"));
                }
                part
            })
            .collect::<Vec<_>>()
            .join(" > ")
    }
}

/// Allowlisted `display` keywords for [`SafeCssRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SafeCssDisplay {
    None,
    Block,
    Flex,
    Grid,
    InlineBlock,
}

impl SafeCssDisplay {
    const fn as_css(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Block => "block",
            Self::Flex => "flex",
            Self::Grid => "grid",
            Self::InlineBlock => "inline-block",
        }
    }
}

/// Strictly typed CSS declaration allowlist (ADR-0008 v2 Q1):
/// ZERO `url()`, ZERO custom properties (`--*`), ZERO `content`, ZERO `font-family`, ZERO raw strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "prop", content = "val", rename_all = "kebab-case")]
pub enum SafeCssRule {
    Display(SafeCssDisplay),
    MaxWidthPx(u16),
    MarginInlineAuto,
    PaddingPx(u16),
    FontSizePx(u16),
    LineHeightTenths(u8),
    ColorHex(String),
    BackgroundHex(String),
    OpacityPercent(u8),
    VisibilityHidden,
}

fn validate_hex_color(hex: &str) -> Result<&str, HandoffError> {
    let trimmed = hex.trim();
    let digits = trimmed
        .strip_prefix('#')
        .ok_or_else(|| HandoffError::InvalidHexColor(hex.to_owned()))?;
    if (digits.len() == 3 || digits.len() == 6) && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed)
    } else {
        Err(HandoffError::InvalidHexColor(hex.to_owned()))
    }
}

impl SafeCssRule {
    /// Validates and renders one safe CSS declaration (`property: value;`).
    pub fn to_css_declaration(&self) -> Result<String, HandoffError> {
        match self {
            Self::Display(d) => Ok(format!("display: {} !important;", d.as_css())),
            Self::MaxWidthPx(px) => Ok(format!("max-width: {}px !important;", (*px).clamp(160, 4096))),
            Self::MarginInlineAuto => Ok("margin-inline: auto !important;".to_owned()),
            Self::PaddingPx(px) => Ok(format!("padding: {}px !important;", (*px).min(256))),
            Self::FontSizePx(px) => Ok(format!("font-size: {}px !important;", (*px).clamp(10, 72))),
            Self::LineHeightTenths(t) => {
                let clamped = (*t).clamp(10, 30);
                Ok(format!(
                    "line-height: {}.{} !important;",
                    clamped / 10,
                    clamped % 10
                ))
            }
            Self::ColorHex(hex) => Ok(format!("color: {} !important;", validate_hex_color(hex)?)),
            Self::BackgroundHex(hex) => Ok(format!(
                "background-color: {} !important;",
                validate_hex_color(hex)?
            )),
            Self::OpacityPercent(pct) => {
                let clamped = (*pct).min(100);
                Ok(format!("opacity: {:.2} !important;", f32::from(clamped) / 100.0))
            }
            Self::VisibilityHidden => Ok("visibility: hidden !important;".to_owned()),
        }
    }
}

/// Typed, prompt-injection-resistant Mode 2 → Mode 3 handoff envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedDebugHandoff {
    pub source_origin: String,
    pub lineage: TaintLineage,
    pub selector: RegeneratedSelector,
    pub rules: Vec<SafeCssRule>,
}

impl TypedDebugHandoff {
    /// Builds a validated tainted Mode-2 → Mode-3 handoff for `page_url`.
    pub fn from_mode2(
        page_url: &str,
        selector: RegeneratedSelector,
        rules: Vec<SafeCssRule>,
    ) -> Result<Self, HandoffError> {
        let parsed = Url::parse(page_url)
            .map_err(|e| HandoffError::InvalidOrigin(page_url.to_owned(), e.to_string()))?;
        let origin = parsed.origin().ascii_serialization();
        validate_match_origin_pattern(&origin)
            .map_err(|reason| HandoffError::InvalidOrigin(origin.clone(), reason))?;
        for rule in &rules {
            let _ = rule.to_css_declaration()?;
        }
        Ok(Self {
            source_origin: origin.clone(),
            lineage: TaintLineage::TaintedFromMode2 {
                source_origin: origin,
            },
            selector,
            rules,
        })
    }

    /// Enforces ADR-0008 v2 Q1 taint-lineage capability caps on any script/plugin derived from
    /// this handoff: `@grant` strictly `none | GM_addStyle`, `@match` strictly `source_origin`,
    /// and zero `@connect` / `@require`.
    pub fn validate_derived_grants(
        &self,
        requested_grants: &[&str],
        requested_origins: &[&str],
        requested_connects: &[&str],
        requested_requires: &[&str],
    ) -> Result<(), HandoffError> {
        let TaintLineage::TaintedFromMode2 { ref source_origin } = self.lineage else {
            return Ok(());
        };
        if !requested_connects.is_empty() || !requested_requires.is_empty() {
            return Err(HandoffError::TaintedExternalDependencyForbidden);
        }
        for grant in requested_grants {
            if !matches!(*grant, "none" | "GM_addStyle") {
                return Err(HandoffError::TaintedGrantForbidden((*grant).to_owned()));
            }
        }
        for origin in requested_origins {
            let normalized = origin.trim().trim_end_matches("/*").trim_end_matches('/');
            if !normalized.eq_ignore_ascii_case(source_origin) {
                return Err(HandoffError::TaintedOriginEscape {
                    requested: (*origin).to_owned(),
                    allowed: source_origin.clone(),
                });
            }
        }
        Ok(())
    }

    /// Renders pure Tier-0 CSS for this typed handoff.
    pub fn render_css(&self) -> Result<String, HandoffError> {
        let mut decls = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            decls.push(rule.to_css_declaration()?);
        }
        Ok(format!("{} {{ {} }}", self.selector.to_css(), decls.join(" ")))
    }

    /// Emits a minimal, zero-network `@grant GM_addStyle` userscript draft scoped strictly to
    /// `source_origin/*`.
    pub fn to_safe_userscript_draft(&self, script_name: &str) -> Result<String, HandoffError> {
        let clean_name = strip_bidi_and_zw_controls(script_name)
            .replace(['\r', '\n'], " ")
            .trim()
            .to_owned();
        let clean_name = if clean_name.is_empty() {
            "Site Style Tweak".to_owned()
        } else {
            clean_name
        };
        let css = self.render_css()?;
        let css_json = serde_json::to_string(&css).unwrap_or_else(|_| "\"\"".to_owned());
        Ok(format!(
            "// ==UserScript==\n\
             // @name         {clean_name}\n\
             // @namespace    https://rustinet-explorer.local/copilot\n\
             // @version      0.1.0\n\
             // @match        {}/*\n\
             // @run-at       document-idle\n\
             // @grant        GM_addStyle\n\
             // @noframes\n\
             // ==/UserScript==\n\
             GM_addStyle({css_json});\n",
            self.source_origin
        ))
    }
}
