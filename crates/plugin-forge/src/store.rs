//! Content-addressed SHA-256 revision store (`plugins/<id>/vN`), 3-trap
//! auto-disable circuit breaker, 1-click rollback, and `--safe-mode` bypass.

use crate::manifest::PluginManifest;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Number of consecutive runtime traps before the circuit breaker auto-disables a plugin.
pub const CIRCUIT_BREAKER_TRAP_LIMIT: u32 = 3;

/// Immutable content-addressed plugin revision stored on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRevision {
    pub version_num: u32,
    pub sha256: String,
    pub created_at_ms: u64,
    pub manifest: PluginManifest,
    pub stripped_js: String,
    pub css_source: Option<String>,
    pub has_wasm: bool,
}

/// Active state and circuit-breaker ledger for one installed plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginStateRecord {
    pub plugin_id: String,
    pub enabled: bool,
    pub active_version: u32,
    pub consecutive_traps: u32,
    pub disabled_reason: Option<String>,
    pub revisions: Vec<PluginRevision>,
}

/// Persistent revision store managing forged plugins, rollback, circuit breaking, and `--safe-mode`.
#[derive(Debug, Clone)]
pub struct PluginStore {
    root_dir: PathBuf,
    safe_mode: bool,
    plugins: BTreeMap<String, PluginStateRecord>,
}

impl PluginStore {
    /// Opens or initializes a plugin revision store under `root_dir` (`0700`).
    /// When `safe_mode == true` (`--safe-mode`), all user plugins are bypassed without deleting them.
    pub fn open(root_dir: &Path, safe_mode: bool) -> Result<Self> {
        std::fs::create_dir_all(root_dir)
            .with_context(|| format!("creating plugin store dir {}", root_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(root_dir, std::fs::Permissions::from_mode(0o700));
        }
        let mut store = Self {
            root_dir: root_dir.to_path_buf(),
            safe_mode,
            plugins: BTreeMap::new(),
        };
        store.reload_from_disk()?;
        Ok(store)
    }

    #[must_use]
    pub const fn is_safe_mode(&self) -> bool {
        self.safe_mode
    }

    pub fn set_safe_mode(&mut self, safe_mode: bool) {
        self.safe_mode = safe_mode;
    }

    /// Commits a new immutable SHA-256 content-addressed revision (`v1`, `v2`, ...)
    /// and sets it as the active revision for `manifest.id`.
    pub fn commit_revision(
        &mut self,
        manifest: PluginManifest,
        stripped_js: String,
        css_source: Option<String>,
        wasm_bytes: Option<&[u8]>,
    ) -> Result<PluginRevision> {
        manifest.validate_hard_security_invariants()?;
        let plugin_id = manifest.id.clone();

        let manifest_toml = manifest.to_toml_string()?;
        let sha256 = compute_revision_sha256(
            &manifest_toml,
            &stripped_js,
            css_source.as_deref().unwrap_or(""),
            wasm_bytes.unwrap_or(&[]),
        );

        let next_version = self
            .plugins
            .get(&plugin_id)
            .and_then(|rec| rec.revisions.last().map(|r| r.version_num + 1))
            .unwrap_or(1);

        let rev_dir = self
            .root_dir
            .join(&plugin_id)
            .join(format!("v{next_version}"));
        std::fs::create_dir_all(&rev_dir)?;

        std::fs::write(rev_dir.join("plugin.toml"), &manifest_toml)?;
        std::fs::write(rev_dir.join("plugin.js"), &stripped_js)?;
        if let Some(ref css) = css_source {
            std::fs::write(rev_dir.join("plugin.css"), css)?;
        }
        if let Some(wasm) = wasm_bytes {
            std::fs::write(rev_dir.join("plugin.wasm"), wasm)?;
        }
        std::fs::write(rev_dir.join("SHA256"), &sha256)?;

        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let revision = PluginRevision {
            version_num: next_version,
            sha256,
            created_at_ms,
            manifest,
            stripped_js,
            css_source,
            has_wasm: wasm_bytes.is_some(),
        };

        let record = self
            .plugins
            .entry(plugin_id.clone())
            .or_insert_with(|| PluginStateRecord {
                plugin_id: plugin_id.clone(),
                enabled: true,
                active_version: next_version,
                consecutive_traps: 0,
                disabled_reason: None,
                revisions: Vec::new(),
            });
        record.revisions.push(revision.clone());
        record.active_version = next_version;
        record.enabled = true;
        record.consecutive_traps = 0;
        record.disabled_reason = None;

        self.persist_state(&plugin_id)?;
        Ok(revision)
    }

    /// Returns currently runnable plugins. Always returns empty in `--safe-mode`!
    #[must_use]
    pub fn active_plugins(&self) -> Vec<&PluginRevision> {
        if self.safe_mode {
            return Vec::new();
        }
        self.plugins
            .values()
            .filter(|rec| rec.enabled)
            .filter_map(|rec| {
                rec.revisions
                    .iter()
                    .find(|r| r.version_num == rec.active_version)
            })
            .collect()
    }

    /// Reads the raw `.wasm` artifact for a plugin's active revision, if any.
    pub fn read_active_wasm(&self, plugin_id: &str) -> Result<Option<Vec<u8>>> {
        if self.safe_mode {
            return Ok(None);
        }
        let rec = self
            .plugins
            .get(plugin_id)
            .ok_or_else(|| anyhow!("unknown plugin '{plugin_id}'"))?;
        if !rec.enabled {
            return Ok(None);
        }
        let path = self
            .root_dir
            .join(plugin_id)
            .join(format!("v{}", rec.active_version))
            .join("plugin.wasm");
        if path.is_file() {
            Ok(Some(std::fs::read(path)?))
        } else {
            Ok(None)
        }
    }

    #[must_use]
    pub fn get_state(&self, plugin_id: &str) -> Option<&PluginStateRecord> {
        self.plugins.get(plugin_id)
    }

    /// Records a clean execution, resetting the consecutive trap counter.
    pub fn record_success(&mut self, plugin_id: &str) -> Result<()> {
        if let Some(rec) = self.plugins.get_mut(plugin_id)
            && rec.consecutive_traps > 0
        {
            rec.consecutive_traps = 0;
            self.persist_state(plugin_id)?;
        }
        Ok(())
    }

    /// Records a runtime trap (fuel exhaustion, OOM, or Wasm trap).
    /// Auto-disables the plugin on the 3rd consecutive trap and returns `true` when tripped.
    pub fn record_trap(&mut self, plugin_id: &str, reason: &str) -> Result<bool> {
        let rec = self
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| anyhow!("unknown plugin '{plugin_id}'"))?;
        rec.consecutive_traps += 1;
        let tripped = if rec.consecutive_traps >= CIRCUIT_BREAKER_TRAP_LIMIT {
            rec.enabled = false;
            rec.disabled_reason = Some(format!(
                "auto-disabled after {} consecutive traps (last: {reason})",
                rec.consecutive_traps
            ));
            true
        } else {
            false
        };
        self.persist_state(plugin_id)?;
        Ok(tripped)
    }

    /// One-click rollback to the immediately preceding revision (`vN -> v(N-1)`),
    /// re-enabling the plugin and resetting the circuit breaker.
    pub fn rollback(&mut self, plugin_id: &str) -> Result<PluginRevision> {
        let rec = self
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| anyhow!("unknown plugin '{plugin_id}'"))?;
        let prev = rec
            .revisions
            .iter()
            .rev()
            .find(|r| r.version_num < rec.active_version)
            .cloned()
            .ok_or_else(|| {
                anyhow!(
                    "plugin '{plugin_id}' has no earlier revision before v{}",
                    rec.active_version
                )
            })?;

        rec.active_version = prev.version_num;
        rec.enabled = true;
        rec.consecutive_traps = 0;
        rec.disabled_reason = None;
        self.persist_state(plugin_id)?;
        Ok(prev)
    }

    /// Verifies on-disk SHA-256 integrity of a plugin's active revision.
    pub fn verify_active_integrity(&self, plugin_id: &str) -> Result<bool> {
        let rec = self
            .plugins
            .get(plugin_id)
            .ok_or_else(|| anyhow!("unknown plugin '{plugin_id}'"))?;
        let rev = rec
            .revisions
            .iter()
            .find(|r| r.version_num == rec.active_version)
            .ok_or_else(|| anyhow!("missing active revision metadata"))?;

        let rev_dir = self
            .root_dir
            .join(plugin_id)
            .join(format!("v{}", rev.version_num));
        let toml_text = std::fs::read_to_string(rev_dir.join("plugin.toml"))?;
        let js_text = std::fs::read_to_string(rev_dir.join("plugin.js"))?;
        let css_text = std::fs::read_to_string(rev_dir.join("plugin.css")).unwrap_or_default();
        let wasm_bytes = std::fs::read(rev_dir.join("plugin.wasm")).unwrap_or_default();
        let actual = compute_revision_sha256(&toml_text, &js_text, &css_text, &wasm_bytes);
        Ok(actual == rev.sha256)
    }

    fn persist_state(&self, plugin_id: &str) -> Result<()> {
        let rec = self
            .plugins
            .get(plugin_id)
            .ok_or_else(|| anyhow!("missing state for '{plugin_id}'"))?;
        let plugin_dir = self.root_dir.join(plugin_id);
        std::fs::create_dir_all(&plugin_dir)?;
        let json = serde_json::to_string_pretty(rec)?;
        std::fs::write(plugin_dir.join("state.json"), json)?;
        Ok(())
    }

    fn reload_from_disk(&mut self) -> Result<()> {
        self.plugins.clear();
        if !self.root_dir.is_dir() {
            return Ok(());
        }
        for entry in std::fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            let state_path = entry.path().join("state.json");
            if state_path.is_file() {
                let raw = std::fs::read_to_string(&state_path)?;
                let rec: PluginStateRecord = serde_json::from_str(&raw).with_context(|| {
                    format!("parsing plugin state '{}'", state_path.display())
                })?;
                if rec.plugin_id.is_empty() || rec.plugin_id != dir_name {
                    bail!(
                        "plugin_id '{}' does not match directory name '{}' in '{}'",
                        rec.plugin_id,
                        dir_name,
                        state_path.display()
                    );
                }
                for rev in &rec.revisions {
                    if rev.manifest.id != rec.plugin_id {
                        bail!(
                            "revision v{} manifest id '{}' mismatches state plugin_id '{}'",
                            rev.version_num,
                            rev.manifest.id,
                            rec.plugin_id
                        );
                    }
                    rev.manifest
                        .validate_hard_security_invariants()
                        .with_context(|| {
                            format!(
                                "invalid manifest invariant for '{}' v{}",
                                rec.plugin_id, rev.version_num
                            )
                        })?;
                }
                let plugin_id = rec.plugin_id.clone();
                self.plugins.insert(plugin_id.clone(), rec);
                if !self.verify_active_integrity(&plugin_id)? {
                    self.plugins.remove(&plugin_id);
                    bail!("SHA-256 integrity verification failed on disk for plugin '{plugin_id}'");
                }
            }
        }
        Ok(())
    }
}

fn compute_revision_sha256(
    manifest_toml: &str,
    js: &str,
    css: &str,
    wasm: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rust-browser-plugin-rev-v1\0");
    hasher.update(manifest_toml.as_bytes());
    hasher.update(b"\0");
    hasher.update(js.as_bytes());
    hasher.update(b"\0");
    hasher.update(css.as_bytes());
    hasher.update(b"\0");
    hasher.update(wasm);
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_out, "{b:02x}");
    }
    hex_out
}
