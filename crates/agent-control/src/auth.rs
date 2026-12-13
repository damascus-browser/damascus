//! CSPRNG 256-bit bearer token issuance, HMAC-SHA256 keyed lookup, constant-time
//! verification, capability-scope enforcement, and `0600` `<profile_dir>/bus.token` I/O.

use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use browser_core::{CapabilityScope, CapabilityTokenClaims, TabId};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default short-lived bearer token TTL (`900` seconds = 15 minutes).
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 900;

/// Filename for the bootstrap bearer token written inside `<profile_dir>`.
pub const BOOTSTRAP_TOKEN_FILENAME: &str = "bus.token";

/// Errors returned during bearer token verification or renewal.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("invalid bearer token")]
    InvalidToken,
    #[error("bearer token expired")]
    ExpiredToken,
    #[error("insufficient capability scope: required {required:?}")]
    InsufficientScope { required: CapabilityScope },
    #[error("token restricted to tab {allowed}, cannot access tab {requested}")]
    TabScopeMismatch { allowed: TabId, requested: TabId },
}

/// Redacted wrapper around a raw 256-bit bearer token so secrets are never logged
/// and memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Wraps a raw bearer token string after trimming surrounding whitespace.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(Zeroizing::new(raw.into().trim().to_owned()))
    }

    /// Returns the raw token slice solely for wire authentication headers/envelopes.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the token is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken([REDACTED])")
    }
}

impl fmt::Display for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Newly issued or renewed token paired with its claims.
#[derive(Clone)]
pub struct IssuedToken {
    pub token: BearerToken,
    pub claims: CapabilityTokenClaims,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"[REDACTED]")
            .field("claims", &self.claims)
            .finish()
    }
}

#[derive(Clone)]
struct StoredTokenRecord {
    digest: [u8; 32],
    claims: CapabilityTokenClaims,
}

/// Thread-safe capability-scoped bearer token registry and issuer.
pub struct TokenIssuer {
    hmac_key: Zeroizing<[u8; 32]>,
    default_ttl_secs: u64,
    records: RwLock<HashMap<Uuid, StoredTokenRecord>>,
}

impl Default for TokenIssuer {
    fn default() -> Self {
        Self::new(DEFAULT_TOKEN_TTL_SECS)
    }
}

impl fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.records.read().map(|r| r.len()).unwrap_or(0);
        f.debug_struct("TokenIssuer")
            .field("default_ttl_secs", &self.default_ttl_secs)
            .field("active_tokens", &count)
            .finish()
    }
}

impl TokenIssuer {
    /// Creates a new `TokenIssuer` with an ephemeral CSPRNG 256-bit HMAC key.
    #[must_use]
    pub fn new(default_ttl_secs: u64) -> Self {
        let mut hmac_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *hmac_key);
        Self {
            hmac_key,
            default_ttl_secs: default_ttl_secs.max(1),
            records: RwLock::new(HashMap::new()),
        }
    }

    /// Generates a fresh 256-bit CSPRNG bearer token bound to `scopes` and optional `tab_scope`.
    pub fn issue_token(
        &self,
        agent_name: impl Into<String>,
        scopes: Vec<CapabilityScope>,
        tab_scope: Option<TabId>,
        ttl_secs: Option<u64>,
    ) -> IssuedToken {
        self.issue_token_at(agent_name, scopes, tab_scope, ttl_secs, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::issue_token`] for unit tests.
    pub fn issue_token_at(
        &self,
        agent_name: impl Into<String>,
        scopes: Vec<CapabilityScope>,
        tab_scope: Option<TabId>,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> IssuedToken {
        self.prune_expired(now_ms);
        let mut raw_bytes = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *raw_bytes);
        let token_id = Uuid::new_v4();
        let encoded_secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw_bytes.as_slice()));
        let raw_token = Zeroizing::new(format!(
            "rbb_{}.{}",
            token_id.simple(),
            encoded_secret.as_str()
        ));

        let ttl_ms = ttl_secs
            .unwrap_or(self.default_ttl_secs)
            .max(1)
            .saturating_mul(1000);
        let claims = CapabilityTokenClaims {
            token_id,
            scopes,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            agent_name: agent_name.into(),
            tab_scope,
        };

        let digest = self.compute_digest(raw_token.as_bytes());
        let record = StoredTokenRecord {
            digest,
            claims: claims.clone(),
        };
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(token_id, record);

        IssuedToken {
            token: BearerToken(raw_token),
            claims,
        }
    }

    /// Renews a valid, non-expired token by issuing a fresh CSPRNG bearer token with the same
    /// scopes/agent/tab restriction and rotating out the previous token.
    pub fn renew_token(
        &self,
        raw_token: &str,
        ttl_secs: Option<u64>,
    ) -> std::result::Result<IssuedToken, AuthError> {
        self.renew_token_at(raw_token, ttl_secs, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::renew_token`].
    pub fn renew_token_at(
        &self,
        raw_token: &str,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> std::result::Result<IssuedToken, AuthError> {
        self.prune_expired(now_ms);
        let claims = self.authenticate_at(raw_token, now_ms)?;
        self.revoke_token(raw_token);
        Ok(self.issue_token_at(
            claims.agent_name,
            claims.scopes,
            claims.tab_scope,
            ttl_secs,
            now_ms,
        ))
    }

    /// Revokes an active token if present.
    pub fn revoke_token(&self, raw_token: &str) -> bool {
        let Some(token_id) = parse_token_id(raw_token) else {
            return false;
        };
        let candidate_digest = self.compute_digest(raw_token.trim().as_bytes());
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matches = guard
            .get(&token_id)
            .is_some_and(|rec| constant_time_eq(&rec.digest, &candidate_digest));
        if matches {
            guard.remove(&token_id).is_some()
        } else {
            false
        }
    }

    /// Authenticates `raw_token` without scope checks, rejecting missing, malformed, or expired tokens.
    pub fn authenticate(&self, raw_token: &str) -> std::result::Result<CapabilityTokenClaims, AuthError> {
        self.authenticate_at(raw_token, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::authenticate`].
    pub fn authenticate_at(
        &self,
        raw_token: &str,
        now_ms: u64,
    ) -> std::result::Result<CapabilityTokenClaims, AuthError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(AuthError::MissingToken);
        }
        let token_id = parse_token_id(trimmed).ok_or(AuthError::InvalidToken)?;
        let candidate_digest = self.compute_digest(trimmed.as_bytes());

        let (outcome, prune_others) = {
            let guard = self
                .records
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prune_others = guard
                .iter()
                .any(|(id, r)| *id != token_id && r.claims.is_expired(now_ms));
            let res = match guard.get(&token_id) {
                None => Err(AuthError::InvalidToken),
                Some(record) => {
                    if !constant_time_eq(&record.digest, &candidate_digest) {
                        Err(AuthError::InvalidToken)
                    } else if record.claims.is_expired(now_ms) {
                        Err(AuthError::ExpiredToken)
                    } else {
                        Ok(record.claims.clone())
                    }
                }
            };
            (res, prune_others)
        };
        if prune_others {
            let mut guard = self
                .records
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|id, rec| *id == token_id || !rec.claims.is_expired(now_ms));
        }
        outcome
    }

    /// Authenticates `raw_token` and enforces `required_scope` and optional `target_tab` restriction.
    pub fn verify(
        &self,
        raw_token: &str,
        required_scope: CapabilityScope,
        target_tab: Option<TabId>,
    ) -> std::result::Result<CapabilityTokenClaims, AuthError> {
        self.verify_at(raw_token, required_scope, target_tab, now_epoch_ms())
    }

    /// Deterministic timestamp variant of [`Self::verify`].
    pub fn verify_at(
        &self,
        raw_token: &str,
        required_scope: CapabilityScope,
        target_tab: Option<TabId>,
        now_ms: u64,
    ) -> std::result::Result<CapabilityTokenClaims, AuthError> {
        let claims = self.authenticate_at(raw_token, now_ms)?;
        enforce_claims(&claims, required_scope, target_tab)?;
        Ok(claims)
    }

    /// Issues a bootstrap token with `scopes` and writes it atomically to
    /// `<profile_dir>/bus.token` with `0600` owner-only permissions.
    pub fn write_bootstrap_token(
        &self,
        profile_dir: &Path,
        agent_name: impl Into<String>,
        scopes: Vec<CapabilityScope>,
    ) -> Result<(PathBuf, IssuedToken)> {
        ensure_private_dir_0700(profile_dir)
            .with_context(|| format!("create profile dir {}", profile_dir.display()))?;
        let token_path = profile_dir.join(BOOTSTRAP_TOKEN_FILENAME);
        let issued = self.issue_token(agent_name, scopes, None, None);
        write_secret_file_0600(&token_path, issued.token.expose_secret())?;
        Ok((token_path, issued))
    }

    /// Prunes expired tokens from memory.
    pub fn prune_expired(&self, now_ms: u64) -> usize {
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|_, rec| !rec.claims.is_expired(now_ms));
        before.saturating_sub(guard.len())
    }

    fn compute_digest(&self, data: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&*self.hmac_key).expect("HMAC accepts 32-byte key");
        mac.update(data);
        let out = mac.finalize().into_bytes();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }
}

/// Checks `claims` against `required_scope` and `target_tab` without re-reading the registry.
pub fn enforce_claims(
    claims: &CapabilityTokenClaims,
    required_scope: CapabilityScope,
    target_tab: Option<TabId>,
) -> std::result::Result<(), AuthError> {
    if !claims.has_scope(required_scope) {
        return Err(AuthError::InsufficientScope {
            required: required_scope,
        });
    }
    if let (Some(allowed), Some(requested)) = (claims.tab_scope, target_tab)
        && allowed != requested
    {
        return Err(AuthError::TabScopeMismatch { allowed, requested });
    }
    Ok(())
}

/// Maps every Instrumentation Bus / MCP / BiDi method name to its required [`CapabilityScope`].
#[must_use]
pub fn scope_for_method(method: &str) -> CapabilityScope {
    match method {
        "browser_status"
        | "status"
        | "snapshot"
        | "screenshot"
        | "inspect_console"
        | "inspect_network"
        | "inspect_storage"
        | "inspect_privacy"
        | "query_storage"
        | "wait_settled"
        | "bus.subscribe"
        | "bus.renew_token"
        | "session.status"
        | "browsingContext.getTree"
        | "browsingContext.captureScreenshot"
        | "storage.getCookies" => CapabilityScope::ReadInspect,

        "navigate"
        | "browsingContext.navigate"
        | "browsingContext.reload"
        | "browsingContext.traverseHistory" => CapabilityScope::NavigateControl,

        "act" | "input.performActions" | "input.releaseActions" => CapabilityScope::InputAct,

        // `EvalJs` is strictly separate from `ReadInspect` (`storage.getCookies` is in
        // `ReadInspect`, whereas `eval_js` / `script.evaluate` / `script.callFunction` require
        // `EvalJs` and ALWAYS execute strictly in `EvalWorld::Main`, never an isolated
        // userscript compartment; see ADR-0008 v2 §1.1 & §4).
        "eval_js"
        | "script.evaluate"
        | "script.callFunction"
        | "set_cookie"
        | "delete_cookies"
        | "storage.setCookie"
        | "storage.deleteCookies"
        | "set_network_intercepts"
        | "network.addIntercept"
        | "network.removeIntercept" => CapabilityScope::EvalJs,

        "tab_manage"
        | "manage_tab"
        | "browsingContext.create"
        | "browsingContext.close"
        | "agent_session"
        | "session.new"
        | "session.end"
        | "session.subscribe"
        | "session.unsubscribe" => CapabilityScope::ManageTabs,

        "trusted_credential_fill" => CapabilityScope::TrustedCredentialFill,

        "container_privacy"
        | "manage_privacy"
        | "sink_policy" => CapabilityScope::AdminSink,

        // Unknown methods default to the highest privilege scope so fail-closed holds.
        _ => CapabilityScope::AdminSink,
    }
}

/// Returns the default non-admin capability scopes granted to standard agent sessions.
///
/// Note (ADR-0008 v2 §1.1): `CapabilityScope::EvalJs` (`eval_js`, `script.evaluate`,
/// `script.callFunction`) is strictly separate from `CapabilityScope::ReadInspect`
/// (`storage.getCookies`, snapshots, `inspect_*`). Both are currently included in
/// `default_agent_scopes()`, and `eval_js` always executes strictly in `EvalWorld::Main`.
#[must_use]
pub fn default_agent_scopes() -> Vec<CapabilityScope> {
    vec![
        CapabilityScope::ReadInspect,
        CapabilityScope::NavigateControl,
        CapabilityScope::InputAct,
        CapabilityScope::EvalJs,
        CapabilityScope::ManageTabs,
    ]
}

/// Returns all capability scopes including `TrustedCredentialFill` and `AdminSink`.
#[must_use]
pub fn all_scopes() -> Vec<CapabilityScope> {
    vec![
        CapabilityScope::ReadInspect,
        CapabilityScope::NavigateControl,
        CapabilityScope::InputAct,
        CapabilityScope::EvalJs,
        CapabilityScope::ManageTabs,
        CapabilityScope::TrustedCredentialFill,
        CapabilityScope::AdminSink,
    ]
}

/// Reads a bearer token from `<path>` (typically `<profile_dir>/bus.token`).
pub fn read_token_file(path: &Path) -> Result<BearerToken> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read token file {}", path.display()))?;
    let tok = BearerToken::new(raw);
    anyhow::ensure!(!tok.is_empty(), "token file {} is empty", path.display());
    Ok(tok)
}

/// Constant-time byte-slice comparison (does not short-circuit on content mismatch).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_token_id(raw_token: &str) -> Option<Uuid> {
    let trimmed = raw_token.trim();
    let rest = trimmed.strip_prefix("rbb_")?;
    let (id_hex, secret_part) = rest.split_once('.')?;
    if secret_part.len() < 32 {
        return None;
    }
    Uuid::parse_str(id_hex).ok()
}

pub(crate) fn ensure_private_dir_0700(dir: &Path) -> Result<()> {
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)?;
        }
    }
    Ok(())
}

fn write_secret_file_0600(path: &Path, secret: &str) -> Result<()> {
    use std::io::Write;
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bus.token");
    let pid = std::process::id();
    let nonce = Uuid::new_v4().simple();
    let tmp_path = path.with_file_name(format!(".{base_name}.{pid}.{nonce}.tmp"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("create temp token file {}", tmp_path.display()))?;
        let write_res: Result<()> = (|| {
            file.write_all(secret.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            fs::rename(&tmp_path, path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temp token file {}", tmp_path.display()))?;
        let write_res: Result<()> = (|| {
            file.write_all(secret.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res?;
    }

    Ok(())
}

/// Current UNIX epoch timestamp in milliseconds.
#[must_use]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_redacts_debug_and_display() {
        let tok = BearerToken::new("rbb_secret_value_123456");
        assert!(!format!("{tok:?}").contains("secret_value"));
        assert!(!format!("{tok}").contains("secret_value"));
    }

    #[test]
    fn token_issue_verify_renew_and_expiry() {
        let issuer = TokenIssuer::new(900);
        let tab = TabId::new();
        let other_tab = TabId::new();

        let issued = issuer.issue_token_at(
            "planner",
            vec![CapabilityScope::ReadInspect, CapabilityScope::NavigateControl],
            Some(tab),
            Some(60),
            1_000,
        );
        let raw = issued.token.expose_secret().to_owned();

        // Valid scope & tab
        let claims = issuer
            .verify_at(&raw, CapabilityScope::ReadInspect, Some(tab), 30_000)
            .expect("valid token");
        assert_eq!(claims.agent_name, "planner");

        // Insufficient scope
        let err = issuer
            .verify_at(&raw, CapabilityScope::EvalJs, Some(tab), 30_000)
            .unwrap_err();
        assert_eq!(
            err,
            AuthError::InsufficientScope {
                required: CapabilityScope::EvalJs
            }
        );

        // Tab scope mismatch
        let err = issuer
            .verify_at(&raw, CapabilityScope::ReadInspect, Some(other_tab), 30_000)
            .unwrap_err();
        assert_eq!(
            err,
            AuthError::TabScopeMismatch {
                allowed: tab,
                requested: other_tab
            }
        );

        // Expired
        let err = issuer
            .verify_at(&raw, CapabilityScope::ReadInspect, Some(tab), 61_000)
            .unwrap_err();
        assert_eq!(err, AuthError::ExpiredToken);

        // Renewal before expiry rotates old token out
        let renewed = issuer
            .renew_token_at(&raw, Some(120), 50_000)
            .expect("renew token");
        assert_ne!(renewed.token.expose_secret(), raw);
        assert_eq!(
            issuer
                .authenticate_at(&raw, 50_000)
                .unwrap_err(),
            AuthError::InvalidToken
        );
        assert!(
            issuer
                .verify_at(
                    renewed.token.expose_secret(),
                    CapabilityScope::NavigateControl,
                    Some(tab),
                    100_000
                )
                .is_ok()
        );
    }

    #[test]
    fn constant_time_eq_checks_length_and_contents() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_token_file_has_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let issuer = TokenIssuer::default();
        let (path, issued) = issuer
            .write_bootstrap_token(dir.path(), "local-agent", default_agent_scopes())
            .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let read_back = read_token_file(&path).unwrap();
        assert_eq!(read_back.expose_secret(), issued.token.expose_secret());
    }
}
