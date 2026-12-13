//! Deterministic Mode 2 ("Debug This Page") pre-egress secret redactor — ADR-0008 v2 §2.5.B (P0-5).
//!
//! Before any page-derived debugging context (network log, console, DOM text, form state)
//! is sent to a cloud BYOK or ACP provider, [`prepare_mode2_egress`]:
//! 1. strips credential headers (`Cookie`, `Set-Cookie`, `Authorization`, `X-Api-Key`, CSRF…),
//! 2. redacts token-like query parameters, URL userinfo, and OAuth implicit-grant fragments,
//! 3. scrubs JWTs, known secret prefixes (`sk-`, `ghp_`, `AKIA`…), `key=value` secrets, and
//!    high-entropy tokens from free text,
//! 4. blanks password / OTP / payment-card / hidden form values,
//! 5. drops request/response bodies unless explicitly enabled,
//! 6. blocks cloud egress for local-model-only origins (banking, auth, health, government)
//!    and for payloads over the token budget, and
//! 7. returns a structured "What Leaves This Device" [`EgressPreview`].

use crate::origin_policy::{is_loopback_host, is_sensitive_origin_host};
use serde::{Deserialize, Serialize};
use url::Url;

pub const REDACTED: &str = "[REDACTED]";
pub const REDACTED_JWT: &str = "[REDACTED_JWT]";
pub const REDACTED_SECRET: &str = "[REDACTED_SECRET]";
/// Default per-request token budget for Mode 2 cloud egress.
pub const DEFAULT_MAX_ESTIMATED_TOKENS: usize = 32_000;
/// Minimum length for a token to be considered by the high-entropy detector.
pub const HIGH_ENTROPY_MIN_LEN: usize = 24;

const SENSITIVE_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-csrftoken",
    "csrf-token",
    "x-amz-security-token",
    "x-goog-api-key",
    "x-session-id",
    "x-session-token",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "token", "access_token", "refresh_token", "id_token", "code", "key", "api_key", "apikey",
    "auth", "authorization", "sig", "signature", "session", "sessionid", "session_id", "sid",
    "jwt", "password", "passwd", "pwd", "secret", "client_secret", "csrf", "csrf_token", "xsrf",
    "_csrf", "state", "otp", "nonce", "assertion", "samlresponse", "ticket", "x-amz-signature",
    "x-amz-credential", "x-amz-security-token",
];

const SECRET_PREFIXES: &[&str] = &[
    "sk-ant-", "sk-proj-", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
    "xoxb-", "xoxp-", "xoxa-", "xoxs-", "sk_live_", "sk_test_", "rk_live_", "ya29.", "AKIA",
    "ASIA", "AIza",
];

const KEY_VALUE_SECRET_WORDS: &[&str] = &[
    "password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie",
    "session",
];

/// Mode 2 egress policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionPolicy {
    /// Include (redacted) request/response bodies. OFF by default.
    pub include_bodies: bool,
    /// Hard ceiling on estimated tokens per request.
    pub max_estimated_tokens: usize,
    /// Additional user-configured host suffixes that must use local models only.
    pub extra_local_only_hosts: Vec<String>,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            include_bodies: false,
            max_estimated_tokens: DEFAULT_MAX_ESTIMATED_TOKENS,
            extra_local_only_hosts: Vec::new(),
        }
    }
}

/// One captured network record from the DevTools / agent ring buffers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkRecordInput {
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

/// One form control snapshot (from the DOM / AX tree).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormFieldInput {
    pub selector: String,
    pub input_type: String,
    pub name: String,
    pub autocomplete: String,
    pub value: String,
}

/// Raw Mode 2 context gathered from the active tab.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DebugContextInput {
    pub page_url: String,
    pub network: Vec<NetworkRecordInput>,
    pub console: Vec<String>,
    pub dom_text: Vec<String>,
    pub form_fields: Vec<FormFieldInput>,
}

/// What the redactor removed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionCounts {
    pub headers: usize,
    pub query_params: usize,
    pub url_credentials: usize,
    pub jwt_tokens: usize,
    pub known_secret_prefixes: usize,
    pub key_value_secrets: usize,
    pub high_entropy_tokens: usize,
    pub form_values: usize,
    pub bodies_dropped: usize,
}

impl RedactionCounts {
    #[must_use]
    pub fn total(&self) -> usize {
        self.headers
            + self.query_params
            + self.url_credentials
            + self.jwt_tokens
            + self.known_secret_prefixes
            + self.key_value_secrets
            + self.high_entropy_tokens
            + self.form_values
            + self.bodies_dropped
    }
}

/// Structured "What Leaves This Device" preview shown before any Mode 2 cloud egress.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPreview {
    pub destination_host: String,
    pub page_origin: String,
    pub destination_is_local: bool,
    pub local_only_origin: bool,
    pub allowed_to_send: bool,
    pub blocked_reason: Option<String>,
    pub counts: RedactionCounts,
    pub payload_bytes: usize,
    pub estimated_tokens: usize,
    /// Redacted JSON payload; empty when egress is blocked.
    pub redacted_payload: String,
}

/// Returns `true` when Mode 2 context from `page_url` must stay on local models only.
#[must_use]
pub fn requires_local_model_only(page_url: &str, policy: &RedactionPolicy) -> bool {
    let Some(host) = Url::parse(page_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
    else {
        return true; // Unparseable / opaque origins never leave the device.
    };
    is_sensitive_origin_host(&host)
        || policy.extra_local_only_hosts.iter().any(|s| {
            let s = s.trim().trim_start_matches('.').to_ascii_lowercase();
            !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
        })
}

/// Redacts credential-bearing headers.
pub fn redact_headers(headers: &[(String, String)], counts: &mut RedactionCounts) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let lk = k.trim().to_ascii_lowercase();
            if SENSITIVE_HEADERS.contains(&lk.as_str())
                || lk.ends_with("-token")
                || lk.ends_with("-secret")
                || lk.contains("api-key")
            {
                counts.headers += 1;
                (k.clone(), REDACTED.to_owned())
            } else {
                (k.clone(), redact_text(v, counts))
            }
        })
        .collect()
}

fn is_sensitive_query_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.contains(&k.as_str())
        || k.ends_with("token")
        || k.ends_with("secret")
        || k.ends_with("password")
        || k.ends_with("_key")
}

/// Redacts URL userinfo, token-like query parameters, OAuth fragments, and secret-looking
/// path segments.
pub fn redact_url(raw: &str, counts: &mut RedactionCounts) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return redact_text(raw, counts);
    };
    if !url.username().is_empty() || url.password().is_some() {
        counts.url_credentials += 1;
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }
    if url.query().is_some() {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| {
                if is_sensitive_query_key(&k) {
                    counts.query_params += 1;
                    (k.into_owned(), "REDACTED".to_owned())
                } else {
                    (k.into_owned(), redact_text(&v, counts))
                }
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    if url.fragment().is_some_and(|f| f.contains('=')) {
        counts.query_params += 1;
        url.set_fragment(Some("REDACTED"));
    }
    let segments: Option<Vec<String>> = url
        .path_segments()
        .map(|segs| segs.map(|s| redact_text(s, counts)).collect());
    if let Some(segs) = segments
        && let Ok(mut path) = url.path_segments_mut()
    {
        path.clear().extend(segs.iter().map(String::as_str));
    }
    url.to_string()
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.' | '~')
}

fn looks_like_jwt(tok: &str) -> bool {
    let parts: Vec<&str> = tok.split('.').collect();
    parts.len() >= 3
        && tok.starts_with("eyJ")
        && parts.iter().take(3).all(|p| {
            p.len() >= 4
                && p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
        })
}

fn has_secret_prefix(tok: &str) -> bool {
    SECRET_PREFIXES.iter().any(|p| {
        tok.starts_with(p)
            && tok.len() >= p.len() + 12
            && tok[p.len()..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

fn shannon_entropy(s: &str) -> f64 {
    let mut freq = [0usize; 256];
    for b in s.bytes() {
        freq[b as usize] += 1;
    }
    let len = s.len() as f64;
    freq.iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn looks_high_entropy(tok: &str) -> bool {
    let core = tok.trim_end_matches(['=', '.']);
    core.len() >= HIGH_ENTROPY_MIN_LEN
        && !core.contains('.')
        && core.bytes().any(|b| b.is_ascii_digit())
        && core.bytes().any(|b| b.is_ascii_alphabetic())
        && shannon_entropy(core) >= 3.5
}

/// Scrubs JWTs, known secret prefixes, `key=value` secrets, and high-entropy tokens.
pub fn redact_text(text: &str, counts: &mut RedactionCounts) -> String {
    let kv_scrubbed = redact_key_value_secrets(text, counts);
    let mut out = String::with_capacity(kv_scrubbed.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String, counts: &mut RedactionCounts| {
        if token.is_empty() {
            return;
        }
        if looks_like_jwt(token) {
            counts.jwt_tokens += 1;
            out.push_str(REDACTED_JWT);
        } else if has_secret_prefix(token) {
            counts.known_secret_prefixes += 1;
            out.push_str(REDACTED_SECRET);
        } else if looks_high_entropy(token) {
            counts.high_entropy_tokens += 1;
            out.push_str(REDACTED_SECRET);
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for c in kv_scrubbed.chars() {
        if is_token_char(c) {
            token.push(c);
        } else {
            flush(&mut token, &mut out, counts);
            out.push(c);
        }
    }
    flush(&mut token, &mut out, counts);
    out
}

fn redact_key_value_secrets(text: &str, counts: &mut RedactionCounts) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for word in KEY_VALUE_SECRET_WORDS {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(word) {
            let start = from + rel;
            from = start + word.len();
            let mut i = from;
            // allow a closing quote / spaces between key and separator
            while i < bytes.len() && i < from + 3 && matches!(bytes[i], b'"' | b'\'' | b' ') {
                i += 1;
            }
            if i >= bytes.len() || !matches!(bytes[i], b':' | b'=') {
                continue;
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'"' | b'\'') {
                i += 1;
            }
            let value_start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'"' | b'\'' | b',' | b';' | b'&' | b'}' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            if i > value_start {
                spans.push((value_start, i));
            }
        }
    }
    if spans.is_empty() {
        return text.to_owned();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (s, e) in spans {
        if s < cursor {
            continue;
        }
        out.push_str(&text[cursor..s]);
        out.push_str(REDACTED);
        counts.key_value_secrets += 1;
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Blanks password, OTP, payment-card, hidden, and credential-named form values.
pub fn redact_form_field(field: &FormFieldInput, counts: &mut RedactionCounts) -> FormFieldInput {
    let ty = field.input_type.to_ascii_lowercase();
    let ac = field.autocomplete.to_ascii_lowercase();
    let name = field.name.to_ascii_lowercase();
    let sensitive = matches!(ty.as_str(), "password" | "hidden")
        || ac.contains("password")
        || ac.contains("one-time-code")
        || ac.starts_with("cc-")
        || ac.contains(" cc-")
        || [
            "password", "passwd", "pwd", "otp", "cvv", "cvc", "card", "ccnum", "pin", "ssn",
            "csrf", "token", "secret",
        ]
        .iter()
        .any(|kw| name.contains(kw));
    let mut out = field.clone();
    out.selector = redact_text(&field.selector, counts);
    if sensitive && !field.value.is_empty() {
        counts.form_values += 1;
        out.value = REDACTED.to_owned();
    } else {
        out.value = redact_text(&field.value, counts);
    }
    out
}

/// Produces the redacted Mode 2 payload plus a "What Leaves This Device" preview.
#[must_use]
pub fn prepare_mode2_egress(
    input: &DebugContextInput,
    destination_host: &str,
    policy: &RedactionPolicy,
) -> EgressPreview {
    let mut counts = RedactionCounts::default();
    let page_origin = Url::parse(&input.page_url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| "null".to_owned());
    let destination_is_local = is_loopback_host(destination_host);
    let local_only_origin = requires_local_model_only(&input.page_url, policy);

    let network: Vec<serde_json::Value> = input
        .network
        .iter()
        .map(|r| {
            let body_field = |b: &Option<String>, counts: &mut RedactionCounts| match b {
                Some(body) if policy.include_bodies => serde_json::Value::String(redact_text(body, counts)),
                Some(_) => {
                    counts.bodies_dropped += 1;
                    serde_json::Value::Null
                }
                None => serde_json::Value::Null,
            };
            let request_body = body_field(&r.request_body, &mut counts);
            let response_body = body_field(&r.response_body, &mut counts);
            serde_json::json!({
                "method": r.method,
                "url": redact_url(&r.url, &mut counts),
                "status": r.status,
                "request_headers": redact_headers(&r.request_headers, &mut counts),
                "response_headers": redact_headers(&r.response_headers, &mut counts),
                "request_body": request_body,
                "response_body": response_body,
            })
        })
        .collect();
    let console: Vec<String> = input.console.iter().map(|l| redact_text(l, &mut counts)).collect();
    let dom_text: Vec<String> = input.dom_text.iter().map(|l| redact_text(l, &mut counts)).collect();
    let form_fields: Vec<FormFieldInput> = input
        .form_fields
        .iter()
        .map(|f| redact_form_field(f, &mut counts))
        .collect();

    let payload = serde_json::json!({
        "page_url": redact_url(&input.page_url, &mut counts),
        "network": network,
        "console": console,
        "dom_text": dom_text,
        "form_fields": form_fields,
    })
    .to_string();
    let payload_bytes = payload.len();
    let estimated_tokens = payload_bytes.div_ceil(4);

    let blocked_reason = if local_only_origin && !destination_is_local {
        Some(format!(
            "'{page_origin}' is a local-model-only origin (banking/auth/health/government); \
             cloud egress to '{destination_host}' is blocked"
        ))
    } else if estimated_tokens > policy.max_estimated_tokens {
        Some(format!(
            "estimated {estimated_tokens} tokens exceeds the {} token budget",
            policy.max_estimated_tokens
        ))
    } else {
        None
    };

    EgressPreview {
        destination_host: destination_host.to_owned(),
        page_origin,
        destination_is_local,
        local_only_origin,
        allowed_to_send: blocked_reason.is_none(),
        redacted_payload: if blocked_reason.is_none() { payload } else { String::new() },
        blocked_reason,
        counts,
        payload_bytes,
        estimated_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl";

    #[test]
    fn redacts_jwt_known_prefixes_key_values_and_high_entropy() {
        let mut c = RedactionCounts::default();
        let out = redact_text(
            &format!(
                "auth ok jwt={JWT} key sk-ant-api03-abcdefghijklmnop token: hunter2 id 9f8e7d6c5b4a39281706f5e4d3c2b1a0 version 1.2.3 hello world"
            ),
            &mut c,
        );
        assert!(!out.contains(JWT), "{out}");
        assert!(!out.contains("sk-ant-api03"));
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("9f8e7d6c5b4a39281706f5e4d3c2b1a0"));
        assert!(out.contains("version 1.2.3 hello world"));
        assert!(c.key_value_secrets >= 1);
        assert!(c.known_secret_prefixes + c.key_value_secrets + c.jwt_tokens >= 2);
        assert!(c.high_entropy_tokens >= 1);
    }

    #[test]
    fn redacts_urls_headers_and_forms() {
        let mut c = RedactionCounts::default();
        let url = redact_url(
            "https://user:pw@api.example.org/v1/items?page=2&access_token=abc123&session_id=s1#access_token=zzz",
            &mut c,
        );
        assert!(!url.contains("abc123") && !url.contains("zzz") && !url.contains("pw@"));
        assert!(url.contains("page=2"));
        assert_eq!(c.url_credentials, 1);
        assert!(c.query_params >= 3);

        let hdrs = redact_headers(
            &[
                ("Cookie".to_owned(), "sid=abc".to_owned()),
                ("Set-Cookie".to_owned(), "sid=abc; HttpOnly".to_owned()),
                ("Authorization".to_owned(), "Bearer abc".to_owned()),
                ("X-Api-Key".to_owned(), "k".to_owned()),
                ("X-CSRF-Token".to_owned(), "t".to_owned()),
                ("Accept".to_owned(), "text/html".to_owned()),
            ],
            &mut c,
        );
        assert_eq!(hdrs.iter().filter(|(_, v)| v == REDACTED).count(), 5);
        assert_eq!(hdrs[5].1, "text/html");

        let pw = redact_form_field(
            &FormFieldInput {
                input_type: "password".to_owned(),
                value: "hunter2".to_owned(),
                ..FormFieldInput::default()
            },
            &mut c,
        );
        let otp = redact_form_field(
            &FormFieldInput {
                autocomplete: "one-time-code".to_owned(),
                value: "123456".to_owned(),
                ..FormFieldInput::default()
            },
            &mut c,
        );
        let card = redact_form_field(
            &FormFieldInput {
                autocomplete: "cc-number".to_owned(),
                value: "4111111111111111".to_owned(),
                ..FormFieldInput::default()
            },
            &mut c,
        );
        let search = redact_form_field(
            &FormFieldInput {
                input_type: "search".to_owned(),
                name: "q".to_owned(),
                value: "rust browsers".to_owned(),
                ..FormFieldInput::default()
            },
            &mut c,
        );
        assert_eq!(pw.value, REDACTED);
        assert_eq!(otp.value, REDACTED);
        assert_eq!(card.value, REDACTED);
        assert_eq!(search.value, "rust browsers");
    }

    #[test]
    fn egress_preview_drops_bodies_blocks_local_only_origins_and_budget() {
        let input = DebugContextInput {
            page_url: "https://shop.example.org/cart?coupon=SPRING".to_owned(),
            network: vec![NetworkRecordInput {
                method: "POST".to_owned(),
                url: "https://shop.example.org/api/checkout?token=abc".to_owned(),
                status: Some(500),
                request_headers: vec![("Cookie".to_owned(), "sid=secret-session".to_owned())],
                response_headers: vec![("Set-Cookie".to_owned(), "sid=rotated".to_owned())],
                request_body: Some("{\"card\":\"4111111111111111\"}".to_owned()),
                response_body: Some("{\"error\":\"boom\"}".to_owned()),
            }],
            console: vec![format!("TypeError at checkout (auth {JWT})")],
            dom_text: vec!["Your cart".to_owned()],
            form_fields: vec![],
        };
        let preview = prepare_mode2_egress(&input, "api.anthropic.com", &RedactionPolicy::default());
        assert!(preview.allowed_to_send, "{:?}", preview.blocked_reason);
        assert!(!preview.redacted_payload.contains("secret-session"));
        assert!(!preview.redacted_payload.contains("rotated"));
        assert!(!preview.redacted_payload.contains("4111111111111111"));
        assert!(!preview.redacted_payload.contains(JWT));
        assert!(!preview.redacted_payload.contains("token=abc"));
        assert_eq!(preview.counts.bodies_dropped, 2);
        assert!(preview.counts.total() >= 5);
        assert_eq!(preview.page_origin, "https://shop.example.org");

        let bank = DebugContextInput {
            page_url: "https://secure.chase.com/dashboard".to_owned(),
            ..DebugContextInput::default()
        };
        let blocked = prepare_mode2_egress(&bank, "api.openai.com", &RedactionPolicy::default());
        assert!(blocked.local_only_origin && !blocked.allowed_to_send);
        assert!(blocked.redacted_payload.is_empty());
        let local = prepare_mode2_egress(&bank, "127.0.0.1", &RedactionPolicy::default());
        assert!(local.allowed_to_send);

        let tiny_budget = RedactionPolicy {
            max_estimated_tokens: 10,
            ..RedactionPolicy::default()
        };
        let over = prepare_mode2_egress(&input, "api.anthropic.com", &tiny_budget);
        assert!(!over.allowed_to_send);
        assert!(over.blocked_reason.unwrap().contains("token budget"));
    }
}
