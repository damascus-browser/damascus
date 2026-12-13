//! Shared autofill form detection, trusted credential fill, and WebAuthn ceremony contracts.

use crate::TabId;
use crate::agent::BoundingBox;
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// Semantic role of a detected HTML form input field.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FormFieldKind {
    Username,
    Password,
    NewPassword,
    Totp,
    Email,
}

/// Detected credential/OTP input field reported by the isolated-world form detector.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetectedFormField {
    pub field_id: String,
    pub kind: FormFieldKind,
    pub name: String,
    #[serde(default)]
    pub autocomplete: String,
    pub rect: BoundingBox,
    #[serde(default)]
    pub has_value: bool,
}

/// Form detection snapshot emitted from `servo-host` to `browser-shell` for autofill anchoring.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutofillFormEvent {
    pub tab_id: TabId,
    pub origin: String,
    #[serde(default)]
    pub action_url: Option<String>,
    #[serde(default)]
    pub fields: Vec<DetectedFormField>,
    #[serde(default)]
    pub focused_field_id: Option<String>,
}

/// Secret-bearing autofill fill payload exchanged strictly in-memory between `browser-shell` and
/// `servo-host`. Never serialized to MCP, telemetry, or console logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutofillFillPayload {
    pub tab_id: TabId,
    pub origin: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub submit: bool,
}

impl fmt::Debug for AutofillFillPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutofillFillPayload")
            .field("tab_id", &self.tab_id)
            .field("origin", &self.origin)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("totp_code", &"[REDACTED]")
            .field("submit", &self.submit)
            .finish()
    }
}

/// WebAuthn ceremony operation kind (`navigator.credentials.create` vs `.get`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebAuthnKind {
    Create,
    Get,
}

/// WebAuthn ceremony request intercepted from page JS and routed to `credential-keepassxc`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCeremonyRequest {
    pub request_id: Uuid,
    pub tab_id: TabId,
    pub origin: String,
    pub rp_id: String,
    pub kind: WebAuthnKind,
    pub options_json: String,
}

/// WebAuthn ceremony outcome returned from `browser-shell` to `servo-host`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnCeremonyResponse {
    pub request_id: Uuid,
    pub credential_json: Result<String, String>,
}
