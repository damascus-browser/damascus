//! Strongly-typed KeePassXC browser integration protocol DTOs.
//!
//! Mirrors the open `keepassxc-browser` JSON protocol spoken over KeePassXC's
//! local Unix domain socket with NaCl `crypto_box` (`curve25519xsalsa20poly1305`)
//! encryption.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Outer encrypted wire envelope exchanged over the KeePassXC Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub action: String,
    /// Base64-encoded NaCl `crypto_box` ciphertext of the inner JSON payload.
    pub message: String,
    /// Base64-encoded 24-byte NaCl nonce.
    pub nonce: String,
    /// Base64-encoded per-session client identifier.
    #[serde(rename = "clientID")]
    pub client_id: String,
    /// Optional flag asking KeePassXC to prompt the user to unlock the database.
    #[serde(rename = "triggerUnlock", skip_serializing_if = "Option::is_none")]
    pub trigger_unlock: Option<String>,
}

/// Database association identifier + shared identification public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssociationKey {
    pub id: String,
    pub key: String,
}

/// Strongly-typed KeePassXC browser protocol requests (inner JSON payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum KeePassXcRequest {
    /// Initial unencrypted Curve25519 public-key exchange.
    #[serde(rename = "change-public-keys")]
    ChangePublicKeys {
        #[serde(rename = "publicKey")]
        public_key: String,
        nonce: String,
        #[serde(rename = "clientID")]
        client_id: String,
    },
    /// Associates this browser with the active KeePassXC database.
    #[serde(rename = "associate")]
    Associate {
        key: String,
        #[serde(rename = "idKey")]
        id_key: String,
    },
    /// Verifies an existing database association.
    #[serde(rename = "test-associate")]
    TestAssociate { id: String, key: String },
    /// Queries logins matching `url` (and optional `submitUrl`).
    #[serde(rename = "get-logins")]
    GetLogins {
        url: String,
        #[serde(rename = "submitUrl", skip_serializing_if = "Option::is_none")]
        submit_url: Option<String>,
        keys: Vec<AssociationKey>,
    },
    /// Creates or updates a login entry in KeePassXC.
    #[serde(rename = "set-login")]
    SetLogin {
        url: String,
        #[serde(rename = "submitUrl", skip_serializing_if = "Option::is_none")]
        submit_url: Option<String>,
        id: String,
        login: String,
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group: Option<String>,
    },
    /// Requests the current TOTP code for entry `uuid`.
    #[serde(rename = "get-totp")]
    GetTotp { uuid: String },
    /// Executes a WebAuthn Passkey registration ceremony in KeePassXC 2.7.7+.
    #[serde(rename = "passkeys-register")]
    PasskeysRegister {
        #[serde(rename = "publicKey")]
        public_key: serde_json::Value,
        origin: String,
        keys: Vec<AssociationKey>,
    },
    /// Executes a WebAuthn Passkey assertion ceremony in KeePassXC 2.7.7+.
    #[serde(rename = "passkeys-get")]
    PasskeysGet {
        #[serde(rename = "publicKey")]
        public_key: serde_json::Value,
        origin: String,
        keys: Vec<AssociationKey>,
    },
}

/// Login entry returned inside a `get-logins` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginEntryDto {
    pub uuid: String,
    pub name: String,
    pub login: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(rename = "stringFields", default, skip_serializing_if = "Vec::is_empty")]
    pub string_fields: Vec<BTreeMap<String, String>>,
}

/// Decrypted `get-logins` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetLoginsResponse {
    pub count: usize,
    pub entries: Vec<LoginEntryDto>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

/// Decrypted `get-totp` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetTotpResponse {
    pub totp: String,
    pub success: String,
}

/// Decrypted `passkeys-register` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeysRegisterResponse {
    pub response: serde_json::Value,
    #[serde(default)]
    pub version: Option<String>,
}

/// Decrypted `passkeys-get` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeysGetResponse {
    pub response: serde_json::Value,
    #[serde(default)]
    pub version: Option<String>,
}

/// Standard KeePassXC browser protocol error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeePassXcErrorCode {
    DatabaseNotOpened = 1,
    DatabaseHashNotReceived = 2,
    ClientPublicKeyNotReceived = 3,
    CannotDecryptMessage = 4,
    TimeoutOrNotConnected = 5,
    ActionCancelledOrDenied = 6,
    CannotEncryptMessage = 7,
    AssociationFailed = 8,
    KeyChangeFailed = 9,
    EncryptionKeyUnrecognized = 10,
    NoSavedDatabasesFound = 11,
    IncorrectAction = 12,
    EmptyMessageReceived = 13,
    NoUrlProvided = 14,
    NoLoginsFound = 15,
    PasskeysError = 16,
}

impl KeePassXcErrorCode {
    /// Converts a numeric KeePassXC `errorCode` into a typed enum variant.
    #[must_use]
    pub fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::DatabaseNotOpened),
            2 => Some(Self::DatabaseHashNotReceived),
            3 => Some(Self::ClientPublicKeyNotReceived),
            4 => Some(Self::CannotDecryptMessage),
            5 => Some(Self::TimeoutOrNotConnected),
            6 => Some(Self::ActionCancelledOrDenied),
            7 => Some(Self::CannotEncryptMessage),
            8 => Some(Self::AssociationFailed),
            9 => Some(Self::KeyChangeFailed),
            10 => Some(Self::EncryptionKeyUnrecognized),
            11 => Some(Self::NoSavedDatabasesFound),
            12 => Some(Self::IncorrectAction),
            13 => Some(Self::EmptyMessageReceived),
            14 => Some(Self::NoUrlProvided),
            15 => Some(Self::NoLoginsFound),
            16 => Some(Self::PasskeysError),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_all_keepassxc_actions_with_exact_wire_names() {
        let cases = vec![
            (
                KeePassXcRequest::ChangePublicKeys {
                    public_key: "pub_b64".to_owned(),
                    nonce: "nonce_b64".to_owned(),
                    client_id: "cid_b64".to_owned(),
                },
                "change-public-keys",
            ),
            (
                KeePassXcRequest::Associate {
                    key: "session_pub".to_owned(),
                    id_key: "id_pub".to_owned(),
                },
                "associate",
            ),
            (
                KeePassXcRequest::TestAssociate {
                    id: "rust-browser".to_owned(),
                    key: "id_pub".to_owned(),
                },
                "test-associate",
            ),
            (
                KeePassXcRequest::GetLogins {
                    url: "https://github.com/login".to_owned(),
                    submit_url: None,
                    keys: vec![AssociationKey {
                        id: "rust-browser".to_owned(),
                        key: "id_pub".to_owned(),
                    }],
                },
                "get-logins",
            ),
            (
                KeePassXcRequest::GetTotp {
                    uuid: "entry-uuid-1".to_owned(),
                },
                "get-totp",
            ),
            (
                KeePassXcRequest::PasskeysRegister {
                    public_key: serde_json::json!({"rp": {"id": "github.com"}}),
                    origin: "https://github.com".to_owned(),
                    keys: vec![],
                },
                "passkeys-register",
            ),
            (
                KeePassXcRequest::PasskeysGet {
                    public_key: serde_json::json!({"rpId": "github.com"}),
                    origin: "https://github.com".to_owned(),
                    keys: vec![],
                },
                "passkeys-get",
            ),
        ];

        for (req, expected_action) in cases {
            let value = serde_json::to_value(&req).expect("serialize request");
            assert_eq!(value["action"], expected_action);
            let roundtrip: KeePassXcRequest =
                serde_json::from_value(value).expect("deserialize request");
            assert_eq!(roundtrip, req);
        }
    }

    #[test]
    fn deserializes_logins_and_totp_responses() {
        let logins_json = r#"{
            "count": 1,
            "entries": [
                {
                    "uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "name": "GitHub",
                    "login": "octocat",
                    "password": "redacted-test-value",
                    "totp": "123456"
                }
            ],
            "version": "2.7.9"
        }"#;
        let parsed: GetLoginsResponse =
            serde_json::from_str(logins_json).expect("valid logins response");
        assert_eq!(parsed.count, 1);
        assert_eq!(parsed.entries[0].login, "octocat");
        assert_eq!(parsed.entries[0].totp.as_deref(), Some("123456"));

        let totp_json = r#"{"totp":"654321","success":"true"}"#;
        let totp: GetTotpResponse = serde_json::from_str(totp_json).expect("valid totp response");
        assert_eq!(totp.totp, "654321");
        assert_eq!(
            KeePassXcErrorCode::from_code(1),
            Some(KeePassXcErrorCode::DatabaseNotOpened)
        );
        assert_eq!(
            KeePassXcErrorCode::from_code(16),
            Some(KeePassXcErrorCode::PasskeysError)
        );
        assert_eq!(KeePassXcErrorCode::from_code(999), None);
    }
}
