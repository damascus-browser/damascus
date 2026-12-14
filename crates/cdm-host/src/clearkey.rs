//! Real W3C ClearKey (`org.w3.clearkey`) Content Decryption Module implementation.
//!
//! Implements:
//! - W3C EME Initialization Data parsing (`cenc` ISO/IEC 23001-7 `pssh` boxes, `keyids` JSON,
//!   and 16-byte `webm` key IDs).
//! - W3C ClearKey JSON license request generation (`{"kids":[...],"type":"..."}`).
//! - Strict W3C ClearKey JWK Set parsing with [`Zeroize`]-protected AES-128 key storage.
//! - Real ISO/IEC 23001-7 Common Encryption (`cenc`) **AES-128-CTR** full-sample and subsample
//!   decryption using pure-Rust `aes`.

use crate::error::{CdmError, CdmResult};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// W3C Encrypted Media Extensions ClearKey key system identifier.
pub const CLEARKEY_KEY_SYSTEM: &str = "org.w3.clearkey";

/// Google Widevine key system identifier (hosted via Chromium `CDM_10/11` ABI when installed).
pub const WIDEVINE_KEY_SYSTEM: &str = "com.widevine.alpha";

/// ISO/IEC 23001-7 Common SystemID for ClearKey `pssh` boxes (`1077efec-c0b2-4d02-ace3-3c1e52e2fb4b`).
pub const CLEARKEY_PSSH_SYSTEM_ID: [u8; 16] = [
    0x10, 0x77, 0xef, 0xec, 0xc0, 0xb2, 0x4d, 0x02, 0xac, 0xe3, 0x3c, 0x1e, 0x52, 0xe2, 0xfb, 0x4b,
];

/// Maximum number of key IDs permitted in a single initData or JWK license payload.
pub const MAX_KEYS_PER_PAYLOAD: usize = 256;

/// Maximum number of concurrent ClearKey sessions per isolated `cdm-host` process.
pub const MAX_ACTIVE_SESSIONS: usize = 64;

/// Supported W3C EME initialization data formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InitDataType {
    /// ISO/IEC 23001-7 Common Encryption `pssh` box stream (`"cenc"`).
    Cenc,
    /// W3C JSON Key IDs object (`"keyids"`).
    KeyIds,
    /// Raw 16-byte WebM Key ID (`"webm"`).
    Webm,
}

/// W3C EME `MediaKeySessionType`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionType {
    #[default]
    #[serde(rename = "temporary")]
    Temporary,
    #[serde(rename = "persistent-license")]
    PersistentLicense,
}

impl SessionType {
    #[must_use]
    pub const fn as_w3c_str(self) -> &'static str {
        match self {
            Self::Temporary => "temporary",
            Self::PersistentLicense => "persistent-license",
        }
    }
}

/// W3C EME `MediaKeyStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStatus {
    Usable,
    Expired,
    Released,
    OutputRestricted,
    OutputDownscaled,
    StatusPending,
    InternalError,
}

/// CENC subsample clear/encrypted byte range (ISO/IEC 23001-7 §9.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsampleEntry {
    pub clear_bytes: u32,
    pub cipher_bytes: u32,
}

/// Memory-wiped 128-bit AES content key.
///
/// Implements [`Zeroize`] and [`ZeroizeOnDrop`] and redacts its `Debug` output so secret key bytes
/// are never leaked to logs or retained in freed heap memory.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ClearKeyMaterial([u8; 16]);

impl ClearKeyMaterial {
    /// Constructs a new 128-bit key wrapper.
    #[must_use]
    pub const fn new(raw: [u8; 16]) -> Self {
        Self(raw)
    }

    /// Borrows the raw 16-byte AES-128 key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for ClearKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClearKeyMaterial([REDACTED])")
    }
}

/// Outcome of creating a ClearKey session and generating its initial license request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedSession {
    pub session_id: String,
    pub key_ids: Vec<[u8; 16]>,
    pub license_request_json: Vec<u8>,
}

/// Formats a 16-byte key ID as lowercase hexadecimal.
#[must_use]
pub fn key_id_to_hex(kid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in kid {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Encodes a 16-byte key ID as unpadded base64url (W3C ClearKey JWK / license format).
#[must_use]
pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64url_16(field_name: &str, encoded: &str) -> CdmResult<[u8; 16]> {
    if encoded.is_empty() {
        return Err(CdmError::InvalidJwk(format!(
            "field '{field_name}' must not be empty"
        )));
    }
    if encoded.contains('=') || encoded.contains('+') || encoded.contains('/') {
        return Err(CdmError::InvalidJwk(format!(
            "field '{field_name}' must use unpadded base64url encoding"
        )));
    }
    let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|err| {
        CdmError::InvalidJwk(format!("field '{field_name}' is not valid base64url: {err}"))
    })?;
    let arr: [u8; 16] = decoded.try_into().map_err(|v: Vec<u8>| {
        CdmError::InvalidJwk(format!(
            "field '{field_name}' must decode to exactly 16 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(arr)
}

#[derive(Deserialize)]
struct KeyIdsInitDataJson {
    kids: Vec<String>,
}

#[derive(Serialize)]
struct ClearKeyLicenseRequest<'a> {
    kids: Vec<String>,
    #[serde(rename = "type")]
    session_type: &'a str,
}

#[derive(Deserialize)]
struct ClearKeyJwkSet {
    keys: Vec<ClearKeyJwkEntry>,
    #[serde(rename = "type")]
    #[allow(dead_code)]
    session_type: Option<String>,
}

#[derive(Deserialize)]
struct ClearKeyJwkEntry {
    kty: String,
    kid: String,
    k: String,
}

fn push_unique_kid(out: &mut Vec<[u8; 16]>, kid: [u8; 16]) -> CdmResult<()> {
    if !out.contains(&kid) {
        if out.len() >= MAX_KEYS_PER_PAYLOAD {
            return Err(CdmError::InvalidInitData(format!(
                "exceeded maximum of {MAX_KEYS_PER_PAYLOAD} key IDs"
            )));
        }
        out.push(kid);
    }
    Ok(())
}

/// Parses W3C EME `initData` (`cenc`, `keyids`, or `webm`) and returns deduplicated 16-byte Key IDs.
pub fn parse_init_data(
    init_data_type: InitDataType,
    init_data: &[u8],
) -> CdmResult<Vec<[u8; 16]>> {
    if init_data.is_empty() {
        return Err(CdmError::InvalidInitData(
            "initialization data cannot be empty".to_owned(),
        ));
    }

    match init_data_type {
        InitDataType::Webm => {
            let kid: [u8; 16] = init_data.try_into().map_err(|_| {
                CdmError::InvalidInitData(format!(
                    "webm initData must be exactly 16 bytes, got {}",
                    init_data.len()
                ))
            })?;
            Ok(vec![kid])
        }
        InitDataType::KeyIds => parse_keyids_json(init_data),
        InitDataType::Cenc => parse_cenc_pssh_stream(init_data),
    }
}

fn parse_keyids_json(raw: &[u8]) -> CdmResult<Vec<[u8; 16]>> {
    let parsed: KeyIdsInitDataJson = serde_json::from_slice(raw).map_err(|err| {
        CdmError::InvalidInitData(format!("invalid 'keyids' JSON initData: {err}"))
    })?;
    if parsed.kids.is_empty() {
        return Err(CdmError::InvalidInitData(
            "'keyids' initData must contain at least one key ID".to_owned(),
        ));
    }
    let mut kids = Vec::with_capacity(parsed.kids.len().min(MAX_KEYS_PER_PAYLOAD));
    for raw_kid in &parsed.kids {
        let kid = decode_b64url_16("kids[]", raw_kid)
            .map_err(|err| CdmError::InvalidInitData(err.to_string()))?;
        push_unique_kid(&mut kids, kid)?;
    }
    Ok(kids)
}

/// Parses one or more concatenated ISO/IEC 23001-7 `pssh` boxes (`cenc` initData).
fn parse_cenc_pssh_stream(mut data: &[u8]) -> CdmResult<Vec<[u8; 16]>> {
    let mut clearkey_kids = Vec::new();
    let mut generic_v1_kids = Vec::new();
    let mut saw_pssh = false;

    while !data.is_empty() {
        if data.len() < 8 {
            return Err(CdmError::InvalidInitData(
                "truncated ISO BMFF box header in cenc initData".to_owned(),
            ));
        }

        let raw_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let box_type = &data[4..8];
        let (box_len, header_len): (usize, usize) = match raw_size {
            0 => (data.len(), 8),
            1 => {
                if data.len() < 16 {
                    return Err(CdmError::InvalidInitData(
                        "truncated 64-bit box size in cenc initData".to_owned(),
                    ));
                }
                let ext_size = u64::from_be_bytes([
                    data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
                ]);
                let ext_usize = usize::try_from(ext_size).map_err(|_| {
                    CdmError::InvalidInitData("64-bit pssh box size overflows usize".to_owned())
                })?;
                if ext_usize < 16 {
                    return Err(CdmError::InvalidInitData(
                        "invalid 64-bit pssh box size < 16".to_owned(),
                    ));
                }
                (ext_usize, 16)
            }
            n if n < 8 => {
                return Err(CdmError::InvalidInitData(format!(
                    "invalid ISO BMFF box size {n} < 8"
                )));
            }
            n => (n as usize, 8),
        };

        if box_len > data.len() {
            return Err(CdmError::InvalidInitData(format!(
                "pssh box size {box_len} exceeds remaining buffer ({} bytes)",
                data.len()
            )));
        }

        let box_body = &data[header_len..box_len];
        data = &data[box_len..];

        if box_type != b"pssh" {
            return Err(CdmError::InvalidInitData(
                "cenc initData may only contain 'pssh' boxes".to_owned(),
            ));
        }
        saw_pssh = true;

        // FullBox header: version(1) + flags(3) + SystemID(16) = 20 bytes minimum.
        if box_body.len() < 20 {
            return Err(CdmError::InvalidInitData(
                "truncated 'pssh' box body (< 20 bytes)".to_owned(),
            ));
        }
        let version = box_body[0];
        let mut system_id = [0u8; 16];
        system_id.copy_from_slice(&box_body[4..20]);
        let mut cursor = 20usize;

        if version == 1 {
            if box_body.len() < cursor + 4 {
                return Err(CdmError::InvalidInitData(
                    "truncated v1 'pssh' KID_count".to_owned(),
                ));
            }
            let kid_count = u32::from_be_bytes([
                box_body[cursor],
                box_body[cursor + 1],
                box_body[cursor + 2],
                box_body[cursor + 3],
            ]) as usize;
            cursor += 4;

            if kid_count > MAX_KEYS_PER_PAYLOAD {
                return Err(CdmError::InvalidInitData(format!(
                    "v1 'pssh' KID_count {kid_count} exceeds limit {MAX_KEYS_PER_PAYLOAD}"
                )));
            }
            let kids_bytes = kid_count.checked_mul(16).ok_or_else(|| {
                CdmError::InvalidInitData("v1 'pssh' KID table size overflow".to_owned())
            })?;
            let kids_end = cursor.checked_add(kids_bytes).ok_or_else(|| {
                CdmError::InvalidInitData("v1 'pssh' KID table offset overflow".to_owned())
            })?;
            if kids_end > box_body.len() {
                return Err(CdmError::InvalidInitData(
                    "truncated v1 'pssh' KID array".to_owned(),
                ));
            }

            let target = if system_id == CLEARKEY_PSSH_SYSTEM_ID {
                &mut clearkey_kids
            } else {
                &mut generic_v1_kids
            };
            for &kid in box_body[cursor..kids_end].as_chunks::<16>().0 {
                push_unique_kid(target, kid)?;
            }
            cursor = kids_end;
        } else if version > 1 {
            return Err(CdmError::InvalidInitData(format!(
                "unsupported 'pssh' box version {version}"
            )));
        }

        // DataSize(4) + Data(DataSize)
        if box_body.len() < cursor + 4 {
            return Err(CdmError::InvalidInitData(
                "truncated 'pssh' DataSize field".to_owned(),
            ));
        }
        let data_size = u32::from_be_bytes([
            box_body[cursor],
            box_body[cursor + 1],
            box_body[cursor + 2],
            box_body[cursor + 3],
        ]) as usize;
        cursor += 4;
        let data_end = cursor.checked_add(data_size).ok_or_else(|| {
            CdmError::InvalidInitData("'pssh' DataSize overflow".to_owned())
        })?;
        if data_end > box_body.len() {
            return Err(CdmError::InvalidInitData(
                "truncated 'pssh' Data payload".to_owned(),
            ));
        }
        let pssh_data = &box_body[cursor..data_end];
        if version == 0 && system_id == CLEARKEY_PSSH_SYSTEM_ID && !pssh_data.is_empty() {
            if pssh_data.len() == 16 {
                let mut kid = [0u8; 16];
                kid.copy_from_slice(pssh_data);
                push_unique_kid(&mut clearkey_kids, kid)?;
            } else if let Ok(json_kids) = parse_keyids_json(pssh_data) {
                for kid in json_kids {
                    push_unique_kid(&mut clearkey_kids, kid)?;
                }
            }
        }
    }

    if !saw_pssh {
        return Err(CdmError::InvalidInitData(
            "no 'pssh' boxes found in cenc initData".to_owned(),
        ));
    }

    let selected = if !clearkey_kids.is_empty() {
        clearkey_kids
    } else {
        generic_v1_kids
    };

    if selected.is_empty() {
        return Err(CdmError::InvalidInitData(
            "cenc 'pssh' box contained no extractable key IDs".to_owned(),
        ));
    }
    Ok(selected)
}

/// Builds a W3C EME v1 `cenc` ClearKey `pssh` box containing the provided 16-byte Key IDs.
#[must_use]
pub fn build_clearkey_cenc_pssh(key_ids: &[[u8; 16]]) -> Vec<u8> {
    let total_size = 8 + 4 + 16 + 4 + (key_ids.len() * 16) + 4;
    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&(total_size as u32).to_be_bytes());
    out.extend_from_slice(b"pssh");
    // version = 1, flags = 0
    out.extend_from_slice(&[1, 0, 0, 0]);
    out.extend_from_slice(&CLEARKEY_PSSH_SYSTEM_ID);
    out.extend_from_slice(&(key_ids.len() as u32).to_be_bytes());
    for kid in key_ids {
        out.extend_from_slice(kid);
    }
    // DataSize = 0
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// Generates a W3C ClearKey JSON license request message (`{"kids":[...],"type":"..."}`).
pub fn generate_license_request(
    key_ids: &[[u8; 16]],
    session_type: SessionType,
) -> CdmResult<Vec<u8>> {
    if key_ids.is_empty() {
        return Err(CdmError::InvalidInitData(
            "cannot generate license request without at least one key ID".to_owned(),
        ));
    }
    let req = ClearKeyLicenseRequest {
        kids: key_ids.iter().map(|kid| encode_b64url(kid)).collect(),
        session_type: session_type.as_w3c_str(),
    };
    serde_json::to_vec(&req)
        .map_err(|err| CdmError::InvalidInitData(format!("failed to serialize license request: {err}")))
}

/// Parses a W3C ClearKey JWK Set license response into `(key_id, Zeroize-protected key)` pairs.
pub fn parse_jwk_key_set(response_json: &[u8]) -> CdmResult<Vec<([u8; 16], ClearKeyMaterial)>> {
    if response_json.is_empty() {
        return Err(CdmError::InvalidJwk("empty JWK license payload".to_owned()));
    }
    let parsed: ClearKeyJwkSet = serde_json::from_slice(response_json)
        .map_err(|err| CdmError::InvalidJwk(format!("malformed JWK JSON: {err}")))?;
    if parsed.keys.is_empty() {
        return Err(CdmError::InvalidJwk(
            "JWK license payload contains no keys".to_owned(),
        ));
    }
    if parsed.keys.len() > MAX_KEYS_PER_PAYLOAD {
        return Err(CdmError::InvalidJwk(format!(
            "JWK license payload exceeds limit of {MAX_KEYS_PER_PAYLOAD} keys"
        )));
    }

    let mut out = Vec::with_capacity(parsed.keys.len());
    for entry in &parsed.keys {
        if entry.kty != "oct" {
            return Err(CdmError::InvalidJwk(format!(
                "unsupported JWK key type '{}'; ClearKey requires 'oct'",
                entry.kty
            )));
        }
        let kid = decode_b64url_16("kid", &entry.kid)?;
        let mut raw_key = decode_b64url_16("k", &entry.k)?;
        let mat = ClearKeyMaterial::new(raw_key);
        raw_key.zeroize();
        out.push((kid, mat));
    }
    Ok(out)
}

/// Increments the low 64-bit big-endian block counter in `counter[8..16]` with wraparound,
/// leaving the upper 64-bit nonce in `counter[0..8]` untouched (ISO/IEC 23001-7 §10.1).
fn increment_cenc_counter(counter: &mut [u8; 16]) {
    let low = u64::from_be_bytes([
        counter[8],
        counter[9],
        counter[10],
        counter[11],
        counter[12],
        counter[13],
        counter[14],
        counter[15],
    ]);
    let next = low.wrapping_add(1).to_be_bytes();
    counter[8..16].copy_from_slice(&next);
}

/// Decrypts (or encrypts, since CTR is symmetric) a CENC AES-128-CTR sample with optional subsamples.
///
/// Follows ISO/IEC 23001-7:
/// - Accepts 8-byte IVs (zero-extended in the low 64-bit block counter) or 16-byte IVs.
/// - When `subsamples` is empty, the entire `ciphertext` buffer is decrypted.
/// - When `subsamples` is non-empty, each entry copies `clear_bytes` verbatim and decrypts
///   `cipher_bytes` using a continuous AES-128-CTR keystream across all subsamples.
pub fn decrypt_cenc_aes128_ctr(
    key: &ClearKeyMaterial,
    iv: &[u8],
    ciphertext: &[u8],
    subsamples: &[SubsampleEntry],
) -> CdmResult<Vec<u8>> {
    let eight_byte_iv = match iv.len() {
        8 => true,
        16 => false,
        other => {
            return Err(CdmError::InvalidIvLength {
                expected: "8 or 16",
                actual: other,
            });
        }
    };

    let mut counter = [0u8; 16];
    if eight_byte_iv {
        counter[..8].copy_from_slice(iv);
    } else {
        counter.copy_from_slice(iv);
    }

    if !subsamples.is_empty() {
        let mut expected_total = 0usize;
        for (idx, sub) in subsamples.iter().enumerate() {
            let entry_len = (sub.clear_bytes as usize)
                .checked_add(sub.cipher_bytes as usize)
                .ok_or_else(|| {
                    CdmError::InvalidSubsampleLayout(format!("subsample[{idx}] length overflow"))
                })?;
            expected_total = expected_total.checked_add(entry_len).ok_or_else(|| {
                CdmError::InvalidSubsampleLayout("cumulative subsample length overflow".to_owned())
            })?;
        }
        if expected_total != ciphertext.len() {
            return Err(CdmError::InvalidSubsampleLayout(format!(
                "subsample total ({expected_total} bytes) does not match sample length ({} bytes)",
                ciphertext.len()
            )));
        }
    }

    let cipher = Aes128::new_from_slice(key.as_bytes())
        .map_err(|err| CdmError::DecryptionFailed(format!("AES-128 key init failed: {err}")))?;

    let mut output = Vec::with_capacity(ciphertext.len());
    let mut keystream = [0u8; 16];
    let mut block_offset = 16usize; // forces fresh block generation on first encrypted byte

    let mut xor_encrypted = |src: &[u8], dst: &mut Vec<u8>| {
        for &byte in src {
            if block_offset == 16 {
                let mut block = aes::Block::from(counter);
                cipher.encrypt_block(&mut block);
                keystream.copy_from_slice(&block);
                increment_cenc_counter(&mut counter);
                block_offset = 0;
            }
            dst.push(byte ^ keystream[block_offset]);
            block_offset += 1;
        }
    };

    if subsamples.is_empty() {
        xor_encrypted(ciphertext, &mut output);
    } else {
        let mut cursor = 0usize;
        for sub in subsamples {
            let clear_len = sub.clear_bytes as usize;
            let cipher_len = sub.cipher_bytes as usize;
            output.extend_from_slice(&ciphertext[cursor..cursor + clear_len]);
            cursor += clear_len;
            xor_encrypted(&ciphertext[cursor..cursor + cipher_len], &mut output);
            cursor += cipher_len;
        }
    }

    counter.zeroize();
    keystream.zeroize();
    Ok(output)
}

struct ClearKeySession {
    #[allow(dead_code)]
    session_type: SessionType,
    closed: bool,
    keys: BTreeMap<[u8; 16], ClearKeyMaterial>,
    statuses: BTreeMap<[u8; 16], KeyStatus>,
}

impl Drop for ClearKeySession {
    fn drop(&mut self) {
        self.keys.clear();
    }
}

/// Stateful W3C ClearKey CDM engine holding active sessions and zeroized key tables.
#[derive(Default)]
pub struct ClearKeyCdm {
    sessions: HashMap<String, ClearKeySession>,
}

impl ClearKeyCdm {
    /// Creates an empty ClearKey CDM instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently tracked sessions (open or closed before removal).
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.values().filter(|s| !s.closed).count()
    }

    /// Creates a new ClearKey session from W3C `initData` and returns its license request JSON.
    pub fn create_session(
        &mut self,
        session_type: SessionType,
        init_data_type: InitDataType,
        init_data: &[u8],
    ) -> CdmResult<CreatedSession> {
        if self.active_session_count() >= MAX_ACTIVE_SESSIONS {
            return Err(CdmError::InvalidInitData(format!(
                "maximum concurrent ClearKey sessions ({MAX_ACTIVE_SESSIONS}) reached"
            )));
        }

        let key_ids = parse_init_data(init_data_type, init_data)?;
        let license_request_json = generate_license_request(&key_ids, session_type)?;

        let mut statuses = BTreeMap::new();
        for &kid in &key_ids {
            statuses.insert(kid, KeyStatus::StatusPending);
        }

        let session_id = format!("ck-{}", Uuid::new_v4());
        self.sessions.insert(
            session_id.clone(),
            ClearKeySession {
                session_type,
                closed: false,
                keys: BTreeMap::new(),
                statuses,
            },
        );

        Ok(CreatedSession {
            session_id,
            key_ids,
            license_request_json,
        })
    }

    /// Updates an open ClearKey session with a W3C JWK key-set license response.
    pub fn update_session(
        &mut self,
        session_id: &str,
        jwk_response_json: &[u8],
    ) -> CdmResult<Vec<([u8; 16], KeyStatus)>> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| CdmError::SessionNotFound(session_id.to_owned()))?;
        if session.closed {
            return Err(CdmError::SessionClosed(session_id.to_owned()));
        }

        let parsed_keys = parse_jwk_key_set(jwk_response_json)?;
        for (kid, material) in parsed_keys {
            session.keys.insert(kid, material);
            session.statuses.insert(kid, KeyStatus::Usable);
        }

        Ok(session.statuses.iter().map(|(&k, &s)| (k, s)).collect())
    }

    /// Decrypts a CENC AES-128-CTR media sample using a key loaded in `session_id`.
    pub fn decrypt_sample(
        &self,
        session_id: &str,
        key_id: &[u8; 16],
        iv: &[u8],
        ciphertext: &[u8],
        subsamples: &[SubsampleEntry],
    ) -> CdmResult<Vec<u8>> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| CdmError::SessionNotFound(session_id.to_owned()))?;
        if session.closed {
            return Err(CdmError::SessionClosed(session_id.to_owned()));
        }
        let key = session.keys.get(key_id).ok_or_else(|| CdmError::KeyNotFound {
            key_id_hex: key_id_to_hex(key_id),
        })?;
        decrypt_cenc_aes128_ctr(key, iv, ciphertext, subsamples)
    }

    /// Returns the current `MediaKeyStatus` entries for a session.
    pub fn key_statuses(&self, session_id: &str) -> CdmResult<Vec<([u8; 16], KeyStatus)>> {
        let session = self
            .sessions
            .get(session_id)
            .ok_or_else(|| CdmError::SessionNotFound(session_id.to_owned()))?;
        Ok(session.statuses.iter().map(|(&k, &s)| (k, s)).collect())
    }

    /// Closes a session and immediately wipes all key material via `ZeroizeOnDrop`.
    pub fn close_session(&mut self, session_id: &str) -> CdmResult<()> {
        let session = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| CdmError::SessionNotFound(session_id.to_owned()))?;
        session.closed = true;
        session.keys.clear();
        for status in session.statuses.values_mut() {
            *status = KeyStatus::Released;
        }
        Ok(())
    }

    /// Drops and zeroizes all active sessions.
    pub fn clear_all_sessions(&mut self) {
        self.sessions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearkey_cenc_aes128_ctr_roundtrip_and_subsamples() {
        let key = ClearKeyMaterial::new([
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        let iv8 = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7];
        let plaintext = b"Damascus ClearKey AES-128-CTR CENC test payload spanning >2 AES blocks!";

        let ciphertext = decrypt_cenc_aes128_ctr(&key, &iv8, plaintext, &[]).expect("encrypt");
        assert_ne!(ciphertext.as_slice(), plaintext);
        let recovered = decrypt_cenc_aes128_ctr(&key, &iv8, &ciphertext, &[]).expect("decrypt");
        assert_eq!(recovered.as_slice(), plaintext);

        // Subsample encryption preserves clear NAL headers verbatim and encrypts only cipher ranges.
        let subsamples = vec![
            SubsampleEntry {
                clear_bytes: 9,
                cipher_bytes: 20,
            },
            SubsampleEntry {
                clear_bytes: 5,
                cipher_bytes: (plaintext.len() - 34) as u32,
            },
        ];
        let sub_ct = decrypt_cenc_aes128_ctr(&key, &iv8, plaintext, &subsamples).expect("sub enc");
        assert_eq!(&sub_ct[0..9], &plaintext[0..9]);
        assert_eq!(&sub_ct[29..34], &plaintext[29..34]);
        assert_ne!(&sub_ct[9..29], &plaintext[9..29]);

        let sub_pt = decrypt_cenc_aes128_ctr(&key, &iv8, &sub_ct, &subsamples).expect("sub dec");
        assert_eq!(sub_pt.as_slice(), plaintext);
    }

    #[test]
    fn clearkey_pssh_and_jwk_validation() {
        let kid = [0x11u8; 16];
        let pssh = build_clearkey_cenc_pssh(&[kid]);
        let parsed = parse_init_data(InitDataType::Cenc, &pssh).expect("parse pssh");
        assert_eq!(parsed, vec![kid]);

        // Reject malformed JWK (non-oct kty, wrong length, padded base64).
        assert!(parse_jwk_key_set(b"{}").is_err());
        assert!(parse_jwk_key_set(br#"{"keys":[]}"#).is_err());
        assert!(
            parse_jwk_key_set(br#"{"keys":[{"kty":"RSA","kid":"EREREREREREREREREREREQ","k":"EREREREREREREREREREREQ"}]}"#)
                .is_err()
        );
        assert!(
            parse_jwk_key_set(br#"{"keys":[{"kty":"oct","kid":"EREREREREREREREREREREQ==","k":"EREREREREREREREREREREQ"}]}"#)
                .is_err()
        );
        assert!(
            parse_jwk_key_set(br#"{"keys":[{"kty":"oct","kid":"AQID","k":"EREREREREREREREREREREQ"}]}"#)
                .is_err()
        );
    }

    #[test]
    fn cenc_16byte_iv_wraps_low_64bit_counter_without_carrying_into_upper_nonce() {
        // ISO/IEC 23001-7 §10.1: low 64-bit counter wraps 0xFFFF_FFFF_FFFF_FFFF -> 0x0000_0000_0000_0000
        // while preserving upper 64-bit nonce bytes [0..8] identically.
        let mut counter = [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff,
        ];
        increment_cenc_counter(&mut counter);
        assert_eq!(
            counter,
            [
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ]
        );

        // Verify end-to-end 2-block CTR decryption across the 64-bit counter wrap boundary
        // produces the exact keystream of block0(nonce || FFFF..FF) || block1(nonce || 0000..00).
        let key = ClearKeyMaterial::new([0x42u8; 16]);
        let iv_at_max = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff,
        ];
        let zeros = [0u8; 32];
        let keystream = decrypt_cenc_aes128_ctr(&key, &iv_at_max, &zeros, &[]).expect("keystream");

        let cipher = Aes128::new_from_slice(key.as_bytes()).unwrap();
        let mut expected_b0 = aes::Block::from(iv_at_max);
        cipher.encrypt_block(&mut expected_b0);
        let mut wrapped_ctr = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let mut expected_b1 = aes::Block::from(wrapped_ctr);
        cipher.encrypt_block(&mut expected_b1);
        wrapped_ctr.zeroize();

        assert_eq!(&keystream[0..16], expected_b0.as_slice());
        assert_eq!(&keystream[16..32], expected_b1.as_slice());
    }
}
