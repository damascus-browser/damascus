//! Isolated-world form detector, safe credential filler, and WebAuthn JS bridge
//! (`engines/servo-host/src/form_detector.rs`).
//!
//! Designed for M5 wiring into `servo_engine.rs`:
//! - `build_form_detector_userscript(autofill_nonce)` captures immutable JS intrinsics
//!   before page scripts execute, pierces open Shadow DOMs, detects login/TOTP inputs,
//!   and emits nonce-authenticated `__RUST_BROWSER_AUTOFILL__:<nonce>:<json>` markers.
//! - `parse_and_validate_autofill_marker(...)` verifies the per-tab nonce, checks that
//!   the reported origin matches `webview.url()` origin, and validates finite non-negative rects.
//! - `build_fill_credential_script(...)` fills credentials via `origInputValueDesc.set`
//!   without ever echoing passwords in JS errors or `ConsoleLogged`.
//! - `build_webauthn_hook_script(webauthn_nonce)` / `parse_and_validate_webauthn_marker(...)` /
//!   `build_resolve_webauthn_script(...)` bridge `navigator.credentials.create/get` (`publicKey`).

use browser_core::{
    AutofillFillPayload, AutofillFormEvent, BoundingBox, DetectedFormField, FormFieldKind, TabId,
    WebAuthnCeremonyRequest, WebAuthnCeremonyResponse, WebAuthnKind,
};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

/// Console marker prefix emitted by the form detector `UserScript`.
pub const AUTOFILL_MARKER_PREFIX: &str = "__RUST_BROWSER_AUTOFILL__:";
/// Console marker prefix emitted by the `navigator.credentials` WebAuthn hook `UserScript`.
pub const WEBAUTHN_MARKER_PREFIX: &str = "__RUST_BROWSER_WEBAUTHN__:";

/// Returns `true` when `message` carries an internal autofill or WebAuthn bridge marker
/// that MUST be stripped/suppressed in `show_console_message` and NEVER forwarded to
/// `EngineToShell::ConsoleLogged`.
#[must_use]
pub fn is_internal_credential_marker(message: &str) -> bool {
    message.starts_with(AUTOFILL_MARKER_PREFIX) || message.starts_with(WEBAUTHN_MARKER_PREFIX)
}

#[derive(Debug, Deserialize)]
struct RawDetectedField {
    field_id: String,
    kind: FormFieldKind,
    #[serde(default)]
    name: String,
    #[serde(default)]
    autocomplete: String,
    rect: BoundingBox,
    #[serde(default)]
    has_value: bool,
}

#[derive(Debug, Deserialize)]
struct RawAutofillPayload {
    origin: String,
    #[serde(default)]
    action_url: Option<String>,
    #[serde(default)]
    fields: Vec<RawDetectedField>,
    #[serde(default)]
    focused_field_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawWebAuthnPayload {
    #[serde(rename = "requestId")]
    request_id: String,
    kind: String,
    origin: String,
    #[serde(rename = "rpId", default)]
    rp_id: Option<String>,
    #[serde(rename = "optionsJson")]
    options_json: String,
}

/// Builds the nonce-authenticated isolated-world form detector `UserScript` registered
/// once per `WebView`.
///
/// Captures built-in intrinsics (`console.debug`, `JSON.stringify`,
/// `Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')`,
/// `Element.prototype.getBoundingClientRect`) at initialization before untrusted page
/// scripts run, and also installs a non-writable, nonce-gated fill helper for
/// [`build_fill_credential_script`].
#[must_use]
pub fn build_form_detector_userscript(autofill_nonce: &str) -> String {
    let nonce_json = serde_json::to_string(autofill_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "(() => {{\
            if (typeof window === 'undefined' || window.__rustBrowserAutofillInstalled) return;\
            Object.defineProperty(window, '__rustBrowserAutofillInstalled', {{ value: true, configurable: false }});\
            const nonce = {nonce_json};\
            const marker = '{AUTOFILL_MARKER_PREFIX}';\
            const origConsoleDebug = (typeof console !== 'undefined' && typeof console.debug === 'function')\
                ? console.debug.bind(console)\
                : (() => {{}});\
            const origJsonStringify = JSON.stringify;\
            const origCall = Function.prototype.call;\
            const origReflectApply = (typeof Reflect !== 'undefined' && typeof Reflect.apply === 'function')\
                ? Reflect.apply\
                : null;\
            const origInputValueDesc = (typeof HTMLInputElement !== 'undefined' && HTMLInputElement.prototype)\
                ? Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')\
                : null;\
            const origGetRect = (typeof Element !== 'undefined' && Element.prototype && Element.prototype.getBoundingClientRect)\
                ? Element.prototype.getBoundingClientRect\
                : null;\
            const origDispatchEvent = (typeof EventTarget !== 'undefined' && EventTarget.prototype && typeof EventTarget.prototype.dispatchEvent === 'function')\
                ? EventTarget.prototype.dispatchEvent\
                : null;\
            const EventCtor = typeof Event === 'function' ? Event : null;\
            const invoke0 = (fn, thisArg) => origReflectApply\
                ? origReflectApply(origCall, fn, [thisArg])\
                : origCall.call(fn, thisArg);\
            const invoke1 = (fn, thisArg, arg) => origReflectApply\
                ? origReflectApply(origCall, fn, [thisArg, arg])\
                : origCall.call(fn, thisArg, arg);\
            const fieldIds = new WeakMap();\
            let nextFieldNum = 1;\
            const getFieldId = (el) => {{\
                let id = fieldIds.get(el);\
                if (!id) {{\
                    id = 'rb-af-' + (nextFieldNum++);\
                    fieldIds.set(el, id);\
                }}\
                return id;\
            }};\
            const readValue = (el) => {{\
                try {{\
                    if (origInputValueDesc && origInputValueDesc.get) return String(invoke0(origInputValueDesc.get, el) || '');\
                    return String(el.value || '');\
                }} catch (_) {{ return ''; }}\
            }};\
            const writeValue = (el, val) => {{\
                if (origInputValueDesc && origInputValueDesc.set) {{\
                    invoke1(origInputValueDesc.set, el, String(val));\
                }} else {{\
                    el.value = String(val);\
                }}\
                if (EventCtor) {{\
                    if (origDispatchEvent) {{\
                        try {{ invoke1(origDispatchEvent, el, new EventCtor('input', {{ bubbles: true }})); }} catch (_) {{}}\
                        try {{ invoke1(origDispatchEvent, el, new EventCtor('change', {{ bubbles: true }})); }} catch (_) {{}}\
                    }} else {{\
                        try {{ el.dispatchEvent(new EventCtor('input', {{ bubbles: true }})); }} catch (_) {{}}\
                        try {{ el.dispatchEvent(new EventCtor('change', {{ bubbles: true }})); }} catch (_) {{}}\
                    }}\
                }}\
            }};\
            const collectInputs = (root, out) => {{\
                if (!root || !root.querySelectorAll) return;\
                let nodes;\
                try {{ nodes = root.querySelectorAll('*'); }} catch (_) {{ return; }}\
                for (let i = 0; i < nodes.length; i++) {{\
                    const el = nodes[i];\
                    if (el.tagName === 'INPUT') out.push(el);\
                    if (el.shadowRoot) collectInputs(el.shadowRoot, out);\
                }}\
            }};\
            const classifyInput = (el, hasSiblingPassword) => {{\
                const t = String(el.type || 'text').toLowerCase();\
                if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'reset' || t === 'checkbox' || t === 'radio' || t === 'file' || t === 'image') return null;\
                const ac = String(el.getAttribute && el.getAttribute('autocomplete') || '').toLowerCase();\
                const nameHint = (String(el.name || '') + ' ' + String(el.id || '') + ' ' + String(el.placeholder || '')).toLowerCase();\
                if (t === 'password') {{\
                    return ac.indexOf('new-password') !== -1 ? 'NewPassword' : 'Password';\
                }}\
                if (ac.indexOf('one-time-code') !== -1 || /\\b(totp|otp|2fa|mfa|passcode)\\b/.test(nameHint)) {{\
                    return 'Totp';\
                }}\
                if (t === 'email' || ac.indexOf('email') !== -1) {{\
                    return hasSiblingPassword || ac.indexOf('email') !== -1 ? 'Email' : null;\
                }}\
                if (ac.indexOf('username') !== -1 || (hasSiblingPassword && (t === 'text' || t === 'tel' || t === ''))) {{\
                    if (ac.indexOf('username') !== -1 || /user|login|account|email|uid/.test(nameHint) || el.form) {{\
                        return 'Username';\
                    }}\
                }}\
                return null;\
            }};\
            const findDeepActiveElement = () => {{\
                let active = document.activeElement;\
                while (active && active.shadowRoot && active.shadowRoot.activeElement) {{\
                    active = active.shadowRoot.activeElement;\
                }}\
                return active;\
            }};\
            const scanAndEmit = (explicitFocus) => {{\
                try {{\
                    if (!document || !document.documentElement) return;\
                    const inputs = [];\
                    collectInputs(document, inputs);\
                    const hasPassword = inputs.some((el) => String(el.type || '').toLowerCase() === 'password');\
                    const active = explicitFocus || findDeepActiveElement();\
                    const detected = [];\
                    let focusedId = null;\
                    let actionUrl = null;\
                    for (const el of inputs) {{\
                        const kind = classifyInput(el, hasPassword);\
                        if (!kind) continue;\
                        const r = origGetRect ? invoke0(origGetRect, el) : el.getBoundingClientRect();\
                        if (!r || !Number.isFinite(r.x) || !Number.isFinite(r.y) || !Number.isFinite(r.width) || !Number.isFinite(r.height)) continue;\
                        if (r.width <= 0 || r.height <= 0) continue;\
                        const fid = getFieldId(el);\
                        if (active === el) focusedId = fid;\
                        if (!actionUrl && el.form && el.form.action) actionUrl = String(el.form.action);\
                        detected.push({{\
                            field_id: fid,\
                            kind,\
                            name: String(el.name || el.id || ''),\
                            autocomplete: String(el.getAttribute && el.getAttribute('autocomplete') || ''),\
                            rect: {{ x: r.x, y: r.y, width: r.width, height: r.height }},\
                            has_value: readValue(el).length > 0\
                        }});\
                    }}\
                    if (detected.length === 0) return;\
                    const hasInteresting = detected.some((f) => f.kind === 'Password' || f.kind === 'NewPassword' || f.kind === 'Totp');\
                    if (!hasInteresting && !focusedId) return;\
                    const payload = {{\
                        origin: String(window.location && window.location.origin || ''),\
                        action_url: actionUrl,\
                        fields: detected,\
                        focused_field_id: focusedId\
                    }};\
                    origConsoleDebug(marker + nonce + ':' + origJsonStringify(payload));\
                }} catch (_) {{}}\
            }};\
            Object.defineProperty(window, '__rustBrowserAutofillFill', {{\
                configurable: false,\
                writable: false,\
                value: function(candidateNonce, expectedOrigin, username, password, totpCode, submit) {{\
                    try {{\
                        if (candidateNonce !== nonce) return {{ ok: false, code: 'nonce_mismatch' }};\
                        if (String(window.location && window.location.origin || '') !== expectedOrigin) {{\
                            return {{ ok: false, code: 'origin_mismatch' }};\
                        }}\
                        const inputs = [];\
                        collectInputs(document, inputs);\
                        const hasPassword = inputs.some((el) => String(el.type || '').toLowerCase() === 'password');\
                        let targetForm = null;\
                        let filledUser = false;\
                        let filledPass = false;\
                        let filledTotp = false;\
                        for (const el of inputs) {{\
                            const kind = classifyInput(el, hasPassword);\
                            if (!kind) continue;\
                            if ((kind === 'Username' || kind === 'Email') && !filledUser && typeof username === 'string' && username.length > 0) {{\
                                writeValue(el, username);\
                                filledUser = true;\
                                if (!targetForm && el.form) targetForm = el.form;\
                            }} else if ((kind === 'Password' || kind === 'NewPassword') && !filledPass && typeof password === 'string') {{\
                                writeValue(el, password);\
                                filledPass = true;\
                                if (!targetForm && el.form) targetForm = el.form;\
                            }} else if (kind === 'Totp' && !filledTotp && typeof totpCode === 'string' && totpCode.length > 0) {{\
                                writeValue(el, totpCode);\
                                filledTotp = true;\
                                if (!targetForm && el.form) targetForm = el.form;\
                            }}\
                        }}\
                        if (submit && targetForm) {{\
                            if (typeof targetForm.requestSubmit === 'function') targetForm.requestSubmit();\
                            else if (typeof targetForm.submit === 'function') targetForm.submit();\
                        }}\
                        return {{ ok: filledUser || filledPass || filledTotp, code: 'ok' }};\
                    }} catch (_) {{\
                        return {{ ok: false, code: 'fill_error' }};\
                    }}\
                }}\
            }});\
            let mutTimer = null;\
            let obsAttached = false;\
            const attachObserver = () => {{\
                if (obsAttached || typeof MutationObserver !== 'function') return;\
                obsAttached = true;\
                const obs = new MutationObserver((records) => {{\
                    let hasRelevant = false;\
                    if (records) {{\
                        for (let i = 0; i < records.length && !hasRelevant; i++) {{\
                            const added = records[i].addedNodes;\
                            if (!added) continue;\
                            for (let j = 0; j < added.length; j++) {{\
                                const el = added[j];\
                                if (el && el.nodeType === 1) {{\
                                    const tag = el.tagName;\
                                    if (tag === 'INPUT' || tag === 'FORM' || (el.querySelector && el.querySelector('input,form'))) {{\
                                        hasRelevant = true;\
                                        break;\
                                    }}\
                                }}\
                            }}\
                        }}\
                    }}\
                    if (!hasRelevant) return;\
                    if (mutTimer) clearTimeout(mutTimer);\
                    mutTimer = setTimeout(() => scanAndEmit(null), 120);\
                }});\
                obs.observe(document.documentElement || document, {{ childList: true, subtree: true }});\
            }};\
            document.addEventListener('focusin', (e) => {{\
                const target = e && e.composedPath ? e.composedPath()[0] : (e ? e.target : null);\
                if (target && target.tagName === 'INPUT') {{\
                    attachObserver();\
                    scanAndEmit(target);\
                }}\
            }}, true);\
            document.addEventListener('DOMContentLoaded', () => {{\
                if (document.querySelector && document.querySelector('form, input[type=password], input[type=email]')) {{\
                    attachObserver();\
                    scanAndEmit(null);\
                }}\
            }}, true);\
        }})();"
    )
}

/// Validates and converts an intercepted `__RUST_BROWSER_AUTOFILL__:<nonce>:<json>` console
/// marker into an [`AutofillFormEvent`].
///
/// Rejects messages whose nonce does not match `expected_nonce`, whose `webview_url` is not
/// an `http:`/`https:` origin matching the reported origin, or that contain zero valid
/// finite non-negative field bounding boxes.
#[must_use]
pub fn parse_and_validate_autofill_marker(
    tab_id: TabId,
    expected_nonce: &str,
    webview_url: Option<&Url>,
    message: &str,
) -> Option<AutofillFormEvent> {
    let rest = message.strip_prefix(AUTOFILL_MARKER_PREFIX)?;
    let (candidate_nonce, payload_json) = rest.split_once(':')?;
    if !constant_time_eq_str(candidate_nonce, expected_nonce) {
        return None;
    }

    let real_url = webview_url?;
    if real_url.scheme() != "http" && real_url.scheme() != "https" {
        return None;
    }
    let expected_origin = real_url.origin().ascii_serialization();

    let parsed: RawAutofillPayload = serde_json::from_str(payload_json).ok()?;
    if parsed.origin != expected_origin {
        return None;
    }

    let fields: Vec<DetectedFormField> = parsed
        .fields
        .into_iter()
        .filter(|f| !f.field_id.is_empty() && f.rect.is_valid())
        .map(|f| DetectedFormField {
            field_id: f.field_id,
            kind: f.kind,
            name: f.name,
            autocomplete: f.autocomplete,
            rect: f.rect,
            has_value: f.has_value,
        })
        .collect();

    if fields.is_empty() {
        return None;
    }

    let focused_field_id = parsed
        .focused_field_id
        .filter(|fid| fields.iter().any(|f| f.field_id == *fid));

    Some(AutofillFormEvent {
        tab_id,
        origin: expected_origin,
        action_url: parsed.action_url,
        fields,
        focused_field_id,
    })
}

/// Builds a non-echoing JS expression for `ShellToEngine::FillCredential`.
///
/// Security invariant: errors caught inside the script return static error codes (`'fill_error'`,
/// `'origin_mismatch'`, `'nonce_mismatch'`) and NEVER include the password or TOTP secret in
/// any thrown error or console message.
#[must_use]
pub fn build_fill_credential_script(
    autofill_nonce: &str,
    payload: &AutofillFillPayload,
) -> String {
    let nonce_json = serde_json::to_string(autofill_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    let origin_json = serde_json::to_string(&payload.origin).unwrap_or_else(|_| "\"\"".to_owned());
    let user_json = serde_json::to_string(&payload.username).unwrap_or_else(|_| "\"\"".to_owned());
    let pass_json = serde_json::to_string(&payload.password).unwrap_or_else(|_| "\"\"".to_owned());
    let totp_json = serde_json::to_string(&payload.totp_code).unwrap_or_else(|_| "null".to_owned());
    let submit = if payload.submit { "true" } else { "false" };

    format!(
        "(() => {{\
            try {{\
                if (typeof window.__rustBrowserAutofillFill === 'function') {{\
                    return window.__rustBrowserAutofillFill({nonce_json}, {origin_json}, {user_json}, {pass_json}, {totp_json}, {submit});\
                }}\
                if (String(window.location && window.location.origin || '') !== {origin_json}) {{\
                    return {{ ok: false, code: 'origin_mismatch' }};\
                }}\
                const origCall = Function.prototype.call;\
                const origReflectApply = (typeof Reflect !== 'undefined' && typeof Reflect.apply === 'function') ? Reflect.apply : null;\
                const origDispatchEvent = (typeof EventTarget !== 'undefined' && EventTarget.prototype && typeof EventTarget.prototype.dispatchEvent === 'function') ? EventTarget.prototype.dispatchEvent : null;\
                const EventCtor = typeof Event === 'function' ? Event : null;\
                const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');\
                const invoke1 = (fn, thisArg, arg) => origReflectApply ? origReflectApply(origCall, fn, [thisArg, arg]) : origCall.call(fn, thisArg, arg);\
                const setVal = (el, v) => {{\
                    if (desc && desc.set) invoke1(desc.set, el, String(v));\
                    else el.value = String(v);\
                    if (EventCtor) {{\
                        if (origDispatchEvent) {{\
                            invoke1(origDispatchEvent, el, new EventCtor('input', {{ bubbles: true }}));\
                            invoke1(origDispatchEvent, el, new EventCtor('change', {{ bubbles: true }}));\
                        }} else {{\
                            el.dispatchEvent(new EventCtor('input', {{ bubbles: true }}));\
                            el.dispatchEvent(new EventCtor('change', {{ bubbles: true }}));\
                        }}\
                    }}\
                }};\
                const inputs = Array.from(document.querySelectorAll('input'));\
                let uDone = false, pDone = false, tDone = false;\
                const u = {user_json}, p = {pass_json}, t = {totp_json};\
                for (const el of inputs) {{\
                    const typ = String(el.type || 'text').toLowerCase();\
                    const ac = String(el.getAttribute('autocomplete') || '').toLowerCase();\
                    if ((typ === 'password') && !pDone) {{ setVal(el, p); pDone = true; }}\
                    else if ((ac.indexOf('one-time-code') !== -1) && !tDone && t) {{ setVal(el, t); tDone = true; }}\
                    else if ((typ === 'text' || typ === 'email') && !uDone && u) {{ setVal(el, u); uDone = true; }}\
                }}\
                return {{ ok: uDone || pDone || tDone, code: 'ok' }};\
            }} catch (_) {{\
                return {{ ok: false, code: 'fill_error' }};\
            }}\
        }})()"
    )
}

/// Builds the nonce-authenticated `navigator.credentials` WebAuthn hook `UserScript`.
#[must_use]
pub fn build_webauthn_hook_script(webauthn_nonce: &str) -> String {
    let nonce_json = serde_json::to_string(webauthn_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    format!(
        "(() => {{\
            if (typeof window === 'undefined' || window.__rustBrowserWebAuthnInstalled) return;\
            Object.defineProperty(window, '__rustBrowserWebAuthnInstalled', {{ value: true, configurable: false }});\
            const nonce = {nonce_json};\
            const marker = '{WEBAUTHN_MARKER_PREFIX}';\
            const origConsoleDebug = (typeof console !== 'undefined' && typeof console.debug === 'function')\
                ? console.debug.bind(console)\
                : (() => {{}});\
            const origJsonStringify = JSON.stringify;\
            const origJsonParse = JSON.parse;\
            const pending = new Map();\
            let helpers = null;\
            const getHelpers = () => {{\
                if (helpers) return helpers;\
                const toBase64Url = (buf) => {{\
                    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);\
                    let bin = '';\
                    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);\
                    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');\
                }};\
                const fromBase64Url = (val) => {{\
                    if (Array.isArray(val)) return new Uint8Array(val).buffer;\
                    let b64 = String(val || '').replace(/-/g, '+').replace(/_/g, '/');\
                    while (b64.length % 4 !== 0) b64 += '=';\
                    const bin = atob(b64);\
                    const arr = new Uint8Array(bin.length);\
                    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);\
                    return arr.buffer;\
                }};\
                const normalizeBinary = (val) => {{\
                    if (val instanceof ArrayBuffer) return toBase64Url(val);\
                    if (ArrayBuffer.isView(val)) return toBase64Url(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));\
                    if (Array.isArray(val)) return val.map(normalizeBinary);\
                    if (val && typeof val === 'object') {{\
                        const out = {{}};\
                        for (const k of Object.keys(val)) out[k] = normalizeBinary(val[k]);\
                        return out;\
                    }}\
                    return val;\
                }};\
                const makeUuid = () => {{\
                    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();\
                    const bytes = new Uint8Array(16);\
                    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(bytes);\
                    else for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);\
                    bytes[6] = (bytes[6] & 0x0f) | 0x40;\
                    bytes[8] = (bytes[8] & 0x3f) | 0x80;\
                    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');\
                    return hex.slice(0,8)+'-'+hex.slice(8,12)+'-'+hex.slice(12,16)+'-'+hex.slice(16,20)+'-'+hex.slice(20);\
                }};\
                const hydrateCredential = (rawJson) => {{\
                    const obj = origJsonParse(rawJson);\
                    const resp = obj.response || {{}};\
                    const hydratedResp = Object.assign({{}}, resp);\
                    if (resp.clientDataJSON != null) hydratedResp.clientDataJSON = fromBase64Url(resp.clientDataJSON);\
                    if (resp.attestationObject != null) hydratedResp.attestationObject = fromBase64Url(resp.attestationObject);\
                    if (resp.authenticatorData != null) hydratedResp.authenticatorData = fromBase64Url(resp.authenticatorData);\
                    if (resp.signature != null) hydratedResp.signature = fromBase64Url(resp.signature);\
                    if (resp.userHandle != null) hydratedResp.userHandle = fromBase64Url(resp.userHandle);\
                    else if ('userHandle' in hydratedResp) hydratedResp.userHandle = null;\
                    if (resp.authenticatorData != null) {{\
                        const authBuf = hydratedResp.authenticatorData;\
                        hydratedResp.getAuthenticatorData = () => authBuf;\
                    }}\
                    if (Array.isArray(resp.transports)) {{\
                        const tr = resp.transports.slice();\
                        hydratedResp.getTransports = () => tr;\
                    }}\
                    const cred = typeof window.PublicKeyCredential === 'function'\
                        ? Object.create(window.PublicKeyCredential.prototype)\
                        : {{}};\
                    return Object.assign(cred, {{\
                        id: obj.id,\
                        rawId: obj.rawId != null ? fromBase64Url(obj.rawId) : fromBase64Url(obj.id),\
                        type: obj.type || 'public-key',\
                        authenticatorAttachment: obj.authenticatorAttachment || null,\
                        response: hydratedResp,\
                        getClientExtensionResults: () => obj.clientExtensionResults || {{}},\
                        toJSON: () => obj\
                    }});\
                }};\
                helpers = {{ normalizeBinary, makeUuid, hydrateCredential }};\
                return helpers;\
            }};\
            Object.defineProperty(window, '__rustBrowserResolveWebAuthn', {{\
                configurable: false,\
                writable: false,\
                value: function(candidateNonce, requestId, ok, payloadOrError) {{\
                    if (candidateNonce !== nonce) return false;\
                    const entry = pending.get(requestId);\
                    if (!entry) return false;\
                    pending.delete(requestId);\
                    if (ok) {{\
                        try {{ entry.resolve(getHelpers().hydrateCredential(payloadOrError)); }}\
                        catch (e) {{ entry.reject(new DOMException(String(e), 'OperationError')); }}\
                    }} else {{\
                        entry.reject(new DOMException(String(payloadOrError || 'NotAllowedError'), 'NotAllowedError'));\
                    }}\
                    return true;\
                }}\
            }});\
            const origCreds = navigator && navigator.credentials;\
            const origCreate = origCreds && origCreds.create ? origCreds.create.bind(origCreds) : null;\
            const origGet = origCreds && origCreds.get ? origCreds.get.bind(origCreds) : null;\
            const dispatchCeremony = (kind, publicKeyOpts) => {{\
                return new Promise((resolve, reject) => {{\
                    const h = getHelpers();\
                    const requestId = h.makeUuid();\
                    pending.set(requestId, {{ resolve, reject }});\
                    const normalized = h.normalizeBinary(publicKeyOpts);\
                    const rpId = normalized && ((normalized.rp && normalized.rp.id) || normalized.rpId) || (window.location && window.location.hostname) || '';\
                    const envelope = {{\
                        requestId,\
                        kind,\
                        origin: String(window.location && window.location.origin || ''),\
                        rpId: String(rpId),\
                        optionsJson: origJsonStringify({{ publicKey: normalized }})\
                    }};\
                    origConsoleDebug(marker + nonce + ':' + origJsonStringify(envelope));\
                }});\
            }};\
            const hookCreate = function(options) {{\
                if (options && options.publicKey) return dispatchCeremony('Create', options.publicKey);\
                if (origCreate) return origCreate(options);\
                return Promise.reject(new DOMException('CredentialsContainer.create unsupported', 'NotSupportedError'));\
            }};\
            const hookGet = function(options) {{\
                if (options && options.publicKey) return dispatchCeremony('Get', options.publicKey);\
                if (origGet) return origGet(options);\
                return Promise.reject(new DOMException('CredentialsContainer.get unsupported', 'NotSupportedError'));\
            }};\
            if (typeof window.AuthenticatorResponse !== 'function') {{\
                class AuthenticatorResponse {{}}\
                class AuthenticatorAttestationResponse extends AuthenticatorResponse {{}}\
                class AuthenticatorAssertionResponse extends AuthenticatorResponse {{}}\
                try {{\
                    Object.defineProperty(window, 'AuthenticatorResponse', {{ value: AuthenticatorResponse, configurable: true, writable: true }});\
                    Object.defineProperty(window, 'AuthenticatorAttestationResponse', {{ value: AuthenticatorAttestationResponse, configurable: true, writable: true }});\
                    Object.defineProperty(window, 'AuthenticatorAssertionResponse', {{ value: AuthenticatorAssertionResponse, configurable: true, writable: true }});\
                }} catch (_) {{}}\
            }}\
            if (typeof window.PublicKeyCredential !== 'function') {{\
                class PublicKeyCredential {{\
                    static isUserVerifyingPlatformAuthenticatorAvailable() {{ return Promise.resolve(true); }}\
                    static isConditionalMediationAvailable() {{ return Promise.resolve(true); }}\
                    static getClientCapabilities() {{\
                        return Promise.resolve({{\
                            conditionalCreate: true,\
                            conditionalGet: true,\
                            hybridTransport: false,\
                            passkeyPlatformAuthenticator: true,\
                            userVerifyingPlatformAuthenticator: true\
                        }});\
                    }}\
                }}\
                try {{\
                    Object.defineProperty(window, 'PublicKeyCredential', {{ value: PublicKeyCredential, configurable: true, writable: true }});\
                }} catch (_) {{}}\
            }}\
            if (typeof CredentialsContainer !== 'undefined' && CredentialsContainer.prototype) {{\
                try {{\
                    Object.defineProperty(CredentialsContainer.prototype, 'create', {{ value: hookCreate, configurable: true }});\
                    Object.defineProperty(CredentialsContainer.prototype, 'get', {{ value: hookGet, configurable: true }});\
                }} catch (_) {{}}\
            }}\
            if (typeof navigator !== 'undefined') {{\
                try {{\
                    if (!navigator.credentials) {{\
                        Object.defineProperty(navigator, 'credentials', {{\
                            value: {{ create: hookCreate, get: hookGet }},\
                            configurable: true\
                        }});\
                    }} else {{\
                        Object.defineProperty(navigator.credentials, 'create', {{ value: hookCreate, configurable: true }});\
                        Object.defineProperty(navigator.credentials, 'get', {{ value: hookGet, configurable: true }});\
                    }}\
                }} catch (_) {{}}\
            }}\
        }})();"
    )
}

/// Validates and parses an intercepted `__RUST_BROWSER_WEBAUTHN__:<nonce>:<json>` console
/// marker into a [`WebAuthnCeremonyRequest`].
#[must_use]
pub fn parse_and_validate_webauthn_marker(
    tab_id: TabId,
    expected_nonce: &str,
    webview_url: Option<&Url>,
    message: &str,
) -> Option<WebAuthnCeremonyRequest> {
    let rest = message.strip_prefix(WEBAUTHN_MARKER_PREFIX)?;
    let (candidate_nonce, payload_json) = rest.split_once(':')?;
    if !constant_time_eq_str(candidate_nonce, expected_nonce) {
        return None;
    }

    let real_url = webview_url?;
    if real_url.scheme() != "http" && real_url.scheme() != "https" {
        return None;
    }
    let expected_origin = real_url.origin().ascii_serialization();
    let host = real_url.host_str()?.to_ascii_lowercase();

    let parsed: RawWebAuthnPayload = serde_json::from_str(payload_json).ok()?;
    if parsed.origin != expected_origin {
        return None;
    }

    let request_id = Uuid::parse_str(parsed.request_id.trim()).ok()?;
    let kind = match parsed.kind.as_str() {
        "Create" | "create" => WebAuthnKind::Create,
        "Get" | "get" => WebAuthnKind::Get,
        _ => return None,
    };

    let rp_id = parsed
        .rp_id
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host.clone());

    if !is_valid_rp_id_for_host(&rp_id, &host) {
        return None;
    }

    Some(WebAuthnCeremonyRequest {
        request_id,
        tab_id,
        origin: expected_origin,
        rp_id,
        kind,
        options_json: parsed.options_json,
    })
}

/// Builds the JS call resolving or rejecting a pending `navigator.credentials` promise.
#[must_use]
pub fn build_resolve_webauthn_script(
    webauthn_nonce: &str,
    response: &WebAuthnCeremonyResponse,
) -> String {
    let nonce_json = serde_json::to_string(webauthn_nonce).unwrap_or_else(|_| "\"\"".to_owned());
    let req_id_json =
        serde_json::to_string(&response.request_id.to_string()).unwrap_or_else(|_| "\"\"".to_owned());
    let (ok_flag, payload_json) = match &response.credential_json {
        Ok(cred) => (
            "true",
            serde_json::to_string(cred).unwrap_or_else(|_| "\"{}\"".to_owned()),
        ),
        Err(err) => (
            "false",
            serde_json::to_string(err).unwrap_or_else(|_| "\"NotAllowedError\"".to_owned()),
        ),
    };

    format!(
        "(() => {{\
            try {{\
                if (typeof window.__rustBrowserResolveWebAuthn === 'function') {{\
                    return window.__rustBrowserResolveWebAuthn({nonce_json}, {req_id_json}, {ok_flag}, {payload_json});\
                }}\
                return false;\
            }} catch (_) {{ return false; }}\
        }})()"
    )
}

fn is_valid_rp_id_for_host(rp_id: &str, host: &str) -> bool {
    if rp_id == host {
        return true;
    }
    if let Some(suffix) = host.strip_suffix(rp_id) {
        return suffix.ends_with('.');
    }
    false
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_autofill_marker_origin_nonce_and_rects() {
        let tab_id = TabId::new();
        let nonce = "nonce-abc-123";
        let page_url = Url::parse("https://accounts.example.com/signin").unwrap();

        let valid_msg = format!(
            "{AUTOFILL_MARKER_PREFIX}{nonce}:{}",
            serde_json::json!({
                "origin": "https://accounts.example.com",
                "action_url": "https://accounts.example.com/session",
                "focused_field_id": "rb-af-2",
                "fields": [
                    {
                        "field_id": "rb-af-1",
                        "kind": "Username",
                        "name": "user",
                        "autocomplete": "username",
                        "rect": { "x": 100.0, "y": 140.0, "width": 240.0, "height": 34.0 },
                        "has_value": true
                    },
                    {
                        "field_id": "rb-af-2",
                        "kind": "Password",
                        "name": "password",
                        "autocomplete": "current-password",
                        "rect": { "x": 100.0, "y": 190.0, "width": 240.0, "height": 34.0 },
                        "has_value": false
                    }
                ]
            })
        );

        assert!(is_internal_credential_marker(&valid_msg));
        let event =
            parse_and_validate_autofill_marker(tab_id, nonce, Some(&page_url), &valid_msg)
                .expect("valid autofill event");
        assert_eq!(event.origin, "https://accounts.example.com");
        assert_eq!(event.fields.len(), 2);
        assert_eq!(event.focused_field_id.as_deref(), Some("rb-af-2"));

        // Spoofed origin must be rejected
        let spoofed_origin = valid_msg.replace("https://accounts.example.com", "https://evil.org");
        assert!(
            parse_and_validate_autofill_marker(tab_id, nonce, Some(&page_url), &spoofed_origin)
                .is_none()
        );

        // Wrong nonce must be rejected
        assert!(
            parse_and_validate_autofill_marker(tab_id, "wrong-nonce", Some(&page_url), &valid_msg)
                .is_none()
        );

        // Negative dimensions must be filtered out
        let neg_rect = format!(
            "{AUTOFILL_MARKER_PREFIX}{nonce}:{}",
            serde_json::json!({
                "origin": "https://accounts.example.com",
                "fields": [{
                    "field_id": "rb-af-1",
                    "kind": "Password",
                    "name": "pw",
                    "rect": { "x": 0.0, "y": 0.0, "width": -5.0, "height": 20.0 }
                }]
            })
        );
        assert!(
            parse_and_validate_autofill_marker(tab_id, nonce, Some(&page_url), &neg_rect).is_none()
        );
    }

    #[test]
    fn fill_credential_script_never_leaks_secret_in_error_paths() {
        let payload = AutofillFillPayload {
            tab_id: TabId::new(),
            origin: "https://accounts.example.com".to_owned(),
            username: "alice".to_owned(),
            password: "super-secret-password".to_owned(),
            totp_code: Some("123456".to_owned()),
            submit: false,
        };
        let js = build_fill_credential_script("nonce-1", &payload);
        assert!(js.contains("__rustBrowserAutofillFill"));
        assert!(js.contains("fill_error"));
        assert!(js.contains("origin_mismatch"));
        // Verify catch block does not stringify or console-log errors
        assert!(!js.contains("console.log"));
        assert!(!js.contains("console.error"));
    }

    #[test]
    fn validates_webauthn_marker_and_rp_id_scope() {
        let tab_id = TabId::new();
        let nonce = "wa-nonce-1";
        let page_url = Url::parse("https://login.example.com/passkey").unwrap();
        let req_id = Uuid::new_v4();

        let msg = format!(
            "{WEBAUTHN_MARKER_PREFIX}{nonce}:{}",
            serde_json::json!({
                "requestId": req_id.to_string(),
                "kind": "Create",
                "origin": "https://login.example.com",
                "rpId": "example.com",
                "optionsJson": "{\"publicKey\":{\"challenge\":\"AQID\"}}"
            })
        );
        assert!(is_internal_credential_marker(&msg));
        let parsed = parse_and_validate_webauthn_marker(tab_id, nonce, Some(&page_url), &msg)
            .expect("valid webauthn marker");
        assert_eq!(parsed.request_id, req_id);
        assert_eq!(parsed.kind, WebAuthnKind::Create);
        assert_eq!(parsed.rp_id, "example.com");

        // Unrelated RP ID must be rejected
        let bad_rp = msg.replace("\"example.com\"", "\"attacker.org\"");
        assert!(
            parse_and_validate_webauthn_marker(tab_id, nonce, Some(&page_url), &bad_rp).is_none()
        );

        let resolve_js = build_resolve_webauthn_script(
            nonce,
            &WebAuthnCeremonyResponse {
                request_id: req_id,
                credential_json: Ok("{\"id\":\"cred-1\"}".to_owned()),
            },
        );
        assert!(resolve_js.contains("__rustBrowserResolveWebAuthn"));
    }

    #[test]
    fn form_detector_userscript_filters_mutation_observer_to_inputs_and_forms() {
        let js = build_form_detector_userscript("nonce-mut-1");
        assert!(js.contains("const origCall = Function.prototype.call;"));
        assert!(js.contains("const origDispatchEvent ="));
        assert!(js.contains("Reflect.apply"));
        assert!(js.contains("origCall.call("));
        assert!(js.contains("new MutationObserver((records)"));
        assert!(js.contains("el.nodeType === 1"));
        assert!(js.contains("tag === 'INPUT' || tag === 'FORM'"));
        assert!(js.contains("el.querySelector('input,form')"));
        assert!(js.contains("if (!hasRelevant) return;"));
        assert!(js.contains("document.querySelector('form, input[type=password], input[type=email]')"));
        assert!(js.contains("attachObserver();"));
        let dcl_idx = js.find("DOMContentLoaded").unwrap();
        let dcl_tail = &js[dcl_idx..];
        assert!(
            dcl_tail.contains("attachObserver();scanAndEmit(null);")
                || dcl_tail.contains("attachObserver();                    scanAndEmit(null);"),
            "scanAndEmit(null) must be gated behind form/password/email querySelector"
        );

        let wa_js = build_webauthn_hook_script("wa-lazy-1");
        assert!(wa_js.contains("const getHelpers = () =>"));
        assert!(wa_js.contains("getHelpers().hydrateCredential"));
    }
}
