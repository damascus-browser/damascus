/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use js::context::JSContext;
use js::conversions::{ConversionResult, FromJSValConvertible, ToJSValConvertible};
use js::jsapi::{
    CallArgs, CompartmentSpecifier, HandleValueArray, Heap, JS_GetFunctionObject,
    JSContext as RawJSContext, JSObject, OnNewGlobalHookOption,
};
use js::jsval::{DoubleValue, ObjectValue, UndefinedValue};
use js::realm::{AutoRealm, CurrentRealm};
use js::rust::wrappers2::{
    Call, Compile1, CurrentGlobalOrNull, JS_ClearPendingException, JS_ExecuteScript,
    JS_IsExceptionPending, JS_NewFunction, JS_NewGlobalObject, JS_WrapObject, JS_WrapValue,
};
use js::rust::{RealmOptions, SIMPLE_GLOBAL_CLASS, transform_str_to_source_text};
use script_bindings::js::{JS_DefineProperty, JS_GetProperty, PropertyFlags};
use script_bindings::principals::ServoJSPrincipals;
use script_bindings::reflector::DomObject;
use script_bindings::root::DomRoot;
use script_bindings::settings_stack::run_a_script;
use serde::Deserialize;
use servo_base::id::WebViewId;
use uuid::Uuid;

use crate::dom::bindings::codegen::Bindings::WindowBinding::WindowMethods;
use crate::dom::html::htmlheadelement::HTMLHeadElement;
use crate::dom::node::NodeTraits;
use crate::dom::window::Window;
use crate::realms::enter_auto_realm;
use crate::scripting::script_execution::{ScriptOptions, fill_compile_options};

/// Prefix marking a `UserScript` that only needs to run in subframes (`!win.is_top_level()`).
/// Checked in Rust before SpiderMonkey lexing/parsing so top-level documents pay zero cost.
pub const SUBFRAME_ONLY_PREFIX: &str = "/* __RB_SUBFRAME_ONLY__ */\n";

/// Prefix marking a `UserScript` or embedder eval payload that must execute inside the
/// per-Window isolated SpiderMonkey compartment (`CompartmentSpecifier::NewCompartmentAndZone`)
/// with a non-page-exposed native `GM_*` host dispatcher.
pub const ISOLATED_USERSCRIPT_PREFIX: &str = "/* __RB_ISOLATED_USERSCRIPT__:";

/// Embedder sentinel evaluated on a `WebView` to flush queued `GM_*` replies inside the
/// isolated SpiderMonkey compartment without entering the page JS realm.
pub const GM_FLUSH_SENTINEL: &str = "/* __RB_GM_FLUSH__ */";

/// Outbound `GM_*` host bridge request emitted directly from an isolated userscript compartment.
#[derive(Clone, Debug)]
pub struct UserscriptGmCall {
    pub webview_id: WebViewId,
    pub request_id: u64,
    pub script_id: String,
    pub op: String,
    pub payload_json: String,
}

/// Capability-checked `GM_*` reply delivered back to the isolated userscript compartment.
#[derive(Clone, Debug)]
pub struct UserscriptGmReply {
    pub request_id: u64,
    pub ok: bool,
    pub result_json: String,
    pub error: Option<String>,
}

type GmRequestHandler = Box<dyn Fn(UserscriptGmCall) + Send + Sync>;

static GM_REQUEST_HANDLER: OnceLock<Mutex<Option<GmRequestHandler>>> = OnceLock::new();
static GM_PENDING_REPLIES: OnceLock<Mutex<HashMap<WebViewId, VecDeque<UserscriptGmReply>>>> =
    OnceLock::new();
static NEXT_GM_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Maps an isolated SpiderMonkey global object pointer (as `usize`) to its owning
    /// `(WebViewId, page_window_jsobject)`.
    /// Entries are automatically removed when [`IsolatedGlobalGuard`] drops with its [`Window`].
    static ISOLATED_GLOBAL_TO_OWNER: RefCell<HashMap<usize, (WebViewId, *mut JSObject)>> =
        RefCell::new(HashMap::new());
}

/// Returns the owning page `Window` JS global object when `global` is an isolated userscript
/// compartment global (`SIMPLE_GLOBAL_CLASS`), allowing Servo's `GlobalScope::from_object` /
/// `JobQueue` microtask machinery to associate isolated Promises with their owning `Window`
/// while still executing microtasks inside the isolated SpiderMonkey compartment.
pub(crate) fn owner_global_for_isolated(global: *mut JSObject) -> Option<*mut JSObject> {
    if global.is_null() {
        return None;
    }
    ISOLATED_GLOBAL_TO_OWNER
        .with(|map| map.borrow().get(&(global as usize)).map(|(_, owner)| *owner))
}

/// RAII guard stored on [`Window`] that unregisters the isolated compartment global pointer on drop.
#[derive(Default)]
pub(crate) struct IsolatedGlobalGuard(usize);

impl IsolatedGlobalGuard {
    fn register(
        global_ptr: *mut JSObject,
        webview_id: WebViewId,
        owner_window_ptr: *mut JSObject,
    ) -> Self {
        let key = global_ptr as usize;
        ISOLATED_GLOBAL_TO_OWNER.with(|map| {
            map.borrow_mut().insert(key, (webview_id, owner_window_ptr));
        });
        Self(key)
    }
}

impl Drop for IsolatedGlobalGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            ISOLATED_GLOBAL_TO_OWNER.with(|map| {
                map.borrow_mut().remove(&self.0);
            });
        }
    }
}

/// Registers the embedder callback invoked whenever an isolated userscript compartment calls
/// its non-page-exposed native `GM_*` host dispatcher.
pub fn set_gm_request_handler(handler: GmRequestHandler) {
    let lock = GM_REQUEST_HANDLER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(handler);
    }
}

/// Queues a `GM_*` reply for delivery to the isolated compartment on `webview_id` when
/// [`GM_FLUSH_SENTINEL`] is processed on the script thread.
pub fn enqueue_gm_reply(webview_id: WebViewId, reply: UserscriptGmReply) {
    let lock = GM_PENDING_REPLIES.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = lock.lock() {
        guard.entry(webview_id).or_default().push_back(reply);
    }
}

fn drain_gm_replies(webview_id: WebViewId) -> Vec<UserscriptGmReply> {
    let Some(lock) = GM_PENDING_REPLIES.get() else {
        return Vec::new();
    };
    let Ok(mut guard) = lock.lock() else {
        return Vec::new();
    };
    guard
        .remove(&webview_id)
        .map(|q| q.into_iter().collect())
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
struct IsolatedUserscriptMeta {
    script_id: String,
    #[serde(default = "default_run_at")]
    run_at: String,
    #[serde(default)]
    no_frames: bool,
}

fn default_run_at() -> String {
    "document-end".to_owned()
}

fn parse_isolated_userscript(raw: &str) -> Option<(IsolatedUserscriptMeta, &str)> {
    let rest = raw.strip_prefix(ISOLATED_USERSCRIPT_PREFIX)?;
    let (header_json, body) = rest.split_once("*/")?;
    let meta: IsolatedUserscriptMeta = serde_json::from_str(header_json.trim()).ok()?;
    Some((meta, body.trim_start_matches(['\r', '\n'])))
}

/// Native `JSNative` bridge invoked ONLY inside the isolated SpiderMonkey compartment closure.
/// Never exposed on `globalThis`, `window`, or the page realm.
///
/// JS signature: `nativeSend(scriptId: string, op: string, payloadJson: string) -> number (requestId)`
#[expect(unsafe_code)]
unsafe extern "C" fn gm_native_send(
    raw_cx: *mut RawJSContext,
    argc: u32,
    vp: *mut js::jsval::JSVal,
) -> bool {
    let mut cx = unsafe { JSContext::from_ptr(NonNull::new(raw_cx).unwrap()) };
    let args = unsafe { CallArgs::from_vp(vp, argc) };
    let global_ptr = unsafe { CurrentGlobalOrNull(&cx) };
    let webview_id = ISOLATED_GLOBAL_TO_OWNER
        .with(|map| map.borrow().get(&(global_ptr as usize)).map(|(id, _)| *id));

    let Some(webview_id) = webview_id else {
        args.rval().set(DoubleValue(0.0));
        return true;
    };

    let read_str = |cx: &mut JSContext, idx: u32| -> String {
        if idx >= argc {
            return String::new();
        }
        let val = unsafe { js::rust::HandleValue::from_raw(args.get(idx)) };
        match String::from_jsval(cx, val, ()) {
            Ok(ConversionResult::Success(s)) => s,
            _ => String::new(),
        }
    };

    let script_id = read_str(&mut cx, 0);
    let op = read_str(&mut cx, 1);
    let payload_json = read_str(&mut cx, 2);

    if script_id.is_empty() || op.is_empty() {
        args.rval().set(DoubleValue(0.0));
        return true;
    }

    let request_id = NEXT_GM_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let call = UserscriptGmCall {
        webview_id,
        request_id,
        script_id,
        op,
        payload_json,
    };

    if let Some(lock) = GM_REQUEST_HANDLER.get() &&
        let Ok(guard) = lock.lock() &&
        let Some(handler) = guard.as_ref()
    {
        handler(call);
    }

    args.rval().set(DoubleValue(request_id as f64));
    true
}

/// Compartment-private bootstrap harness evaluated ONCE inside the isolated SpiderMonkey
/// compartment. Returns `{ invoke, resolve }` held strictly in Rust on [`Window`] — NEVER
/// attached to `globalThis` or the page `window`.
const ISOLATED_COMPARTMENT_HARNESS_JS: &str = r#"(function(nativeSend, sessionNonce, isTopFrame) {
  'use strict';
  const _Promise = Promise;
  const _Map = Map;
  const _JSON = JSON;
  const _String = String;
  const _Error = Error;
  const _Object = Object;
  const pending = new _Map();

  const applyInjectedStyle = (css) => {
    try {
      if (typeof css !== 'string' || !css.length || !document) return;
      const root = document.head || document.documentElement;
      if (!root) return;
      const st = document.createElement('style');
      st.setAttribute('data-rb-userscript-style', '1');
      st.textContent = css;
      root.appendChild(st);
    } catch (_) {}
  };

  const dispatch = (scriptId, nonce, payload) => {
    if (nonce !== sessionNonce) {
      return _Promise.reject(new _Error('invalid userscript session nonce'));
    }
    if (!payload || typeof payload !== 'object' || typeof payload.op !== 'string') {
      return _Promise.reject(new _Error('malformed GM request payload'));
    }
    const op = _String(payload.op);
    let xhrCallbacks = null;
    let wirePayload = payload;
    if (op === 'xml_http_request' && payload.request && typeof payload.request === 'object') {
      const d = payload.request;
      xhrCallbacks = {
        onload: typeof d.onload === 'function' ? d.onload : null,
        onerror: typeof d.onerror === 'function' ? d.onerror : null,
      };
      wirePayload = {
        op: 'xml_http_request',
        page_origin: _String(payload.page_origin || (location && location.origin) || ''),
        request: {
          method: _String(d.method || 'GET'),
          url: _String(d.url || ''),
          headers: (d.headers && typeof d.headers === 'object') ? d.headers : {},
          body: d.body != null ? _String(d.body) : null,
          timeout_ms: typeof d.timeout === 'number' ? d.timeout : (typeof d.timeout_ms === 'number' ? d.timeout_ms : null),
        },
      };
    }
    let payloadJson = '{}';
    try {
      payloadJson = _JSON.stringify(wirePayload);
    } catch (e) {
      return _Promise.reject(new _Error('failed to serialize GM payload: ' + _String(e)));
    }
    const reqId = nativeSend(_String(scriptId), op, payloadJson);
    if (!reqId) {
      return _Promise.reject(new _Error('GM host dispatcher unavailable'));
    }
    return new _Promise((resolve, reject) => {
      pending.set(reqId, { resolve, reject, op, xhrCallbacks });
    });
  };

  const resolve = (requestId, ok, resultJson, errorMsg) => {
    const entry = pending.get(requestId);
    if (!entry) return;
    pending.delete(requestId);
    if (!ok) {
      const err = new _Error(_String(errorMsg || 'GM request denied'));
      if (entry.xhrCallbacks && entry.xhrCallbacks.onerror) {
        try { entry.xhrCallbacks.onerror({ error: err.message }); } catch (_) {}
      }
      entry.reject(err);
      return;
    }
    let parsed = null;
    try {
      parsed = resultJson ? _JSON.parse(resultJson) : null;
    } catch (_) {
      parsed = resultJson;
    }
    if (entry.op === 'add_style' && parsed && typeof parsed.css === 'string') {
      applyInjectedStyle(parsed.css);
    }
    if (entry.op === 'xml_http_request' && parsed && typeof parsed === 'object') {
      const normalized = {
        status: parsed.status || 0,
        finalUrl: parsed.final_url || parsed.finalUrl || '',
        responseHeaders: parsed.response_headers || parsed.responseHeaders || {},
        responseText: parsed.response_text || parsed.responseText || '',
      };
      if (entry.xhrCallbacks && entry.xhrCallbacks.onload) {
        try { entry.xhrCallbacks.onload(normalized); } catch (_) {}
      }
      entry.resolve(normalized);
      return;
    }
    entry.resolve(parsed);
  };

  const invoke = (factoryFn, runAt, noFrames) => {
    if (noFrames && !isTopFrame) return;
    if (typeof factoryFn !== 'function') return;
    const run = () => {
      try {
        factoryFn(dispatch, sessionNonce);
      } catch (_) {}
    };
    const mode = _String(runAt || 'document-end').toLowerCase();
    if (mode === 'document-start' || !document || document.readyState !== 'loading') {
      run();
    } else {
      try {
        document.addEventListener('DOMContentLoaded', run, { once: true });
      } catch (_) {
        run();
      }
    }
  };

  return _Object.freeze({ invoke, resolve });
})"#;

#[expect(unsafe_code)]
fn compile_and_eval_in_current_realm(
    cx: &mut CurrentRealm,
    code: &str,
    filename: &str,
    mut rval: js::rust::MutableHandleValue,
) -> bool {
    let mut script_options = ScriptOptions::empty();
    script_options.set(ScriptOptions::ReturnsAValue, true);
    let options = fill_compile_options(cx, filename, script_options, None, 1);
    let mut source = transform_str_to_source_text(code);
    rooted!(&in(cx) let compiled = unsafe { Compile1(cx, options.ptr, &mut source) });
    if compiled.is_null() {
        if unsafe { JS_IsExceptionPending(cx) } {
            unsafe { JS_ClearPendingException(cx) };
        }
        return false;
    }
    let ok = unsafe { JS_ExecuteScript(cx, compiled.handle(), rval.reborrow()) };
    if !ok && unsafe { JS_IsExceptionPending(cx) } {
        unsafe { JS_ClearPendingException(cx) };
    }
    ok
}

/// Lazily creates and caches a true isolated SpiderMonkey compartment (`NewCompartmentAndZone`)
/// and its compartment-private `{ invoke, resolve }` harness on `win`.
#[expect(unsafe_code)]
fn ensure_isolated_compartment(
    cx: &mut JSContext,
    win: &Window,
) -> Option<(*mut JSObject, *mut JSObject)> {
    {
        let existing_global = win.isolated_userscript_global().borrow();
        let existing_harness = win.isolated_userscript_harness().borrow();
        if let (Some(g), Some(h)) = (existing_global.as_ref(), existing_harness.as_ref()) {
            let gp = g.get();
            let hp = h.get();
            if !gp.is_null() && !hp.is_null() {
                return Some((gp, hp));
            }
        }
    }

    // 1. Collect authentic page DOM objects & safe Web API values from the page realm BEFORE
    //    entering the isolated compartment.
    let page_win_ptr = win.reflector().get_jsobject().get();
    let page_doc_ptr = win.Document().reflector().get_jsobject().get();
    let page_loc_ptr = win.Location(cx).reflector().get_jsobject().get();
    let is_top_level = win.is_top_level();

    const FORWARDED_WEB_APIS: &[&str] = &[
        "console",
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "requestAnimationFrame",
        "cancelAnimationFrame",
        "MutationObserver",
        "Event",
        "CustomEvent",
        "Node",
        "Element",
        "HTMLElement",
        "CSS",
        "getComputedStyle",
        "URL",
        "URLSearchParams",
        "atob",
        "btoa",
    ];

    let mut page_api_vals: Vec<(&'static str, Box<Heap<js::jsval::JSVal>>)> = Vec::new();
    {
        let mut page_realm = enter_auto_realm(cx, win.as_global_scope());
        let page_cx = &mut page_realm.current_realm();
        rooted!(&in(page_cx) let page_win = page_win_ptr);
        for &prop_name in FORWARDED_WEB_APIS {
            if let Ok(c_name) = CString::new(prop_name) {
                rooted!(&in(page_cx) let mut val = UndefinedValue());
                if JS_GetProperty(page_cx, page_win.handle(), &c_name, val.handle_mut()) &&
                    !val.get().is_undefined()
                {
                    page_api_vals.push((prop_name, Heap::boxed(val.get())));
                } else if unsafe { JS_IsExceptionPending(page_cx) } {
                    unsafe { JS_ClearPendingException(page_cx) };
                }
            }
        }
    }

    // 2. Create a brand-new SpiderMonkey Compartment AND GC Zone with SIMPLE_GLOBAL_CLASS.
    let mut options = RealmOptions::default();
    options.creationOptions_.compSpec_ = CompartmentSpecifier::NewCompartmentAndZone;
    options.creationOptions_.__bindgen_anon_1.comp_ = ptr::null_mut();
    let principal = ServoJSPrincipals::new::<crate::DomTypeHolder>(&win.origin());

    rooted!(&in(cx) let isolated_global = unsafe {
        JS_NewGlobalObject(
            cx,
            &SIMPLE_GLOBAL_CLASS,
            principal.as_raw(),
            OnNewGlobalHookOption::FireOnNewGlobalHook,
            &*options,
        )
    });
    if isolated_global.is_null() {
        return None;
    }

    let iso_ptr = isolated_global.get();
    let guard = IsolatedGlobalGuard::register(iso_ptr, win.webview_id(), page_win_ptr);

    // 3. Enter the isolated compartment, wrap authentic DOM objects + Web APIs, and build the
    //    compartment-private `{ invoke, resolve }` harness (never attached to globalThis!).
    let mut iso_realm = AutoRealm::new(cx, NonNull::new(iso_ptr)?);
    let iso_cx = &mut iso_realm.current_realm();
    rooted!(&in(iso_cx) let iso_global_handle = iso_ptr);

    let define_obj_prop = |iso_cx: &mut CurrentRealm, name: &std::ffi::CStr, raw_obj: *mut JSObject| {
        if raw_obj.is_null() {
            return;
        }
        rooted!(&in(iso_cx) let mut wrapped = raw_obj);
        if unsafe { JS_WrapObject(iso_cx, wrapped.handle_mut()) } {
            rooted!(&in(iso_cx) let val = ObjectValue(wrapped.get()));
            let _ = JS_DefineProperty(
                iso_cx,
                iso_global_handle.handle(),
                name,
                val.handle(),
                PropertyFlags::ENUMERABLE,
            );
        }
    };

    // Bind `window`, `self`, and `top` to the isolated global (or wrapped top for subframes).
    rooted!(&in(iso_cx) let iso_self_val = ObjectValue(iso_ptr));
    let _ = JS_DefineProperty(
        iso_cx,
        iso_global_handle.handle(),
        c"window",
        iso_self_val.handle(),
        PropertyFlags::ENUMERABLE,
    );
    let _ = JS_DefineProperty(
        iso_cx,
        iso_global_handle.handle(),
        c"self",
        iso_self_val.handle(),
        PropertyFlags::ENUMERABLE,
    );
    if is_top_level {
        let _ = JS_DefineProperty(
            iso_cx,
            iso_global_handle.handle(),
            c"top",
            iso_self_val.handle(),
            PropertyFlags::ENUMERABLE,
        );
    } else {
        // Distinct sentinel object so `window.top !== window.self` in subframes.
        define_obj_prop(iso_cx, c"top", page_win_ptr);
    }

    define_obj_prop(iso_cx, c"document", page_doc_ptr);
    define_obj_prop(iso_cx, c"location", page_loc_ptr);

    for (prop_name, boxed_val) in page_api_vals {
        if let Ok(c_name) = CString::new(prop_name) {
            rooted!(&in(iso_cx) let mut val = boxed_val.get());
            if unsafe { JS_WrapValue(iso_cx, val.handle_mut()) } {
                let _ = JS_DefineProperty(
                    iso_cx,
                    iso_global_handle.handle(),
                    &c_name,
                    val.handle(),
                    PropertyFlags::ENUMERABLE,
                );
            } else if unsafe { JS_IsExceptionPending(iso_cx) } {
                unsafe { JS_ClearPendingException(iso_cx) };
            }
        }
    }

    // Create native `gm_native_send` function strictly inside the isolated compartment.
    let raw_fn = unsafe {
        JS_NewFunction(
            iso_cx,
            Some(gm_native_send),
            3,
            0,
            c"__rbGmNativeSend".as_ptr(),
        )
    };
    if raw_fn.is_null() {
        return None;
    }
    rooted!(&in(iso_cx) let native_fn_obj = unsafe { JS_GetFunctionObject(raw_fn) });
    if native_fn_obj.is_null() {
        return None;
    }

    // Compile the compartment-private harness factory and invoke it with (nativeSend, nonce, isTop).
    rooted!(&in(iso_cx) let mut harness_factory = UndefinedValue());
    if !compile_and_eval_in_current_realm(
        iso_cx,
        ISOLATED_COMPARTMENT_HARNESS_JS,
        "rust-browser://isolated-compartment/harness.js",
        harness_factory.handle_mut(),
    ) || !harness_factory.get().is_object()
    {
        return None;
    }

    let session_nonce = Uuid::new_v4().simple().to_string();
    rooted!(&in(iso_cx) let mut nonce_val = UndefinedValue());
    session_nonce.to_jsval(iso_cx, nonce_val.handle_mut());
    rooted!(&in(iso_cx) let mut is_top_val = UndefinedValue());
    is_top_level.to_jsval(iso_cx, is_top_val.handle_mut());

    rooted_vec!(let mut init_args);
    init_args.push(ObjectValue(native_fn_obj.get()));
    init_args.push(nonce_val.get());
    init_args.push(is_top_val.get());
    let init_arg_array = HandleValueArray::from(&init_args);

    rooted!(&in(iso_cx) let undef_this = UndefinedValue());
    rooted!(&in(iso_cx) let mut harness_val = UndefinedValue());
    let called = unsafe {
        Call(
            iso_cx,
            undef_this.handle(),
            harness_factory.handle(),
            &init_arg_array,
            harness_val.handle_mut(),
        )
    };
    if !called || !harness_val.get().is_object() {
        if unsafe { JS_IsExceptionPending(iso_cx) } {
            unsafe { JS_ClearPendingException(iso_cx) };
        }
        return None;
    }

    let harness_ptr = harness_val.get().to_object();
    *win.isolated_userscript_global().borrow_mut() = Some(Heap::boxed(iso_ptr));
    *win.isolated_userscript_harness().borrow_mut() = Some(Heap::boxed(harness_ptr));
    *win.isolated_userscript_guard().borrow_mut() = Some(guard);

    Some((iso_ptr, harness_ptr))
}

/// Evaluates an isolated userscript payload inside `win`'s dedicated SpiderMonkey compartment
/// (`CompartmentSpecifier::NewCompartmentAndZone`) and invokes it with the compartment-private
/// `GM_*` host dispatcher.
#[expect(unsafe_code)]
pub(crate) fn execute_isolated_userscript(cx: &mut JSContext, win: &Window, raw_script: &str) {
    let Some((meta, body)) = parse_isolated_userscript(raw_script) else {
        return;
    };
    if meta.no_frames && !win.is_top_level() {
        return;
    }
    let Some((iso_ptr, harness_ptr)) = ensure_isolated_compartment(cx, win) else {
        return;
    };

    run_a_script::<crate::DomTypeHolder, _, _>(cx, win.as_global_scope(), |cx| {
        let mut iso_realm = AutoRealm::new(cx, NonNull::new(iso_ptr).unwrap());
        let iso_cx = &mut iso_realm.current_realm();

        let trimmed_start = body.trim_start();
        let trimmed_end = body.trim_end();
        let factory_src = if trimmed_start.starts_with("/* rust-browser isolated userscript world:") &&
            trimmed_end.ends_with("})")
        {
            body.to_owned()
        } else {
            format!("(function(__rbHostDispatch, __rbSessionNonce) {{\n'use strict';\n{body}\n}})")
        };

        let filename = format!("rust-browser://userscript/{}.user.js", meta.script_id);
        rooted!(&in(iso_cx) let mut factory_val = UndefinedValue());
        if !compile_and_eval_in_current_realm(iso_cx, &factory_src, &filename, factory_val.handle_mut()) ||
            !factory_val.get().is_object()
        {
            return;
        }

        rooted!(&in(iso_cx) let harness_obj = harness_ptr);
        rooted!(&in(iso_cx) let mut invoke_fn = UndefinedValue());
        if !JS_GetProperty(iso_cx, harness_obj.handle(), c"invoke", invoke_fn.handle_mut()) ||
            !invoke_fn.get().is_object()
        {
            if unsafe { JS_IsExceptionPending(iso_cx) } {
                unsafe { JS_ClearPendingException(iso_cx) };
            }
            return;
        }

        rooted!(&in(iso_cx) let mut run_at_val = UndefinedValue());
        meta.run_at.to_jsval(iso_cx, run_at_val.handle_mut());
        rooted!(&in(iso_cx) let mut no_frames_val = UndefinedValue());
        meta.no_frames.to_jsval(iso_cx, no_frames_val.handle_mut());

        rooted_vec!(let mut invoke_args);
        invoke_args.push(factory_val.get());
        invoke_args.push(run_at_val.get());
        invoke_args.push(no_frames_val.get());
        let arg_array = HandleValueArray::from(&invoke_args);

        rooted!(&in(iso_cx) let harness_this = ObjectValue(harness_obj.get()));
        rooted!(&in(iso_cx) let mut rval = UndefinedValue());
        let ok = unsafe {
            Call(
                iso_cx,
                harness_this.handle(),
                invoke_fn.handle(),
                &arg_array,
                rval.handle_mut(),
            )
        };
        if !ok && unsafe { JS_IsExceptionPending(iso_cx) } {
            unsafe { JS_ClearPendingException(iso_cx) };
        }
    });
}

/// Flushes queued `GM_*` replies from the embedder into `win`'s isolated SpiderMonkey compartment,
/// resolving or rejecting their compartment-private Promises without ever entering the page realm.
#[expect(unsafe_code)]
pub(crate) fn flush_gm_replies(cx: &mut JSContext, win: &Window) {
    let replies = drain_gm_replies(win.webview_id());
    if replies.is_empty() {
        return;
    }
    let (iso_ptr, harness_ptr) = {
        let g = win.isolated_userscript_global().borrow();
        let h = win.isolated_userscript_harness().borrow();
        match (g.as_ref(), h.as_ref()) {
            (Some(gp), Some(hp)) if !gp.get().is_null() && !hp.get().is_null() => {
                (gp.get(), hp.get())
            },
            _ => return,
        }
    };

    run_a_script::<crate::DomTypeHolder, _, _>(cx, win.as_global_scope(), |cx| {
        let mut iso_realm = AutoRealm::new(cx, NonNull::new(iso_ptr).unwrap());
        let iso_cx = &mut iso_realm.current_realm();

        rooted!(&in(iso_cx) let harness_obj = harness_ptr);
        rooted!(&in(iso_cx) let mut resolve_fn = UndefinedValue());
        if !JS_GetProperty(iso_cx, harness_obj.handle(), c"resolve", resolve_fn.handle_mut()) ||
            !resolve_fn.get().is_object()
        {
            if unsafe { JS_IsExceptionPending(iso_cx) } {
                unsafe { JS_ClearPendingException(iso_cx) };
            }
            return;
        }

        rooted!(&in(iso_cx) let harness_this = ObjectValue(harness_obj.get()));
        for reply in replies {
            rooted!(&in(iso_cx) let mut req_id_val = DoubleValue(reply.request_id as f64));
            rooted!(&in(iso_cx) let mut ok_val = UndefinedValue());
            reply.ok.to_jsval(iso_cx, ok_val.handle_mut());
            rooted!(&in(iso_cx) let mut res_val = UndefinedValue());
            reply.result_json.to_jsval(iso_cx, res_val.handle_mut());
            rooted!(&in(iso_cx) let mut err_val = UndefinedValue());
            if let Some(err) = reply.error {
                err.to_jsval(iso_cx, err_val.handle_mut());
            }

            rooted_vec!(let mut args);
            args.push(req_id_val.get());
            args.push(ok_val.get());
            args.push(res_val.get());
            args.push(err_val.get());
            let arg_array = HandleValueArray::from(&args);

            rooted!(&in(iso_cx) let mut rval = UndefinedValue());
            let ok = unsafe {
                Call(
                    iso_cx,
                    harness_this.handle(),
                    resolve_fn.handle(),
                    &arg_array,
                    rval.handle_mut(),
                )
            };
            if !ok && unsafe { JS_IsExceptionPending(iso_cx) } {
                unsafe { JS_ClearPendingException(iso_cx) };
            }
        }
    });
}

pub(crate) fn load_script(head: &HTMLHeadElement) {
    let doc = head.owner_document();
    let userscripts = doc.window().userscripts().to_owned();
    if userscripts.is_empty() {
        return;
    }
    let win = DomRoot::from_ref(doc.window());
    doc.add_delayed_task(task!(UserScriptExecute: |cx, win: DomRoot<Window>| {
        let is_top_level = win.is_top_level();
        for user_script in userscripts {
            let src = user_script.script();
            if src.starts_with(SUBFRAME_ONLY_PREFIX) && is_top_level {
                // Subframe-only bridge skipped before SpiderMonkey ever parses it on top-level docs.
                continue;
            }
            if src.starts_with(ISOLATED_USERSCRIPT_PREFIX) {
                execute_isolated_userscript(cx, &win, src);
                continue;
            }
            let global_scope = win.as_global_scope();
            let mut realm = enter_auto_realm(cx, global_scope);
            let page_cx = &mut realm.current_realm();
            _ = global_scope.evaluate_js_on_global(
                page_cx,
                src.into(),
                &user_script
                    .source_file()
                    .map(|path| path.to_string_lossy().to_string())
                    .unwrap_or_default(),
                None,
                None,
            );
        }
    }));
}
