/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use dom_struct::dom_struct;
use js::context::JSContext;
use js::realm::CurrentRealm;
use script_bindings::cell::DomRefCell;
use script_bindings::reflector::{Reflector, reflect_dom_object};

use crate::dom::RootedPromise;
use crate::dom::bindings::buffer_source::get_buffer_source_slice;
use crate::dom::bindings::codegen::Bindings::MediaKeySystemAccessBinding::MediaKeySessionType;
use crate::dom::bindings::codegen::Bindings::MediaKeysBinding::MediaKeysMethods;
use crate::dom::bindings::codegen::UnionTypes::ArrayBufferViewOrArrayBuffer;
use crate::dom::bindings::error::{Error, Fallible};
use crate::dom::bindings::reflector::DomGlobal;
use crate::dom::bindings::root::DomRoot;
use crate::dom::globalscope::GlobalScope;
use crate::dom::media::mediakeysession::MediaKeySession;
use crate::dom::promise::Promise;

#[dom_struct]
pub(crate) struct MediaKeys {
    reflector_: Reflector,
    key_system: String,
    server_certificate: DomRefCell<Option<Vec<u8>>>,
}

impl MediaKeys {
    fn new_inherited(key_system: String) -> Self {
        Self {
            reflector_: Reflector::new(),
            key_system,
            server_certificate: DomRefCell::new(None),
        }
    }

    pub(crate) fn new(
        cx: &mut JSContext,
        global: &GlobalScope,
        key_system: String,
    ) -> DomRoot<Self> {
        reflect_dom_object(cx, Box::new(Self::new_inherited(key_system)), global)
    }

    pub(crate) fn key_system(&self) -> &str {
        &self.key_system
    }
}

impl MediaKeysMethods<crate::DomTypeHolder> for MediaKeys {
    /// <https://w3c.github.io/encrypted-media/#dom-mediakeys-createsession>
    fn CreateSession(
        &self,
        cx: &mut JSContext,
        session_type: MediaKeySessionType,
    ) -> Fallible<DomRoot<MediaKeySession>> {
        if session_type != MediaKeySessionType::Temporary {
            return Err(Error::NotSupported(Some(
                "ClearKey only supports temporary sessions".to_owned(),
            )));
        }
        Ok(MediaKeySession::new(
            cx,
            &self.global(),
            self.key_system.clone(),
            session_type,
        ))
    }

    /// <https://w3c.github.io/encrypted-media/#dom-mediakeys-setservercertificate>
    fn SetServerCertificate(
        &self,
        cx: &mut CurrentRealm,
        server_certificate: ArrayBufferViewOrArrayBuffer,
    ) -> RootedPromise {
        let promise = Promise::new_in_realm(cx);
        let bytes = get_buffer_source_slice(&server_certificate, &cx.no_gc()).to_vec();
        if bytes.is_empty() {
            promise.reject_error(
                cx,
                Error::Type(c"serverCertificate must not be empty".to_owned()),
            );
            return promise;
        }
        *self.server_certificate.borrow_mut() = Some(bytes);
        // Per W3C EME §9.1.4: ClearKey does not require a server certificate, so resolve false.
        promise.resolve_native(cx, &false);
        promise
    }
}
