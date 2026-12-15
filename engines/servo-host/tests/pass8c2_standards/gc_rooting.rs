// SPDX-License-Identifier: AGPL-3.0-only
//! Garbage-collection pressure tests for DOM objects that hold promises or other DOM objects.
//! Each of them creates or settles many such objects while nothing but the engine refers to
//! their parts, and allocates enough for full collections in between.
//!
//! They accompany the fixes for the findings of Servo's `crown` rooting lint
//! (`scripts/crown_check.sh`), which reports where such a part is held outside of traced
//! storage. A part that is collected too early shows as a crash of the engine or as a
//! promise that never settles.

use crate::common;

use common::LiveServoHarness;

const PAGE: &str = "<!doctype html><html><body></body></html>";

/// Allocation helpers for the page scripts.
const HELPERS: &str = r##"
// Garbage of both kinds: short-lived objects, and objects that live long enough to be
// tenured before they are dropped, plus some large buffers.
const churn = (scale = 1) => {
  let keep = [];
  for (let i = 0; i < 20000 * scale; i++) {
    keep.push({ index: i, text: "x" + i, list: [i, i + 1] });
    if (keep.length > 8000) keep = [];
  }
  for (let i = 0; i < scale; i++) keep.push(new ArrayBuffer(4 << 20));
  return keep.length;
};
const nextFrame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
const withTimeout = (promise, what, ms = 20000) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error("timeout: " + what)), ms)),
]);
"##;

fn run(harness: &LiveServoHarness, request_id: u64, body: &str) -> serde_json::Value {
    let script = format!("(async () => {{ {HELPERS}\n{body} }})()");
    harness.eval_js(request_id, &script, true)
}

/// A `MediaSource` creates its two `SourceBufferList`s before it has a reflector of its own.
/// They stay alive through the collections that creating the reflector can trigger.
#[test]
fn pass8c2_gc_rooting_media_source_keeps_its_source_buffer_lists() {
    let harness = LiveServoHarness::start(PAGE);
    let result = run(
        &harness,
        1,
        r##"
        const constructors = [MediaSource];
        if (typeof ManagedMediaSource === "function") constructors.push(ManagedMediaSource);
        const sources = [];
        for (let i = 0; i < 40000; i++) {
          sources.push(new constructors[i % constructors.length]());
          if (i % 2000 === 0) churn(2);
        }
        churn(8);
        await nextFrame();
        churn(8);
        let lists = 0;
        for (const source of sources) {
          lists += source.sourceBuffers.length + source.activeSourceBuffers.length + 2;
        }
        return { constructors: constructors.length, sources: sources.length, lists };
        "##,
    );
    assert_eq!(result["sources"], 40000, "{result}");
    assert_eq!(result["lists"], 80000, "{result}");
}

/// A `MediaKeySession` creates its `closed` promise and its key status map before it has a
/// reflector of its own.
#[test]
fn pass8c2_gc_rooting_media_key_session_keeps_its_closed_promise() {
    let harness = LiveServoHarness::start(PAGE);
    let result = run(
        &harness,
        1,
        r##"
        const access = await navigator.requestMediaKeySystemAccess("org.w3.clearkey", [{
          initDataTypes: ["cenc"],
          videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42C00A"' }],
        }]);
        const keys = await access.createMediaKeys();
        const sessions = [];
        for (let i = 0; i < 20000; i++) {
          sessions.push(keys.createSession("temporary"));
          if (i % 1000 === 0) churn(2);
        }
        churn(8);
        await nextFrame();
        churn(8);
        let promises = 0;
        let statuses = 0;
        for (const session of sessions) {
          if (session.closed instanceof Promise) promises++;
          statuses += session.keyStatuses.size + 1;
        }
        // The promises are usable: reactions can be attached to them.
        let attached = 0;
        for (const session of sessions) {
          session.closed.then(() => {}, () => {});
          attached++;
        }
        churn(8);
        await nextFrame();
        return { sessions: sessions.length, promises, statuses, attached };
        "##,
    );
    assert_eq!(result["sessions"], 20000, "{result}");
    assert_eq!(result["promises"], 20000, "{result}");
    assert_eq!(result["statuses"], 20000, "{result}");
    assert_eq!(result["attached"], 20000, "{result}");
}
