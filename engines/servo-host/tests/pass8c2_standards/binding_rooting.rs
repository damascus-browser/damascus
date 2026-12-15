// SPDX-License-Identifier: AGPL-3.0-only
//! Tests that object arguments of DOM bindings stay valid while the arguments after them are
//! converted. Converting a dictionary runs the getters of the page, which can allocate enough
//! to make the garbage collector move an object that the page created just before the call.

use crate::common;

use common::LiveServoHarness;

const PAGE: &str = "<!doctype html><html><body></body></html>";

/// The stream constructors take an underlying source, sink or transformer followed by
/// queuing strategies. The strategies are converted first, and their getters allocate here,
/// yet every stream still calls the methods of the object that it was constructed with.
#[test]
fn pass8c2_binding_rooting_stream_constructors_keep_their_underlying_objects() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(async () => {
        const churn = () => {
          // Enough short-lived allocation for several minor collections.
          let keep = [];
          for (let i = 0; i < 400000; i++) {
            keep.push({ index: i, text: "x" + i, list: [i, i + 1] });
            if (keep.length > 2000) keep = [];
          }
          return keep.length;
        };
        let strategyGets = 0;
        const strategy = () => ({
          get highWaterMark() { strategyGets++; churn(); return 2; },
          get size() { strategyGets++; churn(); return () => 1; },
        });
        const withTimeout = (promise, what) => Promise.race([
          promise,
          new Promise((_, reject) => setTimeout(() => reject(new Error("timeout: " + what)), 5000)),
        ]);
        const started = [];
        const read = [];
        const written = [];
        const transformed = [];
        const rounds = 8;
        for (let i = 0; i < rounds; i++) {
          // Fresh object literals in the nursery every time.
          const readable = new ReadableStream({
            tag: "r" + i,
            start(controller) { started.push(this.tag); },
            pull(controller) { controller.enqueue(this.tag + ":chunk"); controller.close(); },
          }, strategy());
          const reader = readable.getReader();
          read.push((await withTimeout(reader.read(), "read " + i)).value);

          const writable = new WritableStream({
            tag: "w" + i,
            start(controller) { started.push(this.tag); },
            write(chunk, controller) { written.push(this.tag + ":" + chunk); },
          }, strategy());
          const writer = writable.getWriter();
          await withTimeout(writer.write("chunk"), "write " + i);
          await withTimeout(writer.close(), "close " + i);

          const transform = new TransformStream({
            tag: "t" + i,
            start(controller) { started.push(this.tag); },
            transform(chunk, controller) { controller.enqueue(this.tag + ":" + chunk); },
          }, strategy(), strategy());
          const transformWriter = transform.writable.getWriter();
          const transformReader = transform.readable.getReader();
          transformWriter.write("chunk");
          transformed.push((await withTimeout(transformReader.read(), "transform " + i)).value);
        }

        // What is accepted in place of the object did not change.
        const accepts = (make) => { try { make(); return "ok"; } catch (error) { return error.name; } };
        const accepted = {};
        for (const [name, value] of [["undefined", undefined], ["null", null], ["number", 5], ["string", "x"]]) {
          accepted[name] = [
            accepts(() => new ReadableStream(value, strategy())),
            accepts(() => new WritableStream(value, strategy())),
            accepts(() => new TransformStream(value, strategy(), strategy())),
          ];
        }
        accepted.missing = [
          accepts(() => new ReadableStream()),
          accepts(() => new WritableStream()),
          accepts(() => new TransformStream()),
        ];
        return { strategyGets, started, read, written, transformed, accepted };
        })()"##,
        true,
    );
    let rounds = 8;
    let expected = |prefix: &str, suffix: &str| -> Vec<String> {
        (0..rounds)
            .map(|i| format!("{prefix}{i}{suffix}"))
            .collect()
    };
    let started: Vec<String> = (0..rounds)
        .flat_map(|i| [format!("r{i}"), format!("w{i}"), format!("t{i}")])
        .collect();
    assert_eq!(result["started"], serde_json::json!(started), "{result}");
    assert_eq!(
        result["read"],
        serde_json::json!(expected("r", ":chunk")),
        "{result}"
    );
    assert_eq!(
        result["written"],
        serde_json::json!(expected("w", ":chunk")),
        "{result}"
    );
    assert_eq!(
        result["transformed"],
        serde_json::json!(expected("t", ":chunk")),
        "{result}"
    );
    assert!(
        result["strategyGets"].as_f64().expect("strategyGets") >= 64.0,
        "{result}"
    );
    let accepted = &result["accepted"];
    let all = |value: &str| serde_json::json!([value, value, value]);
    assert_eq!(accepted["undefined"], all("ok"), "{result}");
    assert_eq!(accepted["missing"], all("ok"), "{result}");
    assert_eq!(accepted["null"], all("TypeError"), "{result}");
    assert_eq!(accepted["number"], all("TypeError"), "{result}");
    assert_eq!(accepted["string"], all("TypeError"), "{result}");
}
