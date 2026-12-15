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

/// The transfer list of `postMessage()` is a sequence that is read through the iteration
/// protocol, which runs page script between its elements. The objects that were already read
/// stay valid while the rest are produced, and exactly those objects are transferred.
#[test]
fn pass8c2_binding_rooting_post_message_transfer_lists_survive_gc_during_iteration() {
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
        const withTimeout = (promise, what) => Promise.race([
          promise,
          new Promise((_, reject) => setTimeout(() => reject(new Error("timeout: " + what)), 8000)),
        ]);
        const count = 6;
        // Three kinds of transfer list whose iteration creates fresh buffers and allocates
        // heavily between them. Each buffer is also put into the message, so that the
        // receiver can tell which buffers arrived.
        const lists = {
          iterator(message, created) {
            const list = [];
            list[Symbol.iterator] = function* () {
              for (let i = 0; i < count; i++) {
                const buffer = new ArrayBuffer(16 + i);
                message.buffers.push(buffer);
                created.push(buffer);
                churn();
                yield buffer;
              }
            };
            return list;
          },
          indexGetters(message, created) {
            const list = new Array(count);
            for (let i = 0; i < count; i++) {
              Object.defineProperty(list, i, {
                get() {
                  const buffer = new ArrayBuffer(16 + i);
                  message.buffers.push(buffer);
                  created.push(buffer);
                  churn();
                  return buffer;
                },
              });
            }
            return list;
          },
          proxy(message, created) {
            const buffers = [];
            for (let i = 0; i < count; i++) buffers.push(null);
            return new Proxy(buffers, {
              get(target, key, receiver) {
                if (typeof key === "string" && /^\d+$/.test(key)) {
                  const buffer = new ArrayBuffer(16 + Number(key));
                  message.buffers.push(buffer);
                  created.push(buffer);
                  churn();
                  return buffer;
                }
                return Reflect.get(target, key, receiver);
              },
            });
          },
        };

        const workerSource = `onmessage = (event) => {
          postMessage({ kind: event.data.kind, lengths: event.data.buffers.map((buffer) => buffer.byteLength) });
        };`;
        const worker = new Worker(URL.createObjectURL(new Blob([workerSource], { type: "text/javascript" })));
        const senders = {
          window(message, list) {
            const received = new Promise((resolve) => {
              const listener = (event) => {
                if (!event.data || event.data.kind !== message.kind) return;
                removeEventListener("message", listener);
                resolve(event.data.buffers.map((buffer) => buffer.byteLength));
              };
              addEventListener("message", listener);
            });
            window.postMessage(message, "*", list);
            return received;
          },
          port(message, list) {
            const channel = new MessageChannel();
            const received = new Promise((resolve) => {
              channel.port2.onmessage = (event) => {
                resolve(event.data.buffers.map((buffer) => buffer.byteLength));
                channel.port2.close();
              };
            });
            channel.port1.postMessage(message, list);
            return received;
          },
          worker(message, list) {
            const received = new Promise((resolve) => {
              const listener = (event) => {
                if (event.data.kind !== message.kind) return;
                worker.removeEventListener("message", listener);
                resolve(event.data.lengths);
              };
              worker.addEventListener("message", listener);
            });
            worker.postMessage(message, list);
            return received;
          },
        };

        const results = {};
        for (const [senderName, send] of Object.entries(senders)) {
          for (const [listName, makeList] of Object.entries(lists)) {
            const kind = senderName + "/" + listName;
            const message = { kind, buffers: [] };
            const created = [];
            let received;
            try {
              received = await withTimeout(send(message, makeList(message, created)), kind);
            } catch (error) {
              received = String(error);
            }
            results[kind] = {
              received,
              // A transferred buffer is detached on the sending side.
              detached: created.map((buffer) => buffer.byteLength),
            };
          }
        }

        // Fresh objects that cannot be transferred, which live in the nursery: the list is
        // rejected as a whole, and reading it does not touch a moved object.
        const rejected = {};
        const plainObjects = () => {
          const list = [];
          list[Symbol.iterator] = function* () {
            for (let i = 0; i < 40; i++) {
              churn();
              yield { index: i, payload: [i, "x" + i] };
            }
          };
          return list;
        };
        const rejects = (post) => { try { post(); return "no error"; } catch (error) { return error.name; } };
        const rejectChannel = new MessageChannel();
        for (let round = 0; round < 3; round++) {
          rejected["window" + round] = rejects(() => window.postMessage(1, "*", plainObjects()));
          rejected["port" + round] = rejects(() => rejectChannel.port1.postMessage(1, plainObjects()));
          rejected["worker" + round] = rejects(() => worker.postMessage(1, plainObjects()));
        }
        results.rejected = Array.from(new Set(Object.values(rejected)));

        // A plain array of plain transferables still works, and so do the other forms.
        const plain = new ArrayBuffer(8);
        const plainChannel = new MessageChannel();
        const plainReceived = new Promise((resolve) => {
          plainChannel.port2.onmessage = (event) => resolve(event.data.byteLength);
        });
        plainChannel.port1.postMessage(plain, [plain]);
        results.plain = { received: await withTimeout(plainReceived, "plain"), detached: plain.byteLength };
        const errors = [];
        for (const bad of [[5], ["x"], [null], [{}]]) {
          try { plainChannel.port1.postMessage(1, bad); errors.push("no error"); }
          catch (error) { errors.push(error.name); }
        }
        results.errors = errors;
        worker.terminate();
        return results;
        })()"##,
        true,
    );
    let lengths = serde_json::json!([16, 17, 18, 19, 20, 21]);
    let detached = serde_json::json!([0, 0, 0, 0, 0, 0]);
    for sender in ["window", "port", "worker"] {
        for list in ["iterator", "indexGetters", "proxy"] {
            // With two arguments a proxy is taken for the options dictionary, not for a
            // sequence, so nothing is transferred. That is not what this test is about.
            if list == "proxy" && sender != "window" {
                continue;
            }
            let kind = format!("{sender}/{list}");
            assert_eq!(result[&kind]["received"], lengths, "{kind}: {result}");
            assert_eq!(result[&kind]["detached"], detached, "{kind}: {result}");
        }
    }
    assert_eq!(
        result["rejected"],
        serde_json::json!(["DataCloneError"]),
        "{result}"
    );
    assert_eq!(result["plain"]["received"], 8, "{result}");
    assert_eq!(result["plain"]["detached"], 0, "{result}");
    assert_eq!(
        result["errors"],
        serde_json::json!(["TypeError", "TypeError", "TypeError", "DataCloneError"]),
        "{result}"
    );
}

/// The `transfer` member of the options dictionary of `postMessage()` and
/// `structuredClone()` is a sequence too. Its objects stay alive and valid while the rest of
/// the sequence and the other members of the dictionary are read, even when nothing else
/// refers to them and the page allocates enough for full collections in between.
#[test]
fn pass8c2_binding_rooting_transfer_dictionary_members_survive_gc_during_conversion() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(async () => {
        // Enough allocation, with large buffers and with objects that live long enough to be
        // tenured before they are dropped, for both minor and full collections.
        const churn = () => {
          let keep = [];
          for (let i = 0; i < 300000; i++) {
            keep.push({ index: i, text: "x" + i, list: [i, i + 1] });
            if (keep.length > 60000) keep = [];
          }
          for (let i = 0; i < 12; i++) keep.push(new ArrayBuffer(8 << 20));
          return keep.length;
        };
        const withTimeout = (promise, what) => Promise.race([
          promise,
          new Promise((_, reject) => setTimeout(() => reject(new Error("timeout: " + what)), 8000)),
        ]);
        const count = 6;
        // An iterable whose buffers are also put into the message, so that the receiver can
        // tell which buffers arrived.
        const referenced = (message, created) => ({
          *[Symbol.iterator]() {
            for (let i = 0; i < count; i++) {
              const buffer = new ArrayBuffer(16 + i);
              message.buffers.push(buffer);
              created.push(buffer);
              churn();
              yield buffer;
            }
          },
        });
        // An iterable whose objects nothing else refers to.
        const unreferenced = (make) => ({
          *[Symbol.iterator]() {
            for (let i = 0; i < 10; i++) {
              yield make(i);
              churn();
            }
          },
        });

        const workerSource = `onmessage = (event) => {
          postMessage({ kind: event.data.kind, lengths: (event.data.buffers || []).map((buffer) => buffer.byteLength) });
        };`;
        const worker = new Worker(URL.createObjectURL(new Blob([workerSource], { type: "text/javascript" })));
        const channel = new MessageChannel();
        channel.port2.start();
        const lengths = (data) => (data.buffers || []).map((buffer) => buffer.byteLength);
        const senders = {
          window(message, transfer) {
            const received = new Promise((resolve) => {
              const listener = (event) => {
                if (!event.data || event.data.kind !== message.kind) return;
                removeEventListener("message", listener);
                resolve(lengths(event.data));
              };
              addEventListener("message", listener);
            });
            // The target origin is read after the transfer list.
            window.postMessage(message, { transfer, get targetOrigin() { churn(); return "*"; } });
            return received;
          },
          port(message, transfer) {
            const received = new Promise((resolve) => {
              const listener = (event) => {
                if (event.data.kind !== message.kind) return;
                channel.port2.removeEventListener("message", listener);
                resolve(lengths(event.data));
              };
              channel.port2.addEventListener("message", listener);
            });
            channel.port1.postMessage(message, { transfer });
            return received;
          },
          worker(message, transfer) {
            const received = new Promise((resolve) => {
              const listener = (event) => {
                if (event.data.kind !== message.kind) return;
                worker.removeEventListener("message", listener);
                resolve(event.data.lengths);
              };
              worker.addEventListener("message", listener);
            });
            worker.postMessage(message, { transfer });
            return received;
          },
          structuredClone(message, transfer) {
            return Promise.resolve(lengths(structuredClone(message, { transfer })));
          },
        };

        const results = {};
        for (const [name, send] of Object.entries(senders)) {
          const result = {};
          // Buffers that the message refers to arrive, and are detached here.
          const message = { kind: name + "/referenced", buffers: [] };
          const created = [];
          try {
            result.received = await withTimeout(send(message, referenced(message, created)), message.kind);
          } catch (error) {
            result.received = String(error);
          }
          result.detached = created.map((buffer) => buffer.byteLength);
          // Buffers that nothing refers to are transferred without any trouble.
          for (let round = 0; round < 3; round++) {
            try {
              await withTimeout(
                send({ kind: name + "/unreferenced" + round }, unreferenced((i) => new ArrayBuffer(4096 + i))),
                name + "/unreferenced");
              result["unreferenced" + round] = "ok";
            } catch (error) {
              result["unreferenced" + round] = String(error);
            }
          }
          // Objects that cannot be transferred and that nothing refers to are rejected.
          try {
            await withTimeout(
              send({ kind: name + "/rejected" }, unreferenced((i) => ({ index: i, payload: [i, "x" + i] }))),
              name + "/rejected");
            result.rejected = "no error";
          } catch (error) {
            result.rejected = error.name;
          }
          results[name] = result;
        }
        worker.terminate();
        return results;
        })()"##,
        true,
    );
    let lengths = serde_json::json!([16, 17, 18, 19, 20, 21]);
    let detached = serde_json::json!([0, 0, 0, 0, 0, 0]);
    for sender in ["window", "port", "worker", "structuredClone"] {
        let sample = &result[sender];
        assert_eq!(sample["received"], lengths, "{sender}: {result}");
        assert_eq!(sample["detached"], detached, "{sender}: {result}");
        for round in 0..3 {
            assert_eq!(
                sample[format!("unreferenced{round}")],
                "ok",
                "{sender}: {result}"
            );
        }
        assert_eq!(sample["rejected"], "DataCloneError", "{sender}: {result}");
    }
}

/// A buffer member of a dictionary stays valid while the members after it are read. Here
/// the getter of the next member removes the only reference that the page has to the buffer
/// and allocates until the collector has run, so that only the binding keeps the buffer.
#[test]
fn pass8c2_binding_rooting_buffer_dictionary_members_survive_gc_during_conversion() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        r##"(async () => {
        let heavy = 0;
        const churn = () => {
          // A few times, enough large buffers for a full collection.
          if (heavy++ < 3) {
            let big = [];
            for (let k = 0; k < 40; k++) big.push(new ArrayBuffer(32 * 1024 * 1024));
            big = null;
          }
          // Always, enough objects for minor collections and to reuse freed cells.
          let keep = [];
          for (let i = 0; i < 100000; i++) {
            keep.push({ index: i, text: "x" + i, bytes: new Uint8Array(64) });
            if (keep.length > 4000) keep = [];
          }
          return keep.length;
        };
        const filled = (length, value) => {
          const buffer = new ArrayBuffer(length);
          new Uint8Array(buffer).fill(value);
          return buffer;
        };
        const check = (buffer, length, value) => {
          if (!(buffer instanceof ArrayBuffer)) return "not a buffer: " + Object.prototype.toString.call(buffer);
          if (buffer.byteLength !== length) return "length " + buffer.byteLength;
          const bytes = new Uint8Array(buffer);
          for (let i = 0; i < length; i++) if (bytes[i] !== value) return "byte " + i + " is " + bytes[i];
          return "ok";
        };
        const cases = {
          encrypted(length, value) {
            const init = {
              initData: filled(length, value),
              get initDataType() { delete init.initData; churn(); return "cenc"; },
            };
            const event = new MediaEncryptedEvent("encrypted", init);
            return [event.initDataType === "cenc", check(event.initData, length, value)];
          },
          message(length, value) {
            const init = {
              message: filled(length, value),
              get messageType() { delete init.message; churn(); return "license-request"; },
            };
            const event = new MediaKeyMessageEvent("message", init);
            return [event.messageType === "license-request", check(event.message, length, value)];
          },
        };
        const results = {};
        for (const [name, run] of Object.entries(cases)) {
          const failures = [];
          let rounds = 0;
          // Small buffers keep their bytes inside the object, large ones outside of it.
          for (const length of [64, 96, 4096, 70000]) {
            for (let round = 0; round < 6; round++) {
              const value = 1 + ((rounds * 37) % 250);
              const [typeOk, verdict] = run(length, value);
              if (!typeOk || verdict !== "ok") failures.push(length + "/" + round + ": " + typeOk + " " + verdict);
              rounds++;
            }
          }
          results[name] = { rounds, failures };
        }
        // A member that is not a buffer is still refused.
        const refused = [];
        for (const make of [
          () => new MediaEncryptedEvent("encrypted", { initData: {} }),
          () => new MediaEncryptedEvent("encrypted", { initData: new Uint8Array(4) }),
          () => new MediaKeyMessageEvent("message", { message: 5, messageType: "license-request" }),
          () => new MediaKeyMessageEvent("message", { messageType: "license-request" }),
        ]) {
          try { make(); refused.push("no error"); } catch (error) { refused.push(error.name); }
        }
        const absent = new MediaEncryptedEvent("encrypted", {}).initData;
        return { results, refused, absent, secure: isSecureContext };
        })()"##,
        true,
    );
    for name in ["encrypted", "message"] {
        let sample = &result["results"][name];
        assert_eq!(sample["rounds"], 24, "{name}: {result}");
        assert_eq!(
            sample["failures"],
            serde_json::json!([]),
            "{name}: {result}"
        );
    }
    assert_eq!(
        result["refused"],
        serde_json::json!(vec!["TypeError"; 4]),
        "{result}"
    );
    assert_eq!(result["absent"], serde_json::Value::Null, "{result}");
}
