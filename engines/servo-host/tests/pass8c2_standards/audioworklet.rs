//! Pass 8C-2A behavioral integration tests for the Web Audio `AudioWorklet`:
//! `BaseAudioContext.audioWorklet.addModule()` (`blob:`, `data:` and `http:` modules),
//! `AudioWorkletGlobalScope.registerProcessor()`, `AudioWorkletProcessor`, `AudioWorkletNode`,
//! `AudioParamMap` and the `MessagePort` pair between a node and its processor.
//!
//! Every rendering assertion compares the PCM samples that `OfflineAudioContext.startRendering()`
//! resolves with against the samples the processor wrote for each 128-frame render quantum.

use crate::common;

use common::LiveServoHarness;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const PAGE: &str = r#"<!doctype html><html><body><script>
  // Load `source` as an audio worklet module from a Blob URL.
  async function addBlobModule(ctx, source) {
    const url = URL.createObjectURL(new Blob([source], { type: "application/javascript" }));
    try { await ctx.audioWorklet.addModule(url); } finally { URL.revokeObjectURL(url); }
  }
  // Resolve with the next message that arrives on `port`, or reject after two seconds.
  function nextMessage(port) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no message on the port")), 2000);
      port.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
    });
  }
  // The indices at which `actual` differs from what `expected(index)` returns.
  function mismatches(actual, expected) {
    const bad = [];
    for (let i = 0; i < actual.length; i++) {
      if (actual[i] !== Math.fround(expected(i))) bad.push([i, actual[i]]);
    }
    return bad.slice(0, 8);
  }
</script></body></html>"#;

/// The acceptance test of B2: a Blob URL processor writes a known waveform and answers on its
/// port, and the offline rendering holds exactly that waveform.
#[test]
fn pass8c2_audioworklet_blob_processor_renders_exact_pcm_and_replies_on_port() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(1, 1000, 44100);
          const surface = {
            audioWorklet: Object.prototype.toString.call(ctx.audioWorklet),
            sameObject: ctx.audioWorklet === ctx.audioWorklet,
            isWorklet: ctx.audioWorklet instanceof Worklet,
            nodeCtor: typeof AudioWorkletNode,
            paramMapCtor: typeof AudioParamMap,
            // The interfaces of the worklet global scope are not exposed to the window.
            processorInWindow: typeof AudioWorkletProcessor,
            registerInWindow: typeof registerProcessor,
          };
          await addBlobModule(ctx, `
            registerProcessor("ramp", class extends AudioWorkletProcessor {
              constructor(options) {
                super();
                this.step = options.processorOptions.step;
                this.calls = 0;
                this.frames = [];
                this.port.onmessage = (event) => {
                  this.port.postMessage({
                    echo: event.data,
                    sampleRate,
                    calls: this.calls,
                    frames: this.frames,
                    options: {
                      numberOfInputs: options.numberOfInputs,
                      numberOfOutputs: options.numberOfOutputs,
                    },
                    scope: Object.prototype.toString.call(globalThis),
                    portIsMessagePort: this.port instanceof MessagePort,
                  });
                };
              }
              process(inputs, outputs, parameters) {
                this.calls++;
                this.frames.push(currentFrame);
                const channel = outputs[0][0];
                // A sawtooth over the absolute frame number, which only comes out
                // right if every quantum is rendered, in order, exactly once.
                for (let i = 0; i < channel.length; i++) {
                  channel[i] = (((currentFrame + i) * this.step) % 97) / 97 - 0.25;
                }
                return true;
              }
            });
          `);
          const node = new AudioWorkletNode(ctx, "ramp", {
            numberOfInputs: 0,
            outputChannelCount: [1],
            processorOptions: { step: 3 },
          });
          node.connect(ctx.destination);

          const before = nextMessage(node.port);
          node.port.postMessage({ ping: 1 });
          const first = await before;

          const rendered = await ctx.startRendering();
          const pcm = rendered.getChannelData(0);

          const after = nextMessage(node.port);
          node.port.postMessage("after");
          const last = await after;

          let peak = 0;
          for (const sample of pcm) peak = Math.max(peak, Math.abs(sample));
          return {
            surface,
            node: {
              isAudioNode: node instanceof AudioNode,
              inputs: node.numberOfInputs,
              outputs: node.numberOfOutputs,
              port: Object.prototype.toString.call(node.port),
              parameters: Object.prototype.toString.call(node.parameters),
              parameterCount: node.parameters.size,
              onprocessorerror: node.onprocessorerror,
            },
            first,
            last,
            length: pcm.length,
            peak,
            bad: mismatches(pcm, (i) => ((i * 3) % 97) / 97 - 0.25),
          };
        })()"#,
        true,
    );

    let surface = &res["surface"];
    assert_eq!(surface["audioWorklet"], "[object AudioWorklet]", "{res}");
    assert_eq!(surface["sameObject"], true, "{res}");
    assert_eq!(surface["isWorklet"], true, "{res}");
    assert_eq!(surface["nodeCtor"], "function", "{res}");
    assert_eq!(surface["paramMapCtor"], "function", "{res}");
    assert_eq!(surface["processorInWindow"], "undefined", "{res}");
    assert_eq!(surface["registerInWindow"], "undefined", "{res}");

    let node = &res["node"];
    assert_eq!(node["isAudioNode"], true, "{res}");
    assert_eq!(node["inputs"], 0, "{res}");
    assert_eq!(node["outputs"], 1, "{res}");
    assert_eq!(node["port"], "[object MessagePort]", "{res}");
    assert_eq!(node["parameters"], "[object AudioParamMap]", "{res}");
    assert_eq!(node["parameterCount"], 0, "{res}");
    assert!(node["onprocessorerror"].is_null(), "{res}");

    // The MessagePort reply, from before the rendering started.
    let first = &res["first"];
    assert_eq!(first["echo"]["ping"], 1, "{res}");
    assert_eq!(first["sampleRate"], 44100, "{res}");
    assert_eq!(first["calls"], 0, "the processor must not run before startRendering(): {res}");
    assert_eq!(first["options"]["numberOfInputs"], 0, "{res}");
    assert_eq!(first["options"]["numberOfOutputs"], 1, "{res}");
    assert_eq!(first["scope"], "[object AudioWorkletGlobalScope]", "{res}");
    assert_eq!(first["portIsMessagePort"], true, "{res}");

    // 1000 frames are 8 render quanta (the last one is cut short), each of which starts
    // 128 frames after the one before.
    let last = &res["last"];
    assert_eq!(last["echo"], "after", "{res}");
    assert_eq!(last["calls"], 8, "process() must run once per render quantum: {res}");
    let frames: Vec<u64> = last["frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|frame| frame.as_u64().expect("frame"))
        .collect();
    assert_eq!(frames, (0..8).map(|quantum| quantum * 128).collect::<Vec<u64>>(), "{res}");

    // The exact PCM samples.
    assert_eq!(res["length"], 1000, "{res}");
    assert!(res["peak"].as_f64().unwrap() > 0.7, "the rendering must not be silent: {res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// A processor transforms what a `ConstantSourceNode` feeds it, with a gain that is driven by an
/// a-rate `AudioParam` and an offset that is driven by a k-rate one.
#[test]
fn pass8c2_audioworklet_transforms_input_with_audio_params() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(2, 768, 32768);
          await addBlobModule(ctx, `
            registerProcessor("gain-bias", class extends AudioWorkletProcessor {
              static get parameterDescriptors() {
                return [
                  { name: "gain", defaultValue: 1, minValue: 0, maxValue: 4 },
                  { name: "bias", defaultValue: 0.125, minValue: -1, maxValue: 1,
                    automationRate: "k-rate" },
                ];
              }
              constructor() {
                super();
                this.shapes = [];
                this.port.onmessage = () => this.port.postMessage(this.shapes);
              }
              process(inputs, outputs, parameters) {
                const input = inputs[0];
                const output = outputs[0];
                this.shapes.push({
                  inputChannels: input.length,
                  outputChannels: output.length,
                  frames: output[0].length,
                  gainLength: parameters.gain.length,
                  biasLength: parameters.bias.length,
                  names: Object.keys(parameters),
                  frozen: Object.isFrozen(inputs) && Object.isFrozen(outputs) &&
                          Object.isFrozen(parameters),
                });
                for (let c = 0; c < output.length; c++) {
                  for (let i = 0; i < output[c].length; i++) {
                    const gain = parameters.gain.length > 1 ? parameters.gain[i] : parameters.gain[0];
                    const sample = input.length ? input[c][i] : 0;
                    output[c][i] = sample * gain + parameters.bias[0];
                  }
                }
                return true;
              }
            });
          `);

          const source = new ConstantSourceNode(ctx, { offset: 0.25 });
          const node = new AudioWorkletNode(ctx, "gain-bias", {
            parameterData: { gain: 2, unknown: 7 },
          });
          const parameters = node.parameters;
          const gain = parameters.get("gain");
          const bias = parameters.get("bias");
          const map = {
            size: parameters.size,
            keys: [...parameters.keys()],
            hasGain: parameters.has("gain"),
            hasUnknown: parameters.has("unknown"),
            getUnknown: parameters.get("unknown") === undefined,
            sameObject: parameters.get("gain") === gain && node.parameters === parameters,
            readonly: typeof parameters.set === "undefined" &&
                      typeof parameters.delete === "undefined" &&
                      typeof parameters.clear === "undefined",
            forEach: (() => { const seen = []; parameters.forEach((p, n) => seen.push(n + ":" + (p instanceof AudioParam))); return seen; })(),
            gain: [gain.defaultValue, gain.minValue, gain.maxValue, gain.automationRate],
            bias: [bias.defaultValue, bias.minValue, bias.maxValue, bias.automationRate],
          };
          // gain is 2 (from parameterData) for the first quantum and a half, then 4.
          gain.setValueAtTime(4, 192 / 32768);
          // bias is k-rate: 0.125 for two quanta, then 0.5 from the third quantum on.
          bias.setValueAtTime(0.5, 256 / 32768);

          source.connect(node).connect(ctx.destination);
          source.start();
          const rendered = await ctx.startRendering();

          const reply = nextMessage(node.port);
          node.port.postMessage("shapes");
          const shapes = await reply;

          const expected = (i) => 0.25 * (i < 192 ? 2 : 4) + (i < 256 ? 0.125 : 0.5);
          return {
            map,
            shapes,
            channels: rendered.numberOfChannels,
            left: mismatches(rendered.getChannelData(0), expected),
            right: mismatches(rendered.getChannelData(1), expected),
            sample: [rendered.getChannelData(0)[0], rendered.getChannelData(0)[200],
                     rendered.getChannelData(0)[700], rendered.getChannelData(1)[700]],
          };
        })()"#,
        true,
    );

    let map = &res["map"];
    assert_eq!(map["size"], 2, "{res}");
    assert_eq!(map["keys"], serde_json::json!(["gain", "bias"]), "{res}");
    assert_eq!(map["hasGain"], true, "{res}");
    assert_eq!(map["hasUnknown"], false, "{res}");
    assert_eq!(map["getUnknown"], true, "{res}");
    assert_eq!(map["sameObject"], true, "{res}");
    assert_eq!(map["readonly"], true, "AudioParamMap is a readonly maplike: {res}");
    assert_eq!(map["forEach"], serde_json::json!(["gain:true", "bias:true"]), "{res}");
    assert_eq!(map["gain"], serde_json::json!([1, 0, 4, "a-rate"]), "{res}");
    assert_eq!(map["bias"], serde_json::json!([0.125, -1, 1, "k-rate"]), "{res}");

    // 768 frames are 6 render quanta.
    let shapes = res["shapes"].as_array().expect("shapes");
    assert_eq!(shapes.len(), 6, "{res}");
    for shape in shapes {
        // The constant source is mono, and so is the output of a node with one input and one
        // output which does not ask for an output channel count.
        assert_eq!(shape["inputChannels"], 1, "{res}");
        assert_eq!(shape["outputChannels"], 1, "{res}");
        assert_eq!(shape["frames"], 128, "{res}");
        assert_eq!(shape["gainLength"], 128, "an a-rate parameter has a value per frame: {res}");
        assert_eq!(shape["biasLength"], 1, "a k-rate parameter has one value: {res}");
        assert_eq!(shape["names"], serde_json::json!(["gain", "bias"]), "{res}");
        assert_eq!(shape["frozen"], true, "{res}");
    }

    assert_eq!(res["channels"], 2, "{res}");
    assert_eq!(res["sample"], serde_json::json!([0.625, 1.125, 1.5, 1.5]), "{res}");
    assert_eq!(res["left"].as_array().unwrap().len(), 0, "left channel differs: {res}");
    // The mono output of the node is up-mixed to both channels of the destination.
    assert_eq!(res["right"].as_array().unwrap().len(), 0, "right channel differs: {res}");
}

/// A node with several outputs of several channels, fed by its own input.
#[test]
fn pass8c2_audioworklet_multiple_outputs_and_channels() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(2, 256, 44100);
          await addBlobModule(ctx, `
            registerProcessor("splitter", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.shape = null;
                this.port.onmessage = () => this.port.postMessage(this.shape);
              }
              process(inputs, outputs) {
                this.shape = {
                  inputs: inputs.map((input) => input.length),
                  outputs: outputs.map((output) => output.length),
                };
                const sample = inputs[0].length ? inputs[0][0][0] : 0;
                // The first output is stereo: left is the input, right its negative.
                outputs[0][0].fill(sample);
                outputs[0][1].fill(-sample);
                // The second output is mono, and not connected to anything.
                outputs[1][0].fill(9);
                return true;
              }
            });
          `);
          const source = new ConstantSourceNode(ctx, { offset: 0.375 });
          const node = new AudioWorkletNode(ctx, "splitter", {
            numberOfInputs: 2,
            numberOfOutputs: 2,
            outputChannelCount: [2, 1],
          });
          source.connect(node, 0, 0);
          node.connect(ctx.destination, 0);
          source.start();
          const rendered = await ctx.startRendering();
          const reply = nextMessage(node.port);
          node.port.postMessage("shape");
          return {
            shape: await reply,
            inputs: node.numberOfInputs,
            outputs: node.numberOfOutputs,
            left: mismatches(rendered.getChannelData(0), () => 0.375),
            right: mismatches(rendered.getChannelData(1), () => -0.375),
          };
        })()"#,
        true,
    );
    assert_eq!(res["inputs"], 2, "{res}");
    assert_eq!(res["outputs"], 2, "{res}");
    // The second input has no connection, which is an input without channels.
    assert_eq!(res["shape"]["inputs"], serde_json::json!([1, 0]), "{res}");
    assert_eq!(res["shape"]["outputs"], serde_json::json!([2, 1]), "{res}");
    assert_eq!(res["left"].as_array().unwrap().len(), 0, "left channel differs: {res}");
    assert_eq!(res["right"].as_array().unwrap().len(), 0, "right channel differs: {res}");
}

/// The errors the specification asks for, on both sides of the worklet.
#[test]
fn pass8c2_audioworklet_error_paths() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(1, 640, 44100);
          const name = (fn) => { try { fn(); return "no error"; } catch (e) { return e.name; } };
          const rejection = (promise) => promise.then(() => "resolved", (e) => e.name);

          // A name which was never registered, before and after a module was added.
          const beforeModule = name(() => new AudioWorkletNode(ctx, "throws-in-process"));

          await addBlobModule(ctx, `
            const errors = {};
            const attempt = (key, fn) => {
              try { fn(); errors[key] = "no error"; } catch (e) { errors[key] = e.name; }
            };
            class Reporter extends AudioWorkletProcessor {
              constructor() {
                super();
                this.port.onmessage = () => this.port.postMessage(errors);
              }
              process() { return true; }
            }
            registerProcessor("reporter", Reporter);
            attempt("emptyName", () => registerProcessor("", class extends AudioWorkletProcessor {}));
            attempt("duplicateName", () => registerProcessor("reporter", class extends AudioWorkletProcessor {}));
            attempt("notAConstructor", () => registerProcessor("arrow", () => {}));
            attempt("badPrototype", () => {
              const ctor = function () {};
              ctor.prototype = 1;
              registerProcessor("bad-prototype", ctor);
            });
            attempt("duplicateParameter", () => registerProcessor("duplicate-parameter",
              class extends AudioWorkletProcessor {
                static get parameterDescriptors() { return [{ name: "a" }, { name: "a" }]; }
              }));
            attempt("defaultOutOfRange", () => registerProcessor("out-of-range",
              class extends AudioWorkletProcessor {
                static get parameterDescriptors() {
                  return [{ name: "a", defaultValue: 2, minValue: 0, maxValue: 1 }];
                }
              }));
            attempt("descriptorsNotIterable", () => registerProcessor("not-iterable",
              class extends AudioWorkletProcessor {
                static get parameterDescriptors() { return 1; }
              }));
            // A processor can only be constructed for a node.
            attempt("directConstruction", () => new Reporter());

            registerProcessor("throws-in-process", class extends AudioWorkletProcessor {
              constructor() { super(); this.calls = 0; }
              process(inputs, outputs) {
                if (++this.calls > 2) throw new RangeError("boom in process");
                outputs[0][0].fill(0.5);
                return true;
              }
            });
            registerProcessor("throws-in-constructor", class extends AudioWorkletProcessor {
              constructor() { super(); throw new Error("boom in constructor"); }
              process(inputs, outputs) { outputs[0][0].fill(0.75); return true; }
            });
            registerProcessor("no-super", class {
              process(inputs, outputs) { outputs[0][0].fill(0.75); return true; }
            });
          `);

          const node = {
            unregistered: name(() => new AudioWorkletNode(ctx, "nobody-registered-this")),
            beforeModule,
            noInputsNoOutputs: name(() => new AudioWorkletNode(ctx, "reporter",
              { numberOfInputs: 0, numberOfOutputs: 0 })),
            channelCountLength: name(() => new AudioWorkletNode(ctx, "reporter",
              { numberOfOutputs: 2, outputChannelCount: [1] })),
            channelCountZero: name(() => new AudioWorkletNode(ctx, "reporter",
              { outputChannelCount: [0] })),
            uncloneableOptions: name(() => new AudioWorkletNode(ctx, "reporter",
              { processorOptions: { fn() {} } })),
            notAContext: name(() => new AudioWorkletNode({}, "reporter")),
            // The specification has no limit. Ours is 256 inputs and 256 outputs.
            manyOutputs: name(() => new AudioWorkletNode(ctx, "reporter", { numberOfOutputs: 256 })),
            tooManyOutputs: name(() => new AudioWorkletNode(ctx, "reporter", { numberOfOutputs: 257 })),
            tooManyInputs: name(() => new AudioWorkletNode(ctx, "reporter", { numberOfInputs: 257 })),
          };
          // A module which can not be parsed rejects with its own error, a SyntaxError of
          // the realm of the page.
          const syntaxError = await ctx.audioWorklet.addModule(
            "data:application/javascript,this is not javascript").then(() => null, (e) => e);
          // A module which throws while it is evaluated was added nonetheless: the error
          // is reported in the worklet, the promise resolves, and what the module
          // registered before it threw is there.
          const throwingModule = await rejection(addBlobModule(ctx, `
            registerProcessor("registered-before-throw", class extends AudioWorkletProcessor {
              process() { return false; }
            });
            throw new Error("boom while evaluating the module");
          `));
          const modules = {
            syntaxError: syntaxError ? syntaxError.name : "resolved",
            syntaxErrorIsSyntaxError: syntaxError instanceof SyntaxError,
            syntaxErrorHasMessage: !!syntaxError && typeof syntaxError.message === "string" &&
              syntaxError.message.length > 0,
            throwingModule,
            registeredBeforeThrow: name(() => new AudioWorkletNode(ctx, "registered-before-throw")),
            missing: await rejection(ctx.audioWorklet.addModule("blob:http://127.0.0.1/missing")),
            invalidUrl: await rejection(ctx.audioWorklet.addModule("http://[")),
          };

          const reporter = new AudioWorkletNode(ctx, "reporter");
          const reply = nextMessage(reporter.port);
          reporter.port.postMessage("errors");
          const registration = await reply;

          const errorEvent = (target) => new Promise((resolve) => {
            const timer = setTimeout(() => resolve({ type: "no event" }), 3000);
            target.onprocessorerror = (event) => {
              clearTimeout(timer);
              resolve({
                type: event.type,
                isErrorEvent: event instanceof ErrorEvent,
                message: event.message,
                target: event.target === target,
              });
            };
          });

          const throwsInProcess = new AudioWorkletNode(ctx, "throws-in-process");
          const processError = errorEvent(throwsInProcess);
          const throwsInConstructor = new AudioWorkletNode(ctx, "throws-in-constructor");
          const constructorError = errorEvent(throwsInConstructor);
          const noSuper = new AudioWorkletNode(ctx, "no-super");
          const noSuperError = errorEvent(noSuper);

          // Only the first one is audible before it throws: a processor which failed
          // to be constructed outputs silence.
          throwsInProcess.connect(ctx.destination);
          throwsInConstructor.connect(ctx.destination);
          noSuper.connect(ctx.destination);
          const rendered = await ctx.startRendering();

          return {
            node,
            modules,
            registration,
            processError: await processError,
            constructorError: await constructorError,
            noSuperError: await noSuperError,
            // 0.5 for the two quanta before the processor threw, silence after.
            bad: mismatches(rendered.getChannelData(0), (i) => (i < 256 ? 0.5 : 0)),
          };
        })()"#,
        true,
    );

    let node = &res["node"];
    assert_eq!(node["unregistered"], "InvalidStateError", "{res}");
    assert_eq!(node["beforeModule"], "InvalidStateError", "{res}");
    assert_eq!(node["noInputsNoOutputs"], "NotSupportedError", "{res}");
    assert_eq!(node["channelCountLength"], "IndexSizeError", "{res}");
    assert_eq!(node["channelCountZero"], "NotSupportedError", "{res}");
    assert_eq!(node["uncloneableOptions"], "DataCloneError", "{res}");
    assert_eq!(node["notAContext"], "TypeError", "{res}");
    assert_eq!(node["manyOutputs"], "no error", "{res}");
    assert_eq!(node["tooManyOutputs"], "NotSupportedError", "{res}");
    assert_eq!(node["tooManyInputs"], "NotSupportedError", "{res}");

    let modules = &res["modules"];
    assert_eq!(modules["syntaxError"], "SyntaxError", "{res}");
    assert_eq!(modules["syntaxErrorIsSyntaxError"], true, "{res}");
    assert_eq!(modules["syntaxErrorHasMessage"], true, "{res}");
    assert_eq!(modules["throwingModule"], "resolved", "{res}");
    assert_eq!(modules["registeredBeforeThrow"], "no error", "{res}");
    assert_eq!(modules["missing"], "AbortError", "{res}");
    assert_eq!(modules["invalidUrl"], "SyntaxError", "{res}");

    let registration = &res["registration"];
    assert_eq!(registration["emptyName"], "NotSupportedError", "{res}");
    assert_eq!(registration["duplicateName"], "NotSupportedError", "{res}");
    assert_eq!(registration["notAConstructor"], "TypeError", "{res}");
    assert_eq!(registration["badPrototype"], "TypeError", "{res}");
    assert_eq!(registration["duplicateParameter"], "NotSupportedError", "{res}");
    assert_eq!(registration["defaultOutOfRange"], "InvalidStateError", "{res}");
    assert_eq!(registration["descriptorsNotIterable"], "TypeError", "{res}");
    assert_eq!(registration["directConstruction"], "TypeError", "{res}");

    for key in ["processError", "constructorError", "noSuperError"] {
        let event = &res[key];
        assert_eq!(event["type"], "processorerror", "{key}: {res}");
        assert_eq!(event["isErrorEvent"], true, "{key}: {res}");
        assert_eq!(event["target"], true, "{key}: {res}");
    }
    assert!(
        res["processError"]["message"].as_str().unwrap().contains("boom in process"),
        "{res}"
    );
    assert!(
        res["constructorError"]["message"]
            .as_str()
            .unwrap()
            .contains("boom in constructor"),
        "{res}"
    );
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// Serves one JavaScript module to any request, with the CORS header that a cross-origin
/// module script needs.
struct ModuleServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ModuleServer {
    fn start(source: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let _ = sock.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            source.len(),
                            source
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    },
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for ModuleServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Modules from `data:` and `http:` URLs, each in a context of its own.
#[test]
fn pass8c2_audioworklet_data_and_http_modules() {
    let server = ModuleServer::start(
        r#"registerProcessor("from-http", class extends AudioWorkletProcessor {
             process(inputs, outputs) { outputs[0][0].fill(-0.5); return true; }
           });"#,
    );
    let harness = LiveServoHarness::start(PAGE);
    let script = r#"(async () => {
          const render = async (url, name, credentials) => {
            const ctx = new OfflineAudioContext(1, 300, 44100);
            await ctx.audioWorklet.addModule(url, credentials ? { credentials } : undefined);
            new AudioWorkletNode(ctx, name).connect(ctx.destination);
            return (await ctx.startRendering()).getChannelData(0);
          };
          const data = await render("data:text/javascript," + encodeURIComponent(`
            registerProcessor("from-data", class extends AudioWorkletProcessor {
              process(inputs, outputs) { outputs[0][0].fill(0.25); return true; }
            });
          `), "from-data");
          const http = await render("http://127.0.0.1:MODULE_PORT/processor.js", "from-http", "omit");

          // The processors of one context are not registered in another one.
          const other = new OfflineAudioContext(1, 128, 44100);
          let isolated;
          try { new AudioWorkletNode(other, "from-data"); isolated = "no error"; }
          catch (e) { isolated = e.name; }

          return {
            data: mismatches(data, () => 0.25),
            http: mismatches(http, () => -0.5),
            isolated,
          };
        })()"#
        .replace("MODULE_PORT", &server.port.to_string());
    let res = harness.eval_js(1, &script, true);
    assert_eq!(res["data"].as_array().unwrap().len(), 0, "data: module: {res}");
    assert_eq!(res["http"].as_array().unwrap().len(), 0, "http: module: {res}");
    assert_eq!(res["isolated"], "InvalidStateError", "{res}");
}

/// A live `AudioContext` keeps calling the processor, and a processor which is far too slow
/// neither stalls the context nor the page.
#[test]
fn pass8c2_audioworklet_live_context_runs_and_survives_a_slow_processor() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new AudioContext();
          await addBlobModule(ctx, `
            registerProcessor("counter", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.calls = 0;
                this.first = null;
              }
              process(inputs, outputs) {
                if (this.first === null) this.first = currentFrame;
                if (++this.calls === 20) {
                  this.port.postMessage({ calls: this.calls, first: this.first, currentFrame, currentTime, sampleRate });
                }
                return true;
              }
            });
            registerProcessor("slow", class extends AudioWorkletProcessor {
              constructor() { super(); this.calls = 0; }
              process(inputs, outputs) {
                this.calls++;
                // Far longer than a render quantum lasts.
                const end = Date.now() + 250;
                while (Date.now() < end) {}
                this.port.postMessage(this.calls);
                return true;
              }
            });
          `);
          // Neither node is connected to the destination, and neither writes a sample:
          // an AudioWorkletNode is rendered anyway, and this context, which plays to a
          // real audio device, can not make a sound.
          const counter = new AudioWorkletNode(ctx, "counter");
          const counted = new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("the processor was not called 20 times")), 8000);
            counter.port.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
          });
          // The context starts on its own. The embedder turns resume() into suspend()
          // while the tab is muted, which it is in every test, so it is not called here.
          const live = await counted;
          live.state = ctx.state;
          live.contextSampleRate = ctx.sampleRate;

          // Now a processor which blocks for a quarter of a second per quantum.
          const slow = new AudioWorkletNode(ctx, "slow");
          let slowCalls = 0;
          slow.port.onmessage = (event) => { slowCalls = event.data; };
          const before = ctx.currentTime;
          const started = performance.now();
          await new Promise((resolve) => setTimeout(resolve, 1500));
          // currentTime is a synchronous round trip to the rendering thread.
          const beforeRead = performance.now();
          const after = ctx.currentTime;
          const readTook = performance.now() - beforeRead;
          const elapsed = (performance.now() - started) / 1000;
          await ctx.close();
          return { live, slowCalls, advanced: after - before, elapsed, readTook, state: ctx.state };
        })()"#,
        true,
    );
    let live = &res["live"];
    assert_eq!(live["calls"], 20, "{res}");
    assert_eq!(live["state"], "running", "{res}");
    assert_eq!(live["sampleRate"], live["contextSampleRate"], "{res}");
    let first = live["first"].as_u64().expect("first frame");
    assert_eq!(first % 128, 0, "{res}");
    // 20 consecutive quanta, without a gap.
    assert_eq!(live["currentFrame"].as_u64().unwrap(), first + 19 * 128, "{res}");
    let sample_rate = live["sampleRate"].as_f64().unwrap();
    let expected_time = (first + 19 * 128) as f64 / sample_rate;
    assert!(
        (live["currentTime"].as_f64().unwrap() - expected_time).abs() < 1e-9,
        "currentTime must be currentFrame / sampleRate: {res}"
    );

    // The slow processor ran, but the context did not wait for it: its clock kept up with
    // most of the wall clock, where waiting for every quantum would have advanced it by
    // 128 frames per quarter of a second.
    assert!(res["slowCalls"].as_u64().unwrap() >= 1, "{res}");
    let advanced = res["advanced"].as_f64().unwrap();
    let elapsed = res["elapsed"].as_f64().unwrap();
    assert!(
        advanced > elapsed * 0.5,
        "a slow processor must not stall a live context: {res}"
    );
    assert!(res["readTook"].as_f64().unwrap() < 500.0, "{res}");
    assert_eq!(res["state"], "closed", "{res}");
}

/// Eight seconds of sixteen output channels and an input: 3000 render quanta, each of which
/// creates its `Float32Array`s anew and has the processor allocate on top. The garbage collector
/// of the worklet runs many times while the arrays of a quantum are being created, and every
/// sample of the rendering still has to be the one that the processor wrote.
#[test]
fn pass8c2_audioworklet_long_multichannel_render_survives_garbage_collection() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const QUANTA = 3000;
          const CHANNELS = 8;
          const ctx = new OfflineAudioContext(CHANNELS, QUANTA * 128, 48000);
          await addBlobModule(ctx, `
            registerProcessor("churn", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.calls = 0;
                this.kept = [];
                this.shapes = new Set();
                this.port.onmessage = () => this.port.postMessage({
                  calls: this.calls,
                  shapes: [...this.shapes],
                  kept: this.kept.length,
                });
              }
              process(inputs, outputs) {
                this.calls++;
                this.shapes.add(JSON.stringify([
                  inputs.map((input) => input.length),
                  outputs.map((output) => output.length),
                ]));
                // Garbage for the nursery, some of which survives a few quanta.
                const junk = [];
                for (let i = 0; i < 64; i++) junk.push({ i, text: "quantum " + currentFrame + i });
                this.kept.push(junk);
                if (this.kept.length > 4) this.kept.shift();
                const bias = inputs[0][0];
                for (let o = 0; o < outputs.length; o++) {
                  for (let c = 0; c < outputs[o].length; c++) {
                    const channel = outputs[o][c];
                    for (let i = 0; i < channel.length; i++) {
                      channel[i] = (((currentFrame + i) * (c + 1 + 10 * o)) % 251) / 251 - 0.5 + bias[i];
                    }
                  }
                }
                return true;
              }
            });
          `);
          const bias = new ConstantSourceNode(ctx, { offset: 0.125 });
          const node = new AudioWorkletNode(ctx, "churn", {
            numberOfOutputs: 2,
            outputChannelCount: [CHANNELS, CHANNELS],
          });
          bias.connect(node);
          bias.start();
          // The second output is rendered as well, into nothing.
          node.connect(ctx.destination, 0);

          const started = performance.now();
          const rendered = await ctx.startRendering();
          const took = performance.now() - started;

          const reply = nextMessage(node.port);
          node.port.postMessage("report");
          const report = await reply;

          const bad = [];
          const tail = [];
          for (let c = 0; c < CHANNELS; c++) {
            const pcm = rendered.getChannelData(c);
            const expected = (i) => ((i * (c + 1)) % 251) / 251 - 0.5 + 0.125;
            const wrong = mismatches(pcm, expected);
            if (wrong.length) bad.push([c, wrong]);
            // The last quantum on its own.
            const first = pcm.length - 128;
            tail.push(mismatches(pcm.subarray(first), (i) => expected(first + i)).length);
          }
          return {
            channels: rendered.numberOfChannels,
            length: rendered.length,
            report,
            bad,
            tail,
            lastSample: rendered.getChannelData(CHANNELS - 1)[rendered.length - 1],
            expectedLastSample: Math.fround((((QUANTA * 128 - 1) * CHANNELS) % 251) / 251 - 0.5 + 0.125),
            took,
          };
        })()"#,
        true,
    );
    assert_eq!(res["channels"], 8, "{res}");
    assert_eq!(res["length"], 3000 * 128, "{res}");
    assert_eq!(res["report"]["calls"], 3000, "{res}");
    // One mono input and two outputs of eight channels, for every quantum.
    assert_eq!(res["report"]["shapes"], serde_json::json!(["[[1],[8,8]]"]), "{res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
    assert_eq!(res["tail"], serde_json::json!([0, 0, 0, 0, 0, 0, 0, 0]), "{res}");
    assert_eq!(res["lastSample"], res["expectedLastSample"], "{res}");
    assert!(res["lastSample"].as_f64().unwrap() != 0.0, "{res}");
}

/// The return value of `process()` decides whether a node without an actively processing input
/// keeps being rendered: a processor which returned `false` is not called again before one of
/// its inputs is actively processing, and is called for as long as that input is.
#[test]
fn pass8c2_audioworklet_process_return_value_controls_active_processing() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const QUANTA = 40;
          const RATE = 32768;
          const ctx = new OfflineAudioContext(1, QUANTA * 128, RATE);
          await addBlobModule(ctx, `
            class Recorder extends AudioWorkletProcessor {
              constructor(options) {
                super();
                this.result = options.processorOptions.result;
                this.level = options.processorOptions.level;
                // The quantum of every call, and the number of channels of the input.
                this.calls = [];
                this.port.onmessage = () => this.port.postMessage(this.calls);
              }
              process(inputs, outputs) {
                this.calls.push([currentFrame / 128, inputs[0].length]);
                const channel = outputs[0][0];
                for (let i = 0; i < channel.length; i++) {
                  channel[i] = this.level + (inputs[0].length ? inputs[0][0][i] : 0);
                }
                return this.result;
              }
            }
            registerProcessor("recorder", Recorder);
          `);
          const recorder = (result, level) => new AudioWorkletNode(ctx, "recorder", {
            processorOptions: { result, level },
          });
          const calls = (node) => {
            const reply = nextMessage(node.port);
            node.port.postMessage("calls");
            return reply;
          };

          // Returns false and never has an input.
          const idle = recorder(false, 0);
          // Returns nothing at all, which is as good as false.
          const implicit = recorder(undefined, 0);
          // Returns true and never has an input: a source.
          const source = recorder(true, 0);
          // Returns false, and has an input which plays from the middle of quantum 10 to
          // the middle of quantum 19.
          const effect = recorder(false, 0.25);
          const input = new ConstantSourceNode(ctx, { offset: 1 });
          input.connect(effect);
          input.start((10 * 128 + 64) / RATE);
          input.stop((19 * 128 + 64) / RATE);
          // Returns false, and has an input which plays all the time.
          const fed = recorder(false, 0);
          const always = new ConstantSourceNode(ctx, { offset: 1 });
          always.connect(fed);
          always.start();

          effect.connect(ctx.destination);
          const rendered = await ctx.startRendering();
          return {
            idle: await calls(idle),
            implicit: await calls(implicit),
            source: (await calls(source)).length,
            effect: await calls(effect),
            fed: (await calls(fed)).length,
            // 0.25 from the one call before the processor returned false, silence while the
            // node is not actively processing, and 0.25 plus the input in the quanta during
            // which the input plays, which it only does for half of the first and the last.
            bad: mismatches(rendered.getChannelData(0), (i) => {
              const quantum = Math.floor(i / 128);
              if (quantum === 0) return 0.25;
              if (quantum < 10 || quantum > 19) return 0;
              return i >= 10 * 128 + 64 && i < 19 * 128 + 64 ? 1.25 : 0.25;
            }),
          };
        })()"#,
        true,
    );
    // The active source flag is initially true, so that every processor is called once.
    assert_eq!(res["idle"], serde_json::json!([[0, 0]]), "{res}");
    assert_eq!(res["implicit"], serde_json::json!([[0, 0]]), "{res}");
    assert_eq!(res["source"], 40, "a processor which returns true is always called: {res}");
    let mut effect = vec![serde_json::json!([0, 0])];
    effect.extend((10..20).map(|quantum| serde_json::json!([quantum, 1])));
    assert_eq!(res["effect"], serde_json::Value::Array(effect), "{res}");
    assert_eq!(res["fed"], 40, "a processor with an active input is always called: {res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// A processor which does not return from `process()` within the budget of an offline rendering
/// has failed: the rendering goes on without it, waits for it only once, and the node is told.
#[test]
fn pass8c2_audioworklet_offline_render_gives_up_on_a_hung_processor() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(1, 8 * 128, 44100);
          await addBlobModule(ctx, `
            let hungCalls = 0;
            registerProcessor("hangs", class extends AudioWorkletProcessor {
              process(inputs, outputs) {
                hungCalls++;
                // Longer than an offline rendering waits for a quantum, but not forever,
                // so that the thread of the worklet can be asked afterwards.
                const end = Date.now() + 6500;
                while (Date.now() < end) {}
                outputs[0][0].fill(0.75);
                return true;
              }
            });
            registerProcessor("steady", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.calls = 0;
                this.port.onmessage = () => this.port.postMessage({ hungCalls, calls: this.calls });
              }
              process(inputs, outputs) {
                this.calls++;
                outputs[0][0].fill(0.25);
                return true;
              }
            });
          `);
          const hangs = new AudioWorkletNode(ctx, "hangs");
          const steady = new AudioWorkletNode(ctx, "steady");
          const errors = [];
          hangs.onprocessorerror = (event) => errors.push({
            type: event.type,
            isErrorEvent: event instanceof ErrorEvent,
            message: event.message,
            target: event.target === hangs,
          });
          hangs.connect(ctx.destination);
          steady.connect(ctx.destination);

          const started = performance.now();
          const rendered = await ctx.startRendering();
          const took = performance.now() - started;

          // Wait for the worklet to be done with the call that hung.
          await new Promise((resolve) => setTimeout(resolve, 3000));
          const reply = nextMessage(steady.port);
          steady.port.postMessage("report");
          return {
            took,
            errors,
            report: await reply,
            bad: mismatches(rendered.getChannelData(0), () => 0.25),
          };
        })()"#,
        true,
    );
    let took = res["took"].as_f64().unwrap();
    assert!(
        (4900.0..9000.0).contains(&took),
        "the rendering waits for the budget of one quantum, once: {res}"
    );
    assert_eq!(res["errors"].as_array().unwrap().len(), 1, "{res}");
    let error = &res["errors"][0];
    assert_eq!(error["type"], "processorerror", "{res}");
    assert_eq!(error["isErrorEvent"], true, "{res}");
    assert_eq!(error["target"], true, "{res}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("did not render a quantum within 5 seconds"),
        "{res}"
    );
    assert_eq!(res["report"]["hungCalls"], 1, "a failed processor is not called again: {res}");
    assert_eq!(res["report"]["calls"], 8, "{res}");
    // What the hung processor wrote in the end is not part of the rendering.
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// Closing a context stops its worklet: nothing answers on the port of a processor anymore and
/// modules can no longer be added, while a quantum that was being rendered does not keep
/// `close()` from resolving and other contexts are unaffected.
#[test]
fn pass8c2_audioworklet_closing_the_context_stops_the_worklet() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const source = `
            registerProcessor("echo", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.calls = 0;
                this.port.onmessage = (event) => this.port.postMessage({ echo: event.data, calls: this.calls });
              }
              process(inputs, outputs) {
                this.calls++;
                // Slower than a render quantum, so that close() finds one in flight.
                const end = Date.now() + 20;
                while (Date.now() < end) {}
                return true;
              }
            });
          `;
          const rejection = (promise) => promise.then(() => "resolved", (e) => e.name);
          const ask = (node, data, wait) => new Promise((resolve) => {
            const timer = setTimeout(() => resolve("no reply"), wait);
            node.port.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
            node.port.postMessage(data);
          });

          const ctx = new AudioContext();
          await addBlobModule(ctx, source);
          // Not connected to the destination, and silent: the node is rendered anyway,
          // and this context, which plays to a real audio device, can not make a sound.
          const node = new AudioWorkletNode(ctx, "echo");
          // Let the processor run for a while.
          let alive;
          for (let i = 0; i < 100; i++) {
            alive = await ask(node, "alive", 2000);
            if (alive === "no reply" || alive.calls >= 3) break;
            await new Promise((resolve) => setTimeout(resolve, 20));
          }

          const started = performance.now();
          await ctx.close();
          const closeTook = performance.now() - started;
          const state = ctx.state;
          const afterClose = await ask(node, "after close", 1000);
          const addModuleAfterClose = await rejection(addBlobModule(ctx, source));

          // A context which is closed before its worklet was ever used.
          const unused = new AudioContext();
          await unused.close();
          const addModuleUnused = await rejection(addBlobModule(unused, source));

          // Another context is not affected, and neither is the page.
          const offline = new OfflineAudioContext(1, 512, 44100);
          await addBlobModule(offline, `
            registerProcessor("fill", class extends AudioWorkletProcessor {
              process(inputs, outputs) { outputs[0][0].fill(0.5); return true; }
            });
          `);
          new AudioWorkletNode(offline, "fill").connect(offline.destination);
          const rendered = await offline.startRendering();

          return {
            alive,
            closeTook,
            state,
            afterClose,
            addModuleAfterClose,
            addModuleUnused,
            bad: mismatches(rendered.getChannelData(0), () => 0.5),
          };
        })()"#,
        true,
    );
    assert_eq!(res["alive"]["echo"], "alive", "{res}");
    assert!(res["alive"]["calls"].as_u64().unwrap() >= 3, "{res}");
    assert_eq!(res["state"], "closed", "{res}");
    assert!(res["closeTook"].as_f64().unwrap() < 2000.0, "{res}");
    assert_eq!(res["afterClose"], "no reply", "the worklet is gone: {res}");
    assert_eq!(res["addModuleAfterClose"], "InvalidStateError", "{res}");
    assert_eq!(res["addModuleUnused"], "InvalidStateError", "{res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// The CPU time that the engine process, which the harness started as a child of this one, has
/// used so far.
#[cfg(target_os = "macos")]
fn engine_cpu_seconds() -> f64 {
    let output = |program: &str, args: &[&str]| {
        let output = std::process::Command::new(program).args(args).output().expect(program);
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    };
    let pids = output("pgrep", &["-P", &std::process::id().to_string(), "servo-host"]);
    let pid = pids.lines().next().expect("the engine process");
    // [[hours:]minutes:]seconds.hundredths
    output("ps", &["-o", "cputime=", "-p", pid])
        .split(':')
        .fold(0.0, |total, part| total * 60.0 + part.trim().parse::<f64>().expect("cputime"))
}

/// A processor which never returns from `process()`. An offline rendering gives up on it once,
/// the script is aborted so that the other nodes of the context still render, and closing a
/// live context whose processor spins forever stops the thread of its worklet.
#[test]
fn pass8c2_audioworklet_processor_which_never_returns_is_aborted() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          window.foreverModule = `
            registerProcessor("forever", class extends AudioWorkletProcessor {
              process() { while (true) {} }
            });
            registerProcessor("steady", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.calls = 0;
                this.port.onmessage = () => this.port.postMessage(this.calls);
              }
              process(inputs, outputs) {
                this.calls++;
                outputs[0][0].fill(0.25);
                return true;
              }
            });
          `;
          const ctx = new OfflineAudioContext(1, 8 * 128, 44100);
          await addBlobModule(ctx, window.foreverModule);
          const forever = new AudioWorkletNode(ctx, "forever");
          const steady = new AudioWorkletNode(ctx, "steady");
          const errors = [];
          forever.onprocessorerror = (event) => errors.push(event.message);
          const steadyErrors = [];
          steady.onprocessorerror = (event) => steadyErrors.push(event.message);
          forever.connect(ctx.destination);
          steady.connect(ctx.destination);

          const started = performance.now();
          const rendered = await ctx.startRendering();
          const took = performance.now() - started;

          // The thread of the worklet is not stuck in the processor which never returns.
          const reply = nextMessage(steady.port);
          steady.port.postMessage("calls");
          const steadyCalls = await reply;
          await new Promise((resolve) => setTimeout(resolve, 100));
          return {
            took,
            errors,
            steadyErrors,
            steadyCalls,
            bad: mismatches(rendered.getChannelData(0), () => 0.25),
          };
        })()"#,
        true,
    );
    let took = res["took"].as_f64().unwrap();
    assert!((4900.0..8000.0).contains(&took), "one budget of 5 seconds, once: {res}");
    assert_eq!(res["errors"].as_array().unwrap().len(), 1, "{res}");
    assert!(
        res["errors"][0]
            .as_str()
            .unwrap()
            .contains("did not render a quantum within 5 seconds"),
        "{res}"
    );
    // The healthy node of the same context rendered every quantum.
    assert_eq!(res["steadyErrors"].as_array().unwrap().len(), 0, "{res}");
    assert_eq!(res["steadyCalls"], 8, "{res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");

    // A live context does not give up on a processor, so that this one spins in its thread.
    // It is not connected to the destination and writes nothing: the context is silent.
    let res = harness.eval_js(
        2,
        r#"(async () => {
          window.liveCtx = new AudioContext();
          await addBlobModule(window.liveCtx, window.foreverModule);
          window.liveNode = new AudioWorkletNode(window.liveCtx, "forever");
          await new Promise((resolve) => setTimeout(resolve, 500));
          return window.liveCtx.state;
        })()"#,
        true,
    );
    assert_eq!(res, "running", "{res}");
    #[cfg(target_os = "macos")]
    let spinning = {
        let before = engine_cpu_seconds();
        thread::sleep(Duration::from_secs(2));
        engine_cpu_seconds() - before
    };

    let res = harness.eval_js(
        3,
        r#"(async () => {
          const started = performance.now();
          await window.liveCtx.close();
          return { closeTook: performance.now() - started, state: window.liveCtx.state };
        })()"#,
        true,
    );
    assert_eq!(res["state"], "closed", "{res}");
    assert!(res["closeTook"].as_f64().unwrap() < 2000.0, "{res}");

    // The thread which was spinning is gone: the engine no longer burns a core.
    #[cfg(target_os = "macos")]
    {
        thread::sleep(Duration::from_millis(500));
        let before = engine_cpu_seconds();
        thread::sleep(Duration::from_secs(2));
        let idle = engine_cpu_seconds() - before;
        // How much of a core the spinning thread gets depends on what else the machine is
        // doing, so that only a low bar is set for it, and the idle engine is compared to it.
        assert!(
            spinning > 0.3,
            "the processor should have kept a core busy before close(): {spinning}s of CPU in 2s"
        );
        assert!(
            idle < spinning / 3.0,
            "the worklet thread should have stopped: {idle}s of CPU in 2s after close(), \
             {spinning}s before"
        );
    }
}

/// The worklet thread can not be made to abort its script here: a debug build of the engine
/// ignores the request when `SERVO_TEST_WORKLET_IGNORES_ABORT` is in its environment. The
/// rendering then gives up on the whole worklet instead of waiting for each of its nodes in turn.
#[test]
fn pass8c2_audioworklet_unresponsive_worklet_fails_all_of_its_nodes_at_once() {
    if !cfg!(debug_assertions) {
        // The engine only has the hook in a debug build.
        return;
    }
    let harness = LiveServoHarness::start_with_engine_env(
        PAGE,
        browser_core::ResolvedTheme::Light,
        &[("SERVO_TEST_WORKLET_IGNORES_ABORT", "1")],
    );
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(1, 8 * 128, 44100);
          await addBlobModule(ctx, `
            registerProcessor("forever", class extends AudioWorkletProcessor {
              process() { while (true) {} }
            });
            registerProcessor("steady", class extends AudioWorkletProcessor {
              process(inputs, outputs) { outputs[0][0].fill(0.25); return true; }
            });
          `);
          const errors = {};
          const node = (name, key) => {
            const node = new AudioWorkletNode(ctx, name);
            errors[key] = [];
            node.onprocessorerror = (event) => errors[key].push(event.message);
            node.connect(ctx.destination);
            return node;
          };
          node("forever", "forever");
          node("steady", "steady1");
          node("steady", "steady2");
          node("steady", "steady3");

          const started = performance.now();
          const rendered = await ctx.startRendering();
          const took = performance.now() - started;
          await new Promise((resolve) => setTimeout(resolve, 200));
          return {
            took,
            errors,
            // Whatever was rendered before the worklet hung, it is silent afterwards.
            bad: mismatches(rendered.getChannelData(0).subarray(128), () => 0),
          };
        })()"#,
        true,
    );
    // The budget of one quantum and the grace period, once, for four nodes.
    let took = res["took"].as_f64().unwrap();
    assert!((5400.0..9000.0).contains(&took), "{res}");
    let errors = &res["errors"];
    assert_eq!(
        errors["forever"],
        serde_json::json!(["The AudioWorkletProcessor did not render a quantum within 5 seconds"]),
        "{res}"
    );
    for key in ["steady1", "steady2", "steady3"] {
        assert_eq!(
            errors[key],
            serde_json::json!(["The AudioWorklet does not respond"]),
            "{key}: {res}"
        );
    }
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// The names of the parameters are arbitrary strings, and they are the keys of the `parameters`
/// object of `process()` as they are.
#[test]
fn pass8c2_audioworklet_parameter_names_are_arbitrary_strings() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const ctx = new OfflineAudioContext(1, 256, 44100);
          await addBlobModule(ctx, `
            registerProcessor("named", class extends AudioWorkletProcessor {
              static get parameterDescriptors() {
                return [
                  { name: "音量", defaultValue: 0.5, automationRate: "k-rate" },
                  { name: "größe \\u{1F50A}", defaultValue: 0.25, automationRate: "k-rate" },
                  { name: "nul\\u0000inside", defaultValue: 0.125, automationRate: "k-rate" },
                ];
              }
              constructor() {
                super();
                this.keys = null;
                this.port.onmessage = () => this.port.postMessage(this.keys);
              }
              process(inputs, outputs, parameters) {
                this.keys = Object.keys(parameters);
                outputs[0][0].fill(
                  parameters["音量"][0] + parameters["größe \\u{1F50A}"][0] + parameters["nul\\u0000inside"][0]);
                return true;
              }
            });
          `);
          const node = new AudioWorkletNode(ctx, "named", { parameterData: { "音量": 1 } });
          node.connect(ctx.destination);
          const rendered = await ctx.startRendering();
          const reply = nextMessage(node.port);
          node.port.postMessage("keys");
          return {
            mapKeys: [...node.parameters.keys()],
            keys: await reply,
            expectedKeys: ["音量", "größe \u{1F50A}", "nul\u0000inside"],
            bad: mismatches(rendered.getChannelData(0), () => 1 + 0.25 + 0.125),
          };
        })()"#,
        true,
    );
    assert_eq!(res["mapKeys"], res["expectedKeys"], "{res}");
    assert_eq!(res["keys"], res["expectedKeys"], "{res}");
    assert_eq!(res["expectedKeys"][0], "音量", "{res}");
    assert_eq!(res["bad"].as_array().unwrap().len(), 0, "rendered PCM differs: {res}");
}

/// Dynamic `import()` is not available in a worklet: the promise is rejected with a
/// `TypeError`, whatever the specifier, and neither the worklet nor the engine suffers.
#[test]
fn pass8c2_audioworklet_dynamic_import_is_rejected_with_a_type_error() {
    let server = ModuleServer::start("export default 7;");
    let harness = LiveServoHarness::start(PAGE);
    let script = r#"(async () => {
          const ctx = new OfflineAudioContext(1, 256, 44100);
          const dependency = URL.createObjectURL(new Blob(["export default 5;"], { type: "text/javascript" }));
          await addBlobModule(ctx, `
            const outcomes = {};
            const attempt = (key, specifier) => {
              try {
                import(specifier).then(
                  (module) => { outcomes[key] = "resolved " + module.default; },
                  (error) => { outcomes[key] = error.name; });
              } catch (error) {
                outcomes[key] = "threw " + error.name;
              }
            };
            attempt("data", "data:text/javascript,export default 1");
            attempt("blob", ${JSON.stringify(dependency)});
            attempt("http", "http://127.0.0.1:MODULE_PORT/dependency.js");
            attempt("bare", "nope");
            registerProcessor("reporter", class extends AudioWorkletProcessor {
              constructor() {
                super();
                this.port.onmessage = () => this.port.postMessage(outcomes);
              }
              process(inputs, outputs) { outputs[0][0].fill(0.5); return true; }
            });
          `);
          const node = new AudioWorkletNode(ctx, "reporter");
          node.connect(ctx.destination);
          node.port.postMessage("report");
          const outcomes = await nextMessage(node.port);

          // A module that waits for its import: adding it settles one way or the other.
          const other = new OfflineAudioContext(1, 256, 44100);
          const awaited = await Promise.race([
            addBlobModule(other, `await import("data:text/javascript,export default 1");`)
              .then(() => "settled", () => "settled"),
            new Promise((resolve) => setTimeout(() => resolve("pending"), 5000)),
          ]);

          // Static imports still work, and so does the worklet that refused the dynamic ones.
          const third = new OfflineAudioContext(1, 256, 44100);
          await addBlobModule(third, `
            import value from "http://127.0.0.1:MODULE_PORT/dependency.js";
            registerProcessor("static", class extends AudioWorkletProcessor {
              process(inputs, outputs) { outputs[0][0].fill(value / 8); return true; }
            });
          `);
          new AudioWorkletNode(third, "static").connect(third.destination);
          const staticRender = (await third.startRendering()).getChannelData(0);
          const render = (await ctx.startRendering()).getChannelData(0);
          return {
            outcomes,
            awaited,
            static: mismatches(staticRender, () => 7 / 8),
            render: mismatches(render, () => 0.5),
          };
        })()"#
        .replace("MODULE_PORT", &server.port.to_string());
    let res = harness.eval_js(1, &script, true);
    assert_eq!(
        res["outcomes"],
        serde_json::json!({ "data": "TypeError", "blob": "TypeError", "http": "TypeError", "bare": "TypeError" }),
        "{res}"
    );
    assert_eq!(res["awaited"], "settled", "{res}");
    assert_eq!(res["static"].as_array().unwrap().len(), 0, "{res}");
    assert_eq!(res["render"].as_array().unwrap().len(), 0, "{res}");
}

/// What a worklet module could do with strings as code, reported by its processor.
const CODE_FROM_STRINGS_MODULE: &str = r#"
  const results = {};
  const attempt = (key, fn) => {
    try { results[key] = String(fn()); } catch (error) { results[key] = error.name; }
  };
  attempt("eval", () => eval("1 + 1"));
  attempt("indirectEval", () => (0, eval)("2 + 2"));
  attempt("function", () => new Function("return 3")());
  attempt("wasm", () => new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])) instanceof WebAssembly.Module);
  registerProcessor("reporter", class extends AudioWorkletProcessor {
    constructor() {
      super();
      this.port.onmessage = () => this.port.postMessage(results);
    }
    process() { return true; }
  });
"#;

/// Runs [`CODE_FROM_STRINGS_MODULE`] in a worklet of a page, and the same attempts in the
/// page itself. Also returns the violation events that the document received.
const CODE_FROM_STRINGS_SCRIPT: &str = r#"(async () => {
      const violations = [];
      document.addEventListener("securitypolicyviolation", (event) => {
        violations.push(event.effectiveDirective + " " + event.blockedURI);
      });
      const page = {};
      const attempt = (key, fn) => {
        try { page[key] = String(fn()); } catch (error) { page[key] = error.name; }
      };
      attempt("eval", () => eval("1 + 1"));
      attempt("indirectEval", () => (0, eval)("2 + 2"));
      attempt("function", () => new Function("return 3")());
      attempt("wasm", () => new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])) instanceof WebAssembly.Module);
      // Violations are reported in a task.
      await new Promise((resolve) => setTimeout(resolve, 300));
      const pageViolations = violations.length;

      const ctx = new OfflineAudioContext(1, 256, 44100);
      await addBlobModule(ctx, MODULE_SOURCE);
      const node = new AudioWorkletNode(ctx, "reporter");
      node.port.postMessage("report");
      const worklet = await nextMessage(node.port);
      // The violations of the worklet are reported by the document, in a task.
      await new Promise((resolve) => setTimeout(resolve, 300));
      return { page, worklet, pageViolations, workletViolations: violations.slice(pageViolations) };
    })()"#;

fn code_from_strings(page: &'static str) -> serde_json::Value {
    let harness = LiveServoHarness::start(page);
    let module = serde_json::to_string(CODE_FROM_STRINGS_MODULE).expect("module source");
    // The harness awaits a promise with the help of `eval()`, which the policy of these
    // pages forbids. Start the script and poll for its result instead.
    let started = harness.eval_js(
        1,
        &format!(
            "{}.then((result) => {{ window.__result = JSON.stringify(result); }}, \
             (error) => {{ window.__result = JSON.stringify({{ failed: String(error) }}); }}); 'started'",
            CODE_FROM_STRINGS_SCRIPT.replace("MODULE_SOURCE", &module)
        ),
        false,
    );
    assert_eq!(started, "started");
    for request_id in 2..200 {
        let result = harness.eval_js(request_id, "window.__result || null", false);
        if let Some(result) = result.as_str() {
            let res: serde_json::Value = serde_json::from_str(result).expect("result");
            assert!(res.get("failed").is_none(), "{res}");
            // The engine is still there and still evaluates script.
            assert_eq!(harness.eval_js(1000, "6 * 7", false).as_f64(), Some(42.0), "{res}");
            return res;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("the script did not finish");
}

/// The helpers of [`PAGE`] that these pages need, as a literal for `concat!`.
macro_rules! add_blob_module_and_next_message {
    () => {
        r#"
  async function addBlobModule(ctx, source) {
    const url = URL.createObjectURL(new Blob([source], { type: "application/javascript" }));
    try { await ctx.audioWorklet.addModule(url); } finally { URL.revokeObjectURL(url); }
  }
  function nextMessage(port) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no message on the port")), 2000);
      port.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
    });
  }
"#
    };
}

/// The worklet global enforces the Content Security Policy of the document that owns it:
/// without `'unsafe-eval'` neither `eval()` nor `new Function()` nor WebAssembly compilation
/// work in a worklet module, exactly as in the page, and the document reports the violations.
#[test]
fn pass8c2_audioworklet_enforces_the_content_security_policy_of_its_document() {
    const STRICT: &str = concat!(
        r#"<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline' blob:"></head><body><script>"#,
        add_blob_module_and_next_message!(),
        "</script></body></html>"
    );
    let res = code_from_strings(STRICT);
    let blocked = serde_json::json!({
        "eval": "EvalError", "indirectEval": "EvalError", "function": "EvalError", "wasm": "CompileError",
    });
    assert_eq!(res["page"], blocked, "{res}");
    assert_eq!(res["worklet"], blocked, "{res}");
    assert_eq!(res["pageViolations"], 4, "{res}");
    assert_eq!(
        res["workletViolations"],
        serde_json::json!(["script-src eval", "script-src eval", "script-src eval", "script-src wasm-eval"]),
        "{res}"
    );

    // With 'unsafe-eval' in the policy, and without any policy, all of it works in both.
    const UNSAFE_EVAL: &str = concat!(
        r#"<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline' 'unsafe-eval' blob:"></head><body><script>"#,
        add_blob_module_and_next_message!(),
        "</script></body></html>"
    );
    let allowed = serde_json::json!({
        "eval": "2", "indirectEval": "4", "function": "3", "wasm": "true",
    });
    for page in [UNSAFE_EVAL, PAGE] {
        let res = code_from_strings(page);
        assert_eq!(res["page"], allowed, "{res}");
        assert_eq!(res["worklet"], allowed, "{res}");
        assert_eq!(res["pageViolations"], 0, "{res}");
        assert_eq!(res["workletViolations"], serde_json::json!([]), "{res}");
    }

    // A policy that requires trusted types for script: a worklet has no policy factory, so
    // a string is never trusted there, and it is refused rather than taking the engine down.
    const TRUSTED_TYPES: &str = concat!(
        r#"<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline' 'unsafe-eval' blob:; require-trusted-types-for 'script'"></head><body><script>"#,
        add_blob_module_and_next_message!(),
        "</script></body></html>"
    );
    let res = code_from_strings(TRUSTED_TYPES);
    assert_eq!(res["worklet"]["eval"], "EvalError", "{res}");
    assert_eq!(res["worklet"]["function"], "EvalError", "{res}");
}

/// The JavaScript of the `media.webaudio_worklet` probe of `scripts/compat_audit.py`, which can
/// not be run from here because the audit needs a release build. Keep the two in sync.
#[test]
fn pass8c2_audioworklet_compat_audit_probe() {
    let harness = LiveServoHarness::start(PAGE);
    let res = harness.eval_js(
        1,
        r#"(async () => {
          const pass = (detail) => ({ status: "PASS", detail });
          const partial = (detail) => ({ status: "PARTIAL", detail });
          const fail = (detail) => ({ status: "FAIL", detail });
          return await (async () => {
        const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (typeof OAC !== "function") return fail("OfflineAudioContext missing");
        if (typeof window.AudioWorkletNode !== "function") return partial("OfflineAudioContext present, AudioWorkletNode missing");
        const ctx = new OAC(1, 512, 44100);
        if (!ctx.audioWorklet || typeof ctx.audioWorklet.addModule !== "function") return partial("AudioWorkletNode present, BaseAudioContext.audioWorklet missing");
        const source = 'registerProcessor("audit-saw", class extends AudioWorkletProcessor {' +
          ' constructor() { super(); this.port.onmessage = (e) => this.port.postMessage({ echo: e.data, sampleRate }); }' +
          ' process(inputs, outputs, parameters) {' +
          '   const out = outputs[0][0];' +
          '   for (let i = 0; i < out.length; i++) out[i] = ((currentFrame + i) % 64) / 64 * parameters.level[0];' +
          '   return true; }' +
          ' static get parameterDescriptors() { return [{ name: "level", defaultValue: 1, automationRate: "k-rate" }]; } });';
        const url = URL.createObjectURL(new Blob([source], { type: "application/javascript" }));
        try {
          await ctx.audioWorklet.addModule(url);
          const node = new AudioWorkletNode(ctx, "audit-saw", { numberOfInputs: 0, parameterData: { level: 0.5 } });
          if (!(node.parameters.get("level") instanceof AudioParam)) return fail("AudioWorkletNode.parameters has no AudioParam");
          const reply = new Promise((resolve) => {
            node.port.onmessage = (e) => resolve(e.data);
            setTimeout(() => resolve(null), 2000);
          });
          node.port.postMessage("ping");
          node.connect(ctx.destination);
          const rendered = await ctx.startRendering();
          const ch = rendered.getChannelData(0);
          let wrong = 0;
          let peak = 0;
          for (let i = 0; i < ch.length; i++) {
            // The shell's fingerprint protection perturbs getChannelData() by a few 1e-6; a wrong sample is off by at least 1/128.
            if (Math.abs(ch[i] - (i % 64) / 128) > 1e-5) wrong++;
            peak = Math.max(peak, Math.abs(ch[i]));
          }
          if (peak === 0) return fail("AudioWorkletProcessor.process() rendered silence");
          if (wrong > 0) return fail("rendered PCM differs from what process() wrote at " + wrong + " of " + ch.length + " frames");
          const message = await reply;
          if (!message || message.echo !== "ping" || message.sampleRate !== 44100) return fail("no MessagePort reply from the processor");
          return pass("process() rendered " + ch.length + " exact frames (peak=" + peak.toFixed(3) + "), port + AudioParam ok");
        } finally {
          URL.revokeObjectURL(url);
        }
          })();
        })()"#,
        true,
    );
    assert_eq!(res["status"], "PASS", "{res}");
    assert!(
        res["detail"].as_str().unwrap().contains("512 exact frames"),
        "{res}"
    );
}

/// Not a test: runs a live, silent `AudioContext` with one `AudioWorkletNode` for 20 seconds in
/// each of four conditions, for the statistics that the engine logs when the context is closed
/// (`AudioWorkletNode statistics`, with `RUST_LOG=servo_media_audio=debug`). Run it with
/// `--ignored --nocapture measure_live`.
///
/// Nothing is connected to the destination and every sample that is written is zero.
#[test]
#[ignore = "a measurement which takes 90 seconds, not a test"]
fn pass8c2_audioworklet_measure_live_round_trip() {
    const MODULE: &str = r#"
        // A 128-tap FIR over two channels of the input plus noise. The result is scaled
        // to zero when it is written, so that the node is silent.
        class Fir extends AudioWorkletProcessor {
          constructor(options) {
            super();
            this.allocate = options.processorOptions.allocate;
            this.taps = new Float32Array(128);
            for (let i = 0; i < 128; i++) this.taps[i] = Math.sin(i / 7) / 128;
            this.history = [new Float32Array(256), new Float32Array(256)];
            this.seed = 1;
          }
          process(inputs, outputs) {
            let junk;
            if (this.allocate) {
              junk = [];
              for (let i = 0; i < 200; i++) junk.push({ i, values: [i, i + 1, i + 2] });
              junk.push(new Float32Array(128), new Float32Array(128));
            }
            const input = inputs[0];
            const output = outputs[0];
            for (let c = 0; c < output.length; c++) {
              const history = this.history[c];
              history.copyWithin(0, 128);
              const source = input[c];
              for (let i = 0; i < 128; i++) {
                this.seed = (this.seed * 1103515245 + 12345) & 0x7fffffff;
                history[128 + i] = (source ? source[i] : 0) + this.seed / 0x7fffffff - 0.5;
              }
              const channel = output[c];
              for (let i = 0; i < 128; i++) {
                let sum = 0;
                for (let t = 0; t < 128; t++) sum += this.taps[t] * history[128 + i - t];
                channel[i] = sum * 0;
              }
            }
            return true;
          }
        }
        registerProcessor("fir", Fir);
        registerProcessor("trivial", class extends AudioWorkletProcessor {
          process() { return true; }
        });
    "#;
    // (label, processor, allocate in the processor, keep the main thread busy)
    let conditions = [
        ("a: trivial processor", "trivial", false, false),
        ("b: FIR", "fir", false, false),
        ("c: FIR, busy main thread", "fir", false, true),
        ("d: FIR, allocating processor", "fir", true, false),
    ];
    for (label, processor, allocate, busy) in conditions {
        let harness = LiveServoHarness::start_with_engine_env(
            PAGE,
            browser_core::ResolvedTheme::Light,
            &[("RUST_LOG", "warn,servo_media_audio=debug")],
        );
        let start = r#"(async () => {
              const ctx = new AudioContext();
              window.measured = ctx;
              await addBlobModule(ctx, MODULE);
              const node = new AudioWorkletNode(ctx, "PROCESSOR", {
                channelCount: 2,
                channelCountMode: "explicit",
                outputChannelCount: [2],
                processorOptions: { allocate: ALLOCATE },
              });
              // An input which is actively processing, and silent.
              const source = new ConstantSourceNode(ctx, { offset: 0 });
              source.connect(node);
              source.start();
              window.measuredNodes = [node, source];
              if (BUSY) {
                // Layout, DOM churn and garbage on the main thread, 30ms out of every 35ms.
                const box = document.body.appendChild(document.createElement("div"));
                window.busyRounds = 0;
                const work = () => {
                  const end = performance.now() + 30;
                  while (performance.now() < end) {
                    const garbage = [];
                    for (let i = 0; i < 200; i++) {
                      const child = document.createElement("p");
                      child.textContent = "row " + i;
                      box.appendChild(child);
                      garbage.push({ child, text: "x".repeat(64) + i });
                    }
                    box.getBoundingClientRect();
                    box.textContent = "";
                  }
                  window.busyRounds++;
                  setTimeout(work, 5);
                };
                work();
              }
              window.measuredFrom = [performance.now(), ctx.currentTime];
              return { sampleRate: ctx.sampleRate, state: ctx.state };
            })()"#
            .replace("MODULE", &format!("{MODULE:?}"))
            .replace("PROCESSOR", processor)
            .replace("ALLOCATE", &allocate.to_string())
            .replace("BUSY", &busy.to_string());
        let started = harness.eval_js(1, &start, true);
        thread::sleep(Duration::from_secs(20));
        let stopped = harness.eval_js(
            2,
            r#"(async () => {
              const ctx = window.measured;
              const wall = (performance.now() - window.measuredFrom[0]) / 1000;
              const audio = ctx.currentTime - window.measuredFrom[1];
              await ctx.close();
              return { wall, audio, busyRounds: window.busyRounds };
            })()"#,
            true,
        );
        eprintln!("MEASURED {label}: {started} {stopped}");
        // The statistics are logged by the rendering thread as it exits.
        thread::sleep(Duration::from_millis(500));
    }
}
