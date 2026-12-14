//! Pass 8C-2A behavioral integration tests for the Web Audio `AudioWorklet`:
//! `BaseAudioContext.audioWorklet.addModule()` (`blob:`, `data:` and `http:` modules),
//! `AudioWorkletGlobalScope.registerProcessor()`, `AudioWorkletProcessor`, `AudioWorkletNode`,
//! `AudioParamMap` and the `MessagePort` pair between a node and its processor.
//!
//! Every rendering assertion compares the PCM samples that `OfflineAudioContext.startRendering()`
//! resolves with against the samples the processor wrote for each 128-frame render quantum.

mod common;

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
          };
          const modules = {
            syntaxError: await rejection(ctx.audioWorklet.addModule(
              "data:application/javascript,this is not javascript")),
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

    let modules = &res["modules"];
    assert_eq!(modules["syntaxError"], "AbortError", "{res}");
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
                outputs[0][0].fill(0.01);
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
          const counter = new AudioWorkletNode(ctx, "counter");
          counter.connect(ctx.destination);
          const counted = new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("the processor was not called 20 times")), 8000);
            counter.port.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
          });
          // The context starts on its own. The embedder turns resume() into suspend()
          // while the tab is muted, which it is in every test, so it is not called here.
          const live = await counted;
          live.state = ctx.state;
          live.contextSampleRate = ctx.sampleRate;
          counter.disconnect();

          // Now a processor which blocks for a quarter of a second per quantum.
          const slow = new AudioWorkletNode(ctx, "slow");
          let slowCalls = 0;
          slow.port.onmessage = (event) => { slowCalls = event.data; };
          slow.connect(ctx.destination);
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
            if (Math.abs(ch[i] - (i % 64) / 128) > 1e-6) wrong++;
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
