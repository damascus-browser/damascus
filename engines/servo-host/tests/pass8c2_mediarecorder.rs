//! Pass 8C-2A behavioral integration tests for W3C MediaStream Recording (`MediaRecorder`,
//! `BlobEvent`) and the canvas capture it records (`HTMLCanvasElement.captureStream()`).
//!
//! Every recording produced by the engine is handed back to the test process and demuxed and
//! decoded with an independent GStreamer pipeline, so the tests prove that the output is a real
//! container holding real encoded media that carries what the page drew or synthesized, not just
//! a `Blob` with plausible magic bytes.
#![cfg(feature = "media-gstreamer")]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::LiveServoHarness;
use gstreamer::prelude::*;

const PAGE: &str = r#"<!doctype html><html><body></body></html>"#;

/// Helpers shared by the page scripts below.
const JS_HELPERS: &str = r#"
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const once = (target, type) =>
  new Promise((resolve) => target.addEventListener(type, resolve, { once: true }));

// A canvas repainted on every animation frame: the left and right halves are filled with
// `painter.left` / `painter.right`, which the test changes while recording.
function paintedCanvas(width, height, left, right) {
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  document.body.appendChild(canvas);
  const ctx = canvas.getContext("2d");
  const painter = { canvas, left, right, frames: 0, running: true };
  const paint = () => {
    if (!painter.running) return;
    ctx.fillStyle = painter.left;
    ctx.fillRect(0, 0, width / 2, height);
    ctx.fillStyle = painter.right;
    ctx.fillRect(width / 2, 0, width / 2, height);
    painter.frames++;
    requestAnimationFrame(paint);
  };
  paint();
  return painter;
}

async function waitForFrames(painter, count) {
  const target = painter.frames + count;
  while (painter.frames < target) await sleep(10);
}

async function blobBytes(blob) {
  return new Uint8Array(await blob.arrayBuffer());
}

function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x4000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x4000));
  }
  return btoa(binary);
}

function magic(bytes) {
  return Array.from(bytes.subarray(0, 4), (b) => b.toString(16).padStart(2, "0")).join(" ");
}

function errorName(fn) {
  try { fn(); return "no error"; } catch (e) { return e.name; }
}

// Record `recorder` until `body` resolves, then stop it. Resolves with the event log, the
// chunks and the concatenated recording.
async function record(recorder, body, timeslice) {
  const log = [];
  const chunks = [];
  const timecodes = [];
  for (const type of ["start", "pause", "resume", "stop", "error"]) {
    recorder.addEventListener(type, () => log.push(type));
  }
  recorder.addEventListener("dataavailable", (event) => {
    log.push("dataavailable");
    chunks.push(event.data);
    timecodes.push(event.timecode);
  });
  const started = once(recorder, "start");
  const stopped = once(recorder, "stop");
  if (timeslice === undefined) recorder.start(); else recorder.start(timeslice);
  await started;
  // The mimeType attribute names the container and codecs while recording.
  const mimeType = recorder.mimeType;
  await body();
  recorder.stop();
  await stopped;
  const blob = new Blob(chunks, { type: mimeType });
  const bytes = await blobBytes(blob);
  return { log, chunks, timecodes, blob, bytes, mimeType };
}
"#;

fn script(body: &str) -> String {
    format!("(async () => {{ {JS_HELPERS}\n{body} }})()")
}

fn base64_decode(input: &str) -> Vec<u8> {
    fn value(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 character {c}"),
        }
    }
    let input = input.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for chunk in input.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= value(*c) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

fn recording_bytes(result: &serde_json::Value) -> Vec<u8> {
    base64_decode(result["base64"].as_str().expect("base64 recording"))
}

const EBML_MAGIC: [u8; 4] = [0x1A, 0x45, 0xDF, 0xA3];

#[derive(Clone, Debug)]
struct DecodedFrame {
    pts_ms: u64,
    width: usize,
    height: usize,
    /// Average colour of the left and right halves of the frame (excluding the seam).
    left: [u8; 3],
    right: [u8; 3],
}

fn average_colour(rgb: &[u8], stride: usize, x0: usize, x1: usize, height: usize) -> [u8; 3] {
    let mut sum = [0u64; 3];
    let mut count = 0u64;
    for y in 0..height {
        for x in x0..x1 {
            let offset = y * stride + x * 3;
            for c in 0..3 {
                sum[c] += u64::from(rgb[offset + c]);
            }
            count += 1;
        }
    }
    [
        (sum[0] / count) as u8,
        (sum[1] / count) as u8,
        (sum[2] / count) as u8,
    ]
}

/// Run `pipeline` (a gst-launch description reading `bytes` from a file and ending in a
/// `fakesink name=out`) to completion, calling `on_buffer` for each decoded buffer.
fn run_decode_pipeline(
    bytes: &[u8],
    description: &str,
    on_buffer: impl Fn(&gstreamer::Caps, &gstreamer::BufferRef) + Send + Sync + 'static,
) {
    gstreamer::init().unwrap();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    file.flush().unwrap();

    let description = format!(
        "filesrc location=\"{}\" ! {description} ! fakesink name=out sync=false",
        file.path().display()
    );
    let pipeline = gstreamer::parse::launch(&description)
        .unwrap()
        .downcast::<gstreamer::Pipeline>()
        .unwrap();
    let sink_pad = pipeline.by_name("out").unwrap().static_pad("sink").unwrap();
    sink_pad.add_probe(gstreamer::PadProbeType::BUFFER, move |pad, info| {
        if let Some(gstreamer::PadProbeData::Buffer(ref buffer)) = info.data {
            on_buffer(&pad.current_caps().expect("negotiated caps"), buffer);
        }
        gstreamer::PadProbeReturn::Ok
    });

    pipeline.set_state(gstreamer::State::Playing).unwrap();
    let bus = pipeline.bus().unwrap();
    let message = bus
        .timed_pop_filtered(
            gstreamer::ClockTime::from_seconds(30),
            &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
        )
        .expect("decoding the recording timed out");
    if let gstreamer::MessageView::Error(error) = message.view() {
        panic!(
            "the recording does not decode: {} ({:?})",
            error.error(),
            error.debug()
        );
    }
    pipeline.set_state(gstreamer::State::Null).unwrap();
}

/// Demux a WebM recording and decode its VP8 video track.
fn decode_webm_video(bytes: &[u8], decoder: &str) -> Vec<DecodedFrame> {
    let frames = Arc::new(Mutex::new(Vec::new()));
    let sink = frames.clone();
    run_decode_pipeline(
        bytes,
        &format!("matroskademux ! {decoder} ! videoconvert ! video/x-raw,format=RGB"),
        move |caps, buffer| {
            let structure = caps.structure(0).unwrap();
            let width = structure.get::<i32>("width").unwrap() as usize;
            let height = structure.get::<i32>("height").unwrap() as usize;
            let stride = (width * 3).next_multiple_of(4);
            let map = buffer.map_readable().unwrap();
            let rgb = map.as_slice();
            let margin = width / 8;
            sink.lock().unwrap().push(DecodedFrame {
                pts_ms: buffer.pts().map_or(0, |pts| pts.mseconds()),
                width,
                height,
                left: average_colour(rgb, stride, margin, width / 2 - margin, height),
                right: average_colour(rgb, stride, width / 2 + margin, width - margin, height),
            });
        },
    );
    let frames = frames.lock().unwrap();
    frames.clone()
}

#[derive(Clone, Copy, Debug, Default)]
struct DecodedAudio {
    samples: usize,
    peak: i16,
    zero_crossings: usize,
    rate: i32,
}

/// Demux a recording and decode its audio track to mono 16-bit PCM.
fn decode_audio(bytes: &[u8], demux_and_decode: &str) -> DecodedAudio {
    let audio = Arc::new(Mutex::new((DecodedAudio::default(), 0i16)));
    let sink = audio.clone();
    run_decode_pipeline(
        bytes,
        &format!(
            "{demux_and_decode} ! audioconvert ! audio/x-raw,format=S16LE,channels=1,layout=interleaved"
        ),
        move |caps, buffer| {
            let map = buffer.map_readable().unwrap();
            let mut guard = sink.lock().unwrap();
            let (ref mut audio, ref mut previous) = *guard;
            audio.rate = caps.structure(0).unwrap().get::<i32>("rate").unwrap();
            for sample in map.as_slice().as_chunks::<2>().0 {
                let sample = i16::from_le_bytes(*sample);
                audio.samples += 1;
                audio.peak = audio.peak.max(sample.saturating_abs());
                if (*previous < 0) != (sample < 0) {
                    audio.zero_crossings += 1;
                }
                *previous = sample;
            }
        },
    );
    let audio = audio.lock().unwrap();
    audio.0
}

fn assert_colour(actual: [u8; 3], expected: [u8; 3], what: &str) {
    for c in 0..3 {
        assert!(
            (i32::from(actual[c]) - i32::from(expected[c])).abs() <= 48,
            "{what}: decoded colour {actual:?} is not close to the painted colour {expected:?}"
        );
    }
}

const RED: [u8; 3] = [255, 0, 0];
const GREEN: [u8; 3] = [0, 255, 0];
const BLUE: [u8; 3] = [0, 0, 255];
const YELLOW: [u8; 3] = [255, 255, 0];

/// The B4 acceptance test: record a live `<canvas>.captureStream(30)` being painted with
/// coloured frames, `start()` → `stop()`, and get a non-empty WebM `Blob`. The recording is
/// then decoded to prove that it carries the frames the page painted, including a colour change
/// made while recording.
#[test]
fn pass8c2_mediarecorder_records_live_canvas_capture_stream_to_webm() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ff0000", "#0000ff");
            const stream = painter.canvas.captureStream(30);
            const tracks = stream.getVideoTracks();
            const recorder = new MediaRecorder(stream, { mimeType: "video/webm" });
            const mimeTypeBeforeStart = recorder.mimeType;
            const stateBeforeStart = recorder.state;
            let stateWhileRecording;
            const recording = await record(recorder, async () => {
              stateWhileRecording = recorder.state;
              await waitForFrames(painter, 12);
              await sleep(250);
              // Change what is painted while the recording is running.
              painter.left = "#00ff00";
              painter.right = "#ffff00";
              await waitForFrames(painter, 12);
              await sleep(250);
            });
            painter.running = false;
            return {
              trackCount: tracks.length,
              trackKind: tracks[0].kind,
              sameStream: recorder.stream === stream,
              mimeTypeBeforeStart,
              mimeType: recording.mimeType,
              mimeTypeAfterStop: recorder.mimeType,
              stateBeforeStart,
              stateWhileRecording,
              stateAfterStop: recorder.state,
              log: recording.log,
              chunkCount: recording.chunks.length,
              chunkIsBlob: recording.chunks.every((chunk) => chunk instanceof Blob),
              chunkType: recording.chunks[0].type,
              blobSize: recording.blob.size,
              magic: magic(recording.bytes),
              base64: toBase64(recording.bytes),
            };
            "##,
        ),
        true,
    );
    let summary = {
        let mut summary = result.clone();
        summary["base64"] = serde_json::Value::Null;
        summary
    };

    assert_eq!(result["trackCount"], 1, "{summary}");
    assert_eq!(result["trackKind"], "video", "{summary}");
    assert_eq!(result["sameStream"], true, "{summary}");
    assert_eq!(result["mimeTypeBeforeStart"], "video/webm", "{summary}");
    assert_eq!(result["mimeType"], "video/webm;codecs=vp8", "{summary}");
    // Inactivating the recorder resets mimeType to the type it was constructed with.
    assert_eq!(result["mimeTypeAfterStop"], "video/webm", "{summary}");
    assert_eq!(result["stateBeforeStart"], "inactive", "{summary}");
    assert_eq!(result["stateWhileRecording"], "recording", "{summary}");
    assert_eq!(result["stateAfterStop"], "inactive", "{summary}");
    // Without a timeslice all the data arrives in one dataavailable, fired before stop.
    assert_eq!(
        result["log"],
        serde_json::json!(["start", "dataavailable", "stop"]),
        "{summary}"
    );
    assert_eq!(result["chunkCount"], 1, "{summary}");
    assert_eq!(result["chunkIsBlob"], true, "{summary}");
    assert_eq!(result["chunkType"], "video/webm;codecs=vp8", "{summary}");
    assert!(result["blobSize"].as_u64().unwrap() > 0, "{summary}");
    assert_eq!(result["magic"], "1a 45 df a3", "{summary}");

    let bytes = recording_bytes(&result);
    assert_eq!(bytes.len() as u64, result["blobSize"].as_u64().unwrap());
    assert_eq!(bytes[..4], EBML_MAGIC);
    // The EBML DocType of the header must be "webm".
    assert!(
        bytes[..64].windows(4).any(|window| window == b"webm"),
        "missing webm DocType in {:02x?}",
        &bytes[..64]
    );

    let frames = decode_webm_video(&bytes, "vp8dec");
    assert!(
        frames.len() >= 6,
        "expected the recording to hold the painted frames, decoded {} frames",
        frames.len()
    );
    let first = frames.first().unwrap();
    let last = frames.last().unwrap();
    assert_eq!((first.width, first.height), (160, 120));
    assert_colour(first.left, RED, "left half of the first frame");
    assert_colour(first.right, BLUE, "right half of the first frame");
    assert_colour(last.left, GREEN, "left half of the last frame");
    assert_colour(last.right, YELLOW, "right half of the last frame");
    // Frames are timestamped on the recording timeline: about a second was recorded.
    assert!(first.pts_ms < 500, "first frame at {} ms", first.pts_ms);
    assert!(
        last.pts_ms >= 400 && last.pts_ms < 15_000,
        "last frame at {} ms",
        last.pts_ms
    );
    assert!(
        frames
            .windows(2)
            .all(|pair| pair[0].pts_ms <= pair[1].pts_ms),
        "frame timestamps must be monotonic"
    );
}

#[test]
fn pass8c2_mediarecorder_is_type_supported_probes_muxers_and_encoders() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const supported = [
              "",
              "video/webm",
              "video/webm;codecs=vp8",
              "video/webm; codecs=\"vp8\"",
              "video/webm;codecs=vp9",
              "video/webm;codecs=vp09.00.10.08",
              "video/webm; codecs=\"vp8, opus\"",
              "video/webm;codecs=opus",
              "VIDEO/WEBM; CODECS=VP8",
              "video/x-matroska;codecs=vp8",
              "audio/webm",
              "audio/webm;codecs=opus",
              "audio/webm;codecs=vorbis",
              "audio/ogg",
              "audio/ogg; codecs=opus",
            ];
            const unsupported = [
              "video/mp4",
              "video/mp4; codecs=\"avc1.42E01E\"",
              "video/webm;codecs=h264",
              "video/webm;codecs=not-a-codec",
              "video/webm;codecs=vp8,vp9",
              "audio/webm;codecs=vp8",
              "audio/ogg;codecs=vp8",
              "video/ogg",
              "audio/mpeg",
              "text/plain",
              "webm",
              "not a mime type",
            ];
            const canvas = document.createElement("canvas");
            const stream = canvas.captureStream();
            return {
              isFunction: typeof MediaRecorder.isTypeSupported,
              wronglyUnsupported: supported.filter((type) => !MediaRecorder.isTypeSupported(type)),
              wronglySupported: unsupported.filter((type) => MediaRecorder.isTypeSupported(type)),
              constructorErrors: unsupported.map((mimeType) =>
                errorName(() => new MediaRecorder(stream, { mimeType }))),
              constructorOk: supported.map((mimeType) =>
                errorName(() => new MediaRecorder(stream, { mimeType }))),
              noStream: errorName(() => new MediaRecorder()),
              notAStream: errorName(() => new MediaRecorder({})),
            };
            "##,
        ),
        true,
    );
    assert_eq!(result["isFunction"], "function", "{result}");
    assert_eq!(
        result["wronglyUnsupported"],
        serde_json::json!([]),
        "{result}"
    );
    assert_eq!(
        result["wronglySupported"],
        serde_json::json!([]),
        "{result}"
    );
    for error in result["constructorErrors"].as_array().unwrap() {
        assert_eq!(error, "NotSupportedError", "{result}");
    }
    for error in result["constructorOk"].as_array().unwrap() {
        assert_eq!(error, "no error", "{result}");
    }
    assert_eq!(result["noStream"], "TypeError", "{result}");
    assert_eq!(result["notAStream"], "TypeError", "{result}");
}

#[test]
fn pass8c2_mediarecorder_state_machine_attributes_and_invalid_state_errors() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(64, 48, "#ff0000", "#0000ff");
            const stream = painter.canvas.captureStream();
            const recorder = new MediaRecorder(stream, {
              mimeType: "video/webm;codecs=vp8",
              videoBitsPerSecond: 600000,
              audioBitsPerSecond: 48000,
            });
            const events = [];
            for (const type of ["start", "pause", "resume", "stop", "dataavailable", "error"]) {
              recorder.addEventListener(type, () => events.push(type));
            }

            const out = {
              interfaces: [typeof MediaRecorder, typeof BlobEvent],
              isEventTarget: recorder instanceof EventTarget,
              videoBitsPerSecond: recorder.videoBitsPerSecond,
              audioBitsPerSecond: recorder.audioBitsPerSecond,
              audioBitrateMode: recorder.audioBitrateMode,
              handlersDefaultNull: ["onstart", "onstop", "ondataavailable", "onpause", "onresume", "onerror"]
                .every((name) => name in recorder && recorder[name] === null),
            };
            const defaults = new MediaRecorder(stream);
            out.defaultMimeType = defaults.mimeType;
            out.defaultBitrates = [defaults.videoBitsPerSecond > 0, defaults.audioBitsPerSecond > 0];
            const constrained = new MediaRecorder(stream, { bitsPerSecond: 1000000 });
            out.constrainedSum = constrained.videoBitsPerSecond + constrained.audioBitsPerSecond;

            // A stream without tracks is inactive and cannot be recorded.
            const empty = new MediaRecorder(new MediaStream());
            out.startInactiveStream = errorName(() => empty.start());
            out.stateAfterFailedStart = empty.state;
            // The two key frame interval options are mutually exclusive.
            const bothIntervals = new MediaRecorder(stream, {
              videoKeyFrameIntervalDuration: 1000,
              videoKeyFrameIntervalCount: 10,
            });
            out.startBothIntervals = errorName(() => bothIntervals.start());

            // Inactive: pause, resume and requestData throw; stop is a no-op.
            out.inactive = {
              state: recorder.state,
              pause: errorName(() => recorder.pause()),
              resume: errorName(() => recorder.resume()),
              requestData: errorName(() => recorder.requestData()),
              stop: errorName(() => recorder.stop()),
            };
            await sleep(100);
            out.eventsAfterInactiveStop = events.slice();

            // Recording.
            const started = once(recorder, "start");
            recorder.start();
            out.stateAfterStart = recorder.state;
            out.startWhileRecording = errorName(() => recorder.start());
            await started;

            // Paused.
            out.mimeTypeWhileRecording = recorder.mimeType;
            const paused = once(recorder, "pause");
            recorder.pause();
            recorder.pause();
            out.stateAfterPause = recorder.state;
            out.startWhilePaused = errorName(() => recorder.start());
            out.requestDataWhilePaused = errorName(() => recorder.requestData());
            await paused;
            await once(recorder, "dataavailable");

            const resumed = once(recorder, "resume");
            recorder.resume();
            recorder.resume();
            out.stateAfterResume = recorder.state;
            await resumed;

            // Stop directly from the paused state.
            recorder.pause();
            await once(recorder, "pause");
            const stopped = once(recorder, "stop");
            recorder.stop();
            out.stateAfterStop = recorder.state;
            out.pauseAfterStop = errorName(() => recorder.pause());
            await stopped;
            out.events = events.slice();

            // A recorder can be started again once it is inactive.
            const again = await record(recorder, async () => { await waitForFrames(painter, 4); });
            out.restartLog = again.log;
            out.restartMagic = magic(again.bytes);

            // stop() immediately followed by start(): the first recording still
            // delivers its data and stop before the second one starts.
            const backToBack = [];
            const record2 = new MediaRecorder(stream, { mimeType: "video/webm" });
            for (const type of ["start", "stop", "dataavailable", "error"]) {
              record2.addEventListener(type, () => backToBack.push(type));
            }
            record2.start();
            await once(record2, "start");
            await waitForFrames(painter, 4);
            record2.stop();
            record2.start();
            out.stateAfterBackToBack = record2.state;
            await once(record2, "start");
            await waitForFrames(painter, 4);
            const stopped2 = once(record2, "stop");
            record2.stop();
            await stopped2;
            out.backToBack = backToBack;
            painter.running = false;

            // BlobEvent is constructible by content.
            const blob = new Blob(["abc"]);
            const blobEvent = new BlobEvent("dataavailable", { data: blob, timecode: 12.5 });
            out.blobEvent = {
              isEvent: blobEvent instanceof Event,
              type: blobEvent.type,
              sameData: blobEvent.data === blob,
              timecode: blobEvent.timecode,
              missingData: errorName(() => new BlobEvent("dataavailable", {})),
            };
            return out;
            "##,
        ),
        true,
    );
    assert_eq!(
        result["interfaces"],
        serde_json::json!(["function", "function"]),
        "{result}"
    );
    assert_eq!(result["isEventTarget"], true, "{result}");
    assert_eq!(result["videoBitsPerSecond"], 600000, "{result}");
    assert_eq!(result["audioBitsPerSecond"], 48000, "{result}");
    assert_eq!(result["audioBitrateMode"], "variable", "{result}");
    assert_eq!(result["handlersDefaultNull"], true, "{result}");
    assert_eq!(result["defaultMimeType"], "", "{result}");
    assert_eq!(
        result["defaultBitrates"],
        serde_json::json!([true, true]),
        "{result}"
    );
    assert_eq!(result["constrainedSum"], 1000000, "{result}");

    assert_eq!(
        result["startInactiveStream"], "NotSupportedError",
        "{result}"
    );
    assert_eq!(result["stateAfterFailedStart"], "inactive", "{result}");
    assert_eq!(
        result["startBothIntervals"], "NotSupportedError",
        "{result}"
    );
    assert_eq!(
        result["mimeTypeWhileRecording"], "video/webm;codecs=vp8",
        "{result}"
    );

    let inactive = &result["inactive"];
    assert_eq!(inactive["state"], "inactive", "{result}");
    assert_eq!(inactive["pause"], "InvalidStateError", "{result}");
    assert_eq!(inactive["resume"], "InvalidStateError", "{result}");
    assert_eq!(inactive["requestData"], "InvalidStateError", "{result}");
    assert_eq!(inactive["stop"], "no error", "{result}");
    assert_eq!(
        result["eventsAfterInactiveStop"],
        serde_json::json!([]),
        "{result}"
    );

    assert_eq!(result["stateAfterStart"], "recording", "{result}");
    assert_eq!(
        result["startWhileRecording"], "InvalidStateError",
        "{result}"
    );
    assert_eq!(result["stateAfterPause"], "paused", "{result}");
    assert_eq!(result["startWhilePaused"], "InvalidStateError", "{result}");
    assert_eq!(result["requestDataWhilePaused"], "no error", "{result}");
    assert_eq!(result["stateAfterResume"], "recording", "{result}");
    assert_eq!(result["stateAfterStop"], "inactive", "{result}");
    assert_eq!(result["pauseAfterStop"], "InvalidStateError", "{result}");
    // Repeated pause() and resume() calls are ignored: one event each.
    assert_eq!(
        result["events"],
        serde_json::json!([
            "start",
            "pause",
            "dataavailable",
            "resume",
            "pause",
            "dataavailable",
            "stop"
        ]),
        "{result}"
    );
    assert_eq!(
        result["restartLog"],
        serde_json::json!(["start", "dataavailable", "stop"]),
        "{result}"
    );
    assert_eq!(result["restartMagic"], "1a 45 df a3", "{result}");

    assert_eq!(result["stateAfterBackToBack"], "recording", "{result}");
    assert_eq!(
        result["backToBack"],
        serde_json::json!([
            "start",
            "dataavailable",
            "stop",
            "start",
            "dataavailable",
            "stop"
        ]),
        "{result}"
    );

    let blob_event = &result["blobEvent"];
    assert_eq!(blob_event["isEvent"], true, "{result}");
    assert_eq!(blob_event["type"], "dataavailable", "{result}");
    assert_eq!(blob_event["sameData"], true, "{result}");
    assert_eq!(blob_event["timecode"], 12.5, "{result}");
    assert_eq!(blob_event["missingData"], "TypeError", "{result}");
}

/// While paused nothing is recorded: frames painted during the pause are absent from the
/// recording and the paused time is not part of its timeline.
#[test]
fn pass8c2_mediarecorder_pause_and_resume_events_and_gap_free_timeline() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ff0000", "#ff0000");
            const recorder = new MediaRecorder(painter.canvas.captureStream(30), {
              mimeType: "video/webm;codecs=vp8",
            });
            const t0 = performance.now();
            let pausedFor = 0;
            const recording = await record(recorder, async () => {
              await waitForFrames(painter, 10);
              await sleep(300);
              const paused = once(recorder, "pause");
              recorder.pause();
              await paused;
              const pauseStart = performance.now();
              // Painted only while paused: must never show up in the recording.
              painter.left = painter.right = "#0000ff";
              await waitForFrames(painter, 10);
              await sleep(1500);
              painter.left = painter.right = "#00ff00";
              await waitForFrames(painter, 3);
              const resumed = once(recorder, "resume");
              recorder.resume();
              await resumed;
              pausedFor = performance.now() - pauseStart;
              await waitForFrames(painter, 10);
              await sleep(300);
            });
            painter.running = false;
            return {
              log: recording.log,
              elapsed: performance.now() - t0,
              pausedFor,
              magic: magic(recording.bytes),
              base64: toBase64(recording.bytes),
            };
            "##,
        ),
        true,
    );
    assert_eq!(
        result["log"],
        serde_json::json!(["start", "pause", "resume", "dataavailable", "stop"]),
        "{}",
        result["log"]
    );
    assert_eq!(result["magic"], "1a 45 df a3");

    let frames = decode_webm_video(&recording_bytes(&result), "vp8dec");
    assert!(frames.len() >= 6, "decoded {} frames", frames.len());
    assert_colour(frames.first().unwrap().left, RED, "first frame");
    assert_colour(frames.last().unwrap().left, GREEN, "last frame");
    let is_blue =
        |frame: &DecodedFrame| frame.left[2] > 160 && frame.left[0] < 96 && frame.left[1] < 96;
    assert!(
        !frames.iter().any(is_blue),
        "frames painted while paused were recorded"
    );

    let elapsed = result["elapsed"].as_f64().unwrap();
    let paused_for = result["pausedFor"].as_f64().unwrap();
    let duration = frames.last().unwrap().pts_ms as f64;
    assert!(paused_for >= 1500.0, "paused for {paused_for} ms");
    assert!(
        duration <= elapsed - paused_for + 250.0,
        "the recording lasts {duration} ms but only {} ms were spent recording",
        elapsed - paused_for
    );
    // No gap is left where the pause was.
    let largest_gap = frames
        .windows(2)
        .map(|pair| pair[1].pts_ms - pair[0].pts_ms)
        .max()
        .unwrap();
    assert!(
        (largest_gap as f64) < paused_for - 250.0,
        "a {largest_gap} ms gap was recorded for a {paused_for} ms pause"
    );
}

#[test]
fn pass8c2_mediarecorder_timeslice_emits_periodic_chunks_forming_a_valid_file() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ff0000", "#0000ff");
            const recorder = new MediaRecorder(painter.canvas.captureStream(30), {
              mimeType: "video/webm",
            });
            let chunksWhileRecording = 0;
            let stateAtChunk = [];
            recorder.addEventListener("dataavailable", () => stateAtChunk.push(recorder.state));
            const recording = await record(recorder, async () => {
              await waitForFrames(painter, 10);
              await sleep(700);
              painter.left = "#00ff00";
              await waitForFrames(painter, 10);
              await sleep(300);
              chunksWhileRecording = stateAtChunk.length;
            }, 100);
            painter.running = false;
            const first = await blobBytes(recording.chunks[0]);
            return {
              log: recording.log,
              chunkSizes: recording.chunks.map((chunk) => chunk.size),
              chunkTypes: recording.chunks.map((chunk) => chunk.type),
              timecodes: recording.timecodes,
              chunksWhileRecording,
              stateAtChunk,
              firstMagic: magic(first),
              base64: toBase64(recording.bytes),
            };
            "##,
        ),
        true,
    );
    let log: Vec<&str> = result["log"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    assert_eq!(log.first(), Some(&"start"), "{log:?}");
    assert_eq!(log[log.len() - 2..], ["dataavailable", "stop"], "{log:?}");
    assert!(
        log[1..log.len() - 1]
            .iter()
            .all(|entry| *entry == "dataavailable"),
        "{log:?}"
    );

    let sizes: Vec<u64> = result["chunkSizes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|size| size.as_u64().unwrap())
        .collect();
    let chunks_while_recording = result["chunksWhileRecording"].as_u64().unwrap();
    assert!(
        chunks_while_recording >= 3,
        "a 100 ms timeslice must deliver chunks while recording, got {chunks_while_recording}: {sizes:?}"
    );
    assert!(
        sizes[..chunks_while_recording as usize]
            .iter()
            .all(|size| *size > 0),
        "timeslice chunks must not be empty: {sizes:?}"
    );
    for state in &result["stateAtChunk"].as_array().unwrap()[..chunks_while_recording as usize] {
        assert_eq!(state, "recording");
    }
    for ty in result["chunkTypes"].as_array().unwrap() {
        assert_eq!(ty, "video/webm;codecs=vp8");
    }
    // Only the first chunk carries the container header.
    assert_eq!(result["firstMagic"], "1a 45 df a3");

    let timecodes: Vec<f64> = result["timecodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|timecode| timecode.as_f64().unwrap())
        .collect();
    assert_eq!(timecodes[0], 0.0, "{timecodes:?}");
    assert!(
        timecodes.windows(2).all(|pair| pair[0] <= pair[1]),
        "timecodes must not go backwards: {timecodes:?}"
    );
    assert!(
        timecodes[chunks_while_recording as usize - 1] >= 150.0,
        "later chunks must have later timecodes: {timecodes:?}"
    );

    // The concatenated chunks form one valid WebM file with the whole recording.
    let bytes = recording_bytes(&result);
    assert_eq!(bytes.len() as u64, sizes.iter().sum::<u64>());
    assert_eq!(bytes[..4], EBML_MAGIC);
    assert_eq!(
        bytes
            .windows(4)
            .filter(|window| *window == EBML_MAGIC)
            .count(),
        1,
        "the header must appear once in the concatenated recording"
    );
    let frames = decode_webm_video(&bytes, "vp8dec");
    assert!(frames.len() >= 10, "decoded {} frames", frames.len());
    assert_colour(
        frames.first().unwrap().left,
        RED,
        "left half of the first frame",
    );
    assert_colour(
        frames.last().unwrap().left,
        GREEN,
        "left half of the last frame",
    );
    assert_colour(
        frames.last().unwrap().right,
        BLUE,
        "right half of the last frame",
    );
}

#[test]
fn pass8c2_mediarecorder_request_data_flushes_gathered_data() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ffff00", "#00ff00");
            const recorder = new MediaRecorder(painter.canvas.captureStream(), {
              mimeType: "video/webm",
            });
            let requested;
            const recording = await record(recorder, async () => {
              await waitForFrames(painter, 10);
              await sleep(400);
              const data = once(recorder, "dataavailable");
              recorder.requestData();
              const event = await data;
              requested = {
                state: recorder.state,
                isBlobEvent: event instanceof BlobEvent,
                isTrusted: event.isTrusted,
                size: event.data.size,
                type: event.data.type,
                timecode: event.timecode,
                magic: magic(await blobBytes(event.data)),
              };
              await waitForFrames(painter, 10);
              await sleep(300);
            });
            painter.running = false;
            return {
              requested,
              log: recording.log,
              chunkSizes: recording.chunks.map((chunk) => chunk.size),
              timecodes: recording.timecodes,
              base64: toBase64(recording.bytes),
            };
            "##,
        ),
        true,
    );
    let requested = &result["requested"];
    assert_eq!(requested["state"], "recording", "{requested}");
    assert_eq!(requested["isBlobEvent"], true, "{requested}");
    assert_eq!(requested["isTrusted"], true, "{requested}");
    assert!(requested["size"].as_u64().unwrap() > 0, "{requested}");
    assert_eq!(requested["type"], "video/webm;codecs=vp8", "{requested}");
    assert_eq!(requested["timecode"], 0.0, "{requested}");
    assert_eq!(requested["magic"], "1a 45 df a3", "{requested}");
    assert_eq!(
        result["log"],
        serde_json::json!(["start", "dataavailable", "dataavailable", "stop"]),
        "{}",
        result["log"]
    );
    let sizes = result["chunkSizes"].as_array().unwrap();
    assert!(sizes[1].as_u64().unwrap() > 0, "{sizes:?}");
    assert!(
        result["timecodes"][1].as_f64().unwrap() > 0.0,
        "{}",
        result["timecodes"]
    );

    let frames = decode_webm_video(&recording_bytes(&result), "vp8dec");
    assert!(frames.len() >= 6, "decoded {} frames", frames.len());
    assert_colour(frames.last().unwrap().left, YELLOW, "left half");
    assert_colour(frames.last().unwrap().right, GREEN, "right half");
}

/// A canvas which is not being repainted still has content: recording it yields that content,
/// including after the canvas was changed while nothing was consuming the stream.
#[test]
fn pass8c2_mediarecorder_records_current_content_of_an_idle_canvas() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const canvas = document.createElement("canvas");
            canvas.width = 96;
            canvas.height = 64;
            const ctx = canvas.getContext("2d");
            ctx.fillStyle = "#ff0000";
            ctx.fillRect(0, 0, 96, 64);
            const stream = canvas.captureStream();
            // Changed after captureStream() and before any recorder exists.
            ctx.fillStyle = "#0000ff";
            ctx.fillRect(0, 0, 96, 64);
            await sleep(200);
            const recorder = new MediaRecorder(stream, { mimeType: "video/webm;codecs=vp9" });
            const recording = await record(recorder, async () => { await sleep(500); });
            return {
              mimeType: recording.mimeType,
              log: recording.log,
              magic: magic(recording.bytes),
              base64: toBase64(recording.bytes),
              negativeRate: errorName(() => canvas.captureStream(-1)),
            };
            "##,
        ),
        true,
    );
    assert_eq!(result["negativeRate"], "NotSupportedError");
    assert_eq!(result["mimeType"], "video/webm;codecs=vp9");
    assert_eq!(
        result["log"],
        serde_json::json!(["start", "dataavailable", "stop"])
    );
    assert_eq!(result["magic"], "1a 45 df a3");
    let frames = decode_webm_video(&recording_bytes(&result), "vp9dec");
    assert!(!frames.is_empty(), "the idle canvas was not recorded");
    for frame in &frames {
        assert_eq!((frame.width, frame.height), (96, 64));
        assert_colour(frame.left, BLUE, "idle canvas content");
        assert_colour(frame.right, BLUE, "idle canvas content");
    }
}

/// Audio tracks are recorded too: a Web Audio oscillator routed into a
/// `MediaStreamAudioDestinationNode` is recorded as Opus in Ogg and in WebM, and decodes back
/// to a tone of the right frequency.
#[test]
fn pass8c2_mediarecorder_records_web_audio_stream_to_ogg_and_webm_opus() {
    let harness = LiveServoHarness::start(PAGE);
    let record_tone = |request_id: u64, mime_type: &str| {
        harness.eval_js(
            request_id,
            &script(&format!(
                r##"
                const context = new AudioContext();
                await context.resume();
                const oscillator = context.createOscillator();
                oscillator.frequency.value = 440;
                const gain = context.createGain();
                gain.gain.value = 0.5;
                const destination = context.createMediaStreamDestination();
                oscillator.connect(gain).connect(destination);
                oscillator.start();
                const recorder = new MediaRecorder(destination.stream, {{ mimeType: "{mime_type}" }});
                const recording = await record(recorder, async () => {{ await sleep(1200); }});
                oscillator.stop();
                await context.close();
                return {{
                  trackKinds: destination.stream.getTracks().map((track) => track.kind),
                  mimeType: recording.mimeType,
                  log: recording.log,
                  size: recording.blob.size,
                  type: recording.blob.type,
                  magic: magic(recording.bytes),
                  base64: toBase64(recording.bytes),
                }};
                "##
            )),
            true,
        )
    };

    let check_tone = |audio: DecodedAudio| {
        assert!(audio.rate > 0, "{audio:?}");
        let seconds = audio.samples as f64 / f64::from(audio.rate);
        assert!(
            seconds > 0.4,
            "decoded only {seconds} s of audio: {audio:?}"
        );
        assert!(audio.peak > 3000, "the recording is silent: {audio:?}");
        // A sine wave crosses zero twice per period.
        let frequency = audio.zero_crossings as f64 / 2.0 / seconds;
        assert!(
            (frequency - 440.0).abs() < 40.0,
            "decoded a {frequency} Hz tone instead of 440 Hz: {audio:?}"
        );
    };

    let ogg = record_tone(1, "audio/ogg");
    assert_eq!(ogg["trackKinds"], serde_json::json!(["audio"]));
    assert_eq!(ogg["mimeType"], "audio/ogg;codecs=opus");
    assert_eq!(ogg["type"], "audio/ogg;codecs=opus");
    assert_eq!(
        ogg["log"],
        serde_json::json!(["start", "dataavailable", "stop"])
    );
    assert!(ogg["size"].as_u64().unwrap() > 0);
    let bytes = recording_bytes(&ogg);
    assert_eq!(&bytes[..4], b"OggS");
    assert!(bytes[..128].windows(8).any(|window| window == b"OpusHead"));
    check_tone(decode_audio(&bytes, "oggdemux ! opusdec"));

    let webm = record_tone(2, "audio/webm;codecs=opus");
    assert_eq!(webm["mimeType"], "audio/webm;codecs=opus");
    assert_eq!(
        webm["log"],
        serde_json::json!(["start", "dataavailable", "stop"])
    );
    let bytes = recording_bytes(&webm);
    assert_eq!(bytes[..4], EBML_MAGIC);
    check_tone(decode_audio(&bytes, "matroskademux ! opusdec"));
}

/// Count the encoded video frames of a WebM recording, and how many of them are key frames.
fn count_webm_video_frames(bytes: &[u8]) -> (usize, usize) {
    let counts = Arc::new(Mutex::new((0usize, 0usize)));
    let sink = counts.clone();
    run_decode_pipeline(bytes, "matroskademux", move |_, buffer| {
        let mut counts = sink.lock().unwrap();
        counts.0 += 1;
        if !buffer.flags().contains(gstreamer::BufferFlags::DELTA_UNIT) {
            counts.1 += 1;
        }
    });
    let counts = counts.lock().unwrap();
    *counts
}

/// `videoKeyFrameIntervalCount` and `videoKeyFrameIntervalDuration` drive the video encoder.
#[test]
fn pass8c2_mediarecorder_video_key_frame_interval_options_drive_the_encoder() {
    let harness = LiveServoHarness::start(PAGE);
    let record_with = |request_id: u64, options: &str| {
        let result = harness.eval_js(
            request_id,
            &script(&format!(
                r##"
                const painter = paintedCanvas(160, 120, "#ff0000", "#0000ff");
                const recorder = new MediaRecorder(painter.canvas.captureStream(30), {options});
                const recording = await record(recorder, async () => {{
                  await waitForFrames(painter, 30);
                  await sleep(1200);
                }});
                painter.running = false;
                return {{ base64: toBase64(recording.bytes) }};
                "##
            )),
            true,
        );
        count_webm_video_frames(&recording_bytes(&result))
    };

    // By default a short recording starts with its only key frame.
    let (frames, key_frames) = record_with(1, r#"{ mimeType: "video/webm" }"#);
    assert!(frames >= 20, "recorded {frames} frames");
    assert!(
        (1..=2).contains(&key_frames),
        "{key_frames} key frames in {frames} frames by default"
    );

    let (frames, key_frames) = record_with(
        2,
        r#"{ mimeType: "video/webm", videoKeyFrameIntervalCount: 5 }"#,
    );
    assert!(frames >= 20, "recorded {frames} frames");
    assert!(
        key_frames >= frames / 5 && key_frames <= frames / 5 + 1,
        "{key_frames} key frames in {frames} frames with videoKeyFrameIntervalCount: 5"
    );

    let (frames, key_frames) = record_with(
        3,
        r#"{ mimeType: "video/webm", videoKeyFrameIntervalDuration: 250 }"#,
    );
    assert!(frames >= 20, "recorded {frames} frames");
    assert!(
        (4..frames / 2).contains(&key_frames),
        "{key_frames} key frames in {frames} frames with videoKeyFrameIntervalDuration: 250"
    );
}

/// Changing the track set of a stream while it is being recorded is a fatal error: a task
/// inactivates the recorder and fires `error` (an `ErrorEvent` carrying an
/// `InvalidModificationError`), then `dataavailable` with what was recorded, then `stop`.
#[test]
fn pass8c2_mediarecorder_track_set_change_fires_error_dataavailable_stop() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ff0000", "#0000ff");
            const stream = painter.canvas.captureStream();
            const original = stream.getVideoTracks()[0];
            const extra = document.createElement("canvas").captureStream().getVideoTracks()[0];
            const recorder = new MediaRecorder(stream, { mimeType: "video/webm" });
            const log = [];
            const errors = [];
            const sizes = [];
            const magics = [];
            for (const type of ["start", "pause", "resume", "stop"]) {
              recorder.addEventListener(type, () => log.push(type));
            }
            recorder.addEventListener("error", (event) => {
              log.push("error");
              errors.push({
                isErrorEvent: event instanceof ErrorEvent,
                isDOMException: event.error instanceof DOMException,
                name: event.error && event.error.name,
                state: recorder.state,
                mimeType: recorder.mimeType,
              });
            });
            recorder.addEventListener("dataavailable", async (event) => {
              log.push("dataavailable");
              sizes.push(event.data.size);
              magics.push(magic(await blobBytes(event.data)));
            });

            // Adding a track.
            recorder.start();
            await once(recorder, "start");
            await waitForFrames(painter, 10);
            await sleep(300);
            let stopped = once(recorder, "stop");
            stream.addTrack(extra);
            const stateAfterAdd = recorder.state;
            const mimeTypeAfterAdd = recorder.mimeType;
            await stopped;
            await sleep(50);
            const afterAdd = { log: log.splice(0), sizes: sizes.splice(0), magics: magics.splice(0) };

            // Changes made while inactive are not errors.
            stream.removeTrack(extra);
            await sleep(100);
            const whileInactive = log.splice(0);

            // Removing a track.
            recorder.start();
            await once(recorder, "start");
            await waitForFrames(painter, 10);
            await sleep(300);
            stopped = once(recorder, "stop");
            stream.removeTrack(original);
            const stateAfterRemove = recorder.state;
            await stopped;
            await sleep(50);
            painter.running = false;
            return {
              stateAfterAdd, mimeTypeAfterAdd, afterAdd, whileInactive, stateAfterRemove,
              afterRemove: { log, sizes, magics },
              errors,
            };
            "##,
        ),
        true,
    );
    // The recorder is inactivated by a queued task, not synchronously.
    assert_eq!(result["stateAfterAdd"], "recording", "{result}");
    assert_eq!(
        result["mimeTypeAfterAdd"], "video/webm;codecs=vp8",
        "{result}"
    );
    assert_eq!(result["stateAfterRemove"], "recording", "{result}");
    assert_eq!(result["whileInactive"], serde_json::json!([]), "{result}");
    for phase in ["afterAdd", "afterRemove"] {
        let phase = &result[phase];
        assert_eq!(
            phase["log"],
            serde_json::json!(["start", "error", "dataavailable", "stop"]),
            "{result}"
        );
        assert!(phase["sizes"][0].as_u64().unwrap() > 0, "{result}");
        assert_eq!(phase["magics"][0], "1a 45 df a3", "{result}");
    }
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 2, "{result}");
    for error in errors {
        assert_eq!(error["isErrorEvent"], true, "{result}");
        assert_eq!(error["isDOMException"], true, "{result}");
        assert_eq!(error["name"], "InvalidModificationError", "{result}");
        assert_eq!(error["state"], "inactive", "{result}");
        assert_eq!(error["mimeType"], "video/webm", "{result}");
    }
}

/// When every recorded track has ended (`MediaStreamTrack.stop()`), the recorder is
/// inactivated and fires `dataavailable` with what was recorded and then `stop`, without an
/// `error`. A stream whose tracks have all ended is inactive and cannot be recorded.
#[test]
fn pass8c2_mediarecorder_all_tracks_ended_fires_dataavailable_then_stop() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#ff0000", "#0000ff");
            const other = paintedCanvas(160, 120, "#00ff00", "#00ff00");
            const first = painter.canvas.captureStream(30).getVideoTracks()[0];
            const second = other.canvas.captureStream(30).getVideoTracks()[0];
            // Only one video track is recorded per file, so record a stream with a second
            // track of another kind to check that *all* tracks have to end.
            const context = new AudioContext();
            await context.resume();
            const oscillator = context.createOscillator();
            const destination = context.createMediaStreamDestination();
            oscillator.connect(destination);
            oscillator.start();
            const audio = destination.stream.getAudioTracks()[0];
            const stream = new MediaStream([first, audio]);
            const recorder = new MediaRecorder(stream, { mimeType: "video/webm" });
            const log = [];
            const states = [];
            const sizes = [];
            let bytes;
            for (const type of ["start", "pause", "resume", "stop", "error"]) {
              recorder.addEventListener(type, () => { log.push(type); states.push(recorder.state); });
            }
            recorder.addEventListener("dataavailable", async (event) => {
              log.push("dataavailable");
              states.push(recorder.state);
              sizes.push(event.data.size);
              bytes = await blobBytes(event.data);
            });
            const out = {
              readyStateBefore: [first.readyState, audio.readyState],
              activeBefore: stream.active,
            };
            recorder.start();
            await once(recorder, "start");
            await waitForFrames(painter, 10);
            await sleep(300);

            // One of the two tracks ends: the recording goes on.
            audio.stop();
            audio.stop();
            out.readyStateAfterAudioStop = [first.readyState, audio.readyState];
            out.activeAfterAudioStop = stream.active;
            await sleep(300);
            out.stateAfterOneEnded = recorder.state;
            out.logAfterOneEnded = log.slice();

            // The last track ends.
            const stopped = once(recorder, "stop");
            first.stop();
            out.readyStateAfterStop = [first.readyState, audio.readyState];
            out.activeAfterStop = stream.active;
            out.cloneOfEnded = first.clone().readyState;
            await stopped;
            await sleep(50);
            out.log = log;
            out.states = states;
            out.sizes = sizes;
            out.stateAfter = recorder.state;
            out.mimeTypeAfter = recorder.mimeType;
            out.magic = magic(bytes);
            out.base64 = toBase64(bytes);

            // All the tracks of the stream have ended: it is inactive.
            out.startInactive = errorName(() => recorder.start());
            // A stream with an ended and a live track records the live one.
            const mixed = new MediaStream([first, second]);
            const again = await record(new MediaRecorder(mixed, { mimeType: "video/webm" }),
              async () => { await waitForFrames(other, 10); await sleep(300); });
            out.mixedLog = again.log;
            out.mixedBase64 = toBase64(again.bytes);
            painter.running = other.running = false;
            oscillator.stop();
            await context.close();
            return out;
            "##,
        ),
        true,
    );
    let summary = {
        let mut summary = result.clone();
        summary["base64"] = serde_json::Value::Null;
        summary["mixedBase64"] = serde_json::Value::Null;
        summary
    };
    assert_eq!(
        summary["readyStateBefore"],
        serde_json::json!(["live", "live"]),
        "{summary}"
    );
    assert_eq!(summary["activeBefore"], true, "{summary}");
    assert_eq!(
        summary["readyStateAfterAudioStop"],
        serde_json::json!(["live", "ended"]),
        "{summary}"
    );
    assert_eq!(summary["activeAfterAudioStop"], true, "{summary}");
    assert_eq!(summary["stateAfterOneEnded"], "recording", "{summary}");
    assert_eq!(
        summary["logAfterOneEnded"],
        serde_json::json!(["start"]),
        "{summary}"
    );
    assert_eq!(
        summary["readyStateAfterStop"],
        serde_json::json!(["ended", "ended"]),
        "{summary}"
    );
    assert_eq!(summary["activeAfterStop"], false, "{summary}");
    assert_eq!(summary["cloneOfEnded"], "ended", "{summary}");
    assert_eq!(
        summary["log"],
        serde_json::json!(["start", "dataavailable", "stop"]),
        "{summary}"
    );
    // The recorder is already inactive when dataavailable and stop are fired.
    assert_eq!(
        summary["states"],
        serde_json::json!(["recording", "inactive", "inactive"]),
        "{summary}"
    );
    assert!(summary["sizes"][0].as_u64().unwrap() > 0, "{summary}");
    assert_eq!(summary["stateAfter"], "inactive", "{summary}");
    assert_eq!(summary["mimeTypeAfter"], "video/webm", "{summary}");
    assert_eq!(summary["magic"], "1a 45 df a3", "{summary}");
    assert_eq!(summary["startInactive"], "NotSupportedError", "{summary}");

    let frames = decode_webm_video(&recording_bytes(&result), "vp8dec");
    assert!(frames.len() >= 6, "decoded {} frames", frames.len());
    assert_colour(frames.last().unwrap().left, RED, "left half");
    assert_colour(frames.last().unwrap().right, BLUE, "right half");

    assert_eq!(
        summary["mixedLog"],
        serde_json::json!(["start", "dataavailable", "stop"]),
        "{summary}"
    );
    let mixed = base64_decode(result["mixedBase64"].as_str().unwrap());
    let frames = decode_webm_video(&mixed, "vp8dec");
    assert!(!frames.is_empty(), "the live track was not recorded");
    assert_colour(
        frames.last().unwrap().left,
        GREEN,
        "live track of a mixed stream",
    );
}

/// A stream with a canvas video track and a Web Audio track is recorded into one WebM file
/// with both tracks; with no `mimeType` the recorder picks `video/webm;codecs=vp8,opus`.
#[test]
fn pass8c2_mediarecorder_records_canvas_video_and_web_audio_together() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &script(
            r##"
            const painter = paintedCanvas(160, 120, "#00ff00", "#ffff00");
            const context = new AudioContext();
            await context.resume();
            const oscillator = context.createOscillator();
            oscillator.frequency.value = 440;
            const gain = context.createGain();
            gain.gain.value = 0.5;
            const destination = context.createMediaStreamDestination();
            oscillator.connect(gain).connect(destination);
            oscillator.start();
            const stream = new MediaStream([
              ...painter.canvas.captureStream(30).getTracks(),
              ...destination.stream.getTracks(),
            ]);
            const recorder = new MediaRecorder(stream);
            const mimeTypeBeforeStart = recorder.mimeType;
            const recording = await record(recorder, async () => {
              await waitForFrames(painter, 20);
              await sleep(1200);
            });
            painter.running = false;
            oscillator.stop();
            await context.close();
            return {
              trackKinds: stream.getTracks().map((track) => track.kind),
              mimeTypeBeforeStart,
              mimeType: recording.mimeType,
              chunkType: recording.chunks[0].type,
              log: recording.log,
              magic: magic(recording.bytes),
              base64: toBase64(recording.bytes),
            };
            "##,
        ),
        true,
    );
    assert_eq!(result["trackKinds"], serde_json::json!(["video", "audio"]));
    assert_eq!(result["mimeTypeBeforeStart"], "");
    assert_eq!(result["mimeType"], "video/webm;codecs=vp8,opus");
    assert_eq!(result["chunkType"], "video/webm;codecs=vp8,opus");
    assert_eq!(
        result["log"],
        serde_json::json!(["start", "dataavailable", "stop"])
    );
    assert_eq!(result["magic"], "1a 45 df a3");

    let bytes = recording_bytes(&result);
    let frames = decode_webm_video(&bytes, "vp8dec");
    assert!(frames.len() >= 10, "decoded {} video frames", frames.len());
    assert_colour(frames.last().unwrap().left, GREEN, "left half");
    assert_colour(frames.last().unwrap().right, YELLOW, "right half");

    let audio = decode_audio(&bytes, "matroskademux ! opusdec");
    let seconds = audio.samples as f64 / f64::from(audio.rate.max(1));
    assert!(
        seconds > 0.4,
        "decoded only {seconds} s of audio: {audio:?}"
    );
    assert!(audio.peak > 3000, "the audio track is silent: {audio:?}");
    let frequency = audio.zero_crossings as f64 / 2.0 / seconds;
    assert!(
        (frequency - 440.0).abs() < 40.0,
        "decoded a {frequency} Hz tone instead of 440 Hz: {audio:?}"
    );
    // Both tracks share one timeline.
    let video_seconds = frames.last().unwrap().pts_ms as f64 / 1000.0;
    assert!(
        (video_seconds - seconds).abs() < 0.75,
        "video lasts {video_seconds} s but audio lasts {seconds} s"
    );
}

/// The JavaScript of the `media.mediarecorder` probe in `scripts/compat_audit.py`, which
/// cannot be run through the audit here (it needs a release build). Keep the two in sync.
const AUDIT_PROBE: &str = r##"
      async () => {
        if (typeof window.MediaRecorder !== "function" || typeof window.BlobEvent !== "function") return fail("MediaRecorder missing");
        if (typeof HTMLCanvasElement.prototype.captureStream !== "function") return fail("canvas.captureStream missing");
        if (MediaRecorder.isTypeSupported("video/x-not-a-container")) return fail("isTypeSupported accepts anything");
        const type = ["video/webm", "video/webm;codecs=vp8", "video/x-matroska"].find((t) => MediaRecorder.isTypeSupported(t));
        if (!type) return fail("no recordable video container");
        const canvas = document.createElement("canvas");
        canvas.width = 64; canvas.height = 48;
        const ctx = canvas.getContext("2d");
        let frame = 0, painting = true;
        const paint = () => {
          if (!painting) return;
          ctx.fillStyle = (frame++ % 2) ? "#e02020" : "#2020e0";
          ctx.fillRect(0, 0, 64, 48);
          requestAnimationFrame(paint);
        };
        paint();
        const recorder = new MediaRecorder(canvas.captureStream(30), { mimeType: type });
        if (recorder.state !== "inactive") return fail("initial state " + recorder.state);
        const order = [];
        const chunks = [];
        recorder.onstart = () => order.push("start");
        recorder.ondataavailable = (e) => { order.push("data"); if (e instanceof BlobEvent && e.data.size > 0) chunks.push(e.data); };
        const stopped = new Promise((resolve) => { recorder.onstop = () => { order.push("stop"); resolve(); }; });
        recorder.start();
        if (recorder.state !== "recording") return fail("state after start " + recorder.state);
        await new Promise((resolve) => setTimeout(resolve, 450));
        recorder.stop();
        painting = false;
        if (recorder.state !== "inactive") return fail("state after stop " + recorder.state);
        await stopped;
        if (order.join(",") !== "start,data,stop") return fail("event order " + order.join(","));
        const blob = new Blob(chunks, { type: recorder.mimeType });
        if (blob.size === 0) return fail("empty recording");
        const head = new Uint8Array(await blob.slice(0, 4).arrayBuffer());
        const hex = Array.from(head, (b) => b.toString(16).padStart(2, "0")).join("");
        const container = hex === "1a45dfa3" ? "WebM/EBML" : hex === "4f676753" ? "Ogg" : null;
        if (!container) return fail("bad container magic " + hex);
        return pass(container + " " + blob.size + "B " + recorder.mimeType);
      }
"##;

#[test]
fn pass8c2_mediarecorder_compat_audit_probe_passes_quickly() {
    let harness = LiveServoHarness::start(PAGE);
    let result = harness.eval_js(
        1,
        &format!(
            r#"(async () => {{
              function pass(detail) {{ return {{ status: "PASS", detail: detail || "ok" }}; }}
              function partial(detail) {{ return {{ status: "PARTIAL", detail: detail || "partial" }}; }}
              function fail(detail) {{ return {{ status: "FAIL", detail: detail || "failed" }}; }}
              const probe = {AUDIT_PROBE};
              const t0 = performance.now();
              const result = await probe();
              result.elapsed = performance.now() - t0;
              return result;
            }})()"#
        ),
        true,
    );
    assert_eq!(result["status"], "PASS", "{result}");
    assert!(
        result["detail"].as_str().unwrap().starts_with("WebM/EBML "),
        "{result}"
    );
    // The audit gives each probe 2.5 s.
    assert!(result["elapsed"].as_f64().unwrap() < 2000.0, "{result}");

    // The probe embedded in the audit script is this exact JavaScript.
    let audit = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/compat_audit.py"
    ))
    .unwrap();
    let normalize =
        |text: &str| -> String { text.split_whitespace().collect::<Vec<_>>().join(" ") };
    let in_audit = normalize(&AUDIT_PROBE.replace('{', "{{").replace('}', "}}"));
    assert!(
        normalize(&audit).contains(&in_audit),
        "scripts/compat_audit.py does not embed the tested media.mediarecorder probe"
    );
}
