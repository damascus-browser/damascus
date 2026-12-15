//! Pass 8C-2A behavioral integration tests for W3C WebCodecs (`media.webcodecs`):
//! - `ImageDecoder`: real PNG / GIF decode into `VideoFrame`s with exact RGBA readback
//! - `VideoFrame` / `AudioData` / `Encoded*Chunk`: buffer ownership, `allocationSize()`,
//!   `copyTo()`, `clone()`, `close()` and strict `InvalidStateError` after close
//! - `AudioEncoder` → `AudioDecoder` (Opus) and `VideoEncoder` → `VideoDecoder` (VP8, H.264)
//!   round-trips through real GStreamer codecs
//! - the JS of the `media.webcodecs` probe in `scripts/compat_audit.py`

use crate::common;

use common::LiveServoHarness;

const PAGE: &str = r#"<!doctype html><html><body><canvas id="c" width="4" height="2"></canvas></body></html>"#;

/// A 2x2 RGBA PNG with the pixels (255,0,0,255), (0,255,0,128), (0,0,255,64), (10,20,30,1).
const PNG_2X2_BASE64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAF0lEQVR4nGP4z8DwHwgbGIC0A5eIHCMAN8IE+mPC/yEAAAAASUVORK5CYII=";

/// A 2x1 GIF89a animation that loops forever. Frame 0 (100 ms) is red, green and frame 1
/// (200 ms) is blue, black.
const GIF_2_FRAMES_BASE64: &str = "R0lGODlhAgABAPEAAAAAAP8AAAD/AAAA/yH/C05FVFNDQVBFMi4wAwEAAAAh+QQECgAAACwAAAAAAgABAAACAowKACH5BAQUAAAALAAAAAACAAEAAAICHAoAOw==";

/// JS helpers shared by the tests.
const HELPERS: &str = r#"
    const fromBase64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const errorName = async (fn) => {
        try { await fn(); return "no error"; } catch (e) { return e.name; }
    };
"#;

fn run(harness: &LiveServoHarness, request_id: u64, body: &str) -> serde_json::Value {
    let script = format!("(async () => {{ {HELPERS} {body} }})()");
    harness.eval_js(request_id, &script, true)
}

fn as_u8_vec(value: &serde_json::Value) -> Vec<u8> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("expected an array, got {value}"))
        .iter()
        .map(|v| v.as_u64().expect("byte") as u8)
        .collect()
}

fn as_f64_vec(value: &serde_json::Value) -> Vec<f64> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("expected an array, got {value}"))
        .iter()
        .map(|v| v.as_f64().expect("number"))
        .collect()
}

#[test]
fn pass8c2_webcodecs_image_decoder_png_exact_rgba_readback() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"
        const png = fromBase64("{PNG_2X2_BASE64}");
        const supported = {{
            png: await ImageDecoder.isTypeSupported("image/png"),
            jpeg: await ImageDecoder.isTypeSupported("image/jpeg"),
            webp: await ImageDecoder.isTypeSupported("image/webp"),
            gif: await ImageDecoder.isTypeSupported("image/gif"),
            bogus: await ImageDecoder.isTypeSupported("image/x-not-a-real-format"),
            notImage: await errorName(() => ImageDecoder.isTypeSupported("text/plain")),
        }};

        const decoder = new ImageDecoder({{ type: "image/png", data: png }});
        await decoder.tracks.ready;
        await decoder.completed;
        const track = decoder.tracks.selectedTrack;
        const result = await decoder.decode({{ frameIndex: 0 }});
        const frame = result.image;
        const size = frame.allocationSize();
        const rgba = new Uint8Array(size);
        const layout = await frame.copyTo(rgba);
        const info = {{
            isVideoFrame: frame instanceof VideoFrame,
            format: frame.format,
            codedWidth: frame.codedWidth,
            codedHeight: frame.codedHeight,
            displayWidth: frame.displayWidth,
            displayHeight: frame.displayHeight,
            timestamp: frame.timestamp,
            duration: frame.duration,
            primaries: frame.colorSpace.primaries,
            matrix: frame.colorSpace.matrix,
            visible: [frame.visibleRect.x, frame.visibleRect.y, frame.visibleRect.width, frame.visibleRect.height],
        }};
        const outOfRange = await errorName(() => decoder.decode({{ frameIndex: 1 }}));
        frame.close();

        // The same bytes delivered through a ReadableStream, in two chunks.
        const streamDecoder = new ImageDecoder({{
            type: "image/png",
            data: new ReadableStream({{
                start(controller) {{
                    controller.enqueue(png.slice(0, 20));
                    controller.enqueue(png.slice(20));
                    controller.close();
                }},
            }}),
        }});
        const completeBefore = streamDecoder.complete;
        const streamFrame = (await streamDecoder.decode()).image;
        const streamRgba = new Uint8Array(streamFrame.allocationSize());
        await streamFrame.copyTo(streamRgba);
        streamFrame.close();

        // Bytes that are not an image at all.
        const garbage = new ImageDecoder({{ type: "image/png", data: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]) }});
        const garbageDecode = await errorName(() => garbage.decode());
        const garbageReady = await errorName(() => garbage.tracks.ready);
        // A PNG that is declared to be a JPEG.
        const mismatch = new ImageDecoder({{ type: "image/jpeg", data: png }});
        const mismatchDecode = await errorName(() => mismatch.decode());
        // A type that no decoder exists for.
        const unsupported = new ImageDecoder({{ type: "image/x-not-a-real-format", data: png }});
        const unsupportedDecode = await errorName(() => unsupported.decode());

        const closedDecoder = new ImageDecoder({{ type: "image/png", data: png }});
        await closedDecoder.tracks.ready;
        closedDecoder.close();
        const afterClose = await errorName(() => closedDecoder.decode());

        return {{
            supported,
            type: decoder.type,
            complete: decoder.complete,
            resultComplete: result.complete,
            trackCount: decoder.tracks.length,
            selectedIndex: decoder.tracks.selectedIndex,
            animated: track.animated,
            frameCount: track.frameCount,
            repetitionCount: track.repetitionCount,
            selected: track.selected,
            size,
            layout,
            info,
            rgba: Array.from(rgba),
            outOfRange,
            completeBefore,
            streamComplete: streamDecoder.complete,
            streamRgba: Array.from(streamRgba),
            garbageDecode,
            garbageReady,
            mismatchDecode,
            unsupportedDecode,
            afterClose,
            closedTrackCount: closedDecoder.tracks.length,
            badType: await errorName(() => new ImageDecoder({{ type: "text/plain", data: png }})),
            emptyData: await errorName(() => new ImageDecoder({{ type: "image/png", data: new Uint8Array(0) }})),
        }};
        "#
    );
    let res = run(&harness, 1, &body);

    assert_eq!(res["supported"]["png"], true, "{res}");
    assert_eq!(res["supported"]["jpeg"], true, "{res}");
    assert_eq!(res["supported"]["webp"], true, "{res}");
    assert_eq!(res["supported"]["gif"], true, "{res}");
    assert_eq!(res["supported"]["bogus"], false, "{res}");
    assert_eq!(res["supported"]["notImage"], "TypeError", "{res}");

    assert_eq!(res["type"], "image/png", "{res}");
    assert_eq!(res["complete"], true, "{res}");
    assert_eq!(res["resultComplete"], true, "{res}");
    assert_eq!(res["trackCount"], 1, "{res}");
    assert_eq!(res["selectedIndex"], 0, "{res}");
    assert_eq!(res["animated"], false, "{res}");
    assert_eq!(res["frameCount"], 1, "{res}");
    assert_eq!(res["repetitionCount"], 0, "{res}");
    assert_eq!(res["selected"], true, "{res}");

    assert_eq!(res["info"]["isVideoFrame"], true, "{res}");
    assert_eq!(res["info"]["format"], "RGBA", "{res}");
    assert_eq!(res["info"]["codedWidth"], 2, "{res}");
    assert_eq!(res["info"]["codedHeight"], 2, "{res}");
    assert_eq!(res["info"]["displayWidth"], 2, "{res}");
    assert_eq!(res["info"]["displayHeight"], 2, "{res}");
    assert_eq!(res["info"]["timestamp"], 0, "{res}");
    assert_eq!(res["info"]["primaries"], "bt709", "{res}");
    assert_eq!(res["info"]["matrix"], "rgb", "{res}");
    assert_eq!(res["info"]["visible"], serde_json::json!([0, 0, 2, 2]), "{res}");
    assert_eq!(res["size"], 16, "{res}");
    assert_eq!(res["layout"], serde_json::json!([{ "offset": 0, "stride": 8 }]), "{res}");

    // Exact, non-premultiplied RGBA of the four encoded pixels.
    let expected: Vec<u8> = vec![255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 64, 10, 20, 30, 1];
    assert_eq!(as_u8_vec(&res["rgba"]), expected, "{res}");
    assert_eq!(as_u8_vec(&res["streamRgba"]), expected, "{res}");
    assert_eq!(res["completeBefore"], false, "{res}");
    assert_eq!(res["streamComplete"], true, "{res}");

    assert_eq!(res["outOfRange"], "RangeError", "{res}");
    assert_eq!(res["garbageDecode"], "EncodingError", "{res}");
    assert_eq!(res["garbageReady"], "EncodingError", "{res}");
    assert_eq!(res["mismatchDecode"], "EncodingError", "{res}");
    assert_eq!(res["unsupportedDecode"], "NotSupportedError", "{res}");
    assert_eq!(res["afterClose"], "InvalidStateError", "{res}");
    assert_eq!(res["closedTrackCount"], 0, "{res}");
    assert_eq!(res["badType"], "TypeError", "{res}");
    assert_eq!(res["emptyData"], "TypeError", "{res}");
}

#[test]
fn pass8c2_webcodecs_image_decoder_animated_gif_frames() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"
        const decoder = new ImageDecoder({{ type: "image/gif", data: fromBase64("{GIF_2_FRAMES_BASE64}").buffer }});
        await decoder.tracks.ready;
        const track = decoder.tracks[0];
        const frames = [];
        for (let i = 0; i < track.frameCount; i++) {{
            const {{ image }} = await decoder.decode({{ frameIndex: i }});
            const rgba = new Uint8Array(image.allocationSize());
            await image.copyTo(rgba);
            frames.push({{
                width: image.codedWidth,
                height: image.codedHeight,
                timestamp: image.timestamp,
                duration: image.duration,
                rgba: Array.from(rgba),
            }});
            image.close();
        }}
        // Deselecting the only track makes decoding impossible.
        track.selected = false;
        const deselected = await errorName(() => decoder.decode());
        const selectedIndexAfter = decoder.tracks.selectedIndex;
        track.selected = true;
        const reselected = (await decoder.decode({{ frameIndex: 1 }})).image;
        const reselectedTimestamp = reselected.timestamp;
        reselected.close();
        return {{
            animated: track.animated,
            frameCount: track.frameCount,
            infinite: track.repetitionCount === Infinity,
            frames,
            deselected,
            selectedIndexAfter,
            reselectedTimestamp,
        }};
        "#
    );
    let res = run(&harness, 1, &body);
    assert_eq!(res["animated"], true, "{res}");
    assert_eq!(res["frameCount"], 2, "{res}");
    assert_eq!(res["infinite"], true, "{res}");
    assert_eq!(res["frames"][0]["width"], 2, "{res}");
    assert_eq!(res["frames"][0]["height"], 1, "{res}");
    assert_eq!(res["frames"][0]["timestamp"], 0, "{res}");
    assert_eq!(res["frames"][0]["duration"], 100_000, "{res}");
    assert_eq!(as_u8_vec(&res["frames"][0]["rgba"]), vec![255, 0, 0, 255, 0, 255, 0, 255], "{res}");
    assert_eq!(res["frames"][1]["timestamp"], 100_000, "{res}");
    assert_eq!(res["frames"][1]["duration"], 200_000, "{res}");
    assert_eq!(as_u8_vec(&res["frames"][1]["rgba"]), vec![0, 0, 255, 255, 0, 0, 0, 255], "{res}");
    assert_eq!(res["deselected"], "InvalidStateError", "{res}");
    assert_eq!(res["selectedIndexAfter"], -1, "{res}");
    assert_eq!(res["reselectedTimestamp"], 100_000, "{res}");
}

#[test]
fn pass8c2_webcodecs_video_frame_lifecycle_and_use_after_close() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        // A 4x2 I420 frame: 8 luma samples, then 2 U and 2 V samples.
        const i420 = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80, 100, 110, 200, 210]);
        const frame = new VideoFrame(i420, {
            format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 1234, duration: 5678,
        });
        const before = {
            format: frame.format, codedWidth: frame.codedWidth, codedHeight: frame.codedHeight,
            displayWidth: frame.displayWidth, displayHeight: frame.displayHeight,
            timestamp: frame.timestamp, duration: frame.duration,
            codedRect: [frame.codedRect.x, frame.codedRect.y, frame.codedRect.width, frame.codedRect.height],
            visibleRect: [frame.visibleRect.x, frame.visibleRect.y, frame.visibleRect.width, frame.visibleRect.height],
            rotation: frame.rotation, flip: frame.flip,
            matrix: frame.colorSpace.matrix, fullRange: frame.colorSpace.fullRange,
            colorSpaceJSON: frame.colorSpace.toJSON(),
            allocationSize: frame.allocationSize(),
        };
        // The frame owns a copy: changing the source buffer afterwards has no effect.
        i420.fill(0);
        const copy = new Uint8Array(12);
        const layout = await frame.copyTo(copy);

        // A custom layout with padded strides.
        const padded = new Uint8Array(64).fill(255);
        const paddedLayout = await frame.copyTo(padded, {
            layout: [{ offset: 0, stride: 8 }, { offset: 32, stride: 4 }, { offset: 48, stride: 4 }],
        });
        // The right half of the frame only.
        const rect = { x: 2, y: 0, width: 2, height: 2 };
        const cropSize = frame.allocationSize({ rect });
        const cropped = new Uint8Array(cropSize);
        await frame.copyTo(cropped, { rect });
        // Conversion to RGBA.
        const rgbaSize = frame.allocationSize({ format: "RGBA" });
        const rgba = new Uint8Array(rgbaSize);
        await frame.copyTo(rgba, { format: "RGBA" });

        const clone = frame.clone();
        frame.close();
        const afterClose = {
            format: frame.format, codedWidth: frame.codedWidth, codedHeight: frame.codedHeight,
            displayWidth: frame.displayWidth, displayHeight: frame.displayHeight,
            codedRect: frame.codedRect, visibleRect: frame.visibleRect,
            timestamp: frame.timestamp, duration: frame.duration,
            allocationSize: await errorName(() => frame.allocationSize()),
            copyTo: await errorName(() => frame.copyTo(new Uint8Array(12))),
            clone: await errorName(() => frame.clone()),
            metadata: await errorName(() => frame.metadata()),
            construct: await errorName(() => new VideoFrame(frame, { timestamp: 0 })),
        };
        frame.close(); // Closing twice is a no-op.

        // The clone keeps the pixels alive after the original was closed.
        const cloneCopy = new Uint8Array(12);
        await clone.copyTo(cloneCopy);
        const cloneInfo = { format: clone.format, timestamp: clone.timestamp, duration: clone.duration };
        const wrapped = new VideoFrame(clone, { timestamp: 99, visibleRect: { x: 2, y: 0, width: 2, height: 2 } });
        const wrappedInfo = {
            timestamp: wrapped.timestamp, duration: wrapped.duration, codedWidth: wrapped.codedWidth,
            visibleWidth: wrapped.visibleRect.width, displayWidth: wrapped.displayWidth,
            allocationSize: wrapped.allocationSize(),
        };
        clone.close();
        wrapped.close();

        // An RGBA frame with a visible rectangle, rotation and display size.
        const rgbaPixels = new Uint8Array(4 * 2 * 4);
        for (let i = 0; i < rgbaPixels.length; i++) rgbaPixels[i] = i * 3;
        const rgbaFrame = new VideoFrame(rgbaPixels.buffer, {
            format: "RGBA", codedWidth: 4, codedHeight: 2, timestamp: -5,
            visibleRect: { x: 1, y: 1, width: 2, height: 1 }, rotation: 90,
            colorSpace: { primaries: "smpte170m", fullRange: true },
        });
        const rgbaVisible = new Uint8Array(rgbaFrame.allocationSize());
        await rgbaFrame.copyTo(rgbaVisible);
        const bgra = new Uint8Array(rgbaFrame.allocationSize({ format: "BGRA" }));
        await rgbaFrame.copyTo(bgra, { format: "BGRA" });
        const rgbaInfo = {
            timestamp: rgbaFrame.timestamp, duration: rgbaFrame.duration, rotation: rgbaFrame.rotation,
            displayWidth: rgbaFrame.displayWidth, displayHeight: rgbaFrame.displayHeight,
            primaries: rgbaFrame.colorSpace.primaries, transfer: rgbaFrame.colorSpace.transfer,
            fullRange: rgbaFrame.colorSpace.fullRange,
        };
        rgbaFrame.close();

        // A frame made from a canvas.
        const canvas = document.getElementById("c");
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "rgb(255, 0, 0)"; ctx.fillRect(0, 0, 2, 2);
        ctx.fillStyle = "rgb(0, 0, 255)"; ctx.fillRect(2, 0, 2, 2);
        const canvasFrame = new VideoFrame(canvas, { timestamp: 42 });
        const canvasPixels = new Uint8Array(canvasFrame.allocationSize({ format: "RGBA" }));
        await canvasFrame.copyTo(canvasPixels, { format: "RGBA" });
        const canvasInfo = {
            codedWidth: canvasFrame.codedWidth, codedHeight: canvasFrame.codedHeight,
            timestamp: canvasFrame.timestamp, hasFormat: typeof canvasFrame.format === "string",
        };
        canvasFrame.close();

        const validFrame = () => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0 });
        const live = validFrame();
        const errors = {
            tooSmall: await errorName(() => new VideoFrame(new Uint8Array(11), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0 })),
            missingTimestamp: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2 })),
            missingFormat: await errorName(() => new VideoFrame(new Uint8Array(12), { codedWidth: 4, codedHeight: 2, timestamp: 0 })),
            zeroWidth: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 0, codedHeight: 2, timestamp: 0 })),
            badFormat: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "NOPE", codedWidth: 4, codedHeight: 2, timestamp: 0 })),
            rectOutside: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0, visibleRect: { x: 2, y: 0, width: 4, height: 2 } })),
            rectUnaligned: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0, visibleRect: { x: 1, y: 0, width: 2, height: 2 } })),
            oneDisplayDimension: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0, displayWidth: 8 })),
            badColorSpace: await errorName(() => new VideoFrame(new Uint8Array(12), { format: "I420", codedWidth: 4, codedHeight: 2, timestamp: 0, colorSpace: { matrix: "nope" } })),
            canvasWithoutTimestamp: await errorName(() => new VideoFrame(canvas)),
            copyTooSmall: await errorName(() => live.copyTo(new Uint8Array(11))),
            copyBadLayoutLength: await errorName(() => live.copyTo(new Uint8Array(64), { layout: [{ offset: 0, stride: 4 }] })),
            copyOverlap: await errorName(() => live.copyTo(new Uint8Array(64), { layout: [{ offset: 0, stride: 4 }, { offset: 4, stride: 2 }, { offset: 20, stride: 2 }] })),
            copyBadFormat: await errorName(() => live.copyTo(new Uint8Array(64), { format: "NV12" })),
        };
        live.close();

        return {
            before, copy: Array.from(copy), layout,
            padded: Array.from(padded), paddedLayout,
            cropSize, cropped: Array.from(cropped),
            rgbaSize, rgba: Array.from(rgba),
            afterClose, cloneCopy: Array.from(cloneCopy), cloneInfo, wrappedInfo,
            rgbaVisible: Array.from(rgbaVisible), bgra: Array.from(bgra), rgbaInfo,
            canvasPixels: Array.from(canvasPixels), canvasInfo,
            errors,
        };
        "#,
    );

    let i420: Vec<u8> = vec![10, 20, 30, 40, 50, 60, 70, 80, 100, 110, 200, 210];
    assert_eq!(res["before"]["format"], "I420", "{res}");
    assert_eq!(res["before"]["codedWidth"], 4, "{res}");
    assert_eq!(res["before"]["codedHeight"], 2, "{res}");
    assert_eq!(res["before"]["displayWidth"], 4, "{res}");
    assert_eq!(res["before"]["displayHeight"], 2, "{res}");
    assert_eq!(res["before"]["timestamp"], 1234, "{res}");
    assert_eq!(res["before"]["duration"], 5678, "{res}");
    assert_eq!(res["before"]["codedRect"], serde_json::json!([0, 0, 4, 2]), "{res}");
    assert_eq!(res["before"]["visibleRect"], serde_json::json!([0, 0, 4, 2]), "{res}");
    assert_eq!(res["before"]["rotation"], 0, "{res}");
    assert_eq!(res["before"]["flip"], false, "{res}");
    assert_eq!(res["before"]["matrix"], "bt709", "{res}");
    assert_eq!(res["before"]["fullRange"], false, "{res}");
    assert_eq!(
        res["before"]["colorSpaceJSON"],
        serde_json::json!({ "primaries": "bt709", "transfer": "bt709", "matrix": "bt709", "fullRange": false }),
        "{res}"
    );
    assert_eq!(res["before"]["allocationSize"], 12, "{res}");
    assert_eq!(as_u8_vec(&res["copy"]), i420, "{res}");
    assert_eq!(
        res["layout"],
        serde_json::json!([{ "offset": 0, "stride": 4 }, { "offset": 8, "stride": 2 }, { "offset": 10, "stride": 2 }]),
        "{res}"
    );

    // Padded layout: rows land at the requested offsets and strides, padding is untouched.
    let padded = as_u8_vec(&res["padded"]);
    assert_eq!(&padded[0..4], &[10, 20, 30, 40], "{res}");
    assert_eq!(&padded[4..8], &[255, 255, 255, 255], "{res}");
    assert_eq!(&padded[8..12], &[50, 60, 70, 80], "{res}");
    assert_eq!(&padded[32..34], &[100, 110], "{res}");
    assert_eq!(&padded[48..50], &[200, 210], "{res}");
    assert_eq!(padded[34], 255, "{res}");
    assert_eq!(res["paddedLayout"][1], serde_json::json!({ "offset": 32, "stride": 4 }), "{res}");

    // Crop to the right half: 2x2 luma, 1x1 chroma.
    assert_eq!(res["cropSize"], 6, "{res}");
    assert_eq!(as_u8_vec(&res["cropped"]), vec![30, 40, 70, 80, 110, 210], "{res}");

    // BT.709 limited range conversion of the first pixel (Y=10, U=100, V=200) and the last
    // pixel (Y=80, U=110, V=210), checked against the reference matrix.
    assert_eq!(res["rgbaSize"], 32, "{res}");
    let rgba = as_u8_vec(&res["rgba"]);
    let expect_rgb = |y: f64, u: f64, v: f64| -> [u8; 3] {
        let (y, cb, cr) = ((y - 16.0) * 255.0 / 219.0, (u - 128.0) * 255.0 / 224.0, (v - 128.0) * 255.0 / 224.0);
        let r = y + 1.5748 * cr;
        let b = y + 1.8556 * cb;
        let g = (y - 0.2126 * r - 0.0722 * b) / 0.7152;
        [r, g, b].map(|c| c.round().clamp(0.0, 255.0) as u8)
    };
    assert_eq!(&rgba[0..3], &expect_rgb(10.0, 100.0, 200.0), "{res}");
    assert_eq!(rgba[3], 255, "{res}");
    assert_eq!(&rgba[28..31], &expect_rgb(80.0, 110.0, 210.0), "{res}");

    assert!(res["afterClose"]["format"].is_null(), "{res}");
    assert_eq!(res["afterClose"]["codedWidth"], 0, "{res}");
    assert_eq!(res["afterClose"]["codedHeight"], 0, "{res}");
    assert_eq!(res["afterClose"]["displayWidth"], 0, "{res}");
    assert_eq!(res["afterClose"]["displayHeight"], 0, "{res}");
    assert!(res["afterClose"]["codedRect"].is_null(), "{res}");
    assert!(res["afterClose"]["visibleRect"].is_null(), "{res}");
    assert_eq!(res["afterClose"]["timestamp"], 1234, "{res}");
    assert_eq!(res["afterClose"]["duration"], 5678, "{res}");
    for method in ["allocationSize", "copyTo", "clone", "metadata", "construct"] {
        assert_eq!(res["afterClose"][method], "InvalidStateError", "{method}: {res}");
    }

    assert_eq!(as_u8_vec(&res["cloneCopy"]), i420, "{res}");
    assert_eq!(res["cloneInfo"]["format"], "I420", "{res}");
    assert_eq!(res["cloneInfo"]["timestamp"], 1234, "{res}");
    assert_eq!(res["cloneInfo"]["duration"], 5678, "{res}");
    assert_eq!(res["wrappedInfo"]["timestamp"], 99, "{res}");
    assert_eq!(res["wrappedInfo"]["duration"], 5678, "{res}");
    assert_eq!(res["wrappedInfo"]["codedWidth"], 4, "{res}");
    assert_eq!(res["wrappedInfo"]["visibleWidth"], 2, "{res}");
    assert_eq!(res["wrappedInfo"]["displayWidth"], 2, "{res}");
    assert_eq!(res["wrappedInfo"]["allocationSize"], 6, "{res}");

    // Visible rectangle (1,1) 2x1 of the RGBA frame: bytes 20..28 of the source.
    let visible: Vec<u8> = (20u32..28).map(|i| (i * 3) as u8).collect();
    assert_eq!(as_u8_vec(&res["rgbaVisible"]), visible, "{res}");
    let bgra = as_u8_vec(&res["bgra"]);
    assert_eq!(bgra, vec![visible[2], visible[1], visible[0], visible[3], visible[6], visible[5], visible[4], visible[7]], "{res}");
    assert_eq!(res["rgbaInfo"]["timestamp"], -5, "{res}");
    assert!(res["rgbaInfo"]["duration"].is_null(), "{res}");
    assert_eq!(res["rgbaInfo"]["rotation"], 90, "{res}");
    assert_eq!(res["rgbaInfo"]["displayWidth"], 1, "{res}");
    assert_eq!(res["rgbaInfo"]["displayHeight"], 2, "{res}");
    assert_eq!(res["rgbaInfo"]["primaries"], "smpte170m", "{res}");
    assert!(res["rgbaInfo"]["transfer"].is_null(), "{res}");
    assert_eq!(res["rgbaInfo"]["fullRange"], true, "{res}");

    assert_eq!(res["canvasInfo"]["codedWidth"], 4, "{res}");
    assert_eq!(res["canvasInfo"]["codedHeight"], 2, "{res}");
    assert_eq!(res["canvasInfo"]["timestamp"], 42, "{res}");
    assert_eq!(res["canvasInfo"]["hasFormat"], true, "{res}");
    let canvas = as_u8_vec(&res["canvasPixels"]);
    assert_eq!(&canvas[0..4], &[255, 0, 0, 255], "{res}");
    assert_eq!(&canvas[4..8], &[255, 0, 0, 255], "{res}");
    assert_eq!(&canvas[8..12], &[0, 0, 255, 255], "{res}");
    assert_eq!(&canvas[28..32], &[0, 0, 255, 255], "{res}");

    for (case, expected) in [
        ("tooSmall", "TypeError"),
        ("missingTimestamp", "TypeError"),
        ("missingFormat", "TypeError"),
        ("zeroWidth", "TypeError"),
        ("badFormat", "TypeError"),
        ("rectOutside", "TypeError"),
        ("rectUnaligned", "TypeError"),
        ("oneDisplayDimension", "TypeError"),
        ("badColorSpace", "TypeError"),
        ("canvasWithoutTimestamp", "TypeError"),
        ("copyTooSmall", "TypeError"),
        ("copyBadLayoutLength", "TypeError"),
        ("copyOverlap", "TypeError"),
        ("copyBadFormat", "NotSupportedError"),
    ] {
        assert_eq!(res["errors"][case], expected, "{case}: {res}");
    }
}

#[test]
fn pass8c2_webcodecs_audio_data_and_chunks_lifecycle() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        // 4 frames of interleaved stereo f32.
        const samples = new Float32Array([0.5, -0.5, 0.25, -0.25, 1, -1, 0, 0.125]);
        const data = new AudioData({
            format: "f32", sampleRate: 48000, numberOfFrames: 4, numberOfChannels: 2,
            timestamp: 1000, data: samples,
        });
        const before = {
            format: data.format, sampleRate: data.sampleRate, numberOfFrames: data.numberOfFrames,
            numberOfChannels: data.numberOfChannels, timestamp: data.timestamp, duration: data.duration,
            interleavedSize: data.allocationSize({ planeIndex: 0 }),
            planarSize: data.allocationSize({ planeIndex: 1, format: "f32-planar" }),
            s16Size: data.allocationSize({ planeIndex: 0, format: "s16" }),
            partialSize: data.allocationSize({ planeIndex: 0, frameOffset: 1, frameCount: 2 }),
        };
        samples.fill(0); // The AudioData owns a copy.
        const interleaved = new Float32Array(8);
        data.copyTo(interleaved, { planeIndex: 0 });
        const right = new Float32Array(4);
        data.copyTo(right, { planeIndex: 1, format: "f32-planar" });
        const partial = new Float32Array(4);
        data.copyTo(partial, { planeIndex: 0, frameOffset: 1, frameCount: 2 });
        const s16 = new Int16Array(8);
        data.copyTo(s16, { planeIndex: 0, format: "s16" });
        const u8Left = new Uint8Array(4);
        data.copyTo(u8Left, { planeIndex: 0, format: "u8-planar" });

        // Planar s16 input, read back interleaved and as float.
        const planar = new AudioData({
            format: "s16-planar", sampleRate: 8000, numberOfFrames: 2, numberOfChannels: 2,
            timestamp: 0, data: new Int16Array([100, 200, -300, -400]),
        });
        const planarInterleaved = new Int16Array(4);
        planar.copyTo(planarInterleaved, { planeIndex: 0, format: "s16" });
        const planarFloat = new Float32Array(2);
        planar.copyTo(planarFloat, { planeIndex: 1, format: "f32-planar" });
        const planarDuration = planar.duration;
        planar.close();

        const errors = {
            badPlane: await errorName(() => data.allocationSize({ planeIndex: 1 })),
            planeTooLarge: await errorName(() => data.allocationSize({ planeIndex: 2, format: "f32-planar" })),
            offsetTooLarge: await errorName(() => data.allocationSize({ planeIndex: 0, frameOffset: 4 })),
            countTooLarge: await errorName(() => data.allocationSize({ planeIndex: 0, frameOffset: 2, frameCount: 3 })),
            destinationTooSmall: await errorName(() => data.copyTo(new Float32Array(7), { planeIndex: 0 })),
            missingOptions: await errorName(() => data.allocationSize()),
            zeroRate: await errorName(() => new AudioData({ format: "f32", sampleRate: 0, numberOfFrames: 1, numberOfChannels: 1, timestamp: 0, data: new Float32Array(1) })),
            zeroFrames: await errorName(() => new AudioData({ format: "f32", sampleRate: 48000, numberOfFrames: 0, numberOfChannels: 1, timestamp: 0, data: new Float32Array(1) })),
            dataTooSmall: await errorName(() => new AudioData({ format: "f32", sampleRate: 48000, numberOfFrames: 4, numberOfChannels: 2, timestamp: 0, data: new Float32Array(7) })),
            badFormat: await errorName(() => new AudioData({ format: "f64", sampleRate: 48000, numberOfFrames: 1, numberOfChannels: 1, timestamp: 0, data: new Float32Array(1) })),
        };

        const clone = data.clone();
        data.close();
        const afterClose = {
            format: data.format, sampleRate: data.sampleRate, numberOfFrames: data.numberOfFrames,
            numberOfChannels: data.numberOfChannels, duration: data.duration, timestamp: data.timestamp,
            allocationSize: await errorName(() => data.allocationSize({ planeIndex: 0 })),
            copyTo: await errorName(() => data.copyTo(new Float32Array(8), { planeIndex: 0 })),
            clone: await errorName(() => data.clone()),
        };
        data.close();
        const cloneCopy = new Float32Array(8);
        clone.copyTo(cloneCopy, { planeIndex: 0 });
        const cloneFrames = clone.numberOfFrames;
        clone.close();

        // Encoded chunks own a copy of their bytes.
        const bytes = new Uint8Array([1, 2, 3, 4, 5]);
        const videoChunk = new EncodedVideoChunk({ type: "key", timestamp: 7, duration: 9, data: bytes });
        const audioChunk = new EncodedAudioChunk({ type: "delta", timestamp: -3, data: bytes.buffer });
        bytes.fill(0);
        const videoBytes = new Uint8Array(videoChunk.byteLength);
        videoChunk.copyTo(videoBytes);
        const audioBytes = new Uint8Array(8);
        audioChunk.copyTo(audioBytes);
        const chunks = {
            videoType: videoChunk.type, videoTimestamp: videoChunk.timestamp, videoDuration: videoChunk.duration,
            videoByteLength: videoChunk.byteLength, videoBytes: Array.from(videoBytes),
            audioType: audioChunk.type, audioTimestamp: audioChunk.timestamp, audioDuration: audioChunk.duration,
            audioByteLength: audioChunk.byteLength, audioBytes: Array.from(audioBytes),
            tooSmall: await errorName(() => videoChunk.copyTo(new Uint8Array(4))),
            badType: await errorName(() => new EncodedVideoChunk({ type: "nope", timestamp: 0, data: bytes })),
            missingData: await errorName(() => new EncodedAudioChunk({ type: "key", timestamp: 0 })),
        };

        return {
            before, interleaved: Array.from(interleaved), right: Array.from(right),
            partial: Array.from(partial), s16: Array.from(s16), u8Left: Array.from(u8Left),
            planarInterleaved: Array.from(planarInterleaved), planarFloat: Array.from(planarFloat),
            planarDuration, errors, afterClose, cloneCopy: Array.from(cloneCopy), cloneFrames, chunks,
        };
        "#,
    );

    assert_eq!(res["before"]["format"], "f32", "{res}");
    assert_eq!(res["before"]["sampleRate"], 48000, "{res}");
    assert_eq!(res["before"]["numberOfFrames"], 4, "{res}");
    assert_eq!(res["before"]["numberOfChannels"], 2, "{res}");
    assert_eq!(res["before"]["timestamp"], 1000, "{res}");
    assert_eq!(res["before"]["duration"], 83, "{res}"); // 4 / 48000 s = 83.33 us
    assert_eq!(res["before"]["interleavedSize"], 32, "{res}");
    assert_eq!(res["before"]["planarSize"], 16, "{res}");
    assert_eq!(res["before"]["s16Size"], 16, "{res}");
    assert_eq!(res["before"]["partialSize"], 16, "{res}");

    let interleaved = vec![0.5, -0.5, 0.25, -0.25, 1.0, -1.0, 0.0, 0.125];
    assert_eq!(as_f64_vec(&res["interleaved"]), interleaved, "{res}");
    assert_eq!(as_f64_vec(&res["right"]), vec![-0.5, -0.25, -1.0, 0.125], "{res}");
    assert_eq!(as_f64_vec(&res["partial"]), vec![0.25, -0.25, 1.0, -1.0], "{res}");
    assert_eq!(
        res["s16"],
        serde_json::json!([16384, -16384, 8192, -8192, 32767, -32768, 0, 4096]),
        "{res}"
    );
    assert_eq!(res["u8Left"], serde_json::json!([192, 160, 255, 128]), "{res}");
    assert_eq!(res["planarInterleaved"], serde_json::json!([100, -300, 200, -400]), "{res}");
    assert_eq!(
        as_f64_vec(&res["planarFloat"]),
        vec![-300.0 / 32768.0, -400.0 / 32768.0],
        "{res}"
    );
    assert_eq!(res["planarDuration"], 250, "{res}");

    for (case, expected) in [
        ("badPlane", "RangeError"),
        ("planeTooLarge", "RangeError"),
        ("offsetTooLarge", "RangeError"),
        ("countTooLarge", "RangeError"),
        ("destinationTooSmall", "RangeError"),
        ("missingOptions", "TypeError"),
        ("zeroRate", "TypeError"),
        ("zeroFrames", "TypeError"),
        ("dataTooSmall", "TypeError"),
        ("badFormat", "TypeError"),
    ] {
        assert_eq!(res["errors"][case], expected, "{case}: {res}");
    }

    assert!(res["afterClose"]["format"].is_null(), "{res}");
    assert_eq!(res["afterClose"]["sampleRate"], 0, "{res}");
    assert_eq!(res["afterClose"]["numberOfFrames"], 0, "{res}");
    assert_eq!(res["afterClose"]["numberOfChannels"], 0, "{res}");
    assert_eq!(res["afterClose"]["duration"], 0, "{res}");
    assert_eq!(res["afterClose"]["timestamp"], 1000, "{res}");
    for method in ["allocationSize", "copyTo", "clone"] {
        assert_eq!(res["afterClose"][method], "InvalidStateError", "{method}: {res}");
    }
    assert_eq!(as_f64_vec(&res["cloneCopy"]), interleaved, "{res}");
    assert_eq!(res["cloneFrames"], 4, "{res}");

    assert_eq!(res["chunks"]["videoType"], "key", "{res}");
    assert_eq!(res["chunks"]["videoTimestamp"], 7, "{res}");
    assert_eq!(res["chunks"]["videoDuration"], 9, "{res}");
    assert_eq!(res["chunks"]["videoByteLength"], 5, "{res}");
    assert_eq!(res["chunks"]["videoBytes"], serde_json::json!([1, 2, 3, 4, 5]), "{res}");
    assert_eq!(res["chunks"]["audioType"], "delta", "{res}");
    assert_eq!(res["chunks"]["audioTimestamp"], -3, "{res}");
    assert!(res["chunks"]["audioDuration"].is_null(), "{res}");
    assert_eq!(res["chunks"]["audioByteLength"], 5, "{res}");
    assert_eq!(res["chunks"]["audioBytes"], serde_json::json!([1, 2, 3, 4, 5, 0, 0, 0]), "{res}");
    assert_eq!(res["chunks"]["tooSmall"], "TypeError", "{res}");
    assert_eq!(res["chunks"]["badType"], "TypeError", "{res}");
    assert_eq!(res["chunks"]["missingData"], "TypeError", "{res}");
}

#[test]
fn pass8c2_webcodecs_is_config_supported_probes_real_codecs() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const supported = async (codecInterface, config) => {
            const support = await codecInterface.isConfigSupported(config);
            return support.supported;
        };
        const video = { width: 64, height: 48 };
        const audio = { sampleRate: 48000, numberOfChannels: 2 };
        const description = new Uint8Array([1, 2, 3]);
        const echoed = await VideoDecoder.isConfigSupported({ codec: "vp8", codedWidth: 64, codedHeight: 48, description, bogusMember: 1 });
        const echoedEncoder = await VideoEncoder.isConfigSupported({ codec: "vp8", ...video, bitrate: 500000, framerate: 30, latencyMode: "realtime" });
        const echoedAudio = await AudioEncoder.isConfigSupported({ codec: "opus", ...audio, bitrate: 64000, opus: { frameDuration: 10000 } });
        return {
            videoEncoder: {
                vp8: await supported(VideoEncoder, { codec: "vp8", ...video }),
                vp9: await supported(VideoEncoder, { codec: "vp09.00.10.08", ...video }),
                h264: await supported(VideoEncoder, { codec: "avc1.42001f", ...video }),
                h264AnnexB: await supported(VideoEncoder, { codec: "avc1.42001f", ...video, avc: { format: "annexb" } }),
                bogus: await supported(VideoEncoder, { codec: "bogus-codec", ...video }),
                ambiguous: await supported(VideoEncoder, { codec: "vp9", ...video }),
                av1: await supported(VideoEncoder, { codec: "av01.0.04M.08", ...video }),
                alpha: await supported(VideoEncoder, { codec: "vp8", ...video, alpha: "keep" }),
                svc: await supported(VideoEncoder, { codec: "vp8", ...video, scalabilityMode: "L1T3" }),
                huge: await supported(VideoEncoder, { codec: "vp8", width: 100000, height: 100000 }),
                emptyCodec: await errorName(() => VideoEncoder.isConfigSupported({ codec: " ", ...video })),
                zeroWidth: await errorName(() => VideoEncoder.isConfigSupported({ codec: "vp8", width: 0, height: 48 })),
                zeroBitrate: await errorName(() => VideoEncoder.isConfigSupported({ codec: "vp8", ...video, bitrate: 0 })),
                missingWidth: await errorName(() => VideoEncoder.isConfigSupported({ codec: "vp8", height: 48 })),
            },
            videoDecoder: {
                vp8: await supported(VideoDecoder, { codec: "vp8" }),
                vp9: await supported(VideoDecoder, { codec: "vp09.00.10.08" }),
                h264: await supported(VideoDecoder, { codec: "avc1.64001f" }),
                bogus: await supported(VideoDecoder, { codec: "bogus-codec" }),
                mimeType: await supported(VideoDecoder, { codec: "video/webm; codecs=vp8" }),
                emptyCodec: await errorName(() => VideoDecoder.isConfigSupported({ codec: "" })),
                oneDimension: await errorName(() => VideoDecoder.isConfigSupported({ codec: "vp8", codedWidth: 64 })),
            },
            audioEncoder: {
                opus: await supported(AudioEncoder, { codec: "opus", ...audio }),
                opusMono16k: await supported(AudioEncoder, { codec: "opus", sampleRate: 16000, numberOfChannels: 1 }),
                bogus: await supported(AudioEncoder, { codec: "bogus-codec", ...audio }),
                aac: await supported(AudioEncoder, { codec: "mp4a.40.2", ...audio }),
                emptyCodec: await errorName(() => AudioEncoder.isConfigSupported({ codec: "", ...audio })),
                zeroRate: await errorName(() => AudioEncoder.isConfigSupported({ codec: "opus", sampleRate: 0, numberOfChannels: 2 })),
                badFrameDuration: await errorName(() => AudioEncoder.isConfigSupported({ codec: "opus", ...audio, opus: { frameDuration: 12345 } })),
                badComplexity: await errorName(() => AudioEncoder.isConfigSupported({ codec: "opus", ...audio, opus: { complexity: 11 } })),
            },
            audioDecoder: {
                opus: await supported(AudioDecoder, { codec: "opus", ...audio }),
                bogus: await supported(AudioDecoder, { codec: "bogus-codec", ...audio }),
                emptyCodec: await errorName(() => AudioDecoder.isConfigSupported({ codec: "", ...audio })),
                zeroChannels: await errorName(() => AudioDecoder.isConfigSupported({ codec: "opus", sampleRate: 48000, numberOfChannels: 0 })),
            },
            echoed: {
                codec: echoed.config.codec, codedWidth: echoed.config.codedWidth,
                description: Array.from(new Uint8Array(echoed.config.description)),
                isCopy: echoed.config.description !== description,
                hasBogusMember: "bogusMember" in echoed.config,
                hardwareAcceleration: echoed.config.hardwareAcceleration,
            },
            echoedEncoder: echoedEncoder.config,
            echoedAudio: echoedAudio.config,
        };
        "#,
    );

    // The nix shell provides libvpx, x264/libav and Opus plugins: these are probed for real.
    for (codec_interface, codec) in [
        ("videoEncoder", "vp8"),
        ("videoEncoder", "vp9"),
        ("videoEncoder", "h264"),
        ("videoEncoder", "h264AnnexB"),
        ("videoDecoder", "vp8"),
        ("videoDecoder", "vp9"),
        ("videoDecoder", "h264"),
        ("audioEncoder", "opus"),
        ("audioEncoder", "opusMono16k"),
        ("audioDecoder", "opus"),
    ] {
        assert_eq!(res[codec_interface][codec], true, "{codec_interface}.{codec}: {res}");
    }
    for (codec_interface, config) in [
        ("videoEncoder", "bogus"),
        ("videoEncoder", "ambiguous"),
        ("videoEncoder", "av1"),
        ("videoEncoder", "alpha"),
        ("videoEncoder", "svc"),
        ("videoEncoder", "huge"),
        ("videoDecoder", "bogus"),
        ("videoDecoder", "mimeType"),
        ("audioEncoder", "bogus"),
        ("audioEncoder", "aac"),
        ("audioDecoder", "bogus"),
    ] {
        assert_eq!(res[codec_interface][config], false, "{codec_interface}.{config}: {res}");
    }
    for (codec_interface, config) in [
        ("videoEncoder", "emptyCodec"),
        ("videoEncoder", "zeroWidth"),
        ("videoEncoder", "zeroBitrate"),
        ("videoEncoder", "missingWidth"),
        ("videoDecoder", "emptyCodec"),
        ("videoDecoder", "oneDimension"),
        ("audioEncoder", "emptyCodec"),
        ("audioEncoder", "zeroRate"),
        ("audioEncoder", "badFrameDuration"),
        ("audioEncoder", "badComplexity"),
        ("audioDecoder", "emptyCodec"),
        ("audioDecoder", "zeroChannels"),
    ] {
        assert_eq!(res[codec_interface][config], "TypeError", "{codec_interface}.{config}: {res}");
    }

    assert_eq!(res["echoed"]["codec"], "vp8", "{res}");
    assert_eq!(res["echoed"]["codedWidth"], 64, "{res}");
    assert_eq!(res["echoed"]["description"], serde_json::json!([1, 2, 3]), "{res}");
    assert_eq!(res["echoed"]["isCopy"], true, "{res}");
    assert_eq!(res["echoed"]["hasBogusMember"], false, "{res}");
    assert_eq!(res["echoed"]["hardwareAcceleration"], "no-preference", "{res}");
    assert_eq!(res["echoedEncoder"]["bitrate"], 500_000, "{res}");
    assert_eq!(res["echoedEncoder"]["framerate"], 30, "{res}");
    assert_eq!(res["echoedEncoder"]["latencyMode"], "realtime", "{res}");
    assert_eq!(res["echoedAudio"]["bitrate"], 64_000, "{res}");
    assert_eq!(res["echoedAudio"]["opus"]["frameDuration"], 10_000, "{res}");
}

/// The JS of an audio round trip: encodes half a second of tones (a different one for
/// every channel) with Opus, configured with `ENCODER_EXTRA`, decodes the chunks again and
/// compares the audio.
const AUDIO_ROUND_TRIP: &str = r#"
    const packetFrames = SAMPLE_RATE / 50, packets = 25;
    const totalFrames = packetFrames * packets;
    const tones = [[440, 0.5], [1320, 0.25]];
    const input = (channel) => (n) => tones[channel][1] * Math.sin(2 * Math.PI * tones[channel][0] * n / SAMPLE_RATE);

    const errors = [];
    const chunks = [], decoderConfigs = [];
    let dequeueEvents = 0;
    const encoder = new AudioEncoder({
        output: (chunk, metadata) => {
            chunks.push(chunk);
            if (metadata && metadata.decoderConfig) decoderConfigs.push(metadata.decoderConfig);
        },
        error: (e) => errors.push("encoder " + e.name + ": " + e.message),
    });
    encoder.ondequeue = () => { dequeueEvents++; };
    const stateBefore = encoder.state;
    encoder.configure({ codec: "opus", sampleRate: SAMPLE_RATE, numberOfChannels: CHANNELS, bitrate: 64000 * CHANNELS, ...ENCODER_EXTRA });
    const stateConfigured = encoder.state;
    for (let p = 0; p < packets; p++) {
        const samples = new Float32Array(packetFrames * CHANNELS);
        for (let i = 0; i < packetFrames; i++)
            for (let c = 0; c < CHANNELS; c++)
                samples[i * CHANNELS + c] = input(c)(p * packetFrames + i);
        const data = new AudioData({
            format: "f32", sampleRate: SAMPLE_RATE, numberOfFrames: packetFrames, numberOfChannels: CHANNELS,
            timestamp: 5000 + p * 20000, data: samples,
        });
        encoder.encode(data);
        data.close();
    }
    const queuedAfterEncode = encoder.encodeQueueSize;
    await encoder.flush();
    const queuedAfterFlush = encoder.encodeQueueSize;

    const chunkInfo = {
        count: chunks.length,
        allKey: chunks.every((chunk) => chunk.type === "key"),
        allAudioChunks: chunks.every((chunk) => chunk instanceof EncodedAudioChunk),
        totalBytes: chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0),
        timestamps: chunks.slice(0, 3).map((chunk) => chunk.timestamp),
        durations: chunks.slice(0, 3).map((chunk) => chunk.duration),
    };
    const config = decoderConfigs[0];
    const configInfo = {
        count: decoderConfigs.length,
        codec: config && config.codec, sampleRate: config && config.sampleRate,
        numberOfChannels: config && config.numberOfChannels,
        description: config && config.description ? Array.from(new Uint8Array(config.description.buffer || config.description)) : null,
    };

    const decoded = [];
    const decoder = new AudioDecoder({
        output: (data) => decoded.push(data),
        error: (e) => errors.push("decoder " + e.name + ": " + e.message),
    });
    let decodeQueued = 0;
    if (config) {
        decoder.configure(config);
        for (const chunk of chunks) decoder.decode(chunk);
        decodeQueued = decoder.decodeQueueSize;
        await decoder.flush();
    }

    const output = Array.from({ length: CHANNELS }, () => []);
    const dataInfo = [];
    for (const data of decoded) {
        dataInfo.push({
            isAudioData: data instanceof AudioData, format: data.format, sampleRate: data.sampleRate,
            numberOfChannels: data.numberOfChannels, numberOfFrames: data.numberOfFrames, timestamp: data.timestamp,
        });
        for (let c = 0; c < CHANNELS; c++) {
            const plane = new Float32Array(data.numberOfFrames);
            data.copyTo(plane, { planeIndex: c, format: "f32-planar" });
            output[c].push(...plane);
        }
        data.close();
    }

    // The codec delays the signal by its look-ahead. Find the delay at which the first
    // decoded channel matches the input best, then measure the error of every channel over
    // the steady part of the signal.
    const start = totalFrames / 5, length = totalFrames * 3 / 5;
    const rmsError = (channel, lag) => {
        let sum = 0;
        for (let i = start; i < start + length; i++) {
            const d = (output[channel][i + lag] || 0) - input(channel)(i);
            sum += d * d;
        }
        return Math.sqrt(sum / length);
    };
    let bestLag = 0, bestError = Infinity;
    for (let lag = 0; lag <= SAMPLE_RATE / 40; lag++) {
        const error = rmsError(0, lag);
        if (error < bestError) { bestError = error; bestLag = lag; }
    }
    const rms = (channel) => {
        let sum = 0;
        for (let i = start; i < start + length; i++) sum += (output[channel][i] || 0) ** 2;
        return Math.sqrt(sum / length);
    };

    encoder.close();
    decoder.close();
    return {
        errors, stateBefore, stateConfigured, queuedAfterEncode, queuedAfterFlush, dequeueEvents,
        chunkInfo, configInfo, decodeQueued,
        decodedCount: decoded.length, first: dataInfo[0],
        uniform: dataInfo.every((d) => d.isAudioData && d.format === "f32" && d.sampleRate === SAMPLE_RATE && d.numberOfChannels === CHANNELS),
        decodedFrames: output[0].length, totalFrames, bestLag,
        errorsRms: output.map((_, c) => rmsError(c, bestLag)), rms: output.map((_, c) => rms(c)),
        encoderState: encoder.state, decoderState: decoder.state,
    };
"#;

/// Checks the result of [`AUDIO_ROUND_TRIP`], and returns the number of chunks.
fn assert_audio_round_trip(res: &serde_json::Value, sample_rate: u64, channels: usize) -> u64 {
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["stateBefore"], "unconfigured", "{res}");
    assert_eq!(res["stateConfigured"], "configured", "{res}");
    assert_eq!(res["queuedAfterFlush"], 0, "{res}");
    assert!(res["dequeueEvents"].as_u64().unwrap() >= 1, "{res}");

    // 25 packets of 20 ms, plus at most two for the look-ahead of the encoder.
    let chunk_count = res["chunkInfo"]["count"].as_u64().unwrap();
    assert!((25..=27).contains(&chunk_count), "{res}");
    assert_eq!(res["chunkInfo"]["allKey"], true, "{res}");
    assert_eq!(res["chunkInfo"]["allAudioChunks"], true, "{res}");
    // The timestamps continue from the timestamp of the first AudioData.
    assert_eq!(res["chunkInfo"]["timestamps"], serde_json::json!([5_000, 25_000, 45_000]), "{res}");
    assert_eq!(res["chunkInfo"]["durations"], serde_json::json!([20_000, 20_000, 20_000]), "{res}");
    // Really compressed: half a second at 64 kbit/s per channel is about 4000 bytes per
    // channel, where the f32 samples take 4 bytes each.
    let total_bytes = res["chunkInfo"]["totalBytes"].as_u64().unwrap();
    let raw_bytes = sample_rate / 2 * 4 * channels as u64;
    assert!(total_bytes > 1_000 && total_bytes < raw_bytes / 4, "{res}");

    assert_eq!(res["configInfo"]["count"], 1, "{res}");
    assert_eq!(res["configInfo"]["codec"], "opus", "{res}");
    assert_eq!(res["configInfo"]["sampleRate"], sample_rate, "{res}");
    assert_eq!(res["configInfo"]["numberOfChannels"], channels, "{res}");

    assert!(res["decodedCount"].as_u64().unwrap() >= 1, "{res}");
    assert_eq!(res["uniform"], true, "{res}");
    assert_eq!(res["first"]["sampleRate"], sample_rate, "{res}");
    assert_eq!(res["first"]["numberOfChannels"], channels, "{res}");

    // The decoded audio is the input, within the distortion of a lossy codec: the input
    // tones have an RMS of 0.354 and 0.177.
    let rms = as_f64_vec(&res["rms"]);
    let errors = as_f64_vec(&res["errorsRms"]);
    assert_eq!(rms.len(), channels, "{res}");
    for (channel, expected_rms) in [0.3536, 0.1768].iter().take(channels).enumerate() {
        assert!(
            (rms[channel] - expected_rms).abs() < expected_rms * 0.1,
            "RMS of channel {channel} is {}: {res}",
            rms[channel]
        );
        assert!(errors[channel] < 0.03, "error of channel {channel} is {}: {res}", errors[channel]);
    }
    assert_eq!(res["encoderState"], "closed", "{res}");
    assert_eq!(res["decoderState"], "closed", "{res}");
    chunk_count
}

#[test]
fn pass8c2_webcodecs_audio_encoder_decoder_opus_round_trip() {
    let harness = LiveServoHarness::start(PAGE);
    // Stereo at 48 kHz, in the "opus" format: packets that need no description.
    let body = format!("const SAMPLE_RATE = 48000, CHANNELS = 2, ENCODER_EXTRA = {{}}; {AUDIO_ROUND_TRIP}");
    let res = run(&harness, 1, &body);
    let chunk_count = assert_audio_round_trip(&res, 48_000, 2);
    assert!(res["configInfo"]["description"].is_null(), "{res}");
    // Every chunk decodes to 20 ms of audio, which is 960 frames.
    assert_eq!(res["decodedFrames"].as_u64().unwrap(), chunk_count * 960, "{res}");

    // Mono at 16 kHz with 20 ms packets, in the "ogg" format: the decoder configuration
    // carries the identification header, which tells the decoder what to skip.
    let body = format!(
        r#"const SAMPLE_RATE = 16000, CHANNELS = 1, ENCODER_EXTRA = {{ opus: {{ format: "ogg", complexity: 5 }} }}; {AUDIO_ROUND_TRIP}"#
    );
    let res = run(&harness, 2, &body);
    let chunk_count = assert_audio_round_trip(&res, 16_000, 1);
    let description = as_u8_vec(&res["configInfo"]["description"]);
    assert_eq!(&description[0..8], b"OpusHead", "{res}");
    assert_eq!(description[9], 1, "one channel: {res}");
    let pre_skip = u64::from(u16::from_le_bytes([description[10], description[11]]));
    assert!(pre_skip > 0, "{res}");
    // The decoder removed the pre-skip (which counts frames at 48 kHz).
    let decoded_frames = res["decodedFrames"].as_u64().unwrap();
    let expected_frames = chunk_count * 320 - pre_skip / 3;
    assert_eq!(decoded_frames, expected_frames, "{res}");
    // So the decoded audio is aligned with the input, and its timestamp says where it starts.
    assert_eq!(res["bestLag"], 0, "{res}");
    assert_eq!(res["first"]["numberOfFrames"], 320 - pre_skip / 3, "{res}");
    assert_eq!(res["first"]["timestamp"], 5_000 + pre_skip * 1_000_000 / 48_000, "{res}");
}

/// The JS of a video round trip: encodes `FRAMES` frames of a moving gradient with `CODEC`
/// (configured with `ENCODER_EXTRA`), decodes the chunks again and compares the frames.
const VIDEO_ROUND_TRIP: &str = r#"
    const width = 64, height = 48, frameCount = 6, frameDuration = 33333;
    // A smooth gradient that moves with every frame, as opaque RGBA.
    const pixel = (k, x, y) => [40 + 2 * x + 10 * k, 200 - 3 * y, 60 + x + y + 5 * k, 255];
    const makeFrame = (k) => {
        const rgba = new Uint8Array(width * height * 4);
        for (let y = 0; y < height; y++)
            for (let x = 0; x < width; x++)
                rgba.set(pixel(k, x, y), (y * width + x) * 4);
        return new VideoFrame(rgba, { format: "RGBA", codedWidth: width, codedHeight: height, timestamp: 1000 + k * frameDuration, duration: frameDuration });
    };

    const errors = [];
    const chunks = [], decoderConfigs = [];
    const encoder = new VideoEncoder({
        output: (chunk, metadata) => {
            chunks.push(chunk);
            if (metadata && metadata.decoderConfig) decoderConfigs.push(metadata.decoderConfig);
        },
        error: (e) => errors.push("encoder " + e.name + ": " + e.message),
    });
    encoder.configure({ codec: CODEC, width, height, bitrate: 2000000, framerate: 30, ...ENCODER_EXTRA });
    for (let k = 0; k < frameCount; k++) {
        const frame = makeFrame(k);
        encoder.encode(frame, { keyFrame: k === 0 || k === 4 });
        frame.close();
    }
    await encoder.flush();

    const chunkInfo = {
        count: chunks.length,
        allVideoChunks: chunks.every((chunk) => chunk instanceof EncodedVideoChunk),
        types: chunks.map((chunk) => chunk.type),
        timestamps: chunks.map((chunk) => chunk.timestamp),
        durations: chunks.map((chunk) => chunk.duration),
        totalBytes: chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0),
        firstBytes: chunks.length ? (() => { const b = new Uint8Array(chunks[0].byteLength); chunks[0].copyTo(b); return Array.from(b.slice(0, 8)); })() : [],
    };
    const config = decoderConfigs[0];
    const configInfo = {
        count: decoderConfigs.length,
        codec: config && config.codec, codedWidth: config && config.codedWidth, codedHeight: config && config.codedHeight,
        description: config && config.description ? Array.from(new Uint8Array(config.description.buffer || config.description).slice(0, 4)) : null,
    };

    const frames = [];
    const decoder = new VideoDecoder({
        output: (frame) => frames.push(frame),
        error: (e) => errors.push("decoder " + e.name + ": " + e.message),
    });
    if (config) {
        decoder.configure(config);
        for (const chunk of chunks) decoder.decode(chunk);
        await decoder.flush();
    }

    const frameInfo = [];
    for (let k = 0; k < frames.length; k++) {
        const frame = frames[k];
        const rgba = new Uint8Array(frame.allocationSize({ format: "RGBA" }));
        await frame.copyTo(rgba, { format: "RGBA" });
        // The mean absolute difference to the frame that was encoded, and to the frame
        // before or after it.
        const difference = (other) => {
            let sum = 0;
            for (let y = 0; y < height; y++)
                for (let x = 0; x < width; x++) {
                    const expected = pixel(other, x, y);
                    for (let c = 0; c < 3; c++) sum += Math.abs(rgba[(y * width + x) * 4 + c] - expected[c]);
                }
            return sum / (width * height * 3);
        };
        frameInfo.push({
            isVideoFrame: frame instanceof VideoFrame, format: frame.format,
            codedWidth: frame.codedWidth, codedHeight: frame.codedHeight,
            displayWidth: frame.displayWidth, displayHeight: frame.displayHeight,
            timestamp: frame.timestamp, duration: frame.duration,
            matrix: frame.colorSpace.matrix, fullRange: frame.colorSpace.fullRange,
            rgbaLength: rgba.length,
            difference: difference(k), neighbourDifference: difference(k === 0 ? 1 : k - 1),
        });
        frame.close();
    }
    encoder.close();
    decoder.close();
    return { errors, chunkInfo, configInfo, frameInfo, rawBytes: width * height * 4 * frameCount };
"#;

fn assert_video_round_trip(res: &serde_json::Value, codec: &str) {
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");

    let timestamps: Vec<i64> = (0..6).map(|k| 1000 + k * 33333).collect();
    assert_eq!(res["chunkInfo"]["count"], 6, "{res}");
    assert_eq!(res["chunkInfo"]["allVideoChunks"], true, "{res}");
    assert_eq!(
        res["chunkInfo"]["types"],
        serde_json::json!(["key", "delta", "delta", "delta", "key", "delta"]),
        "{res}"
    );
    assert_eq!(res["chunkInfo"]["timestamps"], serde_json::json!(timestamps), "{res}");
    assert_eq!(res["chunkInfo"]["durations"], serde_json::json!([33333, 33333, 33333, 33333, 33333, 33333]), "{res}");
    // Really compressed, and not empty.
    let total_bytes = res["chunkInfo"]["totalBytes"].as_u64().unwrap();
    let raw_bytes = res["rawBytes"].as_u64().unwrap();
    assert!(total_bytes > 200 && total_bytes < raw_bytes / 4, "{res}");

    assert_eq!(res["configInfo"]["count"], 1, "{res}");
    assert_eq!(res["configInfo"]["codec"], codec, "{res}");
    assert_eq!(res["configInfo"]["codedWidth"], 64, "{res}");
    assert_eq!(res["configInfo"]["codedHeight"], 48, "{res}");

    let frames = res["frameInfo"].as_array().unwrap();
    assert_eq!(frames.len(), 6, "{res}");
    eprintln!(
        "{codec}: {total_bytes} encoded bytes for {raw_bytes} raw bytes; mean absolute differences {:?}",
        frames.iter().map(|frame| frame["difference"].as_f64().unwrap()).collect::<Vec<_>>()
    );
    for (k, frame) in frames.iter().enumerate() {
        assert_eq!(frame["isVideoFrame"], true, "{res}");
        assert_eq!(frame["format"], "I420", "{res}");
        assert_eq!(frame["codedWidth"], 64, "{res}");
        assert_eq!(frame["codedHeight"], 48, "{res}");
        assert_eq!(frame["displayWidth"], 64, "{res}");
        assert_eq!(frame["displayHeight"], 48, "{res}");
        assert_eq!(frame["timestamp"], timestamps[k], "{res}");
        assert_eq!(frame["rgbaLength"], 64 * 48 * 4, "{res}");
        // The decoded frame is the encoded frame, within the distortion of a lossy codec
        // and of 4:2:0 chroma sub-sampling, and it is not one of its neighbours (which
        // differ by a mean of 6.7 levels).
        let difference = frame["difference"].as_f64().unwrap();
        let neighbour = frame["neighbourDifference"].as_f64().unwrap();
        assert!(difference < 4.0, "frame {k} differs by {difference}: {res}");
        assert!(difference < neighbour, "frame {k}: {res}");
    }
}

#[test]
fn pass8c2_webcodecs_video_encoder_decoder_vp8_round_trip() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(r#"const CODEC = "vp8", ENCODER_EXTRA = {{}}; {VIDEO_ROUND_TRIP}"#);
    let res = run(&harness, 1, &body);
    assert_video_round_trip(&res, "vp8");
    // A VP8 key frame starts with a frame tag whose lowest bit is 0, followed by the start
    // code 9d 01 2a.
    let first = as_u8_vec(&res["chunkInfo"]["firstBytes"]);
    assert_eq!(first[0] & 1, 0, "{res}");
    assert_eq!(&first[3..6], &[0x9d, 0x01, 0x2a], "{res}");
    assert!(res["configInfo"]["description"].is_null(), "{res}");
}

#[test]
fn pass8c2_webcodecs_video_encoder_decoder_vp9_round_trip() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"const CODEC = "vp09.00.10.08", ENCODER_EXTRA = {{ latencyMode: "realtime" }}; {VIDEO_ROUND_TRIP}"#
    );
    let res = run(&harness, 1, &body);
    assert_video_round_trip(&res, "vp09.00.10.08");
    assert!(res["configInfo"]["description"].is_null(), "{res}");
}

#[test]
fn pass8c2_webcodecs_video_encoder_decoder_h264_round_trip() {
    let harness = LiveServoHarness::start(PAGE);
    // The AVC format: length prefixed NAL units, described by an avcC record.
    let body = format!(r#"const CODEC = "avc1.42001f", ENCODER_EXTRA = {{}}; {VIDEO_ROUND_TRIP}"#);
    let res = run(&harness, 1, &body);
    assert_video_round_trip(&res, "avc1.42001f");
    // An AVCDecoderConfigurationRecord: version 1, then the Baseline profile_idc 66.
    let description = as_u8_vec(&res["configInfo"]["description"]);
    assert_eq!(description[0], 1, "{res}");
    assert_eq!(description[1], 66, "{res}");
    // The first NAL unit is prefixed with its length, not with a start code.
    let first = as_u8_vec(&res["chunkInfo"]["firstBytes"]);
    assert_ne!(&first[0..4], &[0, 0, 0, 1], "{res}");

    // The Annex B format: start codes, in-band parameter sets and no description.
    let body = format!(
        r#"const CODEC = "avc1.42001f", ENCODER_EXTRA = {{ avc: {{ format: "annexb" }} }}; {VIDEO_ROUND_TRIP}"#
    );
    let res = run(&harness, 2, &body);
    assert_video_round_trip(&res, "avc1.42001f");
    assert!(res["configInfo"]["description"].is_null(), "{res}");
    let first = as_u8_vec(&res["chunkInfo"]["firstBytes"]);
    assert!(first[0..4] == [0, 0, 0, 1] || first[0..3] == [0, 0, 1], "{res}");
}

#[test]
fn pass8c2_webcodecs_codec_state_errors_reset_and_close() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const nextTask = () => new Promise((resolve) => setTimeout(resolve, 0));
        const waitFor = async (condition) => {
            for (let i = 0; i < 400 && !condition(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
            return condition();
        };
        const frame = (timestamp = 0) => new VideoFrame(new Uint8Array(64 * 48 * 4).fill(128), { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp });
        const result = {};

        // Constructors require both callbacks.
        result.missingCallbacks = await errorName(() => new VideoDecoder({ output: () => {} }));
        result.notCallable = await errorName(() => new AudioEncoder({ output: 1, error: () => {} }));

        // An unconfigured codec.
        {
            const decoder = new VideoDecoder({ output: () => {}, error: () => {} });
            result.unconfigured = {
                state: decoder.state, queue: decoder.decodeQueueSize,
                isEventTarget: decoder instanceof EventTarget, ondequeue: decoder.ondequeue,
                decode: await errorName(() => decoder.decode(new EncodedVideoChunk({ type: "key", timestamp: 0, data: new Uint8Array(4) }))),
                flush: await errorName(() => decoder.flush()),
                invalidConfig: await errorName(() => decoder.configure({ codec: "" })),
                stateAfterInvalidConfig: decoder.state,
            };
            decoder.reset(); // Allowed while unconfigured.
            decoder.close();
            result.closed = {
                state: decoder.state,
                configure: await errorName(() => decoder.configure({ codec: "vp8" })),
                decode: await errorName(() => decoder.decode(new EncodedVideoChunk({ type: "key", timestamp: 0, data: new Uint8Array(4) }))),
                flush: await errorName(() => decoder.flush()),
                reset: await errorName(() => decoder.reset()),
                close: await errorName(() => decoder.close()),
            };
        }

        // A codec that does not exist: configure() succeeds, then the error callback is
        // invoked with a NotSupportedError and the codec is closed.
        for (const [name, make, config] of [
            ["videoDecoder", (init) => new VideoDecoder(init), { codec: "bogus-codec" }],
            ["videoEncoder", (init) => new VideoEncoder(init), { codec: "bogus-codec", width: 64, height: 48 }],
            ["audioDecoder", (init) => new AudioDecoder(init), { codec: "bogus-codec", sampleRate: 48000, numberOfChannels: 2 }],
            ["audioEncoder", (init) => new AudioEncoder(init), { codec: "bogus-codec", sampleRate: 48000, numberOfChannels: 2 }],
        ]) {
            const errors = [];
            let outputs = 0;
            const codec = make({ output: () => { outputs++; }, error: (e) => errors.push(e.name) });
            codec.configure(config);
            const stateAfterConfigure = codec.state;
            const flush = errorName(() => codec.flush());
            await waitFor(() => errors.length > 0);
            result["unsupported_" + name] = {
                stateAfterConfigure, errors, outputs, state: codec.state, flush: await flush,
                isDOMException: errors.length > 0,
            };
        }

        // Bytes that are not VP8 at all: the error callback is invoked with an EncodingError.
        {
            const errors = [];
            let outputs = 0;
            const decoder = new VideoDecoder({ output: (f) => { outputs++; f.close(); }, error: (e) => errors.push(e.name + ":" + (e instanceof DOMException)) });
            decoder.configure({ codec: "vp8" });
            const garbage = new Uint8Array(200);
            for (let i = 0; i < garbage.length; i++) garbage[i] = (i * 37 + 11) & 0xff;
            result.deltaFirst = await errorName(() => decoder.decode(new EncodedVideoChunk({ type: "delta", timestamp: 0, data: garbage })));
            decoder.decode(new EncodedVideoChunk({ type: "key", timestamp: 0, data: garbage }));
            const flush = errorName(() => decoder.flush());
            await waitFor(() => errors.length > 0);
            result.garbage = { errors, outputs, state: decoder.state, flush: await flush };
        }
        {
            const errors = [];
            let outputs = 0;
            const decoder = new AudioDecoder({ output: (d) => { outputs++; d.close(); }, error: (e) => errors.push(e.name) });
            decoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: 2 });
            result.audioDeltaFirst = await errorName(() => decoder.decode(new EncodedAudioChunk({ type: "delta", timestamp: 0, data: new Uint8Array(10) })));
            decoder.close();
            result.audioDecoderClosedErrors = errors;
        }

        // Encoders reject closed inputs, and frames whose orientation changes.
        {
            const errors = [];
            const chunks = [];
            const encoder = new VideoEncoder({ output: (chunk) => chunks.push(chunk), error: (e) => errors.push(e.name) });
            const closedFrame = frame();
            closedFrame.close();
            result.encodeUnconfigured = await errorName(() => { const f = frame(); try { encoder.encode(f); } finally { f.close(); } });
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            result.encodeClosedFrame = await errorName(() => encoder.encode(closedFrame));
            const upright = frame();
            const rotated = new VideoFrame(upright, { rotation: 90 });
            encoder.encode(upright);
            result.encodeRotated = await errorName(() => encoder.encode(rotated));
            upright.close(); rotated.close();

            // reset() aborts the pending flush, and drops what was queued.
            const flush = errorName(() => encoder.flush());
            encoder.reset();
            result.reset = { state: encoder.state, queue: encoder.encodeQueueSize, flush: await flush };
            // Everything that was encoded before the reset has the timestamp 0.
            const chunksAtReset = chunks.length;

            // The encoder can be configured and used again after a reset. Nothing of the
            // work from before the reset is output any more: every chunk that arrives from
            // here on is of the new frame, which has another timestamp.
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            const again = frame(777000);
            encoder.encode(again);
            again.close();
            await encoder.flush();
            await nextTask();
            const later = chunks.slice(chunksAtReset);
            result.afterReset = { timestamps: later.map((chunk) => chunk.timestamp), type: later.length ? later[0].type : null, errors };
            // close() does not invoke the error callback.
            encoder.close();
            await nextTask();
            result.closeErrors = errors.length;
        }
        {
            const encoder = new AudioEncoder({ output: () => {}, error: () => {} });
            encoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: 1 });
            const data = new AudioData({ format: "f32", sampleRate: 48000, numberOfFrames: 10, numberOfChannels: 1, timestamp: 0, data: new Float32Array(10) });
            data.close();
            result.encodeClosedAudioData = await errorName(() => encoder.encode(data));
            // A flush without any work resolves.
            result.emptyFlush = await errorName(() => encoder.flush());
            encoder.close();
        }
        return result;
        "#,
    );

    assert_eq!(res["missingCallbacks"], "TypeError", "{res}");
    assert_eq!(res["notCallable"], "TypeError", "{res}");

    assert_eq!(res["unconfigured"]["state"], "unconfigured", "{res}");
    assert_eq!(res["unconfigured"]["queue"], 0, "{res}");
    assert_eq!(res["unconfigured"]["isEventTarget"], true, "{res}");
    assert!(res["unconfigured"]["ondequeue"].is_null(), "{res}");
    assert_eq!(res["unconfigured"]["decode"], "InvalidStateError", "{res}");
    assert_eq!(res["unconfigured"]["flush"], "InvalidStateError", "{res}");
    assert_eq!(res["unconfigured"]["invalidConfig"], "TypeError", "{res}");
    assert_eq!(res["unconfigured"]["stateAfterInvalidConfig"], "unconfigured", "{res}");
    assert_eq!(res["closed"]["state"], "closed", "{res}");
    for method in ["configure", "decode", "flush", "reset", "close"] {
        assert_eq!(res["closed"][method], "InvalidStateError", "{method}: {res}");
    }

    for name in ["videoDecoder", "videoEncoder", "audioDecoder", "audioEncoder"] {
        let unsupported = &res[format!("unsupported_{name}")];
        assert_eq!(unsupported["stateAfterConfigure"], "configured", "{name}: {res}");
        assert_eq!(unsupported["errors"], serde_json::json!(["NotSupportedError"]), "{name}: {res}");
        assert_eq!(unsupported["outputs"], 0, "{name}: {res}");
        assert_eq!(unsupported["state"], "closed", "{name}: {res}");
        assert_eq!(unsupported["flush"], "NotSupportedError", "{name}: {res}");
    }

    assert_eq!(res["deltaFirst"], "DataError", "{res}");
    assert_eq!(res["garbage"]["errors"], serde_json::json!(["EncodingError:true"]), "{res}");
    assert_eq!(res["garbage"]["outputs"], 0, "{res}");
    assert_eq!(res["garbage"]["state"], "closed", "{res}");
    assert_eq!(res["garbage"]["flush"], "EncodingError", "{res}");
    assert_eq!(res["audioDeltaFirst"], "DataError", "{res}");
    assert_eq!(res["audioDecoderClosedErrors"], serde_json::json!([]), "{res}");

    assert_eq!(res["encodeUnconfigured"], "InvalidStateError", "{res}");
    assert_eq!(res["encodeClosedFrame"], "TypeError", "{res}");
    assert_eq!(res["encodeRotated"], "DataError", "{res}");
    assert_eq!(res["reset"]["state"], "unconfigured", "{res}");
    assert_eq!(res["reset"]["queue"], 0, "{res}");
    assert_eq!(res["reset"]["flush"], "AbortError", "{res}");
    assert_eq!(res["afterReset"]["timestamps"], serde_json::json!([777000]), "{res}");
    assert_eq!(res["afterReset"]["type"], "key", "{res}");
    assert_eq!(res["afterReset"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["closeErrors"], 0, "{res}");
    assert_eq!(res["encodeClosedAudioData"], "TypeError", "{res}");
    assert_eq!(res["emptyFlush"], "no error", "{res}");
}

/// Extracts the JS of the `media.webcodecs` probe from `scripts/compat_audit.py`, which is
/// a Python f-string: doubled braces stand for single ones.
fn audit_probe_js() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/compat_audit.py");
    let source = std::fs::read_to_string(path).expect("read compat_audit.py");
    let start = source
        .find(r#"await runProbe("media.webcodecs""#)
        .expect("media.webcodecs probe");
    let end = start
        + source[start..]
            .find("\n      }});\n")
            .expect("end of the media.webcodecs probe")
        + "\n      }});".len();
    source[start..end].replace("{{", "{").replace("}}", "}")
}

#[test]
fn pass8c2_webcodecs_compat_audit_probe_passes() {
    let harness = LiveServoHarness::start(PAGE);
    let probe = audit_probe_js();
    assert!(probe.contains(r#""behavioral""#), "the probe must be behavioral: {probe}");
    // The same helpers as in the audit page.
    let body = format!(
        r#"
        const pass = (detail) => ({{ status: "PASS", detail }});
        const partial = (detail) => ({{ status: "PARTIAL", detail }});
        const fail = (detail) => ({{ status: "FAIL", detail }});
        let outcome = null;
        const runProbe = async (id, category, severity, probeType, impact, fn) => {{
            try {{
                outcome = {{ id, probeType, ...(await fn()) }};
            }} catch (e) {{
                outcome = {{ id, probeType, status: "FAIL", detail: "exception: " + e }};
            }}
        }};
        {probe}
        return outcome;
        "#
    );
    let res = run(&harness, 1, &body);
    assert_eq!(res["id"], "media.webcodecs", "{res}");
    assert_eq!(res["probeType"], "behavioral", "{res}");
    assert_eq!(res["status"], "PASS", "{res}");
}

/// JS helpers for the tests of the limits and of the behaviour with hostile input.
const CODEC_HELPERS: &str = r#"
    const nextTask = () => new Promise((resolve) => setTimeout(resolve, 0));
    const settled = (promise) => promise.then(() => "resolved", (e) => e.name);
    const makeFrame = (k, width = 64, height = 48, timestamp = 1000 + k * 33333) => {
        const rgba = new Uint8Array(width * height * 4);
        for (let y = 0; y < height; y++)
            for (let x = 0; x < width; x++)
                rgba.set([40 + 2 * (x % 64) + 10 * (k % 8), 200 - 3 * (y % 48), 60 + (x + y) % 100, 255], (y * width + x) * 4);
        return new VideoFrame(rgba, { format: "RGBA", codedWidth: width, codedHeight: height, timestamp, duration: 33333 });
    };
    // Encodes `count` frames, and returns the chunks and the configuration for a decoder.
    const encodeFrames = async (codec, count, extra = {}) => {
        const chunks = [], errors = [];
        let config = null;
        const encoder = new VideoEncoder({
            output: (chunk, metadata) => { chunks.push(chunk); if (metadata && metadata.decoderConfig) config = config || metadata.decoderConfig; },
            error: (e) => errors.push(e.name + ": " + e.message),
        });
        encoder.configure({ codec, width: 64, height: 48, bitrate: 1000000, framerate: 30, ...extra });
        for (let k = 0; k < count; k++) {
            const frame = makeFrame(k);
            encoder.encode(frame, { keyFrame: k === 0 });
            frame.close();
        }
        await encoder.flush();
        encoder.close();
        return { chunks, config, errors };
    };
    const bytesOf = (chunk) => { const bytes = new Uint8Array(chunk.byteLength); chunk.copyTo(bytes); return bytes; };
    // Decodes chunks that are given as { type, timestamp, data }, and reports what happened.
    const decodeAll = async (config, inputs) => {
        const errors = [], messages = [], timestamps = [];
        const decoder = new VideoDecoder({
            output: (frame) => { timestamps.push(frame.timestamp); frame.close(); },
            error: (e) => { errors.push(e.name); messages.push(e.message); },
        });
        decoder.configure(config);
        let thrown = null;
        try {
            for (const input of inputs) decoder.decode(new EncodedVideoChunk(input));
        } catch (e) { thrown = e.name; }
        const flush = decoder.state === "configured" ? await settled(decoder.flush()) : "not configured";
        await nextTask();
        const state = decoder.state;
        if (state !== "closed") decoder.close();
        return { errors, messages, timestamps, thrown, flush, state };
    };
    const asInput = (chunk) => ({ type: chunk.type, timestamp: chunk.timestamp, data: bytesOf(chunk) });
    const noise = (length) => Uint8Array.from({ length }, (_, i) => (i * 37 + 11) & 0xff);
"#;

fn run_codec(harness: &LiveServoHarness, request_id: u64, body: &str) -> serde_json::Value {
    run(harness, request_id, &format!("{CODEC_HELPERS} {body}"))
}

/// The engine still answers, and its codecs still work.
fn assert_engine_alive(harness: &LiveServoHarness, request_id: u64) {
    let res = run_codec(
        harness,
        request_id,
        r#"
        const encoded = await encodeFrames("vp8", 2);
        const decoded = await decodeAll(encoded.config, encoded.chunks.map(asInput));
        return { chunks: encoded.chunks.length, encoderErrors: encoded.errors, decoded };
        "#,
    );
    assert_eq!(res["chunks"], 2, "{res}");
    assert_eq!(res["encoderErrors"], serde_json::json!([]), "{res}");
    assert_eq!(res["decoded"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(
        res["decoded"]["timestamps"],
        serde_json::json!([1000, 34333]),
        "{res}"
    );
    assert_eq!(res["decoded"]["flush"], "resolved", "{res}");
}

#[test]
fn pass8c2_webcodecs_out_of_range_bitrate_is_an_error_not_a_hang() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        const result = {};
        for (const [name, bitrate] of [["huge", 3e9], ["atLimit", 1e9], ["tiny", 1]]) {
            const config = { codec: "vp8", width: 64, height: 64, bitrate };
            const supported = (await VideoEncoder.isConfigSupported(config)).supported;
            const errors = [];
            const chunks = [];
            const encoder = new VideoEncoder({ output: (chunk) => chunks.push(chunk.timestamp), error: (e) => errors.push(e.name) });
            encoder.configure(config);
            let encode = null;
            for (let k = 0; k < 5; k++) {
                const frame = makeFrame(k, 64, 64);
                encode = await errorName(() => encoder.encode(frame));
                frame.close();
            }
            const flush = encoder.state === "configured" ? await settled(encoder.flush()) : "not configured";
            await nextTask();
            result[name] = { supported, errors, chunks, encode, flush, state: encoder.state, queue: encoder.encodeQueueSize };
            if (encoder.state !== "closed") encoder.close();
        }
        // The same for H.264, whose encoders take the bitrate in other units.
        {
            const config = { codec: "avc1.42001f", width: 64, height: 64, bitrate: 3e9 };
            const errors = [];
            const encoder = new VideoEncoder({ output: () => {}, error: (e) => errors.push(e.name) });
            encoder.configure(config);
            const frame = makeFrame(0, 64, 64);
            encoder.encode(frame);
            frame.close();
            result.h264 = { supported: (await VideoEncoder.isConfigSupported(config)).supported, flush: await settled(encoder.flush()), errors, state: encoder.state };
        }
        return result;
        "#,
    );
    // A bitrate that no encoder takes is not supported, which is reported the way the
    // specification says: through the error callback, with the pending flush rejected.
    for name in ["huge", "h264"] {
        assert_eq!(res[name]["supported"], false, "{name}: {res}");
        assert_eq!(
            res[name]["errors"],
            serde_json::json!(["NotSupportedError"]),
            "{name}: {res}"
        );
        assert_eq!(res[name]["flush"], "NotSupportedError", "{name}: {res}");
        assert_eq!(res[name]["state"], "closed", "{name}: {res}");
    }
    assert_eq!(res["huge"]["chunks"], serde_json::json!([]), "{res}");
    assert_eq!(res["huge"]["queue"], 0, "{res}");
    // Extreme bitrates that are supported are used, or lead to an error: never to a hang.
    for name in ["atLimit", "tiny"] {
        assert_eq!(res[name]["supported"], true, "{name}: {res}");
        let flush = res[name]["flush"].as_str().unwrap();
        if res[name]["errors"] == serde_json::json!([]) {
            assert_eq!(flush, "resolved", "{name}: {res}");
            // An encoder may drop frames when the bitrate leaves no room for them. The
            // chunks that it does produce have the timestamps of their frames.
            let chunks: Vec<i64> = res[name]["chunks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|timestamp| timestamp.as_i64().unwrap())
                .collect();
            let frames: Vec<i64> = (0..5).map(|k| 1000 + k * 33333).collect();
            assert!(
                chunks.iter().all(|timestamp| frames.contains(timestamp)),
                "{name}: {res}"
            );
            assert!(
                chunks.windows(2).all(|pair| pair[0] < pair[1]),
                "{name}: {res}"
            );
            if name == "atLimit" {
                assert_eq!(chunks, frames, "{name}: {res}");
            }
        } else {
            assert_eq!(res[name]["state"], "closed", "{name}: {res}");
            assert_ne!(flush, "resolved", "{name}: {res}");
        }
    }
    assert_engine_alive(&harness, 2);
}

#[test]
fn pass8c2_webcodecs_live_codecs_are_capped_per_global() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        // Forty encoders with unfinished work: each of the first thirty-two has a codec
        // implementation of its own, and there are none left for the others.
        const encoders = [], errors = [];
        for (let i = 0; i < 40; i++) {
            errors.push([]);
            const encoder = new VideoEncoder({ output: () => {}, error: (e) => errors[i].push(e.name) });
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            const frame = makeFrame(i);
            encoder.encode(frame);
            frame.close();
            encoders.push(encoder);
        }
        await nextTask();
        await nextTask();
        const states = encoders.map((encoder) => encoder.state);
        // An encoder that is over the limit rejects its flush as well.
        const flushOfRefused = states[39] === "configured" ? await settled(encoders[39].flush()) : "not configured";
        // Codecs that finish their work, or are closed, make room for others.
        const flushOfFirst = await settled(encoders[0].flush());
        for (const encoder of encoders) if (encoder.state !== "closed") encoder.close();
        const again = await encodeFrames("vp8", 3);
        // A codec that is reset over and over lets go of one implementation after the
        // other, without waiting for them to end.
        const resetErrors = [];
        const resetting = new VideoEncoder({ output: () => {}, error: (e) => resetErrors.push(e.name) });
        const started = performance.now();
        for (let i = 0; i < 60; i++) {
            resetting.configure({ codec: "vp8", width: 320, height: 240 });
            const frame = makeFrame(i, 320, 240);
            resetting.encode(frame);
            frame.close();
            resetting.reset();
        }
        const resetMilliseconds = performance.now() - started;
        resetting.configure({ codec: "vp8", width: 64, height: 48 });
        const last = makeFrame(0);
        resetting.encode(last);
        last.close();
        const flushAfterResets = await settled(resetting.flush());
        resetting.close();
        return { states, errors, flushOfRefused, flushOfFirst, again: { chunks: again.chunks.length, errors: again.errors }, resetErrors, resetMilliseconds, flushAfterResets };
        "#,
    );
    let states = res["states"].as_array().unwrap();
    let errors = res["errors"].as_array().unwrap();
    for index in 0..40 {
        if index < 32 {
            assert_eq!(states[index], "configured", "{index}: {res}");
            assert_eq!(errors[index], serde_json::json!([]), "{index}: {res}");
        } else {
            assert_eq!(states[index], "closed", "{index}: {res}");
            assert_eq!(
                errors[index],
                serde_json::json!(["QuotaExceededError"]),
                "{index}: {res}"
            );
        }
    }
    assert_eq!(res["flushOfRefused"], "not configured", "{res}");
    assert_eq!(res["flushOfFirst"], "resolved", "{res}");
    assert_eq!(res["again"]["chunks"], 3, "{res}");
    assert_eq!(res["again"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["resetErrors"], serde_json::json!([]), "{res}");
    assert_eq!(res["flushAfterResets"], "resolved", "{res}");
    eprintln!("60 resets with work in progress took {} ms", res["resetMilliseconds"]);
    assert_engine_alive(&harness, 2);
}

/// The script of a worker that encodes and decodes video, and posts what it got.
const WORKER_SCRIPT: &str = r#"
    const makeFrame = (k) => {
        const rgba = new Uint8Array(64 * 48 * 4);
        for (let i = 0; i < 64 * 48; i++) rgba.set([200, 40 + 20 * k, 90, 255], i * 4);
        return new VideoFrame(rgba, { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: 500 + k * 1000 });
    };
    self.onmessage = async (event) => {
        try {
            const errors = [], chunks = [], frames = [];
            let config = null;
            const encoder = new VideoEncoder({
                output: (chunk, metadata) => { chunks.push(chunk); if (metadata && metadata.decoderConfig) config = config || metadata.decoderConfig; },
                error: (e) => errors.push("encoder " + e.name),
            });
            encoder.configure({ codec: "vp8", width: 64, height: 48, bitrate: 1000000 });
            const count = event.data.count;
            for (let k = 0; k < count; k++) { const frame = makeFrame(k % 8); encoder.encode(frame, { keyFrame: k === 0 }); frame.close(); }
            if (event.data.leaveUnfinished) {
                // Work is queued, and a flush is pending, when the worker is terminated.
                encoder.flush().catch(() => {});
                self.postMessage({ started: true, queue: encoder.encodeQueueSize });
                return;
            }
            await encoder.flush();
            const decoder = new VideoDecoder({ output: (frame) => frames.push(frame), error: (e) => errors.push("decoder " + e.name) });
            decoder.configure(config);
            for (const chunk of chunks) decoder.decode(chunk);
            await decoder.flush();
            const pixels = [];
            for (const frame of frames) {
                const rgba = new Uint8Array(frame.allocationSize({ format: "RGBA" }));
                await frame.copyTo(rgba, { format: "RGBA" });
                pixels.push(Array.from(rgba.slice(0, 4)));
                frame.close();
            }
            self.postMessage({
                errors, chunks: chunks.length, types: chunks.map((chunk) => chunk.type),
                timestamps: frames.map((frame) => frame.timestamp), pixels,
                isWorker: typeof DedicatedWorkerGlobalScope !== "undefined" && self instanceof DedicatedWorkerGlobalScope,
            });
        } catch (e) {
            self.postMessage({ failed: e.name + ": " + e.message });
        }
    };
"#;

#[test]
fn pass8c2_webcodecs_codecs_work_in_a_dedicated_worker() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"
        const url = URL.createObjectURL(new Blob([{script}], {{ type: "text/javascript" }}));
        const worker = new Worker(url);
        const reply = new Promise((resolve, reject) => {{
            worker.onmessage = (event) => resolve(event.data);
            worker.onerror = (event) => reject(new Error("worker error: " + event.message));
        }});
        worker.postMessage({{ count: 3 }});
        const result = await reply;
        worker.terminate();
        return result;
        "#,
        script = serde_json::to_string(WORKER_SCRIPT).unwrap(),
    );
    let res = run(&harness, 1, &body);
    assert!(res["failed"].is_null(), "{res}");
    assert_eq!(res["isWorker"], true, "{res}");
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["chunks"], 3, "{res}");
    assert_eq!(res["types"][0], "key", "{res}");
    assert_eq!(
        res["timestamps"],
        serde_json::json!([500, 1500, 2500]),
        "{res}"
    );
    // Every frame has one colour: red 200, green 40 + 20 k, blue 90.
    for (k, pixel) in res["pixels"].as_array().unwrap().iter().enumerate() {
        let pixel = as_u8_vec(pixel);
        let expected = [200i32, 40 + 20 * k as i32, 90, 255];
        for channel in 0..4 {
            assert!(
                (i32::from(pixel[channel]) - expected[channel]).abs() <= 12,
                "frame {k}: {pixel:?} is not close to {expected:?}: {res}"
            );
        }
    }
}

#[test]
fn pass8c2_webcodecs_teardown_with_unfinished_work_does_not_hang() {
    let harness = LiveServoHarness::start(PAGE);
    // A worker is terminated while its encoder has queued work and a pending flush.
    let body = format!(
        r#"
        const url = URL.createObjectURL(new Blob([{script}], {{ type: "text/javascript" }}));
        const result = {{ workers: [] }};
        for (let i = 0; i < 3; i++) {{
            const worker = new Worker(url);
            const reply = new Promise((resolve, reject) => {{
                worker.onmessage = (event) => resolve(event.data);
                worker.onerror = (event) => reject(new Error("worker error: " + event.message));
            }});
            worker.postMessage({{ count: 40, leaveUnfinished: true }});
            result.workers.push(await reply);
            worker.terminate();
        }}
        return result;
        "#,
        script = serde_json::to_string(WORKER_SCRIPT).unwrap(),
    );
    let res = run(&harness, 1, &body);
    for worker in res["workers"].as_array().unwrap() {
        assert_eq!(worker["started"], true, "{res}");
        // The codec was saturated: most of the frames were still queued.
        assert!(worker["queue"].as_u64().unwrap() >= 30, "{res}");
    }
    assert_engine_alive(&harness, 2);

    // A document is discarded while its encoder and decoder have unfinished work.
    let res = run_codec(
        &harness,
        3,
        r#"
        const result = { frames: [] };
        for (let i = 0; i < 3; i++) {
            const iframe = document.createElement("iframe");
            const started = new Promise((resolve) => window.addEventListener("message", (event) => resolve(event.data), { once: true }));
            iframe.srcdoc = `<script>
                (async () => {
                    try {
                        const encoder = new VideoEncoder({ output: () => {}, error: () => {} });
                        encoder.configure({ codec: "vp8", width: 64, height: 48 });
                        for (let k = 0; k < 40; k++) {
                            const frame = new VideoFrame(new Uint8Array(64 * 48 * 4).fill(k), { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: k });
                            encoder.encode(frame);
                            frame.close();
                        }
                        encoder.flush().catch(() => {});
                        const image = new ImageDecoder({ type: "image/png", data: new Uint8Array(100) });
                        image.decode().catch(() => {});
                        parent.postMessage({ started: true, queue: encoder.encodeQueueSize }, "*");
                    } catch (e) {
                        parent.postMessage({ failed: e.name + ": " + e.message }, "*");
                    }
                })();
            <\/script>`;
            document.body.appendChild(iframe);
            result.frames.push(await started);
            iframe.remove();
        }
        return result;
        "#,
    );
    for frame in res["frames"].as_array().unwrap() {
        assert_eq!(frame["started"], true, "{res}");
        assert!(frame["queue"].as_u64().unwrap() >= 30, "{res}");
    }
    assert_engine_alive(&harness, 4);
}

#[test]
fn pass8c2_webcodecs_saturated_codec_keeps_work_queued() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        const width = 320, height = 240, count = 60;
        const chunks = [], errors = [], queueSizesAtDequeue = [];
        const encoder = new VideoEncoder({ output: (chunk) => chunks.push(chunk.timestamp), error: (e) => errors.push(e.name) });
        encoder.addEventListener("dequeue", () => queueSizesAtDequeue.push(encoder.encodeQueueSize));
        encoder.configure({ codec: "vp8", width, height, bitrate: 1000000, latencyMode: "realtime" });
        const queueSizesWhileEncoding = [];
        for (let k = 0; k < count; k++) {
            const frame = makeFrame(k, width, height, k * 1000);
            encoder.encode(frame);
            frame.close();
            queueSizesWhileEncoding.push(encoder.encodeQueueSize);
        }
        const dequeuesBeforeYield = queueSizesAtDequeue.length;
        await encoder.flush();
        await nextTask();
        const result = { queueSizesWhileEncoding, queueSizesAtDequeue, dequeuesBeforeYield, chunks, errors, queueAfterFlush: encoder.encodeQueueSize };

        // The same for a decoder.
        const encoded = await encodeFrames("vp8", 40);
        const frames = [], decoderDequeues = [];
        const decoder = new VideoDecoder({ output: (frame) => { frames.push(frame.timestamp); frame.close(); }, error: (e) => errors.push(e.name) });
        decoder.ondequeue = () => decoderDequeues.push(decoder.decodeQueueSize);
        decoder.configure(encoded.config);
        for (const chunk of encoded.chunks) decoder.decode(chunk);
        result.decodeQueueAfterLoop = decoder.decodeQueueSize;
        await decoder.flush();
        await nextTask();
        result.decoder = { frames: frames.length, inOrder: frames.every((t, i) => t === 1000 + i * 33333), dequeues: decoderDequeues, queueAfterFlush: decoder.decodeQueueSize };
        encoder.close(); decoder.close();
        return result;
        "#,
    );
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");
    // The codec takes eight frames; while it is saturated the others stay in the control
    // message queue, and count towards encodeQueueSize.
    let while_encoding: Vec<u64> = res["queueSizesWhileEncoding"]
        .as_array()
        .unwrap()
        .iter()
        .map(|size| size.as_u64().unwrap())
        .collect();
    let expected: Vec<u64> = (1..=60u64).map(|k| k.saturating_sub(8)).collect();
    assert_eq!(while_encoding, expected, "{res}");
    assert_eq!(res["dequeuesBeforeYield"], 0, "{res}");
    // The queue drains as the codec makes progress, with dequeue events on the way.
    let at_dequeue: Vec<u64> = res["queueSizesAtDequeue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|size| size.as_u64().unwrap())
        .collect();
    assert!(at_dequeue.len() >= 3, "{res}");
    assert!(
        at_dequeue.windows(2).all(|pair| pair[0] >= pair[1]),
        "{res}"
    );
    assert_eq!(at_dequeue.last(), Some(&0), "{res}");
    assert_eq!(res["queueAfterFlush"], 0, "{res}");
    let timestamps: Vec<u64> = (0..60).map(|k| k * 1000).collect();
    assert_eq!(res["chunks"], serde_json::json!(timestamps), "{res}");

    assert_eq!(res["decodeQueueAfterLoop"], 32, "{res}");
    assert_eq!(res["decoder"]["frames"], 40, "{res}");
    assert_eq!(res["decoder"]["inOrder"], true, "{res}");
    assert_eq!(res["decoder"]["queueAfterFlush"], 0, "{res}");
    assert!(
        res["decoder"]["dequeues"].as_array().unwrap().len() >= 2,
        "{res}"
    );
}

#[test]
fn pass8c2_webcodecs_garbage_in_the_middle_of_a_stream_is_an_error() {
    let harness = LiveServoHarness::start(PAGE);
    for (request_id, codec) in [(1, "vp8"), (2, "avc1.42001f")] {
        let body = format!(
            r#"
            const encoded = await encodeFrames("{codec}", 6);
            const inputs = encoded.chunks.map(asInput);
            // Chunk 2 is replaced by bytes that are not data of the codec at all.
            const withNoise = inputs.map((input, i) => i === 2 ? {{ ...input, data: noise(input.data.length) }} : input);
            // Chunk 2 keeps its structure, and the coded picture in it is replaced: after
            // the frame tag of VP8, and inside of the last NAL unit (the slice) of H.264,
            // whose NAL units are prefixed with their length.
            const pictureOffset = (data) => {{
                if ("{codec}" === "vp8") return 3;
                let offset = 0;
                for (;;) {{
                    const length = (data[offset] << 24 | data[offset + 1] << 16 | data[offset + 2] << 8 | data[offset + 3]) >>> 0;
                    if (offset + 4 + length >= data.length) return offset + 4 + 3;
                    offset += 4 + length;
                }}
            }};
            const withDamage = inputs.map((input, i) => {{
                if (i !== 2) return input;
                const data = input.data.slice();
                const offset = pictureOffset(data);
                data.set(noise(data.length - offset), offset);
                return {{ ...input, data, damaged: data.length - offset }};
            }});
            const damagedBytes = withDamage[2].damaged;
            // Chunk 2 is cut off.
            const withTruncation = inputs.map((input, i) => i === 2 ? {{ ...input, data: input.data.slice(0, Math.max(1, input.data.length >> 1)) }} : input);
            // The key chunk is cut off right after its headers.
            const withTruncatedKey = inputs.map((input, i) => i === 0 ? {{ ...input, data: input.data.slice(0, 12) }} : input);
            return {{
                encoderErrors: encoded.errors, count: inputs.length, damagedBytes,
                intact: await decodeAll(encoded.config, inputs),
                noise: await decodeAll(encoded.config, withNoise),
                damage: await decodeAll(encoded.config, withDamage),
                truncation: await decodeAll(encoded.config, withTruncation),
                truncatedKey: await decodeAll(encoded.config, withTruncatedKey),
                empty: await decodeAll(encoded.config, inputs.map((input, i) => i === 2 ? {{ ...input, data: new Uint8Array(0) }} : input)),
            }};
            "#
        );
        let res = run_codec(&harness, request_id, &body);
        eprintln!("{codec}: {res}");
        assert_eq!(
            res["encoderErrors"],
            serde_json::json!([]),
            "{codec}: {res}"
        );
        assert_eq!(res["count"], 6, "{codec}: {res}");
        assert!(res["damagedBytes"].as_u64().unwrap() >= 8, "{codec}: {res}");
        assert_eq!(
            res["intact"]["errors"],
            serde_json::json!([]),
            "{codec}: {res}"
        );
        assert_eq!(
            res["intact"]["timestamps"].as_array().unwrap().len(),
            6,
            "{codec}: {res}"
        );
        assert_eq!(res["intact"]["flush"], "resolved", "{codec}: {res}");

        // Data that is not of the codec closes the decoder with an EncodingError, which
        // also rejects the flush. Frames from before the error may have been output.
        for case in ["noise", "empty"] {
            let outcome = &res[case];
            assert_eq!(
                outcome["errors"],
                serde_json::json!(["EncodingError"]),
                "{codec} {case}: {res}"
            );
            assert_eq!(outcome["flush"], "EncodingError", "{codec} {case}: {res}");
            assert_eq!(outcome["state"], "closed", "{codec} {case}: {res}");
            assert!(
                outcome["timestamps"].as_array().unwrap().len() <= 2,
                "{codec} {case}: {res}"
            );
        }
        // Damage inside of a chunk is for the decoder to detect: it either reports an
        // error, or conceals the damage. Either way everything settles.
        for case in ["damage", "truncation", "truncatedKey"] {
            let outcome = &res[case];
            let errors = outcome["errors"].as_array().unwrap();
            if errors.is_empty() {
                assert_eq!(outcome["flush"], "resolved", "{codec} {case}: {res}");
                assert!(
                    outcome["timestamps"].as_array().unwrap().len() <= 6,
                    "{codec} {case}: {res}"
                );
            } else {
                assert_eq!(
                    outcome["errors"],
                    serde_json::json!(["EncodingError"]),
                    "{codec} {case}: {res}"
                );
                assert_eq!(outcome["flush"], "EncodingError", "{codec} {case}: {res}");
                assert_eq!(outcome["state"], "closed", "{codec} {case}: {res}");
            }
        }
    }
    assert_engine_alive(&harness, 3);
}

#[test]
fn pass8c2_webcodecs_oversized_frames_in_bitstreams_are_refused() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        const result = {};
        // Configurations for frames that are larger than 8192 pixels are not supported.
        result.config = {
            decoder: (await VideoDecoder.isConfigSupported({ codec: "vp8", codedWidth: 8193, codedHeight: 16 })).supported,
            decoderAtLimit: (await VideoDecoder.isConfigSupported({ codec: "vp8", codedWidth: 8192, codedHeight: 8192 })).supported,
            encoder: (await VideoEncoder.isConfigSupported({ codec: "vp8", width: 16, height: 8193 })).supported,
        };

        // A VP8 key frame whose header says that it is 16383x16383 pixels.
        const vp8 = new Uint8Array(20);
        vp8.set([0x50, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0xff, 0x3f, 0xff, 0x3f]);
        result.vp8 = await decodeAll({ codec: "vp8" }, [{ type: "key", timestamp: 0, data: vp8 }]);

        // A VP9 key frame whose header says that it is 65536x65536 pixels.
        const vp9 = new Uint8Array(32);
        vp9.set([0x82, 0x49, 0x83, 0x42, 0x2f, 0xff, 0xff, 0xff, 0xf0]);
        result.vp9 = await decodeAll({ codec: "vp09.00.10.08" }, [{ type: "key", timestamp: 0, data: vp9 }]);

        // An H.264 stream whose sequence parameter set says that it is 16368x16368 pixels.
        const bits = () => {
            const values = [];
            const writer = {
                u: (count, value) => { for (let i = count - 1; i >= 0; i--) values.push((value >> i) & 1); return writer; },
                ue: (value) => { const length = Math.floor(Math.log2(value + 1)); writer.u(length, 0); return writer.u(length + 1, value + 1); },
                nal: (header) => {
                    values.push(1);
                    while (values.length % 8) values.push(0);
                    const payload = [];
                    for (let i = 0; i < values.length; i += 8) {
                        const byte = values.slice(i, i + 8).reduce((byte, bit) => byte << 1 | bit, 0);
                        // Emulation prevention.
                        if (payload.length >= 2 && payload[payload.length - 1] === 0 && payload[payload.length - 2] === 0 && byte <= 3) payload.push(3);
                        payload.push(byte);
                    }
                    return [0, 0, 0, 1, header, ...payload];
                },
            };
            return writer;
        };
        const sps = bits().u(8, 66).u(8, 0).u(8, 51).ue(0).ue(0).ue(0).ue(0).ue(1).u(1, 0).ue(1022).ue(1022).u(1, 1).u(1, 1).u(1, 0).u(1, 0).nal(0x67);
        const pps = bits().ue(0).ue(0).u(1, 0).u(1, 0).ue(0).ue(0).ue(0).u(1, 0).u(2, 0).ue(0).ue(0).ue(0).u(1, 0).u(1, 0).u(1, 0).nal(0x68);
        // An IDR slice: first_mb_in_slice 0, slice_type 7 (I), pic_parameter_set_id 0, ...
        const slice = bits().ue(0).ue(7).ue(0).u(4, 0).ue(0).u(4, 0).u(1, 0).u(1, 0).ue(0).u(32, 0x5a5a5a5a | 0).nal(0x65);
        result.h264 = await decodeAll({ codec: "avc1.42001f" }, [{ type: "key", timestamp: 0, data: new Uint8Array([...sps, ...pps, ...slice]) }]);

        // VP9 frames other than key frames can have a size of their own as well. Each of
        // these follows a real key frame of 64x48 pixels.
        const vp9Stream = await encodeFrames("vp09.00.10.08", 2, { latencyMode: "realtime" });
        const vp9Config = vp9Stream.config;
        const realKey = asInput(vp9Stream.chunks[0]);
        const padded = (bytes) => { const data = new Uint8Array(32); data.set(bytes); return data; };
        result.vp9Control = await decodeAll(vp9Config, vp9Stream.chunks.map(asInput));
        // An inter frame that refers to no frame for its size, and says 65536x65536.
        result.vp9Inter = await decodeAll(vp9Config, [realKey, { type: "delta", timestamp: 1, data: padded([0x86, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0x80]) }]);
        // An intra-only frame of 65536x65536 pixels, which is not shown.
        result.vp9IntraOnly = await decodeAll(vp9Config, [realKey, { type: "delta", timestamp: 1, data: padded([0x84, 0x89, 0x30, 0x68, 0x40, 0x1f, 0xff, 0xff, 0xff, 0xe0]) }]);
        // A superframe of the real key frame and a key frame of 65536x65536 pixels that is
        // not shown, with the index of their sizes at the end.
        const hiddenKey = padded([0x80, 0x49, 0x83, 0x42, 0x2f, 0xff, 0xff, 0xff, 0xf0]);
        const size = (length) => [length & 0xff, length >> 8];
        const index = [0xc9, ...size(realKey.data.length), ...size(hiddenKey.length), 0xc9];
        result.vp9Superframe = await decodeAll(vp9Config, [{ type: "key", timestamp: 0, data: new Uint8Array([...realKey.data, ...hiddenKey, ...index]) }]);
        // An index that does not match the chunk.
        result.vp9BadIndex = await decodeAll(vp9Config, [{ type: "key", timestamp: 0, data: new Uint8Array([...realKey.data, 0xc9, 0xff, 0xff, 0xff, 0xff, 0xc9]) }]);
        return result;
        "#,
    );
    eprintln!("{res}");
    assert_eq!(res["config"]["decoder"], false, "{res}");
    assert_eq!(res["config"]["decoderAtLimit"], true, "{res}");
    assert_eq!(res["config"]["encoder"], false, "{res}");
    for codec in ["vp8", "vp9", "h264"] {
        let outcome = &res[codec];
        assert_eq!(
            outcome["errors"],
            serde_json::json!(["EncodingError"]),
            "{codec}: {res}"
        );
        assert_eq!(
            outcome["timestamps"],
            serde_json::json!([]),
            "{codec}: {res}"
        );
        assert_eq!(outcome["flush"], "EncodingError", "{codec}: {res}");
        assert_eq!(outcome["state"], "closed", "{codec}: {res}");
    }
    assert_eq!(res["vp9Control"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["vp9Control"]["timestamps"], serde_json::json!([1000, 34333]), "{res}");
    // The sizes are refused by the look at the headers, before the decoder sees the frames.
    for (case, message) in [
        ("vp9Inter", "The size of a VP9 frame is not supported"),
        ("vp9IntraOnly", "The size of a VP9 frame is not supported"),
        ("vp9Superframe", "The size of a VP9 frame is not supported"),
        ("vp9BadIndex", "The index of a VP9 superframe is not valid"),
    ] {
        let outcome = &res[case];
        assert_eq!(outcome["errors"], serde_json::json!(["EncodingError"]), "{case}: {res}");
        assert_eq!(outcome["messages"], serde_json::json!([message]), "{case}: {res}");
        assert_eq!(outcome["flush"], "EncodingError", "{case}: {res}");
        assert_eq!(outcome["state"], "closed", "{case}: {res}");
        // The frame of the real key frame, at most.
        assert!(outcome["timestamps"].as_array().unwrap().len() <= 1, "{case}: {res}");
    }
    assert_engine_alive(&harness, 2);
}

#[test]
fn pass8c2_webcodecs_decoder_timestamps_and_chunks_without_output() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        const result = {};
        const encoded = await encodeFrames("vp8", 6);
        const inputs = encoded.chunks.map(asInput);

        // Frames have exactly the timestamps of their chunks, however far apart they are
        // and whatever their order is.
        const timestamps = [7200000000, 0, -3600000001, -9000000000000, 9007199254740, 5];
        result.timestamps = await decodeAll(encoded.config, inputs.map((input, i) => ({ ...input, timestamp: timestamps[i] })));
        // The frames of H.264 are output in the order of their timestamps.
        const h264 = await encodeFrames("avc1.42001f", 6);
        const increasing = timestamps.slice().sort((a, b) => a - b);
        result.h264Timestamps = await decodeAll(h264.config, h264.chunks.map(asInput).map((input, i) => ({ ...input, timestamp: increasing[i] })));

        // A frame that is not shown is valid, and has no output: bit 4 of a VP8 frame tag
        // is show_frame.
        const hidden = (input) => { const data = input.data.slice(); data[0] &= ~0x10; return { ...input, data }; };
        result.hiddenDelta = await decodeAll(encoded.config, [inputs[0], hidden(inputs[1])]);
        result.onlyHidden = await decodeAll(encoded.config, [hidden(inputs[0])]);
        // A flush without any chunk resolves as well.
        result.nothing = await decodeAll(encoded.config, []);
        return result;
        "#,
    );
    assert_eq!(res["timestamps"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(
        res["timestamps"]["timestamps"],
        serde_json::json!([
            7200000000i64,
            0,
            -3600000001i64,
            -9000000000000i64,
            9007199254740i64,
            5
        ]),
        "{res}"
    );
    assert_eq!(
        res["h264Timestamps"]["errors"],
        serde_json::json!([]),
        "{res}"
    );
    assert_eq!(
        res["h264Timestamps"]["timestamps"],
        serde_json::json!([
            -9000000000000i64,
            -3600000001i64,
            0,
            5,
            7200000000i64,
            9007199254740i64
        ]),
        "{res}"
    );
    for (case, frames) in [("hiddenDelta", 1), ("onlyHidden", 0), ("nothing", 0)] {
        assert_eq!(res[case]["errors"], serde_json::json!([]), "{case}: {res}");
        assert_eq!(res[case]["flush"], "resolved", "{case}: {res}");
        assert_eq!(
            res[case]["timestamps"].as_array().unwrap().len(),
            frames,
            "{case}: {res}"
        );
    }
}

#[test]
fn pass8c2_webcodecs_video_frame_copy_to_discarded_alpha_and_detached_destination() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run(
        &harness,
        1,
        r#"
        const rgba = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]);
        const frame = new VideoFrame(rgba, { format: "RGBA", codedWidth: 2, codedHeight: 1, timestamp: 0 });
        const opaque = new VideoFrame(frame, { alpha: "discard" });
        const copy = async (source, format) => {
            const bytes = new Uint8Array(source.allocationSize({ format }));
            await source.copyTo(bytes, { format });
            return Array.from(bytes);
        };
        const result = {
            format: opaque.format,
            keptAlpha: await copy(frame, "RGBA"),
            discardedAsRgba: await copy(opaque, "RGBA"),
            discardedAsBgra: await copy(opaque, "BGRA"),
        };
        // A destination that was detached has no bytes to copy to.
        const buffer = new ArrayBuffer(8);
        structuredClone(buffer, { transfer: [buffer] });
        result.detachedLength = buffer.byteLength;
        result.detached = await errorName(() => frame.copyTo(buffer));
        const view = new Uint8Array(new ArrayBuffer(8));
        structuredClone(view.buffer, { transfer: [view.buffer] });
        result.detachedView = await errorName(() => frame.copyTo(view));
        // Frames and audio data are not serializable or transferable yet: both are refused
        // with the error for objects that can not be cloned, and are left intact.
        const audio = new AudioData({ format: "f32", sampleRate: 48000, numberOfFrames: 4, numberOfChannels: 1, timestamp: 0, data: new Float32Array(4) });
        result.cloneFrame = await errorName(() => structuredClone(frame));
        result.transferFrame = await errorName(() => structuredClone(frame, { transfer: [frame] }));
        result.cloneAudio = await errorName(() => structuredClone(audio));
        result.intactAfterClone = [frame.codedWidth, audio.numberOfFrames];
        audio.close();
        frame.close(); opaque.close();
        return result;
        "#,
    );
    // A known gap: the specification makes VideoFrame and AudioData serializable and
    // transferable. Until they are, cloning fails the way it does for every other object
    // that is not serializable, instead of producing something that looks like a frame.
    assert_eq!(res["cloneFrame"], "DataCloneError", "{res}");
    assert_eq!(res["transferFrame"], "DataCloneError", "{res}");
    assert_eq!(res["cloneAudio"], "DataCloneError", "{res}");
    assert_eq!(res["intactAfterClone"], serde_json::json!([2, 4]), "{res}");
    assert_eq!(res["format"], "RGBX", "{res}");
    assert_eq!(
        res["keptAlpha"],
        serde_json::json!([10, 20, 30, 40, 50, 60, 70, 80]),
        "{res}"
    );
    assert_eq!(
        res["discardedAsRgba"],
        serde_json::json!([10, 20, 30, 255, 50, 60, 70, 255]),
        "{res}"
    );
    assert_eq!(
        res["discardedAsBgra"],
        serde_json::json!([30, 20, 10, 255, 70, 60, 50, 255]),
        "{res}"
    );
    assert_eq!(res["detachedLength"], 0, "{res}");
    assert_eq!(res["detached"], "TypeError", "{res}");
    assert_eq!(res["detachedView"], "TypeError", "{res}");
}

#[test]
fn pass8c2_webcodecs_image_decoder_hostile_and_truncated_images() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"
        const png = fromBase64("{PNG_2X2_BASE64}");
        const gif = fromBase64("{GIF_2_FRAMES_BASE64}");
        const outcome = async (type, data) => {{
            const decoder = new ImageDecoder({{ type, data }});
            const decode = await decoder.decode().then((result) => {{
                const size = result.image.codedWidth + "x" + result.image.codedHeight;
                result.image.close();
                return size;
            }}, (e) => e.name);
            const ready = await decoder.tracks.ready.then(() => "resolved", (e) => e.name);
            const completed = await decoder.completed.then(() => "resolved", (e) => e.name);
            const frames = decoder.tracks.selectedTrack ? decoder.tracks.selectedTrack.frameCount : null;
            decoder.close();
            return {{ decode, ready, completed, frames }};
        }};

        const crcTable = Array.from({{ length: 256 }}, (_, n) => {{ for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; }});
        const crc32 = (bytes) => {{ let crc = 0xffffffff; for (const byte of bytes) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8); return (crc ^ 0xffffffff) >>> 0; }};
        const u32 = (value) => [value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
        const pngChunk = (name, data) => {{
            const body = [...name].map((c) => c.charCodeAt(0)).concat(Array.from(data));
            return [...u32(data.length), ...body, ...u32(crc32(body))];
        }};
        // A valid, black PNG with one bit per pixel: small as a file, large when decoded.
        const blackPng = async (width, height) => {{
            const raw = new Uint8Array((Math.ceil(width / 8) + 1) * height);
            const stream = new Blob([raw]).stream().pipeThrough(new CompressionStream("deflate"));
            const idat = new Uint8Array(await new Response(stream).arrayBuffer());
            return new Uint8Array([
                0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
                ...pngChunk("IHDR", [...u32(width), ...u32(height), 1, 0, 0, 0, 0]),
                ...pngChunk("IDAT", idat),
                ...pngChunk("IEND", []),
            ]);
        }};
        const large = await blackPng(9000, 9000);
        const result = {{
            intactPng: await outcome("image/png", png),
            truncatedPng: await outcome("image/png", png.slice(0, 50)),
            headerOnlyPng: await outcome("image/png", png.slice(0, 33)),
            pngWithDamage: await outcome("image/png", png.map((byte, i) => i >= 41 && i < 60 ? byte ^ 0x5a : byte)),
            intactGif: await outcome("image/gif", gif),
            truncatedGif: await outcome("image/gif", gif.slice(0, 40)),
            gifWithoutSecondFrame: await outcome("image/gif", gif.slice(0, gif.length - 12)),
            noise: await outcome("image/png", Uint8Array.from({{ length: 300 }}, (_, i) => (i * 37 + 11) & 0xff)),
            empty: await errorName(() => new ImageDecoder({{ type: "image/gif", data: new Uint8Array(0) }})),
            // 2000x2000 pixels decode to 16 MB.
            mediumPng: await outcome("image/png", await blackPng(2000, 2000)),
            // 9000x9000 pixels would decode to 324 MB, which is more than is allowed.
            largePngBytes: large.length,
            largePng: await outcome("image/png", large),
            // A header that declares 60000x60000 pixels, which would be 14 GB.
            hugeHeader: await outcome("image/png", new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...pngChunk("IHDR", [...u32(60000), ...u32(60000), 8, 6, 0, 0, 0]), ...pngChunk("IDAT", [0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]), ...pngChunk("IEND", [])])),
        }};
        // The decoder still works afterwards.
        result.after = await outcome("image/png", png);
        return result;
        "#
    );
    let res = run(&harness, 1, &body);
    eprintln!("{res}");
    for case in ["intactPng", "after"] {
        assert_eq!(res[case]["decode"], "2x2", "{case}: {res}");
        assert_eq!(res[case]["completed"], "resolved", "{case}: {res}");
    }
    assert_eq!(res["intactGif"]["decode"], "2x1", "{res}");
    assert_eq!(res["intactGif"]["frames"], 2, "{res}");
    assert_eq!(res["mediumPng"]["decode"], "2000x2000", "{res}");
    for case in [
        "truncatedPng",
        "headerOnlyPng",
        "pngWithDamage",
        "truncatedGif",
        "noise",
        "largePng",
        "hugeHeader",
    ] {
        assert_eq!(res[case]["decode"], "EncodingError", "{case}: {res}");
        assert_eq!(res[case]["ready"], "EncodingError", "{case}: {res}");
        // All of the encoded data was there from the start, which is what `completed`
        // is about.
        assert_eq!(res[case]["completed"], "resolved", "{case}: {res}");
        assert!(res[case]["frames"].is_null(), "{case}: {res}");
    }
    assert_eq!(res["empty"], "TypeError", "{res}");
    assert!(res["largePngBytes"].as_u64().unwrap() < 200_000, "{res}");
    // A GIF that ends after its first frame has that one frame, or is refused.
    let partial = &res["gifWithoutSecondFrame"];
    assert!(
        (partial["decode"] == "2x1" && partial["frames"] == 1)
            || partial["decode"] == "EncodingError",
        "{res}"
    );
}

/// Whether GStreamer has an element with this name.
fn has_element(name: &str) -> bool {
    std::process::Command::new("gst-inspect-1.0")
        .args(["--exists", name])
        .status()
        .is_ok_and(|status| status.success())
}

/// Runs the H.264 round trip through every encoder and decoder element that is installed,
/// not only through the preferred ones.
#[test]
fn pass8c2_webcodecs_h264_round_trip_through_every_element() {
    // Every encoder with the preferred decoder, and every decoder with the preferred
    // encoder.
    let paths = [
        ("x264enc", "avdec_h264"),
        ("openh264enc", "avdec_h264"),
        ("vtenc_h264", "avdec_h264"),
        ("x264enc", "openh264dec"),
        ("x264enc", "vtdec"),
        ("openh264enc", "openh264dec"),
        ("vtenc_h264", "vtdec"),
    ];
    let mut ran = Vec::new();
    for (encoder, decoder) in paths {
        if !has_element(encoder) || !has_element(decoder) {
            eprintln!("H.264 path {encoder} -> {decoder}: skipped, not installed");
            continue;
        }
        // The engine is a child process that inherits the environment, and reads the
        // variable once. Tests of this file run one at a time.
        unsafe { std::env::set_var("SERVO_WEBCODECS_ELEMENTS", format!("{encoder},{decoder}")) };
        let harness = LiveServoHarness::start(PAGE);
        unsafe { std::env::remove_var("SERVO_WEBCODECS_ELEMENTS") };
        for (request_id, extra) in [(1, "{}"), (2, r#"{ avc: { format: "annexb" } }"#)] {
            let body = format!(
                r#"const CODEC = "avc1.42001f", ENCODER_EXTRA = {extra}; {VIDEO_ROUND_TRIP}"#
            );
            let res = run(&harness, request_id, &body);
            eprintln!(
                "H.264 path {encoder} -> {decoder} {extra}: {} bytes, first bytes {}",
                res["chunkInfo"]["totalBytes"], res["chunkInfo"]["firstBytes"]
            );
            assert_video_round_trip(&res, "avc1.42001f");
        }
        ran.push((encoder, decoder));
    }
    eprintln!("H.264 paths that passed: {ran:?}");
    assert!(!ran.is_empty(), "no H.264 encoder and decoder is installed");
}

/// Allocation helpers for the garbage-collection pressure tests below.
const GC_HELPERS: &str = r##"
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
    const withTimeout = (promise, what, ms = 30000) => Promise.race([
        promise,
        new Promise((_, reject) => setTimeout(() => reject(new Error("timeout: " + what)), ms)),
    ]);
"##;

/// `reset()` rejects every pending flush promise, also the ones that the page kept no
/// reference to, while the rejections themselves allocate.
#[test]
fn pass8c2_webcodecs_reset_rejects_unreferenced_flush_promises_under_gc_pressure() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"{GC_HELPERS}
        const results = {{}};
        const count = 30000;
        for (const [name, make] of [
            ["videoDecoder", () => {{
                const decoder = new VideoDecoder({{ output() {{}}, error() {{}} }});
                decoder.configure({{ codec: "vp8" }});
                return decoder;
            }}],
            ["audioDecoder", () => {{
                const decoder = new AudioDecoder({{ output() {{}}, error() {{}} }});
                decoder.configure({{ codec: "opus", sampleRate: 48000, numberOfChannels: 1 }});
                return decoder;
            }}],
        ]) {{
            const codec = make();
            let rejected = 0;
            let other = 0;
            for (let i = 0; i < count; i++) {{
                // Nothing keeps the promise that flush() returns.
                codec.flush().then(() => {{ other++; }}, (error) => {{
                    if (error.name === "AbortError") rejected++; else other++;
                    if (rejected % 500 === 0) churn(1);
                }});
            }}
            churn(8);
            codec.reset();
            for (let i = 0; i < 4; i++) {{ churn(4); await nextFrame(); }}
            results[name] = {{ rejected, other, state: codec.state }};
            codec.close();
        }}
        return results;
        "#
    );
    let result = run(&harness, 1, &body);
    for name in ["videoDecoder", "audioDecoder"] {
        assert_eq!(result[name]["other"], 0, "{name}: {result}");
        assert_eq!(result[name]["state"], "unconfigured", "{name}: {result}");
        let rejected = result[name]["rejected"].as_u64().expect("rejected");
        // The first flush may already be with the codec, which then answers it instead.
        assert!(rejected >= 29999, "{name}: {result}");
    }
}

/// An `ImageDecoder` creates its `completed` promise and its track list, with its `ready`
/// promise, before it has a reflector of its own. Pending `decode()` promises that the page
/// kept no reference to are settled one after the other while each result is created.
#[test]
fn pass8c2_webcodecs_image_decoder_promises_survive_gc_pressure() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"{GC_HELPERS}
        const png = fromBase64("{PNG_2X2_BASE64}");
        // Many decoders, created under allocation pressure.
        const decoders = [];
        for (let i = 0; i < 3000; i++) {{
            decoders.push(new ImageDecoder({{ type: "image/png", data: png.slice() }}));
            if (i % 100 === 0) churn(2);
        }}
        churn(8);
        let promises = 0;
        for (const decoder of decoders) {{
            if (decoder.completed instanceof Promise && decoder.tracks.ready instanceof Promise) promises++;
        }}
        await withTimeout(Promise.all(decoders.map((decoder) => decoder.completed)), "completed");
        await withTimeout(Promise.all(decoders.map((decoder) => decoder.tracks.ready)), "ready");
        const tracks = decoders.reduce((sum, decoder) => sum + decoder.tracks.length, 0);
        for (const decoder of decoders) decoder.close();

        // Many decodes on one decoder, pending until the image is established, with
        // nothing keeping their promises.
        const count = 4000;
        const decoder = new ImageDecoder({{ type: "image/png", data: png.slice() }});
        let decoded = 0;
        let failed = 0;
        for (let i = 0; i < count; i++) {{
            decoder.decode({{ frameIndex: i % 2 }}).then((result) => {{
                decoded++;
                result.image.close();
                if (decoded % 200 === 0) churn(1);
            }}, () => {{
                failed++;
                if (failed % 200 === 0) churn(1);
            }});
        }}
        churn(8);
        await withTimeout(decoder.completed, "completed");
        for (let i = 0; i < 4; i++) {{ churn(4); await nextFrame(); }}

        // The same, rejected by reset().
        const other = new ImageDecoder({{ type: "image/png", data: png.slice() }});
        let aborted = 0;
        let settledOtherwise = 0;
        for (let i = 0; i < count; i++) {{
            other.decode().then(() => {{ settledOtherwise++; }}, (error) => {{
                if (error.name === "AbortError") aborted++; else settledOtherwise++;
                if (aborted % 200 === 0) churn(1);
            }});
        }}
        other.reset();
        for (let i = 0; i < 4; i++) {{ churn(4); await nextFrame(); }}
        return {{ promises, tracks, decoded, failed, aborted, settledOtherwise }};
        "#
    );
    let result = run(&harness, 1, &body);
    assert_eq!(result["promises"], 3000, "{result}");
    assert_eq!(result["tracks"], 3000, "{result}");
    // The image has one frame: even frame indices decode, odd ones are out of range.
    assert_eq!(result["decoded"], 2000, "{result}");
    assert_eq!(result["failed"], 2000, "{result}");
    assert_eq!(result["aborted"], 4000, "{result}");
    assert_eq!(result["settledOtherwise"], 0, "{result}");
}

/// Page script that runs while a result is being resolved: resolving a promise with an
/// object reads the object's `then`, and a getter on `Object.prototype` allocates there
/// until the collector has run a full collection.
const THEN_GETTER: &str = r##"
    let thenHits = 0;
    Object.defineProperty(Object.prototype, "then", {
        configurable: true,
        get() {
            if (thenHits++ < 3) {
                let keep = [];
                for (let k = 0; k < 40; k++) keep.push(new ArrayBuffer(32 * 1024 * 1024));
                keep = null;
                let garbage = [];
                for (let i = 0; i < 200000; i++) garbage.push({ i, s: "x" + i, b: new Uint8Array(64) });
            }
            return undefined;
        },
    });
"##;

/// The pending `decode()` promises of an `ImageDecoder`, none of which the page kept, are
/// resolved one after the other, and page script runs while each of them is resolved.
/// Every promise has to stay alive until its turn.
#[test]
fn pass8c2_webcodecs_image_decoder_resolves_unreferenced_decodes_while_page_script_collects() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"{GC_HELPERS}
        const png = fromBase64("{PNG_2X2_BASE64}");
        addEventListener("unhandledrejection", (event) => event.preventDefault());
        {THEN_GETTER}
        try {{
            const decoder = new ImageDecoder({{ data: png, type: "image/png" }});
            for (let i = 0; i < 50; i++) decoder.decode({{ frameIndex: 0 }});
            await new Promise((resolve) => setTimeout(resolve, 1500));
            delete Object.prototype.then;
            churn(4);
            // The decoder still works afterwards.
            const result = await withTimeout(decoder.decode({{ frameIndex: 0 }}), "decode");
            const width = result.image.displayWidth;
            result.image.close();
            return {{ thenHits, width, complete: decoder.complete }};
        }} finally {{
            delete Object.prototype.then;
        }}
        "#
    );
    let result = run(&harness, 1, &body);
    // Each of the 50 results is an object, so that `then` was read for each.
    assert!(result["thenHits"].as_u64().expect("thenHits") >= 50, "{result}");
    assert_eq!(result["width"], 2, "{result}");
    assert_eq!(result["complete"], true, "{result}");
}

/// `reset()` and `close()` reject a very long list of pending flush promises that the page
/// kept no reference to. The rejections allocate enough for the collector to run in the
/// middle of the list.
#[test]
fn pass8c2_webcodecs_reset_and_close_reject_400000_unreferenced_flush_promises() {
    for operation in ["reset", "close"] {
        let harness = LiveServoHarness::start(PAGE);
        let body = format!(
            r#"{GC_HELPERS}
            addEventListener("unhandledrejection", (event) => event.preventDefault());
            const decoder = new VideoDecoder({{ output() {{}}, error() {{}} }});
            decoder.configure({{ codec: "vp8" }});
            for (let i = 0; i < 400000; i++) decoder.flush();
            decoder.{operation}();
            churn(4);
            await new Promise((resolve) => setTimeout(resolve, 500));
            // A promise that the page does watch is settled as usual afterwards.
            const probe = new VideoDecoder({{ output() {{}}, error() {{}} }});
            probe.configure({{ codec: "vp8" }});
            const flushed = probe.flush().then(() => "resolved", (error) => error.name);
            probe.reset();
            const probeResult = await withTimeout(flushed, "flush");
            probe.close();
            return {{ state: decoder.state, probeResult }};
            "#
        );
        let result = run(&harness, 1, &body);
        let state = if operation == "reset" { "unconfigured" } else { "closed" };
        assert_eq!(result["state"], state, "{operation}: {result}");
        assert_eq!(result["probeResult"], "AbortError", "{operation}: {result}");
    }
}

/// A codec that was given work and that the page then lost, without flushing or closing it,
/// does not hold on to its codec implementation: more codecs than a page can have at the
/// same time are used one after the other. That is not immediate: such a codec stays alive
/// until it has been quiet for five seconds, so that its outputs do not depend on when the
/// garbage collector runs. A codec that the page still refers to keeps its implementation,
/// and the state of its stream, all the while.
#[test]
fn pass8c2_webcodecs_abandoned_codecs_are_released() {
    let harness = LiveServoHarness::start(PAGE);
    run_codec(
        &harness,
        1,
        r#"
        const state = { keptChunks: [], keptErrors: [], errors: [], outputs: 0 };
        window.codecTest = state;
        // Kept by the page, in the middle of a stream.
        state.kept = new VideoEncoder({ output: (chunk) => state.keptChunks.push(chunk.type), error: (e) => state.keptErrors.push(e.name) });
        state.kept.configure({ codec: "vp8", width: 64, height: 48 });
        const first = makeFrame(0);
        state.kept.encode(first, { keyFrame: true });
        first.close();
        return {};
        "#,
    );
    // With the one that is kept, a round needs all but one of the codecs that a page can
    // have. No round is possible unless the codecs of the one before are gone.
    for round in 0..3 {
        if round > 0 {
            // The quiet time of the codecs, and the second in which it is added up.
            std::thread::sleep(std::time::Duration::from_secs(7));
        }
        run_codec(
            &harness,
            2 + round,
            r#"
            const state = window.codecTest;
            for (let i = 0; i < 30; i++) {
                const encoder = new VideoEncoder({ output: () => { state.outputs++; }, error: (e) => state.errors.push(i + ": " + e.name) });
                encoder.configure({ codec: "vp8", width: 64, height: 48 });
                for (let k = 0; k < 3; k++) {
                    const frame = makeFrame(k);
                    encoder.encode(frame);
                    frame.close();
                }
            }
            return {};
            "#,
        );
    }
    let res = run_codec(
        &harness,
        5,
        r#"
        const state = window.codecTest;
        await new Promise((resolve) => setTimeout(resolve, 1000));
        // The stream of the codec that was kept goes on where it was.
        const second = makeFrame(1);
        state.kept.encode(second, { keyFrame: false });
        second.close();
        const flush = await settled(state.kept.flush());
        state.kept.close();
        const { errors, outputs, keptChunks, keptErrors } = state;
        return { errors, outputs, keptChunks, keptErrors, flush };
        "#,
    );
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["outputs"], 3 * 30 * 3, "{res}");
    assert_eq!(res["keptChunks"], serde_json::json!(["key", "delta"]), "{res}");
    assert_eq!(res["keptErrors"], serde_json::json!([]), "{res}");
    assert_eq!(res["flush"], "resolved", "{res}");
    assert_engine_alive(&harness, 6);
}

/// The codecs of all the pages of a thread share a limit. Pages that sit on many codecs do
/// not keep it from a page that has none: a codec of theirs that made no progress for ten
/// seconds is reclaimed, which closes it with a `QuotaExceededError`, as
/// <https://w3c.github.io/webcodecs/#resource-reclamation> has it. Codecs that are active
/// are never reclaimed.
#[test]
fn pass8c2_webcodecs_inactive_codecs_are_reclaimed_for_other_globals() {
    let harness = LiveServoHarness::start(PAGE);
    run_codec(
        &harness,
        1,
        r#"
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const newFrame = async () => {
            const frame = document.createElement("iframe");
            frame.srcdoc = "<!doctype html><title>codecs</title>";
            const loaded = new Promise((resolve) => frame.addEventListener("load", resolve, { once: true }));
            document.body.appendChild(frame);
            await loaded;
            return frame.contentWindow;
        };
        // An encoder of the global `inner` that is given work, and neither flushed nor closed.
        const startEncoder = (inner, log) => {
            const encoder = new inner.VideoEncoder({ output: () => { log.outputs++; }, error: (e) => log.errors.push(e.name) });
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            const rgba = new Uint8Array(64 * 48 * 4).fill(128);
            const frame = new inner.VideoFrame(rgba, { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: 0 });
            encoder.encode(frame);
            frame.close();
            return encoder;
        };
        const closedBy = (log) => log.errors.length;

        // Four globals that hold on to thirty-two encoders each: all that the thread has.
        const hoarders = [];
        for (let g = 0; g < 4; g++) {
            const inner = await newFrame();
            const log = { outputs: 0, errors: [] };
            const encoders = [];
            for (let i = 0; i < 32; i++) encoders.push(startEncoder(inner, log));
            hoarders.push({ inner, log, encoders });
            await sleep(50);
        }
        await sleep(200);
        const hoarded = hoarders.map((hoarder) => hoarder.encoders.filter((encoder) => encoder.state === "configured").length);

        // A fifth global gets nothing while the codecs of the others are active.
        const late = await newFrame();
        const refusedLog = { outputs: 0, errors: [] };
        const refused = startEncoder(late, refusedLog);
        await sleep(200);
        const whileActive = { state: refused.state, errors: refusedLog.errors.slice(), closedElsewhere: hoarders.map((hoarder) => closedBy(hoarder.log)) };

        // One of the hoarders keeps one of its codecs busy: that one is not taken.
        const busy = hoarders[0].encoders[0];
        const keepBusy = setInterval(() => {
            const rgba = new Uint8Array(64 * 48 * 4).fill(64);
            const frame = new hoarders[0].inner.VideoFrame(rgba, { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: performance.now() * 1000 | 0 });
            if (busy.state === "configured") busy.encode(frame);
            frame.close();
        }, 500);
        window.codecTest = { hoarders, hoarded, whileActive, late, busy, keepBusy, startEncoder };
        return {};
        "#,
    );
    std::thread::sleep(std::time::Duration::from_millis(11_500));
    let res = run_codec(
        &harness,
        2,
        r#"
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const { hoarders, hoarded, whileActive, late, busy, keepBusy, startEncoder } = window.codecTest;
        // Now the others' codecs are inactive, and the fifth global gets three: each one
        // costs a hoarder one codec.
        const lateLog = { outputs: 0, errors: [] };
        const lateEncoders = [];
        for (let i = 0; i < 3; i++) lateEncoders.push(startEncoder(late, lateLog));
        const flushes = [];
        for (const encoder of lateEncoders) flushes.push(encoder.state === "configured" ? await settled(encoder.flush()) : encoder.state);
        await sleep(200);
        clearInterval(keepBusy);
        const afterWait = {
            flushes, errors: lateLog.errors, outputs: lateLog.outputs,
            closedElsewhere: hoarders.map((hoarder) => hoarder.encoders.filter((encoder) => encoder.state === "closed").length),
            errorsElsewhere: hoarders.map((hoarder) => hoarder.log.errors),
            busy: busy.state,
        };
        for (const hoarder of hoarders) for (const encoder of hoarder.encoders) if (encoder.state !== "closed") encoder.close();
        for (const encoder of lateEncoders) if (encoder.state !== "closed") encoder.close();
        return { hoarded, whileActive, afterWait };
        "#,
    );
    assert_eq!(res["hoarded"], serde_json::json!([32, 32, 32, 32]), "{res}");
    assert_eq!(res["whileActive"]["state"], "closed", "{res}");
    assert_eq!(
        res["whileActive"]["errors"],
        serde_json::json!(["QuotaExceededError"]),
        "{res}"
    );
    assert_eq!(
        res["whileActive"]["closedElsewhere"],
        serde_json::json!([0, 0, 0, 0]),
        "{res}"
    );
    let after = &res["afterWait"];
    assert_eq!(
        after["flushes"],
        serde_json::json!(["resolved", "resolved", "resolved"]),
        "{res}"
    );
    assert_eq!(after["errors"], serde_json::json!([]), "{res}");
    assert!(after["outputs"].as_u64().unwrap() >= 3, "{res}");
    let closed: Vec<u64> = after["closedElsewhere"]
        .as_array()
        .unwrap()
        .iter()
        .map(|count| count.as_u64().unwrap())
        .collect();
    // After a flush a codec lets go of its implementation, so that the three codecs of the
    // fifth global needed between one and three codecs of the others.
    let total: u64 = closed.iter().sum();
    assert!((1..=3).contains(&total), "{res}");
    for (errors, closed) in after["errorsElsewhere"].as_array().unwrap().iter().zip(&closed) {
        let errors = errors.as_array().unwrap();
        assert_eq!(errors.len() as u64, *closed, "{res}");
        assert!(errors.iter().all(|error| error == "QuotaExceededError"), "{res}");
    }
    assert_eq!(after["busy"], "configured", "{res}");
    assert_engine_alive(&harness, 3);
}

/// What a page gets from its codecs does not depend on when the garbage collector runs.
/// Encoders and decoders that the page neither keeps nor flushes deliver every output,
/// although they report their inputs as processed, and have no work left that the page could
/// see, before the outputs arrive.
#[test]
fn pass8c2_webcodecs_unreferenced_codecs_deliver_all_outputs_under_gc_pressure() {
    let harness = LiveServoHarness::start(PAGE);
    let body = format!(
        r#"{GC_HELPERS}
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const errors = [], encoded = [], decoded = [];
        const codecs = 15, inputs = 6;
        // Collections are due between the inputs and the outputs, and in the middle of them.
        const pressure = async () => {{
            for (let n = 0; n < 6; n++) {{ await sleep(5); churn(3); }}
        }};
        const source = await encodeFrames("vp8", inputs);
        const startEncoder = (i) => {{
            const encoder = new VideoEncoder({{ output: () => {{ encoded[i]++; }}, error: (e) => errors.push("encoder " + i + ": " + e.name) }});
            encoder.configure({{ codec: "vp8", width: 64, height: 48 }});
            for (let k = 0; k < inputs; k++) {{
                const frame = makeFrame(k);
                encoder.encode(frame);
                frame.close();
            }}
        }};
        const startDecoder = (i) => {{
            const decoder = new VideoDecoder({{ output: (frame) => {{ decoded[i]++; frame.close(); }}, error: (e) => errors.push("decoder " + i + ": " + e.name) }});
            decoder.configure(source.config);
            for (const chunk of source.chunks) decoder.decode(chunk);
        }};
        for (let i = 0; i < codecs; i++) {{
            encoded.push(0);
            startEncoder(i);
            await pressure();
            decoded.push(0);
            startDecoder(i);
            await pressure();
        }}
        await sleep(2000);
        return {{ errors, encoded, decoded }};
        "#
    );
    let res = run_codec(&harness, 1, &body);
    assert_eq!(res["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["encoded"], serde_json::json!(vec![6; 15]), "{res}");
    assert_eq!(res["decoded"], serde_json::json!(vec![6; 15]), "{res}");
    assert_engine_alive(&harness, 2);
}

/// The same, with a collection at the worst possible moment: an encoder that has taken a
/// large frame, or a decoder that has taken a large chunk, and is still working on the
/// output. The collection is the one that the engine runs when a page that has all the
/// codecs it can have asks for one more.
#[test]
fn pass8c2_webcodecs_unreferenced_codecs_survive_a_collection_before_their_outputs() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_codec(
        &harness,
        1,
        r#"
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const noisyFrame = (width, height, timestamp) => {
            const words = new Uint32Array(width * height);
            for (let i = 0, value = 1; i < words.length; i++) {
                value = (Math.imul(value, 1103515245) + 12345) >>> 0;
                words[i] = value | 0xff000000;
            }
            return new VideoFrame(words.buffer, { format: "RGBA", codedWidth: width, codedHeight: height, timestamp });
        };
        const newFrame = async () => {
            const frame = document.createElement("iframe");
            frame.srcdoc = "<!doctype html><title>codecs</title>";
            const loaded = new Promise((resolve) => frame.addEventListener("load", resolve, { once: true }));
            document.body.appendChild(frame);
            await loaded;
            return frame.contentWindow;
        };
        // Runs `startLost(inner, log)`, which starts a codec and does not keep it, in a
        // page that has thirty-one others, and then asks for one more.
        const trial = async (startLost) => {
            const inner = await newFrame();
            const kept = [];
            const keptErrors = [];
            const start = () => {
                const encoder = new inner.VideoEncoder({ output: () => {}, error: (e) => keptErrors.push(e.name) });
                encoder.configure({ codec: "vp8", width: 64, height: 48 });
                const frame = makeFrame(0);
                encoder.encode(frame);
                frame.close();
                kept.push(encoder);
            };
            for (let i = 0; i < 31; i++) start();
            await sleep(300);
            const log = { outputs: 0, errors: [] };
            startLost(inner, log);
            await sleep(20);
            const before = log.outputs;
            start();
            await sleep(2500);
            for (const encoder of kept) if (encoder.state !== "closed") encoder.close();
            return { before, outputs: log.outputs, errors: log.errors, refused: keptErrors };
        };

        const picture = noisyFrame(3840, 2160, 0);
        const encoder = await trial((inner, log) => {
            const encoder = new inner.VideoEncoder({ output: () => { log.outputs++; }, error: (e) => log.errors.push(e.name) });
            encoder.configure({ codec: "vp8", width: 3840, height: 2160 });
            encoder.encode(picture);
        });

        const chunks = [];
        let config = null;
        const source = new VideoEncoder({ output: (chunk, metadata) => { chunks.push(chunk); config = config || metadata.decoderConfig; }, error: () => {} });
        source.configure({ codec: "vp8", width: 3840, height: 2160 });
        source.encode(picture, { keyFrame: true });
        picture.close();
        await source.flush();
        source.close();
        const data = new Uint8Array(chunks[0].byteLength);
        chunks[0].copyTo(data);
        const decoder = await trial((inner, log) => {
            const decoder = new inner.VideoDecoder({ output: (frame) => { log.outputs++; frame.close(); }, error: (e) => log.errors.push(e.name) });
            decoder.configure(config);
            decoder.decode(new inner.EncodedVideoChunk({ type: "key", timestamp: 0, data }));
        });
        return { encoder, decoder };
        "#,
    );
    eprintln!("outputs before the collection: {res}");
    assert_eq!(res["encoder"]["outputs"], 1, "{res}");
    assert_eq!(res["encoder"]["errors"], serde_json::json!([]), "{res}");
    assert_eq!(res["decoder"]["outputs"], 1, "{res}");
    assert_eq!(res["decoder"]["errors"], serde_json::json!([]), "{res}");
    // The codecs that were not kept still counted, so that there was no room for the one
    // that was asked for.
    for kind in ["encoder", "decoder"] {
        assert_eq!(
            res[kind]["refused"],
            serde_json::json!(["QuotaExceededError"]),
            "{res}"
        );
    }
    assert_engine_alive(&harness, 2);
}

/// Codecs that are in use are not reclaimed because some page kept their thread busy for ten
/// seconds: work that is not finished makes a codec active, and time in which the thread did
/// not get to run does not make one inactive.
#[test]
fn pass8c2_webcodecs_blocking_the_thread_does_not_make_codecs_inactive() {
    let harness = LiveServoHarness::start(PAGE);
    let after_block = run_codec(
        &harness,
        1,
        r#"
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const newFrame = async () => {
            const frame = document.createElement("iframe");
            frame.srcdoc = "<!doctype html><title>codecs</title>";
            const loaded = new Promise((resolve) => frame.addEventListener("load", resolve, { once: true }));
            document.body.appendChild(frame);
            await loaded;
            return frame.contentWindow;
        };
        const newEncoder = (inner, log) => {
            const encoder = new inner.VideoEncoder({ output: () => { log.outputs++; }, error: (e) => log.errors.push(e.name) });
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            return encoder;
        };
        const feed = (inner, encoder, timestamp) => {
            const frame = new inner.VideoFrame(new Uint8Array(64 * 48 * 4).fill(77), { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp });
            if (encoder.state === "configured") encoder.encode(frame);
            frame.close();
        };
        const group = async (count) => {
            const inner = await newFrame();
            const log = { outputs: 0, errors: [] };
            const encoders = [];
            for (let i = 0; i < count; i++) {
                const encoder = newEncoder(inner, log);
                feed(inner, encoder, 0);
                encoders.push(encoder);
            }
            return { inner, log, encoders };
        };
        const closed = (encoders) => encoders.filter((encoder) => encoder.state === "closed").length;
        const block = (ms) => { const until = performance.now() + ms; while (performance.now() < until) {} };

        // A page with thirty-two encoders that are fed all the time, and four pages with
        // twenty-four each that were used once: all that the thread can have.
        const victim = await group(32);
        let timestamp = 1;
        const feeding = setInterval(() => {
            for (const encoder of victim.encoders) feed(victim.inner, encoder, (timestamp++) * 33000);
        }, 300);
        const others = [];
        for (let g = 0; g < 4; g++) others.push(await group(24));
        const late = await newFrame();
        await sleep(1000);

        // The thread is blocked for longer than it takes to be inactive, and then, before
        // anything else runs, another page asks for codecs.
        const ask = (count) => {
            const log = { outputs: 0, errors: [] };
            const encoders = [];
            for (let i = 0; i < count; i++) {
                const encoder = newEncoder(late, log);
                feed(late, encoder, 0);
                encoders.push(encoder);
            }
            return { log, encoders };
        };
        block(10500);
        const first = ask(8);
        await sleep(500);
        const afterBlock = { refused: closed(first.encoders), victim: closed(victim.encoders), others: others.map((other) => closed(other.encoders)) };

        window.codecTest = { victim, others, feeding, ask, closed, block };
        return afterBlock;
        "#,
    );
    assert_eq!(
        after_block,
        serde_json::json!({ "refused": 8, "victim": 0, "others": [0, 0, 0, 0] }),
    );
    std::thread::sleep(std::time::Duration::from_secs(11));
    let res = run_codec(
        &harness,
        2,
        r#"
        const { victim, others, feeding, ask, closed, block } = window.codecTest;
        const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        // Now that the thread has run for long enough, the codecs that were used once are
        // inactive, and make way. The ones that are fed are not touched, although their
        // page has most of them, and neither after the thread was blocked once more.
        block(3000);
        const second = ask(8);
        await sleep(500);
        clearInterval(feeding);
        const afterWait = { refused: closed(second.encoders), victim: closed(victim.encoders), others: others.map((other) => closed(other.encoders)).reduce((sum, count) => sum + count, 0) };
        for (const encoder of [...victim.encoders, ...second.encoders, ...others.flatMap((other) => other.encoders)]) if (encoder.state !== "closed") encoder.close();
        return { afterWait, victimErrors: victim.log.errors };
        "#,
    );
    assert_eq!(
        res["afterWait"],
        serde_json::json!({ "refused": 0, "victim": 0, "others": 8 }),
        "{res}"
    );
    assert_eq!(res["victimErrors"], serde_json::json!([]), "{res}");
    assert_engine_alive(&harness, 3);
}

/// Helpers for the tests that use codecs of several documents.
const DOCUMENT_HELPERS: &str = r#"
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const load = (frame, src) => new Promise((resolve) => {
        frame.addEventListener("load", () => resolve(frame), { once: true });
        frame.src = src;
        if (!frame.isConnected) document.body.appendChild(frame);
    });
    // Gives `encoder` one frame.
    const feed = (encoder) => {
        const frame = new VideoFrame(new Uint8Array(64 * 48 * 4).fill(90), { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: 0 });
        encoder.encode(frame);
        frame.close();
    };
    const newEncoder = (inner = window) => {
        const log = { outputs: 0, errors: [], flush: "none" };
        const encoder = new inner.VideoEncoder({ output: () => { log.outputs++; }, error: (e) => log.errors.push(e.name) });
        encoder.configure({ codec: "vp8", width: 64, height: 48 });
        return { encoder, log };
    };
    // Gives the window `inner` thirty-two encoders that were each given work.
    const hoard = (inner) => {
        inner.codecs = [];
        for (let i = 0; i < 32; i++) {
            const codec = newEncoder(inner);
            feed(codec.encoder);
            inner.codecs.push(codec);
        }
        return inner.codecs;
    };
    // Uses `count` new encoders of this window at the same time.
    const useCodecs = async (count) => {
        const codecs = [];
        for (let i = 0; i < count; i++) {
            const codec = newEncoder();
            feed(codec.encoder);
            codecs.push(codec);
        }
        for (let i = 0; i < 300 && codecs.some(({ log }) => log.outputs + log.errors.length === 0); i++) await sleep(10);
        const result = codecs.map(({ log }) => [log.outputs, ...log.errors].join(" "));
        for (const { encoder } of codecs) if (encoder.state !== "closed") encoder.close();
        return result;
    };
    // What became of the codecs of a window that was restored from the history: each one
    // has to work, or to be closed with an error that the page was told about.
    const inspect = async (inner) => {
        const result = { working: 0, closed: 0, stuck: [] };
        await sleep(300);
        for (const [index, { encoder, log }] of inner.codecs.entries()) {
            if (encoder.state === "closed") {
                if (log.errors.join() === "QuotaExceededError") result.closed++;
                else result.stuck.push([index, "closed", log]);
                continue;
            }
            const before = log.outputs;
            feed(encoder);
            const flush = await Promise.race([settled(encoder.flush()), sleep(3000).then(() => "timeout")]);
            if (flush === "resolved" && log.outputs > before && log.errors.length === 0) result.working++;
            else result.stuck.push([index, flush, log]);
        }
        for (const [index, { log }] of inner.codecs.entries()) {
            if (log.flush === "pending") result.stuck.push([index, "earlier flush", log]);
        }
        return result;
    };
"#;

/// Evaluates `body` with the helpers, and returns what it returns.
fn run_with_documents(
    harness: &LiveServoHarness,
    request_id: u64,
    body: &str,
) -> serde_json::Value {
    run_codec(harness, request_id, &format!("{DOCUMENT_HELPERS} {body}"))
}

/// The parent of a frame can keep the codecs of the frame and use them after it removed the
/// frame. No event of such a codec would ever be handled. They do not get an implementation,
/// and do not take up what the other documents of the thread can have.
#[test]
fn pass8c2_webcodecs_codecs_of_removed_frames_do_not_use_up_codecs() {
    let harness = LiveServoHarness::start(PAGE);
    let res = run_with_documents(
        &harness,
        1,
        r#"
        // Some of the codecs have an implementation when their frame goes away.
        const kept = [];
        for (let f = 0; f < 5; f++) {
            const frame = await load(document.createElement("iframe"), "/?frame" + f);
            for (let i = 0; i < 30; i++) {
                const codec = newEncoder(frame.contentWindow);
                if (i < 3) feed(codec.encoder);
                kept.push(codec);
            }
            frame.remove();
        }
        await sleep(500);
        const thrown = [];
        for (const { encoder } of kept) {
            try {
                encoder.configure({ codec: "vp8", width: 64, height: 48 });
                feed(encoder);
                encoder.flush().catch(() => {});
            } catch (e) { thrown.push(e.name); }
        }
        await sleep(500);
        const whileKept = await useCodecs(32);
        const references = kept.map(({ encoder }) => new WeakRef(encoder));
        kept.length = 0;
        window.codecTest = { references };
        return { thrown, whileKept };
        "#,
    );
    assert_eq!(res["thrown"], serde_json::json!([]), "{res}");
    assert_eq!(res["whileKept"], serde_json::json!(vec!["1"; 32]), "{res}");
    // Nothing keeps the codecs, or through them the documents, alive.
    let alive = run_with_documents(
        &harness,
        2,
        &format!(
            r#"{GC_HELPERS}
            const alive = () => window.codecTest.references.filter((reference) => reference.deref()).length;
            for (let i = 0; i < 40 && alive() > 0; i++) {{
                // Looking at a reference keeps its target alive until the end of the job.
                await sleep(50);
                churn(4);
                // Enough external memory to make a full collection due.
                let buffers = [];
                for (let b = 0; b < 40; b++) buffers.push(new ArrayBuffer(32 << 20));
                buffers = null;
            }}
            return alive();
            "#
        ),
    );
    assert_eq!(alive, 0);
    assert_engine_alive(&harness, 3);
}

/// Codecs of documents in the session history make way for those of other documents, before
/// any codec of a document that is fully active does. A document that is restored finds its
/// codecs working, or closed with an error.
#[test]
fn pass8c2_webcodecs_codecs_of_frames_in_the_session_history_are_reclaimed_first() {
    let harness = LiveServoHarness::start(PAGE);
    run_with_documents(
        &harness,
        1,
        r#"
        const frames = [];
        for (let f = 0; f < 4; f++) {
            const frame = await load(document.createElement("iframe"), "/?frame" + f);
            hoard(frame.contentWindow);
            frames.push(frame);
        }
        await sleep(500);
        // The codecs of the first frame stay, and are going to be inactive. The others go
        // into the history. There they are given more work, which can not be finished.
        for (const frame of frames.slice(1)) {
            const codecs = frame.contentWindow.codecs;
            await load(frame, "/?next");
            await sleep(100);
            for (const { encoder, log } of codecs) {
                feed(encoder);
                log.flush = "pending";
                encoder.flush().then(() => { log.flush = "resolved"; }, (e) => { log.flush = e.name; });
            }
        }
        window.codecTest = { frames };
        return {};
        "#,
    );
    std::thread::sleep(std::time::Duration::from_secs(12));
    let res = run_with_documents(
        &harness,
        2,
        r#"
        const { frames } = window.codecTest;
        const used = await useCodecs(5);
        const active = await inspect(frames[0].contentWindow);
        const restored = [1, 2, 3].map((f) => new Promise((resolve) => frames[f].addEventListener("load", resolve, { once: true })));
        history.go(-3);
        // A frame that is restored does not necessarily load.
        await Promise.race([Promise.all(restored), sleep(2000)]);
        const inspected = [];
        for (const frame of frames.slice(1)) {
            const inner = frame.contentWindow;
            inspected.push(inner.codecs ? await inspect(inner) : inner.location.href);
        }
        return { used, active, inspected };
        "#,
    );
    assert_eq!(res["used"], serde_json::json!(vec!["1"; 5]), "{res}");
    assert_eq!(
        res["active"],
        serde_json::json!({ "working": 32, "closed": 0, "stuck": [] }),
        "{res}"
    );
    let inspected = res["inspected"].as_array().unwrap();
    let count = |key: &str| -> u64 { inspected.iter().map(|w| w[key].as_u64().unwrap()).sum() };
    for window in inspected {
        assert_eq!(window["stuck"], serde_json::json!([]), "{res}");
    }
    assert_eq!((count("working"), count("closed")), (91, 5), "{res}");
    assert_engine_alive(&harness, 3);
}

/// The same for the top-level document, and the frames in it.
#[test]
fn pass8c2_webcodecs_codecs_of_a_page_in_the_session_history_are_reclaimed() {
    let harness = LiveServoHarness::start(PAGE);
    run_with_documents(
        &harness,
        1,
        r#"
        hoard(window);
        window.frames_ = [];
        for (let f = 0; f < 3; f++) {
            const frame = await load(document.createElement("iframe"), "/?frame" + f);
            hoard(frame.contentWindow);
            window.frames_.push(frame);
        }
        await sleep(500);
        for (const { encoder } of window.codecs) feed(encoder);
        setTimeout(() => { location.href = "/?second"; }, 50);
        return {};
        "#,
    );
    std::thread::sleep(std::time::Duration::from_secs(3));
    let second = run_with_documents(
        &harness,
        2,
        r#"
        const used = await useCodecs(5);
        setTimeout(() => history.back(), 50);
        return { search: location.search, used };
        "#,
    );
    assert_eq!(
        second,
        serde_json::json!({ "search": "?second", "used": vec!["1"; 5] })
    );
    std::thread::sleep(std::time::Duration::from_secs(2));
    let res = run_with_documents(
        &harness,
        3,
        r#"
        if (!window.codecs) return { search: location.search, restored: false };
        const inspected = [await inspect(window)];
        for (const frame of window.frames_) inspected.push(await inspect(frame.contentWindow));
        return { search: location.search, restored: true, inspected };
        "#,
    );
    assert_eq!(res["search"], "", "{res}");
    assert_eq!(res["restored"], true, "{res}");
    let inspected = res["inspected"].as_array().unwrap();
    let count = |key: &str| -> u64 { inspected.iter().map(|w| w[key].as_u64().unwrap()).sum() };
    for window in inspected {
        assert_eq!(window["stuck"], serde_json::json!([]), "{res}");
    }
    assert_eq!((count("working"), count("closed")), (123, 5), "{res}");
    assert_engine_alive(&harness, 4);
}
