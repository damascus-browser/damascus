//! Pass 8C-2A behavioral integration tests for W3C WebCodecs (`media.webcodecs`):
//! - `ImageDecoder`: real PNG / GIF decode into `VideoFrame`s with exact RGBA readback
//! - `VideoFrame` / `AudioData` / `Encoded*Chunk`: buffer ownership, `allocationSize()`,
//!   `copyTo()`, `clone()`, `close()` and strict `InvalidStateError` after close
//! - `AudioEncoder` → `AudioDecoder` (Opus) and `VideoEncoder` → `VideoDecoder` (VP8, H.264)
//!   round-trips through real GStreamer codecs
//! - the JS of the `media.webcodecs` probe in `scripts/compat_audit.py`

mod common;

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
