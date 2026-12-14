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
        const frame = () => new VideoFrame(new Uint8Array(64 * 48 * 4).fill(128), { format: "RGBA", codedWidth: 64, codedHeight: 48, timestamp: 0 });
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
            await nextTask();
            const chunksAfterReset = chunks.length;
            await new Promise((resolve) => setTimeout(resolve, 200));
            result.reset.noOutputAfterReset = chunks.length === chunksAfterReset;

            // The encoder can be configured and used again after a reset.
            encoder.configure({ codec: "vp8", width: 64, height: 48 });
            const again = frame();
            encoder.encode(again);
            again.close();
            await encoder.flush();
            result.afterReset = { chunks: chunks.length - chunksAfterReset, type: chunks.length ? chunks[chunks.length - 1].type : null, errors };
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
    assert_eq!(res["reset"]["noOutputAfterReset"], true, "{res}");
    assert_eq!(res["afterReset"]["chunks"], 1, "{res}");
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
