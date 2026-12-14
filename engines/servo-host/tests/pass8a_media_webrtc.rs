//! Pass 8A behavioral integration tests for W3C Media Source Extensions (`MediaSource`,
//! `SourceBuffer`, `SourceBufferList`, `ManagedMediaSource` backed by GStreamer `appsrc`),
//! WebRTC (`RTCPeerConnection`, `RTCDataChannel` loopback, fail-closed `navigator.mediaDevices`),
//! Picture-in-Picture, and ECMA-262 Annex B `document.all` (`[[IsHTMLDDA]]`).

use browser_core::{ContainerId, EngineKind, ResolvedTheme, TabId, ViewportSize};
use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceReceiver;

struct TestHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestHttpServer {
    fn start(html: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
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
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            html.len(),
                            html
                        );
                        let _ = sock.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct LiveServoHarness {
    _server: TestHttpServer,
    shell: browser_ipc::ShellControlChannel,
    tab_id: TabId,
    child: Child,
    #[cfg(target_os = "macos")]
    surface_stop: Arc<AtomicBool>,
    #[cfg(target_os = "macos")]
    surface_handle: Option<thread::JoinHandle<()>>,
}

impl LiveServoHarness {
    fn start(html: &'static str) -> Self {
        let server = TestHttpServer::start(html);
        let url = format!("http://127.0.0.1:{}/", server.addr.port());
        let control_server = EngineControlServer::bind().unwrap();
        #[cfg(target_os = "macos")]
        let surface_receiver = MachSurfaceReceiver::bind().unwrap();

        let bin = env!("CARGO_BIN_EXE_servo-host");
        let mut cmd = Command::new(bin);
        cmd.arg("--control-server")
            .arg(control_server.server_name())
            .arg("--ephemeral")
            .arg("--mute-audio")
            .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
            .env("GST_AUDIO_SINK", "fakesink")
            .env("RUST_BROWSER_MUTE_AUDIO", "1")
            .env("ORC_CODE", "backup");
        #[cfg(target_os = "macos")]
        cmd.arg("--surface-server")
            .arg(surface_receiver.service_name());

        let child = cmd.spawn().expect("spawn servo-host");

        #[cfg(target_os = "macos")]
        let surface_stop = Arc::new(AtomicBool::new(false));
        #[cfg(target_os = "macos")]
        let surface_handle = {
            let stop = Arc::clone(&surface_stop);
            Some(thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let _ = surface_receiver.recv_timeout(Some(Duration::from_millis(25)));
                }
            }))
        };

        let shell = control_server.accept().expect("accept servo-host");
        match shell.rx.recv().unwrap() {
            EngineToShell::Ready {
                engine: EngineKind::Servo,
                ..
            } => {}
            other => panic!("expected Ready(Servo), got {other:?}"),
        }

        let tab_id = TabId::new();
        shell
            .tx
            .send(ShellToEngine::Init {
                tab_id,
                container_id: ContainerId::default(),
                viewport: ViewportSize::new(800, 600, 1.0),
                initial_url: url.clone(),
                theme: ResolvedTheme::Light,
            })
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut loaded = false;
        while Instant::now() < deadline {
            match shell.rx.try_recv() {
                Ok(EngineToShell::NavigationChanged { tab_id: tid, nav })
                    if tid == tab_id && nav.url.starts_with(&url) && !nav.is_loading =>
                {
                    loaded = true;
                    break;
                }
                Ok(_) => {}
                Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("ipc error waiting for initial load: {e:?}"),
            }
        }
        assert!(loaded, "initial test page failed to load in time");

        Self {
            _server: server,
            shell,
            tab_id,
            child,
            #[cfg(target_os = "macos")]
            surface_stop,
            #[cfg(target_os = "macos")]
            surface_handle,
        }
    }

    fn eval_js(&self, request_id: u64, script: &str, await_promise: bool) -> serde_json::Value {
        self.shell
            .tx
            .send(ShellToEngine::EvalJs {
                request_id,
                tab_id: self.tab_id,
                script: script.to_owned(),
                await_promise,
            })
            .expect("send EvalJs");

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match self.shell.rx.try_recv() {
                Ok(EngineToShell::JsEvalResult {
                    request_id: rid,
                    tab_id: tid,
                    value_json,
                }) if rid == request_id && tid == self.tab_id => {
                    let raw = value_json.expect("EvalJs returned JS error");
                    let parsed: serde_json::Value =
                        serde_json::from_str(&raw).unwrap_or(serde_json::Value::String(raw));
                    if let serde_json::Value::String(inner) = &parsed
                        && let Ok(inner_json) = serde_json::from_str::<serde_json::Value>(inner)
                    {
                        return inner_json;
                    }
                    return parsed;
                }
                Ok(_) => {}
                Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("ipc error waiting for JsEvalResult({request_id}): {e:?}"),
            }
        }
        panic!("timed out waiting for JsEvalResult({request_id})");
    }
}

impl Drop for LiveServoHarness {
    fn drop(&mut self) {
        let _ = self.shell.tx.send(ShellToEngine::Shutdown);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(target_os = "macos")]
        {
            self.surface_stop.store(true, Ordering::Release);
            if let Some(h) = self.surface_handle.take() {
                let _ = h.join();
            }
        }
    }
}

#[test]
fn pass8a_mse_and_managed_mediasource_fmp4_end_to_end() {
    let html = r#"<!DOCTYPE html>
<html>
<head><title>MSE Test</title></head>
<body>
  <video id="v1" muted></video>
  <video id="v2" muted></video>
</body>
</html>"#;
    let harness = LiveServoHarness::start(html);

    let result = harness.eval_js(
        1,
        r#"(async () => {
            function box(type, payload) {
                const len = 8 + payload.length;
                const out = new Uint8Array(len);
                const dv = new DataView(out.buffer);
                dv.setUint32(0, len);
                for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
                out.set(payload, 8);
                return out;
            }
            function concat(...arrays) {
                const total = arrays.reduce((a, b) => a + b.length, 0);
                const out = new Uint8Array(total);
                let off = 0;
                for (const arr of arrays) { out.set(arr, off); off += arr.length; }
                return out;
            }
            // Build real ISO-BMFF fMP4 init segment (ftyp + moov/mvhd/trak/mdia/mdhd + mvex/trex)
            const ftyp = box("ftyp", new Uint8Array([
                0x69,0x73,0x6f,0x35, 0,0,0,1, 0x69,0x73,0x6f,0x35, 0x64,0x61,0x73,0x68
            ]));
            const mvhdBody = new Uint8Array(96);
            new DataView(mvhdBody.buffer).setUint32(12, 1000); // timescale = 1000
            new DataView(mvhdBody.buffer).setUint32(16, 0);    // duration = 0 (fragmented)
            const mdhdBody = new Uint8Array(24);
            new DataView(mdhdBody.buffer).setUint32(12, 1000); // timescale = 1000
            const trexBody = new Uint8Array(24);
            new DataView(trexBody.buffer).setUint32(4, 1);     // track_ID = 1
            new DataView(trexBody.buffer).setUint32(12, 500);  // default_sample_duration = 500ms
            const moov = box("moov", concat(
                box("mvhd", mvhdBody),
                box("trak", box("mdia", box("mdhd", mdhdBody))),
                box("mvex", box("trex", trexBody))
            ));
            const initSeg = concat(ftyp, moov);

            // Build real fMP4 media fragment (moof/traf/tfhd/tfdt/trun + mdat): 4 samples * 500ms = 2.0s starting at 0.0s
            const tfhdBody = new Uint8Array(8);
            new DataView(tfhdBody.buffer).setUint32(4, 1); // track_ID = 1
            const tfdtBody = new Uint8Array(8);
            new DataView(tfdtBody.buffer).setUint32(4, 0); // baseMediaDecodeTime = 0
            const trunBody = new Uint8Array(8);
            new DataView(trunBody.buffer).setUint32(4, 4); // sample_count = 4 (4 * 500ms = 2.0s)
            const moof = box("moof", box("traf", concat(
                box("tfhd", tfhdBody),
                box("tfdt", tfdtBody),
                box("trun", trunBody)
            )));
            const mdat = box("mdat", new Uint8Array(16));
            const mediaSeg = concat(moof, mdat);

            // 1. Codec support checks via GStreamer registry scanner
            const h264 = MediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E"');
            const vp9 = MediaSource.isTypeSupported('video/webm; codecs="vp9"');
            const opus = MediaSource.isTypeSupported('audio/webm; codecs="opus"');
            const invalid = MediaSource.isTypeSupported('video/mp4; codecs="not_a_real_codec_xyz"');

            // 2. Attach MediaSource via URL.createObjectURL(ms)
            const v1 = document.getElementById("v1");
            const ms = new MediaSource();
            const initialReady = ms.readyState;
            const openPromise = new Promise((resolve) => {
                ms.addEventListener("sourceopen", () => resolve(ms.readyState), { once: true });
            });
            const url = URL.createObjectURL(ms);
            v1.src = url;
            const openedReady = await openPromise;

            const mime = h264 ? 'video/mp4; codecs="avc1.42E01E"' : 'video/webm; codecs="vp9"';
            const sb = ms.addSourceBuffer(mime);
            const sbCount = ms.sourceBuffers.length;

            async function appendAndTrace(buf) {
                const evs = [];
                const done = new Promise((resolve) => {
                    const onStart = () => evs.push("updatestart");
                    const onUpd = () => evs.push("update");
                    const onEnd = () => {
                        evs.push("updateend");
                        sb.removeEventListener("updatestart", onStart);
                        sb.removeEventListener("update", onUpd);
                        resolve(evs);
                    };
                    sb.addEventListener("updatestart", onStart);
                    sb.addEventListener("update", onUpd);
                    sb.addEventListener("updateend", onEnd, { once: true });
                });
                sb.appendBuffer(buf);
                const updatingSync = sb.updating;
                const fired = await done;
                return { updatingSync, updatingAfter: sb.updating, fired };
            }

            const initRes = await appendAndTrace(initSeg);
            const segRes = await appendAndTrace(mediaSeg);

            const bufLen1 = sb.buffered.length;
            const bufStart1 = bufLen1 > 0 ? sb.buffered.start(0) : -1;
            const bufEnd1 = bufLen1 > 0 ? sb.buffered.end(0) : -1;
            const vBufEnd1 = v1.buffered.length > 0 ? v1.buffered.end(0) : -1;

            // Remove middle [0.5, 1.5] -> splits into 2 ranges [0, 0.5] and [1.5, 2.0]
            await new Promise((resolve) => {
                sb.addEventListener("updateend", resolve, { once: true });
                sb.remove(0.5, 1.5);
            });
            const bufLenAfterRemove = sb.buffered.length;
            const splitEnd0 = bufLenAfterRemove >= 2 ? sb.buffered.end(0) : -1;
            const splitStart1 = bufLenAfterRemove >= 2 ? sb.buffered.start(1) : -1;

            // End stream
            const endedPromise = new Promise((resolve) => {
                ms.addEventListener("sourceended", () => resolve(ms.readyState), { once: true });
            });
            ms.endOfStream();
            const endedReady = await endedPromise;
            URL.revokeObjectURL(url);

            // 3. ManagedMediaSource via srcObject
            const v2 = document.getElementById("v2");
            const mms = new ManagedMediaSource();
            const mmsInitialStreaming = mms.streaming;
            const mmsStart = new Promise((resolve) => {
                mms.addEventListener("startstreaming", () => resolve(mms.streaming), { once: true });
            });
            const mmsOpen = new Promise((resolve) => {
                mms.addEventListener("sourceopen", () => resolve(mms.readyState), { once: true });
            });
            v2.srcObject = mms;
            const [mmsStreamingOnOpen, mmsReadyOnOpen] = await Promise.all([mmsStart, mmsOpen]);
            const mmsEnd = new Promise((resolve) => {
                mms.addEventListener("endstreaming", () => resolve(mms.streaming), { once: true });
            });
            mms.endOfStream();
            const mmsStreamingAfterEnd = await mmsEnd;

            return JSON.stringify({
                h264, vp9, opus, invalid,
                initialReady, openedReady, sbCount,
                initRes, segRes,
                bufLen1, bufStart1, bufEnd1, vBufEnd1,
                bufLenAfterRemove, splitEnd0, splitStart1,
                endedReady,
                mmsInitialStreaming, mmsStreamingOnOpen, mmsReadyOnOpen, mmsStreamingAfterEnd,
                mmsInheritsIsTypeSupported: typeof ManagedMediaSource.isTypeSupported === "function",
            });
        })()"#,
        true,
    );

    assert!(
        result["h264"].as_bool().unwrap_or(false) || result["vp9"].as_bool().unwrap_or(false),
        "expected H.264 or VP9 codec supported by GStreamer: {result}"
    );
    assert_eq!(result["opus"], true, "expected Opus supported: {result}");
    assert_eq!(
        result["invalid"], false,
        "invalid codec must return false: {result}"
    );
    assert_eq!(result["initialReady"], "closed");
    assert_eq!(result["openedReady"], "open");
    assert_eq!(result["sbCount"], 1);
    assert_eq!(result["initRes"]["updatingSync"], true);
    assert_eq!(result["initRes"]["updatingAfter"], false);
    assert_eq!(
        result["initRes"]["fired"],
        serde_json::json!(["updatestart", "update", "updateend"])
    );
    assert_eq!(
        result["segRes"]["fired"],
        serde_json::json!(["updatestart", "update", "updateend"])
    );
    assert_eq!(result["bufLen1"], 1, "expected 1 buffered range: {result}");
    assert!((result["bufStart1"].as_f64().unwrap() - 0.0).abs() < 0.01);
    assert!((result["bufEnd1"].as_f64().unwrap() - 2.0).abs() < 0.05);
    assert!((result["vBufEnd1"].as_f64().unwrap() - 2.0).abs() < 0.05);
    assert_eq!(result["bufLenAfterRemove"], 2);
    assert!((result["splitEnd0"].as_f64().unwrap() - 0.5).abs() < 0.01);
    assert!((result["splitStart1"].as_f64().unwrap() - 1.5).abs() < 0.01);
    assert_eq!(result["endedReady"], "ended");
    assert_eq!(result["mmsInitialStreaming"], false);
    assert_eq!(result["mmsStreamingOnOpen"], true);
    assert_eq!(result["mmsReadyOnOpen"], "open");
    assert_eq!(result["mmsStreamingAfterEnd"], false);
    assert_eq!(result["mmsInheritsIsTypeSupported"], true);
}

#[test]
fn pass8a_webrtc_peerconnection_datachannel_loopback_and_mediadevices() {
    let html = r#"<!DOCTYPE html>
<html>
<head><title>WebRTC Test</title></head>
<body><p>WebRTC</p></body>
</html>"#;
    let harness = LiveServoHarness::start(html);

    let result = harness.eval_js(
        2,
        r#"(async () => {
            // 1. RTCPeerConnection + RTCDataChannel loopback via GStreamer webrtcbin + libnice
            const pc1 = new RTCPeerConnection();
            const pc2 = new RTCPeerConnection();
            let sdpHasV0 = false;
            let received = null;
            const trace = [];
            try {
                received = await new Promise(async (resolve, reject) => {
                    const timer = setTimeout(() => resolve("TIMEOUT:" + JSON.stringify(trace)), 6000);
                    let pc1RemoteReady = false;
                    let pc2RemoteReady = false;
                    const pendingForPc1 = [];
                    const pendingForPc2 = [];
                    pc1.onicecandidate = (e) => {
                        trace.push("pc1_ice:" + (e.candidate ? e.candidate.candidate.slice(0, 40) : "null"));
                        if (e.candidate) {
                            if (pc2RemoteReady) {
                                pc2.addIceCandidate(e.candidate).catch((err) => trace.push("pc2_addIce_err:" + err));
                            } else {
                                pendingForPc2.push(e.candidate);
                            }
                        }
                    };
                    pc2.onicecandidate = (e) => {
                        trace.push("pc2_ice:" + (e.candidate ? e.candidate.candidate.slice(0, 40) : "null"));
                        if (e.candidate) {
                            if (pc1RemoteReady) {
                                pc1.addIceCandidate(e.candidate).catch((err) => trace.push("pc1_addIce_err:" + err));
                            } else {
                                pendingForPc1.push(e.candidate);
                            }
                        }
                    };
                    pc1.oniceconnectionstatechange = () => trace.push("pc1_ice_state:" + pc1.iceConnectionState);
                    pc2.oniceconnectionstatechange = () => trace.push("pc2_ice_state:" + pc2.iceConnectionState);
                    pc2.ondatachannel = (e) => {
                        trace.push("pc2_ondatachannel:" + e.channel.label);
                        e.channel.onopen = () => trace.push("pc2_dc_open");
                        e.channel.onmessage = (m) => {
                            trace.push("pc2_msg:" + m.data);
                            clearTimeout(timer);
                            resolve(m.data);
                        };
                    };
                    try {
                    const dc = pc1.createDataChannel("audit");
                    dc.onopen = () => { trace.push("pc1_dc_open"); dc.send("rtc-ok"); };
                    const offer = await pc1.createOffer();
                    trace.push("offer_created:" + (offer ? offer.type : "null"));
                    sdpHasV0 = !!(offer && offer.type === "offer" && offer.sdp && offer.sdp.includes("v=0"));
                    await pc1.setLocalDescription(offer);
                    trace.push("pc1_setLocal_ok");
                    await pc2.setRemoteDescription(offer);
                    pc2RemoteReady = true;
                    for (const c of pendingForPc2) {
                        await pc2.addIceCandidate(c).catch((err) => trace.push("pc2_addIce_err:" + err));
                    }
                    trace.push("pc2_setRemote_ok");
                    const ans = await pc2.createAnswer();
                    trace.push("answer_created:" + (ans ? ans.type : "null"));
                    await pc2.setLocalDescription(ans);
                    trace.push("pc2_setLocal_ok");
                    await pc1.setRemoteDescription(ans);
                    pc1RemoteReady = true;
                    for (const c of pendingForPc1) {
                        await pc1.addIceCandidate(c).catch((err) => trace.push("pc1_addIce_err:" + err));
                    }
                    trace.push("pc1_setRemote_ok");
                    } catch (err) {
                        clearTimeout(timer);
                        resolve("ERROR:" + err + " trace=" + JSON.stringify(trace));
                    }
                });
            } finally {
                pc1.close();
                pc2.close();
            }

            // 2. navigator.mediaDevices surface + fail-closed permission checks
            const md = navigator.mediaDevices;
            const hasGum = !!(md && typeof md.getUserMedia === "function");
            const hasGdm = !!(md && typeof md.getDisplayMedia === "function");
            let gumError = null;
            try {
                await md.getUserMedia({ audio: true });
            } catch (e) {
                gumError = e && e.name ? e.name : String(e);
            }
            let gdmError = null;
            try {
                await md.getDisplayMedia({ video: true });
            } catch (e) {
                gdmError = e && e.name ? e.name : String(e);
            }
            const devices = await md.enumerateDevices();
            const labelsRedacted = Array.isArray(devices) && devices.every((d) => d.label === "" && d.deviceId === "");

            return JSON.stringify({
                sdpHasV0,
                received,
                hasGum,
                hasGdm,
                gumError,
                gdmError,
                labelsRedacted,
            });
        })()"#,
        true,
    );

    assert_eq!(result["sdpHasV0"], true, "expected valid SDP offer: {result}");
    assert_eq!(
        result["received"], "rtc-ok",
        "expected RTCDataChannel loopback payload 'rtc-ok': {result}"
    );
    assert_eq!(result["hasGum"], true);
    assert_eq!(result["hasGdm"], true);
    assert_eq!(result["gumError"], "NotAllowedError");
    assert_eq!(result["gdmError"], "NotAllowedError");
    assert_eq!(result["labelsRedacted"], true);
}

#[test]
fn pass8a_picture_in_picture_and_document_all_annex_b() {
    let html = r#"<!DOCTYPE html>
<html>
<head><title>PiP and Annex B</title></head>
<body>
  <div id="probe-el">hello</div>
  <video id="vid" muted></video>
</body>
</html>"#;
    let harness = LiveServoHarness::start(html);

    let result = harness.eval_js(
        3,
        r#"(async () => {
            // 1. Picture-in-Picture API surface & spec-compliant state errors
            const pipEnabled = document.pictureInPictureEnabled;
            const pipElInitial = document.pictureInPictureElement;
            const vid = document.getElementById("vid");
            const disableInitial = vid.disablePictureInPicture;
            vid.disablePictureInPicture = true;
            const disableAfter = vid.disablePictureInPicture && vid.hasAttribute("disablepictureinpicture");
            let reqDisabledErr = null;
            try {
                await vid.requestPictureInPicture();
            } catch (e) {
                reqDisabledErr = e && e.name ? e.name : String(e);
            }
            vid.disablePictureInPicture = false;
            let reqNoMetaErr = null;
            try {
                await vid.requestPictureInPicture();
            } catch (e) {
                reqNoMetaErr = e && e.name ? e.name : String(e);
            }
            let exitEmptyErr = null;
            try {
                await document.exitPictureInPicture();
            } catch (e) {
                exitEmptyErr = e && e.name ? e.name : String(e);
            }

            // 2. ECMA-262 Annex B document.all ([[IsHTMLDDA]])
            const hasAll = "all" in document;
            const typeofAll = typeof document.all;
            const falsyAll = !document.all;
            const looseEqNull = (document.all == null);
            const looseEqUndef = (document.all == undefined);
            const strictNeNull = (document.all !== null);
            const strictNeUndef = (document.all !== undefined);
            const allLen = document.all.length;
            const firstTag = document.all[0] ? document.all[0].tagName : null;
            const namedProbe = document.all.namedItem("probe-el");
            const namedId = namedProbe ? namedProbe.id : null;
            const sameObject = document.all === document.all;

            return JSON.stringify({
                pipEnabled,
                pipElInitial,
                disableInitial,
                disableAfter,
                reqDisabledErr,
                reqNoMetaErr,
                exitEmptyErr,
                hasAll,
                typeofAll,
                falsyAll,
                looseEqNull,
                looseEqUndef,
                strictNeNull,
                strictNeUndef,
                allLen,
                firstTag,
                namedId,
                sameObject,
            });
        })()"#,
        true,
    );

    assert_eq!(result["pipEnabled"], true);
    assert!(result["pipElInitial"].is_null());
    assert_eq!(result["disableInitial"], false);
    assert_eq!(result["disableAfter"], true);
    assert_eq!(result["reqDisabledErr"], "InvalidStateError");
    assert_eq!(result["reqNoMetaErr"], "InvalidStateError");
    assert_eq!(result["exitEmptyErr"], "InvalidStateError");

    assert_eq!(result["hasAll"], true);
    assert_eq!(result["typeofAll"], "undefined");
    assert_eq!(result["falsyAll"], true);
    assert_eq!(result["looseEqNull"], true);
    assert_eq!(result["looseEqUndef"], true);
    assert_eq!(result["strictNeNull"], true);
    assert_eq!(result["strictNeUndef"], true);
    assert!(result["allLen"].as_u64().unwrap_or(0) >= 4);
    assert_eq!(result["firstTag"], "HTML");
    assert_eq!(result["namedId"], "probe-el");
    assert_eq!(result["sameObject"], true);
}
