//! Pass 8B behavioral integration tests for:
//! - W3C EME (`requestMediaKeySystemAccess`, `MediaKeys`, `MediaKeySession`,
//!   `MediaKeyStatusMap`, `MediaKeyMessageEvent`, `MediaEncryptedEvent`, real ClearKey CDM
//!   and FIPS-197 AES-128-CTR CENC decryption)
//! - Origin Private File System (OPFS) + fail-closed File System Access pickers
//! - CSS Container Queries (`@container`), Container Query Units (`cqw`/`cqh`),
//!   CSS `subgrid` track inheritance, and `@starting-style` (`CSSStartingStyleRule`)
//! - WebGL2 desktop-GL extensions + `WEBGL_lose_context`
//! - Canvas2D `ctx.filter` parsing, `save`/`restore`, and real color filtering
//! - SVG Filter DOM elements (`SVGFilterElement`, `SVGFEGaussianBlurElement`, etc.)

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
                    let raw = value_json.unwrap_or_else(|err| panic!("EvalJs failed: {err}"));
                    return serde_json::from_str(&raw)
                        .unwrap_or_else(|e| panic!("invalid JSON `{raw}`: {e}"));
                }
                Ok(_) => {}
                Err(ipc_channel::TryRecvError::Empty) => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("ipc error waiting for EvalJs: {e:?}"),
            }
        }
        panic!("EvalJs request {request_id} timed out");
    }
}

impl Drop for LiveServoHarness {
    fn drop(&mut self) {
        let _ = self.shell.tx.send(ShellToEngine::Shutdown);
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
fn pass8b_clearkey_aes128_ctr_nist_kat() {
    // NIST SP 800-38A Appendix F.5.1 CTR-AES128.Encrypt/Decrypt known-answer test vector.
    let key: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let iv: [u8; 16] = [
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        0xff,
    ];
    let plaintext: [u8; 32] = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51,
    ];
    let expected_ciphertext: [u8; 32] = [
        0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6,
        0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff,
        0xfd, 0xff,
    ];

    let encrypted = script::clearkey_decrypt_cenc_sample(&key, &iv, &plaintext);
    assert_eq!(encrypted, expected_ciphertext);
    let decrypted = script::clearkey_decrypt_cenc_sample(&key, &iv, &encrypted);
    assert_eq!(decrypted, plaintext);
}

#[test]
fn pass8b_eme_clearkey_full_license_handshake() {
    let harness = LiveServoHarness::start("<!doctype html><html><body><video id='v'></video></body></html>");
    let res = harness.eval_js(
        1,
        r#"
        (async () => {
          const cfg = [{
            initDataTypes: ["keyids", "cenc"],
            videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }],
          }];
          const accessCanonical = await navigator.requestMediaKeySystemAccess("org.w3.clearkey", cfg);
          const accessAlias = await navigator.requestMediaKeySystemAccess("org.w3c.clearkey", cfg);
          const selectedCfg = accessAlias.getConfiguration();
          const mediaKeys = await accessAlias.createMediaKeys();
          const video = document.getElementById("v");
          await video.setMediaKeys(mediaKeys);
          const attached = video.mediaKeys === mediaKeys;

          const session = mediaKeys.createSession("temporary");
          const kidBytes = new Uint8Array([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]);
          const kidB64Url = "AAECAwQFBgcICQoLDA0ODw";
          const keyB64Url = "K34VFiiu0qar9xWICc9PPA"; // 16-byte AES-128 key

          let messageEventType = null;
          let parsedReqKids = null;
          const msgPromise = new Promise((resolve) => {
            session.onmessage = (ev) => {
              messageEventType = ev.messageType;
              const txt = new TextDecoder().decode(ev.message);
              const parsed = JSON.parse(txt);
              parsedReqKids = parsed.kids;
              resolve(true);
            };
          });

          const initData = new TextEncoder().encode(JSON.stringify({ kids: [kidB64Url] }));
          await session.generateRequest("keyids", initData);
          await msgPromise;

          let statusChanged = false;
          const statusPromise = new Promise((resolve) => {
            session.onkeystatuseschange = () => {
              statusChanged = true;
              resolve(true);
            };
          });

          const license = new TextEncoder().encode(JSON.stringify({
            keys: [{ kty: "oct", kid: kidB64Url, k: keyB64Url }],
            type: "temporary",
          }));
          await session.update(license);
          await statusPromise;

          const hasKey = session.keyStatuses.has(kidBytes);
          const keyStatus = session.keyStatuses.get(kidBytes);
          const keyCount = session.keyStatuses.size;

          const closedPromise = session.closed;
          await session.close();
          const closedReason = await closedPromise;

          let widevineRejectedName = null;
          try {
            await navigator.requestMediaKeySystemAccess("com.widevine.alpha", cfg);
          } catch (e) {
            widevineRejectedName = e.name;
          }

          return {
            canonicalSystem: accessCanonical.keySystem,
            aliasSystem: accessAlias.keySystem,
            hasSelectedVideoCap: selectedCfg.videoCapabilities.length > 0,
            attached,
            sessionIdNonEmpty: session.sessionId.length > 0,
            messageEventType,
            parsedReqKids,
            statusChanged,
            hasKey,
            keyStatus,
            keyCount,
            closedReason,
            widevineRejectedName,
          };
        })()
        "#,
        true,
    );

    assert_eq!(res["canonicalSystem"], "org.w3.clearkey", "res={res}");
    assert_eq!(res["aliasSystem"], "org.w3c.clearkey", "res={res}");
    assert_eq!(res["hasSelectedVideoCap"], true, "res={res}");
    assert_eq!(res["attached"], true, "res={res}");
    assert_eq!(res["sessionIdNonEmpty"], true, "res={res}");
    assert_eq!(res["messageEventType"], "license-request", "res={res}");
    assert_eq!(res["parsedReqKids"][0], "AAECAwQFBgcICQoLDA0ODw", "res={res}");
    assert_eq!(res["statusChanged"], true, "res={res}");
    assert_eq!(res["hasKey"], true, "res={res}");
    assert_eq!(res["keyStatus"], "usable", "res={res}");
    assert_eq!(res["keyCount"], 1, "res={res}");
    assert_eq!(res["closedReason"], "closed-by-application", "res={res}");
    assert_eq!(res["widevineRejectedName"], "NotSupportedError", "res={res}");
}

#[test]
fn pass8b_opfs_and_fsa_sandbox() {
    let harness = LiveServoHarness::start("<!doctype html><html><body>ok</body></html>");
    let res = harness.eval_js(
        2,
        r#"
        (async () => {
          const root = await navigator.storage.getDirectory();
          const fh = await root.getFileHandle("notes.txt", { create: true });
          const writable = await fh.createWritable();
          await writable.write("hello");
          await writable.seek(5);
          await writable.write("-opfs");
          await writable.close();

          const file = await fh.getFile();
          const text = await file.text();

          const sub = await root.getDirectoryHandle("nested", { create: true });
          const subFile = await sub.getFileHandle("child.bin", { create: true });
          const resolvedPath = await root.resolve(subFile);
          const sameEntry = await fh.isSameEntry(await root.getFileHandle("notes.txt"));

          await root.removeEntry("notes.txt");
          await root.removeEntry("nested", { recursive: true });

          let removedNotFound = null;
          try {
            await root.getFileHandle("notes.txt");
          } catch (e) {
            removedNotFound = e.name;
          }

          let traversalError = null;
          try {
            await root.getFileHandle("../escape.txt", { create: true });
          } catch (e) {
            traversalError = e.name;
          }

          let pickerError = null;
          try {
            await window.showOpenFilePicker();
          } catch (e) {
            pickerError = e.name;
          }

          return {
            text,
            fileSize: file.size,
            resolvedPath,
            sameEntry,
            removedNotFound,
            traversalError,
            pickerError,
          };
        })()
        "#,
        true,
    );

    assert_eq!(res["text"], "hello-opfs", "res={res}");
    assert_eq!(res["fileSize"], 10, "res={res}");
    assert_eq!(res["resolvedPath"], serde_json::json!(["nested", "child.bin"]), "res={res}");
    assert_eq!(res["sameEntry"], true, "res={res}");
    assert_eq!(res["removedNotFound"], "NotFoundError", "res={res}");
    assert_eq!(res["traversalError"], "TypeError", "res={res}");
    assert_eq!(res["pickerError"], "SecurityError", "res={res}");
}

#[test]
fn pass8b_css_container_queries_units_subgrid_starting_style() {
    let html = r#"<!doctype html>
<html>
<head>
<style id="s">
  body { margin: 0; }
  .cq-wrap { container-type: inline-size; width: 150px; }
  .cq-child { color: rgb(1, 2, 3); width: 50cqw; height: 10px; }
  @container (min-width: 200px) {
    .cq-child { color: rgb(10, 20, 30); }
  }
  .subgrid-outer { display: grid; grid-template-columns: 80px 120px; width: 200px; }
  .subgrid-inner { grid-column: 1 / -1; display: grid; grid-template-columns: subgrid; }
  @starting-style {
    .ss-demo { opacity: 0; }
  }
</style>
</head>
<body>
  <div id="cqWrap" class="cq-wrap"><div id="cqChild" class="cq-child"></div></div>
  <div class="subgrid-outer">
    <div class="subgrid-inner"><div id="sg1"></div><div id="sg2"></div></div>
  </div>
</body>
</html>"#;

    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        3,
        r#"
        (() => {
          const wrap = document.getElementById("cqWrap");
          const child = document.getElementById("cqChild");
          const cSmall = getComputedStyle(child).color;
          const wSmall = child.getBoundingClientRect().width;
          wrap.style.width = "260px";
          const cBig = getComputedStyle(child).color;
          const wBig = child.getBoundingClientRect().width;
          wrap.style.width = "150px";
          const cBack = getComputedStyle(child).color;
          const wBack = child.getBoundingClientRect().width;

          const sg1 = document.getElementById("sg1").getBoundingClientRect().width;
          const sg2 = document.getElementById("sg2").getBoundingClientRect().width;

          const rules = Array.from(document.getElementById("s").sheet.cssRules);
          const hasContainerRule = rules.some((r) => r instanceof CSSContainerRule);
          const hasStartingStyleRule = rules.some((r) => r instanceof CSSStartingStyleRule);

          return {
            cSmall,
            wSmall,
            cBig,
            wBig,
            cBack,
            wBack,
            sg1,
            sg2,
            hasContainerRule,
            hasStartingStyleRule,
          };
        })()
        "#,
        false,
    );

    assert_eq!(res["cSmall"], "rgb(1, 2, 3)", "res={res}");
    assert_eq!(res["cBig"], "rgb(10, 20, 30)", "res={res}");
    assert_eq!(res["cBack"], "rgb(1, 2, 3)", "res={res}");
    let w_small = res["wSmall"].as_f64().unwrap();
    let w_big = res["wBig"].as_f64().unwrap();
    let w_back = res["wBack"].as_f64().unwrap();
    assert!((w_small - 75.0).abs() < 2.0, "wSmall={w_small}, res={res}");
    assert!((w_big - 130.0).abs() < 2.0, "wBig={w_big}, res={res}");
    assert!((w_back - 75.0).abs() < 2.0, "wBack={w_back}, res={res}");
    let sg1 = res["sg1"].as_f64().unwrap();
    let sg2 = res["sg2"].as_f64().unwrap();
    assert!((sg1 - 80.0).abs() < 2.0, "sg1={sg1}, res={res}");
    assert!((sg2 - 120.0).abs() < 2.0, "sg2={sg2}, res={res}");
    assert_eq!(res["hasContainerRule"], true, "res={res}");
    assert_eq!(res["hasStartingStyleRule"], true, "res={res}");
}

#[test]
fn pass8b_webgl2_extensions_canvas_filter_svg_filters() {
    let html = r#"<!doctype html>
<html>
<body>
  <svg width="60" height="40">
    <defs>
      <filter id="f">
        <feGaussianBlur id="blur" stdDeviation="2"></feGaussianBlur>
        <feColorMatrix id="cm" type="saturate" values="0.5"></feColorMatrix>
        <feOffset id="off" dx="2" dy="2"></feOffset>
        <feBlend id="bl" mode="multiply"></feBlend>
        <feMerge id="mg"><feMergeNode id="mn"></feMergeNode></feMerge>
      </filter>
    </defs>
  </svg>
</body>
</html>"#;

    let harness = LiveServoHarness::start(html);
    let res = harness.eval_js(
        4,
        r#"
        (() => {
          try {
          // 1. WebGL2 extensions + WEBGL_lose_context
          const glCanvas = document.createElement("canvas");
          const gl = glCanvas.getContext("webgl2");
          const exts = gl.getSupportedExtensions() || [];
          const hasFloat = !!gl.getExtension("EXT_color_buffer_float");
          const hasFloatBlend = !!gl.getExtension("EXT_float_blend");
          const loseExt = gl.getExtension("WEBGL_lose_context");
          let lostFired = false;
          let restoredFired = false;
          glCanvas.addEventListener("webglcontextlost", () => { lostFired = true; });
          glCanvas.addEventListener("webglcontextrestored", () => { restoredFired = true; });
          loseExt.loseContext();
          const isLostAfterLose = gl.isContextLost();
          loseExt.restoreContext();
          const isLostAfterRestore = gl.isContextLost();

          // 2. Canvas2D filter parsing, save/restore, and real color inversion
          const c2 = document.createElement("canvas");
          c2.width = 16; c2.height = 16;
          const ctx = c2.getContext("2d");
          const defaultFilter = ctx.filter;
          ctx.filter = "blur(2px)";
          const afterBlur = ctx.filter;
          ctx.filter = "not-a-valid-filter(??)";
          const afterInvalid = ctx.filter;
          ctx.save();
          ctx.filter = "invert(100%)";
          ctx.fillStyle = "rgb(10, 20, 30)";
          ctx.fillRect(0, 0, 16, 16);
          const invertedPx = Array.from(ctx.getImageData(8, 8, 1, 1).data);
          ctx.restore();
          const afterRestore = ctx.filter;

          // 3. SVG Filter DOM elements
          const f = document.getElementById("f");
          const blur = document.getElementById("blur");
          blur.setStdDeviation(3, 5);
          const stdDevAttr = blur.getAttribute("stdDeviation");

          return {
            extCount: exts.length,
            hasFloat,
            hasFloatBlend,
            lostFired,
            restoredFired,
            isLostAfterLose,
            isLostAfterRestore,
            defaultFilter,
            afterBlur,
            afterInvalid,
            afterRestore,
            invertedPx,
            svgFilterOk: f instanceof SVGFilterElement,
            svgBlurOk: blur instanceof SVGFEGaussianBlurElement,
            svgColorMatrixOk: document.getElementById("cm") instanceof SVGFEColorMatrixElement,
            svgOffsetOk: document.getElementById("off") instanceof SVGFEOffsetElement,
            svgBlendOk: document.getElementById("bl") instanceof SVGFEBlendElement,
            svgMergeOk: document.getElementById("mg") instanceof SVGFEMergeElement,
            svgMergeNodeOk: document.getElementById("mn") instanceof SVGFEMergeNodeElement,
            stdDevAttr,
          };
          } catch (err) {
            return { error: String(err), name: err && err.name };
          }
        })()
        "#,
        false,
    );

    assert!(
        res["extCount"].as_f64().unwrap_or(0.0) > 5.0,
        "extCount too low or error: res={res}"
    );
    assert_eq!(res["hasFloat"], true, "res={res}");
    assert_eq!(res["hasFloatBlend"], true, "res={res}");
    assert_eq!(res["lostFired"], true, "res={res}");
    assert_eq!(res["restoredFired"], true, "res={res}");
    assert_eq!(res["isLostAfterLose"], true, "res={res}");
    assert_eq!(res["isLostAfterRestore"], false, "res={res}");
    assert_eq!(res["defaultFilter"], "none", "res={res}");
    assert_eq!(res["afterBlur"], "blur(2px)", "res={res}");
    assert_eq!(res["afterInvalid"], "blur(2px)", "res={res}");
    assert_eq!(res["afterRestore"], "blur(2px)", "res={res}");
    let px: Vec<u8> = res["invertedPx"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_f64().unwrap().round() as u8)
        .collect();
    assert_eq!(px, vec![245, 235, 225, 255], "res={res}");
    assert_eq!(res["svgFilterOk"], true, "res={res}");
    assert_eq!(res["svgBlurOk"], true, "res={res}");
    assert_eq!(res["svgColorMatrixOk"], true, "res={res}");
    assert_eq!(res["svgOffsetOk"], true, "res={res}");
    assert_eq!(res["svgBlendOk"], true, "res={res}");
    assert_eq!(res["svgMergeOk"], true, "res={res}");
    assert_eq!(res["svgMergeNodeOk"], true, "res={res}");
    assert_eq!(res["stdDevAttr"], "3 5", "res={res}");
}
