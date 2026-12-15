//! Shared live `servo-host` test harness (spawns a muted `servo-host` against a local HTTP fixture).
#![allow(dead_code)]

use browser_core::{ContainerId, EngineKind, ResolvedTheme, TabId, ViewportSize};
use browser_ipc::{EngineControlServer, EngineToShell, ShellToEngine};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use browser_ipc::mach_surface::MachSurfaceReceiver;

pub struct TestHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl TestHttpServer {
    pub fn start(html: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen_requests = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            let mut seen_paths = std::collections::HashSet::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let read = sock.read(&mut buf).unwrap_or(0);
                        let request = String::from_utf8_lossy(&buf[..read]);
                        seen_requests.lock().unwrap().push(request.to_string());
                        let path = request.split_whitespace().nth(1).unwrap_or("/");
                        // `/__redirect__?to=URL` redirects to URL, and so does
                        // `/__redirect_after_first__/NAME?to=URL` from the second request
                        // for that path on. `/__no_content_after_first__/NAME` is answered
                        // with 204 No Content from the second request on. Every other path
                        // is answered with the page. If it starts with `/csp/NAME/`, the page
                        // has the Content Security Policy of that name, if there is one.
                        let policy = match path
                            .strip_prefix("/csp/")
                            .and_then(|path| path.split('/').next())
                        {
                            Some("default-none") => {
                                "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'\r\n"
                            }
                            Some("default-self") => {
                                "Content-Security-Policy: default-src 'self' 'unsafe-inline' 'unsafe-eval'\r\n"
                            }
                            Some("connect-self") => {
                                "Content-Security-Policy: connect-src 'self'\r\n"
                            }
                            _ => "",
                        };
                        let no_content = path.starts_with("/__no_content_after_first__/")
                            && !seen_paths.insert(path.to_owned());
                        let redirect_to = path.split_once("?to=").and_then(|(prefix, to)| {
                            if prefix == "/__redirect__" {
                                return Some(to);
                            }
                            if prefix.starts_with("/__redirect_after_first__/") {
                                return (!seen_paths.insert(prefix.to_owned())).then_some(to);
                            }
                            None
                        });
                        let resp = match redirect_to {
                            _ if no_content => "HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".to_owned(),
                            Some(to) => format!(
                                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            ),
                            None => format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{policy}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                                html.len(),
                                html
                            ),
                        };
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
            requests,
        }
    }

    /// The first request for `path`, with its headers.
    pub fn request_for(&self, path: &str) -> Option<String> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .find(|request| request.split_whitespace().nth(1) == Some(path))
            .cloned()
    }

    /// The origin of this server. Two of these servers are two origins of one site, since
    /// they only differ in their ports.
    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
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

pub struct LiveServoHarness {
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
    pub fn start(html: &'static str) -> Self {
        Self::start_with_theme(html, ResolvedTheme::Light)
    }

    pub fn start_with_theme(html: &'static str, theme: ResolvedTheme) -> Self {
        Self::start_with_args_and_engine_env(html, theme, &[], &[])
    }

    /// Like [`Self::start_with_theme`], with additional environment variables for the engine
    /// process only.
    pub fn start_with_engine_env(
        html: &'static str,
        theme: ResolvedTheme,
        engine_env: &[(&str, &str)],
    ) -> Self {
        Self::start_with_args_and_engine_env(html, theme, &[], engine_env)
    }

    /// Like [`Self::start_with_theme`], with extra `servo-host` command-line arguments.
    pub fn start_with_args(html: &'static str, theme: ResolvedTheme, extra_args: &[&str]) -> Self {
        Self::start_with_args_and_engine_env(html, theme, extra_args, &[])
    }

    fn start_with_args_and_engine_env(
        html: &'static str,
        theme: ResolvedTheme,
        extra_args: &[&str],
        engine_env: &[(&str, &str)],
    ) -> Self {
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
            .args(extra_args)
            .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
            .env("GST_AUDIO_SINK", "fakesink")
            .env("RUST_BROWSER_MUTE_AUDIO", "1")
            .env("ORC_CODE", "backup")
            .envs(engine_env.iter().copied());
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
                theme,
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

    /// The server of the test page.
    pub fn server(&self) -> &TestHttpServer {
        &self._server
    }

    /// The tab that this harness drives.
    pub fn tab_id(&self) -> TabId {
        self.tab_id
    }

    /// Sends a shell message to the engine, for what the browser UI does: input, back,
    /// forward, reload and loads of a new URL.
    pub fn send_to_engine(&self, message: ShellToEngine) {
        self.shell.tx.send(message).expect("send to servo-host");
    }

    pub fn eval_js(&self, request_id: u64, script: &str, await_promise: bool) -> serde_json::Value {
        self.shell
            .tx
            .send(ShellToEngine::EvalJs {
                request_id,
                tab_id: self.tab_id,
                script: script.to_owned(),
                await_promise,
            })
            .expect("send EvalJs");

        // Generous: some tests queue hundreds of thousands of operations on purpose, and the
        // machine can be busy. A passing test never waits for it.
        let deadline = Instant::now() + Duration::from_secs(90);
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

    /// Deliver an input event to the page, as the shell does for real user input.
    pub fn send_input(&self, event: browser_core::InputEvent) {
        self.shell
            .tx
            .send(ShellToEngine::Input {
                tab_id: self.tab_id,
                event,
            })
            .expect("send Input");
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

/// Standard (RFC 4648) base64 encoding, used to embed binary media fixtures in test pages.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
