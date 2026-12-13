use browser_core::SessionSnapshot;
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ProbeHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ProbeHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe http");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let target = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");

                        let (status, headers, body): (&str, Vec<(&str, &str)>, &[u8]) =
                            if target.starts_with("/cd-traversal") {
                                (
                                    "200 OK",
                                    vec![(
                                        "Content-Disposition",
                                        "attachment; filename=\"../../.ssh/authorized_keys\"",
                                    )],
                                    b"PAYLOAD-CD-TRAVERSAL",
                                )
                            } else if target.starts_with("/cd-rfc5987") {
                                (
                                    "200 OK",
                                    vec![(
                                        "Content-Disposition",
                                        "attachment; filename*=UTF-8''..%2F..%2F.ssh%2Fauthorized_keys",
                                    )],
                                    b"PAYLOAD-CD-5987",
                                )
                            } else if target.starts_with("/redir-adblock") {
                                (
                                    "302 Found",
                                    vec![("Location", "http://ads.example.test/evil.exe")],
                                    b"",
                                )
                            } else if target.starts_with("/redir-file") {
                                (
                                    "302 Found",
                                    vec![("Location", "file:///etc/passwd")],
                                    b"",
                                )
                            } else if target.starts_with("/ephemeral-secret") {
                                (
                                    "200 OK",
                                    vec![("Content-Type", "text/html; charset=utf-8")],
                                    b"<!DOCTYPE html><html><head><title>Ephemeral Secret</title></head><body><h1>Secret</h1></body></html>",
                                )
                            } else {
                                (
                                    "200 OK",
                                    vec![("Content-Type", "application/octet-stream")],
                                    b"PAYLOAD-BYTES",
                                )
                            };

                        let mut head = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (k, v) in headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = sock.write_all(head.as_bytes());
                        if !body.is_empty() {
                            let _ = sock.write_all(body);
                        }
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

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.addr.port())
    }
}

impl Drop for ProbeHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn gui_display_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wlr_headless = std::env::var("WLR_BACKENDS")
            .ok()
            .is_some_and(|v| v.contains("headless"));
        has_wayland || has_x11 || has_wlr_headless
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[test]
fn download_path_traversal_proxy_bypass_and_ephemeral_isolation_probes() {
    if !gui_display_available() {
        eprintln!(
            "SKIP(headless-linux): no WAYLAND_DISPLAY/DISPLAY/WLR_BACKENDS=headless for GUI gate2 shell probe (unit probes cover downloads/ephemeral storage)"
        );
        return;
    }
    let server = ProbeHttpServer::start();
    let root = TempDirGuard::new("rb-gate2-shell");
    let nested = root.path().join("sandbox_parent");
    let profile_dir = nested.join("profile");
    let downloads_dir = nested.join("downloads");
    let scenario_path = root.path().join("scenario.json");

    // Put a canary directory next to downloads_dir (`nested/.ssh`) to verify traversal cannot reach it.
    let sibling_ssh = nested.join(".ssh");
    fs::create_dir_all(&sibling_ssh).unwrap();

    let scenario = json!({
        "steps": [
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000 },
            // Path traversal suggested filenames
            { "action": "trigger_download", "url": server.url("/payload1.bin"), "filename": "../../.ssh/authorized_keys" },
            { "action": "trigger_download", "url": server.url("/payload2.bin"), "filename": "..\\..\\.ssh\\authorized_keys" },
            { "action": "trigger_download", "url": server.url("/payload3.bin"), "filename": "%2e%2e%2f.ssh%2fauthorized_keys" },
            { "action": "trigger_download", "url": server.url("/payload4.bin"), "filename": "....//....//etc/passwd" },
            { "action": "trigger_download", "url": server.url("/payload5.bin"), "filename": ".." },
            // Whitespace suggested filename + Content-Disposition traversal
            { "action": "trigger_download", "url": server.url("/cd-traversal"), "filename": "   " },
            { "action": "trigger_download", "url": server.url("/cd-rfc5987") },
            // URL path traversal with no suggested filename
            { "action": "trigger_download", "url": server.url("/%2e%2e%2f.ssh%2fauthorized_keys") },
            // Proxy bypass probes via HTTP 302 redirects
            { "action": "trigger_download", "url": server.url("/redir-adblock"), "filename": "redir_blocked.exe" },
            { "action": "trigger_download", "url": server.url("/redir-file"), "filename": "redir_file.txt" },
            // Ephemeral container tab navigation (must NEVER leak into browser.sqlite or session.json)
            { "action": "open_container_tab", "container": "ephemeral", "url": server.url("/ephemeral-secret") },
            { "action": "wait_for_frames", "min_frames": 1, "timeout_ms": 10000 },
            { "action": "wait_ms", "ms": 7000 },
            { "action": "save_session" },
            { "action": "quit" }
        ]
    });
    fs::write(&scenario_path, serde_json::to_vec_pretty(&scenario).unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_browser-shell");
    let mut child = Command::new(bin)
        .args([
            "--engine",
            "test-renderer",
            "--url",
            "data:text/html,<h1>Public</h1>",
            "--profile-dir",
            profile_dir.to_str().unwrap(),
            "--downloads-dir",
            downloads_dir.to_str().unwrap(),
            "--capture-scenario",
            scenario_path.to_str().unwrap(),
        ])
        .env("RUST_BROWSER_MUTE_AUDIO", "1")
        .env("GST_AUDIO_SINK", "fakesink")
        .env("GST_PLUGIN_FEATURE_RANK", "osxaudiosink:NONE,fakesink:MAX")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn browser-shell");

    let deadline = Instant::now() + Duration::from_secs(45);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(Instant::now() < deadline, "browser-shell timed out");
        thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "browser-shell exited with {status}");

    // 1. Verify NO files escaped into `nested/.ssh` or `nested/` outside `downloads_dir` & `profile_dir`.
    assert_eq!(
        fs::read_dir(&sibling_ssh).unwrap().count(),
        0,
        "download path traversal escaped into sibling .ssh directory!"
    );
    let mut nested_entries: Vec<String> = fs::read_dir(&nested)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    nested_entries.sort();
    assert_eq!(
        nested_entries,
        vec![".ssh", "downloads", "profile"],
        "unexpected files created outside downloads_dir: {nested_entries:?}"
    );

    // 2. Verify all completed downloads in SQLite have `dest_path` strictly inside `downloads_dir`
    //    and redirect-to-adblock + redirect-to-file both FAILED.
    let db_path = profile_dir.join("browser.sqlite");
    let conn = rusqlite::Connection::open(&db_path).expect("open browser.sqlite");

    let mut stmt = conn
        .prepare("SELECT filename, dest_path, state FROM downloads ORDER BY id ASC")
        .unwrap();
    let rows: Vec<(String, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows.len(), 10, "expected 10 download rows, got: {rows:?}");

    let canon_dl = fs::canonicalize(&downloads_dir).unwrap();
    for (fname, dest, state) in &rows {
        let dest_path = PathBuf::from(dest);
        assert_eq!(
            dest_path.parent().and_then(|p| fs::canonicalize(p).ok()).as_deref(),
            Some(canon_dl.as_path()),
            "download dest_path escaped downloads_dir: {dest}"
        );
        assert!(
            !fname.contains("..") && !fname.contains('/') && !fname.contains('\\'),
            "unsanitized filename persisted: {fname:?}"
        );
        if fname.starts_with("redir_blocked") || fname.starts_with("redir_file") {
            assert_eq!(
                state, "failed",
                "proxy-blocked / file:// redirect download {fname} must fail, got {state}"
            );
        } else {
            assert_eq!(
                state, "completed",
                "sanitized download {fname} should complete inside downloads_dir, got {state}"
            );
            assert!(dest_path.is_file(), "expected file on disk: {dest}");
        }
    }

    // 3. Verify ephemeral URL never leaked into `history`, `sessions`, or `session.json`.
    let eph_url = server.url("/ephemeral-secret");
    let hist_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM history WHERE url = ?1",
            [&eph_url],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(hist_count, 0, "ephemeral URL leaked into browser.sqlite history!");

    let sess_json: String = conn
        .query_row("SELECT snapshot_json FROM sessions WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    let snap: SessionSnapshot = serde_json::from_str(&sess_json).unwrap();
    assert!(
        snap.tabs.iter().all(|t| !t.container_id.is_ephemeral() && t.nav.url != eph_url),
        "ephemeral tab leaked into SQLite sessions!"
    );

    let disk_snap: SessionSnapshot =
        serde_json::from_slice(&fs::read(profile_dir.join("session.json")).unwrap()).unwrap();
    assert!(
        disk_snap
            .tabs
            .iter()
            .all(|t| !t.container_id.is_ephemeral() && t.nav.url != eph_url),
        "ephemeral tab leaked into session.json!"
    );
}
