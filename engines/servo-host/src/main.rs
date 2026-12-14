//! Out-of-process Servo `v0.9+` renderer daemon (`servo-host`).
//!
//! CLI contract:
//! `servo-host --control-server <ipc-name> [--surface-server <mach-name>] [--privacy-server <ipc-name>] [--privacy-proxy <host:port>] [--container-dir <path>] [--ephemeral] [--proxy-port <u16>] [--sandbox] [--headless] [--mute-audio]`
//! or `servo-host --sandbox-self-test`.

use anyhow::{Context, Result, bail};
use browser_ipc::sandbox::{SandboxConfig, run_sandbox_self_test};
use servo_host::{ServoHostConfig, run_servo_host_daemon};
use std::backtrace::Backtrace;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CRASH_LOG_BYTES: u64 = 256 * 1024;

fn crash_log_candidates(container_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(dir) = container_dir {
        if let Some(parent) = dir.parent() {
            paths.push(parent.join("renderer-crash.log"));
        }
        // Fallback inside `container_dir` in case OS sandbox restricts writes to `container_dir`.
        paths.push(dir.join("renderer-crash.log"));
    } else {
        paths.push(env::temp_dir().join("rustinet-renderer-crash.log"));
    }
    paths
}

fn append_bounded_crash_log(path: &Path, entry: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let truncate = existing_len.saturating_add(entry.len() as u64) > MAX_CRASH_LOG_BYTES;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    let mut file = opts.open(path)?;
    file.write_all(entry.as_bytes())?;
    file.flush()
}

fn install_panic_crash_hook(container_dir: Option<&Path>) {
    let candidates = crash_log_candidates(container_dir);
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let pid = std::process::id();
        let thread_name = std::thread::current()
            .name()
            .unwrap_or("unnamed")
            .to_owned();
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_owned());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_owned()
        };
        let bt = Backtrace::force_capture();
        let entry = format!(
            "=== servo-host panic ts={ts} pid={pid} thread={thread_name} ===\n\
             location: {location}\n\
             message: {payload}\n\
             backtrace:\n{bt}\n\n"
        );
        let _ = std::io::stderr().write_all(entry.as_bytes());
        for path in &candidates {
            if append_bounded_crash_log(path, &entry).is_ok() {
                break;
            }
        }
        default_hook(info);
    }));
}

enum ParsedCli {
    Run(ServoHostConfig),
    SelfTest(SandboxConfig),
}

fn parse_args_from<I>(args: I) -> Result<ParsedCli>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut control_server = None;
    let mut surface_server = None;
    let mut privacy_server = None;
    let mut privacy_proxy = None;
    let mut sandbox = false;
    let mut headless = false;
    let mut container_dir = None;
    let mut ephemeral = false;
    let mut proxy_port = None;
    let mut mute_audio = false;
    let mut sandbox_self_test = false;
    let mut net_ipc_socket = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--control-server" => {
                let val = iter
                    .next()
                    .context("missing value for --control-server")?;
                control_server = Some(val);
            }
            "--surface-server" => {
                let val = iter
                    .next()
                    .context("missing value for --surface-server")?;
                surface_server = Some(val);
            }
            "--privacy-server" => {
                let val = iter
                    .next()
                    .context("missing value for --privacy-server")?;
                privacy_server = Some(val);
            }
            "--privacy-proxy" => {
                let val = iter
                    .next()
                    .context("missing value for --privacy-proxy")?;
                privacy_proxy = Some(val);
            }
            "--container-dir" => {
                let val = iter
                    .next()
                    .context("missing value for --container-dir")?;
                container_dir = Some(PathBuf::from(val));
            }
            "--ephemeral" => ephemeral = true,
            "--proxy-port" => {
                let val = iter
                    .next()
                    .context("missing value for --proxy-port")?;
                let port = val
                    .parse::<u16>()
                    .with_context(|| format!("invalid --proxy-port value '{val}'"))?;
                if port == 0 {
                    bail!("--proxy-port cannot be 0");
                }
                proxy_port = Some(port);
            }
            "--sandbox" => sandbox = true,
            "--sandbox-self-test" => sandbox_self_test = true,
            "--headless" => headless = true,
            "--mute-audio" => mute_audio = true,
            "--net-ipc-socket" => {
                let val = iter
                    .next()
                    .context("missing value for --net-ipc-socket")?;
                net_ipc_socket = Some(PathBuf::from(val));
            }
            other => bail!("unknown servo-host flag: {other}"),
        }
    }

    if sandbox_self_test {
        return Ok(ParsedCli::SelfTest(SandboxConfig {
            container_dir: if ephemeral { None } else { container_dir },
            proxy_port,
            devtools_port: None,
            extra_read_paths: Vec::new(),
        }));
    }

    let control_server =
        control_server.context("missing required --control-server <ipc-name>")?;

    Ok(ParsedCli::Run(ServoHostConfig {
        control_server,
        surface_server,
        privacy_server,
        privacy_proxy,
        sandbox,
        headless,
        container_dir,
        ephemeral,
        proxy_port,
        mute_audio,
        sandbox_self_test: false,
        net_ipc_socket,
    }))
}

fn ensure_default_gstreamer_plugin_path() {
    let missing = env::var_os("GST_PLUGIN_SYSTEM_PATH_1_0")
        .is_none_or(|v| v.to_string_lossy().trim().is_empty());
    if missing
        && let Some(default_path) = option_env!("SERVO_HOST_DEFAULT_GST_PLUGIN_PATH")
        && !default_path.trim().is_empty()
    {
        // SAFETY: Called once at the very start of `main()` before spawning any threads.
        unsafe {
            env::set_var("GST_PLUGIN_SYSTEM_PATH_1_0", default_path);
        }
    }
}

fn main() -> Result<()> {
    ensure_default_gstreamer_plugin_path();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(
                    "warn,servo_host=info,browser_ipc=info,privacy_broker=info",
                )
            }),
        )
        .init();

    match parse_args_from(env::args().skip(1))? {
        ParsedCli::SelfTest(sandbox_cfg) => {
            let audit = run_sandbox_self_test(&sandbox_cfg)?;
            println!(
                "servo-host sandbox-self-test PASS: enforced={} passwd_blocked={} ssh_blocked={} direct_network_blocked={} detail=\"{}\"",
                audit.enforced,
                audit.passwd_blocked,
                audit.ssh_blocked,
                audit.direct_network_blocked,
                audit.detail
            );
            Ok(())
        }
        ParsedCli::Run(mut config) => {
            // The shell passes the socket both ways; the flag wins over the environment.
            if config.net_ipc_socket.is_none() {
                config.net_ipc_socket = env::var_os("DAMASCUS_NET_IPC_SOCKET")
                    .filter(|path| !path.is_empty())
                    .map(PathBuf::from);
            }
            install_panic_crash_hook(config.container_dir.as_deref());
            run_servo_host_daemon(config)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servo_host_cli_parses_sandbox_container_ephemeral_and_self_test() {
        match parse_args_from([
            "--control-server".to_owned(),
            "ctrl-s".to_owned(),
            "--surface-server".to_owned(),
            "surf-s".to_owned(),
            "--privacy-server".to_owned(),
            "priv-s".to_owned(),
            "--privacy-proxy".to_owned(),
            "127.0.0.1:9000".to_owned(),
            "--container-dir".to_owned(),
            "/tmp/servo-c".to_owned(),
            "--proxy-port".to_owned(),
            "9000".to_owned(),
            "--sandbox".to_owned(),
            "--headless".to_owned(),
            "--mute-audio".to_owned(),
            "--net-ipc-socket".to_owned(),
            "/tmp/servo-c/net.sock".to_owned(),
        ])
        .expect("parse full CLI")
        {
            ParsedCli::Run(cfg) => {
                assert_eq!(cfg.control_server, "ctrl-s");
                assert_eq!(cfg.surface_server.as_deref(), Some("surf-s"));
                assert_eq!(cfg.privacy_server.as_deref(), Some("priv-s"));
                assert_eq!(cfg.privacy_proxy.as_deref(), Some("127.0.0.1:9000"));
                assert_eq!(cfg.container_dir, Some(PathBuf::from("/tmp/servo-c")));
                assert!(!cfg.ephemeral);
                assert_eq!(cfg.proxy_port, Some(9000));
                assert!(cfg.sandbox);
                assert!(cfg.headless);
                assert!(cfg.mute_audio);
                assert_eq!(
                    cfg.net_ipc_socket,
                    Some(PathBuf::from("/tmp/servo-c/net.sock"))
                );
            }
            ParsedCli::SelfTest(_) => panic!("expected Run config"),
        }

        match parse_args_from(["--sandbox-self-test".to_owned()])
            .expect("parse --sandbox-self-test without --control-server")
        {
            ParsedCli::SelfTest(sb) => {
                assert!(sb.container_dir.is_none());
                assert!(sb.proxy_port.is_none());
            }
            ParsedCli::Run(_) => panic!("expected SelfTest config"),
        }

        assert!(parse_args_from(["--sandbox".to_owned()]).is_err());
        assert!(
            parse_args_from([
                "--sandbox-self-test".to_owned(),
                "--proxy-port".to_owned(),
                "0".to_owned()
            ])
            .is_err()
        );
    }

    #[test]
    fn panic_crash_log_appends_and_bounds_file_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let container = dir.path().join("default");
        let candidates = crash_log_candidates(Some(&container));
        assert_eq!(candidates[0], dir.path().join("renderer-crash.log"));
        assert_eq!(candidates[1], container.join("renderer-crash.log"));

        let log_path = &candidates[0];
        append_bounded_crash_log(log_path, "first panic\n").expect("append 1");
        append_bounded_crash_log(log_path, "second panic\n").expect("append 2");
        let text = fs::read_to_string(log_path).expect("read log");
        assert!(text.contains("first panic"));
        assert!(text.contains("second panic"));

        // Exceeding MAX_CRASH_LOG_BYTES rotates cleanly so crash logs stay bounded.
        let big = "x".repeat((MAX_CRASH_LOG_BYTES as usize) - 8);
        append_bounded_crash_log(log_path, &big).expect("append big");
        append_bounded_crash_log(log_path, "rotated entry\n").expect("append rotated");
        let rotated = fs::read_to_string(log_path).expect("read rotated");
        assert_eq!(rotated, "rotated entry\n");
    }
}
