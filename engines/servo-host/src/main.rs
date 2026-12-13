//! Out-of-process Servo `v0.9+` renderer daemon (`servo-host`).
//!
//! CLI contract:
//! `servo-host --control-server <ipc-name> [--surface-server <mach-name>] [--privacy-server <ipc-name>] [--privacy-proxy <host:port>] [--container-dir <path>] [--ephemeral] [--proxy-port <u16>] [--sandbox] [--headless] [--mute-audio]`
//! or `servo-host --sandbox-self-test`.

use anyhow::{Context, Result, bail};
use browser_ipc::sandbox::{SandboxConfig, run_sandbox_self_test};
use servo_host::{ServoHostConfig, run_servo_host_daemon};
use std::env;
use std::path::PathBuf;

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
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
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
        ParsedCli::Run(config) => run_servo_host_daemon(config),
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
}
