//! Out-of-process Servo `v0.9+` renderer daemon (`servo-host`).
//!
//! CLI contract:
//! `servo-host --control-server <ipc-name> [--surface-server <mach-name>] [--privacy-server <ipc-name>] [--privacy-proxy <host:port>] [--sandbox] [--headless]`

use anyhow::{Context, Result, bail};
use servo_host::{ServoHostConfig, run_servo_host_daemon};
use std::env;

fn parse_args() -> Result<ServoHostConfig> {
    let mut args = env::args().skip(1);
    let mut control_server = None;
    let mut surface_server = None;
    let mut privacy_server = None;
    let mut privacy_proxy = None;
    let mut sandbox = false;
    let mut headless = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--control-server" => {
                let val = args
                    .next()
                    .context("missing value for --control-server")?;
                control_server = Some(val);
            }
            "--surface-server" => {
                let val = args
                    .next()
                    .context("missing value for --surface-server")?;
                surface_server = Some(val);
            }
            "--privacy-server" => {
                let val = args
                    .next()
                    .context("missing value for --privacy-server")?;
                privacy_server = Some(val);
            }
            "--privacy-proxy" => {
                let val = args
                    .next()
                    .context("missing value for --privacy-proxy")?;
                privacy_proxy = Some(val);
            }
            "--sandbox" => sandbox = true,
            "--headless" => headless = true,
            other => bail!("unknown servo-host flag: {other}"),
        }
    }

    let control_server =
        control_server.context("missing required --control-server <ipc-name>")?;

    Ok(ServoHostConfig {
        control_server,
        surface_server,
        privacy_server,
        privacy_proxy,
        sandbox,
        headless,
    })
}

fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = parse_args()?;
    run_servo_host_daemon(config)
}
