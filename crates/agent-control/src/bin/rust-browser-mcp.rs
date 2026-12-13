//! Stdio <-> `0600` Unix-socket MCP bridge (`rust-browser-mcp`).
//!
//! Usage:
//! `rust-browser-mcp --bus-socket <path> --token-file <path> --mode standard|compact`

use agent_control::{
    BOOTSTRAP_TOKEN_FILENAME, BusClient, McpMode, init_stdio_tracing, resolve_bus_socket_path,
    serve_mcp_streams,
};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::BufReader;

struct CliArgs {
    bus_socket: Option<PathBuf>,
    token_file: Option<PathBuf>,
    profile_dir: Option<PathBuf>,
    mode: McpMode,
}

fn parse_args() -> Result<CliArgs> {
    let mut out = CliArgs {
        bus_socket: None,
        token_file: None,
        profile_dir: None,
        mode: McpMode::Standard,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bus-socket" => {
                let raw = args.next().context("missing value for --bus-socket")?;
                out.bus_socket = Some(PathBuf::from(raw));
            }
            "--token-file" => {
                let raw = args.next().context("missing value for --token-file")?;
                out.token_file = Some(PathBuf::from(raw));
            }
            "--profile-dir" => {
                let raw = args.next().context("missing value for --profile-dir")?;
                out.profile_dir = Some(PathBuf::from(raw));
            }
            "--mode" => {
                let raw = args.next().context("missing value for --mode")?;
                out.mode = McpMode::from_str(&raw)?;
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: rust-browser-mcp [--bus-socket <path>] [--token-file <path>] [--profile-dir <dir>] [--mode standard|compact]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown flag: {other}"),
        }
    }
    Ok(out)
}

fn resolve_token_file(
    explicit: Option<&Path>,
    bus_socket: &Path,
    profile_dir: Option<&Path>,
) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(dir) = profile_dir {
        return dir.join(BOOTSTRAP_TOKEN_FILENAME);
    }
    if let Some(parent) = bus_socket.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join(BOOTSTRAP_TOKEN_FILENAME);
    }
    PathBuf::from(BOOTSTRAP_TOKEN_FILENAME)
}

#[tokio::main]
async fn main() -> Result<()> {
    init_stdio_tracing();

    #[cfg(not(unix))]
    {
        bail!("rust-browser-mcp Unix-socket bridge requires a Unix platform");
    }

    #[cfg(unix)]
    {
        let cli = parse_args()?;
        let socket_path =
            resolve_bus_socket_path(cli.bus_socket.as_deref(), cli.profile_dir.as_deref());
        let token_path = resolve_token_file(
            cli.token_file.as_deref(),
            &socket_path,
            cli.profile_dir.as_deref(),
        );
        let client = Arc::new(BusClient::from_token_file(socket_path, &token_path)?);
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        serve_mcp_streams(stdin, stdout, cli.mode, client).await
    }
}
