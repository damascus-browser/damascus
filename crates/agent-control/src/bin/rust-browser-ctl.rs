//! Fast single-line JSON CLI (`rust-browser-ctl`) over the `0600` Instrumentation Bus socket.
//!
//! Usage:
//! `rust-browser-ctl [--bus-socket <path>] [--token-file <path>] <method> [<json_params>]`
//! `rust-browser-ctl [--bus-socket <path>] [--token-file <path>] --json '{"method":"...","params":{...}}'`

use agent_control::{
    BOOTSTRAP_TOKEN_FILENAME, BusClient, resolve_bus_socket_path,
};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::path::{Path, PathBuf};

struct CliArgs {
    bus_socket: Option<PathBuf>,
    token_file: Option<PathBuf>,
    profile_dir: Option<PathBuf>,
    method: Option<String>,
    params_raw: Option<String>,
    json_raw: Option<String>,
}

fn parse_args() -> Result<CliArgs> {
    let mut out = CliArgs {
        bus_socket: None,
        token_file: None,
        profile_dir: None,
        method: None,
        params_raw: None,
        json_raw: None,
    };
    let mut positional = Vec::new();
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
            "--json" => {
                let raw = args.next().context("missing value for --json")?;
                out.json_raw = Some(raw);
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: rust-browser-ctl [--bus-socket <path>] [--token-file <path>] [--profile-dir <dir>] (<method> [<params_json>] | --json <payload>)"
                );
                std::process::exit(0);
            }
            other if other.starts_with("--") => bail!("unknown flag: {other}"),
            other => positional.push(other.to_owned()),
        }
    }

    if out.json_raw.is_none()
        && let Some(first) = positional.first()
    {
        if first.trim_start().starts_with('{') {
            out.json_raw = Some(first.clone());
        } else {
            out.method = Some(first.clone());
            out.params_raw = positional.get(1).cloned();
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
    #[cfg(not(unix))]
    {
        bail!("rust-browser-ctl Unix-socket client requires a Unix platform");
    }

    #[cfg(unix)]
    {
        let cli = parse_args()?;
        let (method, params): (String, Value) = if let Some(raw_json) = cli.json_raw {
            let v: Value = serde_json::from_str(&raw_json).context("invalid --json payload")?;
            let method = v
                .get("method")
                .and_then(Value::as_str)
                .context("missing 'method' in JSON payload")?
                .to_owned();
            let params = v
                .get("params")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            (method, params)
        } else {
            let method = cli
                .method
                .context("missing <method> or --json payload")?;
            let params = match cli.params_raw {
                Some(raw) => serde_json::from_str(&raw).context("invalid JSON params")?,
                None => serde_json::json!({}),
            };
            (method, params)
        };

        let socket_path =
            resolve_bus_socket_path(cli.bus_socket.as_deref(), cli.profile_dir.as_deref());
        let token_path = resolve_token_file(
            cli.token_file.as_deref(),
            &socket_path,
            cli.profile_dir.as_deref(),
        );
        let client = BusClient::from_token_file(socket_path, &token_path)?;
        let resp = client.call(method, params).await?;
        println!("{}", serde_json::to_string(&resp)?);
        if !resp.ok {
            std::process::exit(1);
        }
        Ok(())
    }
}
