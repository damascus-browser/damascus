//! Isolated out-of-process `cdm-host` daemon binary.
//!
//! Two-phase startup (Firefox GMP / Damascus zero-network sandbox pattern):
//! 1. **Phase 1 (Pre-Sandbox Bootstrap):** Parse CLI flags, probe optional opt-in Widevine path,
//!    and bind the `0600` Unix domain socket listener inside a validated `0700` directory.
//! 2. **Phase 2 (Fail-Closed Zero-Network Sandbox):** Invoke `cdm_host::apply_cdm_sandbox`
//!    (`browser_ipc::sandbox::apply_renderer_sandbox_with_options` with
//!    `SandboxOptions::zero_network()`) before entering the bounded-concurrency IPC accept loop.

use anyhow::{Context, Result, bail};
use cdm_host::{
    CdmIpcServer, CdmRequest, CdmService, apply_cdm_sandbox, default_widevine_search_paths,
};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Default)]
struct CliArgs {
    socket_path: Option<PathBuf>,
    widevine_path: Option<PathBuf>,
    shutdown_token_env: Option<String>,
    no_sandbox: bool,
    probe_capabilities: bool,
    sandbox_self_test: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut args = CliArgs::default();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                let val = iter
                    .next()
                    .context("missing value for --socket <unix-socket-path>")?;
                args.socket_path = Some(PathBuf::from(val));
            }
            "--widevine-path" => {
                let val = iter
                    .next()
                    .context("missing value for --widevine-path <module-path>")?;
                args.widevine_path = Some(PathBuf::from(val));
            }
            "--shutdown-token-env" => {
                let val = iter
                    .next()
                    .context("missing value for --shutdown-token-env <ENV_VAR>")?;
                args.shutdown_token_env = Some(val);
            }
            "--no-sandbox" => {
                args.no_sandbox = true;
            }
            "--probe-capabilities" => {
                args.probe_capabilities = true;
            }
            "--sandbox-self-test" => {
                args.sandbox_self_test = true;
            }
            "-h" | "--help" => {
                println!(
                    "cdm-host — Damascus isolated Content Decryption Module host\n\n\
                     USAGE:\n\
                       cdm-host --socket <path> [--widevine-path <path>] [--shutdown-token-env <VAR>] [--no-sandbox]\n\
                       cdm-host --probe-capabilities [--widevine-path <path>]\n\
                       cdm-host --sandbox-self-test"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(args)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let args = parse_args()?;

    if args.sandbox_self_test {
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").ok();
        let probe_port = probe_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok().map(|a| a.port()));
        apply_cdm_sandbox(args.widevine_path.as_deref())
            .context("cdm-host --sandbox-self-test failed to activate zero-network OS sandbox")?;
        let audit = browser_ipc::sandbox::run_sandbox_self_test_probes();
        let zero_net = browser_ipc::sandbox::run_zero_network_probes(probe_port);
        drop(probe_listener);
        let report = serde_json::json!({
            "passwd_blocked": audit.passwd_blocked,
            "ssh_blocked": audit.ssh_blocked,
            "direct_network_blocked": audit.direct_network_blocked,
            "zero_network_all_blocked": zero_net.all_blocked(),
            "zero_network": zero_net,
            "detail": audit.detail,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !(audit.passwd_blocked
            && audit.ssh_blocked
            && audit.direct_network_blocked
            && zero_net.all_blocked())
        {
            bail!(
                "cdm-host zero-network sandbox self-test failed: {} | {}",
                audit.detail,
                zero_net.detail
            );
        }
        return Ok(());
    }

    let search_paths = match &args.widevine_path {
        Some(p) => vec![p.clone()],
        None => default_widevine_search_paths(),
    };

    if args.probe_capabilities {
        let mut service = CdmService::new(search_paths, false);
        let (resp, _) = service.handle_request(CdmRequest::QueryCapabilities);
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    let socket_path = args.socket_path.context(
        "either --socket <path>, --probe-capabilities, or --sandbox-self-test is required",
    )?;

    let service = CdmService::new(search_paths, false);
    let mut server = if let Some(var_name) = args.shutdown_token_env.as_deref() {
        let token = std::env::var(var_name)
            .with_context(|| format!("missing shutdown token environment variable '{var_name}'"))?;
        CdmIpcServer::bind_with_shutdown_token(&socket_path, service, token)
    } else {
        CdmIpcServer::bind(&socket_path, service)
    }
    .with_context(|| format!("failed to bind cdm-host socket at {}", socket_path.display()))?;

    if !args.no_sandbox {
        server
            .activate_sandbox(args.widevine_path.as_deref())
            .context("failed to activate zero-network OS sandbox for cdm-host")?;
    }

    server
        .run_until_shutdown()
        .await
        .context("cdm-host IPC server exited with error")
}
