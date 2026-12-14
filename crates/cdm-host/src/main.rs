//! Isolated out-of-process `cdm-host` daemon binary.
//!
//! Two-phase startup (Firefox GMP / Damascus renderer sandbox pattern):
//! 1. **Phase 1 (Pre-Sandbox Bootstrap):** Parse CLI flags, probe optional opt-in Widevine path,
//!    and bind the `0600` Unix domain socket listener.
//! 2. **Phase 2 (Fail-Closed Zero-Network Sandbox):** Invoke `cdm_host::apply_cdm_sandbox`
//!    (`browser_ipc::sandbox::apply_renderer_sandbox` with `proxy_port = None`,
//!    `devtools_port = None`, `container_dir = None`) before entering the IPC accept loop.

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
                       cdm-host --socket <path> [--widevine-path <path>] [--no-sandbox]\n\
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
        apply_cdm_sandbox(args.widevine_path.as_deref())
            .context("cdm-host --sandbox-self-test failed to activate OS sandbox")?;
        let audit = browser_ipc::sandbox::run_sandbox_self_test_probes();
        println!("{}", serde_json::to_string_pretty(&audit)?);
        if !(audit.passwd_blocked && audit.ssh_blocked && audit.direct_network_blocked) {
            bail!(
                "cdm-host zero-network sandbox self-test failed: {}",
                audit.detail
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

    let socket_path = args
        .socket_path
        .context("either --socket <path>, --probe-capabilities, or --sandbox-self-test is required")?;

    let service = CdmService::new(search_paths, false);
    let mut server = CdmIpcServer::bind(&socket_path, service)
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
