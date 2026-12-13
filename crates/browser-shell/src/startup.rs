//! Parallel non-UI startup prewarming (`BrowserStore`, `PrivacyBroker`, Tokio runtime,
//! and out-of-process `EngineSupervisor`) overlapped with GPUI Metal & AppKit window init.

use crate::automation::ShellCliOptions;
use crate::engine_process::EngineSupervisor;
use crate::storage::{BookmarkEntry, BrowserStore, default_profile_dir};
use crate::tabs::TabManager;
use crate::theme::ThemeManager;
use crate::{Pass2CliOptions, TITLEBAR_HEIGHT, TOOLBAR_HEIGHT};
use agent_control::McpMode;
use anyhow::Context as _;
use browser_core::{ResolvedTheme, TabId, TabLifecycleState, ViewportSize};
use privacy_broker::PrivacyTier;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{error, warn};
use url::Url;

/// Non-UI startup state prewarmed on a background thread in parallel with GPUI Metal/AppKit init.
pub(crate) struct PrewarmedStartup {
    pub(crate) launch_started: Instant,
    pub(crate) profile_dir: PathBuf,
    pub(crate) store: Arc<Mutex<BrowserStore>>,
    pub(crate) bookmarks_cache: Vec<BookmarkEntry>,
    pub(crate) tabs: TabManager,
    pub(crate) mute_all_audio: bool,
    pub(crate) prewarmed_viewport: ViewportSize,
    pub(crate) prewarmed_web_theme: ResolvedTheme,
    pub(crate) supervisor: Option<EngineSupervisor>,
    pub(crate) status_note: String,
    pub(crate) tokio_rt: Arc<tokio::runtime::Runtime>,
}

impl PrewarmedStartup {
    pub(crate) fn spawn(cli: ShellCliOptions) -> std::thread::JoinHandle<Self> {
        std::thread::Builder::new()
            .name("browser-prewarm".to_owned())
            .spawn(move || Self::build(&cli))
            .expect("failed to spawn browser-prewarm thread")
    }

    pub(crate) fn build(cli: &ShellCliOptions) -> Self {
        let launch_started = Instant::now();
        let selection = cli.resolve_engine();
        let initial_url = cli
            .initial_url
            .clone()
            .unwrap_or_else(|| "https://servo.org/".to_owned());

        let profile_dir = cli.profile_dir.clone().unwrap_or_else(default_profile_dir);
        let db_path = profile_dir.join("browser.sqlite");
        let store = match BrowserStore::open(&db_path) {
            Ok(s) => s,
            Err(e) => {
                warn!(?e, path = %db_path.display(), "falling back to in-memory BrowserStore");
                BrowserStore::open_in_memory().expect("in-memory BrowserStore")
            }
        };
        let bookmarks_cache = store.list_bookmarks().unwrap_or_default();

        let restored_tabs = if cli.should_auto_restore() {
            store
                .load_session_snapshot()
                .ok()
                .flatten()
                .filter(|s| !s.tabs.is_empty())
                .map(|snap| TabManager::from_snapshot(snap, selection.as_engine_kind()))
                .or_else(|| {
                    let json_path = profile_dir.join("session.json");
                    TabManager::load_session(&json_path, selection.as_engine_kind())
                        .ok()
                        .filter(|mgr| !mgr.tabs().is_empty())
                })
        } else {
            None
        };

        let mute_all_audio = cli.mute_audio
            || cli.capture_scenario.is_some()
            || cli.bench_json.is_some()
            || cli.smoke_test;

        let mut tabs = restored_tabs
            .unwrap_or_else(|| TabManager::new(selection.as_engine_kind(), initial_url.clone()));
        if mute_all_audio {
            let tab_ids: Vec<TabId> = tabs.tabs().iter().map(|t| t.id).collect();
            for tid in tab_ids {
                tabs.set_muted_tab(tid, true);
            }
        }
        let active_tab_snapshot = tabs.active_tab().clone();
        let initial_tab = active_tab_snapshot.id;
        let initial_container = active_tab_snapshot.container_id.clone();
        let active_initial_url = active_tab_snapshot.nav.url.clone();

        let store = Arc::new(Mutex::new(store));

        let (init_w, init_h) = cli.window_size.unwrap_or((1280, 800));
        let prewarmed_viewport = ViewportSize::new(
            init_w,
            (init_h as f32 - TITLEBAR_HEIGHT - TOOLBAR_HEIGHT).max(1.0) as u32,
            2.0,
        );
        let default_theme_mgr = ThemeManager::new(ResolvedTheme::Dark);
        let prewarmed_web_theme = default_theme_mgr.resolved_web_scheme(
            PrivacyTier::Strict,
            Url::parse(&active_initial_url).ok().as_ref(),
        );

        let (supervisor, status_note) = match EngineSupervisor::start_with_profile(
            selection,
            initial_tab,
            initial_container,
            prewarmed_viewport,
            prewarmed_web_theme,
            active_initial_url,
            Some(&profile_dir),
            mute_all_audio,
        ) {
            Ok(mut sup) => {
                for tab in tabs.tabs().iter().filter(|t| t.id != initial_tab) {
                    let wt = default_theme_mgr.resolved_web_scheme(
                        PrivacyTier::Strict,
                        Url::parse(&tab.nav.url).ok().as_ref(),
                    );
                    let _ = sup.spawn_tab(
                        tab.id,
                        tab.container_id.clone(),
                        wt,
                        tab.nav.url.clone(),
                    );
                    if tab.lifecycle == TabLifecycleState::Parked {
                        sup.set_tab_suspended(tab.id, true);
                    }
                }
                if mute_all_audio {
                    sup.set_mute_audio(true);
                }
                sup.set_active_tab(initial_tab);
                (
                    Some(sup),
                    format!("{:?} connecting…", selection.as_engine_kind()),
                )
            }
            Err(e) => {
                error!(?e, ?selection, "failed to start EngineSupervisor");
                (None, format!("{selection:?} unavailable: {e}"))
            }
        };

        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime for agent-control / keepassxc / rdp"),
        );

        Self {
            launch_started,
            profile_dir,
            store,
            bookmarks_cache,
            tabs,
            mute_all_audio,
            prewarmed_viewport,
            prewarmed_web_theme,
            supervisor,
            status_note,
            tokio_rt,
        }
    }
}

/// Parses shell CLI flags alongside Pass 2 instrumentation / BiDi / MCP / `--ctl` flags.
pub(crate) fn parse_cli_args() -> anyhow::Result<(ShellCliOptions, Pass2CliOptions)> {
    let mut pass2 = Pass2CliOptions::default();
    let mut shell_args = Vec::<String>::new();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "rust-browser-shell options:\n\
                     \x20 --engine <servo|test-renderer>\n\
                     \x20 --url <url>\n\
                     \x20 --profile-dir <dir>\n\
                     \x20 --smoke-test\n\
                     \x20 --no-restore\n\
                     \x20 --no-sandbox\n\
                     \x20 --mute-audio\n\
                     \x20 --safe-mode\n\
                     \x20 --window-size <WxH>\n\
                     \x20 --capture-scenario <file.json>\n\
                     \x20 --bench-json <out.json>\n\
                     \x20 --bus-socket <path>\n\
                     \x20 --token-file <path>\n\
                     \x20 --bidi-port <port>\n\
                     \x20 --mcp-stdio\n\
                     \x20 --mcp-mode <standard|compact>\n\
                     \x20 --ctl <json>"
                );
                std::process::exit(0);
            }
            "--bus-socket" => {
                let val = it.next().context("missing path after --bus-socket")?;
                pass2.bus_socket = Some(PathBuf::from(val));
            }
            "--token-file" => {
                let val = it.next().context("missing path after --token-file")?;
                pass2.token_file = Some(PathBuf::from(val));
            }
            "--bidi-port" => {
                let val = it.next().context("missing port after --bidi-port")?;
                let port = val.parse::<u16>().context("invalid --bidi-port")?;
                pass2.bidi_port = Some(port);
            }
            "--mcp-stdio" => {
                pass2.mcp_stdio = true;
            }
            "--mcp-mode" => {
                let val = it.next().context("missing mode after --mcp-mode")?;
                pass2.mcp_mode = match val.as_str() {
                    "standard" => McpMode::Standard,
                    "compact" => McpMode::Compact,
                    other => anyhow::bail!("invalid --mcp-mode '{other}'; expected standard|compact"),
                };
            }
            "--ctl" => {
                let val = it.next().context("missing JSON payload after --ctl")?;
                pass2.ctl_json = Some(val);
            }
            _ => shell_args.push(arg),
        }
    }
    let shell_cli = ShellCliOptions::parse_from(shell_args)?;
    Ok((shell_cli, pass2))
}
