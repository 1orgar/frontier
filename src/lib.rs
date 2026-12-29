pub mod alerts;
pub mod api;
pub mod ban;
pub mod checksum;
pub mod config;
pub mod engine;
pub mod forensics;
pub mod heuristics;
pub mod metrics;
pub mod neural;
pub mod nfqueue;
pub mod nft;
pub mod pacer;
pub mod packet;
pub mod polymorph;
pub mod proxy_proto;
pub mod relay;
pub mod state;
pub mod tls;
pub mod xray;

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use clap::Parser;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::api::{LiveNftTelemetry, spawn_api_server};
use crate::config::{AppConfig, CliArgs};
use crate::engine::FrontierEngine;
use crate::nfqueue::run_nfqueue_worker;
use crate::nft::{NftTableGuard, render_nft_table};
use crate::relay::spawn_l4_relay;

static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);
static TRACING_INIT: Once = Once::new();

extern "C" fn on_unix_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALED.store(true, Ordering::Relaxed);
}

pub fn normalize_cli_args<I: IntoIterator<Item = String>>(raw_args: I) -> Vec<String> {
    raw_args
        .into_iter()
        .map(|arg| {
            if arg == "-config" {
                "--config".to_string()
            } else {
                arg
            }
        })
        .collect()
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            on_unix_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            on_unix_signal as *const () as libc::sighandler_t,
        );
    }
}

/// Primary Frontier daemon entrypoint used by `src/main.rs` and lifecycle integration tests.
pub fn run_frontier_cli<I: IntoIterator<Item = String>>(
    raw_args: I,
    external_shutdown: Option<Arc<AtomicBool>>,
) -> ExitCode {
    let args = normalize_cli_args(raw_args);
    let cli = match CliArgs::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    let mut cfg = match &cli.config {
        Some(path) => match AppConfig::load_from_path(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("frontier configuration error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => AppConfig::default(),
    };

    if let Some(lvl) = &cli.log_level {
        cfg.log_level = lvl.clone();
    }

    if cli.print_nft {
        print!("{}", render_nft_table(&cfg));
        return ExitCode::SUCCESS;
    }

    let log_lvl = cfg.log_level.clone();
    TRACING_INIT.call_once(move || {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&log_lvl));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .compact()
            .try_init();
    });

    let shutdown = external_shutdown.unwrap_or_else(|| {
        install_signal_handlers();
        let s = Arc::new(AtomicBool::new(false));
        let watcher = Arc::clone(&s);
        std::thread::spawn(move || {
            while !watcher.load(Ordering::Relaxed) {
                if SHUTDOWN_SIGNALED.load(Ordering::Relaxed) {
                    watcher.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        s
    });

    let engine = FrontierEngine::new(cfg.clone());

    // 1. Apply isolated `table ip <table_name>` when NFQUEUE + auto_nft are enabled
    let nft_active = cfg.nfqueue.enabled && cfg.nfqueue.auto_nft;
    let mut nft_guard = if nft_active {
        match NftTableGuard::apply(&cfg) {
            Ok(g) => Some(g),
            Err(e) => {
                error!("{e}");
                shutdown.store(true, Ordering::Relaxed);
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    // 1b. Spawn asynchronous kernel nftables ban-set & JSON persistence sync worker + Telegram/Webhook alerter
    let mut bg_handles = Vec::new();
    bg_handles.push(
        engine
            .bans
            .spawn_sync_worker(&cfg, nft_active, Arc::clone(&shutdown)),
    );
    bg_handles.push(alerts::spawn_alert_watcher(
        Arc::clone(&engine),
        Arc::clone(&shutdown),
    ));
    bg_handles.push(forensics::spawn_forensics_worker(
        Arc::clone(&engine),
        Arc::clone(&shutdown),
    ));

    // 2. Start dedicated Management REST API & Prometheus `/metrics` server
    if cfg.observability.enabled {
        let tel = Arc::new(LiveNftTelemetry::new(
            cfg.nfqueue.table_name.clone(),
            cfg.nfqueue.enabled && cfg.nfqueue.auto_nft,
        ));
        match spawn_api_server(
            cfg.observability.listen,
            Arc::clone(&engine),
            tel,
            Arc::clone(&shutdown),
        ) {
            Ok((_addr, h)) => bg_handles.push(h),
            Err(e) => {
                error!(
                    "failed to bind observability server `{}`: {e}",
                    cfg.observability.listen
                );
                shutdown.store(true, Ordering::Relaxed);
                return ExitCode::FAILURE;
            }
        }
    }

    // 3. Start optional L4 TCP Relay with PROXY protocol v1/v2 support
    if cfg.proxy_protocol.relay.enabled {
        match spawn_l4_relay(
            cfg.proxy_protocol.relay.listen,
            cfg.proxy_protocol.relay.upstream,
            Arc::clone(&engine),
            Arc::clone(&shutdown),
        ) {
            Ok((_addr, h)) => bg_handles.push(h),
            Err(e) => {
                error!(
                    "failed to bind L4 relay `{}`: {e}",
                    cfg.proxy_protocol.relay.listen
                );
                shutdown.store(true, Ordering::Relaxed);
                return ExitCode::FAILURE;
            }
        }
    }

    // 4. Run primary NFQUEUE worker (or wait for shutdown in relay-only / API-only mode)
    let exit_code = if cfg.nfqueue.enabled {
        match run_nfqueue_worker(Arc::clone(&engine), Arc::clone(&shutdown)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!("{e}");
                ExitCode::FAILURE
            }
        }
    } else {
        info!("NFQUEUE disabled; running L4 Relay / Management API mode");
        let boot = Instant::now();
        while !shutdown.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
            let now_ms = boot.elapsed().as_millis() as u64;
            let _ = engine.sweep_expired_flows(now_ms);
        }
        ExitCode::SUCCESS
    };

    info!("shutting down frontier cleanly...");
    shutdown.store(true, Ordering::Relaxed);
    if let Some(mut g) = nft_guard.take() {
        g.teardown();
    }
    for h in bg_handles {
        let _ = h.join();
    }
    exit_code
}
