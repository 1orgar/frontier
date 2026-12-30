pub mod adversarial;
pub mod backend;
pub mod ch_backend;
pub mod correlation;
pub mod ingestor;
pub mod ml;
pub mod mmdb;
pub mod models;
pub mod server;
pub mod viterbi;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::Parser;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::backend::{AnalyticsBackend, MemoryBackend};
use crate::ch_backend::ClickHouseBackend;
use crate::ingestor::AnalyticsEngine;
use crate::mmdb::MmdbEnricher;
use crate::server::spawn_analytics_server;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sig(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "frontier-analytics",
    version,
    about = "Headless ClickHouse Native TCP (:9000) HWM Segment Loader, Offline MMDB Enricher & Query-Driven Analytics Engine"
)]
pub struct AnalyticsCli {
    #[arg(
        long,
        env = "FRONTIER_ANALYTICS_LISTEN",
        default_value = "0.0.0.0:9910"
    )]
    pub listen: SocketAddr,

    #[arg(long, env = "FRONTIER_ANALYTICS_TOKEN")]
    pub api_token: Option<String>,

    #[arg(long, env = "FRONTIER_DATA_DIR", default_value = "/var/lib/frontier")]
    pub data_dir: PathBuf,

    /// ClickHouse Native TCP `:9000` endpoint (`host:9000`), or `"memory"` for embedded test mode.
    #[arg(long, env = "CLICKHOUSE_ADDR", default_value = "127.0.0.1:9000")]
    pub clickhouse_addr: String,

    #[arg(long, env = "CLICKHOUSE_DB", default_value = "frontier")]
    pub clickhouse_db: String,

    #[arg(long, env = "CLICKHOUSE_USER", default_value = "default")]
    pub clickhouse_user: String,

    #[arg(long, env = "CLICKHOUSE_PASSWORD", default_value = "")]
    pub clickhouse_password: String,

    #[arg(
        long,
        env = "GEOIP_ASN_MMDB_PATH",
        default_value = "/var/lib/frontier/geoip/asn.mmdb"
    )]
    pub asn_mmdb_path: Option<PathBuf>,

    #[arg(
        long,
        env = "GEOIP_COUNTRY_MMDB_PATH",
        default_value = "/var/lib/frontier/geoip/country.mmdb"
    )]
    pub country_mmdb_path: Option<PathBuf>,

    #[arg(long, env = "INGEST_INTERVAL_SECS", default_value_t = 15)]
    pub ingest_interval_secs: u64,

    #[arg(long, env = "FORENSICS_RETENTION_HOURS", default_value_t = 24)]
    pub forensics_retention_hours: u64,

    #[arg(long, env = "DECISIONS_RETENTION_HOURS", default_value_t = 72)]
    pub decisions_retention_hours: u64,

    /// Optional `frontier` Management API URL (`http://...:9104`) used for `StrategyPlaybook` push / Auto-Sync.
    #[arg(long, env = "FRONTIER_API_URL")]
    pub frontier_api_url: Option<String>,

    #[arg(long, env = "FRONTIER_API_TOKEN")]
    pub frontier_api_token: Option<String>,

    #[arg(long, env = "FRONTIER_ANALYTICS_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
}

pub fn run_analytics_daemon(
    cli: AnalyticsCli,
    external_shutdown: Option<Arc<AtomicBool>>,
) -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cli.log_level)),
        )
        .with_target(false)
        .compact()
        .try_init();

    let shutdown = external_shutdown.unwrap_or_else(|| {
        unsafe {
            libc::signal(libc::SIGINT, on_sig as *const () as libc::sighandler_t);
            libc::signal(libc::SIGTERM, on_sig as *const () as libc::sighandler_t);
        }
        let s = Arc::new(AtomicBool::new(false));
        let w = Arc::clone(&s);
        std::thread::spawn(move || {
            while !w.load(Ordering::Relaxed) {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    w.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        s
    });

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("failed to initialize Tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let mmdb = Arc::new(MmdbEnricher::new(cli.asn_mmdb_path, cli.country_mmdb_path));
        let backend: Arc<dyn AnalyticsBackend> =
            if cli.clickhouse_addr.trim().eq_ignore_ascii_case("memory") {
                Arc::new(MemoryBackend::new().with_mmdb(Arc::clone(&mmdb)))
            } else {
                Arc::new(
                    ClickHouseBackend::new(
                        cli.clickhouse_addr.trim(),
                        cli.clickhouse_db.trim(),
                        cli.clickhouse_user.trim(),
                        cli.clickhouse_password.clone(),
                    )
                    .with_mmdb(Arc::clone(&mmdb)),
                )
            };
        let engine = AnalyticsEngine::new(
            backend,
            mmdb,
            cli.data_dir,
            cli.forensics_retention_hours,
            cli.decisions_retention_hours,
            cli.frontier_api_url,
            cli.frontier_api_token,
        );

        let bg_handle = engine.spawn_background_loop(
            Duration::from_secs(cli.ingest_interval_secs.max(1)),
            Arc::clone(&shutdown),
        );

        let (_bound, srv_handle) = match spawn_analytics_server(
            cli.listen,
            Arc::clone(&engine),
            cli.api_token,
            Arc::clone(&shutdown),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                error!("failed to bind `{}`: {e}", cli.listen);
                shutdown.store(true, Ordering::Relaxed);
                let _ = bg_handle.await;
                return ExitCode::FAILURE;
            }
        };

        while !shutdown.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        info!("shutting down frontier-analytics...");
        let _ = srv_handle.await;
        let _ = bg_handle.await;
        ExitCode::SUCCESS
    })
}
