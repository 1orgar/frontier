pub mod forensics;
pub mod intelligence;
pub mod protocol;
pub mod transport;
pub mod upstream;

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::Parser;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::transport::{
    McpHttpConfig, parse_trusted_proxies, run_stdio_loop, spawn_mcp_http_server,
};
use crate::upstream::ReadOnlyUpstream;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sig(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "frontier-mcp",
    version,
    about = "Read-Only Model Context Protocol (MCP) Telemetry & Intelligence Server for Frontier"
)]
pub struct McpCli {
    /// Streamable HTTP listen address (`POST /mcp`, `GET /healthz`). Ignored when `--stdio` is set.
    #[arg(long, env = "FRONTIER_MCP_LISTEN", default_value = "127.0.0.1:9920")]
    pub listen: SocketAddr,

    /// Run MCP over newline-delimited JSON-RPC `stdin`/`stdout` instead of Streamable HTTP.
    #[arg(long, env = "FRONTIER_MCP_STDIO", default_value_t = false)]
    pub stdio: bool,

    /// Optional Bearer / `X-API-Key` token protecting `POST /mcp` in Streamable HTTP mode.
    #[arg(long, env = "FRONTIER_MCP_TOKEN")]
    pub mcp_token: Option<String>,

    /// Comma-separated allowed browser `Origin` values in addition to `localhost` / `127.0.0.1`.
    #[arg(long, env = "FRONTIER_MCP_ALLOWED_ORIGINS")]
    pub allowed_origins: Option<String>,

    /// Require `MCP-Session-Id` header on all non-`initialize` Streamable HTTP requests.
    #[arg(long, env = "FRONTIER_MCP_REQUIRE_SESSION", default_value_t = false)]
    pub require_session: bool,

    /// Maximum unauthorized requests per IP within `--auth-window-secs` before locking out the IP (`0` disables lockout).
    #[arg(long, env = "FRONTIER_MCP_AUTH_MAX_FAILURES", default_value_t = 5)]
    pub auth_max_failures: u32,

    /// Sliding window in seconds for counting unauthorized token attempts.
    #[arg(long, env = "FRONTIER_MCP_AUTH_WINDOW_SECS", default_value_t = 60)]
    pub auth_window_secs: u64,

    /// Base lockout duration in seconds after repeated unauthorized attempts (doubles on repeat waves up to 24h).
    #[arg(long, env = "FRONTIER_MCP_AUTH_BAN_SECS", default_value_t = 900)]
    pub auth_ban_secs: u64,

    /// Comma-separated trusted reverse-proxy CIDRs for `X-Forwarded-For` / `X-Real-IP` (`"none"` disables proxy trust).
    #[arg(long, env = "FRONTIER_MCP_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,

    /// Internal `frontier` Management API URL (`GET`-only read access).
    #[arg(
        long,
        env = "FRONTIER_API_URL",
        default_value = "http://127.0.0.1:9104"
    )]
    pub frontier_url: String,

    /// Optional Bearer token for `frontier` (`:9104`).
    #[arg(long, env = "FRONTIER_API_TOKEN")]
    pub frontier_token: Option<String>,

    /// Optional `frontier-analytics` API URL (`:9910`) for ClickHouse ASN/Viterbi/ML queries.
    #[arg(long, env = "FRONTIER_ANALYTICS_URL")]
    pub analytics_url: Option<String>,

    /// Optional Bearer token for `frontier-analytics` (`:9910`).
    #[arg(long, env = "FRONTIER_ANALYTICS_TOKEN")]
    pub analytics_token: Option<String>,

    /// Upstream HTTP socket timeout in milliseconds (`250..30000`).
    #[arg(long, env = "FRONTIER_MCP_UPSTREAM_TIMEOUT_MS", default_value_t = 4000)]
    pub timeout_ms: u64,

    /// Log level (`trace`, `debug`, `info`, `warn`, `error`) written strictly to `stderr`.
    #[arg(long, env = "FRONTIER_MCP_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
}

pub fn parse_csv_origins(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn run_mcp_daemon(cli: McpCli, external_shutdown: Option<Arc<AtomicBool>>) -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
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

    let upstream = Arc::new(ReadOnlyUpstream::new(
        &cli.frontier_url,
        cli.frontier_token,
        cli.analytics_url,
        cli.analytics_token,
        cli.timeout_ms,
    ));

    if cli.stdio {
        info!(
            frontier = %upstream.frontier_base_url(),
            analytics = upstream.analytics_configured(),
            "starting frontier-mcp in read-only stdio mode"
        );
        let stdin = io::stdin();
        let stdout = io::stdout();
        match run_stdio_loop(&upstream, stdin.lock(), stdout.lock(), &shutdown) {
            Ok(_) => return ExitCode::SUCCESS,
            Err(e) => {
                error!("stdio MCP loop failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let http_cfg = McpHttpConfig {
        mcp_token: cli.mcp_token,
        allowed_origins: parse_csv_origins(cli.allowed_origins.as_deref()),
        require_session: cli.require_session,
        auth_max_failures: cli.auth_max_failures,
        auth_window: Duration::from_secs(cli.auth_window_secs.max(1)),
        auth_ban: Duration::from_secs(cli.auth_ban_secs.max(1)),
        trusted_proxies: parse_trusted_proxies(cli.trusted_proxies.as_deref()),
    };

    let (bound_addr, handle) = match spawn_mcp_http_server(
        cli.listen,
        Arc::clone(&upstream),
        http_cfg,
        Arc::clone(&shutdown),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            error!("failed to bind `{}`: {e}", cli.listen);
            return ExitCode::FAILURE;
        }
    };

    info!(
        listen = %bound_addr,
        frontier = %upstream.frontier_base_url(),
        analytics = upstream.analytics_configured(),
        auth_max_failures = cli.auth_max_failures,
        auth_ban_secs = cli.auth_ban_secs,
        "frontier-mcp read-only Streamable HTTP server ready on POST /mcp"
    );

    while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = TcpStream::connect(bound_addr);
    let _ = handle.join();
    ExitCode::SUCCESS
}
