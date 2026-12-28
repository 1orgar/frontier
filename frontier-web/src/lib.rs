pub mod auth;
pub mod collector;
pub mod crypto;
pub mod geoip;
pub mod oidc;
pub mod server;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{ArgAction, Parser};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use crate::auth::AuthManager;
use crate::collector::UpstreamCollector;
use crate::oidc::{OidcClient, OidcConfig, OidcTokenAuthMethod, parse_csv_list};
use crate::server::spawn_web_server;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sig(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[derive(Debug, Parser)]
#[command(
    name = "frontier-web",
    version,
    about = "Web Dashboard, Time-Series Collector, OIDC & HS256 JWT Control Plane for Frontier"
)]
pub struct WebCli {
    #[arg(long, env = "FRONTIER_WEB_LISTEN", default_value = "0.0.0.0:9900")]
    pub listen: SocketAddr,

    #[arg(
        long,
        env = "FRONTIER_API_URL",
        default_value = "http://172.28.0.10:9104"
    )]
    pub frontier_url: String,

    #[arg(long, env = "FRONTIER_API_TOKEN")]
    pub frontier_token: Option<String>,

    /// Optional `frontier-analytics` headless query engine URL (`http://...:9910`).
    /// When omitted, the «Аналитика» tab is hidden in the Web UI.
    #[arg(long, env = "FRONTIER_ANALYTICS_URL")]
    pub analytics_url: Option<String>,

    #[arg(long, env = "FRONTIER_ANALYTICS_TOKEN")]
    pub analytics_token: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_USER", default_value = "admin")]
    pub admin_user: String,

    #[arg(long, env = "FRONTIER_WEB_PASSWORD", default_value = "frontier-admin")]
    pub admin_password: String,

    #[arg(
        long,
        env = "FRONTIER_WEB_LOCAL_AUTH",
        default_value_t = true,
        action = ArgAction::Set
    )]
    pub local_auth: bool,

    #[arg(long, env = "FRONTIER_WEB_JWT_SECRET")]
    pub jwt_secret: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_JWT_TTL_SECS", default_value_t = 43_200)]
    pub jwt_ttl_secs: u64,

    #[arg(long, env = "FRONTIER_WEB_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_OIDC_CLIENT_ID")]
    pub oidc_client_id: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_OIDC_CLIENT_SECRET")]
    pub oidc_client_secret: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_OIDC_REDIRECT_URI")]
    pub oidc_redirect_uri: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_OIDC_POST_LOGOUT_REDIRECT_URI")]
    pub oidc_post_logout_redirect_uri: Option<String>,

    #[arg(
        long,
        env = "FRONTIER_WEB_OIDC_SCOPES",
        default_value = "openid profile email urn:zitadel:iam:org:project:roles"
    )]
    pub oidc_scopes: String,

    #[arg(long, env = "FRONTIER_WEB_OIDC_PROVIDER_NAME", default_value = "OIDC")]
    pub oidc_provider_name: String,

    #[arg(
        long,
        env = "FRONTIER_WEB_OIDC_TOKEN_AUTH_METHOD",
        default_value = "auto"
    )]
    pub oidc_token_auth_method: String,

    #[arg(long, env = "FRONTIER_WEB_OIDC_ALLOWED_ROLES")]
    pub oidc_allowed_roles: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_OIDC_ALLOWED_USERS")]
    pub oidc_allowed_users: Option<String>,

    #[arg(
        long,
        env = "FRONTIER_WEB_OIDC_INSECURE_SKIP_VERIFY",
        default_value_t = false,
        action = ArgAction::Set
    )]
    pub oidc_insecure_skip_verify: bool,

    #[arg(long, env = "FRONTIER_WEB_POLL_MS", default_value_t = 2_000)]
    pub poll_ms: u64,

    #[arg(long, env = "FRONTIER_WEB_TIMESERIES_PATH")]
    pub timeseries_path: Option<String>,

    #[arg(long, env = "FRONTIER_WEB_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
}

pub fn run_web_daemon(cli: WebCli, external_shutdown: Option<Arc<AtomicBool>>) -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cli.log_level)),
        )
        .with_target(false)
        .compact()
        .try_init();

    let oidc_client = match (
        cli.oidc_issuer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        cli.oidc_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(issuer), Some(client_id)) => {
            let cfg = OidcConfig {
                issuer_url: issuer.to_string(),
                client_id: client_id.to_string(),
                client_secret: cli.oidc_client_secret.clone(),
                redirect_uri: cli.oidc_redirect_uri.clone(),
                post_logout_redirect_uri: cli.oidc_post_logout_redirect_uri.clone(),
                scopes: cli.oidc_scopes.clone(),
                provider_name: cli.oidc_provider_name.clone(),
                token_auth_method: OidcTokenAuthMethod::parse(&cli.oidc_token_auth_method),
                allowed_roles: parse_csv_list(cli.oidc_allowed_roles.as_deref()),
                allowed_users: parse_csv_list(cli.oidc_allowed_users.as_deref()),
                insecure_skip_verify: cli.oidc_insecure_skip_verify,
            };
            match OidcClient::new(cfg) {
                Ok(c) => {
                    info!(
                        provider = %cli.oidc_provider_name,
                        issuer = %issuer,
                        local_auth = cli.local_auth,
                        "OIDC / SSO authentication provider enabled"
                    );
                    Some(Arc::new(c))
                }
                Err(e) => {
                    error!("invalid OIDC configuration: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => None,
    };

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

    let auth = Arc::new(
        AuthManager::new(
            cli.admin_user,
            &cli.admin_password,
            cli.jwt_secret,
            cli.jwt_ttl_secs,
        )
        .with_oidc(oidc_client, cli.local_auth),
    );
    let collector = UpstreamCollector::new(&cli.frontier_url, cli.frontier_token);
    collector.configure_analytics(cli.analytics_url.clone(), cli.analytics_token.clone());
    if let Some(ts_path) = cli
        .timeseries_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        collector.enable_timeseries_persistence(ts_path);
    }
    let geo_handle = collector.spawn_geoip_worker(Arc::clone(&shutdown));
    let poller_handle = collector.spawn_poller(
        Duration::from_millis(cli.poll_ms.max(250)),
        Arc::clone(&shutdown),
    );

    let (_bound, http_handle) = match spawn_web_server(
        cli.listen,
        auth,
        Arc::clone(&collector),
        Arc::clone(&shutdown),
    ) {
        Ok(v) => v,
        Err(e) => {
            error!("failed to bind `{}`: {e}", cli.listen);
            shutdown.store(true, Ordering::Relaxed);
            return ExitCode::FAILURE;
        }
    };

    while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }

    info!("shutting down frontier-web...");
    collector.flush_timeseries();
    let _ = http_handle.join();
    let _ = poller_handle.join();
    let _ = geo_handle.join();
    ExitCode::SUCCESS
}
