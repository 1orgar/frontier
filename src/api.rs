use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::ban::{IpNet, now_unix_ms};
use crate::config::RuntimeConfigPatch;
use crate::engine::FrontierEngine;
use crate::metrics::TrafficLogKind;
use crate::nft::parse_nft_counter_packets;

const MAX_HTTP_BODY_BYTES: usize = 524_288;
const MAX_CONCURRENT_API_CONNS: usize = 64;
const NFT_CACHE_TTL: Duration = Duration::from_millis(1500);

/// Abstraction over kernel `nftables` status & `syn_drops` / `ban_drops` counters for `/healthz` and `/metrics`.
pub trait KernelTelemetry: Send + Sync + 'static {
    fn is_nft_healthy(&self) -> bool;
    fn read_syn_drops(&self) -> u64;
    fn read_ban_drops(&self) -> u64 {
        0
    }
}

struct CachedNftSample {
    sampled_at: Instant,
    healthy: bool,
    syn_drops: u64,
    ban_drops: u64,
}

fn nft_telemetry_cache() -> &'static Mutex<HashMap<String, CachedNftSample>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedNftSample>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Production kernel telemetry querying isolated `table ip <table_name>` via `nft`
/// with automatic 1.5s TTL caching to prevent `nft` subprocess storms under rapid UI/Prometheus polling.
pub struct LiveNftTelemetry {
    pub table_name: String,
    pub expect_table: bool,
    pub nft_bin: String,
}

impl LiveNftTelemetry {
    pub fn new(table_name: impl Into<String>, expect_table: bool) -> Self {
        Self {
            table_name: table_name.into(),
            expect_table,
            nft_bin: "nft".to_string(),
        }
    }

    pub fn with_bin(
        table_name: impl Into<String>,
        expect_table: bool,
        nft_bin: impl Into<String>,
    ) -> Self {
        Self {
            table_name: table_name.into(),
            expect_table,
            nft_bin: nft_bin.into(),
        }
    }

    fn run_nft_output(&self, args: &[&str]) -> io::Result<std::process::Output> {
        let mut last = std::process::Command::new(&self.nft_bin)
            .args(args)
            .output();
        for _ in 0..8 {
            if last.as_ref().is_err_and(|e| e.raw_os_error() == Some(26)) {
                thread::sleep(Duration::from_millis(15));
                last = std::process::Command::new(&self.nft_bin)
                    .args(args)
                    .output();
            } else {
                break;
            }
        }
        last
    }

    fn refresh_or_cached(&self) -> (bool, u64, u64) {
        if !self.expect_table {
            return (true, 0, 0);
        }
        let cache_key = format!("{}::{}", self.nft_bin, self.table_name);
        {
            let guard = nft_telemetry_cache().lock().unwrap();
            if let Some(entry) = guard.get(&cache_key)
                && entry.sampled_at.elapsed() < NFT_CACHE_TTL
            {
                return (entry.healthy, entry.syn_drops, entry.ban_drops);
            }
        }

        let healthy = self
            .run_nft_output(&["list", "table", "ip", &self.table_name])
            .map(|o| o.status.success())
            .unwrap_or(false)
            || self
                .run_nft_output(&["list", "table", "ip6", &self.table_name])
                .map(|o| o.status.success())
                .unwrap_or(false);

        let mut syn_drops = 0u64;
        let mut ban_drops = 0u64;
        for fam in ["ip", "ip6"] {
            if let Ok(out) =
                self.run_nft_output(&["list", "counter", fam, &self.table_name, "syn_drops"])
                && out.status.success()
            {
                syn_drops = syn_drops.saturating_add(parse_nft_counter_packets(
                    &String::from_utf8_lossy(&out.stdout),
                ));
            }
            if let Ok(out) =
                self.run_nft_output(&["list", "counter", fam, &self.table_name, "ban_drops"])
                && out.status.success()
            {
                ban_drops = ban_drops.saturating_add(parse_nft_counter_packets(
                    &String::from_utf8_lossy(&out.stdout),
                ));
            }
        }

        let mut guard = nft_telemetry_cache().lock().unwrap();
        guard.insert(
            cache_key,
            CachedNftSample {
                sampled_at: Instant::now(),
                healthy,
                syn_drops,
                ban_drops,
            },
        );
        (healthy, syn_drops, ban_drops)
    }
}

impl KernelTelemetry for LiveNftTelemetry {
    fn is_nft_healthy(&self) -> bool {
        self.refresh_or_cached().0
    }

    fn read_syn_drops(&self) -> u64 {
        self.refresh_or_cached().1
    }

    fn read_ban_drops(&self) -> u64 {
        self.refresh_or_cached().2
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    version: &'static str,
    uptime_secs: u64,
    active_flows: usize,
    rst_guards_active: usize,
    active_bans: usize,
    threat_level: u8,
    nft_table_present: bool,
    ram_patched: bool,
    ram_patches_count: u64,
}

#[derive(Deserialize)]
struct ManualBanRequest {
    target: String,
    #[serde(default)]
    ttl_secs: u64,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct UnbanRequest {
    target: String,
}

#[derive(Deserialize)]
struct CgnatHintRequest {
    #[serde(default)]
    hosting_ips: Vec<String>,
    #[serde(default)]
    mobile_ips: Vec<String>,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    too_large: bool,
}

struct ConnSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Spawns the dedicated HTTP/1.1 Observability & Management API server (`observability.listen`).
pub fn spawn_api_server(
    listen_addr: SocketAddr,
    engine: Arc<FrontierEngine>,
    telemetry: Arc<dyn KernelTelemetry>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    info!(listen = %bound, "Management API & Prometheus metrics server listening");

    let active_conns = Arc::new(AtomicUsize::new(0));

    let handle = thread::Builder::new()
        .name("frontier-api".into())
        .spawn(move || {
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };

            while !shutdown.load(Ordering::Relaxed) {
                let rc = unsafe { libc::poll(&raw mut pfd, 1, 200) };
                if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }

                while !shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _peer)) => {
                            let prev = active_conns.fetch_add(1, Ordering::Relaxed);
                            if prev >= MAX_CONCURRENT_API_CONNS {
                                active_conns.fetch_sub(1, Ordering::Relaxed);
                                let _ = write_http_response(
                                    &mut stream,
                                    503,
                                    "application/json",
                                    "*",
                                    br#"{"error":"too many concurrent API requests"}"#,
                                );
                                continue;
                            }
                            let slot = ConnSlotGuard {
                                counter: Arc::clone(&active_conns),
                            };
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let eng = Arc::clone(&engine);
                            let tel = Arc::clone(&telemetry);
                            thread::spawn(move || {
                                let _guard = slot;
                                let _ = handle_http_connection(stream, &eng, tel.as_ref());
                            });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            warn!("API server accept error: {e}");
                            break;
                        }
                    }
                }
            }
        })?;

    Ok((bound, handle))
}

fn handle_http_connection(
    mut stream: TcpStream,
    engine: &FrontierEngine,
    telemetry: &dyn KernelTelemetry,
) -> io::Result<()> {
    let Some(req) = read_http_request(&mut stream)? else {
        return Ok(());
    };

    let (cors_origin, api_token) = {
        let cfg = engine.config.read().unwrap();
        (
            cfg.observability.cors_origin.clone(),
            cfg.observability.api_token.clone(),
        )
    };

    if req.method == "OPTIONS" {
        return write_http_response(&mut stream, 204, "text/plain", &cors_origin, b"");
    }

    if req.too_large {
        return write_http_response(
            &mut stream,
            413,
            "application/json",
            &cors_origin,
            br#"{"error":"payload too large (max 512 KiB)"}"#,
        );
    }

    let clean_path = req.path.split('?').next().unwrap_or("/");

    if clean_path != "/healthz"
        && let Some(expected) = api_token.as_deref()
        && !expected.is_empty()
        && !is_authorized(&req.headers, expected)
    {
        let body = br#"{"error":"unauthorized"}"#;
        return write_http_response(&mut stream, 401, "application/json", &cors_origin, body);
    }

    match (req.method.as_str(), clean_path) {
        ("GET", "/") => {
            let index = serde_json::json!({
                "service": "frontier",
                "version": env!("CARGO_PKG_VERSION"),
                "endpoints": [
                    "GET /healthz",
                    "GET /metrics",
                    "GET /api/v1/stats",
                    "GET /api/v1/heuristics",
                    "GET /api/v1/logs",
                    "GET /api/v1/xray",
                    "GET /api/v1/decisions",
                    "GET /api/v1/playbook",
                    "PUT /api/v1/playbook",
                    "GET /api/v1/forensics/status",
                    "POST /api/v1/forensics/seal",
                    "GET /api/v1/forensics/export",
                    "GET /api/v1/bans",
                    "POST /api/v1/bans",
                    "POST /api/v1/bans/unban",
                    "POST /api/v1/bans/purge-auto",
                    "POST /api/v1/bans/load-scanners",
                    "POST /api/v1/alerts/test",
                    "GET /api/v1/config",
                    "PATCH /api/v1/config",
                    "POST /api/v1/reset"
                ]
            });
            let body = serde_json::to_vec(&index).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/healthz") => {
            let nft_ok = telemetry.is_nft_healthy();
            let code = if nft_ok { 200 } else { 503 };
            let patches = engine.ram_patches_count.load(Ordering::Relaxed);
            let resp = HealthResponse {
                status: if nft_ok { "ok" } else { "degraded" },
                service: "frontier",
                version: env!("CARGO_PKG_VERSION"),
                uptime_secs: engine.metrics.uptime_secs(),
                active_flows: engine.flows.len(),
                rst_guards_active: engine.rst_guards.len(),
                active_bans: engine.bans.active_ban_count(now_unix_ms()),
                threat_level: engine.heuristics.threat_level(),
                nft_table_present: nft_ok,
                ram_patched: patches > 0,
                ram_patches_count: patches,
            };
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            write_http_response(&mut stream, code, "application/json", &cors_origin, &body)
        }
        ("GET", "/metrics") => {
            let mut prom = engine.metrics.render_prometheus_full(
                engine.flows.len(),
                engine.rst_guards.len(),
                engine.bans.active_ban_count(now_unix_ms()),
                engine.heuristics.tracked_subnets(),
                engine.heuristics.threat_level(),
                telemetry.read_syn_drops(),
                telemetry.read_ban_drops(),
            );
            use std::fmt::Write as _;
            let _ = writeln!(
                prom,
                "# TYPE frontier_forensics_recorded_total counter\n\
                 frontier_forensics_recorded_total {}\n\
                 # TYPE frontier_forensics_anomalies_total counter\n\
                 frontier_forensics_anomalies_total {}\n\
                 # TYPE frontier_forensics_decisions_total counter\n\
                 frontier_forensics_decisions_total {}\n\
                 # TYPE frontier_forensics_archive_bytes gauge\n\
                 frontier_forensics_archive_bytes {}",
                engine.forensics.total_recorded.load(Ordering::Relaxed),
                engine.forensics.total_anomalies.load(Ordering::Relaxed),
                engine.forensics.decisions_recorded.load(Ordering::Relaxed),
                engine
                    .forensics
                    .archive_bytes_metric
                    .load(Ordering::Relaxed),
            );
            write_http_response(
                &mut stream,
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                &cors_origin,
                prom.as_bytes(),
            )
        }
        ("GET", "/api/v1/stats") => {
            let snap = engine.metrics.snapshot_full(
                engine.flows.len(),
                engine.rst_guards.len(),
                engine.bans.active_ban_count(now_unix_ms()),
                engine.heuristics.tracked_subnets(),
                engine.heuristics.threat_level(),
                telemetry.read_syn_drops(),
                telemetry.read_ban_drops(),
            );
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/heuristics") => {
            let mut val = serde_json::to_value(engine.heuristics.snapshot()).unwrap_or_default();
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "neural".to_string(),
                    serde_json::to_value(engine.neural.telemetry_snapshot()).unwrap_or_default(),
                );
            }
            let body = serde_json::to_vec(&val).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/neural-model") => {
            let snap = engine.neural.bundle_snapshot();
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("PUT" | "POST", "/api/v1/neural-model") => {
            let bundle: crate::neural::QuantizedModelBundle = match serde_json::from_slice(
                &req.body,
            ) {
                Ok(b) => b,
                Err(e) => {
                    let err =
                        serde_json::json!({ "error": format!("invalid neural model JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    );
                }
            };
            let pb_path = engine
                .config
                .read()
                .unwrap()
                .heuristics
                .playbook_path
                .clone();
            let neural_path = pb_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|p| std::path::Path::new(p).with_file_name("neural-model.json"));
            match engine.neural.apply_bundle(bundle, neural_path.as_deref()) {
                Ok(applied) => {
                    engine
                        .metrics
                        .sync_generative_slots(&applied.generative_slots);
                    let body = serde_json::to_vec(&applied).unwrap_or_default();
                    write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
                }
                Err(msg) => {
                    let err = serde_json::json!({ "error": msg });
                    write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    )
                }
            }
        }
        ("GET", "/api/v1/logs") => {
            let entries = engine.metrics.recent_logs(200);
            let body = serde_json::to_vec(&entries).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/xray") => {
            let entries = engine.xray.snapshot();
            let body = serde_json::to_vec(&entries).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/decisions") => {
            let decisions = engine.heuristics.recent_decisions();
            let out = serde_json::json!({
                "dec_seq": engine.heuristics.current_dec_seq(),
                "decisions": decisions,
            });
            let body = serde_json::to_vec(&out).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/playbook") => {
            let snap = engine.heuristics.playbook_snapshot();
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("PUT" | "POST", "/api/v1/playbook") => {
            let pb: crate::heuristics::StrategyPlaybook = match serde_json::from_slice(&req.body) {
                Ok(p) => p,
                Err(e) => {
                    let err = serde_json::json!({ "error": format!("invalid Playbook JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    );
                }
            };
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let preserve_pins = !query.contains("preserve_pins=false");
            let pb_path = engine
                .config
                .read()
                .unwrap()
                .heuristics
                .playbook_path
                .clone();
            let persist_ref = pb_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::Path::new);
            match engine
                .heuristics
                .apply_playbook(pb, preserve_pins, persist_ref)
            {
                Ok(applied) => {
                    let body = serde_json::to_vec(&applied).unwrap_or_default();
                    write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
                }
                Err(msg) => {
                    let err = serde_json::json!({ "error": msg });
                    write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    )
                }
            }
        }
        ("GET", "/api/v1/forensics/status" | "/api/v1/forensics/insights") => {
            let fcfg = engine.config.read().unwrap().forensics.clone();
            let _ = engine
                .forensics
                .flush_with_decisions(&fcfg, Some(&engine.heuristics), false);
            let snap = engine.forensics.status(&fcfg);
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("POST", "/api/v1/forensics/seal") => {
            let fcfg = engine.config.read().unwrap().forensics.clone();
            let report =
                engine
                    .forensics
                    .flush_with_decisions(&fcfg, Some(&engine.heuristics), true);
            let body = serde_json::to_vec(&report).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("GET", "/api/v1/forensics/export") => {
            let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut limit = 5_000usize;
            let mut anomalies_only = false;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "limit"
                        && let Ok(parsed) = v.parse::<usize>()
                    {
                        limit = parsed;
                    } else if k == "anomalies_only" {
                        anomalies_only = v == "true" || v == "1";
                    }
                }
            }
            let fcfg = engine.config.read().unwrap().forensics.clone();
            let _ = engine
                .forensics
                .flush_with_decisions(&fcfg, Some(&engine.heuristics), false);
            let ndjson = engine.forensics.export_jsonl(&fcfg, limit, anomalies_only);
            write_http_response(
                &mut stream,
                200,
                "application/x-ndjson",
                &cors_origin,
                &ndjson,
            )
        }
        ("GET", "/api/v1/bans") => {
            let ban_cfg = engine.config.read().unwrap().ban.clone();
            let snap = engine
                .bans
                .snapshot(&ban_cfg, telemetry.read_ban_drops(), now_unix_ms());
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("POST", "/api/v1/bans") => {
            let req_ban: ManualBanRequest = match serde_json::from_slice(&req.body) {
                Ok(b) => b,
                Err(e) => {
                    let err = serde_json::json!({ "error": format!("invalid JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    );
                }
            };
            let targets: Vec<&str> = req_ban
                .target
                .split(['\n', ',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if targets.is_empty() {
                let err = serde_json::json!({ "error": "target IP or CIDR must not be empty" });
                return write_http_response(
                    &mut stream,
                    400,
                    "application/json",
                    &cors_origin,
                    &serde_json::to_vec(&err).unwrap_or_default(),
                );
            }
            let now = now_unix_ms();
            let mut added = Vec::with_capacity(targets.len());
            for t in targets {
                match engine
                    .bans
                    .ban_manual(t, req_ban.ttl_secs, &req_ban.reason, now)
                {
                    Ok(entry) => {
                        let log_ip = IpNet::parse(t)
                            .ok()
                            .and_then(|(n, _)| n.host_ip())
                            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                        engine.metrics.record_log(
                            TrafficLogKind::IpBanned,
                            log_ip,
                            Some(&entry.target),
                            None,
                            0,
                            0,
                        );
                        added.push(entry);
                    }
                    Err(msg) => {
                        let err = serde_json::json!({ "error": msg });
                        return write_http_response(
                            &mut stream,
                            400,
                            "application/json",
                            &cors_origin,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        );
                    }
                }
            }
            let out = serde_json::json!({ "count": added.len(), "added": added });
            write_http_response(
                &mut stream,
                200,
                "application/json",
                &cors_origin,
                &serde_json::to_vec(&out).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/bans/unban") | ("DELETE", "/api/v1/bans") => {
            let req_unban: UnbanRequest = match serde_json::from_slice(&req.body) {
                Ok(u) => u,
                Err(e) => {
                    let err = serde_json::json!({ "error": format!("invalid JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    );
                }
            };
            match engine.bans.unban(&req_unban.target) {
                Ok(removed) => {
                    let log_ip = IpNet::parse(&req_unban.target)
                        .ok()
                        .and_then(|(n, _)| n.host_ip())
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                    engine.metrics.record_log(
                        TrafficLogKind::IpUnbanned,
                        log_ip,
                        Some(req_unban.target.trim()),
                        None,
                        0,
                        0,
                    );
                    let out = serde_json::json!({ "removed": removed, "target": req_unban.target.trim() });
                    write_http_response(
                        &mut stream,
                        200,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&out).unwrap_or_default(),
                    )
                }
                Err(msg) => {
                    let err = serde_json::json!({ "error": msg });
                    write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    )
                }
            }
        }
        ("POST", "/api/v1/bans/purge-auto") => {
            let purged = engine.bans.purge_auto_bans();
            let out = serde_json::json!({ "purged": purged });
            write_http_response(
                &mut stream,
                200,
                "application/json",
                &cors_origin,
                &serde_json::to_vec(&out).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/bans/cgnat-hint") => {
            let req_hint: CgnatHintRequest = match serde_json::from_slice(&req.body) {
                Ok(h) => h,
                Err(e) => {
                    let err = serde_json::json!({ "error": format!("invalid JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    );
                }
            };
            let cfg = engine.config.read().unwrap().clone();
            let now = now_unix_ms();
            let mut disqualified = 0usize;
            let mut mobile_confirmed = 0usize;
            let mut retro_banned = 0usize;

            for raw in &req_hint.hosting_ips {
                if let Ok(ip) = raw.trim().parse::<std::net::IpAddr>() {
                    disqualified += 1;
                    if let Some(ban_src) =
                        engine.bans.apply_geo_cgnat_hint(ip, false, true, &cfg, now)
                    {
                        retro_banned += 1;
                        engine.metrics.record_log(
                            TrafficLogKind::IpBanned,
                            ip,
                            Some(ban_src.as_str()),
                            None,
                            0,
                            0,
                        );
                    }
                }
            }
            for raw in &req_hint.mobile_ips {
                if let Ok(ip) = raw.trim().parse::<std::net::IpAddr>() {
                    mobile_confirmed += 1;
                    let _ = engine.bans.apply_geo_cgnat_hint(ip, true, false, &cfg, now);
                }
            }
            let out = serde_json::json!({
                "disqualified_hosting": disqualified,
                "mobile_confirmed": mobile_confirmed,
                "retro_banned": retro_banned,
            });
            write_http_response(
                &mut stream,
                200,
                "application/json",
                &cors_origin,
                &serde_json::to_vec(&out).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/bans/load-scanners") => {
            let loaded = engine.bans.load_global_scanner_cidrs(now_unix_ms());
            if loaded > 0 {
                engine.metrics.record_log(
                    TrafficLogKind::IpBanned,
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    Some("global_scanners_23_cidrs"),
                    None,
                    loaded.min(u16::MAX as usize) as u16,
                    0,
                );
            }
            let out = serde_json::json!({
                "loaded": loaded,
                "total_presets": crate::ban::GLOBAL_SCANNER_CIDRS.len()
            });
            write_http_response(
                &mut stream,
                200,
                "application/json",
                &cors_origin,
                &serde_json::to_vec(&out).unwrap_or_default(),
            )
        }
        ("POST", "/api/v1/alerts/test") => {
            let alerts_cfg = engine.config.read().unwrap().alerts.clone();
            match crate::alerts::dispatch_alert_message(
                &alerts_cfg,
                "Тестовое уведомление",
                concat!(
                    "Канал связи Frontier v",
                    env!("CARGO_PKG_VERSION"),
                    " активен."
                ),
            ) {
                Ok(()) => write_http_response(
                    &mut stream,
                    200,
                    "application/json",
                    &cors_origin,
                    br#"{"ok":true}"#,
                ),
                Err(msg) => {
                    let err = serde_json::json!({ "error": msg });
                    write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    )
                }
            }
        }
        ("GET", "/api/v1/config") => {
            let mut cfg = engine.config.read().unwrap().clone();
            if cfg.observability.api_token.is_some() {
                cfg.observability.api_token = Some("***".to_string());
            }
            if cfg.alerts.telegram_bot_token.is_some() {
                cfg.alerts.telegram_bot_token = Some("***".to_string());
            }
            let body = serde_json::to_vec(&cfg).unwrap_or_default();
            write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
        }
        ("PATCH" | "POST", "/api/v1/config") => {
            let patch: RuntimeConfigPatch = match serde_json::from_slice(&req.body) {
                Ok(p) => p,
                Err(e) => {
                    let err_json = serde_json::json!({ "error": format!("invalid JSON: {e}") });
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err_json).unwrap_or_default(),
                    );
                }
            };

            let update_res = {
                let mut guard = engine.config.write().unwrap();
                guard.apply_patch(patch).map(|()| {
                    let mut out = guard.clone();
                    if out.observability.api_token.is_some() {
                        out.observability.api_token = Some("***".to_string());
                    }
                    if out.alerts.telegram_bot_token.is_some() {
                        out.alerts.telegram_bot_token = Some("***".to_string());
                    }
                    out
                })
            };

            match update_res {
                Ok(updated) => {
                    engine.ram_patches_count.fetch_add(1, Ordering::Relaxed);
                    engine.bans.sync_from_config(&updated);
                    let strat_str = format!("{:?}", updated.desync.strategy).to_ascii_lowercase();
                    engine.metrics.record_log(
                        TrafficLogKind::ConfigUpdated,
                        std::net::Ipv4Addr::UNSPECIFIED,
                        Some(&strat_str),
                        None,
                        0,
                        0,
                    );
                    let body = serde_json::to_vec(&updated).unwrap_or_default();
                    write_http_response(&mut stream, 200, "application/json", &cors_origin, &body)
                }
                Err(msg) => {
                    let err_json = serde_json::json!({ "error": msg });
                    write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &cors_origin,
                        &serde_json::to_vec(&err_json).unwrap_or_default(),
                    )
                }
            }
        }
        ("POST", "/api/v1/reset") => {
            engine.flows.clear();
            engine.udp_flows.clear();
            engine.rst_guards.clear();
            engine.xray.clear();
            engine.metrics.reset_counters();
            engine.heuristics.reset();
            write_http_response(
                &mut stream,
                200,
                "application/json",
                &cors_origin,
                br#"{"status":"reset"}"#,
            )
        }
        _ => write_http_response(
            &mut stream,
            404,
            "application/json",
            &cors_origin,
            br#"{"error":"not found"}"#,
        ),
    }
}

#[inline]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_authorized(headers: &HashMap<String, String>, expected_token: &str) -> bool {
    let exp = expected_token.as_bytes();
    if let Some(auth) = headers.get("authorization")
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        && constant_time_eq(tok.trim().as_bytes(), exp)
    {
        return true;
    }
    if let Some(api_key) = headers.get("x-api-key")
        && constant_time_eq(api_key.trim().as_bytes(), exp)
    {
        return true;
    }
    false
}

fn read_http_request(stream: &mut TcpStream) -> io::Result<Option<ParsedHttpRequest>> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(None);
    }
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next().map(str::to_uppercase) else {
        return Ok(None);
    };
    let Some(path) = parts.next().map(ToString::to_string) else {
        return Ok(None);
    };

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if raw_content_len > MAX_HTTP_BODY_BYTES {
        return Ok(Some(ParsedHttpRequest {
            method,
            path,
            headers,
            body: Vec::new(),
            too_large: true,
        }));
    }

    let mut body = vec![0u8; raw_content_len];
    if raw_content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
        too_large: false,
    }))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    cors_origin: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "OK",
    };

    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: {cors_origin}\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, StrategyMode};

    struct MockTelemetry {
        healthy: AtomicBool,
        syn_drops: u64,
    }

    impl KernelTelemetry for MockTelemetry {
        fn is_nft_healthy(&self) -> bool {
            self.healthy.load(Ordering::Relaxed)
        }
        fn read_syn_drops(&self) -> u64 {
            self.syn_drops
        }
    }

    fn raw_http_call(addr: SocketAddr, req: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, head.to_string(), body.to_string())
    }

    #[test]
    fn test_management_api_metrics_health_auth_cors_hot_reload_and_reset() {
        let mut cfg = AppConfig::default();
        cfg.observability.api_token = Some("secret-token-123".to_string());
        let engine = FrontierEngine::new(cfg);
        engine.metrics.sni_desync.store(7, Ordering::Relaxed);

        let tel = Arc::new(MockTelemetry {
            healthy: AtomicBool::new(true),
            syn_drops: 19,
        });
        let shutdown = Arc::new(AtomicBool::new(false));
        let (addr, handle) = spawn_api_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&engine),
            tel.clone(),
            Arc::clone(&shutdown),
        )
        .unwrap();

        let (st, head, _) = raw_http_call(
            addr,
            "OPTIONS /api/v1/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 204);
        assert!(head.contains("Access-Control-Allow-Origin: *"));

        let (st_ok, _, body_ok) =
            raw_http_call(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st_ok, 200);
        assert!(body_ok.contains("\"status\":\"ok\""));

        tel.healthy.store(false, Ordering::Relaxed);
        let (st_deg, _, _) =
            raw_http_call(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st_deg, 503);
        tel.healthy.store(true, Ordering::Relaxed);

        let (st_unauth, _, _) = raw_http_call(
            addr,
            "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st_unauth, 401);

        let (st_root, _, body_root) = raw_http_call(
            addr,
            "GET / HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_root, 200);
        assert!(body_root.contains("/api/v1/heuristics"));

        let (st_m, _, body_m) = raw_http_call(
            addr,
            "GET /metrics HTTP/1.1\r\nX-API-Key: secret-token-123\r\n\r\n",
        );
        assert_eq!(st_m, 200);
        assert!(body_m.contains("dpi_shaper_syn_drops_total 19"));
        assert!(body_m.contains("frontier_sni_routing_total{action=\"desync\"} 7"));

        let (st_s, _, body_s) = raw_http_call(
            addr,
            "GET /api/v1/stats HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_s, 200);
        assert!(body_s.contains("\"syn_drops_kernel\":19"));

        let (st_h, _, _) = raw_http_call(
            addr,
            "GET /api/v1/heuristics HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_h, 200);

        let (st_c, _, body_c) = raw_http_call(
            addr,
            "GET /api/v1/config HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_c, 200);
        assert!(body_c.contains("\"***\""), "api_token must be redacted");

        let patch_body = r#"{"strategy":"multi-slice","synack_window":28,"synack_window_min":14,"synack_window_max":48}"#;
        let req_patch = format!(
            "PATCH /api/v1/config HTTP/1.1\r\n\
             Authorization: Bearer secret-token-123\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{patch_body}",
            patch_body.len()
        );
        let (st_p, _, _) = raw_http_call(addr, &req_patch);
        assert_eq!(st_p, 200);
        assert_eq!(
            engine.config.read().unwrap().desync.strategy,
            StrategyMode::MultiSlice
        );
        let (st_logs, _, body_logs) = raw_http_call(
            addr,
            "GET /api/v1/logs HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_logs, 200);
        assert!(body_logs.contains("CONFIG"));

        let bad_patch = r#"{"clamped_ack_window":0}"#;
        let req_bad = format!(
            "PATCH /api/v1/config HTTP/1.1\r\n\
             Authorization: Bearer secret-token-123\r\n\
             Content-Length: {}\r\n\r\n{bad_patch}",
            bad_patch.len()
        );
        let (st_bad, _, _) = raw_http_call(addr, &req_bad);
        assert_eq!(st_bad, 400);

        let (st_r, _, _) = raw_http_call(
            addr,
            "POST /api/v1/reset HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_r, 200);
        assert_eq!(engine.metrics.sni_desync.load(Ordering::Relaxed), 0);

        let (st_404, _, _) = raw_http_call(
            addr,
            "GET /unknown HTTP/1.1\r\nAuthorization: Bearer secret-token-123\r\n\r\n",
        );
        assert_eq!(st_404, 404);

        shutdown.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }
}
