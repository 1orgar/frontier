use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, warn};

use crate::geoip::{GeoIpInfo, GeoIpResolver};

const MAX_TIMESERIES_POINTS: usize = 1800; // 1 hour @ 2s interval
const MAX_AUDIT_LOGS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeriesPoint {
    pub ts_ms: u64,
    pub inbound_pps: f64,
    pub altered_pps: f64,
    pub bypass_pps: f64,
    pub desync_pm: f64,
    pub syn_drops_pps: f64,
    pub ban_drops_pps: f64,
    pub active_flows: u64,
    pub threat_level: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub unix_ms: u64,
    pub level: &'static str,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AnalyticsStatusPayload {
    pub configured: bool,
    pub reachable: bool,
    pub health: Value,
    pub last_error: Option<String>,
}

#[derive(Clone, Copy, Default)]
struct PrevCounters {
    ts_ms: u64,
    in_total: u64,
    altered_total: u64,
    bypass_total: u64,
    desync_total: u64,
    syn_drops: u64,
    ban_drops: u64,
}

struct AnalyticsEndpoint {
    host_port: String,
    token: Option<String>,
}

struct CollectorState {
    reachable: bool,
    last_error: Option<String>,
    health: Value,
    stats: Value,
    heuristics: Value,
    config: Value,
    bans: Value,
    xray: Value,
    forensics: Value,
    upstream_logs: Value,
    analytics: AnalyticsStatusPayload,
    prev: Option<PrevCounters>,
    timeseries: VecDeque<TimeSeriesPoint>,
    audit_logs: VecDeque<AuditLogEntry>,
}

impl Default for CollectorState {
    fn default() -> Self {
        Self {
            reachable: false,
            last_error: Some("waiting for initial poll...".into()),
            health: Value::Null,
            stats: Value::Null,
            heuristics: Value::Null,
            config: Value::Null,
            bans: Value::Null,
            xray: Value::Array(Vec::new()),
            forensics: Value::Null,
            upstream_logs: Value::Array(Vec::new()),
            analytics: AnalyticsStatusPayload::default(),
            prev: None,
            timeseries: VecDeque::with_capacity(MAX_TIMESERIES_POINTS),
            audit_logs: VecDeque::with_capacity(MAX_AUDIT_LOGS),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardPayload {
    pub reachable: bool,
    pub last_error: Option<String>,
    pub health: Value,
    pub stats: Value,
    pub heuristics: Value,
    pub config: Value,
    pub bans: Value,
    pub xray: Value,
    pub forensics: Value,
    pub upstream_logs: Value,
    pub analytics: AnalyticsStatusPayload,
    pub geoip: HashMap<String, GeoIpInfo>,
    pub audit_logs: Vec<AuditLogEntry>,
    pub timeseries: Vec<TimeSeriesPoint>,
}

pub struct UpstreamCollector {
    upstream_host_port: String,
    upstream_token: Option<String>,
    analytics_ep: Mutex<Option<AnalyticsEndpoint>>,
    analytics_polls: AtomicU64,
    geoip: Arc<GeoIpResolver>,
    persist_path: Mutex<Option<PathBuf>>,
    polls_since_flush: AtomicU64,
    sse_subs: Mutex<Vec<SyncSender<Arc<Vec<u8>>>>>,
    state: Mutex<CollectorState>,
}

impl UpstreamCollector {
    pub fn new(upstream_url: &str, upstream_token: Option<String>) -> Arc<Self> {
        Self::with_geoip(upstream_url, upstream_token, GeoIpResolver::new())
    }

    pub fn with_geoip(
        upstream_url: &str,
        upstream_token: Option<String>,
        geoip: Arc<GeoIpResolver>,
    ) -> Arc<Self> {
        let host_port = normalize_host_port(upstream_url, 9104);
        Arc::new(Self {
            upstream_host_port: host_port,
            upstream_token: upstream_token.filter(|s| !s.is_empty()),
            analytics_ep: Mutex::new(None),
            analytics_polls: AtomicU64::new(0),
            geoip,
            persist_path: Mutex::new(None),
            polls_since_flush: AtomicU64::new(0),
            sse_subs: Mutex::new(Vec::new()),
            state: Mutex::new(CollectorState::default()),
        })
    }

    /// Registers a bounded Server-Sent Events (`SSE`) subscriber channel receiving serialized dashboard frames.
    pub fn subscribe_sse(&self) -> Receiver<Arc<Vec<u8>>> {
        let (tx, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(4);
        self.sse_subs.lock().unwrap().push(tx);
        rx
    }

    /// Broadcasts an `event: dashboard\ndata: <json>\n\n` SSE frame to all connected browser streams (`0` work if empty).
    pub fn broadcast_sse_snapshot(&self) {
        if self.sse_subs.lock().unwrap().is_empty() {
            return;
        }
        let payload = self.snapshot(90);
        let Ok(json) = serde_json::to_vec(&payload) else {
            return;
        };
        let mut frame = Vec::with_capacity(json.len() + 28);
        frame.extend_from_slice(b"event: dashboard\ndata: ");
        frame.extend_from_slice(&json);
        frame.extend_from_slice(b"\n\n");
        let shared = Arc::new(frame);
        let mut subs = self.sse_subs.lock().unwrap();
        subs.retain(|tx| match tx.try_send(Arc::clone(&shared)) {
            Ok(()) | Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Disconnected(_)) => false,
        });
    }

    /// Configures optional `frontier-analytics` integration (`FRONTIER_ANALYTICS_URL`).
    /// When configured, `frontier-web` checks ONLY lightweight `/healthz` (`0` ClickHouse queries)
    /// and exposes the «Аналитика» tab + Query-Driven BFF routes.
    pub fn configure_analytics(&self, url: Option<String>, token: Option<String>) {
        let cleaned = url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| normalize_host_port(u, 9910));
        match cleaned {
            Some(host_port) => {
                *self.analytics_ep.lock().unwrap() = Some(AnalyticsEndpoint {
                    host_port,
                    token: token
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty()),
                });
                self.state.lock().unwrap().analytics.configured = true;
                self.refresh_analytics_health();
            }
            None => {
                *self.analytics_ep.lock().unwrap() = None;
                self.state.lock().unwrap().analytics = AnalyticsStatusPayload::default();
            }
        }
    }

    /// Polls ONLY `GET /healthz` on `frontier-analytics` (`0` ClickHouse `SELECT` queries!).
    pub fn refresh_analytics_health(&self) {
        let ep = {
            let g = self.analytics_ep.lock().unwrap();
            g.as_ref().map(|e| (e.host_port.clone(), e.token.clone()))
        };
        let Some((host_port, token)) = ep else {
            return;
        };
        match http_raw_target(&host_port, token.as_deref(), "GET", "/healthz", None, 3) {
            Ok((status, raw)) if (200..300).contains(&status) || status == 503 => {
                let parsed = serde_json::from_slice::<Value>(&raw).unwrap_or(Value::Null);
                let mut g = self.state.lock().unwrap();
                g.analytics = AnalyticsStatusPayload {
                    configured: true,
                    reachable: true,
                    health: parsed,
                    last_error: None,
                };
            }
            Ok((status, _)) => {
                let mut g = self.state.lock().unwrap();
                g.analytics.configured = true;
                g.analytics.reachable = false;
                g.analytics.last_error = Some(format!("analytics /healthz HTTP {status}"));
            }
            Err(err) => {
                let mut g = self.state.lock().unwrap();
                g.analytics.configured = true;
                g.analytics.reachable = false;
                g.analytics.last_error = Some(err);
            }
        }
    }

    /// Configures disk persistence for the 1-hour oscilloscope ring buffer (`1,800` points).
    pub fn enable_timeseries_persistence(&self, path: impl AsRef<Path>) {
        let p = path.as_ref().to_path_buf();
        if let Ok(raw) = fs::read(&p)
            && let Ok(points) = serde_json::from_slice::<Vec<TimeSeriesPoint>>(&raw)
        {
            let cutoff = Self::now_ms().saturating_sub(7_200_000);
            let mut guard = self.state.lock().unwrap();
            for pt in points.into_iter().filter(|pt| pt.ts_ms >= cutoff) {
                if guard.timeseries.len() >= MAX_TIMESERIES_POINTS {
                    guard.timeseries.pop_front();
                }
                guard.timeseries.push_back(pt);
            }
        }
        *self.persist_path.lock().unwrap() = Some(p);
    }

    /// Atomically flushes the current `timeseries` ring buffer to disk if persistence is configured.
    pub fn flush_timeseries(&self) {
        let Some(path) = self.persist_path.lock().unwrap().clone() else {
            return;
        };
        let snapshot: Vec<TimeSeriesPoint> = {
            let guard = self.state.lock().unwrap();
            guard.timeseries.iter().cloned().collect()
        };
        if snapshot.is_empty() {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec(&snapshot)
            && fs::write(&tmp, &bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub fn spawn_geoip_worker(self: &Arc<Self>, shutdown: Arc<AtomicBool>) -> JoinHandle<()> {
        let up = Arc::clone(self);
        self.geoip
            .spawn_worker(shutdown, move |hosting_ips, mobile_ips| {
                let payload = serde_json::json!({
                    "hosting_ips": hosting_ips,
                    "mobile_ips": mobile_ips,
                });
                if let Ok(bytes) = serde_json::to_vec(&payload) {
                    let _ = up.http_json("POST", "/api/v1/bans/cgnat-hint", Some(&bytes));
                }
            })
    }

    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn push_audit(&self, level: &'static str, actor: &str, action: &str, detail: String) {
        let mut guard = self.state.lock().unwrap();
        if guard.audit_logs.len() >= MAX_AUDIT_LOGS {
            guard.audit_logs.pop_front();
        }
        guard.audit_logs.push_back(AuditLogEntry {
            unix_ms: Self::now_ms(),
            level,
            actor: actor.to_string(),
            action: action.to_string(),
            detail,
        });
    }

    /// Performs a single poll cycle against `frontier`'s management API (and checks `frontier-analytics`
    /// `/healthz` once every ~16s when configured, with `0` ClickHouse queries).
    pub fn poll_once(&self) {
        let now = Self::now_ms();
        let health_res = self.http_json("GET", "/healthz", None);
        let stats_res = self.http_json("GET", "/api/v1/stats", None);
        let heur_res = self.http_json("GET", "/api/v1/heuristics", None);
        let cfg_res = self.http_json("GET", "/api/v1/config", None);
        let logs_res = self.http_json("GET", "/api/v1/logs", None);
        let bans_res = self.http_json("GET", "/api/v1/bans", None);
        let xray_res = self.http_json("GET", "/api/v1/xray", None);
        let forensics_res = self
            .http_json("GET", "/api/v1/forensics/status", None)
            .or_else(|_| self.http_json("GET", "/api/v1/forensics/insights", None));

        if self
            .analytics_polls
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(8)
        {
            self.refresh_analytics_health();
        }

        let mut guard = self.state.lock().unwrap();
        match (health_res, stats_res, heur_res, cfg_res) {
            (Ok(health), Ok(stats), Ok(heur), Ok(cfg)) => {
                guard.reachable = true;
                guard.last_error = None;
                guard.health = health;
                guard.heuristics = heur;
                guard.config = cfg;
                if let Ok(lg) = logs_res {
                    guard.upstream_logs = lg;
                }
                if let Ok(bn) = bans_res {
                    guard.bans = bn;
                }
                if let Ok(xr) = xray_res {
                    guard.xray = xr;
                }
                if let Ok(fr) = forensics_res {
                    guard.forensics = fr;
                }

                let cur = extract_counters(now, &stats);
                let active_flows = stats
                    .get("active_flows")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let threat_level = stats
                    .get("threat_level")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);

                let pt = if let Some(prev) = guard.prev {
                    let dt_sec = ((now.saturating_sub(prev.ts_ms)) as f64 / 1000.0).max(0.25);
                    let d_in = cur.in_total.saturating_sub(prev.in_total) as f64;
                    let d_alt = cur.altered_total.saturating_sub(prev.altered_total) as f64;
                    let d_byp = cur.bypass_total.saturating_sub(prev.bypass_total) as f64;
                    let d_des = cur.desync_total.saturating_sub(prev.desync_total) as f64;
                    let d_syn = cur.syn_drops.saturating_sub(prev.syn_drops) as f64;
                    let d_ban = cur.ban_drops.saturating_sub(prev.ban_drops) as f64;

                    TimeSeriesPoint {
                        ts_ms: now,
                        inbound_pps: round2(d_in / dt_sec),
                        altered_pps: round2(d_alt / dt_sec),
                        bypass_pps: round2(d_byp / dt_sec),
                        desync_pm: round2((d_des / dt_sec) * 60.0),
                        syn_drops_pps: round2(d_syn / dt_sec),
                        ban_drops_pps: round2(d_ban / dt_sec),
                        active_flows,
                        threat_level,
                    }
                } else {
                    TimeSeriesPoint {
                        ts_ms: now,
                        inbound_pps: 0.0,
                        altered_pps: 0.0,
                        bypass_pps: 0.0,
                        desync_pm: 0.0,
                        syn_drops_pps: 0.0,
                        ban_drops_pps: 0.0,
                        active_flows,
                        threat_level,
                    }
                };

                guard.prev = Some(cur);
                if guard.timeseries.len() >= MAX_TIMESERIES_POINTS {
                    guard.timeseries.pop_front();
                }
                guard.timeseries.push_back(pt);
                guard.stats = stats;
                let targets = harvest_ip_targets(&guard);
                drop(guard);
                let _ = self
                    .geoip
                    .resolve_cached_and_enqueue(targets.iter().map(String::as_str));
                if self
                    .polls_since_flush
                    .fetch_add(1, Ordering::Relaxed)
                    .is_multiple_of(15)
                {
                    self.flush_timeseries();
                }
                self.broadcast_sse_snapshot();
            }
            (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
                guard.reachable = false;
                guard.last_error = Some(e);
                drop(guard);
                self.broadcast_sse_snapshot();
            }
        }
    }

    pub fn spawn_poller(
        self: &Arc<Self>,
        interval: Duration,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let col = Arc::clone(self);
        thread::Builder::new()
            .name("frontier-web-poller".into())
            .spawn(move || {
                col.poll_once();
                while !shutdown.load(Ordering::Relaxed) {
                    let steps = (interval.as_millis() / 100).max(1);
                    for _ in 0..steps {
                        if shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    col.poll_once();
                }
            })
            .expect("spawn poller thread")
    }

    pub fn snapshot(&self, max_points: usize) -> DashboardPayload {
        let (
            reachable,
            last_error,
            health,
            stats,
            heuristics,
            config,
            bans,
            xray,
            forensics,
            upstream_logs,
            analytics,
            audits,
            ts,
            targets,
        ) = {
            let guard = self.state.lock().unwrap();
            let take = max_points.clamp(10, MAX_TIMESERIES_POINTS);
            let latest_ts = guard.timeseries.back().map(|p| p.ts_ms).unwrap_or(0);
            let window_ms = (take as u64).saturating_mul(2_000).saturating_add(4_000);
            let min_ts = latest_ts.saturating_sub(window_ms);
            let skip = guard.timeseries.len().saturating_sub(take);
            let ts: Vec<TimeSeriesPoint> = guard
                .timeseries
                .iter()
                .skip(skip)
                .filter(|p| p.ts_ms >= min_ts)
                .cloned()
                .collect();
            let mut audits: Vec<AuditLogEntry> = guard.audit_logs.iter().cloned().collect();
            audits.reverse();
            let targets = harvest_ip_targets(&guard);
            (
                guard.reachable,
                guard.last_error.clone(),
                guard.health.clone(),
                guard.stats.clone(),
                guard.heuristics.clone(),
                guard.config.clone(),
                guard.bans.clone(),
                guard.xray.clone(),
                guard.forensics.clone(),
                guard.upstream_logs.clone(),
                guard.analytics.clone(),
                audits,
                ts,
                targets,
            )
        };
        // Resolve GeoIP strictly outside `self.state.lock()` so concurrent snapshots & pollers never contend!
        self.geoip.maybe_reload_mmdb();
        let geoip = self
            .geoip
            .resolve_cached_and_enqueue(targets.iter().map(String::as_str));

        DashboardPayload {
            reachable,
            last_error,
            health,
            stats,
            heuristics,
            config,
            bans,
            xray,
            forensics,
            upstream_logs,
            analytics,
            geoip,
            audit_logs: audits,
            timeseries: ts,
        }
    }

    pub fn analytics_facets(&self) -> Result<Value, (u16, String)> {
        self.analytics_json("GET", "/api/v1/facets", None)
    }

    pub fn analytics_query(&self, body: &[u8]) -> Result<Value, (u16, String)> {
        let payload = if body.is_empty() { b"{}" } else { body };
        self.analytics_json("POST", "/api/v1/query", Some(payload))
    }

    pub fn analytics_export(
        &self,
        body: &[u8],
        query: &str,
    ) -> Result<(String, Vec<u8>), (u16, String)> {
        let ep = self.require_analytics_ep()?;
        let path = if query.is_empty() {
            "/api/v1/export".to_string()
        } else {
            format!("/api/v1/export?{query}")
        };
        let payload = if body.is_empty() { b"{}" } else { body };
        let (status, raw) =
            http_raw_target(&ep.0, ep.1.as_deref(), "POST", &path, Some(payload), 12)
                .map_err(|e| (502u16, e))?;
        if (200..300).contains(&status) {
            let is_csv = query.contains("format=csv")
                || String::from_utf8_lossy(payload).contains("\"csv\"");
            let ctype = if is_csv {
                "text/csv; charset=utf-8".to_string()
            } else {
                "application/x-ndjson; charset=utf-8".to_string()
            };
            Ok((ctype, raw))
        } else {
            Err((status, extract_err_msg(&raw)))
        }
    }

    /// Seals active `.jsonl` segments on `frontier` and immediately triggers `HWM` upload into ClickHouse.
    pub fn analytics_sync_now(&self) -> Result<Value, (u16, String)> {
        let seal_val = self
            .http_json("POST", "/api/v1/forensics/seal", Some(b"{}"))
            .unwrap_or(Value::Null);
        let ingest_val = self.analytics_json("POST", "/api/v1/ingest/trigger", Some(b"{}"))?;
        self.refresh_analytics_health();
        self.poll_once();
        Ok(serde_json::json!({
            "seal": seal_val,
            "ingest": ingest_val,
        }))
    }

    /// Combines active `StrategyPlaybook` + recent `decisions` from `frontier` with
    /// analytical recommendations + `Auto-Sync` config from `frontier-analytics`.
    pub fn playbook_bundle(&self, query: &str) -> Result<Value, (u16, String)> {
        let active = self
            .http_json("GET", "/api/v1/playbook", None)
            .unwrap_or(Value::Null);
        let decisions = self
            .http_json("GET", "/api/v1/decisions", None)
            .unwrap_or(Value::Null);
        let rec_path = if query.is_empty() {
            "/api/v1/playbook/recommendations".to_string()
        } else {
            format!("/api/v1/playbook/recommendations?{query}")
        };
        let recommendations = self
            .analytics_json("GET", &rec_path, None)
            .unwrap_or(Value::Null);
        let config = self
            .analytics_json("GET", "/api/v1/playbook/config", None)
            .unwrap_or(Value::Null);
        let ml = self
            .analytics_json("GET", "/api/v1/ml/status", None)
            .unwrap_or(Value::Null);
        let adversarial = self
            .analytics_json("GET", "/api/v1/ml/adversarial", None)
            .unwrap_or(Value::Null);
        let correlations = self
            .analytics_json("GET", "/api/v1/correlations", None)
            .unwrap_or(Value::Null);
        Ok(serde_json::json!({
            "active": active,
            "decisions": decisions,
            "recommendations": recommendations,
            "config": config,
            "ml": ml,
            "adversarial": adversarial,
            "correlations": correlations,
        }))
    }

    pub fn analytics_ml_status(&self) -> Result<Value, (u16, String)> {
        self.analytics_json("GET", "/api/v1/ml/status", None)
    }

    pub fn analytics_ml_adversarial(&self, query: &str) -> Result<Value, (u16, String)> {
        let path = if query.is_empty() {
            "/api/v1/ml/adversarial".to_string()
        } else {
            format!("/api/v1/ml/adversarial?{query}")
        };
        self.analytics_json("GET", &path, None)
    }

    pub fn analytics_correlations(&self, query: &str) -> Result<Value, (u16, String)> {
        let path = if query.is_empty() {
            "/api/v1/correlations".to_string()
        } else {
            format!("/api/v1/correlations?{query}")
        };
        self.analytics_json("GET", &path, None)
    }

    pub fn analytics_ml_train_push(&self) -> Result<Value, (u16, String)> {
        let res = self.analytics_json("POST", "/api/v1/ml/train-push", Some(b"{}"))?;
        self.refresh_analytics_health();
        self.poll_once();
        Ok(res)
    }

    /// Applies either a provided `StrategyPlaybook` JSON or freshly computed recommendations from
    /// `frontier-analytics` (enriching offline `.mmdb` ASN/Country/BGP metadata) directly to `frontier`.
    pub fn playbook_apply(&self, body: &[u8], preserve_pins: bool) -> Result<Value, (u16, String)> {
        let push_body = if body.is_empty() { b"{}" } else { body };
        let push_path = format!("/api/v1/playbook/push?preserve_pins={preserve_pins}");
        match self.analytics_json("POST", &push_path, Some(push_body)) {
            Ok(applied) => {
                self.refresh_analytics_health();
                self.poll_once();
                return Ok(applied);
            }
            Err((404 | 503, _)) => {}
            Err(e) => return Err(e),
        }

        let payload_bytes: Vec<u8> = if body.is_empty() || body == b"{}" {
            let rec = self.analytics_json("GET", "/api/v1/playbook/recommendations", None)?;
            serde_json::to_vec(&rec).map_err(|e| (500u16, e.to_string()))?
        } else {
            body.to_vec()
        };
        let path = format!("/api/v1/playbook?preserve_pins={preserve_pins}");
        self.post_upstream_mutation("PUT", &path, &payload_bytes)
    }

    pub fn playbook_update_config(&self, body: &[u8]) -> Result<Value, (u16, String)> {
        let res = self.analytics_json("PUT", "/api/v1/playbook/config", Some(body))?;
        self.refresh_analytics_health();
        Ok(res)
    }

    fn require_analytics_ep(&self) -> Result<(String, Option<String>), (u16, String)> {
        let g = self.analytics_ep.lock().unwrap();
        match g.as_ref() {
            Some(e) => Ok((e.host_port.clone(), e.token.clone())),
            None => Err((
                503,
                "Сервис frontier-analytics не сконфигурирован (FRONTIER_ANALYTICS_URL)".into(),
            )),
        }
    }

    fn analytics_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, (u16, String)> {
        let (host_port, tok) = self.require_analytics_ep()?;
        let (status, raw) = http_raw_target(&host_port, tok.as_deref(), method, path, body, 12)
            .map_err(|e| (502u16, e))?;
        if (200..300).contains(&status) {
            serde_json::from_slice(&raw).map_err(|e| (502u16, format!("analytics JSON error: {e}")))
        } else {
            Err((status, extract_err_msg(&raw)))
        }
    }

    pub fn ban_upstream(&self, body: &[u8]) -> Result<Value, (u16, String)> {
        self.post_upstream_mutation("POST", "/api/v1/bans", body)
    }

    pub fn unban_upstream(&self, body: &[u8]) -> Result<Value, (u16, String)> {
        self.post_upstream_mutation("POST", "/api/v1/bans/unban", body)
    }

    pub fn purge_auto_bans_upstream(&self) -> Result<Value, (u16, String)> {
        self.post_upstream_mutation("POST", "/api/v1/bans/purge-auto", b"{}")
    }

    pub fn load_global_scanners_upstream(&self) -> Result<Value, (u16, String)> {
        self.post_upstream_mutation("POST", "/api/v1/bans/load-scanners", b"{}")
    }

    pub fn test_alert_upstream(&self) -> Result<Value, (u16, String)> {
        self.post_upstream_mutation("POST", "/api/v1/alerts/test", b"{}")
    }

    pub fn export_forensics_upstream(
        &self,
        limit: usize,
        anomalies_only: bool,
    ) -> Result<Vec<u8>, (u16, String)> {
        let path = format!(
            "/api/v1/forensics/export?limit={}&anomalies_only={}",
            limit.clamp(1, 20_000),
            anomalies_only
        );
        let (status, raw) = self.http_raw("GET", &path, None).map_err(|e| (502u16, e))?;
        if (200..300).contains(&status) {
            Ok(raw)
        } else {
            Err((status, String::from_utf8_lossy(&raw).into_owned()))
        }
    }

    fn post_upstream_mutation(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Value, (u16, String)> {
        let (status, raw) = self
            .http_raw(method, path, Some(body))
            .map_err(|e| (502u16, e))?;
        let parsed: Value = serde_json::from_slice(&raw)
            .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&raw) }));
        if (200..300).contains(&status) {
            self.poll_once();
            Ok(parsed)
        } else {
            let msg = parsed
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("upstream action rejected")
                .to_string();
            Err((status, msg))
        }
    }

    pub fn patch_upstream_config(&self, body: &[u8]) -> Result<Value, (u16, String)> {
        let (status, raw) = self
            .http_raw("PATCH", "/api/v1/config", Some(body))
            .map_err(|e| (502u16, e))?;
        let parsed: Value = serde_json::from_slice(&raw)
            .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&raw) }));
        if status == 200 {
            self.state.lock().unwrap().config = parsed.clone();
            Ok(parsed)
        } else {
            let msg = parsed
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("upstream config update rejected")
                .to_string();
            Err((status, msg))
        }
    }

    pub fn reset_upstream(&self) -> Result<Value, (u16, String)> {
        let (status, raw) = self
            .http_raw("POST", "/api/v1/reset", Some(b"{}"))
            .map_err(|e| (502u16, e))?;
        if status == 200 {
            {
                let mut g = self.state.lock().unwrap();
                g.prev = None;
            }
            self.poll_once();
            Ok(serde_json::from_slice(&raw)
                .unwrap_or_else(|_| serde_json::json!({"status":"reset"})))
        } else {
            Err((status, String::from_utf8_lossy(&raw).into_owned()))
        }
    }

    fn http_json(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Value, String> {
        let (status, raw) = self.http_raw(method, path, body)?;
        if !(200..300).contains(&status) {
            if path == "/healthz" && status == 503 {
                return serde_json::from_slice(&raw).map_err(|e| format!("JSON error: {e}"));
            }
            return Err(format!("upstream {method} {path} returned HTTP {status}"));
        }
        serde_json::from_slice(&raw).map_err(|e| format!("upstream JSON error on {path}: {e}"))
    }

    fn http_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        http_raw_target(
            &self.upstream_host_port,
            self.upstream_token.as_deref(),
            method,
            path,
            body,
            3,
        )
    }
}

fn normalize_host_port(raw_url: &str, default_port: u16) -> String {
    let stripped = raw_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:{default_port}")
    }
}

fn extract_err_msg(raw: &[u8]) -> String {
    serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(raw).into_owned())
}

fn http_raw_target(
    host_port: &str,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>), String> {
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve `{host_port}` failed: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for `{host_port}`"))?;

    let to = Duration::from_secs(timeout_secs.max(1));
    let mut stream = TcpStream::connect_timeout(&addr, to)
        .map_err(|e| format!("connect `{addr}` failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(to));
    let _ = stream.set_write_timeout(Some(to));

    let payload = body.unwrap_or(b"");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");

    let mut wire = Vec::with_capacity(req.len() + payload.len());
    wire.extend_from_slice(req.as_bytes());
    wire.extend_from_slice(payload);
    stream
        .write_all(&wire)
        .map_err(|e| format!("upstream write error: {e}"))?;

    let mut resp = Vec::with_capacity(4096);
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("upstream read error: {e}"))?;

    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        warn!("malformed upstream HTTP response from {host_port}");
        return Err("malformed HTTP response".into());
    };
    let head = std::str::from_utf8(&resp[..sep]).map_err(|_| "invalid HTTP header utf8")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("missing HTTP status code")?;
    debug!(host_port, path, status, "polled upstream endpoint");
    Ok((status, resp[sep + 4..].to_vec()))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn harvest_ip_targets(st: &CollectorState) -> Vec<String> {
    let mut out = Vec::with_capacity(64);
    let mut push = |opt: Option<&str>| {
        if let Some(s) = opt {
            let t = s.trim();
            if !t.is_empty() && t != "system" && t != "frontier" && t != "web" && t != "—" {
                out.push(t.to_string());
            }
        }
    };

    if let Some(subs) = st.heuristics.get("top_subnets").and_then(Value::as_array) {
        for sub in subs {
            push(sub.get("subnet").and_then(Value::as_str));
            if let Some(ips) = sub.get("client_ips").and_then(Value::as_array) {
                for item in ips {
                    push(item.get("ip").and_then(Value::as_str));
                }
            }
        }
    }
    if let Some(evs) = st.heuristics.get("recent_events").and_then(Value::as_array) {
        for ev in evs {
            push(ev.get("subnet_v4").and_then(Value::as_str));
            push(ev.get("client_ip").and_then(Value::as_str));
        }
    }
    if let Some(xrs) = st.xray.as_array() {
        for xr in xrs {
            push(xr.get("client_subnet").and_then(Value::as_str));
            push(xr.get("client_ip").and_then(Value::as_str));
        }
    }
    if let Some(lgs) = st.upstream_logs.as_array() {
        for lg in lgs {
            push(lg.get("subnet").and_then(Value::as_str));
            push(lg.get("client_ip").and_then(Value::as_str));
        }
    }
    if let Some(bns) = st.bans.get("active_bans").and_then(Value::as_array) {
        for b in bns {
            push(b.get("target").and_then(Value::as_str));
        }
    }
    if let Some(sus) = st.bans.get("suspects").and_then(Value::as_array) {
        for s in sus {
            push(s.get("ip").and_then(Value::as_str));
        }
    }
    out
}

fn extract_counters(ts_ms: u64, stats: &Value) -> PrevCounters {
    let p = stats.get("packets");
    let u = |obj: Option<&Value>, k: &str| {
        obj.and_then(|o| o.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };

    let in_total = u(p, "inbound_accept")
        + u(p, "inbound_altered")
        + u(p, "inbound_bypass_mark")
        + u(p, "inbound_dropped_spoofed_rst")
        + u(p, "inbound_dropped_banned");
    let altered_total = u(p, "inbound_altered") + u(p, "outbound_altered");
    let bypass_total = u(p, "inbound_bypass_mark") + u(p, "outbound_bypass_mark");
    let desync_total = u(stats.get("sni_routing"), "desync");
    let syn_drops = stats
        .get("syn_drops_kernel")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ban_drops = stats
        .get("ban_drops_kernel")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        + u(p, "inbound_dropped_banned");

    PrevCounters {
        ts_ms,
        in_total,
        altered_total,
        bypass_total,
        desync_total,
        syn_drops,
        ban_drops,
    }
}
