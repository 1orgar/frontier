use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::json;
use tracing::warn;

use crate::protocol::{McpOutcome, handle_jsonrpc_bytes};
use crate::upstream::{ReadOnlyUpstream, constant_time_eq, generate_session_id};

const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_SESSIONS: usize = 256;
const MAX_AUTH_TRACKED_IPS: usize = 2048;
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
const STRIKE_MEMORY_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_PROGRESSIVE_BAN_SECS: u64 = 24 * 3600;
const HTTP_WORKERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (addr_part, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        match canonical_ip(addr_part.parse::<IpAddr>().ok()?) {
            IpAddr::V4(v4) => {
                let prefix = prefix_opt.unwrap_or(32);
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = prefix_opt.unwrap_or(128);
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, canonical_ip(ip)) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    }
}

pub fn default_trusted_proxies() -> Vec<IpCidr> {
    ["127.0.0.0/8", "::1/128", "172.16.0.0/12"]
        .into_iter()
        .filter_map(IpCidr::parse)
        .collect()
}

/// Parses comma-separated trusted reverse-proxy CIDRs.
/// Pass `"none"` to disable proxy header trust completely; empty/None uses `default_trusted_proxies()`.
pub fn parse_trusted_proxies(raw: Option<&str>) -> Vec<IpCidr> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return default_trusted_proxies();
    };
    if text.eq_ignore_ascii_case("none") || text.eq_ignore_ascii_case("off") {
        return Vec::new();
    }
    text.split(',').filter_map(IpCidr::parse).collect()
}

/// Extracts the true client IP while preventing `X-Forwarded-For` spoofing:
/// proxy headers are consulted ONLY when `peer_ip` belongs to `trusted_proxies`, walking right-to-left
/// to pick the rightmost hop outside `trusted_proxies`.
pub fn extract_client_ip(
    peer_ip: IpAddr,
    headers: &HashMap<String, String>,
    trusted_proxies: &[IpCidr],
) -> IpAddr {
    let peer = canonical_ip(peer_ip);
    let is_trusted_peer = trusted_proxies.iter().any(|c| c.contains(peer));
    if !is_trusted_peer {
        return peer;
    }

    if let Some(xff) = headers.get("x-forwarded-for") {
        let parsed_hops: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|part| part.trim().parse::<IpAddr>().ok().map(canonical_ip))
            .collect();
        for &hop in parsed_hops.iter().rev() {
            if !trusted_proxies.iter().any(|c| c.contains(hop)) {
                return hop;
            }
        }
        if let Some(&first) = parsed_hops.first() {
            return first;
        }
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return canonical_ip(real_ip);
    }

    peer
}

#[derive(Debug, Clone)]
pub struct McpHttpConfig {
    pub mcp_token: Option<String>,
    pub allowed_origins: Vec<String>,
    pub require_session: bool,
    /// Maximum failed token attempts within `auth_window` before locking out the client IP (`0` disables lockout).
    pub auth_max_failures: u32,
    /// Sliding observation window for unauthorized token attempts (default: `60s`).
    pub auth_window: Duration,
    /// Base lockout duration on brute-force trigger (default: `900s` = 15m, doubles on repeat waves up to 24h).
    pub auth_ban: Duration,
    /// Reverse-proxy CIDRs trusted to supply `X-Forwarded-For` / `X-Real-IP`.
    pub trusted_proxies: Vec<IpCidr>,
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            mcp_token: None,
            allowed_origins: Vec::new(),
            require_session: false,
            auth_max_failures: 5,
            auth_window: Duration::from_secs(60),
            auth_ban: Duration::from_secs(900),
            trusted_proxies: default_trusted_proxies(),
        }
    }
}

#[derive(Debug, Clone)]
struct AuthIpEntry {
    failures_in_window: u32,
    window_started: Instant,
    last_seen: Instant,
    banned_until: Option<Instant>,
    strike_level: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AuthGuardStats {
    pub locked_ips: usize,
    pub lockouts_total: u64,
    pub unauthorized_total: u64,
    pub blocked_requests_total: u64,
}

pub struct AuthBruteForceGuard {
    max_failures: u32,
    window: Duration,
    base_ban: Duration,
    entries: HashMap<IpAddr, AuthIpEntry>,
    lockouts_total: u64,
    unauthorized_total: u64,
    blocked_requests_total: u64,
}

impl AuthBruteForceGuard {
    pub fn new(max_failures: u32, window: Duration, base_ban: Duration) -> Self {
        Self {
            max_failures,
            window: window.max(Duration::from_millis(100)),
            base_ban: base_ban.max(Duration::from_millis(100)),
            entries: HashMap::new(),
            lockouts_total: 0,
            unauthorized_total: 0,
            blocked_requests_total: 0,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.max_failures > 0
    }

    /// Checks whether `ip` is currently under active brute-force lockout.
    /// Returns `Some(retry_after_secs)` when blocked.
    pub fn check_locked(&mut self, ip: IpAddr, now: Instant) -> Option<u64> {
        if !self.is_enabled() {
            return None;
        }
        let canon = canonical_ip(ip);
        if let Some(entry) = self.entries.get_mut(&canon)
            && let Some(until) = entry.banned_until
        {
            if until > now {
                entry.last_seen = now;
                self.blocked_requests_total += 1;
                let rem = until.duration_since(now);
                let retry_secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
                return Some(retry_secs.max(1));
            }
            entry.banned_until = None;
        }
        None
    }

    /// Records a failed Bearer / `X-API-Key` attempt for `ip`.
    /// Returns `Some(ban_secs)` if this attempt crossed `max_failures` and triggered a lockout.
    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) -> Option<u64> {
        self.unauthorized_total += 1;
        if !self.is_enabled() {
            return None;
        }
        let canon = canonical_ip(ip);
        if !self.entries.contains_key(&canon) && self.entries.len() >= MAX_AUTH_TRACKED_IPS {
            self.evict_stale_or_oldest(now);
        }

        let window = self.window;
        let entry = self.entries.entry(canon).or_insert(AuthIpEntry {
            failures_in_window: 0,
            window_started: now,
            last_seen: now,
            banned_until: None,
            strike_level: 0,
        });

        if now.duration_since(entry.last_seen) >= STRIKE_MEMORY_TTL {
            entry.strike_level = 0;
        }
        if now.duration_since(entry.window_started) >= window {
            entry.failures_in_window = 0;
            entry.window_started = now;
        }

        entry.last_seen = now;
        entry.failures_in_window = entry.failures_in_window.saturating_add(1);

        if entry.failures_in_window >= self.max_failures {
            let mult = 1u64 << entry.strike_level.min(4);
            let raw_ban_ms = (self.base_ban.as_millis() as u64).saturating_mul(mult);
            let max_ban_ms = MAX_PROGRESSIVE_BAN_SECS * 1000;
            let ban_dur = Duration::from_millis(raw_ban_ms.min(max_ban_ms).max(100));

            entry.banned_until = Some(now + ban_dur);
            entry.failures_in_window = 0;
            entry.window_started = now;
            entry.strike_level = entry.strike_level.saturating_add(1);
            self.lockouts_total += 1;

            let retry_secs = ban_dur.as_secs() + u64::from(ban_dur.subsec_nanos() > 0);
            warn!(
                client_ip = %canon,
                max_failures = self.max_failures,
                ban_secs = retry_secs,
                strike_level = entry.strike_level,
                "locked out client IP after repeated unauthorized MCP requests"
            );
            return Some(retry_secs.max(1));
        }

        None
    }

    /// Resets transient failure strikes upon successful authentication from an unlocked IP.
    pub fn record_success(&mut self, ip: IpAddr) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_ip(ip);
        let remove = if let Some(entry) = self.entries.get_mut(&canon) {
            entry.failures_in_window = 0;
            entry.strike_level == 0 && entry.banned_until.is_none()
        } else {
            false
        };
        if remove {
            self.entries.remove(&canon);
        }
    }

    pub fn stats(&mut self, now: Instant) -> AuthGuardStats {
        let mut locked_ips = 0usize;
        for entry in self.entries.values_mut() {
            if let Some(until) = entry.banned_until {
                if until > now {
                    locked_ips += 1;
                } else {
                    entry.banned_until = None;
                }
            }
        }
        AuthGuardStats {
            locked_ips,
            lockouts_total: self.lockouts_total,
            unauthorized_total: self.unauthorized_total,
            blocked_requests_total: self.blocked_requests_total,
        }
    }

    fn evict_stale_or_oldest(&mut self, now: Instant) {
        let stale_ttl = self.window.saturating_mul(2).max(Duration::from_secs(300));
        self.entries.retain(|_, e| {
            let active_ban = e.banned_until.is_some_and(|u| u > now);
            active_ban || now.duration_since(e.last_seen) < stale_ttl
        });
        if self.entries.len() < MAX_AUTH_TRACKED_IPS {
            return;
        }
        // Prefer evicting the oldest unbanned IP so active lockouts remain enforced
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| !e.banned_until.is_some_and(|u| u > now))
            .min_by_key(|(_, e)| e.last_seen)
            .or_else(|| self.entries.iter().min_by_key(|(_, e)| e.last_seen))
            .map(|(ip, _)| *ip);
        if let Some(victim) = candidate {
            self.entries.remove(&victim);
        }
    }
}

struct SessionTable {
    sessions: HashMap<String, Instant>,
}

impl SessionTable {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    fn create(&mut self) -> String {
        let now = Instant::now();
        self.sessions
            .retain(|_, last| now.duration_since(*last) < SESSION_TTL);
        if self.sessions.len() >= MAX_SESSIONS
            && let Some(oldest_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
        {
            self.sessions.remove(&oldest_key);
        }
        let sid = generate_session_id();
        self.sessions.insert(sid.clone(), now);
        sid
    }

    fn touch(&mut self, sid: &str) -> bool {
        let now = Instant::now();
        if let Some(ts) = self.sessions.get_mut(sid) {
            if now.duration_since(*ts) < SESSION_TTL {
                *ts = now;
                return true;
            }
            self.sessions.remove(sid);
        }
        false
    }

    fn remove(&mut self, sid: &str) -> bool {
        self.sessions.remove(sid).is_some()
    }

    fn active_count(&mut self) -> usize {
        let now = Instant::now();
        self.sessions
            .retain(|_, last| now.duration_since(*last) < SESSION_TTL);
        self.sessions.len()
    }
}

/// Runs the MCP newline-delimited JSON-RPC 2.0 loop over `stdin`/`stdout` (or any `BufRead`/`Write` pair).
pub fn run_stdio_loop<R: BufRead, W: Write>(
    upstream: &ReadOnlyUpstream,
    mut reader: R,
    mut writer: W,
    shutdown: &AtomicBool,
) -> io::Result<usize> {
    let mut processed = 0usize;
    let mut line = String::new();
    while !shutdown.load(Ordering::Relaxed) {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        processed += 1;
        if let McpOutcome::Response { payload, .. } =
            handle_jsonrpc_bytes(upstream, trimmed.as_bytes())
        {
            let encoded = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
            writer.write_all(encoded.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(processed)
}

/// Spawns the bounded Streamable HTTP MCP server (`POST /mcp`, `GET /mcp`, `DELETE /mcp`, `GET /healthz`).
pub fn spawn_mcp_http_server(
    listen: SocketAddr,
    upstream: Arc<ReadOnlyUpstream>,
    cfg: McpHttpConfig,
    shutdown: Arc<AtomicBool>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let sessions = Arc::new(Mutex::new(SessionTable::new()));
    let auth_guard = Arc::new(Mutex::new(AuthBruteForceGuard::new(
        cfg.auth_max_failures,
        cfg.auth_window,
        cfg.auth_ban,
    )));
    let cfg = Arc::new(cfg);

    let (tx, rx) = mpsc::sync_channel::<(TcpStream, IpAddr)>(64);
    let rx = Arc::new(Mutex::new(rx));
    let mut workers = Vec::with_capacity(HTTP_WORKERS);

    for idx in 0..HTTP_WORKERS {
        let rx_w = Arc::clone(&rx);
        let up_w = Arc::clone(&upstream);
        let ses_w = Arc::clone(&sessions);
        let guard_w = Arc::clone(&auth_guard);
        let cfg_w = Arc::clone(&cfg);
        let h = thread::Builder::new()
            .name(format!("frontier-mcp-w{idx}"))
            .spawn(move || {
                loop {
                    let (stream, peer_ip) = {
                        let Ok(guard) = rx_w.lock() else { break };
                        match guard.recv() {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let _ = handle_http_conn(stream, peer_ip, &up_w, &ses_w, &guard_w, &cfg_w);
                }
            })
            .expect("spawn frontier-mcp worker");
        workers.push(h);
    }

    let accept_handle = thread::Builder::new()
        .name("frontier-mcp-http".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        let peer_ip = peer_addr.ip();
                        if let Err(mpsc::TrySendError::Full((mut s, _))) =
                            tx.try_send((stream, peer_ip))
                        {
                            let _ = write_http_response(
                                &mut s,
                                503,
                                "application/json",
                                &[],
                                br#"{"error":"server busy"}"#,
                            );
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            drop(tx);
            for w in workers {
                let _ = w.join();
            }
        })
        .expect("spawn frontier-mcp accept thread");

    Ok((local_addr, accept_handle))
}

struct ParsedHttpReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadErr {
    PayloadTooLarge,
    Malformed,
    Io,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedHttpReq, HttpReadErr> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = reader
        .read_line(&mut req_line)
        .map_err(|_| HttpReadErr::Io)?;
    if n == 0 {
        return Err(HttpReadErr::Io);
    }
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpReadErr::Malformed)?
        .to_ascii_uppercase();
    let raw_path = parts.next().ok_or(HttpReadErr::Malformed)?;
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();

    let mut headers = HashMap::new();
    let mut hdr_bytes = req_line.len();
    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line).map_err(|_| HttpReadErr::Io)?;
        if read_n == 0 {
            return Err(HttpReadErr::Malformed);
        }
        hdr_bytes += read_n;
        if hdr_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadErr::PayloadTooLarge);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = match headers.get("content-length") {
        Some(v) => v.parse::<usize>().map_err(|_| HttpReadErr::Malformed)?,
        None => 0,
    };
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(HttpReadErr::PayloadTooLarge);
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| HttpReadErr::Malformed)?;
    }

    Ok(ParsedHttpReq {
        method,
        path,
        headers,
        body,
    })
}

fn is_origin_allowed(origin: &str, extra_allowed: &[String]) -> bool {
    let low = origin.trim().to_ascii_lowercase();
    if low.is_empty() || low == "null" {
        return false;
    }
    if extra_allowed
        .iter()
        .any(|a| a == "*" || a.trim().eq_ignore_ascii_case(origin.trim()))
    {
        return true;
    }
    let stripped = low
        .strip_prefix("http://")
        .or_else(|| low.strip_prefix("https://"))
        .unwrap_or("");
    let host = stripped.split('/').next().unwrap_or("");
    host == "localhost"
        || host.starts_with("localhost:")
        || host == "127.0.0.1"
        || host.starts_with("127.0.0.1:")
        || host == "[::1]"
        || host.starts_with("[::1]:")
}

fn check_bearer_auth(headers: &HashMap<String, String>, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(auth) = headers.get("authorization")
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        return constant_time_eq(tok.trim().as_bytes(), expected.as_bytes());
    }
    if let Some(api_key) = headers.get("x-api-key") {
        return constant_time_eq(api_key.trim().as_bytes(), expected.as_bytes());
    }
    false
}

fn handle_http_conn(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    upstream: &ReadOnlyUpstream,
    sessions: &Mutex<SessionTable>,
    auth_guard: &Mutex<AuthBruteForceGuard>,
    cfg: &McpHttpConfig,
) -> io::Result<()> {
    let peer = if peer_ip.is_unspecified() {
        stream
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else {
        peer_ip
    };

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpReadErr::PayloadTooLarge) => {
            return write_http_response(
                &mut stream,
                413,
                "application/json",
                &[],
                br#"{"error":"payload too large"}"#,
            );
        }
        Err(HttpReadErr::Malformed) => {
            return write_http_response(
                &mut stream,
                400,
                "application/json",
                &[],
                br#"{"error":"bad HTTP request"}"#,
            );
        }
        Err(HttpReadErr::Io) => return Ok(()),
    };

    let auth_required = cfg
        .mcp_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    if req.method == "GET" && req.path == "/healthz" {
        let active_sessions = sessions.lock().unwrap().active_count();
        let gstats = auth_guard.lock().unwrap().stats(Instant::now());
        let body = serde_json::to_vec(&json!({
            "status": "ok",
            "service": "frontier-mcp",
            "version": env!("CARGO_PKG_VERSION"),
            "mode": "read_only",
            "frontier_url": upstream.frontier_base_url(),
            "analytics_configured": upstream.analytics_configured(),
            "auth_required": auth_required,
            "active_sessions": active_sessions,
            "auth_guard": {
                "enabled": auth_required && cfg.auth_max_failures > 0,
                "max_failures": cfg.auth_max_failures,
                "window_secs": cfg.auth_window.as_secs(),
                "ban_secs": cfg.auth_ban.as_secs(),
                "locked_ips": gstats.locked_ips,
                "lockouts_total": gstats.lockouts_total,
                "unauthorized_total": gstats.unauthorized_total,
                "blocked_requests_total": gstats.blocked_requests_total
            }
        }))
        .unwrap_or_default();
        return write_http_response(&mut stream, 200, "application/json", &[], &body);
    }

    if req.path != "/mcp" && req.path != "/mcp/" {
        return write_http_response(
            &mut stream,
            404,
            "application/json",
            &[],
            br#"{"error":"not found; use POST /mcp or GET /healthz"}"#,
        );
    }

    // DNS-rebinding & Origin guard per MCP Streamable HTTP security specification
    if let Some(origin) = req.headers.get("origin")
        && !is_origin_allowed(origin, &cfg.allowed_origins)
    {
        return write_http_response(
            &mut stream,
            403,
            "application/json",
            &[],
            br#"{"jsonrpc":"2.0","error":{"code":-32003,"message":"Forbidden Origin"}}"#,
        );
    }

    if req.method == "OPTIONS" {
        return write_http_response(
            &mut stream,
            204,
            "text/plain",
            &[
                ("Allow", "POST, GET, DELETE, OPTIONS"),
                ("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS"),
                (
                    "Access-Control-Allow-Headers",
                    "Content-Type, Accept, Authorization, X-API-Key, MCP-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
                ),
                (
                    "Access-Control-Expose-Headers",
                    "MCP-Session-Id, MCP-Protocol-Version",
                ),
            ],
            b"",
        );
    }

    // Pre-auth brute-force lockout check + failed-token strike accounting
    if auth_required {
        let client_ip = extract_client_ip(peer, &req.headers, &cfg.trusted_proxies);
        let now = Instant::now();
        if let Some(retry_secs) = auth_guard.lock().unwrap().check_locked(client_ip, now) {
            let retry_hdr = retry_secs.to_string();
            let err_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32029,
                    "message": format!("Too many unauthorized attempts; IP temporarily blocked for {retry_secs}s")
                }
            }))
            .unwrap_or_default();
            return write_http_response(
                &mut stream,
                429,
                "application/json",
                &[("Retry-After", &retry_hdr)],
                &err_body,
            );
        }

        if !check_bearer_auth(&req.headers, cfg.mcp_token.as_deref()) {
            if let Some(ban_secs) = auth_guard.lock().unwrap().record_failure(client_ip, now) {
                let retry_hdr = ban_secs.to_string();
                let err_body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": -32029,
                        "message": format!("Too many unauthorized attempts; IP blocked for {ban_secs}s")
                    }
                }))
                .unwrap_or_default();
                return write_http_response(
                    &mut stream,
                    429,
                    "application/json",
                    &[("Retry-After", &retry_hdr)],
                    &err_body,
                );
            }
            return write_http_response(
                &mut stream,
                401,
                "application/json",
                &[("WWW-Authenticate", "Bearer realm=\"frontier-mcp\"")],
                br#"{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized"}}"#,
            );
        }

        auth_guard.lock().unwrap().record_success(client_ip);
    }

    match req.method.as_str() {
        "DELETE" => {
            let Some(sid) = req.headers.get("mcp-session-id") else {
                return write_http_response(
                    &mut stream,
                    400,
                    "application/json",
                    &[],
                    br#"{"error":"missing MCP-Session-Id header"}"#,
                );
            };
            let existed = sessions.lock().unwrap().remove(sid);
            if existed {
                write_http_response(&mut stream, 204, "text/plain", &[], b"")
            } else {
                write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &[],
                    br#"{"error":"unknown or expired MCP-Session-Id"}"#,
                )
            }
        }
        "GET" => {
            let accept = req
                .headers
                .get("accept")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if !accept.contains("text/event-stream") {
                return write_http_response(
                    &mut stream,
                    405,
                    "application/json",
                    &[("Allow", "POST, DELETE, OPTIONS")],
                    br#"{"error":"GET /mcp requires Accept: text/event-stream; send JSON-RPC via POST /mcp"}"#,
                );
            }
            if let Some(sid) = req.headers.get("mcp-session-id")
                && !sessions.lock().unwrap().touch(sid)
            {
                return write_http_response(
                    &mut stream,
                    404,
                    "application/json",
                    &[],
                    br#"{"error":"unknown or expired MCP-Session-Id"}"#,
                );
            }
            write_http_response(
                &mut stream,
                200,
                "text/event-stream",
                &[("Cache-Control", "no-cache")],
                b": frontier-mcp read-only stream ready\n\n",
            )
        }
        "POST" => {
            let provided_sid = req.headers.get("mcp-session-id").cloned();
            let peek_is_init =
                std::str::from_utf8(&req.body).is_ok_and(|s| s.contains("\"initialize\""));

            if !peek_is_init {
                if let Some(ref sid) = provided_sid {
                    if !sessions.lock().unwrap().touch(sid) {
                        return write_http_response(
                            &mut stream,
                            404,
                            "application/json",
                            &[],
                            br#"{"jsonrpc":"2.0","error":{"code":-32004,"message":"Unknown or expired MCP-Session-Id"}}"#,
                        );
                    }
                } else if cfg.require_session {
                    return write_http_response(
                        &mut stream,
                        400,
                        "application/json",
                        &[],
                        br#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"Missing required MCP-Session-Id header"}}"#,
                    );
                }
            }

            let outcome = handle_jsonrpc_bytes(upstream, &req.body);
            match outcome {
                McpOutcome::NotificationAccepted => {
                    write_http_response(&mut stream, 202, "text/plain", &[], b"")
                }
                McpOutcome::Response {
                    payload,
                    is_initialize,
                    negotiated_version,
                } => {
                    let mut extra_headers: Vec<(&str, String)> = Vec::new();
                    if is_initialize {
                        let new_sid = sessions.lock().unwrap().create();
                        extra_headers.push(("MCP-Session-Id", new_sid));
                        if let Some(ver) = negotiated_version {
                            extra_headers.push(("MCP-Protocol-Version", ver));
                        }
                    } else if let Some(sid) = provided_sid {
                        extra_headers.push(("MCP-Session-Id", sid));
                    }

                    let accept = req
                        .headers
                        .get("accept")
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    let wants_sse_only = accept.contains("text/event-stream")
                        && !accept.contains("application/json");

                    let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
                    let hdr_refs: Vec<(&str, &str)> = extra_headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect();

                    if wants_sse_only {
                        let mut sse_body = Vec::with_capacity(json_bytes.len() + 32);
                        sse_body.extend_from_slice(b"event: message\ndata: ");
                        sse_body.extend_from_slice(&json_bytes);
                        sse_body.extend_from_slice(b"\n\n");
                        write_http_response(
                            &mut stream,
                            200,
                            "text/event-stream",
                            &hdr_refs,
                            &sse_body,
                        )
                    } else {
                        write_http_response(
                            &mut stream,
                            200,
                            "application/json",
                            &hdr_refs,
                            &json_bytes,
                        )
                    }
                }
            }
        }
        _ => write_http_response(
            &mut stream,
            405,
            "application/json",
            &[("Allow", "POST, GET, DELETE, OPTIONS")],
            br#"{"error":"method not allowed"}"#,
        ),
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n",
        status_reason(code),
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

#[allow(dead_code)]
const _ENSURE_IPV6_IMPORT_USED: Ipv6Addr = Ipv6Addr::LOCALHOST;
