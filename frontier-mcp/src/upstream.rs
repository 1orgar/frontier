use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_UPSTREAM_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Constant-time byte comparison to prevent timing side-channel leaks on Bearer tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates a 32-character visible-ASCII hex `MCP-Session-Id` from OS CSPRNG (`/dev/urandom`).
pub fn generate_session_id() -> String {
    let mut buf = [0u8; 16];
    let ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !ok {
        let ts = now_unix_ms();
        let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        buf[..8].copy_from_slice(&ts.to_le_bytes());
        buf[8..].copy_from_slice(&seq.to_le_bytes());
    }
    let mut out = String::with_capacity(32);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BriefingCheckpoint {
    pub ts_ms: u64,
    pub uptime_secs: u64,
    pub completed_handshakes: u64,
    pub subscriber_ok: u64,
    pub subscriber_fail: u64,
    pub raw_inject_ok: u64,
    pub ban_drops_kernel: u64,
    pub spoofed_rst_dropped: u64,
    pub ml_version: Option<u64>,
    pub hhi_pct: Option<u64>,
}

/// Strictly Read-Only client for `frontier` (`:9104`) and `frontier-analytics` (`:9910`).
/// Architecturally permits only `GET` endpoints and read-only ClickHouse `POST /api/v1/query`.
pub struct ReadOnlyUpstream {
    frontier_base: String,
    frontier_token: Option<String>,
    analytics_base: Option<String>,
    analytics_token: Option<String>,
    timeout: Duration,
    last_briefing: Mutex<Option<BriefingCheckpoint>>,
}

impl ReadOnlyUpstream {
    pub fn new(
        frontier_url: &str,
        frontier_token: Option<String>,
        analytics_url: Option<String>,
        analytics_token: Option<String>,
        timeout_ms: u64,
    ) -> Self {
        let clean_fr = frontier_url.trim().trim_end_matches('/').to_string();
        let clean_an = analytics_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        Self {
            frontier_base: clean_fr,
            frontier_token: frontier_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            analytics_base: clean_an,
            analytics_token: analytics_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            timeout: Duration::from_millis(timeout_ms.clamp(250, 30_000)),
            last_briefing: Mutex::new(None),
        }
    }

    pub fn analytics_configured(&self) -> bool {
        self.analytics_base.is_some()
    }

    pub fn frontier_base_url(&self) -> &str {
        &self.frontier_base
    }

    pub fn swap_briefing_checkpoint(&self, next: BriefingCheckpoint) -> Option<BriefingCheckpoint> {
        let mut guard = self.last_briefing.lock().unwrap();
        guard.replace(next)
    }

    pub fn frontier_get(&self, path: &str) -> Result<Value, String> {
        if !path.starts_with('/') {
            return Err("internal error: frontier GET path must start with '/'".into());
        }
        http_exchange_json(
            "GET",
            &self.frontier_base,
            path,
            self.frontier_token.as_deref(),
            None,
            self.timeout,
        )
    }

    pub fn analytics_get(&self, path: &str) -> Result<Value, String> {
        let Some(ref base) = self.analytics_base else {
            return Err("frontier-analytics URL is not configured".into());
        };
        if !path.starts_with('/') {
            return Err("internal error: analytics GET path must start with '/'".into());
        }
        http_exchange_json(
            "GET",
            base,
            path,
            self.analytics_token.as_deref(),
            None,
            self.timeout,
        )
    }

    /// Executes a strictly read-only analytical slice query (`POST /api/v1/query`) on `frontier-analytics`.
    pub fn analytics_query(&self, query_payload: &Value) -> Result<Value, String> {
        let Some(ref base) = self.analytics_base else {
            return Err("frontier-analytics URL is not configured".into());
        };
        let body = serde_json::to_vec(query_payload)
            .map_err(|e| format!("failed to serialize analytics query: {e}"))?;
        http_exchange_json(
            "POST",
            base,
            "/api/v1/query",
            self.analytics_token.as_deref(),
            Some(&body),
            self.timeout,
        )
    }

    /// Streams strictly read-only raw forensic passport rows (`POST /api/v1/export` with `format: "jsonl"`)
    /// from `frontier-analytics` for episode clustering, phase separation, and profile cross-tabulation.
    pub fn analytics_export_jsonl(&self, export_payload: &Value) -> Result<Vec<Value>, String> {
        let Some(ref base) = self.analytics_base else {
            return Err("frontier-analytics URL is not configured".into());
        };
        let mut req_obj = export_payload.clone();
        if let Some(map) = req_obj.as_object_mut() {
            map.insert("format".into(), Value::String("jsonl".into()));
        }
        let body = serde_json::to_vec(&req_obj)
            .map_err(|e| format!("failed to serialize analytics export query: {e}"))?;
        let raw_bytes = http_exchange_bytes(
            "POST",
            base,
            "/api/v1/export",
            self.analytics_token.as_deref(),
            Some(&body),
            self.timeout,
        )?;
        let text = String::from_utf8_lossy(&raw_bytes);
        let mut rows = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                rows.push(v);
            }
        }
        Ok(rows)
    }
}

fn parse_http_host_port(base_url: &str, default_port: u16) -> Result<(String, u16), String> {
    let rest = if let Some(r) = base_url.strip_prefix("http://") {
        r
    } else if base_url.starts_with("https://") {
        return Err(
            "upstream URL uses https://; connect frontier-mcp to internal http:// API endpoints"
                .into(),
        );
    } else {
        base_url
    };
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err("empty upstream host".into());
    }
    if let Some(bracket_end) = authority.find(']')
        && authority.starts_with('[')
    {
        let host = &authority[1..bracket_end];
        let after = &authority[bracket_end + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in `{authority}`"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in `{authority}`"))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_line.is_empty() {
            pos += rel_end + 2;
            continue;
        }
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid chunked size `{size_line}`"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("truncated chunked HTTP response".into());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn http_exchange_json(
    method: &str,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Value, String> {
    let body_bytes = http_exchange_bytes(method, base_url, path, bearer_token, body, timeout)?;
    serde_json::from_slice::<Value>(&body_bytes)
        .map_err(|e| format!("invalid JSON from `{path}`: {e}"))
}

fn http_exchange_bytes(
    method: &str,
    base_url: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (host, port) = parse_http_host_port(base_url, 9104)?;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve `{host}:{port}` failed: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for `{host}:{port}`"))?;

    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect `{host}:{port}` failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let host_hdr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write HTTP header to `{host}:{port}` failed: {e}"))?;
    if let Some(payload) = body {
        stream
            .write_all(payload)
            .map_err(|e| format!("write HTTP body to `{host}:{port}` failed: {e}"))?;
    }
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len() + n > MAX_UPSTREAM_RESPONSE_BYTES {
                    return Err(format!(
                        "upstream response from `{host}:{port}{path}` exceeded 4 MiB limit"
                    ));
                }
                resp.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "read HTTP response from `{host}:{port}` failed: {e}"
                ));
            }
        }
    }

    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(format!(
            "malformed HTTP response from `{host}:{port}{path}`"
        ));
    };
    let head = std::str::from_utf8(&resp[..sep]).unwrap_or("");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);

    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });

    let raw_body = &resp[sep + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    if !(200..300).contains(&status) {
        let preview = String::from_utf8_lossy(&body_bytes);
        return Err(format!(
            "upstream `{method} {path}` returned HTTP {status}: {}",
            preview.trim()
        ));
    }

    Ok(body_bytes)
}
