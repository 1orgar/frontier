use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::info;

use crate::ingestor::AnalyticsEngine;
use crate::models::{
    PlaybookConfig, QueryRequest, StrategyPlaybook, format_events_csv, format_events_jsonl,
};

const MAX_BODY_BYTES: usize = 524_288;

struct ParsedReq {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    too_large: bool,
}

#[derive(Deserialize)]
struct ExportPayload {
    #[serde(default)]
    format: String,
    #[serde(flatten)]
    filter: QueryRequest,
}

pub async fn spawn_analytics_server(
    listen: SocketAddr,
    engine: Arc<AnalyticsEngine>,
    api_token: Option<String>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(listen).await?;
    let bound = listener.local_addr()?;
    info!(listen = %bound, "Frontier Analytics Headless Query & Playbook API listening");

    let tok = api_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let handle = tokio::spawn(async move {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(150), listener.accept()).await {
                Ok(Ok((stream, _peer))) => {
                    let eng = Arc::clone(&engine);
                    let expected = tok.clone();
                    tokio::spawn(async move {
                        let _ = handle_conn(stream, eng, expected).await;
                    });
                }
                Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(_) => continue,
            }
        }
    });

    Ok((bound, handle))
}

async fn handle_conn(
    mut stream: TcpStream,
    engine: Arc<AnalyticsEngine>,
    expected_token: Option<String>,
) -> std::io::Result<()> {
    let Ok(Ok(Some(req))) =
        tokio::time::timeout(Duration::from_secs(10), read_http_req(&mut stream)).await
    else {
        return Ok(());
    };

    if req.method == "OPTIONS" {
        return write_resp(&mut stream, 204, "text/plain", b"").await;
    }

    if req.too_large {
        return write_err(&mut stream, 413, "payload too large (max 512 KiB)").await;
    }

    if req.path != "/healthz"
        && let Some(ref exp) = expected_token
        && !is_authorized(&req.headers, exp)
    {
        return write_resp(
            &mut stream,
            401,
            "application/json",
            br#"{"error":"unauthorized"}"#,
        )
        .await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let body = serde_json::json!({
                "service": "frontier-analytics",
                "version": env!("CARGO_PKG_VERSION"),
                "endpoints": [
                    "GET /healthz",
                    "GET /api/v1/facets",
                    "POST /api/v1/query",
                    "POST /api/v1/export",
                    "POST /api/v1/ingest/trigger",
                    "GET /api/v1/playbook/recommendations",
                    "GET /api/v1/playbook/config",
                    "PUT /api/v1/playbook/config",
                    "POST /api/v1/playbook/push",
                    "GET /api/v1/correlations",
                    "GET /api/v1/ml/status",
                    "GET /api/v1/ml/adversarial",
                    "POST /api/v1/ml/train-push",
                ]
            });
            write_json(&mut stream, 200, &body).await
        }
        ("GET", "/healthz") => {
            let snap = engine.health_snapshot();
            let code = if snap.clickhouse_connected { 200 } else { 503 };
            write_json(&mut stream, code, &snap).await
        }
        ("GET", "/api/v1/facets") => {
            if let Err(e) = engine.ensure_ready().await {
                return write_err(&mut stream, 503, &e).await;
            }
            match engine.backend.query_facets().await {
                Ok(facets) => write_json(&mut stream, 200, &facets).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("POST", "/api/v1/query") => {
            let qreq: QueryRequest = if req.body.is_empty() {
                QueryRequest::default()
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(q) => q,
                    Err(e) => {
                        return write_err(&mut stream, 400, &format!("invalid JSON: {e}")).await;
                    }
                }
            };
            if let Err(e) = engine.ensure_ready().await {
                return write_err(&mut stream, 503, &e).await;
            }
            match engine.backend.execute_query(qreq).await {
                Ok(mut resp) => {
                    engine.mmdb.enrich_query_response(&mut resp);
                    write_json(&mut stream, 200, &resp).await
                }
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("POST", "/api/v1/export") => {
            let mut payload: ExportPayload = if req.body.is_empty() {
                ExportPayload {
                    format: "jsonl".into(),
                    filter: QueryRequest::default(),
                }
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        return write_err(&mut stream, 400, &format!("invalid JSON: {e}")).await;
                    }
                }
            };
            payload.filter.limit = payload.filter.limit.clamp(1, 20_000);
            if let Err(e) = engine.ensure_ready().await {
                return write_err(&mut stream, 503, &e).await;
            }
            match engine.backend.execute_query(payload.filter).await {
                Ok(resp) => {
                    if payload.format.eq_ignore_ascii_case("csv")
                        || req.query.contains("format=csv")
                    {
                        let csv = format_events_csv(&resp.events);
                        write_resp(&mut stream, 200, "text/csv; charset=utf-8", &csv).await
                    } else {
                        let ndjson = format_events_jsonl(&resp.events);
                        write_resp(
                            &mut stream,
                            200,
                            "application/x-ndjson; charset=utf-8",
                            &ndjson,
                        )
                        .await
                    }
                }
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("POST", "/api/v1/ingest/trigger") => match engine.ingest_once().await {
            Ok(rep) => write_json(&mut stream, 200, &rep).await,
            Err(e) => write_err(&mut stream, 502, &e).await,
        },
        ("GET", "/api/v1/playbook/recommendations") => {
            let min_override = parse_query_u64(&req.query, "min_samples");
            match engine.recommend_playbook(min_override).await {
                Ok(pb) => write_json(&mut stream, 200, &pb).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("GET", "/api/v1/playbook/config") => {
            let cfg = engine.playbook_config();
            write_json(&mut stream, 200, &cfg).await
        }
        ("PUT" | "POST", "/api/v1/playbook/config") => {
            let incoming: PlaybookConfig = match serde_json::from_slice(&req.body) {
                Ok(c) => c,
                Err(e) => return write_err(&mut stream, 400, &format!("invalid JSON: {e}")).await,
            };
            let saved = engine.update_playbook_config(incoming);
            write_json(&mut stream, 200, &saved).await
        }
        ("POST" | "PUT", "/api/v1/playbook/push") => {
            let preserve_pins = !req.query.contains("preserve_pins=false");
            let override_pb = if req.body.is_empty() || req.body == b"{}" {
                None
            } else {
                match serde_json::from_slice::<StrategyPlaybook>(&req.body) {
                    Ok(pb) => Some(pb),
                    Err(e) => {
                        return write_err(&mut stream, 400, &format!("invalid Playbook JSON: {e}"))
                            .await;
                    }
                }
            };
            match engine
                .push_playbook_to_frontier(override_pb, preserve_pins)
                .await
            {
                Ok(applied) => write_json(&mut stream, 200, &applied).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("GET", "/api/v1/correlations") => {
            let hrs = parse_query_u64(&req.query, "lookback_hours");
            match engine.cross_asn_correlations(hrs).await {
                Ok(rep) => write_json(&mut stream, 200, &rep).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("GET", "/api/v1/ml/status") => match engine.ml_status_snapshot().await {
            Ok(rep) => write_json(&mut stream, 200, &rep).await,
            Err(e) => write_err(&mut stream, 502, &e).await,
        },
        ("GET", "/api/v1/ml/adversarial") => {
            let hrs = parse_query_u64(&req.query, "lookback_hours");
            match engine.adversarial_simulation_snapshot(hrs).await {
                Ok(rep) => write_json(&mut stream, 200, &rep).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        ("POST" | "PUT", "/api/v1/ml/train-push") => {
            match engine.train_and_push_neural_model().await {
                Ok(rep) => write_json(&mut stream, 200, &rep).await,
                Err(e) => write_err(&mut stream, 502, &e).await,
            }
        }
        _ => write_err(&mut stream, 404, "not found").await,
    }
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v.parse::<u64>().ok();
        }
    }
    None
}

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

fn is_authorized(headers: &HashMap<String, String>, expected: &str) -> bool {
    let exp = expected.as_bytes();
    if let Some(auth) = headers.get("authorization")
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        && constant_time_eq(tok.trim().as_bytes(), exp)
    {
        return true;
    }
    false
}

async fn read_http_req(stream: &mut TcpStream) -> std::io::Result<Option<ParsedReq>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let hdr_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32_768 {
            return Ok(None);
        }
    };

    let head_str = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
    let mut lines = head_str.lines();
    let Some(first) = lines.next() else {
        return Ok(None);
    };
    let mut parts = first.split_whitespace();
    let Some(method) = parts.next().map(str::to_ascii_uppercase) else {
        return Ok(None);
    };
    let Some(raw_target) = parts.next() else {
        return Ok(None);
    };
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let clen = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if clen > MAX_BODY_BYTES {
        return Ok(Some(ParsedReq {
            method,
            path,
            query,
            headers,
            body: Vec::new(),
            too_large: true,
        }));
    }

    let already = buf.len().saturating_sub(hdr_end + 4);
    let mut body = Vec::with_capacity(clen);
    if already > 0 {
        let take = already.min(clen);
        body.extend_from_slice(&buf[hdr_end + 4..hdr_end + 4 + take]);
    }
    while body.len() < clen {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let need = clen - body.len();
        body.extend_from_slice(&chunk[..n.min(need)]);
    }

    Ok(Some(ParsedReq {
        method,
        path,
        query,
        headers,
        body,
        too_large: false,
    }))
}

async fn write_json<T: serde::Serialize>(
    stream: &mut TcpStream,
    status: u16,
    val: &T,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(val).unwrap_or_default();
    write_resp(stream, status, "application/json; charset=utf-8", &bytes).await
}

async fn write_err(stream: &mut TcpStream, status: u16, msg: &str) -> std::io::Result<()> {
    let err = serde_json::json!({ "error": msg });
    write_json(stream, status, &err).await
}

async fn write_resp(
    stream: &mut TcpStream,
    status: u16,
    ctype: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}
