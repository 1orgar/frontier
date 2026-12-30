use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::{info, warn};

use crate::auth::{AuthError, AuthManager, RbacRole};
use crate::collector::UpstreamCollector;
use crate::crypto::JwtClaims;
use crate::oidc::form_urlencode;

const INDEX_HTML: &str = include_str!("../static/index.html");
const STYLES_CSS: &str = include_str!("../static/styles.css");
const APP_JS: &str = include_str!("../static/app.js");
const FAVICON_SVG: &str = include_str!("../static/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../static/favicon.ico");
const FAVICON_32_PNG: &[u8] = include_bytes!("../static/favicon-32.png");
const FAVICON_64_PNG: &[u8] = include_bytes!("../static/favicon-64.png");
const APPLE_TOUCH_PNG: &[u8] = include_bytes!("../static/apple-touch-icon.png");
const WEB_MANIFEST: &str = include_str!("../static/manifest.webmanifest");
const MAX_BODY_BYTES: usize = 524_288;

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

struct HttpReq {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    too_large: bool,
}

const WEB_WORKER_THREADS: usize = 16;
const MAX_SSE_CLIENTS: usize = 32;

struct SseClientGuard(Arc<AtomicUsize>);

impl Drop for SseClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn spawn_web_server(
    listen_addr: SocketAddr,
    auth: Arc<AuthManager>,
    collector: Arc<UpstreamCollector>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    info!(
        listen = %bound,
        workers = WEB_WORKER_THREADS,
        "Frontier Web UI, SSE Stream & JWT Control Plane listening"
    );

    let (work_tx, work_rx) = mpsc::sync_channel::<(TcpStream, IpAddr)>(128);
    // Double capacity relative to `active_sse` (`MAX_SSE_CLIENTS = 32`) so bounded registration
    // handover after `active_sse` reservation can never drop an accepted SSE socket due to queue fullness.
    let (sse_reg_tx, sse_reg_rx) =
        mpsc::sync_channel::<(TcpStream, SseClientGuard)>(MAX_SSE_CLIENTS * 2);
    let shared_rx = Arc::new(Mutex::new(work_rx));
    let active_sse = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::with_capacity(WEB_WORKER_THREADS);

    let col_mux = Arc::clone(&collector);
    let sd_mux = Arc::clone(&shutdown);
    let sse_mux_handle = thread::Builder::new()
        .name("frontier-web-sse-mux".into())
        .spawn(move || run_sse_multiplexer(sse_reg_rx, col_mux, sd_mux))?;

    for idx in 0..WEB_WORKER_THREADS {
        let rx_cl = Arc::clone(&shared_rx);
        let auth_cl = Arc::clone(&auth);
        let col_cl = Arc::clone(&collector);
        let sse_cl = Arc::clone(&active_sse);
        let sse_tx_cl = sse_reg_tx.clone();
        let wh = thread::Builder::new()
            .name(format!("frontier-web-w{idx}"))
            .spawn(move || {
                loop {
                    let job = {
                        let Ok(guard) = rx_cl.lock() else {
                            break;
                        };
                        guard.recv()
                    };
                    match job {
                        Ok((stream, peer_ip)) => {
                            let _ = handle_conn(
                                stream, peer_ip, &auth_cl, &col_cl, &sse_cl, &sse_tx_cl,
                            );
                        }
                        Err(_) => break,
                    }
                }
            })?;
        workers.push(wh);
    }
    drop(sse_reg_tx);

    let handle = thread::Builder::new()
        .name("frontier-web-http".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
                        if let Err(mpsc::TrySendError::Full((mut busy_stream, _))) =
                            work_tx.try_send((stream, peer.ip()))
                        {
                            let _ = write_resp(
                                &mut busy_stream,
                                503,
                                "application/json",
                                None,
                                br#"{"error":"server busy"}"#,
                            );
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(e) => {
                        warn!("accept error: {e}");
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
            drop(work_tx);
            for w in workers {
                let _ = w.join();
            }
            let _ = sse_mux_handle.join();
        })?;

    Ok((bound, handle))
}

/// Writes an SSE frame to a non-blocking client socket with a strict `40 ms` stall ceiling,
/// preventing slow/stalled browser tabs from causing Head-of-Line blocking across other SSE operators.
fn write_sse_nonblocking(sock: &mut TcpStream, mut buf: &[u8]) -> bool {
    let deadline = Instant::now() + Duration::from_millis(40);
    while !buf.is_empty() {
        match sock.write(buf) {
            Ok(0) => return false,
            Ok(n) => buf = &buf[n..],
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return false,
        }
    }
    true
}

fn run_sse_multiplexer(
    reg_rx: Receiver<(TcpStream, SseClientGuard)>,
    collector: Arc<UpstreamCollector>,
    shutdown: Arc<AtomicBool>,
) {
    let mut clients: Vec<(TcpStream, SseClientGuard)> = Vec::with_capacity(MAX_SSE_CLIENTS);
    let mut active_sub: Option<Receiver<Arc<Vec<u8>>>> = None;
    let mut idle_ticks = 0u32;

    while !shutdown.load(Ordering::Relaxed) {
        if clients.is_empty() {
            active_sub = None;
            idle_ticks = 0;
            match reg_rx.recv_timeout(Duration::from_millis(200)) {
                Ok(client) => clients.push(client),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        while let Ok(client) = reg_rx.try_recv() {
            clients.push(client);
        }

        let rx = active_sub.get_or_insert_with(|| collector.subscribe_sse());
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(frame) => {
                idle_ticks = 0;
                while let Ok(client) = reg_rx.try_recv() {
                    clients.push(client);
                }
                clients.retain_mut(|(sock, _guard)| write_sse_nonblocking(sock, &frame));
            }
            Err(RecvTimeoutError::Timeout) => {
                idle_ticks += 1;
                if idle_ticks >= 75 {
                    idle_ticks = 0;
                    clients.retain_mut(|(sock, _guard)| {
                        write_sse_nonblocking(sock, b": heartbeat\n\n")
                    });
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                active_sub = None;
            }
        }
    }
}

fn handle_conn(
    mut stream: TcpStream,
    raw_peer_ip: IpAddr,
    auth: &AuthManager,
    collector: &UpstreamCollector,
    active_sse: &Arc<AtomicUsize>,
    sse_reg_tx: &SyncSender<(TcpStream, SseClientGuard)>,
) -> io::Result<()> {
    let Some(req) = parse_request(&mut stream)? else {
        return Ok(());
    };
    if req.too_large {
        return write_resp(
            &mut stream,
            413,
            "application/json",
            None,
            br#"{"error":"payload too large (max 512 KiB)"}"#,
        );
    }
    let trusted_proxy = is_trusted_proxy_ip(raw_peer_ip);
    let peer_ip = effective_client_ip(raw_peer_ip, &req.headers);

    let is_head = req.method == "HEAD";
    match (req.method.as_str(), req.path.as_str()) {
        // Public static assets & container healthcheck
        ("GET" | "HEAD", "/" | "/index.html") => write_asset(
            &mut stream,
            "text/html; charset=utf-8",
            "no-store",
            INDEX_HTML.as_bytes(),
            is_head,
        ),
        ("GET" | "HEAD", "/styles.css") => write_asset(
            &mut stream,
            "text/css; charset=utf-8",
            "no-cache",
            STYLES_CSS.as_bytes(),
            is_head,
        ),
        ("GET" | "HEAD", "/app.js") => write_asset(
            &mut stream,
            "application/javascript; charset=utf-8",
            "no-cache",
            APP_JS.as_bytes(),
            is_head,
        ),
        ("GET" | "HEAD", "/favicon.svg") => write_asset(
            &mut stream,
            "image/svg+xml; charset=utf-8",
            "public, max-age=86400",
            FAVICON_SVG.as_bytes(),
            is_head,
        ),
        ("GET" | "HEAD", "/favicon.ico") => write_asset(
            &mut stream,
            "image/x-icon",
            "public, max-age=86400",
            FAVICON_ICO,
            is_head,
        ),
        ("GET" | "HEAD", "/favicon-32.png") => write_asset(
            &mut stream,
            "image/png",
            "public, max-age=86400",
            FAVICON_32_PNG,
            is_head,
        ),
        ("GET" | "HEAD", "/favicon-64.png") => write_asset(
            &mut stream,
            "image/png",
            "public, max-age=86400",
            FAVICON_64_PNG,
            is_head,
        ),
        ("GET" | "HEAD", "/apple-touch-icon.png" | "/apple-touch-icon-precomposed.png") => {
            write_asset(
                &mut stream,
                "image/png",
                "public, max-age=86400",
                APPLE_TOUCH_PNG,
                is_head,
            )
        }
        ("GET" | "HEAD", "/manifest.webmanifest") => write_asset(
            &mut stream,
            "application/manifest+json; charset=utf-8",
            "public, max-age=86400",
            WEB_MANIFEST.as_bytes(),
            is_head,
        ),
        ("GET" | "HEAD", "/healthz") => write_asset(
            &mut stream,
            "application/json",
            "no-store",
            br#"{"status":"ok","service":"frontier-web"}"#,
            is_head,
        ),

        // Authentication & OIDC discovery/SSO endpoints
        ("GET" | "HEAD", "/api/auth/providers") => {
            let meta = auth.providers_meta();
            let body = serde_json::to_vec(&meta).unwrap_or_default();
            write_asset(&mut stream, "application/json", "no-store", &body, is_head)
        }

        ("GET", "/api/auth/oidc/login") => {
            let Some(oidc) = auth.oidc() else {
                let loc = format!(
                    "/?auth_error={}",
                    form_urlencode("OIDC провайдер не настроен")
                );
                return write_redirect(&mut stream, &loc, &[]);
            };
            let now = AuthManager::now_unix_secs();
            match oidc.start_authorization_for_peer(&req.headers, trusted_proxy, now) {
                Ok(start) => {
                    let secure_attr = if start.is_https { "; Secure" } else { "" };
                    let ctx_cookie = format!(
                        "frontier_oidc_ctx={}; Path=/api/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=600{secure_attr}",
                        start.context_cookie_value
                    );
                    write_redirect(&mut stream, &start.authorize_url, &[ctx_cookie.as_str()])
                }
                Err(err) => {
                    let msg = err.user_message();
                    collector.push_audit(
                        "WARN",
                        &peer_ip.to_string(),
                        "LOGIN_OIDC_FAIL",
                        msg.clone(),
                    );
                    let loc = format!("/?auth_error={}", form_urlencode(&msg));
                    write_redirect(&mut stream, &loc, &[])
                }
            }
        }

        ("GET", "/api/auth/oidc/callback") => {
            let clear_ctx =
                "frontier_oidc_ctx=; Path=/api/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=0";
            let Some(oidc) = auth.oidc() else {
                let loc = format!(
                    "/?auth_error={}",
                    form_urlencode("OIDC провайдер не настроен")
                );
                return write_redirect(&mut stream, &loc, &[clear_ctx]);
            };
            let ctx_cookie = extract_cookie(&req.headers, "frontier_oidc_ctx");
            let now = AuthManager::now_unix_secs();
            match oidc.complete_callback(&req.query, ctx_cookie.as_deref(), now) {
                Ok(identity) => {
                    let ok = auth.issue_token_with_role_and_method(
                        &identity.username,
                        &identity.role,
                        "oidc",
                        now,
                    );
                    collector.push_audit(
                        "INFO",
                        &ok.user,
                        "LOGIN_OIDC",
                        format!(
                            "Authenticated via {} (sub={}, roles=[{}]) from {peer_ip}",
                            oidc.provider_name(),
                            identity.sub,
                            identity.roles.join(",")
                        ),
                    );
                    let secure_attr = if is_https_request(raw_peer_ip, &req.headers) {
                        "; Secure"
                    } else {
                        ""
                    };
                    let jwt_cookie = format!(
                        "frontier_jwt={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
                        ok.token, ok.ttl_secs
                    );
                    write_redirect(&mut stream, "/", &[jwt_cookie.as_str(), clear_ctx])
                }
                Err(err) => {
                    let msg = err.user_message();
                    collector.push_audit(
                        "WARN",
                        &peer_ip.to_string(),
                        "LOGIN_OIDC_FAIL",
                        msg.clone(),
                    );
                    let loc = format!("/?auth_error={}", form_urlencode(&msg));
                    write_redirect(&mut stream, &loc, &[clear_ctx])
                }
            }
        }

        ("POST", "/api/auth/login") => {
            if !has_csrf_header(&req.headers) {
                return write_resp(
                    &mut stream,
                    403,
                    "application/json",
                    None,
                    br#"{"error":"missing X-Frontier-Web header"}"#,
                );
            }
            let Ok(creds) = serde_json::from_slice::<LoginRequest>(&req.body) else {
                return write_resp(
                    &mut stream,
                    400,
                    "application/json",
                    None,
                    br#"{"error":"invalid JSON payload"}"#,
                );
            };

            let now = AuthManager::now_unix_secs();
            match auth.login(peer_ip, &creds.username, &creds.password, now) {
                Ok(ok) => {
                    collector.push_audit(
                        "INFO",
                        &ok.user,
                        "LOGIN",
                        format!("Issued HS256 JWT session for {peer_ip}"),
                    );
                    let secure_attr = if is_https_request(raw_peer_ip, &req.headers) {
                        "; Secure"
                    } else {
                        ""
                    };
                    let cookie = format!(
                        "frontier_jwt={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
                        ok.token, ok.ttl_secs
                    );
                    let body = serde_json::to_vec(&ok).unwrap_or_default();
                    write_resp(&mut stream, 200, "application/json", Some(&cookie), &body)
                }
                Err(AuthError::LocalAuthDisabled) => write_resp(
                    &mut stream,
                    403,
                    "application/json",
                    None,
                    r#"{"error":"Локальный вход отключён политикой безопасности — войдите через SSO (OIDC)"}"#
                        .as_bytes(),
                ),
                Err(AuthError::RateLimited { retry_after_secs }) => {
                    collector.push_audit(
                        "WARN",
                        &peer_ip.to_string(),
                        "LOGIN_RATE_LIMIT",
                        format!("IP locked out for {retry_after_secs}s due to repeated failures"),
                    );
                    let err = serde_json::json!({
                        "error": format!("Слишком много попыток входа. Повторите через {retry_after_secs} с.")
                    });
                    write_resp(
                        &mut stream,
                        429,
                        "application/json",
                        None,
                        &serde_json::to_vec(&err).unwrap_or_default(),
                    )
                }
                Err(_) => {
                    collector.push_audit(
                        "WARN",
                        &peer_ip.to_string(),
                        "LOGIN_FAIL",
                        format!("Failed login attempt for user '{}'", creds.username),
                    );
                    write_resp(
                        &mut stream,
                        401,
                        "application/json",
                        None,
                        r#"{"error":"Неверное имя пользователя или пароль"}"#.as_bytes(),
                    )
                }
            }
        }

        ("POST", "/api/auth/logout") => {
            let now = AuthManager::now_unix_secs();
            let mut logout_url: Option<String> = None;
            if let Some(tok) = extract_jwt(&req.headers) {
                let was_oidc = auth
                    .verify_token(&tok, now)
                    .ok()
                    .is_some_and(|c| c.auth == "oidc");
                auth.revoke_token(&tok, now);
                if was_oidc {
                    logout_url = auth.oidc().and_then(|o| o.build_logout_url(now));
                }
            }
            let clear_cookie = "frontier_jwt=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
            let payload = serde_json::json!({
                "status": "logged_out",
                "logout_url": logout_url,
            });
            write_resp(
                &mut stream,
                200,
                "application/json",
                Some(clear_cookie),
                &serde_json::to_vec(&payload).unwrap_or_default(),
            )
        }

        // Protected JWT API routes
        _ => {
            let now = AuthManager::now_unix_secs();
            let Some((raw_tok, claims)) = authenticate_req(&req.headers, auth, now) else {
                return write_resp(
                    &mut stream,
                    401,
                    "application/json",
                    None,
                    br#"{"error":"unauthorized"}"#,
                );
            };

            if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                && !has_csrf_header(&req.headers)
            {
                return write_resp(
                    &mut stream,
                    403,
                    "application/json",
                    None,
                    br#"{"error":"CSRF check failed"}"#,
                );
            }

            let user_role = RbacRole::from_claim_str(&claims.role);
            let min_role = required_rbac_role(&req.method, &req.path, &req.body);
            if !user_role.satisfies(min_role) {
                let err = serde_json::json!({
                    "error": format!(
                        "insufficient_role: route requires '{}', current role is '{}'",
                        min_role.as_str(),
                        user_role.as_str()
                    ),
                    "required_role": min_role.as_str(),
                    "role": user_role.as_str(),
                });
                return write_resp(
                    &mut stream,
                    403,
                    "application/json",
                    None,
                    &serde_json::to_vec(&err).unwrap_or_default(),
                );
            }

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/api/auth/me") => {
                    let body = serde_json::json!({
                        "user": claims.sub,
                        "role": user_role.as_str(),
                        "auth": claims.auth,
                        "exp": claims.exp,
                        "remaining_secs": claims.exp.saturating_sub(now),
                    });
                    write_resp(
                        &mut stream,
                        200,
                        "application/json",
                        None,
                        &serde_json::to_vec(&body).unwrap_or_default(),
                    )
                }
                ("POST", "/api/auth/refresh") => {
                    auth.revoke_token(&raw_tok, now);
                    let fresh = auth.issue_token_with_role_and_method(
                        &claims.sub,
                        &claims.role,
                        &claims.auth,
                        now,
                    );
                    let secure_attr = if is_https_request(raw_peer_ip, &req.headers) {
                        "; Secure"
                    } else {
                        ""
                    };
                    let cookie = format!(
                        "frontier_jwt={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
                        fresh.token, fresh.ttl_secs
                    );
                    write_resp(
                        &mut stream,
                        200,
                        "application/json",
                        Some(&cookie),
                        &serde_json::to_vec(&fresh).unwrap_or_default(),
                    )
                }
                ("GET", "/api/dashboard") => {
                    let pts = parse_query_usize(&req.query, "points").unwrap_or(90);
                    let payload = collector.snapshot(pts);
                    let body = serde_json::to_vec(&payload).unwrap_or_default();
                    write_resp(&mut stream, 200, "application/json", None, &body)
                }
                ("GET", "/api/events/stream") => {
                    if active_sse
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                            (c < MAX_SSE_CLIENTS).then_some(c + 1)
                        })
                        .is_err()
                    {
                        return write_resp(
                            &mut stream,
                            503,
                            "application/json",
                            None,
                            br#"{"error":"too many active SSE streams"}"#,
                        );
                    }
                    let sse_guard = SseClientGuard(Arc::clone(active_sse));
                    let pts = parse_query_usize(&req.query, "points").unwrap_or(90);
                    let initial = collector.snapshot(pts);
                    let init_json = serde_json::to_vec(&initial).unwrap_or_default();
                    let head = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/event-stream; charset=utf-8\r\n",
                        "Cache-Control: no-cache, no-transform\r\n",
                        "Connection: keep-alive\r\n",
                        "X-Accel-Buffering: no\r\n",
                        "X-Content-Type-Options: nosniff\r\n\r\n"
                    );
                    stream.write_all(head.as_bytes())?;
                    stream.write_all(b"retry: 3000\nevent: dashboard\ndata: ")?;
                    stream.write_all(&init_json)?;
                    stream.write_all(b"\n\n")?;
                    stream.flush()?;

                    if req.query.contains("once=true") {
                        return Ok(());
                    }

                    let _ = stream.set_nonblocking(true);
                    let _ = sse_reg_tx.try_send((stream, sse_guard));
                    Ok(())
                }
                ("GET", "/api/analytics/facets") => match collector.analytics_facets() {
                    Ok(res) => write_resp(
                        &mut stream,
                        200,
                        "application/json",
                        None,
                        &serde_json::to_vec(&res).unwrap_or_default(),
                    ),
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/analytics/query") => match collector.analytics_query(&req.body) {
                    Ok(res) => {
                        collector.push_audit(
                            "INFO",
                            &claims.sub,
                            "ANALYTICS_QUERY",
                            "Executed ClickHouse retrospective query".into(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/analytics/export") => {
                    match collector.analytics_export(&req.body, &req.query) {
                        Ok((ctype, bytes)) => {
                            collector.push_audit(
                                "INFO",
                                &claims.sub,
                                "ANALYTICS_EXPORT",
                                format!(
                                    "Exported filtered ClickHouse slice ({} bytes)",
                                    bytes.len()
                                ),
                            );
                            write_resp(&mut stream, 200, &ctype, None, &bytes)
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("POST", "/api/analytics/sync") => match collector.analytics_sync_now() {
                    Ok(res) => {
                        collector.push_audit(
                            "INFO",
                            &claims.sub,
                            "ANALYTICS_SYNC",
                            "Sealed active forensic/decision segments & triggered ClickHouse HWM upload"
                                .into(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("GET", "/api/analytics/playbook") => match collector.playbook_bundle(&req.query) {
                    Ok(res) => write_resp(
                        &mut stream,
                        200,
                        "application/json",
                        None,
                        &serde_json::to_vec(&res).unwrap_or_default(),
                    ),
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST" | "PUT", "/api/analytics/playbook/apply") => {
                    let preserve_pins = !req.query.contains("preserve_pins=false");
                    match collector.playbook_apply(&req.body, preserve_pins) {
                        Ok(res) => {
                            collector.push_audit(
                                "WARN",
                                &claims.sub,
                                "PLAYBOOK_APPLY",
                                format!(
                                    "Applied StrategyPlaybook to frontier (preserve_pins={preserve_pins})"
                                ),
                            );
                            write_resp(
                                &mut stream,
                                200,
                                "application/json",
                                None,
                                &serde_json::to_vec(&res).unwrap_or_default(),
                            )
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("PUT" | "POST", "/api/analytics/playbook/config") => {
                    match collector.playbook_update_config(&req.body) {
                        Ok(res) => {
                            collector.push_audit(
                                "INFO",
                                &claims.sub,
                                "PLAYBOOK_CONFIG",
                                String::from_utf8_lossy(&req.body).into_owned(),
                            );
                            write_resp(
                                &mut stream,
                                200,
                                "application/json",
                                None,
                                &serde_json::to_vec(&res).unwrap_or_default(),
                            )
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("GET", "/api/analytics/ml/status") => match collector.analytics_ml_status() {
                    Ok(res) => write_resp(
                        &mut stream,
                        200,
                        "application/json",
                        None,
                        &serde_json::to_vec(&res).unwrap_or_default(),
                    ),
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("GET", "/api/analytics/ml/adversarial") => {
                    match collector.analytics_ml_adversarial(&req.query) {
                        Ok(res) => write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        ),
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("GET", "/api/analytics/correlations") => {
                    match collector.analytics_correlations(&req.query) {
                        Ok(res) => write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        ),
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("POST" | "PUT", "/api/analytics/ml/train-push") => {
                    match collector.analytics_ml_train_push() {
                        Ok(res) => {
                            collector.push_audit(
                                "WARN",
                                &claims.sub,
                                "ML_TRAIN_PUSH",
                                "Trained post-change-point Int8 Residual MLP & pushed to frontier"
                                    .into(),
                            );
                            write_resp(
                                &mut stream,
                                200,
                                "application/json",
                                None,
                                &serde_json::to_vec(&res).unwrap_or_default(),
                            )
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("GET", "/api/forensics/export") => {
                    let limit = parse_query_usize(&req.query, "limit").unwrap_or(5_000);
                    let anomalies_only = req.query.contains("anomalies_only=true")
                        || req.query.contains("anomalies_only=1");
                    match collector.export_forensics_upstream(limit, anomalies_only) {
                        Ok(ndjson) => {
                            collector.push_audit(
                                "INFO",
                                &claims.sub,
                                "FORENSICS_EXPORT",
                                format!(
                                    "Exported forensic NDJSON dataset (bytes={}, anomalies_only={})",
                                    ndjson.len(),
                                    anomalies_only
                                ),
                            );
                            write_resp(
                                &mut stream,
                                200,
                                "application/x-ndjson; charset=utf-8",
                                None,
                                &ndjson,
                            )
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("PATCH" | "POST", "/api/config") => {
                    match collector.patch_upstream_config(&req.body) {
                        Ok(updated) => {
                            collector.push_audit(
                                "INFO",
                                &claims.sub,
                                "PATCH_CONFIG",
                                redact_audit_json(&req.body),
                            );
                            let body = serde_json::to_vec(&updated).unwrap_or_default();
                            write_resp(&mut stream, 200, "application/json", None, &body)
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("POST", "/api/bans") => match collector.ban_upstream(&req.body) {
                    Ok(res) => {
                        collector.push_audit(
                            "WARN",
                            &claims.sub,
                            "BAN_ADD",
                            String::from_utf8_lossy(&req.body).into_owned(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/bans/unban") => match collector.unban_upstream(&req.body) {
                    Ok(res) => {
                        collector.push_audit(
                            "INFO",
                            &claims.sub,
                            "BAN_REMOVE",
                            String::from_utf8_lossy(&req.body).into_owned(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/bans/purge-auto") => match collector.purge_auto_bans_upstream() {
                    Ok(res) => {
                        collector.push_audit(
                            "WARN",
                            &claims.sub,
                            "BAN_PURGE_AUTO",
                            "Purged all automatic scanner bans".into(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/bans/load-scanners") => {
                    match collector.load_global_scanners_upstream() {
                        Ok(res) => {
                            collector.push_audit(
                                "WARN",
                                &claims.sub,
                                "BAN_LOAD_SCANNERS",
                                "Loaded 23 global internet scanner CIDRs (Censys/Shodan/Shadowserver)"
                                    .into(),
                            );
                            write_resp(
                                &mut stream,
                                200,
                                "application/json",
                                None,
                                &serde_json::to_vec(&res).unwrap_or_default(),
                            )
                        }
                        Err((code, msg)) => {
                            let err = serde_json::json!({ "error": msg });
                            write_resp(
                                &mut stream,
                                code,
                                "application/json",
                                None,
                                &serde_json::to_vec(&err).unwrap_or_default(),
                            )
                        }
                    }
                }
                ("POST", "/api/alerts/test") => match collector.test_alert_upstream() {
                    Ok(res) => {
                        collector.push_audit(
                            "INFO",
                            &claims.sub,
                            "ALERT_TEST",
                            "Sent test Telegram/Webhook notification".into(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                ("POST", "/api/reset") => match collector.reset_upstream() {
                    Ok(res) => {
                        collector.push_audit(
                            "WARN",
                            &claims.sub,
                            "RESET_STATS",
                            "Reset frontier counters, flow table, and heuristics".into(),
                        );
                        write_resp(
                            &mut stream,
                            200,
                            "application/json",
                            None,
                            &serde_json::to_vec(&res).unwrap_or_default(),
                        )
                    }
                    Err((code, msg)) => {
                        let err = serde_json::json!({ "error": msg });
                        write_resp(
                            &mut stream,
                            code,
                            "application/json",
                            None,
                            &serde_json::to_vec(&err).unwrap_or_default(),
                        )
                    }
                },
                _ => write_resp(
                    &mut stream,
                    404,
                    "application/json",
                    None,
                    br#"{"error":"not found"}"#,
                ),
            }
        }
    }
}

fn has_csrf_header(headers: &HashMap<String, String>) -> bool {
    headers.get("x-frontier-web").is_some_and(|v| !v.is_empty())
}

/// Checks whether a `PATCH /api/config` JSON body modifies security-critical / system-level settings
/// (`webhook_url`, `telegram_*`, `alerts_enabled`, `whitelist_cidrs`, `forensics_enabled`, `forensics_max_disk_mb`)
/// that strictly require `RbacRole::Admin` (while `RbacRole::Editor` can tune L3/L4 traffic/desync/autoban thresholds).
fn config_patch_requires_admin(body: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    const ADMIN_ONLY_CONFIG_KEYS: &[&str] = &[
        "webhook_url",
        "telegram_bot_token",
        "telegram_chat_id",
        "alerts_enabled",
        "alerts_cooldown_secs",
        "alert_on_threat",
        "alert_on_rst_wave",
        "alert_on_autoban",
        "whitelist_cidrs",
        "forensics_enabled",
        "forensics_max_disk_mb",
    ];
    ADMIN_ONLY_CONFIG_KEYS
        .iter()
        .any(|&k| obj.get(k).is_some_and(|v| !v.is_null()))
}

/// Authoritative RBAC route policy matrix (`None < Viewer < Editor < Admin`).
fn required_rbac_role(method: &str, path: &str, body: &[u8]) -> RbacRole {
    match (method, path) {
        // Session introspection & token rotation are open to all authenticated users (including `none` role)
        ("GET", "/api/auth/me") | ("POST", "/api/auth/refresh") => RbacRole::None,

        // Read-only telemetry, SSE stream, ClickHouse retrospective explorer, and dataset exports
        ("GET", "/api/dashboard")
        | ("GET", "/api/events/stream")
        | ("GET", "/api/analytics/facets")
        | ("POST", "/api/analytics/query")
        | ("POST", "/api/analytics/export")
        | ("GET", "/api/analytics/playbook")
        | ("GET", "/api/analytics/correlations")
        | ("GET", "/api/analytics/ml/status")
        | ("GET", "/api/analytics/ml/adversarial")
        | ("GET", "/api/forensics/export") => RbacRole::Viewer,

        // Operational NetOps actions (IP/CIDR bans, Playbook apply/config, HWM sync, NeuralEngine train-push)
        ("POST", "/api/analytics/sync")
        | ("POST" | "PUT", "/api/analytics/playbook/apply")
        | ("PUT" | "POST", "/api/analytics/playbook/config")
        | ("POST" | "PUT", "/api/analytics/ml/train-push")
        | ("POST", "/api/bans")
        | ("POST", "/api/bans/unban")
        | ("POST", "/api/bans/load-scanners") => RbacRole::Editor,

        // Runtime config calibration: Editor for L3/L4 traffic/autoban knobs, Admin for webhooks/tokens/whitelists/disk
        ("PATCH" | "POST", "/api/config") => {
            if config_patch_requires_admin(body) {
                RbacRole::Admin
            } else {
                RbacRole::Editor
            }
        }

        // Destructive & external-egress operations strictly require `Admin`
        ("POST", "/api/bans/purge-auto")
        | ("POST", "/api/alerts/test")
        | ("POST", "/api/reset") => RbacRole::Admin,

        // Unknown `/api/*` routes still require at least `Viewer` before hitting 404
        _ => RbacRole::Viewer,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxyNet {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl TrustedProxyNet {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (addr_str, pref_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        let canon = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match canon {
            IpAddr::V4(v4) => {
                let p = pref_opt.unwrap_or(32);
                if p > 32 {
                    return None;
                }
                let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let p = pref_opt.unwrap_or(128);
                if p > 128 {
                    return None;
                }
                let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(self, raw_ip: IpAddr) -> bool {
        let ip = match raw_ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

fn configured_trusted_proxies() -> &'static [TrustedProxyNet] {
    static TRUSTED: OnceLock<Vec<TrustedProxyNet>> = OnceLock::new();
    TRUSTED.get_or_init(|| {
        std::env::var("FRONTIER_WEB_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .filter_map(TrustedProxyNet::parse)
            .collect()
    })
}

/// Trusts `X-Forwarded-*` / `X-Real-IP` ONLY from loopback (`127.0.0.0/8`, `::1`) and,
/// when `FRONTIER_WEB_TRUSTED_PROXIES` is unset, Docker private bridge networks (`172.16.0.0/12`)
/// — never public WAN peers or arbitrary `10.0.0.0/8` / `192.168.0.0/16` LAN hosts unless explicitly listed.
pub fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    let v4_opt = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            v6.to_ipv4_mapped()
        }
    };
    if let Some(v4) = v4_opt
        && v4.is_loopback()
    {
        return true;
    }
    let configured = configured_trusted_proxies();
    if !configured.is_empty() {
        return configured.iter().any(|n| n.contains(ip));
    }
    // Zero-config compatibility for local Docker Compose reverse-proxy bridges (`172.16.0.0/12`)
    v4_opt.is_some_and(|v4| {
        let oct = v4.octets();
        oct[0] == 172 && (16..=31).contains(&oct[1])
    })
}

fn effective_client_ip(socket_peer: IpAddr, headers: &HashMap<String, String>) -> IpAddr {
    if !is_trusted_proxy_ip(socket_peer) {
        return socket_peer;
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return real_ip;
    }
    if let Some(xff) = headers.get("x-forwarded-for")
        && let Some(first_ip) = xff
            .split(',')
            .next()
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return first_ip;
    }
    socket_peer
}

fn is_https_request(socket_peer: IpAddr, headers: &HashMap<String, String>) -> bool {
    is_trusted_proxy_ip(socket_peer)
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.split(',').next())
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
}

fn extract_cookie(headers: &HashMap<String, String>, cookie_name: &str) -> Option<String> {
    let cookie_hdr = headers.get("cookie")?;
    let prefix = format!("{cookie_name}=");
    for part in cookie_hdr.split(';') {
        if let Some(val) = part.trim().strip_prefix(&prefix)
            && !val.is_empty()
        {
            return Some(val.to_string());
        }
    }
    None
}

fn extract_jwt(headers: &HashMap<String, String>) -> Option<String> {
    if let Some(auth_hdr) = headers.get("authorization")
        && let Some(tok) = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
    {
        let t = tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    extract_cookie(headers, "frontier_jwt")
}

fn authenticate_req(
    headers: &HashMap<String, String>,
    auth: &AuthManager,
    now_secs: u64,
) -> Option<(String, JwtClaims)> {
    let tok = extract_jwt(headers)?;
    let claims = auth.verify_token(&tok, now_secs).ok()?;
    Some((tok, claims))
}

fn parse_query_usize(query: &str, key: &str) -> Option<usize> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=')
            && k == key
        {
            return v.parse().ok();
        }
    }
    None
}

fn parse_request(stream: &mut TcpStream) -> io::Result<Option<HttpReq>> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let Some(method) = parts.next().map(str::to_uppercase) else {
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
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 {
            break;
        }
        let t = h.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if len > MAX_BODY_BYTES {
        return Ok(Some(HttpReq {
            method,
            path,
            query,
            headers,
            body: Vec::new(),
            too_large: true,
        }));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(HttpReq {
        method,
        path,
        query,
        headers,
        body,
        too_large: false,
    }))
}

fn write_asset(
    stream: &mut TcpStream,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    head_only: bool,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: {cache_control}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !head_only && !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_resp(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    set_cookie: Option<&str>,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    };

    let cookie_hdr = set_cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();

    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: no-store\r\n\
         {cookie_hdr}\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_redirect(stream: &mut TcpStream, location: &str, cookies: &[&str]) -> io::Result<()> {
    let safe_loc = location.replace(['\r', '\n'], "");
    let mut cookie_hdrs = String::new();
    for c in cookies {
        cookie_hdrs.push_str("Set-Cookie: ");
        cookie_hdrs.push_str(c);
        cookie_hdrs.push_str("\r\n");
    }
    let head = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {safe_loc}\r\n\
         Content-Length: 0\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         {cookie_hdrs}\
         Connection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

pub fn redact_audit_json(raw: &[u8]) -> String {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return "<non-json payload>".to_string();
    };
    if let Some(obj) = val.as_object_mut() {
        for (k, v) in obj.iter_mut() {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("secret")
                || kl.contains("password")
                || kl == "webhook_url"
            {
                *v = serde_json::Value::String("***".to_string());
            }
        }
    }
    serde_json::to_string(&val).unwrap_or_else(|_| "<redacted>".to_string())
}
