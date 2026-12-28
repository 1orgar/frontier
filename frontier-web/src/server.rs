use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use tracing::{info, warn};

use crate::auth::{AuthError, AuthManager};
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
const MAX_BODY_BYTES: usize = 262_144;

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
    info!(listen = %bound, "Frontier Web UI & JWT Control Plane listening");

    let handle = thread::Builder::new()
        .name("frontier-web-http".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
                        let a = Arc::clone(&auth);
                        let c = Arc::clone(&collector);
                        thread::spawn(move || {
                            let _ = handle_conn(stream, peer.ip(), &a, &c);
                        });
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
        })?;

    Ok((bound, handle))
}

fn handle_conn(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    auth: &AuthManager,
    collector: &UpstreamCollector,
) -> io::Result<()> {
    let Some(req) = parse_request(&mut stream)? else {
        return Ok(());
    };
    let peer_ip = effective_client_ip(peer_ip, &req.headers);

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
            match oidc.start_authorization(&req.headers, now) {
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
                    let secure_attr = if is_https_request(&req.headers) {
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
                    let secure_attr = if is_https_request(&req.headers) {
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

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/api/auth/me") => {
                    let body = serde_json::json!({
                        "user": claims.sub,
                        "role": claims.role,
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
                    let secure_attr = if is_https_request(&req.headers) {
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

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private())
        }
    }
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

fn is_https_request(headers: &HashMap<String, String>) -> bool {
    headers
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
        .unwrap_or(0)
        .min(MAX_BODY_BYTES);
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
        429 => "Too Many Requests",
        502 => "Bad Gateway",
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
