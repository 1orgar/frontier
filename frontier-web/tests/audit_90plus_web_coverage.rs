use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::Parser;
use frontier_web::auth::AuthManager;
use frontier_web::collector::UpstreamCollector;
use frontier_web::geoip::{GeoIpResolver, classify_special_ip, normalize_target_to_ip};
use frontier_web::server::spawn_web_server;
use frontier_web::{WebCli, run_web_daemon};

fn raw_http_bytes(addr: SocketAddr, req: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, head, buf[sep + 4..].to_vec())
}

fn read_full_http_req(st: &mut TcpStream) -> String {
    let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
    let mut data = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        match st.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                data.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let hdr = String::from_utf8_lossy(&data[..pos]);
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && data.len() >= end + content_len
                {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

#[test]
fn test_geoip_batch_chunked_special_ips_cgnat_hints_and_target_harvesting() {
    // 1. Special IPv4 & IPv6 classification + CIDR normalization edge cases
    assert_eq!(normalize_target_to_ip("0.0.0.0"), None);
    assert_eq!(normalize_target_to_ip("::"), None);
    assert_eq!(normalize_target_to_ip("not-an-ip"), None);
    assert_eq!(
        normalize_target_to_ip("::ffff:185.220.101.88"),
        Some("185.220.101.88".parse().unwrap())
    );
    assert_eq!(
        normalize_target_to_ip("2a02:6b8:c00::/48"),
        Some("2a02:6b8:c00::1".parse().unwrap())
    );

    for (raw_ip, expected_cc) in [
        ("10.0.0.18", "VPN"),
        ("100.64.2.10", "VPN"),
        ("172.28.0.10", "LAN"),
        ("192.168.1.1", "LAN"),
        ("127.0.0.1", "LO"),
        ("169.254.10.20", "LAN"),
        ("192.0.2.5", "LAN"),
        ("::1", "LO"),
        ("fc00::1234", "LAN"),
        ("fe80::1", "LAN"),
    ] {
        let info = classify_special_ip(raw_ip.parse().unwrap()).expect(raw_ip);
        assert_eq!(info.country_code, expected_cc);
    }
    assert!(classify_special_ip("2a02:6b8:c00::1".parse().unwrap()).is_none());

    // 2. Local mock GeoIP batch server serving Transfer-Encoding: chunked JSON
    let geo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    geo_listener.set_nonblocking(true).unwrap();
    let geo_addr = geo_listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_geo = Arc::clone(&stop);

    let geo_srv = thread::spawn(move || {
        while !stop_geo.load(Ordering::Relaxed) {
            match geo_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = read_full_http_req(&mut st);
                    let payload = r#"[{"status":"success","query":"185.220.101.88","country":"Finland","countryCode":"FI","regionName":"Helsinki","city":"Helsinki","isp":"","org":"Nordic Cloud Hosting","as":"AS64501 NordicCloud","mobile":false,"hosting":true},{"status":"success","query":"85.140.1.1","country":"Sweden","countryCode":"SE","regionName":"Skåne","city":"Malmö","isp":"Nordic Mobile LTE","org":"Nordic Mobile","as":"AS64504 NordicMobile","mobile":true,"hosting":false},{"status":"success","query":"2a02:6b8:c00::1","country":"Switzerland","countryCode":"CH","regionName":"","city":"Zürich","isp":"","org":"","as":"AS19281 Quad9","mobile":false,"hosting":false},{"status":"fail","query":"93.184.216.34"}]"#;
                    let mut mid = payload.len() / 2;
                    while !payload.is_char_boundary(mid) {
                        mid += 1;
                    }
                    let p1 = &payload[..mid];
                    let p2 = &payload[mid..];
                    let chunked = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        p1.len(),
                        p1,
                        p2.len(),
                        p2
                    );
                    let _ = st.write_all(chunked.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Mock `frontier` upstream capturing `/api/v1/bans/cgnat-hint` + serving rich IP targets & 503 degraded `/healthz`
    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    up_listener.set_nonblocking(true).unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let saw_hosting_hint = Arc::new(AtomicBool::new(false));
    let saw_mobile_hint = Arc::new(AtomicBool::new(false));
    let saw_hosting_cl = Arc::clone(&saw_hosting_hint);
    let saw_mobile_cl = Arc::clone(&saw_mobile_hint);
    let stop_up = Arc::clone(&stop);

    let up_srv = thread::spawn(move || {
        while !stop_up.load(Ordering::Relaxed) {
            match up_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let req = read_full_http_req(&mut st);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let (code, json) = match (method, path) {
                        ("GET", "/healthz") => (
                            503u16,
                            r#"{"status":"degraded","version":"1.0.0","nft_table_present":false}"#,
                        ),
                        ("GET", "/api/v1/stats") => (
                            200,
                            r#"{"uptime_secs":42,"active_flows":1,"tracked_subnets":2,"threat_level":0,"syn_drops_kernel":10,"ban_drops_kernel":4,"packets":{"inbound_accept":50,"inbound_altered":10,"inbound_bypass_mark":5,"inbound_dropped_spoofed_rst":1,"inbound_dropped_banned":2,"outbound_accept":20,"outbound_altered":15,"outbound_bypass_mark":5},"sni_routing":{"desync":8}}"#,
                        ),
                        ("GET", "/api/v1/heuristics") => (
                            200,
                            r#"{"threat_level":0,"tracked_subnets":2,"top_subnets":[{"subnet":"85.140.1.0/24","client_ips":[{"ip":"85.140.1.1"}]},{"subnet":"10.0.0.0/24","client_ips":[{"ip":"10.0.0.5"}]}],"recent_events":[{"subnet_v4":"2a02:6b8:c00::/48","client_ip":"93.184.216.34"}]}"#,
                        ),
                        ("GET", "/api/v1/logs") => (
                            200,
                            r#"[{"id":1,"subnet":"system","client_ip":null},{"id":2,"subnet":"85.140.1.0/24","client_ip":"85.140.1.1"}]"#,
                        ),
                        ("GET", "/api/v1/bans") => (
                            200,
                            r#"{"active_bans":[{"target":"93.184.216.34"}],"suspects":[{"ip":"185.220.101.88"}]}"#,
                        ),
                        ("GET", "/api/v1/xray") => (
                            200,
                            r#"[{"id":1,"client_subnet":"85.140.1.0/24","client_ip":"85.140.1.1"}]"#,
                        ),
                        ("GET", "/api/v1/forensics/insights") => (
                            200,
                            r#"{"enabled":true,"total_recorded":12,"subnet_reliability":[{"subnet":"85.140.1.0/24","sample_ip":"85.140.1.1"}],"payload_signatures":[{"sample_ip":"185.220.101.88"}],"recent_anomalies":[{"subnet":"85.140.1.0/24","client_ip":"85.140.1.1"}]}"#,
                        ),
                        ("GET", "/api/v1/forensics/export?limit=10&anomalies_only=true") => {
                            (200, "{\"id\":1,\"is_anomaly\":true}\n")
                        }
                        ("POST", "/api/v1/bans/cgnat-hint") => {
                            if req.contains("185.220.101.88") {
                                saw_hosting_cl.store(true, Ordering::Relaxed);
                            }
                            if req.contains("85.140.1.1") {
                                saw_mobile_cl.store(true, Ordering::Relaxed);
                            }
                            (
                                200,
                                r#"{"disqualified_hosting":1,"mobile_confirmed":1,"retro_banned":1}"#,
                            )
                        }
                        ("GET", "/api/v1/config") => {
                            (200, r#"{"desync":{"strategy":"polymorphic"}}"#)
                        }
                        _ => (400, r#"{"error":"simulated upstream rejection"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    );
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let geoip = GeoIpResolver::with_upstream(geo_addr, 0);
    let collector = UpstreamCollector::with_geoip(&format!("http://{up_addr}"), None, geoip);
    let geo_h = collector.spawn_geoip_worker(Arc::clone(&stop));
    let poll_h = collector.spawn_poller(Duration::from_millis(120), Arc::clone(&stop));

    for _ in 0..100 {
        if saw_hosting_hint.load(Ordering::Relaxed) && saw_mobile_hint.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(saw_hosting_hint.load(Ordering::Relaxed));
    assert!(saw_mobile_hint.load(Ordering::Relaxed));

    let snap = collector.snapshot(30);
    assert!(snap.reachable);
    assert_eq!(snap.health["status"], "degraded");
    assert!(snap.geoip.get("185.220.101.88").unwrap().hosting);
    assert!(snap.geoip.get("85.140.1.0/24").unwrap().mobile);
    assert_eq!(
        snap.geoip.get("2a02:6b8:c00::/48").unwrap().country_code,
        "CH"
    );
    assert_eq!(snap.geoip.get("10.0.0.5").unwrap().country_code, "VPN");

    // Upstream 400 error propagation across mutation helpers + forensics export
    let exp_bytes = collector.export_forensics_upstream(10, true).unwrap();
    assert!(String::from_utf8_lossy(&exp_bytes).contains("\"is_anomaly\":true"));
    assert_eq!(
        collector
            .export_forensics_upstream(99, false)
            .unwrap_err()
            .0,
        400
    );
    assert_eq!(collector.ban_upstream(b"{}").unwrap_err().0, 400);
    assert_eq!(collector.unban_upstream(b"{}").unwrap_err().0, 400);
    assert_eq!(collector.purge_auto_bans_upstream().unwrap_err().0, 400);
    assert_eq!(
        collector.load_global_scanners_upstream().unwrap_err().0,
        400
    );
    assert_eq!(collector.test_alert_upstream().unwrap_err().0, 400);
    assert_eq!(collector.reset_upstream().unwrap_err().0, 400);

    stop.store(true, Ordering::Relaxed);
    poll_h.join().unwrap();
    geo_h.join().unwrap();
    up_srv.join().unwrap();
    geo_srv.join().unwrap();
}

#[test]
fn test_web_server_favicons_head_cookie_auth_bruteforce_502_and_run_web_daemon() {
    // Collector pointing to a dead port (127.0.0.1:9) -> exercises 502 Bad Gateway branches cleanly
    let dead_collector = UpstreamCollector::new("127.0.0.1:9", None);
    dead_collector.poll_once();
    assert!(!dead_collector.snapshot(20).reachable);

    let auth = Arc::new(AuthManager::new("admin".into(), "Pass!1234", None, 3600));
    let stop = Arc::new(AtomicBool::new(false));
    let (addr, web_h) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&auth),
        Arc::clone(&dead_collector),
        Arc::clone(&stop),
    )
    .unwrap();

    // GET & HEAD on every static asset & multi-format favicon route
    for path in [
        "/",
        "/index.html",
        "/styles.css",
        "/app.js",
        "/favicon.svg",
        "/favicon.ico",
        "/favicon-32.png",
        "/favicon-64.png",
        "/apple-touch-icon.png",
        "/apple-touch-icon-precomposed.png",
        "/manifest.webmanifest",
        "/healthz",
    ] {
        let (c_get, _, b_get) = raw_http_bytes(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        );
        assert_eq!(c_get, 200, "GET {path}");
        assert!(!b_get.is_empty(), "GET {path} body empty");

        let (c_head, _, b_head) = raw_http_bytes(
            addr,
            &format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        );
        assert_eq!(c_head, 200, "HEAD {path}");
        assert!(b_head.is_empty(), "HEAD {path} must have empty body");
    }

    // Invalid JSON on login -> 400
    assert_eq!(
        raw_http_bytes(
            addr,
            "POST /api/auth/login HTTP/1.1\r\nX-Frontier-Web: 1\r\nContent-Length: 4\r\n\r\n{bad"
        )
        .0,
        400
    );

    // Valid login first to grab a Cookie JWT before triggering IP rate-limit lockout
    let ok_login = r#"{"username":"admin","password":"Pass!1234"}"#;
    let (c_ok, _, b_ok) = raw_http_bytes(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{ok_login}",
            ok_login.len()
        ),
    );
    assert_eq!(c_ok, 200);
    let jwt = serde_json::from_slice::<serde_json::Value>(&b_ok).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Authenticate via `Cookie: frontier_jwt=...` (no Authorization header!)
    assert_eq!(
        raw_http_bytes(
            addr,
            &format!("GET /api/auth/me HTTP/1.1\r\nCookie: theme=dark; frontier_jwt={jwt}\r\n\r\n")
        )
        .0,
        200
    );

    // Missing CSRF header on authenticated POST -> 403
    assert_eq!(
        raw_http_bytes(
            addr,
            &format!("POST /api/reset HTTP/1.1\r\nCookie: frontier_jwt={jwt}\r\nContent-Length: 2\r\n\r\n{{}}")
        )
        .0,
        403
    );

    // Unknown authenticated API path -> 404
    assert_eq!(
        raw_http_bytes(
            addr,
            &format!("GET /api/unknown-route HTTP/1.1\r\nCookie: frontier_jwt={jwt}\r\n\r\n")
        )
        .0,
        404
    );

    // Upstream unreachable -> 502 across all BFF mutation proxy endpoints & forensics export
    assert_eq!(
        raw_http_bytes(
            addr,
            &format!(
                "GET /api/forensics/export?limit=50&anomalies_only=true HTTP/1.1\r\nCookie: frontier_jwt={jwt}\r\n\r\n"
            ),
        )
        .0,
        502
    );
    for (method, path) in [
        ("PATCH", "/api/config"),
        ("POST", "/api/bans"),
        ("POST", "/api/bans/unban"),
        ("POST", "/api/bans/purge-auto"),
        ("POST", "/api/bans/load-scanners"),
        ("POST", "/api/alerts/test"),
        ("POST", "/api/reset"),
    ] {
        let (code, _, _) = raw_http_bytes(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nCookie: frontier_jwt={jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert_eq!(code, 502, "{method} {path} expected 502");
    }

    // 6 failed login attempts -> 401, 7th -> 429 rate-limited!
    let bad_login = r#"{"username":"admin","password":"wrong"}"#;
    for _ in 0..6 {
        assert_eq!(
            raw_http_bytes(
                addr,
                &format!(
                    "POST /api/auth/login HTTP/1.1\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{bad_login}",
                    bad_login.len()
                )
            )
            .0,
            401
        );
    }
    assert_eq!(
        raw_http_bytes(
            addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{bad_login}",
                bad_login.len()
            )
        )
        .0,
        429
    );

    // Occupy `addr` while testing `run_web_daemon` bind failure -> ExitCode::FAILURE!
    let fail_cli = WebCli::try_parse_from([
        "frontier-web",
        "--listen",
        &addr.to_string(),
        "--frontier-url",
        "http://127.0.0.1:9",
        "--log-level",
        "error",
    ])
    .unwrap();
    assert_eq!(
        run_web_daemon(fail_cli, Some(Arc::new(AtomicBool::new(false)))),
        ExitCode::FAILURE
    );

    stop.store(true, Ordering::Relaxed);
    web_h.join().unwrap();

    // Full `run_web_daemon` lifecycle on ephemeral port -> ExitCode::SUCCESS
    let ok_cli = WebCli::try_parse_from([
        "frontier-web",
        "--listen",
        "127.0.0.1:0",
        "--frontier-url",
        "http://127.0.0.1:9",
        "--poll-ms",
        "250",
        "--log-level",
        "error",
    ])
    .unwrap();
    let daemon_sd = Arc::new(AtomicBool::new(false));
    let daemon_sd_cl = Arc::clone(&daemon_sd);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        daemon_sd_cl.store(true, Ordering::Relaxed);
    });
    assert_eq!(run_web_daemon(ok_cli, Some(daemon_sd)), ExitCode::SUCCESS);
}

#[test]
fn test_zitadel_oidc_pkce_discovery_callback_roles_csrf_refresh_and_rp_logout() {
    use frontier_web::crypto::{base64url_encode, sha256};
    use frontier_web::oidc::{
        OidcClient, OidcConfig, OidcTokenAuthMethod, build_client_secret_basic_header,
        parse_csv_list, parse_query_params,
    };
    use std::sync::Mutex;

    let idp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    idp_listener.set_nonblocking(true).unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let issuer = format!("http://{idp_addr}");

    let stored_challenge = Arc::new(Mutex::new(String::new()));
    let stored_nonce = Arc::new(Mutex::new(String::new()));
    let role_to_emit = Arc::new(Mutex::new("frontier-admin".to_string()));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_idp = Arc::clone(&stop);
    let ch_srv = Arc::clone(&stored_challenge);
    let nonce_srv = Arc::clone(&stored_nonce);
    let role_srv = Arc::clone(&role_to_emit);
    let issuer_srv = issuer.clone();

    let idp_thread = thread::spawn(move || {
        while !stop_idp.load(Ordering::Relaxed) {
            match idp_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let raw = read_full_http_req(&mut st);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");

                    if path == "/.well-known/openid-configuration" {
                        let doc = serde_json::json!({
                            "issuer": issuer_srv,
                            "authorization_endpoint": format!("{issuer_srv}/oauth/v2/authorize"),
                            "token_endpoint": format!("{issuer_srv}/oauth/v2/token"),
                            "userinfo_endpoint": format!("{issuer_srv}/oidc/v1/userinfo"),
                            "end_session_endpoint": format!("{issuer_srv}/oidc/v1/end_session"),
                            "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"]
                        });
                        let b = serde_json::to_vec(&doc).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            b.len(),
                            String::from_utf8_lossy(&b)
                        );
                        let _ = st.write_all(resp.as_bytes());
                    } else if path == "/oauth/v2/token" {
                        let expected_basic =
                            build_client_secret_basic_header("783664015@frontier", "sec!2026");
                        assert!(
                            raw.contains(&format!("Authorization: {expected_basic}")),
                            "missing RFC 6749 URL-encoded Basic auth header: {raw}"
                        );
                        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let form = parse_query_params(body);
                        assert_eq!(
                            form.get("grant_type").map(String::as_str),
                            Some("authorization_code")
                        );
                        let verifier = form.get("code_verifier").expect("PKCE code_verifier");
                        let recomputed = base64url_encode(&sha256(verifier.as_bytes()));
                        assert_eq!(
                            recomputed,
                            *ch_srv.lock().unwrap(),
                            "PKCE S256 challenge mismatch"
                        );

                        if form.get("code").map(String::as_str) == Some("bad-code") {
                            let err = r#"{"error":"invalid_grant","error_description":"authorization code expired"}"#;
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err}",
                                err.len()
                            );
                            let _ = st.write_all(resp.as_bytes());
                            continue;
                        }

                        let now = AuthManager::now_unix_secs();
                        let id_payload = serde_json::json!({
                            "iss": issuer_srv,
                            "sub": "289100293847102938",
                            "aud": ["783664015@frontier", "223281986649719041"],
                            "azp": "783664015@frontier",
                            "iat": now,
                            "exp": now + 3600,
                            "nonce": *nonce_srv.lock().unwrap(),
                        });
                        let hdr_b64 = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
                        let pay_b64 = base64url_encode(&serde_json::to_vec(&id_payload).unwrap());
                        let fake_sig = base64url_encode(b"zitadel-rs256-sig");
                        let id_tok = format!("{hdr_b64}.{pay_b64}.{fake_sig}");

                        let tok_json = serde_json::json!({
                            "access_token": "zitadel-at-12345",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                            "id_token": id_tok,
                        });
                        let b = serde_json::to_vec(&tok_json).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            String::from_utf8_lossy(&b)
                        );
                        let _ = st.write_all(resp.as_bytes());
                    } else if path == "/oidc/v1/userinfo" {
                        assert!(raw.contains("Authorization: Bearer zitadel-at-12345"));
                        let cur_role = role_srv.lock().unwrap().clone();
                        let ui = serde_json::json!({
                            "sub": "289100293847102938",
                            "email": "ops@example.com",
                            "email_verified": true,
                            "preferred_username": "kirill.ops",
                            "name": "Kirill Ops",
                            "urn:zitadel:iam:org:project:223281986649719041:roles": {
                                cur_role: { "223281939119866113": "example.com" }
                            }
                        });
                        let b = serde_json::to_vec(&ui).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            String::from_utf8_lossy(&b)
                        );
                        let _ = st.write_all(resp.as_bytes());
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    // Validation error checks on OidcClient::new
    assert!(
        OidcClient::new(OidcConfig {
            issuer_url: "".into(),
            client_id: "x".into(),
            client_secret: None,
            redirect_uri: None,
            post_logout_redirect_uri: None,
            scopes: "".into(),
            provider_name: "".into(),
            token_auth_method: OidcTokenAuthMethod::parse("none"),
            allowed_roles: vec![],
            allowed_users: vec![],
            insecure_skip_verify: false,
        })
        .is_err()
    );
    assert!(
        OidcClient::new(OidcConfig {
            issuer_url: "ftp://bad".into(),
            client_id: "x".into(),
            client_secret: None,
            redirect_uri: None,
            post_logout_redirect_uri: None,
            scopes: "".into(),
            provider_name: "".into(),
            token_auth_method: OidcTokenAuthMethod::parse("post"),
            allowed_roles: vec![],
            allowed_users: vec![],
            insecure_skip_verify: false,
        })
        .is_err()
    );

    let oidc = Arc::new(
        OidcClient::new(OidcConfig {
            issuer_url: format!("{issuer}/"),
            client_id: "783664015@frontier".into(),
            client_secret: Some("sec!2026".into()),
            redirect_uri: None,
            post_logout_redirect_uri: Some("https://console.example.com/".into()),
            scopes: "openid profile email urn:zitadel:iam:org:project:roles".into(),
            provider_name: "ZITADEL".into(),
            token_auth_method: OidcTokenAuthMethod::parse("auto"),
            allowed_roles: parse_csv_list(Some("frontier-admin, superadmin")),
            allowed_users: parse_csv_list(Some("ops@example.com")),
            insecure_skip_verify: false,
        })
        .unwrap(),
    );

    let auth = Arc::new(
        AuthManager::new(
            "admin".into(),
            "LocalPass!123",
            Some("jwt-secret-key-for-oidc-test-0123456789".into()),
            3600,
        )
        .with_oidc(Some(Arc::clone(&oidc)), false),
    );
    assert!(!auth.local_auth_enabled());

    let collector = UpstreamCollector::new("http://127.0.0.1:9", None);
    let (web_addr, web_h) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        auth,
        collector,
        Arc::clone(&stop),
    )
    .unwrap();

    // 1. GET /api/auth/providers reports OIDC enabled & local disabled
    let (p_code, _, p_body) = raw_http_bytes(
        web_addr,
        "GET /api/auth/providers HTTP/1.1\r\nHost: console.example.com\r\n\r\n",
    );
    assert_eq!(p_code, 200);
    let p_json: serde_json::Value = serde_json::from_slice(&p_body).unwrap();
    assert_eq!(p_json["local_enabled"], false);
    assert_eq!(p_json["oidc"]["enabled"], true);
    assert_eq!(p_json["oidc"]["provider_name"], "ZITADEL");

    // 2. Local password login is blocked (403) when local_auth=false
    let login_payload = r#"{"username":"admin","password":"LocalPass!123"}"#;
    let (l_code, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: console.example.com\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{login_payload}",
            login_payload.len()
        ),
    );
    assert_eq!(l_code, 403);

    // 3. Invalid Host header without explicit redirect_uri -> safe error redirect
    let (bad_h_code, bad_h_hdr, _) = raw_http_bytes(
        web_addr,
        "GET /api/auth/oidc/login HTTP/1.1\r\nHost: evil.com/inject\r\n\r\n",
    );
    assert_eq!(bad_h_code, 302);
    assert!(bad_h_hdr.contains("Location: /?auth_error="));

    // 4. Start OIDC login -> 302 redirect to Zitadel + Secure context cookie
    let (s_code, s_hdr, _) = raw_http_bytes(
        web_addr,
        "GET /api/auth/oidc/login HTTP/1.1\r\nHost: console.example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
    );
    assert_eq!(s_code, 302);
    let loc_line = s_hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .unwrap();
    let loc_url = loc_line.split_once(':').unwrap().1.trim();
    assert!(loc_url.starts_with(&format!("{issuer}/oauth/v2/authorize?")));
    let auth_query = loc_url.split_once('?').unwrap().1;
    let auth_params = parse_query_params(auth_query);
    assert_eq!(
        auth_params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        auth_params.get("redirect_uri").map(String::as_str),
        Some("https://console.example.com/api/auth/oidc/callback")
    );
    *stored_challenge.lock().unwrap() = auth_params.get("code_challenge").unwrap().clone();
    *stored_nonce.lock().unwrap() = auth_params.get("nonce").unwrap().clone();
    let state = auth_params.get("state").unwrap().clone();

    let ctx_cookie_line = s_hdr
        .lines()
        .find(|l| l.contains("frontier_oidc_ctx="))
        .unwrap();
    assert!(ctx_cookie_line.contains("Secure"));
    let ctx_val = ctx_cookie_line
        .split("frontier_oidc_ctx=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    // 5. Provider error on callback (?error=access_denied) -> clean redirect to /?auth_error=
    let (e_code, e_hdr, _) = raw_http_bytes(
        web_addr,
        "GET /api/auth/oidc/callback?error=access_denied&error_description=cancelled HTTP/1.1\r\nHost: console.example.com\r\n\r\n",
    );
    assert_eq!(e_code, 302);
    assert!(e_hdr.contains("Location: /?auth_error="));

    // 6. Valid callback with matching CSRF cookie -> exchanges PKCE code, verifies Zitadel role & issues frontier_jwt!
    let (cb_code, cb_hdr, _) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/auth/oidc/callback?code=zitadel-code-ok&state={state} HTTP/1.1\r\nHost: console.example.com\r\nX-Forwarded-Proto: https\r\nCookie: frontier_oidc_ctx={ctx_val}\r\n\r\n"
        ),
    );
    assert_eq!(cb_code, 302);
    assert!(cb_hdr.contains("Location: /\r\n"));
    let jwt_cookie_line = cb_hdr
        .lines()
        .find(|l| l.contains("frontier_jwt="))
        .unwrap();
    let frontier_jwt = jwt_cookie_line
        .split("frontier_jwt=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    // 7. GET /api/auth/me with HttpOnly cookie -> user="kirill.ops", auth="oidc", role="admin"
    let (me_code, _, me_body) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/auth/me HTTP/1.1\r\nHost: console.example.com\r\nCookie: frontier_jwt={frontier_jwt}\r\n\r\n"
        ),
    );
    assert_eq!(me_code, 200);
    let me_json: serde_json::Value = serde_json::from_slice(&me_body).unwrap();
    assert_eq!(me_json["user"], "kirill.ops");
    assert_eq!(me_json["auth"], "oidc");
    assert_eq!(me_json["role"], "admin");

    // 8. POST /api/auth/refresh preserves auth="oidc" and role="frontier-admin"
    let (rf_code, rf_hdr, rf_body) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/auth/refresh HTTP/1.1\r\nHost: console.example.com\r\nX-Forwarded-Proto: https\r\nX-Frontier-Web: 1\r\nCookie: frontier_jwt={frontier_jwt}\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(rf_code, 200);
    let rf_json: serde_json::Value = serde_json::from_slice(&rf_body).unwrap();
    assert_eq!(rf_json["auth"], "oidc");
    let refreshed_jwt = rf_hdr
        .lines()
        .find(|l| l.contains("frontier_jwt="))
        .unwrap()
        .split("frontier_jwt=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    // 9. POST /api/auth/logout returns ZITADEL RP-Initiated end_session_endpoint logout_url!
    let (lo_code, _, lo_body) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: console.example.com\r\nX-Frontier-Web: 1\r\nCookie: frontier_jwt={refreshed_jwt}\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(lo_code, 200);
    let lo_json: serde_json::Value = serde_json::from_slice(&lo_body).unwrap();
    let lo_url = lo_json["logout_url"].as_str().unwrap();
    assert!(lo_url.contains("/oidc/v1/end_session?client_id=783664015%40frontier"));

    // 10. Unauthorized Zitadel role & bad token code error branches
    *role_to_emit.lock().unwrap() = "guest-viewer".to_string();
    for code_to_send in ["bad-code", "zitadel-code-ok"] {
        let (_, s2_hdr, _) = raw_http_bytes(
            web_addr,
            "GET /api/auth/oidc/login HTTP/1.1\r\nHost: console.example.com\r\n\r\n",
        );
        let loc2 = s2_hdr
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim();
        let p2 = parse_query_params(loc2.split_once('?').unwrap().1);
        *stored_challenge.lock().unwrap() = p2.get("code_challenge").unwrap().clone();
        *stored_nonce.lock().unwrap() = p2.get("nonce").unwrap().clone();
        let st2 = p2.get("state").unwrap();
        let c2 = s2_hdr
            .lines()
            .find(|l| l.contains("frontier_oidc_ctx="))
            .unwrap()
            .split("frontier_oidc_ctx=")
            .nth(1)
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let (r_code, r_hdr, _) = raw_http_bytes(
            web_addr,
            &format!(
                "GET /api/auth/oidc/callback?code={code_to_send}&state={st2} HTTP/1.1\r\nHost: console.example.com\r\nCookie: frontier_oidc_ctx={c2}\r\n\r\n"
            ),
        );
        assert_eq!(r_code, 302);
        assert!(r_hdr.contains("Location: /?auth_error="));
    }

    // 11. Invalid OIDC URL in WebCli -> ExitCode::FAILURE
    let bad_oidc_cli = WebCli::try_parse_from([
        "frontier-web",
        "--listen",
        "127.0.0.1:0",
        "--oidc-issuer",
        "not-a-url",
        "--oidc-client-id",
        "123@frontier",
        "--log-level",
        "error",
    ])
    .unwrap();
    assert_eq!(
        run_web_daemon(bad_oidc_cli, Some(Arc::new(AtomicBool::new(false)))),
        ExitCode::FAILURE
    );

    let ts_file =
        std::env::temp_dir().join(format!("frontier-web-ts-test-{}.json", std::process::id()));
    let now_ts = UpstreamCollector::now_ms();
    let seed_points = serde_json::json!([
        {
            "ts_ms": now_ts - 600_000,
            "inbound_pps": 12.5,
            "altered_pps": 4.0,
            "bypass_pps": 8.5,
            "desync_pm": 18.0,
            "syn_drops_pps": 0.5,
            "ban_drops_pps": 0.1,
            "active_flows": 3,
            "threat_level": 0
        },
        {
            "ts_ms": now_ts - 10_000,
            "inbound_pps": 22.0,
            "altered_pps": 9.0,
            "bypass_pps": 13.0,
            "desync_pm": 30.0,
            "syn_drops_pps": 1.0,
            "ban_drops_pps": 0.2,
            "active_flows": 4,
            "threat_level": 0
        }
    ]);
    std::fs::write(&ts_file, serde_json::to_vec(&seed_points).unwrap()).unwrap();

    let hydrated = UpstreamCollector::new("http://127.0.0.1:9", None);
    hydrated.enable_timeseries_persistence(&ts_file);
    // 3-minute window (`90` points = 180s) only includes the `-10s` sample, whereas 15-minute window (`450` points = 900s) includes BOTH `-10m` and `-10s`!
    assert_eq!(hydrated.snapshot(90).timeseries.len(), 1);
    assert_eq!(hydrated.snapshot(450).timeseries.len(), 2);
    hydrated.flush_timeseries();

    let ok_oidc_cli = WebCli::try_parse_from([
        "frontier-web",
        "--listen",
        "127.0.0.1:0",
        "--frontier-url",
        "http://127.0.0.1:9",
        "--oidc-issuer",
        &issuer,
        "--oidc-client-id",
        "783664015@frontier",
        "--local-auth",
        "false",
        "--timeseries-path",
        ts_file.to_str().unwrap(),
        "--poll-ms",
        "250",
        "--log-level",
        "error",
    ])
    .unwrap();
    let d_sd = Arc::new(AtomicBool::new(false));
    let d_sd_cl = Arc::clone(&d_sd);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        d_sd_cl.store(true, Ordering::Relaxed);
    });
    assert_eq!(run_web_daemon(ok_oidc_cli, Some(d_sd)), ExitCode::SUCCESS);
    let _ = std::fs::remove_file(&ts_file);

    stop.store(true, Ordering::Relaxed);
    web_h.join().unwrap();
    idp_thread.join().unwrap();
}

#[test]
fn test_analytics_bff_conditional_tab_query_export_sync_and_playbook_routes() {
    let stop = Arc::new(AtomicBool::new(false));

    // 1. Mock `frontier` upstream (`:9104`) supporting `/api/v1/forensics/seal`, `/api/v1/playbook`, `/api/v1/decisions`
    let fr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    fr_listener.set_nonblocking(true).unwrap();
    let fr_addr = fr_listener.local_addr().unwrap();
    let stop_fr = Arc::clone(&stop);
    let fr_srv = thread::spawn(move || {
        while !stop_fr.load(Ordering::Relaxed) {
            match fr_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let req = read_full_http_req(&mut st);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let clean = path.split('?').next().unwrap_or("/");
                    let (code, body) = match (method, clean) {
                        ("GET", "/healthz") => (200u16, r#"{"status":"ok"}"#),
                        ("GET", "/api/v1/stats") => (200, r#"{"active_flows":1,"threat_level":0}"#),
                        ("GET", "/api/v1/heuristics") => (200, r#"{"tracked_subnets":1}"#),
                        ("GET", "/api/v1/config") => (200, r#"{"log_level":"info"}"#),
                        ("GET", "/api/v1/logs") => (200, r#"[]"#),
                        ("GET", "/api/v1/bans") => (200, r#"{"active_bans":[],"suspects":[]}"#),
                        ("GET", "/api/v1/xray") => (200, r#"[]"#),
                        ("GET", "/api/v1/forensics/status") => {
                            (200, r#"{"enabled":true,"sealed_forensic_segments":2}"#)
                        }
                        ("POST", "/api/v1/forensics/seal") => (
                            200,
                            r#"{"flushed_forensics":4,"sealed_forensic_segment":"seg-0001.jsonl"}"#,
                        ),
                        ("GET", "/api/v1/playbook") => {
                            (200, r#"{"version":1,"based_on_dec_hwm":3,"rules":[]}"#)
                        }
                        ("PUT", "/api/v1/playbook") => (
                            200,
                            r#"{"version":2,"based_on_dec_hwm":3,"rules":[{"cidr":"198.51.100.0/24","allowed_strategies_mask":16,"preferred_strategy":"record_guillotine"}]}"#,
                        ),
                        ("GET", "/api/v1/decisions") => (200, r#"{"dec_seq":3,"decisions":[]}"#),
                        ("GET", "/api/v1/forensics/export") => {
                            (200, "{\"id\":1,\"kind\":\"handshake_ok\"}\n")
                        }
                        _ => (404, r#"{"error":"not found"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Mock `frontier-analytics` (`:9910`)
    let an_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    an_listener.set_nonblocking(true).unwrap();
    let an_addr = an_listener.local_addr().unwrap();
    let stop_an = Arc::clone(&stop);
    let an_srv = thread::spawn(move || {
        while !stop_an.load(Ordering::Relaxed) {
            match an_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let req = read_full_http_req(&mut st);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let clean = path.split('?').next().unwrap_or("/");
                    let (code, ctype, body) = match (method, clean) {
                        ("GET", "/healthz") => (
                            200u16,
                            "application/json",
                            r#"{"status":"ok","clickhouse_connected":true,"hwm":{"forensics_rows":4210,"decisions_rows":8}}"#,
                        ),
                        ("GET", "/api/v1/facets") => (
                            200,
                            "application/json",
                            r#"{"total_events":4210,"asns":[{"asn":64512,"as_org":"Carrier","country":"FI","events":100}]}"#,
                        ),
                        ("POST", "/api/v1/query") => (
                            200,
                            "application/json",
                            r#"{"summary":{"total_events":100,"win_rate_pct":98.0},"grouped_rows":[]}"#,
                        ),
                        ("POST", "/api/v1/export") => {
                            if path.contains("format=csv") {
                                (200, "text/csv", "ts_ms,kind\n1,handshake_ok\n")
                            } else {
                                (200, "application/x-ndjson", "{\"ts_ms\":1}\n")
                            }
                        }
                        ("POST", "/api/v1/ingest/trigger") => (
                            200,
                            "application/json",
                            r#"{"forensic_segments_ingested":1,"forensic_rows_ingested":4}"#,
                        ),
                        ("GET", "/api/v1/playbook/recommendations") => (
                            200,
                            "application/json",
                            r#"{"version":2,"based_on_dec_hwm":3,"source":"frontier-analytics","rules":[{"cidr":"198.51.100.0/24","allowed_strategies_mask":16,"preferred_strategy":"record_guillotine"}]}"#,
                        ),
                        ("GET" | "PUT", "/api/v1/playbook/config") => (
                            200,
                            "application/json",
                            r#"{"auto_sync_enabled":true,"sync_interval_secs":900,"min_samples":50}"#,
                        ),
                        _ => (404, "application/json", r#"{"error":"not found"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let auth = Arc::new(AuthManager::new(
        "admin".into(),
        "secret-pass",
        Some("0123456789abcdef0123456789abcdef".into()),
        3600,
    ));
    let tok = auth
        .issue_token_with_role_and_method("admin", "admin", "local", AuthManager::now_unix_secs())
        .token;

    let col = UpstreamCollector::new(&format!("http://{fr_addr}"), None);
    let sd = Arc::new(AtomicBool::new(false));
    let (web_addr, web_h) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&auth),
        Arc::clone(&col),
        Arc::clone(&sd),
    )
    .unwrap();

    // Unconfigured analytics -> 503 on all `/api/analytics/*` mutations/queries & `analytics.configured == false`
    col.poll_once();
    assert!(!col.snapshot(30).analytics.configured);
    let (c503, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/facets HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\n\r\n"
        ),
    );
    assert_eq!(c503, 503);
    for (m, p) in [
        ("POST", "/api/analytics/query"),
        ("POST", "/api/analytics/export"),
        ("POST", "/api/analytics/sync"),
        ("POST", "/api/analytics/playbook/apply"),
        ("PUT", "/api/analytics/playbook/config"),
    ] {
        let (code, _, _) = raw_http_bytes(
            web_addr,
            &format!(
                "{m} {p} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert_eq!(code, 503, "expected 503 when analytics unconfigured on {p}");
    }

    // Execute compiled binary `--help` so `src/main.rs` is covered
    let help_out = std::process::Command::new(env!("CARGO_BIN_EXE_frontier-web"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help_out.status.success());

    // Enable `frontier-analytics` -> `analytics.configured == true` & `reachable == true`
    col.configure_analytics(
        Some(format!("http://{an_addr}")),
        Some("analytics-tok".into()),
    );
    let snap = col.snapshot(30);
    assert!(snap.analytics.configured && snap.analytics.reachable);

    let (cf, _, bf) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/facets HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\n\r\n"
        ),
    );
    assert_eq!(cf, 200);
    assert!(String::from_utf8_lossy(&bf).contains("4210"));

    let (cq, _, bq) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/analytics/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(cq, 200);
    assert!(String::from_utf8_lossy(&bq).contains("98.0"));

    let (ce, he, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/analytics/export?format=csv HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(ce, 200);
    assert!(he.contains("text/csv"));

    let (cs, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/analytics/sync HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(cs, 200);

    let (cpb, _, bpb) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/playbook?min_samples=10 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\n\r\n"
        ),
    );
    assert_eq!(cpb, 200);
    assert!(String::from_utf8_lossy(&bpb).contains("record_guillotine"));

    let (ca, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/analytics/playbook/apply HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(ca, 200);

    let cfg_json = br#"{"auto_sync_enabled":true,"sync_interval_secs":600,"min_samples":50}"#;
    let (ccfg, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "PUT /api/analytics/playbook/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{}",
            cfg_json.len(),
            String::from_utf8_lossy(cfg_json)
        ),
    );
    assert_eq!(ccfg, 200);

    let (cex, hex, bex) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/forensics/export?limit=25&anomalies_only=true HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.7\r\nCookie: other=1; frontier_jwt={tok}\r\n\r\n"
        ),
    );
    assert_eq!(cex, 200);
    assert!(hex.contains("application/x-ndjson"));
    assert!(String::from_utf8_lossy(&bex).contains("handshake_ok"));

    let (xff_code, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/facets HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.9, 127.0.0.1\r\nAuthorization: bearer {tok}\r\n\r\n"
        ),
    );
    assert_eq!(xff_code, 200);

    let redacted = frontier_web::server::redact_audit_json(
        br#"{"strategy":"polymorphic","telegram_bot_token":"123:SECRET","webhook_url":"https://hook.example.com/sec"}"#,
    );
    assert!(!redacted.contains("123:SECRET"));
    assert!(!redacted.contains("hook.example.com/sec"));
    assert!(redacted.contains("\"polymorphic\""));
    assert_eq!(
        frontier_web::server::redact_audit_json(b"not-json"),
        "<non-json payload>"
    );

    sd.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(web_addr);
    web_h.join().unwrap();
    fr_srv.join().unwrap();
    an_srv.join().unwrap();
}

#[test]
fn test_oidc_post_pkce_roles_crypto_jwt_and_callback_error_edges() {
    use frontier_web::crypto::{
        JwtClaims, base64url_encode, hmac_sha256, sign_jwt_hs256, verify_jwt_hs256,
    };
    use frontier_web::oidc::{
        OidcClient, OidcConfig, OidcTokenAuthMethod, extract_zitadel_and_oidc_roles,
        parse_query_params, url_percent_decode,
    };

    // 1. Crypto >64B HMAC key + JWT validation error branches
    let long_key = [0x5au8; 88];
    let digest = hmac_sha256(&long_key, b"frontier-oidc-hmac-msg");
    assert_eq!(digest.len(), 32);

    let valid_claims = JwtClaims {
        iss: "frontier-web".into(),
        sub: "ops".into(),
        role: "admin".into(),
        auth: "oidc".into(),
        iat: 1_000,
        exp: 2_000,
        jti: "jti-1".into(),
    };
    let good_jwt = sign_jwt_hs256(&valid_claims, b"sec-key");
    assert!(verify_jwt_hs256(&format!("{good_jwt}.extra"), b"sec-key", 1_500).is_err());
    assert!(verify_jwt_hs256(&good_jwt, b"wrong-key", 1_500).is_err());
    assert!(verify_jwt_hs256(&good_jwt, b"sec-key", 2_500).is_err());
    let rs_hdr = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    assert!(verify_jwt_hs256(&format!("{rs_hdr}.e30.e30"), b"sec-key", 1_500).is_err());
    let bad_iss_claims = JwtClaims {
        iss: "other-issuer".into(),
        ..valid_claims
    };
    let bad_iss_jwt = sign_jwt_hs256(&bad_iss_claims, b"sec-key");
    assert!(verify_jwt_hs256(&bad_iss_jwt, b"sec-key", 1_500).is_err());

    // 2. Role extraction across ZITADEL array-of-strings/objects + generic `roles` / `groups` + URL helpers
    let mut roles = Vec::new();
    extract_zitadel_and_oidc_roles(&serde_json::Value::Null, &mut roles);
    assert!(roles.is_empty());
    let complex_claims = serde_json::json!({
        "urn:zitadel:iam:org:project:roles": [
            "viewer",
            { "frontier-admin": { "123": "org" } }
        ],
        "roles": ["ops-team"],
        "groups": "netops, secops"
    });
    extract_zitadel_and_oidc_roles(&complex_claims, &mut roles);
    assert!(roles.iter().any(|r| r == "viewer"));
    assert!(roles.iter().any(|r| r == "frontier-admin"));
    assert!(roles.iter().any(|r| r == "ops-team"));
    assert!(roles.iter().any(|r| r == "netops"));
    assert!(roles.iter().any(|r| r == "secops"));

    assert_eq!(url_percent_decode("hello+world%21%ZZ"), "hello world!%ZZ");
    let qp = parse_query_params("a=1&&b=two+2&flag");
    assert_eq!(qp.get("a").map(String::as_str), Some("1"));
    assert_eq!(qp.get("b").map(String::as_str), Some("two 2"));
    assert_eq!(qp.get("flag").map(String::as_str), Some(""));

    // 3. Mock OIDC issuer supporting `client_secret_post` (and public PKCE `none`) + UserInfo error/mismatch branches
    let idp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    idp_listener.set_nonblocking(true).unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let issuer = format!("http://{idp_addr}");
    let issuer_srv = issuer.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let mode_srv = Arc::new(std::sync::Mutex::new("ok_post".to_string()));
    let mode_cl = Arc::clone(&mode_srv);
    let nonce_srv = Arc::new(std::sync::Mutex::new(String::new()));
    let nonce_cl = Arc::clone(&nonce_srv);

    let idp_h = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match idp_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let raw = read_full_http_req(&mut st);
                    let first = raw.lines().next().unwrap_or("");
                    let path = first.split_whitespace().nth(1).unwrap_or("/");
                    let cur_mode = mode_cl.lock().unwrap().clone();
                    if path == "/.well-known/openid-configuration" {
                        let doc = serde_json::json!({
                            "issuer": issuer_srv,
                            "authorization_endpoint": format!("{issuer_srv}/authorize"),
                            "token_endpoint": format!("{issuer_srv}/token"),
                            "userinfo_endpoint": if cur_mode == "no_userinfo" { String::new() } else { format!("{issuer_srv}/userinfo") },
                            "token_endpoint_auth_methods_supported": ["client_secret_post"]
                        });
                        let b = serde_json::to_vec(&doc).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            String::from_utf8_lossy(&b)
                        );
                        let _ = st.write_all(resp.as_bytes());
                    } else if path == "/token" {
                        let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                        let form = parse_query_params(body);
                        assert_eq!(
                            form.get("client_id").map(String::as_str),
                            Some("post-client")
                        );
                        let tok_json = if cur_mode == "missing_id_token" {
                            serde_json::json!({ "access_token": "at-1", "token_type": "Bearer" })
                        } else {
                            let now = AuthManager::now_unix_secs();
                            let idp = serde_json::json!({
                                "iss": issuer_srv,
                                "sub": "user-post-1",
                                "aud": "post-client",
                                "iat": now,
                                "exp": now + 3600,
                                "nonce": *nonce_cl.lock().unwrap(),
                                "email": "ops@example.com",
                                "email_verified": false,
                                "preferred_username": "A".repeat(80),
                                "name": "A".repeat(80)
                            });
                            let h = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
                            let p = base64url_encode(&serde_json::to_vec(&idp).unwrap());
                            serde_json::json!({
                                "access_token": "at-post",
                                "token_type": "Bearer",
                                "id_token": format!("{h}.{p}.c2ln")
                            })
                        };
                        let b = serde_json::to_vec(&tok_json).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            String::from_utf8_lossy(&b)
                        );
                        let _ = st.write_all(resp.as_bytes());
                    } else if path == "/userinfo" {
                        let (status, body) = match cur_mode.as_str() {
                            "ui_500" => (500u16, "err".to_string()),
                            "ui_bad_json" => (200u16, "{bad".to_string()),
                            "ui_sub_mismatch" => (200u16, r#"{"sub":"different-sub"}"#.to_string()),
                            _ => (
                                200u16,
                                r#"{"sub":"user-post-1","roles":["admin"]}"#.to_string(),
                            ),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = st.write_all(resp.as_bytes());
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    // Auto auth method chooses `client_secret_post` when discovery advertises only `client_secret_post`
    let client_post = OidcClient::new(OidcConfig {
        issuer_url: issuer.clone(),
        client_id: "post-client".into(),
        client_secret: Some("post-sec".into()),
        redirect_uri: Some("https://console.example.com/api/auth/oidc/callback".into()),
        post_logout_redirect_uri: None,
        scopes: "openid profile email".into(),
        provider_name: "OIDC".into(),
        token_auth_method: OidcTokenAuthMethod::Auto,
        allowed_roles: vec!["admin".into()],
        allowed_users: vec!["user-post-1".into()],
        insecure_skip_verify: false,
    })
    .unwrap();

    // Callback error branches: missing code, unknown state, missing CSRF cookie, mismatched CSRF cookie
    let now = AuthManager::now_unix_secs();
    let req_hdrs = std::collections::HashMap::new();
    assert!(client_post.complete_callback("state=x", None, now).is_err());
    assert!(
        client_post
            .complete_callback("code=c1&state=unknown", Some("ctx"), now)
            .is_err()
    );

    let start1 = client_post.start_authorization(&req_hdrs, now).unwrap();
    let qp1 = parse_query_params(start1.authorize_url.split_once('?').unwrap().1);
    let st1 = qp1.get("state").unwrap().clone();
    assert!(
        client_post
            .complete_callback(&format!("code=c1&state={st1}"), None, now)
            .is_err()
    );

    let start2 = client_post.start_authorization(&req_hdrs, now).unwrap();
    let qp2 = parse_query_params(start2.authorize_url.split_once('?').unwrap().1);
    let st2 = qp2.get("state").unwrap().clone();
    assert!(
        client_post
            .complete_callback(&format!("code=c1&state={st2}"), Some("wrong-cookie"), now)
            .is_err()
    );

    // Happy path with `client_secret_post` + 80-char display name truncation + `email_verified=false` fallback to `sub` allowlist
    let start_ok = client_post.start_authorization(&req_hdrs, now).unwrap();
    let qp_ok = parse_query_params(start_ok.authorize_url.split_once('?').unwrap().1);
    *nonce_srv.lock().unwrap() = qp_ok.get("nonce").unwrap().clone();
    let id_ok = client_post
        .complete_callback(
            &format!("code=ok&state={}", qp_ok.get("state").unwrap()),
            Some(&start_ok.context_cookie_value),
            now,
        )
        .unwrap();
    assert_eq!(id_ok.username.chars().count(), 64);

    // Exercise `missing_id_token`, `ui_500`, `ui_bad_json`, `ui_sub_mismatch`, and public PKCE (`client_secret: None`)
    for err_mode in [
        "missing_id_token",
        "ui_500",
        "ui_bad_json",
        "ui_sub_mismatch",
    ] {
        *mode_srv.lock().unwrap() = err_mode.to_string();
        let st = client_post.start_authorization(&req_hdrs, now).unwrap();
        let q = parse_query_params(st.authorize_url.split_once('?').unwrap().1);
        *nonce_srv.lock().unwrap() = q.get("nonce").unwrap().clone();
        assert!(
            client_post
                .complete_callback(
                    &format!("code=ok&state={}", q.get("state").unwrap()),
                    Some(&st.context_cookie_value),
                    now,
                )
                .is_err(),
            "expected error for mode {err_mode}"
        );
    }

    *mode_srv.lock().unwrap() = "no_userinfo".into();
    let client_public = OidcClient::new(OidcConfig {
        issuer_url: issuer,
        client_id: "post-client".into(),
        client_secret: None,
        redirect_uri: Some("https://console.example.com/api/auth/oidc/callback".into()),
        post_logout_redirect_uri: None,
        scopes: "openid".into(),
        provider_name: "OIDC".into(),
        token_auth_method: OidcTokenAuthMethod::None,
        allowed_roles: vec![],
        allowed_users: vec!["other-user".into()],
        insecure_skip_verify: false,
    })
    .unwrap();
    let st_pub = client_public.start_authorization(&req_hdrs, now).unwrap();
    let q_pub = parse_query_params(st_pub.authorize_url.split_once('?').unwrap().1);
    *nonce_srv.lock().unwrap() = q_pub.get("nonce").unwrap().clone();
    // Denied by `allowed_users` mismatch (`lines 716-720`) after exercising public PKCE token exchange (`lines 438, 493-497`)
    assert!(
        client_public
            .complete_callback(
                &format!("code=ok&state={}", q_pub.get("state").unwrap()),
                Some(&st_pub.context_cookie_value),
                now,
            )
            .is_err()
    );

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(idp_addr);
    idp_h.join().unwrap();
}

#[test]
fn test_v1_2_offline_mmdb_hot_reload_sse_live_stream_and_ml_bff_routes() {
    use std::fs;
    use std::sync::Mutex;

    fn mmdb_str(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = if b.len() < 29 {
            vec![(2u8 << 5) | (b.len() as u8)]
        } else {
            vec![(2u8 << 5) | 29, (b.len() - 29) as u8]
        };
        out.extend_from_slice(b);
        out
    }
    fn mmdb_u16(v: u16) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        vec![(5u8 << 5) | 2, bytes[0], bytes[1]]
    }
    fn mmdb_u32(v: u32) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        vec![(6u8 << 5) | 4, bytes[0], bytes[1], bytes[2], bytes[3]]
    }
    fn mmdb_u64(v: u64) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let mut out = vec![8u8, 2u8];
        out.extend_from_slice(&bytes);
        out
    }
    fn mmdb_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![(7u8 << 5) | (entries.len() as u8)];
        for (k, v) in entries {
            out.extend_from_slice(&mmdb_str(k));
            out.extend_from_slice(v);
        }
        out
    }
    fn build_minimal_mmdb(record_data: &[u8]) -> Vec<u8> {
        let target_rec: u32 = 1 + 16;
        let node = [
            ((target_rec >> 16) & 0xFF) as u8,
            ((target_rec >> 8) & 0xFF) as u8,
            (target_rec & 0xFF) as u8,
            ((target_rec >> 16) & 0xFF) as u8,
            ((target_rec >> 8) & 0xFF) as u8,
            (target_rec & 0xFF) as u8,
        ];
        let mut file = Vec::new();
        file.extend_from_slice(&node);
        file.extend_from_slice(&[0u8; 16]);
        file.extend_from_slice(record_data);
        file.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        let meta = mmdb_map(&[
            ("binary_format_major_version", mmdb_u16(2)),
            ("binary_format_minor_version", mmdb_u16(0)),
            ("build_epoch", mmdb_u64(1_700_000_000)),
            ("database_type", mmdb_str("GeoLite2-Test")),
            ("description", vec![7u8 << 5]),
            ("ip_version", mmdb_u16(4)),
            ("languages", vec![0x00, 4]),
            ("node_count", mmdb_u32(1)),
            ("record_size", mmdb_u16(24)),
        ]);
        file.extend_from_slice(&meta);
        file
    }

    let dir = std::env::temp_dir().join(format!(
        "frontier_web_v12_{}_{}",
        std::process::id(),
        UpstreamCollector::now_ms()
    ));
    fs::create_dir_all(&dir).unwrap();
    let asn_path = dir.join("asn.mmdb");
    let cc_path = dir.join("country.mmdb");

    let asn_rec = mmdb_map(&[
        ("autonomous_system_number", mmdb_u32(64512)),
        (
            "autonomous_system_organization",
            mmdb_str("Nordic Cloud Hosting"),
        ),
    ]);
    let cc_rec = mmdb_map(&[("country", mmdb_map(&[("iso_code", mmdb_str("fi"))]))]);
    fs::write(&asn_path, build_minimal_mmdb(&asn_rec)).unwrap();
    fs::write(&cc_path, build_minimal_mmdb(&cc_rec)).unwrap();

    // 1. Offline `.mmdb` lookup (`0` network calls) + async CGNAT hosting hint callback
    let geo = GeoIpResolver::with_mmdb(Some(asn_path.clone()), Some(cc_path.clone()));
    assert_eq!(geo.mmdb_status(), (true, true));
    let hinted = Arc::new(Mutex::new(Vec::<String>::new()));
    let hinted_cl = Arc::clone(&hinted);
    let sd = Arc::new(AtomicBool::new(false));
    let geo_h = geo.spawn_worker(Arc::clone(&sd), move |hosting, _mobile| {
        hinted_cl.lock().unwrap().extend(hosting);
    });

    let resolved = geo.resolve_cached_and_enqueue(["85.140.10.25", "85.140.10.0/24"]);
    let info = resolved.get("85.140.10.25").expect("offline mmdb hit");
    assert_eq!(info.country_code, "FI");
    assert_eq!(info.country, "Finland");
    assert!(info.provider.contains("AS64512"));
    assert!(info.hosting);
    thread::sleep(Duration::from_millis(60));
    assert!(!hinted.lock().unwrap().is_empty());

    // 2. Mock `frontier` + `frontier-analytics` servers for ML BFF routes & SSE live stream
    let an_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    an_listener.set_nonblocking(true).unwrap();
    let an_addr = an_listener.local_addr().unwrap();
    let sd_an = Arc::clone(&sd);
    let an_h = thread::spawn(move || {
        while !sd_an.load(Ordering::Relaxed) {
            match an_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let req = read_full_http_req(&mut st);
                    let body = if req.contains("/api/v1/ml/train-push") {
                        r#"{"model_version":3,"source":"clickhouse_residual_l2","trained_samples":512,"etc_mimicry_score_pct":96}"#
                    } else if req.contains("/api/v1/ml/adversarial") {
                        r#"{"overall_evasion_score_pct":95,"psd_entropy_score_pct":97,"temporal_drift_score_pct":93,"monoculture_risk_pct":7}"#
                    } else if req.contains("/api/v1/correlations") {
                        r#"{"lookback_hours":24,"evaluated_events":64,"waves":[]}"#
                    } else if req.contains("/api/v1/ml/status") {
                        r#"{"model_version":2,"source":"clickhouse_residual_l2","trained_samples":256,"etc_mimicry_score_pct":95}"#
                    } else {
                        r#"{"status":"ok","clickhouse_connected":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let auth = Arc::new(AuthManager::new("admin".into(), "secret-pass", None, 3600));
    let login = auth
        .login(
            "127.0.0.1".parse().unwrap(),
            "admin",
            "secret-pass",
            AuthManager::now_unix_secs(),
        )
        .unwrap();
    let collector = UpstreamCollector::with_geoip("http://127.0.0.1:9", None, Arc::clone(&geo));
    collector.configure_analytics(Some(format!("http://{an_addr}")), None);

    let (web_addr, web_h) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&auth),
        Arc::clone(&collector),
        Arc::clone(&sd),
    )
    .unwrap();

    // `GET /api/events/stream?once=true` returns `text/event-stream` with initial dashboard event
    let (sse_code, sse_head, sse_body) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/events/stream?once=true&points=30 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            login.token
        ),
    );
    assert_eq!(sse_code, 200);
    assert!(sse_head.to_ascii_lowercase().contains("text/event-stream"));
    assert!(String::from_utf8_lossy(&sse_body).contains("event: dashboard"));

    // Live multi-frame SSE connection receiving pushed broadcast frame from collector!
    let mut live_sse = TcpStream::connect(web_addr).unwrap();
    live_sse
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    live_sse
        .write_all(
            format!(
                "GET /api/events/stream HTTP/1.1\r\nHost: localhost\r\nCookie: frontier_jwt={}\r\n\r\n",
                login.token
            )
            .as_bytes(),
        )
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    collector.broadcast_sse_snapshot();
    let mut chunk = [0u8; 4096];
    let n = live_sse.read(&mut chunk).unwrap();
    assert!(n > 32);
    assert!(String::from_utf8_lossy(&chunk[..n]).contains("event: dashboard"));
    drop(live_sse);

    // `GET /api/analytics/ml/status` & `POST /api/analytics/ml/train-push`
    let (ml_st_code, _, ml_st_body) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/ml/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            login.token
        ),
    );
    assert_eq!(ml_st_code, 200);
    assert!(String::from_utf8_lossy(&ml_st_body).contains("\"model_version\":2"));

    let (adv_code, _, adv_body) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/ml/adversarial?lookback_hours=24 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            login.token
        ),
    );
    assert_eq!(adv_code, 200);
    assert!(String::from_utf8_lossy(&adv_body).contains("\"overall_evasion_score_pct\":95"));

    let (corr_code, _, corr_body) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/analytics/correlations?lookback_hours=24 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            login.token
        ),
    );
    assert_eq!(corr_code, 200);
    assert!(String::from_utf8_lossy(&corr_body).contains("\"lookback_hours\":24"));

    let (ml_push_code, _, ml_push_body) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/analytics/ml/train-push HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            login.token
        ),
    );
    assert_eq!(ml_push_code, 200);
    assert!(String::from_utf8_lossy(&ml_push_body).contains("\"model_version\":3"));

    sd.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(web_addr);
    let _ = TcpStream::connect(an_addr);
    web_h.join().unwrap();
    an_h.join().unwrap();
    geo_h.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rbac_four_roles_matrix_oidc_hardening_413_and_proxy_trust() {
    use frontier_web::auth::{RbacRole, map_oidc_roles_to_rbac};
    use frontier_web::oidc::{OidcClient, OidcConfig, OidcTokenAuthMethod};
    use frontier_web::server::{TrustedProxyNet, is_trusted_proxy_ip};

    // 1. Canonical RBAC role mapping & hierarchy (`None < Viewer < Editor < Admin`)
    assert_eq!(map_oidc_roles_to_rbac(&[]), RbacRole::None);
    assert_eq!(
        map_oidc_roles_to_rbac(&["some-other-project-role".into()]),
        RbacRole::None
    );
    assert_eq!(
        map_oidc_roles_to_rbac(&["frontier-viewer".into()]),
        RbacRole::Viewer
    );
    assert_eq!(
        map_oidc_roles_to_rbac(&["viewer".into(), "frontier-editor".into()]),
        RbacRole::Editor
    );
    assert_eq!(
        map_oidc_roles_to_rbac(&["editor".into(), "frontier-admin".into()]),
        RbacRole::Admin
    );
    assert!(!RbacRole::None.satisfies(RbacRole::Viewer));
    assert!(RbacRole::Viewer.satisfies(RbacRole::Viewer));
    assert!(!RbacRole::Viewer.satisfies(RbacRole::Editor));
    assert!(RbacRole::Editor.satisfies(RbacRole::Editor));
    assert!(!RbacRole::Editor.satisfies(RbacRole::Admin));
    assert!(RbacRole::Admin.satisfies(RbacRole::Admin));

    // 2. Proxy trust hardening: loopback & Docker bridge (`172.16.0.0/12`) are trusted by default,
    // while WAN & arbitrary `10.0.0.0/8` / `192.168.0.0/16` LAN peers are NOT trusted unless configured.
    assert!(is_trusted_proxy_ip("127.0.0.1".parse().unwrap()));
    assert!(is_trusted_proxy_ip("::1".parse().unwrap()));
    assert!(is_trusted_proxy_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_trusted_proxy_ip("172.18.0.1".parse().unwrap()));
    assert!(is_trusted_proxy_ip("::ffff:172.28.0.10".parse().unwrap()));
    assert!(!is_trusted_proxy_ip("10.99.88.77".parse().unwrap()));
    assert!(!is_trusted_proxy_ip("192.168.1.55".parse().unwrap()));
    assert!(!is_trusted_proxy_ip("198.51.100.25".parse().unwrap()));

    assert!(TrustedProxyNet::parse("  ").is_none());
    assert!(TrustedProxyNet::parse("10.0.0.1/40").is_none());
    assert!(TrustedProxyNet::parse("2001:db8::/130").is_none());
    let net4 = TrustedProxyNet::parse("172.28.0.0/16").unwrap();
    assert!(net4.contains("172.28.5.10".parse().unwrap()));
    assert!(net4.contains("::ffff:172.28.5.10".parse().unwrap()));
    assert!(!net4.contains("172.29.0.1".parse().unwrap()));
    assert!(!net4.contains("2001:db8::1".parse().unwrap()));
    let net6 = TrustedProxyNet::parse("2001:db8:abcd::/48").unwrap();
    assert!(net6.contains("2001:db8:abcd::99".parse().unwrap()));
    assert!(!net6.contains("2001:db8:ffff::1".parse().unwrap()));
    assert!(!net6.contains("172.28.5.10".parse().unwrap()));

    // 3. OIDC untrusted peer redirect_uri guard
    let oidc = OidcClient::new(OidcConfig {
        issuer_url: "https://idp.example.com".into(),
        client_id: "frontier-web".into(),
        client_secret: Some("secret".into()),
        redirect_uri: None,
        post_logout_redirect_uri: None,
        scopes: "openid".into(),
        provider_name: "OIDC".into(),
        token_auth_method: OidcTokenAuthMethod::Basic,
        allowed_roles: vec![],
        allowed_users: vec![],
        insecure_skip_verify: false,
    })
    .unwrap();
    let mut hdrs = std::collections::HashMap::new();
    hdrs.insert("host".into(), "attacker.example.com".into());
    assert!(oidc.resolve_redirect_uri_for_peer(&hdrs, false).is_err());
    assert!(oidc.resolve_redirect_uri_for_peer(&hdrs, true).is_ok());

    // 4. Spin up live upstream mock + BFF server and verify full 4-role RBAC enforcement matrix + HTTP 413
    let stop = Arc::new(AtomicBool::new(false));
    let fr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    fr_listener.set_nonblocking(true).unwrap();
    let fr_addr = fr_listener.local_addr().unwrap();
    let stop_fr = Arc::clone(&stop);
    let fr_h = thread::spawn(move || {
        while !stop_fr.load(Ordering::Relaxed) {
            if let Ok((mut st, _)) = fr_listener.accept() {
                let mut b = [0u8; 2048];
                let _ = st.read(&mut b);
                let body = br#"{"status":"ok"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    String::from_utf8_lossy(body)
                );
                let _ = st.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let auth = Arc::new(AuthManager::new(
        "admin".into(),
        "AdminPass!2026",
        Some("rbac-matrix-jwt-secret-0123456789abcdef".into()),
        3600,
    ));
    // Verify bounded `MAX_TRACKED_LOGIN_IPS = 4096` sweep + LRU eviction (Fix #7b)
    for idx in 0..4_105u32 {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0001u32 + idx));
        auth.record_login_failure(ip, 1_000 + (idx as u64 % 30));
    }
    assert_eq!(auth.tracked_login_ips_len(), 4_096);
    let now = AuthManager::now_unix_secs();
    let tok_none = auth
        .issue_token_with_role_and_method("sso.unroled", "none", "oidc", now)
        .token;
    let tok_viewer = auth
        .issue_token_with_role_and_method("sso.viewer", "viewer", "oidc", now)
        .token;
    let tok_editor = auth
        .issue_token_with_role_and_method("sso.editor", "editor", "oidc", now)
        .token;
    let tok_admin = auth
        .issue_token_with_role_and_method("sso.admin", "admin", "oidc", now)
        .token;

    let col = UpstreamCollector::new(&format!("http://{fr_addr}"), None);
    let (web_addr, web_h) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&auth),
        Arc::clone(&col),
        Arc::clone(&stop),
    )
    .unwrap();

    // Role `none`: `/api/auth/me` -> 200 (role="none"), `/api/dashboard` -> 403, `/api/bans` -> 403
    let (c_me, _, b_me) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/auth/me HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_none}\r\n\r\n"
        ),
    );
    assert_eq!(c_me, 200);
    assert!(String::from_utf8_lossy(&b_me).contains("\"role\":\"none\""));

    let (c_none_dash, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/dashboard HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_none}\r\n\r\n"
        ),
    );
    assert_eq!(c_none_dash, 403);

    // Role `viewer`: `/api/dashboard` -> 200, `/api/bans` -> 403, `/api/config` -> 403, `/api/reset` -> 403
    let (c_view_dash, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "GET /api/dashboard HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_viewer}\r\n\r\n"
        ),
    );
    assert_eq!(c_view_dash, 200);

    for (m, p, payload) in [
        ("POST", "/api/bans", r#"{"target":"198.51.100.9"}"#),
        ("PATCH", "/api/config", r#"{"synack_window":28}"#),
        ("POST", "/api/reset", "{}"),
    ] {
        let (code, _, _) = raw_http_bytes(
            web_addr,
            &format!(
                "{m} {p} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_viewer}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
        );
        assert_eq!(code, 403, "viewer must be denied on {m} {p}");
    }

    // Role `editor`: `/api/bans` -> 200, `/api/config` (traffic knob) -> 200,
    // BUT `/api/config` (webhook_url) -> 403, `/api/bans/purge-auto` -> 403, `/api/alerts/test` -> 403, `/api/reset` -> 403!
    for (m, p, payload, exp) in [
        ("POST", "/api/bans", r#"{"target":"198.51.100.9"}"#, 200u16),
        ("PATCH", "/api/config", r#"{"synack_window":28}"#, 200u16),
        (
            "PATCH",
            "/api/config",
            r#"{"webhook_url":"https://hooks.example.com/x"}"#,
            403u16,
        ),
        ("POST", "/api/bans/purge-auto", "{}", 403u16),
        ("POST", "/api/alerts/test", "{}", 403u16),
        ("POST", "/api/reset", "{}", 403u16),
    ] {
        let (code, _, _) = raw_http_bytes(
            web_addr,
            &format!(
                "{m} {p} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_editor}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
        );
        assert_eq!(code, exp, "editor RBAC mismatch on {m} {p}");
    }

    // Role `admin`: full access to `/api/config` with `webhook_url`, `/api/bans/purge-auto`, `/api/reset` -> 200!
    for (m, p, payload) in [
        (
            "PATCH",
            "/api/config",
            r#"{"webhook_url":"https://hooks.example.com/x"}"#,
        ),
        ("POST", "/api/bans/purge-auto", "{}"),
        ("POST", "/api/reset", "{}"),
    ] {
        let (code, _, _) = raw_http_bytes(
            web_addr,
            &format!(
                "{m} {p} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_admin}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            ),
        );
        assert_eq!(code, 200, "admin must succeed on {m} {p}");
    }

    // HTTP 413 Payload Too Large when Content-Length > 512 KiB
    let (c_413, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/bans HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_admin}\r\nX-Frontier-Web: 1\r\nContent-Length: 600000\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(c_413, 413);

    // Role `none` can still cleanly POST `/api/auth/logout` -> 200
    let (c_lo, _, _) = raw_http_bytes(
        web_addr,
        &format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {tok_none}\r\nX-Frontier-Web: 1\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(c_lo, 200);

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(web_addr);
    let _ = TcpStream::connect(fr_addr);
    web_h.join().unwrap();
    fr_h.join().unwrap();
}

#[test]
fn test_offline_geoip_iso_catalog_asn_classifier_and_oidc_discovery_guards() {
    use frontier_web::geoip::{
        GeoIpResolver, classify_asn_org_hosting_mobile, iso_country_name_en,
    };
    use frontier_web::oidc::{OidcClient, OidcConfig, OidcTokenAuthMethod};

    // 1. Offline ISO-3166 country catalog & fallback passthrough
    let known_codes = [
        "AE", "AM", "AT", "AU", "AZ", "BE", "BG", "BR", "BY", "CA", "CH", "CN", "CY", "CZ", "DE",
        "DK", "EE", "ES", "FI", "FR", "GB", "GE", "GR", "HK", "HU", "ID", "IE", "IL", "IN", "IR",
        "IS", "IT", "JP", "KG", "KR", "KZ", "LT", "LU", "LV", "MD", "NL", "NO", "PL", "PT", "RO",
        "RS", "RU", "SE", "SG", "SK", "TJ", "TM", "TR", "UA", "US", "UZ", "VN", "ZA",
    ];
    for code in known_codes {
        let full = iso_country_name_en(code);
        assert!(
            full.len() > 2 && full != code,
            "ISO code {code} should map to full country name"
        );
    }
    assert_eq!(iso_country_name_en("ZZ"), "ZZ");

    // 2. Offline ASN organization classifier (empty, hosting, mobile, neutral ISP)
    assert_eq!(classify_asn_org_hosting_mobile(""), (false, false));
    assert_eq!(
        classify_asn_org_hosting_mobile("Hetzner Cloud GmbH"),
        (true, false)
    );
    assert_eq!(
        classify_asn_org_hosting_mobile("Vodafone LTE Mobile"),
        (false, true)
    );
    assert_eq!(
        classify_asn_org_hosting_mobile("Example Regional Telecom PJSC"),
        (false, false)
    );

    // Invalid / corrupted `.mmdb` file fails open cleanly without panicking
    let bad_mmdb =
        std::env::temp_dir().join(format!("frontier-bad-mmdb-{}.mmdb", std::process::id()));
    std::fs::write(&bad_mmdb, b"not-a-valid-maxmind-db").unwrap();
    let resolver = GeoIpResolver::with_mmdb(Some(bad_mmdb.clone()), Some(bad_mmdb.clone()));
    assert!(
        resolver
            .resolve_cached_and_enqueue(["1.1.1.1", "", "not-an-ip", "0.0.0.0"])
            .is_empty()
    );
    let _ = std::fs::remove_file(&bad_mmdb);

    // 3. OIDC discovery error branches (HTTP 503, invalid JSON, issuer mismatch)
    let disc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let disc_addr = disc_listener.local_addr().unwrap();
    let mode = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mode_bg = Arc::clone(&mode);
    let disc_stop = Arc::new(AtomicBool::new(false));
    let disc_stop_bg = Arc::clone(&disc_stop);
    disc_listener.set_nonblocking(true).unwrap();
    let disc_h = thread::spawn(move || {
        while !disc_stop_bg.load(Ordering::Relaxed) {
            match disc_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 1024];
                    let _ = st.read(&mut buf);
                    let cur = mode_bg.load(Ordering::Relaxed);
                    let (code, body) = match cur {
                        0 => (503u16, "unavailable".to_string()),
                        1 => (200u16, "{broken-json".to_string()),
                        _ => (
                            200u16,
                            r#"{"issuer":"http://wrong-issuer.example","authorization_endpoint":"http://x/auth","token_endpoint":"http://x/token"}"#
                                .to_string(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let oidc = OidcClient::new(OidcConfig {
        issuer_url: format!("http://{disc_addr}"),
        client_id: "web-client".into(),
        client_secret: None,
        redirect_uri: None,
        post_logout_redirect_uri: None,
        scopes: "openid profile".into(),
        provider_name: "OIDC".into(),
        token_auth_method: OidcTokenAuthMethod::None,
        allowed_roles: Vec::new(),
        allowed_users: Vec::new(),
        insecure_skip_verify: true,
    })
    .unwrap();
    for step in 0..3usize {
        mode.store(step, Ordering::Relaxed);
        assert!(
            oidc.discover(1_700_000_000 + step as u64 * 10_000).is_err(),
            "discovery step {step} must fail cleanly"
        );
    }

    disc_stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(disc_addr);
    disc_h.join().unwrap();
}
