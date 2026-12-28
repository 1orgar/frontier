use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use frontier_web::auth::AuthManager;
use frontier_web::collector::UpstreamCollector;
use frontier_web::server::spawn_web_server;

fn http_call(addr: SocketAddr, raw_req: &str) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(raw_req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, head.to_string(), body.to_string())
}

#[test]
fn test_frontier_web_full_bff_jwt_dashboard_config_and_logout_flow() {
    // 1. Start mock upstream `frontier` API server verifying Bearer token
    let mock_up = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_up.set_nonblocking(true).unwrap();
    let up_addr = mock_up.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_up = Arc::clone(&stop);

    let up_thread = thread::spawn(move || {
        while !stop_up.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = mock_up.accept() {
                let _ = s.set_nonblocking(false);
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.contains("Authorization: Bearer internal-api-tok"),
                    "BFF must send internal Bearer token to frontier"
                );
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let json = match path {
                    "/healthz" => r#"{"status":"ok","version":"0.2.0","nft_table_present":true}"#,
                    "/api/v1/stats" => {
                        r#"{"uptime_secs":120,"active_flows":2,"tracked_subnets":3,"threat_level":1,"syn_drops_kernel":55,"packets":{"inbound_accept":100,"inbound_altered":20,"inbound_bypass_mark":5,"inbound_dropped_spoofed_rst":0,"outbound_accept":10,"outbound_altered":60,"outbound_bypass_mark":20},"sni_routing":{"desync":20,"fastpath_bypass":5,"h2_alpn_seen":22},"raw_injections":{"ok":20,"err":0},"strategies":[{"strategy":"single_hole","selected":10,"completed":10},{"strategy":"disorder_reverse","selected":10,"completed":10},{"strategy":"dual_hole","selected":0,"completed":0},{"strategy":"multi_slice","selected":0,"completed":0}]}"#
                    }
                    "/api/v1/heuristics" => {
                        r#"{"threat_level":1,"tracked_subnets":3,"top_subnets":[],"recent_events":[]}"#
                    }
                    "/api/v1/logs" => {
                        r#"[{"id":1,"unix_ms":1700000000000,"level":"INFO","category":"DESYNC","subnet":"46.138.7.0/24","sni":"example.com","strategy":"single_hole","message":"sliced"}]"#
                    }
                    "/api/v1/bans" => {
                        r#"{"enabled":true,"auto_ban_enabled":true,"active_count":1,"human_immune_count":2,"auto_bans_total":1,"ban_drops_engine":2,"ban_drops_kernel":9,"active_bans":[{"target":"45.155.205.77","is_cidr":false,"source":"auto_non_tls","is_auto":true,"reason":"scanner","created_unix_ms":1700000000000,"expires_unix_ms":0,"remaining_secs":null,"dropped_packets":2}],"suspects":[],"sni_domains":[]}"#
                    }
                    "/api/v1/xray" => {
                        r#"[{"id":1,"unix_ms":1700000000000,"client_subnet":"91.108.56.0/24","proto":"tcp_tls","action":"desync_4stage","sni":"example.com","ja4":"t13d1604h2_gr_pq","strategy":"multi_slice","client_ttl":51,"estimated_hops":13,"decoy_ttl":10,"paws_shifted":true,"spoofed_rst_ttl":null,"synack_win":24,"stage2_split_byte":142,"sni_start":130,"sni_end":141,"total_wire_len":517,"slices":[]}]"#
                    }
                    "/api/v1/bans/unban" => r#"{"removed":true,"target":"45.155.205.77"}"#,
                    "/api/v1/bans/purge-auto" => r#"{"purged":1}"#,
                    "/api/v1/bans/load-scanners" => r#"{"loaded":23,"total_presets":23}"#,
                    "/api/v1/alerts/test" => r#"{"ok":true}"#,
                    "/api/v1/config" => r#"{"desync":{"strategy":"polymorphic","randomize":true}}"#,
                    _ => r#"{"status":"reset"}"#,
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = s.write_all(resp.as_bytes());
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let auth = Arc::new(AuthManager::new(
        "admin".into(),
        "Sup3rSecr3t!",
        Some("jwt-secret-key-at-least-32-bytes-long!!".into()),
        3600,
    ));
    let collector = UpstreamCollector::new(
        &format!("http://{up_addr}"),
        Some("internal-api-tok".into()),
    );
    collector.poll_once();
    collector.poll_once();

    let (web_addr, web_handle) = spawn_web_server(
        "127.0.0.1:0".parse().unwrap(),
        auth,
        Arc::clone(&collector),
        Arc::clone(&stop),
    )
    .unwrap();

    // Static assets & healthz
    assert_eq!(
        http_call(web_addr, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").0,
        200
    );
    assert_eq!(
        http_call(web_addr, "GET /styles.css HTTP/1.1\r\nHost: x\r\n\r\n").0,
        200
    );
    assert_eq!(
        http_call(web_addr, "GET /app.js HTTP/1.1\r\nHost: x\r\n\r\n").0,
        200
    );
    assert_eq!(
        http_call(web_addr, "GET /favicon.svg HTTP/1.1\r\nHost: x\r\n\r\n").0,
        200
    );
    assert_eq!(
        http_call(web_addr, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").0,
        200
    );

    // Unauthenticated /api/dashboard -> 401
    assert_eq!(
        http_call(web_addr, "GET /api/dashboard HTTP/1.1\r\nHost: x\r\n\r\n").0,
        401
    );

    // Missing CSRF header on POST /api/auth/login -> 403
    assert_eq!(
        http_call(
            web_addr,
            "POST /api/auth/login HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"
        )
        .0,
        403
    );

    // Valid login -> 200 + JWT + HttpOnly cookie
    let login_json = r#"{"username":"admin","password":"Sup3rSecr3t!"}"#;
    let (st_login, head_login, body_login) = http_call(
        web_addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{login_json}",
            login_json.len()
        ),
    );
    assert_eq!(st_login, 200);
    assert!(head_login.contains("Set-Cookie: frontier_jwt="));
    let parsed: serde_json::Value = serde_json::from_str(&body_login).unwrap();
    let jwt = parsed["token"].as_str().unwrap().to_string();

    // GET /api/dashboard & /api/auth/me with Bearer JWT
    let (st_dash, _, body_dash) = http_call(
        web_addr,
        &format!("GET /api/dashboard?points=30 HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\n\r\n"),
    );
    assert_eq!(st_dash, 200);
    assert!(body_dash.contains("\"syn_drops_kernel\":55"));
    assert!(body_dash.contains("\"ban_drops_kernel\":9"));

    // POST /api/bans, /api/bans/unban, /api/bans/purge-auto
    let ban_req = r#"{"target":"185.220.101.0/24","ttl_secs":3600,"reason":"test"}"#;
    let (st_ban, _, _) = http_call(
        web_addr,
        &format!(
            "POST /api/bans HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{ban_req}",
            ban_req.len()
        ),
    );
    assert_eq!(st_ban, 200);

    let unban_req = r#"{"target":"45.155.205.77"}"#;
    let (st_unban, _, _) = http_call(
        web_addr,
        &format!(
            "POST /api/bans/unban HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{unban_req}",
            unban_req.len()
        ),
    );
    assert_eq!(st_unban, 200);

    let (st_purge, _, _) = http_call(
        web_addr,
        &format!(
            "POST /api/bans/purge-auto HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(st_purge, 200);

    let (st_load_scan, _, body_load_scan) = http_call(
        web_addr,
        &format!(
            "POST /api/bans/load-scanners HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(st_load_scan, 200);
    assert!(body_load_scan.contains("\"loaded\":23"));

    let (st_alert_test, _, _) = http_call(
        web_addr,
        &format!(
            "POST /api/alerts/test HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(st_alert_test, 200);

    // PATCH /api/config & POST /api/reset
    let patch = r#"{"strategy":"dual-hole"}"#;
    let (st_cfg, _, _) = http_call(
        web_addr,
        &format!(
            "PATCH /api/config HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: {}\r\n\r\n{patch}",
            patch.len()
        ),
    );
    assert_eq!(st_cfg, 200);

    let (st_rst, _, _) = http_call(
        web_addr,
        &format!(
            "POST /api/reset HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(st_rst, 200);

    // Refresh JWT -> old JWT revoked, new JWT works
    let (st_ref, _, body_ref) = http_call(
        web_addr,
        &format!(
            "POST /api/auth/refresh HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\nX-Frontier-Web: 1\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(st_ref, 200);
    assert_eq!(
        http_call(
            web_addr,
            &format!("GET /api/auth/me HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\n\r\n")
        )
        .0,
        401,
        "old JWT must be revoked after refresh rotation"
    );
    let new_jwt = serde_json::from_str::<serde_json::Value>(&body_ref).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        http_call(
            web_addr,
            &format!("GET /api/auth/me HTTP/1.1\r\nAuthorization: Bearer {new_jwt}\r\n\r\n")
        )
        .0,
        200
    );

    // Logout revokes new_jwt
    assert_eq!(
        http_call(
            web_addr,
            &format!("POST /api/auth/logout HTTP/1.1\r\nAuthorization: Bearer {new_jwt}\r\n\r\n")
        )
        .0,
        200
    );
    assert_eq!(
        http_call(
            web_addr,
            &format!("GET /api/dashboard HTTP/1.1\r\nAuthorization: Bearer {new_jwt}\r\n\r\n")
        )
        .0,
        401
    );

    stop.store(true, Ordering::Relaxed);
    web_handle.join().unwrap();
    up_thread.join().unwrap();
}
