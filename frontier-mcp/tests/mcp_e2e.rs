use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use frontier_mcp::transport::{McpHttpConfig, run_stdio_loop, spawn_mcp_http_server};
use frontier_mcp::upstream::{ReadOnlyUpstream, constant_time_eq, generate_session_id};
use frontier_mcp::{McpCli, parse_csv_origins, run_mcp_daemon};
use serde_json::{Value, json};

fn raw_http(addr: SocketAddr, req: &str) -> (u16, HashMap<String, String>, String) {
    let mut s = TcpStream::connect(addr).expect("connect test HTTP server");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").expect("HTTP header separator");
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (status, headers, body.to_string())
}

fn spawn_mock_frontier_and_analytics(
    stop: Arc<AtomicBool>,
    hs_counter: Arc<AtomicU64>,
) -> (
    SocketAddr,
    SocketAddr,
    thread::JoinHandle<()>,
    thread::JoinHandle<()>,
) {
    let fr_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fr_addr = fr_listener.local_addr().unwrap();
    fr_listener.set_nonblocking(true).unwrap();

    let an_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let an_addr = an_listener.local_addr().unwrap();
    an_listener.set_nonblocking(true).unwrap();

    let stop_fr = Arc::clone(&stop);
    let hs_fr = Arc::clone(&hs_counter);
    let fr_h = thread::spawn(move || {
        while !stop_fr.load(Ordering::Relaxed) {
            match fr_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = st.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut b = [0u8; 4096];
                    let n = st.read(&mut b).unwrap_or(0);
                    let req = String::from_utf8_lossy(&b[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    // Enforce that frontier-mcp NEVER sends mutating requests to frontier!
                    assert_eq!(method, "GET", "frontier-mcp must only send GET to frontier");

                    let cur_hs = hs_fr.load(Ordering::Relaxed);
                    let (code, chunked, body_val) = match path {
                        "/healthz" => (
                            200u16,
                            false,
                            json!({
                                "status": "ok",
                                "service": "frontier",
                                "version": "1.2.1",
                                "uptime_secs": 7200,
                                "active_flows": 2,
                                "rst_guards_active": 5,
                                "active_bans": 12,
                                "threat_level": 0,
                                "nft_table_present": true
                            }),
                        ),
                        "/api/v1/stats" => (
                            200,
                            false,
                            json!({
                                "uptime_secs": 7200,
                                "active_flows": 2,
                                "rst_guards_active": 5,
                                "active_bans": 12,
                                "tracked_subnets": 48,
                                "threat_level": 0,
                                "syn_drops_kernel": 3,
                                "ban_drops_kernel": 140,
                                "raw_injections": { "ok": 50000 + cur_hs * 10, "err": 0 },
                                "sni_routing": {
                                    "micro_paced_slices": 30000,
                                    "outbound_burst_shaped_bytes": 10485760
                                },
                                "strategies": [
                                    { "strategy": "paws_teardown", "selected": 400, "completed": 400 },
                                    { "strategy": "hybrid_cpe_shield", "selected": cur_hs, "completed": cur_hs },
                                    { "strategy": "multi_slice", "selected": 200, "completed": 200 }
                                ],
                                "anomalies": {
                                    "spoofed_rst_dropped": 4,
                                    "post_handshake_rst_dropped": 4,
                                    "stateless_syn_scanner": 2,
                                    "byte_budget_freeze": 0
                                }
                            }),
                        ),
                        "/api/v1/heuristics" => (
                            200,
                            true, // exercise chunked Transfer-Encoding decoder!
                            json!({
                                "playbook_version": 100,
                                "threat_level": 0,
                                "top_subnets": [
                                    {
                                        "subnet": "198.51.100.0/24",
                                        "preferred_strategy": "paws_teardown",
                                        "active_hybrid": "hybrid_cpe_shield",
                                        "successes": 125,
                                        "client_ips": [{ "ip": "198.51.100.75", "os": "iOS" }]
                                    }
                                ]
                            }),
                        ),
                        "/api/v1/neural-model" => (
                            200,
                            false,
                            json!({
                                "version": 27,
                                "trained_samples": 9800,
                                "etc_mimicry_score_pct": 85,
                                "temperature_q6": 24,
                                "source": "clickhouse_residual_l2",
                                "profile_mimicry_pct": [80, 84, 82, 86, 93, 91, 89, 86, 82, 87, 96, 85, 95, 96, 97, 92, 93, 91]
                            }),
                        ),
                        "/api/v1/playbook" => (
                            200,
                            false,
                            json!({
                                "version": 100,
                                "rules": [
                                    {
                                        "cidr": "198.51.100.0/24",
                                        "rule_scope": "subnet_24",
                                        "asn": 12389,
                                        "preferred_strategy": "multi_slice",
                                        "preferred_hybrid": "hybrid_cpe_shield",
                                        "operator_pinned": true
                                    }
                                ]
                            }),
                        ),
                        "/api/v1/decisions" => (
                            200,
                            false,
                            json!([
                                {
                                    "dec_seq": 10,
                                    "ts_ms": 1_798_632_739_600u64,
                                    "subnet": "198.51.100.0/24",
                                    "client_ip": "198.51.100.75",
                                    "trigger": "post_ch_blackhole",
                                    "old_strategy": "record_guillotine",
                                    "new_strategy": "decoy_free_microslice",
                                    "rtt_ms": 42,
                                    "local_veto_mask": 16,
                                    "boost_128k": true
                                },
                                {
                                    "dec_seq": 11,
                                    "ts_ms": 1_798_632_742_100u64,
                                    "subnet": "198.51.100.0/24",
                                    "client_ip": "198.51.100.75",
                                    "trigger": "post_ch_blackhole",
                                    "old_strategy": "paws_teardown",
                                    "new_strategy": "ccs_ack_gate",
                                    "rtt_ms": 45,
                                    "local_veto_mask": 80,
                                    "boost_128k": true
                                },
                                {
                                    "dec_seq": 12,
                                    "ts_ms": 1_798_632_745_000u64,
                                    "subnet": "198.51.100.0/24",
                                    "client_ip": "198.51.100.75",
                                    "trigger": "spoofed_rst",
                                    "old_strategy": "decoy_free_microslice",
                                    "new_strategy": "paws_teardown",
                                    "rtt_ms": 48,
                                    "local_veto_mask": 336,
                                    "boost_128k": true
                                }
                            ]),
                        ),
                        "/api/v1/bans" => (
                            200,
                            false,
                            json!({
                                "enabled": true,
                                "auto_ban_enabled": true,
                                "active_count": 12,
                                "human_immune_count": 3,
                                "auto_bans_total": 9,
                                "ban_drops_engine": 5,
                                "ban_drops_kernel": 140,
                                "active_bans": [
                                    {
                                        "target": "203.0.113.99",
                                        "is_cidr": false,
                                        "source": "auto",
                                        "is_auto": true,
                                        "reason": "stateless_syn_scanner"
                                    }
                                ],
                                "suspects": []
                            }),
                        ),
                        "/api/v1/xray" => (
                            200,
                            false,
                            json!([
                                {
                                    "id": 1,
                                    "proto": "tcp_tls",
                                    "action": "desync_4stage",
                                    "client_ip": "198.51.100.75",
                                    "client_subnet": "198.51.100.0/24",
                                    "client_os": "iOS",
                                    "sni": "example.com",
                                    "strategy": "hybrid_cpe_shield",
                                    "synack_win": 24,
                                    "client_ttl": 54,
                                    "decoy_ttl": 9,
                                    "spoofed_rst_ttl": null,
                                    "slices": [{ "direction": "out", "is_decoy": false, "offset": 0, "len": 240, "delay_us": 200 }]
                                },
                                {
                                    "id": 2,
                                    "proto": "tcp_tls",
                                    "action": "cloaked_prober",
                                    "client_ip": "203.0.113.99",
                                    "client_subnet": "203.0.113.0/24",
                                    "client_os": "Linux",
                                    "sni": "example.com",
                                    "strategy": "cloak",
                                    "synack_win": 65535,
                                    "client_ttl": 51,
                                    "decoy_ttl": 0,
                                    "spoofed_rst_ttl": 240,
                                    "slices": []
                                }
                            ]),
                        ),
                        _ => (404, false, json!({ "error": "not found" })),
                    };

                    let body = serde_json::to_vec(&body_val).unwrap();
                    if chunked {
                        let chunk = format!(
                            "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            body.len(),
                            String::from_utf8_lossy(&body)
                        );
                        let _ = st.write_all(chunk.as_bytes());
                    } else {
                        let resp = format!(
                            "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = st.write_all(resp.as_bytes());
                        let _ = st.write_all(&body);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let stop_an = Arc::clone(&stop);
    let hs_an = Arc::clone(&hs_counter);
    let an_h = thread::spawn(move || {
        while !stop_an.load(Ordering::Relaxed) {
            match an_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = st.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut b = [0u8; 8192];
                    let n = st.read(&mut b).unwrap_or(0);
                    let req = String::from_utf8_lossy(&b[..n]);
                    let first = req.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    // Enforce read-only invariant on frontier-analytics!
                    assert!(
                        method == "GET"
                            || (method == "POST"
                                && (path == "/api/v1/query" || path == "/api/v1/export")),
                        "unexpected non-readonly call on analytics: {method} {path}"
                    );

                    if method == "POST" && path == "/api/v1/export" {
                        let ndjson_rows = vec![
                            json!({"ts_ms": 1_798_630_000_000u64, "kind": "handshake_ok", "client_ip": "198.51.100.10", "subnet": "198.51.100.0/24", "asn": 12389, "os": "iOS / macOS", "sni": "example.com", "strategy": "hybrid_cpe_shield", "syn_ttl": 54, "syn_rtt_ms": 22, "synack_win": 36, "retransmits": 0, "flags": ["tsopt", "sack", "h2"]}),
                            json!({"ts_ms": 1_798_630_005_000u64, "kind": "handshake_ok", "client_ip": "198.51.200.12", "subnet": "198.51.200.0/24", "asn": 12389, "os": "Windows", "sni": "example.com", "strategy": "hybrid_stealth_h2", "syn_ttl": 121, "syn_rtt_ms": 15, "synack_win": 24, "retransmits": 0, "flags": ["sack", "h2"]}),
                            json!({"ts_ms": 1_798_632_739_000u64, "kind": "synack_blackhole", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "", "strategy": "", "syn_ttl": 121, "syn_rtt_ms": 0, "synack_win": 8, "retransmits": 0, "flags": ["sack"]}),
                            json!({"ts_ms": 1_798_632_740_000u64, "kind": "synack_blackhole", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "", "strategy": "", "syn_ttl": 121, "syn_rtt_ms": 0, "synack_win": 10, "retransmits": 0, "flags": ["sack"]}),
                            json!({"ts_ms": 1_798_632_741_000u64, "kind": "spoofed_rst", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "", "strategy": "decoy_free_microslice", "syn_ttl": 121, "anomaly_ttl": 53, "delta_ttl": 68, "syn_rtt_ms": 0, "synack_win": 8, "retransmits": 1, "flags": ["sack"]}),
                            json!({"ts_ms": 1_798_632_742_000u64, "kind": "post_ch_blackhole", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "example.com", "strategy": "decoy_free_microslice", "syn_ttl": 121, "syn_rtt_ms": 1450, "synack_win": 8, "retransmits": 2, "flags": ["sack", "ech"]}),
                            json!({"ts_ms": 1_798_632_743_000u64, "kind": "decoy_ttl_overreach", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "example.com", "strategy": "multi_slice", "syn_ttl": 121, "syn_rtt_ms": 800, "synack_win": 20, "retransmits": 1, "flags": ["sack", "ech"]}),
                            json!({"ts_ms": 1_798_632_744_000u64, "kind": "spoofed_rst", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "example.com", "strategy": "hybrid_stealth_h2", "syn_ttl": 121, "anomaly_ttl": 53, "delta_ttl": 68, "syn_rtt_ms": 30, "synack_win": 24, "retransmits": 0, "flags": ["sack", "post_hs"]}),
                            json!({"ts_ms": 1_798_632_745_000u64, "kind": "post_ch_blackhole", "client_ip": "198.51.100.75", "subnet": "198.51.100.0/24", "asn": 12389, "os": "Windows", "sni": "", "strategy": "", "syn_ttl": 121, "syn_rtt_ms": 30, "synack_win": 24, "retransmits": 0, "flags": ["sack"]}),
                            json!({"ts_ms": 1_798_632_746_000u64, "kind": "scanner_payload", "client_ip": "203.0.113.99", "subnet": "203.0.113.0/24", "asn": 8075, "os": "Raw / Scanner", "sni": "", "strategy": "", "syn_ttl": 240, "syn_rtt_ms": 0, "synack_win": 0, "retransmits": 0, "flags": []}),
                        ];
                        let mut nd = String::new();
                        for r in ndjson_rows {
                            nd.push_str(&serde_json::to_string(&r).unwrap());
                            nd.push('\n');
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            nd.len(),
                            nd
                        );
                        let _ = st.write_all(resp.as_bytes());
                        continue;
                    }

                    let cur_hs = hs_an.load(Ordering::Relaxed);
                    let body_val = match (method, path) {
                        ("GET", "/healthz") => json!({
                            "status": "ok",
                            "clickhouse_connected": true,
                            "lag_bytes": 0,
                            "pending_forensic_segments": 0
                        }),
                        ("GET", "/api/v1/facets") => json!({
                            "asns": [
                                { "asn": 12389, "as_org": "PJSC Rostelecom", "country": "RU", "events": 500 },
                                { "asn": 12958, "as_org": "T2 Mobile LLC", "country": "RU", "events": 40 },
                                { "asn": 64555, "as_org": "ExampleCustomOrg Telecom", "country": "RU", "events": 12 }
                            ],
                            "countries": ["RU", "US"],
                            "snis": ["example.com"],
                            "oses": ["Windows", "iOS / macOS"]
                        }),
                        ("GET", "/api/v1/ml/status") => json!({
                            "model_version": 27,
                            "etc_mimicry_score_pct": 94,
                            "monoculture_hhi_pct": 12,
                            "change_points_applied": 3,
                            "generative_hybrids": ["gen_cg_rg_fp_psd", "gen_ms_rg_bt_psd", "gen_wc_cg_fp_jm", "gen_wc_ir_fp_ijm"],
                            "last_push_error": null
                        }),
                        ("GET", "/api/v1/ml/adversarial") => json!({
                            "overall_evasion_score_pct": 95,
                            "psd_entropy_score_pct": 97,
                            "temporal_drift_score_pct": 93,
                            "monoculture_risk_pct": 8
                        }),
                        ("GET", "/api/v1/correlations") => json!({
                            "lookback_hours": 24,
                            "evaluated_events": 120,
                            "waves": [
                                {
                                    "signature_kind": "SYNC_TRANSIT_TTL_INJECTOR",
                                    "severity": "high",
                                    "title": "Synchronized ΔTTL -12 Injector Wave",
                                    "recommended_profile": "gen_cg_rg_fp_psd"
                                }
                            ]
                        }),
                        ("GET", "/api/v1/playbook/config") => json!({
                            "auto_sync_enabled": true,
                            "sync_interval_secs": 900,
                            "min_samples": 20
                        }),
                        ("GET", "/api/v1/playbook/recommendations") => json!({
                            "version": 101,
                            "rules": [
                                {
                                    "cidr": "198.51.100.0/24",
                                    "preferred_strategy": "paws_teardown",
                                    "preferred_hybrid": "hybrid_cascade_paws"
                                },
                                {
                                    "cidr": "192.0.2.0/24",
                                    "preferred_strategy": "multi_slice",
                                    "preferred_hybrid": null
                                }
                            ]
                        }),
                        ("POST", "/api/v1/query") => {
                            let is_subnet_grp = req.contains("\"group_by\":\"subnet\"");
                            let grouped_rows = if is_subnet_grp {
                                json!([
                                    {
                                        "key": "198.51.100.0/24",
                                        "label": "198.51.100.0/24",
                                        "asn": 12389,
                                        "country": "RU",
                                        "ok": 20,
                                        "fail": 5,
                                        "anomalies": 6,
                                        "scanners": 0,
                                        "win_rate_pct": 80.0,
                                        "avg_rtt_ms": 40,
                                        "avg_retransmits": 0.2,
                                        "best_strategy": "hybrid_cpe_shield",
                                        "subnets_count": 1,
                                        "bgp_prefixes": ["198.51.0.0/17"]
                                    },
                                    {
                                        "key": "198.51.200.0/24",
                                        "label": "198.51.200.0/24",
                                        "asn": 12389,
                                        "country": "RU",
                                        "ok": 30,
                                        "fail": 0,
                                        "anomalies": 0,
                                        "scanners": 0,
                                        "win_rate_pct": 100.0,
                                        "avg_rtt_ms": 15,
                                        "avg_retransmits": 0.0,
                                        "best_strategy": "hybrid_stealth_h2",
                                        "subnets_count": 1,
                                        "bgp_prefixes": ["198.51.128.0/17"]
                                    }
                                ])
                            } else {
                                json!([
                                    {
                                        "key": "AS12389",
                                        "label": "AS12389 · Example Telecom PJSC",
                                        "asn": 12389,
                                        "country": "RU",
                                        "ok": cur_hs,
                                        "fail": 0,
                                        "anomalies": 4,
                                        "scanners": 0,
                                        "win_rate_pct": 100.0,
                                        "avg_rtt_ms": 22,
                                        "avg_retransmits": 0.05,
                                        "best_strategy": "hybrid_cpe_shield",
                                        "subnets_count": 2
                                    },
                                    {
                                        "key": "AS8075",
                                        "label": "AS8075 · Microsoft Corporation",
                                        "asn": 8075,
                                        "country": "US",
                                        "ok": 0,
                                        "fail": 10,
                                        "anomalies": 10,
                                        "scanners": 8,
                                        "win_rate_pct": 0.0,
                                        "avg_rtt_ms": 145,
                                        "avg_retransmits": 0.0,
                                        "best_strategy": "—",
                                        "subnets_count": 1
                                    }
                                ])
                            };
                            json!({
                                "summary": {
                                    "total_events": cur_hs + 14,
                                    "ok_events": cur_hs,
                                    "fail_events": 10,
                                    "anomaly_events": 14,
                                    "scanner_events": 8,
                                    "win_rate_pct": 99.0,
                                    "unique_ips": 25
                                },
                                "grouped_rows": grouped_rows,
                                "carrier_regimes": [
                                    {
                                        "asn": 12389,
                                        "as_org": "Example Telecom PJSC",
                                        "country": "RU",
                                        "bgp_prefix": "198.51.0.0/17",
                                        "current_regime": "active_injector",
                                        "confidence_pct": 99,
                                        "sample_count": 40,
                                        "transitions_count": 1,
                                        "recommended_ensemble": [
                                            { "profile": "hybrid_cascade_paws", "weight_pct": 45 }
                                        ]
                                    },
                                    {
                                        "asn": 12389,
                                        "as_org": "Example Telecom PJSC",
                                        "country": "RU",
                                        "bgp_prefix": "198.51.128.0/17",
                                        "current_regime": "transparent",
                                        "confidence_pct": 100,
                                        "sample_count": 120,
                                        "transitions_count": 0,
                                        "recommended_ensemble": []
                                    }
                                ],
                                "discovered_patterns": [
                                    {
                                        "severity": "warn",
                                        "code": "SPOOFED_RST_INJECTION",
                                        "title": "Post-handshake TCP RST mitigated by RstGuard"
                                    }
                                ],
                                "strategy_matrix": [],
                                "ttl_clusters": [],
                                "freeze_buckets": [],
                                "recent_decisions": [],
                                "recent_passports": [
                                    { "kind": "spoofed_rst", "client_ip": "198.51.100.75" }
                                ]
                            })
                        }
                        _ => json!({ "error": "not found" }),
                    };

                    let body = serde_json::to_vec(&body_val).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = st.write_all(resp.as_bytes());
                    let _ = st.write_all(&body);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (fr_addr, an_addr, fr_h, an_h)
}

#[test]
fn test_streamable_http_mcp_full_lifecycle_all_readonly_tools_prompts_resources_and_guards() {
    assert!(constant_time_eq(b"tok-123", b"tok-123"));
    assert!(!constant_time_eq(b"tok-123", b"tok-124"));
    assert!(!constant_time_eq(b"short", b"longer"));
    assert_eq!(generate_session_id().len(), 32);
    assert_eq!(
        parse_csv_origins(Some(" https://mcp.example.com , http://10.0.0.2:3000 ")).len(),
        2
    );

    let stop = Arc::new(AtomicBool::new(false));
    let hs_counter = Arc::new(AtomicU64::new(500));
    let (fr_addr, an_addr, fr_h, an_h) =
        spawn_mock_frontier_and_analytics(Arc::clone(&stop), Arc::clone(&hs_counter));

    let upstream = Arc::new(ReadOnlyUpstream::new(
        &format!("http://{fr_addr}"),
        Some("fr-secret".into()),
        Some(format!("http://{an_addr}")),
        Some("an-secret".into()),
        3000,
    ));

    let mcp_sd = Arc::new(AtomicBool::new(false));
    let (mcp_addr, mcp_h) = spawn_mcp_http_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&upstream),
        McpHttpConfig {
            mcp_token: Some("mcp-secret-token".into()),
            allowed_origins: vec!["https://console.example.com".into()],
            require_session: true,
            ..Default::default()
        },
        Arc::clone(&mcp_sd),
    )
    .unwrap();

    // 1. /healthz works without auth token and reports read_only mode
    let (h_code, _, h_body) =
        raw_http(mcp_addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(h_code, 200);
    let h_json: Value = serde_json::from_str(&h_body).unwrap();
    assert_eq!(h_json["mode"], "read_only");
    assert_eq!(h_json["auth_required"], true);

    // 2. Security guards: 404 unknown route, 403 untrusted Origin, 204 OPTIONS, 401 unauthorized, 413 oversized
    let (c404, _, _) = raw_http(mcp_addr, "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert_eq!(c404, 404);

    let (c403, _, _) = raw_http(
        mcp_addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(c403, 403);

    let (c204, _, _) = raw_http(
        mcp_addr,
        "OPTIONS /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://console.example.com\r\n\r\n",
    );
    assert_eq!(c204, 204);

    let (c401, _, _) = raw_http(
        mcp_addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(c401, 401);

    let (c413, _, _) = raw_http(
        mcp_addr,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nContent-Length: 500000\r\n\r\n",
    );
    assert_eq!(c413, 413);

    let (c405_put, _, _) = raw_http(
        mcp_addr,
        "PUT /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(c405_put, 405);

    // `require_session = true` -> calling tools/list without MCP-Session-Id returns 400
    let list_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let (c400_nosess, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{list_body}",
            list_body.len()
        ),
    );
    assert_eq!(c400_nosess, 400);

    // 3. `initialize` negotiates protocol version `2026-07-28` and issues `MCP-Session-Id`
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"Antigravity","version":"2.0"}}}"#;
    let (c_init, init_hdrs, init_resp) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nX-API-Key: mcp-secret-token\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        ),
    );
    assert_eq!(c_init, 200);
    let sid = init_hdrs
        .get("mcp-session-id")
        .expect("MCP-Session-Id header")
        .clone();
    assert_eq!(sid.len(), 32);
    assert_eq!(
        init_hdrs.get("mcp-protocol-version").map(String::as_str),
        Some("2026-07-28")
    );
    let init_val: Value = serde_json::from_str(&init_resp).unwrap();
    assert_eq!(init_val["result"]["protocolVersion"], "2026-07-28");

    // 4. `notifications/initialized` returns HTTP 202 Accepted
    let notif_body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let (c202, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{notif_body}",
            notif_body.len()
        ),
    );
    assert_eq!(c202, 202);

    // GET /mcp with SSE vs without SSE
    let (c405_get, _, _) = raw_http(
        mcp_addr,
        &format!(
            "GET /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\nAccept: application/json\r\n\r\n"
        ),
    );
    assert_eq!(c405_get, 405);
    let (c200_sse_get, _, sse_get_body) = raw_http(
        mcp_addr,
        &format!(
            "GET /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\nAccept: text/event-stream\r\n\r\n"
        ),
    );
    assert_eq!(c200_sse_get, 200);
    assert!(sse_get_body.contains("frontier-mcp"));

    let post_rpc = |rpc_val: Value, sse_only: bool| -> Value {
        let b = serde_json::to_string(&rpc_val).unwrap();
        let accept = if sse_only {
            "text/event-stream"
        } else {
            "application/json"
        };
        let (code, _, resp_body) = raw_http(
            mcp_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\nContent-Type: application/json\r\nAccept: {accept}\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            ),
        );
        assert_eq!(code, 200);
        if sse_only {
            let json_line = resp_body
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .expect("SSE data line");
            serde_json::from_str(json_line).unwrap()
        } else {
            serde_json::from_str(&resp_body).unwrap()
        }
    };

    // 5. `tools/list` -> 9 strictly read-only tools (also test SSE-only framing!)
    let tools_res = post_rpc(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}), true);
    let tools = tools_res["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 9);
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
        assert_eq!(t["annotations"]["destructiveHint"], false);
    }

    // 6. Execute all 6 read-only tools & verify Subscriber-vs-Scanner separation + delta tracking
    let brief1 = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "frontier_status_briefing", "arguments": { "window_minutes": 60 } }
        }),
        false,
    );
    assert_eq!(brief1["result"]["isError"], false);
    // AS8075 Azure 10 failures MUST be excluded from subscriber Win-Rate -> 100.0%!
    assert_eq!(
        brief1["result"]["structuredContent"]["win_rate"]["subscriber_win_rate_pct"],
        100.0
    );
    assert_eq!(
        brief1["result"]["structuredContent"]["win_rate"]["external_probe_fails_excluded"],
        10
    );
    assert!(brief1["result"]["structuredContent"]["delta_since_last_check"].is_null());

    // Advance live handshakes by +75 and call `frontier_status_briefing` a second time -> delta!
    hs_counter.store(575, Ordering::Relaxed);
    let brief2 = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "frontier_status_briefing", "arguments": {} }
        }),
        false,
    );
    assert_eq!(
        brief2["result"]["structuredContent"]["delta_since_last_check"]["delta_completed_handshakes"],
        75
    );

    let sla = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "frontier_carrier_sla", "arguments": { "hours": 6, "country": "RU" } }
        }),
        false,
    );
    assert_eq!(
        sla["result"]["structuredContent"]["carriers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        sla["result"]["structuredContent"]["carriers"][0]["viterbi_regime"],
        "active_injector"
    );

    for tgt in ["AS12389", "198.51.100.0/24", "example.com"] {
        let inv = post_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "frontier_investigate_target", "arguments": { "target": tgt, "hours": 24 } }
            }),
            false,
        );
        assert_eq!(inv["result"]["isError"], false);
    }

    let ml_pb = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "frontier_ml_and_playbook", "arguments": {} }
        }),
        false,
    );
    assert_eq!(
        ml_pb["result"]["structuredContent"]["playbook_audit"]["in_sync"],
        false
    );
    assert_eq!(
        ml_pb["result"]["structuredContent"]["playbook_audit"]["operator_pinned_count"],
        1
    );

    let shield = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "frontier_perimeter_shield", "arguments": { "hours": 6 } }
        }),
        false,
    );
    assert_eq!(
        shield["result"]["structuredContent"]["ban_drops_kernel"],
        140
    );
    assert_eq!(
        shield["result"]["structuredContent"]["scanner_asns"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "Subscriber ISP AS12389 (`scanners=0`) must never appear in `scanner_asns`"
    );

    let xray = post_rpc(
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "frontier_packet_xray", "arguments": { "only_anomalies": true, "target_filter": "203.0.113" } }
        }),
        false,
    );
    assert_eq!(xray["result"]["structuredContent"]["matched_count"], 1);

    // 6b. Execute new deep-forensics tools (`frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, `frontier_compare_profiles`)
    for diag_target in [
        "Ростелеком",
        "Т2",
        "AS12389,AS42610",
        "198.51.100.0/24",
        "example.com",
        "ExampleCustomOrg",
    ] {
        let diag = post_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {
                    "name": "frontier_root_cause_diagnosis",
                    "arguments": { "target": diag_target, "hours": 24, "episode_gap_secs": 60 }
                }
            }),
            false,
        );
        assert_eq!(diag["result"]["isError"], false);
        if diag_target == "Ростелеком" {
            let sc = &diag["result"]["structuredContent"];
            assert_eq!(sc["blast_radius"], "single_ip");
            let codes: Vec<&str> = sc["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| f["code"].as_str())
                .collect();
            assert!(codes.contains(&"ISOLATED_BLAST_RADIUS"));
            assert!(codes.contains(&"PRE_SNI_TRANSPORT_DOMINANCE"));
            assert!(codes.contains(&"LAST_MILE_RTT_CONGESTION"));
            assert!(codes.contains(&"TRANSIT_SPOOFED_RST_INJECTOR"));
            assert!(codes.contains(&"PARALLEL_SOCKET_VETO_CASCADE"));
            assert!(codes.contains(&"NARROW_SYNACK_WINDOW_FRICTION"));
            assert!(codes.contains(&"REGIONAL_BGP_VITERBI_DILUTION"));
            assert!(codes.contains(&"WINDOWS_NO_TSOPT_PAWS_EXCLUSION"));
            assert!(codes.contains(&"DECOY_TTL_OVERREACH_H14"));
            assert!(codes.contains(&"ECH_EXTENSION_INTERFERENCE"));
        }
    }

    for tl_args in [
        json!({ "hours": 24, "bucket_minutes": 30 }),
        json!({ "target": "Ростелеком", "hours": 24, "bucket_minutes": 60 }),
    ] {
        let tl = post_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 92,
                "method": "tools/call",
                "params": { "name": "frontier_timeline_anomalies", "arguments": tl_args }
            }),
            false,
        );
        assert_eq!(tl["result"]["isError"], false);
        assert!(
            !tl["result"]["structuredContent"]["buckets"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    for cmp_args in [
        json!({ "hours": 24 }),
        json!({ "target": "Т2", "hours": 24, "os_filter": "Windows" }),
    ] {
        let cmp = post_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 93,
                "method": "tools/call",
                "params": { "name": "frontier_compare_profiles", "arguments": cmp_args }
            }),
            false,
        );
        assert_eq!(cmp["result"]["isError"], false);
    }

    // 7. Prompts, Resources, Ping, Logging & Batch JSON-RPC
    let pr_list = post_rpc(
        json!({"jsonrpc":"2.0","id":10,"method":"prompts/list"}),
        false,
    );
    assert_eq!(pr_list["result"]["prompts"].as_array().unwrap().len(), 4);
    for (pname, pargs) in [
        ("server-health", json!({"window_minutes": "30"})),
        (
            "investigate-carrier",
            json!({"target": "AS12389", "hours": 12}),
        ),
        ("perimeter-security-digest", json!({"hours": 6})),
        (
            "diagnose-carrier-incident",
            json!({"carrier": "Ростелеком", "hours": "24"}),
        ),
    ] {
        let pr = post_rpc(
            json!({"jsonrpc":"2.0","id":11,"method":"prompts/get","params":{"name":pname,"arguments":pargs}}),
            false,
        );
        assert!(pr["result"]["messages"].is_array());
    }

    let res_list = post_rpc(
        json!({"jsonrpc":"2.0","id":12,"method":"resources/list"}),
        false,
    );
    assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 3);
    let _ = post_rpc(
        json!({"jsonrpc":"2.0","id":13,"method":"resources/templates/list"}),
        false,
    );
    for uri in [
        "frontier://status/live",
        "frontier://ml/status",
        "frontier://playbook/live",
    ] {
        let rr = post_rpc(
            json!({"jsonrpc":"2.0","id":14,"method":"resources/read","params":{"uri":uri}}),
            false,
        );
        assert!(rr["result"]["contents"][0]["text"].is_string());
    }

    let batch_res = post_rpc(
        json!([
            {"jsonrpc":"2.0","id":15,"method":"ping"},
            {"jsonrpc":"2.0","id":16,"method":"logging/setLevel","params":{"level":"info"}},
            {"jsonrpc":"2.0","method":"notifications/cancelled"}
        ]),
        false,
    );
    assert_eq!(batch_res.as_array().unwrap().len(), 2);

    // 8. Terminate session via `DELETE /mcp` -> subsequent POST with terminated session gets 404
    let (c_del_missing, _, _) = raw_http(
        mcp_addr,
        "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\n\r\n",
    );
    assert_eq!(c_del_missing, 400);

    let (c_del, _, _) = raw_http(
        mcp_addr,
        &format!(
            "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\n\r\n"
        ),
    );
    assert_eq!(c_del, 204);

    let (c_del_again, _, _) = raw_http(
        mcp_addr,
        &format!(
            "DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\n\r\n"
        ),
    );
    assert_eq!(c_del_again, 404);

    let (c_after_del, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer mcp-secret-token\r\nMCP-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{list_body}",
            list_body.len()
        ),
    );
    assert_eq!(c_after_del, 404);

    mcp_sd.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(mcp_addr);
    let _ = TcpStream::connect(fr_addr);
    let _ = TcpStream::connect(an_addr);
    mcp_h.join().unwrap();
    fr_h.join().unwrap();
    an_h.join().unwrap();
}

#[test]
fn test_stdio_transport_error_branches_fallback_without_analytics_and_cli_daemon() {
    let stop = Arc::new(AtomicBool::new(false));
    let hs = Arc::new(AtomicU64::new(100));
    let (fr_addr, _an_addr, fr_h, an_h) =
        spawn_mock_frontier_and_analytics(Arc::clone(&stop), Arc::clone(&hs));

    // Analytics unconfigured -> live frontier tools still succeed, carrier_sla returns isError: true
    let upstream_no_an =
        ReadOnlyUpstream::new(&format!("http://{fr_addr}"), None, None, None, 1000);
    assert!(!upstream_no_an.analytics_configured());

    let input_lines = [
        "",
        "{broken-json",
        r#"[] "#,
        r#"123"#,
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":2}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2099-01-01"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"unknown/method"}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"frontier_status_briefing","arguments":"bad"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nonexistent_write_tool","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"frontier_carrier_sla","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"frontier_status_briefing","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"prompts/get","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"prompts/get","params":{"name":"unknown"}}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{"uri":"frontier://unknown"}}"#,
    ]
    .join("\n")
        + "\n";

    let mut out_buf = Vec::new();
    let sd = AtomicBool::new(false);
    let processed =
        run_stdio_loop(&upstream_no_an, Cursor::new(input_lines), &mut out_buf, &sd).unwrap();
    assert_eq!(processed, 17);

    let out_text = String::from_utf8(out_buf).unwrap();
    let lines: Vec<Value> = out_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // 17 non-empty inputs minus 1 notification = 16 JSON-RPC response lines
    assert_eq!(lines.len(), 16);
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[5]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(lines[10]["result"]["isError"], true); // carrier_sla when analytics unconfigured
    assert_eq!(lines[11]["result"]["isError"], false); // status_briefing degrades gracefully!

    // Upstream error branches (`https://` rejection, invalid IPv6 port, unreachable TCP `:9`)
    let bad_https = ReadOnlyUpstream::new("https://example.com:9104", None, None, None, 500);
    assert!(bad_https.frontier_get("/healthz").is_err());
    let bad_v6 = ReadOnlyUpstream::new("http://[::1]:9", None, None, None, 300);
    assert!(bad_v6.frontier_get("/healthz").is_err());
    assert!(bad_v6.frontier_get("missing-slash").is_err());

    // Run `run_mcp_daemon` lifecycle in HTTP mode + address-in-use failure branch + binary `--stdio` & `--help`
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occ_addr = occupied.local_addr().unwrap();
    let fail_cli = McpCli {
        listen: occ_addr,
        stdio: false,
        mcp_token: None,
        allowed_origins: None,
        require_session: false,
        auth_max_failures: 5,
        auth_window_secs: 60,
        auth_ban_secs: 900,
        trusted_proxies: None,
        frontier_url: format!("http://{fr_addr}"),
        frontier_token: None,
        analytics_url: None,
        analytics_token: None,
        timeout_ms: 1000,
        log_level: "error".into(),
    };
    assert_eq!(
        run_mcp_daemon(fail_cli, Some(Arc::new(AtomicBool::new(false)))),
        std::process::ExitCode::FAILURE
    );
    drop(occupied);

    let daemon_sd = Arc::new(AtomicBool::new(false));
    let daemon_sd_bg = Arc::clone(&daemon_sd);
    let daemon_cli = McpCli {
        listen: "127.0.0.1:0".parse().unwrap(),
        stdio: false,
        mcp_token: None,
        allowed_origins: None,
        require_session: false,
        auth_max_failures: 5,
        auth_window_secs: 60,
        auth_ban_secs: 900,
        trusted_proxies: None,
        frontier_url: format!("http://{fr_addr}"),
        frontier_token: None,
        analytics_url: None,
        analytics_token: None,
        timeout_ms: 1000,
        log_level: "error".into(),
    };
    let dh = thread::spawn(move || run_mcp_daemon(daemon_cli, Some(daemon_sd_bg)));
    thread::sleep(Duration::from_millis(120));
    daemon_sd.store(true, Ordering::Relaxed);
    assert_eq!(dh.join().unwrap(), std::process::ExitCode::SUCCESS);

    let bin = env!("CARGO_BIN_EXE_frontier-mcp");
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());

    let mut child = Command::new(bin)
        .args([
            "--stdio",
            "--frontier-url",
            &format!("http://{fr_addr}"),
            "--log-level",
            "error",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let sin = child.stdin.as_mut().unwrap();
        sin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_str.contains("\"result\":{}"));

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(fr_addr);
    fr_h.join().unwrap();
    an_h.join().unwrap();
}

#[test]
fn test_mcp_bruteforce_lockout_progressive_backoff_xff_antispoof_and_recovery() {
    use frontier_mcp::transport::{
        AuthBruteForceGuard, IpCidr, default_trusted_proxies, extract_client_ip,
        parse_trusted_proxies,
    };
    use std::net::IpAddr;
    use std::time::Instant;

    // 1. CIDR & X-Forwarded-For anti-spoofing unit checks
    assert!(IpCidr::parse("").is_none());
    assert!(IpCidr::parse("198.51.100.1/33").is_none());
    assert!(IpCidr::parse("2001:db8::1/129").is_none());
    let v6_cidr = IpCidr::parse("2001:db8::/32").unwrap();
    assert!(v6_cidr.contains("2001:db8::42".parse().unwrap()));
    assert!(!v6_cidr.contains("198.51.100.1".parse().unwrap()));
    assert!(parse_trusted_proxies(Some("none")).is_empty());
    assert_eq!(parse_trusted_proxies(Some("10.0.0.0/8, ::1")).len(), 2);

    let trusted = default_trusted_proxies();
    let mut hdrs = HashMap::new();
    // Attacker sends fake `192.0.2.99` -> reverse proxy appends real `203.0.113.77`
    hdrs.insert(
        "x-forwarded-for".into(),
        "192.0.2.99, 203.0.113.77, 172.28.0.10".into(),
    );
    // From trusted proxy (`127.0.0.1`), rightmost non-trusted hop (`203.0.113.77`) MUST be extracted!
    let extracted = extract_client_ip("127.0.0.1".parse().unwrap(), &hdrs, &trusted);
    assert_eq!(extracted, "203.0.113.77".parse::<IpAddr>().unwrap());
    // From untrusted direct peer (`198.51.100.88`), `X-Forwarded-For` MUST be ignored completely!
    let direct = extract_client_ip("198.51.100.88".parse().unwrap(), &hdrs, &trusted);
    assert_eq!(direct, "198.51.100.88".parse::<IpAddr>().unwrap());

    // `X-Real-IP` & IPv4-mapped IPv6 canonicalization (`::ffff:203.0.113.77` == `203.0.113.77`)
    let mut real_hdrs = HashMap::new();
    real_hdrs.insert("x-real-ip".into(), "::ffff:203.0.113.77".into());
    assert_eq!(
        extract_client_ip("127.0.0.1".parse().unwrap(), &real_hdrs, &trusted),
        "203.0.113.77".parse::<IpAddr>().unwrap()
    );

    // 2. Progressive exponential backoff (`1x -> 2x -> 4x`) & capacity eviction in `AuthBruteForceGuard`
    let mut guard = AuthBruteForceGuard::new(3, Duration::from_secs(30), Duration::from_secs(10));
    let t0 = Instant::now();
    let attacker: IpAddr = "203.0.113.50".parse().unwrap();
    assert_eq!(guard.record_failure(attacker, t0), None);
    assert_eq!(guard.record_failure(attacker, t0), None);
    // 3rd failure locks out for base 10s
    assert_eq!(guard.record_failure(attacker, t0), Some(10));
    assert!(
        guard
            .check_locked(attacker, t0 + Duration::from_secs(3))
            .is_some()
    );
    // After 11s lockout expires; next 3 failures double lockout to 20s (`strike_level = 2`)!
    let t1 = t0 + Duration::from_secs(11);
    assert_eq!(guard.check_locked(attacker, t1), None);
    assert_eq!(guard.record_failure(attacker, t1), None);
    assert_eq!(guard.record_failure(attacker, t1), None);
    assert_eq!(guard.record_failure(attacker, t1), Some(20));

    // 3. Live Streamable HTTP brute-force lockout E2E test (`401` -> `429` + `Retry-After` -> auto-unlock)
    let stop = Arc::new(AtomicBool::new(false));
    let hs = Arc::new(AtomicU64::new(42));
    let (fr_addr, _an_addr, fr_h, an_h) =
        spawn_mock_frontier_and_analytics(Arc::clone(&stop), Arc::clone(&hs));
    let upstream = Arc::new(ReadOnlyUpstream::new(
        &format!("http://{fr_addr}"),
        None,
        None,
        None,
        1000,
    ));
    let mcp_sd = Arc::new(AtomicBool::new(false));
    let (mcp_addr, mcp_h) = spawn_mcp_http_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&upstream),
        McpHttpConfig {
            mcp_token: Some("valid-mcp-token".into()),
            allowed_origins: Vec::new(),
            require_session: false,
            auth_max_failures: 3,
            auth_window: Duration::from_secs(30),
            auth_ban: Duration::from_millis(350),
            trusted_proxies: default_trusted_proxies(),
        },
        Arc::clone(&mcp_sd),
    )
    .unwrap();

    let ping_body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // Attempts 1 & 2 with wrong token from `203.0.113.66` -> 401 Unauthorized
    for attempt in 1..=2 {
        let (code, _, _) = raw_http(
            mcp_addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.1, 203.0.113.66\r\nAuthorization: Bearer wrong-token-{attempt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert_eq!(code, 401, "attempt {attempt} should return 401");
    }

    // Attempt 3 crosses threshold (`auth_max_failures = 3`) -> immediate 429 Too Many Requests + Retry-After!
    let (c429, hdr429, body429) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.2, 203.0.113.66\r\nAuthorization: Bearer wrong-token-3\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert_eq!(c429, 429);
    assert!(hdr429.contains_key("retry-after"));
    assert!(body429.contains("-32029"));

    // While locked out, EVEN presenting the valid token from `203.0.113.66` is rejected with 429!
    let (c429_valid, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.66\r\nAuthorization: Bearer valid-mcp-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert_eq!(c429_valid, 429);

    // Meanwhile, a different legitimate client IP (`198.51.100.20`) succeeds normally (200 OK)!
    let (c200_other, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 198.51.100.20\r\nAuthorization: Bearer valid-mcp-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert_eq!(c200_other, 200);

    // `/healthz` reflects active lockout telemetry (`locked_ips == 1`, `lockouts_total == 1`, `blocked_requests_total == 1`)
    let (_, _, hz_body) = raw_http(mcp_addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let hz: Value = serde_json::from_str(&hz_body).unwrap();
    assert_eq!(hz["auth_guard"]["locked_ips"], 1);
    assert_eq!(hz["auth_guard"]["lockouts_total"], 1);
    assert_eq!(hz["auth_guard"]["unauthorized_total"], 3);
    assert_eq!(hz["auth_guard"]["blocked_requests_total"], 1);

    // Wait for short 350ms lockout to expire -> `203.0.113.66` recovers with valid token (200 OK)
    thread::sleep(Duration::from_millis(420));
    let (c200_recovered, _, _) = raw_http(
        mcp_addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.66\r\nAuthorization: Bearer valid-mcp-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
            ping_body.len()
        ),
    );
    assert_eq!(c200_recovered, 200);

    mcp_sd.store(true, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(mcp_addr);
    let _ = TcpStream::connect(fr_addr);
    mcp_h.join().unwrap();
    fr_h.join().unwrap();
    an_h.join().unwrap();
}

#[test]
fn test_v1_3_generative_hybrid_formula_decoder_branches() {
    use frontier_mcp::forensics::{decode_hybrid_formula, is_hybrid_profile};

    for slug in [
        "hybrid_pep_morph",
        "hybrid_ix_guillotine",
        "hybrid_bng_wide_psd",
        "hybrid_pep_psd",
        "hybrid_cpe_shield",
        "hybrid_stealth_h2",
        "hybrid_cascade_paws",
        "hybrid_inorder_gate",
        "gen_cg_rg_fp_psd",
        "gen_pc_cg_fp_psd",
        "gen_cg_pc_nd_psd",
        "gen_sh_dr_nd_ijm",
        "gen_dh_ms_bt_jm",
        "gen_pc_pt_fp_pc",
        "gen_wc_df_fp_rg",
        "gen_wc_dm_fp_rg",
        "gen_jm_ir_xx_ir",
    ] {
        assert!(is_hybrid_profile(slug));
        assert!(
            decode_hybrid_formula(slug).is_some(),
            "missing formula for {slug}"
        );
    }
    assert!(!is_hybrid_profile("record_guillotine"));
    assert!(decode_hybrid_formula("record_guillotine").is_none());
    assert!(decode_hybrid_formula("gen_a_b_c_d_e").is_none());
}
