use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use frontier_analytics::backend::{AnalyticsBackend, MemoryBackend};
use frontier_analytics::ch_backend::{
    ClickHouseBackend, DDL_MIGRATIONS, build_decisions_where_sql, build_forensic_where_sql,
    escape_ch_literal,
};
use frontier_analytics::ingestor::AnalyticsEngine;
use frontier_analytics::mmdb::MmdbEnricher;
use frontier_analytics::models::{
    DecisionChRow, ForensicChRow, GroupByDim, HwmChRow, PlaybookConfig, QueryRequest,
    StrategyPlaybook, now_unix_ms,
};
use frontier_analytics::server::spawn_analytics_server;
use frontier_analytics::{AnalyticsCli, run_analytics_daemon};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "frontier-analytics-{tag}-{}-{}",
        std::process::id(),
        now_unix_ms()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Encodes minimal MaxMind DB v2.0 Data Section primitives (`utf8_string`, `uint16`, `uint32`, `uint64`, `map`, `array`).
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
    let mut out = vec![0x18, 2]; // extended type 2+7=9 (uint64), len=8 -> Wait: ctrl=(0<<5)|8, ext=2
    out[0] = 8;
    out[1] = 2;
    out.extend_from_slice(&bytes);
    out
}

fn mmdb_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(entries.len() < 29);
    let mut out = vec![(7u8 << 5) | (entries.len() as u8)];
    for (k, v) in entries {
        out.extend_from_slice(&mmdb_str(k));
        out.extend_from_slice(v);
    }
    out
}

/// Builds a valid 1-node IPv4 (`0.0.0.0/0` -> data record at offset `node_count + 16`) MaxMind DB v2.0 file!
fn build_minimal_ipv4_mmdb(record_data: &[u8]) -> Vec<u8> {
    // 1 search-tree node (node_count = 1, record_size = 24 bits => 6 bytes per node).
    // Both left (`0.0.0.0/1`) and right (`128.0.0.0/1`) point to `node_count + 16 = 17` (start of data section).
    let target_rec: u32 = 1 + 16;
    let left = target_rec;
    let right = target_rec;
    let node = [
        ((left >> 16) & 0xFF) as u8,
        ((left >> 8) & 0xFF) as u8,
        (left & 0xFF) as u8,
        ((right >> 16) & 0xFF) as u8,
        ((right >> 8) & 0xFF) as u8,
        (right & 0xFF) as u8,
    ];

    let mut file = Vec::new();
    file.extend_from_slice(&node);
    file.extend_from_slice(&[0u8; 16]); // 16-byte data section separator
    file.extend_from_slice(record_data);
    file.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");

    let empty_arr = vec![0x00, 4]; // extended type 4+7=11 (array), size 0
    let empty_map = vec![7u8 << 5];
    let meta = mmdb_map(&[
        ("binary_format_major_version", mmdb_u16(2)),
        ("binary_format_minor_version", mmdb_u16(0)),
        ("build_epoch", mmdb_u64(1_700_000_000)),
        ("database_type", mmdb_str("GeoLite2-Test")),
        ("description", empty_map),
        ("ip_version", mmdb_u16(4)),
        ("languages", empty_arr),
        ("node_count", mmdb_u32(1)),
        ("record_size", mmdb_u16(24)),
    ]);
    file.extend_from_slice(&meta);
    file
}

fn raw_http(addr: SocketAddr, req: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_mmdb_hwm_ingestor_query_explorer_exports_and_playbook_e2e() {
    let dir = make_temp_dir("e2e");
    let f_dir = dir.join("forensics");
    let d_dir = dir.join("decisions");
    let g_dir = dir.join("geoip");
    fs::create_dir_all(&f_dir).unwrap();
    fs::create_dir_all(&d_dir).unwrap();
    fs::create_dir_all(&g_dir).unwrap();

    // 1. Write valid offline ASN & Country `.mmdb` databases
    let asn_rec = mmdb_map(&[
        ("autonomous_system_number", mmdb_u32(64512)),
        ("autonomous_system_organization", mmdb_str("Nordic Carrier")),
    ]);
    let cc_rec = mmdb_map(&[("country", mmdb_map(&[("iso_code", mmdb_str("fi"))]))]);
    let asn_path = g_dir.join("asn.mmdb");
    let cc_path = g_dir.join("country.mmdb");
    fs::write(&asn_path, build_minimal_ipv4_mmdb(&asn_rec)).unwrap();
    fs::write(&cc_path, build_minimal_ipv4_mmdb(&cc_rec)).unwrap();

    let mmdb = Arc::new(MmdbEnricher::new(
        Some(asn_path.clone()),
        Some(cc_path.clone()),
    ));
    assert_eq!(mmdb.status(), (true, true));
    assert_eq!(
        mmdb.lookup_ip_str("198.51.100.25"),
        (64512, "Nordic Carrier".into(), "FI".into())
    );
    assert_eq!(
        mmdb.lookup_ip_str("::ffff:198.51.100.25"),
        (64512, "Nordic Carrier".into(), "FI".into())
    );
    assert_eq!(
        mmdb.lookup_ip_str("not-an-ip"),
        (0, String::new(), String::new())
    );

    // 2. Seed sealed `seg-*.jsonl`, `dec-*.jsonl`, plus an `active.jsonl` that MUST NOT be ingested!
    let now = now_unix_ms();
    fs::write(
        f_dir.join("active.jsonl"),
        format!(
            "{{\"id\":999,\"ts_ms\":{now},\"kind\":\"handshake_ok\",\"is_anomaly\":false,\"client_ip\":\"198.51.100.99\",\"subnet\":\"198.51.100.0/24\"}}\n"
        ),
    )
    .unwrap();

    let mut seg_lines = String::new();
    // 6 clean handshakes on `record_guillotine`
    for i in 1..=6u64 {
        seg_lines.push_str(&format!(
            "{{\"id\":{i},\"ts_ms\":{},\"kind\":\"handshake_ok\",\"is_anomaly\":false,\"client_ip\":\"198.51.100.{i}\",\"subnet\":\"198.51.100.0/24\",\"os\":\"Apple\",\"sni\":\"example.com\",\"strategy\":\"record_guillotine\",\"syn_ttl\":54,\"anomaly_ttl\":0,\"delta_ttl\":0,\"syn_rtt_ms\":14,\"synack_win\":24,\"shaped_bytes\":2400,\"retransmits\":0,\"ja4_bucket\":2,\"flags\":[\"tsopt\",\"sack\",\"h2\"]}}\n",
            now - 60_000 + i * 100
        ));
    }
    // 4 failures (3 freezes + 1 spoofed_rst) on `single_hole` -> triggers freeze, injector, divergence & degradation!
    for (idx, bytes) in [14_200u32, 15_100, 15_900].into_iter().enumerate() {
        let id = 10 + idx as u64;
        seg_lines.push_str(&format!(
            "{{\"id\":{id},\"ts_ms\":{},\"kind\":\"byte_budget_freeze\",\"is_anomaly\":true,\"client_ip\":\"198.51.100.22\",\"subnet\":\"198.51.100.0/24\",\"os\":\"LinuxAndroid\",\"sni\":\"ws.example.com\",\"strategy\":\"single_hole\",\"syn_ttl\":52,\"anomaly_ttl\":0,\"delta_ttl\":0,\"syn_rtt_ms\":28,\"synack_win\":24,\"shaped_bytes\":{bytes},\"retransmits\":3,\"ja4_bucket\":4,\"flags\":[\"tsopt\",\"post_hs\"]}}\n",
            now - 30_000 + id * 100
        ));
    }
    seg_lines.push_str(&format!(
        "{{\"id\":20,\"ts_ms\":{},\"kind\":\"spoofed_rst\",\"is_anomaly\":true,\"client_ip\":\"198.51.100.22\",\"subnet\":\"198.51.100.0/24\",\"os\":\"Apple\",\"sni\":\"example.com\",\"strategy\":\"single_hole\",\"syn_ttl\":51,\"anomaly_ttl\":62,\"delta_ttl\":-11,\"syn_rtt_ms\":20,\"synack_win\":24,\"shaped_bytes\":0,\"retransmits\":1,\"ja4_bucket\":3,\"flags\":[\"tsopt\"]}}\n",
        now - 20_000
    ));
    // Stateless raw-SYN scanner + SSH scanner
    seg_lines.push_str(&format!(
        "{{\"id\":21,\"ts_ms\":{},\"kind\":\"stateless_syn_scanner\",\"is_anomaly\":true,\"client_ip\":\"203.0.113.88\",\"subnet\":\"203.0.113.0/24\",\"os\":\"RawScanner\",\"syn_ttl\":235,\"anomaly_ttl\":44,\"delta_ttl\":191,\"proto_sig\":\"raw_syn_ttl\",\"sample\":\"SYN_TTL=235\"}}\n",
        now - 15_000
    ));
    seg_lines.push_str(&format!(
        "{{\"id\":22,\"ts_ms\":{},\"kind\":\"scanner_payload\",\"is_anomaly\":true,\"client_ip\":\"203.0.113.45\",\"subnet\":\"203.0.113.0/24\",\"os\":\"Unknown\",\"syn_ttl\":55,\"proto_sig\":\"ssh_banner\",\"sample\":\"SSH-2.0-Go,Test\"}}\n",
        now - 10_000
    ));
    fs::write(f_dir.join("seg-0001798300000001.jsonl"), seg_lines).unwrap();

    // Degraded second subnet so CARRIER_DELIVERY_DEGRADATION triggers too
    let mut seg2 = String::new();
    for i in 0..3u64 {
        seg2.push_str(&format!(
            "{{\"id\":{},\"ts_ms\":{},\"kind\":\"post_ch_blackhole\",\"is_anomaly\":true,\"client_ip\":\"192.0.2.10\",\"subnet\":\"192.0.2.0/24\",\"os\":\"Windows\",\"sni\":\"example.com\",\"strategy\":\"dual_hole\",\"syn_ttl\":118,\"syn_rtt_ms\":45}}\n",
            30 + i,
            now - 5_000 + i * 100
        ));
    }
    fs::write(f_dir.join("seg-0001798300000002.jsonl"), seg2).unwrap();

    fs::write(
        d_dir.join("dec-0001798300000001.jsonl"),
        format!(
            "{{\"dec_seq\":7,\"ts_ms\":{},\"subnet\":\"198.51.100.0/24\",\"client_ip\":\"198.51.100.22\",\"trigger\":\"byte_budget_freeze\",\"old_strategy\":\"single_hole\",\"new_strategy\":\"record_guillotine\",\"local_veto_mask\":1,\"boost_128k\":true,\"pep_mode\":false,\"quic_breaker\":false,\"rtt_ms\":26}}\n",
            now - 25_000
        ),
    )
    .unwrap();

    // 3. Mock `frontier` HTTP server accepting `PUT /api/v1/playbook`
    let mock_frontier = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_frontier.set_nonblocking(true).unwrap();
    let frontier_addr = mock_frontier.local_addr().unwrap();
    let pb_pushes = Arc::new(AtomicUsize::new(0));
    let pb_pushes_cl = Arc::clone(&pb_pushes);
    let stop_mock = Arc::new(AtomicBool::new(false));
    let stop_mock_cl = Arc::clone(&stop_mock);

    let mock_h = thread::spawn(move || {
        while !stop_mock_cl.load(Ordering::Relaxed) {
            match mock_frontier.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match st.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if let Some(sep) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let head = String::from_utf8_lossy(&req_buf[..sep]);
                                    let clen = head
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.trim()
                                                .eq_ignore_ascii_case("content-length")
                                                .then(|| v.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                        .unwrap_or(0);
                                    if req_buf.len() >= sep + 4 + clen {
                                        let body = &req_buf[sep + 4..sep + 4 + clen];
                                        pb_pushes_cl.fetch_add(1, Ordering::Relaxed);
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            body.len()
                                        );
                                        let _ = st.write_all(resp.as_bytes());
                                        let _ = st.write_all(body);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let backend: Arc<dyn AnalyticsBackend> = Arc::new(MemoryBackend::new());
    let engine = AnalyticsEngine::new(
        Arc::clone(&backend),
        Arc::clone(&mmdb),
        dir.clone(),
        1,
        1,
        Some(format!("http://{frontier_addr}")),
        Some("frontier-secret".into()),
    );

    let sd = Arc::new(AtomicBool::new(false));
    let (srv_addr, srv_h) = spawn_analytics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        Some("an-token".into()),
        Arc::clone(&sd),
    )
    .await
    .unwrap();

    // Before first ingest: /healthz returns 503 degraded (`0` CH queries, 2 pending forensic segments)
    let (h_pre, _, h_pre_body) = raw_http(
        srv_addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(h_pre, 503);
    let h_pre_json: serde_json::Value = serde_json::from_slice(&h_pre_body).unwrap();
    assert_eq!(h_pre_json["pending_forensic_segments"].as_u64(), Some(2));

    // Unauthorized check & OPTIONS check
    let (opt_code, _, _) = raw_http(
        srv_addr,
        "OPTIONS /api/v1/query HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(opt_code, 204);
    let (unauth_code, _, _) = raw_http(
        srv_addr,
        "GET /api/v1/facets HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(unauth_code, 401);

    // Trigger HWM ingestion via POST /api/v1/ingest/trigger
    let (ing_code, _, ing_body) = raw_http(
        srv_addr,
        "POST /api/v1/ingest/trigger HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(ing_code, 200);
    let ing_json: serde_json::Value = serde_json::from_slice(&ing_body).unwrap();
    assert_eq!(ing_json["forensic_segments_ingested"].as_u64(), Some(2));
    assert_eq!(ing_json["forensic_rows_ingested"].as_u64(), Some(15)); // active.jsonl was NOT touched!
    assert_eq!(ing_json["decision_rows_ingested"].as_u64(), Some(1));

    // Second ingest is an idempotent no-op (`0` new rows)
    let (_, _, ing2_body) = raw_http(
        srv_addr,
        "POST /api/v1/ingest/trigger HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: 0\r\n\r\n",
    );
    let ing2_json: serde_json::Value = serde_json::from_slice(&ing2_body).unwrap();
    assert_eq!(ing2_json["forensic_rows_ingested"].as_u64(), Some(0));

    // Verify remote HWM recovery when local `analytics-hwm.json` is deleted
    fs::remove_file(dir.join("analytics-hwm.json")).unwrap();
    let recovered_engine = AnalyticsEngine::new(
        Arc::clone(&backend),
        Arc::clone(&mmdb),
        dir.clone(),
        1,
        1,
        None,
        None,
    );
    let rep_rec = recovered_engine.ingest_once().await.unwrap();
    assert_eq!(rep_rec.forensic_rows_ingested, 0);

    // Index & Facets
    let (idx_code, _, _) = raw_http(
        srv_addr,
        "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\n\r\n",
    );
    assert_eq!(idx_code, 200);

    let (fac_code, _, fac_body) = raw_http(
        srv_addr,
        "GET /api/v1/facets HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\n\r\n",
    );
    assert_eq!(fac_code, 200);
    let fac_json: serde_json::Value = serde_json::from_slice(&fac_body).unwrap();
    assert_eq!(fac_json["total_events"].as_u64(), Some(15));
    assert_eq!(fac_json["asns"][0]["asn"].as_u64(), Some(64512));

    // Exercise all 8 GroupByDim modes via POST /api/v1/query!
    for dim in [
        GroupByDim::Asn,
        GroupByDim::Strategy,
        GroupByDim::Subnet,
        GroupByDim::Sni,
        GroupByDim::Os,
        GroupByDim::Timeline,
        GroupByDim::TtlClusters,
        GroupByDim::ScannerSigs,
    ] {
        let q = QueryRequest {
            from_ms: Some(0),
            to_ms: Some(now + 60_000),
            group_by: dim,
            limit: 50,
            ..Default::default()
        };
        let q_bytes = serde_json::to_vec(&q).unwrap();
        let req_str = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            q_bytes.len(),
            String::from_utf8_lossy(&q_bytes)
        );
        let (q_code, _, q_body) = raw_http(srv_addr, &req_str);
        assert_eq!(q_code, 200);
        let resp: serde_json::Value = serde_json::from_slice(&q_body).unwrap();
        assert_eq!(resp["summary"]["total_events"].as_u64(), Some(15));
        if dim == GroupByDim::Subnet {
            let codes: Vec<&str> = resp["discovered_patterns"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|p| p["code"].as_str())
                .collect();
            assert!(codes.contains(&"DPI_BYTE_THRESHOLD_FREEZE"));
            assert!(codes.contains(&"TRANSIT_RST_FIN_INJECTOR"));
            assert!(codes.contains(&"STATELESS_RAW_SYN_WAVE"));
            assert!(codes.contains(&"STRATEGY_WINRATE_DIVERGENCE"));
            assert!(codes.contains(&"CARRIER_DELIVERY_DEGRADATION"));
        }
    }

    // Filtered query + CSV & JSONL exports
    let exp_csv_body =
        br#"{"format":"csv","anomalies_only":true,"asn":64512,"country":"FI","limit":20}"#;
    let (csv_code, csv_head, csv_bytes) = raw_http(
        srv_addr,
        &format!(
            "POST /api/v1/export HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: {}\r\n\r\n{}",
            exp_csv_body.len(),
            String::from_utf8_lossy(exp_csv_body)
        ),
    );
    assert_eq!(csv_code, 200);
    assert!(csv_head.contains("text/csv"));
    assert!(String::from_utf8_lossy(&csv_bytes).contains("Nordic Carrier"));

    let (nd_code, _, nd_bytes) = raw_http(
        srv_addr,
        "POST /api/v1/export HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(nd_code, 200);
    assert!(!nd_bytes.is_empty());

    // Playbook recommendations, config toggle, and push to mock `frontier`
    let (rec_code, _, rec_body) = raw_http(
        srv_addr,
        "GET /api/v1/playbook/recommendations?min_samples=5 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\n\r\n",
    );
    assert_eq!(rec_code, 200);
    let pb: StrategyPlaybook = serde_json::from_slice(&rec_body).unwrap();
    assert_eq!(pb.based_on_dec_hwm, 7);
    assert_eq!(pb.rules.len(), 2);
    assert!(pb.rules.iter().any(|r| r.rule_scope == "subnet_24"));
    assert!(pb.rules.iter().any(|r| r.rule_scope == "bgp_umbrella"));
    assert_eq!(
        pb.rules[0].preferred_strategy.as_deref(),
        Some("record_guillotine")
    );
    assert!(pb.rules[0].force_128k_boost);
    // `single_hole` (bit 0) had 100% failure rate -> must be excluded from allowed_strategies_mask!
    assert_eq!(pb.rules[0].allowed_strategies_mask & 1, 0);

    let cfg_body = serde_json::to_vec(&PlaybookConfig {
        auto_sync_enabled: true,
        sync_interval_secs: 60,
        min_samples: 5,
        lookback_hours: 72,
        ..Default::default()
    })
    .unwrap();
    let (pc_code, _, _) = raw_http(
        srv_addr,
        &format!(
            "PUT /api/v1/playbook/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: {}\r\n\r\n{}",
            cfg_body.len(),
            String::from_utf8_lossy(&cfg_body)
        ),
    );
    assert_eq!(pc_code, 200);
    let (pcg_code, _, _) = raw_http(
        srv_addr,
        "GET /api/v1/playbook/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\n\r\n",
    );
    assert_eq!(pcg_code, 200);

    let (push_code, _, _) = raw_http(
        srv_addr,
        "POST /api/v1/playbook/push HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(push_code, 200);
    assert_eq!(pb_pushes.load(Ordering::Relaxed), 1);

    let (c404, _, _) = raw_http(
        srv_addr,
        "GET /unknown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer an-token\r\n\r\n",
    );
    assert_eq!(c404, 404);

    sd.store(true, Ordering::Relaxed);
    stop_mock.store(true, Ordering::Relaxed);
    srv_h.await.unwrap();
    mock_h.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_clickhouse_sql_builder_ddl_and_connection_error_paths() {
    assert_eq!(DDL_MIGRATIONS.len(), 7);
    assert_eq!(escape_ch_literal("a'b\\c\n\0"), "a\\'b\\\\c\\n");
    let sum_sql_check = frontier_analytics::ch_backend::build_summary_sql("1 = 1");
    assert!(sum_sql_check.contains("has(flags, 'post_hs')"));
    assert!(sum_sql_check.contains("sni = '' AND strategy = ''"));

    let req = QueryRequest {
        from_ms: Some(1_000),
        to_ms: Some(9_000),
        strategies: vec!["record_guillotine".into(), "bad'inj".into()],
        kinds: vec!["byte_budget_freeze".into()],
        anomalies_only: true,
        exclude_scanners: true,
        scanners_only: false,
        asn: Some(64512),
        country: Some("fi".into()),
        subnet_or_ip: Some("198.51.100".into()),
        sni: Some("example.com".into()),
        os: Some("Apple".into()),
        proto_sig: Some("ssh_banner".into()),
        min_shaped_bytes: Some(4096),
        group_by: GroupByDim::Asn,
        limit: 25,
    };
    let where_ev = build_forensic_where_sql(&req);
    assert!(where_ev.contains("asn = 64512"));
    assert!(where_ev.contains("bad\\'inj"));
    assert!(where_ev.contains("shaped_bytes >= 4096"));
    let scan_sql = build_forensic_where_sql(&QueryRequest {
        scanners_only: true,
        ..Default::default()
    });
    assert!(scan_sql.contains("kind IN"));
    let where_dec = build_decisions_where_sql(&req);
    assert!(where_dec.contains("asn = 64512"));

    // Closed local TCP port verifies ClickHouseBackend fail-fast error handling without panics
    let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let ch = ClickHouseBackend::new(dead_addr.to_string(), "frontier", "default", "");
    assert_eq!(ch.backend_kind(), "clickhouse_native_tcp");
    assert!(ch.insert_forensics(vec![]).await.is_ok());
    assert!(ch.insert_decisions(vec![]).await.is_ok());
    assert!(ch.ping().await.is_err());
    assert!(ch.init_schema().await.is_err());
    assert!(ch.load_remote_hwm().await.is_err());
    assert!(ch.save_remote_hwm(HwmChRow::default()).await.is_err());
    assert!(
        ch.insert_forensics(vec![ForensicChRow::default()])
            .await
            .is_err()
    );
    assert!(
        ch.insert_decisions(vec![DecisionChRow::default()])
            .await
            .is_err()
    );
    assert!(ch.query_facets().await.is_err());
    assert!(ch.execute_query(req).await.is_err());
    assert!(
        ch.compute_playbook(PlaybookConfig::default(), 0)
            .await
            .is_err()
    );
}

#[test]
fn test_run_analytics_daemon_lifecycle() {
    let dir = make_temp_dir("daemon");
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let free_addr = probe.local_addr().unwrap();
    drop(probe);

    let sd = Arc::new(AtomicBool::new(false));
    let sd_cl = Arc::clone(&sd);
    let cli = AnalyticsCli {
        listen: free_addr,
        api_token: None,
        data_dir: dir.clone(),
        clickhouse_addr: "memory".into(),
        clickhouse_db: "frontier".into(),
        clickhouse_user: "default".into(),
        clickhouse_password: String::new(),
        asn_mmdb_path: None,
        country_mmdb_path: None,
        ingest_interval_secs: 1,
        forensics_retention_hours: 24,
        decisions_retention_hours: 72,
        frontier_api_url: None,
        frontier_api_token: None,
        log_level: "warn".into(),
    };

    let h = thread::spawn(move || run_analytics_daemon(cli, Some(sd_cl)));
    for _ in 0..30 {
        if TcpStream::connect(free_addr).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let (code, _, _) = raw_http(
        free_addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(code == 200 || code == 503);
    sd.store(true, Ordering::Relaxed);
    let exit = h.join().unwrap();
    assert_eq!(exit, std::process::ExitCode::SUCCESS);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_analytics_server_error_branches_filters_and_binary_cli() {
    let dir = make_temp_dir("err_branches");
    let mem_backend = Arc::new(MemoryBackend::new());
    let now_seed = frontier_analytics::models::now_unix_ms();
    mem_backend
        .insert_forensics(vec![
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_seed.saturating_sub(2_000),
                id: 1,
                kind: "handshake_ok".into(),
                is_anomaly: 0,
                client_ip: "198.51.100.12".into(),
                subnet: "198.51.100.0/24".into(),
                asn: 64512,
                as_org: "Carrier-A".into(),
                country: "FI".into(),
                os: "iOS/macOS".into(),
                sni: "app.example.com".into(),
                strategy: "multi_slice".into(),
                shaped_bytes: 4096,
                proto_sig: "tls_13".into(),
                ..Default::default()
            },
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_seed.saturating_sub(1_000),
                id: 2,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                client_ip: "198.51.100.15".into(),
                subnet: "198.51.100.0/24".into(),
                asn: 64512,
                as_org: "Carrier-A".into(),
                country: "FI".into(),
                os: "Android/Linux".into(),
                sni: "video.example.com".into(),
                strategy: "single_hole".into(),
                shaped_bytes: 20_480,
                proto_sig: "tls_13".into(),
                ..Default::default()
            },
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_seed,
                id: 3,
                kind: "scanner_payload".into(),
                is_anomaly: 1,
                client_ip: "203.0.113.99".into(),
                subnet: "203.0.113.0/24".into(),
                asn: 64513,
                as_org: "Scanner-Net".into(),
                country: "US".into(),
                os: "Unknown".into(),
                sni: "scan.example.com".into(),
                strategy: "single_hole".into(),
                shaped_bytes: 64,
                proto_sig: "ssh_banner".into(),
                ..Default::default()
            },
        ])
        .await
        .unwrap();
    let _ = mem_backend
        .compute_playbook(
            frontier_analytics::models::PlaybookConfig {
                min_samples: 1,
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    for filter_req in [
        QueryRequest {
            from_ms: Some(now_seed.saturating_sub(1_500)),
            to_ms: Some(now_seed.saturating_sub(500)),
            ..Default::default()
        },
        QueryRequest {
            anomalies_only: true,
            exclude_scanners: true,
            ..Default::default()
        },
        QueryRequest {
            asn: Some(99999),
            ..Default::default()
        },
        QueryRequest {
            country: Some("NL".into()),
            ..Default::default()
        },
        QueryRequest {
            subnet_or_ip: Some("192.0.2".into()),
            ..Default::default()
        },
        QueryRequest {
            sni: Some("nonexistent".into()),
            ..Default::default()
        },
        QueryRequest {
            os: Some("Windows".into()),
            ..Default::default()
        },
        QueryRequest {
            proto_sig: Some("http_plain".into()),
            ..Default::default()
        },
        QueryRequest {
            min_shaped_bytes: Some(10_000),
            strategies: vec!["record_guillotine".into()],
            ..Default::default()
        },
        QueryRequest {
            kinds: vec!["spoofed_rst".into()],
            ..Default::default()
        },
    ] {
        let _ = mem_backend.execute_query(filter_req).await.unwrap();
    }
    let backend: Arc<dyn AnalyticsBackend> = mem_backend;
    let mmdb = Arc::new(MmdbEnricher::new(None, None));
    // Engine without FRONTIER_API_URL to verify 502 error branch on `/api/v1/playbook/push`
    let engine = AnalyticsEngine::new(backend, mmdb, dir.clone(), 1, 1, None, None);

    let sd = Arc::new(AtomicBool::new(false));
    let (addr, srv_h) = spawn_analytics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        None,
        Arc::clone(&sd),
    )
    .await
    .unwrap();

    // Invalid JSON 400 checks
    for path in [
        "/api/v1/query",
        "/api/v1/export",
        "/api/v1/playbook/config",
        "/api/v1/playbook/push",
    ] {
        let (code, _, _) = raw_http(
            addr,
            &format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n{{bad!"),
        );
        assert_eq!(code, 400, "expected 400 on {path}");
    }

    // Valid push when FRONTIER_API_URL is None -> 502
    let (p502, _, _) = raw_http(
        addr,
        "POST /api/v1/playbook/push HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(p502, 502);

    // Filter variations: `scanners_only`, `min_shaped_bytes`, `strategies`, `kinds`, `subnet_or_ip`, `sni`, `os`, `proto_sig`
    let q = QueryRequest {
        scanners_only: true,
        min_shaped_bytes: Some(10),
        strategies: vec!["single_hole".into()],
        kinds: vec!["scanner_payload".into()],
        subnet_or_ip: Some("203.0.113".into()),
        sni: Some("example".into()),
        os: Some("Unknown".into()),
        proto_sig: Some("ssh_banner".into()),
        ..Default::default()
    };
    let q_bytes = serde_json::to_vec(&q).unwrap();
    let (qc, _, _) = raw_http(
        addr,
        &format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            q_bytes.len(),
            String::from_utf8_lossy(&q_bytes)
        ),
    );
    assert_eq!(qc, 200);

    // Bind conflict branch in `run_analytics_daemon` + ClickHouseBackend construction branch
    let conflict_cli = AnalyticsCli {
        listen: addr,
        api_token: None,
        data_dir: dir.clone(),
        clickhouse_addr: "127.0.0.1:9".into(),
        clickhouse_db: "frontier".into(),
        clickhouse_user: "default".into(),
        clickhouse_password: String::new(),
        asn_mmdb_path: None,
        country_mmdb_path: None,
        ingest_interval_secs: 1,
        forensics_retention_hours: 24,
        decisions_retention_hours: 72,
        frontier_api_url: None,
        frontier_api_token: None,
        log_level: "error".into(),
    };
    let conflict_sd = Arc::new(AtomicBool::new(false));
    let conflict_res = thread::spawn(move || run_analytics_daemon(conflict_cli, Some(conflict_sd)))
        .join()
        .unwrap();
    assert_eq!(conflict_res, std::process::ExitCode::FAILURE);

    // Execute compiled binary `--help` so `src/main.rs` is covered
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_frontier-analytics"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());

    // Failing ClickHouse backend routes (503 on facets / query / export / ingest / recommendations)
    let dead_ch: Arc<dyn AnalyticsBackend> = Arc::new(ClickHouseBackend::new(
        "127.0.0.1:9",
        "frontier",
        "default",
        "",
    ));
    let dead_eng = AnalyticsEngine::new(
        dead_ch,
        Arc::new(MmdbEnricher::new(None, None)),
        dir.clone(),
        1,
        1,
        Some("http://127.0.0.1:9".into()),
        None,
    );
    let sd2 = Arc::new(AtomicBool::new(false));
    let (addr2, srv_h2) = spawn_analytics_server(
        "127.0.0.1:0".parse().unwrap(),
        dead_eng,
        None,
        Arc::clone(&sd2),
    )
    .await
    .unwrap();
    for (m, p, b) in [
        ("GET", "/api/v1/facets", ""),
        ("POST", "/api/v1/query", "{}"),
        ("POST", "/api/v1/export", "{}"),
        ("POST", "/api/v1/ingest/trigger", "{}"),
        ("GET", "/api/v1/playbook/recommendations", ""),
        (
            "POST",
            "/api/v1/playbook/push",
            r#"{"version":1,"based_on_dec_hwm":0,"source":"manual","rules":[]}"#,
        ),
    ] {
        let req_s = if b.is_empty() {
            format!("{m} {p} HTTP/1.1\r\nHost: localhost\r\n\r\n")
        } else {
            format!(
                "{m} {p} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            )
        };
        let (code, _, _) = raw_http(addr2, &req_s);
        assert!(
            code == 502 || code == 503,
            "expected 502/503 on {p}, got {code}"
        );
    }
    sd2.store(true, Ordering::Relaxed);
    srv_h2.await.unwrap();

    // Test retention pruning of old uploaded `seg-*.jsonl <= HWM` via `File::set_modified`,
    // all freeze bucket tiers, TTL classifications, CSV quote escaping, and 400 rejection from `frontier`
    let f_dir = dir.join("forensics");
    fs::create_dir_all(&f_dir).unwrap();
    let old_seg = f_dir.join("seg-0001798100000001.jsonl");
    fs::write(
        &old_seg,
        r#"{"id":1,"ts_ms":1798100000000,"kind":"handshake_ok","is_anomaly":false,"client_ip":"198.51.100.1","subnet":"198.51.100.0/24"}"#,
    )
    .unwrap();
    let f_handle = fs::OpenOptions::new().write(true).open(&old_seg).unwrap();
    f_handle
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    drop(f_handle);

    let prune_eng = AnalyticsEngine::new(
        Arc::new(MemoryBackend::new()),
        Arc::new(MmdbEnricher::new(None, None)),
        dir.clone(),
        1,
        1,
        None,
        None,
    );
    assert!(prune_eng.backend.ping().await.is_ok());
    let prune_rep = prune_eng.ingest_once().await.unwrap();
    assert_eq!(prune_rep.pruned_segments, 1);
    assert!(!old_seg.exists());

    for b in [1024, 9_000, 14_000, 20_000, 40_000, 90_000] {
        let _ = frontier_analytics::models::freeze_bucket_index(b);
    }
    for d in [-10i16, 0, 15, 127, 191] {
        let _ = frontier_analytics::models::classify_ttl_delta(d);
    }
    let csv = frontier_analytics::models::format_events_csv(&[ForensicChRow {
        as_org: "Carrier, \"Inc\"".into(),
        flags: vec!["tsopt".into(), "h2".into()],
        ..Default::default()
    }]);
    assert!(String::from_utf8_lossy(&csv).contains("\"Carrier, \"\"Inc\"\"\""));

    // Mock `frontier` returning HTTP 400 on Playbook push
    let rej_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rej_addr = rej_listener.local_addr().unwrap();
    let rej_h = thread::spawn(move || {
        if let Ok((mut st, _)) = rej_listener.accept() {
            let mut tmp = [0u8; 1024];
            let _ = st.read(&mut tmp);
            let _ = st.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"bad ruleset\"}",
            );
        }
    });
    let rej_eng = AnalyticsEngine::new(
        Arc::new(MemoryBackend::new()),
        Arc::new(MmdbEnricher::new(None, None)),
        dir.clone(),
        1,
        1,
        Some(format!("http://{rej_addr}")),
        None,
    );
    assert!(rej_eng.push_playbook_to_frontier(None, true).await.is_err());
    rej_h.join().unwrap();

    use clap::Parser as _;
    let parsed_cli = AnalyticsCli::try_parse_from([
        "frontier-analytics",
        "--clickhouse-addr",
        "memory",
        "--ingest-interval-secs",
        "5",
    ])
    .unwrap();
    assert_eq!(parsed_cli.ingest_interval_secs, 5);

    // Empty body POST /api/v1/query + all-arms-failing playbook fallback (`0b1111_1000`)
    let (empty_q_code, _, _) = raw_http(
        addr,
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(empty_q_code, 200);

    let all_fail_inputs: Vec<frontier_analytics::backend::PlaybookStatInput> =
        frontier_analytics::models::ALL_STRATEGIES
            .iter()
            .map(|s| frontier_analytics::backend::PlaybookStatInput {
                hour_ms: now_unix_ms(),
                subnet: "198.51.100.0/24".into(),
                asn: 64512,
                as_org: "Carrier".into(),
                country: "DE".into(),
                bgp_prefix: "198.51.0.0/16".into(),
                strategy: (*s).to_string(),
                ok: 0,
                fail: 5,
                freezes: 1,
            })
            .collect();
    let fb_pb = frontier_analytics::backend::build_playbook_from_stats(
        &all_fail_inputs,
        10,
        1,
        now_unix_ms(),
    );
    assert_eq!(fb_pb.rules[0].allowed_strategies_mask, 0x0FF8);
    assert!(
        fb_pb
            .rules
            .iter()
            .any(|r| r.rule_scope == "bgp_umbrella" && r.cidr == "198.51.0.0/16")
    );

    // Verify 3-Level Cross-ASN Warm-Start synthesis (Level 1 /24 + Level 2 BGP Umbrella from sparse /24s + Level 3 Global Consensus)
    let ts_now = now_unix_ms();
    let warm_inputs = vec![
        // Carrier A: two sparse /24s (4 samples each < min_samples=6) inside 203.0.112.0/20 -> aggregates to 8 samples on bgp_umbrella!
        frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: "203.0.113.0/24".into(),
            asn: 64501,
            as_org: "Mobile Carrier A".into(),
            country: "FI".into(),
            bgp_prefix: "203.0.112.0/20".into(),
            strategy: "inorder_record_step".into(),
            ok: 4,
            fail: 0,
            freezes: 0,
        },
        frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: "203.0.114.0/24".into(),
            asn: 64501,
            as_org: "Mobile Carrier A".into(),
            country: "FI".into(),
            bgp_prefix: "203.0.112.0/20".into(),
            strategy: "inorder_record_step".into(),
            ok: 4,
            fail: 0,
            freezes: 0,
        },
        frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: "203.0.114.0/24".into(),
            asn: 64501,
            as_org: "Mobile Carrier A".into(),
            country: "FI".into(),
            bgp_prefix: "203.0.112.0/20".into(),
            strategy: "single_hole".into(),
            ok: 0,
            fail: 4,
            freezes: 0,
        },
        // Carrier B: dense /24 (>= 6 samples) also winning with `inorder_record_step` and failing on `single_hole`
        frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: "192.0.2.0/24".into(),
            asn: 64502,
            as_org: "Fiber Carrier B".into(),
            country: "NL".into(),
            bgp_prefix: "192.0.0.0/21".into(),
            strategy: "inorder_record_step".into(),
            ok: 8,
            fail: 0,
            freezes: 0,
        },
        frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: "192.0.2.0/24".into(),
            asn: 64502,
            as_org: "Fiber Carrier B".into(),
            country: "NL".into(),
            bgp_prefix: "192.0.0.0/21".into(),
            strategy: "single_hole".into(),
            ok: 0,
            fail: 4,
            freezes: 0,
        },
    ];
    let warm_pb =
        frontier_analytics::backend::build_playbook_from_stats(&warm_inputs, 6, 42, ts_now);
    assert_eq!(
        warm_pb.global_preferred_strategy.as_deref(),
        Some("inorder_record_step")
    );
    // `single_hole` (bit 0) failed across >=2 carriers -> pruned from global_allowed_mask!
    assert_eq!(warm_pb.global_allowed_mask & 1, 0);
    assert!(warm_pb.rules.iter().any(|r| {
        r.cidr == "203.0.112.0/20"
            && r.rule_scope == "bgp_umbrella"
            && r.preferred_strategy.as_deref() == Some("inorder_record_step")
    }));
    assert!(warm_pb.rules.iter().any(|r| {
        r.cidr == "192.0.2.0/24"
            && r.rule_scope == "subnet_24"
            && r.preferred_strategy.as_deref() == Some("inorder_record_step")
    }));

    // Verify Level-3 `global_preferred_strategy` evaluates all 32 `ALL_PROFILES` hybrids,
    // resists cold-start echo-chamber micro-ASNs on `disorder_reverse`, and enforces `ANTI_FREEZE_MASK`
    // when >= 2 carriers observe post-handshake `byte_budget_freeze`
    let mut echo_inputs = Vec::new();
    for i in 0..10u32 {
        echo_inputs.push(frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: format!("198.18.{i}.0/24"),
            asn: 65100 + i,
            as_org: format!("Micro Transit {i}"),
            country: "DE".into(),
            bgp_prefix: format!("198.18.{i}.0/24"),
            strategy: "disorder_reverse".into(),
            ok: 2,
            fail: 0,
            freezes: 0,
        });
    }
    for (idx, (asn, cidr, bgp)) in [
        (64511u32, "198.51.100.0/24", "198.51.0.0/16"),
        (64512u32, "203.0.113.0/24", "203.0.112.0/20"),
        (64513u32, "192.0.2.0/24", "192.0.0.0/21"),
    ]
    .into_iter()
    .enumerate()
    {
        echo_inputs.push(frontier_analytics::backend::PlaybookStatInput {
            hour_ms: ts_now,
            subnet: cidr.into(),
            asn,
            as_org: format!("Established Carrier {idx}"),
            country: "RU".into(),
            bgp_prefix: bgp.into(),
            strategy: "gen_cg_rg_fp_psd".into(),
            ok: 45,
            fail: 0,
            freezes: if idx < 2 { 2 } else { 0 },
        });
    }
    let anti_echo_pb =
        frontier_analytics::backend::build_playbook_from_stats(&echo_inputs, 10, 99, ts_now);
    assert_eq!(
        anti_echo_pb.global_allowed_mask & 0x0007,
        0,
        "cross-carrier freezes must prune non-shaping arms 0..2 from global_allowed_mask"
    );
    assert_eq!(
        anti_echo_pb.global_preferred_strategy.as_deref(),
        Some("gen_cg_rg_fp_psd"),
        "proven 4-phase PSD hybrid across established carriers must beat micro-ASN cold-start echo"
    );

    // Verify H14..H18 retrospective pattern cards in `synthesize_slice_patterns`
    let h14_18_patterns = frontier_analytics::backend::synthesize_slice_patterns(
        &frontier_analytics::models::QuerySummary::default(),
        &[],
        &[],
        &[],
        &[],
        &[
            frontier_analytics::models::KindCountRow {
                kind: "decoy_ttl_overreach".into(),
                count: 3,
            },
            frontier_analytics::models::KindCountRow {
                kind: "rwnd_zero_clamp".into(),
                count: 2,
            },
            frontier_analytics::models::KindCountRow {
                kind: "ack_ahead_of_snd_nxt".into(),
                count: 4,
            },
            frontier_analytics::models::KindCountRow {
                kind: "correlated_followup_probe".into(),
                count: 5,
            },
            frontier_analytics::models::KindCountRow {
                kind: "incomplete_ch_drip".into(),
                count: 2,
            },
        ],
        frontier_analytics::models::GroupByDim::Subnet,
    );
    assert!(
        h14_18_patterns
            .iter()
            .any(|p| p.code == "DECOY_TTL_OVERREACH_H14")
    );
    assert!(
        h14_18_patterns
            .iter()
            .any(|p| p.code == "MIDDLEBOX_RWND_CLAMP_H15")
    );
    assert!(
        h14_18_patterns
            .iter()
            .any(|p| p.code == "SILENT_MITM_REDIRECT_H16")
    );
    assert!(
        h14_18_patterns
            .iter()
            .any(|p| p.code == "COORDINATED_DRIP_PROBES_H17_H18")
    );

    // Verify Carrier Gi-LAN SYN-Proxy splice filtering, TTL delta labels, parallel burst dedup, and Playbook TTL cutoff
    assert!(
        frontier_analytics::models::is_carrier_syn_proxy_splice(246, 52)
            && frontier_analytics::models::is_carrier_syn_proxy_splice(246, 118)
            && !frontier_analytics::models::is_carrier_syn_proxy_splice(246, 0)
            && !frontier_analytics::models::is_carrier_syn_proxy_splice(246, 200)
            && !frontier_analytics::models::is_carrier_syn_proxy_splice(246, 61)
            && !frontier_analytics::models::is_carrier_syn_proxy_splice(54, 62)
            && !frontier_analytics::models::is_effective_failure_row("handshake_ok", 246, 52)
            && !frontier_analytics::models::is_effective_failure_row("spoofed_fin", 246, 52)
            && frontier_analytics::models::is_effective_failure_row("spoofed_fin", 54, 62)
            && frontier_analytics::models::is_effective_failure_row("post_ch_blackhole", 246, 52)
    );
    assert!(
        frontier_analytics::models::classify_ttl_delta(194).contains("SYN-Proxy")
            && frontier_analytics::models::classify_ttl_delta(132).contains("SYN-Proxy")
    );

    let burst_mem = MemoryBackend::default();
    let burst_ts = (now_unix_ms() / 50) * 50;
    burst_mem
        .insert_forensics(vec![
            ForensicChRow {
                ts_ms: burst_ts,
                id: 1,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                client_ip: "198.51.100.77".into(),
                subnet: "198.51.100.0/24".into(),
                strategy: "multi_slice".into(),
                syn_ttl: 54,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: burst_ts + 2,
                id: 2,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                client_ip: "198.51.100.77".into(),
                subnet: "198.51.100.0/24".into(),
                strategy: "multi_slice".into(),
                syn_ttl: 54,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: burst_ts + 100,
                id: 3,
                kind: "spoofed_fin".into(),
                is_anomaly: 1,
                client_ip: "203.0.113.55".into(),
                subnet: "203.0.113.0/24".into(),
                strategy: "multi_slice".into(),
                syn_ttl: 246,
                anomaly_ttl: 52,
                delta_ttl: 194,
                ..Default::default()
            },
        ])
        .await
        .unwrap();
    let burst_inputs = burst_mem.fetch_playbook_inputs(24).await.unwrap();
    let fixed_in = burst_inputs
        .iter()
        .find(|i| i.subnet == "198.51.100.0/24")
        .unwrap();
    assert_eq!(fixed_in.fail, 1, "same-50ms parallel burst must count as 1");
    let lte_in = burst_inputs
        .iter()
        .find(|i| i.subnet == "203.0.113.0/24")
        .unwrap();
    assert_eq!(
        lte_in.fail, 0,
        "Gi-LAN SYN-Proxy splice spoofed_fin must not count as failure"
    );

    let ttl_test_now = 1_800_000_000_000u64;
    let twenty_h_ago = ((ttl_test_now - 20 * 3_600_000) / 3_600_000) * 3_600_000;
    let fifty_h_ago = ((ttl_test_now - 50 * 3_600_000) / 3_600_000) * 3_600_000;
    let age_pb = frontier_analytics::backend::build_playbook_from_stats(
        &[
            frontier_analytics::backend::PlaybookStatInput {
                hour_ms: twenty_h_ago,
                subnet: "198.51.100.0/24".into(),
                asn: 64501,
                as_org: "Active 20h Ago".into(),
                country: "FI".into(),
                bgp_prefix: String::new(),
                strategy: "multi_slice".into(),
                ok: 10,
                fail: 0,
                freezes: 0,
            },
            frontier_analytics::backend::PlaybookStatInput {
                hour_ms: fifty_h_ago,
                subnet: "203.0.113.0/24".into(),
                asn: 64502,
                as_org: "Stale 50h Ago".into(),
                country: "FI".into(),
                bgp_prefix: String::new(),
                strategy: "multi_slice".into(),
                ok: 10,
                fail: 0,
                freezes: 0,
            },
        ],
        5,
        1,
        ttl_test_now,
    );
    assert_eq!(
        age_pb.rules.len(),
        1,
        "50h-old stale subnet inside 72h lookback must not be resurrected once >= 48h old"
    );
    assert_eq!(age_pb.rules[0].cidr, "198.51.100.0/24");
    let rem_ms = age_pb.rules[0].expires_unix_ms - ttl_test_now;
    assert!(
        (28 * 3_600_000..=30 * 3_600_000).contains(&rem_ms),
        "20h-old rule TTL must reflect remaining ~29h instead of resetting to 48h, got {rem_ms}"
    );

    sd.store(true, Ordering::Relaxed);
    srv_h.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_v1_2_viterbi_ensembles_ml_train_push_and_pre_3whs_bot_filter() {
    let dir = make_temp_dir("v1_2_ml_viterbi");
    let mem = Arc::new(MemoryBackend::new());
    let now = now_unix_ms();

    // Seed:
    // 1. Real subscriber subnet `198.51.100.0/24` (`AS64512`) experiencing `byte_budget_freeze` on `single_hole`
    //    and succeeding on `record_guillotine` & `hybrid_cpe_shield`.
    // 2. Cloud-bot unverified `/24` (`192.0.2.0/24`, `AS64599`) with ONLY pre-3WHS `synack_blackhole` & `spoofed_rst`
    //    (`syn_rtt_ms == 0`, `sni == ""`, `shaped_bytes == 0`, `0` verified TLS handshakes).
    let mut rows = Vec::new();
    for i in 0..4u64 {
        rows.push(ForensicChRow {
            ts_ms: now - 600_000 + i * 2_000,
            id: 100 + i,
            kind: "byte_budget_freeze".into(),
            is_anomaly: 1,
            client_ip: "198.51.100.15".into(),
            subnet: "198.51.100.0/24".into(),
            asn: 64512,
            as_org: "Nordic Fiber".into(),
            country: "FI".into(),
            os: "iOS/macOS".into(),
            sni: "app.example.com".into(),
            strategy: "single_hole".into(),
            syn_ttl: 54,
            syn_rtt_ms: 22,
            shaped_bytes: 18_432,
            ..Default::default()
        });
    }
    for i in 0..8u64 {
        rows.push(ForensicChRow {
            ts_ms: now - 580_000 + i * 2_000,
            id: 200 + i,
            kind: "handshake_ok".into(),
            client_ip: "198.51.100.14".into(),
            subnet: "198.51.100.0/24".into(),
            asn: 64512,
            as_org: "Nordic Fiber".into(),
            country: "FI".into(),
            os: "iOS/macOS".into(),
            sni: "app.example.com".into(),
            strategy: if i == 0 {
                "record_guillotine".into()
            } else {
                "hybrid_cpe_shield".into()
            },
            syn_ttl: 54,
            syn_rtt_ms: 21,
            shaped_bytes: 65_536,
            knobs_digest: 0x1234_5678,
            ..Default::default()
        });
    }
    for i in 0..6u64 {
        rows.push(ForensicChRow {
            ts_ms: now - 100_000 + i * 1_000,
            id: 300 + i,
            kind: if i % 2 == 0 {
                "synack_blackhole".into()
            } else {
                "spoofed_rst".into()
            },
            is_anomaly: 1,
            client_ip: "192.0.2.88".into(),
            subnet: "192.0.2.0/24".into(),
            asn: 64599,
            as_org: "Scanner Cloud".into(),
            country: "NL".into(),
            strategy: "record_guillotine".into(),
            syn_ttl: 50,
            anomaly_ttl: 58,
            syn_rtt_ms: 0,
            sni: String::new(),
            shaped_bytes: 0,
            ..Default::default()
        });
    }
    mem.insert_forensics(rows).await.unwrap();

    // Verify `exclude_scanners = true` eliminates the 6 pre-3WHS cloud-bot events on `192.0.2.0/24`!
    let q_clean = mem
        .execute_query(QueryRequest {
            from_ms: Some(0),
            to_ms: Some(now + 60_000),
            exclude_scanners: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(q_clean.summary.total_events, 12);
    assert!(
        q_clean
            .viterbi_regimes
            .iter()
            .any(|r| r.asn == 64512 && r.current_regime == "post_hs_etc_shaper")
    );

    // Mock `frontier` server echoing `PUT /api/v1/neural-model`
    let mock_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_listener.set_nonblocking(true).unwrap();
    let frontier_addr = mock_listener.local_addr().unwrap();
    let ml_pushes = Arc::new(AtomicUsize::new(0));
    let ml_pushes_cl = Arc::clone(&ml_pushes);
    let stop_mock = Arc::new(AtomicBool::new(false));
    let stop_mock_cl = Arc::clone(&stop_mock);
    let mock_h = thread::spawn(move || {
        while !stop_mock_cl.load(Ordering::Relaxed) {
            match mock_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = st.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match st.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                req_buf.extend_from_slice(&tmp[..n]);
                                if let Some(sep) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                {
                                    let head = String::from_utf8_lossy(&req_buf[..sep]);
                                    let clen = head
                                        .lines()
                                        .find_map(|l| {
                                            let (k, v) = l.split_once(':')?;
                                            k.trim()
                                                .eq_ignore_ascii_case("content-length")
                                                .then(|| v.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                        .unwrap_or(0);
                                    if req_buf.len() >= sep + 4 + clen {
                                        let body = &req_buf[sep + 4..sep + 4 + clen];
                                        if head.contains("/api/v1/neural-model") {
                                            ml_pushes_cl.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            body.len()
                                        );
                                        let _ = st.write_all(resp.as_bytes());
                                        let _ = st.write_all(body);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let backend: Arc<dyn AnalyticsBackend> = mem;
    let engine = AnalyticsEngine::new(
        backend,
        Arc::new(MmdbEnricher::new(None, None)),
        dir.clone(),
        1,
        1,
        Some(format!("http://{frontier_addr}")),
        Some("ml-tok".into()),
    );

    let pb = engine.recommend_playbook(Some(4)).await.unwrap();
    assert_eq!(
        pb.rules.len(),
        1,
        "cloud-bot /24 must be excluded from Playbook synthesis!"
    );
    let rule = &pb.rules[0];
    assert_eq!(rule.cidr, "198.51.100.0/24");
    assert_eq!(rule.viterbi_regime.as_deref(), Some("post_hs_etc_shaper"));
    assert!(rule.ensemble.len() >= 2);
    assert_eq!(
        rule.ensemble
            .iter()
            .map(|s| s.weight_pct as u32)
            .sum::<u32>(),
        100
    );
    assert_eq!(rule.canary_pct, 4);
    assert_eq!(rule.knobs_hint.unwrap().shaping_budget_kib, 128);
    assert_eq!(rule.knobs_hint.unwrap().decoy_ttl_margin, 3);
    assert_eq!(rule.preferred_strategy.as_deref(), Some("gen_cg_rg_fp_psd"));
    assert_eq!(rule.quic_profile.as_deref(), Some("multi_decoy"));
    assert!(frontier_analytics::models::is_failure_kind(
        "transit_tls_alert_tamper"
    ));
    assert!(frontier_analytics::models::is_scanner_kind(
        "undersized_quic_initial"
    ));

    let sd = Arc::new(AtomicBool::new(false));
    let (srv_addr, srv_h) = spawn_analytics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        None,
        Arc::clone(&sd),
    )
    .await
    .unwrap();

    // Verify 24-profile `strategy_matrix`, `tls_sni_win_rate_pct`, & `GroupedRow.best_strategy == "gen_cg_rg_fp_psd"`
    let (st_q, _, body_q) = raw_http(
        srv_addr,
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{\"exclude_scanners\":true}",
    );
    assert_eq!(st_q, 200);
    let q_val: serde_json::Value = serde_json::from_slice(&body_q).unwrap();
    assert_eq!(q_val["strategy_matrix"].as_array().unwrap().len(), 32);
    assert!(q_val["summary"]["tls_sni_win_rate_pct"].as_f64().is_some());
    assert!(q_val["cross_asn_correlations"].is_array());
    assert_eq!(
        q_val["grouped_rows"][0]["best_strategy"].as_str(),
        Some("gen_cg_rg_fp_psd")
    );

    let (st_corr, _, body_corr) = raw_http(
        srv_addr,
        "GET /api/v1/correlations?lookback_hours=24 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_corr, 200);
    let corr_val: serde_json::Value = serde_json::from_slice(&body_corr).unwrap();
    assert_eq!(corr_val["lookback_hours"].as_u64(), Some(24));
    assert!(corr_val["waves"].is_array());

    let (st_adv, _, body_adv) = raw_http(
        srv_addr,
        "GET /api/v1/ml/adversarial?lookback_hours=24 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_adv, 200);
    let adv_val: serde_json::Value = serde_json::from_slice(&body_adv).unwrap();
    assert!(adv_val["overall_evasion_score_pct"].as_u64().unwrap() >= 70);
    assert_eq!(adv_val["profiles"].as_array().unwrap().len(), 32);

    let (st_ml, _, body_ml) = raw_http(
        srv_addr,
        "GET /api/v1/ml/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_ml, 200);
    let ml_val: serde_json::Value = serde_json::from_slice(&body_ml).unwrap();
    assert!(ml_val["etc_mimicry_score_pct"].as_u64().unwrap() >= 80);

    let (st_push, _, body_push) = raw_http(
        srv_addr,
        "POST /api/v1/ml/train-push HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(st_push, 200);
    assert_eq!(ml_pushes.load(Ordering::Relaxed), 1);
    let push_val: serde_json::Value = serde_json::from_slice(&body_push).unwrap();
    assert_eq!(push_val["model_version"].as_u64(), Some(2));
    assert_eq!(push_val["trained_samples"].as_u64(), Some(12));

    // Verify HTTP 413 Payload Too Large when Content-Length > 512 KiB (Fix #10b)
    let (st_413, _, _) = raw_http(
        srv_addr,
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 600000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_413, 413);

    // Verify concurrent `ensure_ready()` startup race protection (Fix #13)
    let fresh_dir = make_temp_dir("init_race");
    let fresh_mem = Arc::new(MemoryBackend::new());
    let fresh_eng = AnalyticsEngine::new(
        fresh_mem,
        Arc::new(MmdbEnricher::new(None, None)),
        fresh_dir.clone(),
        24,
        72,
        None,
        None,
    );
    let (r1, r2, r3, r4) = tokio::join!(
        fresh_eng.ensure_ready(),
        fresh_eng.ensure_ready(),
        fresh_eng.ensure_ready(),
        fresh_eng.ensure_ready(),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok() && r4.is_ok());
    let _ = fs::remove_dir_all(&fresh_dir);

    // Verify live-traffic refinements in `frontier-analytics`:
    // 1) `classify_ttl_delta(-63)` recognizes Windows 64 -> 128 H13 raw-SYN delta
    // 2) `is_effective_failure_event` & `SQL_IS_FAIL` exclude unused 0-byte speculative TCP preconnects
    //    (`post_ch_blackhole` with empty `sni` & `strategy`) and post-handshake `RstGuard` shield saves (`post_hs`),
    //    while keeping `post_hs` `spoofed_rst` visible to Viterbi `active_injector` regime & `anomaly_events`!
    assert!(
        frontier_analytics::models::classify_ttl_delta(-63).contains("H13"),
        "expected H13 Windows 64->128 classification for delta=-63"
    );
    let live_mem = MemoryBackend::new();
    let now_live = frontier_analytics::models::now_unix_ms();
    live_mem
        .insert_forensics(vec![
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_live - 30_000,
                id: 1,
                kind: "handshake_ok".into(),
                is_anomaly: 0,
                client_ip: "198.51.100.75".into(),
                subnet: "198.51.100.0/24".into(),
                asn: 64501,
                as_org: "Example Carrier".into(),
                country: "DE".into(),
                os: "Windows".into(),
                sni: "example.com".into(),
                strategy: "decoy_free_microslice".into(),
                syn_ttl: 121,
                syn_rtt_ms: 33,
                ..Default::default()
            },
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_live - 20_000,
                id: 2,
                kind: "spoofed_rst".into(),
                is_anomaly: 1,
                client_ip: "198.51.100.75".into(),
                subnet: "198.51.100.0/24".into(),
                asn: 64501,
                as_org: "Example Carrier".into(),
                country: "DE".into(),
                os: "Windows".into(),
                sni: "example.com".into(),
                strategy: "decoy_free_microslice".into(),
                syn_ttl: 121,
                anomaly_ttl: 53,
                delta_ttl: 68,
                flags: vec!["sack".into(), "ech".into(), "h2".into(), "post_hs".into()],
                ..Default::default()
            },
            frontier_analytics::models::ForensicChRow {
                ts_ms: now_live - 10_000,
                id: 3,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                client_ip: "203.0.113.253".into(),
                subnet: "203.0.113.0/24".into(),
                asn: 64502,
                as_org: "Example Mobile".into(),
                country: "FI".into(),
                os: "iOS / macOS".into(),
                sni: String::new(),
                strategy: String::new(),
                syn_ttl: 55,
                syn_rtt_ms: 229,
                synack_win: 29,
                ..Default::default()
            },
        ])
        .await
        .unwrap();
    let live_qr = live_mem
        .execute_query(QueryRequest {
            exclude_scanners: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(live_qr.summary.ok_events, 1);
    assert_eq!(
        live_qr.summary.fail_events, 0,
        "post_hs RstGuard saves and 0-byte preconnect expirations must not inflate fail_events!"
    );
    assert_eq!(
        live_qr.summary.anomaly_events, 2,
        "post_hs RstGuard saves remain visible in anomaly passports!"
    );
    assert_eq!(live_qr.summary.win_rate_pct, 100.0);

    sd.store(true, Ordering::Relaxed);
    stop_mock.store(true, Ordering::Relaxed);
    srv_h.await.unwrap();
    mock_h.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ch_backend_trait_error_paths_ml_feature_branches_and_upstream_http_errors() {
    use frontier_analytics::ch_backend::ClickHouseBackend;
    use frontier_analytics::ml::{
        QuantizedModelBundle, audit_etc_mimicry, train_quantized_neural_model,
    };
    use frontier_analytics::models::{CarrierRegimeReport, ForensicChRow, PlaybookConfig};

    // 1. ClickHouseBackend trait method paths when TCP `:9` refuses connection
    let ch = ClickHouseBackend::new("127.0.0.1:9", "frontier", "default", "");
    assert_eq!(ch.backend_kind(), "clickhouse_native_tcp");
    assert!(ch.query_facets().await.is_err());
    assert!(
        ch.execute_query(QueryRequest {
            from_ms: Some(1_700_000_000_000),
            to_ms: Some(1_700_000_000_000 + 14 * 86_400_000),
            exclude_scanners: true,
            ..Default::default()
        })
        .await
        .is_err()
    );
    assert!(
        ch.execute_query(QueryRequest {
            subnet_or_ip: Some("198.51.100.1".into()),
            ..Default::default()
        })
        .await
        .is_err()
    );
    assert!(ch.fetch_recent_events(24, 100).await.is_err());
    assert!(ch.fetch_playbook_inputs(72).await.is_err());
    assert!(ch.fetch_viterbi_regimes(24).await.is_err());
    assert!(ch.fetch_viterbi_regimes(240).await.is_err());
    assert!(
        ch.compute_playbook(PlaybookConfig::default(), 10)
            .await
            .is_err()
    );

    // 2. ML bundle defaults, empty ETC mimicry, and full feature-extraction branches (`syn_ttl` 0/64/128/240, flags, regimes 0..5)
    let def_bundle = QuantizedModelBundle::default();
    assert_eq!(def_bundle.etc_mimicry_score_pct, 94);
    let min_json = format!(
        r#"{{"version":2,"generated_unix_ms":1,"trained_samples":1,"w_lin":{:?},"w_hid":{:?},"b_hid":{:?},"w_out":{:?},"b_out":{:?}}}"#,
        def_bundle.w_lin, def_bundle.w_hid, def_bundle.b_hid, def_bundle.w_out, def_bundle.b_out
    );
    let parsed_min: QuantizedModelBundle = serde_json::from_str(&min_json).unwrap();
    assert_eq!(parsed_min.etc_mimicry_score_pct, 94);
    assert_eq!(parsed_min.temperature_q6, 24);
    assert_eq!(parsed_min.source, "physics_prior");

    let (empty_etc, empty_hhi, _, _) = audit_etc_mimicry(&[]);
    assert_eq!(empty_etc, 94);
    assert_eq!(empty_hhi, 0);

    let now = now_unix_ms();
    let mut ml_events = Vec::new();
    let regimes: Vec<CarrierRegimeReport> = [
        (64510u32, "transparent"),
        (64511, "stateless_sni"),
        (64512, "stateful_reassembly"),
        (64513, "byte_budget_freeze"),
        (64514, "split_tcp_pep"),
        (64515, "active_injector"),
    ]
    .into_iter()
    .map(|(asn, reg)| CarrierRegimeReport {
        asn,
        as_org: format!("Carrier {asn}"),
        country: "DE".into(),
        bgp_prefix: String::new(),
        carrier_key: format!("AS{asn}"),
        current_regime: reg.into(),
        confidence_pct: 90,
        last_change_point_ms: 0,
        transitions_count: 0,
        sample_count: 10,
        recommended_ensemble: Vec::new(),
    })
    .collect();

    for idx in 0..24usize {
        let asn = 64510 + (idx % 6) as u32;
        let ttl = match idx % 4 {
            0 => 0u8,
            1 => 58,
            2 => 118,
            _ => 244,
        };
        let os = match idx % 4 {
            0 => "macOS",
            1 => "Windows",
            2 => "Android",
            _ => "FreeBSD",
        };
        let flags = if idx % 3 == 0 {
            vec![
                "no_tsopt".into(),
                "no_sack".into(),
                "h1".into(),
                "pep".into(),
                "boost128k".into(),
                "no_decoy".into(),
                "ech".into(),
            ]
        } else if idx % 3 == 1 {
            Vec::new()
        } else {
            vec!["tsopt".into(), "sack".into(), "h2".into()]
        };
        ml_events.push(ForensicChRow {
            ts_ms: now - (idx as u64) * 1000,
            id: idx as u64 + 1,
            kind: if idx % 5 == 0 {
                "post_ch_blackhole".into()
            } else {
                "handshake_ok".into()
            },
            client_ip: "198.51.100.10".into(),
            subnet: "198.51.100.0/24".into(),
            asn,
            os: os.into(),
            strategy: frontier_analytics::models::ALL_PROFILES
                [idx % frontier_analytics::models::NUM_PROFILES]
                .into(),
            syn_ttl: ttl,
            syn_rtt_ms: 25,
            retransmits: (idx % 3) as u8,
            shaped_bytes: 40_000,
            flags,
            ..Default::default()
        });
    }
    let (trained, rep) = train_quantized_neural_model(&ml_events, &regimes, 9, now);
    assert!(trained.version >= 10 && trained.trained_samples >= 16 && rep.model_version >= 10);

    // 3. Upstream HTTP rejection (HTTP 500) on Playbook & NeuralModel push in `AnalyticsEngine`
    let reject_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reject_addr = reject_listener.local_addr().unwrap();
    reject_listener.set_nonblocking(true).unwrap();
    let rej_stop = Arc::new(AtomicBool::new(false));
    let rej_stop_bg = Arc::clone(&rej_stop);
    let rej_h = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !rej_stop_bg.load(Ordering::Relaxed) {
            match reject_listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut b = [0u8; 4096];
                    let _ = st.read(&mut b);
                    let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom";
                    let _ = st.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let tmp_dir =
        std::env::temp_dir().join(format!("frontier-an-rej-{}-{}", std::process::id(), now));
    fs::create_dir_all(&tmp_dir).unwrap();
    let mem = Arc::new(MemoryBackend::default());
    mem.insert_forensics(ml_events).await.unwrap();
    let eng = AnalyticsEngine::new(
        mem,
        Arc::new(MmdbEnricher::new(None, None)),
        tmp_dir.clone(),
        24,
        72,
        Some(format!("http://{reject_addr}")),
        Some("tok".into()),
    );
    assert!(eng.push_playbook_to_frontier(None, true).await.is_err());
    assert!(eng.train_and_push_neural_model().await.is_err());

    rej_stop.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(reject_addr);
    rej_h.join().unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);

    // 4. v1.2.1 Anti-Monoculture Hybrid Ring Rotation, Viterbi Specialist Override & ML Bias Regularization:
    {
        use frontier_analytics::backend::{
            PlaybookStatInput, build_playbook_from_stats, enrich_playbook_with_viterbi_regimes,
        };
        use frontier_analytics::models::EnsembleSlot;
        use std::collections::HashSet;

        let mut stat_rows = Vec::new();
        for idx in 0..10u32 {
            let sub = format!("198.51.{}.0/24", 10 + idx);
            let bgp = format!("198.51.{}.0/20", (10 + idx) & !0x0F);
            stat_rows.push(PlaybookStatInput {
                hour_ms: now,
                subnet: sub.clone(),
                asn: 64600 + idx,
                as_org: format!("Carrier {idx}"),
                country: "RU".into(),
                bgp_prefix: bgp.clone(),
                strategy: "jitter_frame_morph".into(),
                ok: 20,
                fail: 0,
                ..Default::default()
            });
            stat_rows.push(PlaybookStatInput {
                hour_ms: now,
                subnet: sub,
                asn: 64600 + idx,
                as_org: format!("Carrier {idx}"),
                country: "RU".into(),
                bgp_prefix: bgp,
                strategy: "paced_checkerboard".into(),
                ok: 12,
                fail: 0,
                ..Default::default()
            });
        }
        // Mature scope with 1 existing generic hybrid (`>= 30` samples) -> must pair a 2nd distinct hybrid
        stat_rows.push(PlaybookStatInput {
            hour_ms: now,
            subnet: "203.0.113.0/24".into(),
            asn: 12389,
            as_org: "Rostelecom".into(),
            country: "RU".into(),
            bgp_prefix: "203.0.113.0/20".into(),
            strategy: "jitter_frame_morph".into(),
            ok: 25,
            fail: 0,
            ..Default::default()
        });
        stat_rows.push(PlaybookStatInput {
            hour_ms: now,
            subnet: "203.0.113.0/24".into(),
            asn: 12389,
            as_org: "Rostelecom".into(),
            country: "RU".into(),
            bgp_prefix: "203.0.113.0/20".into(),
            strategy: "hybrid_cpe_shield".into(),
            ok: 12,
            fail: 0,
            ..Default::default()
        });

        let mut pb = build_playbook_from_stats(&stat_rows, 5, 1, now);
        let mut seen_hybrids = HashSet::new();
        for rule in &pb.rules {
            if rule.cidr == "203.0.113.0/24" {
                let h_cnt = rule
                    .ensemble
                    .iter()
                    .filter(|s| frontier_analytics::models::is_hybrid_profile_name(&s.profile))
                    .count();
                assert!(
                    h_cnt >= 2,
                    "mature single-hybrid scope must pair a 2nd distinct hybrid; got {:?}",
                    rule.ensemble
                );
            }
            for slot in &rule.ensemble {
                if frontier_analytics::models::is_hybrid_profile_name(&slot.profile) {
                    seen_hybrids.insert(slot.profile.clone());
                }
            }
        }
        assert!(
            seen_hybrids.len() >= 3,
            "transparent FNV-1a companion ring must distribute >=3 distinct hybrids across independent ASNs; got {:?}",
            seen_hybrids
        );

        // Decoded `active_injector` Viterbi regime must inject its specialist `gen_wc_cg_fp_jm`
        // even when a generic Canary hybrid (`gen_cg_rg_fp_psd`) already occupies slot 3!
        let v_reg = vec![CarrierRegimeReport {
            asn: 12389,
            as_org: "Rostelecom".into(),
            country: "RU".into(),
            bgp_prefix: "203.0.113.0/20".into(),
            carrier_key: "AS12389:203.0.113.0/20".into(),
            current_regime: "active_injector".into(),
            confidence_pct: 91,
            last_change_point_ms: now,
            transitions_count: 1,
            sample_count: 40,
            recommended_ensemble: vec![EnsembleSlot {
                profile: "gen_wc_cg_fp_jm".into(),
                weight_pct: 100,
            }],
        }];
        enrich_playbook_with_viterbi_regimes(&mut pb, &v_reg);
        let rt_rule = pb
            .rules
            .iter()
            .find(|r| r.cidr == "203.0.113.0/24")
            .unwrap();
        assert!(
            rt_rule
                .ensemble
                .iter()
                .any(|e| e.profile == "gen_wc_cg_fp_jm"),
            "Viterbi specialist gen_wc_cg_fp_jm must be injected into AS12389:203.0.113.0/20 ensemble; got {:?}",
            rt_rule.ensemble
        );

        // Skewed training log (`90%` hybrid_cpe_shield / gen_cg_rg_fp_psd) must stay bounded via anti-monoculture regularization
        // while lifting unfailed under-sampled generative hybrids
        let mut skew_events = Vec::new();
        for k in 0..80u64 {
            skew_events.push(ForensicChRow {
                ts_ms: now - k * 500,
                id: 5000 + k,
                kind: "handshake_ok".into(),
                client_ip: "198.51.100.55".into(),
                subnet: "198.51.100.0/24".into(),
                asn: 12389,
                os: "Android".into(),
                strategy: if k < 72 {
                    "hybrid_cpe_shield".into()
                } else {
                    "jitter_frame_morph".into()
                },
                syn_ttl: 54,
                syn_rtt_ms: 28,
                shaped_bytes: 48_000,
                flags: vec!["tsopt".into(), "sack".into(), "h2".into()],
                ..Default::default()
            });
        }
        let (reg_model, _) = train_quantized_neural_model(&skew_events, &v_reg, 10, now);
        assert!(
            reg_model.b_out[21] >= def_bundle.b_out[21],
            "under-sampled unfailed generative hybrid must receive exploration lift"
        );
        assert!(
            (reg_model.b_out[16] as i32 - reg_model.b_out[21] as i32) <= 28,
            "anti-monoculture bias pullback must prevent runaway b_out gap ({} vs {})",
            reg_model.b_out[16],
            reg_model.b_out[21]
        );

        // Evolved custom `gen_rg_rg_fp_psd` (outside the 4 static seed names) must be preserved verbatim
        // in both `build_playbook_from_stats` (`PlaybookRule.preferred_strategy`) and `GroupedRow.best_strategy`,
        // and `enrich_playbook_with_viterbi_regimes_and_slots` must enforce an exact `76% / 24%` (`sum = 100%`) split!
        let custom_pb = frontier_analytics::backend::build_playbook_from_stats(
            &[
                frontier_analytics::backend::PlaybookStatInput {
                    hour_ms: now,
                    subnet: "198.51.199.0/24".into(),
                    asn: 12389,
                    as_org: "Rostelecom".into(),
                    country: "RU".into(),
                    bgp_prefix: "198.51.128.0/17".into(),
                    strategy: "gen_rg_rg_fp_psd".into(),
                    ok: 45,
                    fail: 0,
                    freezes: 0,
                },
                frontier_analytics::backend::PlaybookStatInput {
                    hour_ms: now,
                    subnet: "198.51.199.0/24".into(),
                    asn: 12389,
                    as_org: "Rostelecom".into(),
                    country: "RU".into(),
                    bgp_prefix: "198.51.128.0/17".into(),
                    strategy: "multi_slice".into(),
                    ok: 12,
                    fail: 0,
                    freezes: 0,
                },
            ],
            10,
            1,
            now,
        );
        let c_rule = custom_pb
            .rules
            .iter()
            .find(|r| r.cidr == "198.51.199.0/24")
            .unwrap();
        assert_eq!(
            c_rule.preferred_strategy.as_deref(),
            Some("gen_rg_rg_fp_psd"),
            "Custom evolved `gen_rg_rg_fp_psd` must be preserved verbatim in PlaybookRule"
        );
        let mut vit_pb = custom_pb.clone();
        frontier_analytics::backend::enrich_playbook_with_viterbi_regimes_and_slots(
            &mut vit_pb,
            &[frontier_analytics::models::CarrierRegimeReport {
                asn: 12389,
                as_org: "Rostelecom".into(),
                country: "RU".into(),
                bgp_prefix: "198.51.128.0/17".into(),
                carrier_key: "AS12389:198.51.128.0/17".into(),
                current_regime: "active_injector".into(),
                confidence_pct: 95,
                last_change_point_ms: 0,
                transitions_count: 1,
                sample_count: 60,
                recommended_ensemble: vec![frontier_analytics::models::EnsembleSlot {
                    profile: "gen_wc_cg_fp_jm".into(),
                    weight_pct: 45,
                }],
            }],
            &[
                "gen_rg_rg_fp_psd".to_string(),
                "gen_cg_ms_bt_psd".to_string(),
                "gen_ms_pc_fp_jm".to_string(),
                "gen_wc_ir_fp_ijm".to_string(),
            ],
        );
        let v_rule = vit_pb
            .rules
            .iter()
            .find(|r| r.cidr == "198.51.199.0/24")
            .unwrap();
        let v_sum: u16 = v_rule.ensemble.iter().map(|s| s.weight_pct as u16).sum();
        assert_eq!(v_sum, 100);
        assert!(
            v_rule
                .ensemble
                .iter()
                .any(|s| s.profile == "gen_ms_pc_fp_jm" && s.weight_pct == 24),
            "Viterbi enrichment must map seed onto live slot `gen_ms_pc_fp_jm` at 24%, got {:?}",
            v_rule.ensemble
        );
    }
}
