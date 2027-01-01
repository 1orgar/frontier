use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use frontier::api::{KernelTelemetry, LiveNftTelemetry};
use frontier::config::{AppConfig, ProxyProtoOut, RuntimeConfigPatch, StrategyMode};
use frontier::engine::{FrontierEngine, NfVerdict};
use frontier::heuristics::DpiAnomalyKind;
#[cfg(not(target_os = "linux"))]
use frontier::nfqueue::run_nfqueue_worker;
use frontier::packet::{
    TCP_ACK, TCP_PSH, TCP_RST, TCP_SYN, count_sack_blocks, craft_ipv4_tcp_packet,
    extract_tcp_wscale, parse_ipv4_tcp,
};
use frontier::polymorph::{
    ConcreteStrategy, FastRng, choose_clamped_ack_window, choose_synack_window,
    plan_client_hello_slicing, resolve_strategy,
};
use frontier::proxy_proto::encode_proxy_v1;
use frontier::tls::build_client_hello_fixture;

#[test]
fn test_engine_all_branches_probers_stalls_blackholes_and_safety_valve() {
    let mut cfg = AppConfig::default();
    cfg.heuristics.syn_burst_threshold = 3;
    cfg.heuristics.hole_stall_retransmits = 2;
    cfg.ban.auto_ban_enabled = false;
    cfg.proxy_protocol
        .trusted_cidrs
        .push("93.184.216.34/32".into());
    let engine = FrontierEngine::new(cfg);

    let target_ip = Ipv4Addr::new(172, 28, 0, 10);
    let client_ip = Ipv4Addr::new(93, 184, 216, 34);
    let mut scratch = vec![0u8; 4096];

    // 1. Malformed / non-IPv4 / unrelated IP packets -> Accept
    let mut short_pkt = [0u8; 12];
    assert_eq!(
        engine.process_packet(&mut short_pkt, &mut scratch, 1, |_, _| true),
        NfVerdict::Accept
    );
    let mut unrelated = craft_ipv4_tcp_packet(
        Ipv4Addr::new(1, 1, 1, 1),
        12345,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        1,
        1,
        TCP_ACK,
        1024,
        64,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut unrelated, &mut scratch, 2, |_, _| true),
        NfVerdict::Accept
    );

    // 2. Trigger SYN burst fanout heuristic (3 rapid SYNs from same /24)
    for p in 40001..=40003 {
        let mut syn = craft_ipv4_tcp_packet(
            client_ip,
            p,
            target_ip,
            443,
            100,
            0,
            TCP_SYN,
            64240,
            55,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut syn, &mut scratch, 10, |_, _| true),
            NfVerdict::Accept
        );
    }
    assert_eq!(engine.metrics.anomaly_syn_burst.load(Ordering::Relaxed), 1);

    // 3. Genuine client RST (TTL=54 vs SYN TTL=55 -> delta=1 < 5) -> Accept & remove flow
    let mut genuine_rst = craft_ipv4_tcp_packet(
        client_ip,
        40001,
        target_ip,
        443,
        101,
        0,
        TCP_RST,
        0,
        54,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut genuine_rst, &mut scratch, 12, |_, _| true),
        NfVerdict::Accept
    );

    // 4. Outbound FIN/RST & unknown empty ACK & unknown server payload
    let mut out_rst = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        40002,
        500,
        101,
        TCP_RST | TCP_ACK,
        0,
        64,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut out_rst, &mut scratch, 13, |_, _| true),
        NfVerdict::Accept
    );
    let mut unknown_ack = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        49999,
        500,
        101,
        TCP_ACK,
        1024,
        64,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut unknown_ack, &mut scratch, 14, |_, _| true),
        NfVerdict::Accept
    );
    let mut unknown_srv_data = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        49999,
        500,
        101,
        TCP_ACK | TCP_PSH,
        1024,
        64,
        &[],
        b"hello",
    );
    assert_eq!(
        engine.process_packet(&mut unknown_srv_data, &mut scratch, 15, |_, _| true),
        NfVerdict::AcceptWithMark { mark: 0x40000 }
    );

    // 5. Unknown inbound packet -> Accept
    let mut unknown_in = craft_ipv4_tcp_packet(
        client_ip,
        49998,
        target_ip,
        443,
        101,
        500,
        TCP_ACK,
        1024,
        55,
        &[],
        b"abc",
    );
    assert_eq!(
        engine.process_packet(&mut unknown_in, &mut scratch, 16, |_, _| true),
        NfVerdict::Accept
    );

    // 6. Active prober heuristics: non-TLS payload, TLS without SNI, and TLS with IP-literal SNI
    for (idx, payload) in [
        b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n".to_vec(),
        {
            // Minimal valid ClientHello without extensions (missing SNI)
            let mut rec = vec![0x16, 0x03, 0x01, 0x00, 45, 0x01, 0x00, 0x00, 41, 0x03, 0x03];
            rec.extend_from_slice(&[0x11; 32]); // Random
            rec.push(0); // SessionID=0
            rec.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher
            rec.extend_from_slice(&[0x01, 0x00]); // comp
            rec.extend_from_slice(&[0x00, 0x00]); // ext_len=0
            rec
        },
        build_client_hello_fixture("172.28.0.10", false, 300),
    ]
    .into_iter()
    .enumerate()
    {
        let cport = 41000 + idx as u16;
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            cport,
            900,
            1000,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa, &mut scratch, 20, |_, _| true);

        // Client empty handshake ACK first (`client_ack_seen = true`)
        let mut c_ack = craft_ipv4_tcp_packet(
            client_ip,
            cport,
            target_ip,
            443,
            1000,
            901,
            TCP_ACK,
            502,
            55,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut c_ack, &mut scratch, 21, |_, _| true),
            NfVerdict::Accept
        );

        let mut p = craft_ipv4_tcp_packet(
            client_ip,
            cport,
            target_ip,
            443,
            1000,
            901,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &[],
            &payload,
        );
        assert_eq!(
            engine.process_packet(&mut p, &mut scratch, 22, |_, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
        );
    }
    assert_eq!(
        engine.metrics.anomaly_active_probe.load(Ordering::Relaxed),
        3
    );

    // 7. Inbound PROXY v1 + failed raw_inject (`false`) + hole retransmit stall + early ServerHello release
    {
        let cport = 42001;
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            cport,
            3000,
            2000,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa, &mut scratch, 30, |_, _| true);

        // Non-zero seq_offset before desync -> Accept
        let mut ooo = craft_ipv4_tcp_packet(
            client_ip,
            cport,
            target_ip,
            443,
            2050,
            3001,
            TCP_ACK,
            502,
            55,
            &[],
            b"ooo",
        );
        assert_eq!(
            engine.process_packet(&mut ooo, &mut scratch, 31, |_, _| true),
            NfVerdict::Accept
        );

        let mut pp1_and_ch = Vec::new();
        encode_proxy_v1(
            "185.199.108.15:52000".parse().unwrap(),
            "172.28.0.10:443".parse().unwrap(),
            &mut pp1_and_ch,
        );
        pp1_and_ch.extend_from_slice(&build_client_hello_fixture("example.com", false, 600));

        let mut ch_pkt = craft_ipv4_tcp_packet(
            client_ip,
            cport,
            target_ip,
            443,
            2000,
            3001,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &[],
            &pp1_and_ch,
        );
        let v = engine.process_packet(&mut ch_pkt, &mut scratch, 32, |_, _| false);
        let NfVerdict::AcceptAltered { new_len } = v else {
            panic!("expected AcceptAltered");
        };
        let seg1_meta = parse_ipv4_tcp(&ch_pkt[..new_len]).unwrap();
        let hole_seq = 2000 + seg1_meta.payload_len as u32;
        assert!(engine.metrics.raw_inject_err.load(Ordering::Relaxed) >= 1);
        assert_eq!(engine.metrics.proxy_proto_v1.load(Ordering::Relaxed), 1);

        // Retransmit at exact `hole_seq` twice -> triggers HoleRetransmitStall!
        for t in [35u64, 36u64] {
            let mut retx = craft_ipv4_tcp_packet(
                client_ip,
                cport,
                target_ip,
                443,
                hole_seq,
                3001,
                TCP_ACK,
                502,
                55,
                &[],
                &[0xAA; 20],
            );
            assert_eq!(
                engine.process_packet(&mut retx, &mut scratch, t, |_, _| true),
                NfVerdict::Accept
            );
        }
        assert_eq!(engine.metrics.anomaly_hole_stall.load(Ordering::Relaxed), 1);

        // Server sends ServerHello payload early -> releases flow with ct_bypass_mark!
        let mut srv_hello = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            cport,
            3001,
            2100,
            TCP_ACK | TCP_PSH,
            4096,
            64,
            &[],
            b"\x16\x03\x03\x00\x05hello",
        );
        assert_eq!(
            engine.process_packet(&mut srv_hello, &mut scratch, 38, |_, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
        );
    }

    // 8. Short target ClientHello (<80B) safe fast-path fallback & `clamped_acks >= 28` safety valve
    {
        let mut sa_short = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            43001,
            500,
            700,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa_short, &mut scratch, 40, |_, _| true);
        // Craft minimal 72B ClientHello (< 80B slicing threshold) with SNI="example.com"
        let mut tiny_ch = vec![0x16, 0x03, 0x01, 0x00, 67, 0x01, 0x00, 0x00, 63, 0x03, 0x03];
        tiny_ch.extend_from_slice(&[0x22; 32]); // Random
        tiny_ch.push(0); // SessionID len = 0
        tiny_ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher
        tiny_ch.extend_from_slice(&[0x01, 0x00]); // comp
        // Extensions: server_name "example.com" (11B -> list=14, ext=16, total ext_block=20)
        tiny_ch.extend_from_slice(&[0x00, 20, 0x00, 0x00, 0x00, 16, 0x00, 14, 0x00, 0x00, 11]);
        tiny_ch.extend_from_slice(b"example.com");
        assert_eq!(tiny_ch.len(), 72);

        let mut tiny_pkt = craft_ipv4_tcp_packet(
            client_ip,
            43001,
            target_ip,
            443,
            700,
            501,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &[],
            &tiny_ch,
        );
        assert_eq!(
            engine.process_packet(&mut tiny_pkt, &mut scratch, 41, |_, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
        );

        // Safety valve: 29 empty DupACKs without advancing `ack` must release on #29
        let mut sa_valve = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            43002,
            500,
            900,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa_valve, &mut scratch, 42, |_, _| true);
        let mut released = false;
        for i in 0..30 {
            let mut dack = craft_ipv4_tcp_packet(
                target_ip,
                443,
                client_ip,
                43002,
                501,
                910,
                TCP_ACK,
                2048,
                64,
                &[],
                &[],
            );
            if engine.process_packet(&mut dack, &mut scratch, 43 + i, |_, _| true)
                == (NfVerdict::AcceptWithMark { mark: 0x0004_0000 })
            {
                released = true;
                break;
            }
        }
        assert!(
            released,
            "safety valve must release after 28 clamped empty ACKs"
        );
    }

    // 9. Sweep expired flows -> SynAckBlackhole & PostClientHelloBlackhole
    {
        // Flow A: SYN+ACK sent, no client ACK ever arrived -> SynAckBlackhole
        let mut sa_a = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            44001,
            100,
            200,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa_a, &mut scratch, 100, |_, _| true);

        // Flow B: ClientHello desynced, then silent blackhole -> PostClientHelloBlackhole
        let mut sa_b = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            44002,
            100,
            300,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa_b, &mut scratch, 100, |_, _| true);
        let ch_b = build_client_hello_fixture("example.com", false, 517);
        let mut pkt_b = craft_ipv4_tcp_packet(
            client_ip,
            44002,
            target_ip,
            443,
            300,
            101,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &[],
            &ch_b,
        );
        engine.process_packet(&mut pkt_b, &mut scratch, 105, |_, _| true);

        let evicted = engine.sweep_expired_flows(50_000);
        assert!(evicted >= 2);
        assert!(
            engine
                .metrics
                .anomaly_synack_blackhole
                .load(Ordering::Relaxed)
                >= 1
        );
        assert!(
            engine
                .metrics
                .anomaly_post_ch_blackhole
                .load(Ordering::Relaxed)
                >= 1
        );
    }
}

#[test]
fn test_config_formats_validation_errors_and_all_patch_fields() {
    let tmp = std::env::temp_dir().join(format!("frontier_cfg_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);

    // JSON & TOML load_from_path
    let default_cfg = AppConfig::default();
    let json_path = tmp.join("cfg.json");
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(&default_cfg).unwrap(),
    )
    .unwrap();
    let loaded_json = AppConfig::load_from_path(&json_path).unwrap();
    assert_eq!(loaded_json.nfqueue.queue_num, 200);

    let toml_path = tmp.join("cfg.toml");
    std::fs::write(&toml_path, toml::to_string(&default_cfg).unwrap()).unwrap();
    let loaded_toml = AppConfig::load_from_path(&toml_path).unwrap();
    assert_eq!(loaded_toml.nfqueue.table_name, "frontier");

    assert!(AppConfig::load_from_path(tmp.join("missing.yaml")).is_err());
    assert!(AppConfig::parse_str("not: [valid", Some("yaml")).is_err());
    assert!(AppConfig::parse_str("not = [valid", Some("toml")).is_err());
    assert!(AppConfig::parse_str("{bad", Some("json")).is_err());

    // Exercise every validation guard
    let mut c = AppConfig::default();
    c.targets.ips.clear();
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.nfqueue.fwmark = 0;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.nfqueue.table_name = "bad-table!".into();
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.synack_window = 1;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.hole_start = 250;
    c.desync.hole_end = 200;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.hole_len_min = 4;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.multi_slice_min = 2;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.max_flows = 4;
    assert!(c.validate().is_err());

    c = AppConfig::default();
    c.desync.flow_ttl = "invalid_dur".into();
    assert!(c.validate().is_err());

    // Exercise all RuntimeConfigPatch fields
    let mut live = AppConfig::default();
    live.apply_patch(RuntimeConfigPatch {
        sni_domains: Some(vec!["example.com".into()]),
        bypass_sni_domains: Some(vec!["ws.example.com".into()]),
        randomize: Some(false),
        strategy: Some(StrategyMode::DisorderReverse),
        enabled_strategies: Some(vec![
            "single_hole".into(),
            "disorder_reverse".into(),
            "dual_hole".into(),
            "multi_slice".into(),
            "record_guillotine".into(),
            "paced_checkerboard".into(),
            "paws_teardown".into(),
            "window_cascade".into(),
        ]),
        synack_window: Some(1150),
        synack_window_min: Some(900),
        synack_window_max: Some(1350),
        two_stage_split: Some(true),
        desync_server_hello: Some(true),
        outbound_shaping_bytes: Some(65_536),
        outbound_shaping_packets: Some(48),
        outbound_split_min_payload: Some(160),
        long_session_drift_enabled: Some(false),
        clamped_ack_window: Some(3),
        clamped_ack_window_min: Some(1),
        clamped_ack_window_max: Some(5),
        hole_start: Some(80),
        hole_end: Some(180),
        sni_anchored_hole: Some(false),
        hole_len_min: Some(48),
        hole_len_max: Some(128),
        hole_jitter: Some(24),
        multi_slice_min: Some(36),
        multi_slice_max: Some(104),
        drop_spoofed_rst: Some(false),
        drop_spoofed_fin: Some(true),
        detect_replay_probes: Some(true),
        detect_os_mismatch: Some(true),
        detect_stateless_syn_scanner: Some(true),
        smart_quic_circuit_breaker: Some(true),
        rst_ttl_delta_threshold: Some(8),
        subnet_bandit: Some(false),
        ban_enabled: Some(true),
        auto_ban_enabled: Some(true),
        auto_ban_ttl: Some("12h".into()),
        strike_window: Some("15m".into()),
        non_tls_strikes: Some(2),
        missing_sni_strikes: Some(3),
        foreign_sni_strikes: Some(4),
        syn_flood_strikes: Some(3),
        stateless_syn_strikes: Some(1),
        incomplete_ch_strikes: Some(4),
        allowed_sni_suffixes: Some(vec!["example.com".into()]),
        whitelist_cidrs: Some(vec!["127.0.0.0/8".into(), "10.0.0.0/8".into()]),
        cgnat_immunity_enabled: Some(true),
        cgnat_immunity_ttl: Some("6h".into()),
        ttl_paws_decoy: Some(true),
        anti_prober_cloaking: Some(true),
        micro_pacing_enabled: Some(true),
        micro_pace_min_us: Some(700),
        micro_pace_max_us: Some(1900),
        quic_mode: Some(frontier::config::QuicMode::Protect),
        quic_decoy_enabled: Some(true),
        alerts_enabled: Some(false),
        telegram_bot_token: Some("123456:ABC".into()),
        telegram_chat_id: Some("-100999".into()),
        webhook_url: Some("https://hooks.example.com/frontier".into()),
        alerts_cooldown_secs: Some(60),
        alert_on_threat: Some(true),
        alert_on_rst_wave: Some(true),
        alert_on_autoban: Some(true),
        forensics_enabled: Some(true),
        forensics_max_disk_mb: Some(128),
        forensics_ok_sample_rate: Some(2),
        forensics_segment_rotate_secs: Some(300),
        forensics_segment_max_mb: Some(16),
    })
    .unwrap();
    assert_eq!(live.desync.synack_window, 1150);
    assert!(!live.desync.sni_anchored_hole);
    assert_eq!(live.desync.hole_len_min, 48);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_packet_sack_options_polymorph_fallbacks_and_heuristics_capacity() {
    // 1. SACK option block counting & edge cases
    let mut tcp_hdr = vec![0u8; 44];
    tcp_hdr[12] = (11 << 4) as u8;
    // NOP, NOP, SACK (kind=5, len=18 -> 2 blocks), EOL
    tcp_hdr[20..40].copy_from_slice(&[
        1, 1, 5, 18, 0, 0, 0, 200, 0, 0, 4, 176, 0, 0, 5, 0, 0, 0, 6, 0,
    ]);
    assert_eq!(count_sack_blocks(&tcp_hdr), 2);
    assert_eq!(count_sack_blocks(&tcp_hdr[..20]), 0);
    assert_eq!(extract_tcp_wscale(&tcp_hdr[..20]), 0);

    // Non-TCP (UDP=17) and fragmented IPv4 packets must return None
    let mut udp = craft_ipv4_tcp_packet(
        Ipv4Addr::new(1, 2, 3, 4),
        1000,
        Ipv4Addr::new(5, 6, 7, 8),
        443,
        1,
        1,
        TCP_ACK,
        100,
        64,
        &[],
        &[],
    );
    udp[9] = 17;
    assert!(parse_ipv4_tcp(&udp).is_none());

    // 2. Polymorph non-SNI-anchored & short classic fallback & threat level 2
    let mut dcfg = AppConfig::default().desync;
    let rng = FastRng::new();
    assert_eq!(rng.range_u16(10, 10), 10);
    assert_eq!(rng.range_usize(20, 20), 20);
    let _ = choose_synack_window(&dcfg, 2, &rng);
    let _ = choose_clamped_ack_window(&dcfg, 2, &rng);
    assert_eq!(
        resolve_strategy(StrategyMode::Polymorphic, ConcreteStrategy::MultiSlice),
        ConcreteStrategy::MultiSlice
    );

    dcfg.sni_anchored_hole = false;
    let p_no_anchor =
        plan_client_hello_slicing(240, 0, None, &dcfg, ConcreteStrategy::DualHole, &rng).unwrap();
    assert_eq!(p_no_anchor.raw_slice_count, 1); // tail < 160 fallback

    dcfg.randomize = false;
    dcfg.hole_start = 180;
    dcfg.hole_end = 260;
    let p_short_static =
        plan_client_hello_slicing(150, 0, None, &dcfg, ConcreteStrategy::SingleHole, &rng).unwrap();
    assert!(p_short_static.seg1_len < 150);

    // 3. Heuristics capacity eviction (>2048 subnets) & event ring buffer (>128 events)
    let engine = FrontierEngine::new(AppConfig::default());
    let hcfg = AppConfig::default().heuristics;
    for i in 0..2100u32 {
        let ip = Ipv4Addr::new(10, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8, 1);
        let _ = engine.heuristics.recommend_strategy(ip, &hcfg, i as u64);
        if i < 140 {
            let _ = engine
                .heuristics
                .observe_suspected_prober(ip, "scan", &hcfg, i as u64);
        }
    }
    assert!(engine.heuristics.tracked_subnets() <= 2048);
    assert_eq!(engine.heuristics.threat_level(), 2);
    assert_eq!(
        DpiAnomalyKind::SpoofedRstDropped.as_str(),
        "spoofed_rst_dropped"
    );
    assert_eq!(DpiAnomalyKind::SynBurstFanout.as_str(), "syn_burst_fanout");
    assert_eq!(DpiAnomalyKind::SynAckBlackhole.as_str(), "synack_blackhole");
    assert_eq!(
        DpiAnomalyKind::PostClientHelloBlackhole.as_str(),
        "post_ch_blackhole"
    );
    assert_eq!(DpiAnomalyKind::HoleRetransmitStall.as_str(), "hole_stall");
    assert_eq!(
        DpiAnomalyKind::ActiveProbeSuspected.as_str(),
        "active_probe"
    );

    // 4. LiveNftTelemetry non-expect mode
    let tel_off = LiveNftTelemetry::new("frontier", false);
    assert!(tel_off.is_nft_healthy());
    assert_eq!(tel_off.read_syn_drops(), 0);
}

#[test]
fn test_cli_lifecycle_and_binary_execution() {
    // 1. In-process `run_frontier_cli` with `--print-nft` and `--help`
    assert_eq!(
        frontier::run_frontier_cli(
            vec!["frontier".into(), "--print-nft".into()],
            Some(Arc::new(AtomicBool::new(true)))
        ),
        ExitCode::SUCCESS
    );
    assert_eq!(
        frontier::run_frontier_cli(
            vec!["frontier".into(), "--help".into()],
            Some(Arc::new(AtomicBool::new(true)))
        ),
        ExitCode::SUCCESS
    );
    assert_eq!(
        frontier::run_frontier_cli(
            vec!["frontier".into(), "--bad-unknown-flag".into()],
            Some(Arc::new(AtomicBool::new(true)))
        ),
        ExitCode::FAILURE
    );
    assert_eq!(
        frontier::run_frontier_cli(
            vec![
                "frontier".into(),
                "-config".into(),
                "/nonexistent/frontier.yaml".into()
            ],
            Some(Arc::new(AtomicBool::new(true)))
        ),
        ExitCode::FAILURE
    );

    // 2. Full daemon lifecycle in Relay + API mode (`-config` single-dash Go compatibility!)
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_addr = backend.local_addr().unwrap();
    // Reserve ephemeral ports for API and Relay
    let api_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let relay_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();

    let mut cfg = AppConfig::default();
    cfg.nfqueue.enabled = false;
    cfg.observability.enabled = true;
    cfg.observability.listen = api_port;
    cfg.proxy_protocol.relay.enabled = true;
    cfg.proxy_protocol.relay.listen = relay_port;
    cfg.proxy_protocol.relay.upstream = backend_addr;
    cfg.proxy_protocol.relay.outbound_version = ProxyProtoOut::None;

    let tmp_cfg = std::env::temp_dir().join(format!("frontier_daemon_{}.yaml", std::process::id()));
    std::fs::write(&tmp_cfg, serde_yaml_ng::to_string(&cfg).unwrap()).unwrap();

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let cfg_path_str = tmp_cfg.to_str().unwrap().to_string();

    let daemon_thread = std::thread::spawn(move || {
        frontier::run_frontier_cli(
            vec![
                "frontier".into(),
                "-config".into(),
                cfg_path_str,
                "--log-level".into(),
                "warn".into(),
            ],
            Some(shutdown_clone),
        )
    });

    // Wait briefly for API listener to come up and verify `/healthz`
    let mut connected = false;
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect(api_port) {
            s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("200 OK"));
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(connected, "daemon API server must accept connections");

    shutdown.store(true, Ordering::Relaxed);
    assert_eq!(daemon_thread.join().unwrap(), ExitCode::SUCCESS);
    let _ = std::fs::remove_file(&tmp_cfg);

    // 3. Execute compiled `frontier` binary (`src/main.rs` coverage!)
    let bin = env!("CARGO_BIN_EXE_frontier");
    let out = Command::new(bin).arg("--print-nft").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("table ip frontier"));

    // Non-Linux NFQUEUE worker check
    #[cfg(not(target_os = "linux"))]
    {
        let eng = FrontierEngine::new(AppConfig::default());
        assert!(run_nfqueue_worker(eng, Arc::new(AtomicBool::new(true))).is_err());
    }
}

#[test]
fn test_server_hello_fallback_split_proxy_header_and_ipv6_ext_headers() {
    use frontier::packet::{craft_ipv6_tcp_packet, parse_ip_tcp};
    use frontier::tls::build_server_hello_flight_fixture;

    let mut cfg = AppConfig::default();
    cfg.desync.randomize = false;
    cfg.proxy_protocol
        .trusted_cidrs
        .push("93.184.216.50/32".into());
    let engine = FrontierEngine::new(cfg);
    let mut scratch = vec![0u8; 4096];
    let client_ip = Ipv4Addr::new(93, 184, 216, 50);
    let target_ip = Ipv4Addr::new(172, 28, 0, 10);

    // 1. Fragmented inbound PROXY v1 header split across 2 TCP segments (`"PROXY "` | rest + CH)
    let mut sa = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45001,
        5000,
        1000,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    engine.process_packet(&mut sa, &mut scratch, 1, |_, _| true);

    let mut full_pp_ch = Vec::new();
    encode_proxy_v1(
        "198.51.100.12:54000".parse().unwrap(),
        "172.28.0.10:443".parse().unwrap(),
        &mut full_pp_ch,
    );
    full_pp_ch.extend_from_slice(&build_client_hello_fixture("example.com", false, 517));

    let mut pp_part1 = craft_ipv4_tcp_packet(
        client_ip,
        45001,
        target_ip,
        443,
        1000,
        5001,
        TCP_ACK | TCP_PSH,
        502,
        55,
        &[],
        &full_pp_ch[..10],
    );
    assert_eq!(
        engine.process_packet(&mut pp_part1, &mut scratch, 2, |_, _| true),
        NfVerdict::Accept
    );

    let mut pp_part2 = craft_ipv4_tcp_packet(
        client_ip,
        45001,
        target_ip,
        443,
        1010,
        5001,
        TCP_ACK | TCP_PSH,
        502,
        55,
        &[],
        &full_pp_ch[10..],
    );
    assert!(matches!(
        engine.process_packet(&mut pp_part2, &mut scratch, 3, |_, _| true),
        NfVerdict::AcceptAltered { .. }
    ));

    // 2. Outbound ServerHello when `inject_raw` fails (`false`) -> safe fallback to `AcceptWithMark`!
    let sh = build_server_hello_flight_fixture(300);
    let mut sh_pkt = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45001,
        5001,
        1600,
        TCP_ACK | TCP_PSH,
        4096,
        64,
        &[],
        &sh,
    );
    let orig_sh_len = sh_pkt.len();
    assert_eq!(
        engine.process_packet(&mut sh_pkt, &mut scratch, 4, |_, _| false),
        NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
    );
    assert_eq!(
        parse_ipv4_tcp(&sh_pkt).unwrap().total_len,
        orig_sh_len,
        "failed raw inject must leave original ServerHello packet intact (zero RTO loss!)"
    );

    // 3. Bridge FORWARD mode (`set_outbound_raw_enabled(false)`) releases directly on full_ack
    engine.set_outbound_raw_enabled(false);
    assert!(!engine.outbound_raw_enabled());
    let mut sa2 = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45002,
        6000,
        2000,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    engine.process_packet(&mut sa2, &mut scratch, 10, |_, _| true);
    let ch2 = build_client_hello_fixture("example.com", false, 517);
    let mut ch2_pkt = craft_ipv4_tcp_packet(
        client_ip,
        45002,
        target_ip,
        443,
        2000,
        6001,
        TCP_ACK | TCP_PSH,
        502,
        55,
        &[],
        &ch2,
    );
    engine.process_packet(&mut ch2_pkt, &mut scratch, 11, |_, _| true);
    let mut full_ack2 = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45002,
        6001,
        2517,
        TCP_ACK,
        4096,
        64,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut full_ack2, &mut scratch, 12, |_, _| true),
        NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
    );

    // 4. IPv6 extension header walker: HopByHop (`0`) accepted, Fragment (`44`) rejected
    let base_v6 = craft_ipv6_tcp_packet(
        "2a02:6b8::1".parse().unwrap(),
        55000,
        "2001:db8::20".parse().unwrap(),
        443,
        1,
        1,
        TCP_ACK,
        1024,
        56,
        &[],
        b"abc",
    );
    let mut v6_hop = Vec::with_capacity(base_v6.len() + 8);
    v6_hop.extend_from_slice(&base_v6[..40]);
    v6_hop[6] = 0; // Next Header = Hop-by-Hop Options
    let new_plen = (base_v6.len() - 40 + 8) as u16;
    v6_hop[4..6].copy_from_slice(&new_plen.to_be_bytes());
    v6_hop.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]); // Next=TCP(6), HdrExtLen=0 (8B)
    v6_hop.extend_from_slice(&base_v6[40..]);
    let parsed_hop = parse_ip_tcp(&v6_hop).expect("IPv6 with HopByHop ext header must parse");
    assert_eq!(parsed_hop.l3_header_len, 48);
    assert_eq!(parsed_hop.payload_len, 3);

    // Mutate HopByHop into Fragment header (44) -> must return None
    v6_hop[6] = 44;
    assert!(parse_ip_tcp(&v6_hop).is_none());

    // 5. Exercise client-split short tail arming ServerHello + IPv6 log ring rendering + PROXY v2 split
    engine.set_outbound_raw_enabled(true);
    let mut sa3 = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45003,
        7000,
        3000,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    engine.process_packet(&mut sa3, &mut scratch, 20, |_, _| true);
    let ch3 = build_client_hello_fixture("example.com", false, 200);
    // Split at 150B so tail is 50B (< 80B slicing threshold) while effective_prefix == 150 > 0!
    let mut c3_part1 = craft_ipv4_tcp_packet(
        client_ip,
        45003,
        target_ip,
        443,
        3000,
        7001,
        TCP_ACK,
        502,
        55,
        &[],
        &[
            0x16, 0x03, 0x01, 0x00, 195, 0x01, 0x00, 0x00, 191, 0x03, 0x03,
        ],
    );
    assert_eq!(
        engine.process_packet(&mut c3_part1, &mut scratch, 21, |_, _| true),
        NfVerdict::Accept
    );
    // Retransmit full 155B first, then 45B tail? Or send short 170B ClientHello split 125B + 45B:
    let mut sa4 = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45004,
        8000,
        4000,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    engine.process_packet(&mut sa4, &mut scratch, 22, |_, _| true);
    let mut c4_p1 = craft_ipv4_tcp_packet(
        client_ip,
        45004,
        target_ip,
        443,
        4000,
        8001,
        TCP_ACK,
        502,
        55,
        &[],
        &ch3[..135], // cuts right inside SNI "example.com" (130..141) -> NeedMoreBytes!
    );
    assert_eq!(
        engine.process_packet(&mut c4_p1, &mut scratch, 23, |_, _| true),
        NfVerdict::Accept
    );
    let mut c4_p2 = craft_ipv4_tcp_packet(
        client_ip,
        45004,
        target_ip,
        443,
        4135,
        8001,
        TCP_ACK | TCP_PSH,
        502,
        55,
        &[],
        &ch3[135..], // 65B tail (< 80B) -> arms awaiting_server_hello!
    );
    assert_eq!(
        engine.process_packet(&mut c4_p2, &mut scratch, 24, |_, _| true),
        NfVerdict::Accept
    );
    // Empty ACK while awaiting_server_hello -> Accept
    let mut ack_wait = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45004,
        8001,
        4200,
        TCP_ACK,
        4096,
        64,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut ack_wait, &mut scratch, 25, |_, _| true),
        NfVerdict::Accept
    );
    // ServerHello arrives -> sliced!
    let mut sh4 = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        45004,
        8001,
        4200,
        TCP_ACK | TCP_PSH,
        4096,
        64,
        &[],
        &sh,
    );
    assert!(matches!(
        engine.process_packet(&mut sh4, &mut scratch, 26, |_, _| true),
        NfVerdict::AcceptAlteredWithMark { .. }
    ));

    // Verify recent_logs renders SH_DESYNC, DesyncApplied, FastpathBypass, SpoofedRstDropped, and IPv6 /48
    engine.metrics.record_log(
        frontier::metrics::TrafficLogKind::FastpathBypass,
        "2a02:6b8:b010::1".parse::<std::net::IpAddr>().unwrap(),
        Some("ws.example.com"),
        None,
        1,
        0,
    );
    engine.metrics.record_log(
        frontier::metrics::TrafficLogKind::SpoofedRstDropped,
        client_ip,
        None,
        Some(ConcreteStrategy::DualHole),
        55,
        120,
    );
    let logs = engine.metrics.recent_logs(50);
    assert!(logs.iter().any(|e| e.category == "SH_DESYNC"));
    assert!(logs.iter().any(|e| e.subnet.ends_with("/48")));
    assert!(logs.iter().any(|e| e.category == "ANOMALY"));

    // Verify LiveNftTelemetry cached execution path
    let live_tel = LiveNftTelemetry::new("frontier_nonexistent_test", true);
    let _ = live_tel.is_nft_healthy();
    let _ = live_tel.read_syn_drops(); // second call hits 1.5s cache!

    // Verify config.example.yaml parses and validates cleanly
    let example_cfg = AppConfig::load_from_path("config.example.yaml")
        .expect("config.example.yaml must parse and pass validation");
    assert!(example_cfg.targets.include_local_hooks);
    assert!(example_cfg.desync.two_stage_split);
    assert!(example_cfg.desync.desync_server_hello);
    assert_eq!(example_cfg.desync.outbound_shaping_bytes, 65_536);

    // Verify idle post-handshake `shaping_outbound` sweep promotes to RstGuardTable without blackhole penalty
    let mut shape_cfg = AppConfig::default();
    shape_cfg.desync.outbound_shaping_bytes = 32_768;
    shape_cfg.desync.outbound_shaping_ttl = "10s".into();
    let shape_eng = FrontierEngine::new(shape_cfg);
    let mut syn_s = craft_ipv4_tcp_packet(
        client_ip,
        46001,
        target_ip,
        443,
        100,
        0,
        TCP_SYN,
        64240,
        53,
        &[],
        &[],
    );
    shape_eng.process_packet(&mut syn_s, &mut scratch, 10, |_, _| true);
    let mut sa_s = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        46001,
        500,
        101,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    shape_eng.process_packet(&mut sa_s, &mut scratch, 11, |_, _| true);
    let ch_s = build_client_hello_fixture("example.com", false, 517);
    let mut ch_s_pkt = craft_ipv4_tcp_packet(
        client_ip,
        46001,
        target_ip,
        443,
        101,
        501,
        TCP_ACK | TCP_PSH,
        502,
        53,
        &[],
        &ch_s,
    );
    shape_eng.process_packet(&mut ch_s_pkt, &mut scratch, 12, |_, _| true);
    let mut sh_s_pkt = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        46001,
        501,
        618,
        TCP_ACK | TCP_PSH,
        4096,
        64,
        &[],
        &sh,
    );
    shape_eng.process_packet(&mut sh_s_pkt, &mut scratch, 13, |_, _| true);
    assert_eq!(shape_eng.flows.len(), 1);
    let swept_idle = shape_eng.sweep_expired_flows(20_000);
    assert_eq!(swept_idle, 1);
    assert_eq!(
        shape_eng
            .metrics
            .anomaly_post_ch_blackhole
            .load(Ordering::Relaxed),
        0,
        "idle post-handshake WS shaping sweep must NOT record false PostClientHelloBlackhole!"
    );
    assert_eq!(shape_eng.rst_guards.len(), 1);
}

#[test]
fn test_active_ban_shield_auto_scanner_ban_and_rest_api() {
    use frontier::api::spawn_api_server;

    struct ZeroTel;
    impl KernelTelemetry for ZeroTel {
        fn is_nft_healthy(&self) -> bool {
            true
        }
        fn read_syn_drops(&self) -> u64 {
            0
        }
        fn read_ban_drops(&self) -> u64 {
            11
        }
    }

    let mut cfg = AppConfig::default();
    cfg.ban.non_tls_strikes = 2;
    cfg.ban.foreign_sni_strikes = 2;
    cfg.observability.api_token = Some("ban-tok".into());
    let engine = FrontierEngine::new(cfg);

    let target_ip = Ipv4Addr::new(172, 28, 0, 10);
    let scanner_ip = Ipv4Addr::new(45, 155, 205, 77);
    let mut scratch = vec![0u8; 4096];

    // Strike 1 (non-TLS HTTP garbage on :443) -> tracked in radar, not yet dropped
    for strike in 1..=2u16 {
        let cport = 49000 + strike;
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            scanner_ip,
            cport,
            900,
            1000,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa, &mut scratch, 10 + strike as u64, |_, _| true);
        let mut garbage = craft_ipv4_tcp_packet(
            scanner_ip,
            cport,
            target_ip,
            443,
            1000,
            901,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &[],
            b"GET /.env HTTP/1.1\r\nHost: 203.0.113.10\r\n\r\n",
        );
        let v = engine.process_packet(&mut garbage, &mut scratch, 20 + strike as u64, |_, _| true);
        if strike == 1 {
            assert!(matches!(v, NfVerdict::AcceptWithMark { .. }));
        } else {
            assert_eq!(
                v,
                NfVerdict::Drop,
                "2nd non-TLS probe must auto-ban and drop!"
            );
        }
    }

    // Subsequent SYN from banned scanner is immediately dropped before handshake state is created
    let mut next_syn = craft_ipv4_tcp_packet(
        scanner_ip,
        49100,
        target_ip,
        443,
        500,
        0,
        TCP_SYN,
        64240,
        55,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut next_syn, &mut scratch, 40, |_, _| true),
        NfVerdict::Drop
    );

    // Exercise `/api/v1/bans` endpoints
    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_api_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        Arc::new(ZeroTel),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let call = |req: &str| -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        let (h, b) = r.split_once("\r\n\r\n").unwrap();
        let code: u16 = h
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, b.to_string())
    };

    let (c_get, b_get) = call("GET /api/v1/bans HTTP/1.1\r\nAuthorization: Bearer ban-tok\r\n\r\n");
    assert_eq!(c_get, 200);
    assert!(b_get.contains("45.155.205.77"));
    assert!(b_get.contains("\"ban_drops_kernel\":11"));

    // Manual CIDR ban
    let add_json = r#"{"target":"185.220.101.0/24","ttl_secs":3600,"reason":"Masscan subnet"}"#;
    let (c_add, _) = call(&format!(
        "POST /api/v1/bans HTTP/1.1\r\nAuthorization: Bearer ban-tok\r\nContent-Length: {}\r\n\r\n{add_json}",
        add_json.len()
    ));
    assert_eq!(c_add, 200);

    // Whitelisted IP ban must return 400
    let wl_json = r#"{"target":"10.0.0.1","ttl_secs":3600,"reason":"oops"}"#;
    let (c_wl, _) = call(&format!(
        "POST /api/v1/bans HTTP/1.1\r\nAuthorization: Bearer ban-tok\r\nContent-Length: {}\r\n\r\n{wl_json}",
        wl_json.len()
    ));
    assert_eq!(c_wl, 400);

    // Purge auto-bans removes 45.155.205.77 while keeping manual 185.220.101.0/24
    let (c_purge, b_purge) = call(
        "POST /api/v1/bans/purge-auto HTTP/1.1\r\nAuthorization: Bearer ban-tok\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(c_purge, 200);
    assert!(b_purge.contains("\"purged\":1"));

    // Unban manual CIDR
    let unban_json = r#"{"target":"185.220.101.0/24"}"#;
    let (c_unban, b_unban) = call(&format!(
        "POST /api/v1/bans/unban HTTP/1.1\r\nAuthorization: Bearer ban-tok\r\nContent-Length: {}\r\n\r\n{unban_json}",
        unban_json.len()
    ));
    assert_eq!(c_unban, 200);
    assert!(b_unban.contains("\"removed\":true"));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[test]
fn test_v100_all_seven_12_of_10_heuristics_h6_to_h12() {
    use frontier::config::QuicMode;
    use frontier::packet::{TCP_FIN, craft_ipv4_udp_packet};

    let mut cfg = AppConfig::default();
    cfg.quic.mode = QuicMode::Protect;
    cfg.desync.outbound_shaping_bytes = 32_768;
    cfg.desync.outbound_shaping_packets = 28;
    cfg.desync.strategy = StrategyMode::SingleHole;
    let engine = FrontierEngine::new(cfg);

    let target_ip = Ipv4Addr::new(172, 28, 0, 10);
    let mut scratch = vec![0u8; 4096];

    // --- H6 + H9 + H10: Apple iOS SYN (TSopt + EOL, Win=65535), 34ms RTT, Forged FIN dropped vs Authentic FIN accepted ---
    {
        let ios_ip = Ipv4Addr::new(85, 26, 234, 15);
        let cport = 54001;
        // Apple SYN options: MSS(1460), NOP, WS(6), NOP, NOP, TSopt, SACK_PERM, EOL, EOL
        let apple_syn_opts = [
            2, 4, 5, 180, 1, 3, 3, 6, 1, 1, 8, 10, 0, 1, 2, 3, 0, 0, 0, 0, 4, 2, 0, 0,
        ];
        let ts_only_opts = [1, 1, 8, 10, 0, 1, 2, 9, 0, 0, 0, 1];

        let mut syn = craft_ipv4_tcp_packet(
            ios_ip,
            cport,
            target_ip,
            443,
            1000,
            0,
            TCP_SYN,
            65_535,
            52,
            &apple_syn_opts,
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut syn, &mut scratch, 100, |_, _| true),
            NfVerdict::Accept
        );

        let mut synack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            ios_ip,
            cport,
            9000,
            1001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut synack, &mut scratch, 110, |_, _| true);

        // Client 3WHS ACK arrives 34ms after SYN+ACK -> H10 records 34ms RTT!
        let mut ack3 = craft_ipv4_tcp_packet(
            ios_ip,
            cport,
            target_ip,
            443,
            1001,
            9001,
            TCP_ACK,
            2048,
            52,
            &ts_only_opts,
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut ack3, &mut scratch, 144, |_, _| true),
            NfVerdict::Accept
        );

        // High-entropy realistic ClientHello (for H8 baseline too!)
        let mut ch = build_client_hello_fixture("example.com", true, 1200);
        for (i, b) in ch[11..43].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(19).wrapping_add(7);
        }
        let mut ch_pkt = craft_ipv4_tcp_packet(
            ios_ip,
            cport,
            target_ip,
            443,
            1001,
            9001,
            TCP_ACK | TCP_PSH,
            2048,
            52,
            &ts_only_opts,
            &ch,
        );
        assert!(matches!(
            engine.process_packet(&mut ch_pkt, &mut scratch, 145, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        // Check X-Ray recorded Apple OS ("iOS / macOS") & RTT 34 ms!
        let xr = engine.xray.snapshot();
        assert_eq!(xr[0].client_os, "iOS / macOS");
        assert_eq!(xr[0].rtt_ms, Some(34));

        // H8: Active transit prober captures `ch` (`ClientHello.Random`) and replays it from another probe IP!
        let probe_replayer = Ipv4Addr::new(195, 208, 1, 99);
        let mut syn_r = craft_ipv4_tcp_packet(
            probe_replayer,
            41000,
            target_ip,
            443,
            500,
            0,
            TCP_SYN,
            64240,
            57,
            &[],
            &[],
        );
        let _ = engine.process_packet(&mut syn_r, &mut scratch, 160, |_, _| true);
        let mut sa_r = craft_ipv4_tcp_packet(
            target_ip,
            443,
            probe_replayer,
            41000,
            700,
            501,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        let _ = engine.process_packet(&mut sa_r, &mut scratch, 161, |_, _| true);
        let mut replay_ch = craft_ipv4_tcp_packet(
            probe_replayer,
            41000,
            target_ip,
            443,
            501,
            701,
            TCP_ACK | TCP_PSH,
            2048,
            57,
            &[],
            &ch,
        );
        assert_eq!(
            engine.process_packet(&mut replay_ch, &mut scratch, 165, |_, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
            "H8 must stealth-cloak replayed ClientHello.Random to vanilla HAProxy!"
        );
        assert_eq!(
            engine.metrics.anomaly_censor_replay.load(Ordering::Relaxed),
            1
        );

        // H6: Middlebox injects a forged FIN+ACK on the iOS flow (same TTL=52, OR jumped TTL, stripped TSopt!)
        let mut forged_fin_stripped_ts = craft_ipv4_tcp_packet(
            ios_ip,
            cport,
            target_ip,
            443,
            2201,
            9001,
            TCP_FIN | TCP_ACK,
            2048,
            52,
            &[], // stripped TSopt even though SYN negotiated TSopt!
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut forged_fin_stripped_ts, &mut scratch, 180, |_, _| true),
            NfVerdict::Drop,
            "H6 must drop forged middlebox FIN+ACK missing negotiated TSopt!"
        );
        assert_eq!(
            engine.metrics.anomaly_spoofed_fin.load(Ordering::Relaxed),
            1
        );

        // Authentic iOS FIN+ACK (TTL=52 + valid TSopt) is accepted cleanly!
        let mut real_fin = craft_ipv4_tcp_packet(
            ios_ip,
            cport,
            target_ip,
            443,
            2201,
            9001,
            TCP_FIN | TCP_ACK,
            2048,
            52,
            &ts_only_opts,
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut real_fin, &mut scratch, 190, |_, _| true),
            NfVerdict::Accept
        );
    }

    // --- H9: Spoofed-TTL / Raw-Socket uTLS Scanner (TTL=118 Windows range + Linux SACK_PERM before TSopt) -> Stealth-Cloaked! ---
    {
        let utls_scanner = Ipv4Addr::new(45, 140, 17, 44);
        // Linux option order [MSS, SACK_PERM(4,2), TSopt(8,10), NOP, WS(3,3,7)] sent with spoofed TTL=118!
        let linux_opts = [
            2, 4, 5, 180, 4, 2, 8, 10, 1, 2, 3, 4, 0, 0, 0, 0, 1, 3, 3, 7,
        ];
        let mut syn = craft_ipv4_tcp_packet(
            utls_scanner,
            39001,
            target_ip,
            443,
            100,
            0,
            TCP_SYN,
            64240,
            118,
            &linux_opts,
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 200, |_, _| true);
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            utls_scanner,
            39001,
            400,
            101,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 201, |_, _| true);

        let pq_ch = build_client_hello_fixture("example.com", true, 1400);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            utls_scanner,
            39001,
            target_ip,
            443,
            101,
            401,
            TCP_ACK | TCP_PSH,
            502,
            118,
            &[],
            &pq_ch,
        );
        assert_eq!(
            engine.process_packet(&mut ch_pkt, &mut scratch, 205, |_, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
            "H9 must stealth-cloak spoofed-TTL uTLS scanner whose SYN stack contradicts TLS anatomy!"
        );
        assert_eq!(
            engine.metrics.anomaly_os_mismatch.load(Ordering::Relaxed),
            1
        );
    }

    // --- H7: Middlebox 16-24 KB Post-Handshake Byte-Threshold Freeze -> Upgrades Subnet to 128 KB MultiSlice ---
    {
        let freeze_ip = Ipv4Addr::new(176, 59, 40, 22);
        let cport = 55010;
        let mut syn = craft_ipv4_tcp_packet(
            freeze_ip,
            cport,
            target_ip,
            443,
            1000,
            0,
            TCP_SYN,
            64240,
            53,
            &[],
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 300, |_, _| true);
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            freeze_ip,
            cport,
            5000,
            1001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 302, |_, _| true);
        let ch = build_client_hello_fixture("example.com", true, 900);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            freeze_ip,
            cport,
            target_ip,
            443,
            1001,
            5001,
            TCP_ACK | TCP_PSH,
            502,
            53,
            &[],
            &ch,
        );
        let _ = engine.process_packet(&mut ch_pkt, &mut scratch, 310, |_, _| true);
        let mut full_ack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            freeze_ip,
            cport,
            5001,
            1901,
            TCP_ACK,
            2048,
            64,
            &[],
            &[],
        );
        let _ = engine.process_packet(&mut full_ack, &mut scratch, 312, |_, _| true);
        let sh = frontier::tls::build_server_hello_flight_fixture(300);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            target_ip,
            443,
            freeze_ip,
            cport,
            5001,
            1901,
            TCP_ACK | TCP_PSH,
            4096,
            64,
            &[],
            &sh,
        );
        let _ = engine.process_packet(&mut sh_pkt, &mut scratch, 314, |_, _| true);

        // Server sends 16 KiB (16 x 1024B) post-handshake app data, then middlebox freezes connection at seq 5301 + 16384!
        let app_chunk = vec![0x17u8; 1024];
        let mut seq = 5301u32;
        for step in 0..16u64 {
            let mut d = craft_ipv4_tcp_packet(
                target_ip,
                443,
                freeze_ip,
                cport,
                seq,
                1901,
                TCP_ACK | TCP_PSH,
                4096,
                64,
                &[],
                &app_chunk,
            );
            let _ = engine.process_packet(&mut d, &mut scratch, 320 + step, |_, _| true);
            seq = seq.wrapping_add(1024);
        }
        // 3 consecutive unacknowledged TCP retransmissions of the last 1024B chunk -> triggers H7!
        let frozen_seq = seq.wrapping_sub(1024);
        for r in 0..3u64 {
            let mut rexmit = craft_ipv4_tcp_packet(
                target_ip,
                443,
                freeze_ip,
                cport,
                frozen_seq,
                1901,
                TCP_ACK | TCP_PSH,
                4096,
                64,
                &[],
                &app_chunk,
            );
            let _ = engine.process_packet(&mut rexmit, &mut scratch, 350 + r, |_, _| true);
        }
        assert!(engine.heuristics.has_byte_freeze_boost(freeze_ip.into()));
        assert_eq!(
            engine.metrics.anomaly_byte_freeze.load(Ordering::Relaxed),
            1
        );
    }

    // --- H11: 3x QUIC Initial Blackholes -> Opens 30m Fast-TCP-Fallback Circuit Breaker emitting ICMP Port Unreachable ---
    {
        let lte_ip = Ipv4Addr::new(31, 173, 80, 44);
        let mut quic_init = vec![0xc3; 1200];
        quic_init[1..5].copy_from_slice(&1u32.to_be_bytes());
        quic_init[5] = 8; // RFC 9000 §17.2 DCID length <= 20
        quic_init[14] = 8; // RFC 9000 §17.2 SCID length <= 20

        for attempt in 0..3u16 {
            let qp = 62000 + attempt;
            let t_base = 1_000 + (attempt as u64) * 30_000;
            // Browser sends QUIC Initial + 1 retransmission, transit node drops server response -> flow expires!
            let mut u1 = craft_ipv4_udp_packet(lte_ip, qp, target_ip, 443, 51, &quic_init);
            let _ = engine.process_packet(&mut u1, &mut scratch, t_base, |_, _| true);
            let mut u2 = craft_ipv4_udp_packet(lte_ip, qp, target_ip, 443, 51, &quic_init);
            let _ = engine.process_packet(&mut u2, &mut scratch, t_base + 250, |_, _| true);
            engine.sweep_expired_flows(t_base + 20_000);
        }
        assert_eq!(
            engine
                .metrics
                .anomaly_quic_circuit_open
                .load(Ordering::Relaxed),
            1
        );

        // Next QUIC Initial on `31.173.80.0/24` immediately gets ICMPv4 Port Unreachable (Type=3, Code=3) + NF_DROP!
        let mut icmp_packets = Vec::new();
        let mut u_next = craft_ipv4_udp_packet(lte_ip, 62099, target_ip, 443, 51, &quic_init);
        let v_q = engine.process_packet(&mut u_next, &mut scratch, 100_000, |seg, dst| {
            assert_eq!(dst, lte_ip);
            icmp_packets.push(seg.to_vec());
            true
        });
        assert_eq!(v_q, NfVerdict::Drop);
        assert_eq!(icmp_packets.len(), 1);
        assert_eq!(
            icmp_packets[0][9], 1,
            "IPv4 protocol must be IPPROTO_ICMP (1)"
        );
        assert_eq!(
            icmp_packets[0][20], 3,
            "ICMP Type 3 (Destination Unreachable)"
        );
        assert_eq!(icmp_packets[0][21], 3, "ICMP Code 3 (Port Unreachable)");
    }

    // --- H12: SACK-capable client stalls at SingleHole boundary -> Detects Carrier Split-TCP / LTE-PEP & forces MultiSlice ---
    {
        let pep_ip = Ipv4Addr::new(188, 170, 72, 19);
        let cport = 56001;
        let sack_opts = [2, 4, 5, 180, 4, 2]; // MSS + SACK_PERM
        let mut syn = craft_ipv4_tcp_packet(
            pep_ip,
            cport,
            target_ip,
            443,
            2000,
            0,
            TCP_SYN,
            64240,
            54,
            &sack_opts,
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 110_000, |_, _| true);
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            pep_ip,
            cport,
            8000,
            2001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 110_010, |_, _| true);

        let ch = build_client_hello_fixture("example.com", true, 1000);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            pep_ip,
            cport,
            target_ip,
            443,
            2001,
            8001,
            TCP_ACK | TCP_PSH,
            502,
            54,
            &[],
            &ch,
        );
        let v1 = engine.process_packet(&mut ch_pkt, &mut scratch, 110_020, |_, _| true);
        let NfVerdict::AcceptAltered { new_len } = v1 else {
            panic!("expected SingleHole seg1");
        };
        let hole_off = (new_len - 40) as u32;

        // Carrier PEP stripped SACK -> client retransmits from `2001 + hole_off` 3 times!
        for k in 0..3u64 {
            let mut rex = craft_ipv4_tcp_packet(
                pep_ip,
                cport,
                target_ip,
                443,
                2001 + hole_off,
                8001,
                TCP_ACK | TCP_PSH,
                502,
                54,
                &[],
                &ch[hole_off as usize..],
            );
            let _ = engine.process_packet(&mut rex, &mut scratch, 110_100 + k * 200, |_, _| true);
        }
        assert!(engine.heuristics.has_pep_mode(pep_ip.into()));
        assert_eq!(
            engine.metrics.anomaly_pep_detected.load(Ordering::Relaxed),
            1
        );

        // Next connection on `188.170.72.0/24` automatically overrides SingleHole -> MultiSlice!
        let mut syn2 = craft_ipv4_tcp_packet(
            pep_ip,
            56002,
            target_ip,
            443,
            3000,
            0,
            TCP_SYN,
            64240,
            54,
            &sack_opts,
            &[],
        );
        let _ = engine.process_packet(&mut syn2, &mut scratch, 112_000, |_, _| true);
        let mut sa2 = craft_ipv4_tcp_packet(
            target_ip,
            443,
            pep_ip,
            56002,
            9000,
            3001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut sa2, &mut scratch, 112_010, |_, _| true);
        let mut ch2 = craft_ipv4_tcp_packet(
            pep_ip,
            56002,
            target_ip,
            443,
            3001,
            9001,
            TCP_ACK | TCP_PSH,
            502,
            54,
            &[],
            &ch,
        );
        let mut slices_injected = 0usize;
        let _ = engine.process_packet(&mut ch2, &mut scratch, 112_020, |_, _| {
            slices_injected += 1;
            true
        });
        assert!(
            slices_injected >= 2,
            "PEP mode must override SingleHole (1 raw slice) to in-order MultiSlice (>=2 raw slices)!"
        );
    }
}

#[test]
fn test_v040_killer_features_ja4_cloaking_ttl_paws_decoy_quic_udp_cgnat_immunity_and_xray() {
    use frontier::api::spawn_api_server;
    use frontier::config::QuicMode;
    use frontier::packet::{craft_ipv4_udp_packet, parse_ip_udp};

    struct OkTel;
    impl KernelTelemetry for OkTel {
        fn is_nft_healthy(&self) -> bool {
            true
        }
        fn read_syn_drops(&self) -> u64 {
            0
        }
    }

    let mut cfg = AppConfig::default();
    cfg.desync.randomize = false;
    cfg.desync.strategy = StrategyMode::MultiSlice;
    cfg.desync.ttl_paws_decoy = true;
    cfg.desync.anti_prober_cloaking = true;
    cfg.quic.mode = QuicMode::Protect;
    cfg.quic.decoy_enabled = true;
    cfg.ban.non_tls_strikes = 2;
    cfg.ban.cgnat_immunity_enabled = true;
    cfg.observability.api_token = Some("v040-tok".into());
    let engine = FrontierEngine::new(cfg);

    let target_ip = Ipv4Addr::new(172, 28, 0, 10);
    let mut scratch = vec![0u8; 4096];

    // 1. JA4 Stealth Anti-Prober Cloaking: synthetic active inspection prober with VALID target SNI `example.com`
    //    (0 SessionID, 2 ciphers, 1 SNI ext, no GREASE, no PQ, no ECH) must NOT be desynced!
    {
        let prober_ip = Ipv4Addr::new(195, 208, 1, 50);
        let cport = 53100;
        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            prober_ip,
            cport,
            900,
            1000,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa, &mut scratch, 10, |_, _| true);

        // Minimal synthetic ClientHello carrying SNI `example.com`
        let sni = b"example.com";
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(5 + sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(&(3 + sni.len() as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0); // SessionID len = 0 (raw bot)
        body.extend_from_slice(&4u16.to_be_bytes()); // Only 2 cipher suites
        body.extend_from_slice(&[0x13, 0x01, 0xc0, 0x2f]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let hs_len = body.len() as u32;
        let rec_len = (4 + body.len()) as u16;
        let mut bot_ch = Vec::new();
        bot_ch.extend_from_slice(&[0x16, 0x03, 0x01]);
        bot_ch.extend_from_slice(&rec_len.to_be_bytes());
        bot_ch.push(0x01);
        bot_ch.extend_from_slice(&[
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ]);
        bot_ch.extend_from_slice(&body);

        let mut bot_pkt = craft_ipv4_tcp_packet(
            prober_ip,
            cport,
            target_ip,
            443,
            1000,
            901,
            TCP_ACK | TCP_PSH,
            502,
            52,
            &[],
            &bot_ch,
        );
        let mut raw_emitted = 0usize;
        let v = engine.process_packet(&mut bot_pkt, &mut scratch, 12, |_, _| {
            raw_emitted += 1;
            true
        });
        assert_eq!(
            v,
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
            "synthetic active inspection prober must be stealth-cloaked to vanilla cover HTTPS!"
        );
        assert_eq!(
            raw_emitted, 0,
            "must emit zero desync slices to active prober!"
        );
        assert_eq!(engine.metrics.cloaked_probes.load(Ordering::Relaxed), 1);
    }

    // 2. Auto-Calibrated TTL + PAWS TCP ServerHello Decoy + CGNAT Human Immunity
    let mobile_ip = Ipv4Addr::new(85, 140, 12, 34);
    {
        let cport = 54200;
        let mut syn = craft_ipv4_tcp_packet(
            mobile_ip,
            cport,
            target_ip,
            443,
            2000,
            0,
            TCP_SYN,
            64240,
            51,
            &[],
            &[],
        );
        engine.process_packet(&mut syn, &mut scratch, 20, |_, _| true);

        let mut sa = craft_ipv4_tcp_packet(
            target_ip,
            443,
            mobile_ip,
            cport,
            5000,
            2001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa, &mut scratch, 21, |_, _| true);

        let real_ch = build_client_hello_fixture("example.com", true, 517);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            mobile_ip,
            cport,
            target_ip,
            443,
            2001,
            5001,
            TCP_ACK | TCP_PSH,
            502,
            51, // 64 - 51 = 13 hops -> calibrated decoy_ttl = 10
            &[],
            &real_ch,
        );
        assert!(matches!(
            engine.process_packet(&mut ch_pkt, &mut scratch, 22, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        let mut full_ack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            mobile_ip,
            cport,
            5001,
            2518,
            TCP_ACK,
            4096,
            64,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut full_ack, &mut scratch, 23, |_, _| true),
            NfVerdict::Accept
        );

        // Outbound ServerHello carrying TCP Timestamps option (NOP, NOP, Kind=8, Len=10, TSval=0x1000_0055, TSecr=0x22)
        let mut ts_opts = [0u8; 12];
        ts_opts[0] = 1;
        ts_opts[1] = 1;
        ts_opts[2] = 8;
        ts_opts[3] = 10;
        ts_opts[4..8].copy_from_slice(&0x1000_0055u32.to_be_bytes());
        ts_opts[8..12].copy_from_slice(&0x0000_0022u32.to_be_bytes());

        let sh_flight = frontier::tls::build_server_hello_flight_fixture(340);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            target_ip,
            443,
            mobile_ip,
            cport,
            5001,
            2518,
            TCP_ACK | TCP_PSH,
            4096,
            64,
            &ts_opts,
            &sh_flight,
        );
        let mut injected_ttls = Vec::new();
        let mut injected_tsvals = Vec::new();
        let v_sh = engine.process_packet(&mut sh_pkt, &mut scratch, 24, |seg, _| {
            let m = frontier::packet::parse_ip_tcp(seg).unwrap();
            injected_ttls.push(m.ttl);
            let opts = &seg[m.l3_header_len + 20..m.payload_offset];
            if opts.len() >= 8 && opts[2] == 8 && opts[3] == 10 {
                injected_tsvals.push(u32::from_be_bytes([opts[4], opts[5], opts[6], opts[7]]));
            }
            true
        });
        assert!(matches!(
            v_sh,
            NfVerdict::AcceptAltered { .. } | NfVerdict::AcceptAlteredWithMark { .. }
        ));
        assert_eq!(
            injected_ttls[0], 10,
            "first injected packet must be TTL=10 auto-calibrated ghost decoy (13 hops - 3)"
        );
        assert_eq!(
            injected_tsvals[0],
            0x1000_0055u32.wrapping_sub(0x4000_0000),
            "decoy TCP TSval must be shifted backward by 2^30 for signed 32-bit RFC 7323 PAWS safety!"
        );
        assert_eq!(engine.metrics.decoys_injected.load(Ordering::Relaxed), 1);

        // Single subscriber device (TTL=51 only) is NOT yet confirmed CGNAT until a 2nd distinct
        // subscriber device (e.g. TTL=50 behind home Wi-Fi router, or mobile carrier GeoIP hint) completes!
        assert!(
            !engine
                .bans
                .has_human_immunity(mobile_ip.into(), frontier::ban::now_unix_ms()),
            "single homogeneous device profile must NOT falsely trigger CGNAT immunity!"
        );
        let mut sa_sub2 = craft_ipv4_tcp_packet(
            target_ip,
            443,
            mobile_ip,
            54999,
            700,
            800,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[],
            &[],
        );
        engine.process_packet(&mut sa_sub2, &mut scratch, 25, |_, _| true);
        let ch_sub2 = build_client_hello_fixture("ws.example.com", true, 640);
        let mut pkt_sub2 = craft_ipv4_tcp_packet(
            mobile_ip,
            54999,
            target_ip,
            443,
            800,
            701,
            TCP_ACK | TCP_PSH,
            502,
            50, // 2nd subscriber behind CPE Wi-Fi router (TTL=50 vs TTL=51) -> multi-device CGNAT proof!
            &[],
            &ch_sub2,
        );
        let _ = engine.process_packet(&mut pkt_sub2, &mut scratch, 26, |_, _| true);
        assert!(
            engine
                .bans
                .has_human_immunity(mobile_ip.into(), frontier::ban::now_unix_ms()),
            "multi-subscriber device diversity (TTL=51 + TTL=50) must confirm true CGNAT immunity!"
        );

        // Now a noisy neighbor behind the SAME CGNAT `mobile_ip` sends 3 non-TLS garbage probes:
        // CGNAT Verified Human Immunity must protect `mobile_ip` from auto-ban!
        for k in 0..3u16 {
            let p = 55000 + k;
            let mut sa_n = craft_ipv4_tcp_packet(
                target_ip,
                443,
                mobile_ip,
                p,
                900,
                1000,
                TCP_SYN | TCP_ACK,
                64240,
                64,
                &[],
                &[],
            );
            engine.process_packet(&mut sa_n, &mut scratch, 30 + k as u64, |_, _| true);
            let mut bad = craft_ipv4_tcp_packet(
                mobile_ip,
                p,
                target_ip,
                443,
                1000,
                901,
                TCP_ACK | TCP_PSH,
                502,
                51,
                &[],
                b"GET / HTTP/1.0\r\n\r\n",
            );
            let vb = engine.process_packet(&mut bad, &mut scratch, 35 + k as u64, |_, _| true);
            assert!(
                matches!(vb, NfVerdict::AcceptWithMark { .. }),
                "verified CGNAT human IP must NOT be auto-banned by noisy neighbor strikes!"
            );
        }

        // Regression Guard (Cloud VPS false positive `185.220.101.88`):
        // 1) 16 parallel legitimate handshakes completing 3WHS ACK must NOT trigger false SYN-flood strikes.
        // 2) Single Linux VPS (`TTL=56`) + `hosting: true` hint must NEVER get `CGNAT IMMUNE` and MUST be banned on scanner probes!
        let hosting_vps = Ipv4Addr::new(185, 220, 101, 88);
        for k in 0..16u16 {
            let cp = 42000 + k;
            let mut syn_a = craft_ipv4_tcp_packet(
                hosting_vps,
                cp,
                target_ip,
                443,
                1000,
                0,
                TCP_SYN,
                64240,
                56,
                &[],
                &[],
            );
            assert_eq!(
                engine.process_packet(&mut syn_a, &mut scratch, 40, |_, _| true),
                NfVerdict::Accept
            );
            let mut sa_a = craft_ipv4_tcp_packet(
                target_ip,
                443,
                hosting_vps,
                cp,
                2000,
                1001,
                TCP_SYN | TCP_ACK,
                64240,
                64,
                &[],
                &[],
            );
            let _ = engine.process_packet(&mut sa_a, &mut scratch, 41, |_, _| true);
            let ch_a = build_client_hello_fixture("ws.example.com", true, 640);
            let mut ch_pkt_a = craft_ipv4_tcp_packet(
                hosting_vps,
                cp,
                target_ip,
                443,
                1001,
                2001,
                TCP_ACK | TCP_PSH,
                502,
                56,
                &[],
                &ch_a,
            );
            let _ = engine.process_packet(&mut ch_pkt_a, &mut scratch, 45, |_, _| true);
        }
        assert!(
            !engine
                .bans
                .has_human_immunity(hosting_vps.into(), frontier::ban::now_unix_ms()),
            "Single-host Cloud VPS (TTL=56) must NEVER be falsely classified as CGNAT IMMUNE!"
        );
        // Even if hosting VPS forged another TTL, authoritative hosting GeoIP hint permanently blocks CGNAT immunity
        let cur_cfg = engine.config.read().unwrap().clone();
        let _ = engine.bans.apply_geo_cgnat_hint(
            hosting_vps.into(),
            false,
            true,
            &cur_cfg,
            frontier::ban::now_unix_ms(),
        );
        assert!(
            !engine
                .bans
                .has_human_immunity(hosting_vps.into(), frontier::ban::now_unix_ms())
        );
    }

    // 3. QUIC / HTTP/3 (`UDP :443`) Shield: valid QUIC Initial + TTL UDP decoy + ct_bypass handoff
    {
        let quic_client = Ipv4Addr::new(91, 108, 56, 200);
        let qport = 61000;
        let mut quic_init = vec![0xc3; 1200]; // QUIC v1 Long Header Initial
        quic_init[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        quic_init[5] = 8;
        quic_init[14] = 8;
        let mut in_udp = craft_ipv4_udp_packet(quic_client, qport, target_ip, 443, 52, &quic_init);
        assert_eq!(
            engine.process_packet(&mut in_udp, &mut scratch, 50, |_, _| true),
            NfVerdict::Accept
        );

        let mut quic_srv = vec![0xc3; 1200];
        quic_srv[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        let mut udp_decoy_ttls = Vec::new();
        for pkt_no in 1..=6u64 {
            let mut out_udp =
                craft_ipv4_udp_packet(target_ip, 443, quic_client, qport, 64, &quic_srv);
            let v = engine.process_packet(&mut out_udp, &mut scratch, 50 + pkt_no, |seg, _| {
                let um = parse_ip_udp(seg).unwrap();
                udp_decoy_ttls.push(um.ttl);
                true
            });
            if pkt_no < 6 {
                assert_eq!(v, NfVerdict::Accept);
            } else {
                assert_eq!(
                    v,
                    NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
                    "6th outbound QUIC packet must hand off UDP flow to kernel ct_bypass fast-path!"
                );
            }
        }
        assert_eq!(
            udp_decoy_ttls,
            vec![9],
            "client_ttl=52 (12 hops) must emit exactly 1 UDP QUIC decoy at TTL=9"
        );
        assert_eq!(
            engine.metrics.quic_protected_flows.load(Ordering::Relaxed),
            1
        );

        // Non-QUIC UDP scanner garbage (`<21B` or zero fixed/long bits) auto-bans after 2 strikes!
        let udp_scanner = Ipv4Addr::new(193, 32, 162, 88);
        let mut bad_u1 =
            craft_ipv4_udp_packet(udp_scanner, 40001, target_ip, 443, 50, b"\x00\x01scanner");
        assert_eq!(
            engine.process_packet(&mut bad_u1, &mut scratch, 70, |_, _| true),
            NfVerdict::Accept
        );
        let mut bad_u2 =
            craft_ipv4_udp_packet(udp_scanner, 40002, target_ip, 443, 50, b"\x00\x01scanner");
        assert_eq!(
            engine.process_packet(&mut bad_u2, &mut scratch, 71, |_, _| true),
            NfVerdict::Drop
        );
    }

    // 4. Verify `/api/v1/xray` & `/api/v1/bans/load-scanners`
    let shutdown = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_api_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        Arc::new(OkTel),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let call = |req: &str| -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        let (h, b) = r.split_once("\r\n\r\n").unwrap();
        let code: u16 = h
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, b.to_string())
    };

    let (cx, bx) = call("GET /api/v1/xray HTTP/1.1\r\nAuthorization: Bearer v040-tok\r\n\r\n");
    assert_eq!(cx, 200);
    assert!(bx.contains("\"cloaked_prober\""));
    assert!(bx.contains("\"desync_4stage\""));
    assert!(bx.contains("\"quic_protected\""));

    let (cs, bs) = call(
        "POST /api/v1/bans/load-scanners HTTP/1.1\r\nAuthorization: Bearer v040-tok\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(cs, 200);
    assert!(bs.contains("\"loaded\":23"));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}
