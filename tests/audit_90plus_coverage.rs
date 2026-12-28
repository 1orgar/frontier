use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use frontier::alerts::{dispatch_alert_message_with_base, spawn_alert_watcher_with_interval};
use frontier::api::{KernelTelemetry, LiveNftTelemetry, spawn_api_server};
use frontier::ban::{BanManager, BanSource, IpNet, SniRouteMode, SuspectKind};
use frontier::checksum::udp_ipv6_checksum;
use frontier::config::{AlertsConfig, AppConfig};
use frontier::engine::{FrontierEngine, NfVerdict};
use frontier::heuristics::DpiAnomalyKind;
use frontier::metrics::{MetricsRegistry, TrafficLogKind};
use frontier::pacer::MicroPacer;
use frontier::packet::{
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TcpOsClass, build_icmpv4_port_unreachable,
    build_quic_udp_decoy_packet_ip, build_tcp_decoy_segment_ip, compute_calibrated_decoy_ttl,
    craft_ipv4_tcp_packet, craft_ipv4_udp_packet, craft_ipv6_tcp_packet, has_tcp_tsopt,
    inspect_syn_tcp_options, parse_ip_tcp, parse_ip_udp,
};
use frontier::polymorph::ConcreteStrategy;
use frontier::tls::build_client_hello_fixture;

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "frontier_audit_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn craft_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    hop_limit: u8,
    ext_hdr: bool,
    payload: &[u8],
) -> Vec<u8> {
    let ext_len = if ext_hdr { 8 } else { 0 };
    let udp_len = 8 + payload.len();
    let ipv6_plen = ext_len + udp_len;
    let total_len = 40 + ipv6_plen;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(ipv6_plen as u16).to_be_bytes());
    pkt[6] = if ext_hdr { 60 } else { 17 }; // Destination Options -> UDP
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    if ext_hdr {
        pkt[40] = 17; // Next Header: UDP
        pkt[41] = 0; // (0 + 1) * 8 = 8 bytes
    }
    let u = 40 + ext_len;
    pkt[u..u + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[u + 2..u + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[u + 8..].copy_from_slice(payload);
    let csum = udp_ipv6_checksum(src_ip, dst_ip, &pkt[u..]);
    pkt[u + 6..u + 8].copy_from_slice(&csum.to_be_bytes());
    pkt
}

#[test]
fn test_micro_pacer_ring_worker_drain_and_raw_fd_sender() {
    let pacer = Arc::new(MicroPacer::default());
    assert!(!pacer.is_attached());

    let v4_dst = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6_dst = IpAddr::V6(Ipv6Addr::LOCALHOST);
    // Unattached -> false
    assert!(!pacer.try_enqueue(&[1, 2, 3], v4_dst, 500));

    let sent = Arc::new(Mutex::new(Vec::<(IpAddr, usize)>::new()));
    let cleaned = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));

    let sent_cl = Arc::clone(&sent);
    let clean_cl = Arc::clone(&cleaned);
    let handle = pacer.spawn_worker_with_sender(
        Arc::clone(&shutdown),
        move |pkt, dst| {
            sent_cl.lock().unwrap().push((dst, pkt.len()));
        },
        move || {
            clean_cl.store(true, Ordering::Relaxed);
        },
    );
    assert!(pacer.is_attached());

    // Empty & oversized (> 1536) rejected cleanly
    assert!(!pacer.try_enqueue(&[], v4_dst, 200));
    assert!(!pacer.try_enqueue(&[0xaa; 1537], v4_dst, 200));

    // Timed emission (short delays)
    assert!(pacer.try_enqueue(&[0x11; 64], v4_dst, 150));
    assert!(pacer.try_enqueue(&[0x22; 96], v6_dst, 900));
    thread::sleep(Duration::from_millis(25));
    assert_eq!(sent.lock().unwrap().len(), 2);

    // Fill all 256 ring slots with far-future due_ns so 257th returns false, then drain on shutdown!
    for _ in 0..256 {
        assert!(pacer.try_enqueue(&[0x33; 40], v4_dst, 60_000_000));
    }
    assert!(!pacer.try_enqueue(&[0x44; 40], v4_dst, 60_000_000));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert!(!pacer.is_attached());
    assert!(cleaned.load(Ordering::Relaxed));
    // All 256 far-future slices drained cleanly before exit!
    assert_eq!(sent.lock().unwrap().len(), 258);

    // Exercise `spawn_worker` (`send_raw_fd`) with unprivileged AF_INET & AF_INET6 SOCK_DGRAM FDs
    let pacer_fd = Arc::new(MicroPacer::new());
    let sd_fd = Arc::new(AtomicBool::new(false));
    let fd4 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    let fd6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    assert!(fd4 >= 0 && fd6 >= 0);
    let h_fd = pacer_fd.spawn_worker(fd4, Some(fd6), Arc::clone(&sd_fd));
    assert!(pacer_fd.try_enqueue(&[0x55; 32], v4_dst, 100));
    assert!(pacer_fd.try_enqueue(&[0x66; 32], v6_dst, 100));
    thread::sleep(Duration::from_millis(15));
    sd_fd.store(true, Ordering::Relaxed);
    h_fd.join().unwrap();

    // Also exercise `raw6_fd = None` IPv6 skip branch
    let pacer_v4only = Arc::new(MicroPacer::new());
    let sd_v4only = Arc::new(AtomicBool::new(false));
    let fd4_only = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    assert!(fd4_only >= 0);
    let h_v4only = pacer_v4only.spawn_worker(fd4_only, None, Arc::clone(&sd_v4only));
    assert!(pacer_v4only.try_enqueue(&[0x77; 24], v6_dst, 50));
    thread::sleep(Duration::from_millis(10));
    sd_v4only.store(true, Ordering::Relaxed);
    h_v4only.join().unwrap();
}

#[test]
fn test_alerts_curl_stdin_dispatch_and_watcher_branches() {
    // 1. Unconfigured / masked token -> error
    let mut acfg = AlertsConfig::default();
    assert!(dispatch_alert_message_with_base(&acfg, "T", "B", "http://127.0.0.1:9").is_err());
    acfg.telegram_bot_token = Some("***".to_string());
    acfg.telegram_chat_id = Some("12345".to_string());
    assert!(dispatch_alert_message_with_base(&acfg, "T", "B", "http://127.0.0.1:9").is_err());

    // 2. Local HTTP mock server capturing Telegram + Webhook POSTs
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let fail_mode = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::new(AtomicBool::new(false));

    let hc = Arc::clone(&hit_count);
    let fm = Arc::clone(&fail_mode);
    let ss = Arc::clone(&server_stop);
    let srv = thread::spawn(move || {
        while !ss.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut st, _)) => {
                    let _ = st.set_nonblocking(false);
                    let _ = st.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 4096];
                    let _ = st.read(&mut buf);
                    hc.fetch_add(1, Ordering::Relaxed);
                    let resp = if fm.load(Ordering::Relaxed) {
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                            as &[u8]
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                            as &[u8]
                    };
                    let _ = st.write_all(resp);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let base_url = format!("http://{addr}");
    acfg.enabled = true;
    acfg.telegram_bot_token = Some("123456:TEST_TOKEN_SECRET".to_string());
    acfg.telegram_chat_id = Some("-100998877".to_string());
    acfg.webhook_url = Some(format!("{base_url}/webhook"));

    dispatch_alert_message_with_base(&acfg, "UnitTest", "All green", &base_url).unwrap();
    assert_eq!(hit_count.load(Ordering::Relaxed), 2);

    // 500 error branch
    fail_mode.store(true, Ordering::Relaxed);
    assert!(dispatch_alert_message_with_base(&acfg, "FailTest", "Boom", &base_url).is_err());
    fail_mode.store(false, Ordering::Relaxed);

    // 3. Background watcher: disabled -> RST/FIN wave -> cooldown -> auto-ban wave -> threat level 2
    let mut cfg = AppConfig::default();
    cfg.alerts.enabled = false;
    cfg.alerts.webhook_url = Some(format!("{base_url}/watcher"));
    cfg.alerts.cooldown_secs = 1;
    let engine = FrontierEngine::new(cfg);

    let sd = Arc::new(AtomicBool::new(false));
    let wh = spawn_alert_watcher_with_interval(
        Arc::clone(&engine),
        Arc::clone(&sd),
        Duration::from_millis(20),
    );
    // Disabled tick
    thread::sleep(Duration::from_millis(35));

    // Enable alerts and trigger spoofed RST + FIN wave (>= 5)
    {
        let mut g = engine.config.write().unwrap();
        g.alerts.enabled = true;
    }
    let before = hit_count.load(Ordering::Relaxed);
    engine
        .metrics
        .anomaly_spoofed_rst
        .fetch_add(3, Ordering::Relaxed);
    engine
        .metrics
        .anomaly_spoofed_fin
        .fetch_add(3, Ordering::Relaxed);
    thread::sleep(Duration::from_millis(60));
    assert!(hit_count.load(Ordering::Relaxed) > before);

    // During 1s cooldown, auto-ban delta is skipped; after 1.05s, auto-ban wave triggers!
    thread::sleep(Duration::from_millis(1050));
    let before_ban = hit_count.load(Ordering::Relaxed);
    engine.bans.auto_bans_total.fetch_add(4, Ordering::Relaxed);
    thread::sleep(Duration::from_millis(60));
    assert!(hit_count.load(Ordering::Relaxed) > before_ban);

    // Escalate threat_level to 2 after cooldown
    thread::sleep(Duration::from_millis(1050));
    let before_threat = hit_count.load(Ordering::Relaxed);
    let heur_cfg = engine.config.read().unwrap().heuristics.clone();
    for i in 0..8u8 {
        for rep in 0..6u64 {
            engine.heuristics.check_spoofed_rst(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + i)),
                54,
                63,
                ConcreteStrategy::SingleHole,
                &heur_cfg,
                1000 + u64::from(i) * 100 + rep,
            );
        }
    }
    thread::sleep(Duration::from_millis(60));
    assert!(hit_count.load(Ordering::Relaxed) > before_threat);

    sd.store(true, Ordering::Relaxed);
    wh.join().unwrap();
    server_stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

#[test]
fn test_ban_manager_ipv6_persistence_nft_worker_and_cgnat_geo_retro_ban() {
    // 1. IpNet parsing & dual-stack CIDR algebra
    assert!(IpNet::parse("   ").is_err());
    assert!(IpNet::parse("not_an_ip").is_err());
    assert!(IpNet::parse("1.2.3.4/abc").is_err());
    assert!(IpNet::parse("1.2.3.4/33").is_err());
    assert!(IpNet::parse("2001:db8::1/129").is_err());

    let (v4_zero, is_c0) = IpNet::parse("0.0.0.0/0").unwrap();
    assert!(is_c0 && v4_zero.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    let (v6_zero, is_v6c0) = IpNet::parse("::/0").unwrap();
    assert!(is_v6c0 && v6_zero.is_ipv6());

    let (v6_sub, is_v6_cidr) = IpNet::parse("2001:db8:abcd::/48").unwrap();
    assert!(is_v6_cidr && v6_sub.host_ip().is_none());
    assert_eq!(v6_sub.to_string(), "2001:db8:abcd::/48");
    let v6_host_ip: IpAddr = "2001:db8:abcd::42".parse().unwrap();
    assert!(v6_sub.contains(v6_host_ip));
    assert!(!v6_sub.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    assert!(!v6_sub.overlaps(v4_zero));

    let (v6_host_net, is_c_h) = IpNet::parse("2001:db8:abcd::42/128").unwrap();
    assert!(!is_c_h && v6_host_net.host_ip() == Some(v6_host_ip));
    assert_eq!(v6_host_net.to_string(), "2001:db8:abcd::42");
    assert!(v6_sub.overlaps(v6_host_net));

    // IPv4-mapped IPv6 canonicalization
    let (mapped, _) = IpNet::parse("::ffff:203.0.113.77").unwrap();
    assert!(!mapped.is_ipv6());
    assert_eq!(mapped.to_string(), "203.0.113.77");

    // 2. Mock `nft` script + JSON persistence file
    let dir = make_temp_dir("ban_nft");
    let nft_log = dir.join("nft_cmds.log");
    let nft_script = dir.join("mock_nft.sh");
    fs::write(
        &nft_script,
        format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
            nft_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&nft_script, fs::Permissions::from_mode(0o755)).unwrap();

    let persist_file = dir.join("bans.json");
    let mut cfg = AppConfig::default();
    cfg.targets.ips = vec![Ipv4Addr::new(172, 28, 0, 10)];
    cfg.targets.ipv6_ips = vec!["2001:db8:1::20".parse().unwrap()];
    cfg.syn_limiter.block_cidrs = vec!["198.51.100.250".to_string(), "198.51.100.0/28".to_string()];
    cfg.syn_limiter.block_ipv6_cidrs = vec!["2001:db8:dead::/48".to_string()];
    cfg.ban.persist_path = Some(persist_file.to_string_lossy().into_owned());
    cfg.ban.allowed_sni_suffixes = vec!["*.example.com".to_string(), "extra.example".to_string()];

    assert!(BanManager::is_recognized_sni("sub.example.com.", &cfg));
    assert!(BanManager::is_recognized_sni("extra.example", &cfg));
    assert!(!BanManager::is_recognized_sni("", &cfg));
    assert!(!BanManager::is_recognized_sni("evil-scanner.io", &cfg));

    let bans = Arc::new(BanManager::new(&cfg));
    let now = frontier::ban::now_unix_ms();

    // Pre-populate an active IPv4 & IPv6 ban before starting sync worker so `rehydrate_nft_sets` runs them
    bans.ban_manual("203.0.113.10", 3600, "Initial v4", now)
        .unwrap();
    bans.ban_manual("2001:db8:beef::9", 0, "Initial v6", now)
        .unwrap();
    bans.ban_manual("2001:db8:cafe::/48", 0, "Initial v6 cidr", now)
        .unwrap();

    let sd = Arc::new(AtomicBool::new(false));
    let worker = bans.spawn_sync_worker_with_bin(
        &cfg,
        true,
        nft_script.to_string_lossy().into_owned(),
        Arc::clone(&sd),
    );

    // Static config bans cannot be unbanned at runtime
    assert!(bans.unban("198.51.100.250").is_err());
    assert!(bans.unban("198.51.100.0/28").is_err());
    // Whitelisted IPs cannot be banned
    assert!(bans.ban_manual("127.0.0.1", 60, "loopback", now).is_err());

    // Manual add + unban for IPv4, IPv6, IPv4 CIDR, IPv6 CIDR
    bans.ban_manual("203.0.113.55", 120, "", now).unwrap();
    bans.ban_manual("203.0.113.0/29", 0, "netblock", now)
        .unwrap();
    assert!(bans.is_banned_and_count(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), now));
    assert!(bans.is_banned_and_count(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)), now));
    assert!(bans.is_banned_and_count("2001:db8:cafe::1".parse().unwrap(), now));

    assert!(bans.unban("203.0.113.55").unwrap());
    assert!(bans.unban("2001:db8:beef::9").unwrap());
    assert!(bans.unban("203.0.113.0/29").unwrap());
    assert!(bans.unban("2001:db8:cafe::/48").unwrap());

    // Binary hex preview vs printable ASCII preview in `record_suspect_strike`
    let bin_scanner = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
    assert_eq!(
        bans.record_suspect_strike(
            bin_scanner,
            SuspectKind::NonTlsPayload,
            &[0x00, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
            &cfg,
            now,
        ),
        None
    );
    assert_eq!(
        bans.record_suspect_strike(
            bin_scanner,
            SuspectKind::NonTlsPayload,
            &[0x00, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
            &cfg,
            now + 10,
        ),
        Some(BanSource::AutoNonTls)
    );

    // CGNAT multi-device immunity + Hosting ASN retroactive disqualification & auto-ban!
    let vps_ip = IpAddr::V4(Ipv4Addr::new(185, 220, 101, 88));
    // Simulate a multi-OS appearance first (Apple + Linux) so it temporarily looks like CGNAT
    bans.record_verified_handshake(vps_ip, TcpOsClass::Apple, 55, 3, 86_400_000, now);
    bans.record_verified_handshake(vps_ip, TcpOsClass::LinuxAndroid, 52, 9, 86_400_000, now + 5);
    // Accumulate strikes while temporarily immune -> not banned yet
    assert_eq!(
        bans.record_suspect_strike(
            vps_ip,
            SuspectKind::NonTlsPayload,
            b"SSH-2.0-scan\r\n",
            &cfg,
            now + 10
        ),
        None
    );
    assert_eq!(
        bans.record_suspect_strike(
            vps_ip,
            SuspectKind::NonTlsPayload,
            b"GET /env HTTP/1.0\r\n",
            &cfg,
            now + 20
        ),
        None
    );
    // Now GeoIP reports `is_hosting = true` (Cloud VPS) -> retroactively disqualifies & auto-bans!
    assert_eq!(
        bans.apply_geo_cgnat_hint(vps_ip, false, true, &cfg, now + 30),
        Some(BanSource::AutoNonTls)
    );
    assert!(bans.is_banned_and_count(vps_ip, now + 35));

    // Mobile carrier GeoIP hint grants CGNAT protection after 2 verified handshakes (even same OS!)
    let mobile_ip = IpAddr::V4(Ipv4Addr::new(85, 140, 12, 34));
    bans.record_verified_handshake(mobile_ip, TcpOsClass::Apple, 54, 1, 86_400_000, now);
    bans.record_verified_handshake(mobile_ip, TcpOsClass::Apple, 54, 1, 86_400_000, now + 5);
    assert_eq!(
        bans.apply_geo_cgnat_hint(mobile_ip, true, false, &cfg, now + 10),
        None
    );
    assert_eq!(
        bans.record_suspect_strike(mobile_ip, SuspectKind::MissingOrIpSni, b"", &cfg, now + 20),
        None
    );
    assert_eq!(
        bans.record_suspect_strike(mobile_ip, SuspectKind::MissingOrIpSni, b"", &cfg, now + 30),
        None
    );
    assert_eq!(
        bans.record_suspect_strike(mobile_ip, SuspectKind::MissingOrIpSni, b"", &cfg, now + 40),
        None
    );
    assert!(!bans.is_banned_and_count(mobile_ip, now + 50));

    // Record SNI domain stats (including None & H2)
    bans.record_sni_hit(Some("Example.com"), SniRouteMode::Desync, true, now);
    bans.record_sni_hit(Some("example.com"), SniRouteMode::Desync, false, now + 5);
    bans.record_sni_hit(None, SniRouteMode::Foreign, false, now + 10);

    // Wait for background sync worker to flush nft commands & write `bans.json`
    for _ in 0..50 {
        if persist_file.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    assert!(persist_file.exists());
    let nft_cmds = fs::read_to_string(&nft_log).unwrap();
    assert!(nft_cmds.contains("flush set ip frontier ban_ips"));
    assert!(nft_cmds.contains("flush set ip6 frontier ban_ips"));
    assert!(nft_cmds.contains("add element ip frontier ban_ips"));
    assert!(nft_cmds.contains("delete element ip frontier ban_ips"));

    // Reload a fresh `BanManager` from `bans.json` (`load_persisted`)!
    let reloaded = BanManager::new(&cfg);
    assert!(reloaded.is_banned_and_count(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), now + 100));
    assert!(reloaded.is_banned_and_count(vps_ip, now + 100));

    // Purge auto-bans & load 23 global scanner CIDRs
    assert!(bans.purge_auto_bans() >= 1);
    assert_eq!(bans.load_global_scanner_cidrs(now + 200), 23);
    thread::sleep(Duration::from_millis(80));

    sd.store(true, Ordering::Relaxed);
    worker.join().unwrap();

    // Corrupt `bans.json` handled gracefully without panic
    fs::write(&persist_file, "{ invalid json").unwrap();
    let _ = BanManager::new(&cfg);
    let _ = fs::remove_dir_all(&dir);
}

fn send_raw_http(addr: SocketAddr, req: &str) -> (u16, String) {
    let mut st = TcpStream::connect(addr).unwrap();
    st.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    st.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    st.read_to_string(&mut raw).unwrap();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn test_api_server_auth_error_branches_cgnat_hint_and_live_nft_telemetry() {
    let dir = make_temp_dir("api_nft");
    let ok_nft = dir.join("ok_nft.sh");
    fs::write(
        &ok_nft,
        "#!/bin/sh\nif [ \"$2\" = \"counter\" ]; then\n  echo \"table ip frontier { counter c { packets 25 bytes 1500 } }\"\nfi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&ok_nft, fs::Permissions::from_mode(0o755)).unwrap();

    let bad_nft = dir.join("bad_nft.sh");
    fs::write(&bad_nft, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&bad_nft, fs::Permissions::from_mode(0o755)).unwrap();

    let tel = Arc::new(LiveNftTelemetry::with_bin(
        "frontier_live_cov",
        true,
        ok_nft.to_string_lossy().into_owned(),
    ));
    assert!(tel.is_nft_healthy());
    assert_eq!(tel.read_syn_drops(), 50); // ip (25) + ip6 (25)
    assert_eq!(tel.read_ban_drops(), 50); // hits 1.5s TTL cache!

    let mut cfg = AppConfig::default();
    cfg.observability.api_token = Some("top-secret-token".to_string());
    cfg.alerts.telegram_bot_token = Some("bot-token-raw".to_string());
    let engine = FrontierEngine::new(cfg.clone());

    // Prepare a suspect VPS IP with temporary multi-OS CGNAT immunity so `/api/v1/bans/cgnat-hint` retro-bans it
    let now = frontier::ban::now_unix_ms();
    let vps_ip = IpAddr::V4(Ipv4Addr::new(45, 155, 205, 9));
    engine
        .bans
        .record_verified_handshake(vps_ip, TcpOsClass::Apple, 55, 1, 86_400_000, now);
    engine
        .bans
        .record_verified_handshake(vps_ip, TcpOsClass::Windows, 118, 2, 86_400_000, now + 5);
    engine
        .bans
        .record_suspect_strike(vps_ip, SuspectKind::NonTlsPayload, b"bad1", &cfg, now + 10);
    engine
        .bans
        .record_suspect_strike(vps_ip, SuspectKind::NonTlsPayload, b"bad2", &cfg, now + 20);

    let sd = Arc::new(AtomicBool::new(false));
    let (addr, handle) = spawn_api_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        tel,
        Arc::clone(&sd),
    )
    .unwrap();

    // OPTIONS preflight -> 204
    let (st_opt, _) = send_raw_http(
        addr,
        "OPTIONS /api/v1/stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_opt, 204);

    // Missing token on protected endpoint -> 401; `/healthz` stays public -> 200
    let (st_unauth, _) = send_raw_http(
        addr,
        "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_unauth, 401);
    let (st_hz, _) = send_raw_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_hz, 200);

    let auth = "Authorization: Bearer top-secret-token\r\nConnection: close\r\n";
    for path in [
        "/",
        "/metrics",
        "/api/v1/stats",
        "/api/v1/heuristics",
        "/api/v1/logs",
        "/api/v1/xray",
        "/api/v1/bans",
        "/api/v1/config",
    ] {
        let (code, body) = send_raw_http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n"),
        );
        assert_eq!(code, 200, "path {path} failed");
        if path == "/api/v1/config" {
            assert!(body.contains("\"***\""));
            assert!(!body.contains("top-secret-token"));
            assert!(!body.contains("bot-token-raw"));
        }
    }

    // Error paths (400) + valid mutations (200)
    for (method, path, payload, expected) in [
        ("POST", "/api/v1/bans", "{bad", 400),
        ("POST", "/api/v1/bans", r#"{"target":"  , ; "}"#, 400),
        ("POST", "/api/v1/bans", r#"{"target":"127.0.0.1"}"#, 400),
        (
            "POST",
            "/api/v1/bans",
            r#"{"target":"203.0.113.88, 203.0.113.89","ttl_secs":300,"reason":"audit"}"#,
            200,
        ),
        ("POST", "/api/v1/bans/unban", "{bad", 400),
        ("DELETE", "/api/v1/bans", r#"{"target":"invalid_ip"}"#, 400),
        (
            "DELETE",
            "/api/v1/bans",
            r#"{"target":"203.0.113.88"}"#,
            200,
        ),
        ("POST", "/api/v1/bans/cgnat-hint", "{bad", 400),
        (
            "POST",
            "/api/v1/bans/cgnat-hint",
            r#"{"hosting_ips":["45.155.205.9"],"mobile_ips":["85.140.1.2"]}"#,
            200,
        ),
        ("POST", "/api/v1/bans/load-scanners", "{}", 200),
        ("POST", "/api/v1/bans/purge-auto", "{}", 200),
        ("POST", "/api/v1/alerts/test", "{}", 400),
        ("PATCH", "/api/v1/config", "{bad", 400),
        ("PATCH", "/api/v1/config", r#"{"synack_window":0}"#, 400),
        ("PATCH", "/api/v1/config", r#"{"synack_window":28}"#, 200),
        ("POST", "/api/v1/reset", "{}", 200),
        ("GET", "/api/v1/does-not-exist", "", 404),
    ] {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n{auth}\r\n{payload}",
            payload.len()
        );
        let (code, body) = send_raw_http(addr, &req);
        assert_eq!(code, expected, "{method} {path} -> {code}: {body}");
        if path == "/api/v1/bans/cgnat-hint" && expected == 200 {
            assert!(body.contains("\"retro_banned\":1"), "body={body}");
        }
    }

    sd.store(true, Ordering::Relaxed);
    handle.join().unwrap();

    // Verify `/healthz` returns 503 when `nft` reports table missing
    let bad_tel = Arc::new(LiveNftTelemetry::with_bin(
        "frontier_missing_cov",
        true,
        bad_nft.to_string_lossy().into_owned(),
    ));
    let sd2 = Arc::new(AtomicBool::new(false));
    let (addr2, h2) = spawn_api_server(
        "127.0.0.1:0".parse().unwrap(),
        engine,
        bad_tel,
        Arc::clone(&sd2),
    )
    .unwrap();
    let (st_deg, _) = send_raw_http(
        addr2,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_deg, 503);
    sd2.store(true, Ordering::Relaxed);
    h2.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ipv6_decoys_syn_os_profiles_metrics_logs_paced_engine_and_cli_daemon() {
    // 1. `inspect_syn_tcp_options` & `has_tcp_tsopt` & `compute_calibrated_decoy_ttl`
    assert_eq!(compute_calibrated_decoy_ttl(0), None);
    assert_eq!(compute_calibrated_decoy_ttl(62), None); // 2 hops < 5
    assert!(compute_calibrated_decoy_ttl(54).is_some()); // 10 hops
    assert!(compute_calibrated_decoy_ttl(116).is_some()); // Windows 12 hops
    assert!(compute_calibrated_decoy_ttl(240).is_some()); // TTL 255 -> 15 hops

    let ts_and_sack_win = [2, 4, 5, 180, 1, 8, 10, 0, 0, 1, 0, 0, 0, 0, 0, 4, 2, 0];
    let linux_sack_before_ts = [2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 1, 0, 0, 0, 0, 0];
    assert!(has_tcp_tsopt(&ts_and_sack_win));
    assert!(!has_tcp_tsopt(&[2, 4, 5, 180, 0]));

    assert_eq!(
        inspect_syn_tcp_options(240, 1024, &[]).os_class,
        TcpOsClass::RawScanner
    );
    assert_eq!(
        inspect_syn_tcp_options(54, 1024, &[]).os_class,
        TcpOsClass::RawScanner
    );
    assert_eq!(
        inspect_syn_tcp_options(54, 65535, &[]).os_class,
        TcpOsClass::Unknown
    );
    assert_eq!(
        inspect_syn_tcp_options(118, 64240, &ts_and_sack_win).os_class,
        TcpOsClass::Windows
    );
    assert_eq!(
        inspect_syn_tcp_options(118, 64240, &linux_sack_before_ts).os_class,
        TcpOsClass::RawScanner
    );
    assert_eq!(
        inspect_syn_tcp_options(54, 65535, &ts_and_sack_win).os_class,
        TcpOsClass::Apple
    );
    assert_eq!(
        inspect_syn_tcp_options(54, 64240, &linux_sack_before_ts).os_class,
        TcpOsClass::LinuxAndroid
    );
    for c in [
        TcpOsClass::Unknown,
        TcpOsClass::Apple,
        TcpOsClass::Windows,
        TcpOsClass::LinuxAndroid,
        TcpOsClass::RawScanner,
    ] {
        assert!(!c.as_str().is_empty());
    }

    // 2. IPv6 UDP + TCP decoys & `build_icmpv4_port_unreachable` edge cases
    let c6: Ipv6Addr = "2001:db8:10::55".parse().unwrap();
    let s6: Ipv6Addr = "2001:db8:20::20".parse().unwrap();
    let udp6_pkt = craft_ipv6_udp_packet(
        c6,
        54321,
        s6,
        443,
        52,
        true,
        &[0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8],
    );
    let udp6_meta = parse_ip_udp(&udp6_pkt).expect("parse IPv6 UDP with DestOpts ext header");
    let mut out_buf = [0u8; 1600];
    let q_len = build_quic_udp_decoy_packet_ip(&udp6_pkt, &udp6_meta, 7, &mut out_buf);
    assert!(q_len > 60);
    // IPv6 returns None for `build_icmpv4_port_unreachable`
    assert!(build_icmpv4_port_unreachable(&udp6_pkt, &udp6_meta, &mut out_buf).is_none());

    let udp4_pkt = craft_ipv4_udp_packet(
        Ipv4Addr::new(198, 51, 100, 20),
        55111,
        Ipv4Addr::new(172, 28, 0, 10),
        443,
        52,
        &[0xc3; 32],
    );
    let udp4_meta = parse_ip_udp(&udp4_pkt).unwrap();
    let mut tiny_buf = [0u8; 16];
    assert!(build_icmpv4_port_unreachable(&udp4_pkt, &udp4_meta, &mut tiny_buf).is_none());
    assert!(build_icmpv4_port_unreachable(&udp4_pkt, &udp4_meta, &mut out_buf).is_some());

    let tcp6_pkt = craft_ipv6_tcp_packet(
        s6,
        443,
        c6,
        54321,
        10_000,
        20_000,
        TCP_ACK | TCP_PSH,
        65535,
        64,
        &ts_and_sack_win,
        &[0x16, 0x03, 0x03, 0x00, 0x10],
    );
    let tcp6_meta = parse_ip_tcp(&tcp6_pkt).unwrap();
    let (dec6_len, paws) = build_tcp_decoy_segment_ip(&tcp6_pkt, &tcp6_meta, 8, &mut out_buf);
    assert!(dec6_len > 100 && paws);

    // 3. `MetricsRegistry` — every `TrafficLogKind` & `DpiAnomalyKind` + snapshots + Prometheus + reset
    let m = MetricsRegistry::new();
    for kind in [
        DpiAnomalyKind::SpoofedRstDropped,
        DpiAnomalyKind::SpoofedFinDropped,
        DpiAnomalyKind::SynBurstFanout,
        DpiAnomalyKind::SynAckBlackhole,
        DpiAnomalyKind::PostClientHelloBlackhole,
        DpiAnomalyKind::HoleRetransmitStall,
        DpiAnomalyKind::ActiveProbeSuspected,
        DpiAnomalyKind::ByteBudgetFreeze,
        DpiAnomalyKind::CensorReplayDetected,
        DpiAnomalyKind::OsTlsMismatch,
        DpiAnomalyKind::QuicCircuitBreakerOpen,
        DpiAnomalyKind::PepProxyDetected,
    ] {
        m.inc_anomaly(kind);
    }
    let all_logs = [
        TrafficLogKind::DesyncApplied,
        TrafficLogKind::ServerHelloDesynced,
        TrafficLogKind::OutboundBurstShaped,
        TrafficLogKind::HandshakeCompleted,
        TrafficLogKind::FastpathBypass,
        TrafficLogKind::ProberCloaked,
        TrafficLogKind::QuicProtected,
        TrafficLogKind::SpoofedRstDropped,
        TrafficLogKind::SpoofedFinDropped,
        TrafficLogKind::ReplayProbeCloaked,
        TrafficLogKind::IpBanned,
        TrafficLogKind::IpUnbanned,
        TrafficLogKind::ConfigUpdated,
    ];
    for (i, &lk) in all_logs.iter().enumerate() {
        let ip: IpAddr = match i % 4 {
            0 => IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            1 => IpAddr::V6(c6),
            2 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        m.record_log(
            lk,
            ip,
            Some("example.com"),
            Some(ConcreteStrategy::MultiSlice),
            1,
            2,
        );
    }
    let rendered_logs = m.recent_logs(64);
    assert_eq!(rendered_logs.len(), all_logs.len());
    let _ = m.snapshot(2, 3, 1, 10);
    let prom = m.render_prometheus_full(2, 4, 5, 3, 1, 10, 20);
    assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"spoofed_fin_dropped\"}"));
    assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"censor_replay_detected\"}"));
    m.reset_counters();
    assert!(m.recent_logs(10).is_empty());

    // 4. `FrontierEngine` with live attached `MicroPacer` + post-handshake forged `FIN` drop + auto-ban scanner paths
    let mut cfg = AppConfig::default();
    cfg.desync.micro_pacing_enabled = true;
    cfg.desync.strategy = frontier::config::StrategyMode::MultiSlice;
    cfg.ban.non_tls_strikes = 1;
    cfg.ban.missing_sni_strikes = 1;
    cfg.ban.foreign_sni_strikes = 1;
    let engine = FrontierEngine::new(cfg);

    let paced_count = Arc::new(AtomicUsize::new(0));
    let pc_cl = Arc::clone(&paced_count);
    let pacer_sd = Arc::new(AtomicBool::new(false));
    let pacer_h = engine.pacer.spawn_worker_with_sender(
        Arc::clone(&pacer_sd),
        move |_, _| {
            pc_cl.fetch_add(1, Ordering::Relaxed);
        },
        || {},
    );

    let client = Ipv4Addr::new(198, 51, 100, 99);
    let server = Ipv4Addr::new(172, 28, 0, 10);
    let mut scratch = vec![0u8; 4096];

    // 3WHS with fast RTT (5 ms) -> exercises MicroPacer fast-RTT bounds during ServerHello slicing
    let mut syn = craft_ipv4_tcp_packet(
        client,
        52100,
        server,
        443,
        1000,
        0,
        TCP_SYN,
        65535,
        54,
        &ts_and_sack_win,
        &[],
    );
    engine.process_packet(&mut syn, &mut scratch, 100, |_, _| true);

    let mut synack = craft_ipv4_tcp_packet(
        server,
        443,
        client,
        52100,
        5000,
        1001,
        TCP_SYN | TCP_ACK,
        65160,
        64,
        &ts_and_sack_win,
        &[],
    );
    engine.process_packet(&mut synack, &mut scratch, 102, |_, _| true);

    let mut ack = craft_ipv4_tcp_packet(
        client,
        52100,
        server,
        443,
        1001,
        5001,
        TCP_ACK,
        65535,
        54,
        &ts_and_sack_win,
        &[],
    );
    engine.process_packet(&mut ack, &mut scratch, 107, |_, _| true);

    let ch = build_client_hello_fixture("example.com", true, 256);
    let mut ch_pkt = craft_ipv4_tcp_packet(
        client,
        52100,
        server,
        443,
        1001,
        5001,
        TCP_ACK | TCP_PSH,
        65535,
        54,
        &ts_and_sack_win,
        &ch,
    );
    engine.process_packet(&mut ch_pkt, &mut scratch, 110, |_, _| true);

    // Outbound ServerHello (>= 160 bytes) -> enqueues slices into attached `MicroPacer`!
    let mut sh_payload = vec![
        0x16, 0x03, 0x03, 0x01, 0x20, 0x02, 0x00, 0x01, 0x1c, 0x03, 0x03,
    ];
    sh_payload.resize(300, 0x42);
    let mut sh_pkt = craft_ipv4_tcp_packet(
        server,
        443,
        client,
        52100,
        5001,
        1001 + ch.len() as u32,
        TCP_ACK | TCP_PSH,
        65160,
        64,
        &ts_and_sack_win,
        &sh_payload,
    );
    let sh_verdict = engine.process_packet(&mut sh_pkt, &mut scratch, 115, |_, _| true);
    assert!(matches!(
        sh_verdict,
        NfVerdict::AcceptAltered { .. } | NfVerdict::AcceptAlteredWithMark { .. }
    ));
    pacer_sd.store(true, Ordering::Relaxed);
    pacer_h.join().unwrap();
    assert!(paced_count.load(Ordering::Relaxed) >= 1);

    // Advance flow to RstGuardTable via sweep after outbound burst shaping idle, then drop forged post-handshake FIN (H6)!
    let mut app_ack = craft_ipv4_tcp_packet(
        client,
        52100,
        server,
        443,
        1001 + ch.len() as u32,
        5001 + sh_payload.len() as u32,
        TCP_ACK,
        65535,
        54,
        &ts_and_sack_win,
        &[],
    );
    let _ = engine.process_packet(&mut app_ack, &mut scratch, 125, |_, _| true);
    let _ = engine.sweep_expired_flows(30_000);

    // Forged middlebox post-handshake FIN without TSopt and shifted TTL=61 -> Dropped by RstGuardEntry!
    let mut forged_post_fin = craft_ipv4_tcp_packet(
        client,
        52100,
        server,
        443,
        1001 + ch.len() as u32,
        5001 + sh_payload.len() as u32,
        TCP_FIN | TCP_ACK,
        0,
        61,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut forged_post_fin, &mut scratch, 30_010, |_, _| true),
        NfVerdict::Drop
    );

    // Auto-ban direct-IP TLS scanner (`MissingOrIpSni`) and foreign SNI scanner (`ForeignSni`)
    for (idx, bad_sni) in [(0u16, "172.28.0.10"), (1u16, "scanner-probe.invalid")] {
        let sc_ip = Ipv4Addr::new(185, 220, 101, 20 + idx as u8);
        let p = 53000 + idx;
        let mut s1 =
            craft_ipv4_tcp_packet(sc_ip, p, server, 443, 10, 0, TCP_SYN, 64240, 52, &[], &[]);
        engine.process_packet(&mut s1, &mut scratch, 31_000, |_, _| true);
        let bad_ch = build_client_hello_fixture(bad_sni, false, 64);
        let mut p1 = craft_ipv4_tcp_packet(
            sc_ip,
            p,
            server,
            443,
            11,
            1,
            TCP_ACK | TCP_PSH,
            64240,
            52,
            &[],
            &bad_ch,
        );
        let _ = engine.process_packet(&mut p1, &mut scratch, 31_010, |_, _| true);
        // Subsequent packet from banned scanner is immediately dropped!
        let mut s2 = craft_ipv4_tcp_packet(
            sc_ip,
            p + 100,
            server,
            443,
            20,
            0,
            TCP_SYN,
            64240,
            52,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut s2, &mut scratch, 31_020, |_, _| true),
            NfVerdict::Drop
        );
    }

    // 5. `run_frontier_cli` full lifecycle with observability + L4 relay + external_shutdown
    let dir = make_temp_dir("cli_daemon");
    let cfg_path = dir.join("frontier_test.yaml");
    fs::write(
        &cfg_path,
        r#"
log_level: "warn"
nfqueue:
  enabled: false
  auto_nft: false
observability:
  enabled: true
  listen: "127.0.0.1:0"
proxy_protocol:
  relay:
    enabled: true
    listen: "127.0.0.1:0"
    upstream: "127.0.0.1:9"
"#,
    )
    .unwrap();

    assert_eq!(
        frontier::run_frontier_cli(vec!["frontier".into(), "--bad-unknown-flag".into()], None),
        ExitCode::FAILURE
    );
    assert_eq!(
        frontier::run_frontier_cli(
            vec![
                "frontier".into(),
                "-config".into(),
                "/nonexistent/frontier.yaml".into()
            ],
            None
        ),
        ExitCode::FAILURE
    );

    let ext_sd = Arc::new(AtomicBool::new(false));
    let ext_sd_trigger = Arc::clone(&ext_sd);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        ext_sd_trigger.store(true, Ordering::Relaxed);
    });
    let code = frontier::run_frontier_cli(
        vec![
            "frontier".into(),
            "-config".into(),
            cfg_path.to_string_lossy().into_owned(),
            "--log-level".into(),
            "error".into(),
        ],
        Some(ext_sd),
    );
    assert_eq!(code, ExitCode::SUCCESS);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_h13_stateless_raw_syn_scanner_masscan_zmap_linux_and_windows_autoban() {
    let mut cfg = AppConfig::default();
    cfg.ban.enabled = true;
    cfg.ban.auto_ban_enabled = true;
    cfg.ban.stateless_syn_strikes = 1;
    let engine = FrontierEngine::new(cfg);

    let server = Ipv4Addr::new(172, 28, 0, 10);
    let mut scratch = vec![0u8; 4096];

    // 1. Linux masscan/zmap scanner: raw SYN TTL=235 (255 - 20 hops), unsolicited OS kernel RST TTL=44 (64 - 20 hops, delta=191)
    let linux_scanner = Ipv4Addr::new(198, 51, 100, 175);
    let mut syn1 = craft_ipv4_tcp_packet(
        linux_scanner,
        44123,
        server,
        443,
        900_001,
        0,
        TCP_SYN,
        1024,
        235,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut syn1, &mut scratch, 100, |_, _| true),
        NfVerdict::Accept
    );
    let mut sa1 = craft_ipv4_tcp_packet(
        server,
        443,
        linux_scanner,
        44123,
        50_001,
        900_002,
        TCP_SYN | TCP_ACK,
        64240,
        64,
        &[],
        &[],
    );
    let _ = engine.process_packet(&mut sa1, &mut scratch, 102, |_, _| true);

    let mut rst1 = craft_ipv4_tcp_packet(
        linux_scanner,
        44123,
        server,
        443,
        900_002,
        0,
        frontier::packet::TCP_RST,
        0,
        44,
        &[],
        &[],
    );
    // H13 passes the OS RST through once to close HAProxy's SYN_RECV socket, auto-bans on 1st strike,
    // and MUST NOT inflate H2 (spoofed_rst_dropped) or threat_level!
    assert_eq!(
        engine.process_packet(&mut rst1, &mut scratch, 115, |_, _| true),
        NfVerdict::Accept
    );
    assert_eq!(
        engine
            .metrics
            .anomaly_stateless_syn_scanner
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        engine.metrics.anomaly_spoofed_rst.load(Ordering::Relaxed),
        0
    );
    assert_eq!(engine.heuristics.threat_level(), 0);
    assert_eq!(engine.flows.len(), 0);

    // Next packet from linux_scanner is immediately dropped by BanManager!
    let mut syn1_next = craft_ipv4_tcp_packet(
        linux_scanner,
        44124,
        server,
        443,
        900_100,
        0,
        TCP_SYN,
        1024,
        235,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut syn1_next, &mut scratch, 120, |_, _| true),
        NfVerdict::Drop
    );

    // 2. Windows raw-SYN scanner: raw SYN TTL=245 (255 - 10 hops), Windows OS kernel RST TTL=118 (128 - 10 hops, delta=127)
    let win_scanner = Ipv4Addr::new(203, 0, 113, 199);
    let mut syn2 = craft_ipv4_tcp_packet(
        win_scanner,
        55100,
        server,
        443,
        700_001,
        0,
        TCP_SYN,
        1024,
        245,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut syn2, &mut scratch, 200, |_, _| true),
        NfVerdict::Accept
    );
    let mut rst2 = craft_ipv4_tcp_packet(
        win_scanner,
        55100,
        server,
        443,
        700_002,
        0,
        frontier::packet::TCP_RST,
        0,
        118,
        &[],
        &[],
    );
    assert_eq!(
        engine.process_packet(&mut rst2, &mut scratch, 210, |_, _| true),
        NfVerdict::Accept
    );
    assert_eq!(
        engine
            .metrics
            .anomaly_stateless_syn_scanner
            .load(Ordering::Relaxed),
        2
    );

    let mut cur_cfg = engine.config.read().unwrap().clone();
    let bans_snap = engine
        .bans
        .snapshot(&cur_cfg.ban, 0, frontier::ban::now_unix_ms());
    assert!(
        bans_snap
            .active_bans
            .iter()
            .any(|b| b.source == "auto_stateless_syn" && b.is_auto)
    );
    assert!(
        bans_snap
            .suspects
            .iter()
            .any(|s| s.kind == "stateless_syn_scanner" && s.sample.contains("d=191"))
    );

    let prom = engine
        .metrics
        .render_prometheus_full(0, 0, bans_snap.active_count, 2, 0, 0, 0);
    assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"stateless_syn_scanner\"} 2"));

    let logs = engine.metrics.recent_logs(16);
    assert!(
        logs.iter()
            .any(|l| l.category == "SCANNER" && l.message.contains("d=191"))
    );

    // 3. Hot-reload runtime patch toggles `detect_stateless_syn_scanner` and `stateless_syn_strikes`
    let patch = frontier::config::RuntimeConfigPatch {
        detect_stateless_syn_scanner: Some(false),
        stateless_syn_strikes: Some(2),
        ..Default::default()
    };
    cur_cfg.apply_patch(patch).unwrap();
    assert!(!cur_cfg.heuristics.detect_stateless_syn_scanner);
    assert_eq!(cur_cfg.ban.stateless_syn_strikes, 2);
}

#[test]
fn test_forensics_segmented_spool_legacy_migration_decisions_reflex_and_playbook_api() {
    use frontier::forensics::{
        FFLAG_ANOMALY_TSOPT, FFLAG_ECH, FFLAG_H2, FFLAG_POST_HS, FFLAG_SACK, FFLAG_TSOPT,
        ForensicKind, unix_ms_to_ymd,
    };
    use frontier::packet::TcpOsClass;

    let base = make_temp_dir("forensics_segmented");
    let dir = base.join("forensics");
    let dec_dir = base.join("decisions");
    let reflex_path = base.join("reflex-state.json");
    let playbook_path = base.join("playbook.json");

    // Pre-seed 4 legacy daily files + leftover active.jsonl to verify startup migration & quota pruning
    fs::create_dir_all(&dir).unwrap();
    for old_day in ["2026-01-01", "2026-01-02", "2026-01-03", "2026-01-04"] {
        fs::write(
            dir.join(format!("forensics-{old_day}.jsonl")),
            b"{\"id\":1,\"ts_ms\":1700000000000,\"kind\":\"handshake_ok\",\"is_anomaly\":false,\"client_ip\":\"1.1.1.1\",\"subnet\":\"1.1.1.0/24\",\"os\":\"Apple\",\"syn_ttl\":55,\"anomaly_ttl\":0,\"delta_ttl\":0,\"syn_rtt_ms\":12,\"synack_win\":24,\"shaped_bytes\":600,\"retransmits\":0,\"ja4_bucket\":2}\n",
        )
        .unwrap();
    }
    assert_eq!(unix_ms_to_ymd(1_700_000_000_000), "2023-11-14");

    let mut cfg = AppConfig::default();
    cfg.forensics.enabled = true;
    cfg.forensics.dir = dir.to_string_lossy().into_owned();
    cfg.forensics.max_disk_mb = 8;
    cfg.forensics.max_files = 4;
    cfg.forensics.ok_sample_rate = 2;
    cfg.forensics.flush_interval_ms = 250;
    cfg.forensics.segment_rotate_secs = 60;
    cfg.forensics.segment_max_mb = 8;
    cfg.heuristics.persist_path = Some(reflex_path.to_string_lossy().into_owned());
    cfg.heuristics.playbook_path = Some(playbook_path.to_string_lossy().into_owned());
    cfg.observability.api_token = Some("api-tok".into());
    cfg.alerts.telegram_bot_token = Some("tg-secret".into());

    assert_eq!(cfg.forensics.resolved_decisions_dir(), dec_dir);
    let engine = FrontierEngine::new(cfg.clone());

    // Emit forensic records + trigger operational reflex decisions (`dec`)
    for i in 0..4u8 {
        engine.forensics.record_hot(
            &cfg.forensics,
            ForensicKind::HandshakeOk,
            Ipv4Addr::new(93, 184, 10, 10 + i).into(),
            TcpOsClass::Apple,
            Some(ConcreteStrategy::MultiSlice),
            54,
            0,
            18,
            24,
            1200,
            0,
            3,
            FFLAG_TSOPT | FFLAG_SACK | FFLAG_H2 | FFLAG_ECH | FFLAG_ANOMALY_TSOPT,
            Some("example.com"),
            &[],
        );
    }

    for b in [6_200u32, 14_880u32] {
        engine.forensics.record_hot(
            &cfg.forensics,
            ForensicKind::ByteBudgetFreeze,
            Ipv4Addr::new(198, 51, 100, 22).into(),
            TcpOsClass::LinuxAndroid,
            Some(ConcreteStrategy::SingleHole),
            52,
            0,
            29,
            24,
            b,
            3,
            5,
            FFLAG_TSOPT | FFLAG_SACK | FFLAG_POST_HS,
            Some("ws.example.com"),
            &[],
        );
    }
    let _ = engine.heuristics.observe_byte_budget_freeze(
        Ipv4Addr::new(198, 51, 100, 22),
        ConcreteStrategy::SingleHole,
        6_200,
        &cfg.heuristics,
        1_000,
    );
    let _ = engine.heuristics.check_spoofed_rst(
        Ipv4Addr::new(198, 51, 100, 22),
        51,
        61,
        ConcreteStrategy::DisorderReverse,
        &cfg.heuristics,
        1_200,
    );

    engine.forensics.record_hot(
        &cfg.forensics,
        ForensicKind::SpoofedRst,
        Ipv4Addr::new(198, 51, 100, 22).into(),
        TcpOsClass::Apple,
        Some(ConcreteStrategy::DisorderReverse),
        51,
        61,
        22,
        24,
        0,
        1,
        4,
        FFLAG_TSOPT | FFLAG_POST_HS,
        Some("example.com"),
        &[],
    );

    engine.forensics.record_hot(
        &cfg.forensics,
        ForensicKind::StatelessSynScanner,
        Ipv4Addr::new(203, 0, 113, 88).into(),
        TcpOsClass::RawScanner,
        None,
        235,
        44,
        0,
        24,
        0,
        0,
        0,
        0,
        None,
        b"SYN_TTL=235 RST_TTL=44 d=191",
    );

    for (ip_last, payload) in [
        (11u8, &b"SSH-2.0-Go\r\n"[..]),
        (
            12u8,
            &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0xaa, 0xbb][..],
        ),
        (13u8, &b"GET /.env HTTP/1.1\r\n"[..]),
        (14u8, &[0x05, 0x01, 0x00][..]),
        (15u8, &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02][..]),
        (16u8, &[][..]),
    ] {
        engine.forensics.record_hot(
            &cfg.forensics,
            ForensicKind::ScannerPayload,
            Ipv4Addr::new(203, 0, 113, ip_last).into(),
            TcpOsClass::Unknown,
            None,
            55,
            0,
            0,
            0,
            payload.len() as u32,
            0,
            0,
            0,
            None,
            payload,
        );
    }

    assert!(ForensicKind::ScannerPayload.is_scanner());
    assert!(ForensicKind::ByteBudgetFreeze.is_handshake_failure());

    let sd = Arc::new(AtomicBool::new(false));
    let worker_h =
        frontier::forensics::spawn_forensics_worker(Arc::clone(&engine), Arc::clone(&sd));
    let (api_addr, api_h) = frontier::api::spawn_api_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&engine),
        Arc::new(LiveNftTelemetry::new("frontier", false)),
        Arc::clone(&sd),
    )
    .unwrap();

    for _ in 0..30 {
        if engine.forensics.total_recorded.load(Ordering::Relaxed) >= 10 {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }

    // Seal active segments via POST /api/v1/forensics/seal
    let (seal_code, seal_body) = send_raw_http(
        api_addr,
        "POST /api/v1/forensics/seal HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(seal_code, 200);
    let seal_json: serde_json::Value = serde_json::from_str(&seal_body).unwrap();
    assert!(
        seal_json["sealed_forensic_segment"]
            .as_str()
            .unwrap()
            .starts_with("seg-")
    );
    assert!(
        seal_json["sealed_decision_segment"]
            .as_str()
            .unwrap()
            .starts_with("dec-")
    );

    // Query GET /api/v1/forensics/status
    let (code, status_body) = send_raw_http(
        api_addr,
        "GET /api/v1/forensics/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(code, 200);
    let st_json: serde_json::Value = serde_json::from_str(&status_body).unwrap();
    assert!(st_json["sealed_forensic_segments"].as_u64().unwrap() <= 4);
    assert!(st_json["sealed_decision_segments"].as_u64().unwrap() >= 1);
    assert!(st_json["decisions_recorded"].as_u64().unwrap() >= 2);

    // Query GET /api/v1/decisions
    let (dec_code, dec_body) = send_raw_http(
        api_addr,
        "GET /api/v1/decisions HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(dec_code, 200);
    let dec_json: serde_json::Value = serde_json::from_str(&dec_body).unwrap();
    assert!(dec_json["dec_seq"].as_u64().unwrap() >= 2);
    assert!(!dec_json["decisions"].as_array().unwrap().is_empty());

    // Push StrategyPlaybook via PUT /api/v1/playbook & read back via GET /api/v1/playbook
    let pb_payload = r#"{"version":5,"based_on_dec_hwm":2,"source":"frontier-analytics","rules":[{"cidr":"198.51.100.0/24","asn":64512,"as_org":"Carrier","allowed_strategies_mask":48,"preferred_strategy":"record_guillotine","force_128k_boost":true}]}"#;
    let put_req = format!(
        "PUT /api/v1/playbook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pb_payload}",
        pb_payload.len()
    );
    let (pb_code, _) = send_raw_http(api_addr, &put_req);
    assert_eq!(pb_code, 200);
    assert!(playbook_path.is_file());

    let (pb_get_code, pb_get_body) = send_raw_http(
        api_addr,
        "GET /api/v1/playbook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(pb_get_code, 200);
    assert!(pb_get_body.contains("record_guillotine"));

    // Query GET /api/v1/forensics/export?limit=5&anomalies_only=true
    let (exp_code, exp_ndjson) = send_raw_http(
        api_addr,
        "GET /api/v1/forensics/export?limit=5&anomalies_only=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(exp_code, 200);
    let exp_lines: Vec<&str> = exp_ndjson.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(exp_lines.len(), 5);
    assert!(exp_lines.iter().all(|l| l.contains("\"is_anomaly\":true")));

    // Verify token masking in GET /api/v1/config
    let (cfg_code, cfg_body) = send_raw_http(
        api_addr,
        "GET /api/v1/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer api-tok\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(cfg_code, 200);
    assert!(cfg_body.contains("\"telegram_bot_token\":\"***\""));

    sd.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(api_addr);
    api_h.join().unwrap();
    worker_h.join().unwrap();

    // Graceful shutdown must persist reflex-state.json!
    assert!(reflex_path.is_file());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_four_new_strategies_guillotine_checkerboard_paws_teardown_and_window_cascade() {
    use frontier::config::StrategyMode;
    use frontier::packet::build_tcp_paws_alert_decoy_ip;

    let server = Ipv4Addr::new(172, 28, 0, 10);
    let mut scratch = vec![0u8; 4096];

    // Helper: coalesced TLS 1.3 ServerHello (90B) + CCS (1B) + EncryptedExtensions (180B) + Finished (60B)
    let mut sh_flight = vec![0x6b; 351];
    sh_flight[0..9].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 90, 0x02, 0x00, 0x00, 86]);
    sh_flight[95..101].copy_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    sh_flight[101..106].copy_from_slice(&[0x17, 0x03, 0x03, 0x00, 180]);
    sh_flight[286..291].copy_from_slice(&[0x17, 0x03, 0x03, 0x00, 60]);

    // 1. PawsTeardown: TSopt client gets Full-Server-TTL (64) 7B TLS Alert decoy on ServerHello AND every 4 KiB burst;
    //    Windows non-TSopt client automatically falls back to calibrated low TTL (10)!
    {
        let mut cfg = AppConfig::default();
        cfg.desync.strategy = StrategyMode::PawsTeardown;
        cfg.desync.outbound_shaping_bytes = 32_768;
        cfg.desync.outbound_shaping_packets = 16;
        let engine = FrontierEngine::new(cfg);

        // 1a. TSopt Apple/Linux client (`SYN TTL = 51` -> 13 hops, TSopt present)
        let ts_client = Ipv4Addr::new(198, 51, 100, 41);
        let ts_syn_opts = [2, 4, 5, 180, 1, 1, 8, 10, 0, 1, 2, 3, 0, 0, 0, 0, 4, 2];
        let mut syn = craft_ipv4_tcp_packet(
            ts_client,
            51001,
            server,
            443,
            1_000,
            0,
            TCP_SYN,
            65535,
            51,
            &ts_syn_opts,
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 10, |_, _| true);
        let mut sa = craft_ipv4_tcp_packet(
            server,
            443,
            ts_client,
            51001,
            8_000,
            1_001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 12, |_, _| true);

        let ch = build_client_hello_fixture("example.com", true, 640);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            ts_client,
            51001,
            server,
            443,
            1_001,
            8_001,
            TCP_ACK | TCP_PSH,
            512,
            51,
            &[],
            &ch,
        );
        let _ = engine.process_packet(&mut ch_pkt, &mut scratch, 25, |_, _| true);

        let sh_ts_opts = [1, 1, 8, 10, 0x20, 0x00, 0x10, 0x00, 0, 1, 2, 3];
        let mut sh_pkt = craft_ipv4_tcp_packet(
            server,
            443,
            ts_client,
            51001,
            8_001,
            1_641,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &sh_ts_opts,
            &sh_flight,
        );
        let mut sh_injected: Vec<Vec<u8>> = Vec::new();
        let v_sh = engine.process_packet(&mut sh_pkt, &mut scratch, 30, |seg, _| {
            sh_injected.push(seg.to_vec());
            true
        });
        assert!(matches!(v_sh, NfVerdict::AcceptAltered { .. }));
        // First injected packet must be the 7-byte TLS Alert (`15 03 03 00 02 01 00`) at FULL SERVER TTL = 64!
        let decoy0 = &sh_injected[0];
        let m0 = parse_ip_tcp(decoy0).unwrap();
        assert_eq!(
            m0.ttl, 64,
            "TSopt client must receive Full-TTL PAWS Alert decoy"
        );
        assert_eq!(
            &decoy0[m0.payload_offset..m0.total_len],
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]
        );
        let decoy_tsval = u32::from_be_bytes([
            decoy0[m0.l3_header_len + 24],
            decoy0[m0.l3_header_len + 25],
            decoy0[m0.l3_header_len + 26],
            decoy0[m0.l3_header_len + 27],
        ]);
        assert!(
            (0x2000_1000u32.wrapping_sub(decoy_tsval) as i32) > 1,
            "shifted TSval must be strictly stale in signed 32-bit RFC 7323 PAWS arithmetic"
        );

        // Post-handshake burst crossing 4,096 B must emit a fresh periodic 4 KiB PAWS TLS-Alert decoy!
        let decoys_before = engine.metrics.decoys_injected.load(Ordering::Relaxed);
        let mut burst_seq = 8_001 + sh_flight.len() as u32;
        let app_frame = vec![0x42; 1200];
        for i in 0..4u64 {
            let mut app_pkt = craft_ipv4_tcp_packet(
                server,
                443,
                ts_client,
                51001,
                burst_seq,
                1_641,
                TCP_ACK | TCP_PSH,
                512,
                64,
                &sh_ts_opts,
                &app_frame,
            );
            burst_seq += app_frame.len() as u32;
            let _ = engine.process_packet(&mut app_pkt, &mut scratch, 40 + i, |_, _| true);
        }
        assert!(
            engine.metrics.decoys_injected.load(Ordering::Relaxed) > decoys_before,
            "crossing 4 KiB during shaping_outbound must emit periodic PAWS TLS-Alert decoy"
        );

        // 1b. Windows client WITHOUT TSopt (`SYN TTL = 115` -> 13 hops from 128) must fall back to low TTL = 10 (never 64!),
        //     and IPv6 packet with TSopt must also work cleanly.
        let win_sh = craft_ipv4_tcp_packet(
            server,
            443,
            Ipv4Addr::new(198, 51, 100, 99),
            51002,
            9_000,
            2_000,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &[],
            &sh_flight,
        );
        let win_meta = parse_ip_tcp(&win_sh).unwrap();
        let (_, win_ttl, win_paws) =
            build_tcp_paws_alert_decoy_ip(&win_sh, &win_meta, false, 115, &mut scratch).unwrap();
        assert_eq!(
            win_ttl, 10,
            "non-TSopt Windows client must use low hop-limited TTL"
        );
        assert!(!win_paws);
        // Short LAN hop (`TTL = 63` -> 1 hop) without TSopt returns None so local peer never sees un-PAWSed Alert
        assert!(
            build_tcp_paws_alert_decoy_ip(&win_sh, &win_meta, false, 63, &mut scratch).is_none()
        );

        let v6_sh = craft_ipv6_tcp_packet(
            "2001:db8::1".parse().unwrap(),
            443,
            "2001:db8::2".parse().unwrap(),
            51003,
            9_000,
            2_000,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &sh_ts_opts,
            &sh_flight,
        );
        let v6_meta = parse_ip_tcp(&v6_sh).unwrap();
        let (_, v6_ttl, v6_paws) =
            build_tcp_paws_alert_decoy_ip(&v6_sh, &v6_meta, true, 54, &mut scratch).unwrap();
        assert_eq!(v6_ttl, 64);
        assert!(v6_paws);
    }

    // 2. RecordGuillotine & PacedCheckerboard with live MicroPacer worker attached:
    //    verifies post-handshake `handle_outbound_burst_shaping` micro-paces slices (`micro_paced_slices > 0`)!
    for mode in [
        StrategyMode::RecordGuillotine,
        StrategyMode::PacedCheckerboard,
    ] {
        let mut cfg = AppConfig::default();
        cfg.desync.strategy = mode;
        cfg.desync.micro_pacing_enabled = true;
        cfg.desync.outbound_shaping_bytes = 16_384;
        cfg.desync.outbound_shaping_packets = 8;
        let engine = FrontierEngine::new(cfg);

        let pacer_sd = Arc::new(AtomicBool::new(false));
        let paced_count = Arc::new(AtomicUsize::new(0));
        let pc_clone = Arc::clone(&paced_count);
        let pacer_h = engine.pacer.spawn_worker_with_sender(
            Arc::clone(&pacer_sd),
            move |_pkt, _dst| {
                pc_clone.fetch_add(1, Ordering::Relaxed);
            },
            || {},
        );

        let cli = Ipv4Addr::new(203, 0, 113, 77);
        let mut syn = craft_ipv4_tcp_packet(
            cli,
            52010,
            server,
            443,
            3_000,
            0,
            TCP_SYN,
            65535,
            54,
            &[2, 4, 5, 180, 4, 2],
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 100, |_, _| true);
        let mut sa = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            52010,
            7_000,
            3_001,
            TCP_SYN | TCP_ACK,
            64240,
            64,
            &[3, 3, 7],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 102, |_, _| true);
        let ch = build_client_hello_fixture("example.com", true, 600);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            cli,
            52010,
            server,
            443,
            3_001,
            7_001,
            TCP_ACK | TCP_PSH,
            512,
            54,
            &[],
            &ch,
        );
        let _ = engine.process_packet(&mut ch_pkt, &mut scratch, 115, |_, _| true);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            52010,
            7_001,
            3_601,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &[],
            &sh_flight,
        );
        let _ = engine.process_packet(&mut sh_pkt, &mut scratch, 120, |_, _| true);

        let paced_after_sh = engine.metrics.micro_paced_slices.load(Ordering::Relaxed);
        assert!(paced_after_sh >= 1);

        // Coalesced post-handshake WebSocket TLS ApplicationData records (`0x17 0x03 0x03`)
        let mut ws_burst = vec![0x39; 900];
        ws_burst[0..5].copy_from_slice(&[0x17, 0x03, 0x03, 0x01, 0x90]); // 400B record [0..405)
        ws_burst[405..410].copy_from_slice(&[0x17, 0x03, 0x03, 0x01, 0xea]); // 490B record [405..900)
        let mut burst_pkt = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            52010,
            7_001 + sh_flight.len() as u32,
            3_601,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &[],
            &ws_burst,
        );
        let v_b = engine.process_packet(&mut burst_pkt, &mut scratch, 125, |_, _| true);
        assert!(matches!(v_b, NfVerdict::AcceptAltered { .. }));
        assert!(
            engine.metrics.micro_paced_slices.load(Ordering::Relaxed) > paced_after_sh,
            "shaping_outbound must micro-pace slices under {mode:?}"
        );

        thread::sleep(Duration::from_millis(8));
        pacer_sd.store(true, Ordering::Relaxed);
        pacer_h.join().unwrap();
        assert!(paced_count.load(Ordering::Relaxed) >= 2);
    }

    // 3. WindowCascade: 3-stage zero-drop inbound client window cascade (`SYN+ACK 3..5B` -> `Stage-2` -> `Stage-3` -> `Accept` with 0 SACK holes!)
    //    + outbound idempotent real-byte TCP sequence overlap + banned-scanner sweep exclusion!
    {
        let mut cfg = AppConfig::default();
        cfg.desync.strategy = StrategyMode::WindowCascade;
        cfg.ban.enabled = true;
        cfg.ban.auto_ban_enabled = true;
        cfg.ban.non_tls_strikes = 1;
        let engine = FrontierEngine::new(cfg);

        let cli = Ipv4Addr::new(198, 51, 100, 144);
        let mut syn = craft_ipv4_tcp_packet(
            cli,
            53001,
            server,
            443,
            4_000,
            0,
            TCP_SYN,
            65535,
            55,
            &[2, 4, 5, 180, 4, 2],
            &[],
        );
        let _ = engine.process_packet(&mut syn, &mut scratch, 200, |_, _| true);

        // Server SYN+ACK with wscale=6 (`unit = 64B`, typical iOS/macOS) -> clamped to 3..5 bytes!
        let mut sa = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            53001,
            10_000,
            4_001,
            TCP_SYN | TCP_ACK,
            65535,
            64,
            &[3, 3, 6],
            &[],
        );
        let _ = engine.process_packet(&mut sa, &mut scratch, 202, |_, _| true);
        let win1 = parse_ip_tcp(&sa).unwrap().window as usize;
        assert!((3..=5).contains(&win1));

        let ch = build_client_hello_fixture("example.com", true, 560);
        // Stage 1: Client sends [0..win1)
        let mut seg1 = craft_ipv4_tcp_packet(
            cli,
            53001,
            server,
            443,
            4_001,
            10_001,
            TCP_ACK | TCP_PSH,
            512,
            55,
            &[],
            &ch[..win1],
        );
        assert_eq!(
            engine.process_packet(&mut seg1, &mut scratch, 210, |_, _| true),
            NfVerdict::Accept
        );

        // Server empty ACK #1 -> Stage-2 cascade window (`cascade_stage 0 -> 1`)
        let mut ack1 = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            53001,
            10_001,
            4_001 + win1 as u32,
            TCP_ACK,
            512,
            64,
            &[],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut ack1, &mut scratch, 212, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        // Stage 2: Client sends [win1..72)
        let mut seg2 = craft_ipv4_tcp_packet(
            cli,
            53001,
            server,
            443,
            4_001 + win1 as u32,
            10_001,
            TCP_ACK | TCP_PSH,
            512,
            55,
            &[],
            &ch[win1..72],
        );
        assert_eq!(
            engine.process_packet(&mut seg2, &mut scratch, 218, |_, _| true),
            NfVerdict::Accept
        );

        // Server empty ACK #2 -> Stage-3 cascade window (`cascade_stage 1 -> 2`, cutting right inside SNI!)
        let mut ack2 = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            53001,
            10_001,
            4_073,
            TCP_ACK,
            512,
            64,
            &[],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut ack2, &mut scratch, 220, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        // Stage 3+4: Client sends remaining [72..) -> WindowCascade accepts IN-ORDER with ZERO raw inbound SACK slices!
        let mut seg3 = craft_ipv4_tcp_packet(
            cli,
            53001,
            server,
            443,
            4_073,
            10_001,
            TCP_ACK | TCP_PSH,
            512,
            55,
            &[],
            &ch[72..],
        );
        let mut inbound_raw = 0usize;
        let v_seg3 = engine.process_packet(&mut seg3, &mut scratch, 226, |_, _| {
            inbound_raw += 1;
            true
        });
        assert_eq!(
            v_seg3,
            NfVerdict::Accept,
            "completed 3-stage WindowCascade must pass inbound ClientHello with 0 excised SACK holes"
        );
        assert_eq!(inbound_raw, 0);

        // Outbound ServerHello under WindowCascade must emit idempotent real-byte overlapping slices
        // where every overlapping sequence position matches `sh_flight[offset]` byte-for-byte!
        let mut sh_pkt = craft_ipv4_tcp_packet(
            server,
            443,
            cli,
            53001,
            10_001,
            4_001 + ch.len() as u32,
            TCP_ACK | TCP_PSH,
            512,
            64,
            &[],
            &sh_flight,
        );
        let mut out_raw: Vec<Vec<u8>> = Vec::new();
        let v_sh = engine.process_packet(&mut sh_pkt, &mut scratch, 230, |seg, _| {
            out_raw.push(seg.to_vec());
            true
        });
        let (NfVerdict::AcceptAltered { new_len }
        | NfVerdict::AcceptAlteredWithMark { new_len, .. }) = v_sh
        else {
            panic!("expected outbound WindowCascade ServerHello slice");
        };
        let mut reassembled = vec![None::<u8>; sh_flight.len()];
        let mut overlap_bytes_verified = 0usize;
        let m_seg1 = parse_ip_tcp(&sh_pkt[..new_len]).unwrap();
        for (i, &b) in sh_pkt[m_seg1.payload_offset..new_len].iter().enumerate() {
            reassembled[i] = Some(b);
        }
        for seg in &out_raw {
            let m = parse_ip_tcp(seg).unwrap();
            let rel_off = m.seq.wrapping_sub(10_001) as usize;
            for (k, &b) in seg[m.payload_offset..m.total_len].iter().enumerate() {
                if let Some(prev_b) = reassembled[rel_off + k] {
                    assert_eq!(
                        prev_b,
                        b,
                        "idempotent sequence overlap must carry identical real byte at offset {}",
                        rel_off + k
                    );
                    overlap_bytes_verified += 1;
                }
                reassembled[rel_off + k] = Some(b);
            }
        }
        assert!(overlap_bytes_verified >= 12);
        let final_bytes: Vec<u8> = reassembled.into_iter().map(|x| x.unwrap()).collect();
        assert_eq!(final_bytes, sh_flight);

        // Banned-scanner sweep check: scanner opens 2 sockets, sends non-TLS garbage on #1 -> auto-banned,
        // socket #2 expires 30s later -> must NOT increment anomaly_post_ch_blackhole!
        let scanner = Ipv4Addr::new(198, 51, 100, 222);
        for p in [60001u16, 60002u16] {
            let mut s_syn = craft_ipv4_tcp_packet(
                scanner,
                p,
                server,
                443,
                1_000,
                0,
                TCP_SYN,
                64240,
                52,
                &[],
                &[],
            );
            let _ = engine.process_packet(&mut s_syn, &mut scratch, 300, |_, _| true);
            let mut s_sa = craft_ipv4_tcp_packet(
                server,
                443,
                scanner,
                p,
                5_000,
                1_001,
                TCP_SYN | TCP_ACK,
                64240,
                64,
                &[],
                &[],
            );
            let _ = engine.process_packet(&mut s_sa, &mut scratch, 301, |_, _| true);
            let mut c_ack = craft_ipv4_tcp_packet(
                scanner,
                p,
                server,
                443,
                1_001,
                5_001,
                TCP_ACK,
                512,
                52,
                &[],
                &[],
            );
            let _ = engine.process_packet(&mut c_ack, &mut scratch, 305, |_, _| true);
        }
        let mut garbage = craft_ipv4_tcp_packet(
            scanner,
            60001,
            server,
            443,
            1_001,
            5_001,
            TCP_ACK | TCP_PSH,
            512,
            52,
            &[],
            b"GET /.env HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert_eq!(
            engine.process_packet(&mut garbage, &mut scratch, 310, |_, _| true),
            NfVerdict::Drop
        );
        let post_ch_before = engine
            .metrics
            .anomaly_post_ch_blackhole
            .load(Ordering::Relaxed);
        engine.sweep_expired_flows(40_000);
        assert_eq!(
            engine
                .metrics
                .anomaly_post_ch_blackhole
                .load(Ordering::Relaxed),
            post_ch_before,
            "already-banned scanner's stranded sockets must not pollute post_ch_blackhole!"
        );
    }

    // 4. Verify `enabled_strategies` config validation, patch, and masked polymorphic bandit selection
    {
        let mut cfg = AppConfig::default();
        assert_eq!(cfg.desync.enabled_strategies.len(), 12);
        assert_eq!(cfg.desync.enabled_strategy_mask(), 0x0FFF);
        assert!(
            cfg.apply_patch(frontier::config::RuntimeConfigPatch {
                enabled_strategies: Some(vec![]),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            cfg.apply_patch(frontier::config::RuntimeConfigPatch {
                enabled_strategies: Some(vec!["unknown_strat".into()]),
                ..Default::default()
            })
            .is_err()
        );
        cfg.apply_patch(frontier::config::RuntimeConfigPatch {
            enabled_strategies: Some(vec![
                "record_guillotine".into(),
                "paced_checkerboard".into(),
            ]),
            ..Default::default()
        })
        .unwrap();
        let mask = cfg.desync.enabled_strategy_mask();
        assert_eq!(
            mask,
            (1u16 << (ConcreteStrategy::RecordGuillotine as u8))
                | (1u16 << (ConcreteStrategy::PacedCheckerboard as u8))
        );
        let engine = FrontierEngine::new(cfg.clone());
        for i in 0..16u8 {
            let pick = engine.heuristics.recommend_strategy_masked(
                Ipv4Addr::new(198, 51, 100, i),
                &cfg.heuristics,
                mask,
                1_000 + i as u64,
            );
            assert!(matches!(
                pick,
                ConcreteStrategy::RecordGuillotine | ConcreteStrategy::PacedCheckerboard
            ));
        }
    }

    // 5. Verify S9..S12 (DecoyFreeMicroslice, CcsAckGate, JitterFrameMorph, InorderRecordStep) & H14..H18 end-to-end!
    {
        for mode in [
            StrategyMode::DecoyFreeMicroslice,
            StrategyMode::CcsAckGate,
            StrategyMode::JitterFrameMorph,
            StrategyMode::InorderRecordStep,
        ] {
            let mut cfg = AppConfig::default();
            cfg.desync.strategy = mode;
            cfg.desync.randomize = true;
            cfg.desync.micro_pacing_enabled = true;
            cfg.desync.outbound_shaping_bytes = 32_768;
            let engine = FrontierEngine::new(cfg);
            let pacer_sd = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let pacer_h = engine.pacer.spawn_worker_with_sender(
                std::sync::Arc::clone(&pacer_sd),
                |_, _| {},
                || {},
            );
            let mut scratch = vec![0u8; 4096];
            let c_ip = Ipv4Addr::new(198, 51, 100, 10 + mode as u8);
            let t_ip = Ipv4Addr::new(172, 28, 0, 10);

            let mut syn = craft_ipv4_tcp_packet(
                c_ip,
                54000,
                t_ip,
                443,
                1000,
                0,
                TCP_SYN,
                64240,
                54,
                &[0x03, 0x03, 0x07, 0x01],
                &[],
            );
            let mut synack = craft_ipv4_tcp_packet(
                t_ip,
                443,
                c_ip,
                54000,
                9000,
                1001,
                TCP_SYN | TCP_ACK,
                65160,
                64,
                &[0x03, 0x03, 0x07, 0x01],
                &[],
            );
            let ch_raw = build_client_hello_fixture("example.com", true, 512);
            let mut ch = craft_ipv4_tcp_packet(
                c_ip,
                54000,
                t_ip,
                443,
                1001,
                9001,
                TCP_ACK | TCP_PSH,
                1024,
                54,
                &[],
                &ch_raw,
            );
            let sh_flight = frontier::tls::build_server_hello_flight_fixture(380);
            let mut sh = craft_ipv4_tcp_packet(
                t_ip,
                443,
                c_ip,
                54000,
                9001,
                1001 + ch_raw.len() as u32,
                TCP_ACK | TCP_PSH,
                4096,
                64,
                &[],
                &sh_flight,
            );
            // Post-handshake outbound application data burst (1200B coalesced TLS records) to exercise S9..S12 burst shaping & MicroPacer!
            let mut app_burst_payload = Vec::with_capacity(1200);
            for rec_len in [280u16, 420, 485] {
                app_burst_payload.extend_from_slice(&[
                    0x17,
                    0x03,
                    0x03,
                    (rec_len >> 8) as u8,
                    rec_len as u8,
                ]);
                app_burst_payload.resize(app_burst_payload.len() + rec_len as usize, 0x5a);
            }
            let mut app_burst = craft_ipv4_tcp_packet(
                t_ip,
                443,
                c_ip,
                54000,
                9001 + sh_flight.len() as u32,
                1001 + ch_raw.len() as u32,
                TCP_ACK | TCP_PSH,
                4096,
                64,
                &[],
                &app_burst_payload,
            );
            engine.process_packet(&mut syn, &mut scratch, 1, |_, _| true);
            engine.process_packet(&mut synack, &mut scratch, 2, |_, _| true);
            let _ = engine.process_packet(&mut ch, &mut scratch, 3, |_, _| true);
            let _ = engine.process_packet(&mut sh, &mut scratch, 5, |_, _| true);
            let _ = engine.process_packet(&mut app_burst, &mut scratch, 8, |_, _| true);
            pacer_sd.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = pacer_h.join();
            if matches!(
                mode,
                StrategyMode::DecoyFreeMicroslice | StrategyMode::InorderRecordStep
            ) {
                assert_eq!(
                    engine
                        .metrics
                        .decoys_injected
                        .load(std::sync::atomic::Ordering::Relaxed),
                    0,
                    "{mode:?} must inject 0 fake decoys"
                );
            }
        }

        // H14 (Decoy TTL overreach), H15 (rwnd clamp), H16 (ACK ahead of SND.NXT), H17 (correlated probe), H18 (incomplete TLS drip)
        let mut cfg = AppConfig::default();
        cfg.desync.strategy = StrategyMode::MultiSlice;
        cfg.desync.outbound_shaping_bytes = 32_768;
        let engine = FrontierEngine::new(cfg);
        let mut scratch = vec![0u8; 4096];
        let t_ip = Ipv4Addr::new(172, 28, 0, 10);

        // Flow A: H16 (ACK ahead of SND.NXT) + H15 (rwnd <= 256B with wscale=7)
        let ip_a = Ipv4Addr::new(198, 18, 40, 11);
        let mut syn_a = craft_ipv4_tcp_packet(
            ip_a,
            55001,
            t_ip,
            443,
            2000,
            0,
            TCP_SYN,
            64240,
            56,
            &[0x03, 0x03, 0x07, 0x01],
            &[],
        );
        let mut synack_a = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_a,
            55001,
            5000,
            2001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x03, 0x03, 0x07, 0x01],
            &[],
        );
        let ch_raw = build_client_hello_fixture("example.com", true, 512);
        let mut ch_a = craft_ipv4_tcp_packet(
            ip_a,
            55001,
            t_ip,
            443,
            2001,
            5001,
            TCP_ACK | TCP_PSH,
            1024,
            56,
            &[],
            &ch_raw,
        );
        engine.process_packet(&mut syn_a, &mut scratch, 10, |_, _| true);
        engine.process_packet(&mut synack_a, &mut scratch, 12, |_, _| true);
        engine.process_packet(&mut ch_a, &mut scratch, 15, |_, _| true);

        // Middlebox clamps client TCP.Window = 1 (128B effective) twice -> H15!
        // AND middlebox injected 220B rogue HTTP 302 redirect so client ACKs 5001 + 220 = 5221 -> H16!
        let mut ack_clamped_1 =
            craft_ipv4_tcp_packet(ip_a, 55001, t_ip, 443, 2513, 5001, TCP_ACK, 1, 56, &[], &[]);
        let mut ack_clamped_2_ahead =
            craft_ipv4_tcp_packet(ip_a, 55001, t_ip, 443, 2513, 5221, TCP_ACK, 1, 56, &[], &[]);
        engine.process_packet(&mut ack_clamped_1, &mut scratch, 18, |_, _| true);
        engine.process_packet(&mut ack_clamped_2_ahead, &mut scratch, 20, |_, _| true);
        let snap1 = engine.metrics.snapshot(0, 1, 1, 0);
        assert_eq!(snap1.anomalies.rwnd_zero_clamp, 1);
        assert_eq!(snap1.anomalies.ack_ahead_of_snd_nxt, 1);

        // Flow B: H17 Coordinated cross-subnet follow-up probe arriving 300ms after Flow A's H16 block!
        let probe_ip = Ipv4Addr::new(198, 18, 99, 77);
        let mut syn_p = craft_ipv4_tcp_packet(
            probe_ip,
            55002,
            t_ip,
            443,
            3000,
            0,
            TCP_SYN,
            1024,
            245, // RawScanner SYN signature
            &[],
            &[],
        );
        let mut ch_p = craft_ipv4_tcp_packet(
            probe_ip,
            55002,
            t_ip,
            443,
            3001,
            6001,
            TCP_ACK | TCP_PSH,
            1024,
            245,
            &[],
            &ch_raw,
        );
        engine.process_packet(&mut syn_p, &mut scratch, 300, |_, _| true);
        let vp = engine.process_packet(&mut ch_p, &mut scratch, 320, |_, _| true);
        assert!(matches!(vp, NfVerdict::AcceptWithMark { .. }));
        let snap2 = engine.metrics.snapshot(0, 2, 1, 0);
        assert!(snap2.anomalies.correlated_followup_probe >= 1);

        // Flow C: H18 Slowloris/drip incomplete TLS ClientHello scanner (sends 5B < 24B window and expires)
        let drip_ip = Ipv4Addr::new(198, 18, 88, 5);
        let mut syn_d = craft_ipv4_tcp_packet(
            drip_ip,
            55003,
            t_ip,
            443,
            4000,
            0,
            TCP_SYN,
            64240,
            52,
            &[],
            &[],
        );
        let mut synack_d = craft_ipv4_tcp_packet(
            t_ip,
            443,
            drip_ip,
            55003,
            7000,
            4001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[],
            &[],
        );
        let mut drip_pkt = craft_ipv4_tcp_packet(
            drip_ip,
            55003,
            t_ip,
            443,
            4001,
            7001,
            TCP_ACK | TCP_PSH,
            64240,
            52,
            &[],
            &[0x16, 0x03, 0x01, 0x02, 0x00],
        );
        engine.process_packet(&mut syn_d, &mut scratch, 400, |_, _| true);
        engine.process_packet(&mut synack_d, &mut scratch, 405, |_, _| true);
        engine.process_packet(&mut drip_pkt, &mut scratch, 410, |_, _| true);
        engine.sweep_expired_flows(50_000);
        let snap3 = engine.metrics.snapshot(0, 3, 1, 0);
        assert_eq!(snap3.anomalies.incomplete_ch_drip, 1);

        // Flow D: H14 Decoy TTL overreach (authentic-TTL client RST 7ms after ServerHello decoy)
        let ix_client = Ipv4Addr::new(198, 18, 70, 9);
        let mut syn_ix = craft_ipv4_tcp_packet(
            ix_client,
            55004,
            t_ip,
            443,
            8000,
            0,
            TCP_SYN,
            64240,
            55,
            &[0x08, 0x0a, 1, 2, 3, 4, 0, 0, 0, 0, 0x01, 0x01],
            &[],
        );
        let mut synack_ix = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ix_client,
            55004,
            9500,
            8001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x08, 0x0a, 5, 6, 7, 8, 1, 2, 3, 4, 0x01, 0x01],
            &[],
        );
        let mut ch_ix = craft_ipv4_tcp_packet(
            ix_client,
            55004,
            t_ip,
            443,
            8001,
            9501,
            TCP_ACK | TCP_PSH,
            64240,
            55,
            &[0x08, 0x0a, 1, 2, 3, 5, 5, 6, 7, 8, 0x01, 0x01],
            &ch_raw,
        );
        let mut sh_ix = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ix_client,
            55004,
            9501,
            8001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[0x08, 0x0a, 5, 6, 7, 9, 1, 2, 3, 5, 0x01, 0x01],
            &frontier::tls::build_server_hello_flight_fixture(360),
        );
        let mut rst_ix = craft_ipv4_tcp_packet(
            ix_client,
            55004,
            t_ip,
            443,
            8001 + ch_raw.len() as u32,
            9501,
            frontier::packet::TCP_RST,
            0,
            55, // authentic client TTL!
            &[],
            &[],
        );
        engine.process_packet(&mut syn_ix, &mut scratch, 600, |_, _| true);
        engine.process_packet(&mut synack_ix, &mut scratch, 605, |_, _| true);
        engine.process_packet(&mut ch_ix, &mut scratch, 610, |_, _| true);
        engine.process_packet(&mut sh_ix, &mut scratch, 615, |_, _| true);
        engine.process_packet(&mut rst_ix, &mut scratch, 622, |_, _| true);
        let snap4 = engine.metrics.snapshot(0, 4, 1, 0);
        assert_eq!(snap4.anomalies.decoy_ttl_overreach, 1);
        let prom = engine.metrics.render_prometheus(0, 4, 1, 0);
        assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"decoy_ttl_overreach\"} 1"));
        assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"rwnd_zero_clamp\"} 1"));
        assert!(prom.contains("frontier_dpi_anomalies_total{kind=\"ack_ahead_of_snd_nxt\"} 1"));

        // Flow E: Regression guard — once post-handshake outbound burst shaping has begun (`shaped_outbound_bytes > 0`),
        // a closing client `FIN+ACK` / `ACK` ahead of `server_max_snd_nxt` (e.g. after kernel conntrack ceiling bypass)
        // must NEVER trigger a false H16 (`ack_ahead_of_snd_nxt`), and nft ceiling must cover 128K Boost (`>= 448`).
        let mut nft_cfg = AppConfig::default();
        nft_cfg.desync.outbound_shaping_bytes = 65_536;
        nft_cfg.desync.outbound_shaping_packets = 48;
        let nft_rendered = frontier::nft::render_nft_table(&nft_cfg);
        assert!(nft_rendered.contains("ct packets >= 448 accept"));

        let h2_client = Ipv4Addr::new(198, 18, 71, 25);
        let mut syn_h2 = craft_ipv4_tcp_packet(
            h2_client,
            55005,
            t_ip,
            443,
            11000,
            0,
            TCP_SYN,
            64240,
            56,
            &[],
            &[],
        );
        let mut synack_h2 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            h2_client,
            55005,
            21000,
            11001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[],
            &[],
        );
        let mut ch_h2 = craft_ipv4_tcp_packet(
            h2_client,
            55005,
            t_ip,
            443,
            11001,
            21001,
            TCP_ACK | TCP_PSH,
            64240,
            56,
            &[],
            &ch_raw,
        );
        let sh_h2_buf = frontier::tls::build_server_hello_flight_fixture(320);
        let mut sh_h2 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            h2_client,
            55005,
            21001,
            11001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[],
            &sh_h2_buf,
        );
        let mut post_hs_data = craft_ipv4_tcp_packet(
            t_ip,
            443,
            h2_client,
            55005,
            21001 + sh_h2_buf.len() as u32,
            11001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[],
            &[0x17, 0x03, 0x03, 0x00, 0x60][..]
                .iter()
                .copied()
                .chain(std::iter::repeat_n(0x42, 96))
                .collect::<Vec<u8>>(),
        );
        let mut late_ack = craft_ipv4_tcp_packet(
            h2_client,
            55005,
            t_ip,
            443,
            11001 + ch_raw.len() as u32,
            21001 + sh_h2_buf.len() as u32 + 4096, // ahead due to kernel bypass after streaming started
            TCP_ACK,
            64240,
            56,
            &[],
            &[],
        );
        let mut late_fin_ack = craft_ipv4_tcp_packet(
            h2_client,
            55005,
            t_ip,
            443,
            11001 + ch_raw.len() as u32,
            21001 + sh_h2_buf.len() as u32 + 8192,
            frontier::packet::TCP_FIN | TCP_ACK,
            64240,
            56,
            &[],
            &[],
        );
        engine.process_packet(&mut syn_h2, &mut scratch, 700, |_, _| true);
        engine.process_packet(&mut synack_h2, &mut scratch, 705, |_, _| true);
        engine.process_packet(&mut ch_h2, &mut scratch, 710, |_, _| true);
        engine.process_packet(&mut sh_h2, &mut scratch, 715, |_, _| true);
        engine.process_packet(&mut post_hs_data, &mut scratch, 720, |_, _| true);
        engine.process_packet(&mut late_ack, &mut scratch, 725, |_, _| true);
        engine.process_packet(&mut late_fin_ack, &mut scratch, 730, |_, _| true);
        let snap5 = engine.metrics.snapshot(0, 4, 1, 0);
        assert_eq!(
            snap5.anomalies.ack_ahead_of_snd_nxt, 1,
            "post-handshake streaming ACK/FIN+ACK must not false-positive H16"
        );
        let live_logs = engine.metrics.recent_logs(100);
        assert!(live_logs.iter().any(|l| l.message.contains("H14:")));
        assert!(live_logs.iter().any(|l| l.message.contains("H15:")));
        assert!(live_logs.iter().any(|l| l.message.contains("H16:")));
        assert!(live_logs.iter().any(|l| l.message.contains("H17:")));
        assert!(live_logs.iter().any(|l| l.message.contains("H18:")));
        {
            let mut mem_fcfg = engine.config.read().unwrap().forensics.clone();
            mem_fcfg.enabled = true;
            mem_fcfg.dir.clear();
            let _ = engine.forensics.flush_pending(&mem_fcfg);
            let exported = String::from_utf8(engine.forensics.export_jsonl(&mem_fcfg, 100, true))
                .expect("utf8 jsonl");
            assert!(exported.contains("decoy_ttl_overreach"));
            assert!(exported.contains("rwnd_zero_clamp"));
            assert!(exported.contains("ack_ahead_of_snd_nxt"));
        }

        // Exercise causal_fallback_chain across all DpiAnomalyKind root-cause classes & all 12 strategies
        for s in ConcreteStrategy::ALL {
            for kind in [
                frontier::heuristics::DpiAnomalyKind::SpoofedRstDropped,
                frontier::heuristics::DpiAnomalyKind::SpoofedFinDropped,
                frontier::heuristics::DpiAnomalyKind::SynAckBlackhole,
                frontier::heuristics::DpiAnomalyKind::HoleRetransmitStall,
                frontier::heuristics::DpiAnomalyKind::PostClientHelloBlackhole,
                frontier::heuristics::DpiAnomalyKind::ByteBudgetFreeze,
                frontier::heuristics::DpiAnomalyKind::PepProxyDetected,
                frontier::heuristics::DpiAnomalyKind::DecoyTtlOverreach,
                frontier::heuristics::DpiAnomalyKind::MiddleboxRwndThrottle,
                frontier::heuristics::DpiAnomalyKind::SpoofedPayloadAckDesync,
                frontier::heuristics::DpiAnomalyKind::CoordinatedFollowupProbe,
                frontier::heuristics::DpiAnomalyKind::IncompleteChDripScanner,
            ] {
                let _ = frontier::heuristics::causal_fallback_chain(s, kind);
            }
        }
    }
}

#[test]
fn test_v1_1_teardown_anomalies_reflex_persistence_and_ban_variants() {
    use frontier::ban::{BanSource, SniRouteMode, SuspectKind};
    use frontier::config::StrategyMode;
    use frontier::forensics::ForensicKind;
    use frontier::packet::{TCP_FIN, TCP_RST};

    // 1. Exhaustively exercise all ForensicKind, BanSource, SuspectKind, and SniRouteMode helpers
    for fk in [
        ForensicKind::Empty,
        ForensicKind::HandshakeOk,
        ForensicKind::BurstShapedOk,
        ForensicKind::QuicProtected,
        ForensicKind::SynAckBlackhole,
        ForensicKind::PostChBlackhole,
        ForensicKind::HoleStall,
        ForensicKind::ByteBudgetFreeze,
        ForensicKind::SpoofedRst,
        ForensicKind::SpoofedFin,
        ForensicKind::StatelessSynScanner,
        ForensicKind::CloakedProbe,
        ForensicKind::ScannerPayload,
        ForensicKind::DecoyOverreach,
        ForensicKind::RwndThrottle,
        ForensicKind::AckAheadInjection,
        ForensicKind::CorrelatedProbe,
        ForensicKind::IncompleteChDrip,
    ] {
        assert!(!fk.as_str().is_empty());
        let _ = (fk.is_anomaly(), fk.is_scanner(), fk.is_handshake_failure());
    }

    let base_cfg = AppConfig::default();
    for bs in [
        BanSource::Manual,
        BanSource::AutoNonTls,
        BanSource::AutoMissingSni,
        BanSource::AutoForeignSni,
        BanSource::AutoSynFlood,
        BanSource::AutoStatelessSyn,
        BanSource::AutoIncompleteTls,
        BanSource::StaticConfig,
    ] {
        assert!(!bs.as_str().is_empty());
        let _ = bs.is_auto();
    }
    for sk in [
        SuspectKind::NonTlsPayload,
        SuspectKind::MissingOrIpSni,
        SuspectKind::ForeignSni,
        SuspectKind::SynFlood,
        SuspectKind::StatelessSynScanner,
        SuspectKind::IncompleteTlsDrip,
    ] {
        assert!(!sk.as_str().is_empty());
        assert!(!sk.default_reason().is_empty());
        let _ = (sk.to_ban_source(), sk.threshold(&base_cfg.ban));
    }
    for rm in [
        SniRouteMode::Desync,
        SniRouteMode::FastPath,
        SniRouteMode::Foreign,
    ] {
        assert!(!rm.as_str().is_empty());
    }

    // 2. BanManager permanent & expiring IP/CIDR bans, overwrite, expiry eviction, and Hosting geo-hint retro-ban
    {
        let mut cfg = AppConfig::default();
        cfg.ban.incomplete_ch_strikes = 2;
        let engine = FrontierEngine::new(cfg.clone());
        let _ = engine
            .bans
            .ban_manual("198.51.100.10", 5, "temp-ip", 1_000)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("198.51.100.10", 0, "perm-ip-overwrite", 2_000)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("198.51.100.11", 2, "expiring-ip", 1_000)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("203.0.113.0/24", 2, "expiring-cidr", 1_000)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("203.0.113.0/24", 5, "updated-cidr", 1_500)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("2001:db8:abcd::/48", 0, "perm-v6-cidr", 2_000)
            .unwrap();
        // Trigger expiry cleanup on next insert at t = 10_000
        let _ = engine
            .bans
            .ban_manual("198.51.100.12", 60, "fresh-ip", 10_000)
            .unwrap();
        let _ = engine
            .bans
            .ban_manual("192.0.2.0/24", 60, "fresh-cidr", 10_000)
            .unwrap();
        let bsnap = engine.bans.snapshot(&cfg.ban, 0, 10_500);
        assert!(
            bsnap
                .active_bans
                .iter()
                .any(|b| b.is_cidr && b.remaining_secs.is_none())
        );
        assert!(
            bsnap
                .active_bans
                .iter()
                .any(|b| !b.is_cidr && b.remaining_secs.is_none())
        );
        assert!(engine.bans.active_ban_count(10_500) >= 4);
    }

    // 3. HeuristicsEngine reflex-state persistence round-trip (`save_reflex_state_if_dirty` & `load_reflex_state`)
    {
        let tmp_dir =
            std::env::temp_dir().join(format!("frontier_reflex_cov_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let reflex_file = tmp_dir.join("reflex-state.json");
        std::fs::write(&reflex_file, b"{corrupt-json").unwrap();

        let cfg = AppConfig::default();
        let engine = FrontierEngine::new(cfg.clone());
        assert_eq!(engine.heuristics.load_reflex_state(&reflex_file), 0);
        assert!(
            !engine
                .heuristics
                .save_reflex_state_if_dirty(&reflex_file, false)
        );

        let ip1: std::net::IpAddr = "198.51.100.44".parse().unwrap();
        let ip2: std::net::IpAddr = "203.0.113.88".parse().unwrap();
        let _ = engine.heuristics.observe_decoy_overreach(
            ip1,
            ConcreteStrategy::MultiSlice,
            6,
            5,
            50,
            &cfg.heuristics,
            1_000,
        );
        let _ = engine.heuristics.observe_rwnd_throttle(
            ip1,
            ConcreteStrategy::DecoyFreeMicroslice,
            64,
            7,
            &cfg.heuristics,
            2_000,
        );
        let _ = engine
            .heuristics
            .observe_pep_coalescing(ip2, &cfg.heuristics, 3_000);
        let _ = engine.heuristics.observe_byte_budget_freeze(
            ip1,
            ConcreteStrategy::MultiSlice,
            20_480,
            &cfg.heuristics,
            3_100,
        );
        let _ = engine
            .heuristics
            .observe_incomplete_ch_drip(ip2, 5, 24, &cfg.heuristics, 3_500);
        let _ = engine
            .heuristics
            .observe_incomplete_ch_drip(ip2, 5, 24, &cfg.heuristics, 3_600);
        for step in 0..3u64 {
            let _ = engine
                .heuristics
                .observe_quic_stall(ip2, &cfg.heuristics, 4_000 + step * 50);
        }
        assert!(
            engine
                .heuristics
                .save_reflex_state_if_dirty(&reflex_file, false)
        );

        let restored = FrontierEngine::new(cfg.clone());
        let count = restored.heuristics.load_reflex_state(&reflex_file);
        assert!(count >= 2);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    // 4. Engine teardown & active-ACK branches:
    //    (a) H14 via `inspect_active_flow_ack` (`ahead == 7` decoy-length ACK right after decoy emission)
    //    (b) H16 via `inspect_authentic_teardown` (client `FIN+ACK` +400B ahead of `server_max_snd_nxt` before streaming)
    //    (c) H14 via `inspect_authentic_teardown` (authentic client `RST` while flow still in `self.flows` right after CH decoy)
    //    (d) H18 via `inspect_authentic_teardown` + `AutoIncompleteTls` ban (2 partial ClientHello drips closed with client `RST`)
    //    (e) H14 via `RstGuardTable` when `outbound_shaping_bytes == 0` + `inject_raw` failure fail-open fallback!
    {
        let mut cfg = AppConfig::default();
        cfg.desync.strategy = StrategyMode::MultiSlice;
        cfg.desync.outbound_shaping_bytes = 32_768;
        cfg.ban.enabled = true;
        cfg.ban.auto_ban_enabled = true;
        cfg.ban.incomplete_ch_strikes = 2;
        let engine = FrontierEngine::new(cfg.clone());
        let mut scratch = vec![0u8; 4096];
        let t_ip = Ipv4Addr::new(172, 28, 0, 10);
        let ch_raw = build_client_hello_fixture("example.com", true, 480);

        // (a) H14 via `inspect_active_flow_ack` (`ahead == 7`) + `rwnd_clamp_hits == 1` recovery reset (`lines 3015-3051, 3146-3152`)
        let ip_ack_decoy = Ipv4Addr::new(198, 19, 10, 21);
        let mut syn1 = craft_ipv4_tcp_packet(
            ip_ack_decoy,
            56001,
            t_ip,
            443,
            1000,
            0,
            TCP_SYN,
            64240,
            56,
            &[0x03, 0x03, 0x07, 0x01, 0x08, 0x0a, 0, 0, 1, 0, 0, 0, 0, 0],
            &[],
        );
        let mut sa1 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_ack_decoy,
            56001,
            4000,
            1001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x03, 0x03, 0x07, 0x01, 0x08, 0x0a, 0, 0, 2, 0, 0, 0, 1, 0],
            &[],
        );
        let mut ack_rtt1 = craft_ipv4_tcp_packet(
            ip_ack_decoy,
            56001,
            t_ip,
            443,
            1001,
            4001,
            TCP_ACK,
            1, // 1st clamped rwnd hit -> rwnd_clamp_hits = 1
            56,
            &[0x08, 0x0a, 0, 0, 1, 50, 0, 0, 2, 0, 0x01, 0x01],
            &[],
        );
        let mut ch1 = craft_ipv4_tcp_packet(
            ip_ack_decoy,
            56001,
            t_ip,
            443,
            1001,
            4001,
            TCP_ACK | TCP_PSH,
            1024, // healthy rwnd -> resets rwnd_clamp_hits from 1 back to 0!
            56,
            &[0x08, 0x0a, 0, 0, 1, 52, 0, 0, 2, 0, 0x01, 0x01],
            &ch_raw,
        );
        let mut sh1 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_ack_decoy,
            56001,
            4001,
            1001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[0x08, 0x0a, 0, 0, 2, 5, 0, 0, 1, 52, 0x01, 0x01],
            &frontier::tls::build_server_hello_flight_fixture(300),
        );
        // Client ACKs server_max_snd_nxt + 7 (7-byte ServerHello decoy leaked past IX!) within 4ms (syn_rtt_ms = 50ms)
        let mut ack_decoy = craft_ipv4_tcp_packet(
            ip_ack_decoy,
            56001,
            t_ip,
            443,
            1001 + ch_raw.len() as u32,
            4001 + 300 + 7,
            TCP_ACK,
            1024,
            56,
            &[0x08, 0x0a, 0, 0, 1, 56, 0, 0, 2, 5, 0x01, 0x01],
            &[],
        );
        engine.process_packet(&mut syn1, &mut scratch, 100, |_, _| true);
        engine.process_packet(&mut sa1, &mut scratch, 100, |_, _| true);
        engine.process_packet(&mut ack_rtt1, &mut scratch, 150, |_, _| true);
        engine.process_packet(&mut ch1, &mut scratch, 152, |_, _| true);
        engine.process_packet(&mut sh1, &mut scratch, 154, |_, _| true);
        engine.process_packet(&mut ack_decoy, &mut scratch, 158, |_, _| true);
        assert_eq!(
            engine
                .metrics
                .snapshot(0, 1, 1, 0)
                .anomalies
                .decoy_ttl_overreach,
            1
        );

        // (b) H16 via `inspect_authentic_teardown` (client `FIN+ACK` +420B ahead before any ServerHello/streaming)
        let ip_fin_h16 = Ipv4Addr::new(198, 19, 20, 31);
        let mut syn2 = craft_ipv4_tcp_packet(
            ip_fin_h16,
            56002,
            t_ip,
            443,
            2000,
            0,
            TCP_SYN,
            64240,
            54,
            &[],
            &[],
        );
        let mut sa2 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_fin_h16,
            56002,
            6000,
            2001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[],
            &[],
        );
        let mut ch2 = craft_ipv4_tcp_packet(
            ip_fin_h16,
            56002,
            t_ip,
            443,
            2001,
            6001,
            TCP_ACK | TCP_PSH,
            64240,
            54,
            &[],
            &ch_raw,
        );
        let mut fin_ahead = craft_ipv4_tcp_packet(
            ip_fin_h16,
            56002,
            t_ip,
            443,
            2001 + ch_raw.len() as u32,
            6001 + 420, // +420B transit rogue HTTP 302 redirect ACKed in client teardown FIN+ACK
            TCP_FIN | TCP_ACK,
            64240,
            54,
            &[],
            &[],
        );
        engine.process_packet(&mut syn2, &mut scratch, 200, |_, _| true);
        engine.process_packet(&mut sa2, &mut scratch, 205, |_, _| true);
        engine.process_packet(&mut ch2, &mut scratch, 210, |_, _| true);
        engine.process_packet(&mut fin_ahead, &mut scratch, 215, |_, _| true);
        assert_eq!(
            engine
                .metrics
                .snapshot(0, 1, 1, 0)
                .anomalies
                .ack_ahead_of_snd_nxt,
            1
        );

        // (c) H18 via `inspect_authentic_teardown` + `AutoIncompleteTls` auto-ban on 2nd strike (`lines 3266-3323`)
        let ip_drip_rst = Ipv4Addr::new(198, 19, 30, 41);
        for attempt in 0..2u16 {
            let sport = 56100 + attempt;
            let mut s = craft_ipv4_tcp_packet(
                ip_drip_rst,
                sport,
                t_ip,
                443,
                3000,
                0,
                TCP_SYN,
                64240,
                52,
                &[],
                &[],
            );
            let mut sa = craft_ipv4_tcp_packet(
                t_ip,
                443,
                ip_drip_rst,
                sport,
                7000,
                3001,
                TCP_SYN | TCP_ACK,
                65160,
                64,
                &[],
                &[],
            );
            let mut drip = craft_ipv4_tcp_packet(
                ip_drip_rst,
                sport,
                t_ip,
                443,
                3001,
                7001,
                TCP_ACK | TCP_PSH,
                64240,
                52,
                &[],
                &[0x16, 0x03, 0x01, 0x02, 0x00],
            );
            let mut rst = craft_ipv4_tcp_packet(
                ip_drip_rst,
                sport,
                t_ip,
                443,
                3006,
                7001,
                TCP_RST,
                0,
                52,
                &[],
                &[],
            );
            let base_t = 300 + (attempt as u64) * 50;
            engine.process_packet(&mut s, &mut scratch, base_t, |_, _| true);
            engine.process_packet(&mut sa, &mut scratch, base_t + 2, |_, _| true);
            engine.process_packet(&mut drip, &mut scratch, base_t + 5, |_, _| true);
            engine.process_packet(&mut rst, &mut scratch, base_t + 8, |_, _| true);
        }
        assert!(
            engine
                .metrics
                .snapshot(0, 1, 1, 0)
                .anomalies
                .incomplete_ch_drip
                >= 1
        );
        assert!(
            engine
                .bans
                .snapshot(&cfg.ban, 0, 999_999_999_999)
                .active_bans
                .iter()
                .any(|b| b.source == "auto_incomplete_tls")
        );

        // (d) `RstGuardTable` H14 (`outbound_shaping_bytes == 0`) + `inject_raw` failure fail-open fallback
        let mut cfg_guard = AppConfig::default();
        cfg_guard.desync.strategy = StrategyMode::MultiSlice;
        cfg_guard.desync.outbound_shaping_bytes = 0;
        cfg_guard.desync.outbound_shaping_packets = 0;
        let guard_engine = FrontierEngine::new(cfg_guard);
        let ip_guard = Ipv4Addr::new(198, 19, 40, 51);
        let mut syn_g = craft_ipv4_tcp_packet(
            ip_guard,
            56201,
            t_ip,
            443,
            5000,
            0,
            TCP_SYN,
            64240,
            55,
            &[],
            &[],
        );
        let mut sa_g = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_guard,
            56201,
            8000,
            5001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[],
            &[],
        );
        let mut ack_g = craft_ipv4_tcp_packet(
            ip_guard,
            56201,
            t_ip,
            443,
            5001,
            8001,
            TCP_ACK,
            64240,
            55,
            &[],
            &[],
        );
        let mut ch_g = craft_ipv4_tcp_packet(
            ip_guard,
            56201,
            t_ip,
            443,
            5001,
            8001,
            TCP_ACK | TCP_PSH,
            64240,
            55,
            &[],
            &ch_raw,
        );
        let sh_g_payload = frontier::tls::build_server_hello_flight_fixture(320);
        let mut sh_g_fail = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_guard,
            56201,
            8001,
            5001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[],
            &sh_g_payload,
        );
        guard_engine.process_packet(&mut syn_g, &mut scratch, 500, |_, _| true);
        guard_engine.process_packet(&mut sa_g, &mut scratch, 500, |_, _| true);
        guard_engine.process_packet(&mut ack_g, &mut scratch, 560, |_, _| true); // syn_rtt_ms = 60ms
        guard_engine.process_packet(&mut ch_g, &mut scratch, 562, |_, _| true);
        // First try ServerHello with failing raw socket -> fail-open `NfVerdict::Accept` (`raw_inject_err`)
        let v_fail = guard_engine.process_packet(&mut sh_g_fail, &mut scratch, 564, |_, _| false);
        assert!(matches!(
            v_fail,
            NfVerdict::Accept | NfVerdict::AcceptWithMark { .. }
        ));
        // Re-run flow cleanly to populate RstGuardTable (`outbound_shaping_bytes == 0`), then hit authentic RST 5ms later!
        let mut syn_g2 = craft_ipv4_tcp_packet(
            ip_guard,
            56202,
            t_ip,
            443,
            5000,
            0,
            TCP_SYN,
            64240,
            55,
            &[0x08, 0x0a, 1, 2, 3, 4, 0, 0, 0, 0, 0x01, 0x01],
            &[],
        );
        let mut sa_g2 = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_guard,
            56202,
            8000,
            5001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x08, 0x0a, 5, 6, 7, 8, 1, 2, 3, 4, 0x01, 0x01],
            &[],
        );
        let mut ack_g2 = craft_ipv4_tcp_packet(
            ip_guard,
            56202,
            t_ip,
            443,
            5001,
            8001,
            TCP_ACK,
            64240,
            55,
            &[0x08, 0x0a, 1, 2, 3, 5, 5, 6, 7, 8, 0x01, 0x01],
            &[],
        );
        let mut ch_g2 = craft_ipv4_tcp_packet(
            ip_guard,
            56202,
            t_ip,
            443,
            5001,
            8001,
            TCP_ACK | TCP_PSH,
            64240,
            55,
            &[0x08, 0x0a, 1, 2, 3, 6, 5, 6, 7, 8, 0x01, 0x01],
            &ch_raw,
        );
        let mut sh_g_ok = craft_ipv4_tcp_packet(
            t_ip,
            443,
            ip_guard,
            56202,
            8001,
            5001 + ch_raw.len() as u32,
            TCP_ACK | TCP_PSH,
            65160,
            64,
            &[0x08, 0x0a, 5, 6, 7, 9, 1, 2, 3, 6, 0x01, 0x01],
            &sh_g_payload,
        );
        let mut rst_g = craft_ipv4_tcp_packet(
            ip_guard,
            56202,
            t_ip,
            443,
            5001 + ch_raw.len() as u32,
            8001 + sh_g_payload.len() as u32,
            TCP_RST,
            0,
            55,
            &[],
            &[],
        );
        guard_engine.process_packet(&mut syn_g2, &mut scratch, 600, |_, _| true);
        guard_engine.process_packet(&mut sa_g2, &mut scratch, 600, |_, _| true);
        guard_engine.process_packet(&mut ack_g2, &mut scratch, 660, |_, _| true);
        guard_engine.process_packet(&mut ch_g2, &mut scratch, 662, |_, _| true);
        guard_engine.process_packet(&mut sh_g_ok, &mut scratch, 664, |_, _| true);
        guard_engine.process_packet(&mut rst_g, &mut scratch, 669, |_, _| true);
        assert_eq!(
            guard_engine
                .metrics
                .snapshot(0, 0, 1, 0)
                .anomalies
                .decoy_ttl_overreach,
            1
        );
    }

    // 5. `run_frontier_cli` with `nfqueue.enabled = true, auto_nft = false` -> graceful unprivileged exit (`ExitCode::FAILURE`)
    {
        let tmp_cfg =
            std::env::temp_dir().join(format!("frontier_nfq_cli_cov_{}.yaml", std::process::id()));
        std::fs::write(
            &tmp_cfg,
            "nfqueue:\n  enabled: true\n  auto_nft: false\nobservability:\n  enabled: false\nforensics:\n  enabled: false\nban:\n  persist_path: \"\"\nheuristics:\n  reflex_state_path: \"\"\n",
        )
        .unwrap();
        let code = frontier::run_frontier_cli(
            vec![
                "frontier".to_string(),
                "--config".to_string(),
                tmp_cfg.to_string_lossy().into_owned(),
            ],
            Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                true,
            ))),
        );
        assert_eq!(code, std::process::ExitCode::FAILURE);
        let _ = std::fs::remove_file(&tmp_cfg);
    }
}
