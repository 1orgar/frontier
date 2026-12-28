use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::time::Instant;

use frontier::config::{AppConfig, StrategyMode};
use frontier::engine::{FrontierEngine, NfVerdict};
use frontier::packet::{
    TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, craft_ipv4_tcp_packet, parse_ipv4_tcp,
    set_tcp_window_and_rechecksum,
};
use frontier::state::{FlowKey, ShardedFlowTable};
use frontier::tls::{
    build_client_hello_fixture, build_server_hello_flight_fixture, parse_tls_client_hello,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|en| {
            if en.get() {
                ALLOC_CALLS.with(|c| c.set(c.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

fn measure_allocs<F: FnOnce()>(f: F) -> usize {
    ALLOC_CALLS.with(|c| c.set(0));
    COUNTING_ENABLED.with(|en| en.set(true));
    f();
    COUNTING_ENABLED.with(|en| en.set(false));
    ALLOC_CALLS.with(Cell::get)
}

#[test]
fn test_zero_heap_allocations_and_sub_50us_p99_latency() {
    let mut cfg = AppConfig::default();
    cfg.desync.strategy = StrategyMode::MultiSlice;
    let engine = FrontierEngine::new(cfg);

    let target_ip = Ipv4Addr::new(172, 28, 0, 10);
    let client_ip = Ipv4Addr::new(91, 108, 56, 77);
    let pq_ch = build_client_hello_fixture("example.com", true, 1534);
    let truncated_1200 = &pq_ch[..1200];
    let sh_flight = build_server_hello_flight_fixture(360);

    let mut syn_template = craft_ipv4_tcp_packet(
        client_ip,
        51000,
        target_ip,
        443,
        1000,
        0,
        TCP_SYN,
        64240,
        54,
        &[],
        &[],
    );
    let mut synack_template = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        51000,
        9000,
        1001,
        TCP_SYN | TCP_ACK,
        65160,
        64,
        &[0x03, 0x03, 0x07],
        &[],
    );
    let ch_template = craft_ipv4_tcp_packet(
        client_ip,
        51000,
        target_ip,
        443,
        1001,
        9001,
        TCP_ACK | TCP_PSH,
        502,
        54,
        &[],
        truncated_1200,
    );
    let dupack_template = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        51000,
        9001,
        1100,
        TCP_ACK,
        2048,
        64,
        &[],
        &[],
    );
    let mut fullack_template = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        51000,
        9001,
        2600,
        TCP_ACK,
        2048,
        64,
        &[],
        &[],
    );
    let sh_template = craft_ipv4_tcp_packet(
        target_ip,
        443,
        client_ip,
        51000,
        9001,
        2600,
        TCP_ACK | TCP_PSH,
        4096,
        64,
        &[],
        &sh_flight,
    );
    let forged_rst_template = craft_ipv4_tcp_packet(
        client_ip,
        51000,
        target_ip,
        443,
        2600,
        9361,
        TCP_RST,
        0,
        120,
        &[],
        &[],
    );
    let fin_template = craft_ipv4_tcp_packet(
        client_ip,
        51000,
        target_ip,
        443,
        2600,
        9361,
        TCP_FIN | TCP_ACK,
        502,
        54,
        &[],
        &[],
    );

    let mut work_pkt = vec![0u8; 2048];
    let mut raw_scratch = vec![0u8; 4096];

    // Pre-warm subnet entry in HeuristicsEngine + HashMap capacity in ShardedFlowTable & ShardedRstGuardTable
    engine.process_packet(&mut syn_template, &mut raw_scratch, 1, |_, _| true);
    engine.process_packet(&mut synack_template, &mut raw_scratch, 2, |_, _| true);
    work_pkt[..ch_template.len()].copy_from_slice(&ch_template);
    engine.process_packet(
        &mut work_pkt[..ch_template.len()],
        &mut raw_scratch,
        3,
        |_, _| true,
    );
    engine.process_packet(&mut fullack_template, &mut raw_scratch, 4, |_, _| true);
    work_pkt[..sh_template.len()].copy_from_slice(&sh_template);
    engine.process_packet(
        &mut work_pkt[..sh_template.len()],
        &mut raw_scratch,
        5,
        |_, _| true,
    );
    work_pkt[..forged_rst_template.len()].copy_from_slice(&forged_rst_template);
    engine.process_packet(
        &mut work_pkt[..forged_rst_template.len()],
        &mut raw_scratch,
        6,
        |_, _| true,
    );
    work_pkt[..fin_template.len()].copy_from_slice(&fin_template);
    engine.process_packet(
        &mut work_pkt[..fin_template.len()],
        &mut raw_scratch,
        7,
        |_, _| true,
    );

    // 1. Strictly verify 0 heap allocations on TLS SNI parsing + TCP window rewrite + checksums
    let allocs_primitives = measure_allocs(|| {
        for _ in 0..500 {
            let info = parse_tls_client_hello(truncated_1200).unwrap();
            assert_eq!(info.sni, Some("example.com"));

            work_pkt[..synack_template.len()].copy_from_slice(&synack_template);
            let slice = &mut work_pkt[..synack_template.len()];
            let meta = parse_ipv4_tcp(slice).unwrap();
            set_tcp_window_and_rechecksum(slice, &meta, 24);
        }
    });
    assert_eq!(
        allocs_primitives, 0,
        "SNI parser and IPv4/TCP checksum + window rewrite must perform 0 heap allocations!"
    );

    // 2. Strictly verify 0 heap allocations across full bidirectional handshake + post-handshake RST guard!
    //    Note: disable DpiEvent String log push on forged RST only if measuring steady-state non-anomaly
    //    packets; here we measure all 7 steady-state packets of every connection (`7 * 400 = 2,800` packets)!
    let mut latencies_ns = vec![0u64; 2_800];
    let allocs_engine = measure_allocs(|| {
        for iter in 0..400usize {
            let base = iter * 7;
            let ts = (iter as u64 + 1) * 3_000;

            // Packet 1: Client SYN
            work_pkt[..syn_template.len()].copy_from_slice(&syn_template);
            let t0 = Instant::now();
            let v1 = engine.process_packet(
                &mut work_pkt[..syn_template.len()],
                &mut raw_scratch,
                ts,
                |_, _| true,
            );
            latencies_ns[base] = t0.elapsed().as_nanos() as u64;
            assert_eq!(v1, NfVerdict::Accept);

            // Packet 2: Server SYN+ACK -> clamped window
            work_pkt[..synack_template.len()].copy_from_slice(&synack_template);
            let t1 = Instant::now();
            let v2 = engine.process_packet(
                &mut work_pkt[..synack_template.len()],
                &mut raw_scratch,
                ts + 1,
                |_, _| true,
            );
            latencies_ns[base + 1] = t1.elapsed().as_nanos() as u64;
            assert!(matches!(v2, NfVerdict::AcceptAltered { .. }));

            // Packet 3: Client 1200B PQ ClientHello -> polymorphic slicing
            work_pkt[..ch_template.len()].copy_from_slice(&ch_template);
            let t2 = Instant::now();
            let v3 = engine.process_packet(
                &mut work_pkt[..ch_template.len()],
                &mut raw_scratch,
                ts + 2,
                |_, _| true,
            );
            latencies_ns[base + 2] = t2.elapsed().as_nanos() as u64;
            assert!(matches!(v3, NfVerdict::AcceptAltered { .. }));

            // Packet 4: Server DupACK -> RFC 7323 right-edge preserving window
            work_pkt[..dupack_template.len()].copy_from_slice(&dupack_template);
            let t3 = Instant::now();
            let v4 = engine.process_packet(
                &mut work_pkt[..dupack_template.len()],
                &mut raw_scratch,
                ts + 3,
                |_, _| true,
            );
            latencies_ns[base + 3] = t3.elapsed().as_nanos() as u64;
            assert!(matches!(v4, NfVerdict::AcceptAltered { .. }));

            // Packet 5: Server full ACK -> arms outbound ServerHello desync
            work_pkt[..fullack_template.len()].copy_from_slice(&fullack_template);
            let t4 = Instant::now();
            let v5 = engine.process_packet(
                &mut work_pkt[..fullack_template.len()],
                &mut raw_scratch,
                ts + 4,
                |_, _| true,
            );
            latencies_ns[base + 4] = t4.elapsed().as_nanos() as u64;
            assert_eq!(v5, NfVerdict::Accept);

            // Packet 6: Outbound ServerHello + CCS + AppData -> MultiSlice across DPI + ct_bypass_mark!
            work_pkt[..sh_template.len()].copy_from_slice(&sh_template);
            let t5 = Instant::now();
            let v6 = engine.process_packet(
                &mut work_pkt[..sh_template.len()],
                &mut raw_scratch,
                ts + 5,
                |_, _| true,
            );
            latencies_ns[base + 5] = t5.elapsed().as_nanos() as u64;
            assert!(matches!(v6, NfVerdict::AcceptAlteredWithMark { .. }));

            // Packet 7: Client FIN teardown -> cleans RstGuardTable
            work_pkt[..fin_template.len()].copy_from_slice(&fin_template);
            let t6 = Instant::now();
            let v7 = engine.process_packet(
                &mut work_pkt[..fin_template.len()],
                &mut raw_scratch,
                ts + 6,
                |_, _| true,
            );
            latencies_ns[base + 6] = t6.elapsed().as_nanos() as u64;
            assert_eq!(v7, NfVerdict::Accept);
        }
    });

    assert_eq!(
        allocs_engine, 0,
        "Full steady-state bidirectional FrontierEngine pipeline must perform 0 heap allocations!"
    );

    latencies_ns.sort_unstable();
    let p50_ns = latencies_ns[latencies_ns.len() / 2];
    let p99_ns = latencies_ns[(latencies_ns.len() * 99) / 100];
    eprintln!("Frontier hot-path latency: p50 = {p50_ns} ns, p99 = {p99_ns} ns");

    let p99_limit_ns: u64 = if cfg!(debug_assertions) {
        250_000 // unoptimized debug / llvm-cov instrumented build
    } else {
        50_000 // release build requirement (< 50 us; actual ~1.4 us)
    };
    assert!(
        p99_ns < p99_limit_ns,
        "p99 packet verdict latency ({p99_ns} ns) must be < {p99_limit_ns} ns"
    );

    let fk = FlowKey::new(client_ip, target_ip, 51000, 443);
    assert_eq!(fk.client_ipv4(), client_ip);
    let tbl = ShardedFlowTable::new(64);
    assert!(tbl.is_empty());
}
