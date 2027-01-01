use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::heuristics::DpiAnomalyKind;
use crate::polymorph::{
    ALL_PROFILE_NAMES, ConcreteStrategy, FIRST_GEN_SLOT, HybridProfile, NUM_GEN_SLOTS, NUM_PROFILES,
};

const LOG_RING_CAP: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficLogKind {
    Empty,
    DesyncApplied,
    ServerHelloDesynced,
    OutboundBurstShaped,
    HandshakeCompleted,
    FastpathBypass,
    ProberCloaked,
    QuicProtected,
    SpoofedRstDropped,
    SpoofedFinDropped,
    StatelessSynScanner,
    ReplayProbeCloaked,
    DecoyOverreachDetected,
    RwndThrottleDetected,
    AckAheadInjectionDetected,
    CorrelatedProbeCloaked,
    IncompleteChDripDetected,
    TransitTlsAlertDetected,
    UndersizedQuicInitialDropped,
    IpBanned,
    IpUnbanned,
    ConfigUpdated,
}

#[derive(Clone, Copy)]
struct CompactLogSlot {
    id: u64,
    unix_ms: u64,
    kind: TrafficLogKind,
    client_ip: IpAddr,
    sni_bytes: [u8; 40],
    sni_len: u8,
    strategy_idx: u8,
    hybrid_raw: u32,
    aux1: u16,
    aux2: u16,
}

impl Default for CompactLogSlot {
    fn default() -> Self {
        Self {
            id: 0,
            unix_ms: 0,
            kind: TrafficLogKind::Empty,
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            sni_bytes: [0; 40],
            sni_len: 0,
            strategy_idx: 0,
            hybrid_raw: u32::MAX,
            aux1: 0,
            aux2: 0,
        }
    }
}

struct LogRingInner {
    slots: Vec<CompactLogSlot>,
    head: usize,
    next_id: u64,
}

impl Default for LogRingInner {
    fn default() -> Self {
        Self {
            slots: vec![CompactLogSlot::default(); LOG_RING_CAP],
            head: 0,
            next_id: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveLogEntry {
    pub id: u64,
    pub unix_ms: u64,
    pub level: &'static str,
    pub category: &'static str,
    pub subnet: String,
    pub client_ip: Option<String>,
    pub sni: Option<String>,
    pub strategy: Option<String>,
    pub message: String,
}

#[derive(Default)]
pub struct MetricsRegistry {
    boot_instant: Option<Instant>,
    log_ring: Mutex<LogRingInner>,
    generative_slots: [AtomicU32; NUM_GEN_SLOTS],
    // Packet verdicts by direction
    pub in_accept: AtomicU64,
    pub in_altered: AtomicU64,
    pub in_bypass_mark: AtomicU64,
    pub in_drop_rst: AtomicU64,
    pub in_drop_banned: AtomicU64,

    pub out_accept: AtomicU64,
    pub out_altered: AtomicU64,
    pub out_bypass_mark: AtomicU64,

    // SNI & bidirectional desync actions
    pub sni_desync: AtomicU64,
    pub server_hello_desync: AtomicU64,
    pub outbound_burst_shaped_packets: AtomicU64,
    pub outbound_burst_shaped_bytes: AtomicU64,
    pub long_session_drift_pulses: AtomicU64,
    pub client_two_stage_splits: AtomicU64,
    pub sni_fastpath_bypass: AtomicU64,
    pub h2_alpn_seen: AtomicU64,
    pub cloaked_probes: AtomicU64,
    pub decoys_injected: AtomicU64,
    pub micro_paced_slices: AtomicU64,
    pub quic_protected_flows: AtomicU64,
    pub quic_passthrough_flows: AtomicU64,
    pub quic_standard_decoy_flows: AtomicU64,
    pub quic_multi_decoy_flows: AtomicU64,
    pub quic_fast_fallback_flows: AtomicU64,
    pub ech_handshakes: AtomicU64,

    // Raw socket injections
    pub raw_inject_ok: AtomicU64,
    pub raw_inject_err: AtomicU64,

    // Profile selections across all 32 profiles (12 base strategies + 4 anchors + 16 generative 4-phase hybrids)
    pub strategy_selected: [AtomicU64; NUM_PROFILES],
    pub strategy_completed: [AtomicU64; NUM_PROFILES],

    // PROXY protocol headers parsed / emitted
    pub proxy_proto_v1: AtomicU64,
    pub proxy_proto_v2: AtomicU64,
    pub l4_relay_connections: AtomicU64,

    // DPI anomaly counters
    pub anomaly_spoofed_rst: AtomicU64,
    pub anomaly_post_handshake_rst: AtomicU64,
    pub anomaly_spoofed_fin: AtomicU64,
    pub anomaly_syn_burst: AtomicU64,
    pub anomaly_synack_blackhole: AtomicU64,
    pub anomaly_post_ch_blackhole: AtomicU64,
    pub anomaly_hole_stall: AtomicU64,
    pub anomaly_active_probe: AtomicU64,
    pub anomaly_byte_freeze: AtomicU64,
    pub anomaly_censor_replay: AtomicU64,
    pub anomaly_os_mismatch: AtomicU64,
    pub anomaly_quic_circuit_open: AtomicU64,
    pub anomaly_pep_detected: AtomicU64,
    pub anomaly_stateless_syn_scanner: AtomicU64,
    pub anomaly_decoy_overreach: AtomicU64,
    pub anomaly_rwnd_throttle: AtomicU64,
    pub anomaly_ack_ahead_injection: AtomicU64,
    pub anomaly_correlated_probe: AtomicU64,
    pub anomaly_incomplete_ch_drip: AtomicU64,
    pub anomaly_synthetic_syn_options: AtomicU64,
    pub anomaly_syn_window: AtomicU64,
    pub anomaly_transit_tls_alert: AtomicU64,
    pub anomaly_split_scan_metronome: AtomicU64,
    pub anomaly_impossible_os_stack: AtomicU64,
    pub anomaly_undersized_quic_initial: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub uptime_secs: u64,
    pub active_flows: usize,
    pub rst_guards_active: usize,
    pub active_bans: usize,
    pub tracked_subnets: usize,
    pub threat_level: u8,
    pub syn_drops_kernel: u64,
    pub ban_drops_kernel: u64,
    pub packets: PacketCountersSnapshot,
    pub sni_routing: SniRoutingSnapshot,
    pub raw_injections: RawInjectSnapshot,
    pub strategies: [StrategyCounterSnapshot; NUM_PROFILES],
    pub proxy_protocol: ProxyProtoSnapshot,
    pub anomalies: AnomalyCountersSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketCountersSnapshot {
    pub inbound_accept: u64,
    pub inbound_altered: u64,
    pub inbound_bypass_mark: u64,
    pub inbound_dropped_spoofed_rst: u64,
    pub inbound_dropped_banned: u64,
    pub outbound_accept: u64,
    pub outbound_altered: u64,
    pub outbound_bypass_mark: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SniRoutingSnapshot {
    pub desync: u64,
    pub server_hello_desync: u64,
    pub outbound_burst_shaped_packets: u64,
    pub outbound_burst_shaped_bytes: u64,
    pub long_session_drift_pulses: u64,
    pub client_two_stage_splits: u64,
    pub fastpath_bypass: u64,
    pub h2_alpn_seen: u64,
    pub cloaked_probes: u64,
    pub decoys_injected: u64,
    pub micro_paced_slices: u64,
    pub quic_protected_flows: u64,
    pub quic_passthrough_flows: u64,
    pub quic_standard_decoy_flows: u64,
    pub quic_multi_decoy_flows: u64,
    pub quic_fast_fallback_flows: u64,
    pub ech_handshakes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RawInjectSnapshot {
    pub ok: u64,
    pub err: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StrategyCounterSnapshot {
    pub strategy: String,
    pub selected: u64,
    pub completed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyProtoSnapshot {
    pub v1_parsed_or_sent: u64,
    pub v2_parsed_or_sent: u64,
    pub l4_relay_connections: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyCountersSnapshot {
    pub spoofed_rst_dropped: u64,
    pub post_handshake_rst_dropped: u64,
    pub spoofed_fin_dropped: u64,
    pub syn_burst_fanout: u64,
    pub synack_blackhole: u64,
    pub post_ch_blackhole: u64,
    pub hole_stall: u64,
    pub active_probe: u64,
    pub byte_budget_freeze: u64,
    pub censor_replay_detected: u64,
    pub os_tls_mismatch: u64,
    pub quic_circuit_open: u64,
    pub pep_proxy_detected: u64,
    pub stateless_syn_scanner: u64,
    pub decoy_ttl_overreach: u64,
    pub rwnd_zero_clamp: u64,
    pub ack_ahead_of_snd_nxt: u64,
    pub correlated_followup_probe: u64,
    pub incomplete_ch_drip: u64,
    pub synthetic_syn_options: u64,
    pub syn_window_anomaly: u64,
    pub transit_tls_alert_tamper: u64,
    pub split_scan_and_metronome: u64,
    pub impossible_os_stack: u64,
    pub undersized_quic_initial: u64,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            boot_instant: Some(Instant::now()),
            ..Self::default()
        }
    }

    #[inline]
    pub fn uptime_secs(&self) -> u64 {
        self.boot_instant
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    #[inline]
    pub fn inc_strategy_selected(&self, s: ConcreteStrategy) {
        self.strategy_selected[s as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_strategy_completed(&self, s: ConcreteStrategy) {
        self.strategy_completed[s as usize].fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn sync_generative_slots(&self, slots: &[u32; NUM_GEN_SLOTS]) {
        for (k, &raw) in slots.iter().enumerate() {
            let prev = self.generative_slots[k].swap(raw, Ordering::Relaxed);
            if prev != 0 && raw != 0 && prev != raw {
                let idx = FIRST_GEN_SLOT + k;
                self.strategy_selected[idx].store(0, Ordering::Relaxed);
                self.strategy_completed[idx].store(0, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn effective_generative_slots(&self) -> [u32; NUM_GEN_SLOTS] {
        let mut out = [0u32; NUM_GEN_SLOTS];
        for (k, slot) in out.iter_mut().enumerate() {
            let raw = self.generative_slots[k].load(Ordering::Relaxed);
            *slot = if raw == 0 {
                HybridProfile::from_profile_index(FIRST_GEN_SLOT + k).0
            } else {
                raw
            };
        }
        out
    }

    #[inline]
    pub fn slot_profile_name(&self, idx: usize) -> String {
        if idx < FIRST_GEN_SLOT {
            ALL_PROFILE_NAMES[idx].to_string()
        } else if idx < NUM_PROFILES {
            let raw = self.generative_slots[idx - FIRST_GEN_SLOT].load(Ordering::Relaxed);
            if raw == 0 {
                ALL_PROFILE_NAMES[idx].to_string()
            } else {
                HybridProfile(raw).to_slug_string()
            }
        } else {
            "gen_custom".to_string()
        }
    }

    #[inline]
    pub fn inc_profile_selected(&self, h: HybridProfile) {
        let slots = self.effective_generative_slots();
        self.strategy_selected[h.metrics_slot_with_generative(&slots)]
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_profile_completed(&self, h: HybridProfile) {
        let slots = self.effective_generative_slots();
        self.strategy_completed[h.metrics_slot_with_generative(&slots)]
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_anomaly(&self, kind: DpiAnomalyKind) {
        match kind {
            DpiAnomalyKind::SpoofedRstDropped => {
                self.anomaly_spoofed_rst.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SpoofedFinDropped => {
                self.anomaly_spoofed_fin.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SynBurstFanout => {
                self.anomaly_syn_burst.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SynAckBlackhole => {
                self.anomaly_synack_blackhole
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::PostClientHelloBlackhole => {
                self.anomaly_post_ch_blackhole
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::HoleRetransmitStall => {
                self.anomaly_hole_stall.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::ActiveProbeSuspected => {
                self.anomaly_active_probe.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::ByteBudgetFreeze => {
                self.anomaly_byte_freeze.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::CensorReplayDetected => {
                self.anomaly_censor_replay.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::OsTlsMismatch => {
                self.anomaly_os_mismatch.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::QuicCircuitBreakerOpen => {
                self.anomaly_quic_circuit_open
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::PepProxyDetected => {
                self.anomaly_pep_detected.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::StatelessSynScanner => {
                self.anomaly_stateless_syn_scanner
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::DecoyTtlOverreach => {
                self.anomaly_decoy_overreach.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::MiddleboxRwndThrottle => {
                self.anomaly_rwnd_throttle.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SpoofedPayloadAckDesync => {
                self.anomaly_ack_ahead_injection
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::CoordinatedFollowupProbe => {
                self.anomaly_correlated_probe
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::IncompleteChDripScanner => {
                self.anomaly_incomplete_ch_drip
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SyntheticSynOptions => {
                self.anomaly_synthetic_syn_options
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SynWindowAnomaly => {
                self.anomaly_syn_window.fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::TransitTlsAlertTamper => {
                self.anomaly_transit_tls_alert
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::SplitScanAndMetronome => {
                self.anomaly_split_scan_metronome
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::ImpossibleOsStack => {
                self.anomaly_impossible_os_stack
                    .fetch_add(1, Ordering::Relaxed);
            }
            DpiAnomalyKind::UndersizedQuicInitial => {
                self.anomaly_undersized_quic_initial
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn reset_counters(&self) {
        for a in [
            &self.in_accept,
            &self.in_altered,
            &self.in_bypass_mark,
            &self.in_drop_rst,
            &self.in_drop_banned,
            &self.out_accept,
            &self.out_altered,
            &self.out_bypass_mark,
            &self.sni_desync,
            &self.server_hello_desync,
            &self.outbound_burst_shaped_packets,
            &self.outbound_burst_shaped_bytes,
            &self.long_session_drift_pulses,
            &self.client_two_stage_splits,
            &self.sni_fastpath_bypass,
            &self.h2_alpn_seen,
            &self.cloaked_probes,
            &self.decoys_injected,
            &self.micro_paced_slices,
            &self.quic_protected_flows,
            &self.quic_passthrough_flows,
            &self.quic_standard_decoy_flows,
            &self.quic_multi_decoy_flows,
            &self.quic_fast_fallback_flows,
            &self.ech_handshakes,
            &self.raw_inject_ok,
            &self.raw_inject_err,
            &self.proxy_proto_v1,
            &self.proxy_proto_v2,
            &self.l4_relay_connections,
            &self.anomaly_spoofed_rst,
            &self.anomaly_post_handshake_rst,
            &self.anomaly_spoofed_fin,
            &self.anomaly_syn_burst,
            &self.anomaly_synack_blackhole,
            &self.anomaly_post_ch_blackhole,
            &self.anomaly_hole_stall,
            &self.anomaly_active_probe,
            &self.anomaly_byte_freeze,
            &self.anomaly_censor_replay,
            &self.anomaly_os_mismatch,
            &self.anomaly_quic_circuit_open,
            &self.anomaly_pep_detected,
            &self.anomaly_stateless_syn_scanner,
            &self.anomaly_decoy_overreach,
            &self.anomaly_rwnd_throttle,
            &self.anomaly_ack_ahead_injection,
            &self.anomaly_correlated_probe,
            &self.anomaly_incomplete_ch_drip,
            &self.anomaly_synthetic_syn_options,
            &self.anomaly_syn_window,
            &self.anomaly_transit_tls_alert,
            &self.anomaly_split_scan_metronome,
            &self.anomaly_impossible_os_stack,
            &self.anomaly_undersized_quic_initial,
        ] {
            a.store(0, Ordering::Relaxed);
        }
        for s in &self.strategy_selected {
            s.store(0, Ordering::Relaxed);
        }
        for s in &self.strategy_completed {
            s.store(0, Ordering::Relaxed);
        }
        let mut lg = self.log_ring.lock().unwrap();
        for slot in &mut lg.slots {
            *slot = CompactLogSlot::default();
        }
        lg.head = 0;
    }

    /// Appends a structured telemetry entry into the fixed 256-slot ring buffer (`0` heap allocations).
    pub fn record_log<I: Into<IpAddr>>(
        &self,
        kind: TrafficLogKind,
        client_ip: I,
        sni: Option<&str>,
        strategy: Option<ConcreteStrategy>,
        aux1: u16,
        aux2: u16,
    ) {
        self.record_log_idx(
            kind,
            client_ip,
            sni,
            strategy.map(|s| s as u8).unwrap_or(255),
            u32::MAX,
            aux1,
            aux2,
        );
    }

    /// Appends a structured telemetry entry tagged with a full 18-profile `HybridProfile` (`0` heap allocations).
    pub fn record_log_profile<I: Into<IpAddr>>(
        &self,
        kind: TrafficLogKind,
        client_ip: I,
        sni: Option<&str>,
        profile: Option<HybridProfile>,
        aux1: u16,
        aux2: u16,
    ) {
        let slots = self.effective_generative_slots();
        self.record_log_idx(
            kind,
            client_ip,
            sni,
            profile
                .map(|h| h.metrics_slot_with_generative(&slots) as u8)
                .unwrap_or(255),
            profile.map(|h| h.0).unwrap_or(u32::MAX),
            aux1,
            aux2,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_log_idx<I: Into<IpAddr>>(
        &self,
        kind: TrafficLogKind,
        client_ip: I,
        sni: Option<&str>,
        strategy_idx: u8,
        hybrid_raw: u32,
        aux1: u16,
        aux2: u16,
    ) {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let norm_ip = match client_ip.into() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };

        let mut sni_bytes = [0u8; 40];
        let mut sni_len = 0u8;
        if let Some(host) = sni {
            let b = host.as_bytes();
            let take = b.len().min(sni_bytes.len());
            sni_bytes[..take].copy_from_slice(&b[..take]);
            sni_len = take as u8;
        }

        let mut lg = self.log_ring.lock().unwrap();
        let id = lg.next_id;
        lg.next_id = lg.next_id.wrapping_add(1);
        let idx = lg.head;
        lg.slots[idx] = CompactLogSlot {
            id,
            unix_ms,
            kind,
            client_ip: norm_ip,
            sni_bytes,
            sni_len,
            strategy_idx,
            hybrid_raw,
            aux1,
            aux2,
        };
        lg.head = (idx + 1) % LOG_RING_CAP;
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LiveLogEntry> {
        let lg = self.log_ring.lock().unwrap();
        let mut raw: Vec<CompactLogSlot> = lg
            .slots
            .iter()
            .copied()
            .filter(|s| s.kind != TrafficLogKind::Empty)
            .collect();
        raw.sort_by_key(|s| std::cmp::Reverse(s.id));
        raw.truncate(limit.min(LOG_RING_CAP));

        raw.into_iter()
            .map(|s| {
                let exact_ip_mode =
                    matches!(s.kind, TrafficLogKind::IpBanned | TrafficLogKind::IpUnbanned);
                let (subnet, client_ip) = match s.client_ip {
                    IpAddr::V4(v4) if v4.is_unspecified() => ("system".to_string(), None),
                    IpAddr::V6(v6) if v6.is_unspecified() => ("system".to_string(), None),
                    IpAddr::V4(v4) => {
                        let o = v4.octets();
                        let sub = if exact_ip_mode {
                            v4.to_string()
                        } else {
                            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                        };
                        (sub, Some(v4.to_string()))
                    }
                    IpAddr::V6(v6) => {
                        let o = v6.octets();
                        let p = Ipv6Addr::new(
                            u16::from_be_bytes([o[0], o[1]]),
                            u16::from_be_bytes([o[2], o[3]]),
                            u16::from_be_bytes([o[4], o[5]]),
                            0,
                            0,
                            0,
                            0,
                            0,
                        );
                        let sub = if exact_ip_mode {
                            v6.to_string()
                        } else {
                            format!("{p}/48")
                        };
                        (sub, Some(v6.to_string()))
                    }
                };
                let sni = (s.sni_len > 0).then(|| {
                    String::from_utf8_lossy(&s.sni_bytes[..s.sni_len as usize]).into_owned()
                });
                let strategy = if s.hybrid_raw != u32::MAX {
                    Some(HybridProfile(s.hybrid_raw).to_slug_string())
                } else if (s.strategy_idx as usize) < NUM_PROFILES {
                    Some(self.slot_profile_name(s.strategy_idx as usize))
                } else {
                    None
                };

                let (level, category, message) = match s.kind {
                    TrafficLogKind::DesyncApplied => (
                        "INFO",
                        "DESYNC",
                        format!(
                            "ClientHello desynced ({}, seg1={}B, raw_slices={}) -> {}",
                            strategy.as_deref().unwrap_or("single_hole"),
                            s.aux1,
                            s.aux2,
                            sni.as_deref().unwrap_or("-")
                        ),
                    ),
                    TrafficLogKind::ServerHelloDesynced => (
                        "INFO",
                        "SH_DESYNC",
                        format!(
                            "Outbound ServerHello sliced across DPI ({}, seg1={}B, raw_slices={})",
                            strategy.as_deref().unwrap_or("single_hole"),
                            s.aux1,
                            s.aux2
                        ),
                    ),
                    TrafficLogKind::OutboundBurstShaped => (
                        "INFO",
                        "WS_SHAPING",
                        format!(
                            "Outbound post-handshake burst shaped ({}, pkts={}, KiB={}) -> ct_bypass",
                            strategy.as_deref().unwrap_or("multi_slice"),
                            s.aux1,
                            s.aux2
                        ),
                    ),
                    TrafficLogKind::HandshakeCompleted => (
                        "INFO",
                        "COMPLETED",
                        format!(
                            "Handshake complete ({}, acked={}B) -> ct_bypass fast-path",
                            strategy.as_deref().unwrap_or("single_hole"),
                            s.aux1
                        ),
                    ),
                    TrafficLogKind::FastpathBypass => (
                        "INFO",
                        "FASTPATH",
                        format!(
                            "Direct kernel fast-path mark -> {}{}",
                            sni.as_deref().unwrap_or("non-TLS / no-SNI"),
                            if s.aux1 == 1 { " (ALPN h2)" } else { "" }
                        ),
                    ),
                    TrafficLogKind::ProberCloaked => (
                        "WARN",
                        "CLOAK",
                        format!(
                            "Stealth-cloaked synthetic JA4 prober -> {} (ciphers={}, exts={})",
                            sni.as_deref().unwrap_or("-"),
                            s.aux1,
                            s.aux2
                        ),
                    ),
                    TrafficLogKind::QuicProtected => (
                        "INFO",
                        "QUIC",
                        format!(
                            "Protected QUIC / UDP :443 handshake (client_ttl={}, decoy_ttl={}) -> ct_bypass",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::SpoofedRstDropped => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "Dropped spoofed middlebox TCP RST (SYN TTL={}, RST TTL={})",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::SpoofedFinDropped => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "Dropped spoofed middlebox TCP FIN (SYN TTL={}, FIN TTL={})",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::StatelessSynScanner => (
                        "WARN",
                        "SCANNER",
                        format!(
                            "Stateless raw-SYN scanner masscan/zmap (SYN TTL={}, OS RST TTL={}, d={})",
                            s.aux1,
                            s.aux2,
                            s.aux1.saturating_sub(s.aux2)
                        ),
                    ),
                    TrafficLogKind::ReplayProbeCloaked => (
                        "WARN",
                        "CLOAK",
                        format!(
                            "Stealth-cloaked replay / OS-mismatch probe -> {}",
                            sni.as_deref().unwrap_or("-")
                        ),
                    ),
                    TrafficLogKind::DecoyOverreachDetected => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "H14: Decoy TTL overreach self-poisoning (decoy_ttl={}, rtt={}ms) -> decoy_free_microslice",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::RwndThrottleDetected => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "H15: Middlebox TCP rwnd clamp (eff_win={}B, wscale={}) -> jitter_frame_morph",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::AckAheadInjectionDetected => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "H16: Transit payload injection (client ACK +{}B ahead of snd_nxt) -> paws_teardown",
                            s.aux1
                        ),
                    ),
                    TrafficLogKind::CorrelatedProbeCloaked => (
                        "WARN",
                        "CLOAK",
                        format!(
                            "H17: Stealth-cloaked coordinated follow-up probe -> {}",
                            sni.as_deref().unwrap_or("-")
                        ),
                    ),
                    TrafficLogKind::IncompleteChDripDetected => (
                        "WARN",
                        "SCANNER",
                        format!(
                            "H18: Slowloris/drip incomplete TLS ClientHello ({}B < win {}B)",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::TransitTlsAlertDetected => (
                        "WARN",
                        "ANOMALY",
                        format!(
                            "H21: Inbound fatal TLS Alert tamper (desc={}, pkts={}) -> Phase II escalation",
                            s.aux1, s.aux2
                        ),
                    ),
                    TrafficLogKind::UndersizedQuicInitialDropped => (
                        "WARN",
                        "SCANNER",
                        format!(
                            "H24: Undersized/malformed QUIC Client Initial ({}B < 1200B RFC 9000)",
                            s.aux1
                        ),
                    ),
                    TrafficLogKind::IpBanned => (
                        "WARN",
                        "BAN",
                        format!(
                            "Banned scanner/prober ({})",
                            sni.as_deref().unwrap_or("active shield")
                        ),
                    ),
                    TrafficLogKind::IpUnbanned => (
                        "INFO",
                        "BAN",
                        format!(
                            "Removed ban ({})",
                            sni.as_deref().unwrap_or("operator unban")
                        ),
                    ),
                    TrafficLogKind::ConfigUpdated => (
                        "INFO",
                        "CONFIG",
                        format!(
                            "Runtime configuration updated via API (strategy={})",
                            sni.as_deref().unwrap_or("custom")
                        ),
                    ),
                    TrafficLogKind::Empty => ("INFO", "SYS", String::new()),
                };

                LiveLogEntry {
                    id: s.id,
                    unix_ms: s.unix_ms,
                    level,
                    category,
                    subnet,
                    client_ip,
                    sni,
                    strategy,
                    message,
                }
            })
            .collect()
    }

    pub fn snapshot(
        &self,
        active_flows: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
    ) -> StatsSnapshot {
        self.snapshot_with_guards(
            active_flows,
            0,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
        )
    }

    pub fn snapshot_with_guards(
        &self,
        active_flows: usize,
        rst_guards_active: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
    ) -> StatsSnapshot {
        self.snapshot_full(
            active_flows,
            rst_guards_active,
            0,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot_full(
        &self,
        active_flows: usize,
        rst_guards_active: usize,
        active_bans: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
        ban_drops_kernel: u64,
    ) -> StatsSnapshot {
        let strategies = std::array::from_fn(|i| StrategyCounterSnapshot {
            strategy: self.slot_profile_name(i),
            selected: self.strategy_selected[i].load(Ordering::Relaxed),
            completed: self.strategy_completed[i].load(Ordering::Relaxed),
        });

        StatsSnapshot {
            uptime_secs: self.uptime_secs(),
            active_flows,
            rst_guards_active,
            active_bans,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
            ban_drops_kernel,
            packets: PacketCountersSnapshot {
                inbound_accept: self.in_accept.load(Ordering::Relaxed),
                inbound_altered: self.in_altered.load(Ordering::Relaxed),
                inbound_bypass_mark: self.in_bypass_mark.load(Ordering::Relaxed),
                inbound_dropped_spoofed_rst: self.in_drop_rst.load(Ordering::Relaxed),
                inbound_dropped_banned: self.in_drop_banned.load(Ordering::Relaxed),
                outbound_accept: self.out_accept.load(Ordering::Relaxed),
                outbound_altered: self.out_altered.load(Ordering::Relaxed),
                outbound_bypass_mark: self.out_bypass_mark.load(Ordering::Relaxed),
            },
            sni_routing: SniRoutingSnapshot {
                desync: self.sni_desync.load(Ordering::Relaxed),
                server_hello_desync: self.server_hello_desync.load(Ordering::Relaxed),
                outbound_burst_shaped_packets: self
                    .outbound_burst_shaped_packets
                    .load(Ordering::Relaxed),
                outbound_burst_shaped_bytes: self
                    .outbound_burst_shaped_bytes
                    .load(Ordering::Relaxed),
                long_session_drift_pulses: self.long_session_drift_pulses.load(Ordering::Relaxed),
                client_two_stage_splits: self.client_two_stage_splits.load(Ordering::Relaxed),
                fastpath_bypass: self.sni_fastpath_bypass.load(Ordering::Relaxed),
                h2_alpn_seen: self.h2_alpn_seen.load(Ordering::Relaxed),
                cloaked_probes: self.cloaked_probes.load(Ordering::Relaxed),
                decoys_injected: self.decoys_injected.load(Ordering::Relaxed),
                micro_paced_slices: self.micro_paced_slices.load(Ordering::Relaxed),
                quic_protected_flows: self.quic_protected_flows.load(Ordering::Relaxed),
                quic_passthrough_flows: self.quic_passthrough_flows.load(Ordering::Relaxed),
                quic_standard_decoy_flows: self.quic_standard_decoy_flows.load(Ordering::Relaxed),
                quic_multi_decoy_flows: self.quic_multi_decoy_flows.load(Ordering::Relaxed),
                quic_fast_fallback_flows: self.quic_fast_fallback_flows.load(Ordering::Relaxed),
                ech_handshakes: self.ech_handshakes.load(Ordering::Relaxed),
            },
            raw_injections: RawInjectSnapshot {
                ok: self.raw_inject_ok.load(Ordering::Relaxed),
                err: self.raw_inject_err.load(Ordering::Relaxed),
            },
            strategies,
            proxy_protocol: ProxyProtoSnapshot {
                v1_parsed_or_sent: self.proxy_proto_v1.load(Ordering::Relaxed),
                v2_parsed_or_sent: self.proxy_proto_v2.load(Ordering::Relaxed),
                l4_relay_connections: self.l4_relay_connections.load(Ordering::Relaxed),
            },
            anomalies: AnomalyCountersSnapshot {
                spoofed_rst_dropped: self.anomaly_spoofed_rst.load(Ordering::Relaxed),
                post_handshake_rst_dropped: self.anomaly_post_handshake_rst.load(Ordering::Relaxed),
                spoofed_fin_dropped: self.anomaly_spoofed_fin.load(Ordering::Relaxed),
                syn_burst_fanout: self.anomaly_syn_burst.load(Ordering::Relaxed),
                synack_blackhole: self.anomaly_synack_blackhole.load(Ordering::Relaxed),
                post_ch_blackhole: self.anomaly_post_ch_blackhole.load(Ordering::Relaxed),
                hole_stall: self.anomaly_hole_stall.load(Ordering::Relaxed),
                active_probe: self.anomaly_active_probe.load(Ordering::Relaxed),
                byte_budget_freeze: self.anomaly_byte_freeze.load(Ordering::Relaxed),
                censor_replay_detected: self.anomaly_censor_replay.load(Ordering::Relaxed),
                os_tls_mismatch: self.anomaly_os_mismatch.load(Ordering::Relaxed),
                quic_circuit_open: self.anomaly_quic_circuit_open.load(Ordering::Relaxed),
                pep_proxy_detected: self.anomaly_pep_detected.load(Ordering::Relaxed),
                stateless_syn_scanner: self.anomaly_stateless_syn_scanner.load(Ordering::Relaxed),
                decoy_ttl_overreach: self.anomaly_decoy_overreach.load(Ordering::Relaxed),
                rwnd_zero_clamp: self.anomaly_rwnd_throttle.load(Ordering::Relaxed),
                ack_ahead_of_snd_nxt: self.anomaly_ack_ahead_injection.load(Ordering::Relaxed),
                correlated_followup_probe: self.anomaly_correlated_probe.load(Ordering::Relaxed),
                incomplete_ch_drip: self.anomaly_incomplete_ch_drip.load(Ordering::Relaxed),
                synthetic_syn_options: self.anomaly_synthetic_syn_options.load(Ordering::Relaxed),
                syn_window_anomaly: self.anomaly_syn_window.load(Ordering::Relaxed),
                transit_tls_alert_tamper: self.anomaly_transit_tls_alert.load(Ordering::Relaxed),
                split_scan_and_metronome: self.anomaly_split_scan_metronome.load(Ordering::Relaxed),
                impossible_os_stack: self.anomaly_impossible_os_stack.load(Ordering::Relaxed),
                undersized_quic_initial: self
                    .anomaly_undersized_quic_initial
                    .load(Ordering::Relaxed),
            },
        }
    }

    pub fn render_prometheus(
        &self,
        active_flows: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
    ) -> String {
        self.render_prometheus_with_guards(
            active_flows,
            0,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
        )
    }

    /// Renders Prometheus exposition text format (exporting `frontier_*` metrics as well as
    /// `dpi_shaper_*` compatibility metrics defined in Section 7 of the specification).
    pub fn render_prometheus_with_guards(
        &self,
        active_flows: usize,
        rst_guards_active: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
    ) -> String {
        self.render_prometheus_full(
            active_flows,
            rst_guards_active,
            0,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_prometheus_full(
        &self,
        active_flows: usize,
        rst_guards_active: usize,
        active_bans: usize,
        tracked_subnets: usize,
        threat_level: u8,
        syn_drops_kernel: u64,
        ban_drops_kernel: u64,
    ) -> String {
        let s = self.snapshot_full(
            active_flows,
            rst_guards_active,
            active_bans,
            tracked_subnets,
            threat_level,
            syn_drops_kernel,
            ban_drops_kernel,
        );
        let mut out = String::with_capacity(4608);

        let _ = writeln!(
            out,
            "# HELP frontier_uptime_seconds Service uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE frontier_uptime_seconds gauge");
        let _ = writeln!(out, "frontier_uptime_seconds {}", s.uptime_secs);

        for prefix in ["frontier", "dpi_shaper"] {
            let _ = writeln!(
                out,
                "# TYPE {prefix}_packets_total counter\n\
                 {prefix}_packets_total{{direction=\"in\",verdict=\"accept\"}} {}\n\
                 {prefix}_packets_total{{direction=\"in\",verdict=\"altered\"}} {}\n\
                 {prefix}_packets_total{{direction=\"in\",verdict=\"bypass_mark\"}} {}\n\
                 {prefix}_packets_total{{direction=\"in\",verdict=\"drop_spoofed_rst\"}} {}\n\
                 {prefix}_packets_total{{direction=\"out\",verdict=\"accept\"}} {}\n\
                 {prefix}_packets_total{{direction=\"out\",verdict=\"altered\"}} {}\n\
                 {prefix}_packets_total{{direction=\"out\",verdict=\"bypass_mark\"}} {}",
                s.packets.inbound_accept,
                s.packets.inbound_altered,
                s.packets.inbound_bypass_mark,
                s.packets.inbound_dropped_spoofed_rst,
                s.packets.outbound_accept,
                s.packets.outbound_altered,
                s.packets.outbound_bypass_mark,
            );

            let _ = writeln!(
                out,
                "# TYPE {prefix}_sni_routing_total counter\n\
                 {prefix}_sni_routing_total{{action=\"desync\"}} {}\n\
                 {prefix}_sni_routing_total{{action=\"fastpath_bypass\"}} {}",
                s.sni_routing.desync, s.sni_routing.fastpath_bypass,
            );

            let _ = writeln!(
                out,
                "# TYPE {prefix}_raw_injections_total counter\n\
                 {prefix}_raw_injections_total{{status=\"ok\"}} {}\n\
                 {prefix}_raw_injections_total{{status=\"err\"}} {}",
                s.raw_injections.ok, s.raw_injections.err,
            );

            let _ = writeln!(
                out,
                "# TYPE {prefix}_active_flows gauge\n\
                 {prefix}_active_flows {}\n\
                 # TYPE {prefix}_syn_drops_total counter\n\
                 {prefix}_syn_drops_total {}",
                s.active_flows, s.syn_drops_kernel,
            );
        }

        let _ = writeln!(
            out,
            "# TYPE frontier_server_hello_desync_total counter\n\
             frontier_server_hello_desync_total {}\n\
             # TYPE frontier_outbound_burst_shaped_packets_total counter\n\
             frontier_outbound_burst_shaped_packets_total {}\n\
             # TYPE frontier_outbound_burst_shaped_bytes_total counter\n\
             frontier_outbound_burst_shaped_bytes_total {}\n\
             # TYPE frontier_long_session_drift_pulses_total counter\n\
             frontier_long_session_drift_pulses_total {}\n\
             # TYPE frontier_client_two_stage_splits_total counter\n\
             frontier_client_two_stage_splits_total {}\n\
             # TYPE frontier_rst_guards_active gauge\n\
             frontier_rst_guards_active {}\n\
             # TYPE frontier_active_bans gauge\n\
             frontier_active_bans {}\n\
             # TYPE frontier_ban_drops_kernel_total counter\n\
             frontier_ban_drops_kernel_total {}\n\
             # TYPE frontier_ban_drops_engine_total counter\n\
             frontier_ban_drops_engine_total {}\n\
             # TYPE frontier_cloaked_probes_total counter\n\
             frontier_cloaked_probes_total {}\n\
             # TYPE frontier_decoys_injected_total counter\n\
             frontier_decoys_injected_total {}\n\
             # TYPE frontier_micro_paced_slices_total counter\n\
             frontier_micro_paced_slices_total {}\n\
             # TYPE frontier_quic_protected_flows_total counter\n\
             frontier_quic_protected_flows_total {}\n\
             # TYPE frontier_quic_stratified_flows_total counter\n\
             frontier_quic_stratified_flows_total{{profile=\"passthrough\"}} {}\n\
             frontier_quic_stratified_flows_total{{profile=\"standard_decoy\"}} {}\n\
             frontier_quic_stratified_flows_total{{profile=\"multi_decoy\"}} {}\n\
             frontier_quic_stratified_flows_total{{profile=\"fast_fallback_tcp\"}} {}\n\
             # TYPE frontier_ech_handshakes_total counter\n\
             frontier_ech_handshakes_total {}",
            s.sni_routing.server_hello_desync,
            s.sni_routing.outbound_burst_shaped_packets,
            s.sni_routing.outbound_burst_shaped_bytes,
            s.sni_routing.long_session_drift_pulses,
            s.sni_routing.client_two_stage_splits,
            s.rst_guards_active,
            s.active_bans,
            s.ban_drops_kernel,
            s.packets.inbound_dropped_banned,
            s.sni_routing.cloaked_probes,
            s.sni_routing.decoys_injected,
            s.sni_routing.micro_paced_slices,
            s.sni_routing.quic_protected_flows,
            s.sni_routing.quic_passthrough_flows,
            s.sni_routing.quic_standard_decoy_flows,
            s.sni_routing.quic_multi_decoy_flows,
            s.sni_routing.quic_fast_fallback_flows,
            s.sni_routing.ech_handshakes,
        );

        let _ = writeln!(out, "# TYPE frontier_strategy_selected_total counter");
        let _ = writeln!(out, "# TYPE frontier_strategy_completed_total counter");
        for st in &s.strategies {
            let _ = writeln!(
                out,
                "frontier_strategy_selected_total{{strategy=\"{}\"}} {}",
                st.strategy, st.selected
            );
            let _ = writeln!(
                out,
                "frontier_strategy_completed_total{{strategy=\"{}\"}} {}",
                st.strategy, st.completed
            );
        }

        let _ = writeln!(
            out,
            "# TYPE frontier_dpi_anomalies_total counter\n\
             frontier_dpi_anomalies_total{{kind=\"spoofed_rst_dropped\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"post_handshake_rst_dropped\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"spoofed_fin_dropped\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"syn_burst_fanout\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"synack_blackhole\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"post_ch_blackhole\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"hole_stall\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"active_probe\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"byte_budget_freeze\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"censor_replay_detected\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"os_tls_mismatch\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"quic_circuit_open\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"pep_proxy_detected\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"stateless_syn_scanner\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"decoy_ttl_overreach\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"rwnd_zero_clamp\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"ack_ahead_of_snd_nxt\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"correlated_followup_probe\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"incomplete_ch_drip\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"synthetic_syn_options\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"syn_window_anomaly\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"transit_tls_alert_tamper\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"split_scan_and_metronome\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"impossible_os_stack\"}} {}\n\
             frontier_dpi_anomalies_total{{kind=\"undersized_quic_initial\"}} {}\n\
             # TYPE frontier_threat_level gauge\n\
             frontier_threat_level {}\n\
             # TYPE frontier_tracked_subnets gauge\n\
             frontier_tracked_subnets {}\n\
             # TYPE frontier_proxy_protocol_total counter\n\
             frontier_proxy_protocol_total{{version=\"v1\"}} {}\n\
             frontier_proxy_protocol_total{{version=\"v2\"}} {}",
            s.anomalies.spoofed_rst_dropped,
            s.anomalies.post_handshake_rst_dropped,
            s.anomalies.spoofed_fin_dropped,
            s.anomalies.syn_burst_fanout,
            s.anomalies.synack_blackhole,
            s.anomalies.post_ch_blackhole,
            s.anomalies.hole_stall,
            s.anomalies.active_probe,
            s.anomalies.byte_budget_freeze,
            s.anomalies.censor_replay_detected,
            s.anomalies.os_tls_mismatch,
            s.anomalies.quic_circuit_open,
            s.anomalies.pep_proxy_detected,
            s.anomalies.stateless_syn_scanner,
            s.anomalies.decoy_ttl_overreach,
            s.anomalies.rwnd_zero_clamp,
            s.anomalies.ack_ahead_of_snd_nxt,
            s.anomalies.correlated_followup_probe,
            s.anomalies.incomplete_ch_drip,
            s.anomalies.synthetic_syn_options,
            s.anomalies.syn_window_anomaly,
            s.anomalies.transit_tls_alert_tamper,
            s.anomalies.split_scan_and_metronome,
            s.anomalies.impossible_os_stack,
            s.anomalies.undersized_quic_initial,
            s.threat_level,
            s.tracked_subnets,
            s.proxy_protocol.v1_parsed_or_sent,
            s.proxy_protocol.v2_parsed_or_sent,
        );

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_increment_prometheus_and_reset() {
        let m = MetricsRegistry::new();
        m.in_altered.fetch_add(3, Ordering::Relaxed);
        m.sni_desync.fetch_add(2, Ordering::Relaxed);
        m.server_hello_desync.fetch_add(2, Ordering::Relaxed);
        m.sni_fastpath_bypass.fetch_add(5, Ordering::Relaxed);
        m.inc_strategy_selected(ConcreteStrategy::DualHole);
        m.inc_strategy_completed(ConcreteStrategy::DualHole);
        m.inc_anomaly(DpiAnomalyKind::SpoofedRstDropped);
        m.inc_anomaly(DpiAnomalyKind::SynBurstFanout);
        m.inc_anomaly(DpiAnomalyKind::SynAckBlackhole);
        m.inc_anomaly(DpiAnomalyKind::PostClientHelloBlackhole);
        m.inc_anomaly(DpiAnomalyKind::HoleRetransmitStall);
        m.inc_anomaly(DpiAnomalyKind::ActiveProbeSuspected);

        let prom = m.render_prometheus_with_guards(12, 8, 4, 1, 9);
        assert!(prom.contains("frontier_sni_routing_total{action=\"desync\"} 2"));
        assert!(prom.contains("frontier_server_hello_desync_total 2"));
        assert!(prom.contains("frontier_rst_guards_active 8"));
        assert!(prom.contains("dpi_shaper_sni_routing_total{action=\"fastpath_bypass\"} 5"));
        assert!(prom.contains("dpi_shaper_active_flows 12"));
        assert!(prom.contains("dpi_shaper_syn_drops_total 9"));
        assert!(prom.contains("frontier_strategy_selected_total{strategy=\"dual_hole\"} 1"));

        m.reset_counters();
        let snap = m.snapshot(0, 0, 0, 0);
        assert_eq!(snap.sni_routing.desync, 0);
        assert_eq!(snap.anomalies.spoofed_rst_dropped, 0);
    }
}
