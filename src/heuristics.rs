use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::ban::{IpNet, now_unix_ms};
use crate::config::{HeuristicsConfig, QuicProfile};
use crate::neural::{NeuralEngine, SocketContext, ViterbiRegime};
use crate::packet::TcpOsClass;
use crate::polymorph::{
    ALL_STRATEGIES_MASK, ANTI_FREEZE_MASK, ConcreteStrategy, FastRng, HybridProfile,
    MAX_ENSEMBLE_SLOTS, MicroKnobs, MicroKnobsConfig, NUM_PROFILES, NUM_STRATEGIES,
};

const MAX_TRACKED_SUBNETS: usize = 2048;
const MAX_RECENT_EVENTS: usize = 128;
const MAX_RECENT_DECISIONS: usize = 256;
const DECISION_RING_CAP: usize = 512;
const MAX_SUBNET_MEMBERS: usize = 16;
const REPLAY_SHARDS: usize = 16;
const REPLAY_SLOTS_PER_SHARD: usize = 128;
const REPLAY_WINDOW_MS: u64 = 120_000;
const ANOMALY_SNI_RING_CAP: usize = 16;
const CORRELATED_PROBE_WINDOW_MS: u64 = 15_000;
const METRONOME_SETS: usize = 32;
const METRONOME_WAYS: usize = 4;

/// Unix-epoch persistence & operational reflex TTL matrix:
/// - `LOCAL_VETO_TTL_MS`: 6 hours quarantine for an arm that failed repeatedly on a subnet
/// - `QUIC_BREAKER_TTL_MS`: 30 minutes instant TCP/H2 fallback breaker (H11)
/// - `BOOST_128K_TTL_MS`: 24 hours sliding window for 128 KiB burst shaping (H7) & Split-TCP PEP mode (H12)
/// - `SUBNET_IDLE_EVICT_MS`: 72 hours idle eviction of silent `/24` & `/48` subnet profiles
/// - `ARM_HALF_LIFE_MS`: 12 hours idle half-life (`>>= 1`) on UCB1 arm weights across restarts
/// - `DEC_RING_RETENTION_MS`: 24 hours retention for recent `StrategyDecisionRecord`s in `reflex-state.json`
pub const LOCAL_VETO_TTL_MS: u64 = 6 * 3_600_000;
pub const QUIC_BREAKER_TTL_MS: u64 = 1_800_000;
pub const BOOST_128K_TTL_MS: u64 = 24 * 3_600_000;
pub const SUBNET_IDLE_EVICT_MS: u64 = 72 * 3_600_000;
pub const ARM_HALF_LIFE_MS: u64 = 12 * 3_600_000;
pub const DEC_RING_RETENTION_MS: u64 = 24 * 3_600_000;
pub const DEFAULT_PLAYBOOK_TTL_MS: u64 = 48 * 3_600_000;

/// Every 15 seconds without fresh anomalies on a subnet decays its anomaly score.
const ANOMALY_DECAY_INTERVAL_MS: u64 = 15_000;
/// Cooldown (`ms`) deduplicating parallel browser socket timeouts from a single burst on the same `(subnet, ip/strategy, trigger)`.
const PARALLEL_BURST_COOLDOWN_MS: u64 = 250;
/// Sliding window (`12 s`) guarding a `/24` against a single subscriber IP (e.g. LTE radio drop with 6–8 open browser tabs)
/// cascading through multiple ensemble arms and burning multi-bit 6h `local_veto_mask` across other CGNAT subscribers.
const SINGLE_IP_CASCADE_WINDOW_MS: u64 = 12_000;

/// Returns `true` when `SYN` was originated/proxied by an inline Carrier Gi-LAN SYN-Proxy / Split-TCP PEP
/// (`Initial TTL = 255`, `recorded_ttl > 200`, `syn_hops = 255 - recorded_ttl`) and a subsequent packet
/// arrives directly from the subscriber's end-host stack (`Initial TTL = 64/128`, `pkt_ttl <= 128`,
/// located `0..=8` internal EPC/radio hops behind that carrier gateway).
#[inline]
pub const fn is_carrier_syn_proxy_splice(recorded_ttl: u8, pkt_ttl: u8) -> bool {
    if recorded_ttl <= 200 || pkt_ttl == 0 || pkt_ttl > 128 {
        return false;
    }
    let syn_hops = 255u8.saturating_sub(recorded_ttl);
    let sub_init = if pkt_ttl <= 64 { 64u8 } else { 128u8 };
    let pkt_hops = sub_init.saturating_sub(pkt_ttl);
    pkt_hops >= syn_hops && (pkt_hops - syn_hops) <= 8
}

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubnetKey {
    /// IPv4 `/24` prefix (`a.b.c.0/24`).
    V4([u8; 3]),
    /// IPv6 `/48` operator prefix (`xxxx:xxxx:xxxx::/48`).
    V6([u8; 6]),
}

impl Default for SubnetKey {
    fn default() -> Self {
        Self::V4([0, 0, 0])
    }
}

impl SubnetKey {
    #[inline]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let o = mapped.octets();
                    Self::V4([o[0], o[1], o[2]])
                } else {
                    let o = v6.octets();
                    Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
                }
            }
        }
    }

    pub fn parse_cidr(cidr: &str) -> Option<Self> {
        let s = cidr.trim();
        let addr_part = s.split('/').next()?.trim();
        let ip: IpAddr = addr_part.parse().ok()?;
        Some(Self::from_ip(ip))
    }

    pub fn format_cidr(self) -> String {
        match self {
            Self::V4(p) => format!("{}.{}.{}.0/24", p[0], p[1], p[2]),
            Self::V6(p) => {
                let addr = Ipv6Addr::new(
                    u16::from_be_bytes([p[0], p[1]]),
                    u16::from_be_bytes([p[2], p[3]]),
                    u16::from_be_bytes([p[4], p[5]]),
                    0,
                    0,
                    0,
                    0,
                    0,
                );
                format!("{addr}/48")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DpiAnomalyKind {
    #[default]
    SpoofedRstDropped,
    SpoofedFinDropped,
    SynBurstFanout,
    SynAckBlackhole,
    PostClientHelloBlackhole,
    HoleRetransmitStall,
    ActiveProbeSuspected,
    ByteBudgetFreeze,
    CensorReplayDetected,
    OsTlsMismatch,
    QuicCircuitBreakerOpen,
    PepProxyDetected,
    StatelessSynScanner,
    DecoyTtlOverreach,
    MiddleboxRwndThrottle,
    SpoofedPayloadAckDesync,
    CoordinatedFollowupProbe,
    IncompleteChDripScanner,
    SyntheticSynOptions,
    SynWindowAnomaly,
    TransitTlsAlertTamper,
    SplitScanAndMetronome,
    ImpossibleOsStack,
    UndersizedQuicInitial,
}

impl DpiAnomalyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpoofedRstDropped => "spoofed_rst_dropped",
            Self::SpoofedFinDropped => "spoofed_fin_dropped",
            Self::SynBurstFanout => "syn_burst_fanout",
            Self::SynAckBlackhole => "synack_blackhole",
            Self::PostClientHelloBlackhole => "post_ch_blackhole",
            Self::HoleRetransmitStall => "hole_stall",
            Self::ActiveProbeSuspected => "active_probe",
            Self::ByteBudgetFreeze => "byte_budget_freeze",
            Self::CensorReplayDetected => "censor_replay_detected",
            Self::OsTlsMismatch => "os_tls_mismatch",
            Self::QuicCircuitBreakerOpen => "quic_circuit_open",
            Self::PepProxyDetected => "pep_proxy_detected",
            Self::StatelessSynScanner => "stateless_syn_scanner",
            Self::DecoyTtlOverreach => "decoy_ttl_overreach",
            Self::MiddleboxRwndThrottle => "rwnd_zero_clamp",
            Self::SpoofedPayloadAckDesync => "ack_ahead_of_snd_nxt",
            Self::CoordinatedFollowupProbe => "correlated_followup_probe",
            Self::IncompleteChDripScanner => "incomplete_ch_drip",
            Self::SyntheticSynOptions => "synthetic_syn_options",
            Self::SynWindowAnomaly => "syn_window_anomaly",
            Self::TransitTlsAlertTamper => "transit_tls_alert_tamper",
            Self::SplitScanAndMetronome => "split_scan_and_metronome",
            Self::ImpossibleOsStack => "impossible_os_stack",
            Self::UndersizedQuicInitial => "undersized_quic_initial",
        }
    }
}

fn deserialize_arm_scores<'de, D>(deserializer: D) -> Result<[u16; NUM_STRATEGIES], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Vec::<u16>::deserialize(deserializer)?;
    let mut out = [0u16; NUM_STRATEGIES];
    let n = v.len().min(NUM_STRATEGIES);
    out[..n].copy_from_slice(&v[..n]);
    Ok(out)
}

fn deserialize_arm_stats<'de, D>(deserializer: D) -> Result<[ArmStats; NUM_STRATEGIES], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Vec::<ArmStats>::deserialize(deserializer)?;
    let mut out = [ArmStats::default(); NUM_STRATEGIES];
    let n = v.len().min(NUM_STRATEGIES);
    out[..n].copy_from_slice(&v[..n]);
    Ok(out)
}

fn deserialize_veto_untils<'de, D>(deserializer: D) -> Result<[u64; NUM_STRATEGIES], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Vec::<u64>::deserialize(deserializer)?;
    let mut out = [0u64; NUM_STRATEGIES];
    let n = v.len().min(NUM_STRATEGIES);
    out[..n].copy_from_slice(&v[..n]);
    Ok(out)
}

/// Directed Causal Escalation DAG:
/// Maps `(failed_strategy, trigger_anomaly)` to an ordered causal fallback chain targeting the physical
/// root cause of the network/DPI failure, plus an optional class-level `u16` veto bitmask.
pub fn causal_fallback_chain(
    failed: ConcreteStrategy,
    trigger: DpiAnomalyKind,
) -> (&'static [ConcreteStrategy], u16) {
    const SIMPLE_HOLE_CLASS: u16 = (1 << (ConcreteStrategy::SingleHole as u8))
        | (1 << (ConcreteStrategy::DisorderReverse as u8))
        | (1 << (ConcreteStrategy::DualHole as u8));
    const TINY_WIN_CLASS: u16 = (1 << (ConcreteStrategy::WindowCascade as u8))
        | (1 << (ConcreteStrategy::InorderRecordStep as u8));

    match trigger {
        // Out-of-order / SACK hole dropped by Split-TCP, LTE-PEP, or strict normalizer -> strict In-Order!
        DpiAnomalyKind::HoleRetransmitStall | DpiAnomalyKind::PepProxyDetected => (
            &[
                ConcreteStrategy::InorderRecordStep,
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::DecoyFreeMicroslice,
                ConcreteStrategy::CcsAckGate,
            ],
            SIMPLE_HOLE_CLASS,
        ),
        // Decoy TTL overreached short IX/ECMP path and poisoned client socket -> decoy-free strategies!
        DpiAnomalyKind::DecoyTtlOverreach => (
            &[
                ConcreteStrategy::DecoyFreeMicroslice,
                ConcreteStrategy::InorderRecordStep,
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::WindowCascade,
            ],
            1 << (ConcreteStrategy::PawsTeardown as u8),
        ),
        // Post-ClientHello silent drop -> prioritize wide-window 1-RTT CCS barrier & structural TLS record splits
        // ahead of narrow-window `DecoyFreeMicroslice` (`6..12 B`), avoiding mobile/CPE narrow-window friction unless H14 active!
        DpiAnomalyKind::PostClientHelloBlackhole => {
            if failed == ConcreteStrategy::CcsAckGate {
                (
                    &[
                        ConcreteStrategy::RecordGuillotine,
                        ConcreteStrategy::PawsTeardown,
                        ConcreteStrategy::PacedCheckerboard,
                        ConcreteStrategy::DecoyFreeMicroslice,
                        ConcreteStrategy::InorderRecordStep,
                    ],
                    0,
                )
            } else {
                (
                    &[
                        ConcreteStrategy::CcsAckGate,
                        ConcreteStrategy::RecordGuillotine,
                        ConcreteStrategy::PawsTeardown,
                        ConcreteStrategy::DecoyFreeMicroslice,
                        ConcreteStrategy::InorderRecordStep,
                    ],
                    0,
                )
            }
        }
        // Transit middlebox reassembled handshake & injected forged RST / FIN / rogue HTTP 302 redirect -> PAWS + Guillotine + Gate!
        DpiAnomalyKind::SpoofedRstDropped
        | DpiAnomalyKind::SpoofedFinDropped
        | DpiAnomalyKind::SpoofedPayloadAckDesync => (
            &[
                ConcreteStrategy::PawsTeardown,
                ConcreteStrategy::RecordGuillotine,
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::PacedCheckerboard,
            ],
            1 << (ConcreteStrategy::SingleHole as u8),
        ),
        // Post-handshake byte-counter freeze or middlebox TCP rwnd clamp -> Prime Frame Morphing + Paced Checkerboard!
        DpiAnomalyKind::ByteBudgetFreeze | DpiAnomalyKind::MiddleboxRwndThrottle => (
            &[
                ConcreteStrategy::JitterFrameMorph,
                ConcreteStrategy::PacedCheckerboard,
                ConcreteStrategy::RecordGuillotine,
                ConcreteStrategy::PawsTeardown,
                ConcreteStrategy::CcsAckGate,
            ],
            SIMPLE_HOLE_CLASS,
        ),
        // Tiny SYN+ACK window rejected by CPE router -> wide SYN+ACK window strategies!
        DpiAnomalyKind::SynAckBlackhole => (
            &[
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::PacedCheckerboard,
                ConcreteStrategy::RecordGuillotine,
            ],
            TINY_WIN_CLASS,
        ),
        // Transit middlebox corrupted/injected into Phase II ServerHello flight causing Fatal TLS Alert (H21) -> Guillotine / Gate!
        DpiAnomalyKind::TransitTlsAlertTamper => (
            &[
                ConcreteStrategy::RecordGuillotine,
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::PawsTeardown,
                ConcreteStrategy::InorderRecordStep,
            ],
            1 << (ConcreteStrategy::SingleHole as u8),
        ),
        _ => (
            &[
                ConcreteStrategy::RecordGuillotine,
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::DecoyFreeMicroslice,
                ConcreteStrategy::InorderRecordStep,
            ],
            0,
        ),
    }
}

#[inline]
fn fnv1a_lower_sni(sni: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sni.bytes() {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

#[derive(Debug, Clone, Serialize)]
pub struct DpiEvent {
    pub timestamp_ms: u64,
    /// Masked `/24` (IPv4) or `/48` (IPv6) client prefix.
    pub subnet_v4: String,
    /// Exact client IP address for drill-down inspection.
    pub client_ip: String,
    pub kind: DpiAnomalyKind,
    pub strategy: Option<ConcreteStrategy>,
    pub detail: String,
}

/// Persisted & exported operational reflex decision record (`100%` unsampled in `decisions/dec-*.jsonl`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrategyDecisionRecord {
    pub dec_seq: u64,
    pub ts_ms: u64,
    pub subnet: String,
    pub client_ip: String,
    pub trigger: String,
    pub old_strategy: String,
    pub new_strategy: String,
    pub local_veto_mask: u16,
    pub boost_128k: bool,
    pub pep_mode: bool,
    pub quic_breaker: bool,
    pub rtt_ms: u16,
    #[serde(
        default = "default_arm_scores",
        deserialize_with = "deserialize_arm_scores"
    )]
    pub arm_scores: [u16; NUM_STRATEGIES],
}

const fn default_arm_scores() -> [u16; NUM_STRATEGIES] {
    [0u16; NUM_STRATEGIES]
}

/// Zero-allocation hot-path decision slot (`Copy`, `0 B` heap allocs).
#[derive(Clone, Copy)]
struct CompactDecisionSlot {
    dec_seq: u64,
    unix_ms: u64,
    prefix: SubnetKey,
    client_ip: IpAddr,
    trigger: DpiAnomalyKind,
    old_strategy_idx: u8,
    new_strategy_idx: u8,
    local_veto_mask: u16,
    boost_128k: bool,
    pep_mode: bool,
    quic_breaker: bool,
    rtt_ms: u16,
    arm_scores: [u16; NUM_STRATEGIES],
}

impl Default for CompactDecisionSlot {
    fn default() -> Self {
        Self {
            dec_seq: 0,
            unix_ms: 0,
            prefix: SubnetKey::default(),
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            trigger: DpiAnomalyKind::SpoofedRstDropped,
            old_strategy_idx: 0,
            new_strategy_idx: 0,
            local_veto_mask: 0,
            boost_128k: false,
            pep_mode: false,
            quic_breaker: false,
            rtt_ms: 0,
            arm_scores: [0; NUM_STRATEGIES],
        }
    }
}

struct DecisionRing {
    head: usize,
    tail: usize,
    len: usize,
    slots: Box<[CompactDecisionSlot; DECISION_RING_CAP]>,
}

impl Default for DecisionRing {
    fn default() -> Self {
        Self {
            head: 0,
            tail: 0,
            len: 0,
            slots: Box::new([CompactDecisionSlot::default(); DECISION_RING_CAP]),
        }
    }
}

impl DecisionRing {
    #[inline]
    fn push(&mut self, slot: CompactDecisionSlot) {
        if self.len >= DECISION_RING_CAP {
            let tail_idx = self.tail;
            self.slots[tail_idx] = slot;
            self.tail = (tail_idx + 1) & (DECISION_RING_CAP - 1);
            self.head = self.tail;
        } else {
            let head_idx = self.head;
            self.slots[head_idx] = slot;
            self.head = (head_idx + 1) & (DECISION_RING_CAP - 1);
            self.len += 1;
        }
    }
}

fn expand_decision_slot(slot: &CompactDecisionSlot) -> StrategyDecisionRecord {
    let old_strategy = if (slot.old_strategy_idx as usize) < NUM_STRATEGIES {
        ConcreteStrategy::from_index(slot.old_strategy_idx as usize)
            .as_str()
            .to_string()
    } else {
        "none".to_string()
    };
    let new_strategy = if (slot.new_strategy_idx as usize) < NUM_STRATEGIES {
        ConcreteStrategy::from_index(slot.new_strategy_idx as usize)
            .as_str()
            .to_string()
    } else {
        "none".to_string()
    };
    StrategyDecisionRecord {
        dec_seq: slot.dec_seq,
        ts_ms: slot.unix_ms,
        subnet: slot.prefix.format_cidr(),
        client_ip: canonical_ip(slot.client_ip).to_string(),
        trigger: slot.trigger.as_str().to_string(),
        old_strategy,
        new_strategy,
        local_veto_mask: slot.local_veto_mask,
        boost_128k: slot.boost_128k,
        pep_mode: slot.pep_mode,
        quic_breaker: slot.quic_breaker,
        rtt_ms: slot.rtt_ms,
        arm_scores: slot.arm_scores,
    }
}

/// Weighted co-optimal member inside a `PlaybookRule` strategy ensemble (`Top-5 + Canary`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnsembleSlot {
    pub profile: String,
    pub weight_pct: u8,
}

/// Rule synthesized by `frontier-analytics` (from ClickHouse) or manually pinned by an operator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlaybookRule {
    pub cidr: String,
    #[serde(default)]
    pub asn: u32,
    #[serde(default)]
    pub as_org: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub bgp_prefix: String,
    /// Rule scope: `"operator_pin"`, `"subnet_24"`, or `"bgp_umbrella"` (ASN/BGP supernet warm-start).
    #[serde(default)]
    pub rule_scope: String,
    /// 12-bit strategy bitmask (`1 << idx`), `0` means unrestricted (`0x0FFF`).
    #[serde(default)]
    pub allowed_strategies_mask: u16,
    #[serde(default)]
    pub preferred_strategy: Option<String>,
    /// Weighted co-optimal strategy/hybrid ensemble (`2..=5` members) defeating statistical monoculture & enabling soft-failover.
    #[serde(default)]
    pub ensemble: Vec<EnsembleSlot>,
    /// Canary exploration budget (`0..=10%`, typically `2%`) refreshing unvetoed profiles in ClickHouse.
    #[serde(default)]
    pub canary_pct: u8,
    /// Decoded `HMM + Viterbi` hidden carrier transit regime (`transparent`, `tls_record_parser`, `active_injector`, etc.).
    #[serde(default)]
    pub viterbi_regime: Option<String>,
    /// Stratified `QUIC / UDP :443` profile (`passthrough`, `standard_decoy`, `multi_decoy`, `fast_fallback_tcp`).
    #[serde(default)]
    pub quic_profile: Option<String>,
    /// Synthesized dynamic micro-parameters (`SYN+ACK` window, RTT pace scale, shaping budget, decoy margin, frame profile).
    #[serde(default)]
    pub knobs_hint: Option<MicroKnobsConfig>,
    #[serde(default)]
    pub force_128k_boost: bool,
    /// Manual operator pin (`true` = overrides bandit & analytics auto-sync).
    #[serde(default)]
    pub operator_pinned: bool,
    /// Unix epoch ms expiration (`0` = no expiry for operator pins; `+48h` for analytical priors).
    #[serde(default)]
    pub expires_unix_ms: u64,
    #[serde(default)]
    pub sample_count: u64,
    #[serde(default)]
    pub win_rate_pct: f64,
}

/// Versioned L2 Strategy Playbook persisted exclusively by `frontier` to `/var/lib/frontier/playbook.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyPlaybook {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub generated_unix_ms: u64,
    /// Highest `dec_seq` already accounted for when `frontier-analytics` synthesized this Playbook.
    #[serde(default)]
    pub based_on_dec_hwm: u64,
    #[serde(default = "default_playbook_source")]
    pub source: String,
    /// Cross-ASN consensus mask (`12`-bit) for completely unseen ASNs (`0` = `0x0FFF`).
    #[serde(default)]
    pub global_allowed_mask: u16,
    /// Cross-ASN consensus winner strategy for warm-starting completely unseen ASNs.
    #[serde(default)]
    pub global_preferred_strategy: Option<String>,
    #[serde(default)]
    pub rules: Vec<PlaybookRule>,
}

fn default_playbook_source() -> String {
    "default".to_string()
}

impl Default for StrategyPlaybook {
    fn default() -> Self {
        Self {
            version: 0,
            generated_unix_ms: 0,
            based_on_dec_hwm: 0,
            source: default_playbook_source(),
            global_allowed_mask: 0,
            global_preferred_strategy: None,
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct CompiledPlaybookRule {
    net: IpNet,
    prefix_len: u8,
    allowed_mask: u16,
    preferred: Option<ConcreteStrategy>,
    preferred_hybrid: Option<HybridProfile>,
    ensemble_profiles: [HybridProfile; MAX_ENSEMBLE_SLOTS],
    ensemble_weights: [u8; MAX_ENSEMBLE_SLOTS],
    ensemble_len: u8,
    canary_pct: u8,
    regime: ViterbiRegime,
    quic_profile: Option<QuicProfile>,
    knobs_hint: Option<MicroKnobs>,
    force_128k_boost: bool,
    operator_pinned: bool,
    expires_unix_ms: u64,
}

#[derive(Default)]
struct CompiledPlaybookState {
    raw: StrategyPlaybook,
    based_on_dec_hwm: u64,
    global_allowed_mask: u16,
    global_preferred: Option<ConcreteStrategy>,
    global_preferred_hybrid: Option<HybridProfile>,
    lpm_rules: Vec<CompiledPlaybookRule>,
}

#[derive(Clone, Copy, Default)]
struct AnomalySniTrace {
    active: bool,
    sni_hash: u64,
    victim_subnet: SubnetKey,
    seen_ms: u64,
}

#[derive(Clone, Copy)]
struct MetronomeSlot {
    active: bool,
    ip: IpAddr,
    last_syn_ms: u64,
    last_delta_ms: u16,
    streak: u8,
}

impl Default for MetronomeSlot {
    fn default() -> Self {
        Self {
            active: false,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            last_syn_ms: 0,
            last_delta_ms: 0,
            streak: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SubnetMemberSlot {
    active: bool,
    ip: IpAddr,
    successes: u32,
    failures: u32,
    anomalies: u32,
    rtt_ms: u16,
    last_seen_ms: u64,
}

impl Default for SubnetMemberSlot {
    fn default() -> Self {
        Self {
            active: false,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            successes: 0,
            failures: 0,
            anomalies: 0,
            rtt_ms: 0,
            last_seen_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SubnetMemberView {
    pub ip: String,
    pub successes: u32,
    pub failures: u32,
    pub anomalies: u32,
    pub rtt_ms: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default)]
struct ReplaySlot {
    active: bool,
    rand_hash: u64,
    flow_tag: u64,
    seen_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct ArmStats {
    successes: u32,
    failures: u32,
}

#[derive(Debug, Clone)]
struct SubnetProfile {
    arms: [ArmStats; NUM_STRATEGIES],
    veto_until_unix_ms: [u64; NUM_STRATEGIES],
    members: [SubnetMemberSlot; MAX_SUBNET_MEMBERS],
    preferred: ConcreteStrategy,
    /// True when `preferred` was seeded by a Playbook / Cross-ASN Warm-Start prior and hasn't been sampled yet.
    warm_seeded: bool,
    /// True when `preferred` was explicitly chosen by a fresh Causal Escalation transition (`escalate_causally`),
    /// forcing `select_best_strategy` to test it next even if it had an older historical sample.
    causal_override: bool,
    last_escalated_strategy: Option<ConcreteStrategy>,
    last_escalation_ip: Option<IpAddr>,
    last_escalation_trigger: Option<DpiAnomalyKind>,
    last_escalation_ms: u64,
    cascade_window_start_ms: u64,
    cascade_primary_ip: Option<IpAddr>,
    cascade_multi_ip: bool,
    cascade_rotations: u8,
    temporal_drift_seq: u32,
    /// Confirmed DPI anomalies on active flows (spoofed RST/FIN, post-CH freeze, hole stall, SYN burst).
    confirmed_score: u32,
    /// Unauthenticated background scanner noise (half-open SYN scan, non-TLS probe).
    scanner_score: u32,
    avg_rtt_ms: u16,
    byte_freeze_boost: bool,
    boost_until_unix_ms: u64,
    pep_mode: bool,
    pep_until_unix_ms: u64,
    decoy_suppressed: bool,
    decoy_suppressed_until_unix_ms: u64,
    min_synack_win: u16,
    min_synack_win_until_unix_ms: u64,
    quic_consecutive_stalls: u8,
    quic_total_stalls: u16,
    quic_successes: u32,
    tls_alert_hits: u8,
    quic_breaker_until_ms: u64,
    quic_breaker_until_unix_ms: u64,
    last_dec_seq: u64,
    last_anomaly_ms: u64,
    syn_window_start_ms: u64,
    syn_count_in_window: u16,
    unacked_syns_in_window: u16,
    last_seen_ms: u64,
    last_seen_unix_ms: u64,
}

impl SubnetProfile {
    fn new(now_ms: u64, now_unix: u64, initial: ConcreteStrategy) -> Self {
        Self {
            arms: [ArmStats::default(); NUM_STRATEGIES],
            veto_until_unix_ms: [0; NUM_STRATEGIES],
            members: [SubnetMemberSlot::default(); MAX_SUBNET_MEMBERS],
            preferred: initial,
            warm_seeded: false,
            causal_override: false,
            last_escalated_strategy: None,
            last_escalation_ip: None,
            last_escalation_trigger: None,
            last_escalation_ms: 0,
            cascade_window_start_ms: 0,
            cascade_primary_ip: None,
            cascade_multi_ip: false,
            cascade_rotations: 0,
            temporal_drift_seq: 0,
            confirmed_score: 0,
            scanner_score: 0,
            avg_rtt_ms: 0,
            byte_freeze_boost: false,
            boost_until_unix_ms: 0,
            pep_mode: false,
            pep_until_unix_ms: 0,
            decoy_suppressed: false,
            decoy_suppressed_until_unix_ms: 0,
            min_synack_win: 0,
            min_synack_win_until_unix_ms: 0,
            quic_consecutive_stalls: 0,
            quic_total_stalls: 0,
            quic_successes: 0,
            tls_alert_hits: 0,
            quic_breaker_until_ms: 0,
            quic_breaker_until_unix_ms: 0,
            last_dec_seq: 0,
            last_anomaly_ms: now_ms,
            syn_window_start_ms: now_ms,
            syn_count_in_window: 0,
            unacked_syns_in_window: 0,
            last_seen_ms: now_ms,
            last_seen_unix_ms: now_unix,
        }
    }

    #[inline]
    fn active_veto_mask(&self, now_unix: u64) -> u16 {
        let mut m = 0u16;
        for (idx, &until) in self.veto_until_unix_ms.iter().enumerate() {
            if until > now_unix {
                m |= 1u16 << idx;
            }
        }
        m
    }

    #[inline]
    fn refresh_unix_ttls(&mut self, now_unix: u64) {
        if self.byte_freeze_boost
            && self.boost_until_unix_ms > 0
            && now_unix >= self.boost_until_unix_ms
        {
            self.byte_freeze_boost = false;
            self.boost_until_unix_ms = 0;
        }
        if self.pep_mode && self.pep_until_unix_ms > 0 && now_unix >= self.pep_until_unix_ms {
            self.pep_mode = false;
            self.pep_until_unix_ms = 0;
        }
        if self.decoy_suppressed
            && self.decoy_suppressed_until_unix_ms > 0
            && now_unix >= self.decoy_suppressed_until_unix_ms
        {
            self.decoy_suppressed = false;
            self.decoy_suppressed_until_unix_ms = 0;
        }
        if self.min_synack_win > 0
            && self.min_synack_win_until_unix_ms > 0
            && now_unix >= self.min_synack_win_until_unix_ms
        {
            self.min_synack_win = 0;
            self.min_synack_win_until_unix_ms = 0;
        }
        for until in &mut self.veto_until_unix_ms {
            if *until > 0 && now_unix >= *until {
                *until = 0;
            }
        }
    }

    /// Applies the Directed Causal Escalation DAG on a failure:
    /// vetoes `failed` (plus `class_veto` when `veto_failed_immediately`), selects the first healthy
    /// causal countermeasure strategy from `causal_fallback_chain(failed, trigger)`, and updates `self.preferred`.
    fn escalate_causally(
        &mut self,
        failed: ConcreteStrategy,
        trigger: DpiAnomalyKind,
        veto_failed_immediately: bool,
        now_unix: u64,
    ) -> (ConcreteStrategy, u16) {
        let (chain, class_veto) =
            if self.decoy_suppressed && trigger == DpiAnomalyKind::PostClientHelloBlackhole {
                causal_fallback_chain(failed, DpiAnomalyKind::DecoyTtlOverreach)
            } else {
                causal_fallback_chain(failed, trigger)
            };
        let veto_exp = now_unix.saturating_add(LOCAL_VETO_TTL_MS);
        if veto_failed_immediately {
            self.veto_until_unix_ms[failed as usize] = veto_exp;
            for (idx, slot) in self.veto_until_unix_ms.iter_mut().enumerate() {
                if (class_veto & (1u16 << idx)) != 0 {
                    *slot = veto_exp;
                }
            }
        }
        let mut veto_mask = self.active_veto_mask(now_unix);
        // Never leave 0 unvetoed strategies: if everything got vetoed, clear class_veto except `failed`
        if (ALL_STRATEGIES_MASK & !veto_mask) == 0 {
            for (idx, slot) in self.veto_until_unix_ms.iter_mut().enumerate() {
                if idx != failed as usize {
                    *slot = 0;
                }
            }
            veto_mask = self.active_veto_mask(now_unix);
        }
        let open_mask = ALL_STRATEGIES_MASK & !veto_mask;
        for &cand in chain {
            if cand != failed && (open_mask & (1u16 << (cand as u8))) != 0 {
                self.preferred = cand;
                self.warm_seeded = true;
                self.causal_override = true;
                return (cand, veto_mask);
            }
        }
        let fallback = Self::pick_from_mask(open_mask, failed as u64 + 1);
        self.preferred = fallback;
        self.warm_seeded = true;
        self.causal_override = true;
        (fallback, veto_mask)
    }

    #[inline]
    fn is_parallel_burst_duplicate(
        &mut self,
        raw_ip: IpAddr,
        strategy: ConcreteStrategy,
        trigger: DpiAnomalyKind,
        now_ms: u64,
    ) -> bool {
        let ip = canonical_ip(raw_ip);
        let within_cooldown = self.last_escalation_ms == now_ms
            || (now_ms > self.last_escalation_ms
                && now_ms - self.last_escalation_ms <= PARALLEL_BURST_COOLDOWN_MS);
        if within_cooldown
            && self.last_escalation_trigger == Some(trigger)
            && (self.last_escalated_strategy == Some(strategy)
                || self.last_escalation_ip == Some(ip))
        {
            return true;
        }
        self.last_escalated_strategy = Some(strategy);
        self.last_escalation_ip = Some(ip);
        self.last_escalation_trigger = Some(trigger);
        self.last_escalation_ms = now_ms;
        false
    }

    /// Evaluates whether a timeout burst originates from a single subscriber IP (e.g. mobile radio drop
    /// across parallel browser tabs) vs multiple distinct IPs in the `/24`.
    /// Returns `(allow_rotation, allow_multi_arm_veto)`.
    #[inline]
    fn evaluate_single_ip_timeout_cascade(
        &mut self,
        raw_ip: IpAddr,
        now_ms: u64,
        now_unix: u64,
    ) -> (bool, bool) {
        let ip = canonical_ip(raw_ip);
        if self.cascade_primary_ip.is_none()
            || now_ms.saturating_sub(self.cascade_window_start_ms) > SINGLE_IP_CASCADE_WINDOW_MS
        {
            self.cascade_window_start_ms = now_ms;
            self.cascade_primary_ip = Some(ip);
            self.cascade_multi_ip = false;
            self.cascade_rotations = 1;
            let existing_vetoes = self.active_veto_mask(now_unix).count_ones();
            return (true, existing_vetoes == 0);
        }
        if self.cascade_primary_ip != Some(ip) {
            self.cascade_multi_ip = true;
            return (true, true);
        }
        if self.cascade_multi_ip {
            return (true, true);
        }
        self.cascade_rotations = self.cascade_rotations.saturating_add(1);
        let allow_rotation = self.cascade_rotations <= 2;
        let allow_veto = self.active_veto_mask(now_unix).count_ones() == 0;
        (allow_rotation, allow_veto)
    }

    #[inline]
    fn member_is_verified(&self, raw_ip: IpAddr) -> bool {
        let ip = canonical_ip(raw_ip);
        self.members
            .iter()
            .any(|slot| slot.active && slot.ip == ip && slot.successes > 0)
    }

    #[inline]
    fn compact_arm_scores(&self) -> [u16; NUM_STRATEGIES] {
        let mut scores = [0u16; NUM_STRATEGIES];
        for (i, &arm) in self.arms.iter().enumerate() {
            scores[i] = Self::arm_score(arm).min(u16::MAX as u64) as u16;
        }
        scores
    }

    #[inline]
    fn record_member_rtt(&mut self, raw_ip: IpAddr, rtt_ms: u16, now_ms: u64) {
        if rtt_ms == 0 {
            return;
        }
        self.avg_rtt_ms = if self.avg_rtt_ms == 0 {
            rtt_ms
        } else {
            ((self.avg_rtt_ms as u32 * 3 + rtt_ms as u32) / 4) as u16
        };
        let ip = canonical_ip(raw_ip);
        for slot in self.members.iter_mut() {
            if slot.active && slot.ip == ip {
                slot.rtt_ms = if slot.rtt_ms == 0 {
                    rtt_ms
                } else {
                    ((slot.rtt_ms as u32 * 3 + rtt_ms as u32) / 4) as u16
                };
                slot.last_seen_ms = now_ms;
                return;
            }
        }
        self.touch_member(ip, 0, 0, 0, now_ms);
        for slot in self.members.iter_mut() {
            if slot.active && slot.ip == ip {
                slot.rtt_ms = rtt_ms;
                return;
            }
        }
    }

    /// Zero-allocation fixed-slot tracker of real client IPs inside this `/24` or `/48` subnet.
    #[inline]
    fn touch_member(&mut self, raw_ip: IpAddr, d_succ: u32, d_fail: u32, d_anom: u32, now_ms: u64) {
        let ip = canonical_ip(raw_ip);
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, slot) in self.members.iter_mut().enumerate() {
            if slot.active {
                if slot.ip == ip {
                    slot.successes = slot.successes.saturating_add(d_succ);
                    slot.failures = slot.failures.saturating_add(d_fail);
                    slot.anomalies = slot.anomalies.saturating_add(d_anom);
                    slot.last_seen_ms = now_ms;
                    return;
                }
                if slot.last_seen_ms < oldest_ts {
                    oldest_ts = slot.last_seen_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        self.members[target] = SubnetMemberSlot {
            active: true,
            ip,
            successes: d_succ,
            failures: d_fail,
            anomalies: d_anom,
            rtt_ms: 0,
            last_seen_ms: now_ms,
        };
    }

    #[inline]
    fn total_anomaly_score(&self) -> u32 {
        self.confirmed_score.saturating_add(self.scanner_score)
    }

    #[inline]
    fn apply_time_decay(&mut self, now_ms: u64) {
        if self.confirmed_score == 0 && self.scanner_score == 0 {
            self.last_anomaly_ms = now_ms;
            return;
        }
        let elapsed = now_ms.saturating_sub(self.last_anomaly_ms);
        if elapsed >= ANOMALY_DECAY_INTERVAL_MS {
            let steps = (elapsed / ANOMALY_DECAY_INTERVAL_MS).min(u32::MAX as u64) as u32;
            self.confirmed_score = self.confirmed_score.saturating_sub(steps);
            self.scanner_score = self.scanner_score.saturating_sub(steps.saturating_mul(2));
            self.last_anomaly_ms = self
                .last_anomaly_ms
                .saturating_add((steps as u64) * ANOMALY_DECAY_INTERVAL_MS);
        }
    }

    #[inline]
    fn rebalance_arms_if_saturated(&mut self) {
        let total: u32 = self
            .arms
            .iter()
            .map(|a| a.successes.saturating_add(a.failures))
            .sum();
        if total >= 128 {
            for arm in &mut self.arms {
                arm.successes >>= 1;
                arm.failures >>= 1;
            }
        }
    }

    #[inline]
    fn arm_score(arm: ArmStats) -> u64 {
        let num = (arm.successes as u64 + 2) * 10_000;
        let den = arm.successes as u64 + (arm.failures as u64 * 2) + 3;
        num / den
    }

    #[inline]
    fn pick_from_mask(mask: u16, nonce: u64) -> ConcreteStrategy {
        let m = if (mask & ALL_STRATEGIES_MASK) == 0 {
            ALL_STRATEGIES_MASK
        } else {
            mask & ALL_STRATEGIES_MASK
        };
        let cnt = m.count_ones() as usize;
        let mut target = (nonce as usize) % cnt;
        for idx in 0..NUM_STRATEGIES {
            if (m & (1u16 << idx)) != 0 {
                if target == 0 {
                    return ConcreteStrategy::from_index(idx);
                }
                target -= 1;
            }
        }
        ConcreteStrategy::MultiSlice
    }

    fn select_best_strategy(&mut self, raw_mask: u16, explore_nonce: u64) -> ConcreteStrategy {
        let mask = if (raw_mask & ALL_STRATEGIES_MASK) == 0 {
            ALL_STRATEGIES_MASK
        } else {
            raw_mask & ALL_STRATEGIES_MASK
        };

        // Always test a freshly warm-started / causally-escalated prior at least once before random exploration!
        let pref_bit = 1u16 << (self.preferred as u8);
        if self.causal_override && (mask & pref_bit) != 0 {
            self.causal_override = false;
            self.warm_seeded = false;
            return self.preferred;
        }
        self.causal_override = false;
        if self.warm_seeded && (mask & pref_bit) != 0 {
            let pref_arm = self.arms[self.preferred as usize];
            if pref_arm.successes == 0 && pref_arm.failures == 0 {
                self.warm_seeded = false;
                return self.preferred;
            }
            self.warm_seeded = false;
        }

        // H12 / H7 / H15: Operator Split-TCP PEP or Byte-Freeze subnets select among enabled anti-freeze arms!
        if self.pep_mode || self.byte_freeze_boost {
            let eff_mask = if (mask & ANTI_FREEZE_MASK) != 0 {
                mask & ANTI_FREEZE_MASK
            } else {
                mask
            };
            if explore_nonce.is_multiple_of(5) {
                let cand = Self::pick_from_mask(eff_mask, explore_nonce >> 5);
                if self.arms[cand as usize].failures == 0 {
                    return cand;
                }
            }
            let mut best = if (eff_mask & (1u16 << (self.preferred as u8))) != 0 {
                self.preferred
            } else {
                Self::pick_from_mask(eff_mask, 0)
            };
            let mut best_score = Self::arm_score(self.arms[best as usize]);
            for (idx, &arm) in self.arms.iter().enumerate() {
                if (eff_mask & (1u16 << idx)) == 0 {
                    continue;
                }
                let sc = Self::arm_score(arm);
                if sc > best_score {
                    best_score = sc;
                    best = ConcreteStrategy::from_index(idx);
                }
            }
            self.preferred = best;
            return best;
        }

        let anomaly_score = self.total_anomaly_score();
        if anomaly_score >= 3 && explore_nonce.is_multiple_of(7) && mask.count_ones() > 1 {
            let worst = self
                .arms
                .iter()
                .enumerate()
                .filter(|(i, _)| (mask & (1u16 << *i)) != 0)
                .max_by_key(|(_, a)| a.failures)
                .map(|(i, _)| i)
                .unwrap_or(0);
            let reduced_mask = mask & !(1u16 << worst);
            let next = Self::pick_from_mask(reduced_mask, explore_nonce >> 4);
            self.preferred = next;
            return next;
        }

        if anomaly_score == 0 && explore_nonce.is_multiple_of(4) {
            let cand = Self::pick_from_mask(mask, explore_nonce >> 5);
            if self.arms[cand as usize].failures == 0 {
                return cand;
            }
        }

        let mut best_idx = if (mask & (1u16 << (self.preferred as u8))) != 0 {
            self.preferred as usize
        } else {
            Self::pick_from_mask(mask, 0) as usize
        };
        let mut best_score = Self::arm_score(self.arms[best_idx]);
        for (idx, &arm) in self.arms.iter().enumerate() {
            if (mask & (1u16 << idx)) == 0 {
                continue;
            }
            let score = Self::arm_score(arm);
            if score > best_score {
                best_score = score;
                best_idx = idx;
            }
        }
        let chosen = ConcreteStrategy::from_index(best_idx);
        self.preferred = chosen;
        chosen
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedSubnetState {
    subnet: String,
    #[serde(deserialize_with = "deserialize_arm_stats")]
    arms: [ArmStats; NUM_STRATEGIES],
    #[serde(default, deserialize_with = "deserialize_veto_untils")]
    veto_until_unix_ms: [u64; NUM_STRATEGIES],
    preferred: String,
    #[serde(default)]
    avg_rtt_ms: u16,
    #[serde(default)]
    byte_freeze_boost: bool,
    #[serde(default)]
    boost_until_unix_ms: u64,
    #[serde(default)]
    pep_mode: bool,
    #[serde(default)]
    pep_until_unix_ms: u64,
    #[serde(default)]
    decoy_suppressed: bool,
    #[serde(default)]
    decoy_suppressed_until_unix_ms: u64,
    #[serde(default)]
    min_synack_win: u16,
    #[serde(default)]
    min_synack_win_until_unix_ms: u64,
    #[serde(default)]
    quic_breaker_until_unix_ms: u64,
    #[serde(default)]
    last_dec_seq: u64,
    last_seen_unix_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedReflexFile {
    version: u32,
    saved_unix_ms: u64,
    dec_seq: u64,
    subnets: Vec<PersistedSubnetState>,
    #[serde(default)]
    recent_decisions: Vec<StrategyDecisionRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubnetTelemetry {
    pub subnet: String,
    pub preferred_strategy: ConcreteStrategy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_hybrid: Option<String>,
    pub anomaly_score: u32,
    pub successes: u32,
    pub failures: u32,
    pub avg_rtt_ms: Option<u16>,
    pub byte_freeze_boost: bool,
    pub quic_circuit_open: bool,
    pub pep_mode: bool,
    pub decoy_suppressed: bool,
    pub local_veto_mask: u16,
    pub last_dec_seq: u64,
    pub client_ips: Vec<SubnetMemberView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HeuristicsSnapshot {
    pub threat_level: u8,
    pub tracked_subnets: usize,
    pub dec_seq: u64,
    pub playbook_version: u64,
    pub playbook_rules: usize,
    pub global_preferred_strategy: Option<String>,
    pub top_subnets: Vec<SubnetTelemetry>,
    pub recent_events: Vec<DpiEvent>,
}

struct InnerHeuristics {
    subnets: HashMap<SubnetKey, SubnetProfile>,
    events: VecDeque<DpiEvent>,
    decision_ring: DecisionRing,
    recent_decisions: VecDeque<StrategyDecisionRecord>,
    anomaly_sni_traces: [AnomalySniTrace; ANOMALY_SNI_RING_CAP],
    anomaly_sni_cursor: usize,
}

/// Proactive DPI anomaly detector (`H1–H24`), per-`/24` (IPv4) / per-`/48` (IPv6) polymorphic bandit controller,
/// persistent operational reflex (`reflex-state.json`), and L2 `StrategyPlaybook` executor.
pub struct HeuristicsEngine {
    inner: Mutex<InnerHeuristics>,
    playbook: RwLock<CompiledPlaybookState>,
    replay_shards: Box<[Mutex<[ReplaySlot; REPLAY_SLOTS_PER_SHARD]>; REPLAY_SHARDS]>,
    metronome_sets: Box<[Mutex<[MetronomeSlot; METRONOME_WAYS]>; METRONOME_SETS]>,
    threat_level: AtomicU8,
    dec_seq: AtomicU64,
    dirty: AtomicBool,
    rng: FastRng,
}

impl Default for HeuristicsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl HeuristicsEngine {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerHeuristics {
                subnets: HashMap::with_capacity(512),
                events: VecDeque::with_capacity(MAX_RECENT_EVENTS),
                decision_ring: DecisionRing::default(),
                recent_decisions: VecDeque::with_capacity(MAX_RECENT_DECISIONS),
                anomaly_sni_traces: [AnomalySniTrace::default(); ANOMALY_SNI_RING_CAP],
                anomaly_sni_cursor: 0,
            }),
            playbook: RwLock::new(CompiledPlaybookState {
                global_allowed_mask: ALL_STRATEGIES_MASK,
                ..CompiledPlaybookState::default()
            }),
            replay_shards: Box::new(std::array::from_fn(|_| {
                Mutex::new([ReplaySlot::default(); REPLAY_SLOTS_PER_SHARD])
            })),
            metronome_sets: Box::new(std::array::from_fn(|_| {
                Mutex::new([MetronomeSlot::default(); METRONOME_WAYS])
            })),
            threat_level: AtomicU8::new(0),
            dec_seq: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
            rng: FastRng::new(),
        }
    }

    #[inline]
    pub fn threat_level(&self) -> u8 {
        self.threat_level.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn current_dec_seq(&self) -> u64 {
        self.dec_seq.load(Ordering::Relaxed)
    }

    pub fn tracked_subnets(&self) -> usize {
        self.inner.lock().unwrap().subnets.len()
    }

    /// Returns `true` if `client_ip` has completed at least one verified TLS/QUIC handshake in its `/24` or `/48` slot.
    #[inline]
    pub fn is_verified_subscriber_ip<I: Into<IpAddr>>(&self, client_ip: I) -> bool {
        let ip = canonical_ip(client_ip.into());
        let prefix = SubnetKey::from_ip(ip);
        let guard = self.inner.lock().unwrap();
        guard
            .subnets
            .get(&prefix)
            .is_some_and(|p| p.member_is_verified(ip))
    }

    /// Drains newly emitted zero-alloc `CompactDecisionSlot`s into `StrategyDecisionRecord`s
    /// for `decisions/active.jsonl` segmented writing and updates the in-memory `recent_decisions` ring.
    pub fn drain_pending_decisions(&self) -> Vec<StrategyDecisionRecord> {
        let now_unix = now_unix_ms();
        let cutoff = now_unix.saturating_sub(DEC_RING_RETENTION_MS);
        let mut guard = self.inner.lock().unwrap();
        if guard.decision_ring.len == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(guard.decision_ring.len);
        while guard.decision_ring.len > 0 {
            let idx = guard.decision_ring.tail;
            let slot = guard.decision_ring.slots[idx];
            guard.decision_ring.tail = (idx + 1) & (DECISION_RING_CAP - 1);
            guard.decision_ring.len -= 1;
            let rec = expand_decision_slot(&slot);
            if guard.recent_decisions.len() >= MAX_RECENT_DECISIONS {
                guard.recent_decisions.pop_front();
            }
            guard.recent_decisions.push_back(rec.clone());
            out.push(rec);
        }
        while guard
            .recent_decisions
            .front()
            .is_some_and(|r| r.ts_ms < cutoff)
        {
            guard.recent_decisions.pop_front();
        }
        out
    }

    /// Returns up to `256` most recent operational reflex decisions (`<= 24h`), newest first.
    pub fn recent_decisions(&self) -> Vec<StrategyDecisionRecord> {
        let _ = self.drain_pending_decisions();
        let cutoff = now_unix_ms().saturating_sub(DEC_RING_RETENTION_MS);
        let guard = self.inner.lock().unwrap();
        guard
            .recent_decisions
            .iter()
            .rev()
            .filter(|r| r.ts_ms >= cutoff)
            .cloned()
            .collect()
    }

    /// Hydrates operational reflex state from `/var/lib/frontier/reflex-state.json`,
    /// applying the exact Unix-epoch TTL matrix (`6h` veto, `30m` QUIC breaker, `24h` boost/PEP,
    /// `72h` idle subnet eviction, `12h` arm half-life decay, and `24h` decision ring retention).
    pub fn load_reflex_state(&self, path: &Path) -> usize {
        let Ok(raw) = fs::read(path) else {
            return 0;
        };
        let Ok(parsed) = serde_json::from_slice::<PersistedReflexFile>(&raw) else {
            return 0;
        };

        let now_unix = now_unix_ms();
        let evict_cutoff = now_unix.saturating_sub(SUBNET_IDLE_EVICT_MS);
        let dec_cutoff = now_unix.saturating_sub(DEC_RING_RETENTION_MS);

        let mut guard = self.inner.lock().unwrap();
        let prev_seq = self.dec_seq.load(Ordering::Relaxed);
        if parsed.dec_seq > prev_seq {
            self.dec_seq.store(parsed.dec_seq, Ordering::Relaxed);
        }

        let mut loaded = 0usize;
        for item in parsed.subnets {
            if item.last_seen_unix_ms < evict_cutoff || guard.subnets.len() >= MAX_TRACKED_SUBNETS {
                continue;
            }
            let Some(key) = SubnetKey::parse_cidr(&item.subnet) else {
                continue;
            };
            let pref = ConcreteStrategy::from_name(&item.preferred)
                .unwrap_or(ConcreteStrategy::MultiSlice);
            let mut prof = SubnetProfile::new(0, item.last_seen_unix_ms, pref);
            prof.arms = item.arms;

            // Apply 12h half-life decay for idle time elapsed while stopped
            let idle_ms = now_unix.saturating_sub(item.last_seen_unix_ms);
            let halves = (idle_ms / ARM_HALF_LIFE_MS).min(16) as u32;
            if halves > 0 {
                for arm in &mut prof.arms {
                    arm.successes >>= halves;
                    arm.failures >>= halves;
                }
            }

            for (i, &until) in item.veto_until_unix_ms.iter().enumerate() {
                if until > now_unix {
                    prof.veto_until_unix_ms[i] = until;
                }
            }
            prof.avg_rtt_ms = item.avg_rtt_ms;
            if item.byte_freeze_boost && item.boost_until_unix_ms > now_unix {
                prof.byte_freeze_boost = true;
                prof.boost_until_unix_ms = item.boost_until_unix_ms;
            }
            if item.pep_mode && item.pep_until_unix_ms > now_unix {
                prof.pep_mode = true;
                prof.pep_until_unix_ms = item.pep_until_unix_ms;
            }
            if item.decoy_suppressed && item.decoy_suppressed_until_unix_ms > now_unix {
                prof.decoy_suppressed = true;
                prof.decoy_suppressed_until_unix_ms = item.decoy_suppressed_until_unix_ms;
            }
            if item.min_synack_win > 0 && item.min_synack_win_until_unix_ms > now_unix {
                prof.min_synack_win = item.min_synack_win;
                prof.min_synack_win_until_unix_ms = item.min_synack_win_until_unix_ms;
            }
            if item.quic_breaker_until_unix_ms > now_unix {
                prof.quic_breaker_until_unix_ms = item.quic_breaker_until_unix_ms;
            }
            prof.last_dec_seq = item.last_dec_seq;
            guard.subnets.insert(key, prof);
            loaded += 1;
        }

        for rec in parsed.recent_decisions {
            if rec.ts_ms >= dec_cutoff {
                if guard.recent_decisions.len() >= MAX_RECENT_DECISIONS {
                    guard.recent_decisions.pop_front();
                }
                guard.recent_decisions.push_back(rec);
            }
        }
        loaded
    }

    /// Atomically flushes operational reflex state to `/var/lib/frontier/reflex-state.json` (`tmp -> rename`).
    pub fn save_reflex_state_if_dirty(&self, path: &Path, force: bool) -> bool {
        let _ = self.drain_pending_decisions();
        if !force && !self.dirty.swap(false, Ordering::Relaxed) {
            return false;
        }
        self.dirty.store(false, Ordering::Relaxed);
        let now_unix = now_unix_ms();
        let evict_cutoff = now_unix.saturating_sub(SUBNET_IDLE_EVICT_MS);
        let dec_cutoff = now_unix.saturating_sub(DEC_RING_RETENTION_MS);

        let payload = {
            let guard = self.inner.lock().unwrap();
            let mut subnets = Vec::with_capacity(guard.subnets.len());
            for (&key, prof) in &guard.subnets {
                if prof.last_seen_unix_ms > 0 && prof.last_seen_unix_ms < evict_cutoff {
                    continue;
                }
                subnets.push(PersistedSubnetState {
                    subnet: key.format_cidr(),
                    arms: prof.arms,
                    veto_until_unix_ms: prof.veto_until_unix_ms,
                    preferred: prof.preferred.as_str().to_string(),
                    avg_rtt_ms: prof.avg_rtt_ms,
                    byte_freeze_boost: prof.byte_freeze_boost
                        && (prof.boost_until_unix_ms == 0 || prof.boost_until_unix_ms > now_unix),
                    boost_until_unix_ms: prof.boost_until_unix_ms,
                    pep_mode: prof.pep_mode
                        && (prof.pep_until_unix_ms == 0 || prof.pep_until_unix_ms > now_unix),
                    pep_until_unix_ms: prof.pep_until_unix_ms,
                    decoy_suppressed: prof.decoy_suppressed
                        && (prof.decoy_suppressed_until_unix_ms == 0
                            || prof.decoy_suppressed_until_unix_ms > now_unix),
                    decoy_suppressed_until_unix_ms: prof.decoy_suppressed_until_unix_ms,
                    min_synack_win: if prof.min_synack_win_until_unix_ms > now_unix {
                        prof.min_synack_win
                    } else {
                        0
                    },
                    min_synack_win_until_unix_ms: prof.min_synack_win_until_unix_ms,
                    quic_breaker_until_unix_ms: prof.quic_breaker_until_unix_ms,
                    last_dec_seq: prof.last_dec_seq,
                    last_seen_unix_ms: if prof.last_seen_unix_ms > 0 {
                        prof.last_seen_unix_ms
                    } else {
                        now_unix
                    },
                });
            }
            let recent_decisions: Vec<StrategyDecisionRecord> = guard
                .recent_decisions
                .iter()
                .filter(|r| r.ts_ms >= dec_cutoff)
                .cloned()
                .collect();

            PersistedReflexFile {
                version: 1,
                saved_unix_ms: now_unix,
                dec_seq: self.dec_seq.load(Ordering::Relaxed),
                subnets,
                recent_decisions,
            }
        };

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec(&payload)
            && fs::write(&tmp, &bytes).is_ok()
        {
            return fs::rename(&tmp, path).is_ok();
        }
        false
    }

    /// Loads `StrategyPlaybook` from `/var/lib/frontier/playbook.json` on startup.
    pub fn load_playbook(&self, path: &Path) -> bool {
        let Ok(raw) = fs::read(path) else {
            return false;
        };
        let Ok(pb) = serde_json::from_slice::<StrategyPlaybook>(&raw) else {
            return false;
        };
        self.apply_playbook(pb, false, None).is_ok()
    }

    /// Validates, compiles into a zero-alloc LPM table in RAM, and atomically persists `StrategyPlaybook`
    /// (`frontier` is the single writer of `playbook.json`).
    pub fn apply_playbook(
        &self,
        mut incoming: StrategyPlaybook,
        preserve_pins: bool,
        persist_path: Option<&Path>,
    ) -> Result<StrategyPlaybook, String> {
        let now_unix = now_unix_ms();
        if incoming.generated_unix_ms == 0 {
            incoming.generated_unix_ms = now_unix;
        }
        if incoming.version == 0 {
            let prev_ver = self.playbook.read().unwrap().raw.version;
            incoming.version = prev_ver.saturating_add(1);
        }

        if preserve_pins {
            fn norm_mask(m: u16) -> u16 {
                let c = m & ALL_STRATEGIES_MASK;
                if c == 0 { ALL_STRATEGIES_MASK } else { c }
            }
            fn norm_pref(p: Option<&str>) -> Option<&str> {
                p.map(str::trim).filter(|s| !s.is_empty())
            }
            let prev_active: Vec<PlaybookRule> = self
                .playbook
                .read()
                .unwrap()
                .raw
                .rules
                .iter()
                .filter(|r| r.expires_unix_ms == 0 || r.expires_unix_ms > now_unix)
                .cloned()
                .collect();

            // 1. Preserve existing operator pins unless explicitly replaced by a new operator pin for the same CIDR
            let existing_pins: Vec<PlaybookRule> = prev_active
                .iter()
                .filter(|r| {
                    r.operator_pinned
                        && !incoming
                            .rules
                            .iter()
                            .any(|nr| nr.operator_pinned && nr.cidr.trim() == r.cidr.trim())
                })
                .cloned()
                .collect();
            if !existing_pins.is_empty() {
                incoming.rules.retain(|r| {
                    r.operator_pinned
                        || !existing_pins
                            .iter()
                            .any(|pin| pin.cidr.trim() == r.cidr.trim())
                });
            }

            // 2. Preserve remaining TTL (`expires_unix_ms`) of existing auto-rules whose routing policy did not change
            for rule in &mut incoming.rules {
                if rule.operator_pinned {
                    continue;
                }
                if let Some(prev) = prev_active.iter().find(|p| {
                    !p.operator_pinned
                        && p.expires_unix_ms > now_unix
                        && p.cidr.trim() == rule.cidr.trim()
                }) && norm_pref(prev.preferred_strategy.as_deref())
                    == norm_pref(rule.preferred_strategy.as_deref())
                    && norm_mask(prev.allowed_strategies_mask)
                        == norm_mask(rule.allowed_strategies_mask)
                    && prev.force_128k_boost == rule.force_128k_boost
                    && prev.canary_pct == rule.canary_pct
                    && prev
                        .viterbi_regime
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case(rule.viterbi_regime.as_deref().unwrap_or("").trim())
                    && prev
                        .quic_profile
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case(rule.quic_profile.as_deref().unwrap_or("").trim())
                    && prev.ensemble == rule.ensemble
                    && prev.knobs_hint == rule.knobs_hint
                {
                    rule.expires_unix_ms = prev.expires_unix_ms;
                }
            }

            // 3. Retain non-expired old auto-rules temporarily absent from the new ClickHouse slice until their TTL expires
            for prev in &prev_active {
                if prev.operator_pinned || prev.expires_unix_ms <= now_unix {
                    continue;
                }
                if incoming.rules.len() >= 512 {
                    break;
                }
                let present = incoming
                    .rules
                    .iter()
                    .any(|nr| nr.cidr.trim() == prev.cidr.trim())
                    || existing_pins
                        .iter()
                        .any(|pin| pin.cidr.trim() == prev.cidr.trim());
                if !present {
                    incoming.rules.push(prev.clone());
                }
            }

            if !existing_pins.is_empty() {
                incoming.rules.extend(existing_pins);
            }
        }

        let global_preferred_hybrid = match incoming
            .global_preferred_strategy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => Some(
                HybridProfile::from_name(name)
                    .ok_or_else(|| format!("unknown global_preferred_strategy `{name}`"))?,
            ),
            None => None,
        };
        let global_preferred = global_preferred_hybrid.map(HybridProfile::primary_strategy);
        let global_allowed_mask = if (incoming.global_allowed_mask & ALL_STRATEGIES_MASK) == 0 {
            ALL_STRATEGIES_MASK
        } else {
            incoming.global_allowed_mask & ALL_STRATEGIES_MASK
        };

        let mut compiled_rules = Vec::with_capacity(incoming.rules.len());
        for rule in &mut incoming.rules {
            let (net, _) = IpNet::parse(&rule.cidr)?;
            let prefix_len = match net {
                IpNet::V4 { prefix, .. } => prefix,
                IpNet::V6 { prefix, .. } => prefix,
            };
            let preferred_hybrid = match rule
                .preferred_strategy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(name) => Some(
                    HybridProfile::from_name(name)
                        .ok_or_else(|| format!("unknown playbook strategy `{name}`"))?,
                ),
                None => None,
            };
            let preferred = preferred_hybrid.map(HybridProfile::primary_strategy);

            let mut ensemble_profiles = [HybridProfile::default(); MAX_ENSEMBLE_SLOTS];
            let mut ensemble_weights = [0u8; MAX_ENSEMBLE_SLOTS];
            let mut ensemble_len = 0usize;
            for slot in rule.ensemble.iter().take(MAX_ENSEMBLE_SLOTS) {
                if slot.weight_pct == 0 {
                    continue;
                }
                let hp = HybridProfile::from_name(&slot.profile)
                    .ok_or_else(|| format!("unknown ensemble profile `{}`", slot.profile))?;
                ensemble_profiles[ensemble_len] = hp;
                ensemble_weights[ensemble_len] = slot.weight_pct;
                ensemble_len += 1;
            }
            let regime = rule
                .viterbi_regime
                .as_deref()
                .and_then(ViterbiRegime::from_name)
                .unwrap_or(ViterbiRegime::Transparent);
            let quic_profile = match rule
                .quic_profile
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(name) => Some(
                    QuicProfile::from_name(name)
                        .ok_or_else(|| format!("unknown playbook quic_profile `{name}`"))?,
                ),
                None => None,
            };
            let knobs_hint = rule.knobs_hint.map(MicroKnobs::from);

            if !rule.operator_pinned && rule.expires_unix_ms == 0 {
                rule.expires_unix_ms = now_unix.saturating_add(DEFAULT_PLAYBOOK_TTL_MS);
            }
            compiled_rules.push(CompiledPlaybookRule {
                net,
                prefix_len,
                allowed_mask: if (rule.allowed_strategies_mask & ALL_STRATEGIES_MASK) == 0 {
                    ALL_STRATEGIES_MASK
                } else {
                    rule.allowed_strategies_mask & ALL_STRATEGIES_MASK
                },
                preferred,
                preferred_hybrid,
                ensemble_profiles,
                ensemble_weights,
                ensemble_len: ensemble_len as u8,
                canary_pct: rule.canary_pct.min(25),
                regime,
                quic_profile,
                knobs_hint,
                force_128k_boost: rule.force_128k_boost,
                operator_pinned: rule.operator_pinned,
                expires_unix_ms: rule.expires_unix_ms,
            });
        }

        // Sort operator pins first, then Longest-Prefix Match (most specific `/32` > `/24` > `/14..22` BGP umbrella)
        compiled_rules.sort_by(|a, b| {
            b.operator_pinned
                .cmp(&a.operator_pinned)
                .then_with(|| b.prefix_len.cmp(&a.prefix_len))
        });

        if let Some(path) = persist_path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = path.with_extension("json.tmp");
            let bytes = serde_json::to_vec_pretty(&incoming)
                .map_err(|e| format!("serialize playbook failed: {e}"))?;
            fs::write(&tmp, &bytes).map_err(|e| format!("write playbook tmp failed: {e}"))?;
            fs::rename(&tmp, path).map_err(|e| format!("rename playbook failed: {e}"))?;
        }

        let out = incoming.clone();
        let hwm = incoming.based_on_dec_hwm;
        let mut guard = self.playbook.write().unwrap();
        guard.raw = incoming;
        guard.based_on_dec_hwm = hwm;
        guard.global_allowed_mask = global_allowed_mask;
        guard.global_preferred = global_preferred;
        guard.global_preferred_hybrid = global_preferred_hybrid;
        guard.lpm_rules = compiled_rules;
        Ok(out)
    }

    pub fn playbook_snapshot(&self) -> StrategyPlaybook {
        let now_unix = now_unix_ms();
        let guard = self.playbook.read().unwrap();
        let mut snap = guard.raw.clone();
        snap.rules
            .retain(|r| r.expires_unix_ms == 0 || r.expires_unix_ms > now_unix);
        snap
    }

    #[inline]
    fn match_playbook_hot(
        &self,
        ip: IpAddr,
        now_unix: u64,
    ) -> (
        Option<CompiledPlaybookRule>,
        u64,
        u16,
        Option<ConcreteStrategy>,
        Option<HybridProfile>,
    ) {
        let guard = self.playbook.read().unwrap();
        let hwm = guard.based_on_dec_hwm;
        let g_mask = if guard.global_allowed_mask == 0 {
            ALL_STRATEGIES_MASK
        } else {
            guard.global_allowed_mask
        };
        let g_pref = guard.global_preferred;
        let g_pref_hybrid = guard.global_preferred_hybrid;
        for &rule in &guard.lpm_rules {
            if (rule.expires_unix_ms == 0 || rule.expires_unix_ms > now_unix)
                && rule.net.contains(ip)
            {
                return (Some(rule), hwm, g_mask, g_pref, g_pref_hybrid);
            }
        }
        (None, hwm, g_mask, g_pref, g_pref_hybrid)
    }

    /// Periodically decays stale anomaly scores across all tracked subnets, evicts `> 72h` silent subnets,
    /// and refreshes `threat_level`.
    pub fn decay_idle_scores(&self, now_ms: u64) {
        let now_unix = now_unix_ms();
        let evict_cutoff = now_unix.saturating_sub(SUBNET_IDLE_EVICT_MS);
        let mut guard = self.inner.lock().unwrap();
        guard.subnets.retain(|_, prof| {
            prof.last_seen_unix_ms == 0 || prof.last_seen_unix_ms >= evict_cutoff
        });
        for prof in guard.subnets.values_mut() {
            prof.apply_time_decay(now_ms);
            prof.refresh_unix_ttls(now_unix);
        }
        self.recompute_threat_locked(&guard);
    }

    /// Recommends the highest-performing polymorphic strategy for `client_ip`'s subnet.
    pub fn recommend_strategy<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> ConcreteStrategy {
        self.recommend_strategy_masked(client_ip, cfg, ALL_STRATEGIES_MASK, now_ms)
    }

    /// Recommends the highest-performing polymorphic strategy restricted to `enabled_mask`,
    /// applying the conflict-free 3-Level Cross-ASN Warm-Start + Reflex hierarchy (`0` heap allocs on hot path):
    /// `Operator Pin > Local 6h Reflex Veto > L1 (/24) > L2 (BGP Umbrella) > L3 (Cross-ASN Global Prior) > 12-Arm UCB1`.
    pub fn recommend_strategy_masked<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        cfg: &HeuristicsConfig,
        enabled_mask: u16,
        now_ms: u64,
    ) -> ConcreteStrategy {
        let nonce = self.rng.next_u64();
        let base_mask = if (enabled_mask & ALL_STRATEGIES_MASK) == 0 {
            ALL_STRATEGIES_MASK
        } else {
            enabled_mask & ALL_STRATEGIES_MASK
        };
        let ip = client_ip.into();
        let now_unix = now_unix_ms();
        let (pb_match, pb_hwm, global_mask, global_pref, _) = self.match_playbook_hot(ip, now_unix);

        // Explicit manual operator pin always wins if enabled
        if let Some(rule) = pb_match
            && rule.operator_pinned
        {
            if let Some(pref) = rule.preferred
                && (base_mask & (1u16 << (pref as u8))) != 0
            {
                return pref;
            }
            let pinned_mask = base_mask & rule.allowed_mask;
            if pinned_mask != 0 {
                return SubnetProfile::pick_from_mask(pinned_mask, nonce);
            }
        }

        if !cfg.enabled || !cfg.subnet_bandit {
            return SubnetProfile::pick_from_mask(base_mask, nonce);
        }

        let prefix = SubnetKey::from_ip(ip);
        let mut guard = self.inner.lock().unwrap();
        let is_new = !guard.subnets.contains_key(&prefix);
        let entry = Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        entry.apply_time_decay(now_ms);
        entry.refresh_unix_ttls(now_unix);
        entry.last_seen_ms = now_ms;
        entry.last_seen_unix_ms = now_unix;
        entry.touch_member(ip, 0, 0, 0, now_ms);

        // Subtract active 6h local reflex quarantine mask (`local_veto_mask`)
        let veto_mask = entry.active_veto_mask(now_unix);
        let mut eff_mask = if (base_mask & !veto_mask) != 0 {
            base_mask & !veto_mask
        } else {
            base_mask
        };

        // 3-Level Cross-ASN Warm-Start:
        // - Level 1 (exact `/24` or `/48` CIDR) & Level 2 (parent BGP supernet `/12..23` umbrella) via LPM `pb_match`
        // - Level 3 (Global Cross-ASN Consensus Prior `global_pref` & `global_mask`) for brand-new unseen ASNs!
        if let Some(rule) = pb_match {
            let local_has_fresher_reflex = entry.last_dec_seq > pb_hwm;
            let pb_mask = eff_mask & rule.allowed_mask;
            if pb_mask != 0 {
                eff_mask = pb_mask;
            }
            if rule.force_128k_boost && !entry.byte_freeze_boost {
                entry.byte_freeze_boost = true;
                entry.boost_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
            }
            if let Some(pref) = rule.preferred
                && !local_has_fresher_reflex
                && (eff_mask & (1u16 << (pref as u8))) != 0
                && (is_new || entry.arms[entry.preferred as usize].successes == 0)
            {
                entry.preferred = pref;
                if entry.arms[pref as usize].successes == 0
                    && entry.arms[pref as usize].failures == 0
                {
                    entry.warm_seeded = true;
                }
            }
        } else if entry.last_dec_seq == 0 {
            let g_int = eff_mask & global_mask;
            if g_int != 0 {
                eff_mask = g_int;
            }
            if let Some(g_pref) = global_pref
                && (eff_mask & (1u16 << (g_pref as u8))) != 0
                && (is_new || entry.arms[entry.preferred as usize].successes == 0)
            {
                entry.preferred = g_pref;
                if entry.arms[g_pref as usize].successes == 0
                    && entry.arms[g_pref as usize].failures == 0
                {
                    entry.warm_seeded = true;
                }
            }
        }

        // 12-arm UCB1 selection within `eff_mask`
        entry.select_best_strategy(eff_mask, nonce)
    }
}

/// Consolidated single-lock routing & micro-parameter snapshot returned on `SYN+ACK` and `ClientHello`.
#[derive(Debug, Clone, Copy)]
pub struct HybridRouteDecision {
    pub hybrid: HybridProfile,
    pub knobs: MicroKnobs,
    pub pep_mode: bool,
    pub boost_128k: bool,
    pub decoy_suppressed: bool,
    pub min_synack_floor: u16,
}

impl HeuristicsEngine {
    /// Zero-allocation v1.2.0 selector uniting:
    /// 1. 4-Phase Composable Hybrid Profiles (`HybridProfile`) with Cross-Phase Physical Invariants,
    /// 2. Weighted Strategy Ensembles (`Top-3 + Canary`) with instant Soft-Failover against local 6h vetoes,
    /// 3. `Int8 Residual NeuralEngine` socket-context scoring & dynamic `MicroKnobs(u64)` synthesis.
    #[allow(clippy::too_many_arguments)]
    pub fn recommend_hybrid_profile(
        &self,
        client_ip: IpAddr,
        os: TcpOsClass,
        has_tsopt: bool,
        has_sack: bool,
        syn_ttl: u8,
        client_wscale: u8,
        cfg: &HeuristicsConfig,
        enabled_mask: u16,
        neural: &NeuralEngine,
        now_ms: u64,
    ) -> (HybridProfile, MicroKnobs) {
        let dec = self.recommend_hybrid_route_ctx(
            client_ip,
            os,
            has_tsopt,
            has_sack,
            syn_ttl,
            client_wscale,
            0,
            true,
            false,
            cfg,
            enabled_mask,
            neural,
            now_ms,
        );
        (dec.hybrid, dec.knobs)
    }

    /// Single-lock context-aware hybrid route + `MicroKnobs` evaluator (`0` redundant `Mutex` roundtrips).
    #[allow(clippy::too_many_arguments)]
    pub fn recommend_hybrid_route_ctx(
        &self,
        client_ip: IpAddr,
        os: TcpOsClass,
        has_tsopt: bool,
        has_sack: bool,
        syn_ttl: u8,
        client_wscale: u8,
        measured_rtt_ms: u16,
        has_h2_alpn: bool,
        has_ech: bool,
        cfg: &HeuristicsConfig,
        enabled_mask: u16,
        neural: &NeuralEngine,
        now_ms: u64,
    ) -> HybridRouteDecision {
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let base_mask = if (enabled_mask & ALL_STRATEGIES_MASK) == 0 {
            ALL_STRATEGIES_MASK
        } else {
            enabled_mask & ALL_STRATEGIES_MASK
        };
        let (pb_match, pb_hwm, global_mask, global_pref, global_pref_hybrid) =
            self.match_playbook_hot(client_ip, now_unix);

        let prefix = SubnetKey::from_ip(client_ip);
        // Single-lock read/update of SubnetProfile + UCB1 fallback arm selection + Inter-Flow Temporal Drift sequence (`0` extra locks!)
        let (
            pep_mode,
            boost_128k,
            decoy_suppressed,
            min_synack_floor,
            avg_rtt_ms,
            veto_mask,
            local_fresher,
            ucb_fallback_strat,
            drift_seq,
            recent_failed_strat,
        ) = {
            let mut guard = self.inner.lock().unwrap();
            if cfg.enabled && cfg.subnet_bandit {
                let is_new = !guard.subnets.contains_key(&prefix);
                let entry =
                    Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
                entry.apply_time_decay(now_ms);
                entry.refresh_unix_ttls(now_unix);
                entry.last_seen_ms = now_ms;
                entry.last_seen_unix_ms = now_unix;
                entry.touch_member(client_ip, 0, 0, 0, now_ms);
                entry.temporal_drift_seq = entry.temporal_drift_seq.wrapping_add(1);
                let d_seq = entry.temporal_drift_seq;

                let v_mask = entry.active_veto_mask(now_unix);
                let mut eff_mask = if (base_mask & !v_mask) != 0 {
                    base_mask & !v_mask
                } else {
                    base_mask
                };

                if let Some(ref rule) = pb_match {
                    let fresher = entry.last_dec_seq > pb_hwm;
                    let pb_m = eff_mask & rule.allowed_mask;
                    if pb_m != 0 {
                        eff_mask = pb_m;
                    }
                    if rule.force_128k_boost && !entry.byte_freeze_boost {
                        entry.byte_freeze_boost = true;
                        entry.boost_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
                    }
                    if let Some(pref) = rule.preferred
                        && !fresher
                        && (eff_mask & (1u16 << (pref as u8))) != 0
                        && (is_new || entry.arms[entry.preferred as usize].successes == 0)
                    {
                        entry.preferred = pref;
                        if entry.arms[pref as usize].successes == 0
                            && entry.arms[pref as usize].failures == 0
                        {
                            entry.warm_seeded = true;
                        }
                    }
                } else if entry.last_dec_seq == 0 {
                    let g_int = eff_mask & global_mask;
                    if g_int != 0 {
                        eff_mask = g_int;
                    }
                    if let Some(g_pref) = global_pref
                        && (eff_mask & (1u16 << (g_pref as u8))) != 0
                        && (is_new || entry.arms[entry.preferred as usize].successes == 0)
                    {
                        entry.preferred = g_pref;
                        if entry.arms[g_pref as usize].successes == 0
                            && entry.arms[g_pref as usize].failures == 0
                        {
                            entry.warm_seeded = true;
                        }
                    }
                }

                let min_floor = if entry.min_synack_win_until_unix_ms > now_unix {
                    entry.min_synack_win
                } else {
                    0
                };
                let recent_fail = (entry.last_escalation_ms > 0
                    && now_ms.saturating_sub(entry.last_escalation_ms) <= 180_000)
                    .then_some(entry.last_escalated_strategy)
                    .flatten();
                (
                    entry.pep_mode,
                    entry.byte_freeze_boost
                        || pb_match.as_ref().is_some_and(|r| r.force_128k_boost),
                    entry.decoy_suppressed,
                    min_floor,
                    entry.avg_rtt_ms,
                    v_mask,
                    entry.last_dec_seq > pb_hwm && entry.causal_override,
                    entry.select_best_strategy(eff_mask, nonce),
                    d_seq,
                    recent_fail,
                )
            } else if let Some(prof) = guard.subnets.get_mut(&prefix) {
                prof.refresh_unix_ttls(now_unix);
                prof.temporal_drift_seq = prof.temporal_drift_seq.wrapping_add(1);
                let d_seq = prof.temporal_drift_seq;
                let min_floor = if prof.min_synack_win_until_unix_ms > now_unix {
                    prof.min_synack_win
                } else {
                    0
                };
                let recent_fail = (prof.last_escalation_ms > 0
                    && now_ms.saturating_sub(prof.last_escalation_ms) <= 180_000)
                    .then_some(prof.last_escalated_strategy)
                    .flatten();
                (
                    prof.pep_mode,
                    prof.byte_freeze_boost || pb_match.as_ref().is_some_and(|r| r.force_128k_boost),
                    prof.decoy_suppressed,
                    min_floor,
                    prof.avg_rtt_ms,
                    prof.active_veto_mask(now_unix),
                    prof.last_dec_seq > pb_hwm && prof.causal_override,
                    SubnetProfile::pick_from_mask(base_mask, nonce),
                    d_seq,
                    recent_fail,
                )
            } else {
                (
                    false,
                    pb_match.as_ref().is_some_and(|r| r.force_128k_boost),
                    false,
                    0,
                    0,
                    0,
                    false,
                    SubnetProfile::pick_from_mask(base_mask, nonce),
                    (nonce as u32),
                    None,
                )
            }
        };

        // Golden-ratio Weyl sequence for Inter-Flow Temporal Drift (`0` heap allocations)
        let drift_phi = (drift_seq as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);

        let eff_rtt = if measured_rtt_ms > 0 {
            measured_rtt_ms
        } else {
            avg_rtt_ms
        };
        let regime = pb_match.as_ref().map(|r| r.regime).unwrap_or(if pep_mode {
            ViterbiRegime::SplitTcpPep
        } else if decoy_suppressed {
            ViterbiRegime::ShortIxNoDecoy
        } else if boost_128k {
            ViterbiRegime::PostHsEtcShaper
        } else {
            ViterbiRegime::Transparent
        });

        let sock_ctx = SocketContext::build(
            os,
            has_tsopt,
            has_sack,
            syn_ttl,
            eff_rtt,
            client_wscale,
            has_h2_alpn,
            has_ech,
            regime,
            pep_mode,
            boost_128k,
            decoy_suppressed,
        );
        let gen_slots = neural.generative_slots_raw();
        let ml = neural.infer_hot(&sock_ctx, nonce ^ drift_phi);
        let raw_knobs = if let Some(ref rule) = pb_match
            && let Some(hint) = rule.knobs_hint
        {
            // Blend Playbook carrier route hint with per-socket jitter, measured RTT & boost flags
            let jitter = ((nonce >> 8) % 7) as i8 - 3;
            let eff_pace = if eff_rtt > 0 && eff_rtt <= 6 {
                hint.pace_scale_pct().min(80)
            } else if eff_rtt >= 70 {
                hint.pace_scale_pct().max(125)
            } else {
                hint.pace_scale_pct()
            };
            MicroKnobs::pack(
                hint.synack_win_min(),
                hint.synack_win_max(),
                eff_pace,
                if boost_128k {
                    hint.shaping_budget_kib().max(128)
                } else {
                    hint.shaping_budget_kib()
                },
                if sock_ctx.estimated_hops <= 7 {
                    4
                } else {
                    hint.decoy_ttl_margin()
                },
                hint.sni_cut_offset().saturating_add(jitter).clamp(-8, 14),
                hint.frame_profile(),
                hint.jitter_pct(),
            )
        } else {
            ml.knobs
        };
        // Apply Inter-Flow Temporal Drift to MicroKnobs so consecutive flows from the same `/24`
        // never repeat static `(SYN+ACK win, MicroPacer cadence, SNI cut offset, knobs_digest)` tuples
        let win_drift = ((drift_phi >> 12) & 0x03) as u8;
        let pace_drift = (((drift_phi >> 20) % 13) as i16) - 5;
        let cut_drift = (((drift_phi >> 28) % 7) as i8) - 3;
        let jit_drift = ((drift_phi >> 36) % 6) as u8;
        let drifted_win_min = raw_knobs.synack_win_min().saturating_add(win_drift).min(60);
        let drifted_win_max = raw_knobs
            .synack_win_max()
            .saturating_add(win_drift)
            .max(drifted_win_min + 6)
            .min(96);
        let drifted_pace = (raw_knobs.pace_scale_pct() as i16 + pace_drift).clamp(45, 220) as u8;
        let drifted_cut = raw_knobs
            .sni_cut_offset()
            .saturating_add(cut_drift)
            .clamp(-8, 14);
        let drifted_jitter = raw_knobs.jitter_pct().saturating_add(jit_drift).min(38);
        let mut knobs = MicroKnobs::pack(
            drifted_win_min,
            drifted_win_max,
            drifted_pace,
            raw_knobs.shaping_budget_kib(),
            raw_knobs.decoy_ttl_margin(),
            drifted_cut,
            raw_knobs.frame_profile(),
            drifted_jitter,
        );
        if boost_128k {
            knobs = knobs.with_boost_128k();
        }

        let finish = |hp: HybridProfile| -> HybridRouteDecision {
            let enforced = hp.enforce_invariants(has_tsopt, pep_mode, decoy_suppressed);
            if enforced.is_hybrid() {
                neural
                    .hybrid_selections_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            HybridRouteDecision {
                hybrid: enforced,
                knobs,
                pep_mode,
                boost_128k,
                decoy_suppressed,
                min_synack_floor,
            }
        };

        let all_twelve_open = base_mask == ALL_STRATEGIES_MASK;

        // Tier 1: Manual Operator Pin (supports classic strategies, topological anchors, and any `gen_*` hybrid!)
        if let Some(ref rule) = pb_match
            && rule.operator_pinned
        {
            if let Some(hp) = rule.preferred_hybrid {
                if hp.is_hybrid() && all_twelve_open && (veto_mask & hp.phases_mask()) == 0 {
                    return finish(hp);
                }
                if let Some(pref) = rule.preferred
                    && (base_mask & (1u16 << (pref as u8))) != 0
                {
                    return finish(HybridProfile::uniform(pref));
                }
            }
            let pinned_mask = base_mask & rule.allowed_mask;
            if pinned_mask != 0 {
                return finish(HybridProfile::uniform(SubnetProfile::pick_from_mask(
                    pinned_mask,
                    nonce,
                )));
            }
        }

        // Tier 2: Weighted Strategy Ensemble (`Top-5 + Canary`) with Soft-Failover, Live Generative Slots & Inter-Flow Temporal Drift
        if cfg.enabled
            && cfg.subnet_bandit
            && !local_fresher
            && let Some(ref rule) = pb_match
            && rule.ensemble_len > 0
        {
            // Softmax / Boltzmann Canary exploration (`1..=25%`) over physically valid profiles
            // outside the active Top-5 ensemble (including live evolved generative slots `16..32`!)
            let count = (rule.ensemble_len as usize).min(MAX_ENSEMBLE_SLOTS);
            if rule.canary_pct > 0 && ((nonce % 100) as u8) < rule.canary_pct && all_twelve_open {
                let mut adj_logits = [i32::MIN; NUM_PROFILES];
                let mut max_logit = i32::MIN;
                for (idx, &logit) in ml.profile_logits.iter().enumerate().take(NUM_PROFILES) {
                    if logit <= -1_000 {
                        continue; // Hard physical incompatibility (e.g. PAWS without TSopt or OOO on PEP)
                    }
                    let cand = NeuralEngine::generative_profile_from_slots(idx, &gen_slots);
                    let in_active_ensemble = rule
                        .ensemble_profiles
                        .iter()
                        .take(count)
                        .any(|ep| ep.same_phases(cand));
                    if in_active_ensemble {
                        continue;
                    }
                    let cand_phases = cand.phases_mask();
                    if (veto_mask & cand_phases) != 0
                        || (rule.allowed_mask & (1u16 << (cand.primary_strategy() as u8))) == 0
                    {
                        continue;
                    }
                    // Subtle +18 exploration affinity ensures topological & generative 4-phase hybrids get probed evenly
                    let adj = logit.saturating_add(if idx >= NUM_STRATEGIES { 18 } else { 0 });
                    adj_logits[idx] = adj;
                    if adj > max_logit {
                        max_logit = adj;
                    }
                }
                if max_logit > i32::MIN {
                    let mut weights = [0u32; NUM_PROFILES];
                    let mut canary_total_w = 0u32;
                    for idx in 0..NUM_PROFILES {
                        let l = adj_logits[idx];
                        if l == i32::MIN {
                            continue;
                        }
                        let w = (l - max_logit + 96).max(12) as u32;
                        weights[idx] = w;
                        canary_total_w = canary_total_w.saturating_add(w);
                    }
                    if canary_total_w > 0 {
                        let mut ticket = (((nonce ^ drift_phi) >> 24) as u32) % canary_total_w;
                        let mut picked = None;
                        for (idx, &w) in weights.iter().enumerate() {
                            if w == 0 {
                                continue;
                            }
                            if ticket < w {
                                picked = Some(NeuralEngine::generative_profile_from_slots(
                                    idx, &gen_slots,
                                ));
                                break;
                            }
                            ticket -= w;
                        }
                        if let Some(c) = picked {
                            neural
                                .ensemble_rotations_total
                                .fetch_add(1, Ordering::Relaxed);
                            return finish(c);
                        }
                    }
                }
            }

            // Soft-Failover + 180s Failed-Phase Cooldown + ML Socket Context + Inter-Flow Temporal Drift (`0` heap allocs)
            const DRIFT_WAVE_PCT: [u32; MAX_ENSEMBLE_SLOTS] = [115, 108, 100, 92, 85];
            let mut eff_w = [0u32; MAX_ENSEMBLE_SLOTS];
            let mut strict_non_cd_w = 0u32;
            let mut hybrid_escape_w = 0u32;
            let mut total_w = 0u32;
            for (i, slot_w) in eff_w.iter_mut().enumerate().take(count) {
                let hp = rule.ensemble_profiles[i];
                let prim = hp.primary_strategy() as u8;
                if (veto_mask & hp.phases_mask()) != 0 {
                    continue;
                }
                if !all_twelve_open && (base_mask & (1u16 << prim)) == 0 {
                    continue;
                }
                let logit = ml.score_hybrid(hp, &gen_slots, &sock_ctx);
                if logit <= -1_000 {
                    continue; // Hard physical incompatibility (e.g. PAWS without TSopt or OOO on PEP)
                }
                let context_mult = (100 + logit.clamp(-60, 120)) as u32;
                let wave_mult = DRIFT_WAVE_PCT[((drift_seq as usize) + i) % MAX_ENSEMBLE_SLOTS];
                let w = (rule.ensemble_weights[i] as u32)
                    .saturating_mul(context_mult)
                    .saturating_mul(wave_mult)
                    / 100;
                *slot_w = w;
                total_w = total_w.saturating_add(w);
                if !recent_failed_strat
                    .is_some_and(|fs| hp.primary_strategy() == fs || hp.inbound_strategy() == fs)
                {
                    strict_non_cd_w = strict_non_cd_w.saturating_add(w);
                }
                if !recent_failed_strat
                    .is_some_and(|fs| !hp.is_hybrid() && hp.primary_strategy() == fs)
                {
                    hybrid_escape_w = hybrid_escape_w.saturating_add(w);
                }
            }

            if strict_non_cd_w > 0 {
                for (i, slot_w) in eff_w.iter_mut().enumerate().take(count) {
                    let hp = rule.ensemble_profiles[i];
                    if recent_failed_strat.is_some_and(|fs| {
                        hp.primary_strategy() == fs || hp.inbound_strategy() == fs
                    }) {
                        *slot_w = 0;
                    }
                }
                total_w = strict_non_cd_w;
            } else if hybrid_escape_w > 0 && hybrid_escape_w < total_w {
                // Uniform base strategy failed (e.g. `record_guillotine`), while a 4-phase hybrid
                // altering Phase I / DecoyMode / Phase IV (e.g. `hybrid_ix_guillotine`) is available:
                // suppress the uniform slot so traffic shifts cleanly to the 4-phase hybrid!
                for (i, slot_w) in eff_w.iter_mut().enumerate().take(count) {
                    let hp = rule.ensemble_profiles[i];
                    if recent_failed_strat
                        .is_some_and(|fs| !hp.is_hybrid() && hp.primary_strategy() == fs)
                    {
                        *slot_w = 0;
                    }
                }
                total_w = hybrid_escape_w;
            }

            if total_w > 0 {
                let mut ticket = (((nonce ^ drift_phi) >> 16) as u32) % total_w;
                let mut chosen_idx = 0usize;
                for (i, &w) in eff_w.iter().enumerate().take(count) {
                    if w == 0 {
                        continue;
                    }
                    if ticket < w {
                        chosen_idx = i;
                        break;
                    }
                    ticket -= w;
                }
                if chosen_idx > 0 {
                    neural
                        .ensemble_rotations_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return finish(rule.ensemble_profiles[chosen_idx]);
            }
        }

        // Tier 3: Standard 3-Level Playbook + Reflex Bandit + Fast ML Hybrid Upgrade on cascaded conditions
        let mut chosen = if let Some(ref rule) = pb_match
            && !local_fresher
            && let Some(hp) = rule.preferred_hybrid
            && hp.is_hybrid()
            && all_twelve_open
            && (veto_mask & hp.phases_mask()) == 0
        {
            hp
        } else if pb_match.is_none()
            && !local_fresher
            && let Some(g_hp) = global_pref_hybrid
            && g_hp.is_hybrid()
            && all_twelve_open
            && (veto_mask & g_hp.phases_mask()) == 0
            && ucb_fallback_strat == g_hp.primary_strategy()
        {
            g_hp
        } else {
            HybridProfile::uniform(ucb_fallback_strat)
        };

        // Automatic Fast-ML Hybrid synthesis when multiple cascaded conditions co-exist on the route:
        if all_twelve_open && !chosen.is_hybrid() {
            if pep_mode && boost_128k {
                // Split-TCP PEP + Post-HS byte freeze -> Anchor #4 `hybrid_pep_psd` or Anchor #1 `hybrid_pep_morph`
                chosen = HybridProfile::from_profile_index(if (nonce & 1) == 0 { 12 } else { 15 });
            } else if decoy_suppressed && min_synack_floor >= 32 {
                // Short IX hop (H14) + Narrow-window BNG filter (H3) -> Anchor #3: `hybrid_bng_wide_psd`
                chosen = HybridProfile::from_profile_index(14);
            } else if decoy_suppressed && boost_128k {
                // Short IX hop (H14) + Post-HS freeze (H7/H15) -> Anchor #2 `hybrid_ix_guillotine` or Anchor #3 `hybrid_bng_wide_psd`
                chosen = HybridProfile::from_profile_index(if (nonce & 1) == 0 { 13 } else { 14 });
            } else if min_synack_floor >= 32 && boost_128k {
                // Narrow SYN+ACK rejected by CPE (H3) + Post-HS freeze -> Wide-window PSD Generative Hybrid (`16` if TSopt) or Anchor #3 (`14` if no-TSopt)
                chosen = if has_tsopt {
                    NeuralEngine::generative_profile_from_slots(16, &gen_slots)
                } else {
                    HybridProfile::from_profile_index(14)
                };
            }
        }

        finish(chosen)
    }

    /// Refreshes `MicroKnobs` and subnet safety flags once actual `syn_rtt_ms`, `ALPN h2`, and `TLS ECH`
    /// are observed on `ClientHello` for a direct connection whose `HybridProfile` was selected on `SYN+ACK`.
    #[allow(clippy::too_many_arguments)]
    pub fn refresh_knobs_for_client_hello(
        &self,
        client_ip: IpAddr,
        os: TcpOsClass,
        has_tsopt: bool,
        has_sack: bool,
        eff_ttl: u8,
        client_wscale: u8,
        measured_rtt_ms: u16,
        has_h2_alpn: bool,
        has_ech: bool,
        neural: &NeuralEngine,
    ) -> (MicroKnobs, bool, bool, bool) {
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let (pb_match, _, _, _, _) = self.match_playbook_hot(client_ip, now_unix);
        let prefix = SubnetKey::from_ip(client_ip);
        let (pep_mode, boost_128k, decoy_suppressed, avg_rtt_ms) = {
            let mut guard = self.inner.lock().unwrap();
            if let Some(prof) = guard.subnets.get_mut(&prefix) {
                prof.refresh_unix_ttls(now_unix);
                (
                    prof.pep_mode,
                    prof.byte_freeze_boost || pb_match.as_ref().is_some_and(|r| r.force_128k_boost),
                    prof.decoy_suppressed,
                    prof.avg_rtt_ms,
                )
            } else {
                (
                    false,
                    pb_match.as_ref().is_some_and(|r| r.force_128k_boost),
                    false,
                    0,
                )
            }
        };
        let eff_rtt = if measured_rtt_ms > 0 {
            measured_rtt_ms
        } else {
            avg_rtt_ms
        };
        let regime = pb_match.as_ref().map(|r| r.regime).unwrap_or(if pep_mode {
            ViterbiRegime::SplitTcpPep
        } else if decoy_suppressed {
            ViterbiRegime::ShortIxNoDecoy
        } else if boost_128k {
            ViterbiRegime::PostHsEtcShaper
        } else {
            ViterbiRegime::Transparent
        });
        let sock_ctx = SocketContext::build(
            os,
            has_tsopt,
            has_sack,
            eff_ttl,
            eff_rtt,
            client_wscale,
            has_h2_alpn,
            has_ech,
            regime,
            pep_mode,
            boost_128k,
            decoy_suppressed,
        );
        let ml = neural.infer_hot(&sock_ctx, nonce);
        let mut knobs = if let Some(ref rule) = pb_match
            && let Some(hint) = rule.knobs_hint
        {
            let jitter = ((nonce >> 8) % 7) as i8 - 3;
            let eff_pace = if eff_rtt > 0 && eff_rtt <= 6 {
                hint.pace_scale_pct().min(80)
            } else if eff_rtt >= 70 {
                hint.pace_scale_pct().max(125)
            } else {
                hint.pace_scale_pct()
            };
            MicroKnobs::pack(
                hint.synack_win_min(),
                hint.synack_win_max(),
                eff_pace,
                if boost_128k {
                    hint.shaping_budget_kib().max(128)
                } else {
                    hint.shaping_budget_kib()
                },
                if sock_ctx.estimated_hops <= 7 {
                    4
                } else {
                    hint.decoy_ttl_margin()
                },
                hint.sni_cut_offset().saturating_add(jitter).clamp(-8, 14),
                hint.frame_profile(),
                hint.jitter_pct(),
            )
        } else {
            ml.knobs
        };
        if boost_128k {
            knobs = knobs.with_boost_128k();
        }
        (knobs, pep_mode, boost_128k, decoy_suppressed)
    }

    /// Records a clean handshake completion (`ct_bypass` reached) for `strategy`.
    pub fn record_handshake_success<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        now_ms: u64,
    ) {
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.apply_time_decay(now_ms);
        profile.last_seen_ms = now_ms;
        profile.last_seen_unix_ms = now_unix;
        profile.touch_member(ip, 1, 0, 0, now_ms);
        profile.arms[strategy as usize].successes =
            profile.arms[strategy as usize].successes.saturating_add(1);
        // Clear any old veto on an arm that just succeeded cleanly
        profile.veto_until_unix_ms[strategy as usize] = 0;
        if profile.byte_freeze_boost {
            profile.boost_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
        }
        if profile.pep_mode {
            profile.pep_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
        }
        profile.rebalance_arms_if_saturated();
        if profile.confirmed_score > 0 {
            profile.confirmed_score -= 1;
        } else {
            profile.scanner_score = profile.scanner_score.saturating_sub(1);
        }
        self.dirty.store(true, Ordering::Relaxed);
        self.recompute_threat_locked(&guard);
    }

    /// Heuristic H1/H3: observes incoming `SYN` bursts from a client subnet.
    pub fn observe_client_syn<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.apply_time_decay(now_ms);
        profile.last_seen_ms = now_ms;
        profile.last_seen_unix_ms = now_unix;
        profile.touch_member(ip, 0, 0, 0, now_ms);

        if now_ms.saturating_sub(profile.syn_window_start_ms) > 2_000 {
            profile.syn_window_start_ms = now_ms;
            profile.syn_count_in_window = 1;
            profile.unacked_syns_in_window = 1;
            return false;
        }
        profile.syn_count_in_window = profile.syn_count_in_window.saturating_add(1);
        profile.unacked_syns_in_window = profile.unacked_syns_in_window.saturating_add(1);
        if profile.unacked_syns_in_window == cfg.syn_burst_threshold {
            profile.confirmed_score = profile.confirmed_score.saturating_add(2);
            profile.last_anomaly_ms = now_ms;
            profile.touch_member(ip, 0, 0, 1, now_ms);
            let count = profile.unacked_syns_in_window;
            Self::push_event(
                &mut guard.events,
                now_ms,
                prefix,
                ip,
                DpiAnomalyKind::SynBurstFanout,
                None,
                format!("half-open SYN flood ({count} unacknowledged SYNs < 2s)"),
            );
            self.recompute_threat_locked(&guard);
            return true;
        }
        false
    }

    /// Heuristic H2: checks whether an incoming `TCP RST` (during or after handshake!) has a spoofed
    /// middlebox IP TTL / IPv6 Hop Limit. Returns `true` if `drop_spoofed_rst` should drop (`NF_DROP`) it!
    pub fn check_spoofed_rst<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        recorded_client_ttl: u8,
        rst_ttl: u8,
        strategy: ConcreteStrategy,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        self.check_spoofed_rst_ex(
            client_ip,
            recorded_client_ttl,
            rst_ttl,
            strategy,
            true,
            cfg,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_spoofed_rst_ex<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        recorded_client_ttl: u8,
        rst_ttl: u8,
        strategy: ConcreteStrategy,
        penalize_strategy: bool,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled
            || recorded_client_ttl == 0
            || is_carrier_syn_proxy_splice(recorded_client_ttl, rst_ttl)
        {
            return false;
        }
        let delta = recorded_client_ttl.abs_diff(rst_ttl);
        if delta < cfg.rst_ttl_delta_threshold {
            return false;
        }

        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();

        let mut guard = self.inner.lock().unwrap();
        if penalize_strategy {
            let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let decision_slot = {
                let profile =
                    Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
                profile.apply_time_decay(now_ms);
                profile.last_seen_unix_ms = now_unix;
                profile.touch_member(ip, 0, 1, 1, now_ms);
                profile.arms[strategy as usize].failures =
                    profile.arms[strategy as usize].failures.saturating_add(2);
                profile.rebalance_arms_if_saturated();
                profile.confirmed_score = profile.confirmed_score.saturating_add(4);
                profile.last_anomaly_ms = now_ms;
                let (next, veto_mask) = profile.escalate_causally(
                    strategy,
                    DpiAnomalyKind::SpoofedRstDropped,
                    true,
                    now_unix,
                );
                profile.last_dec_seq = seq;

                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::SpoofedRstDropped,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: next as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                }
            };
            guard.decision_ring.push(decision_slot);
            self.dirty.store(true, Ordering::Relaxed);
        } else {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 0, 1, now_ms);
        }

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::SpoofedRstDropped,
            penalize_strategy.then_some(strategy),
            format!(
                "forged middlebox RST detected (SYN TTL={recorded_client_ttl}, RST TTL={rst_ttl}, delta={delta})"
            ),
        );
        self.recompute_threat_locked(&guard);
        cfg.drop_spoofed_rst
    }

    /// Heuristic H13: detects stateless raw-socket SYN scanners (`masscan` / `zmap` & cloud raw-SYN bots) on pre-ACK flows.
    ///
    /// Covers three deterministic single-host dual-stack TTL signatures (`SYN` vs kernel `OS RST` from the same hop distance `h ± 3`):
    /// 1. `SYN Initial TTL = 255` -> Linux host `OS RST Initial TTL = 64` (`SYN_TTL - RST_TTL in 189..=193`, `RST_TTL <= 64`)
    /// 2. `SYN Initial TTL = 255` -> Windows host `OS RST Initial TTL = 128` (`SYN_TTL - RST_TTL in 125..=129`, `RST_TTL in 88..=128`)
    /// 3. `SYN Initial TTL = 64`  -> Windows host `OS RST Initial TTL = 128` (`RST_TTL - SYN_TTL in 61..=67`, `SYN_TTL in 28..=64`, `RST_TTL in 88..=128`)
    pub fn check_stateless_syn_scanner<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        recorded_syn_ttl: u8,
        rst_ttl: u8,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_stateless_syn_scanner {
            return false;
        }
        let is_raw255_scanner = if recorded_syn_ttl >= 215 && recorded_syn_ttl > rst_ttl {
            let diff = recorded_syn_ttl - rst_ttl;
            let is_linux_raw = (189..=193).contains(&diff) && rst_ttl <= 64;
            let is_win_raw = (125..=129).contains(&diff) && (88..=128).contains(&rst_ttl);
            is_linux_raw || is_win_raw
        } else {
            false
        };
        let is_win_raw64_scanner = (28..=64).contains(&recorded_syn_ttl)
            && (88..=128).contains(&rst_ttl)
            && (61..=67).contains(&(rst_ttl - recorded_syn_ttl));
        if !is_raw255_scanner && !is_win_raw64_scanner {
            return false;
        }
        let signed_delta = (recorded_syn_ttl as i16) - (rst_ttl as i16);

        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.touch_member(ip, 0, 0, 1, now_ms);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::StatelessSynScanner,
            None,
            format!(
                "stateless raw-SYN scanner detected (masscan/zmap: SYN TTL={recorded_syn_ttl}, OS RST TTL={rst_ttl}, delta={signed_delta})"
            ),
        );
        true
    }

    /// Heuristic H4: records repeated retransmission stall at the excised hole boundary.
    pub fn observe_hole_stall<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        retransmits: u8,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || retransmits != cfg.hole_stall_retransmits {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();

        let mut guard = self.inner.lock().unwrap();
        let maybe_slot = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 1, 1, now_ms);
            if profile.is_parallel_burst_duplicate(
                ip,
                strategy,
                DpiAnomalyKind::HoleRetransmitStall,
                now_ms,
            ) {
                None
            } else {
                let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
                profile.arms[strategy as usize].failures =
                    profile.arms[strategy as usize].failures.saturating_add(1);
                let arm = profile.arms[strategy as usize];
                let veto_now = (arm.failures >= 2
                    && arm.failures.saturating_mul(2) > arm.successes)
                    || (arm.successes == 0
                        && matches!(
                            strategy,
                            ConcreteStrategy::SingleHole
                                | ConcreteStrategy::DisorderReverse
                                | ConcreteStrategy::DualHole
                        ));
                profile.rebalance_arms_if_saturated();
                profile.confirmed_score = profile.confirmed_score.saturating_add(2);
                profile.last_anomaly_ms = now_ms;
                let (next, veto_mask) = profile.escalate_causally(
                    strategy,
                    DpiAnomalyKind::HoleRetransmitStall,
                    veto_now,
                    now_unix,
                );
                profile.last_dec_seq = seq;
                self.dirty.store(true, Ordering::Relaxed);

                Some(CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::HoleRetransmitStall,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: next as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                })
            }
        };
        if let Some(slot) = maybe_slot {
            guard.decision_ring.push(slot);
        }

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::HoleRetransmitStall,
            Some(strategy),
            format!("hole retransmission stall ({retransmits}x) -> rotating subnet strategy"),
        );
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H1/H3: records handshake expiration before reaching `ct_bypass`.
    pub fn observe_expired_handshake<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        client_ack_seen: bool,
        desynced: bool,
        strategy: ConcreteStrategy,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> DpiAnomalyKind {
        let kind = if !client_ack_seen {
            DpiAnomalyKind::SynAckBlackhole
        } else {
            DpiAnomalyKind::PostClientHelloBlackhole
        };
        if !cfg.enabled {
            return kind;
        }

        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let maybe_slot = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_anomaly_ms = now_ms;
            profile.last_seen_unix_ms = now_unix;
            if desynced {
                profile.touch_member(ip, 0, 1, 1, now_ms);
                if profile.is_parallel_burst_duplicate(ip, strategy, kind, now_ms) {
                    None
                } else {
                    let (allow_rotation, allow_veto) =
                        profile.evaluate_single_ip_timeout_cascade(ip, now_ms, now_unix);
                    profile.arms[strategy as usize].failures =
                        profile.arms[strategy as usize].failures.saturating_add(1);
                    let arm = profile.arms[strategy as usize];
                    if kind == DpiAnomalyKind::SynAckBlackhole {
                        profile.min_synack_win = 64;
                        profile.min_synack_win_until_unix_ms =
                            now_unix.saturating_add(BOOST_128K_TTL_MS);
                    } else if matches!(
                        strategy,
                        ConcreteStrategy::WindowCascade
                            | ConcreteStrategy::InorderRecordStep
                            | ConcreteStrategy::DecoyFreeMicroslice
                    ) && arm.failures >= 2
                    {
                        profile.min_synack_win = profile.min_synack_win.max(24);
                        profile.min_synack_win_until_unix_ms =
                            now_unix.saturating_add(BOOST_128K_TTL_MS);
                    }
                    profile.rebalance_arms_if_saturated();
                    if !allow_rotation {
                        None
                    } else {
                        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
                        let veto_now = allow_veto
                            && arm.failures >= 2
                            && arm.failures.saturating_mul(2) > arm.successes;
                        let (next, veto_mask) =
                            profile.escalate_causally(strategy, kind, veto_now, now_unix);
                        profile.confirmed_score = profile.confirmed_score.saturating_add(2);
                        profile.last_dec_seq = seq;
                        self.dirty.store(true, Ordering::Relaxed);
                        Some(CompactDecisionSlot {
                            dec_seq: seq,
                            unix_ms: now_unix,
                            prefix,
                            client_ip: ip,
                            trigger: kind,
                            old_strategy_idx: strategy as u8,
                            new_strategy_idx: next as u8,
                            local_veto_mask: veto_mask,
                            boost_128k: profile.byte_freeze_boost,
                            pep_mode: profile.pep_mode,
                            quic_breaker: profile.quic_breaker_until_ms > now_ms
                                || profile.quic_breaker_until_unix_ms > now_unix,
                            rtt_ms: profile.avg_rtt_ms,
                            arm_scores: profile.compact_arm_scores(),
                        })
                    }
                }
            } else {
                let verified_subscriber = profile.member_is_verified(ip);
                profile.touch_member(ip, 0, 0, 1, now_ms);
                if verified_subscriber && kind == DpiAnomalyKind::SynAckBlackhole {
                    // Verified subscriber IP hitting pre-ACK SYN+ACK loss (e.g. CPE/BNG dropping narrow SYN+ACK windows):
                    // widen `min_synack_win` floor to 48 B without polluting `scanner_score`!
                    profile.min_synack_win = profile.min_synack_win.max(48);
                    profile.min_synack_win_until_unix_ms =
                        now_unix.saturating_add(BOOST_128K_TTL_MS);
                    self.dirty.store(true, Ordering::Relaxed);
                } else {
                    // Unverified half-open internet port scans (Shodan/Masscan) only bump capped scanner_score
                    profile.scanner_score = profile.scanner_score.saturating_add(1).min(4);
                }
                None
            }
        };
        if let Some(slot) = maybe_slot {
            guard.decision_ring.push(slot);
        }

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            kind,
            desynced.then_some(strategy),
            if desynced {
                "post-ClientHello silent drop (potential stateful middlebox payload freeze)".into()
            } else {
                "SYN+ACK unacknowledged before TTL expiration".into()
            },
        );
        self.recompute_threat_locked(&guard);
        kind
    }

    /// Heuristic H5: flags non-TLS payloads or missing/IP-literal SNIs indicative of active DPI scanners.
    pub fn observe_suspected_prober<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        reason: &str,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_active_probers {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.apply_time_decay(now_ms);
        profile.touch_member(ip, 0, 0, 1, now_ms);
        profile.scanner_score = profile.scanner_score.saturating_add(1).min(4);
        profile.last_anomaly_ms = now_ms;

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::ActiveProbeSuspected,
            None,
            format!("active probe heuristic: {reason} -> routed to decoy fast-path"),
        );
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H6: checks whether an incoming `TCP FIN` / `FIN+ACK` was forged by a DPI middlebox
    /// (either via IP TTL jump `>= rst_ttl_delta_threshold` OR stripped `TSopt` when `SYN` negotiated `TSopt`).
    #[allow(clippy::too_many_arguments)]
    pub fn check_spoofed_fin<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        recorded_client_ttl: u8,
        fin_ttl: u8,
        client_has_tsopt: bool,
        fin_has_tsopt: bool,
        strategy: ConcreteStrategy,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        self.check_spoofed_fin_ex(
            client_ip,
            recorded_client_ttl,
            fin_ttl,
            client_has_tsopt,
            fin_has_tsopt,
            strategy,
            true,
            cfg,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_spoofed_fin_ex<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        recorded_client_ttl: u8,
        fin_ttl: u8,
        client_has_tsopt: bool,
        fin_has_tsopt: bool,
        strategy: ConcreteStrategy,
        penalize_strategy: bool,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || recorded_client_ttl == 0 {
            return false;
        }
        let carrier_splice = is_carrier_syn_proxy_splice(recorded_client_ttl, fin_ttl);
        let ttl_jumped =
            !carrier_splice && recorded_client_ttl.abs_diff(fin_ttl) >= cfg.rst_ttl_delta_threshold;
        let stripped_ts = client_has_tsopt && !fin_has_tsopt;
        if !ttl_jumped && !stripped_ts {
            return false;
        }

        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        if penalize_strategy {
            let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let decision_slot = {
                let profile =
                    Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
                profile.apply_time_decay(now_ms);
                profile.last_seen_unix_ms = now_unix;
                profile.touch_member(ip, 0, 1, 1, now_ms);
                profile.arms[strategy as usize].failures =
                    profile.arms[strategy as usize].failures.saturating_add(2);
                profile.rebalance_arms_if_saturated();
                profile.confirmed_score = profile.confirmed_score.saturating_add(3);
                profile.last_anomaly_ms = now_ms;
                let (next, veto_mask) = profile.escalate_causally(
                    strategy,
                    DpiAnomalyKind::SpoofedFinDropped,
                    true,
                    now_unix,
                );
                profile.last_dec_seq = seq;

                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::SpoofedFinDropped,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: next as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                }
            };
            guard.decision_ring.push(decision_slot);
            self.dirty.store(true, Ordering::Relaxed);
        } else {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 0, 1, now_ms);
        }

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::SpoofedFinDropped,
            penalize_strategy.then_some(strategy),
            format!(
                "forged middlebox FIN detected (SYN TTL={recorded_client_ttl}, FIN TTL={fin_ttl}, stripped_ts={stripped_ts})"
            ),
        );
        self.recompute_threat_locked(&guard);
        cfg.drop_spoofed_fin
    }

    /// Heuristic H7: detects middlebox `16..24 KiB` post-handshake byte-threshold freeze and upgrades
    /// the subnet to `128 KiB` anti-freeze burst shaping (`0` heap allocs unless first trigger).
    pub fn observe_byte_budget_freeze<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        shaped_bytes: u32,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let already_boosted = guard.subnets.get(&prefix).is_some_and(|p| {
            p.byte_freeze_boost && (p.boost_until_unix_ms == 0 || p.boost_until_unix_ms > now_unix)
        });
        if already_boosted {
            return false;
        }

        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (target_strat, decision_slot) = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 1, 1, now_ms);
            profile.byte_freeze_boost = true;
            profile.boost_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
            let target = if shaped_bytes < 8_192 {
                if strategy == ConcreteStrategy::RecordGuillotine {
                    ConcreteStrategy::CcsAckGate
                } else {
                    ConcreteStrategy::RecordGuillotine
                }
            } else if strategy == ConcreteStrategy::JitterFrameMorph {
                ConcreteStrategy::PacedCheckerboard
            } else if strategy == ConcreteStrategy::PacedCheckerboard {
                ConcreteStrategy::RecordGuillotine
            } else {
                ConcreteStrategy::JitterFrameMorph
            };
            profile.preferred = target;
            profile.warm_seeded = true;
            profile.causal_override = true;
            profile.arms[strategy as usize].failures =
                profile.arms[strategy as usize].failures.saturating_add(2);
            if strategy != target {
                profile.veto_until_unix_ms[strategy as usize] =
                    now_unix.saturating_add(LOCAL_VETO_TTL_MS);
            }
            profile.confirmed_score = profile.confirmed_score.saturating_add(3);
            profile.last_anomaly_ms = now_ms;
            profile.last_dec_seq = seq;

            let slot = CompactDecisionSlot {
                dec_seq: seq,
                unix_ms: now_unix,
                prefix,
                client_ip: ip,
                trigger: DpiAnomalyKind::ByteBudgetFreeze,
                old_strategy_idx: strategy as u8,
                new_strategy_idx: target as u8,
                local_veto_mask: profile.active_veto_mask(now_unix),
                boost_128k: true,
                pep_mode: profile.pep_mode,
                quic_breaker: profile.quic_breaker_until_ms > now_ms
                    || profile.quic_breaker_until_unix_ms > now_unix,
                rtt_ms: profile.avg_rtt_ms,
                arm_scores: profile.compact_arm_scores(),
            };
            (target, slot)
        };
        guard.decision_ring.push(decision_slot);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::ByteBudgetFreeze,
            Some(strategy),
            format!(
                "post-handshake byte-threshold freeze at {} B -> boosting subnet shaping to 128 KiB ({})",
                shaped_bytes,
                target_strat.as_str()
            ),
        );
        self.dirty.store(true, Ordering::Relaxed);
        self.recompute_threat_locked(&guard);
        true
    }

    #[inline]
    pub fn has_byte_freeze_boost(&self, client_ip: IpAddr) -> bool {
        let now_unix = now_unix_ms();
        if let (Some(rule), _, _, _, _) = self.match_playbook_hot(client_ip, now_unix)
            && rule.force_128k_boost
        {
            return true;
        }
        let prefix = SubnetKey::from_ip(client_ip);
        let guard = self.inner.lock().unwrap();
        guard.subnets.get(&prefix).is_some_and(|p| {
            p.byte_freeze_boost && (p.boost_until_unix_ms == 0 || p.boost_until_unix_ms > now_unix)
        })
    }

    #[inline]
    pub fn has_pep_mode(&self, client_ip: IpAddr) -> bool {
        let now_unix = now_unix_ms();
        let prefix = SubnetKey::from_ip(client_ip);
        let guard = self.inner.lock().unwrap();
        guard.subnets.get(&prefix).is_some_and(|p| {
            p.pep_mode && (p.pep_until_unix_ms == 0 || p.pep_until_unix_ms > now_unix)
        })
    }

    #[inline]
    pub fn is_decoy_suppressed(&self, client_ip: IpAddr) -> bool {
        let now_unix = now_unix_ms();
        let prefix = SubnetKey::from_ip(client_ip);
        let guard = self.inner.lock().unwrap();
        guard.subnets.get(&prefix).is_some_and(|p| {
            p.decoy_suppressed
                && (p.decoy_suppressed_until_unix_ms == 0
                    || p.decoy_suppressed_until_unix_ms > now_unix)
        })
    }

    #[inline]
    pub fn min_synack_window_floor(&self, client_ip: IpAddr) -> u16 {
        let now_unix = now_unix_ms();
        let prefix = SubnetKey::from_ip(client_ip);
        let guard = self.inner.lock().unwrap();
        guard
            .subnets
            .get(&prefix)
            .filter(|p| p.min_synack_win_until_unix_ms > now_unix)
            .map(|p| p.min_synack_win)
            .unwrap_or(0)
    }

    #[inline]
    pub fn subnet_has_verified_clients(&self, client_ip: IpAddr) -> bool {
        let prefix = SubnetKey::from_ip(canonical_ip(client_ip));
        let guard = self.inner.lock().unwrap();
        guard
            .subnets
            .get(&prefix)
            .is_some_and(|p| p.arms.iter().any(|a| a.successes > 0))
    }

    /// Heuristic H8: zero-allocation `ClientHello.Random` replay trap (`2048` fixed slots).
    pub fn check_tls_random_replay(
        &self,
        client_ip: IpAddr,
        client_port: u16,
        tls_slice: &[u8],
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_replay_probes || tls_slice.len() < 43 {
            return false;
        }
        if tls_slice[0] != 0x16 || tls_slice[5] != 0x01 {
            return false;
        }
        let rand32 = &tls_slice[11..43];
        let mut entropy_mask = 0u64;
        let mut rand_hash = 0xcbf2_9ce4_8422_2325u64;
        for &b in rand32 {
            entropy_mask |= 1u64 << (b & 63);
            rand_hash ^= b as u64;
            rand_hash = rand_hash.wrapping_mul(0x0100_0000_01b3);
        }
        if entropy_mask.count_ones() < 8 {
            return false;
        }

        let canon = canonical_ip(client_ip);
        let mut flow_tag = 0xcbf2_9ce4_8422_2325u64;
        match canon {
            IpAddr::V4(v4) => {
                for b in v4.octets() {
                    flow_tag ^= b as u64;
                    flow_tag = flow_tag.wrapping_mul(0x0100_0000_01b3);
                }
            }
            IpAddr::V6(v6) => {
                for b in v6.octets() {
                    flow_tag ^= b as u64;
                    flow_tag = flow_tag.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
        flow_tag ^= client_port as u64;
        flow_tag = flow_tag.wrapping_mul(0x0100_0000_01b3);

        let shard_idx = (rand_hash as usize) & (REPLAY_SHARDS - 1);
        let is_replay = {
            let mut shard = self.replay_shards[shard_idx].lock().unwrap();
            let mut free_idx: Option<usize> = None;
            let mut oldest_idx = 0usize;
            let mut oldest_ts = u64::MAX;
            let mut detected = false;
            let mut matched = false;

            for (idx, slot) in shard.iter_mut().enumerate() {
                if slot.active {
                    if now_ms.saturating_sub(slot.seen_ms) > REPLAY_WINDOW_MS {
                        slot.active = false;
                        if free_idx.is_none() {
                            free_idx = Some(idx);
                        }
                        continue;
                    }
                    if slot.rand_hash == rand_hash {
                        matched = true;
                        if slot.flow_tag == flow_tag {
                            slot.seen_ms = now_ms;
                        } else {
                            detected = true;
                        }
                        break;
                    }
                    if slot.seen_ms < oldest_ts {
                        oldest_ts = slot.seen_ms;
                        oldest_idx = idx;
                    }
                } else if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            }

            if !matched {
                let target = free_idx.unwrap_or(oldest_idx);
                shard[target] = ReplaySlot {
                    active: true,
                    rand_hash,
                    flow_tag,
                    seen_ms: now_ms,
                };
            }
            detected
        };

        if is_replay {
            let prefix = SubnetKey::from_ip(canon);
            let nonce = self.rng.next_u64();
            let now_unix = now_unix_ms();
            let mut guard = self.inner.lock().unwrap();
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.touch_member(canon, 0, 0, 1, now_ms);
            profile.scanner_score = profile.scanner_score.saturating_add(2).min(6);
            profile.last_anomaly_ms = now_ms;
            Self::push_event(
                &mut guard.events,
                now_ms,
                prefix,
                canon,
                DpiAnomalyKind::CensorReplayDetected,
                None,
                "captured TLS ClientHello.Random replayed on new TCP session -> stealth-cloaked"
                    .into(),
            );
            self.recompute_threat_locked(&guard);
        }
        is_replay
    }

    /// Heuristic H9: flags raw-socket / spoofed-TTL `uTLS` scanners where passive `TCP SYN` OS stack
    /// contradicts consumer TLS `ClientHello` anatomy.
    pub fn observe_os_tls_mismatch(
        &self,
        client_ip: IpAddr,
        os_class: TcpOsClass,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_os_mismatch || os_class != TcpOsClass::RawScanner {
            return false;
        }
        let prefix = SubnetKey::from_ip(client_ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.touch_member(client_ip, 0, 0, 1, now_ms);
        profile.scanner_score = profile.scanner_score.saturating_add(2).min(6);
        profile.last_anomaly_ms = now_ms;
        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            client_ip,
            DpiAnomalyKind::OsTlsMismatch,
            None,
            "passive L3/L4 SYN fingerprint (Raw/Spoofed-TTL) mismatched TLS JA4 -> stealth-cloaked"
                .into(),
        );
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H10: records measured handshake L4 `SYN+ACK -> Client ACK` RTT in milliseconds (`0` heap allocs).
    #[inline]
    pub fn record_rtt_sample(&self, client_ip: IpAddr, rtt_ms: u16, now_ms: u64) {
        if rtt_ms == 0 {
            return;
        }
        let prefix = SubnetKey::from_ip(client_ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.unacked_syns_in_window = profile.unacked_syns_in_window.saturating_sub(1);
        profile.last_seen_unix_ms = now_unix;
        profile.record_member_rtt(client_ip, rtt_ms, now_ms);
    }

    /// Heuristic H11 + QUIC Stratification: records successful QUIC `1-RTT` handshake completion (`0` heap allocs).
    #[inline]
    pub fn record_quic_success(&self, client_ip: IpAddr, now_ms: u64) {
        let prefix = SubnetKey::from_ip(client_ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let p = Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        p.quic_consecutive_stalls = 0;
        p.quic_successes = p.quic_successes.saturating_add(1);
        p.quic_breaker_until_ms = 0;
        p.quic_breaker_until_unix_ms = 0;
        p.last_seen_ms = now_ms;
        p.last_seen_unix_ms = now_unix;
    }

    /// Heuristic H11: observes an incomplete QUIC Initial flow and opens the 30-min per-subnet
    /// fast-TCP-fallback circuit breaker after `3` consecutive UDP blackhole stalls.
    pub fn observe_quic_stall(
        &self,
        client_ip: IpAddr,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.smart_quic_circuit_breaker {
            return false;
        }
        let prefix = SubnetKey::from_ip(client_ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let maybe_slot = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.quic_consecutive_stalls = profile.quic_consecutive_stalls.saturating_add(1);
            profile.quic_total_stalls = profile.quic_total_stalls.saturating_add(1);
            if profile.quic_consecutive_stalls >= 3
                && profile.quic_breaker_until_ms <= now_ms
                && profile.quic_breaker_until_unix_ms <= now_unix
            {
                let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
                profile.quic_breaker_until_ms = now_ms.saturating_add(QUIC_BREAKER_TTL_MS);
                profile.quic_breaker_until_unix_ms = now_unix.saturating_add(QUIC_BREAKER_TTL_MS);
                profile.last_seen_unix_ms = now_unix;
                profile.last_dec_seq = seq;
                profile.touch_member(client_ip, 0, 1, 1, now_ms);
                self.dirty.store(true, Ordering::Relaxed);
                Some(CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip,
                    trigger: DpiAnomalyKind::QuicCircuitBreakerOpen,
                    old_strategy_idx: profile.preferred as u8,
                    new_strategy_idx: profile.preferred as u8,
                    local_veto_mask: profile.active_veto_mask(now_unix),
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: true,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                })
            } else {
                None
            }
        };

        if let Some(slot) = maybe_slot {
            guard.decision_ring.push(slot);
            Self::push_event(
                &mut guard.events,
                now_ms,
                prefix,
                client_ip,
                DpiAnomalyKind::QuicCircuitBreakerOpen,
                None,
                "3 consecutive QUIC Initial blackholes -> opened 30m instant TCP/H2 fallback breaker"
                    .into(),
            );
            return true;
        }
        false
    }

    #[inline]
    pub fn is_quic_circuit_open(
        &self,
        client_ip: IpAddr,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.smart_quic_circuit_breaker {
            return false;
        }
        let now_unix = now_unix_ms();
        let prefix = SubnetKey::from_ip(client_ip);
        let guard = self.inner.lock().unwrap();
        guard.subnets.get(&prefix).is_some_and(|p| {
            p.quic_breaker_until_ms > now_ms || p.quic_breaker_until_unix_ms > now_unix
        })
    }

    /// 4-Tier Per-ASN / BGP / `/24` QUIC Stratification (`0` heap allocations):
    /// 1. Local `H11` QUIC circuit breaker or operator-pinned `FastFallbackTcp` -> `FastFallbackTcp` (`0 ms` ICMP fallback).
    /// 2. `H14` `decoy_suppressed` / `ShortIxNoDecoy` or proven clean fiber route (`>= 4` clean 1-RTT handshakes, `0` stalls) -> `Passthrough`.
    /// 3. Degraded route (`1..=2` stalls, `TlsRecordParser`/`ActiveInjector`/`PostHsEtcShaper`, or Playbook `multi_decoy`) -> `MultiDecoy`.
    /// 4. Default unseen or mobile route -> `StandardDecoy`.
    #[inline]
    pub fn recommend_quic_profile(
        &self,
        client_ip: IpAddr,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> QuicProfile {
        let now_unix = now_unix_ms();
        let (pb_match, _, _, _, _) = self.match_playbook_hot(client_ip, now_unix);
        if let Some(ref rule) = pb_match
            && rule.operator_pinned
            && let Some(qp) = rule.quic_profile
        {
            return qp;
        }
        if !cfg.enabled {
            return pb_match
                .and_then(|r| r.quic_profile)
                .unwrap_or(QuicProfile::StandardDecoy);
        }

        let prefix = SubnetKey::from_ip(client_ip);
        let (breaker_open, decoy_sup, pep_mode, consec_stalls, total_stalls, q_succ, conf_score) = {
            let guard = self.inner.lock().unwrap();
            if let Some(p) = guard.subnets.get(&prefix) {
                let b_open = cfg.smart_quic_circuit_breaker
                    && (p.quic_breaker_until_ms > now_ms
                        || p.quic_breaker_until_unix_ms > now_unix);
                let d_sup = p.decoy_suppressed
                    && (p.decoy_suppressed_until_unix_ms == 0
                        || p.decoy_suppressed_until_unix_ms > now_unix);
                let pep =
                    p.pep_mode && (p.pep_until_unix_ms == 0 || p.pep_until_unix_ms > now_unix);
                (
                    b_open,
                    d_sup,
                    pep,
                    p.quic_consecutive_stalls,
                    p.quic_total_stalls,
                    p.quic_successes,
                    p.confirmed_score,
                )
            } else {
                (false, false, false, 0, 0, 0, 0)
            }
        };

        if breaker_open {
            return QuicProfile::FastFallbackTcp;
        }
        if decoy_sup {
            return QuicProfile::Passthrough;
        }
        if let Some(ref rule) = pb_match {
            if let Some(qp) = rule.quic_profile {
                // Local stall evidence upgrades Passthrough/StandardDecoy to MultiDecoy before full breaker opens
                if consec_stalls >= 1
                    && matches!(qp, QuicProfile::Passthrough | QuicProfile::StandardDecoy)
                {
                    return QuicProfile::MultiDecoy;
                }
                return qp;
            }
            match rule.regime {
                ViterbiRegime::ShortIxNoDecoy => return QuicProfile::Passthrough,
                ViterbiRegime::SplitTcpPep if consec_stalls >= 1 => {
                    return QuicProfile::FastFallbackTcp;
                }
                ViterbiRegime::TlsRecordParser
                | ViterbiRegime::ActiveInjector
                | ViterbiRegime::PostHsEtcShaper => return QuicProfile::MultiDecoy,
                _ => {}
            }
        }
        if pep_mode && consec_stalls >= 2 {
            return QuicProfile::FastFallbackTcp;
        }
        if consec_stalls >= 1 || conf_score >= 4 {
            return QuicProfile::MultiDecoy;
        }
        if q_succ >= 4 && total_stalls == 0 && conf_score == 0 {
            return QuicProfile::Passthrough;
        }
        QuicProfile::StandardDecoy
    }

    /// Heuristic H12: detects transparent ISP Split-TCP / LTE-PEP proxies that strip SACK or reassemble
    /// hole segments ahead of DPI, switching the subnet exclusively to `2-Stage Clamp + MultiSlice`.
    pub fn observe_pep_coalescing(
        &self,
        client_ip: IpAddr,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled {
            return false;
        }
        let prefix = SubnetKey::from_ip(client_ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        if guard.subnets.get(&prefix).is_some_and(|p| {
            p.pep_mode && (p.pep_until_unix_ms == 0 || p.pep_until_unix_ms > now_unix)
        }) {
            return false;
        }

        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (target, slot) = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            let old = profile.preferred;
            profile.pep_mode = true;
            profile.pep_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
            let (next, veto_mask) =
                profile.escalate_causally(old, DpiAnomalyKind::PepProxyDetected, true, now_unix);
            profile.last_seen_unix_ms = now_unix;
            profile.last_dec_seq = seq;
            profile.touch_member(client_ip, 0, 0, 1, now_ms);

            (
                next,
                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip,
                    trigger: DpiAnomalyKind::PepProxyDetected,
                    old_strategy_idx: old as u8,
                    new_strategy_idx: next as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: true,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                },
            )
        };
        guard.decision_ring.push(slot);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            client_ip,
            DpiAnomalyKind::PepProxyDetected,
            Some(target),
            format!(
                "carrier Split-TCP / LTE-PEP proxy detected -> disabling SACK holes, forcing {}",
                target.as_str()
            ),
        );
        self.dirty.store(true, Ordering::Relaxed);
        true
    }

    /// Heuristic H14: detects self-poisoning when our calibrated TTL decoy reaches the real client
    /// on a short IX/ECMP path (authentic-TTL client `RST` arriving within `1..3 RTT` of decoy emission).
    /// Suppresses decoys for 24h on that `/24` and switches to `S9: decoy_free_microslice`.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_decoy_overreach<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        decoy_ttl: u8,
        elapsed_ms: u64,
        syn_rtt_ms: u16,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || decoy_ttl == 0 {
            return false;
        }
        let max_win_ms = ((syn_rtt_ms as u64).saturating_mul(3)).clamp(45, 550);
        if elapsed_ms > max_win_ms {
            return false;
        }

        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;

        let mut guard = self.inner.lock().unwrap();
        let (next, slot) = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 1, 1, now_ms);
            profile.decoy_suppressed = true;
            profile.decoy_suppressed_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
            profile.arms[strategy as usize].failures =
                profile.arms[strategy as usize].failures.saturating_add(2);
            let (cand, veto_mask) = profile.escalate_causally(
                strategy,
                DpiAnomalyKind::DecoyTtlOverreach,
                true,
                now_unix,
            );
            profile.confirmed_score = profile.confirmed_score.saturating_add(2);
            profile.last_anomaly_ms = now_ms;
            profile.last_dec_seq = seq;

            (
                cand,
                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::DecoyTtlOverreach,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: cand as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                },
            )
        };
        guard.decision_ring.push(slot);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::DecoyTtlOverreach,
            Some(next),
            format!(
                "H14 decoy TTL={decoy_ttl} overreached client in {elapsed_ms}ms -> suppressing decoys, switching to {}",
                next.as_str()
            ),
        );
        self.dirty.store(true, Ordering::Relaxed);
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H15: detects middlebox silent throughput throttling where client `SYN` negotiated
    /// high window scaling (`wscale >= 6`), yet mid-flow `ACK`s arrive clamped to `<= 256 B`.
    pub fn observe_rwnd_throttle<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        effective_rwnd: u32,
        client_wscale: u8,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || client_wscale < 6 || effective_rwnd > 256 {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;

        let mut guard = self.inner.lock().unwrap();
        let (next, slot) = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 1, 1, now_ms);
            profile.byte_freeze_boost = true;
            profile.boost_until_unix_ms = now_unix.saturating_add(BOOST_128K_TTL_MS);
            profile.arms[strategy as usize].failures =
                profile.arms[strategy as usize].failures.saturating_add(2);
            let (cand, veto_mask) = profile.escalate_causally(
                strategy,
                DpiAnomalyKind::MiddleboxRwndThrottle,
                strategy != ConcreteStrategy::JitterFrameMorph,
                now_unix,
            );
            profile.confirmed_score = profile.confirmed_score.saturating_add(3);
            profile.last_anomaly_ms = now_ms;
            profile.last_dec_seq = seq;

            (
                cand,
                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::MiddleboxRwndThrottle,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: cand as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: true,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                },
            )
        };
        guard.decision_ring.push(slot);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::MiddleboxRwndThrottle,
            Some(next),
            format!(
                "H15 middlebox TCP rwnd clamp (eff_win={effective_rwnd}B despite SYN wscale={client_wscale}) -> 128K {}",
                next.as_str()
            ),
        );
        self.dirty.store(true, Ordering::Relaxed);
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H16: detects silent transit payload injection (rogue HTTP 302 redirect / MITM response / TLS Alert)
    /// when a genuine client `TCP ACK` acknowledges sequence bytes strictly ahead of `server_max_snd_nxt`.
    pub fn observe_ack_ahead_injection<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        ahead_bytes: u32,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || ahead_bytes == 0 || ahead_bytes > 32_768 {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;

        let mut guard = self.inner.lock().unwrap();
        let (next, slot) = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.touch_member(ip, 0, 1, 1, now_ms);
            profile.arms[strategy as usize].failures =
                profile.arms[strategy as usize].failures.saturating_add(2);
            let (cand, veto_mask) = profile.escalate_causally(
                strategy,
                DpiAnomalyKind::SpoofedPayloadAckDesync,
                true,
                now_unix,
            );
            profile.confirmed_score = profile.confirmed_score.saturating_add(4);
            profile.last_anomaly_ms = now_ms;
            profile.last_dec_seq = seq;

            (
                cand,
                CompactDecisionSlot {
                    dec_seq: seq,
                    unix_ms: now_unix,
                    prefix,
                    client_ip: ip,
                    trigger: DpiAnomalyKind::SpoofedPayloadAckDesync,
                    old_strategy_idx: strategy as u8,
                    new_strategy_idx: cand as u8,
                    local_veto_mask: veto_mask,
                    boost_128k: profile.byte_freeze_boost,
                    pep_mode: profile.pep_mode,
                    quic_breaker: profile.quic_breaker_until_ms > now_ms
                        || profile.quic_breaker_until_unix_ms > now_unix,
                    rtt_ms: profile.avg_rtt_ms,
                    arm_scores: profile.compact_arm_scores(),
                },
            )
        };
        guard.decision_ring.push(slot);

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::SpoofedPayloadAckDesync,
            Some(next),
            format!(
                "H16 silent transit payload injection (client ACK +{ahead_bytes}B ahead of server SND.NXT) -> {}",
                next.as_str()
            ),
        );
        self.dirty.store(true, Ordering::Relaxed);
        self.recompute_threat_locked(&guard);
        true
    }

    /// Records a confirmed inline DPI anomaly into the 16-slot zero-alloc ring so `H17` can correlate
    /// cross-subnet active follow-up probes arriving within `15s` (`0` heap allocations).
    #[inline]
    pub fn record_anomaly_sni_trace(&self, client_ip: IpAddr, sni: Option<&str>, now_ms: u64) {
        let victim_subnet = SubnetKey::from_ip(client_ip);
        let sni_hash = sni.map(fnv1a_lower_sni).unwrap_or(0);
        let mut guard = self.inner.lock().unwrap();
        let idx = guard.anomaly_sni_cursor % ANOMALY_SNI_RING_CAP;
        guard.anomaly_sni_traces[idx] = AnomalySniTrace {
            active: true,
            sni_hash,
            victim_subnet,
            seen_ms: now_ms,
        };
        guard.anomaly_sni_cursor = (idx + 1) % ANOMALY_SNI_RING_CAP;
    }

    /// Heuristic H17: detects coordinated cross-subnet active follow-up probes arriving within `15s`
    /// after an inline DPI anomaly on the same `SNI` (or probing `:443` with suspicious anatomy).
    pub fn check_coordinated_followup_probe(
        &self,
        probe_ip: IpAddr,
        sni: Option<&str>,
        is_suspicious_anatomy: bool,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_active_probers || !is_suspicious_anatomy {
            return false;
        }
        let probe_subnet = SubnetKey::from_ip(probe_ip);
        let probe_sni_hash = sni.map(fnv1a_lower_sni).unwrap_or(0);
        let mut guard = self.inner.lock().unwrap();

        let mut correlated = false;
        for slot in &guard.anomaly_sni_traces {
            if !slot.active || slot.victim_subnet == probe_subnet {
                continue;
            }
            let age = now_ms.saturating_sub(slot.seen_ms);
            if age > CORRELATED_PROBE_WINDOW_MS {
                continue;
            }
            // Match either exact target SNI hash or no-SNI/direct-IP probe immediately following an inline block
            if probe_sni_hash == 0 || slot.sni_hash == 0 || probe_sni_hash == slot.sni_hash {
                correlated = true;
                break;
            }
        }
        if !correlated {
            return false;
        }

        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, probe_subnet, now_ms, now_unix, nonce);
        profile.touch_member(probe_ip, 0, 0, 1, now_ms);
        profile.scanner_score = profile.scanner_score.saturating_add(2).min(6);
        profile.last_anomaly_ms = now_ms;

        Self::push_event(
            &mut guard.events,
            now_ms,
            probe_subnet,
            probe_ip,
            DpiAnomalyKind::CoordinatedFollowupProbe,
            None,
            format!(
                "H17 coordinated cross-subnet follow-up probe on {} within 15s of inline block -> stealth-cloaked",
                sni.unwrap_or("<no-sni>")
            ),
        );
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H18: detects evasive slowloris / drip scanners that complete TCP handshake,
    /// drip a partial outer TLS record stub (`< synack_win` bytes), and stall/abort without completing `ClientHello`.
    pub fn observe_incomplete_ch_drip<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        dripped_bytes: u16,
        synack_win: u16,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_active_probers || dripped_bytes == 0 {
            return false;
        }
        let ip = client_ip.into();
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.apply_time_decay(now_ms);
        profile.touch_member(ip, 0, 0, 1, now_ms);
        profile.scanner_score = profile.scanner_score.saturating_add(1).min(6);
        profile.last_anomaly_ms = now_ms;

        Self::push_event(
            &mut guard.events,
            now_ms,
            prefix,
            ip,
            DpiAnomalyKind::IncompleteChDripScanner,
            None,
            format!(
                "H18 incomplete TLS ClientHello drip scanner ({dripped_bytes}B sent vs {synack_win}B window)"
            ),
        );
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H22 (Signal B): 4-way set-associative zero-allocation (`0` heap allocs) inter-`SYN`
    /// metronomic cadence tracker (`128` slots). Ignores `< 18 ms` browser parallel tab bursts and `> 600 ms`
    /// human pauses; returns `true` only after `>= 7` equidistant `SYN` arrivals (`20..=600 ms`, `<= 12.5%` jitter).
    #[inline]
    pub fn observe_syn_metronome(
        &self,
        client_ip: IpAddr,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_active_probers {
            return false;
        }
        let ip = canonical_ip(client_ip);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        match ip {
            IpAddr::V4(v4) => {
                for &b in &v4.octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
            IpAddr::V6(v6) => {
                for &b in &v6.octets() {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
        let set_idx = (h as usize) & (METRONOME_SETS - 1);
        let mut set = self.metronome_sets[set_idx].lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (i, slot) in set.iter_mut().enumerate() {
            if slot.active {
                if slot.ip == ip {
                    let delta = now_ms.saturating_sub(slot.last_syn_ms);
                    if delta < 18 {
                        // Browser HTTP/2 preconnect / happy-eyeballs parallel tab burst -> ignore!
                        return slot.streak >= 6;
                    }
                    slot.last_syn_ms = now_ms;
                    if (20..=600).contains(&delta) {
                        let d16 = delta as u16;
                        let tol = (slot.last_delta_ms / 8).max(8);
                        if slot.last_delta_ms > 0 && d16.abs_diff(slot.last_delta_ms) <= tol {
                            slot.streak = slot.streak.saturating_add(1);
                        } else {
                            slot.streak = 1;
                        }
                        slot.last_delta_ms = d16;
                        return slot.streak >= 6;
                    }
                    slot.last_delta_ms = 0;
                    slot.streak = 0;
                    return false;
                }
                if slot.last_syn_ms < oldest_ts {
                    oldest_ts = slot.last_syn_ms;
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        set[target] = MetronomeSlot {
            active: true,
            ip,
            last_syn_ms: now_ms,
            last_delta_ms: 0,
            streak: 0,
        };
        false
    }

    /// Strict Scanner-Contour telemetry observer (`H19`, `H20`, `H22`, `H23`, `H24`):
    /// Increments ONLY `scanner_score` (`<= 6`) and member anomaly counter — NEVER rotates or vetoes
    /// subnet L3/L4 strategies and NEVER triggers `128K Boost` (`0` cross-subscriber CGNAT poisoning).
    pub fn observe_scanner_contour_anomaly(
        &self,
        client_ip: IpAddr,
        kind: DpiAnomalyKind,
        detail: String,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled || !cfg.detect_active_probers {
            return false;
        }
        let ip = canonical_ip(client_ip);
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let profile =
            Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
        profile.apply_time_decay(now_ms);
        profile.touch_member(ip, 0, 0, 1, now_ms);
        profile.scanner_score = profile.scanner_score.saturating_add(1).min(6);
        profile.last_anomaly_ms = now_ms;

        Self::push_event(&mut guard.events, now_ms, prefix, ip, kind, None, detail);
        self.recompute_threat_locked(&guard);
        true
    }

    /// Heuristic H21: Transport-Contour detector for inbound cleartext `Fatal TLS Alert` (`0x15, Level=2`)
    /// immediately following `ServerHello` on a protected target SNI. Requires `>= 2` hits on the `/24`
    /// before causally escalating Phase II to `RecordGuillotine` / `CcsAckGate` (`0` single-glitch FP).
    pub fn observe_transit_tls_alert_tamper<I: Into<IpAddr>>(
        &self,
        client_ip: I,
        strategy: ConcreteStrategy,
        alert_desc: u8,
        cfg: &HeuristicsConfig,
        now_ms: u64,
    ) -> bool {
        if !cfg.enabled {
            return false;
        }
        let ip = canonical_ip(client_ip.into());
        let prefix = SubnetKey::from_ip(ip);
        let nonce = self.rng.next_u64();
        let now_unix = now_unix_ms();
        let mut guard = self.inner.lock().unwrap();
        let maybe_escalation = {
            let profile =
                Self::get_or_insert_subnet(&mut guard.subnets, prefix, now_ms, now_unix, nonce);
            profile.apply_time_decay(now_ms);
            profile.last_seen_unix_ms = now_unix;
            profile.tls_alert_hits = profile.tls_alert_hits.saturating_add(1);
            if profile.tls_alert_hits < 2
                || profile.is_parallel_burst_duplicate(
                    ip,
                    strategy,
                    DpiAnomalyKind::TransitTlsAlertTamper,
                    now_ms,
                )
            {
                profile.touch_member(ip, 0, 0, 1, now_ms);
                None
            } else {
                profile.tls_alert_hits = 0;
                profile.touch_member(ip, 0, 1, 1, now_ms);
                profile.arms[strategy as usize].failures =
                    profile.arms[strategy as usize].failures.saturating_add(2);
                let (cand, veto_mask) = profile.escalate_causally(
                    strategy,
                    DpiAnomalyKind::TransitTlsAlertTamper,
                    true,
                    now_unix,
                );
                profile.confirmed_score = profile.confirmed_score.saturating_add(3);
                profile.last_anomaly_ms = now_ms;
                let seq = self.dec_seq.fetch_add(1, Ordering::Relaxed) + 1;
                profile.last_dec_seq = seq;
                Some((
                    cand,
                    CompactDecisionSlot {
                        dec_seq: seq,
                        unix_ms: now_unix,
                        prefix,
                        client_ip: ip,
                        trigger: DpiAnomalyKind::TransitTlsAlertTamper,
                        old_strategy_idx: strategy as u8,
                        new_strategy_idx: cand as u8,
                        local_veto_mask: veto_mask,
                        boost_128k: profile.byte_freeze_boost,
                        pep_mode: profile.pep_mode,
                        quic_breaker: profile.quic_breaker_until_ms > now_ms
                            || profile.quic_breaker_until_unix_ms > now_unix,
                        rtt_ms: profile.avg_rtt_ms,
                        arm_scores: profile.compact_arm_scores(),
                    },
                ))
            }
        };

        if let Some((next, slot)) = maybe_escalation {
            guard.decision_ring.push(slot);
            Self::push_event(
                &mut guard.events,
                now_ms,
                prefix,
                ip,
                DpiAnomalyKind::TransitTlsAlertTamper,
                Some(next),
                format!(
                    "H21 inbound fatal TLS Alert (desc={alert_desc}) post-ServerHello -> escalating Phase II to {}",
                    next.as_str()
                ),
            );
            self.dirty.store(true, Ordering::Relaxed);
            self.recompute_threat_locked(&guard);
            return true;
        }
        false
    }

    pub fn snapshot(&self) -> HeuristicsSnapshot {
        let now_unix = now_unix_ms();
        let (pb_ver, pb_rules, g_pref) = {
            let pb = self.playbook.read().unwrap();
            let active = pb
                .lpm_rules
                .iter()
                .filter(|r| r.expires_unix_ms == 0 || r.expires_unix_ms > now_unix)
                .count();
            (
                pb.raw.version,
                active,
                pb.global_preferred_hybrid.map(|hp| hp.to_slug_string()),
            )
        };
        let guard = self.inner.lock().unwrap();
        let mut list: Vec<SubnetTelemetry> = guard
            .subnets
            .iter()
            .map(|(&p, prof)| {
                let successes: u32 = prof.arms.iter().map(|a| a.successes).sum();
                let failures: u32 = prof.arms.iter().map(|a| a.failures).sum();
                let mut members: Vec<SubnetMemberSlot> =
                    prof.members.iter().copied().filter(|m| m.active).collect();
                members.sort_by_key(|m| {
                    std::cmp::Reverse((
                        m.successes
                            .saturating_add(m.failures)
                            .saturating_add(m.anomalies),
                        m.last_seen_ms,
                    ))
                });
                let client_ips = members
                    .into_iter()
                    .map(|m| SubnetMemberView {
                        ip: m.ip.to_string(),
                        successes: m.successes,
                        failures: m.failures,
                        anomalies: m.anomalies,
                        rtt_ms: (m.rtt_ms > 0).then_some(m.rtt_ms),
                    })
                    .collect();
                SubnetTelemetry {
                    subnet: p.format_cidr(),
                    preferred_strategy: prof.preferred,
                    active_hybrid: None,
                    anomaly_score: prof.total_anomaly_score(),
                    successes,
                    failures,
                    avg_rtt_ms: (prof.avg_rtt_ms > 0).then_some(prof.avg_rtt_ms),
                    byte_freeze_boost: prof.byte_freeze_boost
                        && (prof.boost_until_unix_ms == 0 || prof.boost_until_unix_ms > now_unix),
                    quic_circuit_open: prof.quic_breaker_until_ms > prof.last_seen_ms
                        || prof.quic_breaker_until_unix_ms > now_unix,
                    pep_mode: prof.pep_mode
                        && (prof.pep_until_unix_ms == 0 || prof.pep_until_unix_ms > now_unix),
                    decoy_suppressed: prof.decoy_suppressed
                        && (prof.decoy_suppressed_until_unix_ms == 0
                            || prof.decoy_suppressed_until_unix_ms > now_unix),
                    local_veto_mask: prof.active_veto_mask(now_unix),
                    last_dec_seq: prof.last_dec_seq,
                    client_ips,
                }
            })
            .collect();
        list.sort_by_key(|a| {
            std::cmp::Reverse((a.anomaly_score, a.successes.saturating_add(a.failures)))
        });
        list.truncate(32);
        let tracked_subnets = guard.subnets.len();
        let recent_events: Vec<DpiEvent> = guard.events.iter().cloned().collect();
        drop(guard);

        for item in &mut list {
            let probe_ip = item
                .client_ips
                .first()
                .and_then(|m| m.ip.parse::<IpAddr>().ok())
                .or_else(|| item.subnet.split('/').next()?.parse::<IpAddr>().ok());
            if let Some(ip) = probe_ip {
                let (pb_match, pb_hwm, _, _, g_pref_hybrid) = self.match_playbook_hot(ip, now_unix);
                if let Some(rule) = pb_match {
                    if let Some(hp) = rule.preferred_hybrid
                        && hp.is_hybrid()
                    {
                        item.active_hybrid = Some(hp.to_slug_string());
                        continue;
                    }
                    for &hp in rule
                        .ensemble_profiles
                        .iter()
                        .take((rule.ensemble_len as usize).min(MAX_ENSEMBLE_SLOTS))
                    {
                        if hp.is_hybrid() {
                            item.active_hybrid = Some(hp.to_slug_string());
                            break;
                        }
                    }
                    if item.active_hybrid.is_some() {
                        continue;
                    }
                } else if item.last_dec_seq <= pb_hwm
                    && let Some(g_hp) = g_pref_hybrid
                    && g_hp.is_hybrid()
                    && (item.local_veto_mask & g_hp.phases_mask()) == 0
                    && item.preferred_strategy == g_hp.primary_strategy()
                {
                    item.active_hybrid = Some(g_hp.to_slug_string());
                    continue;
                }
            }
            if item.pep_mode && item.byte_freeze_boost {
                item.active_hybrid = Some("hybrid_pep_morph".to_string());
            } else if item.decoy_suppressed && item.byte_freeze_boost {
                item.active_hybrid = Some("hybrid_ix_guillotine".to_string());
            }
        }

        HeuristicsSnapshot {
            threat_level: self.threat_level(),
            tracked_subnets,
            dec_seq: self.current_dec_seq(),
            playbook_version: pb_ver,
            playbook_rules: pb_rules,
            global_preferred_strategy: g_pref,
            top_subnets: list,
            recent_events,
        }
    }

    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.subnets.clear();
        guard.events.clear();
        guard.decision_ring = DecisionRing::default();
        guard.recent_decisions.clear();
        guard.anomaly_sni_traces = [AnomalySniTrace::default(); ANOMALY_SNI_RING_CAP];
        guard.anomaly_sni_cursor = 0;
        drop(guard);
        for shard in self.replay_shards.iter() {
            *shard.lock().unwrap() = [ReplaySlot::default(); REPLAY_SLOTS_PER_SHARD];
        }
        for mset in self.metronome_sets.iter() {
            *mset.lock().unwrap() = [MetronomeSlot::default(); METRONOME_WAYS];
        }
        self.threat_level.store(0, Ordering::Relaxed);
        self.dirty.store(true, Ordering::Relaxed);
    }

    fn get_or_insert_subnet(
        map: &mut HashMap<SubnetKey, SubnetProfile>,
        prefix: SubnetKey,
        now_ms: u64,
        now_unix: u64,
        nonce: u64,
    ) -> &mut SubnetProfile {
        if !map.contains_key(&prefix)
            && map.len() >= MAX_TRACKED_SUBNETS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.last_seen_ms)
                .map(|(&k, _)| k)
        {
            map.remove(&oldest);
        }
        map.entry(prefix).or_insert_with(|| {
            SubnetProfile::new(
                now_ms,
                now_unix,
                ConcreteStrategy::from_index(nonce as usize),
            )
        })
    }

    fn push_event(
        events: &mut VecDeque<DpiEvent>,
        timestamp_ms: u64,
        prefix: SubnetKey,
        raw_ip: IpAddr,
        kind: DpiAnomalyKind,
        strategy: Option<ConcreteStrategy>,
        detail: String,
    ) {
        if events.len() >= MAX_RECENT_EVENTS {
            events.pop_front();
        }
        events.push_back(DpiEvent {
            timestamp_ms,
            subnet_v4: prefix.format_cidr(),
            client_ip: canonical_ip(raw_ip).to_string(),
            kind,
            strategy,
            detail,
        });
    }

    fn recompute_threat_locked(&self, inner: &InnerHeuristics) {
        let confirmed_total: u32 = inner.subnets.values().map(|s| s.confirmed_score).sum();
        let scanner_total: u32 = inner.subnets.values().map(|s| s.scanner_score).sum();
        // Isolated background scanners require 4x volume to escalate threat level vs confirmed DPI events
        let weighted = confirmed_total.saturating_add(scanner_total / 4);
        let level = if weighted >= 16 {
            2
        } else if weighted >= 4 {
            1
        } else {
            0
        };
        self.threat_level.store(level, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn test_spoofed_rst_bandit_rotation_and_threat_escalation() {
        let h = HeuristicsEngine::new();
        let cfg = HeuristicsConfig::default();
        let ip = Ipv4Addr::new(95, 165, 12, 44);

        let initial = h.recommend_strategy(ip, &cfg, 100);
        // Genuine client RST (TTL delta = 1 < 5) must NOT be flagged as spoofed
        assert!(!h.check_spoofed_rst(ip, 52, 51, initial, &cfg, 110));

        // Middlebox forged RST (SYN TTL=52, RST TTL=118 -> delta=66 >= 5) MUST be dropped & rotate strategy!
        assert!(h.check_spoofed_rst(ip, 52, 118, initial, &cfg, 120));
        assert!(h.threat_level() >= 1);

        let rotated = h.recommend_strategy(ip, &cfg, 130);
        assert_ne!(
            rotated, initial,
            "bandit must rotate away from strategy hit by forged RST"
        );

        for i in 0..cfg.syn_burst_threshold {
            let _ = h.observe_client_syn(ip, &cfg, 200 + i as u64);
        }
        assert!(h.observe_hole_stall(ip, rotated, cfg.hole_stall_retransmits, &cfg, 300));
        assert_eq!(
            h.observe_expired_handshake(ip, true, true, rotated, &cfg, 400),
            DpiAnomalyKind::PostClientHelloBlackhole
        );
        assert_eq!(
            h.observe_expired_handshake(ip, false, false, rotated, &cfg, 401),
            DpiAnomalyKind::SynAckBlackhole
        );
        assert!(h.observe_suspected_prober(ip, "non-tls payload on :443", &cfg, 410));

        let decs = h.drain_pending_decisions();
        assert!(decs.len() >= 3);
        assert!(!h.recent_decisions().is_empty());

        let snap = h.snapshot();
        assert_eq!(snap.tracked_subnets, 1);
        assert!(snap.recent_events.len() >= 5);
        assert!(snap.threat_level >= 1);

        // Verify time-based anomaly decay returns threat_level back to 0 when blocking stops!
        h.decay_idle_scores(300_000);
        assert_eq!(
            h.threat_level(),
            0,
            "threat_level must decay back to 0 after quiet period instead of sticking forever"
        );

        // Verify IPv6 /48 subnet bandit tracking
        let v6: Ipv6Addr = "2a02:6b8:b010::42".parse().unwrap();
        let s6 = h.recommend_strategy(v6, &cfg, 301_000);
        h.record_handshake_success(v6, s6, 301_050);
        assert_eq!(h.tracked_subnets(), 2);

        h.reset();
        assert_eq!(h.tracked_subnets(), 0);
        assert_eq!(h.threat_level(), 0);
    }

    #[test]
    fn test_reflex_state_persistence_and_playbook_conflict_free_hierarchy() {
        let tmp = std::env::temp_dir().join(format!(
            "frontier-reflex-test-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::create_dir_all(&tmp);
        let reflex_path = tmp.join("reflex-state.json");
        let pb_path = tmp.join("playbook.json");

        let cfg = HeuristicsConfig::default();
        let h = HeuristicsEngine::new();
        let ip = Ipv4Addr::new(198, 51, 100, 77);

        // 1. Apply analytical Playbook preferring SingleHole (based_on_dec_hwm = 0)
        let pb = StrategyPlaybook {
            version: 1,
            generated_unix_ms: now_unix_ms(),
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            rules: vec![PlaybookRule {
                cidr: "198.51.100.0/24".into(),
                asn: 64512,
                as_org: "Test Telecom".into(),
                allowed_strategies_mask: (1 << (ConcreteStrategy::SingleHole as u8))
                    | (1 << (ConcreteStrategy::RecordGuillotine as u8)),
                preferred_strategy: Some("single_hole".into()),
                force_128k_boost: false,
                operator_pinned: false,
                expires_unix_ms: 0,
                sample_count: 120,
                win_rate_pct: 96.5,
                ..Default::default()
            }],
            ..Default::default()
        };
        let saved_pb = h.apply_playbook(pb, true, Some(&pb_path)).unwrap();
        assert_eq!(saved_pb.rules.len(), 1);
        assert!(saved_pb.rules[0].expires_unix_ms > now_unix_ms());

        // Playbook restricts subnet to {SingleHole, RecordGuillotine}
        for t in 0..8 {
            let s = h.recommend_strategy(ip, &cfg, 100 + t);
            assert!(
                matches!(
                    s,
                    ConcreteStrategy::SingleHole | ConcreteStrategy::RecordGuillotine
                ),
                "unexpected strategy {s:?}"
            );
        }

        // 2. Local reflex detects forged RST on SingleHole -> dec_seq=1 > based_on_dec_hwm=0 & 6h veto on SingleHole!
        assert!(h.check_spoofed_rst(ip, 54, 118, ConcreteStrategy::SingleHole, &cfg, 200));
        // Now 100% of recommendations MUST avoid vetoed SingleHole and pick RecordGuillotine!
        for t in 0..12 {
            assert_eq!(
                h.recommend_strategy(ip, &cfg, 250 + t),
                ConcreteStrategy::RecordGuillotine,
                "6h local reflex veto must override stale playbook preference for SingleHole"
            );
        }

        // 3. Persist reflex-state.json & reload into a brand-new HeuristicsEngine
        assert!(h.save_reflex_state_if_dirty(&reflex_path, false));
        let h2 = HeuristicsEngine::new();
        assert!(h2.load_playbook(&pb_path));
        assert_eq!(h2.load_reflex_state(&reflex_path), 1);
        assert!(h2.current_dec_seq() >= 1);
        assert_eq!(
            h2.recommend_strategy(ip, &cfg, 500),
            ConcreteStrategy::RecordGuillotine
        );

        // 4. Manual operator pin overrides everything (Level 1)
        let pin_pb = StrategyPlaybook {
            version: 2,
            generated_unix_ms: now_unix_ms(),
            based_on_dec_hwm: h2.current_dec_seq(),
            source: "operator".into(),
            rules: vec![PlaybookRule {
                cidr: "198.51.100.77/32".into(),
                asn: 64512,
                as_org: "Pinned Host".into(),
                allowed_strategies_mask: 1 << (ConcreteStrategy::PawsTeardown as u8),
                preferred_strategy: Some("paws_teardown".into()),
                force_128k_boost: true,
                operator_pinned: true,
                expires_unix_ms: 0,
                sample_count: 0,
                win_rate_pct: 100.0,
                ..Default::default()
            }],
            ..Default::default()
        };
        h2.apply_playbook(pin_pb, false, Some(&pb_path)).unwrap();
        assert_eq!(
            h2.recommend_strategy(ip, &cfg, 600),
            ConcreteStrategy::PawsTeardown
        );
        assert!(h2.has_byte_freeze_boost(ip.into()));

        // Auto-sync with preserve_pins=true must keep operator pin intact!
        let autosync_pb = StrategyPlaybook {
            version: 3,
            generated_unix_ms: now_unix_ms(),
            based_on_dec_hwm: h2.current_dec_seq(),
            source: "frontier-analytics".into(),
            rules: vec![],
            ..Default::default()
        };
        let merged = h2
            .apply_playbook(autosync_pb, true, Some(&pb_path))
            .unwrap();
        assert_eq!(merged.rules.len(), 1);
        assert!(merged.rules[0].operator_pinned);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_three_level_cross_asn_warm_start_causal_dag_and_h14_to_h18() {
        let cfg = HeuristicsConfig::default();
        let h = HeuristicsEngine::new();

        // Configure 3-Level Playbook:
        // - Level 1 (/24): 198.51.100.0/24 -> InorderRecordStep
        // - Level 2 (BGP Umbrella /16): 198.51.0.0/16 -> DecoyFreeMicroslice
        // - Level 3 (Global Cross-ASN Prior for completely unseen ASN): CcsAckGate
        let pb = StrategyPlaybook {
            version: 10,
            generated_unix_ms: now_unix_ms(),
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            global_allowed_mask: (1 << (ConcreteStrategy::CcsAckGate as u8))
                | (1 << (ConcreteStrategy::RecordGuillotine as u8)),
            global_preferred_strategy: Some("ccs_ack_gate".into()),
            rules: vec![
                PlaybookRule {
                    cidr: "198.51.100.0/24".into(),
                    rule_scope: "subnet_24".into(),
                    allowed_strategies_mask: 1 << (ConcreteStrategy::InorderRecordStep as u8),
                    preferred_strategy: Some("inorder_record_step".into()),
                    ..Default::default()
                },
                PlaybookRule {
                    cidr: "198.51.0.0/16".into(),
                    rule_scope: "bgp_umbrella".into(),
                    allowed_strategies_mask: (1 << (ConcreteStrategy::DecoyFreeMicroslice as u8))
                        | (1 << (ConcreteStrategy::InorderRecordStep as u8)),
                    preferred_strategy: Some("decoy_free_microslice".into()),
                    ..Default::default()
                },
            ],
        };
        h.apply_playbook(pb, false, None).unwrap();

        // L1 match (/24)
        assert_eq!(
            h.recommend_strategy(Ipv4Addr::new(198, 51, 100, 12), &cfg, 10),
            ConcreteStrategy::InorderRecordStep
        );
        // L2 match (new unseen /24 inside known BGP /16 umbrella!)
        assert_eq!(
            h.recommend_strategy(Ipv4Addr::new(198, 51, 200, 99), &cfg, 20),
            ConcreteStrategy::DecoyFreeMicroslice
        );
        // L3 match (completely unseen ASN 203.0.113.0/24 -> warm-starts on Cross-ASN winner CcsAckGate!)
        let unseen_asn_ip = Ipv4Addr::new(203, 0, 113, 45);
        assert_eq!(
            h.recommend_strategy(unseen_asn_ip, &cfg, 30),
            ConcreteStrategy::CcsAckGate
        );

        // Verify Directed Causal Escalation DAG across H4, H14, H15, H16, H17, H18:
        let dag_ip = Ipv4Addr::new(192, 0, 2, 15);
        // H4 Hole stall on SingleHole -> jumps to S12: InorderRecordStep!
        assert!(h.observe_hole_stall(
            dag_ip,
            ConcreteStrategy::SingleHole,
            cfg.hole_stall_retransmits,
            &cfg,
            100
        ));
        assert_eq!(
            h.recommend_strategy(dag_ip, &cfg, 105),
            ConcreteStrategy::InorderRecordStep
        );

        // H14 Decoy TTL overreach on MultiSlice -> suppresses decoys & jumps to S9: DecoyFreeMicroslice!
        let ix_ip = Ipv4Addr::new(192, 0, 2, 88);
        let ix_ip2 = Ipv4Addr::new(198, 18, 10, 5);
        assert!(h.observe_decoy_overreach(
            ix_ip2,
            ConcreteStrategy::MultiSlice,
            4,
            18,
            12,
            &cfg,
            200
        ));
        assert!(h.is_decoy_suppressed(ix_ip2.into()));
        assert_eq!(
            h.recommend_strategy(ix_ip2, &cfg, 205),
            ConcreteStrategy::DecoyFreeMicroslice
        );
        let _ = ix_ip;

        // H15 Middlebox rwnd clamp -> enables 128K boost & jumps to S11: JitterFrameMorph!
        let rwnd_ip = Ipv4Addr::new(198, 18, 20, 7);
        assert!(h.observe_rwnd_throttle(rwnd_ip, ConcreteStrategy::SingleHole, 128, 7, &cfg, 300));
        assert!(h.has_byte_freeze_boost(rwnd_ip.into()));
        assert_eq!(
            h.recommend_strategy(rwnd_ip, &cfg, 305),
            ConcreteStrategy::JitterFrameMorph
        );

        // H16 Silent transit payload injection (ACK ahead of SND.NXT) -> jumps to S7: PawsTeardown!
        let inj_ip = Ipv4Addr::new(198, 18, 30, 9);
        assert!(h.observe_ack_ahead_injection(
            inj_ip,
            ConcreteStrategy::SingleHole,
            245,
            &cfg,
            400
        ));
        assert_eq!(
            h.recommend_strategy(inj_ip, &cfg, 405),
            ConcreteStrategy::PawsTeardown
        );

        // H17 Coordinated cross-subnet follow-up probe within 15s of inline block
        h.record_anomaly_sni_trace(inj_ip.into(), Some("example.com"), 400);
        let prober_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 99, 200));
        assert!(
            !h.check_coordinated_followup_probe(prober_ip, Some("example.com"), false, &cfg, 900),
            "legitimate browser anatomy must never be falsely flagged by H17"
        );
        assert!(h.check_coordinated_followup_probe(
            prober_ip,
            Some("example.com"),
            true,
            &cfg,
            950
        ));

        // H18 Slowloris / drip incomplete TLS ClientHello scanner
        assert!(h.observe_incomplete_ch_drip(Ipv4Addr::new(198, 18, 77, 3), 5, 24, &cfg, 1000));

        // Verify backward-compatible deserialization of legacy 8-element reflex-state.json
        let tmp = std::env::temp_dir().join(format!("frontier-8to12-{}", now_unix_ms()));
        let _ = fs::create_dir_all(&tmp);
        let legacy_path = tmp.join("legacy-reflex.json");
        let now_u = now_unix_ms();
        let legacy_json = format!(
            r#"{{
              "version": 1,
              "saved_unix_ms": {now_u},
              "dec_seq": 5,
              "subnets": [{{
                "subnet": "198.51.100.0/24",
                "arms": [{{"successes":10,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}},{{"successes":0,"failures":0}}],
                "veto_until_unix_ms": [0,0,0,0,0,0,0,0],
                "preferred": "single_hole",
                "last_seen_unix_ms": {now_u}
              }}],
              "recent_decisions": [{{
                "dec_seq": 5,
                "ts_ms": {now_u},
                "subnet": "198.51.100.0/24",
                "client_ip": "198.51.100.1",
                "trigger": "spoofed_rst_dropped",
                "old_strategy": "single_hole",
                "new_strategy": "paws_teardown",
                "local_veto_mask": 1,
                "boost_128k": false,
                "pep_mode": false,
                "quic_breaker": false,
                "rtt_ms": 15,
                "arm_scores": [5000,6666,6666,6666,6666,6666,6666,6666]
              }}]
            }}"#
        );
        fs::write(&legacy_path, legacy_json).unwrap();
        let h_leg = HeuristicsEngine::new();
        assert_eq!(h_leg.load_reflex_state(&legacy_path), 1);
        assert_eq!(h_leg.recent_decisions().len(), 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_playbook_ttl_preservation_carrier_syn_proxy_and_parallel_burst_veto() {
        let cfg = HeuristicsConfig::default();
        let h = HeuristicsEngine::new();
        let now_u = now_unix_ms();

        // 1. Playbook TTL preservation (`preserve_pins=true` vs `preserve_pins=false`)
        let ttl_a = now_u + 10_000_000;
        let ttl_b = now_u + 20_000_000;
        let fresh_48h = now_u + 48 * 3_600_000;
        let initial_pb = StrategyPlaybook {
            version: 1,
            generated_unix_ms: now_u,
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            rules: vec![
                PlaybookRule {
                    cidr: "198.51.100.0/24".into(),
                    asn: 64501,
                    as_org: "Carrier A".into(),
                    allowed_strategies_mask: ALL_STRATEGIES_MASK,
                    preferred_strategy: Some("multi_slice".into()),
                    force_128k_boost: false,
                    operator_pinned: false,
                    expires_unix_ms: ttl_a,
                    sample_count: 80,
                    win_rate_pct: 97.5,
                    ..Default::default()
                },
                PlaybookRule {
                    cidr: "203.0.113.0/24".into(),
                    asn: 64502,
                    as_org: "Carrier B".into(),
                    allowed_strategies_mask: ALL_STRATEGIES_MASK,
                    preferred_strategy: Some("record_guillotine".into()),
                    force_128k_boost: true,
                    operator_pinned: false,
                    expires_unix_ms: ttl_b,
                    sample_count: 60,
                    win_rate_pct: 95.0,
                    ..Default::default()
                },
                PlaybookRule {
                    cidr: "192.0.2.9/32".into(),
                    asn: 64503,
                    as_org: "Operator Pin".into(),
                    allowed_strategies_mask: 1 << (ConcreteStrategy::PawsTeardown as u8),
                    preferred_strategy: Some("paws_teardown".into()),
                    force_128k_boost: false,
                    operator_pinned: true,
                    expires_unix_ms: 0,
                    sample_count: 0,
                    win_rate_pct: 100.0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        h.apply_playbook(initial_pb, false, None).unwrap();

        // ClickHouse Auto-Sync / Apply (`preserve_pins = true`):
        // - `198.51.100.0/24` has UNCHANGED routing policy -> MUST keep exact `ttl_a`!
        // - `203.0.113.0/24` is temporarily omitted from incoming slice -> MUST stay alive with `ttl_b`!
        // - `198.51.101.0/24` is brand new -> gets `fresh_48h`!
        // - `192.0.2.9/32` operator pin -> preserved!
        let ch_update_unchanged = StrategyPlaybook {
            version: 2,
            generated_unix_ms: now_u + 1_000,
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            rules: vec![
                PlaybookRule {
                    cidr: "198.51.100.0/24".into(),
                    asn: 64501,
                    as_org: "Carrier A".into(),
                    allowed_strategies_mask: 0, // normalizes to ALL_STRATEGIES_MASK
                    preferred_strategy: Some(" multi_slice ".into()),
                    force_128k_boost: false,
                    operator_pinned: false,
                    expires_unix_ms: fresh_48h,
                    sample_count: 95,
                    win_rate_pct: 98.0,
                    ..Default::default()
                },
                PlaybookRule {
                    cidr: "198.51.101.0/24".into(),
                    asn: 64501,
                    as_org: "Carrier A".into(),
                    allowed_strategies_mask: ALL_STRATEGIES_MASK,
                    preferred_strategy: Some("multi_slice".into()),
                    force_128k_boost: false,
                    operator_pinned: false,
                    expires_unix_ms: fresh_48h,
                    sample_count: 55,
                    win_rate_pct: 96.0,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let saved1 = h.apply_playbook(ch_update_unchanged, true, None).unwrap();
        assert_eq!(saved1.rules.len(), 4);
        assert_eq!(
            saved1
                .rules
                .iter()
                .find(|r| r.cidr == "198.51.100.0/24")
                .unwrap()
                .expires_unix_ms,
            ttl_a,
            "unchanged rule TTL must be preserved on ClickHouse update"
        );
        assert_eq!(
            saved1
                .rules
                .iter()
                .find(|r| r.cidr == "203.0.113.0/24")
                .unwrap()
                .expires_unix_ms,
            ttl_b,
            "omitted non-expired rule must retain its remaining TTL"
        );
        assert_eq!(
            saved1
                .rules
                .iter()
                .find(|r| r.cidr == "198.51.101.0/24")
                .unwrap()
                .expires_unix_ms,
            fresh_48h
        );
        assert!(
            saved1
                .rules
                .iter()
                .any(|r| r.cidr == "192.0.2.9/32" && r.operator_pinned)
        );

        // When routing policy CHANGES (`multi_slice` -> `paws_teardown`), TTL refreshes to `fresh_48h`!
        let ch_update_changed = StrategyPlaybook {
            version: 3,
            generated_unix_ms: now_u + 2_000,
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            rules: vec![PlaybookRule {
                cidr: "198.51.100.0/24".into(),
                asn: 64501,
                as_org: "Carrier A".into(),
                allowed_strategies_mask: ALL_STRATEGIES_MASK,
                preferred_strategy: Some("paws_teardown".into()),
                force_128k_boost: false,
                operator_pinned: false,
                expires_unix_ms: fresh_48h,
                sample_count: 110,
                win_rate_pct: 99.0,
                ..Default::default()
            }],
            ..Default::default()
        };
        let saved2 = h.apply_playbook(ch_update_changed, true, None).unwrap();
        assert_eq!(
            saved2
                .rules
                .iter()
                .find(|r| r.cidr == "198.51.100.0/24")
                .unwrap()
                .expires_unix_ms,
            fresh_48h,
            "changed strategy rule must refresh TTL"
        );
        assert_eq!(
            saved2
                .rules
                .iter()
                .find(|r| r.cidr == "203.0.113.0/24")
                .unwrap()
                .expires_unix_ms,
            ttl_b
        );

        // Explicit operator clear (`preserve_pins = false`) deletes non-included auto-rules immediately!
        let op_clear = StrategyPlaybook {
            version: 0,
            generated_unix_ms: 0,
            based_on_dec_hwm: 0,
            source: "operator".into(),
            rules: vec![],
            ..Default::default()
        };
        let saved3 = h.apply_playbook(op_clear, false, None).unwrap();
        assert!(saved3.rules.is_empty());

        // 2. Carrier Gi-LAN SYN-Proxy / Split-TCP LTE-PEP splice geometry & RstGuard penalty isolation
        assert!(is_carrier_syn_proxy_splice(246, 52)); // gateway 9 hops, subscriber 12 hops (+3 <= 8)
        assert!(is_carrier_syn_proxy_splice(246, 118)); // gateway 9 hops, Windows subscriber 10 hops (+1 <= 8)
        assert!(!is_carrier_syn_proxy_splice(246, 61)); // injector 3 hops < gateway 9 hops
        assert!(!is_carrier_syn_proxy_splice(246, 40)); // 24 - 9 = 15 > 8 hops
        assert!(!is_carrier_syn_proxy_splice(54, 62)); // normal SYN TTL <= 200
        assert!(!is_carrier_syn_proxy_splice(246, 0));
        assert!(!is_carrier_syn_proxy_splice(246, 200));

        let lte_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 45));
        let seq_before = h.current_dec_seq();
        assert!(!h.check_spoofed_fin(
            lte_ip,
            246,
            52,
            false,
            false,
            ConcreteStrategy::MultiSlice,
            &cfg,
            1_000
        ));
        assert!(!h.check_spoofed_rst(lte_ip, 246, 52, ConcreteStrategy::MultiSlice, &cfg, 1_005));
        assert_eq!(h.current_dec_seq(), seq_before);

        // TSopt-stripping injector is STILL caught even on a spliced TTL pair!
        assert!(h.check_spoofed_fin_ex(
            lte_ip,
            246,
            52,
            true,
            false,
            ConcreteStrategy::MultiSlice,
            false,
            &cfg,
            1_010
        ));
        // `penalize_strategy = false` (FastPath / repeat guard packet) drops packet WITHOUT mutating bandit!
        assert!(h.check_spoofed_rst_ex(
            lte_ip,
            54,
            118,
            ConcreteStrategy::MultiSlice,
            false,
            &cfg,
            1_015
        ));
        assert_eq!(h.current_dec_seq(), seq_before);

        // 3. Parallel-socket burst deduplication, win-rate-aware veto, `causal_override`, and tiny-window floor
        let fixed_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 186));
        for i in 0..30u64 {
            h.record_handshake_success(fixed_ip, ConcreteStrategy::MultiSlice, 2_000 + i);
        }
        assert!(h.subnet_has_verified_clients(fixed_ip));
        // Seed an older arm (`WindowCascade`) with 1 historical trial AND byte-freeze boost to test `causal_override` deadlock fix!
        h.record_handshake_success(fixed_ip, ConcreteStrategy::WindowCascade, 2_100);
        assert!(h.observe_byte_budget_freeze(
            fixed_ip,
            ConcreteStrategy::SingleHole,
            14_500,
            &cfg,
            2_200
        ));

        let seq_pre_burst = h.current_dec_seq();
        // 6 parallel browser sockets expire in the same `sweep_expired` tick (`t = 5000..5005` < 250ms)
        for offset in 0..6u64 {
            assert_eq!(
                h.observe_expired_handshake(
                    fixed_ip,
                    true,
                    true,
                    ConcreteStrategy::MultiSlice,
                    &cfg,
                    5_000 + offset
                ),
                DpiAnomalyKind::PostClientHelloBlackhole
            );
        }
        assert_eq!(
            h.current_dec_seq(),
            seq_pre_burst + 1,
            "6 parallel sockets in same sweep_expired burst must deduplicate to 1 causal escalation"
        );
        // Causal DAG from `MultiSlice` on `PostClientHelloBlackhole` (without H14 decoy_suppressed)
        // escalates to wide-window `CcsAckGate` (`32..64 B`) to avoid narrow-window mobile/CPE friction,
        // and `causal_override` MUST serve `CcsAckGate` even though `WindowCascade` had an older trial!
        assert_eq!(
            h.recommend_strategy(fixed_ip, &cfg, 5_050),
            ConcreteStrategy::CcsAckGate
        );

        // Even a 2nd distinct burst 500ms later (`failures = 2` vs `successes = 30`, 93.7% win-rate)
        // must NOT apply a 6h hard veto on a proven `MultiSlice` arm!
        assert_eq!(
            h.observe_expired_handshake(
                fixed_ip,
                true,
                true,
                ConcreteStrategy::MultiSlice,
                &cfg,
                5_600
            ),
            DpiAnomalyKind::PostClientHelloBlackhole
        );
        let fixed_snap = h
            .snapshot()
            .top_subnets
            .into_iter()
            .find(|s| s.subnet == "203.0.113.0/24")
            .unwrap();
        assert_eq!(
            fixed_snap.local_veto_mask & (1 << (ConcreteStrategy::MultiSlice as u8)),
            0,
            "93.7% win-rate arm (30 OK vs 2 burst fails) must never be 6h hard-vetoed"
        );

        // Two distinct tiny-window blackholes on `WindowCascade` (>250ms apart) raise `min_synack_win >= 24`
        let bng_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        assert_eq!(
            h.observe_expired_handshake(
                bng_ip,
                true,
                true,
                ConcreteStrategy::WindowCascade,
                &cfg,
                6_000
            ),
            DpiAnomalyKind::PostClientHelloBlackhole
        );
        assert_eq!(
            h.observe_expired_handshake(
                bng_ip,
                true,
                true,
                ConcreteStrategy::WindowCascade,
                &cfg,
                6_400
            ),
            DpiAnomalyKind::PostClientHelloBlackhole
        );
        assert!(h.min_synack_window_floor(bng_ip) >= 24);

        // Fix #1: Single-IP LTE radio drop across mixed ensemble arms (7 sockets in 10.6s)
        // must NOT spam 7 dec_seq rotations or burn multi-bit 6h local_veto_mask across the /24!
        let lte_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 175));
        let dec_before_lte = h.current_dec_seq();
        // Simultaneous mixed-strategy sweep tick (<250ms) from the same IP deduplicates to 1 rotation:
        h.observe_expired_handshake(
            lte_ip,
            true,
            true,
            ConcreteStrategy::RecordGuillotine,
            &cfg,
            10_000,
        );
        h.observe_expired_handshake(
            lte_ip,
            true,
            true,
            ConcreteStrategy::PawsTeardown,
            &cfg,
            10_050,
        );
        assert_eq!(h.current_dec_seq(), dec_before_lte + 1);
        // Subsequent stalled sockets from the SAME single IP over 10s are capped to <= 2 rotations & <= 1 veto bit:
        for (idx, strat) in [
            ConcreteStrategy::RecordGuillotine,
            ConcreteStrategy::CcsAckGate,
            ConcreteStrategy::PawsTeardown,
            ConcreteStrategy::PacedCheckerboard,
            ConcreteStrategy::JitterFrameMorph,
        ]
        .into_iter()
        .enumerate()
        {
            h.observe_expired_handshake(
                lte_ip,
                true,
                true,
                strat,
                &cfg,
                11_500 + (idx as u64) * 1_800,
            );
        }
        assert!(
            h.current_dec_seq() <= dec_before_lte + 2,
            "single-IP 10.6s LTE drop must cap dec_seq rotations to <= 2"
        );
        let lte_snap = h
            .snapshot()
            .top_subnets
            .into_iter()
            .find(|s| s.subnet == "198.51.100.0/24")
            .unwrap();
        assert!(
            lte_snap.local_veto_mask.count_ones() <= 1,
            "single-IP timeout burst must never burn multi-arm veto mask across CGNAT /24"
        );

        // Fix #2: Verified subscriber IP hitting pre-ACK SynAckBlackhole raises min_synack_win >= 48
        let rtk_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 125));
        h.record_handshake_success(rtk_ip, ConcreteStrategy::WindowCascade, 20_000);
        assert_eq!(
            h.observe_expired_handshake(
                rtk_ip,
                false,
                false,
                ConcreteStrategy::WindowCascade,
                &cfg,
                21_000
            ),
            DpiAnomalyKind::SynAckBlackhole
        );
        assert!(
            h.min_synack_window_floor(rtk_ip) >= 48,
            "verified subscriber SynAckBlackhole must widen SYN+ACK floor to >= 48 B"
        );

        // Inter-Flow Temporal Drift: consecutive flows from the same /24 exhibit distinct drifted MicroKnobs
        let neural = NeuralEngine::new();
        let mut seen_digests = std::collections::HashSet::new();
        for step in 0..8u64 {
            let dec = h.recommend_hybrid_route_ctx(
                rtk_ip,
                TcpOsClass::LinuxAndroid,
                true,
                true,
                54,
                7,
                28,
                true,
                false,
                &cfg,
                ALL_STRATEGIES_MASK,
                &neural,
                22_000 + step * 10,
            );
            seen_digests.insert(dec.knobs.digest_u32());
        }
        assert!(
            seen_digests.len() >= 3,
            "Inter-Flow Temporal Drift must vary MicroKnobs across consecutive flows"
        );
    }

    #[test]
    fn test_top5_weighted_ensemble_playbook_across_32_profile_hybrid_pool() {
        let h = HeuristicsEngine::new();
        let neural = NeuralEngine::new();
        let cfg = HeuristicsConfig::default();

        let pb = StrategyPlaybook {
            version: 7,
            generated_unix_ms: 1_798_000_000_000,
            based_on_dec_hwm: 0,
            source: "test_top5_v140".into(),
            global_allowed_mask: 0,
            global_preferred_strategy: Some("gen_cg_rg_fp_psd".into()),
            rules: vec![PlaybookRule {
                cidr: "198.51.100.0/24".into(),
                preferred_strategy: Some("gen_cg_rg_fp_psd".into()),
                ensemble: vec![
                    EnsembleSlot {
                        profile: "gen_cg_rg_fp_psd".into(),
                        weight_pct: 26,
                    },
                    EnsembleSlot {
                        profile: "gen_ms_cg_fp_psd".into(),
                        weight_pct: 22,
                    },
                    EnsembleSlot {
                        profile: "gen_rg_pc_fp_psd".into(),
                        weight_pct: 20,
                    },
                    EnsembleSlot {
                        profile: "gen_dr_rg_fp_psd".into(),
                        weight_pct: 18,
                    },
                    EnsembleSlot {
                        profile: "gen_wc_ir_nd_psd".into(),
                        weight_pct: 14,
                    },
                ],
                sample_count: 120,
                win_rate_pct: 97.5,
                ..PlaybookRule::default()
            }],
        };
        h.apply_playbook(pb, false, None).unwrap();

        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let mut distinct_hybrids = std::collections::HashSet::new();
        for i in 0..80u64 {
            let dec = h.recommend_hybrid_route_ctx(
                ip,
                TcpOsClass::LinuxAndroid,
                true,
                true,
                54,
                7,
                22,
                true,
                false,
                &cfg,
                ALL_STRATEGIES_MASK,
                &neural,
                50_000 + i * 25,
            );
            distinct_hybrids.insert(dec.hybrid.to_slug_string());
        }
        assert!(
            distinct_hybrids.len() >= 4,
            "Top-5 ensemble must distribute flows across >= 4 distinct 32-pool hybrids, got {distinct_hybrids:?}"
        );
    }

    #[test]
    fn test_level3_unseen_asn_cold_starts_on_4phase_hybrid_with_invariants_and_reflex_override() {
        use crate::polymorph::{DecoyMode, PostHsMode};

        let h = HeuristicsEngine::new();
        let neural = NeuralEngine::new();
        let cfg = HeuristicsConfig::default();

        let pb = StrategyPlaybook {
            version: 11,
            generated_unix_ms: now_unix_ms(),
            based_on_dec_hwm: 0,
            source: "frontier-analytics".into(),
            global_allowed_mask: 0x0FF8, // ANTI_FREEZE_MASK
            global_preferred_strategy: Some("gen_cg_rg_fp_psd".into()),
            rules: Vec::new(),
        };
        h.apply_playbook(pb, false, None).unwrap();

        // 1. Unseen ASN with TSopt enabled -> gets full 4-phase `gen_cg_rg_fp_psd` (Phase IV PSD active!)
        let unseen_ip = IpAddr::V4(Ipv4Addr::new(198, 18, 42, 10));
        let dec_ts = h.recommend_hybrid_route_ctx(
            unseen_ip,
            TcpOsClass::LinuxAndroid,
            true,
            true,
            54,
            7,
            24,
            true,
            false,
            &cfg,
            ALL_STRATEGIES_MASK,
            &neural,
            10_000,
        );
        assert_eq!(dec_ts.hybrid.to_slug_string(), "gen_cg_rg_fp_psd");
        assert_eq!(dec_ts.hybrid.post_hs_mode(), PostHsMode::PsdHistogramMorph);

        // 2. Snapshot reports full 4-phase `global_preferred_strategy` and `active_hybrid`
        let snap = h.snapshot();
        assert_eq!(
            snap.global_preferred_strategy.as_deref(),
            Some("gen_cg_rg_fp_psd")
        );
        assert_eq!(
            snap.top_subnets[0].active_hybrid.as_deref(),
            Some("gen_cg_rg_fp_psd")
        );

        // 3. Unseen ASN without TSopt (Windows 11) -> `enforce_invariants` downgrades FullTtlPaws -> BoundedTtl
        // while preserving CcsAckGate + RecordGuillotine + PsdHistogramMorph!
        let dec_nots = h.recommend_hybrid_route_ctx(
            unseen_ip,
            TcpOsClass::Windows,
            false,
            true,
            118,
            8,
            24,
            true,
            false,
            &cfg,
            ALL_STRATEGIES_MASK,
            &neural,
            10_050,
        );
        assert_eq!(dec_nots.hybrid.decoy_mode(), DecoyMode::BoundedTtl);
        assert_eq!(
            dec_nots.hybrid.post_hs_mode(),
            PostHsMode::PsdHistogramMorph
        );

        // 4. Local H14 decoy overreach reflex immediately overrides L3 hybrid to decoy-free mode
        assert!(h.observe_decoy_overreach(
            Ipv4Addr::new(198, 18, 42, 10),
            ConcreteStrategy::CcsAckGate,
            6,
            8,
            4,
            &cfg,
            10_100,
        ));
        let dec_after_reflex = h.recommend_hybrid_route_ctx(
            unseen_ip,
            TcpOsClass::LinuxAndroid,
            true,
            true,
            58,
            7,
            4,
            true,
            false,
            &cfg,
            ALL_STRATEGIES_MASK,
            &neural,
            10_150,
        );
        assert_eq!(dec_after_reflex.hybrid.decoy_mode(), DecoyMode::Disabled);
    }
}
