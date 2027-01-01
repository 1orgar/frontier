use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const NUM_STRATEGIES: usize = 12;
pub const NUM_ANCHORS: usize = 4;
pub const FIRST_GEN_SLOT: usize = NUM_STRATEGIES + NUM_ANCHORS; // 16
pub const NUM_GEN_SLOTS: usize = 16;
pub const NUM_HYBRIDS: usize = NUM_ANCHORS + NUM_GEN_SLOTS; // 20 (4 anchors + 16 generative slots)
pub const NUM_PROFILES: usize = NUM_STRATEGIES + NUM_HYBRIDS; // 32
pub const MAX_ENSEMBLE_SLOTS: usize = 5;
pub const ALL_STRATEGIES_MASK: u16 = 0x0FFF;
pub const ANTI_FREEZE_MASK: u16 = 0x0FF8;

pub const ALL_STRATEGIES: [&str; NUM_STRATEGIES] = [
    "single_hole",
    "disorder_reverse",
    "dual_hole",
    "multi_slice",
    "record_guillotine",
    "paced_checkerboard",
    "paws_teardown",
    "window_cascade",
    "decoy_free_microslice",
    "ccs_ack_gate",
    "jitter_frame_morph",
    "inorder_record_step",
];

pub const ALL_PROFILES: [&str; NUM_PROFILES] = [
    "single_hole",
    "disorder_reverse",
    "dual_hole",
    "multi_slice",
    "record_guillotine",
    "paced_checkerboard",
    "paws_teardown",
    "window_cascade",
    "decoy_free_microslice",
    "ccs_ack_gate",
    "jitter_frame_morph",
    "inorder_record_step",
    "hybrid_pep_morph",
    "hybrid_ix_guillotine",
    "hybrid_bng_wide_psd",
    "hybrid_pep_psd",
    "gen_cg_rg_fp_psd",
    "gen_pc_cg_fp_psd",
    "gen_ms_rg_bt_psd",
    "gen_pc_jm_bt_psd",
    "gen_cg_pc_nd_psd",
    "gen_wc_cg_fp_jm",
    "gen_jm_dr_fp_psd",
    "gen_wc_ir_fp_ijm",
    "gen_rg_pc_fp_psd",
    "gen_ms_cg_fp_psd",
    "gen_cg_pc_bt_psd",
    "gen_ms_rg_nd_psd",
    "gen_pc_jm_nd_psd",
    "gen_dr_rg_fp_psd",
    "gen_wc_ir_fp_psd",
    "gen_wc_ir_nd_psd",
];

pub const STRATEGY_SHORT_CODES: [&str; NUM_STRATEGIES] = [
    "sh", "dr", "dh", "ms", "rg", "pc", "pt", "wc", "df", "cg", "jm", "ir",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHybrid4Phase {
    pub inbound: usize,
    pub server_hello: usize,
    /// `0 = Disabled (nd)`, `1 = BoundedTtl (bt)`, `2 = FullTtlPaws (fp)`
    pub decoy: u8,
    /// `0..12 = FollowStrategy`, `12 = InorderJitterMorph (ijm)`, `13 = PsdHistogramMorph (psd)`
    pub post_hs: u8,
}

impl ParsedHybrid4Phase {
    #[inline]
    pub const fn pack_u32(self, preset_id: u8) -> u32 {
        ((self.inbound as u32) & 0x0F)
            | (((self.server_hello as u32) & 0x0F) << 4)
            | (((self.decoy as u32) & 0x03) << 8)
            | (((self.post_hs as u32) & 0x0F) << 10)
            | ((preset_id as u32) << 16)
    }

    pub fn from_packed_u32(raw: u32) -> Self {
        Self {
            inbound: ((raw & 0x0F) as usize) % NUM_STRATEGIES,
            server_hello: (((raw >> 4) & 0x0F) as usize) % NUM_STRATEGIES,
            decoy: ((raw >> 8) & 0x03) as u8,
            post_hs: ((raw >> 10) & 0x0F) as u8,
        }
    }

    pub fn format_slug(self) -> String {
        if self.inbound == 11 && self.server_hello == 11 && self.decoy == 0 {
            if self.post_hs == 12 {
                return "hybrid_pep_morph".to_string();
            }
            if self.post_hs >= 13 {
                return "hybrid_pep_psd".to_string();
            }
        }
        if self.inbound == 7 && self.server_hello == 4 && self.decoy == 0 && self.post_hs == 10 {
            return "hybrid_ix_guillotine".to_string();
        }
        if self.inbound == 9 && self.server_hello == 4 && self.decoy == 0 && self.post_hs >= 13 {
            return "hybrid_bng_wide_psd".to_string();
        }
        let d_code = match self.decoy {
            0 => "nd",
            2 => "fp",
            _ => "bt",
        };
        let p4_code = match self.post_hs {
            12 => "ijm",
            13.. => "psd",
            s => STRATEGY_SHORT_CODES[(s as usize) % NUM_STRATEGIES],
        };
        format!(
            "gen_{}_{}_{}_{}",
            STRATEGY_SHORT_CODES[self.inbound % NUM_STRATEGIES],
            STRATEGY_SHORT_CODES[self.server_hello % NUM_STRATEGIES],
            d_code,
            p4_code
        )
    }
}

#[inline]
pub fn strategy_index_from_code(code: &str) -> Option<usize> {
    let c = code.trim();
    STRATEGY_SHORT_CODES
        .iter()
        .position(|&s| s.eq_ignore_ascii_case(c))
        .or_else(|| {
            ALL_STRATEGIES
                .iter()
                .position(|&s| s.eq_ignore_ascii_case(c))
        })
}

pub fn parse_hybrid_4phase(name: &str) -> Option<ParsedHybrid4Phase> {
    let trimmed = name.trim();
    if let Some(s_idx) = ALL_STRATEGIES
        .iter()
        .position(|&s| s.eq_ignore_ascii_case(trimmed))
    {
        let decoy = match s_idx {
            8 | 11 => 0,
            6 => 2,
            _ => 1,
        };
        return Some(ParsedHybrid4Phase {
            inbound: s_idx,
            server_hello: s_idx,
            decoy,
            post_hs: s_idx as u8,
        });
    }
    if let Some(rest) = trimmed
        .strip_prefix("gen_")
        .or_else(|| trimmed.strip_prefix("gen-"))
    {
        let mut parts = rest.split(['_', '-']);
        let inbound = strategy_index_from_code(parts.next()?)?;
        let server_hello = strategy_index_from_code(parts.next()?)?;
        let decoy = match parts.next()?.to_ascii_lowercase().as_str() {
            "nd" | "no" | "disabled" => 0,
            "bt" | "bounded" | "bounded_ttl" => 1,
            "fp" | "paws" | "full_ttl_paws" => 2,
            _ => return None,
        };
        let p4_str = parts.next()?.to_ascii_lowercase();
        let post_hs = match p4_str.as_str() {
            "ijm" | "inorder_jitter_morph" => 12,
            "psd" | "psd_histogram_morph" => 13,
            other => strategy_index_from_code(other)? as u8,
        };
        if parts.next().is_some() {
            return None;
        }
        return Some(ParsedHybrid4Phase {
            inbound,
            server_hello,
            decoy,
            post_hs,
        });
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "hybrid_pep_morph" | "hybrid-pep-morph" => Some(ParsedHybrid4Phase {
            inbound: 11,
            server_hello: 11,
            decoy: 0,
            post_hs: 12,
        }),
        "hybrid_ix_guillotine" | "hybrid-ix-guillotine" => Some(ParsedHybrid4Phase {
            inbound: 7,
            server_hello: 4,
            decoy: 0,
            post_hs: 10,
        }),
        "hybrid_bng_wide_psd" | "hybrid-bng-wide-psd" => Some(ParsedHybrid4Phase {
            inbound: 9,
            server_hello: 4,
            decoy: 0,
            post_hs: 13,
        }),
        "hybrid_pep_psd" | "hybrid-pep-psd" => Some(ParsedHybrid4Phase {
            inbound: 11,
            server_hello: 11,
            decoy: 0,
            post_hs: 13,
        }),
        "hybrid_cpe_shield" | "hybrid-cpe-shield" => Some(ParsedHybrid4Phase {
            inbound: 9,
            server_hello: 4,
            decoy: 2,
            post_hs: 13,
        }),
        "hybrid_stealth_h2" | "hybrid-stealth-h2" => Some(ParsedHybrid4Phase {
            inbound: 3,
            server_hello: 4,
            decoy: 1,
            post_hs: 13,
        }),
        "hybrid_cascade_paws" | "hybrid-cascade-paws" => Some(ParsedHybrid4Phase {
            inbound: 7,
            server_hello: 9,
            decoy: 2,
            post_hs: 10,
        }),
        "hybrid_inorder_gate" | "hybrid-inorder-gate" => Some(ParsedHybrid4Phase {
            inbound: 7,
            server_hello: 11,
            decoy: 2,
            post_hs: 12,
        }),
        _ => None,
    }
}

#[inline]
pub fn is_hybrid_profile_name(name: &str) -> bool {
    let t = name.trim();
    t.starts_with("hybrid_") || t.starts_with("gen_")
}

#[inline]
pub fn default_generative_slots_u32() -> [u32; NUM_GEN_SLOTS] {
    std::array::from_fn(|k| {
        let idx = FIRST_GEN_SLOT + k;
        parse_hybrid_4phase(ALL_PROFILES[idx])
            .unwrap()
            .pack_u32(idx as u8)
    })
}

#[inline]
pub fn profile_index_from_name(name: &str) -> Option<usize> {
    let trimmed = name.trim();
    if let Some(pos) = ALL_PROFILES
        .iter()
        .position(|&p| p.eq_ignore_ascii_case(trimmed))
    {
        return Some(pos);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "hybrid_cpe_shield" | "hybrid-cpe-shield" => return Some(16),
        "hybrid_stealth_h2" | "hybrid-stealth-h2" => return Some(18),
        "hybrid_cascade_paws" | "hybrid-cascade-paws" => return Some(21),
        "hybrid_inorder_gate" | "hybrid-inorder-gate" => return Some(23),
        _ => {}
    }
    let parsed = parse_hybrid_4phase(trimmed)?;
    if parsed.inbound == 11 && parsed.server_hello == 11 && parsed.decoy == 0 {
        if parsed.post_hs == 12 {
            Some(12)
        } else {
            Some(15)
        }
    } else if parsed.server_hello == 11 {
        if parsed.decoy == 1 {
            Some(31)
        } else if parsed.post_hs >= 13 {
            Some(30)
        } else {
            Some(23)
        }
    } else if parsed.decoy == 0 {
        if parsed.inbound == 9 {
            if parsed.server_hello == 4 {
                Some(14)
            } else {
                Some(20)
            }
        } else if parsed.inbound == 3 {
            Some(27)
        } else if parsed.inbound == 5 {
            Some(28)
        } else {
            Some(13)
        }
    } else if parsed.decoy == 1 {
        if parsed.inbound == 9 {
            Some(26)
        } else if parsed.server_hello == 10 {
            Some(19)
        } else {
            Some(18)
        }
    } else if parsed.inbound == 9 {
        Some(16)
    } else if parsed.inbound == 4 {
        Some(24)
    } else if parsed.inbound == 3 {
        Some(25)
    } else if parsed.inbound == 1 {
        Some(29)
    } else if parsed.inbound == 5 {
        Some(17)
    } else if parsed.inbound == 10 || parsed.server_hello == 1 {
        Some(22)
    } else {
        Some(21)
    }
}

#[inline]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[inline]
pub fn is_scanner_kind(kind: &str) -> bool {
    matches!(
        kind,
        "stateless_syn_scanner"
            | "cloaked_probe"
            | "scanner_payload"
            | "correlated_followup_probe"
            | "incomplete_ch_drip"
            | "undersized_quic_initial"
    )
}

#[inline]
pub fn is_failure_kind(kind: &str) -> bool {
    matches!(
        kind,
        "synack_blackhole"
            | "post_ch_blackhole"
            | "hole_stall"
            | "byte_budget_freeze"
            | "spoofed_rst"
            | "spoofed_fin"
            | "decoy_ttl_overreach"
            | "rwnd_zero_clamp"
            | "ack_ahead_of_snd_nxt"
            | "transit_tls_alert_tamper"
    )
}

/// Detects an operator Gi-LAN SYN-Proxy / Split-TCP LTE-PEP splice where the carrier gateway
/// originates/proxies TCP `SYN` with `Initial TTL = 255` (`recorded_ttl > 200`), while subsequent
/// subscriber packets arrive with `Initial TTL = 64` or `128` (`1..=128`) from `0..=8` hops behind the gateway.
#[inline]
pub const fn is_carrier_syn_proxy_splice(recorded_ttl: u8, pkt_ttl: u8) -> bool {
    if recorded_ttl <= 200 || pkt_ttl == 0 || pkt_ttl > 128 {
        return false;
    }
    let pep_hops = 255 - (recorded_ttl as i16);
    let sub_init: i16 = if pkt_ttl <= 64 { 64 } else { 128 };
    let sub_hops = sub_init - (pkt_ttl as i16);
    sub_hops >= pep_hops && (sub_hops - pep_hops) <= 8
}

/// Evaluates whether a forensic event represents a genuine delivery failure, filtering out
/// historical `spoofed_rst` / `spoofed_fin` events triggered by a legitimate Carrier Gi-LAN SYN-Proxy splice.
#[inline]
pub fn is_effective_failure_row(kind: &str, syn_ttl: u8, anomaly_ttl: u8) -> bool {
    if !is_failure_kind(kind) {
        return false;
    }
    if matches!(kind, "spoofed_rst" | "spoofed_fin")
        && is_carrier_syn_proxy_splice(syn_ttl, anomaly_ttl)
    {
        return false;
    }
    true
}

/// Evaluates whether a full forensic record represents an actual subscriber session failure
/// (excluding Carrier Gi-LAN SYN-Proxy splices, unused 0-byte speculative TCP preconnects where
/// `sni` and `strategy` are both empty, and post-handshake `RstGuardTable` `NF_DROP` shield saves
/// flagged with `"post_hs"`).
#[inline]
pub fn is_effective_failure_event(ev: &ForensicChRow) -> bool {
    if !is_effective_failure_row(&ev.kind, ev.syn_ttl, ev.anomaly_ttl) {
        return false;
    }
    if ev.kind == "post_ch_blackhole" && ev.sni.is_empty() && ev.strategy.is_empty() {
        return false;
    }
    if matches!(ev.kind.as_str(), "spoofed_rst" | "spoofed_fin")
        && ev.flags.iter().any(|f| f == "post_hs")
    {
        return false;
    }
    true
}

#[inline]
pub fn is_ok_kind(kind: &str) -> bool {
    matches!(kind, "handshake_ok" | "quic_protected" | "burst_shaped_ok")
}

/// Identifies pre-SNI L3/L4 transport failures (`synack_blackhole` or pre-ClientHello `spoofed_rst`
/// where `sni` is still empty) so UI, Playbook, and MCP distinguish last-mile / pre-TLS transport drops
/// from Target-SNI TLS handshake & post-handshake session Win-Rate.
#[inline]
pub fn is_pre_sni_failure_event(ev: &ForensicChRow) -> bool {
    is_effective_failure_event(ev) && ev.sni.trim().is_empty()
}

/// Identifies pre-3WHS scanner probes (`syn_rtt_ms == 0`, empty `sni`, `shaped_bytes == 0`,
/// excluding Carrier Gi-LAN SYN-Proxy splices) so unverified cloud-scanner subnets can be
/// cleanly excluded when `exclude_scanners = true`.
#[inline]
pub fn is_pre_3whs_scanner_probe(ev: &ForensicChRow) -> bool {
    matches!(
        ev.kind.as_str(),
        "synack_blackhole" | "spoofed_rst" | "spoofed_fin"
    ) && ev.syn_rtt_ms == 0
        && ev.sni.is_empty()
        && ev.shaped_bytes == 0
        && !is_carrier_syn_proxy_splice(ev.syn_ttl, ev.anomaly_ttl)
}

/// Raw JSONL line produced by `frontier` in `forensics/seg-*.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawForensicRecord {
    #[serde(default)]
    pub id: u64,
    pub ts_ms: u64,
    pub kind: String,
    #[serde(default)]
    pub is_anomaly: bool,
    pub client_ip: String,
    pub subnet: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub syn_ttl: u8,
    #[serde(default)]
    pub anomaly_ttl: u8,
    #[serde(default)]
    pub delta_ttl: i16,
    #[serde(default)]
    pub syn_rtt_ms: u16,
    #[serde(default)]
    pub synack_win: u16,
    #[serde(default)]
    pub shaped_bytes: u32,
    #[serde(default)]
    pub retransmits: u8,
    #[serde(default)]
    pub ja4_bucket: u8,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub proto_sig: String,
    #[serde(default)]
    pub sample: String,
    #[serde(default)]
    pub knobs_digest: u32,
}

/// Raw JSONL line produced by `frontier` in `decisions/dec-*.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawDecisionRecord {
    pub dec_seq: u64,
    pub ts_ms: u64,
    pub subnet: String,
    pub client_ip: String,
    pub trigger: String,
    pub old_strategy: String,
    pub new_strategy: String,
    #[serde(default)]
    pub local_veto_mask: u16,
    #[serde(default)]
    pub boost_128k: bool,
    #[serde(default)]
    pub pep_mode: bool,
    #[serde(default)]
    pub quic_breaker: bool,
    #[serde(default)]
    pub rtt_ms: u16,
}

/// Enriched ClickHouse native block row for `frontier.forensic_events`.
#[derive(klickhouse::Row, Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicChRow {
    pub ts_ms: u64,
    pub id: u64,
    pub kind: String,
    pub is_anomaly: u8,
    pub client_ip: String,
    pub subnet: String,
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    pub os: String,
    pub sni: String,
    pub strategy: String,
    pub syn_ttl: u8,
    pub anomaly_ttl: u8,
    pub delta_ttl: i16,
    pub syn_rtt_ms: u16,
    pub synack_win: u16,
    pub shaped_bytes: u32,
    pub retransmits: u8,
    pub ja4_bucket: u8,
    pub flags: Vec<String>,
    pub proto_sig: String,
    pub sample: String,
    pub segment_name: String,
    pub knobs_digest: u32,
}

impl ForensicChRow {
    pub fn from_raw(
        raw: RawForensicRecord,
        asn: u32,
        as_org: String,
        country: String,
        segment_name: String,
    ) -> Self {
        Self {
            ts_ms: raw.ts_ms,
            id: raw.id,
            kind: raw.kind,
            is_anomaly: u8::from(raw.is_anomaly),
            client_ip: raw.client_ip,
            subnet: raw.subnet,
            asn,
            as_org,
            country,
            os: raw.os,
            sni: raw.sni,
            strategy: raw.strategy.unwrap_or_default(),
            syn_ttl: raw.syn_ttl,
            anomaly_ttl: raw.anomaly_ttl,
            delta_ttl: raw.delta_ttl,
            syn_rtt_ms: raw.syn_rtt_ms,
            synack_win: raw.synack_win,
            shaped_bytes: raw.shaped_bytes,
            retransmits: raw.retransmits,
            ja4_bucket: raw.ja4_bucket,
            flags: raw.flags,
            proto_sig: raw.proto_sig,
            sample: raw.sample,
            segment_name,
            knobs_digest: raw.knobs_digest,
        }
    }
}

/// Enriched ClickHouse native block row for `frontier.strategy_decisions`.
#[derive(klickhouse::Row, Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionChRow {
    pub ts_ms: u64,
    pub dec_seq: u64,
    pub subnet: String,
    pub client_ip: String,
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    pub trigger: String,
    pub old_strategy: String,
    pub new_strategy: String,
    pub local_veto_mask: u16,
    pub boost_128k: u8,
    pub pep_mode: u8,
    pub quic_breaker: u8,
    pub rtt_ms: u16,
    pub segment_name: String,
}

impl DecisionChRow {
    pub fn from_raw(
        raw: RawDecisionRecord,
        asn: u32,
        as_org: String,
        country: String,
        segment_name: String,
    ) -> Self {
        Self {
            ts_ms: raw.ts_ms,
            dec_seq: raw.dec_seq,
            subnet: raw.subnet,
            client_ip: raw.client_ip,
            asn,
            as_org,
            country,
            trigger: raw.trigger,
            old_strategy: raw.old_strategy,
            new_strategy: raw.new_strategy,
            local_veto_mask: raw.local_veto_mask,
            boost_128k: u8::from(raw.boost_128k),
            pep_mode: u8::from(raw.pep_mode),
            quic_breaker: u8::from(raw.quic_breaker),
            rtt_ms: raw.rtt_ms,
            segment_name,
        }
    }
}

#[derive(klickhouse::Row, Debug, Clone, Default, Serialize, Deserialize)]
pub struct HwmChRow {
    pub stream: String,
    pub last_segment: String,
    pub last_seq: u64,
    pub rows_ingested: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HwmState {
    pub forensics_segment: String,
    pub forensics_seq: u64,
    pub forensics_rows: u64,
    pub decisions_segment: String,
    pub decisions_seq: u64,
    pub decisions_rows: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupByDim {
    #[default]
    Asn,
    Strategy,
    Subnet,
    Sni,
    Os,
    Timeline,
    TtlClusters,
    ScannerSigs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueryRequest {
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    pub strategies: Vec<String>,
    pub kinds: Vec<String>,
    pub anomalies_only: bool,
    pub exclude_scanners: bool,
    pub scanners_only: bool,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub subnet_or_ip: Option<String>,
    pub sni: Option<String>,
    pub os: Option<String>,
    pub proto_sig: Option<String>,
    pub min_shaped_bytes: Option<u32>,
    pub group_by: GroupByDim,
    pub limit: usize,
}

impl Default for QueryRequest {
    fn default() -> Self {
        let now = now_unix_ms();
        Self {
            from_ms: Some(now.saturating_sub(24 * 3_600_000)),
            to_ms: Some(now.saturating_add(60_000)),
            strategies: Vec::new(),
            kinds: Vec::new(),
            anomalies_only: false,
            exclude_scanners: false,
            scanners_only: false,
            asn: None,
            country: None,
            subnet_or_ip: None,
            sni: None,
            os: None,
            proto_sig: None,
            min_shaped_bytes: None,
            group_by: GroupByDim::Asn,
            limit: 120,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuerySummary {
    pub total_events: u64,
    pub ok_events: u64,
    pub fail_events: u64,
    #[serde(default)]
    pub pre_sni_fail_events: u64,
    #[serde(default)]
    pub tls_sni_fail_events: u64,
    pub anomaly_events: u64,
    pub scanner_events: u64,
    pub win_rate_pct: f64,
    #[serde(default)]
    pub tls_sni_win_rate_pct: f64,
    pub unique_ips: u64,
    pub unique_subnets: u64,
    pub unique_asns: u64,
    pub query_elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GroupedRow {
    pub key: String,
    pub label: String,
    pub asn: u32,
    pub country: String,
    pub total: u64,
    pub ok: u64,
    pub fail: u64,
    #[serde(default)]
    pub pre_sni_fail: u64,
    #[serde(default)]
    pub tls_sni_fail: u64,
    pub anomalies: u64,
    pub scanners: u64,
    pub win_rate_pct: f64,
    #[serde(default)]
    pub tls_sni_win_rate_pct: f64,
    pub avg_rtt_ms: u16,
    pub avg_retransmits: f64,
    pub best_strategy: String,
    #[serde(default)]
    pub subnets_count: u64,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub bgp_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StrategyPerfRow {
    pub strategy: String,
    pub ok: u64,
    pub fail: u64,
    pub win_rate_pct: f64,
    pub avg_retransmits: f64,
    pub avg_rtt_ms: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FreezeBucketRow {
    pub range_label: String,
    pub count: u64,
    pub min_bytes: u32,
    pub max_bytes: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TtlClusterRow {
    pub delta: i16,
    pub classification: String,
    pub count: u64,
    pub sample_ip: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveredPattern {
    pub code: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
    pub events_count: u64,
    pub affected_targets: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AsnFacet {
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    pub events: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FacetsResponse {
    pub min_ts_ms: u64,
    pub max_ts_ms: u64,
    pub total_events: u64,
    pub total_decisions: u64,
    pub asns: Vec<AsnFacet>,
    pub countries: Vec<String>,
    pub snis: Vec<String>,
    pub kinds: Vec<String>,
    pub os_list: Vec<String>,
    pub proto_sigs: Vec<String>,
    pub strategies: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineBucket {
    pub ts_ms: u64,
    pub ok: u64,
    pub fail: u64,
    pub anomalies: u64,
    pub scanners: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KindCountRow {
    pub kind: String,
    pub count: u64,
}

pub fn choose_timeline_step_ms(from_ms: Option<u64>, to_ms: Option<u64>) -> u64 {
    let span = match (from_ms, to_ms) {
        (Some(f), Some(t)) if t > f => t - f,
        (Some(f), None) => now_unix_ms().saturating_sub(f),
        _ => 24 * 3_600_000,
    };
    if span <= 6 * 3_600_000 {
        300_000 // 5m
    } else if span <= 48 * 3_600_000 {
        1_800_000 // 30m
    } else if span <= 14 * 24 * 3_600_000 {
        7_200_000 // 2h
    } else {
        21_600_000 // 6h
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnsembleSlot {
    pub profile: String,
    pub weight_pct: u8,
}

/// Proportionally rescales `1..=MAX_ENSEMBLE_SLOTS` ensemble weights so their exact sum equals `budget_pct`
/// while preserving every member at `>= 5%` share.
pub fn rescale_ensemble_to_budget(slots: &mut [EnsembleSlot], budget_pct: u8) {
    if slots.is_empty() {
        return;
    }
    if slots.len() == 1 {
        slots[0].weight_pct = budget_pct;
        return;
    }
    let min_each: u16 = if (slots.len() as u16) * 5 <= budget_pct as u16 {
        5
    } else {
        1
    };
    let raw_sum: u32 = slots.iter().map(|s| s.weight_pct.max(1) as u32).sum();
    let mut assigned: i32 = 0;
    for s in slots.iter_mut() {
        let scaled = (((s.weight_pct.max(1) as u32) * (budget_pct as u32) + (raw_sum / 2))
            / raw_sum)
            .max(min_each as u32) as u8;
        s.weight_pct = scaled;
        assigned += scaled as i32;
    }
    let mut diff = (budget_pct as i32) - assigned;
    if diff > 0 {
        slots[0].weight_pct = slots[0].weight_pct.saturating_add(diff as u8);
    } else if diff < 0 {
        for s in slots.iter_mut() {
            if diff == 0 {
                break;
            }
            let removable = s.weight_pct.saturating_sub(min_each as u8) as i32;
            if removable > 0 {
                let take = removable.min(-diff);
                s.weight_pct -= take as u8;
                diff += take;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MicroKnobsConfig {
    pub synack_win_min: u8,
    pub synack_win_max: u8,
    pub pace_scale_pct: u8,
    pub shaping_budget_kib: u8,
    pub decoy_ttl_margin: u8,
    pub sni_cut_offset: i8,
    pub frame_profile: u8,
    pub jitter_pct: u8,
}

impl Default for MicroKnobsConfig {
    fn default() -> Self {
        Self {
            synack_win_min: 16,
            synack_win_max: 24,
            pace_scale_pct: 100,
            shaping_budget_kib: 64,
            decoy_ttl_margin: 1,
            sni_cut_offset: 2,
            frame_profile: 1,
            jitter_pct: 20,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CarrierRegimeReport {
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    #[serde(default)]
    pub bgp_prefix: String,
    pub carrier_key: String,
    pub current_regime: String,
    pub confidence_pct: u8,
    pub last_change_point_ms: u64,
    pub transitions_count: u32,
    pub sample_count: u64,
    pub recommended_ensemble: Vec<EnsembleSlot>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossAsnCorrelationWave {
    pub wave_id: String,
    pub signature_kind: String,
    pub signature_key: String,
    pub severity: String,
    pub window_start_ms: u64,
    pub window_end_ms: u64,
    pub affected_asns: Vec<u32>,
    pub affected_bgp_prefixes: Vec<String>,
    pub affected_carriers: Vec<String>,
    pub total_events: u64,
    pub recommended_profile: String,
    pub force_128k_boost: bool,
    pub min_synack_win: u8,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrossAsnCorrelationReport {
    pub generated_unix_ms: u64,
    pub lookback_hours: u64,
    pub evaluated_events: u64,
    pub waves: Vec<CrossAsnCorrelationWave>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdversarialProfileAudit {
    pub profile: String,
    pub samples: u64,
    pub share_pct: f64,
    pub evasion_score_pct: u8,
    pub leakage_risk_pct: u8,
    pub psd_entropy_pct: u8,
    pub window_friction_risk_pct: u8,
    pub temporal_autocorr_risk_pct: u8,
    pub decoy_exposure_risk_pct: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdversarialSimulationReport {
    pub generated_unix_ms: u64,
    pub evaluated_events: u64,
    pub overall_evasion_score_pct: u8,
    pub overall_leakage_risk_pct: u8,
    pub psd_entropy_score_pct: u8,
    pub window_friction_risk_pct: u8,
    pub temporal_autocorr_risk_pct: u8,
    pub decoy_exposure_risk_pct: u8,
    pub profiles: Vec<AdversarialProfileAudit>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueryResponse {
    pub summary: QuerySummary,
    pub group_by: GroupByDim,
    pub grouped_rows: Vec<GroupedRow>,
    pub strategy_matrix: Vec<StrategyPerfRow>,
    pub freeze_buckets: Vec<FreezeBucketRow>,
    pub ttl_clusters: Vec<TtlClusterRow>,
    pub discovered_patterns: Vec<DiscoveredPattern>,
    pub decisions: Vec<DecisionChRow>,
    pub events: Vec<ForensicChRow>,
    #[serde(default)]
    pub timeline_step_ms: u64,
    #[serde(default)]
    pub timeline: Vec<TimelineBucket>,
    #[serde(default)]
    pub kind_breakdown: Vec<KindCountRow>,
    #[serde(default)]
    pub viterbi_regimes: Vec<CarrierRegimeReport>,
    #[serde(default)]
    pub cross_asn_correlations: Vec<CrossAsnCorrelationWave>,
}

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
    #[serde(default)]
    pub rule_scope: String,
    #[serde(default)]
    pub allowed_strategies_mask: u16,
    #[serde(default)]
    pub preferred_strategy: Option<String>,
    #[serde(default)]
    pub ensemble: Vec<EnsembleSlot>,
    #[serde(default)]
    pub canary_pct: u8,
    #[serde(default)]
    pub viterbi_regime: Option<String>,
    #[serde(default)]
    pub quic_profile: Option<String>,
    #[serde(default)]
    pub knobs_hint: Option<MicroKnobsConfig>,
    #[serde(default)]
    pub force_128k_boost: bool,
    #[serde(default)]
    pub operator_pinned: bool,
    #[serde(default)]
    pub expires_unix_ms: u64,
    #[serde(default)]
    pub sample_count: u64,
    #[serde(default)]
    pub win_rate_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StrategyPlaybook {
    pub version: u64,
    pub generated_unix_ms: u64,
    pub based_on_dec_hwm: u64,
    pub source: String,
    pub global_allowed_mask: u16,
    pub global_preferred_strategy: Option<String>,
    pub rules: Vec<PlaybookRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PlaybookConfig {
    pub auto_sync_enabled: bool,
    pub sync_interval_secs: u64,
    pub min_samples: u64,
    pub lookback_hours: u64,
    pub last_sync_ms: u64,
    pub last_sync_rules: usize,
    pub last_sync_error: Option<String>,
}

impl Default for PlaybookConfig {
    fn default() -> Self {
        Self {
            auto_sync_enabled: false,
            sync_interval_secs: 900,
            min_samples: 50,
            lookback_hours: 72,
            last_sync_ms: 0,
            last_sync_rules: 0,
            last_sync_error: None,
        }
    }
}

pub fn classify_ttl_delta(delta: i16) -> &'static str {
    if (189..=193).contains(&delta) {
        "Stateless Linux Raw-SYN (255 -> 64, H13)"
    } else if (194..=201).contains(&delta) {
        "Операторский Gi-LAN SYN-Proxy / LTE-PEP (255 -> 64)"
    } else if (125..=129).contains(&delta) {
        "Stateless Windows Raw-SYN (255 -> 128, H13)"
    } else if (130..=137).contains(&delta) {
        "Операторский Gi-LAN SYN-Proxy / PEP (255 -> 128)"
    } else if (-67..=-61).contains(&delta) {
        "Stateless Windows Raw-SYN (64 -> 128, H13) / Ближний инжектор (128)"
    } else if delta < -3 {
        "Ближний транзитный инжектор RST/FIN (TTL выше клиента)"
    } else if delta > 3 {
        "Удалённый спуфинг / смена маршрута (TTL ниже клиента)"
    } else {
        "Незначительный ECMP джиттер маршрута"
    }
}

pub fn freeze_bucket_index(bytes: u32) -> usize {
    if bytes < 8 * 1024 {
        0
    } else if bytes < 12 * 1024 {
        1
    } else if bytes < 16 * 1024 {
        2
    } else if bytes < 24 * 1024 {
        3
    } else if bytes < 64 * 1024 {
        4
    } else {
        5
    }
}

pub const FREEZE_BUCKET_LABELS: [&str; 6] = [
    "0–8 КиБ",
    "8–12 КиБ",
    "12–16 КиБ",
    "16–24 КиБ",
    "24–64 КиБ",
    "64+ КиБ",
];

pub fn format_events_jsonl(events: &[ForensicChRow]) -> Vec<u8> {
    let mut out = Vec::with_capacity(events.len() * 280);
    for ev in events {
        if let Ok(line) = serde_json::to_string(ev) {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

pub fn format_events_csv(events: &[ForensicChRow]) -> Vec<u8> {
    let mut out = String::with_capacity(events.len() * 180 + 160);
    out.push_str(
        "ts_ms,kind,is_anomaly,client_ip,subnet,asn,as_org,country,os,sni,strategy,syn_ttl,anomaly_ttl,delta_ttl,syn_rtt_ms,shaped_bytes,retransmits,proto_sig,flags\n",
    );
    for ev in events {
        let esc = |s: &str| {
            if s.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };
        let flags_str = ev.flags.join("|");
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            ev.ts_ms,
            esc(&ev.kind),
            ev.is_anomaly,
            esc(&ev.client_ip),
            esc(&ev.subnet),
            ev.asn,
            esc(&ev.as_org),
            esc(&ev.country),
            esc(&ev.os),
            esc(&ev.sni),
            esc(&ev.strategy),
            ev.syn_ttl,
            ev.anomaly_ttl,
            ev.delta_ttl,
            ev.syn_rtt_ms,
            ev.shaped_bytes,
            ev.retransmits,
            esc(&ev.proto_sig),
            esc(&flags_str),
        ));
    }
    out.into_bytes()
}
