use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{DesyncConfig, StrategyMode};
use crate::packet::PayloadSliceSpec;

pub const MAX_RAW_SLICES: usize = 16;
pub const NUM_STRATEGIES: usize = 12;
pub const ALL_STRATEGIES_MASK: u16 = (1u16 << NUM_STRATEGIES) - 1; // 0x0FFF
pub const ANTI_FREEZE_MASK: u16 = 0x0FF8; // S4..S12 (excludes S1..S3 simple hole strategies)
/// MSS-safe ceiling for `SOCK_RAW` segments so `IP_HDRINCL` / `IPV6_HDRINCL` never hits `EMSGSIZE`
/// on 1500-byte Ethernet, 1492-byte PPPoE, or 1420-byte tunnel MTUs.
pub const MAX_RAW_SEGMENT_PAYLOAD: usize = 1360;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ConcreteStrategy {
    SingleHole = 0,
    DisorderReverse = 1,
    DualHole = 2,
    MultiSlice = 3,
    RecordGuillotine = 4,
    PacedCheckerboard = 5,
    PawsTeardown = 6,
    WindowCascade = 7,
    DecoyFreeMicroslice = 8,
    CcsAckGate = 9,
    JitterFrameMorph = 10,
    InorderRecordStep = 11,
}

impl ConcreteStrategy {
    pub const ALL: [Self; NUM_STRATEGIES] = [
        Self::SingleHole,
        Self::DisorderReverse,
        Self::DualHole,
        Self::MultiSlice,
        Self::RecordGuillotine,
        Self::PacedCheckerboard,
        Self::PawsTeardown,
        Self::WindowCascade,
        Self::DecoyFreeMicroslice,
        Self::CcsAckGate,
        Self::JitterFrameMorph,
        Self::InorderRecordStep,
    ];

    /// Anti-freeze & anti-PEP strategies free of single/dual SACK-hole stalls.
    pub const ANTI_FREEZE: [Self; 9] = [
        Self::MultiSlice,
        Self::RecordGuillotine,
        Self::PacedCheckerboard,
        Self::PawsTeardown,
        Self::WindowCascade,
        Self::DecoyFreeMicroslice,
        Self::CcsAckGate,
        Self::JitterFrameMorph,
        Self::InorderRecordStep,
    ];

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleHole => "single_hole",
            Self::DisorderReverse => "disorder_reverse",
            Self::DualHole => "dual_hole",
            Self::MultiSlice => "multi_slice",
            Self::RecordGuillotine => "record_guillotine",
            Self::PacedCheckerboard => "paced_checkerboard",
            Self::PawsTeardown => "paws_teardown",
            Self::WindowCascade => "window_cascade",
            Self::DecoyFreeMicroslice => "decoy_free_microslice",
            Self::CcsAckGate => "ccs_ack_gate",
            Self::JitterFrameMorph => "jitter_frame_morph",
            Self::InorderRecordStep => "inorder_record_step",
        }
    }

    #[inline]
    pub const fn from_index(idx: usize) -> Self {
        match idx % NUM_STRATEGIES {
            0 => Self::SingleHole,
            1 => Self::DisorderReverse,
            2 => Self::DualHole,
            3 => Self::MultiSlice,
            4 => Self::RecordGuillotine,
            5 => Self::PacedCheckerboard,
            6 => Self::PawsTeardown,
            7 => Self::WindowCascade,
            8 => Self::DecoyFreeMicroslice,
            9 => Self::CcsAckGate,
            10 => Self::JitterFrameMorph,
            _ => Self::InorderRecordStep,
        }
    }

    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "single_hole" | "single-hole" => Some(Self::SingleHole),
            "disorder_reverse" | "disorder-reverse" => Some(Self::DisorderReverse),
            "dual_hole" | "dual-hole" => Some(Self::DualHole),
            "multi_slice" | "multi-slice" => Some(Self::MultiSlice),
            "record_guillotine" | "record-guillotine" => Some(Self::RecordGuillotine),
            "paced_checkerboard" | "paced-checkerboard" => Some(Self::PacedCheckerboard),
            "paws_teardown" | "paws-teardown" => Some(Self::PawsTeardown),
            "window_cascade" | "window-cascade" | "overlap_slicing" => Some(Self::WindowCascade),
            "decoy_free_microslice" | "decoy-free-microslice" => Some(Self::DecoyFreeMicroslice),
            "ccs_ack_gate" | "ccs-ack-gate" => Some(Self::CcsAckGate),
            "jitter_frame_morph" | "jitter-frame-morph" => Some(Self::JitterFrameMorph),
            "inorder_record_step" | "inorder-record-step" => Some(Self::InorderRecordStep),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_anti_freeze(self) -> bool {
        !matches!(
            self,
            Self::SingleHole | Self::DisorderReverse | Self::DualHole
        )
    }

    /// Returns `false` for decoy-free strategies (`DecoyFreeMicroslice`, `InorderRecordStep`)
    /// so zero fake TTL/PAWS segments are ever emitted on short IX/ECMP routes or strict normalizers.
    #[inline]
    pub const fn uses_decoys(self) -> bool {
        !matches!(self, Self::DecoyFreeMicroslice | Self::InorderRecordStep)
    }

    /// Returns `true` when the strategy transmits 100% strictly ascending `seq` slices
    /// (`0` excised SACK holes and `0` out-of-order segments in both directions).
    #[inline]
    pub const fn is_strictly_inorder(self) -> bool {
        matches!(self, Self::InorderRecordStep)
    }
}

/// Lock-free SplitMix64 pseudo-random generator (`0` allocations, `0` syscalls per call).
pub struct FastRng {
    state: AtomicU64,
}

impl Default for FastRng {
    fn default() -> Self {
        Self::new()
    }
}

impl FastRng {
    pub fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE_DEAD_BEEF);
        let addr_entropy = (&nanos as *const u64 as usize) as u64;
        Self {
            state: AtomicU64::new(nanos ^ addr_entropy.rotate_left(21) ^ 0x9E37_79B9_7F4A_7C15),
        }
    }

    #[inline]
    pub fn next_u64(&self) -> u64 {
        let mut z = self
            .state
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn range_u16(&self, min: u16, max: u16) -> u16 {
        if min >= max {
            return min;
        }
        let span = (max - min) as u64 + 1;
        min + (self.next_u64() % span) as u16
    }

    #[inline]
    pub fn range_usize(&self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        let span = (max - min) as u64 + 1;
        min + (self.next_u64() % span) as usize
    }
}

/// Stack-only execution plan for slicing a `ClientHello`, `ServerHello`, or burst packet (`0` heap allocations).
#[derive(Debug, Clone, Copy)]
pub struct SlicingPlan {
    pub strategy: ConcreteStrategy,
    pub seg1_len: usize,
    pub seg1_clear_psh: bool,
    pub inject_before_accept: bool,
    pub pace_slices: bool,
    pub emit_paws_alert: bool,
    /// When `> 0`, slices with `idx >= gate_after_slice` receive an extended RTT-barrier delay (`CcsAckGate`).
    pub gate_after_slice: u8,
    pub raw_slices: [PayloadSliceSpec; MAX_RAW_SLICES],
    pub raw_slice_count: usize,
    pub primary_hole_start: u16,
}

/// Selects an unscaled `SYN+ACK` window size, applying anti-signature randomization when enabled.
#[inline]
pub fn choose_synack_window(cfg: &DesyncConfig, threat_level: u8, rng: &FastRng) -> u16 {
    if !cfg.randomize {
        return cfg.synack_window;
    }
    let span = cfg.synack_window_max.saturating_sub(cfg.synack_window_min);
    let max_win = match threat_level {
        0 => cfg.synack_window_max,
        1 => cfg
            .synack_window_min
            .saturating_add((span / 4).saturating_mul(3)),
        _ => cfg.synack_window_min.saturating_add(span / 2),
    };
    rng.range_u16(cfg.synack_window_min, max_win.max(cfg.synack_window_min))
}

/// Strategy-aware unscaled `SYN+ACK` window selector:
/// - `WindowCascade`: `3..5` bytes (cuts across/after 5B outer TLS record header).
/// - `InorderRecordStep`: `5` bytes (`5..7` randomized) so client's TCP stack cuts cleanly at the 5B TLS record header.
/// - `DecoyFreeMicroslice`: `6..12` bytes narrow header cut without extreme `<= 4B` clamp.
/// - `CcsAckGate`: `32..64` bytes safe floor for CPE routers sensitive to tiny `SYN+ACK` windows.
/// - All other strategies use `choose_synack_window`.
#[inline]
pub fn choose_synack_window_for_strategy(
    cfg: &DesyncConfig,
    threat_level: u8,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> u16 {
    match strategy {
        ConcreteStrategy::WindowCascade => {
            if cfg.randomize {
                rng.range_u16(3, 5)
            } else if cfg.strategy == StrategyMode::WindowCascade {
                5
            } else {
                cfg.synack_window
            }
        }
        ConcreteStrategy::InorderRecordStep => {
            if cfg.randomize {
                rng.range_u16(5, 7)
            } else if cfg.strategy == StrategyMode::InorderRecordStep {
                5
            } else {
                cfg.synack_window
            }
        }
        ConcreteStrategy::DecoyFreeMicroslice => {
            if cfg.randomize {
                rng.range_u16(6, 12)
            } else if cfg.strategy == StrategyMode::DecoyFreeMicroslice {
                9
            } else {
                cfg.synack_window
            }
        }
        ConcreteStrategy::CcsAckGate => {
            if cfg.randomize {
                let floor = cfg.synack_window_max.max(32);
                let ceil = floor.max(64);
                rng.range_u16(floor, ceil)
            } else if cfg.strategy == StrategyMode::CcsAckGate {
                48
            } else {
                cfg.synack_window
            }
        }
        _ => choose_synack_window(cfg, threat_level, rng),
    }
}

/// Computes an optional Stage-2 scaled `ACK` window so the client's second TCP segment splits
/// directly inside the `ClientHello` SNI extension (`~134..150B`) BEFORE crossing the DPI!
#[inline]
pub fn choose_stage2_ack_window(
    acked_bytes: u32,
    wscale: u8,
    cfg: &DesyncConfig,
    rng: &FastRng,
) -> Option<u16> {
    if !cfg.two_stage_split || acked_bytes == 0 || acked_bytes >= 64 {
        return None;
    }
    let shift = wscale.min(14);
    let unit = 1u32 << shift;
    // Only apply Stage-2 SNI window stepping when window scale granularity is <= 256 bytes
    if unit > 256 {
        return None;
    }
    let target_sni_cut: u32 = if cfg.randomize {
        rng.range_u16(134, 150) as u32
    } else {
        140
    };
    let rem = target_sni_cut.saturating_sub(acked_bytes).max(1);
    let scaled_units = ((rem + (unit / 4)) / unit).clamp(1, u16::MAX as u32) as u16;
    Some(scaled_units)
}

/// Computes 3-stage inbound client window cascade steps (`SYN+ACK 3..5B` -> `Stage-2 ~68..84B` -> `Stage-3 ~136..154B`)
/// for `ConcreteStrategy::WindowCascade` (`0` dropped inbound bytes, `0` SACK hole retransmissions).
/// Returns `Some((scaled_window, next_cascade_stage))`.
#[inline]
pub fn choose_cascade_ack_window(
    acked_bytes: u32,
    cascade_stage: u8,
    wscale: u8,
    cfg: &DesyncConfig,
    rng: &FastRng,
) -> Option<(u16, u8)> {
    let shift = wscale.min(14);
    let unit = 1u32 << shift;
    if unit > 256 || acked_bytes == 0 {
        return None;
    }

    if cascade_stage == 0 && acked_bytes < 48 {
        if unit <= 64 {
            let target_mid: u32 = if cfg.randomize {
                rng.range_u16(68, 84) as u32
            } else {
                76
            };
            let rem = target_mid.saturating_sub(acked_bytes).max(1);
            let scaled = rem.div_ceil(unit).clamp(1, u16::MAX as u32) as u16;
            return Some((scaled, 1));
        }
        // For wscale=7..8 (`unit = 128..256B`), 1 scaled unit lands directly across SNI (~132B).
        return Some((1, 2));
    }

    if cascade_stage == 1 && (48..128).contains(&acked_bytes) && unit <= 128 {
        let target_sni: u32 = if cfg.randomize {
            rng.range_u16(136, 154) as u32
        } else {
            142
        };
        let rem = target_sni.saturating_sub(acked_bytes).max(1);
        let scaled = ((rem + (unit / 4)) / unit).clamp(1, u16::MAX as u32) as u16;
        return Some((scaled, 2));
    }

    None
}

/// Selects a non-zero clamped `ACK` window (`>= 1` to avoid iOS/Android Zero-Window Probe).
#[inline]
pub fn choose_clamped_ack_window(cfg: &DesyncConfig, threat_level: u8, rng: &FastRng) -> u16 {
    if !cfg.randomize {
        return cfg.clamped_ack_window.max(1);
    }
    let max_ack = if threat_level >= 2 {
        cfg.clamped_ack_window_min
            .max(1)
            .saturating_add(1)
            .min(cfg.clamped_ack_window_max)
    } else {
        cfg.clamped_ack_window_max
    };
    rng.range_u16(cfg.clamped_ack_window_min.max(1), max_ack.max(1))
}

/// Resolves the concrete strategy from configured `StrategyMode` (or bandit recommendation).
#[inline]
pub fn resolve_strategy(mode: StrategyMode, bandit_choice: ConcreteStrategy) -> ConcreteStrategy {
    match mode {
        StrategyMode::Polymorphic => bandit_choice,
        StrategyMode::SingleHole => ConcreteStrategy::SingleHole,
        StrategyMode::DisorderReverse => ConcreteStrategy::DisorderReverse,
        StrategyMode::DualHole => ConcreteStrategy::DualHole,
        StrategyMode::MultiSlice => ConcreteStrategy::MultiSlice,
        StrategyMode::RecordGuillotine => ConcreteStrategy::RecordGuillotine,
        StrategyMode::PacedCheckerboard => ConcreteStrategy::PacedCheckerboard,
        StrategyMode::PawsTeardown => ConcreteStrategy::PawsTeardown,
        StrategyMode::WindowCascade => ConcreteStrategy::WindowCascade,
        StrategyMode::DecoyFreeMicroslice => ConcreteStrategy::DecoyFreeMicroslice,
        StrategyMode::CcsAckGate => ConcreteStrategy::CcsAckGate,
        StrategyMode::JitterFrameMorph => ConcreteStrategy::JitterFrameMorph,
        StrategyMode::InorderRecordStep => ConcreteStrategy::InorderRecordStep,
    }
}

#[inline]
fn is_valid_tls_record_header(b: &[u8]) -> Option<usize> {
    if b.len() < 5 || !matches!(b[0], 0x14..=0x17) || b[1] != 0x03 || !matches!(b[2], 0x01..=0x04) {
        return None;
    }
    let rec_len = u16::from_be_bytes([b[3], b[4]]) as usize;
    let ok = match b[0] {
        0x14 => (1..=64).contains(&rec_len),
        0x15 => (2..=64).contains(&rec_len),
        _ => (1..=16_640).contains(&rec_len),
    };
    ok.then_some(rec_len)
}

/// Scans `payload` (`0` heap allocations) for coalesced 5-byte TLS record headers
/// (`0x14..0x17 | 0x03 0x01..0x04 | u16_len`) and places guillotine cut offsets directly inside
/// every record's 5-byte header (`pos + 2..4`, splitting `ver_lo / len_hi / len_lo`).
pub fn scan_tls_record_header_cuts(
    payload: &[u8],
    randomize: bool,
    rng: &FastRng,
    out_cuts: &mut [usize; MAX_RAW_SLICES],
) -> usize {
    let len = payload.len();
    if len < 24 {
        return 0;
    }
    let mut count = 0usize;

    let mut walk_from = |mut pos: usize| {
        while pos + 5 <= len && count + 2 < MAX_RAW_SLICES {
            let Some(rec_len) = is_valid_tls_record_header(&payload[pos..]) else {
                break;
            };
            let cut_off = if randomize { rng.range_usize(2, 4) } else { 3 };
            let hdr_cut = pos + cut_off;
            if hdr_cut >= 2
                && hdr_cut + 8 <= len
                && (count == 0 || hdr_cut >= out_cuts[count - 1] + 4)
            {
                out_cuts[count] = hdr_cut;
                count += 1;
            }
            let next_pos = pos.saturating_add(5).saturating_add(rec_len);
            if next_pos <= pos {
                break;
            }
            pos = next_pos;
        }
    };

    if is_valid_tls_record_header(payload).is_some() {
        walk_from(0);
        return count;
    }

    // Mid-record continuation TCP packet: look for an aligned subsequent TLS record header
    // whose declared record end either matches TCP segment end or chains into another valid TLS header.
    let search_limit = len.saturating_sub(16);
    let mut k = 8usize;
    while k < search_limit {
        if matches!(payload[k], 0x14..=0x17)
            && payload[k + 1] == 0x03
            && let Some(rec_len) = is_valid_tls_record_header(&payload[k..])
        {
            let end_k = k.saturating_add(5).saturating_add(rec_len);
            let verified = end_k == len
                || (end_k + 5 <= len && is_valid_tls_record_header(&payload[end_k..]).is_some());
            if verified {
                walk_from(k);
                break;
            }
        }
        k += 1;
    }

    count
}

#[inline]
fn order_slices_checkerboard(
    src: &[PayloadSliceSpec],
    dst: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
) -> usize {
    let n = src.len().min(MAX_RAW_SLICES);
    let mut out_idx = 0usize;
    // Emit odd-indexed slices in reverse first, then even-indexed slices in reverse,
    // creating maximum disjoint out-of-order islands in middlebox OOO buffers.
    for i in (0..n).rev() {
        if i % 2 == 1 {
            dst[out_idx] = src[i];
            out_idx += 1;
        }
    }
    for i in (0..n).rev() {
        if i % 2 == 0 {
            dst[out_idx] = src[i];
            out_idx += 1;
        }
    }
    out_idx
}

#[inline]
fn apply_idempotent_overlap_and_reverse(
    temp: &mut [PayloadSliceSpec],
    min_floor: usize,
    overlap_first_into_floor: bool,
    randomize: bool,
    rng: &FastRng,
    dst: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
) -> usize {
    let n = temp.len().min(MAX_RAW_SLICES);
    for (idx, item) in temp.iter_mut().enumerate().take(n) {
        if idx == 0 && !overlap_first_into_floor {
            continue;
        }
        let ov = if randomize {
            rng.range_usize(16, 28)
        } else {
            20
        };
        let pulled = item.start.saturating_sub(ov).max(min_floor);
        if item.end - pulled <= MAX_RAW_SEGMENT_PAYLOAD && pulled < item.start {
            item.start = pulled;
        }
    }
    for i in 0..n {
        dst[i] = temp[n - 1 - i];
    }
    n
}

#[inline]
fn push_mss_capped_range(
    slices: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
    count: &mut usize,
    start: usize,
    end: usize,
    ip_id_cursor: &mut u16,
    final_keep_psh: bool,
) {
    let mut cur = start;
    while cur < end && *count < MAX_RAW_SLICES {
        let rem = end - cur;
        let take = if *count + 1 == MAX_RAW_SLICES {
            rem
        } else {
            rem.min(MAX_RAW_SEGMENT_PAYLOAD)
        };
        let next = cur + take;
        slices[*count] = PayloadSliceSpec {
            start: cur,
            end: next,
            ip_id_delta: *ip_id_cursor,
            keep_psh: final_keep_psh && next == end,
        };
        *ip_id_cursor = ip_id_cursor.wrapping_add(1);
        *count += 1;
        cur = next;
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn partition_range_into_chunks(
    start: usize,
    end: usize,
    min_chunk: usize,
    max_chunk: usize,
    randomize: bool,
    id_base: u16,
    rng: &FastRng,
    out: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
) -> Option<usize> {
    let eff_max = max_chunk.clamp(16, MAX_RAW_SEGMENT_PAYLOAD);
    let eff_min = min_chunk.clamp(12, eff_max);
    let mut cursor = start;
    let mut n = 0usize;
    while cursor < end && n < MAX_RAW_SLICES {
        let rem = end - cursor;
        let take = if n + 1 == MAX_RAW_SLICES {
            rem.min(MAX_RAW_SEGMENT_PAYLOAD)
        } else if rem <= eff_max {
            rem
        } else if randomize {
            rng.range_usize(eff_min, eff_max)
                .min(rem.saturating_sub(12))
                .max(12)
        } else {
            ((eff_min + eff_max) / 2)
                .min(rem.saturating_sub(12))
                .max(12)
        };
        let next = cursor + take;
        out[n] = PayloadSliceSpec {
            start: cursor,
            end: next,
            ip_id_delta: id_base.wrapping_add(n as u16),
            keep_psh: next == end,
        };
        cursor = next;
        n += 1;
    }
    if cursor < end {
        if n > 0 && end - out[n - 1].start <= MAX_RAW_SEGMENT_PAYLOAD {
            out[n - 1].end = end;
            out[n - 1].keep_psh = true;
        } else {
            return None;
        }
    }
    Some(n)
}

#[allow(clippy::too_many_arguments)]
fn build_record_guillotine_plan(
    payload: &[u8],
    fallback_cut1: usize,
    min_chunk: usize,
    max_chunk: usize,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    id_base: u16,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let payload_len = payload.len();
    let mut hdr_cuts = [0usize; MAX_RAW_SLICES];
    let hdr_cnt = scan_tls_record_header_cuts(payload, cfg.randomize, rng, &mut hdr_cuts);

    let cut1 = if hdr_cnt > 0 && hdr_cuts[0] < payload_len.saturating_sub(16) {
        hdr_cuts[0]
    } else {
        fallback_cut1
    };

    let dummy_spec = PayloadSliceSpec {
        start: 0,
        end: 0,
        ip_id_delta: 0,
        keep_psh: false,
    };
    let mut temp = [dummy_spec; MAX_RAW_SLICES];
    let mut n = 0usize;
    let mut cursor = cut1;
    let eff_max = max_chunk.clamp(32, MAX_RAW_SEGMENT_PAYLOAD);
    let eff_min = min_chunk.clamp(16, eff_max);

    let mut cut_idx = usize::from(hdr_cnt > 0 && hdr_cuts[0] == cut1);
    while cursor < payload_len && n < MAX_RAW_SLICES {
        while cut_idx < hdr_cnt && hdr_cuts[cut_idx] <= cursor + 2 {
            cut_idx += 1;
        }
        let target_end = if cut_idx < hdr_cnt && hdr_cuts[cut_idx] + 8 <= payload_len {
            hdr_cuts[cut_idx]
        } else {
            payload_len
        };

        let span = target_end - cursor;
        let take = if n + 1 == MAX_RAW_SLICES {
            (payload_len - cursor).min(MAX_RAW_SEGMENT_PAYLOAD)
        } else if span <= eff_max {
            span
        } else if cfg.randomize {
            rng.range_usize(eff_min, eff_max)
                .min(span.saturating_sub(8))
                .max(6)
        } else {
            ((eff_min + eff_max) / 2).min(span.saturating_sub(8)).max(6)
        };
        let next = cursor + take;
        temp[n] = PayloadSliceSpec {
            start: cursor,
            end: next,
            ip_id_delta: id_base.wrapping_add(n as u16),
            keep_psh: next == payload_len,
        };
        cursor = next;
        n += 1;
    }

    if cursor < payload_len {
        if n > 0 && payload_len - temp[n - 1].start <= MAX_RAW_SEGMENT_PAYLOAD {
            temp[n - 1].end = payload_len;
            temp[n - 1].keep_psh = true;
        } else {
            return None;
        }
    }

    let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
    let raw_count = if strategy == ConcreteStrategy::InorderRecordStep {
        raw_slices[..n].copy_from_slice(&temp[..n]);
        n
    } else {
        order_slices_checkerboard(&temp[..n], &mut raw_slices)
    };

    Some(SlicingPlan {
        strategy,
        seg1_len: cut1,
        seg1_clear_psh: true,
        inject_before_accept: strategy != ConcreteStrategy::InorderRecordStep,
        pace_slices: true,
        emit_paws_alert: false,
        gate_after_slice: 0,
        raw_slices,
        raw_slice_count: raw_count,
        primary_hole_start: cut1.min(u16::MAX as usize) as u16,
    })
}

/// Partitions `[start..end)` into aperiodic prime-length non-MSS-multiple frames (`JitterFrameMorph`),
/// breaking statistical packet-length & uniform-chunk ML classifiers (`0` heap allocations).
#[inline]
fn partition_range_prime_morph(
    start: usize,
    end: usize,
    randomize: bool,
    id_base: u16,
    rng: &FastRng,
    out: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
) -> Option<usize> {
    const PRIME_STENCIL: [usize; 8] = [83, 251, 139, 397, 193, 521, 317, 109];
    let rot = if randomize {
        rng.range_usize(0, PRIME_STENCIL.len() - 1)
    } else {
        0
    };
    let mut cursor = start;
    let mut n = 0usize;
    while cursor < end && n < MAX_RAW_SLICES {
        let rem = end - cursor;
        let base_prime = PRIME_STENCIL[(rot + n) % PRIME_STENCIL.len()];
        let morphed = if randomize {
            base_prime
                .saturating_add(rng.range_usize(0, 14))
                .saturating_sub(7)
        } else {
            base_prime
        };
        let take = if n + 1 == MAX_RAW_SLICES || rem <= morphed + 18 {
            rem.min(MAX_RAW_SEGMENT_PAYLOAD)
        } else {
            morphed.min(rem.saturating_sub(16)).max(19)
        };
        let next = cursor + take;
        out[n] = PayloadSliceSpec {
            start: cursor,
            end: next,
            ip_id_delta: id_base.wrapping_add(n as u16),
            keep_psh: next == end,
        };
        cursor = next;
        n += 1;
    }
    if cursor < end {
        if n > 0 && end - out[n - 1].start <= MAX_RAW_SEGMENT_PAYLOAD {
            out[n - 1].end = end;
            out[n - 1].keep_psh = true;
        } else {
            return None;
        }
    }
    Some(n)
}

/// Computes a zero-allocation `SlicingPlan` for an inbound `ClientHello` payload (SACK-hole or In-Order desync).
///
/// `tls_offset` is `0` for direct TLS connections or `proxy_hdr.header_len` when an inbound
/// PROXY protocol v1/v2 header precedes the TLS record (preserving the PROXY header intact!).
pub fn plan_client_hello_slicing(
    payload_len: usize,
    tls_offset: usize,
    sni_span_in_tls: Option<(usize, usize)>,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let tls_avail = payload_len.checked_sub(tls_offset)?;
    if tls_avail < 80 {
        return None;
    }

    let (mut h1, h2) = compute_hole_bounds(payload_len, tls_offset, sni_span_in_tls, cfg, rng)?;
    let dummy_spec = PayloadSliceSpec {
        start: 0,
        end: 0,
        ip_id_delta: 0,
        keep_psh: false,
    };
    let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
    let mut raw_count = 0usize;
    let mut inject_before_accept = false;
    let mut pace_slices = false;
    let mut emit_paws_alert = false;
    let mut id_cursor = if cfg.randomize {
        rng.range_u16(1, 5)
    } else {
        1
    };

    match strategy {
        ConcreteStrategy::SingleHole => {
            push_mss_capped_range(
                &mut raw_slices,
                &mut raw_count,
                h2,
                payload_len,
                &mut id_cursor,
                true,
            );
        }
        ConcreteStrategy::DisorderReverse => {
            inject_before_accept = true;
            push_mss_capped_range(
                &mut raw_slices,
                &mut raw_count,
                h2,
                payload_len,
                &mut id_cursor,
                true,
            );
        }
        ConcreteStrategy::DualHole => {
            let tail_len = payload_len - h2;
            if tail_len >= 160 {
                let mid_gap_lead = rng.range_usize(40, (tail_len / 3).max(40));
                let h3 = h2 + mid_gap_lead;
                let hole2_len = rng.range_usize(24, 56).min(tail_len - mid_gap_lead - 32);
                let h4 = h3 + hole2_len;

                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    h2,
                    h3,
                    &mut id_cursor,
                    false,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    h4,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            } else {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    h2,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            }
        }
        ConcreteStrategy::MultiSlice | ConcreteStrategy::PawsTeardown => {
            inject_before_accept = true;
            emit_paws_alert = strategy == ConcreteStrategy::PawsTeardown;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                h2,
                payload_len,
                cfg.multi_slice_min,
                cfg.multi_slice_max,
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            for i in 0..n {
                raw_slices[i] = temp[n - 1 - i];
            }
            raw_count = n;
        }
        ConcreteStrategy::RecordGuillotine | ConcreteStrategy::PacedCheckerboard => {
            inject_before_accept = true;
            pace_slices = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                h2,
                payload_len,
                cfg.multi_slice_min,
                cfg.multi_slice_max.saturating_add(32),
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            raw_count = order_slices_checkerboard(&temp[..n], &mut raw_slices);
        }
        ConcreteStrategy::WindowCascade => {
            inject_before_accept = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                h2,
                payload_len,
                cfg.multi_slice_min.max(48),
                cfg.multi_slice_max.saturating_add(48),
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            // Never overlap below `h2` on inbound SACK hole so the excised SNI bytes stay withheld!
            raw_count = apply_idempotent_overlap_and_reverse(
                &mut temp[..n],
                h2,
                false,
                cfg.randomize,
                rng,
                &mut raw_slices,
            );
        }
        ConcreteStrategy::DecoyFreeMicroslice => {
            pace_slices = true;
            inject_before_accept = false;
            let n = partition_range_into_chunks(
                h2,
                payload_len,
                28,
                64,
                cfg.randomize,
                id_cursor,
                rng,
                &mut raw_slices,
            )?;
            raw_count = n;
        }
        ConcreteStrategy::CcsAckGate => {
            inject_before_accept = true;
            pace_slices = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                h2,
                payload_len,
                cfg.multi_slice_min.max(36),
                cfg.multi_slice_max.max(72),
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            for i in 0..n {
                raw_slices[i] = temp[n - 1 - i];
            }
            raw_count = n;
        }
        ConcreteStrategy::JitterFrameMorph => {
            inject_before_accept = true;
            pace_slices = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_prime_morph(
                h2,
                payload_len,
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            raw_count = order_slices_checkerboard(&temp[..n], &mut raw_slices);
        }
        ConcreteStrategy::InorderRecordStep => {
            // 100% strict ascending In-Order (`0` excised bytes, `0` out-of-order slices):
            // Seg1 cuts the 5-byte outer TLS header (`tls_offset + 5`), followed by ascending in-order steps
            // cutting directly across SNI `[h1..h2)` and tail `[h2..payload_len)`!
            inject_before_accept = false;
            pace_slices = true;
            let hdr_cut = tls_offset + 5;
            if hdr_cut < h1 {
                let sni_mid = h1 + (h2 - h1) / 2;
                h1 = hdr_cut;
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    hdr_cut,
                    sni_mid,
                    &mut id_cursor,
                    false,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    sni_mid,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            } else {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    h1,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            }
        }
    }

    Some(SlicingPlan {
        strategy,
        seg1_len: h1,
        seg1_clear_psh: true,
        inject_before_accept,
        pace_slices,
        emit_paws_alert,
        gate_after_slice: 0,
        raw_slices,
        raw_slice_count: raw_count,
        primary_hole_start: h1.min(u16::MAX as usize) as u16,
    })
}

/// Payload-aware zero-allocation, gapless (`0` bytes dropped -> `0` RTO delay!) `SlicingPlan`
/// for outbound `ServerHello + ChangeCipherSpec + ApplicationData` packets (`Server -> DPI -> Client`).
pub fn plan_server_hello_slicing_payload(
    payload: &[u8],
    first_tls_record_len: Option<usize>,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let payload_len = payload.len();
    if payload_len < 48 {
        return None;
    }

    let max_cut1 = first_tls_record_len
        .unwrap_or(payload_len)
        .min(payload_len - 16)
        .clamp(16, 64);
    let cut1 = if cfg.randomize {
        rng.range_usize(16, max_cut1.max(16)).min(payload_len - 16)
    } else {
        29.min(payload_len - 16)
    };

    let id_cursor = if cfg.randomize {
        rng.range_u16(1, 7)
    } else {
        1
    };

    if matches!(
        strategy,
        ConcreteStrategy::RecordGuillotine | ConcreteStrategy::InorderRecordStep
    ) {
        return build_record_guillotine_plan(
            payload,
            cut1,
            cfg.multi_slice_min,
            cfg.multi_slice_max,
            cfg,
            strategy,
            id_cursor,
            rng,
        );
    }

    plan_server_hello_slicing_inner(
        payload_len,
        first_tls_record_len,
        cut1,
        id_cursor,
        cfg,
        strategy,
        rng,
    )
}

/// Computes a zero-allocation, gapless (`0` bytes dropped -> `0` RTO delay!) `SlicingPlan`
/// for outbound `ServerHello + ChangeCipherSpec + ApplicationData` packets (`Server -> DPI -> Client`).
pub fn plan_server_hello_slicing(
    payload_len: usize,
    first_tls_record_len: Option<usize>,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    if payload_len < 48 {
        return None;
    }
    let max_cut1 = first_tls_record_len
        .unwrap_or(payload_len)
        .min(payload_len - 16)
        .clamp(16, 64);
    let cut1 = if cfg.randomize {
        rng.range_usize(16, max_cut1.max(16)).min(payload_len - 16)
    } else {
        29.min(payload_len - 16)
    };
    let id_cursor = if cfg.randomize {
        rng.range_u16(1, 7)
    } else {
        1
    };
    plan_server_hello_slicing_inner(
        payload_len,
        first_tls_record_len,
        cut1,
        id_cursor,
        cfg,
        strategy,
        rng,
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_server_hello_slicing_inner(
    payload_len: usize,
    first_tls_record_len: Option<usize>,
    mut cut1: usize,
    mut id_cursor: u16,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let dummy_spec = PayloadSliceSpec {
        start: 0,
        end: 0,
        ip_id_delta: 0,
        keep_psh: false,
    };
    let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
    let mut raw_count = 0usize;
    let mut inject_before_accept = false;
    let mut pace_slices = false;
    let mut emit_paws_alert = false;
    let mut gate_after_slice = 0u8;

    match strategy {
        ConcreteStrategy::SingleHole => {
            if let Some(rec1_end) = first_tls_record_len
                && rec1_end > cut1 + 8
                && rec1_end + 8 < payload_len
            {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut1,
                    rec1_end,
                    &mut id_cursor,
                    false,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    rec1_end,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            } else {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut1,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            }
        }
        ConcreteStrategy::DisorderReverse => {
            inject_before_accept = true;
            push_mss_capped_range(
                &mut raw_slices,
                &mut raw_count,
                cut1,
                payload_len,
                &mut id_cursor,
                true,
            );
        }
        ConcreteStrategy::DualHole => {
            inject_before_accept = true;
            let split2 = first_tls_record_len
                .filter(|&r| r > cut1 + 12 && r + 12 < payload_len)
                .unwrap_or(cut1 + (payload_len - cut1) / 2);
            if split2 > cut1 && split2 < payload_len {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    split2,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut1,
                    split2,
                    &mut id_cursor,
                    false,
                );
            } else {
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut1,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            }
        }
        ConcreteStrategy::MultiSlice | ConcreteStrategy::PawsTeardown => {
            inject_before_accept = true;
            emit_paws_alert = strategy == ConcreteStrategy::PawsTeardown;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                cut1,
                payload_len,
                cfg.multi_slice_min,
                cfg.multi_slice_max,
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            for i in 0..n {
                raw_slices[i] = temp[n - 1 - i];
            }
            raw_count = n;
        }
        ConcreteStrategy::RecordGuillotine => {
            // Length-only fallback when raw payload bytes weren't provided: cut inside 5B TLS header `[0..3)`
            // plus second record boundary `first_tls_record_len + 3` if known, in checkerboard order.
            inject_before_accept = true;
            pace_slices = true;
            cut1 = if cfg.randomize {
                rng.range_usize(2, 4)
            } else {
                3
            };
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            if let Some(r1) = first_tls_record_len
                && r1 > cut1 + 8
                && r1 + 12 <= payload_len
            {
                let cut_r2 = r1 + 3;
                let n1 = partition_range_into_chunks(
                    cut1,
                    cut_r2,
                    cfg.multi_slice_min,
                    cfg.multi_slice_max,
                    cfg.randomize,
                    id_cursor,
                    rng,
                    &mut temp,
                )?;
                let mut temp2 = [dummy_spec; MAX_RAW_SLICES];
                let n2 = partition_range_into_chunks(
                    cut_r2,
                    payload_len,
                    cfg.multi_slice_min,
                    cfg.multi_slice_max,
                    cfg.randomize,
                    id_cursor.wrapping_add(n1 as u16),
                    rng,
                    &mut temp2,
                )?;
                if n1 + n2 > MAX_RAW_SLICES {
                    return None;
                }
                for (i, item) in temp.iter().enumerate().take(n1) {
                    if i + 1 == n1 {
                        let mut fixed = *item;
                        fixed.keep_psh = false;
                        raw_slices[i] = fixed;
                    } else {
                        raw_slices[i] = *item;
                    }
                }
                let mut merged = [dummy_spec; MAX_RAW_SLICES];
                merged[..n1].copy_from_slice(&raw_slices[..n1]);
                merged[n1..n1 + n2].copy_from_slice(&temp2[..n2]);
                raw_count = order_slices_checkerboard(&merged[..n1 + n2], &mut raw_slices);
            } else {
                let n = partition_range_into_chunks(
                    cut1,
                    payload_len,
                    cfg.multi_slice_min,
                    cfg.multi_slice_max,
                    cfg.randomize,
                    id_cursor,
                    rng,
                    &mut temp,
                )?;
                raw_count = order_slices_checkerboard(&temp[..n], &mut raw_slices);
            }
        }
        ConcreteStrategy::PacedCheckerboard => {
            inject_before_accept = true;
            pace_slices = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                cut1,
                payload_len,
                cfg.multi_slice_min,
                cfg.multi_slice_max,
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            raw_count = order_slices_checkerboard(&temp[..n], &mut raw_slices);
        }
        ConcreteStrategy::WindowCascade => {
            inject_before_accept = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_into_chunks(
                cut1,
                payload_len,
                cfg.multi_slice_min.max(36),
                cfg.multi_slice_max.saturating_add(24),
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            let floor = cut1.saturating_sub(20).max(4);
            raw_count = apply_idempotent_overlap_and_reverse(
                &mut temp[..n],
                floor,
                true,
                cfg.randomize,
                rng,
                &mut raw_slices,
            );
        }
        ConcreteStrategy::DecoyFreeMicroslice => {
            // Zero fake TTL/PAWS decoys; ascending small micro-slices paced across MicroPacer
            inject_before_accept = false;
            pace_slices = true;
            cut1 = cut1.min(32).max(12.min(payload_len / 2));
            let n = partition_range_into_chunks(
                cut1,
                payload_len,
                24,
                64,
                cfg.randomize,
                id_cursor,
                rng,
                &mut raw_slices,
            )?;
            raw_count = n;
        }
        ConcreteStrategy::CcsAckGate => {
            // Deliver complete ServerHello record `[0..cut1)` + `[cut1..rec1_end)` immediately with PSH,
            // then gate trailing `CCS + EncryptedExtensions/Cert` `[rec1_end..payload_len)` behind 1-RTT barrier!
            inject_before_accept = false;
            pace_slices = true;
            let rec1_end = first_tls_record_len
                .filter(|&r| r > cut1 + 8 && r + 8 < payload_len)
                .unwrap_or((cut1 + (payload_len - cut1) / 3).min(payload_len - 8));
            raw_slices[0] = PayloadSliceSpec {
                start: cut1,
                end: rec1_end,
                ip_id_delta: id_cursor,
                keep_psh: true,
            };
            let mut tail_temp = [dummy_spec; MAX_RAW_SLICES];
            let tail_n = partition_range_into_chunks(
                rec1_end,
                payload_len,
                cfg.multi_slice_min.max(40),
                cfg.multi_slice_max.saturating_add(48),
                cfg.randomize,
                id_cursor.wrapping_add(1),
                rng,
                &mut tail_temp,
            )?;
            let take_tail = tail_n.min(MAX_RAW_SLICES - 1);
            raw_slices[1..1 + take_tail].copy_from_slice(&tail_temp[..take_tail]);
            raw_slices[take_tail].end = payload_len;
            raw_slices[take_tail].keep_psh = true;
            raw_count = 1 + take_tail;
            gate_after_slice = 1;
        }
        ConcreteStrategy::JitterFrameMorph => {
            inject_before_accept = true;
            pace_slices = true;
            let mut temp = [dummy_spec; MAX_RAW_SLICES];
            let n = partition_range_prime_morph(
                cut1,
                payload_len,
                cfg.randomize,
                id_cursor,
                rng,
                &mut temp,
            )?;
            raw_count = order_slices_checkerboard(&temp[..n], &mut raw_slices);
        }
        ConcreteStrategy::InorderRecordStep => {
            // 100% strictly ascending In-Order slices cutting at outer 5B TLS record header & record boundaries
            inject_before_accept = false;
            pace_slices = true;
            cut1 = 5.min(payload_len / 2);
            if let Some(rec1_end) = first_tls_record_len
                && rec1_end > cut1 + 6
                && rec1_end + 8 <= payload_len
            {
                let cut_r2 = (rec1_end + 5).min(payload_len - 4);
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut1,
                    rec1_end,
                    &mut id_cursor,
                    false,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    rec1_end,
                    cut_r2,
                    &mut id_cursor,
                    false,
                );
                push_mss_capped_range(
                    &mut raw_slices,
                    &mut raw_count,
                    cut_r2,
                    payload_len,
                    &mut id_cursor,
                    true,
                );
            } else {
                let n = partition_range_into_chunks(
                    cut1,
                    payload_len,
                    cfg.multi_slice_min.max(36),
                    cfg.multi_slice_max.saturating_add(32),
                    cfg.randomize,
                    id_cursor,
                    rng,
                    &mut raw_slices,
                )?;
                raw_count = n;
            }
        }
    }

    Some(SlicingPlan {
        strategy,
        seg1_len: cut1,
        seg1_clear_psh: true,
        inject_before_accept,
        pace_slices,
        emit_paws_alert,
        gate_after_slice,
        raw_slices,
        raw_slice_count: raw_count,
        primary_hole_start: cut1 as u16,
    })
}

/// Payload-aware zero-allocation, gapless (`0` bytes dropped -> `0` RTO delay!) `SlicingPlan`
/// for post-handshake `Server -> Client` WebSocket / TLS ApplicationData burst packets.
pub fn plan_outbound_burst_shaping_payload(
    payload: &[u8],
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let payload_len = payload.len();
    let min_thresh = cfg.outbound_split_min_payload.max(48);
    if payload_len < min_thresh {
        return None;
    }

    if matches!(
        strategy,
        ConcreteStrategy::RecordGuillotine | ConcreteStrategy::InorderRecordStep
    ) {
        let fallback_cut1 = if cfg.randomize {
            rng.range_usize(19, 61.min(payload_len / 2))
                .min(payload_len - 24)
        } else {
            31.min(payload_len - 24)
        };
        let id_base = if cfg.randomize {
            rng.range_u16(1, 9)
        } else {
            1
        };
        let c_min = (cfg.multi_slice_min.saturating_mul(4)).clamp(150, 280);
        let c_max = (cfg.multi_slice_max.saturating_mul(4)).clamp(c_min + 64, 440);
        return build_record_guillotine_plan(
            payload,
            fallback_cut1,
            c_min,
            c_max,
            cfg,
            strategy,
            id_base,
            rng,
        );
    }

    plan_outbound_burst_shaping(payload_len, cfg, strategy, rng)
}

/// Computes a zero-allocation, gapless (`0` bytes dropped -> `0` RTO delay!) `SlicingPlan`
/// for post-handshake `Server -> Client` WebSocket / TLS ApplicationData burst packets.
pub fn plan_outbound_burst_shaping(
    payload_len: usize,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let min_thresh = cfg.outbound_split_min_payload.max(48);
    if payload_len < min_thresh {
        return None;
    }

    let cut1 = if strategy == ConcreteStrategy::RecordGuillotine {
        if cfg.randomize {
            rng.range_usize(2, 4)
        } else {
            3
        }
    } else if strategy == ConcreteStrategy::InorderRecordStep {
        5
    } else if strategy == ConcreteStrategy::JitterFrameMorph {
        if cfg.randomize {
            rng.range_usize(37, 89.min(payload_len / 2))
                .min(payload_len - 24)
        } else {
            53.min(payload_len - 24)
        }
    } else if cfg.randomize {
        rng.range_usize(23, 83.min(payload_len / 2))
            .min(payload_len - 24)
    } else {
        37.min(payload_len - 24)
    };

    let dummy_spec = PayloadSliceSpec {
        start: 0,
        end: 0,
        ip_id_delta: 0,
        keep_psh: false,
    };
    let mut temp = [dummy_spec; MAX_RAW_SLICES];
    let id_base = if cfg.randomize {
        rng.range_u16(1, 9)
    } else {
        1
    };

    let n = if strategy == ConcreteStrategy::JitterFrameMorph {
        partition_range_prime_morph(cut1, payload_len, cfg.randomize, id_base, rng, &mut temp)?
    } else {
        let c_min = if matches!(
            strategy,
            ConcreteStrategy::PacedCheckerboard
                | ConcreteStrategy::RecordGuillotine
                | ConcreteStrategy::DecoyFreeMicroslice
        ) {
            (cfg.multi_slice_min.saturating_mul(3)).clamp(120, 240)
        } else {
            (cfg.multi_slice_min.saturating_mul(4)).clamp(160, 320)
        };
        let c_max = if matches!(
            strategy,
            ConcreteStrategy::PacedCheckerboard
                | ConcreteStrategy::RecordGuillotine
                | ConcreteStrategy::DecoyFreeMicroslice
        ) {
            (cfg.multi_slice_max.saturating_mul(3)).clamp(c_min + 64, 380)
        } else {
            (cfg.multi_slice_max.saturating_mul(4)).clamp(c_min + 64, 520)
        };

        partition_range_into_chunks(
            cut1,
            payload_len,
            c_min,
            c_max,
            cfg.randomize,
            id_base,
            rng,
            &mut temp,
        )?
    };

    let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
    let inject_before_accept = !matches!(
        strategy,
        ConcreteStrategy::SingleHole
            | ConcreteStrategy::DecoyFreeMicroslice
            | ConcreteStrategy::CcsAckGate
            | ConcreteStrategy::InorderRecordStep
    );
    let pace_slices = matches!(
        strategy,
        ConcreteStrategy::PacedCheckerboard
            | ConcreteStrategy::RecordGuillotine
            | ConcreteStrategy::DecoyFreeMicroslice
            | ConcreteStrategy::CcsAckGate
            | ConcreteStrategy::JitterFrameMorph
            | ConcreteStrategy::InorderRecordStep
    );
    let emit_paws_alert = strategy == ConcreteStrategy::PawsTeardown;

    let raw_count = match strategy {
        ConcreteStrategy::SingleHole
        | ConcreteStrategy::DecoyFreeMicroslice
        | ConcreteStrategy::CcsAckGate
        | ConcreteStrategy::InorderRecordStep => {
            raw_slices[..n].copy_from_slice(&temp[..n]);
            n
        }
        ConcreteStrategy::RecordGuillotine
        | ConcreteStrategy::PacedCheckerboard
        | ConcreteStrategy::JitterFrameMorph => {
            order_slices_checkerboard(&temp[..n], &mut raw_slices)
        }
        ConcreteStrategy::WindowCascade => {
            let floor = cut1.saturating_sub(20).max(4);
            apply_idempotent_overlap_and_reverse(
                &mut temp[..n],
                floor,
                true,
                cfg.randomize,
                rng,
                &mut raw_slices,
            )
        }
        _ => {
            for i in 0..n {
                raw_slices[i] = temp[n - 1 - i];
            }
            n
        }
    };

    Some(SlicingPlan {
        strategy,
        seg1_len: cut1,
        seg1_clear_psh: true,
        inject_before_accept,
        pace_slices,
        emit_paws_alert,
        gate_after_slice: 0,
        raw_slices,
        raw_slice_count: raw_count,
        primary_hole_start: cut1 as u16,
    })
}

fn compute_hole_bounds(
    payload_len: usize,
    tls_offset: usize,
    sni_span_in_tls: Option<(usize, usize)>,
    cfg: &DesyncConfig,
    rng: &FastRng,
) -> Option<(usize, usize)> {
    let min_seg1 = tls_offset + 16;
    let max_h2 = payload_len.checked_sub(20)?;
    if min_seg1 + 20 > max_h2 {
        return None;
    }

    if !cfg.randomize {
        let h1 = tls_offset.saturating_add(cfg.hole_start);
        let h2 = tls_offset.saturating_add(cfg.hole_end);
        if h1 >= min_seg1 && h2 > h1 && h2 <= max_h2 {
            return Some((h1, h2));
        }
        let mid = min_seg1 + (max_h2 - min_seg1) / 3;
        let end = (mid + 48).min(max_h2);
        return (end > mid).then_some((mid, end));
    }

    let desired_len = rng.range_usize(cfg.hole_len_min, cfg.hole_len_max);

    if cfg.sni_anchored_hole
        && let Some((sni_s, sni_e)) = sni_span_in_tls
    {
        let abs_s = tls_offset + sni_s;
        let abs_e = tls_offset + sni_e;
        if abs_s >= min_seg1 && abs_s < max_h2 {
            let lead = rng.range_usize(4, cfg.hole_jitter.max(5));
            let h1 = abs_s.saturating_sub(lead).max(min_seg1);
            let min_cover_end = abs_e.saturating_add(rng.range_usize(4, 20));
            let h2 = (h1 + desired_len).max(min_cover_end).min(max_h2);
            if h2 > h1 + 8 {
                return Some((h1, h2));
            }
        }
    }

    let jitter = rng.range_usize(0, cfg.hole_jitter * 2);
    let base_h1 = (tls_offset + cfg.hole_start)
        .saturating_sub(cfg.hole_jitter)
        .saturating_add(jitter)
        .clamp(min_seg1, max_h2 - 20);
    let h2 = (base_h1 + desired_len).min(max_h2);
    (h2 > base_h1 + 8).then_some((base_h1, h2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_eight_strategies_and_sni_anchoring_randomization() {
        let cfg = DesyncConfig::default();
        let rng = FastRng::new();
        let sni_span = Some((142usize, 153usize)); // "example.com"

        let mut observed_h1 = std::collections::HashSet::new();
        let mut observed_synack_wins = std::collections::HashSet::new();

        for idx in 0..96 {
            let strat = ConcreteStrategy::from_index(idx);
            assert_eq!(ConcreteStrategy::from_name(strat.as_str()), Some(strat));
            let win = choose_synack_window_for_strategy(&cfg, (idx % 3) as u8, strat, &rng);
            match strat {
                ConcreteStrategy::WindowCascade => assert!((3..=5).contains(&win)),
                ConcreteStrategy::InorderRecordStep => assert!((5..=7).contains(&win)),
                ConcreteStrategy::DecoyFreeMicroslice => assert!((6..=12).contains(&win)),
                ConcreteStrategy::CcsAckGate => assert!((32..=64).contains(&win)),
                _ => {
                    assert!((cfg.synack_window_min..=cfg.synack_window_max).contains(&win));
                    observed_synack_wins.insert(win);
                }
            }

            let ack_w = choose_clamped_ack_window(&cfg, (idx % 3) as u8, &rng);
            assert!(ack_w >= 1 && ack_w <= cfg.clamped_ack_window_max);

            let plan = plan_client_hello_slicing(1200, 0, sni_span, &cfg, strat, &rng)
                .expect("valid plan");
            observed_h1.insert(plan.seg1_len);

            assert!(plan.seg1_len <= 142, "Seg1 must end before SNI start");
            if strat.is_strictly_inorder() {
                assert!(!plan.inject_before_accept);
                let mut cursor = plan.seg1_len;
                for s in &plan.raw_slices[..plan.raw_slice_count] {
                    assert_eq!(
                        s.start, cursor,
                        "InorderRecordStep must be 100% gapless ascending"
                    );
                    assert!(s.start < s.end && s.end <= 1200);
                    cursor = s.end;
                }
                assert_eq!(cursor, 1200);
            } else {
                for s in &plan.raw_slices[..plan.raw_slice_count] {
                    assert!(s.start >= 153, "raw slice must begin after SNI end");
                    assert!(s.start < s.end && s.end <= 1200);
                    assert!(s.end - s.start <= MAX_RAW_SEGMENT_PAYLOAD);
                }
            }

            // Verify gapless outbound ServerHello slicing across all 12 strategies
            let sh_plan =
                plan_server_hello_slicing(420, Some(95), &cfg, strat, &rng).expect("valid SH plan");
            if strat == ConcreteStrategy::CcsAckGate {
                assert_eq!(sh_plan.gate_after_slice, 1);
                assert_eq!(sh_plan.raw_slices[0].end, 95);
                assert!(sh_plan.raw_slices[0].keep_psh);
            }
            if strat.is_strictly_inorder() {
                assert!(!sh_plan.inject_before_accept);
                let mut prev = sh_plan.seg1_len;
                for s in &sh_plan.raw_slices[..sh_plan.raw_slice_count] {
                    assert_eq!(
                        s.start, prev,
                        "InorderRecordStep SH must be strictly ascending"
                    );
                    prev = s.end;
                }
                assert_eq!(prev, 420);
            }
            let mut covered = vec![false; 420];
            covered[..sh_plan.seg1_len].fill(true);
            let mut saw_overlap = false;
            for s in &sh_plan.raw_slices[..sh_plan.raw_slice_count] {
                assert!(s.end - s.start <= MAX_RAW_SEGMENT_PAYLOAD);
                for slot in &mut covered[s.start..s.end] {
                    if *slot {
                        saw_overlap = true;
                    }
                    *slot = true;
                }
            }
            if strat == ConcreteStrategy::WindowCascade {
                assert!(
                    saw_overlap,
                    "WindowCascade must emit idempotent overlapping outbound slices"
                );
            } else {
                assert!(
                    !saw_overlap,
                    "non-overlap strategy {strat:?} slices must be disjoint"
                );
            }
            assert!(
                covered.iter().all(|&b| b),
                "outbound ServerHello slicing must transmit 100% of bytes with zero gap!"
            );

            // Verify gapless post-handshake burst shaping across all 12 strategies
            let burst_plan =
                plan_outbound_burst_shaping(1360, &cfg, strat, &rng).expect("valid burst plan");
            let mut bcov = vec![false; 1360];
            bcov[..burst_plan.seg1_len].fill(true);
            for s in &burst_plan.raw_slices[..burst_plan.raw_slice_count] {
                for slot in &mut bcov[s.start..s.end] {
                    *slot = true;
                }
            }
            assert!(bcov.iter().all(|&b| b));
        }

        assert!(
            observed_h1.len() >= 4,
            "hole start must vary randomly across connections"
        );
        assert!(
            observed_synack_wins.len() >= 5,
            "SYN+ACK window must vary randomly"
        );

        // Verify Stage-2 & 3-stage WindowCascade helpers
        assert_eq!(choose_stage2_ack_window(20, 7, &cfg, &rng), Some(1));
        assert_eq!(choose_stage2_ack_window(20, 11, &cfg, &rng), None);
        let (st2_win, next_st) = choose_cascade_ack_window(4, 0, 6, &cfg, &rng).unwrap();
        assert_eq!(next_st, 1);
        assert!(st2_win >= 1);
        let (st3_win, fin_st) = choose_cascade_ack_window(68, 1, 6, &cfg, &rng).unwrap();
        assert_eq!(fin_st, 2);
        assert!(st3_win >= 1);
        assert_eq!(choose_cascade_ack_window(4, 0, 7, &cfg, &rng), Some((1, 2)));

        // Verify PROXY protocol offset protection (`tls_offset = 28` for PROXY v2)
        let pp_plan = plan_client_hello_slicing(
            600,
            28,
            Some((140, 151)),
            &cfg,
            ConcreteStrategy::DualHole,
            &rng,
        )
        .unwrap();
        assert!(
            pp_plan.seg1_len >= 44,
            "PROXY v2 header [0..28] must remain intact in Seg1"
        );
        assert_eq!(pp_plan.raw_slice_count, 2);

        // Verify oversized >1500B GRO packet is MSS-capped in SingleHole
        let jumbo =
            plan_client_hello_slicing(2900, 0, sni_span, &cfg, ConcreteStrategy::SingleHole, &rng)
                .unwrap();
        assert!(jumbo.raw_slice_count >= 2);
        for s in &jumbo.raw_slices[..jumbo.raw_slice_count] {
            assert!(s.end - s.start <= MAX_RAW_SEGMENT_PAYLOAD);
        }
    }

    #[test]
    fn test_record_guillotine_cuts_every_coalesced_tls_record_header() {
        let cfg = DesyncConfig {
            randomize: false,
            ..Default::default()
        };
        let rng = FastRng::new();

        // Build a coalesced TLS 1.3 flight:
        // Record 1: 0x16 0x03 0x03 0x00 0x5a (90B ServerHello -> [0..95))
        // Record 2: 0x14 0x03 0x03 0x00 0x01 (1B ChangeCipherSpec -> [95..101))
        // Record 3: 0x17 0x03 0x03 0x00 0xc8 (200B EncryptedExtensions+Cert -> [101..306))
        // Record 4: 0x17 0x03 0x03 0x00 0x50 (80B Finished -> [306..391))
        let mut flight = vec![0xaa; 391];
        flight[0..5].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 90]);
        flight[95..101].copy_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight[101..106].copy_from_slice(&[0x17, 0x03, 0x03, 0x00, 200]);
        flight[306..311].copy_from_slice(&[0x17, 0x03, 0x03, 0x00, 80]);

        let mut cuts = [0usize; MAX_RAW_SLICES];
        let cut_n = scan_tls_record_header_cuts(&flight, false, &rng, &mut cuts);
        assert_eq!(&cuts[..cut_n], &[3, 98, 104, 309]);

        let plan = plan_server_hello_slicing_payload(
            &flight,
            Some(95),
            &cfg,
            ConcreteStrategy::RecordGuillotine,
            &rng,
        )
        .expect("guillotine plan");
        assert_eq!(
            plan.seg1_len, 3,
            "Seg1 must split the outer 5B TLS header at byte 3"
        );
        assert!(plan.pace_slices && plan.inject_before_accept);

        // Ensure every internal TLS record header cut (98, 104, 309) is an exact slice boundary
        // and 100% of bytes [0..391) are covered with zero overlap/gap.
        let mut covered = vec![false; flight.len()];
        covered[..plan.seg1_len].fill(true);
        let mut starts = std::collections::HashSet::new();
        for s in &plan.raw_slices[..plan.raw_slice_count] {
            starts.insert(s.start);
            for slot in &mut covered[s.start..s.end] {
                assert!(!*slot);
                *slot = true;
            }
        }
        assert!(covered.iter().all(|&b| b));
        for expected_cut in [3usize, 98, 104, 309] {
            assert!(
                starts.contains(&expected_cut),
                "missing guillotine cut at TLS header byte {expected_cut}"
            );
        }

        // Also verify mid-record continuation packet detection in post-handshake burst shaping:
        // [0..60) = tail of previous record, [60..245) = new 180B 0x17 0x03 0x03 record ending at packet end!
        let mut mid_pkt = vec![0x5c; 245];
        mid_pkt[60..65].copy_from_slice(&[0x17, 0x03, 0x03, 0x00, 180]);
        let burst_plan = plan_outbound_burst_shaping_payload(
            &mid_pkt,
            &cfg,
            ConcreteStrategy::RecordGuillotine,
            &rng,
        )
        .expect("mid-record guillotine burst plan");
        assert_eq!(
            burst_plan.seg1_len, 63,
            "mid-stream TLS record header at offset 60 must be guillotined at byte 63"
        );
    }
}
