use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{DesyncConfig, StrategyMode};
use crate::packet::PayloadSliceSpec;

pub const MAX_RAW_SLICES: usize = 16;
pub const NUM_STRATEGIES: usize = 12;
pub const NUM_ANCHORS: usize = 4;
pub const FIRST_GEN_SLOT: usize = NUM_STRATEGIES + NUM_ANCHORS; // 16
pub const NUM_GEN_SLOTS: usize = 16;
pub const NUM_HYBRIDS: usize = NUM_ANCHORS + NUM_GEN_SLOTS; // 20 (4 topological anchors + 16 generative slots)
pub const NUM_PROFILES: usize = NUM_STRATEGIES + NUM_HYBRIDS; // 32 (12 base + 4 topological anchors + 16 generative slots)
pub const MAX_ENSEMBLE_SLOTS: usize = 5;
pub const ALL_STRATEGIES_MASK: u16 = (1u16 << NUM_STRATEGIES) - 1; // 0x0FFF
pub const ALL_PROFILES_MASK: u32 = u32::MAX >> (32 - NUM_PROFILES as u32); // 0xFFFF_FFFF
pub const ANTI_FREEZE_MASK: u16 = 0x0FF8; // S4..S12 (excludes S1..S3 simple hole strategies)
/// MSS-safe ceiling for `SOCK_RAW` segments so `IP_HDRINCL` / `IPV6_HDRINCL` never hits `EMSGSIZE`
/// on 1500-byte Ethernet, 1492-byte PPPoE, or 1420-byte tunnel MTUs.
pub const MAX_RAW_SEGMENT_PAYLOAD: usize = 1360;

pub const ALL_PROFILE_NAMES: [&str; NUM_PROFILES] = [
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

/// Compact register-resident (`8 bytes` / `u64`, `0` heap allocations) dynamic micro-parameters
/// tuning window clamping, RTT-proportional `MicroPacer` dispersion, post-handshake shaping budget,
/// decoy TTL margin, floating `SNI` cut offset, and sub-MSS frame size distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroKnobs(pub u64);

impl Default for MicroKnobs {
    fn default() -> Self {
        Self::pack(14, 42, 100, 64, 2, 0, 1, 20)
    }
}

impl MicroKnobs {
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn pack(
        win_min: u8,
        win_max: u8,
        pace_scale_pct: u8,
        shaping_budget_kib: u8,
        decoy_ttl_margin: u8,
        sni_cut_offset: i8,
        frame_profile: u8,
        jitter_pct: u8,
    ) -> Self {
        let wmin = if win_min < 2 { 2 } else { win_min };
        let wmax = if win_max < wmin { wmin } else { win_max };
        let pace = if pace_scale_pct < 40 {
            40
        } else if pace_scale_pct > 240 {
            240
        } else {
            pace_scale_pct
        };
        let budget = if shaping_budget_kib < 16 {
            16
        } else if shaping_budget_kib > 192 {
            192
        } else {
            shaping_budget_kib
        };
        let margin = if decoy_ttl_margin == 0 {
            1
        } else if decoy_ttl_margin > 5 {
            5
        } else {
            decoy_ttl_margin
        };
        let raw = (wmin as u64)
            | ((wmax as u64) << 8)
            | ((pace as u64) << 16)
            | ((budget as u64) << 24)
            | ((margin as u64) << 32)
            | (((sni_cut_offset as u8) as u64) << 40)
            | (((frame_profile & 0x03) as u64) << 48)
            | ((jitter_pct as u64) << 56);
        Self(raw)
    }

    #[inline]
    pub const fn synack_win_min(self) -> u8 {
        (self.0 & 0xFF) as u8
    }

    #[inline]
    pub const fn synack_win_max(self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }

    #[inline]
    pub const fn pace_scale_pct(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }

    #[inline]
    pub const fn shaping_budget_kib(self) -> u8 {
        ((self.0 >> 24) & 0xFF) as u8
    }

    #[inline]
    pub const fn decoy_ttl_margin(self) -> u8 {
        ((self.0 >> 32) & 0xFF) as u8
    }

    #[inline]
    pub const fn sni_cut_offset(self) -> i8 {
        ((self.0 >> 40) & 0xFF) as u8 as i8
    }

    #[inline]
    pub const fn frame_profile(self) -> u8 {
        ((self.0 >> 48) & 0x03) as u8
    }

    #[inline]
    pub const fn jitter_pct(self) -> u8 {
        ((self.0 >> 56) & 0xFF) as u8
    }

    #[inline]
    pub const fn with_boost_128k(self) -> Self {
        let cur = self.shaping_budget_kib();
        let next = if cur < 128 { 128 } else { cur };
        Self::pack(
            self.synack_win_min(),
            self.synack_win_max(),
            self.pace_scale_pct(),
            next,
            self.decoy_ttl_margin(),
            self.sni_cut_offset(),
            self.frame_profile(),
            self.jitter_pct(),
        )
    }

    /// Compact 32-bit telemetry digest stored in forensic passports (`seg-*.jsonl` -> ClickHouse `knobs_digest`):
    /// `byte0 = win_min`, `byte1 = pace_scale_pct`, `byte2 = shaping_budget_kib`, `byte3 = (ttl_margin << 3) | frame_profile`.
    #[inline]
    pub const fn digest_u32(self) -> u32 {
        (self.synack_win_min() as u32)
            | ((self.pace_scale_pct() as u32) << 8)
            | ((self.shaping_budget_kib() as u32) << 16)
            | ((((self.decoy_ttl_margin() & 0x07) << 3) | (self.frame_profile() & 0x07)) as u32)
                << 24
    }

    #[inline]
    pub fn scale_delay_us(self, raw_delay_us: u32) -> u32 {
        ((raw_delay_us as u64 * self.pace_scale_pct() as u64) / 100).clamp(150, 25_000) as u32
    }

    #[inline]
    pub fn scale_delay_u64_jittered(self, raw_delay_us: u64, rng: &FastRng) -> u64 {
        let scaled = (raw_delay_us.saturating_mul(self.pace_scale_pct() as u64)) / 100;
        let jp = self.jitter_pct().min(45) as u64;
        if jp == 0 {
            return scaled.clamp(150, 30_000);
        }
        let delta = (scaled.saturating_mul(jp)) / 100;
        let lo = scaled.saturating_sub(delta).max(150);
        let hi = scaled.saturating_add(delta).clamp(lo, 30_000);
        rng.range_usize(lo as usize, hi as usize) as u64
    }
}

/// JSON-serializable micro-parameter hint carried inside `PlaybookRule.knobs_hint`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MicroKnobsConfig {
    pub synack_win_min: u8,
    pub synack_win_max: u8,
    pub pace_scale_pct: u8,
    pub shaping_budget_kib: u8,
    pub decoy_ttl_margin: u8,
    #[serde(default)]
    pub sni_cut_offset: i8,
    #[serde(default = "default_frame_prof")]
    pub frame_profile: u8,
    #[serde(default = "default_jitter_pct")]
    pub jitter_pct: u8,
}

const fn default_frame_prof() -> u8 {
    1
}
const fn default_jitter_pct() -> u8 {
    20
}

impl From<MicroKnobs> for MicroKnobsConfig {
    fn from(k: MicroKnobs) -> Self {
        Self {
            synack_win_min: k.synack_win_min(),
            synack_win_max: k.synack_win_max(),
            pace_scale_pct: k.pace_scale_pct(),
            shaping_budget_kib: k.shaping_budget_kib(),
            decoy_ttl_margin: k.decoy_ttl_margin(),
            sni_cut_offset: k.sni_cut_offset(),
            frame_profile: k.frame_profile(),
            jitter_pct: k.jitter_pct(),
        }
    }
}

impl From<MicroKnobsConfig> for MicroKnobs {
    fn from(c: MicroKnobsConfig) -> Self {
        Self::pack(
            c.synack_win_min,
            c.synack_win_max,
            c.pace_scale_pct,
            c.shaping_budget_kib,
            c.decoy_ttl_margin,
            c.sni_cut_offset,
            c.frame_profile,
            c.jitter_pct,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DecoyMode {
    Disabled = 0,
    BoundedTtl = 1,
    FullTtlPaws = 2,
}

impl DecoyMode {
    #[inline]
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::Disabled => "nd",
            Self::BoundedTtl => "bt",
            Self::FullTtlPaws => "fp",
        }
    }

    #[inline]
    pub fn from_short_code(code: &str) -> Option<Self> {
        match code {
            "nd" | "no" | "disabled" => Some(Self::Disabled),
            "bt" | "bounded" | "bounded_ttl" => Some(Self::BoundedTtl),
            "fp" | "paws" | "full_ttl_paws" => Some(Self::FullTtlPaws),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostHsMode {
    FollowStrategy(ConcreteStrategy),
    /// `S12 × S11` hybrid: 100% strictly ascending in-order `seq` slices cut along prime lengths
    /// (`83..521 ± 7 B`) with RTT-adaptive `MicroPacer` dispersion (survives Split-TCP PEP + defeats ETC ML).
    InorderJitterMorph,
    /// Lossless L3/L4 Byte Budget / Packet Size Distribution (`PSD`) Histogram Shaping (`0` AEAD payload tampering):
    /// projects post-handshake TCP segments onto a trimodal empirical CDN/HTTP-2 frame-length distribution
    /// with `16 KiB` intra-flow epoch drift to eliminate sliding-window KS / KL-divergence & byte-counter locks.
    PsdHistogramMorph,
}

impl PostHsMode {
    #[inline]
    pub const fn to_code(self) -> u8 {
        match self {
            Self::FollowStrategy(s) => s as u8,
            Self::InorderJitterMorph => 12,
            Self::PsdHistogramMorph => 13,
        }
    }

    #[inline]
    pub const fn from_code(code: u8) -> Self {
        match code {
            12 => Self::InorderJitterMorph,
            13.. => Self::PsdHistogramMorph,
            c => Self::FollowStrategy(ConcreteStrategy::from_index(c as usize)),
        }
    }

    #[inline]
    pub const fn is_anti_freeze(self) -> bool {
        match self {
            Self::InorderJitterMorph | Self::PsdHistogramMorph => true,
            Self::FollowStrategy(s) => s.is_anti_freeze(),
        }
    }

    #[inline]
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::FollowStrategy(s) => s.short_code(),
            Self::InorderJitterMorph => "ijm",
            Self::PsdHistogramMorph => "psd",
        }
    }

    #[inline]
    pub fn from_short_code(code: &str) -> Option<Self> {
        match code {
            "ijm" | "inorder_jitter_morph" => Some(Self::InorderJitterMorph),
            "psd" | "psd_histogram_morph" => Some(Self::PsdHistogramMorph),
            other => ConcreteStrategy::from_short_code(other).map(Self::FollowStrategy),
        }
    }
}

/// Zero-allocation 4-phase composable hybrid strategy (`u32` packed representation on stack):
/// - `bits 0..4`: Phase I (`Inbound SYN+ACK & ClientHello`)
/// - `bits 4..8`: Phase II (`ServerHello + CCS + Cert`)
/// - `bits 8..10`: Phase III (`Decoy / Control Plane`)
/// - `bits 10..14`: Phase IV (`Post-Handshake 24..128 KiB Burst`)
/// - `bits 16..24`: Canonical profile index (`0..16` base + anchors, `16..24` evolved generative slots, `255` custom generative/repair)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridProfile(pub u32);

impl Default for HybridProfile {
    fn default() -> Self {
        Self::uniform(ConcreteStrategy::RecordGuillotine)
    }
}

impl HybridProfile {
    #[inline]
    pub const fn compose(
        inbound: ConcreteStrategy,
        server_hello: ConcreteStrategy,
        decoy: DecoyMode,
        post_hs: PostHsMode,
        preset_id: u8,
    ) -> Self {
        let raw = ((inbound as u32) & 0x0F)
            | (((server_hello as u32) & 0x0F) << 4)
            | (((decoy as u32) & 0x03) << 8)
            | (((post_hs.to_code() as u32) & 0x0F) << 10)
            | ((preset_id as u32) << 16);
        Self(raw)
    }

    #[inline]
    pub const fn with_preset_id(self, preset_id: u8) -> Self {
        Self((self.0 & 0x0000_FFFF) | ((preset_id as u32) << 16))
    }

    #[inline]
    pub const fn same_phases(self, other: Self) -> bool {
        (self.0 & 0x3FFF) == (other.0 & 0x3FFF)
    }

    #[inline]
    pub const fn uniform(s: ConcreteStrategy) -> Self {
        let decoy = match s {
            ConcreteStrategy::DecoyFreeMicroslice | ConcreteStrategy::InorderRecordStep => {
                DecoyMode::Disabled
            }
            ConcreteStrategy::PawsTeardown => DecoyMode::FullTtlPaws,
            _ => DecoyMode::BoundedTtl,
        };
        Self::compose(s, s, decoy, PostHsMode::FollowStrategy(s), s as u8)
    }

    #[inline]
    pub const fn default_generative_seeds() -> [Self; NUM_GEN_SLOTS] {
        [
            Self::from_profile_index(16),
            Self::from_profile_index(17),
            Self::from_profile_index(18),
            Self::from_profile_index(19),
            Self::from_profile_index(20),
            Self::from_profile_index(21),
            Self::from_profile_index(22),
            Self::from_profile_index(23),
            Self::from_profile_index(24),
            Self::from_profile_index(25),
            Self::from_profile_index(26),
            Self::from_profile_index(27),
            Self::from_profile_index(28),
            Self::from_profile_index(29),
            Self::from_profile_index(30),
            Self::from_profile_index(31),
        ]
    }

    #[inline]
    pub const fn from_profile_index(idx: usize) -> Self {
        match idx % NUM_PROFILES {
            0..=11 => Self::uniform(ConcreteStrategy::from_index(idx)),
            // 12: hybrid_pep_morph — Topological Anchor #1: Carrier Split-TCP / LTE-PEP + Anti-ML In-Order Prime Morphing
            12 => Self::compose(
                ConcreteStrategy::InorderRecordStep,
                ConcreteStrategy::InorderRecordStep,
                DecoyMode::Disabled,
                PostHsMode::InorderJitterMorph,
                12,
            ),
            // 13: hybrid_ix_guillotine — Topological Anchor #2: Short 4ms IX hop (0 TTL decoys) + Guillotine + JitterMorph
            13 => Self::compose(
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::Disabled,
                PostHsMode::FollowStrategy(ConcreteStrategy::JitterFrameMorph),
                13,
            ),
            // 14: hybrid_bng_wide_psd — Topological Anchor #3: Universal Wide-BNG (32..64B) + Guillotine + 0 Decoys + PSD (Windows & Short-IX safe)
            14 => Self::compose(
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                14,
            ),
            // 15: hybrid_pep_psd — Topological Anchor #4: Split-TCP / LTE-PEP Strict In-Order + 0 Decoys + PSD Histogram Shaping
            15 => Self::compose(
                ConcreteStrategy::InorderRecordStep,
                ConcreteStrategy::InorderRecordStep,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                15,
            ),
            // 16: gen_cg_rg_fp_psd — Generative Seed #1 (Niche 1A): Wide CPE-safe SYN+ACK + Guillotine + Full-TTL PAWS + PSD
            16 => Self::compose(
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                16,
            ),
            // 17: gen_pc_cg_fp_psd — Generative Seed #2 (Niche 1B): Paced Checkerboard + ACK-Gate + Full-TTL PAWS + PSD
            17 => Self::compose(
                ConcreteStrategy::PacedCheckerboard,
                ConcreteStrategy::CcsAckGate,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                17,
            ),
            // 18: gen_ms_rg_bt_psd — Generative Seed #3 (Niche 2A): TSopt-free MultiSlice + Guillotine + BoundedTtl + PSD
            18 => Self::compose(
                ConcreteStrategy::MultiSlice,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::BoundedTtl,
                PostHsMode::PsdHistogramMorph,
                18,
            ),
            // 19: gen_pc_jm_bt_psd — Generative Seed #4 (Niche 2B): TSopt-free PacedCheckerboard + Prime JitterMorph + BoundedTtl + PSD
            19 => Self::compose(
                ConcreteStrategy::PacedCheckerboard,
                ConcreteStrategy::JitterFrameMorph,
                DecoyMode::BoundedTtl,
                PostHsMode::PsdHistogramMorph,
                19,
            ),
            // 20: gen_cg_pc_nd_psd — Generative Seed #5 (Niche 3A): Zero-Decoy Wide-Gate + PacedCheckerboard + PSD (Short-IX & Windows safe)
            20 => Self::compose(
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::PacedCheckerboard,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                20,
            ),
            // 21: gen_wc_cg_fp_jm — Generative Seed #6 (Niche 4A): Zero-loss WindowCascade + RTT-gated CCS + PAWS + Prime JitterMorph
            21 => Self::compose(
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::CcsAckGate,
                DecoyMode::FullTtlPaws,
                PostHsMode::FollowStrategy(ConcreteStrategy::JitterFrameMorph),
                21,
            ),
            // 22: gen_jm_dr_fp_psd — Generative Seed #7 (Niche 4B): High-Entropy Prime JitterMorph + DisorderReverse + PAWS + PSD
            22 => Self::compose(
                ConcreteStrategy::JitterFrameMorph,
                ConcreteStrategy::DisorderReverse,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                22,
            ),
            // 23: gen_wc_ir_fp_ijm — Generative Seed #8 (Niche 5A): WindowCascade + InorderStep + Full-TTL PAWS + InorderJitterMorph
            23 => Self::compose(
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::InorderRecordStep,
                DecoyMode::FullTtlPaws,
                PostHsMode::InorderJitterMorph,
                23,
            ),
            // 24: gen_rg_pc_fp_psd — Generative Seed #9 (Niche 1C): RecordGuillotine + PacedCheckerboard + Full-TTL PAWS + PSD
            24 => Self::compose(
                ConcreteStrategy::RecordGuillotine,
                ConcreteStrategy::PacedCheckerboard,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                24,
            ),
            // 25: gen_ms_cg_fp_psd — Generative Seed #10 (Niche 1D): MultiSlice + CcsAckGate + Full-TTL PAWS + PSD
            25 => Self::compose(
                ConcreteStrategy::MultiSlice,
                ConcreteStrategy::CcsAckGate,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                25,
            ),
            // 26: gen_cg_pc_bt_psd — Generative Seed #11 (Niche 2C): TSopt-free Wide-Gate + Checkerboard + BoundedTtl + PSD
            26 => Self::compose(
                ConcreteStrategy::CcsAckGate,
                ConcreteStrategy::PacedCheckerboard,
                DecoyMode::BoundedTtl,
                PostHsMode::PsdHistogramMorph,
                26,
            ),
            // 27: gen_ms_rg_nd_psd — Generative Seed #12 (Niche 3B): Zero-Decoy MultiSlice + Guillotine + PSD (Short-IX & Windows safe)
            27 => Self::compose(
                ConcreteStrategy::MultiSlice,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                27,
            ),
            // 28: gen_pc_jm_nd_psd — Generative Seed #13 (Niche 3C): Zero-Decoy Checkerboard + Prime JitterMorph + PSD
            28 => Self::compose(
                ConcreteStrategy::PacedCheckerboard,
                ConcreteStrategy::JitterFrameMorph,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                28,
            ),
            // 29: gen_dr_rg_fp_psd — Generative Seed #14 (Niche 4C): DisorderReverse + Guillotine + Full-TTL PAWS + PSD
            29 => Self::compose(
                ConcreteStrategy::DisorderReverse,
                ConcreteStrategy::RecordGuillotine,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                29,
            ),
            // 30: gen_wc_ir_fp_psd — Generative Seed #15 (Niche 5B): PEP-Compatible WindowCascade + InorderStep + PAWS + PSD
            30 => Self::compose(
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::InorderRecordStep,
                DecoyMode::FullTtlPaws,
                PostHsMode::PsdHistogramMorph,
                30,
            ),
            // 31: gen_wc_ir_nd_psd — Generative Seed #16 (Niche 5C): TSopt-free & Zero-Decoy PEP Strict In-Order + PSD
            _ => Self::compose(
                ConcreteStrategy::WindowCascade,
                ConcreteStrategy::InorderRecordStep,
                DecoyMode::Disabled,
                PostHsMode::PsdHistogramMorph,
                31,
            ),
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let trimmed = name.trim();
        if let Some(s) = ConcreteStrategy::from_name(trimmed) {
            return Some(Self::uniform(s));
        }
        if let Some(rest) = trimmed
            .strip_prefix("gen_")
            .or_else(|| trimmed.strip_prefix("gen-"))
        {
            let mut parts = rest.split(['_', '-']);
            let p1 = ConcreteStrategy::from_short_code(parts.next()?)?;
            let p2 = ConcreteStrategy::from_short_code(parts.next()?)?;
            let dcy = DecoyMode::from_short_code(parts.next()?)?;
            let p4 = PostHsMode::from_short_code(parts.next()?)?;
            if parts.next().is_some() {
                return None;
            }
            let raw_cand = Self::compose(p1, p2, dcy, p4, 255);
            for canonical_idx in NUM_STRATEGIES..NUM_PROFILES {
                let canon = Self::from_profile_index(canonical_idx);
                if raw_cand.same_phases(canon) {
                    return Some(canon);
                }
            }
            return Some(raw_cand);
        }
        match trimmed {
            "hybrid_pep_morph" | "hybrid-pep-morph" => Some(Self::from_profile_index(12)),
            "hybrid_ix_guillotine" | "hybrid-ix-guillotine" => Some(Self::from_profile_index(13)),
            "hybrid_bng_wide_psd" | "hybrid-bng-wide-psd" => Some(Self::from_profile_index(14)),
            "hybrid_pep_psd" | "hybrid-pep-psd" => Some(Self::from_profile_index(15)),
            // Backward-compatible legacy static hybrid aliases mapped onto generative seeds
            // so existing persisted `playbook.json` / historical ClickHouse rows upgrade seamlessly:
            "hybrid_cpe_shield" | "hybrid-cpe-shield" => Some(Self::from_profile_index(16)),
            "hybrid_stealth_h2" | "hybrid-stealth-h2" => Some(Self::from_profile_index(18)),
            "hybrid_cascade_paws" | "hybrid-cascade-paws" => Some(Self::from_profile_index(21)),
            "hybrid_inorder_gate" | "hybrid-inorder-gate" => Some(Self::from_profile_index(23)),
            _ => None,
        }
    }

    #[inline]
    pub const fn inbound_strategy(self) -> ConcreteStrategy {
        ConcreteStrategy::from_index((self.0 & 0x0F) as usize)
    }

    #[inline]
    pub const fn server_hello_strategy(self) -> ConcreteStrategy {
        ConcreteStrategy::from_index(((self.0 >> 4) & 0x0F) as usize)
    }

    #[inline]
    pub const fn decoy_mode(self) -> DecoyMode {
        match (self.0 >> 8) & 0x03 {
            0 => DecoyMode::Disabled,
            2 => DecoyMode::FullTtlPaws,
            _ => DecoyMode::BoundedTtl,
        }
    }

    #[inline]
    pub const fn post_hs_mode(self) -> PostHsMode {
        PostHsMode::from_code(((self.0 >> 10) & 0x0F) as u8)
    }

    #[inline]
    pub const fn preset_id(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }

    #[inline]
    pub const fn is_hybrid(self) -> bool {
        self.preset_id() as usize >= NUM_STRATEGIES
    }

    #[inline]
    pub const fn is_generative(self) -> bool {
        (self.preset_id() as usize) >= FIRST_GEN_SLOT
    }

    #[inline]
    pub const fn primary_strategy(self) -> ConcreteStrategy {
        let pid = self.preset_id() as usize;
        if pid < NUM_STRATEGIES {
            ConcreteStrategy::from_index(pid)
        } else {
            self.server_hello_strategy()
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        let pid = self.preset_id() as usize;
        if pid < NUM_PROFILES {
            ALL_PROFILE_NAMES[pid]
        } else {
            "gen_custom"
        }
    }

    /// Zero-allocation canonical slug formatter (`0 B` heap allocations on hot path):
    /// - `0..12`: classic base strategy name (`single_hole..inorder_record_step`)
    /// - `12..16`: topological static anchors (`hybrid_pep_morph`, `hybrid_ix_guillotine`, `hybrid_bng_wide_psd`, `hybrid_pep_psd`)
    /// - `16..`: exact 4-phase generative slug `gen_<p1>_<p2>_<d>_<p4>` (`<= 19` ASCII bytes)
    #[inline]
    pub fn write_slug(self, buf: &mut [u8; 32]) -> &str {
        let pid = self.preset_id() as usize;
        if pid < FIRST_GEN_SLOT {
            let s = ALL_PROFILE_NAMES[pid].as_bytes();
            buf[..s.len()].copy_from_slice(s);
            return std::str::from_utf8(&buf[..s.len()]).unwrap_or("record_guillotine");
        }
        // Check if this generative/repaired hybrid actually matches one of the 4 topological anchors
        for (anchor_idx, &anchor_name) in ALL_PROFILE_NAMES
            .iter()
            .enumerate()
            .take(FIRST_GEN_SLOT)
            .skip(NUM_STRATEGIES)
        {
            if self.same_phases(Self::from_profile_index(anchor_idx)) {
                let s = anchor_name.as_bytes();
                buf[..s.len()].copy_from_slice(s);
                return std::str::from_utf8(&buf[..s.len()]).unwrap_or("hybrid_bng_wide_psd");
            }
        }
        let p1 = self.inbound_strategy().short_code().as_bytes();
        let p2 = self.server_hello_strategy().short_code().as_bytes();
        let dcy = self.decoy_mode().short_code().as_bytes();
        let p4 = self.post_hs_mode().short_code().as_bytes();
        let mut pos = 0usize;
        buf[pos..pos + 4].copy_from_slice(b"gen_");
        pos += 4;
        buf[pos..pos + p1.len()].copy_from_slice(p1);
        pos += p1.len();
        buf[pos] = b'_';
        pos += 1;
        buf[pos..pos + p2.len()].copy_from_slice(p2);
        pos += p2.len();
        buf[pos] = b'_';
        pos += 1;
        buf[pos..pos + dcy.len()].copy_from_slice(dcy);
        pos += dcy.len();
        buf[pos] = b'_';
        pos += 1;
        buf[pos..pos + p4.len()].copy_from_slice(p4);
        pos += p4.len();
        std::str::from_utf8(&buf[..pos]).unwrap_or("gen_cg_rg_fp_psd")
    }

    #[inline]
    pub fn to_slug_string(self) -> String {
        let mut buf = [0u8; 32];
        self.write_slug(&mut buf).to_string()
    }

    /// Maps any `HybridProfile` onto its `0..NUM_PROFILES` (`0..24`) telemetry slot against live `gen_slots` (`0` heap allocs).
    #[inline]
    pub fn metrics_slot_with_generative(self, gen_slots: &[u32; NUM_GEN_SLOTS]) -> usize {
        let pid = self.preset_id() as usize;
        if pid < FIRST_GEN_SLOT {
            return pid;
        }
        for anchor_idx in NUM_STRATEGIES..FIRST_GEN_SLOT {
            if self.same_phases(Self::from_profile_index(anchor_idx)) {
                return anchor_idx;
            }
        }
        for (k, &raw) in gen_slots.iter().enumerate() {
            if self.same_phases(Self(raw)) {
                return FIRST_GEN_SLOT + k;
            }
        }
        if pid < NUM_PROFILES {
            pid
        } else {
            FIRST_GEN_SLOT + (((self.0 as usize) ^ ((self.0 >> 7) as usize)) & (NUM_GEN_SLOTS - 1))
        }
    }

    /// Maps any `HybridProfile` (`0..12` base, `12..16` anchor, `16..24` generative, or `255` custom)
    /// onto a `0..NUM_PROFILES` (`0..24`) slot (`0` heap allocations).
    #[inline]
    pub const fn metrics_profile_index(self) -> usize {
        let pid = self.preset_id() as usize;
        if pid < NUM_PROFILES {
            pid
        } else if matches!(self.inbound_strategy(), ConcreteStrategy::InorderRecordStep)
            && matches!(
                self.server_hello_strategy(),
                ConcreteStrategy::InorderRecordStep
            )
            && matches!(self.decoy_mode(), DecoyMode::Disabled)
        {
            if matches!(self.post_hs_mode(), PostHsMode::PsdHistogramMorph) {
                15
            } else {
                12
            }
        } else if matches!(self.post_hs_mode(), PostHsMode::InorderJitterMorph) {
            23
        } else if matches!(self.decoy_mode(), DecoyMode::Disabled) {
            if matches!(self.inbound_strategy(), ConcreteStrategy::CcsAckGate) {
                if matches!(
                    self.server_hello_strategy(),
                    ConcreteStrategy::RecordGuillotine
                ) {
                    14
                } else {
                    20
                }
            } else {
                13
            }
        } else if matches!(self.decoy_mode(), DecoyMode::BoundedTtl) {
            if matches!(
                self.server_hello_strategy(),
                ConcreteStrategy::JitterFrameMorph
            ) {
                19
            } else {
                18
            }
        } else if matches!(self.inbound_strategy(), ConcreteStrategy::CcsAckGate) {
            16
        } else if matches!(self.inbound_strategy(), ConcreteStrategy::PacedCheckerboard) {
            17
        } else if matches!(self.inbound_strategy(), ConcreteStrategy::JitterFrameMorph) {
            22
        } else {
            21
        }
    }

    #[inline]
    pub const fn uses_ttl_decoy(self) -> bool {
        matches!(self.decoy_mode(), DecoyMode::BoundedTtl)
    }

    #[inline]
    pub const fn uses_paws_teardown(self) -> bool {
        matches!(self.decoy_mode(), DecoyMode::FullTtlPaws)
    }

    /// Returns `true` when ANY of the 4 phases requires client `TCP TSopt` (`PAWS` sequence rejection).
    #[inline]
    pub const fn requires_tsopt(self) -> bool {
        self.uses_paws_teardown()
            || matches!(self.inbound_strategy(), ConcreteStrategy::PawsTeardown)
            || matches!(self.server_hello_strategy(), ConcreteStrategy::PawsTeardown)
            || matches!(
                self.post_hs_mode(),
                PostHsMode::FollowStrategy(ConcreteStrategy::PawsTeardown)
            )
    }

    /// Returns `true` when all 4 phases satisfy Carrier Split-TCP / LTE-PEP strict in-order constraints.
    #[inline]
    pub const fn is_pep_compatible(self) -> bool {
        let inb_ok = matches!(
            self.inbound_strategy(),
            ConcreteStrategy::InorderRecordStep | ConcreteStrategy::WindowCascade
        );
        let sh_ok = self.server_hello_strategy().is_strictly_inorder();
        let dcy_ok = !matches!(self.decoy_mode(), DecoyMode::BoundedTtl);
        let post_ok = match self.post_hs_mode() {
            PostHsMode::InorderJitterMorph => true,
            PostHsMode::PsdHistogramMorph => sh_ok,
            PostHsMode::FollowStrategy(s) => s.is_strictly_inorder(),
        };
        inb_ok && sh_ok && dcy_ok && post_ok
    }

    /// Bitmask of all `ConcreteStrategy` arms participating across all 4 phases of this hybrid profile
    /// (`inbound`, `server_hello`, `FullTtlPaws` decoy, and `post_hs`). Used by `recommend_hybrid_route_ctx`
    /// so vetoing ANY phase (e.g. `H21` vetoing Phase II `server_hello_strategy`) immediately excludes
    /// compromised hybrids from Pin, Canary, and Ensemble Soft-Failover selection.
    #[inline]
    pub const fn phases_mask(self) -> u16 {
        let mut mask = (1u16 << (self.inbound_strategy() as u8))
            | (1u16 << (self.server_hello_strategy() as u8));
        if matches!(self.decoy_mode(), DecoyMode::FullTtlPaws) {
            mask |= 1u16 << (ConcreteStrategy::PawsTeardown as u8);
        }
        match self.post_hs_mode() {
            PostHsMode::FollowStrategy(s) => {
                mask |= 1u16 << (s as u8);
            }
            PostHsMode::InorderJitterMorph => {
                mask |= (1u16 << (ConcreteStrategy::InorderRecordStep as u8))
                    | (1u16 << (ConcreteStrategy::JitterFrameMorph as u8));
            }
            PostHsMode::PsdHistogramMorph => {
                if self.server_hello_strategy().is_strictly_inorder() {
                    mask |= 1u16 << (ConcreteStrategy::InorderRecordStep as u8);
                } else {
                    mask |= 1u16 << (ConcreteStrategy::JitterFrameMorph as u8);
                }
            }
        }
        mask
    }

    /// Enforces hard cross-phase physical invariants (`PEP Strict In-Order`, `Client No-TSopt`, `H14 No-TTL-Decoy`).
    #[inline]
    pub const fn enforce_invariants(
        self,
        has_tsopt: bool,
        pep_mode: bool,
        decoy_suppressed: bool,
    ) -> Self {
        let mut inb = self.inbound_strategy();
        let mut sh = self.server_hello_strategy();
        let mut dcy = self.decoy_mode();
        let mut post = self.post_hs_mode();
        let mut pid = self.preset_id();

        if pep_mode {
            let was_sh_inorder = sh.is_strictly_inorder();
            if !matches!(
                inb,
                ConcreteStrategy::InorderRecordStep | ConcreteStrategy::WindowCascade
            ) {
                inb = ConcreteStrategy::InorderRecordStep;
                pid = 12;
            }
            sh = ConcreteStrategy::InorderRecordStep;
            if !was_sh_inorder
                || !matches!(
                    post,
                    PostHsMode::InorderJitterMorph
                        | PostHsMode::PsdHistogramMorph
                        | PostHsMode::FollowStrategy(ConcreteStrategy::InorderRecordStep)
                )
            {
                post = PostHsMode::InorderJitterMorph;
            }
            if matches!(dcy, DecoyMode::BoundedTtl) || !has_tsopt {
                dcy = DecoyMode::Disabled;
            }
        }

        if !has_tsopt {
            if matches!(dcy, DecoyMode::FullTtlPaws) {
                dcy = if decoy_suppressed || pep_mode {
                    DecoyMode::Disabled
                } else {
                    DecoyMode::BoundedTtl
                };
                if pid >= 14 {
                    pid = 255;
                }
            }
            if matches!(inb, ConcreteStrategy::PawsTeardown) {
                inb = ConcreteStrategy::MultiSlice;
                if pid >= 14 {
                    pid = 255;
                }
            }
            if matches!(sh, ConcreteStrategy::PawsTeardown) {
                sh = ConcreteStrategy::RecordGuillotine;
                if pid >= 14 {
                    pid = 255;
                }
            }
            if matches!(
                post,
                PostHsMode::FollowStrategy(ConcreteStrategy::PawsTeardown)
            ) {
                post = if pep_mode {
                    PostHsMode::InorderJitterMorph
                } else {
                    PostHsMode::PsdHistogramMorph
                };
            }
        }

        if decoy_suppressed && matches!(dcy, DecoyMode::BoundedTtl) {
            dcy = DecoyMode::Disabled;
            if (pid as usize) < NUM_STRATEGIES && inb.uses_decoys() {
                pid = 13; // hybrid_ix_guillotine semantics
            } else if (pid as usize) >= FIRST_GEN_SLOT {
                pid = 255;
            }
        }

        Self::compose(inb, sh, dcy, post, pid)
    }

    /// Phase-Targeted Causal Repair: repairs ONLY the failing protocol phase (`1..=4`) without disturbing
    /// phases that already succeeded on the current route!
    #[inline]
    pub const fn repair_phase(
        self,
        failing_phase: u8,
        has_tsopt: bool,
        pep_mode: bool,
        decoy_suppressed: bool,
    ) -> Self {
        let mut inb = self.inbound_strategy();
        let mut sh = self.server_hello_strategy();
        let mut dcy = self.decoy_mode();
        let mut post = self.post_hs_mode();

        match failing_phase {
            // Phase 1: narrow SYN+ACK rejected -> upgrade ONLY Inbound to wide CPE gate
            1 => {
                inb = ConcreteStrategy::CcsAckGate;
            }
            // Phase 2: ServerHello reassembled / injected -> upgrade ServerHello to Guillotine + PAWS (if TSopt)
            2 => {
                sh = if pep_mode {
                    ConcreteStrategy::InorderRecordStep
                } else {
                    ConcreteStrategy::RecordGuillotine
                };
                if has_tsopt && !pep_mode {
                    dcy = DecoyMode::FullTtlPaws;
                }
            }
            // Phase 3: Bounded-TTL decoy overreached short IX route (H14) -> disable ONLY decoy plane!
            3 => {
                dcy = DecoyMode::Disabled;
            }
            // Phase 4: Post-handshake 16-24 KiB freeze (H7) or rwnd clamp (H15) -> upgrade ONLY Post-HS to PSD / InorderMorph!
            _ => {
                post = if pep_mode || sh.is_strictly_inorder() {
                    PostHsMode::InorderJitterMorph
                } else {
                    PostHsMode::PsdHistogramMorph
                };
            }
        }

        Self::compose(inb, sh, dcy, post, 255).enforce_invariants(
            has_tsopt,
            pep_mode,
            decoy_suppressed,
        )
    }
}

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
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::SingleHole => "sh",
            Self::DisorderReverse => "dr",
            Self::DualHole => "dh",
            Self::MultiSlice => "ms",
            Self::RecordGuillotine => "rg",
            Self::PacedCheckerboard => "pc",
            Self::PawsTeardown => "pt",
            Self::WindowCascade => "wc",
            Self::DecoyFreeMicroslice => "df",
            Self::CcsAckGate => "cg",
            Self::JitterFrameMorph => "jm",
            Self::InorderRecordStep => "ir",
        }
    }

    #[inline]
    pub fn from_short_code(code: &str) -> Option<Self> {
        match code {
            "sh" => Some(Self::SingleHole),
            "dr" => Some(Self::DisorderReverse),
            "dh" => Some(Self::DualHole),
            "ms" => Some(Self::MultiSlice),
            "rg" => Some(Self::RecordGuillotine),
            "pc" => Some(Self::PacedCheckerboard),
            "pt" => Some(Self::PawsTeardown),
            "wc" => Some(Self::WindowCascade),
            "df" => Some(Self::DecoyFreeMicroslice),
            "cg" => Some(Self::CcsAckGate),
            "jm" => Some(Self::JitterFrameMorph),
            "ir" => Some(Self::InorderRecordStep),
            other => Self::from_name(other),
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

/// Computes `SYN+ACK` initial `TCP.Window` combining the Phase-I strategy of `hybrid` with dynamic `MicroKnobs`.
#[inline]
pub fn choose_synack_window_with_knobs(
    cfg: &DesyncConfig,
    threat_level: u8,
    hybrid: HybridProfile,
    knobs: MicroKnobs,
    rng: &FastRng,
) -> u16 {
    let inbound = hybrid.inbound_strategy();
    match inbound {
        ConcreteStrategy::WindowCascade | ConcreteStrategy::InorderRecordStep => {
            choose_synack_window_for_strategy(cfg, threat_level, inbound, rng)
        }
        ConcreteStrategy::CcsAckGate => {
            let floor = (knobs.synack_win_min() as u16).max(32);
            let ceil = (knobs.synack_win_max() as u16).max(floor + 12).min(96);
            if cfg.randomize {
                rng.range_u16(floor, ceil)
            } else {
                48
            }
        }
        ConcreteStrategy::DecoyFreeMicroslice => {
            if cfg.randomize {
                rng.range_u16(6, 12)
            } else {
                9
            }
        }
        _ => {
            if cfg.randomize {
                let lo = (knobs.synack_win_min() as u16).max(4);
                let hi = (knobs.synack_win_max() as u16).max(lo);
                rng.range_u16(lo, hi)
            } else {
                choose_synack_window_for_strategy(cfg, threat_level, inbound, rng)
            }
        }
    }
}

/// Computes an optional Stage-2 scaled `ACK` window so the client's second TCP segment splits
/// directly inside the `ClientHello` SNI extension (`~134..150B ± sni_cut_offset`) BEFORE crossing the DPI!
#[inline]
pub fn choose_stage2_ack_window(
    acked_bytes: u32,
    wscale: u8,
    cfg: &DesyncConfig,
    rng: &FastRng,
) -> Option<u16> {
    choose_stage2_ack_window_with_offset(acked_bytes, wscale, cfg, 0, rng)
}

#[inline]
pub fn choose_stage2_ack_window_with_offset(
    acked_bytes: u32,
    wscale: u8,
    cfg: &DesyncConfig,
    sni_cut_offset: i8,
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
    let target_sni_cut = if cfg.randomize {
        (rng.range_u16(134, 150) as i32 + (sni_cut_offset as i32)).clamp(112, 176) as u32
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
    choose_cascade_ack_window_with_offset(acked_bytes, cascade_stage, wscale, cfg, 0, rng)
}

#[inline]
pub fn choose_cascade_ack_window_with_offset(
    acked_bytes: u32,
    cascade_stage: u8,
    wscale: u8,
    cfg: &DesyncConfig,
    sni_cut_offset: i8,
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
        let target_sni = if cfg.randomize {
            (rng.range_u16(136, 154) as i32 + (sni_cut_offset as i32)).clamp(120, 176) as u32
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

/// Lossless L3/L4 Byte Budget / Packet Size Distribution (`PSD`) Histogram Shaping (`0` heap allocations):
/// partitions `[start..end)` into gapless TCP sub-MSS slices drawn from a trimodal empirical CDN/HTTP-2
/// encrypted frame distribution (`[61..137 B]`, `[223..509 B]`, `[643..1187 B]`) shifted every `16 KiB`
/// (`epoch = shaped_outbound_bytes >> 14`) so sliding-window KS / KL-divergence & byte-budget trackers
/// observe natural high-entropy multi-modal web traffic with `0` AEAD payload tampering.
#[allow(clippy::too_many_arguments)]
#[inline]
fn partition_range_psd_histogram(
    start: usize,
    end: usize,
    frame_profile: u8,
    epoch_16k: usize,
    randomize: bool,
    id_base: u16,
    rng: &FastRng,
    out: &mut [PayloadSliceSpec; MAX_RAW_SLICES],
) -> Option<usize> {
    // 0 = H2 framing/header block (61..137 B), 1 = Web API/asset chunk (223..509 B), 2 = Media sub-MSS (643..1187 B)
    // Dynamic multi-schedule table switches modal cadence across non-stationary epochs
    const MODAL_SCHEDULES: [[u8; 8]; 3] = [
        [0, 1, 2, 1, 0, 2, 1, 1], // Persona A: H2 Web CDN asset mix
        [0, 1, 0, 1, 2, 1, 0, 1], // Persona B: Interactive API / JSON RPC multiplex
        [1, 2, 1, 0, 2, 2, 1, 0], // Persona C: Chunked media / telemetry stream
    ];
    const DETERMINISTIC_TARGETS: [usize; 3] = [97, 349, 829];

    let sched = &MODAL_SCHEDULES[epoch_16k % MODAL_SCHEDULES.len()];
    let rot = if randomize {
        (rng.range_usize(0, sched.len() - 1) + epoch_16k.wrapping_mul(3)) % sched.len()
    } else {
        epoch_16k.wrapping_mul(3) % sched.len()
    };

    let mut cursor = start;
    let mut n = 0usize;
    while cursor < end && n < MAX_RAW_SLICES {
        let rem = end - cursor;
        let mut mode = sched[(rot + n) % sched.len()] as usize;
        if frame_profile == 0 && mode == 2 {
            // Compact frame profile shifts bulk sub-MSS down to mid-tier CDN chunks
            mode = 1;
        } else if frame_profile == 2 && mode == 0 && n > 0 {
            mode = 1;
        }
        // Subtle 16 KiB epoch drift shifts modal centers smoothly without breaking trimodal realism
        let epoch_shift = (epoch_16k.wrapping_mul(11) % 29) as isize - 14;
        let raw_target = if randomize {
            match mode {
                0 => rng.range_usize(61, 137),
                1 => rng.range_usize(223, 509),
                _ => rng.range_usize(643, 1187),
            }
        } else {
            DETERMINISTIC_TARGETS[mode]
        };
        let target = (raw_target as isize + epoch_shift).clamp(47, 1240) as usize;
        let take = if n + 1 == MAX_RAW_SLICES || rem <= target + 24 {
            rem.min(MAX_RAW_SEGMENT_PAYLOAD)
        } else {
            target.min(rem.saturating_sub(18)).max(23)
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
    plan_client_hello_slicing_with_offset(
        payload_len,
        tls_offset,
        sni_span_in_tls,
        cfg,
        strategy,
        0,
        rng,
    )
}

pub fn plan_client_hello_slicing_with_offset(
    payload_len: usize,
    tls_offset: usize,
    sni_span_in_tls: Option<(usize, usize)>,
    cfg: &DesyncConfig,
    strategy: ConcreteStrategy,
    sni_cut_offset: i8,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let tls_avail = payload_len.checked_sub(tls_offset)?;
    if tls_avail < 80 {
        return None;
    }

    let (mut h1, h2) = compute_hole_bounds_with_offset(
        payload_len,
        tls_offset,
        sni_span_in_tls,
        cfg,
        sni_cut_offset,
        rng,
    )?;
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
                let eff_off = if cfg.randomize {
                    sni_cut_offset as isize
                } else {
                    0
                };
                let raw_mid = (h1 + (h2 - h1) / 2) as isize + eff_off;
                let sni_mid = raw_mid.clamp(
                    (h1 + 1) as isize,
                    (h2.saturating_sub(2).max(h1 + 1)) as isize,
                ) as usize;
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

/// Hybrid Phase-IV (`PostHsMode` + `MicroKnobs`) zero-allocation post-handshake burst planner.
#[inline]
pub fn plan_outbound_burst_shaping_hybrid(
    payload: &[u8],
    cfg: &DesyncConfig,
    hybrid: HybridProfile,
    knobs: MicroKnobs,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    plan_outbound_burst_shaping_hybrid_drift(payload, cfg, hybrid, knobs, 0, rng)
}

/// Hybrid Phase-IV (`PostHsMode` + `MicroKnobs` + `16 KiB` Intra-Flow Temporal Drift) zero-allocation burst planner:
/// supports `PsdHistogramMorph` (lossless L3/L4 trimodal empirical CDN/H2 packet-size distribution shaping),
/// `InorderJitterMorph` (`100%` strictly ascending in-order prime-length slices for Split-TCP PEP + Anti-ETC ML),
/// and `MicroKnobs.frame_profile` distribution morphing (`0=Compact`, `1=BrowserH2Mimic`, `2=HighThroughput`),
/// with smooth `16 KiB` (`shaped_outbound_bytes >> 14`) intra-flow boundary & modal epoch drift.
#[inline]
pub const fn splitmix32(mut x: u32) -> u32 {
    x = x.wrapping_add(0x9E37_79B9);
    x = (x ^ (x >> 16)).wrapping_mul(0x85EB_CA6B);
    x = (x ^ (x >> 13)).wrapping_mul(0xC2B2_AE35);
    x ^ (x >> 16)
}

/// Computes an aperiodic, non-harmonic byte step (`9,216 ..= 42,496 B`, `~9..41.5 KiB`)
/// for the next intra-session morphing epoch so sliding-window ACF / FFT analyzers find zero fixed period.
#[inline]
pub const fn next_aperiodic_epoch_step_bytes(flow_seed: u32, epoch: u16, rtt_ms: u16) -> u32 {
    let h =
        splitmix32(flow_seed ^ ((rtt_ms as u32) << 11) ^ (epoch as u32).wrapping_mul(0x9E37_79B9));
    9_216 + (h % 33_281)
}

/// Computes an aperiodic temporal epoch duration (`4,200 ..= 26,800 ms`) for time-driven intra-flow drift.
#[inline]
pub const fn next_aperiodic_epoch_step_ms(flow_seed: u32, epoch: u16, rtt_ms: u16) -> u64 {
    let h = splitmix32(
        flow_seed.rotate_left(7)
            ^ ((rtt_ms as u32).wrapping_mul(131))
            ^ (epoch as u32).wrapping_mul(0x517C_C1B7),
    );
    4_200 + (h as u64 % 22_601)
}

/// Computes an aperiodic unshaped wire-speed coasting allowance (`278,528 ..= 933,888 B`, `~272..912 KiB`)
/// between active morphing pulses on long-lived (`10+ min`) sessions.
#[inline]
pub const fn next_coasting_window_bytes(flow_seed: u32, pulse_idx: u16) -> u32 {
    let h = splitmix32(flow_seed.rotate_right(9) ^ (pulse_idx as u32).wrapping_mul(0x9E37_79B9));
    278_528 + (h % 655_361)
}

/// Computes an aperiodic re-morphing pulse budget `(18,432..=45,056 B, 14..=32 pkts)`
/// when a long-lived (`10+ min`) session re-engages dynamic PSD shaping.
#[inline]
pub const fn next_remorph_pulse_budget(flow_seed: u32, pulse_idx: u16) -> (u32, u16) {
    let h = splitmix32(flow_seed ^ 0xA5A5_5A5A ^ (pulse_idx as u32).wrapping_mul(0x85EB_CA6B));
    let bytes = 18_432 + (h % 26_625);
    let pkts = 14 + (((h >> 16) as u16) % 19);
    (bytes, pkts)
}

/// Computes an aperiodic idle-to-burst silence threshold (`1,500 ..= 5,200 ms`) after which
/// a quiet WebSocket / MTProto connection wakes up into a freshly rotated PSD persona.
#[inline]
pub const fn next_idle_remorph_gap_ms(flow_seed: u32, pulse_idx: u16, rtt_ms: u16) -> u16 {
    let h = splitmix32(
        flow_seed.rotate_left(13) ^ (rtt_ms as u32) ^ (pulse_idx as u32).wrapping_mul(0xC2B2_AE35),
    );
    1_500 + ((h % 3_701) as u16)
}

/// Dynamically shifts `Phase IV` (`PostHsMode`) and `MicroKnobs` (`frame_profile`, `pace_scale_pct`, `sni_cut_offset`)
/// across dynamic epochs on long-lived sessions while strictly preserving transport invariants (`pep_mode`, `has_tsopt`, `decoy_suppressed`).
#[inline]
pub fn rotate_hybrid_for_dynamic_epoch(
    hybrid: HybridProfile,
    knobs: MicroKnobs,
    flow_seed: u32,
    drift_epoch: u16,
    has_tsopt: bool,
    pep_mode: bool,
    decoy_suppressed: bool,
) -> (HybridProfile, MicroKnobs) {
    let h = splitmix32(flow_seed ^ (drift_epoch as u32).wrapping_mul(0x9E37_79B9));
    let next_post_hs = if pep_mode || hybrid.server_hello_strategy().is_strictly_inorder() {
        if (h & 3) == 0 {
            PostHsMode::InorderJitterMorph
        } else {
            PostHsMode::PsdHistogramMorph
        }
    } else {
        match h % 5 {
            0..=2 => PostHsMode::PsdHistogramMorph,
            3 => PostHsMode::InorderJitterMorph,
            _ => PostHsMode::FollowStrategy(ConcreteStrategy::JitterFrameMorph),
        }
    };
    let rotated_hybrid = HybridProfile::compose(
        hybrid.inbound_strategy(),
        hybrid.server_hello_strategy(),
        hybrid.decoy_mode(),
        next_post_hs,
        hybrid.preset_id(),
    )
    .enforce_invariants(has_tsopt, pep_mode, decoy_suppressed);

    let next_frame_profile = ((knobs.frame_profile() as u32 + 1 + (h & 1)) % 3) as u8;
    let pace_jitter = ((h >> 8) % 25) as i16 - 12;
    let next_pace = (knobs.pace_scale_pct() as i16 + pace_jitter).clamp(55, 220) as u8;
    let cut_delta = (((h >> 16) % 7) as i8) - 3;
    let next_cut = knobs
        .sni_cut_offset()
        .saturating_add(cut_delta)
        .clamp(-12, 24);
    let rotated_knobs = MicroKnobs::pack(
        knobs.synack_win_min(),
        knobs.synack_win_max(),
        next_pace,
        knobs.shaping_budget_kib(),
        knobs.decoy_ttl_margin(),
        next_cut,
        next_frame_profile,
        knobs.jitter_pct(),
    );
    (rotated_hybrid, rotated_knobs)
}

pub fn plan_outbound_burst_shaping_hybrid_drift(
    payload: &[u8],
    cfg: &DesyncConfig,
    hybrid: HybridProfile,
    knobs: MicroKnobs,
    shaped_outbound_bytes: u32,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let epoch = (shaped_outbound_bytes >> 14) as usize;
    plan_outbound_burst_shaping_epoch_drift(payload, cfg, hybrid, knobs, epoch, rng)
}

/// Dynamic epoch-aware outbound burst shaping planner (`0` heap allocations).
pub fn plan_outbound_burst_shaping_epoch_drift(
    payload: &[u8],
    cfg: &DesyncConfig,
    hybrid: HybridProfile,
    knobs: MicroKnobs,
    epoch_idx: usize,
    rng: &FastRng,
) -> Option<SlicingPlan> {
    let payload_len = payload.len();
    let min_thresh = cfg.outbound_split_min_payload.max(48);
    if payload_len < min_thresh {
        return None;
    }

    let epoch_16k = epoch_idx;
    let intra_drift = (epoch_16k.wrapping_mul(7)) % 19;

    match hybrid.post_hs_mode() {
        PostHsMode::PsdHistogramMorph => {
            let strictly_inorder = hybrid.server_hello_strategy().is_strictly_inorder();
            let knob_drift = (knobs.sni_cut_offset().clamp(-4, 12) + 4) as usize;
            let base_cut = 31 + knob_drift + intra_drift;
            let cut1 = if cfg.randomize {
                rng.range_usize(
                    base_cut.min(payload_len / 2),
                    (base_cut + 52).min(payload_len / 2),
                )
                .clamp(19, payload_len - 24)
            } else {
                (base_cut + 12).clamp(19, payload_len - 24)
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
            let n = partition_range_psd_histogram(
                cut1,
                payload_len,
                knobs.frame_profile(),
                epoch_16k,
                cfg.randomize,
                id_base,
                rng,
                &mut temp,
            )?;
            let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
            let raw_count = if strictly_inorder {
                raw_slices[..n].copy_from_slice(&temp[..n]);
                n
            } else {
                order_slices_checkerboard(&temp[..n], &mut raw_slices)
            };
            Some(SlicingPlan {
                strategy: if strictly_inorder {
                    ConcreteStrategy::InorderRecordStep
                } else {
                    ConcreteStrategy::JitterFrameMorph
                },
                seg1_len: cut1,
                seg1_clear_psh: true,
                inject_before_accept: !strictly_inorder,
                pace_slices: true,
                emit_paws_alert: hybrid.uses_paws_teardown(),
                gate_after_slice: 0,
                raw_slices,
                raw_slice_count: raw_count,
                primary_hole_start: cut1 as u16,
            })
        }
        PostHsMode::InorderJitterMorph => {
            let drift = (knobs.sni_cut_offset().clamp(-4, 12) + 4) as usize + intra_drift;
            let cut1 = if cfg.randomize {
                rng.range_usize(
                    (29 + drift).min(payload_len / 2),
                    (73 + drift).min(payload_len / 2),
                )
                .clamp(19, payload_len - 24)
            } else {
                (47 + drift).clamp(19, payload_len - 24)
            };
            let dummy_spec = PayloadSliceSpec {
                start: 0,
                end: 0,
                ip_id_delta: 0,
                keep_psh: false,
            };
            let mut raw_slices = [dummy_spec; MAX_RAW_SLICES];
            let id_base = if cfg.randomize {
                rng.range_u16(1, 9)
            } else {
                1
            };
            let raw_count = partition_range_prime_morph(
                cut1,
                payload_len,
                cfg.randomize,
                id_base,
                rng,
                &mut raw_slices,
            )?;
            // 100% strictly ascending in-order (`inject_before_accept = false`):
            // Seg1 `[0..cut1)` is accepted first by kernel, then prime-morphed `[cut1..end)` slices follow via MicroPacer!
            Some(SlicingPlan {
                strategy: ConcreteStrategy::InorderRecordStep,
                seg1_len: cut1,
                seg1_clear_psh: true,
                inject_before_accept: false,
                pace_slices: true,
                emit_paws_alert: hybrid.uses_paws_teardown(),
                gate_after_slice: 0,
                raw_slices,
                raw_slice_count: raw_count,
                primary_hole_start: cut1 as u16,
            })
        }
        PostHsMode::FollowStrategy(strat) => {
            let eff_profile = ((knobs.frame_profile() as usize + epoch_16k) % 3) as u8;
            let mut plan = if eff_profile == 0 && payload_len >= 180 {
                let mut compact_cfg = cfg.clone();
                compact_cfg.multi_slice_min = compact_cfg.multi_slice_min.clamp(24, 42);
                compact_cfg.multi_slice_max = compact_cfg.multi_slice_max.clamp(56, 88);
                plan_outbound_burst_shaping_payload(payload, &compact_cfg, strat, rng)?
            } else {
                plan_outbound_burst_shaping_payload(payload, cfg, strat, rng)?
            };
            if !hybrid.uses_paws_teardown() {
                plan.emit_paws_alert = false;
            } else if matches!(hybrid.decoy_mode(), DecoyMode::FullTtlPaws) {
                plan.emit_paws_alert = true;
            }
            Some(plan)
        }
    }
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

fn compute_hole_bounds_with_offset(
    payload_len: usize,
    tls_offset: usize,
    sni_span_in_tls: Option<(usize, usize)>,
    cfg: &DesyncConfig,
    sni_cut_offset: i8,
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
            let unshifted_h1 = abs_s.saturating_sub(lead).max(min_seg1);
            let max_sni_h1 = abs_e
                .saturating_sub(3)
                .min(max_h2.saturating_sub(12))
                .max(min_seg1);
            let h1 = (unshifted_h1 as isize + (sni_cut_offset as isize))
                .clamp(min_seg1 as isize, max_sni_h1 as isize) as usize;
            let min_cover_end = abs_e.saturating_add(rng.range_usize(4, 20));
            let h2 = (h1 + desired_len).max(min_cover_end).min(max_h2);
            if h2 > h1 + 8 {
                return Some((h1, h2));
            }
        }
    }

    let jitter = rng.range_usize(0, cfg.hole_jitter * 2);
    let unshifted_base = (tls_offset + cfg.hole_start)
        .saturating_sub(cfg.hole_jitter)
        .saturating_add(jitter);
    let base_h1 = (unshifted_base as isize + (sni_cut_offset as isize))
        .clamp(min_seg1 as isize, (max_h2 - 20) as isize) as usize;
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

    #[test]
    fn test_four_phase_hybrids_inorder_jitter_morph_invariants_and_micro_knobs() {
        let cfg = DesyncConfig::default();
        let rng = FastRng::new();
        let knobs = MicroKnobs::pack(18, 44, 125, 128, 1, 5, 0, 22);
        assert_eq!(knobs.synack_win_min(), 18);
        assert_eq!(knobs.synack_win_max(), 44);
        assert_eq!(knobs.pace_scale_pct(), 125);
        assert_eq!(knobs.shaping_budget_kib(), 128);
        assert_eq!(knobs.decoy_ttl_margin(), 1);
        assert_eq!(knobs.sni_cut_offset(), 5);
        assert_eq!(knobs.frame_profile(), 0);
        assert_eq!(knobs.jitter_pct(), 22);
        assert_eq!(knobs.scale_delay_us(1000), 1250);
        let cfg_rt: MicroKnobsConfig = knobs.into();
        assert_eq!(MicroKnobs::from(cfg_rt), knobs);
        assert_ne!(knobs.digest_u32(), 0);

        // Verify all 24 profiles (12 base + 4 anchors + 8 generative hybrids) roundtrip & obey cross-phase invariants
        let sample_payload = vec![0x42u8; 1360];
        for idx in 0..NUM_PROFILES {
            let hp = HybridProfile::from_profile_index(idx);
            assert_eq!(HybridProfile::from_name(hp.as_str()), Some(hp));
            let win = choose_synack_window_with_knobs(&cfg, 0, hp, knobs, &rng);
            assert!((3..=96).contains(&win));

            let bplan = plan_outbound_burst_shaping_hybrid(&sample_payload, &cfg, hp, knobs, &rng)
                .expect("hybrid burst plan");
            let mut cov = vec![false; sample_payload.len()];
            cov[..bplan.seg1_len].fill(true);
            for s in &bplan.raw_slices[..bplan.raw_slice_count] {
                for slot in &mut cov[s.start..s.end] {
                    *slot = true;
                }
            }
            assert!(cov.iter().all(|&b| b));
        }

        // `hybrid_pep_morph` (idx 12) must emit 100% strictly ascending in-order prime-morphed slices
        let pep_hp = HybridProfile::from_profile_index(12);
        assert!(pep_hp.is_hybrid());
        assert!(!pep_hp.uses_ttl_decoy());
        let pep_plan =
            plan_outbound_burst_shaping_hybrid(&sample_payload, &cfg, pep_hp, knobs, &rng).unwrap();
        assert!(!pep_plan.inject_before_accept);
        assert!(pep_plan.pace_slices);
        let mut cursor = pep_plan.seg1_len;
        for s in &pep_plan.raw_slices[..pep_plan.raw_slice_count] {
            assert_eq!(s.start, cursor, "InorderJitterMorph must have 0 SACK holes");
            cursor = s.end;
        }
        assert_eq!(cursor, sample_payload.len());

        // Cross-phase invariants: No-TSopt must strip FullTtlPaws; PEP mode forces strict in-order; Phase repair isolates phases
        let bng_wide = HybridProfile::from_profile_index(14);
        assert_eq!(bng_wide.as_str(), "hybrid_bng_wide_psd");
        assert!(!bng_wide.uses_ttl_decoy());
        let pep_psd = HybridProfile::from_profile_index(15);
        assert_eq!(pep_psd.as_str(), "hybrid_pep_psd");
        assert!(pep_psd.is_pep_compatible());
        assert_eq!(
            pep_psd
                .enforce_invariants(false, true, false)
                .post_hs_mode(),
            PostHsMode::PsdHistogramMorph
        );
        let gen_pep_nd = HybridProfile::from_profile_index(31);
        assert_eq!(gen_pep_nd.as_str(), "gen_wc_ir_nd_psd");
        assert!(gen_pep_nd.is_pep_compatible());
        assert!(!gen_pep_nd.requires_tsopt());

        let cpe_shield = HybridProfile::from_profile_index(16);
        assert!(cpe_shield.uses_paws_teardown());
        let no_tsopt = cpe_shield.enforce_invariants(false, false, false);
        assert!(!no_tsopt.uses_paws_teardown());
        let no_tsopt_ix = cpe_shield.enforce_invariants(false, false, true);
        assert_eq!(no_tsopt_ix.decoy_mode(), DecoyMode::Disabled);
        let forced_pep = cpe_shield.enforce_invariants(false, true, false);
        assert_eq!(
            forced_pep.server_hello_strategy(),
            ConcreteStrategy::InorderRecordStep
        );
        assert_eq!(forced_pep.post_hs_mode(), PostHsMode::InorderJitterMorph);

        // Phase-Targeted Causal Repair: repairing Phase 3 (H14 decoy overreach) keeps Inbound & ServerHello intact!
        let base_guil = HybridProfile::uniform(ConcreteStrategy::RecordGuillotine);
        let repaired_p3 = base_guil.repair_phase(3, true, false, true);
        assert_eq!(
            repaired_p3.server_hello_strategy(),
            ConcreteStrategy::RecordGuillotine
        );
        assert_eq!(repaired_p3.decoy_mode(), DecoyMode::Disabled);
        let repaired_p4 = HybridProfile::uniform(ConcreteStrategy::SingleHole)
            .repair_phase(4, true, false, false);
        assert_eq!(repaired_p4.inbound_strategy(), ConcreteStrategy::SingleHole);
        assert_eq!(repaired_p4.post_hs_mode(), PostHsMode::PsdHistogramMorph);
        assert_eq!(repaired_p4.to_slug_string(), "gen_sh_sh_bt_psd");

        // Arbitrary generative 4-phase hybrid slug roundtrip + legacy alias compatibility + 16 KiB PSD epoch drift
        let custom_gen = HybridProfile::from_name("gen_wc_rg_bt_psd").expect("parse custom gen_*");
        assert_eq!(custom_gen.preset_id(), 255);
        assert_eq!(custom_gen.to_slug_string(), "gen_wc_rg_bt_psd");
        assert_eq!(
            HybridProfile::from_name("hybrid_cpe_shield"),
            Some(HybridProfile::from_profile_index(16))
        );
        assert_eq!(
            HybridProfile::from_name("hybrid_stealth_h2"),
            Some(HybridProfile::from_profile_index(18))
        );
        assert_eq!(
            HybridProfile::from_name("hybrid_cascade_paws"),
            Some(HybridProfile::from_profile_index(21))
        );
        assert_eq!(
            HybridProfile::from_name("hybrid_inorder_gate"),
            Some(HybridProfile::from_profile_index(23))
        );

        let det_cfg = DesyncConfig {
            randomize: false,
            ..Default::default()
        };
        let psd_ep0 = plan_outbound_burst_shaping_hybrid_drift(
            &sample_payload,
            &det_cfg,
            custom_gen,
            knobs,
            0,
            &rng,
        )
        .expect("PSD epoch 0");
        let psd_ep2 = plan_outbound_burst_shaping_hybrid_drift(
            &sample_payload,
            &det_cfg,
            custom_gen,
            knobs,
            32_768,
            &rng,
        )
        .expect("PSD epoch 2 (32 KiB)");
        assert_ne!(
            psd_ep0.seg1_len, psd_ep2.seg1_len,
            "16 KiB intra-flow epoch drift must shift PSD segmentation boundaries across epochs"
        );
    }
}
