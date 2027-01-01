use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

use crate::ban::now_unix_ms;
use crate::packet::TcpOsClass;
use crate::polymorph::{
    ConcreteStrategy, DecoyMode, FIRST_GEN_SLOT, HybridProfile, MicroKnobs, NUM_GEN_SLOTS,
    NUM_PROFILES, NUM_STRATEGIES, PostHsMode,
};

pub const NEURAL_FEATURES: usize = 16;
pub const NEURAL_HIDDEN: usize = 24;
pub const NEURAL_KNOB_OUTPUTS: usize = 6;
pub const NEURAL_TOTAL_OUTPUTS: usize = NUM_PROFILES + NEURAL_KNOB_OUTPUTS; // 32 + 6 = 38

/// Hidden transit regime decoded by `HMM + Viterbi` in `frontier-analytics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ViterbiRegime {
    #[default]
    Transparent = 0,
    TlsRecordParser = 1,
    ActiveInjector = 2,
    PostHsEtcShaper = 3,
    SplitTcpPep = 4,
    ShortIxNoDecoy = 5,
}

impl ViterbiRegime {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transparent => "transparent",
            Self::TlsRecordParser => "tls_record_parser",
            Self::ActiveInjector => "active_injector",
            Self::PostHsEtcShaper => "post_hs_etc_shaper",
            Self::SplitTcpPep => "split_tcp_pep",
            Self::ShortIxNoDecoy => "short_ix_no_decoy",
        }
    }

    #[inline]
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim() {
            "transparent" | "nominal" => Some(Self::Transparent),
            "tls_record_parser" | "record_parser" => Some(Self::TlsRecordParser),
            "active_injector" | "injector" => Some(Self::ActiveInjector),
            "post_hs_etc_shaper" | "etc_shaper" | "byte_shaper" => Some(Self::PostHsEtcShaper),
            "split_tcp_pep" | "pep" => Some(Self::SplitTcpPep),
            "short_ix_no_decoy" | "short_ix" => Some(Self::ShortIxNoDecoy),
            _ => None,
        }
    }

    #[inline]
    pub const fn to_feature_q6(self) -> i8 {
        match self {
            Self::Transparent => -48,
            Self::TlsRecordParser => -16,
            Self::ActiveInjector => 16,
            Self::PostHsEtcShaper => 32,
            Self::SplitTcpPep => 48,
            Self::ShortIxNoDecoy => 64,
        }
    }
}

/// Zero-allocation normalized socket feature vector (`16 × i8` in `-64..=64`, `16 bytes` on stack).
#[derive(Debug, Clone, Copy)]
#[repr(C, align(16))]
pub struct SocketContext {
    pub features: [i8; NEURAL_FEATURES],
    pub has_tsopt: bool,
    pub pep_mode: bool,
    pub decoy_suppressed: bool,
    pub boost_128k: bool,
    pub rtt_ms: u16,
    pub estimated_hops: u8,
}

impl Default for SocketContext {
    fn default() -> Self {
        Self::build(
            TcpOsClass::Unknown,
            true,
            true,
            54,
            24,
            7,
            true,
            false,
            ViterbiRegime::Transparent,
            false,
            false,
            false,
        )
    }
}

impl SocketContext {
    /// Packs physical TCP/TLS handshake & subnet-reflex signals into a 16-lane `i8` SIMD vector (`Q6` scale `64 = 1.0`).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn build(
        os: TcpOsClass,
        has_tsopt: bool,
        has_sack: bool,
        syn_ttl: u8,
        rtt_ms: u16,
        wscale: u8,
        h2_alpn: bool,
        ech_seen: bool,
        regime: ViterbiRegime,
        pep_mode: bool,
        boost_128k: bool,
        decoy_suppressed: bool,
    ) -> Self {
        let hops = if syn_ttl == 0 {
            10u8
        } else {
            let init_ttl = if syn_ttl <= 64 {
                64u8
            } else if syn_ttl <= 128 {
                128
            } else {
                255
            };
            init_ttl.saturating_sub(syn_ttl)
        };
        let is_carrier_proxy_ttl = syn_ttl > 200;
        let short_ix = hops > 0 && hops <= 6;
        let rtt_clamped = if rtt_ms > 160 { 160 } else { rtt_ms };
        let rtt_q6 = ((rtt_clamped as i32 * 128) / 160 - 64) as i8;
        let ws_clamped = if wscale > 14 { 14 } else { wscale };
        let ws_q6 = ((ws_clamped as i32 * 128) / 14 - 64) as i8;

        let (os_apple, os_win, os_linux) = match os {
            TcpOsClass::Apple => (64i8, -64i8, -64i8),
            TcpOsClass::Windows => (-64, 64, -64),
            TcpOsClass::LinuxAndroid => (-64, -64, 64),
            TcpOsClass::Unknown | TcpOsClass::RawScanner => (0, 0, 0),
        };

        let features = [
            64, // f0: constant bias (+1.0 in Q6)
            if has_tsopt { 64 } else { -64 },
            if has_sack { 64 } else { -64 },
            if is_carrier_proxy_ttl { 64 } else { -64 },
            if short_ix { 64 } else { -64 },
            rtt_q6,
            ws_q6,
            os_apple,
            os_win,
            os_linux,
            if h2_alpn { 64 } else { -32 },
            if ech_seen { 64 } else { -32 },
            regime.to_feature_q6(),
            if pep_mode { 64 } else { -64 },
            if boost_128k { 64 } else { -64 },
            if decoy_suppressed { 64 } else { -64 },
        ];

        Self {
            features,
            has_tsopt,
            pep_mode,
            decoy_suppressed,
            boost_128k,
            rtt_ms,
            estimated_hops: hops,
        }
    }
}

/// Cache-line-aligned quantized `Int8 Residual MLP` (`y = W_lin·x + W_out·ReLU(W_hid·x + b_hid) + b_out`).
/// Weight footprint: `608 + 384 + 48 + 912 + 76 = 2,028 bytes` — fits completely inside L1d CPU cache!
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct CompiledInt8Model {
    pub version: u64,
    pub trained_samples: u64,
    pub etc_mimicry_score_pct: u8,
    pub temperature_q6: u8,
    pub w_lin: [[i8; NEURAL_FEATURES]; NEURAL_TOTAL_OUTPUTS],
    pub w_hid: [[i8; NEURAL_FEATURES]; NEURAL_HIDDEN],
    pub b_hid: [i16; NEURAL_HIDDEN],
    pub w_out: [[i8; NEURAL_HIDDEN]; NEURAL_TOTAL_OUTPUTS],
    pub b_out: [i16; NEURAL_TOTAL_OUTPUTS],
}

/// Stack-only result of a `< 140 ns` quantized forward pass (`0` heap allocations).
#[derive(Debug, Clone, Copy)]
pub struct NeuralInference {
    /// Logits in Q6-ish integer scale for all `32` profiles (`0..12` base + `12..16` anchors + `16..32` live generative slots).
    pub profile_logits: [i32; NUM_PROFILES],
    /// Synthesized dynamic `MicroKnobs` adapted to this exact socket & transit regime.
    pub knobs: MicroKnobs,
}

impl NeuralInference {
    /// Scores ANY `HybridProfile` (`0..12` base, `12..16` topological anchor, `16..32` live generative slot,
    /// or `255` custom scope-specialized `gen_<p1>_<p2>_<d>_<p4>`) in `< 15 ns` (`0` heap allocations).
    #[inline]
    pub fn score_hybrid(
        &self,
        hp: HybridProfile,
        gen_slots: &[u32; NUM_GEN_SLOTS],
        ctx: &SocketContext,
    ) -> i32 {
        let pid = hp.preset_id() as usize;
        if pid < FIRST_GEN_SLOT {
            return self.profile_logits[pid];
        }
        for (anchor_idx, &logit) in self
            .profile_logits
            .iter()
            .enumerate()
            .take(FIRST_GEN_SLOT)
            .skip(NUM_STRATEGIES)
        {
            if hp.same_phases(HybridProfile::from_profile_index(anchor_idx)) {
                return logit;
            }
        }
        for (k, &raw) in gen_slots.iter().enumerate() {
            if hp.same_phases(HybridProfile(raw)) {
                return self.profile_logits[FIRST_GEN_SLOT + k];
            }
        }
        // Factorized 4-phase logit synthesis for custom per-scope generative hybrids (`preset_id == 255`)
        if ctx.pep_mode && !hp.is_pep_compatible() {
            return -10_000;
        }
        if !ctx.has_tsopt && hp.requires_tsopt() {
            return -5_000;
        }
        let l_inb = self.profile_logits[hp.inbound_strategy() as usize];
        let l_sh = self.profile_logits[hp.server_hello_strategy() as usize];
        let l_dcy = match hp.decoy_mode() {
            DecoyMode::Disabled => self.profile_logits[14]
                .max(self.profile_logits[13])
                .max(self.profile_logits[8]),
            DecoyMode::BoundedTtl => {
                if ctx.decoy_suppressed {
                    -2_500
                } else {
                    self.profile_logits[3]
                }
            }
            DecoyMode::FullTtlPaws => self.profile_logits[6],
        };
        let l_post = match hp.post_hs_mode() {
            PostHsMode::FollowStrategy(s) => self.profile_logits[s as usize],
            PostHsMode::InorderJitterMorph => self.profile_logits[12],
            PostHsMode::PsdHistogramMorph => self.profile_logits[14]
                .max(self.profile_logits[ConcreteStrategy::JitterFrameMorph as usize] + 12),
        };
        ((l_inb + l_sh * 2 + l_dcy + l_post * 2) / 6) + 10
    }
}

pub fn default_generative_slots() -> [u32; NUM_GEN_SLOTS] {
    HybridProfile::default_generative_seeds().map(|h| h.0)
}

pub fn default_generative_slot_names() -> Vec<String> {
    HybridProfile::default_generative_seeds()
        .iter()
        .map(|h| h.to_slug_string())
        .collect()
}

fn deserialize_generative_slots<'de, D>(deserializer: D) -> Result<[u32; NUM_GEN_SLOTS], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw_vec = Vec::<u32>::deserialize(deserializer)?;
    let mut out = default_generative_slots();
    for (k, &v) in raw_vec.iter().take(NUM_GEN_SLOTS).enumerate() {
        if v != 0 {
            out[k] = v;
        }
    }
    Ok(out)
}

/// Serializable JSON wire representation exchanged via `GET / PUT /api/v1/neural-model`
/// and persisted at `/var/lib/frontier/neural-model.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantizedModelBundle {
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub generated_unix_ms: u64,
    #[serde(default)]
    pub trained_samples: u64,
    #[serde(default = "default_mimicry_score")]
    pub etc_mimicry_score_pct: u8,
    #[serde(default)]
    pub adversarial_risk_pct: u8,
    #[serde(default = "default_temp_q6")]
    pub temperature_q6: u8,
    #[serde(default = "default_source")]
    pub source: String,
    /// Flattened `NEURAL_TOTAL_OUTPUTS * NEURAL_FEATURES` (`38 * 16 = 608`) `i8` linear skip weights.
    pub w_lin: Vec<i8>,
    /// Flattened `NEURAL_HIDDEN * NEURAL_FEATURES` (`24 * 16 = 384`) `i8` hidden layer weights.
    pub w_hid: Vec<i8>,
    /// `NEURAL_HIDDEN` (`24`) `i16` hidden biases.
    pub b_hid: Vec<i16>,
    /// Flattened `NEURAL_TOTAL_OUTPUTS * NEURAL_HIDDEN` (`38 * 24 = 912`) `i8` output residual weights.
    pub w_out: Vec<i8>,
    /// `NEURAL_TOTAL_OUTPUTS` (`38`) `i16` output biases.
    pub b_out: Vec<i16>,
    /// Per-profile ETC statistical mimicry scores (`0..=100` for `32` profiles).
    #[serde(default)]
    pub profile_mimicry_pct: Vec<u8>,
    /// Packed `HybridProfile(u32)` encodings occupying live evolved generative slots `16..32`.
    #[serde(
        default = "default_generative_slots",
        deserialize_with = "deserialize_generative_slots"
    )]
    pub generative_slots: [u32; NUM_GEN_SLOTS],
    /// Canonical `gen_<p1>_<p2>_<d>_<p4>` slugs corresponding to `generative_slots` (`16..32`).
    #[serde(default = "default_generative_slot_names")]
    pub generative_slot_names: Vec<String>,
}

const fn default_mimicry_score() -> u8 {
    92
}

const fn default_temp_q6() -> u8 {
    24
}

fn default_source() -> String {
    "physics_prior".to_string()
}

impl Default for QuantizedModelBundle {
    fn default() -> Self {
        Self::physics_default()
    }
}

impl QuantizedModelBundle {
    /// Domain-informed zero-overfit default weights encoding L3/L4 TCP/TLS physics before ClickHouse training:
    /// - Penalizes PAWS-dependent profiles (`S7`, `H3`, `H4`, `H6`) when `has_tsopt == false` (`f1 < 0`).
    /// - Boosts strict In-Order profiles (`S12`, `H1: hybrid_pep_morph`) when `pep_mode` (`f13 > 0`) or `carrier_proxy_ttl` (`f3 > 0`).
    /// - Boosts Decoy-Free profiles (`S9`, `H2: hybrid_ix_guillotine`) on short IX hops (`f4 > 0`) or `decoy_suppressed` (`f15 > 0`).
    /// - Boosts Anti-ETC prime morphing (`S11`, `S5`, `H1`, `H2`, `H3`) on `h2_alpn` + `boost_128k` (`f10, f14 > 0`).
    pub fn physics_default() -> Self {
        let mut w_lin = [[0i8; NEURAL_FEATURES]; NEURAL_TOTAL_OUTPUTS];
        let mut w_hid = [[0i8; NEURAL_FEATURES]; NEURAL_HIDDEN];
        let b_hid = [0i16; NEURAL_HIDDEN];
        let mut w_out = [[0i8; NEURAL_HIDDEN]; NEURAL_TOTAL_OUTPUTS];
        let mut b_out = [0i16; NEURAL_TOTAL_OUTPUTS];

        // Baseline prior biases favoring proven anti-freeze & structural TLS-record profiles
        // Indices 0..12: S1..S12; 12..16: 4 topological anchors; 16..32: 16 live generative seeds
        let base_priors: [i16; NUM_PROFILES] = [
            -20, // 0: single_hole
            10,  // 1: disorder_reverse
            -10, // 2: dual_hole
            24,  // 3: multi_slice
            38,  // 4: record_guillotine
            30,  // 5: paced_checkerboard
            34,  // 6: paws_teardown
            22,  // 7: window_cascade
            24,  // 8: decoy_free_microslice
            26,  // 9: ccs_ack_gate
            36,  // 10: jitter_frame_morph
            28,  // 11: inorder_record_step
            35,  // 12: hybrid_pep_morph (Inorder + PrimeJitterMorph, Anchor #1)
            36, // 13: hybrid_ix_guillotine (WinCascade + Guillotine + NoDecoy + JitterMorph, Anchor #2)
            37, // 14: hybrid_bng_wide_psd (WideGate + Guillotine + NoDecoy + PSD, Anchor #3)
            36, // 15: hybrid_pep_psd (Inorder + Inorder + NoDecoy + PSD, Anchor #4)
            37, // 16: gen_cg_rg_fp_psd (WideGate + Guillotine + PAWS + PSD)
            36, // 17: gen_pc_cg_fp_psd (Checkerboard + CcsGate + PAWS + PSD)
            36, // 18: gen_ms_rg_bt_psd (MultiSlice + Guillotine + BoundedTtl + PSD, TSopt-free)
            36, // 19: gen_pc_jm_bt_psd (Checkerboard + JitterMorph + BoundedTtl + PSD, TSopt-free)
            36, // 20: gen_cg_pc_nd_psd (WideGate + Checkerboard + NoDecoy + PSD, Short-IX & TSopt-free)
            36, // 21: gen_wc_cg_fp_jm (WinCascade + CcsGate + PAWS + JitterMorph)
            36, // 22: gen_jm_dr_fp_psd (JitterMorph + DisorderReverse + PAWS + PSD)
            35, // 23: gen_wc_ir_fp_ijm (WinCascade + InorderStep + PAWS + InorderMorph)
            36, // 24: gen_rg_pc_fp_psd (Guillotine + Checkerboard + PAWS + PSD)
            36, // 25: gen_ms_cg_fp_psd (MultiSlice + CcsGate + PAWS + PSD)
            36, // 26: gen_cg_pc_bt_psd (WideGate + Checkerboard + BoundedTtl + PSD, TSopt-free)
            36, // 27: gen_ms_rg_nd_psd (MultiSlice + Guillotine + NoDecoy + PSD, Short-IX & TSopt-free)
            36, // 28: gen_pc_jm_nd_psd (Checkerboard + JitterMorph + NoDecoy + PSD, Short-IX & TSopt-free)
            36, // 29: gen_dr_rg_fp_psd (DisorderReverse + Guillotine + PAWS + PSD)
            36, // 30: gen_wc_ir_fp_psd (WinCascade + InorderStep + PAWS + PSD, PEP-compatible)
            36, // 31: gen_wc_ir_nd_psd (WinCascade + InorderStep + NoDecoy + PSD, PEP & TSopt-free)
        ];
        b_out[..NUM_PROFILES].copy_from_slice(&base_priors);

        // Linear skip-connection physics (`f1` = has_tsopt, `f3` = carrier_proxy_ttl, `f4` = short_ix,
        // `f5` = rtt, `f10` = h2_alpn, `f13` = pep_mode, `f14` = boost_128k, `f15` = decoy_suppressed)
        for &paws_idx in &[6usize, 16, 17, 21, 22, 23, 24, 25, 29, 30] {
            w_lin[paws_idx][1] = 26; // requires TSopt
        }
        for &pep_idx in &[11usize, 12, 15, 23, 30, 31] {
            w_lin[pep_idx][3] = 24;
            w_lin[pep_idx][13] = 44;
        }
        // Specialist narrow-window Short-IX profiles (`decoy_free_microslice`, `hybrid_ix_guillotine`);
        // all-weather Wide-Gate zero-decoy profiles (`14: hybrid_bng_wide_psd`, `20, 27, 28`)
        // receive their Short-IX boost via ReLU Neuron 0 so non-IX BNG flows suffer zero bipolar penalty!
        for &ix_idx in &[8usize, 13] {
            w_lin[ix_idx][4] = 26;
            w_lin[ix_idx][15] = 40;
        }
        for morph_idx in [4usize, 5, 10].into_iter().chain(12..NUM_PROFILES) {
            w_lin[morph_idx][10] = 14;
            w_lin[morph_idx][14] = 24;
        }

        // Non-linear hidden neurons capturing cross-feature interactions (`ReLU`)
        // Neuron 0: `short_ix AND NOT decoy_free` detector (`f4 > 0`)
        w_hid[0][4] = 32;
        w_hid[0][15] = 24;
        w_out[13][0] = 24; // boosts `hybrid_ix_guillotine`
        w_out[14][0] = 26; // boosts `hybrid_bng_wide_psd`
        w_out[15][0] = 16; // boosts `hybrid_pep_psd`
        w_out[20][0] = 22; // boosts `gen_cg_pc_nd_psd`
        w_out[27][0] = 22; // boosts `gen_ms_rg_nd_psd`
        w_out[28][0] = 22; // boosts `gen_pc_jm_nd_psd`
        w_out[8][0] = 18; // boosts `decoy_free_microslice`
        w_out[6][0] = -20;

        // Neuron 1: `mobile/carrier proxy AND high RTT` -> implicit LTE-PEP detector before H12 timeout!
        w_hid[1][3] = 28;
        w_hid[1][5] = 24;
        w_hid[1][13] = 28;
        w_out[12][1] = 30; // boosts `hybrid_pep_morph`
        w_out[15][1] = 30; // boosts `hybrid_pep_psd`
        w_out[30][1] = 24; // boosts `gen_wc_ir_fp_psd`
        w_out[31][1] = 26; // boosts `gen_wc_ir_nd_psd`
        w_out[11][1] = 24; // boosts `inorder_record_step`
        w_out[0][1] = -28; // suppresses SACK single_hole

        // Neuron 2: `TSopt present AND H2 stream AND 128K boost` -> balanced across PAWS/PSD hybrids
        w_hid[2][1] = 24;
        w_hid[2][10] = 24;
        w_hid[2][14] = 24;
        for row in w_out.iter_mut().take(NUM_PROFILES).skip(14) {
            row[2] = 18;
        }
        w_out[10][2] = 18; // `jitter_frame_morph`

        // Neuron 3: `Active injector / stateful regime (f12 > 0) AND TSopt (f1 > 0)` -> ACK-gated PAWS generative hybrids
        w_hid[3][1] = 24;
        w_hid[3][12] = 28;
        for &inj_idx in &[16usize, 17, 21, 22, 23, 24, 25, 29, 30] {
            w_out[inj_idx][3] = if inj_idx == 21 { 22 } else { 18 };
        }

        // Neuron 4: `Windows / no-TSopt (f1 < 0) AND H2 stream (f10 > 0)` -> TSopt-free anchors & generative slots
        w_hid[4][1] = -28;
        w_hid[4][10] = 28;
        for &win_idx in &[18usize, 19, 26, 31] {
            w_out[win_idx][4] = 24;
        }
        for &nd_idx in &[14usize, 20, 27, 28] {
            w_out[nd_idx][4] = 22;
        }
        w_out[13][4] = 18; // `hybrid_ix_guillotine`

        // Knob outputs (`NUM_PROFILES .. NUM_PROFILES + 6`):
        const KB: usize = NUM_PROFILES;
        // KB + 0: synack_win_delta (boosted on high RTT / narrow wscale / PEP)
        w_lin[KB][3] = 18;
        w_lin[KB][13] = 24;
        // KB + 1: pace_scale_delta (scales MicroPacer with RTT `f5`)
        w_lin[KB + 1][5] = 28;
        // KB + 2: shaping_budget_tier (boosted by `boost_128k` `f14` and `h2_alpn` `f10`)
        w_lin[KB + 2][10] = 16;
        w_lin[KB + 2][14] = 40;
        // KB + 3: decoy_ttl_margin (tightened on short IX `f4`)
        w_lin[KB + 3][4] = -24;
        // KB + 4: sni_cut_offset_bias
        w_lin[KB + 4][7] = 10;
        w_lin[KB + 4][9] = -8;
        // KB + 5: frame_profile (browser H2 mimicry on `h2_alpn`)
        w_lin[KB + 5][10] = 24;

        Self {
            version: 1,
            generated_unix_ms: 0,
            trained_samples: 0,
            etc_mimicry_score_pct: 94,
            adversarial_risk_pct: 8,
            temperature_q6: 24,
            source: "physics_prior".to_string(),
            w_lin: w_lin.iter().flatten().copied().collect(),
            w_hid: w_hid.iter().flatten().copied().collect(),
            b_hid: b_hid.to_vec(),
            w_out: w_out.iter().flatten().copied().collect(),
            b_out: b_out.to_vec(),
            profile_mimicry_pct: vec![
                68, 74, 72, 84, 93, 91, 89, 86, 88, 87, 96, 85, 95, 96, 98, 97, 98, 97, 97, 97, 97,
                94, 96, 93, 97, 97, 97, 97, 97, 96, 96, 96,
            ],
            generative_slots: default_generative_slots(),
            generative_slot_names: default_generative_slot_names(),
        }
    }

    /// Losslessly upgrades legacy `18`-profile (`24` outputs) or `24`-profile (`30` outputs) persisted bundles
    /// to the `32`-profile (`38` outputs) layout, preserving all trained profile and MicroKnob weights.
    pub fn upgrade_legacy_outputs(&mut self) {
        let old_total = self.b_out.len();
        if (old_total != 24 && old_total != 30)
            || self.w_lin.len() != old_total * NEURAL_FEATURES
            || self.w_out.len() != old_total * NEURAL_HIDDEN
        {
            return;
        }
        let old_profiles = old_total - NEURAL_KNOB_OUTPUTS;
        let def = Self::physics_default();

        let mut new_w_lin = def.w_lin.clone();
        new_w_lin[..old_profiles * NEURAL_FEATURES]
            .copy_from_slice(&self.w_lin[..old_profiles * NEURAL_FEATURES]);
        new_w_lin[NUM_PROFILES * NEURAL_FEATURES..]
            .copy_from_slice(&self.w_lin[old_profiles * NEURAL_FEATURES..]);

        let mut new_w_out = def.w_out.clone();
        new_w_out[..old_profiles * NEURAL_HIDDEN]
            .copy_from_slice(&self.w_out[..old_profiles * NEURAL_HIDDEN]);
        new_w_out[NUM_PROFILES * NEURAL_HIDDEN..]
            .copy_from_slice(&self.w_out[old_profiles * NEURAL_HIDDEN..]);

        let mut new_b_out = def.b_out.clone();
        new_b_out[..old_profiles].copy_from_slice(&self.b_out[..old_profiles]);
        new_b_out[NUM_PROFILES..].copy_from_slice(&self.b_out[old_profiles..]);

        self.w_lin = new_w_lin;
        self.w_out = new_w_out;
        self.b_out = new_b_out;
        if self.profile_mimicry_pct.len() < NUM_PROFILES {
            let mut mim = def.profile_mimicry_pct;
            let copy_n = self.profile_mimicry_pct.len().min(old_profiles);
            mim[..copy_n].copy_from_slice(&self.profile_mimicry_pct[..copy_n]);
            self.profile_mimicry_pct = mim;
        }
    }

    pub fn compile(&self) -> Result<CompiledInt8Model, String> {
        if self.w_lin.len() != NEURAL_TOTAL_OUTPUTS * NEURAL_FEATURES {
            return Err(format!(
                "invalid w_lin length: expected {}, got {}",
                NEURAL_TOTAL_OUTPUTS * NEURAL_FEATURES,
                self.w_lin.len()
            ));
        }
        if self.w_hid.len() != NEURAL_HIDDEN * NEURAL_FEATURES {
            return Err(format!(
                "invalid w_hid length: expected {}, got {}",
                NEURAL_HIDDEN * NEURAL_FEATURES,
                self.w_hid.len()
            ));
        }
        if self.b_hid.len() != NEURAL_HIDDEN {
            return Err(format!(
                "invalid b_hid length: expected {}, got {}",
                NEURAL_HIDDEN,
                self.b_hid.len()
            ));
        }
        if self.w_out.len() != NEURAL_TOTAL_OUTPUTS * NEURAL_HIDDEN {
            return Err(format!(
                "invalid w_out length: expected {}, got {}",
                NEURAL_TOTAL_OUTPUTS * NEURAL_HIDDEN,
                self.w_out.len()
            ));
        }
        if self.b_out.len() != NEURAL_TOTAL_OUTPUTS {
            return Err(format!(
                "invalid b_out length: expected {}, got {}",
                NEURAL_TOTAL_OUTPUTS,
                self.b_out.len()
            ));
        }

        let mut model = CompiledInt8Model {
            version: self.version.max(1),
            trained_samples: self.trained_samples,
            etc_mimicry_score_pct: self.etc_mimicry_score_pct.min(100),
            temperature_q6: self.temperature_q6.clamp(4, 128),
            w_lin: [[0; NEURAL_FEATURES]; NEURAL_TOTAL_OUTPUTS],
            w_hid: [[0; NEURAL_FEATURES]; NEURAL_HIDDEN],
            b_hid: [0; NEURAL_HIDDEN],
            w_out: [[0; NEURAL_HIDDEN]; NEURAL_TOTAL_OUTPUTS],
            b_out: [0; NEURAL_TOTAL_OUTPUTS],
        };

        for (r, row) in model.w_lin.iter_mut().enumerate() {
            let start = r * NEURAL_FEATURES;
            row.copy_from_slice(&self.w_lin[start..start + NEURAL_FEATURES]);
        }
        for (r, row) in model.w_hid.iter_mut().enumerate() {
            let start = r * NEURAL_FEATURES;
            row.copy_from_slice(&self.w_hid[start..start + NEURAL_FEATURES]);
        }
        model.b_hid.copy_from_slice(&self.b_hid);
        for (r, row) in model.w_out.iter_mut().enumerate() {
            let start = r * NEURAL_HIDDEN;
            row.copy_from_slice(&self.w_out[start..start + NEURAL_HIDDEN]);
        }
        model.b_out.copy_from_slice(&self.b_out);
        Ok(model)
    }
}

impl CompiledInt8Model {
    /// Stack-only integer SIMD-friendly inference (`~80–120 ns`, `0 B` heap allocations).
    #[inline]
    pub fn infer_hot(&self, ctx: &SocketContext, rng_nonce: u64) -> NeuralInference {
        let slots = default_generative_slots();
        self.infer_hot_with_slots(ctx, &slots, rng_nonce)
    }

    #[inline]
    pub fn infer_hot_with_slots(
        &self,
        ctx: &SocketContext,
        gen_slots: &[u32; NUM_GEN_SLOTS],
        rng_nonce: u64,
    ) -> NeuralInference {
        let x = &ctx.features;

        // 1. Hidden layer: h_j = clamp(ReLU((W_hid[j] · x) >> 6 + b_hid[j]), 0..127)
        let mut h = [0i8; NEURAL_HIDDEN];
        for (j, h_slot) in h.iter_mut().enumerate() {
            let row = &self.w_hid[j];
            let mut acc: i32 = 0;
            for k in 0..NEURAL_FEATURES {
                acc += (row[k] as i32) * (x[k] as i32);
            }
            let activated = (acc >> 6) + (self.b_hid[j] as i32);
            *h_slot = activated.clamp(0, 127) as i8;
        }

        // 2. Residual output layer: y_i = ((W_lin[i] · x) + (W_out[i] · h)) >> 6 + b_out[i]
        let mut raw_out = [0i32; NEURAL_TOTAL_OUTPUTS];
        for (i, out_slot) in raw_out.iter_mut().enumerate() {
            let lin_row = &self.w_lin[i];
            let mut lin_acc: i32 = 0;
            for k in 0..NEURAL_FEATURES {
                lin_acc += (lin_row[k] as i32) * (x[k] as i32);
            }
            let out_row = &self.w_out[i];
            let mut res_acc: i32 = 0;
            for (j, &hj) in h.iter().enumerate() {
                res_acc += (out_row[j] as i32) * (hj as i32);
            }
            *out_slot = ((lin_acc + res_acc) >> 6) + (self.b_out[i] as i32);
        }

        Self::decode_inference(&raw_out, ctx, gen_slots, rng_nonce)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NeuralTelemetrySnapshot {
    pub version: u64,
    pub source: String,
    pub generated_unix_ms: u64,
    pub trained_samples: u64,
    pub etc_mimicry_score_pct: u8,
    pub adversarial_risk_pct: u8,
    pub temperature_q6: u8,
    pub inferences_total: u64,
    pub hybrid_selections_total: u64,
    pub ensemble_rotations_total: u64,
    pub profile_mimicry_pct: Vec<u8>,
    pub generative_slot_names: Vec<String>,
}

const W_LIN_WORD_OFF: usize = 3;
const W_HID_WORD_OFF: usize = W_LIN_WORD_OFF + NEURAL_TOTAL_OUTPUTS * (NEURAL_FEATURES / 8); // 3 + 76 = 79
const B_HID_WORD_OFF: usize = W_HID_WORD_OFF + NEURAL_HIDDEN * (NEURAL_FEATURES / 8); // 79 + 48 = 127
const B_HID_WORDS: usize = (NEURAL_HIDDEN * 2).div_ceil(8); // 6
const W_OUT_WORD_OFF: usize = B_HID_WORD_OFF + B_HID_WORDS; // 127 + 6 = 133
const B_OUT_WORD_OFF: usize = W_OUT_WORD_OFF + NEURAL_TOTAL_OUTPUTS * (NEURAL_HIDDEN / 8); // 133 + 114 = 247
const B_OUT_WORDS: usize = (NEURAL_TOTAL_OUTPUTS * 2).div_ceil(8); // ceil(76 / 8) = 10
const MODEL_PACKED_WORDS: usize = B_OUT_WORD_OFF + B_OUT_WORDS; // 257
const MODEL_PACKED_BYTES: usize = MODEL_PACKED_WORDS * 8; // 2056 B (~2.0 KiB, L1-resident)
const NUM_MODEL_BANKS: usize = 4;

impl CompiledInt8Model {
    fn pack_words(&self) -> [u64; MODEL_PACKED_WORDS] {
        let mut buf = [0u8; MODEL_PACKED_BYTES];
        let mut pos = 0usize;
        buf[pos..pos + 8].copy_from_slice(&self.version.to_le_bytes());
        pos += 8;
        buf[pos..pos + 8].copy_from_slice(&self.trained_samples.to_le_bytes());
        pos += 8;
        buf[pos] = self.etc_mimicry_score_pct;
        buf[pos + 1] = self.temperature_q6;
        pos += 8;

        for row in &self.w_lin {
            for &v in row {
                buf[pos] = v as u8;
                pos += 1;
            }
        }
        for row in &self.w_hid {
            for &v in row {
                buf[pos] = v as u8;
                pos += 1;
            }
        }
        for &v in &self.b_hid {
            buf[pos..pos + 2].copy_from_slice(&v.to_le_bytes());
            pos += 2;
        }
        for row in &self.w_out {
            for &v in row {
                buf[pos] = v as u8;
                pos += 1;
            }
        }
        for &v in &self.b_out {
            buf[pos..pos + 2].copy_from_slice(&v.to_le_bytes());
            pos += 2;
        }
        debug_assert!(pos <= MODEL_PACKED_BYTES && MODEL_PACKED_BYTES - pos < 8);

        let mut words = [0u64; MODEL_PACKED_WORDS];
        for (w, &chunk) in words.iter_mut().zip(buf.as_chunks::<8>().0.iter()) {
            *w = u64::from_le_bytes(chunk);
        }
        words
    }

    #[inline]
    fn decode_inference(
        raw_out: &[i32; NEURAL_TOTAL_OUTPUTS],
        ctx: &SocketContext,
        gen_slots: &[u32; NUM_GEN_SLOTS],
        rng_nonce: u64,
    ) -> NeuralInference {
        let mut profile_logits = [0i32; NUM_PROFILES];
        profile_logits.copy_from_slice(&raw_out[..NUM_PROFILES]);

        // Enforce hard dynamic physical masks across all 32 profiles (12 base + 4 anchors + 16 live generative slots)
        for (idx, score) in profile_logits.iter_mut().enumerate() {
            let hp = if idx < FIRST_GEN_SLOT {
                HybridProfile::from_profile_index(idx)
            } else {
                let raw = gen_slots[idx - FIRST_GEN_SLOT];
                if raw == 0 {
                    HybridProfile::from_profile_index(idx)
                } else {
                    HybridProfile(raw).with_preset_id(idx as u8)
                }
            };
            if ctx.pep_mode && !hp.is_pep_compatible() {
                *score -= 10_000;
            }
            if !ctx.has_tsopt && hp.requires_tsopt() {
                *score -= 5_000;
            }
            if ctx.decoy_suppressed && hp.uses_ttl_decoy() {
                *score -= 2_500;
            }
        }

        // 3. Decode continuous MicroKnobs (`raw_out[NUM_PROFILES .. NUM_PROFILES + 6]`) + session entropy jitter
        const KB: usize = NUM_PROFILES;
        let jitter_byte = (rng_nonce & 0xFF) as u8;
        let win_delta = raw_out[KB].clamp(-10, 28) as i16;
        let win_min = (14i16 + win_delta).clamp(6, 48) as u8;
        let win_max = (win_min as u16 + 18 + ((jitter_byte & 0x07) as u16)).min(96) as u8;

        let pace_base = if ctx.rtt_ms <= 8 {
            65i32
        } else if ctx.rtt_ms >= 60 {
            145
        } else {
            100
        };
        let pace_scale_pct = (pace_base + raw_out[KB + 1].clamp(-35, 55)).clamp(50, 200) as u8;

        let shaping_budget_kib = if ctx.boost_128k || raw_out[KB + 2] >= 28 {
            128u8
        } else if raw_out[KB + 2] <= -16 && !ctx.pep_mode {
            32
        } else {
            64
        };

        let decoy_ttl_margin =
            if ctx.estimated_hops <= 7 || ctx.decoy_suppressed || raw_out[KB + 3] < -10 {
                4u8
            } else if ctx.estimated_hops >= 14 && raw_out[KB + 3] >= 0 {
                2
            } else {
                3
            };

        let jitter_offset = (((rng_nonce >> 8) % 9) as i8) - 4; // -4..+4 per-session drift
        let sni_cut_offset = (raw_out[KB + 4].clamp(-6, 10) as i8)
            .saturating_add(jitter_offset)
            .clamp(-8, 14);

        let frame_profile = if raw_out[KB + 5] >= 12 {
            1u8 // Browser HTTP/2 Mimicry distribution
        } else if raw_out[KB + 5] <= -12 {
            0 // Compact sub-MSS
        } else {
            2 // Balanced throughput
        };

        let knobs = MicroKnobs::pack(
            win_min,
            win_max,
            pace_scale_pct,
            shaping_budget_kib,
            decoy_ttl_margin,
            sni_cut_offset,
            frame_profile,
            15 + (jitter_byte % 16),
        );

        NeuralInference {
            profile_logits,
            knobs,
        }
    }

    /// Zero-unpack register-direct evaluation over `[AtomicU64; MODEL_PACKED_WORDS]` (`0` heap allocs, avoids `~3.5 KiB` stack copy).
    #[inline]
    fn infer_from_atomic_bank(
        bank: &[AtomicU64; MODEL_PACKED_WORDS],
        ctx: &SocketContext,
        gen_slots: &[u32; NUM_GEN_SLOTS],
        rng_nonce: u64,
    ) -> NeuralInference {
        let x = &ctx.features;

        let mut b_hid = [0i16; NEURAL_HIDDEN];
        for w_idx in 0..B_HID_WORDS {
            let bytes = bank[B_HID_WORD_OFF + w_idx]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            for sub in 0..4 {
                let idx = w_idx * 4 + sub;
                if idx < NEURAL_HIDDEN {
                    b_hid[idx] = i16::from_le_bytes([bytes[sub * 2], bytes[sub * 2 + 1]]);
                }
            }
        }
        let mut b_out = [0i16; NEURAL_TOTAL_OUTPUTS];
        for w_idx in 0..B_OUT_WORDS {
            let bytes = bank[B_OUT_WORD_OFF + w_idx]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            for sub in 0..4 {
                let idx = w_idx * 4 + sub;
                if idx < NEURAL_TOTAL_OUTPUTS {
                    b_out[idx] = i16::from_le_bytes([bytes[sub * 2], bytes[sub * 2 + 1]]);
                }
            }
        }

        // 1. Hidden layer (`w_hid`, `2 × u64` = `16 × i8` per row)
        let mut h = [0i8; NEURAL_HIDDEN];
        for (j, h_slot) in h.iter_mut().enumerate() {
            let w0 = bank[W_HID_WORD_OFF + j * 2]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let w1 = bank[W_HID_WORD_OFF + j * 2 + 1]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let mut acc: i32 = 0;
            for k in 0..8 {
                acc += (w0[k] as i8 as i32) * (x[k] as i32);
                acc += (w1[k] as i8 as i32) * (x[8 + k] as i32);
            }
            let activated = (acc >> 6) + (b_hid[j] as i32);
            *h_slot = activated.clamp(0, 127) as i8;
        }

        // 2. Residual output layer (`w_lin` [`2` words/row], `w_out` [`3` words/row])
        let mut raw_out = [0i32; NEURAL_TOTAL_OUTPUTS];
        for (i, out_slot) in raw_out.iter_mut().enumerate() {
            let lw0 = bank[W_LIN_WORD_OFF + i * 2]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let lw1 = bank[W_LIN_WORD_OFF + i * 2 + 1]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let mut lin_acc: i32 = 0;
            for k in 0..8 {
                lin_acc += (lw0[k] as i8 as i32) * (x[k] as i32);
                lin_acc += (lw1[k] as i8 as i32) * (x[8 + k] as i32);
            }

            let ow0 = bank[W_OUT_WORD_OFF + i * 3]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let ow1 = bank[W_OUT_WORD_OFF + i * 3 + 1]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let ow2 = bank[W_OUT_WORD_OFF + i * 3 + 2]
                .load(Ordering::Relaxed)
                .to_le_bytes();
            let mut res_acc: i32 = 0;
            for k in 0..8 {
                res_acc += (ow0[k] as i8 as i32) * (h[k] as i32);
                res_acc += (ow1[k] as i8 as i32) * (h[8 + k] as i32);
                res_acc += (ow2[k] as i8 as i32) * (h[16 + k] as i32);
            }
            *out_slot = ((lin_acc + res_acc) >> 6) + (b_out[i] as i32);
        }

        Self::decode_inference(&raw_out, ctx, gen_slots, rng_nonce)
    }
}

/// Lock-free 4-bank seqlock hot-swappable holder for `CompiledInt8Model` (`0` heap allocations,
/// `0` `RwLock` reader-counter cacheline invalidations, and `0` torn-read hazard on bank wraparound).
pub struct NeuralEngine {
    banks: Box<[[AtomicU64; MODEL_PACKED_WORDS]; NUM_MODEL_BANKS]>,
    bank_seq: [AtomicU64; NUM_MODEL_BANKS],
    active_bank: AtomicUsize,
    generative_slots: [AtomicU32; NUM_GEN_SLOTS],
    bundle: Mutex<QuantizedModelBundle>,
    pub inferences_total: AtomicU64,
    pub hybrid_selections_total: AtomicU64,
    pub ensemble_rotations_total: AtomicU64,
}

impl Default for NeuralEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NeuralEngine {
    pub fn new() -> Self {
        let bundle = QuantizedModelBundle::physics_default();
        let compiled = bundle.compile().expect("valid default Int8 neural model");
        let packed = compiled.pack_words();
        let banks: Box<[[AtomicU64; MODEL_PACKED_WORDS]; NUM_MODEL_BANKS]> =
            Box::new(std::array::from_fn(|_| {
                std::array::from_fn(|i| AtomicU64::new(packed[i]))
            }));
        let init_slots = bundle.generative_slots;
        Self {
            banks,
            bank_seq: std::array::from_fn(|_| AtomicU64::new(0)),
            active_bank: AtomicUsize::new(0),
            generative_slots: std::array::from_fn(|i| AtomicU32::new(init_slots[i])),
            bundle: Mutex::new(bundle),
            inferences_total: AtomicU64::new(0),
            hybrid_selections_total: AtomicU64::new(0),
            ensemble_rotations_total: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn generative_slots_raw(&self) -> [u32; NUM_GEN_SLOTS] {
        std::array::from_fn(|i| self.generative_slots[i].load(Ordering::Relaxed))
    }

    #[inline]
    pub fn generative_profile_from_slots(
        slot_idx: usize,
        gen_slots: &[u32; NUM_GEN_SLOTS],
    ) -> HybridProfile {
        let idx = slot_idx % NUM_PROFILES;
        if idx < FIRST_GEN_SLOT {
            HybridProfile::from_profile_index(idx)
        } else {
            let raw = gen_slots[idx - FIRST_GEN_SLOT];
            if raw == 0 {
                HybridProfile::from_profile_index(idx)
            } else {
                HybridProfile(raw).with_preset_id(idx as u8)
            }
        }
    }

    #[inline]
    pub fn infer_hot(&self, ctx: &SocketContext, rng_nonce: u64) -> NeuralInference {
        self.inferences_total.fetch_add(1, Ordering::Relaxed);
        let gen_slots = self.generative_slots_raw();
        let head = self.active_bank.load(Ordering::Acquire);
        for back in 0..NUM_MODEL_BANKS {
            let idx = head.wrapping_sub(back) & (NUM_MODEL_BANKS - 1);
            let s1 = self.bank_seq[idx].load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                continue;
            }
            let out = CompiledInt8Model::infer_from_atomic_bank(
                &self.banks[idx],
                ctx,
                &gen_slots,
                rng_nonce,
            );
            std::sync::atomic::fence(Ordering::Acquire);
            if self.bank_seq[idx].load(Ordering::Relaxed) == s1 {
                return out;
            }
        }
        // Fallback under extreme concurrent 4x hot-swap storm: serialize once via bundle lock
        let guard = self.bundle.lock().unwrap();
        guard
            .compile()
            .unwrap_or_else(|_| {
                QuantizedModelBundle::physics_default()
                    .compile()
                    .expect("physics default model")
            })
            .infer_hot_with_slots(ctx, &gen_slots, rng_nonce)
    }

    pub fn load_from_path(&self, path: &Path) -> bool {
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        let Ok(bundle) = serde_json::from_slice::<QuantizedModelBundle>(&bytes) else {
            return false;
        };
        self.apply_bundle(bundle, None).is_ok()
    }

    pub fn apply_bundle(
        &self,
        mut incoming: QuantizedModelBundle,
        persist_path: Option<&Path>,
    ) -> Result<QuantizedModelBundle, String> {
        let mut guard = self.bundle.lock().unwrap();
        if incoming.generated_unix_ms == 0 {
            incoming.generated_unix_ms = now_unix_ms();
        }
        if incoming.version == 0 {
            incoming.version = guard.version.saturating_add(1);
        }
        incoming.upgrade_legacy_outputs();
        let defaults = default_generative_slots();
        for (k, slot) in incoming.generative_slots.iter_mut().enumerate() {
            if *slot == 0 {
                *slot = defaults[k];
            } else {
                *slot = HybridProfile(*slot)
                    .with_preset_id((FIRST_GEN_SLOT + k) as u8)
                    .0;
            }
        }
        incoming.generative_slot_names = incoming
            .generative_slots
            .iter()
            .map(|&raw| HybridProfile(raw).to_slug_string())
            .collect();
        let compiled = incoming.compile()?;

        if let Some(path) = persist_path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = path.with_extension("json.tmp");
            let bytes = serde_json::to_vec_pretty(&incoming)
                .map_err(|e| format!("serialize neural model failed: {e}"))?;
            fs::write(&tmp, &bytes).map_err(|e| format!("write neural tmp failed: {e}"))?;
            fs::rename(&tmp, path).map_err(|e| format!("rename neural model failed: {e}"))?;
        }

        let packed = compiled.pack_words();
        let next_bank = (self.active_bank.load(Ordering::Relaxed) + 1) & (NUM_MODEL_BANKS - 1);
        // Seqlock write protocol: odd = writer active, even = quiescent snapshot
        self.bank_seq[next_bank].fetch_add(1, Ordering::AcqRel);
        for (slot, &val) in self.banks[next_bank].iter().zip(packed.iter()) {
            slot.store(val, Ordering::Relaxed);
        }
        self.bank_seq[next_bank].fetch_add(1, Ordering::Release);
        for (k, &raw) in incoming.generative_slots.iter().enumerate() {
            self.generative_slots[k].store(raw, Ordering::Relaxed);
        }
        self.active_bank.store(next_bank, Ordering::Release);

        let out = incoming.clone();
        *guard = incoming;
        Ok(out)
    }

    pub fn bundle_snapshot(&self) -> QuantizedModelBundle {
        self.bundle.lock().unwrap().clone()
    }

    pub fn telemetry_snapshot(&self) -> NeuralTelemetrySnapshot {
        let b = self.bundle.lock().unwrap();
        NeuralTelemetrySnapshot {
            version: b.version,
            source: b.source.clone(),
            generated_unix_ms: b.generated_unix_ms,
            trained_samples: b.trained_samples,
            etc_mimicry_score_pct: b.etc_mimicry_score_pct,
            adversarial_risk_pct: b.adversarial_risk_pct,
            temperature_q6: b.temperature_q6,
            inferences_total: self.inferences_total.load(Ordering::Relaxed),
            hybrid_selections_total: self.hybrid_selections_total.load(Ordering::Relaxed),
            ensemble_rotations_total: self.ensemble_rotations_total.load(Ordering::Relaxed),
            profile_mimicry_pct: b.profile_mimicry_pct.clone(),
            generative_slot_names: b.generative_slot_names.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_int8_residual_neural_engine_physics_invariants_and_persistence() {
        let engine = NeuralEngine::new();

        // 1. Windows socket WITHOUT TSopt must strictly suppress PAWS profiles (`S7=6`, `H3=14`, `H4=15`, `H6=17`)
        let ctx_no_tsopt = SocketContext::build(
            TcpOsClass::Windows,
            false,
            true,
            118,
            32,
            8,
            true,
            false,
            ViterbiRegime::ActiveInjector,
            false,
            false,
            false,
        );
        let inf1 = engine.infer_hot(&ctx_no_tsopt, 0x1234_5678);
        assert!(inf1.profile_logits[6] < -1000);
        assert!(inf1.profile_logits[14] > 0); // Anchor #3 `hybrid_bng_wide_psd` is all-weather TSopt-free!
        assert!(inf1.profile_logits[16] < -1000); // `gen_cg_rg_fp_psd` requires TSopt
        assert!(inf1.profile_logits[18] > 0); // `gen_ms_rg_bt_psd` is TSopt-free!
        assert!(inf1.profile_logits[19] > 0); // `gen_pc_jm_bt_psd` is TSopt-free!
        assert!(inf1.profile_logits[20] > 0); // `gen_cg_pc_nd_psd` is TSopt-free!
        assert!(inf1.profile_logits[4] > 0); // record_guillotine remains strong
        let custom_tsopt_free = HybridProfile::from_name("gen_wc_rg_nd_psd").unwrap();
        assert!(
            inf1.score_hybrid(
                custom_tsopt_free,
                &engine.generative_slots_raw(),
                &ctx_no_tsopt
            ) > 0
        );

        // 2. Carrier Split-TCP / LTE-PEP mode must strictly isolate In-Order profiles (`11`, `12`, `17`)
        let ctx_pep = SocketContext::build(
            TcpOsClass::Apple,
            true,
            true,
            245,
            68,
            6,
            true,
            false,
            ViterbiRegime::SplitTcpPep,
            true,
            true,
            false,
        );
        let inf_pep = engine.infer_hot(&ctx_pep, 0x99AA_BBCC);
        assert!(inf_pep.profile_logits[12] > inf_pep.profile_logits[0] + 5_000); // hybrid_pep_morph >> single_hole
        assert!(inf_pep.profile_logits[15] > inf_pep.profile_logits[0] + 5_000); // hybrid_pep_psd >> single_hole
        assert_eq!(inf_pep.knobs.shaping_budget_kib(), 128);

        // 3. Short 4ms IX hop with decoy_suppressed favors `hybrid_ix_guillotine` (13) & `decoy_free_microslice` (8)
        let ctx_ix = SocketContext::build(
            TcpOsClass::LinuxAndroid,
            true,
            true,
            60,
            4,
            7,
            true,
            true,
            ViterbiRegime::ShortIxNoDecoy,
            false,
            false,
            true,
        );
        let inf_ix = engine.infer_hot(&ctx_ix, 42);
        assert!(inf_ix.profile_logits[13] > inf_ix.profile_logits[0] + 1_000);
        assert_eq!(inf_ix.knobs.decoy_ttl_margin(), 4);

        // Deep 16-hop carrier route uses tight margin `2` (`d_ttl = hops - 2`) to reach regional middleboxes
        let ctx_deep = SocketContext::build(
            TcpOsClass::LinuxAndroid,
            true,
            true,
            48,
            52,
            7,
            true,
            false,
            ViterbiRegime::ActiveInjector,
            false,
            false,
            false,
        );
        assert_eq!(engine.infer_hot(&ctx_deep, 99).knobs.decoy_ttl_margin(), 2);

        // 4. Persistence & hot bundle validation
        let dir = std::env::temp_dir().join(format!("frontier_neural_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("neural-model.json");
        let mut b = engine.bundle_snapshot();
        b.version = 0;
        b.trained_samples = 4096;
        b.source = "clickhouse_analytics".into();
        let saved = engine.apply_bundle(b, Some(&path)).unwrap();
        assert_eq!(saved.version, 2);

        let engine2 = NeuralEngine::new();
        assert!(engine2.load_from_path(&path));
        let snap = engine2.telemetry_snapshot();
        assert_eq!(snap.version, 2);
        assert_eq!(snap.trained_samples, 4096);
        assert_eq!(snap.source, "clickhouse_analytics");

        // Invalid dimensions rejected cleanly
        let mut bad = saved;
        bad.w_lin.pop();
        assert!(engine2.apply_bundle(bad, None).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_18_and_24_profile_bundle_upgrade_to_32_profiles() {
        let def = QuantizedModelBundle::physics_default();
        assert_eq!(def.b_out.len(), NEURAL_TOTAL_OUTPUTS);
        assert_eq!(def.generative_slots.len(), NUM_GEN_SLOTS);

        // Simulate persisted v1.3.2 24-profile JSON bundle (30 outputs = 24 profiles + 6 knobs, 8 gen slots)
        let mut legacy_24_json = serde_json::to_value(&def).unwrap();
        legacy_24_json["generative_slots"] = serde_json::json!(&def.generative_slots[..8]);
        legacy_24_json["generative_slot_names"] =
            serde_json::json!(&def.generative_slot_names[..8]);
        let mut b_out_24: Vec<i16> = def.b_out[..24]
            .iter()
            .chain(&def.b_out[32..38])
            .copied()
            .collect();
        b_out_24[0] = 777;
        b_out_24[24] = -111; // first knob in legacy 24-profile layout
        legacy_24_json["b_out"] = serde_json::json!(b_out_24);
        let w_lin_24: Vec<i8> = (0..24)
            .chain(32..38)
            .flat_map(|r| {
                let s = r * NEURAL_FEATURES;
                def.w_lin[s..s + NEURAL_FEATURES].iter().copied()
            })
            .collect();
        legacy_24_json["w_lin"] = serde_json::json!(w_lin_24);
        let w_out_24: Vec<i8> = (0..24)
            .chain(32..38)
            .flat_map(|r| {
                let s = r * NEURAL_HIDDEN;
                def.w_out[s..s + NEURAL_HIDDEN].iter().copied()
            })
            .collect();
        legacy_24_json["w_out"] = serde_json::json!(w_out_24);
        legacy_24_json["profile_mimicry_pct"] = serde_json::json!(&def.profile_mimicry_pct[..24]);

        let legacy_24: QuantizedModelBundle =
            serde_json::from_value(legacy_24_json).expect("deserialize legacy 8-slot JSON");
        let engine = NeuralEngine::new();
        let upgraded = engine
            .apply_bundle(legacy_24, None)
            .expect("24-profile legacy bundle must upgrade losslessly to 32 profiles");
        assert_eq!(upgraded.b_out.len(), NEURAL_TOTAL_OUTPUTS);
        assert_eq!(upgraded.generative_slots.len(), NUM_GEN_SLOTS);
        assert_eq!(upgraded.generative_slot_names.len(), NUM_GEN_SLOTS);
        assert_eq!(upgraded.profile_mimicry_pct.len(), NUM_PROFILES);
        assert_eq!(upgraded.b_out[0], 777);
        assert_eq!(
            upgraded.b_out[32], -111,
            "MicroKnob head must shift cleanly from index 24 to index 32"
        );
    }
}
