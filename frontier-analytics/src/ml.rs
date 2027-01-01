use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::adversarial::run_adversarial_simulation;
use crate::models::{
    ALL_PROFILES, CarrierRegimeReport, FIRST_GEN_SLOT, ForensicChRow, NUM_GEN_SLOTS, NUM_PROFILES,
    NUM_STRATEGIES, ParsedHybrid4Phase, default_generative_slots_u32, is_effective_failure_event,
    is_ok_kind, is_scanner_kind, parse_hybrid_4phase, profile_index_from_name,
};
use crate::viterbi::regime_index_from_name;

pub const NEURAL_FEATURES: usize = 16;
pub const NEURAL_HIDDEN: usize = 24;
pub const NEURAL_KNOB_OUTPUTS: usize = 6;
pub const NEURAL_TOTAL_OUTPUTS: usize = NUM_PROFILES + NEURAL_KNOB_OUTPUTS; // 32 + 6 = 38

const STRUCTURAL_MIMICRY_PRIORS: [u8; NUM_PROFILES] = [
    68, // 0: single_hole
    74, // 1: disorder_reverse
    72, // 2: dual_hole
    84, // 3: multi_slice
    93, // 4: record_guillotine
    91, // 5: paced_checkerboard
    89, // 6: paws_teardown
    86, // 7: window_cascade
    88, // 8: decoy_free_microslice
    87, // 9: ccs_ack_gate
    96, // 10: jitter_frame_morph
    85, // 11: inorder_record_step
    95, // 12: hybrid_pep_morph (Anchor #1)
    96, // 13: hybrid_ix_guillotine (Anchor #2)
    98, // 14: hybrid_bng_wide_psd (Anchor #3)
    97, // 15: hybrid_pep_psd (Anchor #4)
    98, // 16: gen_cg_rg_fp_psd (evolved slot #1)
    97, // 17: gen_pc_cg_fp_psd (evolved slot #2)
    97, // 18: gen_ms_rg_bt_psd (evolved slot #3, TSopt-free)
    97, // 19: gen_pc_jm_bt_psd (evolved slot #4, TSopt-free)
    97, // 20: gen_cg_pc_nd_psd (evolved slot #5, Short-IX & TSopt-free)
    94, // 21: gen_wc_cg_fp_jm (evolved slot #6)
    96, // 22: gen_jm_dr_fp_psd (evolved slot #7, High-Entropy)
    93, // 23: gen_wc_ir_fp_ijm (evolved slot #8, PEP-compatible)
    97, // 24: gen_rg_pc_fp_psd (evolved slot #9)
    97, // 25: gen_ms_cg_fp_psd (evolved slot #10)
    97, // 26: gen_cg_pc_bt_psd (evolved slot #11, TSopt-free)
    97, // 27: gen_ms_rg_nd_psd (evolved slot #12, Short-IX & TSopt-free)
    96, // 28: gen_pc_jm_nd_psd (evolved slot #13, Short-IX & TSopt-free)
    96, // 29: gen_dr_rg_fp_psd (evolved slot #14, High-Entropy)
    95, // 30: gen_wc_ir_fp_psd (evolved slot #15, PEP-compatible)
    96, // 31: gen_wc_ir_nd_psd (evolved slot #16, PEP & TSopt-free)
];

fn deserialize_generative_slots_u32<'de, D>(
    deserializer: D,
) -> Result<[u32; NUM_GEN_SLOTS], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw_vec = Vec::<u32>::deserialize(deserializer)?;
    let mut out = default_generative_slots_u32();
    for (k, &v) in raw_vec.iter().take(NUM_GEN_SLOTS).enumerate() {
        if v != 0 {
            out[k] = v;
        }
    }
    Ok(out)
}

/// Wire-compatible JSON bundle pushed via `PUT /api/v1/neural-model` to `frontier`.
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
    pub w_lin: Vec<i8>,
    pub w_hid: Vec<i8>,
    pub b_hid: Vec<i16>,
    pub w_out: Vec<i8>,
    pub b_out: Vec<i16>,
    #[serde(default)]
    pub profile_mimicry_pct: Vec<u8>,
    #[serde(
        default = "default_generative_slots_u32",
        deserialize_with = "deserialize_generative_slots_u32"
    )]
    pub generative_slots: [u32; NUM_GEN_SLOTS],
    #[serde(default = "default_generative_slot_names")]
    pub generative_slot_names: Vec<String>,
}

pub fn default_generative_slot_names() -> Vec<String> {
    ALL_PROFILES[FIRST_GEN_SLOT..NUM_PROFILES]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

const fn default_mimicry_score() -> u8 {
    94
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
    pub fn physics_default() -> Self {
        let mut w_lin = [[0i8; NEURAL_FEATURES]; NEURAL_TOTAL_OUTPUTS];
        let mut w_hid = [[0i8; NEURAL_FEATURES]; NEURAL_HIDDEN];
        let b_hid = [0i16; NEURAL_HIDDEN];
        let mut w_out = [[0i8; NEURAL_HIDDEN]; NEURAL_TOTAL_OUTPUTS];
        let mut b_out = [0i16; NEURAL_TOTAL_OUTPUTS];

        let base_priors: [i16; NUM_PROFILES] = [
            -20, 10, -10, 24, 38, 30, 34, 22, 24, 26, 36, 28, 35, 36, 37, 36, 37, 36, 36, 36, 36,
            36, 36, 35, 36, 36, 36, 36, 36, 36, 35, 35,
        ];
        b_out[..NUM_PROFILES].copy_from_slice(&base_priors);

        for &paws_idx in &[6usize, 16, 17, 21, 22, 23, 24, 25, 29, 30] {
            w_lin[paws_idx][1] = 26;
        }
        for &pep_idx in &[11usize, 12, 15, 23, 30, 31] {
            w_lin[pep_idx][3] = 24;
            w_lin[pep_idx][13] = 44;
        }
        for &ix_idx in &[8usize, 13, 20, 27, 28] {
            w_lin[ix_idx][4] = 26;
            w_lin[ix_idx][15] = 40;
        }
        for &morph_idx in &[
            4usize, 5, 10, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
            30, 31,
        ] {
            w_lin[morph_idx][10] = 14;
            w_lin[morph_idx][14] = 24;
        }

        w_hid[0][4] = 32;
        w_hid[0][15] = 24;
        w_out[13][0] = 24;
        w_out[14][0] = 26;
        w_out[15][0] = 16;
        w_out[20][0] = 22;
        w_out[27][0] = 22;
        w_out[28][0] = 20;
        w_out[8][0] = 18;
        w_out[6][0] = -20;

        w_hid[1][3] = 28;
        w_hid[1][5] = 24;
        w_hid[1][13] = 28;
        w_out[12][1] = 30;
        w_out[15][1] = 30;
        w_out[30][1] = 24;
        w_out[31][1] = 26;
        w_out[11][1] = 24;
        w_out[0][1] = -28;

        w_hid[2][1] = 24;
        w_hid[2][10] = 24;
        w_hid[2][14] = 24;
        for &g_idx in &[
            14usize, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        ] {
            w_out[g_idx][2] = 18;
        }
        w_out[10][2] = 18;

        w_hid[3][1] = 24;
        w_hid[3][12] = 28;
        for &inj_idx in &[16usize, 17, 21, 22, 23, 24, 25, 29, 30] {
            w_out[inj_idx][3] = 18;
        }
        w_out[21][3] = 22;

        w_hid[4][1] = -28;
        w_hid[4][10] = 28;
        for &nots_idx in &[18usize, 19, 20, 26, 27, 28, 31] {
            w_out[nots_idx][4] = 22;
        }
        w_out[14][4] = 22;
        w_out[13][4] = 18;

        const KB: usize = NUM_PROFILES;
        w_lin[KB][3] = 18;
        w_lin[KB][13] = 24;
        w_lin[KB + 1][5] = 28;
        w_lin[KB + 2][10] = 16;
        w_lin[KB + 2][14] = 40;
        w_lin[KB + 3][4] = -24;
        w_lin[KB + 4][7] = 10;
        w_lin[KB + 4][9] = -8;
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
            profile_mimicry_pct: STRUCTURAL_MIMICRY_PRIORS.to_vec(),
            generative_slots: default_generative_slots_u32(),
            generative_slot_names: default_generative_slot_names(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileMimicryRow {
    pub profile: String,
    pub mimicry_pct: u8,
    pub share_pct: f64,
    pub samples: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MlStatusReport {
    pub model_version: u64,
    pub source: String,
    pub generated_unix_ms: u64,
    pub trained_samples: u64,
    pub etc_mimicry_score_pct: u8,
    #[serde(default)]
    pub adversarial_risk_pct: u8,
    #[serde(default)]
    pub evasion_score_pct: u8,
    pub monoculture_hhi_pct: u8,
    pub change_points_applied: usize,
    pub last_push_ms: u64,
    pub last_push_error: Option<String>,
    #[serde(default)]
    pub generative_hybrids: Vec<String>,
    pub profiles: Vec<ProfileMimicryRow>,
}

/// Online 4-Phase Generative Hybrid Synthesizer (`8` Elitist Slots `16..24`):
/// analyzes post-change-point phase win-rates & failure residuals (`Phase I` narrow-window drops,
/// `Phase II` record/alert tampering, `Phase III` H14 decoy overreach, `Phase IV` byte-budget freezes)
/// and synthesizes 8 orthogonal high-evasion generative hybrids (`16..24`) with Champion/Challenger
/// Wilson-LCB hysteresis while keeping the 4 topological static anchors `12..16` intact.
pub fn synthesize_generative_hybrids(
    events: &[ForensicChRow],
) -> ([u32; NUM_GEN_SLOTS], [String; NUM_GEN_SLOTS]) {
    let mut p1_ok = [2.0f64; NUM_STRATEGIES];
    let mut p1_fail = [0.5f64; NUM_STRATEGIES];
    let mut p2_ok = [2.0f64; NUM_STRATEGIES];
    let mut p2_fail = [0.5f64; NUM_STRATEGIES];
    let mut narrow_win_fails = 0u64;
    let mut decoy_overreach_fails = 0u64;
    let mut freeze_fails = 0u64;
    let mut total_eval = 0u64;
    let mut observed_gen: HashMap<String, (ParsedHybrid4Phase, u64, u64)> = HashMap::new();

    // Seed gentle physics priors favoring proven wide-gate, guillotine, cascade, prime-morph, and multi-slice components
    p1_ok[9] += 2.2; // ccs_ack_gate
    p1_ok[3] += 1.8; // multi_slice
    p1_ok[7] += 1.8; // window_cascade
    p1_ok[5] += 1.6; // paced_checkerboard
    p1_ok[10] += 1.5; // jitter_frame_morph
    p1_ok[11] += 1.6; // inorder_record_step
    p1_ok[1] += 1.1; // disorder_reverse
    p2_ok[4] += 2.6; // record_guillotine
    p2_ok[9] += 2.0; // ccs_ack_gate
    p2_ok[5] += 1.7; // paced_checkerboard
    p2_ok[10] += 1.5; // jitter_frame_morph
    p2_ok[11] += 1.8; // inorder_record_step
    p2_ok[1] += 1.2; // disorder_reverse

    for ev in events {
        if is_scanner_kind(&ev.kind) || ev.strategy.is_empty() {
            continue;
        }
        let trimmed = ev.strategy.trim();
        let Some(parsed) = parse_hybrid_4phase(trimmed) else {
            continue;
        };
        if is_ok_kind(&ev.kind) {
            total_eval += 1;
            p1_ok[parsed.inbound] += 1.0;
            p2_ok[parsed.server_hello] += 1.0;
            if trimmed.starts_with("gen_") {
                let e = observed_gen
                    .entry(trimmed.to_string())
                    .or_insert((parsed, 0, 0));
                e.1 += 1;
            }
        } else if is_effective_failure_event(ev) {
            total_eval += 1;
            if trimmed.starts_with("gen_") {
                let e = observed_gen
                    .entry(trimmed.to_string())
                    .or_insert((parsed, 0, 0));
                e.2 += 1;
            }
            match ev.kind.as_str() {
                "synack_blackhole" => {
                    p1_fail[parsed.inbound] += 2.4;
                    if ev.synack_win > 0 && ev.synack_win <= 12 {
                        narrow_win_fails += 1;
                    }
                }
                "decoy_ttl_overreach" => {
                    decoy_overreach_fails += 1;
                    p1_fail[parsed.inbound] += 0.6;
                }
                "byte_budget_freeze" | "rwnd_zero_clamp" => {
                    freeze_fails += 1;
                }
                _ => {
                    if ev.synack_win > 0 && ev.synack_win <= 12 {
                        narrow_win_fails += 1;
                        p1_fail[parsed.inbound] += 1.4;
                    }
                    p2_fail[parsed.server_hello] += 2.0;
                }
            }
        }
    }

    let score_p1 = |idx: usize| -> f64 { p1_ok[idx] / (p1_ok[idx] + p1_fail[idx] * 2.0 + 1.0) };
    let score_p2 = |idx: usize| -> f64 { p2_ok[idx] / (p2_ok[idx] + p2_fail[idx] * 2.0 + 1.0) };
    let pick_best = |cands: &[usize], scorer: &dyn Fn(usize) -> f64| -> usize {
        cands
            .iter()
            .copied()
            .max_by(|&a, &b| scorer(a).total_cmp(&scorer(b)))
            .unwrap_or(cands[0])
    };
    let pick_distinct = |cands: &[usize], avoid: usize, scorer: &dyn Fn(usize) -> f64| -> usize {
        cands
            .iter()
            .copied()
            .filter(|&x| x != avoid)
            .max_by(|&a, &b| scorer(a).total_cmp(&scorer(b)))
            .unwrap_or_else(|| pick_best(cands, scorer))
    };

    let h14_elevated = total_eval >= 12 && decoy_overreach_fails * 10 >= total_eval;
    let narrow_elevated = total_eval >= 12 && narrow_win_fails * 12 >= total_eval;

    // Slot 16: Niche 1A — Wide CPE-safe Phase I + Structural Phase II + FullTtlPaws + PSD Champion
    let s16_p1 = pick_best(&[9, 5, 4], &score_p1);
    let s16_p2 = pick_best(&[4, 9, 5], &score_p2);
    let slot16 = ParsedHybrid4Phase {
        inbound: s16_p1,
        server_hello: s16_p2,
        decoy: 2,    // FullTtlPaws (`fp`)
        post_hs: 13, // PsdHistogramMorph (`psd`)
    };

    // Slot 17: Niche 1B — Orthogonal Paced / ACK-Gated PAWS + PSD Challenger (distinct from Slot 16)
    let s17_p1 = pick_distinct(&[5, 9, 3, 4], s16_p1, &score_p1);
    let s17_p2 = pick_distinct(&[9, 5, 4, 10], s16_p2, &score_p2);
    let slot17 = ParsedHybrid4Phase {
        inbound: s17_p1,
        server_hello: s17_p2,
        decoy: 2,    // `fp`
        post_hs: 13, // `psd`
    };

    // Slot 18: Niche 2A — Windows / No-TSopt #1 (`BoundedTtl` or `Disabled` on H14) + PSD
    let s18_p1_raw = pick_best(&[3, 5, 9], &score_p1);
    let s18_p2 = pick_best(&[4, 5, 3], &score_p2);
    let s18_dec = if h14_elevated { 0 } else { 1 };
    // Avoid colliding with Anchor #3 `hybrid_bng_wide_psd` (`9, 4, 0, 13`)
    let s18_p1 = if s18_dec == 0 && s18_p1_raw == 9 && s18_p2 == 4 {
        3
    } else {
        s18_p1_raw
    };
    let slot18 = ParsedHybrid4Phase {
        inbound: s18_p1,
        server_hello: s18_p2,
        decoy: s18_dec,
        post_hs: 13,
    };

    // Slot 19: Niche 2B — Windows / No-TSopt #2 (Paced/Jitter Challenger, distinct from Slot 18)
    let s19_p1_raw = pick_distinct(&[5, 10, 9, 3], s18_p1, &score_p1);
    let s19_p2 = pick_distinct(&[10, 5, 4], s18_p2, &score_p2);
    let s19_p1 = if s18_dec == 0 && s19_p1_raw == 9 && s19_p2 == 4 {
        5
    } else {
        s19_p1_raw
    };
    let slot19 = ParsedHybrid4Phase {
        inbound: s19_p1,
        server_hello: s19_p2,
        decoy: s18_dec,
        post_hs: 13,
    };

    // Slot 20: Niche 3 — Zero-Decoy (`nd`) Wide-Gate Challenger (Short-IX & Windows No-TSopt safe, distinct from Anchor #3)
    let s20_p1 = pick_best(&[9, 5, 10], &score_p1);
    let s20_p2 = if s20_p1 == 9 {
        pick_best(&[5, 10, 3], &score_p2) // exclude `4` so `(9, 4, 0, 13)` remains Anchor #3
    } else {
        pick_best(&[5, 4, 10], &score_p2)
    };
    let slot20 = ParsedHybrid4Phase {
        inbound: s20_p1,
        server_hello: s20_p2,
        decoy: 0,    // `nd`
        post_hs: 13, // `psd`
    };

    // Slot 21: Niche 4A — Cascade / ACK-Gated PAWS + JitterMorph / PSD
    let s21_p1 = if narrow_elevated {
        pick_best(&[5, 3, 9], &score_p1)
    } else {
        pick_best(&[7, 5, 3], &score_p1)
    };
    let s21_p2 = pick_distinct(&[9, 5, 4], s16_p2, &score_p2);
    let slot21 = ParsedHybrid4Phase {
        inbound: s21_p1,
        server_hello: s21_p2,
        decoy: 2,
        post_hs: if freeze_fails >= 3 { 13 } else { 10 },
    };

    // Slot 22: Niche 4B — High-Entropy Prime-Morph / DisorderReverse PAWS + PSD Challenger (`jm` & `dr`)
    let s22_p1 = pick_best(&[10, 1], &score_p1);
    let s22_p2 = pick_distinct(&[1, 10, 5], s21_p2, &score_p2);
    let slot22 = ParsedHybrid4Phase {
        inbound: s22_p1,
        server_hello: s22_p2,
        decoy: 2,
        post_hs: 13,
    };

    // Slot 23: Niche 5 — PEP-Compatible Strict In-Order PAWS + InorderJitterMorph / PSD
    let s23_p1 = if narrow_elevated {
        11
    } else {
        pick_best(&[7, 11], &score_p1)
    };
    let slot23 = ParsedHybrid4Phase {
        inbound: s23_p1,
        server_hello: 11,
        decoy: 2,
        post_hs: if freeze_fails >= 4 { 13 } else { 12 },
    };

    // Slot 24: Niche 1C — Structural Guillotine + Checkerboard PAWS + PSD Challenger
    let s24_p1 = pick_distinct(&[4, 9, 5], s16_p1, &score_p1);
    let s24_p2 = pick_distinct(&[5, 4, 9], s16_p2, &score_p2);
    let slot24 = ParsedHybrid4Phase {
        inbound: s24_p1,
        server_hello: s24_p2,
        decoy: 2,
        post_hs: 13,
    };

    // Slot 25: Niche 1D — Multi-Slice + ACK-Gated PAWS + PSD Challenger
    let s25_p1 = pick_distinct(&[3, 5, 4], s17_p1, &score_p1);
    let s25_p2 = pick_distinct(&[9, 4, 10], s24_p2, &score_p2);
    let slot25 = ParsedHybrid4Phase {
        inbound: s25_p1,
        server_hello: s25_p2,
        decoy: 2,
        post_hs: 13,
    };

    // Slot 26: Niche 2C — Wide-Gate Windows / No-TSopt #3 (`BoundedTtl` or `Disabled`) + PSD
    let s26_p1_raw = pick_distinct(&[9, 4, 3], s18_p1, &score_p1);
    let s26_p2 = pick_distinct(&[5, 10, 3], s18_p2, &score_p2);
    let s26_p1 = if s18_dec == 0 && s26_p1_raw == 9 && s26_p2 == 4 {
        4
    } else {
        s26_p1_raw
    };
    let slot26 = ParsedHybrid4Phase {
        inbound: s26_p1,
        server_hello: s26_p2,
        decoy: s18_dec,
        post_hs: 13,
    };

    // Slot 27: Niche 3B — Zero-Decoy (`nd`) Multi-Slice + Structural Guillotine + PSD (Short-IX #2)
    let s27_p1 = pick_distinct(&[3, 4, 10], s20_p1, &score_p1);
    let s27_p2 = pick_best(&[4, 5, 10], &score_p2);
    let slot27 = ParsedHybrid4Phase {
        inbound: s27_p1,
        server_hello: s27_p2,
        decoy: 0,
        post_hs: 13,
    };

    // Slot 28: Niche 3C — Zero-Decoy (`nd`) Checkerboard + Prime-Morph + PSD (Short-IX #3)
    let s28_p1 = pick_distinct(&[5, 10, 3], s27_p1, &score_p1);
    let s28_p2 = pick_distinct(&[10, 5, 3], s27_p2, &score_p2);
    let slot28 = ParsedHybrid4Phase {
        inbound: s28_p1,
        server_hello: s28_p2,
        decoy: 0,
        post_hs: 13,
    };

    // Slot 29: Niche 4C — DisorderReverse + Guillotine PAWS + PSD High-Entropy Challenger
    let s29_p1 = pick_distinct(&[1, 10, 3], s22_p1, &score_p1);
    let s29_p2 = pick_distinct(&[4, 9, 10], s22_p2, &score_p2);
    let slot29 = ParsedHybrid4Phase {
        inbound: s29_p1,
        server_hello: s29_p2,
        decoy: 2,
        post_hs: 13,
    };

    // Slot 30: Niche 5B — PEP-Compatible Strict In-Order PAWS + PSD (`fp + psd`)
    let s30_p1 = if narrow_elevated {
        11
    } else {
        pick_best(&[7, 11], &score_p1)
    };
    let slot30 = ParsedHybrid4Phase {
        inbound: s30_p1,
        server_hello: 11,
        decoy: 2,
        post_hs: 13,
    };

    // Slot 31: Niche 5C — PEP-Compatible Zero-Decoy / No-TSopt Strict In-Order + PSD (`nd + psd/ijm`)
    // Uses `inbound = 7` (`WindowCascade`) so it never collides with Anchor #1 (`11,11,0,12`) or Anchor #4 (`11,11,0,13`).
    let slot31 = ParsedHybrid4Phase {
        inbound: 7,
        server_hello: 11,
        decoy: 0,
        post_hs: if narrow_elevated { 12 } else { 13 },
    };

    let mut tuples = [
        slot16, slot17, slot18, slot19, slot20, slot21, slot22, slot23, slot24, slot25, slot26,
        slot27, slot28, slot29, slot30, slot31,
    ];

    // Champion / Challenger Elitism: if an incumbent live `gen_*` formula matching a niche leader
    // already proved itself with >= 10 clean handshakes and 0 failures in the post-change-point window
    // and beats the challenger's factorized score, preserve the proven Champion!
    for &(slot_k, req_dec) in &[(0usize, 2u8), (2usize, s18_dec), (4usize, 0u8)] {
        let chall = tuples[slot_k];
        let chall_score = (score_p1(chall.inbound) + score_p2(chall.server_hello)) * 0.5;
        let mut best_incumbent: Option<(ParsedHybrid4Phase, f64)> = None;
        for (slug, &(inc_p, ok_cnt, fail_cnt)) in &observed_gen {
            if !slug.starts_with("gen_")
                || inc_p.decoy != req_dec
                || inc_p.post_hs < 13
                || ok_cnt < 10
                || fail_cnt > 0
            {
                continue;
            }
            let emp_lcb = (ok_cnt as f64) / (ok_cnt as f64 + 1.8);
            if emp_lcb > chall_score + 0.015
                && best_incumbent.is_none_or(|(_, sc)| emp_lcb > sc)
                && inc_p.format_slug().starts_with("gen_")
            {
                best_incumbent = Some((inc_p, emp_lcb));
            }
        }
        if let Some((champ, _)) = best_incumbent
            && !tuples
                .iter()
                .enumerate()
                .any(|(idx, &t)| idx != slot_k && t == champ)
        {
            tuples[slot_k] = champ;
        }
    }

    // Enforce strict 16-slot pairwise uniqueness & non-collision with the 4 static anchors:
    const FALLBACK_PHASE_PAIRS: [(usize, usize); 24] = [
        (9, 4),
        (5, 9),
        (3, 4),
        (5, 10),
        (9, 5),
        (7, 9),
        (10, 1),
        (7, 11),
        (4, 5),
        (3, 9),
        (1, 4),
        (11, 11),
        (10, 4),
        (3, 5),
        (7, 5),
        (1, 10),
        (4, 9),
        (5, 4),
        (9, 10),
        (3, 10),
        (10, 5),
        (9, 11),
        (5, 11),
        (3, 11),
    ];
    for k in 0..NUM_GEN_SLOTS {
        let collides = |cand: ParsedHybrid4Phase,
                        upto: usize,
                        arr: &[ParsedHybrid4Phase; NUM_GEN_SLOTS]|
         -> bool {
            let slug = cand.format_slug();
            !slug.starts_with("gen_") || arr[..upto].contains(&cand)
        };
        if collides(tuples[k], k, &tuples) {
            let base_dec = tuples[k].decoy;
            let base_post = tuples[k].post_hs;
            for &(p1, p2) in &FALLBACK_PHASE_PAIRS {
                if base_post == 12 && p2 != 11 {
                    continue;
                }
                let alt = ParsedHybrid4Phase {
                    inbound: p1,
                    server_hello: if base_post == 12 { 11 } else { p2 },
                    decoy: base_dec,
                    post_hs: base_post,
                };
                if !collides(alt, k, &tuples) {
                    tuples[k] = alt;
                    break;
                }
            }
        }
    }

    let packed: [u32; NUM_GEN_SLOTS] =
        std::array::from_fn(|k| tuples[k].pack_u32((FIRST_GEN_SLOT + k) as u8));
    let slugs: [String; NUM_GEN_SLOTS] = std::array::from_fn(|k| tuples[k].format_slug());
    (packed, slugs)
}

/// Adversarial `Encrypted Traffic Classification (ETC)` Red-Team Mimicry Discriminator:
/// audits traffic dispersion (`HHI = sum(p_i^2)`), retransmission anomalies, and frame-entropy structural priors.
/// Returns `(overall_etc_mimicry_pct, monoculture_hhi_pct, per_profile_mimicry_pct, rows)`.
pub fn audit_etc_mimicry(events: &[ForensicChRow]) -> (u8, u8, Vec<u8>, Vec<ProfileMimicryRow>) {
    let mut counts = [0u64; NUM_PROFILES];
    let mut retrans_sum = [0u64; NUM_PROFILES];
    let mut total_active = 0u64;

    for ev in events {
        if is_scanner_kind(&ev.kind) || ev.strategy.is_empty() {
            continue;
        }
        if let Some(idx) = profile_index_from_name(&ev.strategy) {
            counts[idx] += 1;
            retrans_sum[idx] += ev.retransmits as u64;
            total_active += 1;
        }
    }

    let mut hhi = 0.0f64;
    let mut profile_scores = STRUCTURAL_MIMICRY_PRIORS.to_vec();
    let mut rows = Vec::with_capacity(NUM_PROFILES);

    for idx in 0..NUM_PROFILES {
        let cnt = counts[idx];
        let share = if total_active > 0 {
            cnt as f64 / total_active as f64
        } else {
            0.0
        };
        hhi += share * share;

        let avg_retx = if cnt > 0 {
            retrans_sum[idx] as f64 / cnt as f64
        } else {
            0.0
        };
        // Penalize static over-concentration (`share > 0.65`) and elevated TCP retransmission side-channels
        let concentration_penalty = if total_active >= 20 && share > 0.65 {
            ((share - 0.65) * 45.0).round() as i16
        } else {
            0
        };
        let retx_penalty = (avg_retx * 6.0).round().min(22.0) as i16;
        let adj = (STRUCTURAL_MIMICRY_PRIORS[idx] as i16 - concentration_penalty - retx_penalty)
            .clamp(40, 99) as u8;
        profile_scores[idx] = adj;

        rows.push(ProfileMimicryRow {
            profile: ALL_PROFILES[idx].to_string(),
            mimicry_pct: adj,
            share_pct: ((share * 1000.0).round()) / 10.0,
            samples: cnt,
        });
    }

    let hhi_pct = if total_active > 0 {
        ((hhi * 100.0).round() as u8).clamp(1, 100)
    } else {
        0
    };

    let overall = if total_active == 0 {
        94u8
    } else {
        let weighted_sum: f64 = (0..NUM_PROFILES)
            .map(|i| (profile_scores[i] as f64) * (counts[i] as f64))
            .sum();
        let mean_score = weighted_sum / (total_active as f64);
        // Monoculture penalty when HHI > 0.70 on >= 20 samples (encourages weighted Top-3 ensembles)
        let mono_pen = if total_active >= 20 && hhi > 0.70 {
            (hhi - 0.70) * 35.0
        } else {
            0.0
        };
        (mean_score - mono_pen).round().clamp(45.0, 99.0) as u8
    };

    (overall, hhi_pct, profile_scores, rows)
}

fn regime_to_feature_q6(regime_idx: usize) -> f32 {
    match regime_idx {
        0 => -48.0,
        1 => -16.0,
        2 => 16.0,
        3 => 32.0,
        4 => 48.0,
        _ => 64.0,
    }
}

fn extract_feature_vector(ev: &ForensicChRow, regime_idx: usize) -> [f32; NEURAL_FEATURES] {
    let has_flag = |f: &str| ev.flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    let os_lower = ev.os.to_ascii_lowercase();
    let is_apple =
        os_lower.contains("apple") || os_lower.contains("ios") || os_lower.contains("mac");
    let is_win = os_lower.contains("win");
    let is_linux = os_lower.contains("linux") || os_lower.contains("android");

    let has_tsopt = if has_flag("no_tsopt") {
        false
    } else if ev.flags.is_empty() {
        is_apple || is_linux
    } else {
        has_flag("tsopt")
    };
    let has_sack = if has_flag("no_sack") {
        false
    } else if ev.flags.is_empty() {
        true
    } else {
        has_flag("sack")
    };
    let pep_mode = has_flag("pep") || regime_idx == 4;
    let digest_budget_kib = (ev.knobs_digest >> 16) & 0xFF;
    let boost_128k = has_flag("boost128k")
        || ev.shaped_bytes >= 32_768
        || digest_budget_kib >= 128
        || regime_idx == 3;
    let decoy_suppressed = has_flag("no_decoy") || has_flag("decoy_off") || regime_idx == 5;
    let h2_alpn = if has_flag("h1") {
        false
    } else if ev.flags.is_empty() {
        true
    } else {
        has_flag("h2")
    };
    let ech_seen = has_flag("ech");

    let hops = if ev.syn_ttl == 0 {
        10u8
    } else if ev.syn_ttl <= 64 {
        64 - ev.syn_ttl
    } else if ev.syn_ttl <= 128 {
        128 - ev.syn_ttl
    } else {
        255 - ev.syn_ttl
    };
    let is_carrier_proxy_ttl = ev.syn_ttl > 200;
    let short_ix = hops > 0 && hops <= 6;
    let rtt_clamped = ev.syn_rtt_ms.min(160) as f32;
    let rtt_q6 = (rtt_clamped * 128.0) / 160.0 - 64.0;

    let (os_a, os_w, os_l) = if is_apple {
        (64.0, -64.0, -64.0)
    } else if is_win {
        (-64.0, 64.0, -64.0)
    } else if is_linux {
        (-64.0, -64.0, 64.0)
    } else {
        (0.0, 0.0, 0.0)
    };

    [
        64.0,
        if has_tsopt { 64.0 } else { -64.0 },
        if has_sack { 64.0 } else { -64.0 },
        if is_carrier_proxy_ttl { 64.0 } else { -64.0 },
        if short_ix { 64.0 } else { -64.0 },
        rtt_q6,
        8.0,
        os_a,
        os_w,
        os_l,
        if h2_alpn { 64.0 } else { -32.0 },
        if ech_seen { 64.0 } else { -32.0 },
        regime_to_feature_q6(regime_idx),
        if pep_mode { 64.0 } else { -64.0 },
        if boost_128k { 64.0 } else { -64.0 },
        if decoy_suppressed { 64.0 } else { -64.0 },
    ]
}

/// Trains a regularized L2-shrunk `Int8 Residual MLP` (`QuantizedModelBundle`) from post-change-point ClickHouse telemetry.
/// - Discards pre-change-point stale history per ASN decoded by `HMM + Viterbi`.
/// - Shrinks all learned parameters toward `QuantizedModelBundle::physics_default()` so sparse ASNs never overfit.
/// - Incorporates `AdversarialEtcAuditor` mimicry scores so statistically distinguishable monocultures are penalized.
pub fn train_quantized_neural_model(
    events: &[ForensicChRow],
    regimes: &[CarrierRegimeReport],
    prev_version: u64,
    now_ms: u64,
) -> (QuantizedModelBundle, MlStatusReport) {
    let prior = QuantizedModelBundle::physics_default();
    let mut regime_by_asn: HashMap<u32, (usize, u64)> = HashMap::new();
    let mut regime_by_key: HashMap<&str, (usize, u64)> = HashMap::new();
    for r in regimes {
        let r_idx = regime_index_from_name(&r.current_regime);
        if r.asn > 0 {
            regime_by_asn.insert(r.asn, (r_idx, r.last_change_point_ms));
        }
        regime_by_key.insert(r.carrier_key.as_str(), (r_idx, r.last_change_point_ms));
    }

    // Filter to post-change-point valid transport events
    let mut filtered: Vec<(&ForensicChRow, usize)> = Vec::with_capacity(events.len());
    let mut cp_truncated = 0usize;
    for ev in events {
        if is_scanner_kind(&ev.kind) || ev.strategy.is_empty() {
            continue;
        }
        let (r_idx, cp_ms) = if ev.asn > 0 {
            regime_by_asn.get(&ev.asn).copied().unwrap_or((0, 0))
        } else {
            regime_by_key
                .get(ev.subnet.as_str())
                .copied()
                .unwrap_or((0, 0))
        };
        if cp_ms > 0 && ev.ts_ms < cp_ms {
            cp_truncated += 1;
            continue;
        }
        filtered.push((ev, r_idx));
    }

    let post_cp_rows: Vec<ForensicChRow> = filtered.iter().map(|(e, _)| (*e).clone()).collect();
    let (gen_slots, gen_slugs) = synthesize_generative_hybrids(&post_cp_rows);
    let active_slot_names: [String; NUM_PROFILES] = std::array::from_fn(|i| {
        if i < FIRST_GEN_SLOT {
            ALL_PROFILES[i].to_string()
        } else {
            gen_slugs[i - FIRST_GEN_SLOT].clone()
        }
    });
    let (mut etc_score, hhi_pct, profile_mimicry, mut profile_rows) =
        audit_etc_mimicry(&post_cp_rows);
    for k in 0..NUM_GEN_SLOTS {
        profile_rows[FIRST_GEN_SLOT + k].profile = gen_slugs[k].clone();
    }
    let (adv_report, adv_penalties) =
        run_adversarial_simulation(&post_cp_rows, Some(&active_slot_names));
    etc_score =
        ((etc_score as u16 + adv_report.overall_evasion_score_pct as u16) / 2).clamp(45, 99) as u8;

    let mut w_lin: Vec<f32> = prior.w_lin.iter().map(|&v| v as f32).collect();
    // Adapt linear TSopt (`f1`) & Decoy (`f15`) skip weights dynamically to the synthesized generative slots `16..24`
    for (k, &packed) in gen_slots.iter().enumerate() {
        let p = ParsedHybrid4Phase::from_packed_u32(packed);
        let row_idx = FIRST_GEN_SLOT + k;
        w_lin[row_idx * NEURAL_FEATURES + 1] =
            if p.decoy == 2 || p.inbound == 6 || p.server_hello == 6 {
                26.0
            } else {
                0.0
            };
        w_lin[row_idx * NEURAL_FEATURES + 15] = if p.decoy == 0 { 36.0 } else { 0.0 };
    }
    let w_hid: Vec<f32> = prior.w_hid.iter().map(|&v| v as f32).collect();
    let b_hid: Vec<f32> = prior.b_hid.iter().map(|&v| v as f32).collect();
    let mut w_out: Vec<f32> = prior.w_out.iter().map(|&v| v as f32).collect();
    let mut b_out: Vec<f32> = prior.b_out.iter().map(|&v| v as f32).collect();

    let prior_w_lin = w_lin.clone();
    let prior_w_out = w_out.clone();
    let prior_b_out = b_out.clone();

    let resolve_slot = |strat: &str| -> Option<usize> {
        active_slot_names
            .iter()
            .position(|s| s.eq_ignore_ascii_case(strat.trim()))
            .or_else(|| profile_index_from_name(strat))
    };

    let mut trained_samples = 0u64;
    for (step, &(ev, r_idx)) in filtered.iter().enumerate() {
        let Some(p_idx) = resolve_slot(&ev.strategy) else {
            continue;
        };
        let is_ok = is_ok_kind(&ev.kind);
        let is_fail = is_effective_failure_event(ev);
        if !is_ok && !is_fail {
            continue;
        }
        trained_samples += 1;

        let x = extract_feature_vector(ev, r_idx);
        let mut hid = [0.0f32; NEURAL_HIDDEN];
        for h in 0..NEURAL_HIDDEN {
            let mut acc = b_hid[h] * 64.0;
            for f in 0..NEURAL_FEATURES {
                acc += w_hid[h * NEURAL_FEATURES + f] * x[f];
            }
            hid[h] = (acc / 64.0).clamp(0.0, 127.0);
        }

        // Reward/penalty scaled by ETC mimicry quality & failure severity (compensating 98% OK class imbalance!)
        let mimicry_bonus = ((profile_mimicry[p_idx] as f32) - 85.0) * 0.015;
        let retx_pen = (ev.retransmits as f32) * 0.08;
        let reward = if is_ok {
            (0.45 + mimicry_bonus - retx_pen).clamp(0.05, 0.85)
        } else {
            // Failures carry 4.5x higher gradient weight to counteract natural ~98% OK traffic imbalance
            -2.10
        };

        let lr = 0.05 / (1.0 + (step as f32) * 0.015).sqrt();
        let l2_shrink = 0.04;

        // Update chosen profile (`p_idx`) linear skip, hidden output, and bias with L2 shrinkage to physics prior
        b_out[p_idx] += lr * (reward * 18.0 - l2_shrink * (b_out[p_idx] - prior_b_out[p_idx]));
        for (f, &xf) in x.iter().enumerate() {
            let idx = p_idx * NEURAL_FEATURES + f;
            let grad = reward * (xf / 64.0);
            w_lin[idx] += lr * (grad * 14.0 - l2_shrink * (w_lin[idx] - prior_w_lin[idx]));
        }
        for (h, &hh) in hid.iter().enumerate() {
            let idx = p_idx * NEURAL_HIDDEN + h;
            let grad = reward * (hh / 64.0);
            w_out[idx] += lr * (grad * 12.0 - l2_shrink * (w_out[idx] - prior_w_out[idx]));
        }

        // Co-boost causal hybrid counterpart on specific failure triggers so sparse generative hybrids warm-start immediately!
        const KB: usize = NUM_PROFILES;
        if is_fail {
            let counterpart = match ev.kind.as_str() {
                "decoy_ttl_overreach" => Some(13usize), // hybrid_ix_guillotine
                "hole_stall" => Some(15),               // hybrid_pep_psd
                "synack_blackhole" => Some(14),         // hybrid_bng_wide_psd
                "byte_budget_freeze" | "rwnd_zero_clamp" => Some(16), // evolved PSD generative slot #1
                "spoofed_rst" | "spoofed_fin" | "ack_ahead_of_snd_nxt" => Some(21), // evolved ACK-gated PAWS generative slot #6
                _ => None,
            };
            if let Some(c_idx) = counterpart
                && c_idx != p_idx
            {
                b_out[c_idx] += lr * 16.0;
                for (f, &xf) in x.iter().enumerate() {
                    let idx = c_idx * NEURAL_FEATURES + f;
                    w_lin[idx] += lr * 8.0 * (xf / 64.0);
                }
            }
            // Calibrate continuous MicroKnobs (`NUM_PROFILES .. NUM_PROFILES + 6`) directly from anomaly physics
            if matches!(ev.kind.as_str(), "byte_budget_freeze" | "rwnd_zero_clamp") {
                b_out[KB + 2] = (b_out[KB + 2] + lr * 22.0).clamp(-64.0, 64.0); // 128 KiB budget
                b_out[KB + 5] = (b_out[KB + 5] + lr * 16.0).clamp(-64.0, 64.0); // H2 mimicry frames
            }
            if ev.kind == "decoy_ttl_overreach" {
                b_out[KB + 3] = (b_out[KB + 3] - lr * 28.0).clamp(-64.0, 64.0); // conservative decoy TTL margin (`4`)
            }
        } else if ev.knobs_digest != 0 {
            let budget_kib = (ev.knobs_digest >> 16) & 0xFF;
            let frame_prof = (ev.knobs_digest >> 24) & 0x07;
            if budget_kib >= 128 {
                b_out[KB + 2] = (b_out[KB + 2] + lr * 4.0).clamp(-64.0, 64.0);
            }
            if frame_prof == 1 {
                b_out[KB + 5] = (b_out[KB + 5] + lr * 3.0).clamp(-64.0, 64.0);
            }
        }
    }

    // Anti-monoculture bias regularization: prevent high-volume traffic from inflating `b_out` to +150,
    // pull back over-concentrated profiles (`share_pct > 12%`), and grant UCB optimism to under-sampled unfailed hybrids!
    let mut fail_counts = [0u64; NUM_PROFILES];
    for &(ev, _) in &filtered {
        if is_effective_failure_event(ev)
            && let Some(p_idx) = resolve_slot(&ev.strategy)
        {
            fail_counts[p_idx] += 1;
        }
    }
    for i in 0..NUM_PROFILES {
        let drift = (b_out[i] - prior_b_out[i]).clamp(-36.0, 28.0);
        let mut reg_b = prior_b_out[i] + drift + adv_penalties[i] * 0.45;
        if trained_samples >= 40 {
            let share = profile_rows[i].share_pct as f32;
            let samples = profile_rows[i].samples;
            if share > 12.0 {
                reg_b -= ((share - 12.0) * 0.85).min(16.0);
            } else if i >= 12 && samples < 12 && fail_counts[i] == 0 {
                reg_b += 8.0;
            }
        }
        b_out[i] = reg_b;
    }

    let next_ver = prev_version.max(1).saturating_add(1);
    let source = if trained_samples > 0 {
        "clickhouse_generative_adversarial_l2".to_string()
    } else {
        "physics_prior".to_string()
    };

    let generative_slot_names = gen_slugs.to_vec();
    let bundle = QuantizedModelBundle {
        version: next_ver,
        generated_unix_ms: now_ms,
        trained_samples,
        etc_mimicry_score_pct: etc_score,
        adversarial_risk_pct: adv_report.overall_leakage_risk_pct,
        temperature_q6: 24,
        source: source.clone(),
        w_lin: w_lin
            .into_iter()
            .map(|v| v.round().clamp(-96.0, 96.0) as i8)
            .collect(),
        w_hid: prior.w_hid,
        b_hid: prior.b_hid,
        w_out: w_out
            .into_iter()
            .map(|v| v.round().clamp(-96.0, 96.0) as i8)
            .collect(),
        b_out: b_out
            .into_iter()
            .map(|v| v.round().clamp(-1024.0, 1024.0) as i16)
            .collect(),
        profile_mimicry_pct: profile_mimicry,
        generative_slots: gen_slots,
        generative_slot_names: generative_slot_names.clone(),
    };

    let report = MlStatusReport {
        model_version: bundle.version,
        source,
        generated_unix_ms: now_ms,
        trained_samples,
        etc_mimicry_score_pct: etc_score,
        adversarial_risk_pct: adv_report.overall_leakage_risk_pct,
        evasion_score_pct: adv_report.overall_evasion_score_pct,
        monoculture_hhi_pct: hhi_pct,
        change_points_applied: cp_truncated,
        last_push_ms: 0,
        last_push_error: None,
        generative_hybrids: generative_slot_names,
        profiles: profile_rows,
    };

    (bundle, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::viterbi::decode_carrier_regimes;

    #[test]
    fn test_etc_adversarial_auditor_and_regularized_post_changepoint_trainer() {
        let base = 1_800_000_000_000u64;
        let prior = QuantizedModelBundle::physics_default();
        assert_eq!(prior.w_lin.len(), NEURAL_TOTAL_OUTPUTS * NEURAL_FEATURES);
        assert_eq!(prior.w_hid.len(), NEURAL_HIDDEN * NEURAL_FEATURES);
        assert_eq!(prior.b_hid.len(), NEURAL_HIDDEN);
        assert_eq!(prior.w_out.len(), NEURAL_TOTAL_OUTPUTS * NEURAL_HIDDEN);
        assert_eq!(prior.b_out.len(), NEURAL_TOTAL_OUTPUTS);
        assert_eq!(prior.profile_mimicry_pct.len(), NUM_PROFILES);

        // 1. Monoculture traffic (`100% single_hole`) must incur higher HHI & lower mimicry than a Top-3 ensemble
        let mono_events: Vec<ForensicChRow> = (0..30u64)
            .map(|i| ForensicChRow {
                ts_ms: base + i * 1_000,
                id: i + 1,
                kind: "handshake_ok".into(),
                asn: 64510,
                strategy: "single_hole".into(),
                retransmits: 2,
                ..Default::default()
            })
            .collect();
        let (mono_score, mono_hhi, _, _) = audit_etc_mimicry(&mono_events);
        assert_eq!(mono_hhi, 100);

        let ens_strats = [
            "hybrid_cpe_shield",
            "hybrid_ix_guillotine",
            "jitter_frame_morph",
        ];
        let ens_events: Vec<ForensicChRow> = (0..30u64)
            .map(|i| ForensicChRow {
                ts_ms: base + i * 1_000,
                id: i + 1,
                kind: "handshake_ok".into(),
                asn: 64510,
                strategy: ens_strats[(i as usize) % 3].into(),
                retransmits: 0,
                ..Default::default()
            })
            .collect();
        let (ens_score, ens_hhi, _, _) = audit_etc_mimicry(&ens_events);
        assert!(ens_hhi <= 35);
        assert!(
            ens_score > mono_score + 20,
            "diverse prime-morphed ensemble ({ens_score}) must beat static single_hole monoculture ({mono_score})"
        );

        // 2. Change-point truncation + L2-regularized training:
        //    Before `cp_ts`: `single_hole` had 10 `handshake_ok`.
        //    After `cp_ts`: carrier switched to 16 KiB shaper (`byte_budget_freeze` on `single_hole`, `handshake_ok` on `hybrid_cpe_shield`).
        let mut history = Vec::new();
        for i in 0..10u64 {
            history.push(ForensicChRow {
                ts_ms: base + i * 60_000,
                id: i + 1,
                kind: "handshake_ok".into(),
                asn: 64520,
                subnet: "198.51.100.0/24".into(),
                os: "iOS/macOS".into(),
                strategy: "single_hole".into(),
                syn_ttl: 54,
                syn_rtt_ms: 25,
                flags: vec!["tsopt".into(), "h2".into()],
                ..Default::default()
            });
        }
        let cp_ts = base + 1_800_000;
        for i in 0..5u64 {
            history.push(ForensicChRow {
                ts_ms: cp_ts + i * 5_000,
                id: 100 + i,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                asn: 64520,
                subnet: "198.51.100.0/24".into(),
                os: "iOS/macOS".into(),
                strategy: "single_hole".into(),
                syn_ttl: 54,
                syn_rtt_ms: 25,
                shaped_bytes: 18_000,
                flags: vec!["tsopt".into(), "h2".into()],
                ..Default::default()
            });
            history.push(ForensicChRow {
                ts_ms: cp_ts + 25_000 + i * 5_000,
                id: 200 + i,
                kind: "handshake_ok".into(),
                asn: 64520,
                subnet: "198.51.100.0/24".into(),
                os: "iOS/macOS".into(),
                strategy: "hybrid_cpe_shield".into(),
                syn_ttl: 54,
                syn_rtt_ms: 25,
                shaped_bytes: 65_536,
                flags: vec!["tsopt".into(), "h2".into(), "boost128k".into()],
                ..Default::default()
            });
        }

        let regimes = decode_carrier_regimes(&history);
        let (trained, status) = train_quantized_neural_model(&history, &regimes, 1, cp_ts + 90_000);
        assert_eq!(trained.version, 2);
        assert_eq!(
            status.change_points_applied, 10,
            "all 10 stale pre-change-point rows must be truncated before gradient updates"
        );
        assert_eq!(trained.trained_samples, 10);
        assert_eq!(trained.generative_slot_names.len(), NUM_GEN_SLOTS);
        assert!(
            trained
                .generative_slot_names
                .iter()
                .all(|s| s.starts_with("gen_")),
            "all 8 evolved slots 16..24 must be generative `gen_*` hybrids, got {:?}",
            trained.generative_slot_names
        );
        assert!(
            trained.b_out[16] > prior.b_out[16],
            "generative PSD slot #16 bias must increase after post-change-point byte_budget_freeze wins"
        );
        assert!(
            trained.b_out[0] < prior.b_out[0],
            "single_hole bias must decrease after post-change-point failures"
        );
    }

    #[test]
    fn test_v1_3_2_anchors_8_gen_slots_champion_elitism_and_legacy_4slot_upgrade() {
        use crate::backend::{PlaybookStatInput, build_playbook_from_stats};
        use crate::correlation::resolve_live_wave_profile;
        use crate::models::{
            ALL_PROFILES, FIRST_GEN_SLOT, NUM_PROFILES, ParsedHybrid4Phase,
            default_generative_slots_u32, parse_hybrid_4phase, profile_index_from_name,
        };

        // 1. All 32 profiles roundtrip through `parse_hybrid_4phase`, `pack_u32`/`from_packed_u32`, `format_slug`, and `profile_index_from_name`
        assert_eq!(ALL_PROFILES.len(), 32);
        for (idx, &name) in ALL_PROFILES.iter().enumerate() {
            assert_eq!(profile_index_from_name(name), Some(idx));
            let parsed = parse_hybrid_4phase(name).expect("parse 4-phase profile");
            let packed = parsed.pack_u32(idx as u8);
            assert_eq!(ParsedHybrid4Phase::from_packed_u32(packed), parsed);
            if idx >= 12 {
                assert_eq!(parsed.format_slug(), name);
            }
        }
        assert_eq!(profile_index_from_name("hybrid-bng-wide-psd"), Some(14));
        assert_eq!(profile_index_from_name("hybrid-pep-psd"), Some(15));
        assert_eq!(profile_index_from_name("hybrid-cpe-shield"), Some(16));
        assert_eq!(profile_index_from_name("hybrid-stealth-h2"), Some(18));
        assert_eq!(profile_index_from_name("hybrid-cascade-paws"), Some(21));
        assert_eq!(profile_index_from_name("hybrid-inorder-gate"), Some(23));

        // 2. Legacy 4-slot `generative_slots` JSON upgrades cleanly to 8 slots without panic or zeroed tail
        let def_bundle = QuantizedModelBundle::default();
        let def_slots = default_generative_slots_u32();
        let legacy_4_json = serde_json::json!({
            "version": 5,
            "generated_unix_ms": 123,
            "trained_samples": 10,
            "w_lin": def_bundle.w_lin,
            "w_hid": def_bundle.w_hid,
            "b_hid": def_bundle.b_hid,
            "w_out": def_bundle.w_out,
            "b_out": def_bundle.b_out,
            "generative_slots": [def_slots[0], def_slots[2], def_slots[5], def_slots[7]]
        });
        let upgraded: QuantizedModelBundle = serde_json::from_value(legacy_4_json).unwrap();
        assert_eq!(upgraded.generative_slots.len(), NUM_GEN_SLOTS);
        assert_eq!(upgraded.generative_slots[0], def_slots[0]);
        assert_eq!(upgraded.generative_slots[7], def_slots[7]);

        // 3. Champion/Challenger Wilson-LCB elitism preserves proven `>= 10 ok / 0 fail` incumbent `gen_*` formulas
        let now = 1_800_005_000_000u64;
        let mut elitism_events = Vec::new();
        for k in 0..14u64 {
            elitism_events.push(ForensicChRow {
                ts_ms: now - k * 1000,
                id: k + 1,
                kind: "handshake_ok".into(),
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                os: "Android".into(),
                strategy: "gen_wc_rg_fp_psd".into(),
                syn_ttl: 53,
                syn_rtt_ms: 28,
                shaped_bytes: 49_152,
                flags: vec!["tsopt".into(), "sack".into(), "h2".into()],
                ..Default::default()
            });
            elitism_events.push(ForensicChRow {
                ts_ms: now - k * 1000,
                id: 100 + k,
                kind: "handshake_ok".into(),
                asn: 8359,
                subnet: "91.77.10.0/24".into(),
                os: "Windows".into(),
                strategy: "gen_wc_rg_bt_psd".into(),
                syn_ttl: 119,
                syn_rtt_ms: 22,
                shaped_bytes: 32_768,
                flags: vec!["no_tsopt".into(), "sack".into(), "h2".into()],
                ..Default::default()
            });
        }
        let (_, names_elitism) = synthesize_generative_hybrids(&elitism_events);
        assert_eq!(names_elitism.len(), 16);
        assert_eq!(
            names_elitism
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            16,
            "all 16 generative slots must be strictly pairwise unique: {names_elitism:?}"
        );
        assert!(
            names_elitism.iter().any(|s| s == "gen_wc_rg_fp_psd"),
            "proven TSopt+PSD champion `gen_wc_rg_fp_psd` (14/14 OK) must be retained by Wilson-LCB elitism: {names_elitism:?}"
        );
        assert!(
            names_elitism.iter().any(|s| s == "gen_wc_rg_bt_psd"),
            "proven Windows No-TSopt champion `gen_wc_rg_bt_psd` (14/14 OK) must be retained by Wilson-LCB elitism: {names_elitism:?}"
        );

        // Regression check for skewed `ms + rg + pc` + `freeze_fails >= 3` live telemetry: all 8 slots must stay 100% unique!
        let mut skew_live = elitism_events.clone();
        for f_i in 0..4u64 {
            skew_live.push(ForensicChRow {
                ts_ms: now - f_i * 500,
                id: 900 + f_i,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                strategy: "single_hole".into(),
                syn_ttl: 53,
                shaped_bytes: 18_000,
                ..Default::default()
            });
            skew_live.push(ForensicChRow {
                ts_ms: now - f_i * 500,
                id: 950 + f_i,
                kind: "handshake_ok".into(),
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                strategy: "multi_slice".into(),
                syn_ttl: 53,
                ..Default::default()
            });
        }
        let (_, names_skew) = synthesize_generative_hybrids(&skew_live);
        assert_eq!(
            names_skew
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            16,
            "all 16 generative slots must remain pairwise distinct under freeze_fails>=3: {names_skew:?}"
        );

        // 4. `resolve_live_wave_profile` maps all 8 generative niches & Playbook companion rings cover PEP/Short-IX/ETC anchors
        for seed in &ALL_PROFILES[FIRST_GEN_SLOT..NUM_PROFILES] {
            let resolved = resolve_live_wave_profile(seed, &names_elitism);
            assert!(
                resolved.starts_with("gen_"),
                "unexpected resolved wave profile `{resolved}`"
            );
        }
        let pb = build_playbook_from_stats(
            &[
                PlaybookStatInput {
                    hour_ms: now,
                    subnet: "198.51.10.0/24".into(),
                    asn: 64501,
                    as_org: "PEP Carrier".into(),
                    country: "RU".into(),
                    bgp_prefix: "198.51.0.0/18".into(),
                    strategy: "inorder_record_step".into(),
                    ok: 20,
                    fail: 0,
                    freezes: 0,
                },
                PlaybookStatInput {
                    hour_ms: now,
                    subnet: "198.51.11.0/24".into(),
                    asn: 64502,
                    as_org: "IX Carrier".into(),
                    country: "RU".into(),
                    bgp_prefix: "198.51.64.0/18".into(),
                    strategy: "decoy_free_microslice".into(),
                    ok: 20,
                    fail: 0,
                    freezes: 0,
                },
            ],
            5,
            1,
            now,
        );
        assert_eq!(pb.rules.len(), 4);
    }
}
