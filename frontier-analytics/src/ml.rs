use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::adversarial::run_adversarial_simulation;
use crate::models::{
    ALL_PROFILES, CarrierRegimeReport, ForensicChRow, NUM_PROFILES, NUM_STRATEGIES,
    ParsedHybrid4Phase, default_generative_slots_u32, is_effective_failure_event, is_ok_kind,
    is_scanner_kind, parse_hybrid_4phase, profile_index_from_name,
};
use crate::viterbi::regime_index_from_name;

pub const NEURAL_FEATURES: usize = 16;
pub const NEURAL_HIDDEN: usize = 24;
pub const NEURAL_KNOB_OUTPUTS: usize = 6;
pub const NEURAL_TOTAL_OUTPUTS: usize = NUM_PROFILES + NEURAL_KNOB_OUTPUTS; // 18 + 6 = 24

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
    95, // 12: hybrid_pep_morph
    96, // 13: hybrid_ix_guillotine
    98, // 14: gen_cg_rg_fp_psd (evolved slot #1)
    97, // 15: gen_ms_rg_bt_psd (evolved slot #2, TSopt-free)
    94, // 16: gen_wc_cg_fp_jm (evolved slot #3)
    93, // 17: gen_wc_ir_fp_ijm (evolved slot #4, PEP-compatible)
];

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
    #[serde(default = "default_generative_slots_u32")]
    pub generative_slots: [u32; 4],
    #[serde(default = "default_generative_slot_names")]
    pub generative_slot_names: Vec<String>,
}

pub fn default_generative_slot_names() -> Vec<String> {
    ALL_PROFILES[14..18]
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
            -20, 10, -10, 24, 38, 30, 34, 22, 24, 26, 36, 28, 35, 36, 37, 36, 36, 35,
        ];
        b_out[..NUM_PROFILES].copy_from_slice(&base_priors);

        for &paws_idx in &[6usize, 14, 16, 17] {
            w_lin[paws_idx][1] = 26;
        }
        for &pep_idx in &[11usize, 12, 17] {
            w_lin[pep_idx][3] = 24;
            w_lin[pep_idx][13] = 44;
        }
        for &ix_idx in &[8usize, 11, 12, 13] {
            w_lin[ix_idx][4] = 26;
            w_lin[ix_idx][15] = 40;
        }
        for &morph_idx in &[4usize, 5, 10, 12, 13, 14, 15, 16, 17] {
            w_lin[morph_idx][10] = 14;
            w_lin[morph_idx][14] = 24;
        }

        w_hid[0][4] = 32;
        w_hid[0][15] = 24;
        w_out[13][0] = 24;
        w_out[8][0] = 18;
        w_out[6][0] = -20;

        w_hid[1][3] = 28;
        w_hid[1][5] = 24;
        w_hid[1][13] = 28;
        w_out[12][1] = 30;
        w_out[11][1] = 24;
        w_out[0][1] = -28;

        w_hid[2][1] = 24;
        w_hid[2][10] = 24;
        w_hid[2][14] = 24;
        w_out[14][2] = 18;
        w_out[15][2] = 18;
        w_out[16][2] = 18;
        w_out[17][2] = 16;
        w_out[10][2] = 18;

        w_hid[3][1] = 24;
        w_hid[3][12] = 28;
        w_out[16][3] = 22;
        w_out[17][3] = 18;

        w_hid[4][1] = -28;
        w_hid[4][10] = 28;
        w_out[15][4] = 24;
        w_out[13][4] = 18;

        w_lin[18][3] = 18;
        w_lin[18][13] = 24;
        w_lin[19][5] = 28;
        w_lin[20][10] = 16;
        w_lin[20][14] = 40;
        w_lin[21][4] = -24;
        w_lin[22][7] = 10;
        w_lin[22][9] = -8;
        w_lin[23][10] = 24;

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

/// Online 4-Phase Generative Hybrid Synthesizer:
/// analyzes post-change-point phase win-rates & failure residuals (`Phase I` narrow-window drops,
/// `Phase II` record/alert tampering, `Phase III` H14 decoy overreach, `Phase IV` byte-budget freezes)
/// and synthesizes 4 orthogonal high-evasion generative hybrids (`14..18`) while keeping topological anchors `12..13`.
pub fn synthesize_generative_hybrids(events: &[ForensicChRow]) -> ([u32; 4], [String; 4]) {
    let mut p1_ok = [2.0f64; NUM_STRATEGIES];
    let mut p1_fail = [0.5f64; NUM_STRATEGIES];
    let mut p2_ok = [2.0f64; NUM_STRATEGIES];
    let mut p2_fail = [0.5f64; NUM_STRATEGIES];
    let mut narrow_win_fails = 0u64;
    let mut decoy_overreach_fails = 0u64;
    let mut freeze_fails = 0u64;
    let mut total_eval = 0u64;

    // Seed gentle physics priors favoring proven wide-gate, guillotine, cascade, and multi-slice components
    p1_ok[9] += 2.2; // ccs_ack_gate
    p1_ok[3] += 1.8; // multi_slice
    p1_ok[7] += 1.8; // window_cascade
    p1_ok[5] += 1.5; // paced_checkerboard
    p1_ok[11] += 1.6; // inorder_record_step
    p2_ok[4] += 2.6; // record_guillotine
    p2_ok[9] += 2.0; // ccs_ack_gate
    p2_ok[5] += 1.6; // paced_checkerboard
    p2_ok[11] += 1.8; // inorder_record_step

    for ev in events {
        if is_scanner_kind(&ev.kind) || ev.strategy.is_empty() {
            continue;
        }
        let Some(parsed) = parse_hybrid_4phase(&ev.strategy) else {
            continue;
        };
        if is_ok_kind(&ev.kind) {
            total_eval += 1;
            p1_ok[parsed.inbound] += 1.0;
            p2_ok[parsed.server_hello] += 1.0;
        } else if is_effective_failure_event(ev) {
            total_eval += 1;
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

    // Slot 14: Wide CPE-safe Phase I + Structural Phase II + FullTtlPaws + PsdHistogramMorph
    let s14_p1 = pick_best(&[9, 5, 4], &score_p1);
    let s14_p2 = pick_best(&[4, 9, 5], &score_p2);
    let slot14 = ParsedHybrid4Phase {
        inbound: s14_p1,
        server_hello: s14_p2,
        decoy: 2,    // FullTtlPaws (`fp`)
        post_hs: 13, // PsdHistogramMorph (`psd`)
    };

    // Slot 15: Windows / No-TSopt safe generative hybrid (`BoundedTtl` or `Disabled` on high H14) + PsdHistogramMorph
    let s15_cands_p1: &[usize] = if s14_p1 == 3 { &[5, 9, 4] } else { &[3, 5, 9] };
    let s15_p1 = pick_best(s15_cands_p1, &score_p1);
    let s15_p2 = pick_best(&[4, 5, 3], &score_p2);
    let h14_elevated = total_eval >= 12 && decoy_overreach_fails * 10 >= total_eval;
    let slot15 = ParsedHybrid4Phase {
        inbound: s15_p1,
        server_hello: s15_p2,
        decoy: if h14_elevated { 0 } else { 1 }, // `nd` or `bt` (never requires TSopt!)
        post_hs: 13,                             // PsdHistogramMorph (`psd`)
    };

    // Slot 16: Orthogonal Cascade / ACK-Gated PAWS Morph (avoids narrow `wc` if narrow_win_fails elevated!)
    let narrow_elevated = total_eval >= 12 && narrow_win_fails * 12 >= total_eval;
    let s16_p1 = if narrow_elevated {
        pick_best(&[5, 3, 9], &score_p1)
    } else {
        pick_best(&[7, 5, 3], &score_p1)
    };
    let s16_p2 = if s14_p2 == 9 {
        pick_best(&[4, 5], &score_p2)
    } else {
        pick_best(&[9, 5, 4], &score_p2)
    };
    let slot16 = ParsedHybrid4Phase {
        inbound: s16_p1,
        server_hello: s16_p2,
        decoy: 2,                                         // `fp`
        post_hs: if freeze_fails >= 3 { 13 } else { 10 }, // upgrades to `psd` under active byte-budget shaper!
    };

    // Slot 17: PEP-Compatible Strict In-Order PAWS + InorderJitterMorph
    let s17_p1 = if narrow_elevated {
        11 // InorderRecordStep
    } else {
        pick_best(&[7, 11], &score_p1)
    };
    let slot17 = ParsedHybrid4Phase {
        inbound: s17_p1,
        server_hello: 11, // InorderRecordStep (`ir`)
        decoy: 2,         // `fp`
        post_hs: 12,      // InorderJitterMorph (`ijm`)
    };

    let tuples = [slot14, slot15, slot16, slot17];
    let packed = [
        tuples[0].pack_u32(14),
        tuples[1].pack_u32(15),
        tuples[2].pack_u32(16),
        tuples[3].pack_u32(17),
    ];
    let slugs = [
        tuples[0].format_slug(),
        tuples[1].format_slug(),
        tuples[2].format_slug(),
        tuples[3].format_slug(),
    ];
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
        if i < 14 {
            ALL_PROFILES[i].to_string()
        } else {
            gen_slugs[i - 14].clone()
        }
    });
    let (mut etc_score, hhi_pct, profile_mimicry, mut profile_rows) =
        audit_etc_mimicry(&post_cp_rows);
    for k in 0..4 {
        profile_rows[14 + k].profile = gen_slugs[k].clone();
    }
    let (adv_report, adv_penalties) =
        run_adversarial_simulation(&post_cp_rows, Some(&active_slot_names));
    etc_score =
        ((etc_score as u16 + adv_report.overall_evasion_score_pct as u16) / 2).clamp(45, 99) as u8;

    let mut w_lin: Vec<f32> = prior.w_lin.iter().map(|&v| v as f32).collect();
    // Adapt linear TSopt (`f1`) & Decoy (`f15`) skip weights dynamically to the synthesized generative slots `14..18`
    for (k, &packed) in gen_slots.iter().enumerate() {
        let p = ParsedHybrid4Phase::from_packed_u32(packed);
        let row_idx = 14 + k;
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
        if is_fail {
            let counterpart = match ev.kind.as_str() {
                "decoy_ttl_overreach" => Some(13usize), // hybrid_ix_guillotine
                "hole_stall" => Some(12),               // hybrid_pep_morph
                "byte_budget_freeze" | "rwnd_zero_clamp" => Some(14), // evolved PSD generative slot #1
                "spoofed_rst" | "spoofed_fin" | "ack_ahead_of_snd_nxt" => Some(16), // evolved ACK-gated PAWS generative slot #3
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
            // Calibrate continuous MicroKnobs (`18..24`) directly from anomaly physics
            if matches!(ev.kind.as_str(), "byte_budget_freeze" | "rwnd_zero_clamp") {
                b_out[20] = (b_out[20] + lr * 22.0).clamp(-64.0, 64.0); // 128 KiB budget
                b_out[23] = (b_out[23] + lr * 16.0).clamp(-64.0, 64.0); // H2 mimicry frames
            }
            if ev.kind == "decoy_ttl_overreach" {
                b_out[21] = (b_out[21] - lr * 28.0).clamp(-64.0, 64.0); // conservative decoy TTL margin (`4`)
            }
        } else if ev.knobs_digest != 0 {
            let budget_kib = (ev.knobs_digest >> 16) & 0xFF;
            let frame_prof = (ev.knobs_digest >> 24) & 0x07;
            if budget_kib >= 128 {
                b_out[20] = (b_out[20] + lr * 4.0).clamp(-64.0, 64.0);
            }
            if frame_prof == 1 {
                b_out[23] = (b_out[23] + lr * 3.0).clamp(-64.0, 64.0);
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
        assert_eq!(prior.w_lin.len(), 384);
        assert_eq!(prior.w_hid.len(), 384);
        assert_eq!(prior.b_hid.len(), 24);
        assert_eq!(prior.w_out.len(), 576);
        assert_eq!(prior.b_out.len(), 24);
        assert_eq!(prior.profile_mimicry_pct.len(), 18);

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
        assert_eq!(trained.generative_slot_names.len(), 4);
        assert!(
            trained
                .generative_slot_names
                .iter()
                .all(|s| s.starts_with("gen_")),
            "all 4 evolved slots 14..18 must be generative `gen_*` hybrids"
        );
        assert!(
            trained.b_out[14] > prior.b_out[14],
            "generative PSD slot #14 bias must increase after post-change-point byte_budget_freeze wins"
        );
        assert!(
            trained.b_out[0] < prior.b_out[0],
            "single_hole bias must decrease after post-change-point failures"
        );
    }
}
