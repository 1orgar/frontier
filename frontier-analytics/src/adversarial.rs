use std::collections::{HashMap, HashSet};

use crate::models::{
    ALL_PROFILES, AdversarialProfileAudit, AdversarialSimulationReport, ForensicChRow,
    NUM_PROFILES, is_effective_failure_event, is_scanner_kind, now_unix_ms, parse_hybrid_4phase,
    profile_index_from_name,
};

/// Structural Phase-IV `PSD` (Packet Size Distribution) entropy priors (`0..=100`):
/// - `13 (psd)` trimodal CDN/HTTP-2 empirical histogram shaping: `98`
/// - `12 (ijm)` / `10 (jm)` prime-length non-MSS morphing: `95`
/// - `4 (rg)` / `5 (pc)` record-guillotine / checkerboard multi-slice: `90`
/// - `3 (ms)` / `6..9`, `11`: `84..88`
/// - `0..2` (`single_hole`, `disorder_reverse`, `dual_hole` fixed SACK cuts): `62..70`
fn structural_psd_entropy_prior(profile_name: &str) -> u8 {
    let Some(p) = parse_hybrid_4phase(profile_name) else {
        return 80;
    };
    let base_p4: i16 = match p.post_hs {
        13 => 98, // PsdHistogramMorph
        12 => 96, // InorderJitterMorph
        10 => 95, // JitterFrameMorph
        4 => 91,  // RecordGuillotine
        5 => 90,  // PacedCheckerboard
        7 | 8 | 9 | 11 => 86,
        3 | 6 => 84,
        1 | 2 => 70,
        _ => 64,
    };
    let hybrid_bonus: i16 = if p.inbound != p.server_hello || p.post_hs >= 12 {
        2
    } else {
        0
    };
    (base_p4 + hybrid_bonus).clamp(50, 99) as u8
}

/// Runs the internal 4-detector Adversarial Statistical Traffic & Middlebox Simulator over recent telemetry,
/// returning both the structured `AdversarialSimulationReport` and closed-loop `penalty_logits` (`-24.0..=+12.0`)
/// fed into `train_quantized_neural_model` and `synthesize_generative_hybrids`.
pub fn run_adversarial_simulation(
    events: &[ForensicChRow],
    active_slot_names: Option<&[String; NUM_PROFILES]>,
) -> (AdversarialSimulationReport, [f32; NUM_PROFILES]) {
    let default_names: [String; NUM_PROFILES] =
        std::array::from_fn(|i| ALL_PROFILES[i].to_string());
    let slot_names = active_slot_names.unwrap_or(&default_names);

    #[derive(Default)]
    struct ProfStat {
        samples: u64,
        fails: u64,
        narrow_win_fails: u64,
        freeze_fails: u64,
        decoy_overreach: u64,
        retrans_sum: u64,
        shaped_nonzero: u64,
        unique_digests: HashSet<u32>,
        lag1_repeats: u64,
        lag1_transitions: u64,
    }

    let mut stats: [ProfStat; NUM_PROFILES] = std::array::from_fn(|_| ProfStat::default());
    let mut last_by_subnet: HashMap<&str, usize> = HashMap::new();
    let mut total_eval = 0u64;

    // Sort indices chronologically so lag-1 per-subnet autocorrelation reflects actual temporal sequence
    let mut order: Vec<usize> = (0..events.len())
        .filter(|&i| !is_scanner_kind(&events[i].kind) && !events[i].strategy.is_empty())
        .collect();
    order.sort_by_key(|&i| (events[i].ts_ms, events[i].id));

    for idx_ev in order {
        let ev = &events[idx_ev];
        let slot_idx = slot_names
            .iter()
            .position(|s| s.eq_ignore_ascii_case(ev.strategy.trim()))
            .or_else(|| profile_index_from_name(&ev.strategy));
        let Some(p_idx) = slot_idx else {
            continue;
        };
        total_eval += 1;
        let st = &mut stats[p_idx];
        st.samples += 1;
        st.retrans_sum += ev.retransmits as u64;
        if ev.shaped_bytes > 0 {
            st.shaped_nonzero += 1;
        }
        if ev.knobs_digest != 0 {
            st.unique_digests.insert(ev.knobs_digest);
        }
        if is_effective_failure_event(ev) {
            st.fails += 1;
            if ev.synack_win > 0 && ev.synack_win <= 12 {
                st.narrow_win_fails += 1;
            }
            if matches!(ev.kind.as_str(), "byte_budget_freeze" | "rwnd_zero_clamp") {
                st.freeze_fails += 1;
            }
            if matches!(
                ev.kind.as_str(),
                "decoy_ttl_overreach" | "transit_tls_alert_tamper"
            ) {
                st.decoy_overreach += 1;
            }
        }
        if !ev.subnet.is_empty()
            && let Some(prev) = last_by_subnet.insert(ev.subnet.as_str(), p_idx)
        {
            if prev == p_idx {
                st.lag1_repeats += 1;
            } else {
                st.lag1_transitions += 1;
            }
        }
    }

    let mut profiles = Vec::with_capacity(NUM_PROFILES);
    let mut penalty_logits = [0.0f32; NUM_PROFILES];
    let mut w_psd_sum = 0.0f64;
    let mut w_win_risk_sum = 0.0f64;
    let mut w_temp_risk_sum = 0.0f64;
    let mut w_decoy_risk_sum = 0.0f64;
    let mut w_leak_sum = 0.0f64;

    for (i, name) in slot_names.iter().enumerate() {
        let st = &stats[i];
        let share = if total_eval > 0 {
            st.samples as f64 / total_eval as f64
        } else {
            0.0
        };
        let prior_psd = structural_psd_entropy_prior(name) as f64;
        let freeze_rate = if st.samples > 0 {
            st.freeze_fails as f64 / st.samples as f64
        } else {
            0.0
        };
        let psd_entropy_pct = (prior_psd - freeze_rate * 55.0).round().clamp(35.0, 99.0) as u8;

        // Detector 2: Narrow SYN+ACK window & TCP retransmission side-channel friction
        let avg_retx = if st.samples > 0 {
            st.retrans_sum as f64 / st.samples as f64
        } else {
            0.0
        };
        let narrow_fail_rate = if st.samples > 0 {
            st.narrow_win_fails as f64 / st.samples as f64
        } else {
            0.0
        };
        let structural_narrow_prior = match parse_hybrid_4phase(name).map(|p| p.inbound) {
            Some(7) => 12.0, // WindowCascade 3..5 B
            Some(8) => 18.0, // DecoyFreeMicroslice 6..12 B
            Some(11) => 10.0,
            Some(9) => 3.0, // CcsAckGate 32..64 B wide CPE-safe
            _ => 6.0,
        };
        let window_friction_risk_pct =
            (structural_narrow_prior + avg_retx * 11.0 + narrow_fail_rate * 75.0)
                .round()
                .clamp(2.0, 96.0) as u8;

        // Detector 3: Lag-1 temporal autocorrelation & knobs_digest monoculture
        let lag_tot = st.lag1_repeats + st.lag1_transitions;
        let repeat_ratio = if lag_tot >= 4 {
            st.lag1_repeats as f64 / lag_tot as f64
        } else {
            0.35
        };
        let digest_diversity_bonus = (st.unique_digests.len().min(12) as f64) * 2.0;
        let share_excess = if total_eval >= 20 && share > 0.45 {
            (share - 0.45) * 70.0
        } else {
            0.0
        };
        let temporal_autocorr_risk_pct =
            (repeat_ratio * 38.0 + share_excess - digest_diversity_bonus + 8.0)
                .round()
                .clamp(3.0, 95.0) as u8;

        // Detector 4: TTL/PAWS decoy overreach & transit alert exposure
        let decoy_prior = match parse_hybrid_4phase(name).map(|p| p.decoy) {
            Some(0) => 2.0, // DecoyMode::Disabled
            Some(2) => 6.0, // FullTtlPaws
            _ => 11.0,      // BoundedTtl
        };
        let overreach_rate = if st.samples > 0 {
            st.decoy_overreach as f64 / st.samples as f64
        } else {
            0.0
        };
        let decoy_exposure_risk_pct = (decoy_prior + overreach_rate * 80.0)
            .round()
            .clamp(2.0, 95.0) as u8;

        let psd_risk = 100.0 - (psd_entropy_pct as f64);
        let leakage_risk = (psd_risk * 0.34
            + (window_friction_risk_pct as f64) * 0.28
            + (temporal_autocorr_risk_pct as f64) * 0.22
            + (decoy_exposure_risk_pct as f64) * 0.16)
            .round()
            .clamp(3.0, 95.0) as u8;
        let evasion_score = 100u8.saturating_sub(leakage_risk).clamp(5, 97);

        // Closed-loop neural bias adjustment: reward high-evasion PSD/low-friction profiles, penalize high leakage
        penalty_logits[i] = ((86.0 - (leakage_risk as f32) * 0.55) - 75.0).clamp(-22.0, 12.0);

        if st.samples > 0 {
            let w = st.samples as f64;
            w_psd_sum += (psd_entropy_pct as f64) * w;
            w_win_risk_sum += (window_friction_risk_pct as f64) * w;
            w_temp_risk_sum += (temporal_autocorr_risk_pct as f64) * w;
            w_decoy_risk_sum += (decoy_exposure_risk_pct as f64) * w;
            w_leak_sum += (leakage_risk as f64) * w;
        }

        profiles.push(AdversarialProfileAudit {
            profile: name.clone(),
            samples: st.samples,
            share_pct: ((share * 1000.0).round()) / 10.0,
            evasion_score_pct: evasion_score,
            leakage_risk_pct: leakage_risk,
            psd_entropy_pct,
            window_friction_risk_pct,
            temporal_autocorr_risk_pct,
            decoy_exposure_risk_pct,
        });
    }

    let (psd_avg, win_avg, temp_avg, decoy_avg, leak_avg) = if total_eval > 0 {
        let d = total_eval as f64;
        (
            (w_psd_sum / d).round().clamp(35.0, 99.0) as u8,
            (w_win_risk_sum / d).round().clamp(2.0, 95.0) as u8,
            (w_temp_risk_sum / d).round().clamp(3.0, 95.0) as u8,
            (w_decoy_risk_sum / d).round().clamp(2.0, 95.0) as u8,
            (w_leak_sum / d).round().clamp(3.0, 95.0) as u8,
        )
    } else {
        (94, 8, 10, 7, 8)
    };
    let overall_evasion = 100u8.saturating_sub(leak_avg).clamp(5, 97);

    let mut recommendations = Vec::new();
    if psd_avg < 88 {
        recommendations.push(
            "Promote Phase-IV PsdHistogramMorph (`gen_*_*_*_psd`) to raise post-handshake packet-size histogram entropy."
                .to_string(),
        );
    }
    if win_avg >= 22 {
        recommendations.push(
            "Elevated narrow SYN+ACK / TCP retransmission friction detected; prefer wide-window `gen_cg_*` (`32..64 B`) over narrow `6..12 B` clamps."
                .to_string(),
        );
    }
    if temp_avg >= 28 {
        recommendations.push(
            "Elevated lag-1 profile autocorrelation; keep Top-5 weighted ensembles + Dynamic Long-Session Drift active."
                .to_string(),
        );
    }
    if decoy_avg >= 20 {
        recommendations.push(
            "Bounded-TTL decoy exposure observed on short transit paths; route short-hop ASNs via `hybrid_ix_guillotine` or `gen_*_*_nd_psd`."
                .to_string(),
        );
    }
    if recommendations.is_empty() {
        recommendations.push(
            "Statistical PSD entropy, SYN+ACK window dispersion, and Dual-Plane Temporal Drift are operating within optimal low-leakage bounds."
                .to_string(),
        );
    }

    (
        AdversarialSimulationReport {
            generated_unix_ms: now_unix_ms(),
            evaluated_events: total_eval,
            overall_evasion_score_pct: overall_evasion,
            overall_leakage_risk_pct: leak_avg,
            psd_entropy_score_pct: psd_avg,
            window_friction_risk_pct: win_avg,
            temporal_autocorr_risk_pct: temp_avg,
            decoy_exposure_risk_pct: decoy_avg,
            profiles,
            recommendations,
        },
        penalty_logits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_adversarial_simulator_penalizes_monoculture_and_rewards_psd_drift() {
        let base = 1_800_000_000_000u64;
        // High-leakage static monoculture with narrow-window stalls & byte-budget freezes
        let leaky_events: Vec<ForensicChRow> = (0..24u64)
            .map(|i| ForensicChRow {
                ts_ms: base + i * 500,
                id: i + 1,
                kind: if i % 4 == 0 {
                    "byte_budget_freeze".into()
                } else {
                    "handshake_ok".into()
                },
                is_anomaly: u8::from(i % 4 == 0),
                subnet: "198.51.100.0/24".into(),
                strategy: "single_hole".into(),
                synack_win: 8,
                retransmits: 3,
                knobs_digest: 0x1122_3344,
                ..Default::default()
            })
            .collect();
        let (leaky_rep, leaky_pen) = run_adversarial_simulation(&leaky_events, None);

        // Low-leakage drifted generative PSD ensemble
        let clean_profiles = [
            "gen_cg_rg_fp_psd",
            "gen_ms_rg_bt_psd",
            "hybrid_ix_guillotine",
        ];
        let clean_events: Vec<ForensicChRow> = (0..24u64)
            .map(|i| ForensicChRow {
                ts_ms: base + i * 500,
                id: 100 + i,
                kind: "handshake_ok".into(),
                subnet: "198.51.100.0/24".into(),
                strategy: clean_profiles[(i as usize) % 3].into(),
                synack_win: 42,
                shaped_bytes: 65_536,
                retransmits: 0,
                knobs_digest: 0x1020_3000 + (i as u32) * 17,
                ..Default::default()
            })
            .collect();
        let (clean_rep, clean_pen) = run_adversarial_simulation(&clean_events, None);

        assert!(
            clean_rep.overall_evasion_score_pct > leaky_rep.overall_evasion_score_pct + 20,
            "drifted PSD ensemble evasion ({}) must significantly exceed static single_hole monoculture ({})",
            clean_rep.overall_evasion_score_pct,
            leaky_rep.overall_evasion_score_pct
        );
        assert!(clean_pen[14] > leaky_pen[0]);
    }
}
