use std::collections::{BTreeMap, HashMap};

use crate::models::{
    CarrierRegimeReport, EnsembleSlot, ForensicChRow, is_effective_failure_event,
    is_effective_failure_row, is_ok_kind, is_scanner_kind, parse_hybrid_4phase,
};

pub const NUM_REGIMES: usize = 6;

pub const REGIME_NAMES: [&str; NUM_REGIMES] = [
    "transparent",
    "tls_record_parser",
    "active_injector",
    "post_hs_etc_shaper",
    "split_tcp_pep",
    "short_ix_no_decoy",
];

#[inline]
pub fn regime_index_from_name(name: &str) -> usize {
    REGIME_NAMES
        .iter()
        .position(|&r| r == name.trim())
        .unwrap_or(0)
}

/// Returns the canonical co-optimal weighted ensemble (`Top-5`) tailored to a decoded transit regime.
pub fn recommended_ensemble_for_regime(regime_idx: usize) -> Vec<EnsembleSlot> {
    let pairs: &[(&str, u8)] = match regime_idx % NUM_REGIMES {
        // 0: transparent — low-overhead balanced 5-arm diversity (HHI = 21.2%)
        0 => &[
            ("record_guillotine", 28),
            ("multi_slice", 22),
            ("gen_cg_pc_nd_psd", 20),
            ("inorder_record_step", 16),
            ("gen_ms_rg_nd_psd", 14),
        ],
        // 1: tls_record_parser — SNI & TLS record header boundary desynchronization
        1 => &[
            ("record_guillotine", 28),
            ("window_cascade", 22),
            ("gen_rg_pc_fp_psd", 20),
            ("paced_checkerboard", 16),
            ("gen_ms_cg_fp_psd", 14),
        ],
        // 2: active_injector — PAWS teardown + ACK-gated record guillotine generative hybrids
        2 => &[
            ("gen_wc_cg_fp_jm", 28),
            ("paws_teardown", 22),
            ("gen_dr_rg_fp_psd", 20),
            ("gen_wc_ir_fp_ijm", 16),
            ("gen_rg_pc_fp_psd", 14),
        ],
        // 3: post_hs_etc_shaper — 128 KiB PSD histogram morphing against statistical flow shapers
        3 => &[
            ("gen_cg_rg_fp_psd", 28),
            ("hybrid_bng_wide_psd", 22),
            ("gen_ms_rg_bt_psd", 20),
            ("gen_pc_cg_fp_psd", 16),
            ("gen_cg_pc_bt_psd", 14),
        ],
        // 4: split_tcp_pep — 100% strictly ascending in-order sequence profiles for carrier PEP gateways
        4 => &[
            ("hybrid_pep_morph", 28),
            ("hybrid_pep_psd", 24),
            ("gen_wc_ir_fp_ijm", 20),
            ("gen_wc_ir_fp_psd", 16),
            ("gen_wc_ir_nd_psd", 12),
        ],
        // 5: short_ix_no_decoy — zero fake TTL decoys to prevent H14 self-poisoning on short IX hops
        _ => &[
            ("hybrid_ix_guillotine", 28),
            ("hybrid_bng_wide_psd", 24),
            ("gen_cg_pc_nd_psd", 18),
            ("gen_ms_rg_nd_psd", 16),
            ("decoy_free_microslice", 14),
        ],
    };
    pairs
        .iter()
        .map(|&(profile, weight_pct)| EnsembleSlot {
            profile: profile.to_string(),
            weight_pct,
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct CarrierFrameInput {
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    pub bgp_prefix: String,
    pub carrier_subnet: String,
    pub frame_ms: u64,
    pub ok_total: u32,
    pub parser_mit_ok: u32,
    pub inj_mit_ok: u32,
    pub etc_mit_ok: u32,
    pub pep_mit_ok: u32,
    pub ix_mit_ok: u32,
    pub synack_bh: u32,
    pub post_ch_bh: u32,
    pub injector_ev: u32,
    pub etc_freeze_ev: u32,
    pub pep_ev: u32,
    pub short_ix_ev: u32,
    pub sample_count: u64,
}

#[derive(Default, Clone, Copy)]
struct ObsStep {
    ts_ms: u64,
    ok: u32,
    mit_ok: [u32; NUM_REGIMES],
    synack_bh: u32,
    post_ch_bh: u32,
    injector_ev: u32,
    etc_freeze_ev: u32,
    pep_ev: u32,
    short_ix_ev: u32,
}

#[inline]
fn strategy_mitigates_regime(
    strategy: &str,
    flags: &[String],
    shaped_bytes: u32,
) -> [bool; NUM_REGIMES] {
    let has_boost = shaped_bytes >= 32_768 || flags.iter().any(|f| f == "boost128k");
    let has_decoy_off = flags.iter().any(|f| f == "decoy_off");
    let parsed = parse_hybrid_4phase(strategy);
    let parser = !strategy.is_empty() && strategy != "single_hole";
    let inj = parsed.is_some_and(|p| p.decoy == 2 || p.inbound == 9 || p.server_hello == 9);
    let etc = has_boost || parsed.is_some_and(|p| matches!(p.post_hs, 5 | 10 | 12 | 13));
    let pep = parsed
        .is_some_and(|p| p.server_hello == 11 && (11..=13).contains(&p.post_hs) && p.decoy != 1);
    let ix = has_decoy_off || parsed.is_some_and(|p| p.decoy == 0);
    [false, parser, inj, etc, pep, ix]
}

impl ObsStep {
    #[inline]
    fn total_events(self) -> u32 {
        self.ok
            + self.synack_bh
            + self.post_ch_bh
            + self.injector_ev
            + self.etc_freeze_ev
            + self.pep_ev
            + self.short_ix_ev
    }

    #[inline]
    fn ok_emission_term(self, state: usize, has_sig_anom: bool, unmit_penalty: f64) -> f64 {
        let ok = (self.ok as f64).min(12.0);
        if has_sig_anom {
            return ok * (-0.10);
        }
        let mit_ratio = if self.ok > 0 {
            (self.mit_ok[state].min(self.ok) as f64) / (self.ok as f64)
        } else {
            0.0
        };
        let mit = ok * mit_ratio;
        let unmit = (ok - mit).max(0.0);
        // Mitigated OKs (achieved while the active countermeasure for `state` is deployed)
        // preserve regime memory (`-0.031` vs transparent `-0.030`), preventing post-healing amnesia!
        mit * (-0.031) + unmit * unmit_penalty
    }

    /// Domain-calibrated log-emission likelihood `ln P(O_t | S_t = state)` capped per window so high-QPS bursts
    /// cannot destabilize numerical dynamic programming.
    fn log_emission(self, state: usize) -> f64 {
        let ok = (self.ok as f64).min(12.0);
        let radio_bh = (self.synack_bh as f64).min(6.0);
        let ch_bh = (self.post_ch_bh as f64).min(8.0);
        let inj = (self.injector_ev as f64).min(8.0);
        let etc = (self.etc_freeze_ev as f64).min(8.0);
        let pep = (self.pep_ev as f64).min(8.0);
        let ix = (self.short_ix_ev as f64).min(8.0);

        match state {
            // 0: transparent — strongly explains clean windows & absorbs isolated radio drops (`-1.15`)
            0 => {
                ok * (-0.03)
                    + radio_bh * (-1.15)
                    + ch_bh * (-2.60)
                    + inj * (-3.40)
                    + etc * (-3.40)
                    + pep * (-3.10)
                    + ix * (-3.60)
            }
            // 1: tls_record_parser
            1 => {
                self.ok_emission_term(1, ch_bh > 0.0, -0.45)
                    + radio_bh * (-1.20)
                    + ch_bh * (-0.40)
                    + inj * (-2.70)
                    + etc * (-2.80)
                    + pep * (-2.60)
                    + ix * (-3.10)
            }
            // 2: active_injector (`spoofed_rst`, `spoofed_fin`, `ack_ahead_of_snd_nxt`)
            2 => {
                self.ok_emission_term(2, inj > 0.0, -0.48)
                    + radio_bh * (-1.25)
                    + ch_bh * (-1.60)
                    + inj * (-0.28)
                    + etc * (-2.70)
                    + pep * (-2.70)
                    + ix * (-3.00)
            }
            // 3: post_hs_etc_shaper (`byte_budget_freeze`, `rwnd_zero_clamp`)
            3 => {
                self.ok_emission_term(3, etc > 0.0, -0.48)
                    + radio_bh * (-1.25)
                    + ch_bh * (-1.90)
                    + inj * (-2.60)
                    + etc * (-0.25)
                    + pep * (-2.60)
                    + ix * (-3.00)
            }
            // 4: split_tcp_pep (`hole_stall`, carrier `SYN TTL > 200`, PEP flags)
            4 => {
                self.ok_emission_term(4, pep > 0.0, -0.45)
                    + radio_bh * (-1.15)
                    + ch_bh * (-1.90)
                    + inj * (-2.80)
                    + etc * (-2.50)
                    + pep * (-0.22)
                    + ix * (-2.80)
            }
            // 5: short_ix_no_decoy (`decoy_ttl_overreach`)
            _ => {
                self.ok_emission_term(5, ix > 0.0, -0.50)
                    + radio_bh * (-1.25)
                    + ch_bh * (-1.90)
                    + inj * (-2.70)
                    + etc * (-2.70)
                    + pep * (-2.70)
                    + ix * (-0.20)
            }
        }
    }
}

/// Decodes hidden carrier transit regimes and policy change-point timestamps across all active ASNs / subnets
/// using a 6-state log-space `Hidden Markov Model + Viterbi` dynamic programming trellis.
pub fn decode_carrier_regimes(events: &[ForensicChRow]) -> Vec<CarrierRegimeReport> {
    decode_carrier_regimes_with_bgp(events, &HashMap::new())
}

/// Regional `(ASN, BGP Supernet)`-partitioned `HMM + Viterbi` decoder preventing healthy regional BGP blocks
/// (e.g. `AS12389:89.109.0.0/18`) from diluting impaired regional blocks (`AS12389:82.208.64.0/18`) inside nationwide ASNs.
pub fn decode_carrier_regimes_with_bgp(
    events: &[ForensicChRow],
    subnet_to_bgp: &HashMap<String, String>,
) -> Vec<CarrierRegimeReport> {
    #[derive(Default)]
    struct CarrierBucket {
        asn: u32,
        as_org: String,
        country: String,
        bgp_prefix: String,
        rows: Vec<usize>,
    }

    let mut carriers: HashMap<String, CarrierBucket> = HashMap::new();
    for (idx, ev) in events.iter().enumerate() {
        if is_scanner_kind(&ev.kind) {
            continue;
        }
        let bgp = subnet_to_bgp
            .get(&ev.subnet)
            .map(String::as_str)
            .unwrap_or("")
            .trim();
        let key = if ev.asn > 0 {
            if !bgp.is_empty() {
                format!("AS{}:{bgp}", ev.asn)
            } else {
                format!("AS{}", ev.asn)
            }
        } else if !bgp.is_empty() {
            bgp.to_string()
        } else if !ev.subnet.is_empty() {
            ev.subnet.clone()
        } else {
            continue;
        };
        let entry = carriers.entry(key).or_default();
        if entry.asn == 0 && ev.asn > 0 {
            entry.asn = ev.asn;
        }
        if entry.as_org.is_empty() && !ev.as_org.is_empty() {
            entry.as_org = ev.as_org.clone();
        }
        if entry.country.is_empty() && !ev.country.is_empty() {
            entry.country = ev.country.clone();
        }
        if entry.bgp_prefix.is_empty() && !bgp.is_empty() {
            entry.bgp_prefix = bgp.to_string();
        }
        entry.rows.push(idx);
    }

    // Sticky log-transition costs: staying (`0.95` -> `-0.0513`) vs switching (`0.01` -> `-4.6052`).
    // Single isolated radio failures (`Δ < 2.3` nats) cannot overcome the `-4.55` nat switch barrier,
    // whereas >= 2..3 genuine regime signatures cross `-4.55` nats and pinpoint the exact change-point!
    let log_stay = 0.95_f64.ln();
    let log_switch = 0.01_f64.ln();
    let log_prior = [
        0.75_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
    ];

    let mut reports = Vec::with_capacity(carriers.len());

    for (carrier_key, mut bucket) in carriers {
        bucket
            .rows
            .sort_by_key(|&i| (events[i].ts_ms, events[i].id));
        let sample_count = bucket.rows.len() as u64;
        if sample_count == 0 {
            continue;
        }

        // Partition chronological carrier observations into 5-minute or 16-event frames
        let mut steps: Vec<ObsStep> = Vec::new();
        for &row_i in &bucket.rows {
            let ev = &events[row_i];
            let frame_bucket = (ev.ts_ms / 300_000) * 300_000;
            let start_new = match steps.last() {
                None => true,
                Some(prev) => {
                    frame_bucket > (prev.ts_ms / 300_000) * 300_000 || prev.total_events() >= 16
                }
            };
            if start_new {
                steps.push(ObsStep {
                    ts_ms: ev.ts_ms,
                    ..Default::default()
                });
            }
            let cur = steps.last_mut().unwrap();
            let has_pep_signal = ev.syn_ttl > 200
                || ev.flags.iter().any(|f| f == "pep")
                || (is_ok_kind(&ev.kind)
                    && matches!(
                        ev.strategy.as_str(),
                        "hybrid_pep_morph" | "hybrid_pep_psd" | "inorder_record_step"
                    )
                    && ev.syn_ttl > 190);

            if has_pep_signal || ev.kind == "hole_stall" {
                cur.pep_ev += 1;
            } else if is_ok_kind(&ev.kind) {
                cur.ok += 1;
                let mits = strategy_mitigates_regime(&ev.strategy, &ev.flags, ev.shaped_bytes);
                for (r_idx, &m) in mits.iter().enumerate() {
                    if m {
                        cur.mit_ok[r_idx] += 1;
                    }
                }
            } else if matches!(
                ev.kind.as_str(),
                "spoofed_rst" | "spoofed_fin" | "ack_ahead_of_snd_nxt" | "transit_tls_alert_tamper"
            ) && is_effective_failure_row(&ev.kind, ev.syn_ttl, ev.anomaly_ttl)
            {
                // Keep post-handshake RstGuard saves visible as active injector regime evidence
                cur.injector_ev += 1;
            } else if is_effective_failure_event(ev) {
                match ev.kind.as_str() {
                    "synack_blackhole" => cur.synack_bh += 1,
                    "post_ch_blackhole" => cur.post_ch_bh += 1,
                    "byte_budget_freeze" | "rwnd_zero_clamp" => cur.etc_freeze_ev += 1,
                    "decoy_ttl_overreach" => cur.short_ix_ev += 1,
                    _ => cur.post_ch_bh += 1,
                }
            }
        }

        if let Some(rep) = run_viterbi_trellis(
            carrier_key,
            bucket.asn,
            bucket.as_org,
            bucket.country,
            bucket.bgp_prefix,
            sample_count,
            &steps,
            log_stay,
            log_switch,
            &log_prior,
        ) {
            reports.push(rep);
        }
    }

    reports.sort_by(|a, b| {
        b.sample_count
            .cmp(&a.sample_count)
            .then_with(|| a.carrier_key.cmp(&b.carrier_key))
    });
    reports.truncate(96);
    reports
}

/// Decodes hidden carrier transit regimes directly from ClickHouse pre-aggregated 5-minute / hourly frames,
/// partitioning by `(ASN, BGP Supernet)` when `f.bgp_prefix` is populated and merging multiple `/24` subnets
/// inside the same `(carrier_key, frame_ms)` time slice cleanly.
pub fn decode_carrier_regimes_from_frames(
    frames: &[CarrierFrameInput],
) -> Vec<CarrierRegimeReport> {
    #[derive(Default)]
    struct FrameBucket {
        asn: u32,
        as_org: String,
        country: String,
        bgp_prefix: String,
        sample_count: u64,
        steps_by_ts: BTreeMap<u64, ObsStep>,
    }

    let mut carriers: HashMap<String, FrameBucket> = HashMap::new();
    for f in frames {
        let bgp = f.bgp_prefix.trim();
        let key = if f.asn > 0 {
            if !bgp.is_empty() {
                format!("AS{}:{bgp}", f.asn)
            } else {
                format!("AS{}", f.asn)
            }
        } else if !bgp.is_empty() {
            bgp.to_string()
        } else if !f.carrier_subnet.is_empty() {
            f.carrier_subnet.clone()
        } else {
            continue;
        };
        let entry = carriers.entry(key).or_default();
        if entry.asn == 0 && f.asn > 0 {
            entry.asn = f.asn;
        }
        if entry.as_org.is_empty() && !f.as_org.is_empty() {
            entry.as_org = f.as_org.clone();
        }
        if entry.country.is_empty() && !f.country.is_empty() {
            entry.country = f.country.clone();
        }
        if entry.bgp_prefix.is_empty() && !bgp.is_empty() {
            entry.bgp_prefix = bgp.to_string();
        }
        entry.sample_count = entry.sample_count.saturating_add(f.sample_count);
        let step = entry
            .steps_by_ts
            .entry(f.frame_ms)
            .or_insert_with(|| ObsStep {
                ts_ms: f.frame_ms,
                ..Default::default()
            });
        step.ok = step.ok.saturating_add(f.ok_total);
        step.mit_ok[1] = step.mit_ok[1].saturating_add(f.parser_mit_ok);
        step.mit_ok[2] = step.mit_ok[2].saturating_add(f.inj_mit_ok);
        step.mit_ok[3] = step.mit_ok[3].saturating_add(f.etc_mit_ok);
        step.mit_ok[4] = step.mit_ok[4].saturating_add(f.pep_mit_ok);
        step.mit_ok[5] = step.mit_ok[5].saturating_add(f.ix_mit_ok);
        step.synack_bh = step.synack_bh.saturating_add(f.synack_bh);
        step.post_ch_bh = step.post_ch_bh.saturating_add(f.post_ch_bh);
        step.injector_ev = step.injector_ev.saturating_add(f.injector_ev);
        step.etc_freeze_ev = step.etc_freeze_ev.saturating_add(f.etc_freeze_ev);
        step.pep_ev = step.pep_ev.saturating_add(f.pep_ev);
        step.short_ix_ev = step.short_ix_ev.saturating_add(f.short_ix_ev);
    }

    let log_stay = 0.95_f64.ln();
    let log_switch = 0.01_f64.ln();
    let log_prior = [
        0.75_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
        0.05_f64.ln(),
    ];

    let mut reports = Vec::with_capacity(carriers.len());
    for (carrier_key, bucket) in carriers {
        let steps: Vec<ObsStep> = bucket.steps_by_ts.into_values().collect();
        if let Some(rep) = run_viterbi_trellis(
            carrier_key,
            bucket.asn,
            bucket.as_org,
            bucket.country,
            bucket.bgp_prefix,
            bucket.sample_count,
            &steps,
            log_stay,
            log_switch,
            &log_prior,
        ) {
            reports.push(rep);
        }
    }
    reports.sort_by(|a, b| {
        b.sample_count
            .cmp(&a.sample_count)
            .then_with(|| a.carrier_key.cmp(&b.carrier_key))
    });
    reports.truncate(96);
    reports
}

#[allow(clippy::too_many_arguments)]
fn run_viterbi_trellis(
    carrier_key: String,
    asn: u32,
    as_org: String,
    country: String,
    bgp_prefix: String,
    sample_count: u64,
    steps: &[ObsStep],
    log_stay: f64,
    log_switch: f64,
    log_prior: &[f64; NUM_REGIMES],
) -> Option<CarrierRegimeReport> {
    let t_len = steps.len();
    if t_len == 0 || sample_count == 0 {
        return None;
    }
    let mut dp = vec![[f64::NEG_INFINITY; NUM_REGIMES]; t_len];
    let mut backptr = vec![[0usize; NUM_REGIMES]; t_len];

    for (s, &prior) in log_prior.iter().enumerate() {
        dp[0][s] = prior + steps[0].log_emission(s);
    }

    for t in 1..t_len {
        for next_s in 0..NUM_REGIMES {
            let emit = steps[t].log_emission(next_s);
            let mut best_val = f64::NEG_INFINITY;
            let mut best_prev = 0usize;
            for (prev_s, &prev_score) in dp[t - 1].iter().enumerate() {
                let trans = if prev_s == next_s {
                    log_stay
                } else {
                    log_switch
                };
                let cand = prev_score + trans + emit;
                if cand > best_val {
                    best_val = cand;
                    best_prev = prev_s;
                }
            }
            dp[t][next_s] = best_val;
            backptr[t][next_s] = best_prev;
        }
    }

    let mut ranked_final: Vec<(usize, f64)> = dp[t_len - 1].iter().copied().enumerate().collect();
    ranked_final.sort_by(|a, b| b.1.total_cmp(&a.1));
    let best_final_state = ranked_final[0].0;
    let margin = (ranked_final[0].1 - ranked_final[1].1).clamp(0.0, 12.0);
    let posterior_prob = 1.0 / (1.0 + (-margin).exp());
    let confidence_pct = ((posterior_prob * 100.0).round() as u8).clamp(55, 99);

    let mut path = vec![0usize; t_len];
    path[t_len - 1] = best_final_state;
    for t in (1..t_len).rev() {
        path[t - 1] = backptr[t][path[t]];
    }

    let mut transitions_count = 0u32;
    let mut last_change_point_ms = 0u64;
    for t in 1..t_len {
        if path[t] != path[t - 1] {
            transitions_count += 1;
            last_change_point_ms = steps[t].ts_ms;
        }
    }

    Some(CarrierRegimeReport {
        asn,
        as_org,
        country,
        bgp_prefix,
        carrier_key,
        current_regime: REGIME_NAMES[best_final_state].to_string(),
        confidence_pct,
        last_change_point_ms,
        transitions_count,
        sample_count,
        recommended_ensemble: recommended_ensemble_for_regime(best_final_state),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_ev(ts_ms: u64, id: u64, asn: u32, kind: &str, syn_ttl: u8) -> ForensicChRow {
        ForensicChRow {
            ts_ms,
            id,
            kind: kind.to_string(),
            is_anomaly: u8::from(kind != "handshake_ok"),
            client_ip: "198.51.100.10".to_string(),
            subnet: "198.51.100.0/24".to_string(),
            asn,
            as_org: "Nordic Transit".to_string(),
            country: "FI".to_string(),
            strategy: "record_guillotine".to_string(),
            syn_ttl,
            anomaly_ttl: 54,
            syn_rtt_ms: 24,
            ..Default::default()
        }
    }

    #[test]
    fn test_viterbi_absorbs_isolated_radio_drop_and_detects_policy_change_points() {
        let base = 1_800_000_000_000u64;
        // Carrier 64501: 12 clean handshakes + 1 isolated radio synack_blackhole -> stays `transparent` (`0` transitions)
        let mut events = Vec::new();
        for i in 0..12u64 {
            events.push(mk_ev(base + i * 60_000, i + 1, 64501, "handshake_ok", 54));
        }
        events.push(mk_ev(base + 370_000, 99, 64501, "synack_blackhole", 54));

        // Carrier 64502: starts `transparent` for 20m, then shifts to 16 KiB post-HS shaper at `base + 1_800_000`!
        for i in 0..8u64 {
            events.push(mk_ev(base + i * 60_000, 200 + i, 64502, "handshake_ok", 54));
        }
        let cp_ts = base + 1_800_000;
        for i in 0..4u64 {
            events.push(mk_ev(
                cp_ts + i * 10_000,
                300 + i,
                64502,
                "byte_budget_freeze",
                54,
            ));
        }

        // Carrier 64503: Short IX hop with H14 decoy overreach -> `short_ix_no_decoy`
        for i in 0..3u64 {
            events.push(mk_ev(
                base + i * 5_000,
                400 + i,
                64503,
                "decoy_ttl_overreach",
                60,
            ));
        }

        let reports = decode_carrier_regimes(&events);
        let r1 = reports.iter().find(|r| r.asn == 64501).unwrap();
        assert_eq!(r1.current_regime, "transparent");
        assert_eq!(r1.transitions_count, 0);

        let r2 = reports.iter().find(|r| r.asn == 64502).unwrap();
        assert_eq!(r2.current_regime, "post_hs_etc_shaper");
        assert!(r2.transitions_count >= 1);
        assert_eq!(r2.last_change_point_ms, cp_ts);
        assert_eq!(r2.recommended_ensemble[0].profile, "gen_cg_rg_fp_psd");

        let r3 = reports.iter().find(|r| r.asn == 64503).unwrap();
        assert_eq!(r3.current_regime, "short_ix_no_decoy");
        assert_eq!(r3.recommended_ensemble[0].profile, "hybrid_ix_guillotine");

        // Post-healing memory check: after Carrier 64502 switches to `gen_cg_rg_fp_psd` and delivers
        // 30 consecutive clean handshakes (`0` freezes), Viterbi MUST retain `post_hs_etc_shaper`!
        for i in 0..30u64 {
            let mut healed = mk_ev(
                cp_ts + 300_000 + i * 30_000,
                500 + i,
                64502,
                "handshake_ok",
                54,
            );
            healed.strategy = "gen_cg_rg_fp_psd".to_string();
            healed.shaped_bytes = 65_536;
            events.push(healed);
        }
        let healed_reports = decode_carrier_regimes(&events);
        let r2_healed = healed_reports.iter().find(|r| r.asn == 64502).unwrap();
        assert_eq!(r2_healed.current_regime, "post_hs_etc_shaper");

        // Once unmitigated `single_hole` succeeds cleanly for 20 sessions (`shaped_bytes = 0`),
        // Viterbi detects genuine middlebox removal and transitions back to `transparent`!
        let clear_ts = cp_ts + 2_000_000;
        for i in 0..20u64 {
            let mut unmit = mk_ev(clear_ts + i * 20_000, 600 + i, 64502, "handshake_ok", 54);
            unmit.strategy = "single_hole".to_string();
            events.push(unmit);
        }
        let cleared_reports = decode_carrier_regimes(&events);
        let r2_cleared = cleared_reports.iter().find(|r| r.asn == 64502).unwrap();
        assert_eq!(r2_cleared.current_regime, "transparent");

        // Fix #3: Regional Per-(ASN, BGP Supernet) isolation prevents healthy regional supernets
        // from diluting active middlebox injectors in another regional supernet of the same ASN!
        let mut rtk_events = Vec::new();
        for i in 0..40u64 {
            let mut ok_reg = mk_ev(base + i * 15_000, 800 + i, 12389, "handshake_ok", 56);
            ok_reg.subnet = "89.109.10.0/24".into();
            rtk_events.push(ok_reg);
        }
        for i in 0..5u64 {
            let mut inj_reg = mk_ev(base + i * 10_000, 900 + i, 12389, "spoofed_rst", 53);
            inj_reg.subnet = "82.208.125.0/24".into();
            inj_reg.anomaly_ttl = 120;
            rtk_events.push(inj_reg);
        }
        let mut bgp_map = HashMap::new();
        bgp_map.insert("89.109.10.0/24".into(), "89.109.0.0/18".into());
        bgp_map.insert("82.208.125.0/24".into(), "82.208.64.0/18".into());
        let reg_reports = decode_carrier_regimes_with_bgp(&rtk_events, &bgp_map);
        let r_healthy = reg_reports
            .iter()
            .find(|r| r.carrier_key == "AS12389:89.109.0.0/18")
            .unwrap();
        let r_impaired = reg_reports
            .iter()
            .find(|r| r.carrier_key == "AS12389:82.208.64.0/18")
            .unwrap();
        assert_eq!(r_healthy.current_regime, "transparent");
        assert_eq!(r_impaired.current_regime, "active_injector");
    }
}
