use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::correlation::{detect_cross_asn_correlations, resolve_live_wave_profile};
use crate::mmdb::MmdbEnricher;
use crate::models::{
    ALL_PROFILES, ALL_STRATEGIES_MASK, ANTI_FREEZE_MASK, AsnFacet, CarrierRegimeReport,
    DecisionChRow, DiscoveredPattern, EnsembleSlot, FREEZE_BUCKET_LABELS, FacetsResponse,
    ForensicChRow, FreezeBucketRow, GroupByDim, GroupedRow, HwmChRow, HwmState, KindCountRow,
    MAX_ENSEMBLE_SLOTS, MicroKnobsConfig, NUM_PROFILES, NUM_STRATEGIES, PlaybookConfig,
    PlaybookRule, QueryRequest, QueryResponse, QuerySummary, StrategyPerfRow, StrategyPlaybook,
    TimelineBucket, TtlClusterRow, choose_timeline_step_ms, classify_ttl_delta,
    freeze_bucket_index, is_effective_failure_event, is_hybrid_profile_name, is_ok_kind,
    is_pre_3whs_scanner_probe, is_pre_sni_failure_event, is_scanner_kind, now_unix_ms,
    parse_hybrid_4phase, profile_index_from_name, rescale_ensemble_to_budget,
};

const PLAYBOOK_RULE_TTL_MS: u64 = 48 * 3_600_000;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Storage & analytical query abstraction implemented by `ClickHouseBackend` (Native TCP `:9000`)
/// and `MemoryBackend` (deterministic embedded/test engine).
pub trait AnalyticsBackend: Send + Sync + 'static {
    fn backend_kind(&self) -> &'static str;
    fn ping(&self) -> BoxFut<'_, Result<(), String>>;
    fn init_schema(&self) -> BoxFut<'_, Result<(), String>>;
    fn load_remote_hwm(&self) -> BoxFut<'_, Result<Option<HwmState>, String>>;
    fn save_remote_hwm(&self, row: HwmChRow) -> BoxFut<'_, Result<(), String>>;
    fn insert_forensics(&self, rows: Vec<ForensicChRow>) -> BoxFut<'_, Result<(), String>>;
    fn insert_decisions(&self, rows: Vec<DecisionChRow>) -> BoxFut<'_, Result<(), String>>;
    fn query_facets(&self) -> BoxFut<'_, Result<FacetsResponse, String>>;
    fn execute_query(&self, req: QueryRequest) -> BoxFut<'_, Result<QueryResponse, String>>;
    fn fetch_recent_events(
        &self,
        lookback_hours: u64,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<ForensicChRow>, String>>;
    fn fetch_playbook_inputs(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<PlaybookStatInput>, String>>;
    fn fetch_viterbi_regimes(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<CarrierRegimeReport>, String>>;
    fn compute_playbook(
        &self,
        cfg: PlaybookConfig,
        based_on_dec_hwm: u64,
    ) -> BoxFut<'_, Result<StrategyPlaybook, String>>;
}

/// Hourly per-subnet per-strategy roll-up sample fed into 3-Level Cross-ASN Playbook synthesis.
#[derive(Debug, Clone, Default)]
pub struct PlaybookStatInput {
    pub hour_ms: u64,
    pub subnet: String,
    pub asn: u32,
    pub as_org: String,
    pub country: String,
    pub bgp_prefix: String,
    pub strategy: String,
    pub ok: u64,
    pub fail: u64,
    pub freezes: u64,
}

struct ScopeAcc {
    asn: u32,
    as_org: String,
    country: String,
    bgp_prefix: String,
    raw_ok: u64,
    raw_fail: u64,
    freezes: u64,
    last_active_ms: u64,
    w_ok: [f64; NUM_PROFILES],
    w_fail: [f64; NUM_PROFILES],
    raw_tries: [u64; NUM_PROFILES],
    /// Exact stats for dynamically evolved `gen_<p1>_<p2>_<d>_<p4>` formulas outside the 8 seed `ALL_PROFILES[16..24]` slots.
    custom_gen: HashMap<String, (f64, f64, u64)>,
}

impl Default for ScopeAcc {
    fn default() -> Self {
        Self {
            asn: 0,
            as_org: String::new(),
            country: String::new(),
            bgp_prefix: String::new(),
            raw_ok: 0,
            raw_fail: 0,
            freezes: 0,
            last_active_ms: 0,
            w_ok: [0.0; NUM_PROFILES],
            w_fail: [0.0; NUM_PROFILES],
            raw_tries: [0; NUM_PROFILES],
            custom_gen: HashMap::new(),
        }
    }
}

fn map_hybrid_to_base_strategy_idx(p_idx: usize) -> usize {
    match p_idx {
        0..=11 => p_idx,
        12 => 11, // hybrid_pep_morph -> inorder_record_step
        13 => 8,  // hybrid_ix_guillotine -> decoy_free_microslice
        14 => 9,  // hybrid_bng_wide_psd -> ccs_ack_gate
        15 => 11, // hybrid_pep_psd -> inorder_record_step
        16 => 9,  // gen_cg_rg_fp_psd -> ccs_ack_gate
        17 => 5,  // gen_pc_cg_fp_psd -> paced_checkerboard
        18 => 3,  // gen_ms_rg_bt_psd -> multi_slice
        19 => 10, // gen_pc_jm_bt_psd -> jitter_frame_morph
        20 => 9,  // gen_cg_pc_nd_psd -> ccs_ack_gate
        21 => 7,  // gen_wc_cg_fp_jm -> window_cascade
        22 => 10, // gen_jm_dr_fp_psd -> jitter_frame_morph
        23 => 11, // gen_wc_ir_fp_ijm -> inorder_record_step
        24 => 4,  // gen_rg_pc_fp_psd -> record_guillotine
        25 => 3,  // gen_ms_cg_fp_psd -> multi_slice
        26 => 9,  // gen_cg_pc_bt_psd -> ccs_ack_gate
        27 => 3,  // gen_ms_rg_nd_psd -> multi_slice
        28 => 5,  // gen_pc_jm_nd_psd -> paced_checkerboard
        29 => 4,  // gen_dr_rg_fp_psd -> record_guillotine
        30 => 11, // gen_wc_ir_fp_psd -> inorder_record_step
        _ => 11,  // gen_wc_ir_nd_psd -> inorder_record_step
    }
}

fn normalize_ensemble_weights(mut slots: Vec<(String, f64)>) -> Vec<EnsembleSlot> {
    slots.truncate(MAX_ENSEMBLE_SLOTS);
    if slots.is_empty() {
        return Vec::new();
    }
    let sum: f64 = slots.iter().map(|(_, s)| *s).sum();
    if sum <= 0.0001 {
        return vec![EnsembleSlot {
            profile: slots[0].0.clone(),
            weight_pct: 100,
        }];
    }
    let mut out: Vec<EnsembleSlot> = slots
        .iter()
        .map(|(p, s)| EnsembleSlot {
            profile: p.clone(),
            weight_pct: (((*s / sum) * 100.0).round() as u8).max(5),
        })
        .collect();
    let total_pct: i32 = out.iter().map(|e| e.weight_pct as i32).sum();
    let diff = 100 - total_pct;
    out[0].weight_pct = (out[0].weight_pct as i32 + diff).clamp(10, 100) as u8;
    out
}

impl ScopeAcc {
    fn synthesize_rule(
        &self,
        cidr: String,
        rule_scope: &str,
        now_ms: u64,
        threshold: u64,
    ) -> Option<PlaybookRule> {
        let total_samples = self.raw_ok.saturating_add(self.raw_fail);
        if total_samples < threshold {
            return None;
        }
        let effective_last_ms = if self.last_active_ms > 0 {
            self.last_active_ms.saturating_add(3_600_000).min(now_ms)
        } else {
            now_ms
        };
        let expires = effective_last_ms.saturating_add(PLAYBOOK_RULE_TTL_MS);
        if expires <= now_ms {
            return None;
        }

        // Disable base arms with >= 3 tries and > 40% weighted failure rate; keep untried/healthy arms open
        let mut allowed_mask = ALL_STRATEGIES_MASK;
        let mut best_name_and_base: Option<(String, usize)> = None;
        let mut best_score = -1.0f64;
        let mut ranked_candidates: Vec<(String, usize, f64)> = Vec::new();

        #[allow(clippy::needless_range_loop)]
        for idx in 0..NUM_PROFILES {
            let tries = self.raw_tries[idx];
            let wok = self.w_ok[idx];
            let wfail = self.w_fail[idx];
            let wtot = wok + wfail;
            if idx < NUM_STRATEGIES && tries >= 3 && wtot > 0.01 && (wfail / wtot) > 0.40 {
                allowed_mask &= !(1u16 << idx);
            }
            if tries > 0 {
                let score = (wok + 0.75) / (wok + wfail * 2.0 + 1.25);
                let base = map_hybrid_to_base_strategy_idx(idx);
                let prof_name = ALL_PROFILES[idx].to_string();
                if score > best_score {
                    best_score = score;
                    best_name_and_base = Some((prof_name.clone(), base));
                }
                if score >= 0.45 {
                    ranked_candidates.push((prof_name, base, score));
                }
            }
        }

        let mut custom_keys: Vec<&String> = self.custom_gen.keys().collect();
        custom_keys.sort();
        for slug in custom_keys {
            let &(wok, wfail, tries) = &self.custom_gen[slug];
            if tries == 0 {
                continue;
            }
            let base = parse_hybrid_4phase(slug)
                .map(|p| {
                    if p.post_hs >= 12
                        && (p.server_hello < 3 || p.server_hello == 4)
                        && p.inbound >= 3
                        && p.inbound != 4
                    {
                        p.inbound.min(NUM_STRATEGIES - 1)
                    } else {
                        p.server_hello.min(NUM_STRATEGIES - 1)
                    }
                })
                .unwrap_or(4);
            let score = (wok + 0.75) / (wok + wfail * 2.0 + 1.25);
            if score > best_score {
                best_score = score;
                best_name_and_base = Some((slug.clone(), base));
            }
            if score >= 0.45 {
                ranked_candidates.push((slug.clone(), base, score));
            }
        }

        if allowed_mask == 0 {
            allowed_mask = ANTI_FREEZE_MASK;
        }
        if self.freezes > 0 && (allowed_mask & ANTI_FREEZE_MASK) != 0 {
            allowed_mask &= ANTI_FREEZE_MASK;
        }

        // Filter candidates through allowed_mask and synthesize a weighted Top-3 ensemble
        ranked_candidates.retain(|&(_, base, _)| (allowed_mask & (1u16 << base)) != 0);
        ranked_candidates.sort_by(|a, b| b.2.total_cmp(&a.2));

        let preferred_strategy = best_name_and_base
            .filter(|&(_, base)| (allowed_mask & (1u16 << base)) != 0)
            .map(|(name, _)| name)
            .or_else(|| ranked_candidates.first().map(|(name, _, _)| name.clone()));

        // Build diverse Top-5 Ensemble (injecting complementary 4-phase hybrid counterparts across the 32-profile pool)
        let mut ensemble_raw: Vec<(String, f64)> = ranked_candidates
            .iter()
            .take(MAX_ENSEMBLE_SLOTS)
            .map(|(name, _, sc)| (name.clone(), sc * sc))
            .collect();

        let inferred_regime = if self.freezes > 0 {
            "post_hs_etc_shaper"
        } else if preferred_strategy.as_deref() == Some("inorder_record_step") {
            "split_tcp_pep"
        } else if preferred_strategy.as_deref() == Some("decoy_free_microslice") {
            "short_ix_no_decoy"
        } else {
            "transparent"
        };

        // Deterministic FNV-1a scope hash so independent ASNs/subnets rotate across all compatible 4-phase hybrids
        // instead of collapsing onto a single global hybrid companion!
        let mut scope_hash = 0xcbf2_9ce4_8422_2325u64 ^ (self.asn as u64);
        for &b in cidr.as_bytes() {
            scope_hash ^= b as u64;
            scope_hash = scope_hash.wrapping_mul(0x0100_0000_01b3);
        }
        const TRANSPARENT_HYBRID_RING: [&str; 18] = [
            "hybrid_bng_wide_psd",
            "gen_cg_rg_fp_psd",
            "gen_pc_cg_fp_psd",
            "gen_ms_rg_bt_psd",
            "gen_pc_jm_bt_psd",
            "gen_cg_pc_nd_psd",
            "gen_wc_cg_fp_jm",
            "gen_jm_dr_fp_psd",
            "gen_wc_ir_fp_ijm",
            "hybrid_ix_guillotine",
            "gen_rg_pc_fp_psd",
            "gen_ms_cg_fp_psd",
            "gen_cg_pc_bt_psd",
            "gen_ms_rg_nd_psd",
            "gen_pc_jm_nd_psd",
            "gen_dr_rg_fp_psd",
            "gen_wc_ir_fp_psd",
            "gen_wc_ir_nd_psd",
        ];
        const ETC_SHAPER_RING: [&str; 10] = [
            "gen_cg_rg_fp_psd",
            "hybrid_bng_wide_psd",
            "gen_pc_cg_fp_psd",
            "gen_ms_rg_bt_psd",
            "gen_rg_pc_fp_psd",
            "gen_ms_cg_fp_psd",
            "gen_cg_pc_bt_psd",
            "gen_pc_jm_bt_psd",
            "gen_dr_rg_fp_psd",
            "gen_cg_pc_nd_psd",
        ];
        const PEP_RING: [&str; 5] = [
            "hybrid_pep_morph",
            "hybrid_pep_psd",
            "gen_wc_ir_fp_ijm",
            "gen_wc_ir_fp_psd",
            "gen_wc_ir_nd_psd",
        ];
        const SHORT_IX_RING: [&str; 5] = [
            "hybrid_ix_guillotine",
            "hybrid_bng_wide_psd",
            "gen_cg_pc_nd_psd",
            "gen_ms_rg_nd_psd",
            "gen_pc_jm_nd_psd",
        ];
        let active_ring: &[&str] = match inferred_regime {
            "post_hs_etc_shaper" => &ETC_SHAPER_RING,
            "split_tcp_pep" => &PEP_RING,
            "short_ix_no_decoy" => &SHORT_IX_RING,
            _ => &TRANSPARENT_HYBRID_RING,
        };

        if !ensemble_raw.is_empty() {
            let lead_score = ensemble_raw[0].1;
            let mut hybrid_count_in_raw = ensemble_raw
                .iter()
                .filter(|(n, _)| is_hybrid_profile_name(n))
                .count();
            let target_hybrids = if total_samples >= 24 { 2 } else { 1 };
            let target_min_slots = if total_samples >= 30 { 4 } else { 2 };
            let mut step = 0usize;
            while step < active_ring.len()
                && (hybrid_count_in_raw < target_hybrids || ensemble_raw.len() < target_min_slots)
            {
                let cand =
                    active_ring[((scope_hash as usize).wrapping_add(step * 5)) % active_ring.len()];
                step += 1;
                if ensemble_raw.iter().any(|(n, _)| n == cand) {
                    continue;
                }
                if let Some(p_idx) = profile_index_from_name(cand) {
                    let base = map_hybrid_to_base_strategy_idx(p_idx);
                    if (allowed_mask & (1u16 << base)) == 0 {
                        continue;
                    }
                }
                if ensemble_raw.len() >= MAX_ENSEMBLE_SLOTS {
                    ensemble_raw.pop();
                }
                let factor = match hybrid_count_in_raw {
                    0 => 0.42,
                    1 => 0.30,
                    _ => 0.22,
                };
                ensemble_raw.push((cand.to_string(), lead_score * factor));
                hybrid_count_in_raw += 1;
                if ensemble_raw.len() >= MAX_ENSEMBLE_SLOTS && hybrid_count_in_raw >= target_hybrids
                {
                    break;
                }
            }
        }
        let ensemble = normalize_ensemble_weights(ensemble_raw);

        let knobs_hint = Some(MicroKnobsConfig {
            synack_win_min: if inferred_regime == "split_tcp_pep" {
                24
            } else {
                16
            },
            synack_win_max: if inferred_regime == "split_tcp_pep" {
                36
            } else {
                24
            },
            pace_scale_pct: if self.freezes > 0 { 115 } else { 100 },
            shaping_budget_kib: if self.freezes > 0 { 128 } else { 64 },
            decoy_ttl_margin: if inferred_regime == "short_ix_no_decoy" {
                4
            } else {
                3
            },
            sni_cut_offset: 2,
            frame_profile: 1,
            jitter_pct: 22,
        });

        let win_rate_pct = if total_samples > 0 {
            ((self.raw_ok as f64 / total_samples as f64) * 1000.0).round() / 10.0
        } else {
            100.0
        };
        let quic_profile = match inferred_regime {
            "short_ix_no_decoy" => "passthrough",
            "post_hs_etc_shaper" | "tls_record_parser" | "active_injector" => "multi_decoy",
            "transparent" if total_samples >= 20 && self.raw_fail == 0 && self.freezes == 0 => {
                "passthrough"
            }
            _ => "standard_decoy",
        };

        Some(PlaybookRule {
            cidr,
            asn: self.asn,
            as_org: self.as_org.clone(),
            country: self.country.clone(),
            bgp_prefix: self.bgp_prefix.clone(),
            rule_scope: rule_scope.to_string(),
            allowed_strategies_mask: allowed_mask,
            preferred_strategy,
            ensemble,
            canary_pct: 4,
            viterbi_regime: Some(inferred_regime.to_string()),
            quic_profile: Some(quic_profile.to_string()),
            knobs_hint,
            force_128k_boost: self.freezes > 0,
            operator_pinned: false,
            expires_unix_ms: expires,
            sample_count: total_samples,
            win_rate_pct,
        })
    }
}

/// Overlays decoded `HMM + Viterbi` carrier transit regimes & regime-tailored hybrid ensembles onto a synthesized Playbook.
/// Matches exact `(ASN, BGP Supernet)` (`AS{asn}:{bgp_prefix}`) first before falling back to `AS{asn}` so healthy regional
/// BGP supernets never overwrite or dilute impaired regional BGP supernets inside multi-region carriers.
pub fn enrich_playbook_with_viterbi_regimes(
    pb: &mut StrategyPlaybook,
    regimes: &[CarrierRegimeReport],
) {
    enrich_playbook_with_viterbi_regimes_and_slots(pb, regimes, &[]);
}

/// Same as [`enrich_playbook_with_viterbi_regimes`], additionally resolving static seed `gen_*` profiles
/// onto the active live `NeuralEngine` `generative_hybrids` slots and enforcing a balanced `76% / 24%` split.
pub fn enrich_playbook_with_viterbi_regimes_and_slots(
    pb: &mut StrategyPlaybook,
    regimes: &[CarrierRegimeReport],
    active_gen_hybrids: &[String],
) {
    const VITERBI_WEIGHT_PCT: u8 = 24;
    const KEEP_BUDGET_PCT: u8 = 76;

    let mut by_asn: HashMap<u32, &CarrierRegimeReport> = HashMap::new();
    let mut by_key: HashMap<&str, &CarrierRegimeReport> = HashMap::new();
    for r in regimes {
        if r.asn > 0 {
            // Prefer largest-sample or unpartitioned fallback for ASN-level fallback map
            let replace = match by_asn.get(&r.asn) {
                None => true,
                Some(prev) => {
                    (r.bgp_prefix.is_empty() && !prev.bgp_prefix.is_empty())
                        || (r.bgp_prefix.is_empty() == prev.bgp_prefix.is_empty()
                            && r.sample_count > prev.sample_count)
                }
            };
            if replace {
                by_asn.insert(r.asn, r);
            }
        }
        by_key.insert(r.carrier_key.as_str(), r);
    }

    for rule in &mut pb.rules {
        if rule.operator_pinned {
            continue;
        }
        let regional_key = if rule.asn > 0 && !rule.bgp_prefix.is_empty() {
            Some(format!("AS{}:{}", rule.asn, rule.bgp_prefix))
        } else {
            None
        };
        let matched = regional_key
            .as_deref()
            .and_then(|rk| by_key.get(rk).copied())
            .or_else(|| {
                if !rule.bgp_prefix.is_empty() {
                    by_key.get(rule.bgp_prefix.as_str()).copied()
                } else {
                    None
                }
            })
            .or_else(|| {
                if rule.asn > 0 {
                    // Only fall back to ASN-wide report when that report itself is unpartitioned
                    // or matches this rule's BGP supernet!
                    by_asn
                        .get(&rule.asn)
                        .copied()
                        .filter(|r| r.bgp_prefix.is_empty() || r.bgp_prefix == rule.bgp_prefix)
                } else {
                    by_key.get(rule.cidr.as_str()).copied()
                }
            });
        if let Some(reg) = matched {
            rule.viterbi_regime = Some(reg.current_regime.clone());
            if reg.current_regime != "transparent" && reg.confidence_pct >= 70 {
                rule.quic_profile = Some(
                    match reg.current_regime.as_str() {
                        "short_ix_no_decoy" => "passthrough",
                        "tls_record_parser" | "active_injector" | "post_hs_etc_shaper" => {
                            "multi_decoy"
                        }
                        _ => "standard_decoy",
                    }
                    .to_string(),
                );
                if rule.ensemble.is_empty() {
                    rule.ensemble = reg
                        .recommended_ensemble
                        .iter()
                        .map(|s| EnsembleSlot {
                            profile: resolve_live_wave_profile(&s.profile, active_gen_hybrids),
                            weight_pct: s.weight_pct,
                        })
                        .collect();
                } else if let Some(top_rec) = reg.recommended_ensemble.first() {
                    let rec_profile =
                        resolve_live_wave_profile(&top_rec.profile, active_gen_hybrids);
                    if !rule.ensemble.iter().any(|e| e.profile == rec_profile) {
                        // Inject the decoded Viterbi regime's specialist 4-phase hybrid at a balanced 24% share
                        if let Some(pos) = rule
                            .ensemble
                            .iter()
                            .rposition(|e| is_hybrid_profile_name(&e.profile))
                            && rule.ensemble.len() >= MAX_ENSEMBLE_SLOTS
                            && pos > 0
                        {
                            rule.ensemble.remove(pos);
                        } else if rule.ensemble.len() >= MAX_ENSEMBLE_SLOTS {
                            rule.ensemble.pop();
                        }
                        rescale_ensemble_to_budget(&mut rule.ensemble, KEEP_BUDGET_PCT);
                        rule.ensemble.push(EnsembleSlot {
                            profile: rec_profile,
                            weight_pct: VITERBI_WEIGHT_PCT,
                        });
                    }
                }
                if reg.current_regime == "post_hs_etc_shaper" {
                    rule.force_128k_boost = true;
                    if let Some(ref mut kh) = rule.knobs_hint {
                        kh.shaping_budget_kib = 128;
                    }
                } else if reg.current_regime == "short_ix_no_decoy"
                    && let Some(ref mut kh) = rule.knobs_hint
                {
                    kh.decoy_ttl_margin = 4;
                }
            }
        }
    }
}

/// Synthesizes a 3-Level Hierarchical Cross-ASN `StrategyPlaybook` with exponential time-decay `exp(-age_hours / 6.0)`:
/// - **Level 1 (`subnet_24`)**: Exact `/24` & `/48` rules for active subnets (`>= min_samples`).
/// - **Level 2 (`bgp_umbrella`)**: Parent BGP supernet CIDR rules (`/12..23` from `.mmdb`) so brand-new `/24`s
///   inside a known ISP/mobile operator immediately inherit their carrier's proven strategy via LPM.
/// - **Level 3 (`global_preferred_strategy` + `global_allowed_mask`)**: Cross-ASN Consensus Prior ranking strategies
///   across independent ASNs so even a 100% unseen ASN warm-starts on the strongest cross-carrier strategy.
pub fn build_playbook_from_stats(
    inputs: &[PlaybookStatInput],
    min_samples: u64,
    based_on_dec_hwm: u64,
    now_ms: u64,
) -> StrategyPlaybook {
    let mut by_sub: HashMap<String, ScopeAcc> = HashMap::new();
    let mut by_bgp: HashMap<String, ScopeAcc> = HashMap::new();
    let mut by_carrier: HashMap<String, ScopeAcc> = HashMap::new();

    for item in inputs {
        let sub = item.subnet.trim();
        if sub.is_empty() {
            continue;
        }
        let age_hours = (now_ms.saturating_sub(item.hour_ms) as f64) / 3_600_000.0;
        let weight = (-age_hours / 6.0).exp().clamp(0.02, 1.0);
        let strat_trimmed = item.strategy.trim();
        let exact_fixed_idx = ALL_PROFILES
            .iter()
            .position(|&p| p.eq_ignore_ascii_case(strat_trimmed));
        let is_custom_gen = exact_fixed_idx.is_none()
            && strat_trimmed.starts_with("gen_")
            && parse_hybrid_4phase(strat_trimmed).is_some();
        let s_idx = if is_custom_gen {
            None
        } else {
            exact_fixed_idx.or_else(|| profile_index_from_name(strat_trimmed))
        };

        let accumulate = |acc: &mut ScopeAcc| {
            if acc.asn == 0 && item.asn > 0 {
                acc.asn = item.asn;
            }
            if acc.as_org.is_empty() && !item.as_org.is_empty() {
                acc.as_org = item.as_org.clone();
            }
            if acc.country.is_empty() && !item.country.is_empty() {
                acc.country = item.country.clone();
            }
            if acc.bgp_prefix.is_empty() && !item.bgp_prefix.is_empty() {
                acc.bgp_prefix = item.bgp_prefix.clone();
            }
            acc.raw_ok = acc.raw_ok.saturating_add(item.ok);
            acc.raw_fail = acc.raw_fail.saturating_add(item.fail);
            acc.freezes = acc.freezes.saturating_add(item.freezes);
            if item.ok.saturating_add(item.fail) > 0 {
                acc.last_active_ms = acc.last_active_ms.max(item.hour_ms);
            }
            if is_custom_gen {
                let entry = acc
                    .custom_gen
                    .entry(strat_trimmed.to_string())
                    .or_insert((0.0, 0.0, 0));
                entry.0 += (item.ok as f64) * weight;
                entry.1 += (item.fail as f64) * weight;
                entry.2 = entry.2.saturating_add(item.ok + item.fail);
            } else if let Some(si) = s_idx {
                acc.w_ok[si] += (item.ok as f64) * weight;
                acc.w_fail[si] += (item.fail as f64) * weight;
                acc.raw_tries[si] = acc.raw_tries[si].saturating_add(item.ok + item.fail);
            }
        };

        accumulate(by_sub.entry(sub.to_string()).or_default());

        let bgp = item.bgp_prefix.trim();
        if !bgp.is_empty() && bgp != sub {
            accumulate(by_bgp.entry(bgp.to_string()).or_default());
        }

        let carrier_key = if item.asn > 0 {
            format!("AS{}", item.asn)
        } else if !bgp.is_empty() {
            bgp.to_string()
        } else {
            sub.to_string()
        };
        accumulate(by_carrier.entry(carrier_key).or_default());
    }

    let threshold = min_samples.max(1);
    let mut rules = Vec::new();

    for (subnet, acc) in &by_sub {
        if let Some(rule) = acc.synthesize_rule(subnet.clone(), "subnet_24", now_ms, threshold) {
            rules.push(rule);
        }
    }
    for (bgp_cidr, acc) in &by_bgp {
        if by_sub.contains_key(bgp_cidr) {
            continue;
        }
        if let Some(rule) = acc.synthesize_rule(bgp_cidr.clone(), "bgp_umbrella", now_ms, threshold)
        {
            rules.push(rule);
        }
    }

    // Level 3: Cross-ASN Consensus Prior across independent ASNs/carriers
    // 1) Compute `global_allowed_mask` over the 12 base strategies + cross-carrier freeze guard (`ANTI_FREEZE_MASK`)
    let mut global_allowed_mask = ALL_STRATEGIES_MASK;
    let mut carrier_keys: Vec<&String> = by_carrier.keys().collect();
    carrier_keys.sort();

    for idx in 0..NUM_STRATEGIES {
        let mut winning_carriers = 0usize;
        let mut failing_carriers = 0usize;
        for &ck in &carrier_keys {
            let c_acc = &by_carrier[ck];
            let tries = c_acc.raw_tries[idx];
            if tries == 0 {
                continue;
            }
            let wok = c_acc.w_ok[idx];
            let wfail = c_acc.w_fail[idx];
            let wtot = wok + wfail;
            if tries >= 2 && wtot > 0.01 && (wok / wtot) >= 0.75 {
                winning_carriers += 1;
            }
            if tries >= 3 && wtot > 0.01 && (wfail / wtot) > 0.45 {
                failing_carriers += 1;
            }
        }
        if failing_carriers >= 2 && failing_carriers > winning_carriers {
            global_allowed_mask &= !(1u16 << idx);
        }
    }
    let freeze_carriers = by_carrier.values().filter(|c| c.freezes > 0).count();
    if freeze_carriers >= 2 && (global_allowed_mask & ANTI_FREEZE_MASK) != 0 {
        // Post-handshake 16..64 KiB byte-budget freeze is active across >= 2 carriers:
        // exclude non-shaping legacy arms `0..2` (`single_hole`, `disorder_reverse`, `dual_hole`) from global cold-start.
        global_allowed_mask &= ANTI_FREEZE_MASK;
    }
    if global_allowed_mask == 0 {
        global_allowed_mask = ANTI_FREEZE_MASK;
    }

    // 2) Elect `global_preferred_strategy` across all 32 `ALL_PROFILES` + observed `custom_gen` 4-phase hybrids,
    // suppressing cold-start echo-chamber micro-ASNs (`< threshold` total samples) and favoring Phase IV PSD/IJM
    // shapers when network-wide post-handshake freezes are observed.
    let mut global_preferred_strategy: Option<String> = None;
    let mut best_consensus_score = -1.0f64;

    let mut evaluate_candidate =
        |cand_name: &str, base_idx: usize, fixed_idx: Option<usize>, custom_slug: Option<&str>| {
            if (global_allowed_mask & (1u16 << base_idx)) == 0 {
                return;
            }
            let mut weighted_winning_carriers = 0.0f64;
            let mut established_winners = 0usize;
            let mut failing_carriers = 0usize;
            let mut sum_wok = 0.0f64;
            let mut sum_wfail = 0.0f64;
            let mut sum_tries = 0u64;

            for &ck in &carrier_keys {
                let c_acc = &by_carrier[ck];
                let (wok, wfail, tries) = if let Some(slug) = custom_slug {
                    c_acc.custom_gen.get(slug).copied().unwrap_or((0.0, 0.0, 0))
                } else if let Some(p_idx) = fixed_idx {
                    (
                        c_acc.w_ok[p_idx],
                        c_acc.w_fail[p_idx],
                        c_acc.raw_tries[p_idx],
                    )
                } else {
                    (0.0, 0.0, 0)
                };
                if tries == 0 {
                    continue;
                }
                let wtot = wok + wfail;
                sum_wok += wok;
                sum_wfail += wfail;
                sum_tries = sum_tries.saturating_add(tries);
                let c_total = c_acc.raw_ok.saturating_add(c_acc.raw_fail);
                if tries >= 2 && wtot > 0.01 && (wok / wtot) >= 0.75 {
                    if c_total >= threshold {
                        let credit = ((tries as f64) / (threshold.max(4) as f64))
                            .sqrt()
                            .clamp(0.65, 1.35);
                        weighted_winning_carriers += credit;
                        established_winners += 1;
                    } else {
                        // Micro-ASN below `min_samples` (typically echoing previous cold-start default)
                        weighted_winning_carriers += 0.15;
                    }
                }
                if tries >= 3 && wtot > 0.01 && (wfail / wtot) > 0.45 {
                    failing_carriers += 1;
                }
            }

            if sum_tries < threshold.min(5)
                || (failing_carriers >= 2 && (failing_carriers as f64) >= weighted_winning_carriers)
            {
                return;
            }
            let bayesian = (sum_wok + 1.0) / (sum_wok + sum_wfail * 2.0 + 2.0);
            if bayesian < 0.55 {
                return;
            }

            let is_hybrid = is_hybrid_profile_name(cand_name);
            let parsed = parse_hybrid_4phase(cand_name);
            let has_dedicated_post_hs_morph =
                parsed.is_some_and(|p| p.post_hs >= 12 || (is_hybrid && p.post_hs == 10));
            let freeze_bonus = if freeze_carriers > 0 {
                if has_dedicated_post_hs_morph {
                    0.28
                } else if (ANTI_FREEZE_MASK & (1u16 << base_idx)) != 0 {
                    0.08
                } else {
                    0.0
                }
            } else {
                0.0
            };
            let hybrid_bonus = if is_hybrid && established_winners >= 1 {
                0.12
            } else {
                0.0
            };
            let net_breadth =
                (weighted_winning_carriers - (failing_carriers as f64) * 0.50).max(0.0);
            let consensus_score = net_breadth * 0.35 + bayesian + freeze_bonus + hybrid_bonus;
            if consensus_score > best_consensus_score {
                best_consensus_score = consensus_score;
                global_preferred_strategy = Some(cand_name.to_string());
            }
        };

    for (idx, &prof_name) in ALL_PROFILES.iter().enumerate() {
        let base_idx = map_hybrid_to_base_strategy_idx(idx);
        evaluate_candidate(prof_name, base_idx, Some(idx), None);
    }

    let mut custom_slugs = std::collections::BTreeSet::new();
    for &ck in &carrier_keys {
        for slug in by_carrier[ck].custom_gen.keys() {
            custom_slugs.insert(slug.as_str());
        }
    }
    for slug in custom_slugs {
        let base_idx = parse_hybrid_4phase(slug)
            .map(|p| {
                if p.post_hs >= 12
                    && (p.server_hello < 3 || p.server_hello == 4)
                    && p.inbound >= 3
                    && p.inbound != 4
                {
                    p.inbound.min(NUM_STRATEGIES - 1)
                } else {
                    p.server_hello.min(NUM_STRATEGIES - 1)
                }
            })
            .unwrap_or(4);
        evaluate_candidate(slug, base_idx, None, Some(slug));
    }

    rules.sort_by(|a, b| {
        b.sample_count
            .cmp(&a.sample_count)
            .then_with(|| a.cidr.cmp(&b.cidr))
    });
    rules.truncate(512);

    StrategyPlaybook {
        version: now_ms / 1000,
        generated_unix_ms: now_ms,
        based_on_dec_hwm,
        source: "frontier-analytics".to_string(),
        global_allowed_mask,
        global_preferred_strategy,
        rules,
    }
}

/// Synthesizes retrospective analytical hypotheses specifically on the filtered query slice.
pub fn synthesize_slice_patterns(
    summary: &QuerySummary,
    strategy_matrix: &[StrategyPerfRow],
    freeze_buckets: &[FreezeBucketRow],
    ttl_clusters: &[TtlClusterRow],
    grouped_rows: &[GroupedRow],
    kind_breakdown: &[KindCountRow],
    group_by: GroupByDim,
) -> Vec<DiscoveredPattern> {
    let mut out = Vec::new();
    let kind_cnt = |name: &str| -> u64 {
        kind_breakdown
            .iter()
            .find(|k| k.kind == name)
            .map_or(0, |k| k.count)
    };

    // H14 / H15 / H16 new telemetry pattern cards
    let decoy_over = kind_cnt("decoy_ttl_overreach");
    if decoy_over > 0 {
        out.push(DiscoveredPattern {
            code: "DECOY_TTL_OVERREACH_H14".into(),
            severity: "high".into(),
            title: "Перелёт TTL-обманки до клиента на коротком IX / ECMP маршруте (H14)".into(),
            evidence: format!(
                "Обнаружено {decoy_over} случаев самоотравления сокета клиента после отправки TTL-приманки."
            ),
            recommendation:
                "Каузальный граф автоматически отключает обманки для подсети и переводит её на S9: decoy_free_microslice / S12: inorder_record_step."
                    .into(),
            events_count: decoy_over,
            affected_targets: 1,
        });
    }

    let rwnd_clamp = kind_cnt("rwnd_zero_clamp");
    if rwnd_clamp > 0 {
        out.push(DiscoveredPattern {
            code: "MIDDLEBOX_RWND_CLAMP_H15".into(),
            severity: "high".into(),
            title: "Скрытое удушение TCP Window транзитным узлом (rwnd <= 256 Б при wscale >= 6, H15)"
                .into(),
            evidence: format!(
                "Зафиксировано {rwnd_clamp} сессий с искусственным зажатием приёмного окна без RST/FIN."
            ),
            recommendation:
                "Включить 128 KiB профилирование со стратегией S11: jitter_frame_morph (апериодические простые длины кадров)."
                    .into(),
            events_count: rwnd_clamp,
            affected_targets: 1,
        });
    }

    let ack_ahead = kind_cnt("ack_ahead_of_snd_nxt");
    if ack_ahead > 0 {
        out.push(DiscoveredPattern {
            code: "SILENT_MITM_REDIRECT_H16".into(),
            severity: "high".into(),
            title: "Скрытая транзитная инъекция поддельного редиректа / MITM-ответа (клиент подтвердил ACK выше SND.NXT, H16)"
                .into(),
            evidence: format!(
                "В {ack_ahead} сессиях клиент прислал валидный ACK на байты сторонней инъекции (HTTP 302 / TLS Alert), которые сервер не отправлял."
            ),
            recommendation:
                "Каузальный эскалатор переводит подсеть на S7: paws_teardown / S5: record_guillotine / S10: ccs_ack_gate."
                    .into(),
            events_count: ack_ahead,
            affected_targets: 1,
        });
    }

    let corr_probes = kind_cnt("correlated_followup_probe") + kind_cnt("incomplete_ch_drip");
    if corr_probes >= 3 {
        out.push(DiscoveredPattern {
            code: "COORDINATED_DRIP_PROBES_H17_H18".into(),
            severity: "medium".into(),
            title: "Координированное доразведывание / капельное TLS-сканирование (H17 + H18)".into(),
            evidence: format!(
                "Перехвачено {} связанных follow-up зондов и капельных incomplete ClientHello сканеров.",
                corr_probes
            ),
            recommendation:
                "H17 уводит активные зонды в Stealth Cloak на веб-прикрытие, а H18 изолирует капельных ботов с учётом CGNAT-иммунитета."
                    .into(),
            events_count: corr_probes,
            affected_targets: 1,
        });
    }

    let tls_alert_tamper = kind_cnt("transit_tls_alert_tamper");
    if tls_alert_tamper > 0 {
        out.push(DiscoveredPattern {
            code: "TRANSIT_TLS_ALERT_TAMPER_H21".into(),
            severity: "high".into(),
            title: "Транзитное повреждение / MITM-вмешательство в ServerHello (Fatal TLS Alert, H21)".into(),
            evidence: format!(
                "Зафиксировано {tls_alert_tamper} входящих открытых Fatal TLS Alert сразу после отправки ServerHello."
            ),
            recommendation:
                "Каузальный граф эскалирует Phase II на S5: record_guillotine / S10: ccs_ack_gate и переводит QUIC на multi_decoy."
                    .into(),
            events_count: tls_alert_tamper,
            affected_targets: 1,
        });
    }

    let quic_scans = kind_cnt("undersized_quic_initial");
    if quic_scans > 0 {
        out.push(DiscoveredPattern {
            code: "UNDERSIZED_QUIC_SCAN_H24".into(),
            severity: "low".into(),
            title: "Нестандартные / укороченные QUIC Initial UDP-сканеры (< 1200 Б RFC 9000, H24)".into(),
            evidence: format!(
                "Отброшено {quic_scans} пакетов QUIC Initial с нарушением RFC 9000 §14.1 / §17.2 без срабатывания H11 circuit breaker."
            ),
            recommendation:
                "Пакеты отфильтрованы на контуре сканеров (NF_DROP) без влияния на QUIC-стратификацию реальных абонентов."
                    .into(),
            events_count: quic_scans,
            affected_targets: 1,
        });
    }

    // 1. Byte-budget freeze cluster on selected slice
    if let Some(top_freeze) = freeze_buckets
        .iter()
        .filter(|b| b.count > 0)
        .max_by_key(|b| b.count)
    {
        let total_freezes: u64 = freeze_buckets.iter().map(|b| b.count).sum();
        out.push(DiscoveredPattern {
            code: "DPI_BYTE_THRESHOLD_FREEZE".into(),
            severity: "high".into(),
            title: format!(
                "Пороговая заморозка потока в окне {} ({}..{} Б)",
                top_freeze.range_label, top_freeze.min_bytes, top_freeze.max_bytes
            ),
            evidence: format!(
                "В выбранном срезе обнаружено {} заморозок (доминирующий порог: {}).",
                total_freezes, top_freeze.range_label
            ),
            recommendation:
                "Применить Playbook с force_128k_boost и пулом RecordGuillotine / PacedCheckerboard / PawsTeardown для затронутых ASN."
                    .into(),
            events_count: total_freezes,
            affected_targets: summary.unique_subnets.max(1) as usize,
        });
    }

    // 2. Transit RST/FIN injector (delta < -3)
    let transit_inj: u64 = ttl_clusters
        .iter()
        .filter(|c| c.delta < -3)
        .map(|c| c.count)
        .sum();
    if transit_inj > 0
        && let Some(top) = ttl_clusters.iter().find(|c| c.delta < -3)
    {
        out.push(DiscoveredPattern {
            code: "TRANSIT_RST_FIN_INJECTOR".into(),
            severity: "high".into(),
            title: format!(
                "Транзитная инжекция TCP RST/FIN ближе клиента (ΔTTL = {})",
                top.delta
            ),
            evidence: format!(
                "Зафиксировано {} поддельных разрывов с TTL выше клиентского (образец IP: {}).",
                transit_inj, top.sample_ip
            ),
            recommendation:
                "Держать активными drop_spoofed_rst (H2), drop_spoofed_fin (H6) и стратегию PawsTeardown."
                    .into(),
            events_count: transit_inj,
            affected_targets: ttl_clusters.iter().filter(|c| c.delta < -3).count(),
        });
    }

    // 3. Stateless raw-SYN scanner wave (H13)
    let raw_syn: u64 = ttl_clusters
        .iter()
        .filter(|c| (189..=193).contains(&c.delta) || (125..=129).contains(&c.delta))
        .map(|c| c.count)
        .sum();
    if raw_syn > 0 {
        out.push(DiscoveredPattern {
            code: "STATELESS_RAW_SYN_WAVE".into(),
            severity: "medium".into(),
            title: "Волна stateless raw-socket сканирования masscan / zmap (ΔTTL = 191 / 127)"
                .into(),
            evidence: format!(
                "В выборке {} зондирований с сигнатурой userspace SYN TTL=255 и ядерным OS RST.",
                raw_syn
            ),
            recommendation:
                "Эвристика H13 изолирует такие IP в @ban_ips с 1-го пакета до conntrack.".into(),
            events_count: raw_syn,
            affected_targets: 1,
        });
    }

    // 4. Strategy divergence on the filtered slice (some arms >90% win-rate while others <65%)
    let active_arms: Vec<&StrategyPerfRow> = strategy_matrix
        .iter()
        .filter(|s| (s.ok + s.fail) >= 3)
        .collect();
    if active_arms.len() >= 2
        && let (Some(best), Some(worst)) = (
            active_arms
                .iter()
                .max_by(|a, b| a.win_rate_pct.total_cmp(&b.win_rate_pct)),
            active_arms
                .iter()
                .min_by(|a, b| a.win_rate_pct.total_cmp(&b.win_rate_pct)),
        )
        && (best.win_rate_pct - worst.win_rate_pct) >= 20.0
    {
        out.push(DiscoveredPattern {
            code: "STRATEGY_WINRATE_DIVERGENCE".into(),
            severity: "medium".into(),
            title: format!(
                "Расхождение эффективности стратегий: {} ({}%) против {} ({}%)",
                best.strategy, best.win_rate_pct, worst.strategy, worst.win_rate_pct
            ),
            evidence: format!(
                "На выбранном фильтре `{}` даёт {} успешных сессий из {}, тогда как `{}` теряет {} сессий.",
                best.strategy,
                best.ok,
                best.ok + best.fail,
                worst.strategy,
                worst.fail
            ),
            recommendation: format!(
                "Исключить `{}` в Playbook для данного оператора/среза и закрепить приоритет за `{}`.",
                worst.strategy, best.strategy
            ),
            events_count: worst.fail,
            affected_targets: 1,
        });
    }

    // 5. Degraded ASN / Subnet group rows
    if matches!(group_by, GroupByDim::Asn | GroupByDim::Subnet) {
        let degraded: Vec<&GroupedRow> = grouped_rows
            .iter()
            .filter(|r| r.fail >= 2 && r.win_rate_pct < 85.0)
            .collect();
        if !degraded.is_empty() {
            let worst = degraded[0];
            let fail_sum: u64 = degraded.iter().map(|r| r.fail).sum();
            out.push(DiscoveredPattern {
                code: "CARRIER_DELIVERY_DEGRADATION".into(),
                severity: "high".into(),
                title: format!(
                    "Деградация проходимости в {} сегментах (минимум {}% в {})",
                    degraded.len(),
                    worst.win_rate_pct,
                    worst.label
                ),
                evidence: format!(
                    "Сегмент `{}`: {} сбоев при {} успешных рукопожатиях (лучшая стратегия: `{}`).",
                    worst.label, worst.fail, worst.ok, worst.best_strategy
                ),
                recommendation:
                    "Сформировать и применить персональное правило StrategyPlaybook для этого ASN/подсети."
                        .into(),
                events_count: fail_sum,
                affected_targets: degraded.len(),
            });
        }
    }

    out
}

#[derive(Default)]
struct MemState {
    events: Vec<ForensicChRow>,
    decisions: Vec<DecisionChRow>,
    hwm: HwmState,
}

/// Embedded in-memory `AnalyticsBackend` implementing identical query/facet/playbook semantics
/// for deterministic integration tests and local dry-run mode.
#[derive(Default)]
pub struct MemoryBackend {
    inner: Mutex<MemState>,
    mmdb: Option<Arc<MmdbEnricher>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_mmdb(mut self, mmdb: Arc<MmdbEnricher>) -> Self {
        self.mmdb = Some(mmdb);
        self
    }

    fn build_bgp_map(&self, events: &[ForensicChRow]) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let Some(ref mmdb) = self.mmdb else {
            return map;
        };
        for ev in events {
            if !ev.subnet.is_empty() && !map.contains_key(&ev.subnet) {
                let (_, _, _, bgp) = mmdb.lookup_cidr_or_ip(&ev.subnet);
                if !bgp.is_empty() {
                    map.insert(ev.subnet.clone(), bgp);
                }
            }
        }
        map
    }
}

fn row_matches_filter(ev: &ForensicChRow, req: &QueryRequest) -> bool {
    if let Some(from) = req.from_ms
        && ev.ts_ms < from
    {
        return false;
    }
    if let Some(to) = req.to_ms
        && ev.ts_ms > to
    {
        return false;
    }
    if req.anomalies_only && ev.is_anomaly == 0 {
        return false;
    }
    if req.exclude_scanners && is_scanner_kind(&ev.kind) {
        return false;
    }
    if req.scanners_only && !is_scanner_kind(&ev.kind) {
        return false;
    }
    if let Some(asn) = req.asn
        && ev.asn != asn
    {
        return false;
    }
    if let Some(ref cc) = req.country
        && !cc.trim().is_empty()
        && !ev.country.eq_ignore_ascii_case(cc.trim())
    {
        return false;
    }
    if let Some(ref sub_ip) = req.subnet_or_ip {
        let q = sub_ip.trim();
        if !q.is_empty() && !ev.subnet.contains(q) && !ev.client_ip.contains(q) {
            return false;
        }
    }
    if let Some(ref sni) = req.sni {
        let q = sni.trim().to_ascii_lowercase();
        if !q.is_empty() && !ev.sni.to_ascii_lowercase().contains(&q) {
            return false;
        }
    }
    if let Some(ref os) = req.os {
        let q = os.trim();
        if !q.is_empty() && !ev.os.eq_ignore_ascii_case(q) {
            return false;
        }
    }
    if let Some(ref sig) = req.proto_sig {
        let q = sig.trim();
        if !q.is_empty() && !ev.proto_sig.eq_ignore_ascii_case(q) {
            return false;
        }
    }
    if let Some(min_b) = req.min_shaped_bytes
        && ev.shaped_bytes < min_b
    {
        return false;
    }
    if !req.strategies.is_empty()
        && !req
            .strategies
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(&ev.strategy))
    {
        return false;
    }
    if !req.kinds.is_empty()
        && !req
            .kinds
            .iter()
            .any(|k| k.trim().eq_ignore_ascii_case(&ev.kind))
    {
        return false;
    }
    true
}

pub fn evaluate_query_on_slice(
    matched: &[ForensicChRow],
    decisions_all: &[DecisionChRow],
    req: &QueryRequest,
    elapsed_ms: u64,
) -> QueryResponse {
    let mut ok_events = 0u64;
    let mut fail_events = 0u64;
    let mut pre_sni_fail_events = 0u64;
    let mut anomaly_events = 0u64;
    let mut scanner_events = 0u64;
    let mut ips = HashSet::new();
    let mut subnets = HashSet::new();
    let mut asns = HashSet::new();

    #[derive(Default, Clone)]
    struct StratAcc {
        ok: u64,
        fail: u64,
        retrans_sum: u64,
        rtt_sum: u64,
        rtt_cnt: u64,
        samples: u64,
    }
    let mut strat_acc: [StratAcc; NUM_PROFILES] = std::array::from_fn(|_| StratAcc::default());
    let mut custom_gen_acc: std::collections::BTreeMap<String, StratAcc> =
        std::collections::BTreeMap::new();
    let mut freeze_raw: [(u64, u32, u32); 6] = [(0, 0, 0); 6];
    let mut ttl_map: HashMap<i16, (u64, String)> = HashMap::new();

    #[derive(Default)]
    struct GrpAcc {
        label: String,
        asn: u32,
        country: String,
        total: u64,
        ok: u64,
        fail: u64,
        pre_sni_fail: u64,
        anomalies: u64,
        scanners: u64,
        rtt_sum: u64,
        rtt_cnt: u64,
        retrans_sum: u64,
        strat_ok: [u64; NUM_PROFILES],
        custom_gen_ok: HashMap<String, u64>,
        subnets_set: HashSet<String>,
    }
    let mut grp_map: HashMap<String, GrpAcc> = HashMap::new();
    let step_ms = choose_timeline_step_ms(req.from_ms, req.to_ms);
    let mut tl_map: HashMap<u64, TimelineBucket> = HashMap::new();
    let mut kind_map: HashMap<String, u64> = HashMap::new();

    for ev in matched {
        let is_scan = is_scanner_kind(&ev.kind);
        let is_fail = !is_scan && is_effective_failure_event(ev);
        let is_pre_sni_fail = is_fail && is_pre_sni_failure_event(ev);
        let is_ok = !is_scan && is_ok_kind(&ev.kind);

        if is_ok {
            ok_events += 1;
        }
        if is_fail {
            fail_events += 1;
            if is_pre_sni_fail {
                pre_sni_fail_events += 1;
            }
        }
        if ev.is_anomaly > 0 {
            anomaly_events += 1;
        }
        if is_scan {
            scanner_events += 1;
        }

        ips.insert(ev.client_ip.as_str());
        subnets.insert(ev.subnet.as_str());
        if ev.asn > 0 {
            asns.insert(ev.asn);
        }

        let unestablished_spoof = matches!(ev.kind.as_str(), "spoofed_rst" | "spoofed_fin")
            && ev.sni.is_empty()
            && ev.syn_rtt_ms == 0;
        let strat_idx = profile_index_from_name(&ev.strategy);
        if !is_scan && !unestablished_spoof {
            if let Some(si) = strat_idx {
                let st = &mut strat_acc[si];
                if is_ok {
                    st.ok += 1;
                } else if is_fail {
                    st.fail += 1;
                }
                st.retrans_sum += ev.retransmits as u64;
                st.samples += 1;
                if ev.syn_rtt_ms > 0 {
                    st.rtt_sum += ev.syn_rtt_ms as u64;
                    st.rtt_cnt += 1;
                }
            } else if is_hybrid_profile_name(&ev.strategy) {
                let st = custom_gen_acc.entry(ev.strategy.clone()).or_default();
                if is_ok {
                    st.ok += 1;
                } else if is_fail {
                    st.fail += 1;
                }
                st.retrans_sum += ev.retransmits as u64;
                st.samples += 1;
                if ev.syn_rtt_ms > 0 {
                    st.rtt_sum += ev.syn_rtt_ms as u64;
                    st.rtt_cnt += 1;
                }
            }
        }

        if ev.kind == "byte_budget_freeze" && ev.shaped_bytes > 0 {
            let bi = freeze_bucket_index(ev.shaped_bytes);
            let slot = &mut freeze_raw[bi];
            if slot.0 == 0 {
                *slot = (1, ev.shaped_bytes, ev.shaped_bytes);
            } else {
                slot.0 += 1;
                slot.1 = slot.1.min(ev.shaped_bytes);
                slot.2 = slot.2.max(ev.shaped_bytes);
            }
        }

        if ev.anomaly_ttl > 0
            && ev.syn_ttl > 0
            && matches!(
                ev.kind.as_str(),
                "spoofed_rst" | "spoofed_fin" | "stateless_syn_scanner"
            )
        {
            let e = ttl_map
                .entry(ev.delta_ttl)
                .or_insert_with(|| (0, ev.client_ip.clone()));
            e.0 += 1;
        }

        let (g_key, g_label) = match req.group_by {
            GroupByDim::Asn => {
                if ev.asn > 0 {
                    let lbl = if ev.as_org.is_empty() {
                        format!("AS{}", ev.asn)
                    } else {
                        format!("AS{} · {}", ev.asn, ev.as_org)
                    };
                    (format!("AS{}", ev.asn), lbl)
                } else {
                    ("AS0".into(), "Без ASN / Неизвестная сеть".into())
                }
            }
            GroupByDim::Strategy => {
                if ev.strategy.is_empty() {
                    continue;
                }
                (ev.strategy.clone(), ev.strategy.clone())
            }
            GroupByDim::Subnet => (ev.subnet.clone(), ev.subnet.clone()),
            GroupByDim::Sni => {
                let k = if ev.sni.is_empty() {
                    "<без SNI>".to_string()
                } else {
                    ev.sni.clone()
                };
                (k.clone(), k)
            }
            GroupByDim::Os => (ev.os.clone(), ev.os.clone()),
            GroupByDim::Timeline => {
                let h = (ev.ts_ms / 3_600_000) * 3_600_000;
                (h.to_string(), h.to_string())
            }
            GroupByDim::TtlClusters => {
                let k = format!("ΔTTL {:+}", ev.delta_ttl);
                let lbl = format!(
                    "ΔTTL {:+} · {}",
                    ev.delta_ttl,
                    classify_ttl_delta(ev.delta_ttl)
                );
                (k, lbl)
            }
            GroupByDim::ScannerSigs => {
                let k = if ev.proto_sig.is_empty() {
                    "none".to_string()
                } else {
                    ev.proto_sig.clone()
                };
                (k.clone(), k)
            }
        };

        let g = grp_map.entry(g_key).or_insert_with(|| GrpAcc {
            label: g_label,
            asn: ev.asn,
            country: ev.country.clone(),
            ..Default::default()
        });
        g.total += 1;
        if is_ok {
            g.ok += 1;
            let trimmed = ev.strategy.trim();
            if trimmed.starts_with("gen_")
                && !ALL_PROFILES
                    .iter()
                    .any(|&p| p.eq_ignore_ascii_case(trimmed))
                && parse_hybrid_4phase(trimmed).is_some()
            {
                *g.custom_gen_ok.entry(trimmed.to_string()).or_insert(0) += 1;
            } else if let Some(si) = strat_idx {
                g.strat_ok[si] += 1;
            }
        }
        if is_fail {
            g.fail += 1;
            if is_pre_sni_fail {
                g.pre_sni_fail += 1;
            }
        }
        if ev.is_anomaly > 0 {
            g.anomalies += 1;
        }
        if is_scan {
            g.scanners += 1;
        }
        if ev.syn_rtt_ms > 0 {
            g.rtt_sum += ev.syn_rtt_ms as u64;
            g.rtt_cnt += 1;
        }
        g.retrans_sum += ev.retransmits as u64;
        if !ev.subnet.is_empty() {
            g.subnets_set.insert(ev.subnet.clone());
        }

        let b_ms = (ev.ts_ms / step_ms) * step_ms;
        let tb = tl_map.entry(b_ms).or_insert_with(|| TimelineBucket {
            ts_ms: b_ms,
            ..Default::default()
        });
        if is_ok {
            tb.ok += 1;
        }
        if is_fail {
            tb.fail += 1;
        }
        if ev.is_anomaly > 0 {
            tb.anomalies += 1;
        }
        if is_scan {
            tb.scanners += 1;
        }
        *kind_map.entry(ev.kind.clone()).or_insert(0) += 1;
    }

    let denom = ok_events + fail_events;
    let win_rate_pct = if denom > 0 {
        ((ok_events as f64 / denom as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let tls_sni_fail_events = fail_events.saturating_sub(pre_sni_fail_events);
    let tls_denom = ok_events + tls_sni_fail_events;
    let tls_sni_win_rate_pct = if tls_denom > 0 {
        ((ok_events as f64 / tls_denom as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };

    let summary = QuerySummary {
        total_events: matched.len() as u64,
        ok_events,
        fail_events,
        pre_sni_fail_events,
        tls_sni_fail_events,
        anomaly_events,
        scanner_events,
        win_rate_pct,
        tls_sni_win_rate_pct,
        unique_ips: ips.len() as u64,
        unique_subnets: subnets.len() as u64,
        unique_asns: asns.len() as u64,
        query_elapsed_ms: elapsed_ms,
    };

    let mut strategy_matrix: Vec<StrategyPerfRow> = ALL_PROFILES
        .iter()
        .enumerate()
        .map(|(idx, &name)| {
            let a = &strat_acc[idx];
            let tot = a.ok + a.fail;
            StrategyPerfRow {
                strategy: name.to_string(),
                ok: a.ok,
                fail: a.fail,
                win_rate_pct: if tot > 0 {
                    ((a.ok as f64 / tot as f64) * 1000.0).round() / 10.0
                } else {
                    100.0
                },
                avg_retransmits: if a.samples > 0 {
                    ((a.retrans_sum as f64 / a.samples as f64) * 100.0).round() / 100.0
                } else {
                    0.0
                },
                avg_rtt_ms: a
                    .rtt_sum
                    .checked_div(a.rtt_cnt)
                    .map_or(0, |v| v.min(u16::MAX as u64) as u16),
            }
        })
        .collect();
    for (name, a) in custom_gen_acc {
        let tot = a.ok + a.fail;
        strategy_matrix.push(StrategyPerfRow {
            strategy: name,
            ok: a.ok,
            fail: a.fail,
            win_rate_pct: if tot > 0 {
                ((a.ok as f64 / tot as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            },
            avg_retransmits: if a.samples > 0 {
                ((a.retrans_sum as f64 / a.samples as f64) * 100.0).round() / 10.0
            } else {
                0.0
            },
            avg_rtt_ms: a
                .rtt_sum
                .checked_div(a.rtt_cnt)
                .map_or(0, |v| v.min(u16::MAX as u64) as u16),
        });
    }

    let freeze_buckets: Vec<FreezeBucketRow> = freeze_raw
        .iter()
        .enumerate()
        .map(|(idx, &(cnt, min_b, max_b))| FreezeBucketRow {
            range_label: FREEZE_BUCKET_LABELS[idx].to_string(),
            count: cnt,
            min_bytes: if cnt > 0 { min_b } else { 0 },
            max_bytes: if cnt > 0 { max_b } else { 0 },
        })
        .collect();

    let mut ttl_clusters: Vec<TtlClusterRow> = ttl_map
        .into_iter()
        .map(|(delta, (count, sample_ip))| TtlClusterRow {
            delta,
            classification: classify_ttl_delta(delta).to_string(),
            count,
            sample_ip,
        })
        .collect();
    ttl_clusters.sort_by_key(|c| std::cmp::Reverse(c.count));
    ttl_clusters.truncate(16);

    let mut grouped_rows: Vec<GroupedRow> = grp_map
        .into_iter()
        .map(|(key, g)| {
            let tot = g.ok + g.fail;
            let wr = if tot > 0 {
                ((g.ok as f64 / tot as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            let tls_fail = g.fail.saturating_sub(g.pre_sni_fail);
            let tls_tot = g.ok + tls_fail;
            let tls_wr = if tls_tot > 0 {
                ((g.ok as f64 / tls_tot as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            let best_strategy = if g.ok > 0 {
                let best_fixed = g
                    .strat_ok
                    .iter()
                    .enumerate()
                    .filter(|&(_, &v)| v > 0)
                    .max_by_key(|&(i, &v)| (v, std::cmp::Reverse(i)));
                let best_custom = g
                    .custom_gen_ok
                    .iter()
                    .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)));
                match (best_fixed, best_custom) {
                    (Some((_, &fv)), Some((ck, &cv))) if cv > fv => ck.clone(),
                    (None, Some((ck, &cv))) if cv > 0 => ck.clone(),
                    (Some((i, _)), _) => ALL_PROFILES[i].to_string(),
                    _ => "—".to_string(),
                }
            } else {
                "—".to_string()
            };
            GroupedRow {
                key,
                label: g.label,
                asn: g.asn,
                country: g.country,
                total: g.total,
                ok: g.ok,
                fail: g.fail,
                pre_sni_fail: g.pre_sni_fail,
                tls_sni_fail: tls_fail,
                anomalies: g.anomalies,
                scanners: g.scanners,
                win_rate_pct: wr,
                tls_sni_win_rate_pct: tls_wr,
                avg_rtt_ms: g
                    .rtt_sum
                    .checked_div(g.rtt_cnt)
                    .map_or(0, |v| v.min(u16::MAX as u64) as u16),
                avg_retransmits: if g.total > 0 {
                    ((g.retrans_sum as f64 / g.total as f64) * 100.0).round() / 100.0
                } else {
                    0.0
                },
                best_strategy,
                subnets_count: g.subnets_set.len() as u64,
                subnets: {
                    let mut v: Vec<String> = g.subnets_set.into_iter().collect();
                    v.sort();
                    v.truncate(16);
                    v
                },
                bgp_prefixes: Vec::new(),
            }
        })
        .collect();
    if req.group_by == GroupByDim::Timeline {
        grouped_rows.sort_by(|a, b| a.key.cmp(&b.key));
    } else {
        grouped_rows.sort_by_key(|r| std::cmp::Reverse((r.fail + r.anomalies, r.total)));
    }
    grouped_rows.truncate(128);

    let mut kind_breakdown: Vec<KindCountRow> = kind_map
        .into_iter()
        .map(|(kind, count)| KindCountRow { kind, count })
        .collect();
    kind_breakdown.sort_by_key(|k| std::cmp::Reverse(k.count));
    kind_breakdown.truncate(16);

    let discovered_patterns = synthesize_slice_patterns(
        &summary,
        &strategy_matrix,
        &freeze_buckets,
        &ttl_clusters,
        &grouped_rows,
        &kind_breakdown,
        req.group_by,
    );

    let mut decisions: Vec<DecisionChRow> = decisions_all
        .iter()
        .filter(|d| {
            if let Some(from) = req.from_ms
                && d.ts_ms < from
            {
                return false;
            }
            if let Some(to) = req.to_ms
                && d.ts_ms > to
            {
                return false;
            }
            if let Some(asn) = req.asn
                && d.asn != asn
            {
                return false;
            }
            if let Some(ref sub_ip) = req.subnet_or_ip {
                let q = sub_ip.trim();
                if !q.is_empty() && !d.subnet.contains(q) && !d.client_ip.contains(q) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();
    decisions.sort_by_key(|d| std::cmp::Reverse((d.ts_ms, d.dec_seq)));
    decisions.truncate(200);

    let cap = req.limit.clamp(1, 20_000);
    let mut events: Vec<ForensicChRow> = matched.to_vec();
    events.sort_by_key(|e| std::cmp::Reverse((e.ts_ms, e.id)));
    events.truncate(cap);

    let mut timeline: Vec<TimelineBucket> = tl_map.into_values().collect();
    timeline.sort_by_key(|b| b.ts_ms);
    timeline.truncate(240);

    let viterbi_regimes = crate::viterbi::decode_carrier_regimes(matched);
    let cross_asn_correlations = detect_cross_asn_correlations(matched, &HashMap::new(), 24).waves;

    QueryResponse {
        summary,
        group_by: req.group_by,
        grouped_rows,
        strategy_matrix,
        freeze_buckets,
        ttl_clusters,
        discovered_patterns,
        decisions,
        events,
        timeline_step_ms: step_ms,
        timeline,
        kind_breakdown,
        viterbi_regimes,
        cross_asn_correlations,
    }
}

impl AnalyticsBackend for MemoryBackend {
    fn backend_kind(&self) -> &'static str {
        "memory"
    }

    fn ping(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn init_schema(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn load_remote_hwm(&self) -> BoxFut<'_, Result<Option<HwmState>, String>> {
        Box::pin(async move {
            let g = self.inner.lock().unwrap();
            if g.hwm.updated_ms == 0 {
                Ok(None)
            } else {
                Ok(Some(g.hwm.clone()))
            }
        })
    }

    fn save_remote_hwm(&self, row: HwmChRow) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let mut g = self.inner.lock().unwrap();
            if row.stream == "forensics" {
                g.hwm.forensics_segment = row.last_segment;
                g.hwm.forensics_seq = row.last_seq;
                g.hwm.forensics_rows = row.rows_ingested;
            } else if row.stream == "decisions" {
                g.hwm.decisions_segment = row.last_segment;
                g.hwm.decisions_seq = row.last_seq;
                g.hwm.decisions_rows = row.rows_ingested;
            }
            g.hwm.updated_ms = row.updated_ms;
            Ok(())
        })
    }

    fn insert_forensics(&self, rows: Vec<ForensicChRow>) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().unwrap().events.extend(rows);
            Ok(())
        })
    }

    fn insert_decisions(&self, rows: Vec<DecisionChRow>) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.inner.lock().unwrap().decisions.extend(rows);
            Ok(())
        })
    }

    fn query_facets(&self) -> BoxFut<'_, Result<FacetsResponse, String>> {
        Box::pin(async move {
            let g = self.inner.lock().unwrap();
            let mut min_ts_ms = u64::MAX;
            let mut max_ts_ms = 0u64;
            let mut asn_map: HashMap<u32, (String, String, u64)> = HashMap::new();
            let mut countries = HashSet::new();
            let mut snis = HashSet::new();
            let mut kinds = HashSet::new();
            let mut os_list = HashSet::new();
            let mut proto_sigs = HashSet::new();

            for ev in &g.events {
                min_ts_ms = min_ts_ms.min(ev.ts_ms);
                max_ts_ms = max_ts_ms.max(ev.ts_ms);
                if ev.asn > 0 {
                    let e = asn_map
                        .entry(ev.asn)
                        .or_insert_with(|| (ev.as_org.clone(), ev.country.clone(), 0));
                    e.2 += 1;
                }
                if !ev.country.is_empty() {
                    countries.insert(ev.country.clone());
                }
                if !ev.sni.is_empty() {
                    snis.insert(ev.sni.clone());
                }
                if !ev.kind.is_empty() {
                    kinds.insert(ev.kind.clone());
                }
                if !ev.os.is_empty() {
                    os_list.insert(ev.os.clone());
                }
                if !ev.proto_sig.is_empty() {
                    proto_sigs.insert(ev.proto_sig.clone());
                }
            }
            if min_ts_ms == u64::MAX {
                min_ts_ms = 0;
            }

            let mut asns: Vec<AsnFacet> = asn_map
                .into_iter()
                .map(|(asn, (as_org, country, events))| AsnFacet {
                    asn,
                    as_org,
                    country,
                    events,
                })
                .collect();
            asns.sort_by_key(|a| std::cmp::Reverse(a.events));
            asns.truncate(100);

            let sort_vec = |set: HashSet<String>| -> Vec<String> {
                let mut v: Vec<String> = set.into_iter().collect();
                v.sort();
                v
            };

            Ok(FacetsResponse {
                min_ts_ms,
                max_ts_ms,
                total_events: g.events.len() as u64,
                total_decisions: g.decisions.len() as u64,
                asns,
                countries: sort_vec(countries),
                snis: sort_vec(snis),
                kinds: sort_vec(kinds),
                os_list: sort_vec(os_list),
                proto_sigs: sort_vec(proto_sigs),
                strategies: ALL_PROFILES.iter().map(|s| (*s).to_string()).collect(),
            })
        })
    }

    fn execute_query(&self, req: QueryRequest) -> BoxFut<'_, Result<QueryResponse, String>> {
        Box::pin(async move {
            let started = Instant::now();
            let (matched, decisions) = {
                let g = self.inner.lock().unwrap();
                let verified_subnets: HashSet<&str> = if req.exclude_scanners {
                    g.events
                        .iter()
                        .filter(|e| is_ok_kind(&e.kind) || !e.sni.is_empty() || e.syn_rtt_ms > 0)
                        .map(|e| e.subnet.as_str())
                        .collect()
                } else {
                    HashSet::new()
                };
                let m: Vec<ForensicChRow> = g
                    .events
                    .iter()
                    .filter(|ev| {
                        if !row_matches_filter(ev, &req) {
                            return false;
                        }
                        if req.exclude_scanners
                            && is_pre_3whs_scanner_probe(ev)
                            && !verified_subnets.contains(ev.subnet.as_str())
                        {
                            return false;
                        }
                        true
                    })
                    .cloned()
                    .collect();
                (m, g.decisions.clone())
            };
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let mut resp = evaluate_query_on_slice(&matched, &decisions, &req, elapsed_ms);
            let bgp_map = self.build_bgp_map(&matched);
            if !bgp_map.is_empty() {
                resp.viterbi_regimes =
                    crate::viterbi::decode_carrier_regimes_with_bgp(&matched, &bgp_map);
                resp.cross_asn_correlations =
                    detect_cross_asn_correlations(&matched, &bgp_map, 24).waves;
            }
            Ok(resp)
        })
    }

    fn fetch_recent_events(
        &self,
        lookback_hours: u64,
        limit: usize,
    ) -> BoxFut<'_, Result<Vec<ForensicChRow>, String>> {
        Box::pin(async move {
            let cutoff = now_unix_ms().saturating_sub(lookback_hours.max(1) * 3_600_000);
            let g = self.inner.lock().unwrap();
            let verified_subnets: HashSet<&str> = g
                .events
                .iter()
                .filter(|e| is_ok_kind(&e.kind) || !e.sni.is_empty() || e.syn_rtt_ms > 0)
                .map(|e| e.subnet.as_str())
                .collect();
            let mut out: Vec<ForensicChRow> = g
                .events
                .iter()
                .filter(|ev| {
                    ev.ts_ms >= cutoff
                        && !is_scanner_kind(&ev.kind)
                        && !(is_pre_3whs_scanner_probe(ev)
                            && !verified_subnets.contains(ev.subnet.as_str()))
                })
                .cloned()
                .collect();
            out.sort_by_key(|e| std::cmp::Reverse((e.ts_ms, e.id)));
            out.truncate(limit.clamp(1, 50_000));
            Ok(out)
        })
    }

    fn fetch_playbook_inputs(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<PlaybookStatInput>, String>> {
        Box::pin(async move {
            let now = now_unix_ms();
            let cutoff = now.saturating_sub(lookback_hours.max(1) * 3_600_000);
            let g = self.inner.lock().unwrap();
            let verified_subnets: HashSet<&str> = g
                .events
                .iter()
                .filter(|e| is_ok_kind(&e.kind) || !e.sni.is_empty() || e.syn_rtt_ms > 0)
                .map(|e| e.subnet.as_str())
                .collect();
            let mut map: HashMap<(u64, String, String), PlaybookStatInput> = HashMap::new();
            let mut seen_fail_bursts: HashSet<(String, String, String, u64)> = HashSet::new();
            for ev in g.events.iter().filter(|e| e.ts_ms >= cutoff) {
                if is_scanner_kind(&ev.kind) || ev.strategy.is_empty() {
                    continue;
                }
                if is_pre_3whs_scanner_probe(ev) && !verified_subnets.contains(ev.subnet.as_str()) {
                    continue;
                }
                let hour_ms = (ev.ts_ms / 3_600_000) * 3_600_000;
                let key = (hour_ms, ev.subnet.clone(), ev.strategy.clone());
                let entry = map.entry(key).or_insert_with(|| PlaybookStatInput {
                    hour_ms,
                    subnet: ev.subnet.clone(),
                    asn: ev.asn,
                    as_org: ev.as_org.clone(),
                    country: ev.country.clone(),
                    bgp_prefix: String::new(),
                    strategy: ev.strategy.clone(),
                    ok: 0,
                    fail: 0,
                    freezes: 0,
                });
                if is_ok_kind(&ev.kind) {
                    entry.ok += 1;
                } else if is_effective_failure_event(ev) {
                    let burst_key = (
                        ev.client_ip.clone(),
                        ev.strategy.clone(),
                        ev.kind.clone(),
                        ev.ts_ms / 50,
                    );
                    if seen_fail_bursts.insert(burst_key) {
                        entry.fail += 1;
                    }
                    if matches!(ev.kind.as_str(), "byte_budget_freeze" | "rwnd_zero_clamp") {
                        entry.freezes += 1;
                    }
                }
            }
            Ok(map.into_values().collect())
        })
    }

    fn fetch_viterbi_regimes(
        &self,
        lookback_hours: u64,
    ) -> BoxFut<'_, Result<Vec<CarrierRegimeReport>, String>> {
        Box::pin(async move {
            let cutoff = now_unix_ms().saturating_sub(lookback_hours.max(1) * 3_600_000);
            let slice: Vec<ForensicChRow> = {
                let g = self.inner.lock().unwrap();
                let verified_subnets: HashSet<&str> = g
                    .events
                    .iter()
                    .filter(|e| is_ok_kind(&e.kind) || !e.sni.is_empty() || e.syn_rtt_ms > 0)
                    .map(|e| e.subnet.as_str())
                    .collect();
                g.events
                    .iter()
                    .filter(|ev| {
                        ev.ts_ms >= cutoff
                            && !is_scanner_kind(&ev.kind)
                            && !(is_pre_3whs_scanner_probe(ev)
                                && !verified_subnets.contains(ev.subnet.as_str()))
                    })
                    .cloned()
                    .collect()
            };
            let bgp_map = self.build_bgp_map(&slice);
            Ok(crate::viterbi::decode_carrier_regimes_with_bgp(
                &slice, &bgp_map,
            ))
        })
    }

    fn compute_playbook(
        &self,
        cfg: PlaybookConfig,
        based_on_dec_hwm: u64,
    ) -> BoxFut<'_, Result<StrategyPlaybook, String>> {
        Box::pin(async move {
            let now = now_unix_ms();
            let inputs = self.fetch_playbook_inputs(cfg.lookback_hours).await?;
            Ok(build_playbook_from_stats(
                &inputs,
                cfg.min_samples,
                based_on_dec_hwm,
                now,
            ))
        })
    }
}
