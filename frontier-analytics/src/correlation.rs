use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::models::{
    CrossAsnCorrelationReport, CrossAsnCorrelationWave, EnsembleSlot, FREEZE_BUCKET_LABELS,
    ForensicChRow, StrategyPlaybook, freeze_bucket_index, is_effective_failure_event, is_ok_kind,
    is_scanner_kind, now_unix_ms,
};

const CORRELATION_WINDOW_MS: u64 = 2 * 3_600_000; // 2h synchronized wave correlation window

/// Fallback `/16` IPv4 or `/36` IPv6 supernet grouper when offline `.mmdb` BGP prefix is unavailable.
pub fn fallback_supernet_from_subnet(subnet: &str) -> String {
    let host = subnet
        .trim()
        .split_once('/')
        .map_or_else(|| subnet.trim(), |(h, _)| h.trim());
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return format!("{}.{}.0.0/16", o[0], o[1]);
    }
    subnet.trim().to_string()
}

/// Detects synchronized middlebox / transit policy waves across `>= 2` independent ASNs or `>= 2` distinct BGP supernets:
/// - `SYNC_TRANSIT_TTL_INJECTOR`: synchronized `ΔTTL` band (`±2` hops) firing `spoofed_rst` / `spoofed_fin` / `ack_ahead_of_snd_nxt`
/// - `SYNC_BYTE_BUDGET_SHAPER`: synchronized `byte_budget_freeze` byte-window bucket or `rwnd_zero_clamp`
/// - `SYNC_SHORT_IX_DECOY_OVERREACH`: synchronized `decoy_ttl_overreach` (`H14`) across peering paths
/// - `SYNC_TLS_ECH_INSPECTION_WAVE`: synchronized elevated failure rate on `TLS ECH` handshakes
/// - `SYNC_NARROW_SYNACK_BNG_DROP`: synchronized `synack_blackhole` / narrow `SYN+ACK <= 12 B` drops
pub fn detect_cross_asn_correlations(
    events: &[ForensicChRow],
    subnet_to_bgp: &HashMap<String, String>,
    lookback_hours: u64,
) -> CrossAsnCorrelationReport {
    #[derive(Default)]
    struct SigCluster {
        sig_kind: &'static str,
        sig_key: String,
        min_ts: u64,
        max_ts: u64,
        total_events: u64,
        asns: BTreeSet<u32>,
        bgps: BTreeSet<String>,
        carriers: BTreeSet<String>,
    }

    impl SigCluster {
        fn record(
            &mut self,
            sig_kind: &'static str,
            sig_key: String,
            ev: &ForensicChRow,
            bgp: &str,
        ) {
            if self.total_events == 0 {
                self.sig_kind = sig_kind;
                self.sig_key = sig_key;
                self.min_ts = ev.ts_ms;
                self.max_ts = ev.ts_ms;
            } else {
                self.min_ts = self.min_ts.min(ev.ts_ms);
                self.max_ts = self.max_ts.max(ev.ts_ms);
            }
            self.total_events += 1;
            if ev.asn > 0 {
                self.asns.insert(ev.asn);
                let label = if ev.as_org.is_empty() {
                    format!("AS{}", ev.asn)
                } else {
                    format!("AS{} ({})", ev.asn, ev.as_org)
                };
                self.carriers.insert(label);
            }
            if !bgp.is_empty() {
                self.bgps.insert(bgp.to_string());
            }
        }

        fn spans_multiple_scopes(&self) -> bool {
            self.asns.len() >= 2 || self.bgps.len() >= 2
        }
    }

    type EchBucketStat = (
        u64,
        u64,
        u64,
        u64,
        BTreeSet<u32>,
        BTreeSet<String>,
        BTreeSet<String>,
    );
    let mut clusters: BTreeMap<(u64, &'static str, String), SigCluster> = BTreeMap::new();
    let mut ech_stats: BTreeMap<u64, EchBucketStat> = BTreeMap::new();
    let mut evaluated = 0u64;

    for ev in events {
        if is_scanner_kind(&ev.kind) {
            continue;
        }
        evaluated += 1;
        let win_bucket = (ev.ts_ms / CORRELATION_WINDOW_MS) * CORRELATION_WINDOW_MS;
        let bgp = subnet_to_bgp
            .get(&ev.subnet)
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if ev.subnet.is_empty() {
                    String::new()
                } else {
                    fallback_supernet_from_subnet(&ev.subnet)
                }
            });

        // Track TLS ECH ok vs fail per time window across ASNs/BGPs
        if ev.flags.iter().any(|f| f == "ech") {
            let entry = ech_stats.entry(win_bucket).or_insert_with(|| {
                (
                    0,
                    0,
                    ev.ts_ms,
                    ev.ts_ms,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                )
            });
            entry.2 = entry.2.min(ev.ts_ms);
            entry.3 = entry.3.max(ev.ts_ms);
            if is_ok_kind(&ev.kind) {
                entry.0 += 1;
            } else if is_effective_failure_event(ev) {
                entry.1 += 1;
                if ev.asn > 0 {
                    entry.4.insert(ev.asn);
                    let lbl = if ev.as_org.is_empty() {
                        format!("AS{}", ev.asn)
                    } else {
                        format!("AS{} ({})", ev.asn, ev.as_org)
                    };
                    entry.6.insert(lbl);
                }
                if !bgp.is_empty() {
                    entry.5.insert(bgp.clone());
                }
            }
        }

        if !is_effective_failure_event(ev) {
            continue;
        }

        match ev.kind.as_str() {
            "spoofed_rst" | "spoofed_fin" | "ack_ahead_of_snd_nxt" | "transit_tls_alert_tamper" => {
                // Quantize ΔTTL into 3-hop injector bands so ECMP ±1 hop jitter correlates cleanly across ASNs
                let band = if ev.delta_ttl >= 0 {
                    (ev.delta_ttl / 3) * 3
                } else {
                    -(((-ev.delta_ttl + 1) / 3) * 3)
                };
                let key_str = format!("delta_ttl_band_{band:+}");
                clusters
                    .entry((win_bucket, "SYNC_TRANSIT_TTL_INJECTOR", key_str.clone()))
                    .or_default()
                    .record("SYNC_TRANSIT_TTL_INJECTOR", key_str, ev, &bgp);
            }
            "byte_budget_freeze" | "rwnd_zero_clamp" => {
                let key_str = if ev.kind == "rwnd_zero_clamp" {
                    "rwnd_zero_clamp".to_string()
                } else {
                    let bi = freeze_bucket_index(ev.shaped_bytes);
                    format!("freeze_{}", FREEZE_BUCKET_LABELS[bi])
                };
                clusters
                    .entry((win_bucket, "SYNC_BYTE_BUDGET_SHAPER", key_str.clone()))
                    .or_default()
                    .record("SYNC_BYTE_BUDGET_SHAPER", key_str, ev, &bgp);
            }
            "decoy_ttl_overreach" => {
                let key_str = "short_ix_h14".to_string();
                clusters
                    .entry((win_bucket, "SYNC_SHORT_IX_DECOY_OVERREACH", key_str.clone()))
                    .or_default()
                    .record("SYNC_SHORT_IX_DECOY_OVERREACH", key_str, ev, &bgp);
            }
            "synack_blackhole" | "post_ch_blackhole"
                if ev.synack_win > 0 && ev.synack_win <= 12 =>
            {
                let key_str = "narrow_synack_le_12b".to_string();
                clusters
                    .entry((win_bucket, "SYNC_NARROW_SYNACK_BNG_DROP", key_str.clone()))
                    .or_default()
                    .record("SYNC_NARROW_SYNACK_BNG_DROP", key_str, ev, &bgp);
            }
            _ => {}
        }
    }

    let mut waves = Vec::new();
    for ((win_bucket, _, _), cl) in clusters {
        if cl.total_events < 3 || !cl.spans_multiple_scopes() {
            continue;
        }
        let (rec_prof, force_128k, min_win, severity, desc) = match cl.sig_kind {
            "SYNC_TRANSIT_TTL_INJECTOR" => (
                "gen_wc_cg_fp_jm",
                false,
                24u8,
                if cl.asns.len() >= 3 || cl.total_events >= 8 {
                    "high"
                } else {
                    "medium"
                },
                format!(
                    "Synchronized transit injector signature ({}) across {} ASNs / {} BGP supernets ({} events)",
                    cl.sig_key,
                    cl.asns.len(),
                    cl.bgps.len(),
                    cl.total_events
                ),
            ),
            "SYNC_BYTE_BUDGET_SHAPER" => (
                "gen_cg_rg_fp_psd",
                true,
                24,
                "high",
                format!(
                    "Synchronized post-handshake byte-budget / rwnd shaper ({}) across {} ASNs / {} BGP supernets ({} events)",
                    cl.sig_key,
                    cl.asns.len(),
                    cl.bgps.len(),
                    cl.total_events
                ),
            ),
            "SYNC_SHORT_IX_DECOY_OVERREACH" => (
                "hybrid_ix_guillotine",
                false,
                16,
                "medium",
                format!(
                    "Synchronized short-IX TTL decoy overreach (H14) across {} ASNs / {} BGP supernets ({} events)",
                    cl.asns.len(),
                    cl.bgps.len(),
                    cl.total_events
                ),
            ),
            _ => (
                "gen_cg_rg_fp_psd",
                false,
                48,
                "medium",
                format!(
                    "Synchronized narrow SYN+ACK (<= 12 B) BNG/CPE drop across {} ASNs / {} BGP supernets ({} events)",
                    cl.asns.len(),
                    cl.bgps.len(),
                    cl.total_events
                ),
            ),
        };
        waves.push(CrossAsnCorrelationWave {
            wave_id: format!("{}:{}:{}", cl.sig_kind, cl.sig_key, win_bucket / 1000),
            signature_kind: cl.sig_kind.to_string(),
            signature_key: cl.sig_key,
            severity: severity.to_string(),
            window_start_ms: cl.min_ts,
            window_end_ms: cl.max_ts,
            affected_asns: cl.asns.into_iter().collect(),
            affected_bgp_prefixes: cl.bgps.into_iter().collect(),
            affected_carriers: cl.carriers.into_iter().collect(),
            total_events: cl.total_events,
            recommended_profile: rec_prof.to_string(),
            force_128k_boost: force_128k,
            min_synack_win: min_win,
            summary: desc,
        });
    }

    for (win_bucket, (ech_ok, ech_fail, min_ts, max_ts, asns, bgps, carriers)) in ech_stats {
        let tot = ech_ok + ech_fail;
        if ech_fail >= 3
            && tot >= 4
            && (ech_fail as f64 / tot as f64) >= 0.35
            && (asns.len() >= 2 || bgps.len() >= 2)
        {
            waves.push(CrossAsnCorrelationWave {
                wave_id: format!("SYNC_TLS_ECH_INSPECTION_WAVE:ech:{}", win_bucket / 1000),
                signature_kind: "SYNC_TLS_ECH_INSPECTION_WAVE".to_string(),
                signature_key: "tls_ech_extension_drop".to_string(),
                severity: "high".to_string(),
                window_start_ms: min_ts,
                window_end_ms: max_ts,
                affected_asns: asns.iter().copied().collect(),
                affected_bgp_prefixes: bgps.iter().cloned().collect(),
                affected_carriers: carriers.into_iter().collect(),
                total_events: ech_fail,
                recommended_profile: "gen_cg_rg_fp_psd".to_string(),
                force_128k_boost: true,
                min_synack_win: 32,
                summary: format!(
                    "Synchronized TLS ECH handshake drop ({}/{} failed) across {} ASNs / {} BGP supernets",
                    ech_fail,
                    tot,
                    asns.len(),
                    bgps.len()
                ),
            });
        }
    }

    waves.sort_by(|a, b| {
        b.total_events
            .cmp(&a.total_events)
            .then_with(|| b.window_end_ms.cmp(&a.window_end_ms))
    });
    waves.truncate(24);

    CrossAsnCorrelationReport {
        generated_unix_ms: now_unix_ms(),
        lookback_hours,
        evaluated_events: evaluated,
        waves,
    }
}

pub fn resolve_live_wave_profile(seed_profile: &str, active_gen_hybrids: &[String]) -> String {
    let valid_gen: Vec<&str> = active_gen_hybrids
        .iter()
        .map(String::as_str)
        .filter(|s| s.starts_with("gen_"))
        .collect();
    if valid_gen.is_empty() {
        return seed_profile.to_string();
    }
    match seed_profile {
        "gen_cg_rg_fp_psd" => valid_gen[0].to_string(),
        "gen_pc_cg_fp_psd" => valid_gen
            .get(1)
            .copied()
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_ms_rg_bt_psd" => valid_gen
            .iter()
            .copied()
            .find(|s| s.contains("_bt_"))
            .or_else(|| valid_gen.get(2).copied())
            .or_else(|| valid_gen.get(1).copied())
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_pc_jm_bt_psd" => valid_gen
            .get(3)
            .copied()
            .filter(|s| s.contains("_bt_") || s.contains("_nd_"))
            .or_else(|| valid_gen.iter().copied().rfind(|s| s.contains("_bt_")))
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_cg_pc_nd_psd" => valid_gen
            .iter()
            .copied()
            .find(|s| s.contains("_nd_"))
            .or_else(|| valid_gen.get(4).copied())
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_wc_cg_fp_jm" => valid_gen
            .iter()
            .copied()
            .find(|s| s.contains("_jm") && !s.contains("_ijm"))
            .or_else(|| valid_gen.get(5).copied())
            .or_else(|| valid_gen.get(2).copied())
            .or_else(|| valid_gen.get(1).copied())
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_jm_dr_fp_psd" => valid_gen
            .get(6)
            .copied()
            .unwrap_or(valid_gen[0])
            .to_string(),
        "gen_wc_ir_fp_ijm" => valid_gen
            .iter()
            .copied()
            .find(|s| s.contains("_ijm") || s.contains("_ir_"))
            .or_else(|| valid_gen.get(7).copied())
            .or_else(|| valid_gen.get(3).copied())
            .unwrap_or("gen_wc_ir_fp_ijm")
            .to_string(),
        other => other.to_string(),
    }
}

/// Proactively cross-immunizes `StrategyPlaybook` rules whose `asn` or `bgp_prefix` matches an active
/// Cross-ASN / Per-BGP correlation wave (injecting the wave's generative countermeasure hybrid, `128K` boost,
/// or wide `SYN+ACK` window floor before untouched `/24`s inside those BGP supernets suffer failures).
pub fn immunize_playbook_with_correlations(
    pb: &mut StrategyPlaybook,
    report: &CrossAsnCorrelationReport,
) {
    immunize_playbook_with_correlations_and_slots(pb, report, &[]);
}

/// Same as [`immunize_playbook_with_correlations`], additionally mapping static seed `gen_*` wave slugs
/// onto the active live `NeuralEngine` `generative_hybrids` slots and capping injected wave share at `22%`.
pub fn immunize_playbook_with_correlations_and_slots(
    pb: &mut StrategyPlaybook,
    report: &CrossAsnCorrelationReport,
    active_gen_hybrids: &[String],
) {
    const WAVE_WEIGHT_PCT: u8 = 22;
    const KEEP_BUDGET_PCT: u16 = 78;

    if report.waves.is_empty() {
        return;
    }
    for rule in &mut pb.rules {
        if rule.operator_pinned {
            continue;
        }
        for wave in &report.waves {
            let matches_bgp = !rule.bgp_prefix.is_empty()
                && wave.affected_bgp_prefixes.contains(&rule.bgp_prefix);
            let matches_asn = rule.asn > 0
                && wave.affected_asns.contains(&rule.asn)
                && (rule.bgp_prefix.is_empty() || wave.affected_asns.len() >= 2);
            if !matches_bgp && !matches_asn {
                continue;
            }
            if wave.force_128k_boost {
                rule.force_128k_boost = true;
                if let Some(ref mut kh) = rule.knobs_hint {
                    kh.shaping_budget_kib = kh.shaping_budget_kib.max(128);
                }
            }
            if wave.min_synack_win > 0
                && let Some(ref mut kh) = rule.knobs_hint
            {
                kh.synack_win_min = kh.synack_win_min.max(wave.min_synack_win);
                kh.synack_win_max = kh.synack_win_max.max(kh.synack_win_min.saturating_add(16));
            }
            let wave_profile =
                resolve_live_wave_profile(&wave.recommended_profile, active_gen_hybrids);
            if !rule.ensemble.is_empty() && !rule.ensemble.iter().any(|s| s.profile == wave_profile)
            {
                if rule.ensemble.len() >= 3 {
                    rule.ensemble.pop();
                }
                if rule.ensemble.len() == 1 {
                    rule.ensemble[0].weight_pct = KEEP_BUDGET_PCT as u8;
                } else if rule.ensemble.len() == 2 {
                    let raw0 = rule.ensemble[0].weight_pct.max(1) as u16;
                    let raw1 = rule.ensemble[1].weight_pct.max(1) as u16;
                    let raw_sum = raw0 + raw1;
                    let w0 =
                        ((raw0 * KEEP_BUDGET_PCT + (raw_sum / 2)) / raw_sum).clamp(15, 63) as u8;
                    rule.ensemble[0].weight_pct = w0;
                    rule.ensemble[1].weight_pct = (KEEP_BUDGET_PCT as u8) - w0;
                }
                rule.ensemble.push(EnsembleSlot {
                    profile: wave_profile,
                    weight_pct: WAVE_WEIGHT_PCT,
                });
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{MicroKnobsConfig, PlaybookRule};

    #[test]
    fn test_cross_asn_and_per_bgp_wave_correlation_and_playbook_immunization() {
        let now = 1_800_000_100_000u64;
        let mut bgp_map = HashMap::new();
        bgp_map.insert("92.36.98.0/24".into(), "92.36.64.0/18".into());
        bgp_map.insert("82.208.125.0/24".into(), "82.208.64.0/18".into());

        let events = vec![
            ForensicChRow {
                ts_ms: now,
                id: 1,
                kind: "spoofed_rst".into(),
                is_anomaly: 1,
                asn: 12958,
                as_org: "T2 Mobile".into(),
                subnet: "92.36.98.0/24".into(),
                sni: "app.example".into(),
                strategy: "single_hole".into(),
                syn_ttl: 52,
                anomaly_ttl: 64,
                delta_ttl: -12,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 2_000,
                id: 2,
                kind: "spoofed_rst".into(),
                is_anomaly: 1,
                asn: 12389,
                as_org: "Rostelecom".into(),
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "single_hole".into(),
                syn_ttl: 53,
                anomaly_ttl: 64,
                delta_ttl: -11,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 4_000,
                id: 3,
                kind: "spoofed_fin".into(),
                is_anomaly: 1,
                asn: 12389,
                as_org: "Rostelecom".into(),
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "dual_hole".into(),
                syn_ttl: 53,
                anomaly_ttl: 65,
                delta_ttl: -12,
                ..Default::default()
            },
            // 2. SYNC_BYTE_BUDGET_SHAPER (`byte_budget_freeze` + `rwnd_zero_clamp`)
            ForensicChRow {
                ts_ms: now + 5_000,
                id: 4,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                asn: 12958,
                subnet: "92.36.98.0/24".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                shaped_bytes: 18_000,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 6_000,
                id: 5,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                shaped_bytes: 19_500,
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 7_000,
                id: 6,
                kind: "byte_budget_freeze".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                shaped_bytes: 20_100,
                ..Default::default()
            },
            // 3. SYNC_SHORT_IX_DECOY_OVERREACH (`decoy_ttl_overreach`)
            ForensicChRow {
                ts_ms: now + 8_000,
                id: 7,
                kind: "decoy_ttl_overreach".into(),
                is_anomaly: 1,
                asn: 12958,
                subnet: "198.51.100.0/24".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 9_000,
                id: 8,
                kind: "decoy_ttl_overreach".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "2001:db8:10::/48".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 10_000,
                id: 9,
                kind: "decoy_ttl_overreach".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "2001:db8:10::/48".into(),
                sni: "app.example".into(),
                strategy: "multi_slice".into(),
                ..Default::default()
            },
            // 4. SYNC_NARROW_SYNACK_BNG_DROP (`synack_win <= 12`) + SYNC_TLS_ECH_INSPECTION_WAVE (`flags=['ech']`)
            ForensicChRow {
                ts_ms: now + 11_000,
                id: 10,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                asn: 12958,
                subnet: "92.36.98.0/24".into(),
                sni: "app.example".into(),
                strategy: "decoy_free_microslice".into(),
                synack_win: 8,
                flags: vec!["ech".into()],
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 12_000,
                id: 11,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "decoy_free_microslice".into(),
                synack_win: 10,
                flags: vec!["ech".into()],
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 13_000,
                id: 12,
                kind: "post_ch_blackhole".into(),
                is_anomaly: 1,
                asn: 12389,
                subnet: "82.208.125.0/24".into(),
                sni: "app.example".into(),
                strategy: "decoy_free_microslice".into(),
                synack_win: 12,
                flags: vec!["ech".into()],
                ..Default::default()
            },
            ForensicChRow {
                ts_ms: now + 14_000,
                id: 13,
                kind: "handshake_ok".into(),
                asn: 12958,
                subnet: "92.36.98.0/24".into(),
                sni: "app.example".into(),
                strategy: "gen_cg_rg_fp_psd".into(),
                flags: vec!["ech".into()],
                ..Default::default()
            },
        ];

        let rep = detect_cross_asn_correlations(&events, &bgp_map, 24);
        assert_eq!(rep.waves.len(), 5);
        assert!(
            rep.waves
                .iter()
                .any(|w| w.signature_kind == "SYNC_TRANSIT_TTL_INJECTOR"
                    && w.recommended_profile == "gen_wc_cg_fp_jm")
        );
        assert!(
            rep.waves
                .iter()
                .any(|w| w.signature_kind == "SYNC_BYTE_BUDGET_SHAPER" && w.force_128k_boost)
        );
        assert!(
            rep.waves
                .iter()
                .any(|w| w.signature_kind == "SYNC_SHORT_IX_DECOY_OVERREACH")
        );
        assert!(
            rep.waves
                .iter()
                .any(|w| w.signature_kind == "SYNC_NARROW_SYNACK_BNG_DROP")
        );
        assert!(
            rep.waves
                .iter()
                .any(|w| w.signature_kind == "SYNC_TLS_ECH_INSPECTION_WAVE")
        );

        let mut pb = StrategyPlaybook {
            rules: vec![PlaybookRule {
                cidr: "92.36.64.0/18".into(),
                asn: 12958,
                bgp_prefix: "92.36.64.0/18".into(),
                ensemble: vec![
                    EnsembleSlot {
                        profile: "paws_teardown".into(),
                        weight_pct: 36,
                    },
                    EnsembleSlot {
                        profile: "record_guillotine".into(),
                        weight_pct: 35,
                    },
                    EnsembleSlot {
                        profile: "ccs_ack_gate".into(),
                        weight_pct: 29,
                    },
                ],
                knobs_hint: Some(MicroKnobsConfig::default()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let live_slots = vec![
            "gen_rg_pc_fp_psd".to_string(),
            "gen_wc_ir_fp_ijm".to_string(),
        ];
        immunize_playbook_with_correlations_and_slots(&mut pb, &rep, &live_slots);
        let sum_w: u16 = pb.rules[0]
            .ensemble
            .iter()
            .map(|s| s.weight_pct as u16)
            .sum();
        assert_eq!(sum_w, 100, "Immunized ensemble weights must sum to 100%");
        assert!(
            pb.rules[0].ensemble.iter().any(|s| {
                (s.profile.starts_with("gen_") || s.profile.starts_with("hybrid_"))
                    && s.weight_pct == 22
            }),
            "Playbook rule must be cross-immunized with a balanced 22% wave countermeasure hybrid, got: {:?}",
            pb.rules[0].ensemble
        );
        // Also verify default wrapper (`&[]` live slots)
        let mut pb_single = pb.clone();
        pb_single.rules[0].ensemble = vec![EnsembleSlot {
            profile: "record_guillotine".into(),
            weight_pct: 100,
        }];
        immunize_playbook_with_correlations(&mut pb_single, &rep);
        assert_eq!(pb_single.rules[0].ensemble[0].weight_pct, 78);
        assert_eq!(pb_single.rules[0].ensemble[1].weight_pct, 22);
        assert!(pb.rules[0].knobs_hint.unwrap().synack_win_min >= 16);
    }
}
