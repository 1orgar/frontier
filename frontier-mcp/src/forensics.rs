use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::intelligence::ToolExecutionOutput;
use crate::upstream::{ReadOnlyUpstream, now_unix_ms};

pub const BASE_STRATEGY_NAMES: [&str; 12] = [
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

/// Decodes `local_veto_mask` (`u16` bitmask over `S1..S12`) into human-readable base profile names.
pub fn decode_veto_mask(mask: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (idx, &name) in BASE_STRATEGY_NAMES.iter().enumerate() {
        if (mask & (1u64 << idx)) != 0 {
            out.push(name);
        }
    }
    out
}

/// Extracts the decisions slice whether `/api/v1/decisions` returns a top-level JSON Array
/// (live `frontier:9104`) or an object `{"decisions": [...]}`.
pub fn extract_kernel_decisions(raw: &Value) -> &[Value] {
    if let Some(arr) = raw.as_array() {
        arr.as_slice()
    } else if let Some(arr) = raw.get("decisions").and_then(Value::as_array) {
        arr.as_slice()
    } else {
        &[]
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedTarget {
    Asns { label: String, asns: Vec<u32> },
    SubnetOrIp(String),
    Sni(String),
}

impl ResolvedTarget {
    pub fn display_label(&self) -> String {
        match self {
            Self::Asns { label, asns } => {
                let list: Vec<String> = asns.iter().map(|a| format!("AS{a}")).collect();
                format!("{label} ({})", list.join(", "))
            }
            Self::SubnetOrIp(s) => format!("Subnet/IP `{s}`"),
            Self::Sni(s) => format!("SNI `{s}`"),
        }
    }
}

fn brand_alias_asns_and_keywords(
    low: &str,
) -> Option<(&'static str, &'static [&'static str], &'static [u32])> {
    match low {
        "t2" | "т2" | "tele2" | "теле2" | "t2 mobile" => Some((
            "T2 Mobile / Tele2",
            &["t2 mobile", "tele2", "miranda"],
            &[12958],
        )),
        "rostelecom" | "ростелеком" | "ртк" | "rtk" | "ростком" => Some((
            "PJSC Rostelecom",
            &["rostelecom", "rtcomm", "bashinform"],
            &[12389, 42610],
        )),
        "mts" | "мтс" => Some((
            "MTS PJSC",
            &["mts pjsc", "mobile telesystems"],
            &[8359, 13174],
        )),
        "mgts" | "мгтс" => Some(("PJSC MGTS", &["moscow city telephone", "mgts"], &[25513])),
        "beeline" | "билайн" | "vimpelcom" | "вымпелком" => Some((
            "PJSC Vimpelcom (Beeline)",
            &["vimpelcom", "beeline", "sovintel", "corbina"],
            &[8402, 3216],
        )),
        "megafon" | "мегафон" | "yota" | "йота" => Some((
            "PJSC MegaFon / Yota",
            &["megafon", "scartel", "netbynet"],
            &[31133, 25159],
        )),
        "lovitel" | "ловител" => Some(("Lovitel LLC", &["lovitel"], &[41275])),
        "dom.ru" | "дом.ру" | "er-telecom" | "эр-телеком" => {
            Some(("ER-Telecom", &["er-telecom"], &[41733, 9049]))
        }
        _ => None,
    }
}

/// Resolves an ASN (`AS12389`, `12389`, `AS12389,AS42610`), Russian/English carrier brand or `as_org`
/// substring (`"Т2"`, `"Ростелеком"`, `"МТС"`), IPv4/IPv6 CIDR/IP, or TLS `SNI` domain.
pub fn resolve_target_spec(upstream: &ReadOnlyUpstream, raw_target: &str) -> ResolvedTarget {
    let trimmed = raw_target.trim();
    // 1. Comma-separated or single explicit ASN(s): `AS12389` or `AS12389,AS42610` or `12389`
    let parts: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !parts.is_empty() {
        let mut parsed_asns = Vec::new();
        let mut all_asn = true;
        for p in &parts {
            let num_s = p
                .strip_prefix("AS")
                .or_else(|| p.strip_prefix("as"))
                .unwrap_or(p)
                .trim();
            if let Ok(n) = num_s.parse::<u32>()
                && n > 0
            {
                if !parsed_asns.contains(&n) {
                    parsed_asns.push(n);
                }
            } else {
                all_asn = false;
                break;
            }
        }
        if all_asn && !parsed_asns.is_empty() {
            return ResolvedTarget::Asns {
                label: "Carrier ASN".to_string(),
                asns: parsed_asns,
            };
        }
    }

    // 2. IPv4 / IPv6 address or CIDR
    let is_ip_like = trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.chars().all(|c| c.is_ascii_digit() || c == '.');
    if is_ip_like {
        return ResolvedTarget::SubnetOrIp(trimmed.to_string());
    }

    // 3. Well-known RU/EN carrier brand aliases + live `/api/v1/facets` `as_org` lookup
    let low = trimmed.to_lowercase();
    let facets = if upstream.analytics_configured() {
        upstream.analytics_get("/api/v1/facets").ok()
    } else {
        None
    };

    if let Some((canonical, keywords, fallback_asns)) = brand_alias_asns_and_keywords(&low) {
        let mut matched_asns: Vec<u32> = Vec::new();
        if let Some(ref fac) = facets
            && let Some(arr) = fac.get("asns").and_then(Value::as_array)
        {
            for item in arr {
                let org_low = item
                    .get("as_org")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase();
                let asn = item.get("asn").and_then(Value::as_u64).unwrap_or(0) as u32;
                if asn > 0
                    && keywords.iter().any(|kw| org_low.contains(kw))
                    && !matched_asns.contains(&asn)
                {
                    matched_asns.push(asn);
                }
            }
        }
        if matched_asns.is_empty() {
            matched_asns.extend_from_slice(fallback_asns);
        }
        return ResolvedTarget::Asns {
            label: canonical.to_string(),
            asns: matched_asns,
        };
    }

    // 4. Check if `trimmed` matches an active SNI in facets first; otherwise check `as_org` substring
    if let Some(ref fac) = facets {
        let matches_sni = fac
            .get("snis")
            .and_then(Value::as_array)
            .is_some_and(|snis| {
                snis.iter()
                    .any(|s| s.as_str().is_some_and(|v| v.eq_ignore_ascii_case(trimmed)))
            });
        if !matches_sni && let Some(arr) = fac.get("asns").and_then(Value::as_array) {
            let mut matched_asns = Vec::new();
            for item in arr {
                let org_low = item
                    .get("as_org")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_lowercase();
                let asn = item.get("asn").and_then(Value::as_u64).unwrap_or(0) as u32;
                if asn > 0 && org_low.contains(&low) && !matched_asns.contains(&asn) {
                    matched_asns.push(asn);
                }
            }
            if !matched_asns.is_empty() {
                return ResolvedTarget::Asns {
                    label: format!("Carrier `{trimmed}`"),
                    asns: matched_asns,
                };
            }
        }
    }

    // 5. Fallback: if contains spaces or non-ASCII (and no dot), treat as unknown carrier search; else SNI
    ResolvedTarget::Sni(trimmed.to_string())
}

fn format_utc_hms(ts_ms: u64) -> String {
    let total_secs = ts_ms / 1000;
    let day_secs = total_secs % 86_400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    let s = day_secs % 60;
    format!("{h:02}:{m:02}:{s:02} UTC")
}

fn format_utc_bucket(bucket_ms: u64) -> String {
    let total_secs = bucket_ms / 1000;
    let days = total_secs / 86_400;
    // Civil date from Unix days (Howard Hinnant algorithm)
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    let day_secs = total_secs % 86_400;
    let h = day_secs / 3600;
    let m = (day_secs % 3600) / 60;
    format!("{year:04}-{mo:02}-{d:02} {h:02}:{m:02}Z")
}

fn is_scanner_event_kind(kind: &str) -> bool {
    matches!(
        kind,
        "scanner_payload"
            | "cloaked_probe"
            | "stateless_syn_scanner"
            | "replay_probe"
            | "os_tls_mismatch"
            | "correlated_followup"
            | "synthetic_syn_options"
            | "syn_window_anomaly"
            | "split_scan_and_metronome"
            | "impossible_os_stack"
            | "undersized_quic_initial"
    )
}

fn row_has_flag(row: &Value, needle: &str) -> bool {
    row.get("flags")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|f| f.as_str() == Some(needle)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventPhaseClass {
    HandshakeOk,
    PostHsShieldSave,
    ScannerProbe,
    UnusedPreconnect,
    PreSniTransportLoss,
    TargetTlsSniFailure,
}

fn classify_forensic_row(row: &Value) -> EventPhaseClass {
    let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind == "handshake_ok" || kind == "quic_ok" {
        return EventPhaseClass::HandshakeOk;
    }
    if is_scanner_event_kind(kind) {
        return EventPhaseClass::ScannerProbe;
    }
    let sni = row.get("sni").and_then(Value::as_str).unwrap_or("").trim();
    let strat = row
        .get("strategy")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if row_has_flag(row, "post_hs") && (kind == "spoofed_rst" || kind == "fin_injection") {
        return EventPhaseClass::PostHsShieldSave;
    }
    if kind == "post_ch_blackhole" && sni.is_empty() && strat.is_empty() {
        return EventPhaseClass::UnusedPreconnect;
    }
    if sni.is_empty() || kind == "synack_blackhole" || kind == "incomplete_ch_drip" {
        return EventPhaseClass::PreSniTransportLoss;
    }
    EventPhaseClass::TargetTlsSniFailure
}

/// Decodes any 4-phase hybrid slug (`gen_<p1>_<p2>_<d>_<p4>`, `hybrid_pep_morph`, `hybrid_ix_guillotine`,
/// or legacy `hybrid_*` alias) into a human-readable 4-phase transport formula.
pub fn decode_hybrid_formula(name: &str) -> Option<String> {
    let phase_strat = |code: &str| -> &'static str {
        match code {
            "sh" => "S1: single_hole",
            "dr" => "S2: disorder_reverse",
            "dh" => "S3: dual_hole",
            "ms" => "S4: multi_slice",
            "rg" => "S5: record_guillotine",
            "pc" => "S6: paced_checkerboard",
            "pt" => "S7: paws_teardown",
            "wc" => "S8: window_cascade",
            "df" | "dm" => "S9: decoy_free_microslice",
            "cg" => "S10: ccs_ack_gate",
            "jm" => "S11: jitter_frame_morph",
            "ir" => "S12: inorder_record_step",
            _ => "custom_phase",
        }
    };
    match name {
        "hybrid_pep_morph" => Some(
            "S12: inorder_record_step -> S12 · NoDecoy · InorderJitterMorph (H12 Anchor)".into(),
        ),
        "hybrid_ix_guillotine" => Some(
            "S8: window_cascade -> S5: record_guillotine · NoDecoy · JitterFrameMorph (H14 Anchor)"
                .into(),
        ),
        "hybrid_bng_wide_psd" => Some(
            "S10: ccs_ack_gate -> S5: record_guillotine · NoDecoy · PsdHistogramMorph (Wide-BNG/PSD Anchor)"
                .into(),
        ),
        "hybrid_pep_psd" => Some(
            "S12: inorder_record_step -> S12 · NoDecoy · PsdHistogramMorph (H12 PEP/PSD Anchor)"
                .into(),
        ),
        "hybrid_cpe_shield" => Some(
            "S10: ccs_ack_gate -> S5: record_guillotine · FullTtlPaws · PsdHistogramMorph".into(),
        ),
        "hybrid_stealth_h2" => {
            Some("S4: multi_slice -> S5: record_guillotine · BoundedTtl · PsdHistogramMorph".into())
        }
        "hybrid_cascade_paws" => {
            Some("S8: window_cascade -> S10: ccs_ack_gate · FullTtlPaws · JitterFrameMorph".into())
        }
        "hybrid_inorder_gate" => Some(
            "S8: window_cascade -> S12: inorder_record_step · FullTtlPaws · InorderJitterMorph"
                .into(),
        ),
        s if s.starts_with("gen_") => {
            let mut it = s[4..].split('_');
            let (p1, p2, dec, post) = (it.next()?, it.next()?, it.next()?, it.next()?);
            if it.next().is_some() {
                return None;
            }
            let dec_lbl = match dec {
                "nd" => "NoDecoy",
                "bt" => "BoundedTtl",
                "fp" => "FullTtlPaws",
                _ => dec,
            };
            let post_lbl = match post {
                "psd" => "PsdHistogramMorph",
                "ijm" => "InorderJitterMorph",
                "jm" => "JitterFrameMorph",
                "pc" => "PacedCheckerboard",
                "rg" => "RecordGuillotine",
                other => phase_strat(other),
            };
            Some(format!(
                "{} -> {} · {} · {}",
                phase_strat(p1),
                phase_strat(p2),
                dec_lbl,
                post_lbl
            ))
        }
        _ => None,
    }
}

pub fn is_hybrid_profile(name: &str) -> bool {
    name.starts_with("hybrid_") || name.starts_with("gen_")
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn fetch_forensic_rows_for_target(
    upstream: &ReadOnlyUpstream,
    target: Option<&ResolvedTarget>,
    from_ms: u64,
    to_ms: u64,
    max_events: usize,
) -> Result<Vec<Value>, String> {
    match target {
        None => upstream.analytics_export_jsonl(&json!({
            "from_ms": from_ms,
            "to_ms": to_ms,
            "exclude_scanners": false,
            "limit": max_events
        })),
        Some(ResolvedTarget::SubnetOrIp(sub)) => upstream.analytics_export_jsonl(&json!({
            "from_ms": from_ms,
            "to_ms": to_ms,
            "subnet_or_ip": sub,
            "exclude_scanners": false,
            "limit": max_events
        })),
        Some(ResolvedTarget::Sni(sni)) => upstream.analytics_export_jsonl(&json!({
            "from_ms": from_ms,
            "to_ms": to_ms,
            "sni": sni,
            "exclude_scanners": false,
            "limit": max_events
        })),
        Some(ResolvedTarget::Asns { asns, .. }) => {
            let per_asn_limit = (max_events / asns.len().max(1)).max(200);
            let mut combined = Vec::new();
            for &asn in asns {
                let mut part = upstream.analytics_export_jsonl(&json!({
                    "from_ms": from_ms,
                    "to_ms": to_ms,
                    "asn": asn,
                    "exclude_scanners": false,
                    "limit": per_asn_limit
                }))?;
                combined.append(&mut part);
            }
            combined.sort_by_key(|r| r.get("ts_ms").and_then(Value::as_u64).unwrap_or(0));
            if combined.len() > max_events {
                let drop_n = combined.len() - max_events;
                combined.drain(0..drop_n);
            }
            Ok(combined)
        }
    }
}

/// Tool #7: `frontier_root_cause_diagnosis`
/// Automated multi-ASN / subnet / SNI root-cause analyzer separating Pre-SNI last-mile/radio drops
/// from Target-SNI TLS shaping failures, isolating BGP vs `/24` vs single-IP blast radius,
/// clustering chronological failure episodes, decoding `local_veto_mask` cascades, and ranking root causes.
pub fn tool_root_cause_diagnosis(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    let raw_target = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing or empty required argument `target`".to_string())?;
    if !upstream.analytics_configured() {
        return Err(
            "frontier-analytics is not configured; root-cause diagnosis requires ClickHouse telemetry"
                .into(),
        );
    }

    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(24)
        .clamp(1, 720);
    let episode_gap_secs = args
        .get("episode_gap_secs")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(10, 1800);
    let max_events = args
        .get("max_events")
        .and_then(Value::as_u64)
        .unwrap_or(2500)
        .clamp(100, 5000) as usize;

    let resolved = resolve_target_spec(upstream, raw_target);
    let now_ms = now_unix_ms();
    let from_ms = now_ms.saturating_sub(hours * 3_600_000);

    let mut rows = fetch_forensic_rows_for_target(
        upstream,
        Some(&resolved),
        from_ms,
        to_ms_or(now_ms),
        max_events,
    )?;
    rows.sort_by_key(|r| r.get("ts_ms").and_then(Value::as_u64).unwrap_or(0));

    // Fetch per-subnet grouped query + Viterbi regimes
    let mut subnet_rows: Vec<Value> = Vec::new();
    let mut viterbi_regimes: Vec<Value> = Vec::new();
    match &resolved {
        ResolvedTarget::Asns { asns, .. } => {
            for &asn in asns {
                if let Ok(q) = upstream.analytics_query(&json!({
                    "from_ms": from_ms,
                    "to_ms": now_ms,
                    "asn": asn,
                    "group_by": "subnet",
                    "exclude_scanners": false,
                    "limit": 100
                })) {
                    if let Some(gr) = q.get("grouped_rows").and_then(Value::as_array) {
                        subnet_rows.extend(gr.iter().cloned());
                    }
                    if let Some(vr) = q
                        .get("carrier_regimes")
                        .or_else(|| q.get("viterbi_regimes"))
                        .and_then(Value::as_array)
                    {
                        for reg in vr {
                            if reg.get("asn").and_then(Value::as_u64) == Some(asn as u64) {
                                viterbi_regimes.push(reg.clone());
                            }
                        }
                    }
                }
            }
        }
        ResolvedTarget::SubnetOrIp(sub) => {
            if let Ok(q) = upstream.analytics_query(&json!({
                "from_ms": from_ms,
                "to_ms": now_ms,
                "subnet_or_ip": sub,
                "group_by": "subnet",
                "exclude_scanners": false,
                "limit": 50
            })) && let Some(gr) = q.get("grouped_rows").and_then(Value::as_array)
            {
                subnet_rows.extend(gr.iter().cloned());
            }
        }
        ResolvedTarget::Sni(sni) => {
            if let Ok(q) = upstream.analytics_query(&json!({
                "from_ms": from_ms,
                "to_ms": now_ms,
                "sni": sni,
                "group_by": "subnet",
                "exclude_scanners": false,
                "limit": 50
            })) && let Some(gr) = q.get("grouped_rows").and_then(Value::as_array)
            {
                subnet_rows.extend(gr.iter().cloned());
            }
        }
    }

    // Collect known subnets & BGP prefixes for cross-matching live kernel state
    let mut known_subnets: HashSet<String> = HashSet::new();
    let mut subnet_to_bgp: HashMap<String, String> = HashMap::new();
    for sr in &subnet_rows {
        if let Some(sub) = sr.get("key").and_then(Value::as_str) {
            known_subnets.insert(sub.to_string());
            if let Some(bgp) = sr
                .get("bgp_prefixes")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
            {
                subnet_to_bgp.insert(sub.to_string(), bgp.to_string());
            }
        }
    }
    for r in &rows {
        if let Some(sub) = r.get("subnet").and_then(Value::as_str)
            && !sub.is_empty()
        {
            known_subnets.insert(sub.to_string());
        }
    }

    // Live kernel Playbook + Decisions + Tracked Subnets
    let pb_raw = upstream
        .frontier_get("/api/v1/playbook")
        .unwrap_or_else(|_| json!({}));
    let decs_raw = upstream
        .frontier_get("/api/v1/decisions")
        .unwrap_or_else(|_| json!([]));
    let heur_raw = upstream
        .frontier_get("/api/v1/heuristics")
        .unwrap_or_else(|_| json!({}));

    let matching_pb: Vec<Value> = pb_raw
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|rule| {
                    let rule_asn = rule.get("asn").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let rule_cidr = rule.get("cidr").and_then(Value::as_str).unwrap_or("");
                    match &resolved {
                        ResolvedTarget::Asns { asns, .. } => asns.contains(&rule_asn),
                        ResolvedTarget::SubnetOrIp(sub) => {
                            let pfx = sub.split('/').next().unwrap_or(sub);
                            rule_cidr.contains(pfx) || known_subnets.contains(rule_cidr)
                        }
                        ResolvedTarget::Sni(_) => known_subnets.contains(rule_cidr),
                    }
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    for rule in &matching_pb {
        if let (Some(cidr), Some(bgp)) = (
            rule.get("cidr").and_then(Value::as_str),
            rule.get("bgp_prefix").and_then(Value::as_str),
        ) && !bgp.is_empty()
        {
            subnet_to_bgp
                .entry(cidr.to_string())
                .or_insert_with(|| bgp.to_string());
        }
    }

    let matching_kernel_subnets: Vec<Value> = heur_raw
        .get("top_subnets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|s| {
                    let sub = s.get("subnet").and_then(Value::as_str).unwrap_or("");
                    known_subnets.contains(sub)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    // Decode matching kernel reflex decisions & detect parallel socket cascade storms
    let mut decoded_decisions: Vec<Value> = Vec::new();
    let mut dec_by_ip: HashMap<String, Vec<u64>> = HashMap::new();
    for d in extract_kernel_decisions(&decs_raw) {
        let sub = d.get("subnet").and_then(Value::as_str).unwrap_or("");
        let matches = known_subnets.contains(sub)
            || matches!(&resolved, ResolvedTarget::SubnetOrIp(q) if sub.contains(q.split('/').next().unwrap_or(q)));
        if !matches {
            continue;
        }
        let veto_mask = d
            .get("local_veto_mask")
            .or_else(|| d.get("veto_mask"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let vetoed = decode_veto_mask(veto_mask);
        let ts = d.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
        let ip = d
            .get("client_ip")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !ip.is_empty() && ts > 0 {
            dec_by_ip.entry(ip.clone()).or_default().push(ts);
        }
        decoded_decisions.push(json!({
            "dec_seq": d.get("dec_seq").or_else(|| d.get("seq")),
            "ts_ms": ts,
            "time_utc": if ts > 0 { format_utc_hms(ts) } else { "—".into() },
            "subnet": sub,
            "client_ip": ip,
            "trigger": d.get("trigger").or_else(|| d.get("reason")),
            "old_strategy": d.get("old_strategy").or_else(|| d.get("prev_strategy")),
            "new_strategy": d.get("new_strategy"),
            "rtt_ms": d.get("rtt_ms"),
            "local_veto_mask": veto_mask,
            "vetoed_strategies": vetoed,
            "boost_128k": d.get("boost_128k")
        }));
    }

    let mut parallel_cascade_ips: Vec<(String, usize, u64)> = Vec::new();
    for (ip, mut times) in dec_by_ip {
        times.sort_unstable();
        let mut best_burst = 1usize;
        let mut best_span_ms = 0u64;
        for i in 0..times.len() {
            let mut j = i;
            while j + 1 < times.len() && times[j + 1].saturating_sub(times[i]) <= 15_000 {
                j += 1;
            }
            let cnt = j - i + 1;
            if cnt > best_burst {
                best_burst = cnt;
                best_span_ms = times[j].saturating_sub(times[i]);
            }
        }
        if best_burst >= 3 {
            parallel_cascade_ips.push((ip, best_burst, best_span_ms));
        }
    }

    // Phase-separated accounting & per-IP / per-BGP / per-strategy stats
    let mut ok_count = 0u64;
    let mut tls_sni_fail = 0u64;
    let mut pre_sni_loss = 0u64;
    let mut pre_sni_spoofed_rst = 0u64;
    let mut post_hs_saves = 0u64;
    let mut scanner_count = 0u64;
    let mut unused_preconnects = 0u64;
    let mut windows_no_tsopt_fails = 0u64;
    let mut ech_tls_fails = 0u64;
    let mut h14_overreach_fails = 0u64;
    let mut narrow_win_fails = 0u64;
    let mut ok_rtts: Vec<u64> = Vec::new();
    let mut fail_rtts: Vec<u64> = Vec::new();
    let mut fail_by_ip: HashMap<String, u64> = HashMap::new();
    let mut fail_by_subnet: HashMap<String, u64> = HashMap::new();
    let mut bgp_stats: BTreeMap<String, (u64, u64)> = BTreeMap::new(); // (ok, fail)
    let mut rst_delta_counts: HashMap<i64, u64> = HashMap::new();
    let mut kind_counts: HashMap<String, u64> = HashMap::new();

    for r in &rows {
        let kind = r.get("kind").and_then(Value::as_str).unwrap_or("unknown");
        *kind_counts.entry(kind.to_string()).or_insert(0) += 1;
        let sub = r.get("subnet").and_then(Value::as_str).unwrap_or("unknown");
        let bgp = subnet_to_bgp
            .get(sub)
            .cloned()
            .unwrap_or_else(|| sub.to_string());
        let ip = r.get("client_ip").and_then(Value::as_str).unwrap_or("");
        let rtt = r.get("syn_rtt_ms").and_then(Value::as_u64).unwrap_or(0);
        let win = r.get("synack_win").and_then(Value::as_u64).unwrap_or(0);
        let os = r.get("os").and_then(Value::as_str).unwrap_or("");
        let has_tsopt = row_has_flag(r, "tsopt");

        match classify_forensic_row(r) {
            EventPhaseClass::HandshakeOk => {
                ok_count += 1;
                if rtt > 0 {
                    ok_rtts.push(rtt);
                }
                bgp_stats.entry(bgp).or_insert((0, 0)).0 += 1;
            }
            EventPhaseClass::PostHsShieldSave => {
                post_hs_saves += 1;
            }
            EventPhaseClass::ScannerProbe => {
                scanner_count += 1;
            }
            EventPhaseClass::UnusedPreconnect => {
                unused_preconnects += 1;
            }
            EventPhaseClass::PreSniTransportLoss => {
                pre_sni_loss += 1;
                if kind == "spoofed_rst" {
                    pre_sni_spoofed_rst += 1;
                    let dttl = r.get("delta_ttl").and_then(Value::as_i64).unwrap_or(0);
                    *rst_delta_counts.entry(dttl).or_insert(0) += 1;
                }
                if rtt > 0 {
                    fail_rtts.push(rtt);
                }
                if (1..=12).contains(&win) {
                    narrow_win_fails += 1;
                }
                if os.contains("Windows") && !has_tsopt {
                    windows_no_tsopt_fails += 1;
                }
                if !ip.is_empty() {
                    *fail_by_ip.entry(ip.to_string()).or_insert(0) += 1;
                }
                *fail_by_subnet.entry(sub.to_string()).or_insert(0) += 1;
                bgp_stats.entry(bgp).or_insert((0, 0)).1 += 1;
            }
            EventPhaseClass::TargetTlsSniFailure => {
                tls_sni_fail += 1;
                if kind == "spoofed_rst" {
                    let dttl = r.get("delta_ttl").and_then(Value::as_i64).unwrap_or(0);
                    *rst_delta_counts.entry(dttl).or_insert(0) += 1;
                }
                if kind == "decoy_ttl_overreach" {
                    h14_overreach_fails += 1;
                }
                if row_has_flag(r, "ech") {
                    ech_tls_fails += 1;
                }
                if rtt > 0 {
                    fail_rtts.push(rtt);
                }
                if (1..=12).contains(&win) {
                    narrow_win_fails += 1;
                }
                if os.contains("Windows") && !has_tsopt {
                    windows_no_tsopt_fails += 1;
                }
                if !ip.is_empty() {
                    *fail_by_ip.entry(ip.to_string()).or_insert(0) += 1;
                }
                *fail_by_subnet.entry(sub.to_string()).or_insert(0) += 1;
                bgp_stats.entry(bgp).or_insert((0, 0)).1 += 1;
            }
        }
    }

    ok_rtts.sort_unstable();
    fail_rtts.sort_unstable();
    let baseline_rtt_ms = percentile_u64(&ok_rtts, 50);
    let peak_fail_rtt_ms = fail_rtts.last().copied().unwrap_or(0);

    let total_all_fails = tls_sni_fail + pre_sni_loss;
    let raw_win_rate_pct = if ok_count + total_all_fails > 0 {
        (ok_count as f64 * 100.0) / ((ok_count + total_all_fails) as f64)
    } else {
        100.0
    };
    let tls_sni_win_rate_pct = if ok_count + tls_sni_fail > 0 {
        (ok_count as f64 * 100.0) / ((ok_count + tls_sni_fail) as f64)
    } else {
        100.0
    };

    // Determine blast radius (`healthy` / `single_ip` / `single_subnet` / `regional_bgp` / `carrier_wide`)
    let failing_bgp_count = bgp_stats.values().filter(|(_, f)| *f > 0).count();
    let healthy_bgp_count = bgp_stats
        .values()
        .filter(|(o, f)| *o > 0 && *f == 0)
        .count();
    let blast_radius = if total_all_fails == 0 {
        "healthy"
    } else if fail_by_ip.len() == 1 {
        "single_ip"
    } else if fail_by_subnet.len() == 1 {
        "single_subnet"
    } else if failing_bgp_count == 1 && healthy_bgp_count >= 1 {
        "regional_bgp"
    } else {
        "carrier_wide"
    };

    // Cluster chronological failure burst episodes
    let gap_ms = episode_gap_secs * 1000;
    let mut episodes_raw: Vec<Vec<&Value>> = Vec::new();
    for r in &rows {
        let phase = classify_forensic_row(r);
        if !matches!(
            phase,
            EventPhaseClass::HandshakeOk
                | EventPhaseClass::PreSniTransportLoss
                | EventPhaseClass::TargetTlsSniFailure
        ) {
            continue;
        }
        let ts = r.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
        if let Some(last_ep) = episodes_raw.last_mut() {
            let prev_ts = last_ep
                .last()
                .and_then(|x| x.get("ts_ms"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if ts.saturating_sub(prev_ts) <= gap_ms {
                last_ep.push(r);
                continue;
            }
        }
        episodes_raw.push(vec![r]);
    }

    let mut episodes_json: Vec<Value> = Vec::new();
    for ep in episodes_raw {
        let mut ep_ok = 0u64;
        let mut ep_tls_fail = 0u64;
        let mut ep_pre_fail = 0u64;
        let mut ep_ips: HashSet<String> = HashSet::new();
        let mut ep_kinds: HashMap<String, u64> = HashMap::new();
        let mut ep_fail_strats: HashMap<String, u64> = HashMap::new();
        let mut ep_max_rtt = 0u64;
        let mut ep_narrow_wins = 0u64;

        for item in &ep {
            let ph = classify_forensic_row(item);
            let rtt = item.get("syn_rtt_ms").and_then(Value::as_u64).unwrap_or(0);
            if rtt > ep_max_rtt {
                ep_max_rtt = rtt;
            }
            match ph {
                EventPhaseClass::HandshakeOk => ep_ok += 1,
                EventPhaseClass::PreSniTransportLoss | EventPhaseClass::TargetTlsSniFailure => {
                    if ph == EventPhaseClass::TargetTlsSniFailure {
                        ep_tls_fail += 1;
                    } else {
                        ep_pre_fail += 1;
                    }
                    if let Some(ip) = item.get("client_ip").and_then(Value::as_str)
                        && !ip.is_empty()
                    {
                        ep_ips.insert(ip.to_string());
                    }
                    let k = item
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    *ep_kinds.entry(k.to_string()).or_insert(0) += 1;
                    let st = item.get("strategy").and_then(Value::as_str).unwrap_or("");
                    if !st.is_empty() {
                        *ep_fail_strats.entry(st.to_string()).or_insert(0) += 1;
                    }
                    let w = item.get("synack_win").and_then(Value::as_u64).unwrap_or(0);
                    if (1..=12).contains(&w) {
                        ep_narrow_wins += 1;
                    }
                }
                _ => {}
            }
        }
        if ep_tls_fail + ep_pre_fail == 0 {
            continue;
        }
        let t0 = ep
            .first()
            .and_then(|x| x.get("ts_ms"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let t1 = ep
            .last()
            .and_then(|x| x.get("ts_ms"))
            .and_then(Value::as_u64)
            .unwrap_or(t0);
        let mut ips_vec: Vec<String> = ep_ips.into_iter().collect();
        ips_vec.sort();
        episodes_json.push(json!({
            "start_ts_ms": t0,
            "end_ts_ms": t1,
            "window_utc": format!("{} .. {}", format_utc_hms(t0), format_utc_hms(t1)),
            "duration_secs": (t1.saturating_sub(t0) as f64) / 1000.0,
            "ok_in_episode": ep_ok,
            "tls_sni_fail": ep_tls_fail,
            "pre_sni_fail": ep_pre_fail,
            "total_fail": ep_tls_fail + ep_pre_fail,
            "affected_ips": ips_vec,
            "peak_rtt_ms": ep_max_rtt,
            "narrow_win_fails": ep_narrow_wins,
            "fail_kinds": ep_kinds,
            "failing_strategies": ep_fail_strats
        }));
    }
    episodes_json.sort_by_key(|e| std::cmp::Reverse(e["total_fail"].as_u64().unwrap_or(0)));

    // Synthesize automated root-cause findings
    let mut findings: Vec<Value> = Vec::new();
    if total_all_fails > 0 && matches!(blast_radius, "single_ip" | "single_subnet") {
        let top_ip = fail_by_ip
            .iter()
            .max_by_key(|(_, c)| *c)
            .map(|(k, c)| format!("{k} ({c} fails)"))
            .unwrap_or_default();
        findings.push(json!({
            "severity": "high",
            "code": "ISOLATED_BLAST_RADIUS",
            "summary": format!(
                "Failures are NOT carrier-wide (`blast_radius={blast_radius}`): concentrated in {top_ip} while `{healthy_bgp_count}` sibling BGP prefixes operate at 100.0%."
            )
        }));
    }
    if pre_sni_loss > 0 && pre_sni_loss * 100 / total_all_fails.max(1) >= 60 {
        findings.push(json!({
            "severity": "high",
            "code": "PRE_SNI_TRANSPORT_DOMINANCE",
            "summary": format!(
                "`{pre_sni_loss}` of `{total_all_fails}` failures (`{:.1}%`) occurred BEFORE TLS ClientHello/SNI arrived (`synack_blackhole` / `incomplete_ch_drip` / pre-SNI `RST`). True Target-SNI TLS Win-Rate is `{tls_sni_win_rate_pct:.2}%` (`{ok_count} ok / {tls_sni_fail} tls_fail`).",
                (pre_sni_loss as f64 * 100.0) / (total_all_fails as f64)
            )
        }));
    }
    if baseline_rtt_ms > 0 && peak_fail_rtt_ms >= (baseline_rtt_ms * 6).max(350) {
        findings.push(json!({
            "severity": "high",
            "code": "LAST_MILE_RTT_CONGESTION",
            "summary": format!(
                "Severe last-mile / radio congestion detected during failure windows: SYN RTT spiked from baseline `{baseline_rtt_ms} ms` to `{peak_fail_rtt_ms} ms`."
            )
        }));
    }
    if !rst_delta_counts.is_empty() {
        let mut top_deltas: Vec<(i64, u64)> = rst_delta_counts.into_iter().collect();
        top_deltas.sort_by_key(|b| std::cmp::Reverse(b.1));
        let desc: Vec<String> = top_deltas
            .iter()
            .take(3)
            .map(|(d, c)| format!("ΔTTL={d:+} ({c}x)"))
            .collect();
        findings.push(json!({
            "severity": "high",
            "code": "TRANSIT_SPOOFED_RST_INJECTOR",
            "summary": format!(
                "Transit middlebox injected forged TCP RST packets ({}) — intercepted & dropped by Frontier (`pre_sni_rst={pre_sni_spoofed_rst}`).",
                desc.join(", ")
            )
        }));
    }
    if !parallel_cascade_ips.is_empty() {
        let desc: Vec<String> = parallel_cascade_ips
            .iter()
            .map(|(ip, cnt, span)| {
                format!("{ip}: {cnt} escalations in {:.1}s", *span as f64 / 1000.0)
            })
            .collect();
        findings.push(json!({
            "severity": "high",
            "code": "PARALLEL_SOCKET_VETO_CASCADE",
            "summary": format!(
                "Parallel browser socket burst triggered rapid multi-bit `local_veto_mask` escalation on a single IP ({}) — 1 radio/LTE drop quarantined multiple healthy strategies for 6h.",
                desc.join("; ")
            )
        }));
    }
    if narrow_win_fails >= 3 {
        findings.push(json!({
            "severity": "medium",
            "code": "NARROW_SYNACK_WINDOW_FRICTION",
            "summary": format!(
                "`{narrow_win_fails}` failures occurred under ultra-narrow `SYN+ACK win <= 12 B` (e.g. `decoy_free_microslice`); wider initial windows (`24..48 B`, `ccs_ack_gate` / `gen_cg_rg_fp_psd` / `multi_slice`) reduce CPE/PGW retransmission friction."
            )
        }));
    }
    if failing_bgp_count >= 1 && healthy_bgp_count >= 1 && !viterbi_regimes.is_empty() {
        findings.push(json!({
            "severity": "medium",
            "code": "REGIONAL_BGP_VITERBI_DILUTION",
            "summary": format!(
                "Carrier spans `{}` healthy BGP supernet(s) and `{failing_bgp_count}` degraded BGP supernet(s); per-(ASN, BGP) Viterbi isolation prevents regional dilution.",
                healthy_bgp_count
            )
        }));
    }
    if windows_no_tsopt_fails > 0 {
        findings.push(json!({
            "severity": "info",
            "code": "WINDOWS_NO_TSOPT_PAWS_EXCLUSION",
            "summary": format!(
                "`{windows_no_tsopt_fails}` failing sockets belong to Windows clients without RFC 7323 `TSopt`, physically disabling `PAWS` profiles (`paws_teardown`, `gen_cg_rg_fp_psd`, `gen_wc_cg_fp_jm`) and relying on `gen_ms_rg_bt_psd` / `hybrid_ix_guillotine` / `jitter_frame_morph`."
            )
        }));
    }
    if h14_overreach_fails > 0 {
        findings.push(json!({
            "severity": "high",
            "code": "DECOY_TTL_OVERREACH_H14",
            "summary": format!(
                "`{h14_overreach_fails}` `H14` decoy TTL overreach events detected on short IX route — use decoy-free `hybrid_ix_guillotine` or `decoy_free_microslice`."
            )
        }));
    }
    if ech_tls_fails > 0 && tls_sni_fail > 0 && ech_tls_fails * 2 >= tls_sni_fail {
        findings.push(json!({
            "severity": "medium",
            "code": "ECH_EXTENSION_INTERFERENCE",
            "summary": format!(
                "`{ech_tls_fails}` of `{tls_sni_fail}` post-ClientHello TLS stalls carried `TLS ECH (0xfe0d)` (`flags=['ech']`), indicating middlebox filtering of ECH handshakes."
            )
        }));
    }

    // Build concise Markdown executive diagnosis
    let label = resolved.display_label();
    let mut md = String::with_capacity(2560);
    let _ = writeln!(
        md,
        "### Root-Cause Forensic Diagnosis: {label} (window `{hours}h`, `{}` raw events)",
        rows.len()
    );
    let _ = writeln!(
        md,
        "- **Raw vs True TLS Win-Rate:** Raw = `{ok_count} ok / {total_all_fails} fail` (**`{raw_win_rate_pct:.2}%`**) | **Target-SNI TLS Shaping** = `{ok_count} ok / {tls_sni_fail} fail` (**`{tls_sni_win_rate_pct:.2}%`**)"
    );
    let _ = writeln!(
        md,
        "- **Phase Breakdown:** `pre_sni_transport_loss={pre_sni_loss}` (`pre_sni_spoofed_rst={pre_sni_spoofed_rst}`), `target_tls_sni_fail={tls_sni_fail}`, `post_hs_rst_saves={post_hs_saves}`, `unused_preconnects={unused_preconnects}`, `scanners={scanner_count}`"
    );
    let _ = writeln!(
        md,
        "- **Blast Radius:** **`{blast_radius}`** (`{}` failing IP(s), `{}` failing `/24` subnet(s), `{failing_bgp_count}` degraded BGP prefix(es) vs `{healthy_bgp_count}` 100%-healthy BGP prefix(es)) · Baseline RTT `{baseline_rtt_ms} ms` (peak fail RTT `{peak_fail_rtt_ms} ms`)",
        fail_by_ip.len(),
        fail_by_subnet.len()
    );

    if !bgp_stats.is_empty() {
        let _ = writeln!(md, "\n#### Regional BGP / Subnet Breakdown");
        for (bgp, (o, f)) in &bgp_stats {
            let wr = if o + f > 0 {
                (*o as f64 * 100.0) / ((*o + *f) as f64)
            } else {
                100.0
            };
            let _ = writeln!(md, "- `{bgp}`: `{o} ok / {f} fail` (**`{wr:.1}%`**)");
        }
    }

    if !findings.is_empty() {
        let _ = writeln!(md, "\n#### Automated Root-Cause Findings");
        for f in &findings {
            let _ = writeln!(
                md,
                "- `[{}]` **{}** — {}",
                f["severity"].as_str().unwrap_or("info"),
                f["code"].as_str().unwrap_or(""),
                f["summary"].as_str().unwrap_or("")
            );
        }
    }

    if !episodes_json.is_empty() {
        let _ = writeln!(
            md,
            "\n#### Top Failure Burst Episodes (`gap <= {episode_gap_secs}s`, `{}` total episodes)",
            episodes_json.len()
        );
        for ep in episodes_json.iter().take(6) {
            let _ = writeln!(
                md,
                "- **`{}`** (`{:.1}s`): `{} fail` (`tls={}`, `pre_sni={}`) / `{} ok` · IPs `{:?}` · peak RTT `{} ms` · kinds `{}` · fail profiles `{}`",
                ep["window_utc"].as_str().unwrap_or(""),
                ep["duration_secs"].as_f64().unwrap_or(0.0),
                ep["total_fail"],
                ep["tls_sni_fail"],
                ep["pre_sni_fail"],
                ep["ok_in_episode"],
                ep["affected_ips"],
                ep["peak_rtt_ms"],
                ep["fail_kinds"],
                ep["failing_strategies"]
            );
        }
    }

    if !decoded_decisions.is_empty() {
        let _ = writeln!(
            md,
            "\n#### Kernel Reflex `dec_seq` Transitions (`{}` matched)",
            decoded_decisions.len()
        );
        for d in decoded_decisions.iter().take(8) {
            let _ = writeln!(
                md,
                "- `#{}` `[{}]` `{}` (`{}`): `{}` -> **`{}`** (`trigger={}`, `rtt={}ms`, `veto_mask={}` = `{:?}`)",
                d["dec_seq"],
                d["time_utc"].as_str().unwrap_or(""),
                d["subnet"].as_str().unwrap_or(""),
                d["client_ip"].as_str().unwrap_or(""),
                d["old_strategy"].as_str().unwrap_or("—"),
                d["new_strategy"].as_str().unwrap_or("—"),
                d["trigger"].as_str().unwrap_or("—"),
                d["rtt_ms"],
                d["local_veto_mask"],
                d["vetoed_strategies"]
            );
        }
    }

    let bgp_breakdown: Vec<Value> = bgp_stats
        .into_iter()
        .map(|(bgp, (o, f))| {
            let wr = if o + f > 0 {
                (o as f64 * 100.0) / ((o + f) as f64)
            } else {
                100.0
            };
            json!({ "bgp_or_subnet": bgp, "ok": o, "fail": f, "win_rate_pct": (wr * 10.0).round() / 10.0 })
        })
        .collect();

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "target": raw_target,
            "resolved_as": label,
            "hours": hours,
            "analyzed_events": rows.len(),
            "phase_metrics": {
                "ok_events": ok_count,
                "raw_fail_events": total_all_fails,
                "raw_win_rate_pct": (raw_win_rate_pct * 100.0).round() / 100.0,
                "target_tls_sni_fail": tls_sni_fail,
                "target_tls_sni_win_rate_pct": (tls_sni_win_rate_pct * 100.0).round() / 100.0,
                "pre_sni_transport_loss": pre_sni_loss,
                "pre_sni_spoofed_rst": pre_sni_spoofed_rst,
                "post_hs_rst_shield_saves": post_hs_saves,
                "unused_preconnects": unused_preconnects,
                "scanner_events": scanner_count,
                "baseline_median_rtt_ms": baseline_rtt_ms,
                "peak_fail_rtt_ms": peak_fail_rtt_ms
            },
            "blast_radius": blast_radius,
            "bgp_breakdown": bgp_breakdown,
            "subnets": subnet_rows,
            "viterbi_regimes": viterbi_regimes,
            "findings": findings,
            "failure_episodes": episodes_json,
            "kernel_decisions_decoded": decoded_decisions,
            "kernel_subnets": matching_kernel_subnets,
            "playbook_rules": matching_pb,
            "kind_counts": kind_counts
        }),
    })
}

#[inline]
fn to_ms_or(now_ms: u64) -> u64 {
    now_ms
}

/// Tool #8: `frontier_timeline_anomalies`
/// Bucketed degradation & RTT spike timeline (globally or for any carrier brand / ASN / CIDR / SNI).
pub fn tool_timeline_anomalies(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    if !upstream.analytics_configured() {
        return Err("frontier-analytics is not configured".into());
    }
    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(24)
        .clamp(1, 168);
    let bucket_minutes = args
        .get("bucket_minutes")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(5, 360);
    let max_events = args
        .get("max_events")
        .and_then(Value::as_u64)
        .unwrap_or(3500)
        .clamp(100, 5000) as usize;
    let resolved = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| resolve_target_spec(upstream, t));

    let now_ms = now_unix_ms();
    let from_ms = now_ms.saturating_sub(hours * 3_600_000);
    let rows =
        fetch_forensic_rows_for_target(upstream, resolved.as_ref(), from_ms, now_ms, max_events)?;

    let step_ms = bucket_minutes * 60_000;
    #[derive(Default)]
    struct BucketAcc {
        ok: u64,
        tls_fail: u64,
        pre_sni_fail: u64,
        scanners: u64,
        rtts: Vec<u64>,
        ok_strats: HashMap<String, u64>,
        fail_strats: HashMap<String, u64>,
    }

    let mut buckets: BTreeMap<u64, BucketAcc> = BTreeMap::new();
    let mut all_rtts: Vec<u64> = Vec::new();
    for r in &rows {
        let ts = r.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
        if ts == 0 {
            continue;
        }
        let b_key = (ts / step_ms) * step_ms;
        let acc = buckets.entry(b_key).or_default();
        let rtt = r.get("syn_rtt_ms").and_then(Value::as_u64).unwrap_or(0);
        if rtt > 0 {
            acc.rtts.push(rtt);
            all_rtts.push(rtt);
        }
        let st = r
            .get("strategy")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        match classify_forensic_row(r) {
            EventPhaseClass::HandshakeOk => {
                acc.ok += 1;
                if !st.is_empty() {
                    *acc.ok_strats.entry(st.to_string()).or_insert(0) += 1;
                }
            }
            EventPhaseClass::TargetTlsSniFailure => {
                acc.tls_fail += 1;
                if !st.is_empty() {
                    *acc.fail_strats.entry(st.to_string()).or_insert(0) += 1;
                }
            }
            EventPhaseClass::PreSniTransportLoss => {
                acc.pre_sni_fail += 1;
                if !st.is_empty() {
                    *acc.fail_strats.entry(st.to_string()).or_insert(0) += 1;
                }
            }
            EventPhaseClass::ScannerProbe => acc.scanners += 1,
            EventPhaseClass::PostHsShieldSave | EventPhaseClass::UnusedPreconnect => {}
        }
    }

    all_rtts.sort_unstable();
    let baseline_rtt = percentile_u64(&all_rtts, 50);

    let scope_label = resolved
        .as_ref()
        .map(ResolvedTarget::display_label)
        .unwrap_or_else(|| "All Traffic".to_string());

    let mut md = String::with_capacity(2048);
    let _ = writeln!(
        md,
        "### Operational Timeline & Degradation Spikes: {scope_label} (`{hours}h`, `{bucket_minutes}m` buckets)"
    );

    let mut out_buckets = Vec::new();
    for (b_ms, mut acc) in buckets {
        acc.rtts.sort_unstable();
        let med_rtt = percentile_u64(&acc.rtts, 50);
        let p95_rtt = percentile_u64(&acc.rtts, 95);
        let total_f = acc.tls_fail + acc.pre_sni_fail;
        let raw_wr = if acc.ok + total_f > 0 {
            (acc.ok as f64 * 100.0) / ((acc.ok + total_f) as f64)
        } else {
            100.0
        };
        let tls_wr = if acc.ok + acc.tls_fail > 0 {
            (acc.ok as f64 * 100.0) / ((acc.ok + acc.tls_fail) as f64)
        } else {
            100.0
        };
        let is_spike = (total_f >= 3 && raw_wr < 92.0)
            || (baseline_rtt > 0 && p95_rtt >= (baseline_rtt * 4).max(250));

        let mut top_ok: Vec<(String, u64)> = acc.ok_strats.into_iter().collect();
        top_ok.sort_by_key(|x| std::cmp::Reverse(x.1));
        top_ok.truncate(3);

        let mut top_fail: Vec<(String, u64)> = acc.fail_strats.into_iter().collect();
        top_fail.sort_by_key(|x| std::cmp::Reverse(x.1));
        top_fail.truncate(3);

        let label_t = format_utc_bucket(b_ms);
        let spike_tag = if is_spike {
            " **[DEGRADATION SPIKE]**"
        } else {
            ""
        };
        let _ = writeln!(
            md,
            "- `{label_t}`{spike_tag}: `{}` ok / `{}` tls_fail / `{}` pre_sni_fail (TLS WR **`{tls_wr:.1}%`**, Raw **`{raw_wr:.1}%`**) · RTT med `{med_rtt}ms` / p95 `{p95_rtt}ms` · top_ok `{:?}`{}",
            acc.ok,
            acc.tls_fail,
            acc.pre_sni_fail,
            top_ok,
            if top_fail.is_empty() {
                String::new()
            } else {
                format!(" · fail `{top_fail:?}`")
            }
        );

        out_buckets.push(json!({
            "bucket_ts_ms": b_ms,
            "bucket_utc": label_t,
            "is_spike": is_spike,
            "ok": acc.ok,
            "tls_sni_fail": acc.tls_fail,
            "pre_sni_fail": acc.pre_sni_fail,
            "scanners": acc.scanners,
            "tls_sni_win_rate_pct": (tls_wr * 10.0).round() / 10.0,
            "raw_win_rate_pct": (raw_wr * 10.0).round() / 10.0,
            "median_rtt_ms": med_rtt,
            "p95_rtt_ms": p95_rtt,
            "top_ok_strategies": top_ok,
            "top_fail_strategies": top_fail
        }));
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "scope": scope_label,
            "hours": hours,
            "bucket_minutes": bucket_minutes,
            "baseline_median_rtt_ms": baseline_rtt,
            "buckets": out_buckets
        }),
    })
}

/// Tool #9: `frontier_compare_profiles`
/// Cross-tabulates all active profiles (`S1–S12` + 6 4-phase hybrids) against OS/`TSopt`,
/// `SYN+ACK` initial window width, TCP retransmission rate, RTT, and `TLS ECH` flags.
pub fn tool_compare_profiles(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    if !upstream.analytics_configured() {
        return Err("frontier-analytics is not configured".into());
    }
    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(24)
        .clamp(1, 720);
    let max_events = args
        .get("max_events")
        .and_then(Value::as_u64)
        .unwrap_or(3500)
        .clamp(100, 5000) as usize;
    let os_filter = args
        .get("os_filter")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let resolved = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| resolve_target_spec(upstream, t));

    let now_ms = now_unix_ms();
    let from_ms = now_ms.saturating_sub(hours * 3_600_000);
    let rows =
        fetch_forensic_rows_for_target(upstream, resolved.as_ref(), from_ms, now_ms, max_events)?;

    #[derive(Default)]
    struct ProfAcc {
        ok: u64,
        tls_fail: u64,
        pre_sni_fail: u64,
        win_sum: u64,
        win_cnt: u64,
        narrow_win_cnt: u64,
        retx_sum: u64,
        zero_retx_ok: u64,
        rtt_sum: u64,
        rtt_cnt: u64,
        ech_cnt: u64,
        os_counts: HashMap<String, (u64, u64)>, // os_class -> (ok, fail)
    }

    let mut by_prof: HashMap<String, ProfAcc> = HashMap::new();
    for r in &rows {
        let strat = r
            .get("strategy")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if strat.is_empty() {
            continue;
        }
        let os_raw = r.get("os").and_then(Value::as_str).unwrap_or("Unknown");
        if let Some(ref f_os) = os_filter
            && !os_raw.to_lowercase().contains(f_os)
        {
            continue;
        }
        let phase = classify_forensic_row(r);
        if !matches!(
            phase,
            EventPhaseClass::HandshakeOk
                | EventPhaseClass::TargetTlsSniFailure
                | EventPhaseClass::PreSniTransportLoss
        ) {
            continue;
        }

        let acc = by_prof.entry(strat.to_string()).or_default();
        let has_tsopt = row_has_flag(r, "tsopt");
        let os_tag = if os_raw.contains("Windows") && !has_tsopt {
            "Windows(no-TSopt)".to_string()
        } else {
            os_raw.to_string()
        };

        let win = r.get("synack_win").and_then(Value::as_u64).unwrap_or(0);
        if win > 0 {
            acc.win_sum += win;
            acc.win_cnt += 1;
            if win <= 12 {
                acc.narrow_win_cnt += 1;
            }
        }
        let retx = r.get("retransmits").and_then(Value::as_u64).unwrap_or(0);
        acc.retx_sum += retx;
        let rtt = r.get("syn_rtt_ms").and_then(Value::as_u64).unwrap_or(0);
        if rtt > 0 {
            acc.rtt_sum += rtt;
            acc.rtt_cnt += 1;
        }
        if row_has_flag(r, "ech") {
            acc.ech_cnt += 1;
        }

        let os_entry = acc.os_counts.entry(os_tag).or_insert((0, 0));
        match phase {
            EventPhaseClass::HandshakeOk => {
                acc.ok += 1;
                if retx == 0 {
                    acc.zero_retx_ok += 1;
                }
                os_entry.0 += 1;
            }
            EventPhaseClass::TargetTlsSniFailure => {
                acc.tls_fail += 1;
                os_entry.1 += 1;
            }
            EventPhaseClass::PreSniTransportLoss => {
                acc.pre_sni_fail += 1;
                os_entry.1 += 1;
            }
            _ => {}
        }
    }

    let mut profiles_out: Vec<Value> = by_prof
        .into_iter()
        .map(|(name, acc)| {
            let total = acc.ok + acc.tls_fail + acc.pre_sni_fail;
            let tls_total = acc.ok + acc.tls_fail;
            let tls_wr = if tls_total > 0 {
                (acc.ok as f64 * 100.0) / (tls_total as f64)
            } else {
                100.0
            };
            let avg_win = if acc.win_cnt > 0 {
                (acc.win_sum as f64) / (acc.win_cnt as f64)
            } else {
                0.0
            };
            let narrow_pct = if acc.win_cnt > 0 {
                (acc.narrow_win_cnt as f64 * 100.0) / (acc.win_cnt as f64)
            } else {
                0.0
            };
            let avg_retx = if total > 0 {
                (acc.retx_sum as f64) / (total as f64)
            } else {
                0.0
            };
            let zero_retx_pct = if acc.ok > 0 {
                (acc.zero_retx_ok as f64 * 100.0) / (acc.ok as f64)
            } else {
                0.0
            };
            let avg_rtt = acc.rtt_sum.checked_div(acc.rtt_cnt).unwrap_or(0);
            let os_map: BTreeMap<String, Value> = acc
                .os_counts
                .into_iter()
                .map(|(k, (o, f))| (k, json!({ "ok": o, "fail": f })))
                .collect();
            let formula = decode_hybrid_formula(&name);
            let is_hyb = is_hybrid_profile(&name);
            json!({
                "profile": name,
                "is_hybrid": is_hyb,
                "hybrid_formula": formula,
                "ok": acc.ok,
                "tls_sni_fail": acc.tls_fail,
                "pre_sni_fail": acc.pre_sni_fail,
                "tls_sni_win_rate_pct": (tls_wr * 10.0).round() / 10.0,
                "avg_synack_win_bytes": (avg_win * 10.0).round() / 10.0,
                "narrow_win_le_12_pct": (narrow_pct * 10.0).round() / 10.0,
                "avg_retransmits": (avg_retx * 100.0).round() / 100.0,
                "zero_retx_ok_pct": (zero_retx_pct * 10.0).round() / 10.0,
                "avg_rtt_ms": avg_rtt,
                "ech_events": acc.ech_cnt,
                "by_os": os_map
            })
        })
        .collect();

    profiles_out.sort_by(|a, b| {
        let ao = a["ok"].as_u64().unwrap_or(0);
        let bo = b["ok"].as_u64().unwrap_or(0);
        bo.cmp(&ao)
    });

    let scope_label = resolved
        .as_ref()
        .map(ResolvedTarget::display_label)
        .unwrap_or_else(|| "All Traffic".to_string());

    let mut md = String::with_capacity(2048);
    let _ = writeln!(
        md,
        "### 24-Profile Physics & Reliability Comparison: {scope_label} (`{hours}h`{}, `{}` active profiles)",
        os_filter
            .as_deref()
            .map(|o| format!(", OS `{o}`"))
            .unwrap_or_default(),
        profiles_out.len()
    );
    for p in &profiles_out {
        let hyb_tag = if p["is_hybrid"].as_bool().unwrap_or(false) {
            " [4-PHASE HYBRID]"
        } else {
            ""
        };
        let _ = writeln!(
            md,
            "- **`{}`**{hyb_tag}: `{} ok / {} tls_fail / {} pre_sni` (TLS WR **`{:.1}%`**) · avg `SYN+ACK win={:.1} B` (`<=12B: {:.0}%`) · `retx={:.2}` (`0-retx={:.0}%`) · RTT `{} ms` · OS `{}`",
            p["profile"].as_str().unwrap_or(""),
            p["ok"],
            p["tls_sni_fail"],
            p["pre_sni_fail"],
            p["tls_sni_win_rate_pct"].as_f64().unwrap_or(0.0),
            p["avg_synack_win_bytes"].as_f64().unwrap_or(0.0),
            p["narrow_win_le_12_pct"].as_f64().unwrap_or(0.0),
            p["avg_retransmits"].as_f64().unwrap_or(0.0),
            p["zero_retx_ok_pct"].as_f64().unwrap_or(0.0),
            p["avg_rtt_ms"],
            p["by_os"]
        );
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "scope": scope_label,
            "hours": hours,
            "os_filter": os_filter,
            "profiles": profiles_out
        }),
    })
}
