use std::collections::HashMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::forensics::{
    ResolvedTarget, decode_veto_mask, extract_kernel_decisions, resolve_target_spec,
    tool_compare_profiles, tool_root_cause_diagnosis, tool_timeline_anomalies,
};
use crate::upstream::{BriefingCheckpoint, ReadOnlyUpstream, now_unix_ms};

pub struct ToolExecutionOutput {
    pub markdown: String,
    pub structured: Value,
}

fn is_cloud_or_scanner_org(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "microsoft",
        "amazon",
        "google",
        "digitalocean",
        "hetzner",
        "ovh",
        "linode",
        "akamai",
        "choopa",
        "vultr",
        "contabo",
        "leaseweb",
        "m247",
        "latitude.sh",
        "censys",
        "shodan",
        "shadowserver",
        "modat",
        "ip volume",
        "carinet",
        "freakhosting",
        "mevspace",
        "alsycon",
    ];
    KEYWORDS.iter().any(|kw| low.contains(kw))
}

/// Distinguishes zero-handshake external cloud/scanner probes from real subscriber carrier traffic.
pub fn is_pure_external_scanner_row(row: &Value) -> bool {
    let ok = row.get("ok").and_then(Value::as_u64).unwrap_or(0);
    if ok > 0 {
        return false;
    }
    let scanners = row.get("scanners").and_then(Value::as_u64).unwrap_or(0);
    let country = row.get("country").and_then(Value::as_str).unwrap_or("");
    let label = row.get("label").and_then(Value::as_str).unwrap_or("");
    scanners > 0 || is_cloud_or_scanner_org(label) || (!country.is_empty() && country != "RU")
}

pub fn list_tool_definitions() -> Value {
    let ro_annotations = |title: &str| {
        json!({
            "title": title,
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    };

    json!([
        {
            "name": "frontier_status_briefing",
            "title": "Frontier Executive Server Briefing",
            "description": "One-call read-only executive health & traffic briefing for Frontier: daemon uptime, SOCK_RAW health, separated Subscriber Carrier Win-Rate vs External Scanner noise, 32-profile (12 base + 4 anchors + 16 generative 4-phase hybrids) leaderboard, online Int8 NeuralEngine version & HHI dispersion, non-transparent HMM+Viterbi carrier regimes, and deltas since the previous check.",
            "annotations": ro_annotations("Frontier Executive Server Briefing"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_minutes": {
                        "type": "integer",
                        "description": "ClickHouse lookback window in minutes (default: 60, range: 5..10080).",
                        "minimum": 5,
                        "maximum": 10080,
                        "default": 60
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_carrier_sla",
            "title": "Per-Carrier ASN SLA & Viterbi Regime Matrix",
            "description": "Returns per-carrier ASN Win-Rate, RTT, average retransmissions, best profile/hybrid, active subnet count, and decoded HMM+Viterbi middlebox regime with change-point counts.",
            "annotations": ro_annotations("Per-Carrier ASN SLA & Viterbi Regime Matrix"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "description": "Lookback window in hours (default: 6, range: 1..720).",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 6
                    },
                    "country": {
                        "type": "string",
                        "description": "Optional 2-letter ISO country filter (e.g. 'RU')."
                    },
                    "include_scanners": {
                        "type": "boolean",
                        "description": "Include 0-OK external cloud/scanner ASNs (default: false).",
                        "default": false
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum ASN rows to return (default: 25, range: 1..100).",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 25
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_investigate_target",
            "title": "Deep Forensic Target Investigation (Carrier Brand / ASN / CIDR / IP / SNI)",
            "description": "Performs a read-only forensic drill-down on a carrier name ('Т2', 'Tele2', 'Ростелеком', 'Rostelecom', 'МТС'), ASN ('AS12389' or 'AS12389,AS42610'), subnet/IP ('203.0.113.0/24' or '203.0.113.5'), or SNI domain ('example.com'): combines live kernel subnet state, matching Playbook rules, decoded causal reflex transitions (dec + local_veto_mask), ClickHouse strategy matrix, subnet breakdown, TTL delta clusters, freeze buckets, and anomaly passports.",
            "annotations": ro_annotations("Deep Forensic Target Investigation"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Carrier name ('Т2', 'Ростелеком', 'МТС'), ASN ('AS12389' or 'AS12389,AS42610'), IPv4/IPv6 address or CIDR ('198.51.100.0/24'), or TLS SNI domain ('example.com')."
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Lookback window in hours (default: 24, range: 1..720).",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24
                    },
                    "only_failures": {
                        "type": "boolean",
                        "description": "Request anomaly/failure passports in sample_events instead of recent OK handshakes (default: true).",
                        "default": true
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum raw event passports to include (default: 20, range: 1..100).",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 20
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_ml_and_playbook",
            "title": "Int8 NeuralEngine & StrategyPlaybook Diff Audit",
            "description": "Audits the online Int8 Residual NeuralEngine (model version, ETC mimicry score, monoculture HHI %, per-profile traffic shares across all 32 profiles) and compares live kernel StrategyPlaybook Top-5 ensemble rules against ClickHouse recommendations.",
            "annotations": ro_annotations("Int8 NeuralEngine & StrategyPlaybook Diff Audit"),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_perimeter_shield",
            "title": "Kernel Perimeter Firewall & H1-H24 Anomaly Audit",
            "description": "Inspects active nftables prerouting_raw bans (@ban_ips/@ban_cidrs), kernel ban/SYN drop counters, 2FA CGNAT-immune gateways, H1-H24 detector counters, and top external scanner ASNs.",
            "annotations": ro_annotations("Kernel Perimeter Firewall & H1-H24 Anomaly Audit"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "description": "ClickHouse lookback window in hours for external scanner ASNs (default: 6, range: 1..720).",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 6
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum ban entries and scanner ASNs to list (default: 20, range: 1..100).",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 20
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_packet_xray",
            "title": "Byte-Level Handshake Packet X-Ray Inspector",
            "description": "Reads wire-level TCP/TLS and UDP/QUIC handshake anatomy from Frontier's 32-slot zero-alloc Packet X-Ray recorder (SYN+ACK window, Stage-2 split byte, ServerHello sub-MSS slices, TTL/PAWS decoys, and spoofed RST TTL).",
            "annotations": ro_annotations("Byte-Level Handshake Packet X-Ray Inspector"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "only_anomalies": {
                        "type": "boolean",
                        "description": "Filter only cloaked probers or traces with spoofed RST observations (default: false).",
                        "default": false
                    },
                    "target_filter": {
                        "type": "string",
                        "description": "Optional case-insensitive substring filter matching IP, subnet, SNI, OS, or profile name."
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum X-Ray traces to return (default: 10, range: 1..32).",
                        "minimum": 1,
                        "maximum": 32,
                        "default": 10
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_root_cause_diagnosis",
            "title": "Automated Carrier / Subnet Incident Root-Cause Diagnosis",
            "description": "Performs deep root-cause forensics for a carrier brand ('Т2', 'Tele2', 'Ростелеком', 'Rostelecom', 'МТС', 'Билайн'), ASN(s), CIDR/IP, or SNI: separates Pre-SNI radio/3WHS packet losses from Target-SNI TLS shaping failures, isolates BGP supernet vs /24 vs single-IP blast radius, clusters chronological failure episodes with RTT spikes & ΔTTL middlebox signatures, decodes kernel local_veto_mask cascades, and outputs ranked diagnostic findings.",
            "annotations": ro_annotations("Automated Carrier Incident Root-Cause Diagnosis"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Carrier brand/org ('Т2', 'Tele2', 'Ростелеком', 'Rostelecom', 'МТС'), ASN ('AS12958' or 'AS12389,AS42610'), CIDR/IP, or TLS SNI."
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Lookback window in hours (default: 24, range: 1..720).",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24
                    },
                    "episode_gap_secs": {
                        "type": "integer",
                        "description": "Maximum gap in seconds between events inside a single incident episode (default: 60, range: 10..1800).",
                        "minimum": 10,
                        "maximum": 1800,
                        "default": 60
                    },
                    "max_events": {
                        "type": "integer",
                        "description": "Maximum raw forensic rows to stream from ClickHouse (default: 2500, range: 100..5000).",
                        "minimum": 100,
                        "maximum": 5000,
                        "default": 2500
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_timeline_anomalies",
            "title": "Bucketed Degradation & RTT Spike Timeline",
            "description": "Builds a chronological bucketed timeline (15..360 minute intervals) globally or for a specific carrier/ASN/subnet/SNI, contrasting Pre-SNI losses vs Target-SNI TLS Win-Rate, median/p95 SYN RTT, winning vs failing profiles, and automatic [DEGRADATION SPIKE] flags.",
            "annotations": ro_annotations("Bucketed Degradation & RTT Spike Timeline"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Optional carrier name ('Т2', 'Ростелеком'), ASN, CIDR/IP, or SNI (omit for all traffic)."
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Lookback window in hours (default: 24, range: 1..168).",
                        "minimum": 1,
                        "maximum": 168,
                        "default": 24
                    },
                    "bucket_minutes": {
                        "type": "integer",
                        "description": "Bucket width in minutes (default: 60, range: 5..360).",
                        "minimum": 5,
                        "maximum": 360,
                        "default": 60
                    },
                    "max_events": {
                        "type": "integer",
                        "description": "Maximum raw forensic rows to analyze (default: 3500, range: 100..5000).",
                        "minimum": 100,
                        "maximum": 5000,
                        "default": 3500
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "frontier_compare_profiles",
            "title": "32-Profile Physics, SYN+ACK Window, Retransmit & OS Comparison",
            "description": "Cross-tabulates all active profiles (S1-S12 + 4 anchors + 16 generative 4-phase hybrids) globally or for a specific carrier/ASN/subnet/SNI against client OS/TSopt compatibility (Windows no-TSopt vs iOS/Android), average SYN+ACK window bytes, narrow-window share, TCP retransmission rate, RTT, and TLS ECH flags.",
            "annotations": ro_annotations("32-Profile Physics & OS Comparison"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Optional carrier name ('Т2', 'Ростелеком'), ASN, CIDR/IP, or SNI (omit for all traffic)."
                    },
                    "hours": {
                        "type": "integer",
                        "description": "Lookback window in hours (default: 24, range: 1..720).",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24
                    },
                    "os_filter": {
                        "type": "string",
                        "description": "Optional case-insensitive OS filter (e.g. 'Windows', 'iOS', 'Android')."
                    },
                    "max_events": {
                        "type": "integer",
                        "description": "Maximum raw forensic rows to analyze (default: 3500, range: 100..5000).",
                        "minimum": 100,
                        "maximum": 5000,
                        "default": 3500
                    }
                },
                "additionalProperties": false
            }
        }
    ])
}

pub fn list_prompts() -> Value {
    json!([
        {
            "name": "server-health",
            "title": "Executive Server Health & Carrier Report",
            "description": "Concise operational briefing separating subscriber Win-Rate from external scanner noise, hybrid/ML trends, and anomalies.",
            "arguments": [
                {
                    "name": "window_minutes",
                    "description": "Lookback window in minutes (default: 60).",
                    "required": false
                }
            ]
        },
        {
            "name": "investigate-carrier",
            "title": "Root-Cause Analysis for Carrier ASN or Subnet",
            "description": "Deep forensic diagnosis for a specific ASN, /24 subnet, IP, or SNI.",
            "arguments": [
                {
                    "name": "target",
                    "description": "Target ASN (e.g. AS12389), CIDR/IP, or SNI.",
                    "required": true
                },
                {
                    "name": "hours",
                    "description": "Lookback window in hours (default: 24).",
                    "required": false
                }
            ]
        },
        {
            "name": "perimeter-security-digest",
            "title": "Perimeter Firewall & Scanner Digest",
            "description": "Audit active kernel bans, reflected RST/FIN injections, and external scanner ASNs.",
            "arguments": [
                {
                    "name": "hours",
                    "description": "Lookback window in hours (default: 6).",
                    "required": false
                }
            ]
        },
        {
            "name": "diagnose-carrier-incident",
            "title": "Deep Multi-Tool Incident Diagnosis for Carrier (e.g. T2 / Rostelecom / MTS)",
            "description": "Runs automated root-cause diagnosis, bucketed degradation timeline, and 32-profile physics comparison for a carrier brand or ASN.",
            "arguments": [
                {
                    "name": "carrier",
                    "description": "Carrier brand or ASN (e.g. 'Т2', 'Ростелеком', 'МТС', 'AS12389').",
                    "required": true
                },
                {
                    "name": "hours",
                    "description": "Lookback window in hours (default: 24).",
                    "required": false
                }
            ]
        }
    ])
}

pub fn get_prompt(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "server-health" => {
            let mins = args
                .get("window_minutes")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(60);
            Ok(json!({
                "description": "Executive Frontier server & carrier health briefing",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Call `frontier_status_briefing` with `window_minutes={mins}` and provide a concise operational summary in Russian: daemon health, SOCK_RAW reliability, true subscriber Win-Rate by carrier ASN (excluding external cloud scanners), leading base & 4-phase hybrid profiles, online Int8 NeuralEngine version & HHI dispersion, any non-transparent Viterbi regimes, and changes since the previous check."
                            )
                        }
                    }
                ]
            }))
        }
        "investigate-carrier" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required prompt argument `target`".to_string())?;
            let hours = args
                .get("hours")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(24);
            Ok(json!({
                "description": format!("Forensic root-cause diagnosis for {target}"),
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Call `frontier_investigate_target` with `target=\"{target}\"` and `hours={hours}`. Diagnose the transport behavior, active Playbook/ensemble rule, TTL delta clusters (e.g. Gi-LAN SYN-Proxy vs spoofed RST), freeze thresholds, and whether current routing is optimal."
                            )
                        }
                    }
                ]
            }))
        }
        "perimeter-security-digest" => {
            let hours = args
                .get("hours")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(6);
            Ok(json!({
                "description": "Perimeter shield & anomaly digest",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Call `frontier_perimeter_shield` with `hours={hours}` and summarize kernel prerouting_raw drops, active bans, 2FA CGNAT-protected gateways, H1-H24 anomaly triggers, and top external scanning networks."
                            )
                        }
                    }
                ]
            }))
        }
        "diagnose-carrier-incident" => {
            let carrier = args
                .get("carrier")
                .or_else(|| args.get("target"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required prompt argument `carrier`".to_string())?;
            let hours = args
                .get("hours")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(24);
            Ok(json!({
                "description": format!("Full root-cause incident postmortem for {carrier}"),
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": format!(
                                "Run `frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, and `frontier_compare_profiles` for `target=\"{carrier}\"` and `hours={hours}`. Provide an executive engineering postmortem in Russian covering: 1) true Target-SNI TLS Win-Rate vs Pre-SNI last-mile/radio losses, 2) blast radius (single IP vs /24 vs regional BGP supernet), 3) exact chronological failure episodes & RTT/ΔTTL signatures, 4) kernel reflex `dec_seq` transitions & decoded `local_veto_mask` cascades, and 5) best vs worst profiles by SYN+ACK window, retransmits, and OS/TSopt."
                            )
                        }
                    }
                ]
            }))
        }
        other => Err(format!("unknown prompt `{other}`")),
    }
}

pub fn list_resources() -> Value {
    json!([
        {
            "uri": "frontier://status/live",
            "name": "Frontier Live Kernel & 24-Profile Snapshot",
            "description": "Real-time read-only JSON snapshot from frontier (:9104) combining /healthz, /api/v1/stats, and /api/v1/heuristics.",
            "mimeType": "application/json"
        },
        {
            "uri": "frontier://ml/status",
            "name": "Frontier Int8 NeuralEngine & Analytics Health",
            "description": "Read-only JSON snapshot of online Int8 Residual NeuralEngine weights metadata, ETC mimicry, HHI dispersion, and ClickHouse HWM state.",
            "mimeType": "application/json"
        },
        {
            "uri": "frontier://playbook/live",
            "name": "Frontier Active StrategyPlaybook & Decoded Reflex Journal",
            "description": "Read-only JSON snapshot of active 3-Level StrategyPlaybook ensembles and recent kernel reflex causal transitions with decoded local_veto_mask strategy lists.",
            "mimeType": "application/json"
        }
    ])
}

pub fn read_resource(upstream: &ReadOnlyUpstream, uri: &str) -> Result<Value, String> {
    match uri {
        "frontier://status/live" => {
            let health = upstream.frontier_get("/healthz")?;
            let stats = upstream.frontier_get("/api/v1/stats")?;
            let heur = upstream.frontier_get("/api/v1/heuristics")?;
            let payload = json!({
                "health": health,
                "stats": stats,
                "heuristics": heur
            });
            Ok(json!({
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }
                ]
            }))
        }
        "frontier://ml/status" => {
            let kernel_model = upstream.frontier_get("/api/v1/neural-model")?;
            let an_health = upstream.analytics_get("/healthz").ok();
            let ml_status = upstream.analytics_get("/api/v1/ml/status").ok();
            let payload = json!({
                "kernel_neural_model_version": kernel_model.get("version"),
                "kernel_trained_samples": kernel_model.get("trained_samples"),
                "kernel_etc_mimicry_score_pct": kernel_model.get("etc_mimicry_score_pct"),
                "kernel_source": kernel_model.get("source"),
                "analytics_health": an_health,
                "analytics_ml_status": ml_status
            });
            Ok(json!({
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }
                ]
            }))
        }
        "frontier://playbook/live" => {
            let pb = upstream.frontier_get("/api/v1/playbook")?;
            let decs_raw = upstream.frontier_get("/api/v1/decisions")?;
            let decoded_decs: Vec<Value> = extract_kernel_decisions(&decs_raw)
                .iter()
                .take(50)
                .map(|d| {
                    let mask = d
                        .get("local_veto_mask")
                        .or_else(|| d.get("veto_mask"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    json!({
                        "decision": d,
                        "vetoed_strategies": decode_veto_mask(mask)
                    })
                })
                .collect();
            let payload = json!({
                "playbook": pb,
                "recent_decisions_decoded": decoded_decs
            });
            Ok(json!({
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                    }
                ]
            }))
        }
        other => Err(format!("unknown resource URI `{other}`")),
    }
}

pub fn execute_tool(
    upstream: &ReadOnlyUpstream,
    name: &str,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    match name {
        "frontier_status_briefing" => tool_status_briefing(upstream, args),
        "frontier_carrier_sla" => tool_carrier_sla(upstream, args),
        "frontier_investigate_target" => tool_investigate_target(upstream, args),
        "frontier_ml_and_playbook" => tool_ml_and_playbook(upstream),
        "frontier_perimeter_shield" => tool_perimeter_shield(upstream, args),
        "frontier_packet_xray" => tool_packet_xray(upstream, args),
        "frontier_root_cause_diagnosis" => tool_root_cause_diagnosis(upstream, args),
        "frontier_timeline_anomalies" => tool_timeline_anomalies(upstream, args),
        "frontier_compare_profiles" => tool_compare_profiles(upstream, args),
        other => Err(format!("unknown read-only tool `{other}`")),
    }
}

fn tool_status_briefing(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    let window_minutes = args
        .get("window_minutes")
        .and_then(Value::as_u64)
        .unwrap_or(60)
        .clamp(5, 10_080);

    let health = upstream.frontier_get("/healthz")?;
    let stats = upstream.frontier_get("/api/v1/stats")?;
    let heur = upstream.frontier_get("/api/v1/heuristics")?;

    let uptime_secs = stats
        .get("uptime_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let threat_level = stats
        .get("threat_level")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_flows = stats
        .get("active_flows")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rst_guards = stats
        .get("rst_guards_active")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_bans = stats
        .get("active_bans")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ban_drops_kernel = stats
        .get("ban_drops_kernel")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tracked_subnets = stats
        .get("tracked_subnets")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let nft_ok = health
        .get("nft_table_present")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let raw_ok = stats
        .pointer("/raw_injections/ok")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let raw_err = stats
        .pointer("/raw_injections/err")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let paced_slices = stats
        .pointer("/sni_routing/micro_paced_slices")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let shaped_bytes = stats
        .pointer("/sni_routing/outbound_burst_shaped_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let spoofed_rst = stats
        .pointer("/anomalies/spoofed_rst_dropped")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    // Aggregate 32 profiles (12 base + 4 anchors + 16 generative 4-phase hybrids)
    let mut active_profiles = Vec::new();
    let mut total_selected = 0u64;
    let mut total_completed = 0u64;
    let mut hybrid_completed = 0u64;
    if let Some(arr) = stats.get("strategies").and_then(Value::as_array) {
        for p in arr {
            let s_name = p.get("strategy").and_then(Value::as_str).unwrap_or("");
            let sel = p.get("selected").and_then(Value::as_u64).unwrap_or(0);
            let cmp = p.get("completed").and_then(Value::as_u64).unwrap_or(0);
            total_selected += sel;
            total_completed += cmp;
            let is_hyb = crate::forensics::is_hybrid_profile(s_name);
            if is_hyb {
                hybrid_completed += cmp;
            }
            if sel > 0 {
                let wr = (cmp as f64 / sel as f64) * 100.0;
                active_profiles.push(json!({
                    "profile": s_name,
                    "is_hybrid": is_hyb,
                    "hybrid_formula": crate::forensics::decode_hybrid_formula(s_name),
                    "selected": sel,
                    "completed": cmp,
                    "win_rate_pct": (wr * 100.0).round() / 100.0
                }));
            }
        }
    }
    active_profiles.sort_by_key(|b| {
        std::cmp::Reverse(b.get("completed").and_then(Value::as_u64).unwrap_or(0))
    });

    let non_zero_anomalies: Value = stats
        .get("anomalies")
        .and_then(Value::as_object)
        .map(|m| {
            let filtered: serde_json::Map<String, Value> = m
                .iter()
                .filter(|(_, v)| v.as_u64().unwrap_or(0) > 0)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Value::Object(filtered)
        })
        .unwrap_or_else(|| json!({}));

    let top_subnets: Vec<Value> = heur
        .get("top_subnets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(8)
                .map(|s| {
                    json!({
                        "subnet": s.get("subnet"),
                        "preferred_strategy": s.get("preferred_strategy"),
                        "active_hybrid": s.get("active_hybrid"),
                        "successes": s.get("successes")
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    // Optional ClickHouse & online ML enrichment
    let now_ms = now_unix_ms();
    let from_ms = now_ms.saturating_sub(window_minutes * 60_000);
    let mut analytics_state = "unconfigured";
    let mut ml_version: Option<u64> = None;
    let mut hhi_pct: Option<u64> = None;
    let mut mimicry_pct: Option<u64> = None;
    let mut lag_bytes: u64 = 0;
    let mut subscriber_ok = 0u64;
    let mut subscriber_fail = 0u64;
    let mut external_probe_fails = 0u64;
    let mut scanner_events = 0u64;
    let mut subscriber_carriers = Vec::new();
    let mut active_viterbi_alerts = Vec::new();

    if upstream.analytics_configured() {
        match upstream.analytics_get("/healthz") {
            Ok(ah) => {
                let ch_ok = ah
                    .get("clickhouse_connected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                analytics_state = if ch_ok {
                    "healthy"
                } else {
                    "clickhouse_degraded"
                };
                lag_bytes = ah.get("lag_bytes").and_then(Value::as_u64).unwrap_or(0);
            }
            Err(_) => {
                analytics_state = "unreachable";
            }
        }
        if let Ok(ml) = upstream.analytics_get("/api/v1/ml/status") {
            ml_version = ml.get("model_version").and_then(Value::as_u64);
            hhi_pct = ml.get("monoculture_hhi_pct").and_then(Value::as_u64);
            mimicry_pct = ml.get("etc_mimicry_score_pct").and_then(Value::as_u64);
        }
        if let Ok(q) = upstream.analytics_query(&json!({
            "from_ms": from_ms,
            "to_ms": now_ms,
            "group_by": "asn",
            "limit": 40
        })) {
            scanner_events = q
                .pointer("/summary/scanner_events")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if let Some(rows) = q.get("grouped_rows").and_then(Value::as_array) {
                for r in rows {
                    let ok = r.get("ok").and_then(Value::as_u64).unwrap_or(0);
                    let fail = r.get("fail").and_then(Value::as_u64).unwrap_or(0);
                    if is_pure_external_scanner_row(r) {
                        external_probe_fails += fail;
                    } else {
                        subscriber_ok += ok;
                        subscriber_fail += fail;
                        subscriber_carriers.push(json!({
                            "label": r.get("label"),
                            "country": r.get("country"),
                            "ok": ok,
                            "fail": fail,
                            "win_rate_pct": r.get("win_rate_pct"),
                            "best_strategy": r.get("best_strategy")
                        }));
                    }
                }
            }
            subscriber_carriers.sort_by_key(|b| {
                std::cmp::Reverse(b.get("ok").and_then(Value::as_u64).unwrap_or(0))
            });

            if let Some(vlist) = q
                .get("carrier_regimes")
                .or_else(|| q.get("viterbi_regimes"))
                .and_then(Value::as_array)
            {
                for v in vlist {
                    let reg = v
                        .get("current_regime")
                        .and_then(Value::as_str)
                        .unwrap_or("transparent");
                    let trans = v
                        .get("transitions_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if reg != "transparent" || trans > 0 {
                        active_viterbi_alerts.push(v.clone());
                    }
                }
            }
        }
    }

    let sub_tot = subscriber_ok + subscriber_fail;
    let subscriber_wr = if sub_tot > 0 {
        ((subscriber_ok as f64 / sub_tot as f64) * 10_000.0).round() / 100.0
    } else if total_selected > 0 {
        ((total_completed as f64 / total_selected as f64) * 10_000.0).round() / 100.0
    } else {
        100.0
    };
    let kernel_wr = if total_selected > 0 {
        ((total_completed as f64 / total_selected as f64) * 10_000.0).round() / 100.0
    } else {
        100.0
    };

    let prev = upstream.swap_briefing_checkpoint(BriefingCheckpoint {
        ts_ms: now_ms,
        uptime_secs,
        completed_handshakes: total_completed,
        subscriber_ok,
        subscriber_fail,
        raw_inject_ok: raw_ok,
        ban_drops_kernel,
        spoofed_rst_dropped: spoofed_rst,
        ml_version,
        hhi_pct,
    });

    let delta_val = prev.as_ref().map(|p| {
        let elapsed_secs = now_ms.saturating_sub(p.ts_ms) / 1000;
        let restarted = uptime_secs < p.uptime_secs;
        json!({
            "elapsed_secs": elapsed_secs,
            "daemon_restarted": restarted,
            "delta_completed_handshakes": if restarted { total_completed as i64 } else { total_completed as i64 - p.completed_handshakes as i64 },
            "delta_raw_inject_ok": if restarted { raw_ok as i64 } else { raw_ok as i64 - p.raw_inject_ok as i64 },
            "delta_ban_drops_kernel": if restarted { ban_drops_kernel as i64 } else { ban_drops_kernel as i64 - p.ban_drops_kernel as i64 },
            "delta_spoofed_rst_dropped": if restarted { spoofed_rst as i64 } else { spoofed_rst as i64 - p.spoofed_rst_dropped as i64 },
            "prev_ml_version": p.ml_version,
            "current_ml_version": ml_version,
            "prev_hhi_pct": p.hhi_pct,
            "current_hhi_pct": hhi_pct
        })
    });

    // Build concise Markdown executive summary
    let mut md = String::with_capacity(2048);
    let _ = writeln!(
        md,
        "### Frontier Executive Status (`v{}` · uptime `{:.2}h` / `{uptime_secs}s`)",
        health
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("1.4.0"),
        uptime_secs as f64 / 3600.0
    );
    let _ = writeln!(
        md,
        "- **Data-Plane:** `nft_table_present={nft_ok}`, `threat_level={threat_level}`, `SOCK_RAW={raw_ok} ok / {raw_err} err` (`{paced_slices}` paced slices, `{:.2} MiB` shaped)",
        shaped_bytes as f64 / (1024.0 * 1024.0)
    );
    let reported_profile_cnt = stats
        .get("strategies")
        .and_then(Value::as_array)
        .map(Vec::len)
        .filter(|&n| n > 0)
        .unwrap_or(32);
    let _ = writeln!(
        md,
        "- **Kernel Completion (`{reported_profile_cnt}` profiles):** `{total_completed} / {total_selected}` (**`{kernel_wr:.2}%`**), hybrids share: `{hybrid_completed}` completed (`active_flows={active_flows}`, `rst_guards={rst_guards}`, `tracked_subnets={tracked_subnets}`)"
    );
    if analytics_state == "healthy" {
        let _ = writeln!(
            md,
            "- **Subscriber Win-Rate (last `{window_minutes}m`, excluding scanners):** **`{subscriber_ok} ok / {subscriber_fail} fail` (`{subscriber_wr:.2}%`)** across `{}` subscriber ASNs (`external_probe_blackholes={external_probe_fails}`, `scanner_events={scanner_events}`)",
            subscriber_carriers.len()
        );
    } else {
        let _ = writeln!(
            md,
            "- **Analytics (`frontier-analytics`):** `{analytics_state}`"
        );
    }
    if let Some(ver) = ml_version {
        let _ = writeln!(
            md,
            "- **Online `Int8 NeuralEngine`:** `v{ver}` (`ETC mimicry={}%`, `HHI={}%`, `ClickHouse lag={} B`)",
            mimicry_pct.unwrap_or(0),
            hhi_pct.unwrap_or(0),
            lag_bytes
        );
    }
    let _ = writeln!(
        md,
        "- **Perimeter Shield:** `{active_bans}` active bans, `{ban_drops_kernel}` packets dropped in `prerouting_raw`, `{spoofed_rst}` spoofed `TCP RST` blocked by `RstGuard`"
    );

    if let Some(ref d) = delta_val {
        let _ = writeln!(
            md,
            "- **Delta Since Last Check (`+{}s`):** `+{}` handshakes, `+{}` `SOCK_RAW` packets, `+{}` kernel ban drops (ML `{:?} -> {:?}`, HHI `{:?}% -> {:?}%`)",
            d["elapsed_secs"],
            d["delta_completed_handshakes"],
            d["delta_raw_inject_ok"],
            d["delta_ban_drops_kernel"],
            d["prev_ml_version"].as_u64(),
            d["current_ml_version"].as_u64(),
            d["prev_hhi_pct"].as_u64(),
            d["current_hhi_pct"].as_u64()
        );
    }

    if !active_profiles.is_empty() {
        let _ = writeln!(md, "\n#### Top Active Profiles");
        for p in active_profiles.iter().take(8) {
            let tag = if p["is_hybrid"].as_bool().unwrap_or(false) {
                " [4-PHASE HYBRID]"
            } else {
                ""
            };
            let _ = writeln!(
                md,
                "- `{}`{tag}: `{}/{}` (`{:.1}%`)",
                p["profile"].as_str().unwrap_or(""),
                p["completed"],
                p["selected"],
                p["win_rate_pct"].as_f64().unwrap_or(0.0)
            );
        }
    }

    if !subscriber_carriers.is_empty() {
        let _ = writeln!(md, "\n#### Top Subscriber Carriers (`{window_minutes}m`)");
        for c in subscriber_carriers.iter().take(10) {
            let _ = writeln!(
                md,
                "- **{}** (`{}`): `{} ok / {} fail` (**`{:.1}%`**) · best `{}`",
                c["label"].as_str().unwrap_or("—"),
                c["country"].as_str().unwrap_or("—"),
                c["ok"],
                c["fail"],
                c["win_rate_pct"].as_f64().unwrap_or(100.0),
                c["best_strategy"].as_str().unwrap_or("—")
            );
        }
    }

    if !active_viterbi_alerts.is_empty() {
        let _ = writeln!(md, "\n#### Non-Transparent `HMM + Viterbi` Regimes");
        for v in &active_viterbi_alerts {
            let _ = writeln!(
                md,
                "- `AS{}` ({}): regime **`{}`** (`{}%` confidence, `change_points={}`)",
                v["asn"],
                v["as_org"].as_str().unwrap_or(""),
                v["current_regime"].as_str().unwrap_or(""),
                v["confidence_pct"],
                v["transitions_count"]
            );
        }
    }

    let structured = json!({
        "window_minutes": window_minutes,
        "analytics_state": analytics_state,
        "daemon": {
            "version": health.get("version"),
            "uptime_secs": uptime_secs,
            "nft_table_present": nft_ok,
            "threat_level": threat_level,
            "active_flows": active_flows,
            "rst_guards_active": rst_guards,
            "tracked_subnets": tracked_subnets,
            "active_bans": active_bans,
            "ban_drops_kernel": ban_drops_kernel,
            "raw_inject_ok": raw_ok,
            "raw_inject_err": raw_err,
            "micro_paced_slices": paced_slices,
            "outbound_burst_shaped_bytes": shaped_bytes
        },
        "win_rate": {
            "kernel_selected": total_selected,
            "kernel_completed": total_completed,
            "kernel_win_rate_pct": kernel_wr,
            "hybrid_completed": hybrid_completed,
            "subscriber_ok": subscriber_ok,
            "subscriber_fail": subscriber_fail,
            "subscriber_win_rate_pct": subscriber_wr,
            "external_probe_fails_excluded": external_probe_fails,
            "scanner_events_blocked": scanner_events
        },
        "ml": {
            "model_version": ml_version,
            "etc_mimicry_score_pct": mimicry_pct,
            "monoculture_hhi_pct": hhi_pct,
            "clickhouse_lag_bytes": lag_bytes
        },
        "delta_since_last_check": delta_val,
        "active_profiles": active_profiles,
        "top_subnets": top_subnets,
        "subscriber_carriers": subscriber_carriers,
        "non_transparent_viterbi_regimes": active_viterbi_alerts,
        "non_zero_anomalies": non_zero_anomalies
    });

    Ok(ToolExecutionOutput {
        markdown: md,
        structured,
    })
}

fn tool_carrier_sla(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    if !upstream.analytics_configured() {
        return Err(
            "frontier-analytics is not configured on frontier-mcp (`FRONTIER_ANALYTICS_URL`)"
                .into(),
        );
    }
    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(6)
        .clamp(1, 720);
    let country = args
        .get("country")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let include_scanners = args
        .get("include_scanners")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(25)
        .clamp(1, 100) as usize;

    let now_ms = now_unix_ms();
    let from_ms = now_ms.saturating_sub(hours * 3_600_000);
    let mut q_body = json!({
        "from_ms": from_ms,
        "to_ms": now_ms,
        "group_by": "asn",
        "exclude_scanners": !include_scanners,
        "limit": 100
    });
    if let Some(ref cc) = country {
        q_body["country"] = Value::String(cc.clone());
    }

    let q = upstream.analytics_query(&q_body)?;
    let viterbi_regime_severity = |reg: &str| -> u8 {
        match reg {
            "active_injector" => 5,
            "post_hs_etc_shaper" => 4,
            "split_tcp_pep" => 3,
            "short_ix_no_decoy" => 2,
            "tls_record_parser" => 1,
            _ => 0,
        }
    };
    let mut vit_by_asn: HashMap<u64, Value> = HashMap::new();
    let mut degraded_bgp_by_asn: HashMap<u64, Vec<Value>> = HashMap::new();
    if let Some(vlist) = q
        .get("carrier_regimes")
        .or_else(|| q.get("viterbi_regimes"))
        .and_then(Value::as_array)
    {
        for v in vlist {
            if let Some(asn) = v.get("asn").and_then(Value::as_u64) {
                let reg = v
                    .get("current_regime")
                    .and_then(Value::as_str)
                    .unwrap_or("transparent");
                let sev = viterbi_regime_severity(reg);
                let samples = v.get("sample_count").and_then(Value::as_u64).unwrap_or(0);
                let conf = v.get("confidence_pct").and_then(Value::as_u64).unwrap_or(0);
                if sev > 0 {
                    degraded_bgp_by_asn.entry(asn).or_default().push(json!({
                        "bgp_prefix": v.get("bgp_prefix").and_then(Value::as_str).unwrap_or(""),
                        "regime": reg,
                        "confidence_pct": conf,
                        "samples": samples
                    }));
                }
                let replace = match vit_by_asn.get(&asn) {
                    None => true,
                    Some(prev) => {
                        let prev_reg = prev
                            .get("current_regime")
                            .and_then(Value::as_str)
                            .unwrap_or("transparent");
                        let prev_key = (
                            viterbi_regime_severity(prev_reg),
                            prev.get("sample_count")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            prev.get("confidence_pct")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                        );
                        (sev, samples, conf) > prev_key
                    }
                };
                if replace {
                    vit_by_asn.insert(asn, v.clone());
                }
            }
        }
    }

    let mut carriers = Vec::new();
    if let Some(rows) = q.get("grouped_rows").and_then(Value::as_array) {
        for r in rows {
            if !include_scanners && is_pure_external_scanner_row(r) {
                continue;
            }
            let asn = r.get("asn").and_then(Value::as_u64).unwrap_or(0);
            let vit = vit_by_asn.get(&asn);
            let deg_bgp = degraded_bgp_by_asn.get(&asn).cloned().unwrap_or_default();
            let wr = r.get("win_rate_pct").and_then(Value::as_f64).unwrap_or(0.0);
            let tls_wr = r
                .get("tls_sni_win_rate_pct")
                .and_then(Value::as_f64)
                .filter(|&v| v > 0.0 || r.get("ok").and_then(Value::as_u64).unwrap_or(0) == 0)
                .unwrap_or(wr);
            carriers.push(json!({
                "asn": asn,
                "label": r.get("label"),
                "country": r.get("country"),
                "ok": r.get("ok"),
                "fail": r.get("fail"),
                "pre_sni_fail": r.get("pre_sni_fail").unwrap_or(&json!(0)),
                "win_rate_pct": wr,
                "tls_sni_win_rate_pct": tls_wr,
                "avg_rtt_ms": r.get("avg_rtt_ms"),
                "avg_retransmits": r.get("avg_retransmits"),
                "best_strategy": r.get("best_strategy"),
                "subnets_count": r.get("subnets_count"),
                "viterbi_regime": vit.and_then(|v| v.get("current_regime")).unwrap_or(&json!("transparent")),
                "viterbi_bgp_prefix": vit.and_then(|v| v.get("bgp_prefix")).unwrap_or(&json!("")),
                "viterbi_confidence_pct": vit.and_then(|v| v.get("confidence_pct")).unwrap_or(&json!(0)),
                "change_points": vit.and_then(|v| v.get("transitions_count")).unwrap_or(&json!(0)),
                "degraded_bgp_regimes": deg_bgp,
                "recommended_ensemble": vit.and_then(|v| v.get("recommended_ensemble")).unwrap_or(&json!([]))
            }));
        }
    }
    carriers.sort_by_key(|b| std::cmp::Reverse(b.get("ok").and_then(Value::as_u64).unwrap_or(0)));
    carriers.truncate(limit);

    let mut md = String::with_capacity(1536);
    let _ = writeln!(
        md,
        "### Carrier ASN SLA Matrix (last `{hours}h`{}, `{}` carriers)",
        country
            .as_deref()
            .map(|c| format!(", country `{c}`"))
            .unwrap_or_default(),
        carriers.len()
    );
    for c in &carriers {
        let wr = c["win_rate_pct"].as_f64().unwrap_or(0.0);
        let tls_wr = c["tls_sni_win_rate_pct"].as_f64().unwrap_or(wr);
        let pre_sni = c["pre_sni_fail"].as_u64().unwrap_or(0);
        let wr_str = if pre_sni > 0 && (tls_wr - wr).abs() >= 0.1 {
            format!("**`{wr:.1}%`** (TLS-SNI **`{tls_wr:.1}%`**, `pre_sni_fail={pre_sni}`)")
        } else {
            format!("**`{wr:.1}%`**")
        };
        let bgp_note = c["viterbi_bgp_prefix"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|b| format!(" @ `{b}`"))
            .unwrap_or_default();
        let _ = writeln!(
            md,
            "- **{}** (`{}`): `{} ok / {} fail` ({wr_str}) · RTT `{} ms` · retx `{:.2}` · best `{}` · Viterbi `{}`{bgp_note} (`{}%`, `cp={}`)",
            c["label"].as_str().unwrap_or("—"),
            c["country"].as_str().unwrap_or("—"),
            c["ok"],
            c["fail"],
            c["avg_rtt_ms"],
            c["avg_retransmits"].as_f64().unwrap_or(0.0),
            c["best_strategy"].as_str().unwrap_or("—"),
            c["viterbi_regime"].as_str().unwrap_or("transparent"),
            c["viterbi_confidence_pct"],
            c["change_points"]
        );
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "hours": hours,
            "country": country,
            "include_scanners": include_scanners,
            "carriers": carriers
        }),
    })
}

fn tool_investigate_target(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    let target = args
        .get("target")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing or empty required argument `target`".to_string())?;
    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(24)
        .clamp(1, 720);
    let only_failures = args
        .get("only_failures")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 100);

    let resolved = resolve_target_spec(upstream, target);
    let heur = upstream.frontier_get("/api/v1/heuristics")?;
    let pb = upstream.frontier_get("/api/v1/playbook")?;
    let decs = upstream.frontier_get("/api/v1/decisions")?;

    let target_prefix = target.split('/').next().unwrap_or(target);
    let matching_pb_rules: Vec<Value> = pb
        .get("rules")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|r| match &resolved {
                    ResolvedTarget::Asns { asns, .. } => r
                        .get("asn")
                        .and_then(Value::as_u64)
                        .is_some_and(|a| asns.contains(&(a as u32))),
                    ResolvedTarget::SubnetOrIp(_) => {
                        r.get("cidr").and_then(Value::as_str).is_some_and(|c| {
                            c.contains(target_prefix)
                                || target.contains(c.split('/').next().unwrap_or(c))
                        })
                    }
                    ResolvedTarget::Sni(_) => false,
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut known_cidrs: Vec<String> = matching_pb_rules
        .iter()
        .filter_map(|r| r.get("cidr").and_then(Value::as_str).map(String::from))
        .collect();

    let mut ch_slice = Value::Null;
    if upstream.analytics_configured() {
        let now_ms = now_unix_ms();
        let from_ms = now_ms.saturating_sub(hours * 3_600_000);
        let primary_asn = match &resolved {
            ResolvedTarget::Asns { asns, .. } => asns.first().copied(),
            _ => None,
        };
        let mut q_req = json!({
            "from_ms": from_ms,
            "to_ms": now_ms,
            "group_by": "subnet",
            "exclude_scanners": false,
            "limit": limit
        });
        match &resolved {
            ResolvedTarget::Asns { .. } => {
                if let Some(asn) = primary_asn {
                    q_req["asn"] = json!(asn);
                }
            }
            ResolvedTarget::SubnetOrIp(s) => q_req["subnet_or_ip"] = json!(s),
            ResolvedTarget::Sni(s) => q_req["sni"] = json!(s),
        }
        if let Ok(res) = upstream.analytics_query(&q_req) {
            if let Some(gr) = res.get("grouped_rows").and_then(Value::as_array) {
                for g in gr {
                    if let Some(sub) = g.get("key").and_then(Value::as_str)
                        && !known_cidrs.iter().any(|c| c == sub)
                    {
                        known_cidrs.push(sub.to_string());
                    }
                }
            }
            let mut sample_events = res
                .get("recent_passports")
                .or_else(|| res.get("events"))
                .cloned()
                .unwrap_or_else(|| json!([]));
            if only_failures {
                let mut fail_req = q_req.clone();
                fail_req["anomalies_only"] = json!(true);
                if let Ok(f_res) = upstream.analytics_query(&fail_req)
                    && let Some(fp) = f_res
                        .get("recent_passports")
                        .or_else(|| f_res.get("events"))
                        .and_then(Value::as_array)
                    && !fp.is_empty()
                {
                    sample_events = Value::Array(fp.clone());
                }
            }
            ch_slice = json!({
                "summary": res.get("summary"),
                "kind_breakdown": res.get("kind_breakdown"),
                "subnets": res.get("grouped_rows"),
                "strategy_matrix": res.get("strategy_matrix"),
                "ttl_clusters": res.get("ttl_clusters"),
                "freeze_buckets": res.get("freeze_buckets"),
                "discovered_patterns": res.get("discovered_patterns"),
                "viterbi_regimes": res.get("carrier_regimes").or_else(|| res.get("viterbi_regimes")),
                "decisions": res.get("recent_decisions").or_else(|| res.get("decisions")),
                "sample_events": sample_events
            });
        }
    }

    let matches_known_cidr = |sub: &str| {
        sub.contains(target_prefix)
            || known_cidrs.iter().any(|c| {
                c == sub
                    || sub.starts_with(c.split('.').take(2).collect::<Vec<_>>().join(".").as_str())
                        && c.ends_with("/17")
            })
    };

    let matching_subnets: Vec<Value> = heur
        .get("top_subnets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|s| {
                    let sub = s.get("subnet").and_then(Value::as_str).unwrap_or("");
                    known_cidrs.iter().any(|c| c == sub)
                        || matches!(&resolved, ResolvedTarget::SubnetOrIp(_) if sub.contains(target_prefix))
                        || s.get("client_ips")
                            .and_then(Value::as_array)
                            .is_some_and(|ips| {
                                ips.iter().any(|ip_obj| {
                                    ip_obj
                                        .get("ip")
                                        .and_then(Value::as_str)
                                        .is_some_and(|ip| ip.contains(target_prefix))
                                })
                            })
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let matching_decisions: Vec<Value> = extract_kernel_decisions(&decs)
        .iter()
        .filter(|d| {
            d.get("subnet")
                .and_then(Value::as_str)
                .is_some_and(|s| known_cidrs.iter().any(|c| c == s) || matches_known_cidr(s))
        })
        .take(20)
        .map(|d| {
            let mask = d
                .get("local_veto_mask")
                .or_else(|| d.get("veto_mask"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut obj = d.clone();
            if let Some(m) = obj.as_object_mut() {
                m.insert("vetoed_strategies".into(), json!(decode_veto_mask(mask)));
            }
            obj
        })
        .collect();

    let kind_label = resolved.display_label();

    let mut md = String::with_capacity(1536);
    let _ = writeln!(
        md,
        "### Forensic Investigation: {kind_label} (window `{hours}h`)"
    );
    let _ = writeln!(
        md,
        "- **Live Kernel Matches:** `{}` tracked subnets, `{}` Playbook rules, `{}` recent reflex `dec` transitions",
        matching_subnets.len(),
        matching_pb_rules.len(),
        matching_decisions.len()
    );
    for r in matching_pb_rules.iter().take(5) {
        let _ = writeln!(
            md,
            "  - Playbook `{}` (`{}`): preferred=`{:?}`, hybrid=`{:?}`, pinned=`{}`",
            r["cidr"].as_str().unwrap_or(""),
            r["rule_scope"].as_str().unwrap_or("subnet_24"),
            r["preferred_strategy"].as_str(),
            r["preferred_hybrid"].as_str(),
            r["operator_pinned"].as_bool().unwrap_or(false)
        );
    }
    if !ch_slice.is_null() {
        if let Some(sum) = ch_slice.get("summary") {
            let _ = writeln!(
                md,
                "- **ClickHouse Slice (`{hours}h`):** `{} ok / {} fail` (**`{:.1}%` Win-Rate**), `anomalies={}`, `scanners={}`, `unique_ips={}`",
                sum["ok_events"],
                sum["fail_events"],
                sum["win_rate_pct"].as_f64().unwrap_or(0.0),
                sum["anomaly_events"],
                sum["scanner_events"],
                sum["unique_ips"]
            );
        }
        if let Some(pats) = ch_slice
            .get("discovered_patterns")
            .and_then(Value::as_array)
            && !pats.is_empty()
        {
            let _ = writeln!(md, "- **Detected Hypotheses / Patterns:**");
            for p in pats.iter().take(6) {
                let _ = writeln!(
                    md,
                    "  - `[{}]` **{}** — {}",
                    p["severity"].as_str().unwrap_or("info"),
                    p["code"].as_str().unwrap_or(""),
                    p["title"].as_str().unwrap_or("")
                );
            }
        }
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "target": target,
            "classified_as": kind_label,
            "hours": hours,
            "kernel_subnets": matching_subnets,
            "playbook_rules": matching_pb_rules,
            "kernel_decisions": matching_decisions,
            "clickhouse_forensics": ch_slice
        }),
    })
}

fn tool_ml_and_playbook(upstream: &ReadOnlyUpstream) -> Result<ToolExecutionOutput, String> {
    let kernel_neural = upstream.frontier_get("/api/v1/neural-model")?;
    let kernel_pb = upstream.frontier_get("/api/v1/playbook")?;

    let an_ml = upstream.analytics_get("/api/v1/ml/status").ok();
    let an_adv = upstream.analytics_get("/api/v1/ml/adversarial").ok();
    let an_corr = upstream.analytics_get("/api/v1/correlations").ok();
    let rec_pb = upstream
        .analytics_get("/api/v1/playbook/recommendations")
        .ok();
    let pb_cfg = upstream.analytics_get("/api/v1/playbook/config").ok();

    let mut kernel_map: HashMap<String, Value> = HashMap::new();
    let mut pinned_count = 0usize;
    if let Some(rules) = kernel_pb.get("rules").and_then(Value::as_array) {
        for r in rules {
            if r.get("operator_pinned")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                pinned_count += 1;
            }
            if let Some(cidr) = r.get("cidr").and_then(Value::as_str) {
                kernel_map.insert(cidr.to_string(), r.clone());
            }
        }
    }

    let mut only_in_rec = Vec::new();
    let mut policy_diffs = Vec::new();
    let mut rec_count = 0usize;
    if let Some(ref rec) = rec_pb
        && let Some(rules) = rec.get("rules").and_then(Value::as_array)
    {
        rec_count = rules.len();
        for r in rules {
            let Some(cidr) = r.get("cidr").and_then(Value::as_str) else {
                continue;
            };
            match kernel_map.get(cidr) {
                None => only_in_rec.push(cidr.to_string()),
                Some(kr) => {
                    let k_pref = kr.get("preferred_strategy");
                    let r_pref = r.get("preferred_strategy");
                    let k_hyb = kr.get("preferred_hybrid");
                    let r_hyb = r.get("preferred_hybrid");
                    if k_pref != r_pref || k_hyb != r_hyb {
                        policy_diffs.push(json!({
                            "cidr": cidr,
                            "operator_pinned": kr.get("operator_pinned"),
                            "kernel_preferred": k_pref,
                            "recommended_preferred": r_pref,
                            "kernel_hybrid": k_hyb,
                            "recommended_hybrid": r_hyb
                        }));
                    }
                }
            }
        }
    }

    let in_sync = rec_pb.is_some() && only_in_rec.is_empty() && policy_diffs.is_empty();
    let k_ver = kernel_neural
        .get("version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let k_samples = kernel_neural
        .get("trained_samples")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let k_mimicry = kernel_neural
        .get("etc_mimicry_score_pct")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut md = String::with_capacity(1024);
    let _ = writeln!(
        md,
        "### Online `Int8 Residual NeuralEngine` & Playbook Audit"
    );
    let _ = writeln!(
        md,
        "- **Kernel `Int8` Model:** `v{k_ver}` (`source={}`, `trained_samples={k_samples}`, `ETC mimicry={k_mimicry}%`)",
        kernel_neural
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("physics_prior")
    );
    if let Some(ref ml) = an_ml {
        let _ = writeln!(
            md,
            "- **Analytics Trainer:** `v{}` (`HHI={}%`, `change_points_applied={}`, `last_push_error={:?}`)",
            ml["model_version"],
            ml["monoculture_hhi_pct"],
            ml["change_points_applied"],
            ml["last_push_error"].as_str()
        );
    }
    let gen_hybrids_decoded: Vec<Value> = kernel_neural
        .get("generative_slot_names")
        .and_then(Value::as_array)
        .or_else(|| {
            an_ml
                .as_ref()
                .and_then(|m| m.get("generative_hybrids"))
                .and_then(Value::as_array)
        })
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|slug| {
                    json!({
                        "profile": slug,
                        "formula": crate::forensics::decode_hybrid_formula(slug)
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    if !gen_hybrids_decoded.is_empty() {
        let slugs: Vec<&str> = gen_hybrids_decoded
            .iter()
            .filter_map(|v| v.get("profile").and_then(Value::as_str))
            .collect();
        let _ = writeln!(md, "- **Active Generative 4-Phase Hybrids:** `{slugs:?}`");
    }
    if let Some(ref adv) = an_adv {
        let autocorr_risk = adv
            .get("temporal_autocorr_risk_pct")
            .and_then(Value::as_u64)
            .unwrap_or(5);
        let drift_pct = adv
            .get("temporal_drift_score_pct")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| 100u64.saturating_sub(autocorr_risk));
        let leakage_pct = adv
            .get("overall_leakage_risk_pct")
            .or_else(|| adv.get("monoculture_risk_pct"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let _ = writeln!(
            md,
            "- **Adversarial Statistical Simulation:** `evasion={}%`, `PSD entropy={}%`, `temporal_drift={drift_pct}%`, `leakage_risk={leakage_pct}%`",
            adv["overall_evasion_score_pct"].as_u64().unwrap_or(90),
            adv["psd_entropy_score_pct"].as_u64().unwrap_or(90)
        );
    }
    if let Some(ref corr) = an_corr
        && let Some(waves) = corr.get("waves").and_then(Value::as_array)
        && !waves.is_empty()
    {
        let _ = writeln!(
            md,
            "- **Cross-ASN & Per-BGP Correlation Waves:** `{}` synchronized wave(s) detected",
            waves.len()
        );
    }
    let _ = writeln!(
        md,
        "- **StrategyPlaybook:** kernel rules=`{}` (`pinned={pinned_count}`), ClickHouse recommended=`{rec_count}`, `in_sync={in_sync}` (`new_unapplied={}`, `policy_diffs={}`)",
        kernel_map.len(),
        only_in_rec.len(),
        policy_diffs.len()
    );

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "kernel_neural_model": {
                "version": k_ver,
                "trained_samples": k_samples,
                "etc_mimicry_score_pct": k_mimicry,
                "adversarial_risk_pct": kernel_neural.get("adversarial_risk_pct"),
                "temperature_q6": kernel_neural.get("temperature_q6"),
                "source": kernel_neural.get("source"),
                "profile_mimicry_pct": kernel_neural.get("profile_mimicry_pct"),
                "generative_hybrids": gen_hybrids_decoded
            },
            "analytics_ml_status": an_ml,
            "adversarial_simulation": an_adv,
            "cross_asn_correlations": an_corr,
            "playbook_config": pb_cfg,
            "playbook_audit": {
                "in_sync": in_sync,
                "kernel_version": kernel_pb.get("version"),
                "kernel_rules_count": kernel_map.len(),
                "operator_pinned_count": pinned_count,
                "recommended_rules_count": rec_count,
                "unapplied_cidrs": only_in_rec,
                "policy_diffs": policy_diffs
            }
        }),
    })
}

fn tool_perimeter_shield(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    let hours = args
        .get("hours")
        .and_then(Value::as_u64)
        .unwrap_or(6)
        .clamp(1, 720);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(20)
        .clamp(1, 100) as usize;

    let bans = upstream.frontier_get("/api/v1/bans")?;
    let stats = upstream.frontier_get("/api/v1/stats")?;

    let active_count = bans
        .get("active_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cgnat_immune = bans
        .get("human_immune_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let auto_bans_total = bans
        .get("auto_bans_total")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ban_drops_kernel = bans
        .get("ban_drops_kernel")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let syn_drops_kernel = stats
        .get("syn_drops_kernel")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let sample_bans: Vec<Value> = bans
        .get("active_bans")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().take(limit).cloned().collect())
        .unwrap_or_default();

    let mut scanner_asns = Vec::new();
    if upstream.analytics_configured() {
        let now_ms = now_unix_ms();
        let from_ms = now_ms.saturating_sub(hours * 3_600_000);
        if let Ok(q) = upstream.analytics_query(&json!({
            "from_ms": from_ms,
            "to_ms": now_ms,
            "scanners_only": true,
            "group_by": "asn",
            "limit": limit
        })) && let Some(rows) = q.get("grouped_rows").and_then(Value::as_array)
        {
            scanner_asns = rows
                .iter()
                .filter(|r| r.get("scanners").and_then(Value::as_u64).unwrap_or(0) > 0)
                .cloned()
                .collect();
        }
    }

    let non_zero_anomalies: Value = stats
        .get("anomalies")
        .and_then(Value::as_object)
        .map(|m| {
            let filtered: serde_json::Map<String, Value> = m
                .iter()
                .filter(|(_, v)| v.as_u64().unwrap_or(0) > 0)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Value::Object(filtered)
        })
        .unwrap_or_else(|| json!({}));

    let mut md = String::with_capacity(1024);
    let _ = writeln!(md, "### Perimeter Firewall & `H1–H24` Shield Audit");
    let _ = writeln!(
        md,
        "- **Kernel `prerouting_raw`:** `active_bans={active_count}` (`auto_bans_total={auto_bans_total}`), `ban_drops_kernel={ban_drops_kernel}`, `syn_drops_kernel={syn_drops_kernel}`, `2FA CGNAT immune gateways={cgnat_immune}`"
    );
    let _ = writeln!(
        md,
        "- **Non-Zero `H1–H24` Detectors:** `{non_zero_anomalies}`"
    );
    if !scanner_asns.is_empty() {
        let _ = writeln!(md, "- **Top External Scanner ASNs (`{hours}h`):**");
        for r in scanner_asns.iter().take(10) {
            let _ = writeln!(
                md,
                "  - **{}** (`{}`): `scanners={}`, `anomalies={}`",
                r["label"].as_str().unwrap_or("—"),
                r["country"].as_str().unwrap_or("—"),
                r["scanners"],
                r["anomalies"]
            );
        }
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "enabled": bans.get("enabled"),
            "auto_ban_enabled": bans.get("auto_ban_enabled"),
            "active_bans_count": active_count,
            "auto_bans_total": auto_bans_total,
            "cgnat_immune_gateways": cgnat_immune,
            "ban_drops_kernel": ban_drops_kernel,
            "ban_drops_engine": bans.get("ban_drops_engine"),
            "syn_drops_kernel": syn_drops_kernel,
            "non_zero_anomalies": non_zero_anomalies,
            "sample_active_bans": sample_bans,
            "recent_suspects": bans.get("suspects"),
            "scanner_asns": scanner_asns
        }),
    })
}

fn tool_packet_xray(
    upstream: &ReadOnlyUpstream,
    args: &Value,
) -> Result<ToolExecutionOutput, String> {
    let only_anomalies = args
        .get("only_anomalies")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let filter_low = args
        .get("target_filter")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(10)
        .clamp(1, 32) as usize;

    let raw = upstream.frontier_get("/api/v1/xray")?;
    let mut traces = Vec::new();
    if let Some(arr) = raw.as_array() {
        for item in arr {
            let action = item.get("action").and_then(Value::as_str).unwrap_or("");
            let has_rst = item.get("spoofed_rst_ttl").is_some_and(|v| !v.is_null());
            if only_anomalies && action != "cloaked_prober" && !has_rst {
                continue;
            }
            if let Some(ref f) = filter_low {
                let hay = format!(
                    "{} {} {} {} {}",
                    item.get("client_ip").and_then(Value::as_str).unwrap_or(""),
                    item.get("client_subnet")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    item.get("sni").and_then(Value::as_str).unwrap_or(""),
                    item.get("client_os").and_then(Value::as_str).unwrap_or(""),
                    item.get("strategy").and_then(Value::as_str).unwrap_or("")
                )
                .to_ascii_lowercase();
                if !hay.contains(f) {
                    continue;
                }
            }
            traces.push(item.clone());
            if traces.len() >= limit {
                break;
            }
        }
    }

    let mut md = String::with_capacity(1024);
    let _ = writeln!(
        md,
        "### Packet X-Ray Handshake Traces (`{}` matched)",
        traces.len()
    );
    for t in &traces {
        let slice_cnt = t
            .get("slices")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let _ = writeln!(
            md,
            "- `#{} {}` `{}` (`{}`) -> SNI `{}` · profile `{}` (`action={}`, `synack_win={}B`, `ttl={}`, `decoy_ttl={}`, `slices={slice_cnt}`)",
            t["id"],
            t["proto"].as_str().unwrap_or("tcp_tls"),
            t["client_ip"].as_str().unwrap_or(""),
            t["client_os"].as_str().unwrap_or(""),
            t["sni"].as_str().unwrap_or(""),
            t["strategy"].as_str().unwrap_or(""),
            t["action"].as_str().unwrap_or(""),
            t["synack_win"],
            t["client_ttl"],
            t["decoy_ttl"]
        );
    }

    Ok(ToolExecutionOutput {
        markdown: md,
        structured: json!({
            "matched_count": traces.len(),
            "only_anomalies": only_anomalies,
            "traces": traces
        }),
    })
}
