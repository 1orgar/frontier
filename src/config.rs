use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum StrategyMode {
    /// Automatically selects & rotates among all 8 strategies per client subnet using DPI bandit feedback.
    #[default]
    Polymorphic,
    /// Client record-split + Seg1 [0:h1] via NFQUEUE, SACK hole [h1:h2], Seg3 [h2:N] + ServerHello record split.
    SingleHole,
    /// Out-of-order tail injection BEFORE Seg1 on inbound SACK hole AND outbound ServerHello across DPI.
    DisorderReverse,
    /// Two-stage client SNI split + two disjoint SACK holes [h1:h2], [h3:h4] + dual-split ServerHello.
    DualHole,
    /// Two-stage client SNI split + SNI hole + reverse polymorphic micro-slicing of outbound ServerHello.
    MultiSlice,
    /// Multi-record TLS 5-byte header guillotine (cuts every coalesced 0x14..0x17 record length field) + checkerboard order.
    RecordGuillotine,
    /// Sub-MSS even/odd checkerboard interleaving with mandatory MicroPacer temporal dispersion across post-handshake bursts.
    PacedCheckerboard,
    /// Full-Server-TTL RFC 7323 PAWS TLS-Alert (`close_notify`) decoy on ServerHello & every 4 KiB burst (low-TTL fallback without TSopt).
    PawsTeardown,
    /// Zero-drop 3-stage client TCP window cascade on ClientHello + outbound idempotent real-byte TCP sequence overlap.
    WindowCascade,
    /// Decoy-free (`0` fake TTL/PAWS segments) narrow `SYN+ACK` + RTT-paced micro-slicing for short IX/ECMP routes.
    DecoyFreeMicroslice,
    /// RTT-barrier gated `ServerHello` -> `CCS + Certificate` flight separator breaking coalesced flight classifiers.
    CcsAckGate,
    /// Post-handshake `128 KiB` MSS-wall breaker with aperiodic prime-length frame morphing & jittered pacing.
    JitterFrameMorph,
    /// Strictly ascending In-Order (`0` SACK holes, `0` out-of-order segments, `0` decoys) 5B TLS record stepper.
    InorderRecordStep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtoOut {
    #[default]
    None,
    V1,
    V2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum QuicMode {
    /// Actively protect & desync `UDP :443` (QUIC / HTTP/3) using TTL-scoped QUIC decoys and anti-scanner filtering.
    #[default]
    Protect,
    /// Allow `UDP :443` straight through in kernel without NFQUEUE interception.
    Passthrough,
    /// Reject external `UDP :443` immediately (`ICMP Port Unreachable`) to force 0ms browser fallback to TCP HTTP/2.
    FastFallbackTcp,
}

/// Per-ASN / BGP / `/24` stratified `QUIC / UDP :443` handling profile (`v1.2.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuicProfile {
    /// Clean short-IX / residential fiber route (`0` decoys, instant `ct_bypass` mark on first `1-RTT` Short Header).
    Passthrough,
    /// Standard single calibrated TTL-scoped GREASE-Version QUIC decoy on outbound Server Initial.
    #[default]
    StandardDecoy,
    /// Multi-decoy flight (`Version Negotiation 0x0000_0000` + `GREASE Initial 0x1a2a3a4a` at staggered `d_ttl` & `d_ttl - 1`)
    /// protecting `QUIC Initial` across stateful transit HKDF initial-salt trackers.
    MultiDecoy,
    /// Instant `0 ms` RFC 792 / RFC 4443 `ICMP / ICMPv6 Port Unreachable` on `QUIC Initial` so browsers
    /// switch immediately to protected `TCP / HTTP/2` on UDP-blackholed mobile / Split-TCP routes.
    FastFallbackTcp,
}

impl QuicProfile {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::StandardDecoy => "standard_decoy",
            Self::MultiDecoy => "multi_decoy",
            Self::FastFallbackTcp => "fast_fallback_tcp",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "passthrough" | "pass" => Some(Self::Passthrough),
            "standard_decoy" | "standard-decoy" | "protect" => Some(Self::StandardDecoy),
            "multi_decoy" | "multi-decoy" => Some(Self::MultiDecoy),
            "fast_fallback_tcp" | "fast-fallback-tcp" | "fallback_tcp" => {
                Some(Self::FastFallbackTcp)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "frontier",
    version,
    about = "Active L3/L4 network perimeter defense, middlebox resilience & transport session integrity engine for HAProxy/Docker"
)]
pub struct CliArgs {
    /// Path to YAML or TOML configuration file.
    #[arg(short = 'c', long = "config", env = "FRONTIER_CONFIG")]
    pub config: Option<String>,

    /// Print generated `table ip/ip6 frontier` nftables script and exit.
    #[arg(long = "print-nft", default_value_t = false)]
    pub print_nft: bool,

    /// Override log level (`trace`, `debug`, `info`, `warn`, `error`).
    #[arg(long = "log-level", env = "FRONTIER_LOG_LEVEL")]
    pub log_level: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub log_level: String,
    pub nfqueue: NfqueueConfig,
    pub targets: TargetsConfig,
    pub syn_limiter: SynLimiterConfig,
    pub ban: BanConfig,
    pub quic: QuicConfig,
    pub desync: DesyncConfig,
    pub heuristics: HeuristicsConfig,
    pub forensics: ForensicsConfig,
    pub alerts: AlertsConfig,
    pub proxy_protocol: ProxyProtocolConfig,
    pub observability: ObservabilityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NfqueueConfig {
    pub enabled: bool,
    pub queue_num: u16,
    pub max_queue_len: u32,
    pub netlink_rcvbuf_bytes: usize,
    pub fail_open: bool,
    pub fwmark: u32,
    pub ct_bypass_mark: u32,
    pub packet_ceiling: u32,
    pub auto_nft: bool,
    pub table_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetsConfig {
    pub ips: Vec<Ipv4Addr>,
    pub ipv6_ips: Vec<Ipv6Addr>,
    pub ports: Vec<u16>,
    pub internal_bypass_cidrs: Vec<String>,
    pub internal_bypass_ipv6_cidrs: Vec<String>,
    pub exclude_ifaces: Vec<String>,
    /// Hook `input` and `output` chains in addition to `forward` (required for `network_mode: "service:haproxy"`
    /// and host-network HAProxy; safe alongside `forward` because Netfilter routes packets to one or the other).
    pub include_local_hooks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SynLimiterConfig {
    pub enabled: bool,
    pub rate_per_minute: u32,
    pub burst: u32,
    pub entry_timeout: String,
    pub exclude_cidrs: Vec<String>,
    pub exclude_ipv6_cidrs: Vec<String>,
    /// Explicit scanner/attacker CIDRs dropped unconditionally in `prerouting_raw` before `conntrack`.
    pub block_cidrs: Vec<String>,
    pub block_ipv6_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BanConfig {
    /// Enable active IP/CIDR ban enforcement (both in-memory NFQUEUE fast drop and kernel `@ban_ips`/`@ban_cidrs`).
    pub enabled: bool,
    /// Automatically ban IPs sending bogus non-TLS payloads, direct-IP scans, foreign SNIs, or SYN floods.
    pub auto_ban_enabled: bool,
    /// Duration for automatic bans (`"24h"`, `"7d"`, or `"0s"` / `"permanent"` for permanent ban).
    pub auto_ban_ttl: String,
    /// Sliding window within which scanner strikes accumulate before triggering an automatic ban.
    pub strike_window: String,
    /// Strikes required to auto-ban non-TLS / plain-HTTP / SSH / binary scanner garbage on `:443` (`0` = off).
    pub non_tls_strikes: u16,
    /// Strikes required to auto-ban TLS `ClientHello` missing SNI or using an IP-literal SNI (`0` = off).
    pub missing_sni_strikes: u16,
    /// Strikes required to auto-ban unrecognized foreign SNI domains (`0` = off).
    pub foreign_sni_strikes: u16,
    /// Strikes required to auto-ban rapid SYN flood bursts (`0` = off).
    pub syn_flood_strikes: u16,
    /// Strikes required to auto-ban stateless raw-SYN scanners (`masscan`/`zmap` TTL signature, `0` = off, default `1`).
    pub stateless_syn_strikes: u16,
    /// Strikes required to auto-ban slowloris / drip incomplete TLS `ClientHello` scanners (`0` = off, default `4`).
    pub incomplete_ch_strikes: u16,
    /// Additional allowed root domain suffixes (e.g. `["example.com"]`) never flagged as foreign SNI.
    pub allowed_sni_suffixes: Vec<String>,
    /// Protected CIDRs (VPN, RFC1918, loopback) immune to both manual and automatic bans.
    pub whitelist_cidrs: Vec<String>,
    /// Grant automatic-ban immunity to IPs that have completed a real target handshake (protects mobile CGNAT gateways).
    pub cgnat_immunity_enabled: bool,
    /// Retention TTL for CGNAT Verified Human immunity (`"24h"`).
    pub cgnat_immunity_ttl: String,
    /// Optional JSON file path to persist manual & active bans across restarts (e.g. `/var/lib/frontier/bans.json`).
    pub persist_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuicConfig {
    /// Handling mode for `UDP :443` (`protect` | `passthrough` | `fast-fallback-tcp`).
    pub mode: QuicMode,
    /// Inject auto-calibrated TTL-scoped QUIC Version-Negotiation / Initial control packets to protect QUIC handshakes.
    pub decoy_enabled: bool,
    /// Max initial UDP packets per flow inspected before setting `ct_bypass` fast-path mark.
    pub packet_ceiling: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesyncConfig {
    /// Target SNI domains for L3/L4 TLS session integrity & adaptive segmentation (`"*"` matches any non-bypassed SNI).
    pub sni_domains: Vec<String>,
    /// Explicit web/WS/HTTP2 SNI domains that always take immediate kernel fast-path bypass.
    pub bypass_sni_domains: Vec<String>,
    /// Enable anti-signature randomization of windows, SNI-anchored holes, and segment sizes.
    pub randomize: bool,
    pub strategy: StrategyMode,
    /// Active strategy pool used by `strategy: "polymorphic"` UCB1 bandit (defaults to all 8 strategies).
    pub enabled_strategies: Vec<String>,
    /// Unscaled `SYN+ACK` TCP window (`14..42` forces client OS TCP stacks to split TLS record header before DPI!).
    pub synack_window: u16,
    pub synack_window_min: u16,
    pub synack_window_max: u16,
    /// Second-stage scaled `ACK` window stepping to force a second client-side split directly across SNI.
    pub two_stage_split: bool,
    /// Polymorphic zero-RTO fragmentation & disorder of outbound `ServerHello + CCS + AppData` across DPI.
    pub desync_server_hello: bool,
    /// Inject auto-calibrated TTL + RFC 7323 PAWS control segments to protect TCP stream reassembly integrity.
    pub ttl_paws_decoy: bool,
    /// Stealth-cloak Frontier against synthetic JA4 inspection probes (routes bots to clean HTTP/HTTPS fast-path).
    pub anti_prober_cloaking: bool,
    /// Asynchronous inter-slice micro-pacing (`0.8..2.2 ms`) preventing hardware NIC `GRO/RSC` segment coalescing.
    pub micro_pacing_enabled: bool,
    pub micro_pace_min_us: u32,
    pub micro_pace_max_us: u32,
    /// Post-handshake `Server -> Client` downstream burst shaping budget in bytes (`0` = off; e.g. `65536`
    /// profiles the first 64 KiB of WebSocket / TLS responses against 16-64KB & multiplexed burst throttling).
    pub outbound_shaping_bytes: u32,
    /// Maximum post-handshake outbound data packets to shape before releasing flow to `ct_bypass` fast-path.
    pub outbound_shaping_packets: u32,
    /// Minimum outbound TCP payload size in bytes to fragment during post-handshake burst shaping (`>= 48`).
    pub outbound_split_min_payload: usize,
    /// Idle timeout for active post-handshake outbound shaping flows before promoting to `RstGuardTable`.
    pub outbound_shaping_ttl: String,
    /// Dynamic aperiodic epoch & burst-idle profile drift across long-lived (`10+ min`) sessions.
    pub long_session_drift_enabled: bool,
    pub clamped_ack_window: u16,
    pub clamped_ack_window_min: u16,
    pub clamped_ack_window_max: u16,
    pub hole_start: usize,
    pub hole_end: usize,
    /// Anchor excised hole directly over the parsed TLS SNI extension bytes with random jitter.
    pub sni_anchored_hole: bool,
    pub hole_len_min: usize,
    pub hole_len_max: usize,
    pub hole_jitter: usize,
    pub multi_slice_min: usize,
    pub multi_slice_max: usize,
    pub flow_ttl: String,
    /// Retention TTL for authentic client hop-count TTL guard to drop forged DPI `TCP RST`s post-handshake.
    pub rst_guard_ttl: String,
    pub max_flows: usize,
}

impl DesyncConfig {
    /// Zero-allocation 12-bit bitmask of enabled strategies for `strategy: "polymorphic"`.
    #[inline]
    pub fn enabled_strategy_mask(&self) -> u16 {
        let mut mask = 0u16;
        for name in &self.enabled_strategies {
            if let Some(st) = crate::polymorph::ConcreteStrategy::from_name(name.trim()) {
                mask |= 1u16 << (st as u8);
            }
        }
        if mask == 0 {
            crate::polymorph::ALL_STRATEGIES_MASK
        } else {
            mask
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HeuristicsConfig {
    pub enabled: bool,
    /// Proactively drop forged middlebox `TCP RST` packets whose IP TTL/HopLimit deviates from client's SYN TTL.
    pub drop_spoofed_rst: bool,
    /// Proactively drop forged middlebox `TCP FIN` / `FIN+ACK` packets by TTL jump or missing TSopt (H6).
    pub drop_spoofed_fin: bool,
    pub rst_ttl_delta_threshold: u8,
    /// Threshold of rapid SYNs from a single subnet to flag behavioral fanout risk.
    pub syn_burst_threshold: u16,
    /// Repeated identical sequence retransmissions before flagging a hole stall and rotating strategy.
    pub hole_stall_retransmits: u8,
    /// Detect active perimeter inspection probes (malformed TLS, missing SNI on complete record, IP-literal SNI).
    pub detect_active_probers: bool,
    /// Detect and stealth-cloak active replay probes reusing captured `ClientHello.Random` (H8).
    pub detect_replay_probes: bool,
    /// Detect raw-socket / spoofed-TTL `uTLS` scanners via passive L3/L4 SYN OS vs TLS mismatch (H9).
    pub detect_os_mismatch: bool,
    /// Detect stateless raw-socket SYN scanners (`masscan`/`zmap`) via `SYN TTL=255-h` vs kernel `RST TTL=64/128-h` (H13).
    pub detect_stateless_syn_scanner: bool,
    /// Automatically fast-fallback `/24` subnets where transit nodes blackhole `QUIC / UDP :443` (H11).
    pub smart_quic_circuit_breaker: bool,
    /// Enable per-`/24` (IPv4) and per-`/48` (IPv6) client subnet polymorphic strategy learning.
    pub subnet_bandit: bool,
    /// Optional JSON file path to persist operational reflex state across restarts (`/var/lib/frontier/reflex-state.json`).
    pub persist_path: Option<String>,
    /// Optional JSON file path owned exclusively by `frontier` to persist active `StrategyPlaybook` (`/var/lib/frontier/playbook.json`).
    pub playbook_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForensicsConfig {
    /// Enable zero-allocation hot-path forensic passport & strategy decision segmented NDJSON logging.
    pub enabled: bool,
    /// Directory for active & sealed forensic NDJSON segments (`active.jsonl` -> `seg-<ts>.jsonl`).
    pub dir: String,
    /// Optional directory for strategy reflex decision segments (`active.jsonl` -> `dec-<ts>.jsonl`).
    pub decisions_dir: Option<String>,
    /// Maximum total disk safety budget in MiB across local forensic JSONL segments (`>= 4`).
    pub max_disk_mb: u64,
    /// Maximum number of local sealed forensic JSONL segments retained if `frontier-analytics` is offline (`>= 1`).
    pub max_files: usize,
    /// Sampling rate `1:N` for normal successful handshakes (`1` = 100%; anomalies and `dec` events are always 100%).
    pub ok_sample_rate: u32,
    /// Background ring-buffer flush interval in milliseconds.
    pub flush_interval_ms: u64,
    /// Maximum age in seconds of `active.jsonl` before atomic seal into `seg-<ts>.jsonl` / `dec-<ts>.jsonl`.
    pub segment_rotate_secs: u64,
    /// Maximum size in MiB of `forensics/active.jsonl` before atomic seal into `seg-<ts>.jsonl`.
    pub segment_max_mb: u64,
}

impl ForensicsConfig {
    pub fn resolved_decisions_dir(&self) -> std::path::PathBuf {
        if let Some(custom) = self
            .decisions_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return std::path::PathBuf::from(custom);
        }
        let base = Path::new(self.dir.trim());
        if base.file_name().and_then(|s| s.to_str()) == Some("forensics")
            && let Some(parent) = base.parent()
            && !parent.as_os_str().is_empty()
        {
            return parent.join("decisions");
        }
        base.join("decisions")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertsConfig {
    pub enabled: bool,
    pub telegram_bot_token: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub webhook_url: Option<String>,
    pub cooldown_secs: u64,
    pub alert_on_threat: bool,
    pub alert_on_rst_wave: bool,
    pub alert_on_autoban: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyProtocolConfig {
    /// Parse inbound HAProxy PROXY protocol v1 & v2 headers ahead of TLS ClientHello.
    pub parse_inbound: bool,
    /// Explicit trusted proxy source CIDRs allowed to supply inbound PROXY v1/v2 headers (HAProxy spec §2.7).
    /// Packets from untrusted public IPs are never allowed to override `effective_client_ip`.
    pub trusted_cidrs: Vec<String>,
    /// Optional userspace L4 TCP relay mode with outbound PROXY v1/v2 emission & randomized writes.
    pub relay: L4RelayConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct L4RelayConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    pub outbound_version: ProxyProtoOut,
    pub randomize_initial_writes: bool,
    pub chunk_min: usize,
    pub chunk_max: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub api_token: Option<String>,
    pub cors_origin: String,
}

/// Partial JSON payload accepted by `PATCH /api/v1/config` for live hot-reloading from Web UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeConfigPatch {
    pub sni_domains: Option<Vec<String>>,
    pub bypass_sni_domains: Option<Vec<String>>,
    pub randomize: Option<bool>,
    pub strategy: Option<StrategyMode>,
    pub enabled_strategies: Option<Vec<String>>,
    pub synack_window: Option<u16>,
    pub synack_window_min: Option<u16>,
    pub synack_window_max: Option<u16>,
    pub two_stage_split: Option<bool>,
    pub desync_server_hello: Option<bool>,
    pub outbound_shaping_bytes: Option<u32>,
    pub outbound_shaping_packets: Option<u32>,
    pub outbound_split_min_payload: Option<usize>,
    pub long_session_drift_enabled: Option<bool>,
    pub clamped_ack_window: Option<u16>,
    pub clamped_ack_window_min: Option<u16>,
    pub clamped_ack_window_max: Option<u16>,
    pub hole_start: Option<usize>,
    pub hole_end: Option<usize>,
    pub sni_anchored_hole: Option<bool>,
    pub hole_len_min: Option<usize>,
    pub hole_len_max: Option<usize>,
    pub hole_jitter: Option<usize>,
    pub multi_slice_min: Option<usize>,
    pub multi_slice_max: Option<usize>,
    pub drop_spoofed_rst: Option<bool>,
    pub drop_spoofed_fin: Option<bool>,
    pub detect_replay_probes: Option<bool>,
    pub detect_os_mismatch: Option<bool>,
    pub detect_stateless_syn_scanner: Option<bool>,
    pub smart_quic_circuit_breaker: Option<bool>,
    pub rst_ttl_delta_threshold: Option<u8>,
    pub subnet_bandit: Option<bool>,
    pub ban_enabled: Option<bool>,
    pub auto_ban_enabled: Option<bool>,
    pub auto_ban_ttl: Option<String>,
    pub strike_window: Option<String>,
    pub non_tls_strikes: Option<u16>,
    pub missing_sni_strikes: Option<u16>,
    pub foreign_sni_strikes: Option<u16>,
    pub syn_flood_strikes: Option<u16>,
    pub stateless_syn_strikes: Option<u16>,
    pub incomplete_ch_strikes: Option<u16>,
    pub allowed_sni_suffixes: Option<Vec<String>>,
    pub whitelist_cidrs: Option<Vec<String>>,
    pub cgnat_immunity_enabled: Option<bool>,
    pub cgnat_immunity_ttl: Option<String>,
    pub ttl_paws_decoy: Option<bool>,
    pub anti_prober_cloaking: Option<bool>,
    pub micro_pacing_enabled: Option<bool>,
    pub micro_pace_min_us: Option<u32>,
    pub micro_pace_max_us: Option<u32>,
    pub quic_mode: Option<QuicMode>,
    pub quic_decoy_enabled: Option<bool>,
    pub alerts_enabled: Option<bool>,
    pub telegram_bot_token: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub webhook_url: Option<String>,
    pub alerts_cooldown_secs: Option<u64>,
    pub alert_on_threat: Option<bool>,
    pub alert_on_rst_wave: Option<bool>,
    pub alert_on_autoban: Option<bool>,
    pub forensics_enabled: Option<bool>,
    pub forensics_max_disk_mb: Option<u64>,
    pub forensics_ok_sample_rate: Option<u32>,
    pub forensics_segment_rotate_secs: Option<u64>,
    pub forensics_segment_max_mb: Option<u64>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            nfqueue: NfqueueConfig::default(),
            targets: TargetsConfig::default(),
            syn_limiter: SynLimiterConfig::default(),
            ban: BanConfig::default(),
            quic: QuicConfig::default(),
            desync: DesyncConfig::default(),
            heuristics: HeuristicsConfig::default(),
            forensics: ForensicsConfig::default(),
            alerts: AlertsConfig::default(),
            proxy_protocol: ProxyProtocolConfig::default(),
            observability: ObservabilityConfig::default(),
        }
    }
}

impl Default for NfqueueConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            queue_num: 200,
            max_queue_len: 4096,
            netlink_rcvbuf_bytes: 4_194_304,
            fail_open: true,
            fwmark: 0x4000_0000,
            ct_bypass_mark: 0x0004_0000,
            packet_ceiling: 32,
            auto_nft: true,
            table_name: "frontier".to_string(),
        }
    }
}

impl Default for TargetsConfig {
    fn default() -> Self {
        Self {
            ips: vec![Ipv4Addr::new(172, 28, 0, 10)],
            ipv6_ips: Vec::new(),
            ports: vec![443],
            internal_bypass_cidrs: vec!["172.28.0.0/16".to_string()],
            internal_bypass_ipv6_cidrs: vec!["fe80::/10".to_string(), "fc00::/7".to_string()],
            exclude_ifaces: vec!["tailscale0".to_string(), "wg0".to_string()],
            include_local_hooks: true,
        }
    }
}

impl Default for SynLimiterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rate_per_minute: 300,
            burst: 60,
            entry_timeout: "1m".to_string(),
            exclude_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "100.64.0.0/10".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            exclude_ipv6_cidrs: vec![
                "::1/128".to_string(),
                "fe80::/10".to_string(),
                "fc00::/7".to_string(),
            ],
            block_cidrs: Vec::new(),
            block_ipv6_cidrs: Vec::new(),
        }
    }
}

impl Default for BanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_ban_enabled: true,
            auto_ban_ttl: "24h".to_string(),
            strike_window: "10m".to_string(),
            non_tls_strikes: 2,
            missing_sni_strikes: 3,
            foreign_sni_strikes: 3,
            syn_flood_strikes: 3,
            stateless_syn_strikes: 1,
            incomplete_ch_strikes: 4,
            allowed_sni_suffixes: vec!["example.com".to_string()],
            whitelist_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "100.64.0.0/10".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
                "::1/128".to_string(),
                "fe80::/10".to_string(),
                "fc00::/7".to_string(),
            ],
            cgnat_immunity_enabled: true,
            cgnat_immunity_ttl: "24h".to_string(),
            persist_path: None,
        }
    }
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            mode: QuicMode::Protect,
            decoy_enabled: true,
            packet_ceiling: 24,
        }
    }
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            telegram_bot_token: None,
            telegram_chat_id: None,
            webhook_url: None,
            cooldown_secs: 120,
            alert_on_threat: true,
            alert_on_rst_wave: true,
            alert_on_autoban: true,
        }
    }
}

impl Default for DesyncConfig {
    fn default() -> Self {
        Self {
            sni_domains: vec!["example.com".to_string()],
            bypass_sni_domains: vec![
                "ws.example.com".to_string(),
                "id.example.com".to_string(),
                "files.example.com".to_string(),
                "www.example.com".to_string(),
            ],
            randomize: true,
            strategy: StrategyMode::Polymorphic,
            enabled_strategies: crate::polymorph::ConcreteStrategy::ALL
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            synack_window: 24,
            synack_window_min: 14,
            synack_window_max: 42,
            two_stage_split: true,
            desync_server_hello: true,
            ttl_paws_decoy: true,
            anti_prober_cloaking: true,
            micro_pacing_enabled: true,
            micro_pace_min_us: 800,
            micro_pace_max_us: 2_200,
            outbound_shaping_bytes: 0,
            outbound_shaping_packets: 48,
            outbound_split_min_payload: 160,
            outbound_shaping_ttl: "60s".to_string(),
            long_session_drift_enabled: true,
            clamped_ack_window: 2,
            clamped_ack_window_min: 1,
            clamped_ack_window_max: 4,
            hole_start: 100,
            hole_end: 200,
            sni_anchored_hole: true,
            hole_len_min: 56,
            hole_len_max: 144,
            hole_jitter: 32,
            multi_slice_min: 41,
            multi_slice_max: 113,
            flow_ttl: "15s".to_string(),
            rst_guard_ttl: "1h".to_string(),
            max_flows: 65_536,
        }
    }
}

impl Default for HeuristicsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            drop_spoofed_rst: true,
            drop_spoofed_fin: true,
            rst_ttl_delta_threshold: 5,
            syn_burst_threshold: 8,
            hole_stall_retransmits: 3,
            detect_active_probers: true,
            detect_replay_probes: true,
            detect_os_mismatch: true,
            detect_stateless_syn_scanner: true,
            smart_quic_circuit_breaker: true,
            subnet_bandit: true,
            persist_path: None,
            playbook_path: None,
        }
    }
}

impl Default for ForensicsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: "/var/lib/frontier/forensics".to_string(),
            decisions_dir: None,
            max_disk_mb: 256,
            max_files: 96,
            ok_sample_rate: 1,
            flush_interval_ms: 2_000,
            segment_rotate_secs: 300,
            segment_max_mb: 16,
        }
    }
}

impl Default for ProxyProtocolConfig {
    fn default() -> Self {
        Self {
            parse_inbound: true,
            trusted_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "10.0.0.0/8".to_string(),
                "100.64.0.0/10".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
                "::1/128".to_string(),
                "fc00::/7".to_string(),
            ],
            relay: L4RelayConfig::default(),
        }
    }
}

impl Default for L4RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:8444".parse().unwrap(),
            upstream: "127.0.0.1:443".parse().unwrap(),
            outbound_version: ProxyProtoOut::None,
            randomize_initial_writes: true,
            chunk_min: 37,
            chunk_max: 131,
        }
    }
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:9104".parse().unwrap(),
            api_token: None,
            cors_origin: "*".to_string(),
        }
    }
}

impl AppConfig {
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, String> {
        let p = path.as_ref();
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("failed to read config `{}`: {e}", p.display()))?;
        Self::parse_str(&raw, p.extension().and_then(|s| s.to_str()))
    }

    pub fn parse_str(raw: &str, ext_hint: Option<&str>) -> Result<Self, String> {
        let cfg: Self = match ext_hint {
            Some("toml") => toml::from_str(raw).map_err(|e| format!("TOML parse error: {e}"))?,
            Some("json") => {
                serde_json::from_str(raw).map_err(|e| format!("JSON parse error: {e}"))?
            }
            _ => serde_yaml_ng::from_str(raw).map_err(|e| format!("YAML parse error: {e}"))?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.nfqueue.enabled
            && ((self.targets.ips.is_empty() && self.targets.ipv6_ips.is_empty())
                || self.targets.ports.is_empty())
        {
            return Err(
                "targets.ips (or targets.ipv6_ips) and targets.ports must not be empty when nfqueue is enabled"
                    .into(),
            );
        }
        if self.nfqueue.fwmark == 0 || self.nfqueue.ct_bypass_mark == 0 {
            return Err("nfqueue.fwmark and nfqueue.ct_bypass_mark must be non-zero".into());
        }
        if (self.nfqueue.fwmark & self.nfqueue.ct_bypass_mark) != 0 {
            return Err("nfqueue.fwmark and nfqueue.ct_bypass_mark bits must not overlap".into());
        }
        if !self
            .nfqueue
            .table_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || self.nfqueue.table_name.is_empty()
        {
            return Err("nfqueue.table_name must be non-empty alphanumeric/underscore".into());
        }
        if self.desync.enabled_strategies.is_empty() {
            return Err("desync.enabled_strategies must enable at least 1 strategy".into());
        }
        for name in &self.desync.enabled_strategies {
            if crate::polymorph::ConcreteStrategy::from_name(name.trim()).is_none() {
                return Err(format!(
                    "unknown strategy `{name}` in desync.enabled_strategies"
                ));
            }
        }
        if self.desync.synack_window < 2
            || self.desync.synack_window_min < 2
            || self.desync.synack_window_min > self.desync.synack_window_max
        {
            return Err("invalid synack_window bounds (must be >= 2 and min <= max)".into());
        }
        if self.desync.clamped_ack_window == 0
            || self.desync.clamped_ack_window_min == 0
            || self.desync.clamped_ack_window_min > self.desync.clamped_ack_window_max
        {
            return Err(
                "clamped_ack_window must be >= 1 (to prevent iOS/Android Zero-Window Probe stalls) and min <= max"
                    .into(),
            );
        }
        if self.desync.hole_start == 0 || self.desync.hole_start >= self.desync.hole_end {
            return Err("desync.hole_start must be >= 1 and < desync.hole_end".into());
        }
        if self.desync.hole_len_min < 16 || self.desync.hole_len_min > self.desync.hole_len_max {
            return Err("desync.hole_len_min must be >= 16 and <= hole_len_max".into());
        }
        if self.desync.multi_slice_min < 8
            || self.desync.multi_slice_min > self.desync.multi_slice_max
        {
            return Err("desync.multi_slice_min must be >= 8 and <= multi_slice_max".into());
        }
        if self.desync.outbound_split_min_payload < 48 {
            return Err("desync.outbound_split_min_payload must be >= 48".into());
        }
        if self.desync.max_flows < 16 {
            return Err("desync.max_flows must be >= 16".into());
        }
        if self.desync.micro_pace_min_us > self.desync.micro_pace_max_us
            || self.desync.micro_pace_max_us > 25_000
        {
            return Err(
                "desync.micro_pace_min_us must be <= micro_pace_max_us (<= 25000 us)".into(),
            );
        }
        parse_duration_str(&self.desync.flow_ttl)?;
        parse_duration_str(&self.desync.outbound_shaping_ttl)?;
        parse_duration_str(&self.desync.rst_guard_ttl)?;
        parse_duration_str(&self.syn_limiter.entry_timeout)?;
        parse_ban_ttl_secs(&self.ban.auto_ban_ttl)?;
        parse_duration_str(&self.ban.strike_window)?;
        parse_duration_str(&self.ban.cgnat_immunity_ttl)?;
        for cidr in &self.proxy_protocol.trusted_cidrs {
            crate::ban::IpNet::parse(cidr)
                .map_err(|e| format!("invalid proxy_protocol.trusted_cidrs `{cidr}`: {e}"))?;
        }
        if let Some(ref url) = self.alerts.webhook_url
            && !url.trim().is_empty()
        {
            validate_alert_target_url(url)?;
        }
        if let Some(ref tok) = self.alerts.telegram_bot_token
            && !tok.trim().is_empty()
            && tok != "***"
        {
            validate_telegram_bot_token(tok)?;
        }
        if let Some(ref chat) = self.alerts.telegram_chat_id
            && !chat.trim().is_empty()
        {
            validate_telegram_chat_id(chat)?;
        }
        Ok(())
    }

    pub fn flow_ttl_duration(&self) -> Duration {
        parse_duration_str(&self.desync.flow_ttl).unwrap_or(Duration::from_secs(15))
    }

    pub fn outbound_shaping_ttl_duration(&self) -> Duration {
        parse_duration_str(&self.desync.outbound_shaping_ttl).unwrap_or(Duration::from_secs(60))
    }

    pub fn rst_guard_ttl_duration(&self) -> Duration {
        parse_duration_str(&self.desync.rst_guard_ttl).unwrap_or(Duration::from_secs(3600))
    }

    pub fn auto_ban_ttl_secs(&self) -> u64 {
        parse_ban_ttl_secs(&self.ban.auto_ban_ttl).unwrap_or(86_400)
    }

    pub fn strike_window_ms(&self) -> u64 {
        parse_duration_str(&self.ban.strike_window)
            .unwrap_or(Duration::from_secs(600))
            .as_millis() as u64
    }

    pub fn cgnat_immunity_ttl_ms(&self) -> u64 {
        parse_duration_str(&self.ban.cgnat_immunity_ttl)
            .unwrap_or(Duration::from_secs(86_400))
            .as_millis() as u64
    }

    pub fn apply_patch(&mut self, patch: RuntimeConfigPatch) -> Result<(), String> {
        let mut next = self.clone();
        if let Some(v) = patch.sni_domains {
            next.desync.sni_domains = v;
        }
        if let Some(v) = patch.bypass_sni_domains {
            next.desync.bypass_sni_domains = v;
        }
        if let Some(v) = patch.randomize {
            next.desync.randomize = v;
        }
        if let Some(v) = patch.strategy {
            next.desync.strategy = v;
        }
        if let Some(v) = patch.enabled_strategies {
            next.desync.enabled_strategies = v;
        }
        if let Some(v) = patch.synack_window {
            next.desync.synack_window = v;
        }
        if let Some(v) = patch.synack_window_min {
            next.desync.synack_window_min = v;
        }
        if let Some(v) = patch.synack_window_max {
            next.desync.synack_window_max = v;
        }
        if let Some(v) = patch.two_stage_split {
            next.desync.two_stage_split = v;
        }
        if let Some(v) = patch.desync_server_hello {
            next.desync.desync_server_hello = v;
        }
        if let Some(v) = patch.outbound_shaping_bytes {
            next.desync.outbound_shaping_bytes = v;
        }
        if let Some(v) = patch.outbound_shaping_packets {
            next.desync.outbound_shaping_packets = v;
        }
        if let Some(v) = patch.outbound_split_min_payload {
            next.desync.outbound_split_min_payload = v;
        }
        if let Some(v) = patch.long_session_drift_enabled {
            next.desync.long_session_drift_enabled = v;
        }
        if let Some(v) = patch.clamped_ack_window {
            next.desync.clamped_ack_window = v;
        }
        if let Some(v) = patch.clamped_ack_window_min {
            next.desync.clamped_ack_window_min = v;
        }
        if let Some(v) = patch.clamped_ack_window_max {
            next.desync.clamped_ack_window_max = v;
        }
        if let Some(v) = patch.hole_start {
            next.desync.hole_start = v;
        }
        if let Some(v) = patch.hole_end {
            next.desync.hole_end = v;
        }
        if let Some(v) = patch.sni_anchored_hole {
            next.desync.sni_anchored_hole = v;
        }
        if let Some(v) = patch.hole_len_min {
            next.desync.hole_len_min = v;
        }
        if let Some(v) = patch.hole_len_max {
            next.desync.hole_len_max = v;
        }
        if let Some(v) = patch.hole_jitter {
            next.desync.hole_jitter = v;
        }
        if let Some(v) = patch.multi_slice_min {
            next.desync.multi_slice_min = v;
        }
        if let Some(v) = patch.multi_slice_max {
            next.desync.multi_slice_max = v;
        }
        if let Some(v) = patch.drop_spoofed_rst {
            next.heuristics.drop_spoofed_rst = v;
        }
        if let Some(v) = patch.drop_spoofed_fin {
            next.heuristics.drop_spoofed_fin = v;
        }
        if let Some(v) = patch.detect_replay_probes {
            next.heuristics.detect_replay_probes = v;
        }
        if let Some(v) = patch.detect_os_mismatch {
            next.heuristics.detect_os_mismatch = v;
        }
        if let Some(v) = patch.detect_stateless_syn_scanner {
            next.heuristics.detect_stateless_syn_scanner = v;
        }
        if let Some(v) = patch.smart_quic_circuit_breaker {
            next.heuristics.smart_quic_circuit_breaker = v;
        }
        if let Some(v) = patch.rst_ttl_delta_threshold {
            next.heuristics.rst_ttl_delta_threshold = v;
        }
        if let Some(v) = patch.subnet_bandit {
            next.heuristics.subnet_bandit = v;
        }
        if let Some(v) = patch.ban_enabled {
            next.ban.enabled = v;
        }
        if let Some(v) = patch.auto_ban_enabled {
            next.ban.auto_ban_enabled = v;
        }
        if let Some(v) = patch.auto_ban_ttl {
            next.ban.auto_ban_ttl = v;
        }
        if let Some(v) = patch.strike_window {
            next.ban.strike_window = v;
        }
        if let Some(v) = patch.non_tls_strikes {
            next.ban.non_tls_strikes = v;
        }
        if let Some(v) = patch.missing_sni_strikes {
            next.ban.missing_sni_strikes = v;
        }
        if let Some(v) = patch.foreign_sni_strikes {
            next.ban.foreign_sni_strikes = v;
        }
        if let Some(v) = patch.syn_flood_strikes {
            next.ban.syn_flood_strikes = v;
        }
        if let Some(v) = patch.stateless_syn_strikes {
            next.ban.stateless_syn_strikes = v;
        }
        if let Some(v) = patch.incomplete_ch_strikes {
            next.ban.incomplete_ch_strikes = v;
        }
        if let Some(v) = patch.allowed_sni_suffixes {
            next.ban.allowed_sni_suffixes = v;
        }
        if let Some(v) = patch.whitelist_cidrs {
            next.ban.whitelist_cidrs = v;
        }
        if let Some(v) = patch.cgnat_immunity_enabled {
            next.ban.cgnat_immunity_enabled = v;
        }
        if let Some(v) = patch.cgnat_immunity_ttl {
            next.ban.cgnat_immunity_ttl = v;
        }
        if let Some(v) = patch.ttl_paws_decoy {
            next.desync.ttl_paws_decoy = v;
        }
        if let Some(v) = patch.anti_prober_cloaking {
            next.desync.anti_prober_cloaking = v;
        }
        if let Some(v) = patch.micro_pacing_enabled {
            next.desync.micro_pacing_enabled = v;
        }
        if let Some(v) = patch.micro_pace_min_us {
            next.desync.micro_pace_min_us = v;
        }
        if let Some(v) = patch.micro_pace_max_us {
            next.desync.micro_pace_max_us = v;
        }
        if let Some(v) = patch.quic_mode {
            next.quic.mode = v;
        }
        if let Some(v) = patch.quic_decoy_enabled {
            next.quic.decoy_enabled = v;
        }
        if let Some(v) = patch.alerts_enabled {
            next.alerts.enabled = v;
        }
        if let Some(v) = patch.telegram_bot_token
            && v != "***"
        {
            next.alerts.telegram_bot_token = (!v.trim().is_empty()).then_some(v.trim().to_string());
        }
        if let Some(v) = patch.telegram_chat_id {
            next.alerts.telegram_chat_id = (!v.trim().is_empty()).then_some(v.trim().to_string());
        }
        if let Some(v) = patch.webhook_url {
            next.alerts.webhook_url = (!v.trim().is_empty()).then_some(v.trim().to_string());
        }
        if let Some(v) = patch.alerts_cooldown_secs {
            next.alerts.cooldown_secs = v.max(15);
        }
        if let Some(v) = patch.alert_on_threat {
            next.alerts.alert_on_threat = v;
        }
        if let Some(v) = patch.alert_on_rst_wave {
            next.alerts.alert_on_rst_wave = v;
        }
        if let Some(v) = patch.alert_on_autoban {
            next.alerts.alert_on_autoban = v;
        }
        if let Some(v) = patch.forensics_enabled {
            next.forensics.enabled = v;
        }
        if let Some(v) = patch.forensics_max_disk_mb {
            next.forensics.max_disk_mb = v.clamp(4, 65_536);
        }
        if let Some(v) = patch.forensics_ok_sample_rate {
            next.forensics.ok_sample_rate = v.clamp(1, 10_000);
        }
        if let Some(v) = patch.forensics_segment_rotate_secs {
            next.forensics.segment_rotate_secs = v.clamp(10, 86_400);
        }
        if let Some(v) = patch.forensics_segment_max_mb {
            next.forensics.segment_max_mb = v.clamp(1, 512);
        }
        next.validate()?;
        *self = next;
        Ok(())
    }
}

/// Validates alert/Telegram target URLs against `curl --config -` newline/directive injection,
/// non-HTTP(S) schemes (`file://`, `gopher://`, `dict://`), userinfo `@` tricks, and cloud metadata / link-local SSRF.
pub fn validate_alert_target_url(raw: &str) -> Result<(), String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 2048 {
        return Err("alert target URL must be 1..=2048 chars".into());
    }
    if url != raw || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("alert target URL must not contain whitespace or control characters".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "alert target URL must start with https:// or http://".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("alert target URL contains invalid host or userinfo `@`".into());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_lc = host.to_ascii_lowercase();
    if host_lc.is_empty()
        || host_lc == "0.0.0.0"
        || host_lc == "::"
        || host_lc == "metadata.google.internal"
        || host_lc.starts_with("169.254.")
        || host_lc.starts_with("fe80:")
    {
        return Err(format!(
            "alert target host `{host}` is forbidden (link-local / cloud metadata SSRF guard)"
        ));
    }
    Ok(())
}

pub fn validate_telegram_bot_token(raw: &str) -> Result<(), String> {
    let tok = raw.trim();
    if tok.is_empty()
        || tok.len() > 128
        || tok != raw
        || !tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
    {
        return Err("telegram_bot_token contains invalid characters or whitespace".into());
    }
    Ok(())
}

pub fn validate_telegram_chat_id(raw: &str) -> Result<(), String> {
    let chat = raw.trim();
    if chat.is_empty()
        || chat.len() > 64
        || chat != raw
        || !chat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@'))
    {
        return Err("telegram_chat_id contains invalid characters".into());
    }
    Ok(())
}

/// Parses a ban TTL string where `"0"`, `"0s"`, or `"permanent"` denotes an indefinite (`0` sec) ban.
pub fn parse_ban_ttl_secs(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if matches!(
        t.to_ascii_lowercase().as_str(),
        "0" | "0s" | "perm" | "permanent" | "forever"
    ) {
        return Ok(0);
    }
    Ok(parse_duration_str(t)?.as_secs())
}

pub fn parse_duration_str(s: &str) -> Result<Duration, String> {
    let trimmed = s.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        let v: u64 = ms
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{s}`"))?;
        return Ok(Duration::from_millis(v.max(1)));
    }
    if let Some(sec) = trimmed.strip_suffix('s') {
        let v: u64 = sec
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{s}`"))?;
        return Ok(Duration::from_secs(v.max(1)));
    }
    if let Some(min) = trimmed.strip_suffix('m') {
        let v: u64 = min
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{s}`"))?;
        return Ok(Duration::from_secs(v.max(1) * 60));
    }
    if let Some(hr) = trimmed.strip_suffix('h') {
        let v: u64 = hr
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{s}`"))?;
        return Ok(Duration::from_secs(v.max(1) * 3600));
    }
    if let Some(days) = trimmed.strip_suffix('d') {
        let v: u64 = days
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{s}`"))?;
        return Ok(Duration::from_secs(v.max(1) * 86_400));
    }
    let v: u64 = trimmed
        .parse()
        .map_err(|_| format!("invalid duration `{s}` (expected e.g. 15s, 1m, 24h, 7d)"))?;
    Ok(Duration::from_secs(v.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_yaml_spec_compatibility_and_validation() {
        let spec_yaml = r#"
log_level: "info"
nfqueue:
  queue_num: 200
  max_queue_len: 4096
  netlink_rcvbuf_bytes: 4194304
  fail_open: true
  fwmark: 0x40000000
  ct_bypass_mark: 0x00040000
  packet_ceiling: 32
targets:
  ips:
    - "172.28.0.10"
  ports:
    - 443
  internal_bypass_cidrs:
    - "172.28.0.0/16"
  exclude_ifaces:
    - "tailscale0"
    - "wg0"
syn_limiter:
  enabled: true
  rate_per_minute: 45
  burst: 4
  entry_timeout: "1m"
desync:
  sni_domains:
    - "example.com"
  synack_window: 1200
  clamped_ack_window: 2
  hole_start: 100
  hole_end: 200
  flow_ttl: "15s"
  max_flows: 65536
observability:
  listen: "127.0.0.1:9104"
"#;
        let mut cfg = AppConfig::parse_str(spec_yaml, Some("yaml")).expect("valid spec YAML");
        assert_eq!(cfg.nfqueue.queue_num, 200);
        assert_eq!(cfg.flow_ttl_duration(), Duration::from_secs(15));
        assert_eq!(cfg.rst_guard_ttl_duration(), Duration::from_secs(3600));
        assert_eq!(
            parse_duration_str("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_duration_str("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration_str("30").unwrap(), Duration::from_secs(30));

        // Test runtime patch validation
        cfg.apply_patch(RuntimeConfigPatch {
            strategy: Some(StrategyMode::DualHole),
            synack_window_min: Some(18),
            synack_window_max: Some(54),
            two_stage_split: Some(true),
            desync_server_hello: Some(true),
            ..Default::default()
        })
        .expect("patch should apply");
        assert_eq!(cfg.desync.strategy, StrategyMode::DualHole);

        // Zero clamped_ack_window must be rejected (Zero-Window Probe hazard)
        let err = cfg.apply_patch(RuntimeConfigPatch {
            clamped_ack_window: Some(0),
            ..Default::default()
        });
        assert!(err.is_err());

        // Overlapping marks must be rejected
        let mut bad = cfg.clone();
        bad.nfqueue.ct_bypass_mark = bad.nfqueue.fwmark;
        assert!(bad.validate().is_err());
    }
}
