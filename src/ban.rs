use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::{AppConfig, BanConfig};
use crate::packet::TcpOsClass;
use crate::tls::sni_matches_domain;

const IP_BAN_SHARDS: usize = 32;
const IP_BAN_SLOTS_PER_SHARD: usize = 64; // 2,048 active single-IP slots
const MAX_CIDR_BANS: usize = 256;
const MAX_WHITELIST_NETS: usize = 64;
const SUSPECT_SHARDS: usize = 16;
const SUSPECT_SLOTS_PER_SHARD: usize = 32; // 512 scanner radar slots
const MAX_SNI_STATS: usize = 128;

struct FastClockAnchor {
    boot: Instant,
    base_unix_ms: AtomicU64,
    ticks: AtomicU64,
}

static FAST_CLOCK: OnceLock<FastClockAnchor> = OnceLock::new();

#[inline]
fn raw_system_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Zero-syscall monotonic-anchored Unix millisecond clock (`99.998%` vDSO monotonic reads,
/// re-anchoring against NTP wall-clock once every `65,536` calls so wall-clock drift stays `< 1 ms`).
#[inline]
pub fn now_unix_ms() -> u64 {
    let anchor = FAST_CLOCK.get_or_init(|| FastClockAnchor {
        boot: Instant::now(),
        base_unix_ms: AtomicU64::new(raw_system_unix_ms()),
        ticks: AtomicU64::new(0),
    });
    let elapsed_ms = anchor.boot.elapsed().as_millis() as u64;
    let tick = anchor.ticks.fetch_add(1, Ordering::Relaxed);
    if (tick & 0xFFFF) == 0xFFFF {
        let sys_now = raw_system_unix_ms();
        if sys_now >= elapsed_ms {
            anchor
                .base_unix_ms
                .store(sys_now - elapsed_ms, Ordering::Relaxed);
            return sys_now;
        }
    }
    anchor
        .base_unix_ms
        .load(Ordering::Relaxed)
        .saturating_add(elapsed_ms)
}

#[inline]
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

#[inline]
fn fnv1a_ip(ip: IpAddr) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    match ip {
        IpAddr::V4(v4) => {
            for &b in &v4.octets() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for &b in &v6.octets() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    h as usize
}

/// Zero-allocation IPv4 / IPv6 host or CIDR network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { net: u32, mask: u32, prefix: u8 },
    V6 { net: u128, mask: u128, prefix: u8 },
}

impl IpNet {
    pub fn from_host_ip(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => Self::V4 {
                net: u32::from(v4),
                mask: u32::MAX,
                prefix: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                net: u128::from(v6),
                mask: u128::MAX,
                prefix: 128,
            },
        }
    }

    pub fn parse(raw: &str) -> Result<(Self, bool), String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty IP/CIDR target".into());
        }
        if let Some((addr_part, pref_part)) = s.split_once('/') {
            let ip: IpAddr = addr_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP address in `{s}`"))?;
            let p: u8 = pref_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in `{s}`"))?;
            match canonical_ip(ip) {
                IpAddr::V4(v4) => {
                    if p > 32 {
                        return Err(format!("IPv4 prefix /{p} out of range (0..32)"));
                    }
                    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                    let net = u32::from(v4) & mask;
                    Ok((
                        Self::V4 {
                            net,
                            mask,
                            prefix: p,
                        },
                        p < 32,
                    ))
                }
                IpAddr::V6(v6) => {
                    if p > 128 {
                        return Err(format!("IPv6 prefix /{p} out of range (0..128)"));
                    }
                    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                    let net = u128::from(v6) & mask;
                    Ok((
                        Self::V6 {
                            net,
                            mask,
                            prefix: p,
                        },
                        p < 128,
                    ))
                }
            }
        } else {
            let ip: IpAddr = s.parse().map_err(|_| format!("invalid IP or CIDR `{s}`"))?;
            Ok((Self::from_host_ip(ip), false))
        }
    }

    #[inline]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, canonical_ip(ip)) {
            (Self::V4 { net, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }

    #[inline]
    pub fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    net: n1, mask: m1, ..
                },
                Self::V4 {
                    net: n2, mask: m2, ..
                },
            ) => {
                let common = m1 & m2;
                (n1 & common) == (n2 & common)
            }
            (
                Self::V6 {
                    net: n1, mask: m1, ..
                },
                Self::V6 {
                    net: n2, mask: m2, ..
                },
            ) => {
                let common = m1 & m2;
                (n1 & common) == (n2 & common)
            }
            _ => false,
        }
    }

    pub fn host_ip(self) -> Option<IpAddr> {
        match self {
            Self::V4 {
                net, prefix: 32, ..
            } => Some(IpAddr::V4(Ipv4Addr::from(net))),
            Self::V6 {
                net, prefix: 128, ..
            } => Some(IpAddr::V6(Ipv6Addr::from(net))),
            _ => None,
        }
    }

    pub fn is_ipv6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { net, prefix, .. } => {
                let ip = Ipv4Addr::from(net);
                if prefix == 32 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
            Self::V6 { net, prefix, .. } => {
                let ip = Ipv6Addr::from(net);
                if prefix == 128 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanSource {
    Manual,
    AutoNonTls,
    AutoMissingSni,
    AutoForeignSni,
    AutoSynFlood,
    AutoStatelessSyn,
    AutoIncompleteTls,
    StaticConfig,
}

impl BanSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::AutoNonTls => "auto_non_tls",
            Self::AutoMissingSni => "auto_missing_sni",
            Self::AutoForeignSni => "auto_foreign_sni",
            Self::AutoSynFlood => "auto_syn_flood",
            Self::AutoStatelessSyn => "auto_stateless_syn",
            Self::AutoIncompleteTls => "auto_incomplete_tls",
            Self::StaticConfig => "static_config",
        }
    }

    pub const fn is_auto(self) -> bool {
        matches!(
            self,
            Self::AutoNonTls
                | Self::AutoMissingSni
                | Self::AutoForeignSni
                | Self::AutoSynFlood
                | Self::AutoStatelessSyn
                | Self::AutoIncompleteTls
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspectKind {
    NonTlsPayload,
    MissingOrIpSni,
    ForeignSni,
    SynFlood,
    StatelessSynScanner,
    IncompleteTlsDrip,
}

impl SuspectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonTlsPayload => "non_tls_payload",
            Self::MissingOrIpSni => "missing_or_ip_sni",
            Self::ForeignSni => "foreign_sni",
            Self::SynFlood => "syn_flood",
            Self::StatelessSynScanner => "stateless_syn_scanner",
            Self::IncompleteTlsDrip => "incomplete_tls_drip",
        }
    }

    pub const fn to_ban_source(self) -> BanSource {
        match self {
            Self::NonTlsPayload => BanSource::AutoNonTls,
            Self::MissingOrIpSni => BanSource::AutoMissingSni,
            Self::ForeignSni => BanSource::AutoForeignSni,
            Self::SynFlood => BanSource::AutoSynFlood,
            Self::StatelessSynScanner => BanSource::AutoStatelessSyn,
            Self::IncompleteTlsDrip => BanSource::AutoIncompleteTls,
        }
    }

    pub const fn default_reason(self) -> &'static [u8] {
        match self {
            Self::NonTlsPayload => b"Auto-ban: non-TLS scanner/garbage on :443",
            Self::MissingOrIpSni => b"Auto-ban: direct-IP TLS scanner (no SNI)",
            Self::ForeignSni => b"Auto-ban: unrecognized foreign SNI probe",
            Self::SynFlood => b"Auto-ban: rapid TCP SYN burst fanout",
            Self::StatelessSynScanner => {
                b"Auto-ban: stateless raw-SYN scanner (masscan/zmap TTL signature)"
            }
            Self::IncompleteTlsDrip => {
                b"Auto-ban: drip/slowloris incomplete TLS ClientHello probe (H18)"
            }
        }
    }

    pub const fn threshold(self, cfg: &BanConfig) -> u16 {
        match self {
            Self::NonTlsPayload => cfg.non_tls_strikes,
            Self::MissingOrIpSni => cfg.missing_sni_strikes,
            Self::ForeignSni => cfg.foreign_sni_strikes,
            Self::SynFlood => cfg.syn_flood_strikes,
            Self::StatelessSynScanner => cfg.stateless_syn_strikes,
            Self::IncompleteTlsDrip => cfg.incomplete_ch_strikes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SniRouteMode {
    Desync,
    FastPath,
    Foreign,
}

impl SniRouteMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desync => "desync",
            Self::FastPath => "fastpath",
            Self::Foreign => "foreign",
        }
    }
}

#[derive(Clone, Copy)]
struct IpBanSlot {
    active: bool,
    ip: IpAddr,
    source: BanSource,
    created_unix_ms: u64,
    expires_unix_ms: u64, // 0 = permanent
    dropped_packets: u64,
    reason_len: u8,
    reason_bytes: [u8; 64],
}

impl Default for IpBanSlot {
    fn default() -> Self {
        Self {
            active: false,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            source: BanSource::Manual,
            created_unix_ms: 0,
            expires_unix_ms: 0,
            dropped_packets: 0,
            reason_len: 0,
            reason_bytes: [0u8; 64],
        }
    }
}

#[derive(Clone, Copy)]
struct CidrBanSlot {
    active: bool,
    net: IpNet,
    source: BanSource,
    created_unix_ms: u64,
    expires_unix_ms: u64,
    dropped_packets: u64,
    reason_len: u8,
    reason_bytes: [u8; 64],
}

impl Default for CidrBanSlot {
    fn default() -> Self {
        Self {
            active: false,
            net: IpNet::V4 {
                net: 0,
                mask: u32::MAX,
                prefix: 32,
            },
            source: BanSource::Manual,
            created_unix_ms: 0,
            expires_unix_ms: 0,
            dropped_packets: 0,
            reason_len: 0,
            reason_bytes: [0u8; 64],
        }
    }
}

struct WhitelistTable {
    nets: [IpNet; MAX_WHITELIST_NETS],
    count: usize,
}

impl Default for WhitelistTable {
    fn default() -> Self {
        Self {
            nets: [IpNet::V4 {
                net: 0,
                mask: u32::MAX,
                prefix: 32,
            }; MAX_WHITELIST_NETS],
            count: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct SuspectSlot {
    active: bool,
    ip: IpAddr,
    kind: SuspectKind,
    strikes: u16,
    first_seen_ms: u64,
    last_seen_ms: u64,
    sample_len: u8,
    sample_bytes: [u8; 48],
}

impl Default for SuspectSlot {
    fn default() -> Self {
        Self {
            active: false,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            kind: SuspectKind::NonTlsPayload,
            strikes: 0,
            first_seen_ms: 0,
            last_seen_ms: 0,
            sample_len: 0,
            sample_bytes: [0u8; 48],
        }
    }
}

#[derive(Clone, Copy)]
struct SniStatSlot {
    active: bool,
    domain_len: u8,
    domain_bytes: [u8; 64],
    mode: SniRouteMode,
    handshakes: u64,
    h2_count: u64,
    last_seen_unix_ms: u64,
}

impl Default for SniStatSlot {
    fn default() -> Self {
        Self {
            active: false,
            domain_len: 0,
            domain_bytes: [0u8; 64],
            mode: SniRouteMode::FastPath,
            handshakes: 0,
            h2_count: 0,
            last_seen_unix_ms: 0,
        }
    }
}

#[derive(Clone, Copy)]
enum NftSyncCmd {
    AddIp { ip: IpAddr, ttl_secs: u64 },
    DelIp { ip: IpAddr },
    AddCidr { net: IpNet },
    DelCidr { net: IpNet },
    RehydrateAll,
    PersistOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedBanRecord {
    target: String,
    source: BanSource,
    reason: String,
    created_unix_ms: u64,
    expires_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BanEntryView {
    pub target: String,
    pub is_cidr: bool,
    pub source: &'static str,
    pub is_auto: bool,
    pub reason: String,
    pub created_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub remaining_secs: Option<u64>,
    pub dropped_packets: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
#[repr(u8)]
pub enum CgnatGeoHint {
    #[default]
    Unknown = 0,
    MobileCarrier = 1,
    HostingDatacenter = 2,
}

#[derive(Clone, Copy)]
struct CgnatProfileSlot {
    active: bool,
    ip: IpAddr,
    verified_handshakes: u16,
    two_way_handshakes: u16,
    os_mask: u8,
    ttl_mask: u16,
    ja4_mask: u32,
    geo_hint: CgnatGeoHint,
    expires_unix_ms: u64,
}

impl Default for CgnatProfileSlot {
    fn default() -> Self {
        Self {
            active: false,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            verified_handshakes: 0,
            two_way_handshakes: 0,
            os_mask: 0,
            ttl_mask: 0,
            ja4_mask: 0,
            geo_hint: CgnatGeoHint::Unknown,
            expires_unix_ms: 0,
        }
    }
}

impl CgnatProfileSlot {
    /// True ONLY when wire-level device diversity (or confirmed mobile carrier ASN) proves
    /// a real multi-subscriber Carrier-Grade NAT (CGNAT) and NEVER for datacenter/VPS/hosting IPs!
    /// For one-way `FastPath` ClientHello observations (`two_way_handshakes < 2`), requires genuine
    /// multi-OS TCP SYN stack diversity (`os_mask >= 2`) so a single host varying socket `IP_TTL`
    /// and TLS cipher lists cannot self-grant CGNAT immunity.
    #[inline]
    fn is_confirmed_cgnat(&self, now_ms: u64) -> bool {
        if !self.active || self.expires_unix_ms <= now_ms {
            return false;
        }
        // IPv6 never uses CGNAT; Datacenter / VPS / Cloud Hosting ASNs are strictly disqualified
        if !matches!(self.ip, IpAddr::V4(_)) || self.geo_hint == CgnatGeoHint::HostingDatacenter {
            return false;
        }
        if self.verified_handshakes < 2 {
            return false;
        }
        if self.geo_hint == CgnatGeoHint::MobileCarrier {
            return true;
        }
        if self.two_way_handshakes == 0 {
            return self.os_mask.count_ones() >= 2;
        }
        self.os_mask.count_ones() >= 2
            || self.ttl_mask.count_ones() >= 2
            || (self.ja4_mask.count_ones() >= 3 && self.verified_handshakes >= 4)
    }
}

/// Official bulk internet scanner networks (Censys, Shadowserver, BinaryEdge, Rapid7 Project Sonar).
pub const GLOBAL_SCANNER_CIDRS: &[(&str, &str)] = &[
    ("162.142.125.0/24", "Global Scanner: Censys"),
    ("167.94.138.0/24", "Global Scanner: Censys"),
    ("167.94.145.0/24", "Global Scanner: Censys"),
    ("167.94.146.0/24", "Global Scanner: Censys"),
    ("199.45.154.0/24", "Global Scanner: Censys"),
    ("199.45.155.0/24", "Global Scanner: Censys"),
    ("206.168.34.0/24", "Global Scanner: Censys"),
    ("64.62.156.0/24", "Global Scanner: Shadowserver"),
    ("64.62.197.0/24", "Global Scanner: Shadowserver"),
    ("74.82.47.0/24", "Global Scanner: Shadowserver"),
    ("184.105.139.0/24", "Global Scanner: Shadowserver"),
    ("184.105.247.0/24", "Global Scanner: Shadowserver"),
    ("216.218.206.0/24", "Global Scanner: Shadowserver"),
    ("71.6.135.0/24", "Global Scanner: Rapid7 Sonar"),
    ("71.6.146.0/24", "Global Scanner: Rapid7 Sonar"),
    ("71.6.158.0/24", "Global Scanner: Rapid7 Sonar"),
    ("71.6.165.0/24", "Global Scanner: Rapid7 Sonar"),
    ("71.6.167.0/24", "Global Scanner: Rapid7 Sonar"),
    ("80.82.77.0/24", "Global Scanner: Shodan / InternetCensus"),
    ("185.242.226.0/24", "Global Scanner: BinaryEdge"),
    ("198.235.24.0/24", "Global Scanner: Shodan"),
    ("205.210.31.0/24", "Global Scanner: Shodan"),
    ("192.241.128.0/17", "Global Scanner: Stretchoid"),
];

#[derive(Debug, Clone, Serialize)]
pub struct SuspectView {
    pub ip: String,
    pub kind: &'static str,
    pub strikes: u16,
    pub threshold: u16,
    pub sample: String,
    pub last_seen_unix_ms: u64,
    pub is_banned: bool,
    pub is_immune: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SniDomainStatView {
    pub domain: String,
    pub mode: &'static str,
    pub handshakes: u64,
    pub h2_count: u64,
    pub last_seen_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BansSnapshot {
    pub enabled: bool,
    pub auto_ban_enabled: bool,
    pub active_count: usize,
    pub human_immune_count: usize,
    pub auto_bans_total: u64,
    pub ban_drops_engine: u64,
    pub ban_drops_kernel: u64,
    pub active_bans: Vec<BanEntryView>,
    pub suspects: Vec<SuspectView>,
    pub sni_domains: Vec<SniDomainStatView>,
}

/// Zero-allocation hot-path IP/CIDR ban engine, CGNAT human immunity shield, scanner radar, and SNI matrix.
pub struct BanManager {
    enabled: AtomicBool,
    ip_shards: Box<[Mutex<[IpBanSlot; IP_BAN_SLOTS_PER_SHARD]>; IP_BAN_SHARDS]>,
    cidr_bans: Mutex<Box<[CidrBanSlot; MAX_CIDR_BANS]>>,
    cidr_active_count: AtomicUsize,
    whitelist: RwLock<WhitelistTable>,
    human_immunity: Box<[Mutex<[CgnatProfileSlot; SUSPECT_SLOTS_PER_SHARD]>; SUSPECT_SHARDS]>,
    suspects: Box<[Mutex<[SuspectSlot; SUSPECT_SLOTS_PER_SHARD]>; SUSPECT_SHARDS]>,
    sni_stats: Mutex<Box<[SniStatSlot; MAX_SNI_STATS]>>,
    nft_tx: Mutex<Option<SyncSender<NftSyncCmd>>>,
    pub auto_bans_total: AtomicU64,
    pub ban_drops_engine: AtomicU64,
}

impl BanManager {
    pub fn new(cfg: &AppConfig) -> Self {
        let ip_shards = Box::new(std::array::from_fn(|_| {
            Mutex::new([IpBanSlot::default(); IP_BAN_SLOTS_PER_SHARD])
        }));
        let cidr_bans = Mutex::new(Box::new([CidrBanSlot::default(); MAX_CIDR_BANS]));
        let human_immunity = Box::new(std::array::from_fn(|_| {
            Mutex::new([CgnatProfileSlot::default(); SUSPECT_SLOTS_PER_SHARD])
        }));
        let suspects = Box::new(std::array::from_fn(|_| {
            Mutex::new([SuspectSlot::default(); SUSPECT_SLOTS_PER_SHARD])
        }));
        let sni_stats = Mutex::new(Box::new([SniStatSlot::default(); MAX_SNI_STATS]));

        let mgr = Self {
            enabled: AtomicBool::new(cfg.ban.enabled),
            ip_shards,
            cidr_bans,
            cidr_active_count: AtomicUsize::new(0),
            whitelist: RwLock::new(WhitelistTable::default()),
            human_immunity,
            suspects,
            sni_stats,
            nft_tx: Mutex::new(None),
            auto_bans_total: AtomicU64::new(0),
            ban_drops_engine: AtomicU64::new(0),
        };
        mgr.sync_from_config(cfg);
        mgr.load_persisted(cfg);
        mgr
    }

    /// Synchronizes whitelist CIDRs, `enabled` toggle, and static `syn_limiter.block_cidrs` from `AppConfig`.
    pub fn sync_from_config(&self, cfg: &AppConfig) {
        self.enabled.store(cfg.ban.enabled, Ordering::Relaxed);

        let mut wl = WhitelistTable::default();
        let mut push_net = |net: IpNet| {
            if wl.count < MAX_WHITELIST_NETS && !wl.nets[..wl.count].contains(&net) {
                wl.nets[wl.count] = net;
                wl.count += 1;
            }
        };

        for &v4 in &cfg.targets.ips {
            push_net(IpNet::from_host_ip(IpAddr::V4(v4)));
        }
        for &v6 in &cfg.targets.ipv6_ips {
            push_net(IpNet::from_host_ip(IpAddr::V6(v6)));
        }
        for s in cfg
            .ban
            .whitelist_cidrs
            .iter()
            .chain(cfg.targets.internal_bypass_cidrs.iter())
            .chain(cfg.targets.internal_bypass_ipv6_cidrs.iter())
            .chain(cfg.syn_limiter.exclude_cidrs.iter())
            .chain(cfg.syn_limiter.exclude_ipv6_cidrs.iter())
        {
            if let Ok((net, _)) = IpNet::parse(s) {
                push_net(net);
            }
        }
        *self.whitelist.write().unwrap() = wl;

        // Reflect static `syn_limiter.block_cidrs` in the ban view so operators see them in one place
        let now = now_unix_ms();
        for s in cfg
            .syn_limiter
            .block_cidrs
            .iter()
            .chain(cfg.syn_limiter.block_ipv6_cidrs.iter())
        {
            if let Ok((net, is_cidr)) = IpNet::parse(s)
                && !self.is_net_whitelisted(net)
            {
                if let (false, Some(ip)) = (is_cidr, net.host_ip()) {
                    self.insert_ip_slot(
                        ip,
                        BanSource::StaticConfig,
                        b"Static block_cidrs (frontier.yaml)",
                        now,
                        0,
                        false,
                    );
                } else {
                    self.insert_cidr_slot(
                        net,
                        BanSource::StaticConfig,
                        b"Static block_cidrs (frontier.yaml)",
                        now,
                        0,
                        false,
                    );
                }
            }
        }
    }

    fn load_persisted(&self, cfg: &AppConfig) {
        let Some(ref path) = cfg.ban.persist_path else {
            return;
        };
        let p = Path::new(path);
        let Ok(raw) = fs::read_to_string(p) else {
            return;
        };
        let Ok(records) = serde_json::from_str::<Vec<PersistedBanRecord>>(&raw) else {
            warn!(path = %p.display(), "failed to parse persisted bans JSON; skipping");
            return;
        };
        let now = now_unix_ms();
        let mut loaded = 0usize;
        for rec in records {
            if rec.source == BanSource::StaticConfig {
                continue;
            }
            if rec.expires_unix_ms > 0 && rec.expires_unix_ms <= now {
                continue;
            }
            let Ok((net, is_cidr)) = IpNet::parse(&rec.target) else {
                continue;
            };
            if self.is_net_whitelisted(net) {
                continue;
            }
            if let (false, Some(ip)) = (is_cidr, net.host_ip()) {
                self.insert_ip_slot(
                    ip,
                    rec.source,
                    rec.reason.as_bytes(),
                    rec.created_unix_ms,
                    rec.expires_unix_ms,
                    false,
                );
            } else {
                self.insert_cidr_slot(
                    net,
                    rec.source,
                    rec.reason.as_bytes(),
                    rec.created_unix_ms,
                    rec.expires_unix_ms,
                    false,
                );
            }
            loaded += 1;
        }
        if loaded > 0 {
            info!(count = loaded, path = %p.display(), "restored persisted IP/CIDR bans");
        }
    }

    #[inline]
    pub fn is_ip_whitelisted(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        let wl = self.whitelist.read().unwrap();
        wl.nets.iter().take(wl.count).any(|n| n.contains(ip))
    }

    #[inline]
    fn is_net_whitelisted(&self, net: IpNet) -> bool {
        let wl = self.whitelist.read().unwrap();
        wl.nets.iter().take(wl.count).any(|n| n.overlaps(net))
    }

    /// Hot-path check (`0` heap allocations): returns `true` and increments drop counters if `ip` is banned.
    #[inline]
    pub fn is_banned_and_count(&self, raw_ip: IpAddr, now_ms: u64) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let ip = canonical_ip(raw_ip);
        let shard_idx = fnv1a_ip(ip) & (IP_BAN_SHARDS - 1);
        {
            let mut shard = self.ip_shards[shard_idx].lock().unwrap();
            for slot in shard.iter_mut() {
                if !slot.active {
                    continue;
                }
                if slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now_ms {
                    slot.active = false;
                    continue;
                }
                if slot.ip == ip {
                    slot.dropped_packets = slot.dropped_packets.saturating_add(1);
                    self.ban_drops_engine.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
        }

        if self.cidr_active_count.load(Ordering::Relaxed) > 0 {
            let mut cidrs = self.cidr_bans.lock().unwrap();
            for slot in cidrs.iter_mut() {
                if !slot.active {
                    continue;
                }
                if slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now_ms {
                    slot.active = false;
                    self.cidr_active_count.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                if slot.net.contains(ip) {
                    slot.dropped_packets = slot.dropped_packets.saturating_add(1);
                    self.ban_drops_engine.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
        }

        false
    }

    /// Read-only ban check (`0` heap allocations, does not increment drop counters).
    #[inline]
    pub fn is_banned_readonly(&self, raw_ip: IpAddr, now_ms: u64) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        let ip = canonical_ip(raw_ip);
        let shard_idx = fnv1a_ip(ip) & (IP_BAN_SHARDS - 1);
        {
            let shard = self.ip_shards[shard_idx].lock().unwrap();
            for slot in shard.iter() {
                if slot.active
                    && (slot.expires_unix_ms == 0 || slot.expires_unix_ms > now_ms)
                    && slot.ip == ip
                {
                    return true;
                }
            }
        }
        if self.cidr_active_count.load(Ordering::Relaxed) > 0 {
            let cidrs = self.cidr_bans.lock().unwrap();
            for slot in cidrs.iter() {
                if slot.active
                    && (slot.expires_unix_ms == 0 || slot.expires_unix_ms > now_ms)
                    && slot.net.contains(ip)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluates whether a parsed `SNI` hostname is recognized by `sni_domains`, `bypass_sni_domains`,
    /// or `ban.allowed_sni_suffixes` (`0` heap allocations).
    #[inline]
    pub fn is_recognized_sni(host: &str, cfg: &AppConfig) -> bool {
        let h = host.trim().trim_end_matches('.');
        if h.is_empty() {
            return false;
        }
        if cfg
            .desync
            .sni_domains
            .iter()
            .any(|d| sni_matches_domain(h, d))
            || cfg
                .desync
                .bypass_sni_domains
                .iter()
                .any(|d| sni_matches_domain(h, d))
        {
            return true;
        }
        for suf in &cfg.ban.allowed_sni_suffixes {
            let s = suf.trim().trim_start_matches("*.").trim_start_matches('.');
            if s.is_empty() {
                continue;
            }
            if s == "*" || h.eq_ignore_ascii_case(s) {
                return true;
            }
            if h.len() > s.len() + 1 {
                let dot_pos = h.len() - s.len() - 1;
                if h.as_bytes()[dot_pos] == b'.' && h[dot_pos + 1..].eq_ignore_ascii_case(s) {
                    return true;
                }
            }
        }
        false
    }

    /// Hot-path per-SNI domain telemetry recorder (`0` heap allocations).
    #[inline]
    pub fn record_sni_hit(&self, sni: Option<&str>, mode: SniRouteMode, has_h2: bool, now_ms: u64) {
        let raw_name = match sni {
            Some(h) if !h.is_empty() => h.as_bytes(),
            _ => b"<no-sni>",
        };
        let mut norm = [0u8; 64];
        let len = raw_name.len().min(64);
        for i in 0..len {
            norm[i] = raw_name[i].to_ascii_lowercase();
        }

        let mut table = self.sni_stats.lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, slot) in table.iter_mut().enumerate() {
            if slot.active {
                if slot.domain_len as usize == len && slot.domain_bytes[..len] == norm[..len] {
                    slot.handshakes = slot.handshakes.saturating_add(1);
                    if has_h2 {
                        slot.h2_count = slot.h2_count.saturating_add(1);
                    }
                    slot.mode = mode;
                    slot.last_seen_unix_ms = now_ms;
                    return;
                }
                if slot.last_seen_unix_ms < oldest_ts {
                    oldest_ts = slot.last_seen_unix_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        table[target] = SniStatSlot {
            active: true,
            domain_len: len as u8,
            domain_bytes: norm,
            mode,
            handshakes: 1,
            h2_count: u64::from(has_h2),
            last_seen_unix_ms: now_ms,
        };
    }

    /// Upgrades an existing `SniStatSlot` with an `ALPN h2` hit when TCP Segment 2+ of a
    /// truncated post-quantum `ClientHello` reveals `h2` without double-counting `handshakes`.
    #[inline]
    pub fn upgrade_sni_h2_hit(&self, sni: Option<&str>) {
        let raw_name = match sni {
            Some(h) if !h.is_empty() => h.as_bytes(),
            _ => b"<no-sni>",
        };
        let mut norm = [0u8; 64];
        let len = raw_name.len().min(64);
        for i in 0..len {
            norm[i] = raw_name[i].to_ascii_lowercase();
        }
        let mut table = self.sni_stats.lock().unwrap();
        for slot in table.iter_mut() {
            if slot.active
                && slot.domain_len as usize == len
                && slot.domain_bytes[..len] == norm[..len]
            {
                slot.h2_count = slot.h2_count.saturating_add(1);
                return;
            }
        }
    }

    /// Hot-path suspect strike recorder (`0` heap allocations).
    /// Returns `Some(BanSource)` when the strike threshold is reached and the IP is newly auto-banned.
    pub fn record_suspect_strike(
        &self,
        raw_ip: IpAddr,
        kind: SuspectKind,
        sample_raw: &[u8],
        cfg: &AppConfig,
        now_ms: u64,
    ) -> Option<BanSource> {
        let ip = canonical_ip(raw_ip);
        if self.is_ip_whitelisted(ip) {
            return None;
        }

        let mut sample_buf = [0u8; 48];
        let sample_len = format_payload_preview_noalloc(sample_raw, &mut sample_buf);
        let window_ms = cfg.strike_window_ms();

        let shard_idx = fnv1a_ip(ip) & (SUSPECT_SHARDS - 1);
        let strikes = {
            let mut shard = self.suspects[shard_idx].lock().unwrap();
            let mut found_strikes: Option<u16> = None;
            let mut free_idx: Option<usize> = None;
            let mut oldest_idx = 0usize;
            let mut oldest_ts = u64::MAX;

            for (idx, slot) in shard.iter_mut().enumerate() {
                if slot.active {
                    if slot.ip == ip {
                        if now_ms.saturating_sub(slot.last_seen_ms) > window_ms {
                            slot.strikes = 1;
                            slot.first_seen_ms = now_ms;
                        } else {
                            slot.strikes = slot.strikes.saturating_add(1);
                        }
                        slot.kind = kind;
                        slot.last_seen_ms = now_ms;
                        if sample_len > 0 {
                            slot.sample_bytes = sample_buf;
                            slot.sample_len = sample_len;
                        }
                        found_strikes = Some(slot.strikes);
                        break;
                    }
                    if slot.last_seen_ms < oldest_ts {
                        oldest_ts = slot.last_seen_ms;
                        oldest_idx = idx;
                    }
                } else if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            }

            if let Some(st) = found_strikes {
                st
            } else {
                let target = free_idx.unwrap_or(oldest_idx);
                shard[target] = SuspectSlot {
                    active: true,
                    ip,
                    kind,
                    strikes: 1,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    sample_len,
                    sample_bytes: sample_buf,
                };
                1
            }
        };

        let threshold = kind.threshold(&cfg.ban);
        // CGNAT immunity applies ONLY to confirmed multi-subscriber CGNAT / mobile carrier gateways,
        // NEVER to SynFlood or excessive DoS (> 5x threshold), and NEVER to hosting/datacenter VPS IPs!
        let cgnat_immune = cfg.ban.cgnat_immunity_enabled
            && kind != SuspectKind::SynFlood
            && (threshold == 0 || strikes < threshold.saturating_mul(5))
            && self.has_human_immunity(ip, now_ms);
        if !cgnat_immune
            && cfg.ban.enabled
            && cfg.ban.auto_ban_enabled
            && threshold > 0
            && strikes >= threshold
        {
            let ttl_secs = cfg.auto_ban_ttl_secs();
            let expires_ms = if ttl_secs == 0 {
                0
            } else {
                now_ms.saturating_add(ttl_secs.saturating_mul(1000))
            };
            let source = kind.to_ban_source();
            let newly_added =
                self.insert_ip_slot(ip, source, kind.default_reason(), now_ms, expires_ms, true);
            if newly_added {
                self.auto_bans_total.fetch_add(1, Ordering::Relaxed);
                self.notify_nft(NftSyncCmd::AddIp { ip, ttl_secs });
                self.notify_nft(NftSyncCmd::PersistOnly);
                return Some(source);
            }
        }

        None
    }

    /// Records a verified completed bidirectional target TLS/QUIC handshake (`0` heap allocations)
    /// and updates multi-subscriber device diversity (`OS`, `TTL`, `JA4`) to detect real CGNAT gateways
    /// without false-flagging single VPS / datacenter hosts.
    #[inline]
    pub fn record_verified_handshake(
        &self,
        raw_ip: IpAddr,
        client_os: TcpOsClass,
        client_ttl: u8,
        ja4_bucket: u8,
        ttl_ms: u64,
        now_ms: u64,
    ) {
        self.record_handshake_observation(
            raw_ip, client_os, client_ttl, ja4_bucket, true, ttl_ms, now_ms,
        );
    }

    /// Records a one-way `FastPath` (`bypass_sni_domains`) recognized `ClientHello` (`0` heap allocations).
    /// Because `FastPath` hands off the flow to kernel `ct_bypass` before observing `ServerHello`,
    /// single-host `IP_TTL` / `JA4` rotation alone cannot unlock CGNAT immunity without genuine multi-OS
    /// TCP SYN stack diversity (`os_mask >= 2`) or confirmed `MobileCarrier` BGP intelligence.
    #[inline]
    pub fn record_fastpath_client_hello(
        &self,
        raw_ip: IpAddr,
        client_os: TcpOsClass,
        client_ttl: u8,
        ja4_bucket: u8,
        ttl_ms: u64,
        now_ms: u64,
    ) {
        self.record_handshake_observation(
            raw_ip, client_os, client_ttl, ja4_bucket, false, ttl_ms, now_ms,
        );
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn record_handshake_observation(
        &self,
        raw_ip: IpAddr,
        client_os: TcpOsClass,
        client_ttl: u8,
        ja4_bucket: u8,
        two_way: bool,
        ttl_ms: u64,
        now_ms: u64,
    ) {
        if ttl_ms == 0 || client_os == TcpOsClass::RawScanner {
            return;
        }
        let ip = canonical_ip(raw_ip);
        if !matches!(ip, IpAddr::V4(_)) {
            return;
        }
        let os_bit = match client_os {
            TcpOsClass::Apple => 1u8 << 0,
            TcpOsClass::Windows => 1u8 << 1,
            TcpOsClass::LinuxAndroid => 1u8 << 2,
            TcpOsClass::Unknown | TcpOsClass::RawScanner => 0u8,
        };
        let ttl_bit = if client_ttl > 0 {
            1u16 << (client_ttl & 15)
        } else {
            0u16
        };
        let ja4_bit = if ja4_bucket < 32 {
            1u32 << ja4_bucket
        } else {
            0u32
        };

        let expires = now_ms.saturating_add(ttl_ms);
        let shard_idx = fnv1a_ip(ip) & (SUSPECT_SHARDS - 1);
        let mut shard = self.human_immunity[shard_idx].lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_exp = u64::MAX;

        for (idx, slot) in shard.iter_mut().enumerate() {
            if slot.active && slot.expires_unix_ms <= now_ms {
                slot.active = false;
            }
            if slot.active {
                if slot.ip == ip {
                    slot.verified_handshakes = slot.verified_handshakes.saturating_add(1);
                    if two_way {
                        slot.two_way_handshakes = slot.two_way_handshakes.saturating_add(1);
                    }
                    slot.os_mask |= os_bit;
                    slot.ttl_mask |= ttl_bit;
                    slot.ja4_mask |= ja4_bit;
                    slot.expires_unix_ms = expires;
                    return;
                }
                if slot.expires_unix_ms < oldest_exp {
                    oldest_exp = slot.expires_unix_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let target = free_idx.unwrap_or(oldest_idx);
        shard[target] = CgnatProfileSlot {
            active: true,
            ip,
            verified_handshakes: 1,
            two_way_handshakes: u16::from(two_way),
            os_mask: os_bit,
            ttl_mask: ttl_bit,
            ja4_mask: ja4_bit,
            geo_hint: CgnatGeoHint::Unknown,
            expires_unix_ms: expires,
        };
    }

    /// Applies authoritative BGP/ASN `mobile` and `hosting` intelligence from `GeoIpResolver`.
    /// Disqualifies hosting/VPS IPs (e.g. Hetzner, DigitalOcean, dedicated cloud VPS) from CGNAT immunity
    /// and retroactively enforces auto-ban if the hosting IP already crossed scanner strike threshold!
    pub fn apply_geo_cgnat_hint(
        &self,
        raw_ip: IpAddr,
        is_mobile: bool,
        is_hosting: bool,
        cfg: &AppConfig,
        now_ms: u64,
    ) -> Option<BanSource> {
        let ip = canonical_ip(raw_ip);
        if !matches!(ip, IpAddr::V4(_)) || (!is_mobile && !is_hosting) {
            return None;
        }
        let hint = if is_hosting {
            CgnatGeoHint::HostingDatacenter
        } else {
            CgnatGeoHint::MobileCarrier
        };
        let ttl_ms = cfg.cgnat_immunity_ttl_ms().max(3_600_000);
        let expires = now_ms.saturating_add(ttl_ms);
        let shard_idx = fnv1a_ip(ip) & (SUSPECT_SHARDS - 1);
        {
            let mut shard = self.human_immunity[shard_idx].lock().unwrap();
            let mut free_idx: Option<usize> = None;
            let mut oldest_idx = 0usize;
            let mut oldest_exp = u64::MAX;
            let mut updated = false;

            for (idx, slot) in shard.iter_mut().enumerate() {
                if slot.active && slot.expires_unix_ms <= now_ms {
                    slot.active = false;
                }
                if slot.active {
                    if slot.ip == ip {
                        if is_hosting || slot.geo_hint != CgnatGeoHint::HostingDatacenter {
                            slot.geo_hint = hint;
                        }
                        slot.expires_unix_ms = slot.expires_unix_ms.max(expires);
                        updated = true;
                        break;
                    }
                    if slot.expires_unix_ms < oldest_exp {
                        oldest_exp = slot.expires_unix_ms;
                        oldest_idx = idx;
                    }
                } else if free_idx.is_none() {
                    free_idx = Some(idx);
                }
            }
            if !updated && is_hosting {
                let target = free_idx.unwrap_or(oldest_idx);
                shard[target] = CgnatProfileSlot {
                    active: true,
                    ip,
                    verified_handshakes: 0,
                    two_way_handshakes: 0,
                    os_mask: 0,
                    ttl_mask: 0,
                    ja4_mask: 0,
                    geo_hint: CgnatGeoHint::HostingDatacenter,
                    expires_unix_ms: expires,
                };
            }
        }

        if is_hosting && cfg.ban.enabled && cfg.ban.auto_ban_enabled && !self.is_ip_whitelisted(ip)
        {
            let pending_kind = {
                let shard = self.suspects[shard_idx].lock().unwrap();
                shard.iter().find_map(|s| {
                    if s.active && s.ip == ip && s.kind != SuspectKind::SynFlood {
                        let thr = s.kind.threshold(&cfg.ban);
                        if thr > 0 && s.strikes >= thr {
                            return Some(s.kind);
                        }
                    }
                    None
                })
            };
            if let Some(kind) = pending_kind {
                let ttl_secs = cfg.auto_ban_ttl_secs();
                let expires_ms = if ttl_secs == 0 {
                    0
                } else {
                    now_ms.saturating_add(ttl_secs.saturating_mul(1000))
                };
                let source = kind.to_ban_source();
                if self.insert_ip_slot(ip, source, kind.default_reason(), now_ms, expires_ms, true)
                {
                    self.auto_bans_total.fetch_add(1, Ordering::Relaxed);
                    self.notify_nft(NftSyncCmd::AddIp { ip, ttl_secs });
                    self.notify_nft(NftSyncCmd::PersistOnly);
                    return Some(source);
                }
            }
        }
        None
    }

    #[inline]
    pub fn has_human_immunity(&self, raw_ip: IpAddr, now_ms: u64) -> bool {
        let ip = canonical_ip(raw_ip);
        let shard_idx = fnv1a_ip(ip) & (SUSPECT_SHARDS - 1);
        let shard = self.human_immunity[shard_idx].lock().unwrap();
        for slot in shard.iter() {
            if slot.ip == ip && slot.is_confirmed_cgnat(now_ms) {
                return true;
            }
        }
        false
    }

    /// Loads the 23 curated Global Scanner CIDR blocks (Censys, Shodan, Shadowserver, BinaryEdge, Rapid7)
    /// directly into `@ban_cidrs` and persistent storage.
    pub fn load_global_scanner_cidrs(&self, now_ms: u64) -> usize {
        let mut loaded = 0usize;
        for &(cidr_str, label) in GLOBAL_SCANNER_CIDRS {
            if let Ok((net, _)) = IpNet::parse(cidr_str)
                && !self.is_net_whitelisted(net)
            {
                self.insert_cidr_slot(net, BanSource::Manual, label.as_bytes(), now_ms, 0, false);
                self.notify_nft(NftSyncCmd::AddCidr { net });
                loaded += 1;
            }
        }
        if loaded > 0 {
            self.notify_nft(NftSyncCmd::PersistOnly);
        }
        loaded
    }

    /// Manually bans an IPv4, IPv6, or CIDR target via API / Web UI.
    pub fn ban_manual(
        &self,
        target_raw: &str,
        ttl_secs: u64,
        reason: &str,
        now_ms: u64,
    ) -> Result<BanEntryView, String> {
        let (net, is_cidr) = IpNet::parse(target_raw)?;
        if self.is_net_whitelisted(net) {
            return Err(format!(
                "target `{net}` overlaps protected whitelist / VPN / internal network and cannot be banned"
            ));
        }

        let expires_ms = if ttl_secs == 0 {
            0
        } else {
            now_ms.saturating_add(ttl_secs.saturating_mul(1000))
        };
        let clean_reason = if reason.trim().is_empty() {
            "Manual operator ban"
        } else {
            reason.trim()
        };

        if let (false, Some(ip)) = (is_cidr, net.host_ip()) {
            self.insert_ip_slot(
                ip,
                BanSource::Manual,
                clean_reason.as_bytes(),
                now_ms,
                expires_ms,
                false,
            );
            self.notify_nft(NftSyncCmd::AddIp { ip, ttl_secs });
        } else {
            self.insert_cidr_slot(
                net,
                BanSource::Manual,
                clean_reason.as_bytes(),
                now_ms,
                expires_ms,
                false,
            );
            self.notify_nft(NftSyncCmd::AddCidr { net });
        }
        self.notify_nft(NftSyncCmd::PersistOnly);

        Ok(BanEntryView {
            target: net.to_string(),
            is_cidr,
            source: BanSource::Manual.as_str(),
            is_auto: false,
            reason: clean_reason.to_string(),
            created_unix_ms: now_ms,
            expires_unix_ms: expires_ms,
            remaining_secs: (ttl_secs > 0).then_some(ttl_secs),
            dropped_packets: 0,
        })
    }

    /// Removes an active IP or CIDR ban and resets any accumulated scanner strikes for that host.
    pub fn unban(&self, target_raw: &str) -> Result<bool, String> {
        let (net, is_cidr) = IpNet::parse(target_raw)?;
        let mut removed = false;

        if let (false, Some(ip)) = (is_cidr, net.host_ip()) {
            let shard_idx = fnv1a_ip(ip) & (IP_BAN_SHARDS - 1);
            {
                let mut shard = self.ip_shards[shard_idx].lock().unwrap();
                for slot in shard.iter_mut() {
                    if slot.active && slot.ip == ip {
                        if slot.source == BanSource::StaticConfig {
                            return Err(format!(
                                "`{ip}` is defined in static syn_limiter.block_cidrs in frontier.yaml"
                            ));
                        }
                        slot.active = false;
                        removed = true;
                    }
                }
            }
            let susp_idx = fnv1a_ip(ip) & (SUSPECT_SHARDS - 1);
            {
                let mut susp = self.suspects[susp_idx].lock().unwrap();
                for slot in susp.iter_mut() {
                    if slot.active && slot.ip == ip {
                        slot.active = false;
                    }
                }
            }
            self.notify_nft(NftSyncCmd::DelIp { ip });
        } else {
            let mut cidrs = self.cidr_bans.lock().unwrap();
            for slot in cidrs.iter_mut() {
                if slot.active && slot.net == net {
                    if slot.source == BanSource::StaticConfig {
                        return Err(format!(
                            "`{net}` is defined in static syn_limiter.block_cidrs in frontier.yaml"
                        ));
                    }
                    slot.active = false;
                    self.cidr_active_count.fetch_sub(1, Ordering::Relaxed);
                    removed = true;
                }
            }
            self.notify_nft(NftSyncCmd::DelCidr { net });
        }

        if removed {
            self.notify_nft(NftSyncCmd::PersistOnly);
        }
        Ok(removed)
    }

    /// Purges all automatic temporary/permanent bans while retaining manual & static bans.
    pub fn purge_auto_bans(&self) -> usize {
        let mut purged = 0usize;
        for shard_lock in self.ip_shards.iter() {
            let mut shard = shard_lock.lock().unwrap();
            for slot in shard.iter_mut() {
                if slot.active && slot.source.is_auto() {
                    slot.active = false;
                    purged += 1;
                }
            }
        }
        for susp_lock in self.suspects.iter() {
            let mut shard = susp_lock.lock().unwrap();
            for slot in shard.iter_mut() {
                slot.active = false;
            }
        }
        self.notify_nft(NftSyncCmd::RehydrateAll);
        self.notify_nft(NftSyncCmd::PersistOnly);
        purged
    }

    fn insert_ip_slot(
        &self,
        ip: IpAddr,
        source: BanSource,
        reason: &[u8],
        created_ms: u64,
        expires_ms: u64,
        only_if_absent: bool,
    ) -> bool {
        let mut rbuf = [0u8; 64];
        let rlen = reason.len().min(64);
        rbuf[..rlen].copy_from_slice(&reason[..rlen]);

        let shard_idx = fnv1a_ip(ip) & (IP_BAN_SHARDS - 1);
        let mut shard = self.ip_shards[shard_idx].lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, slot) in shard.iter_mut().enumerate() {
            if slot.active && slot.expires_unix_ms > 0 && slot.expires_unix_ms <= created_ms {
                slot.active = false;
            }
            if slot.active {
                if slot.ip == ip {
                    if only_if_absent {
                        return false;
                    }
                    slot.source = source;
                    slot.created_unix_ms = created_ms;
                    slot.expires_unix_ms = expires_ms;
                    slot.reason_len = rlen as u8;
                    slot.reason_bytes = rbuf;
                    return true;
                }
                if slot.source != BanSource::Manual
                    && slot.source != BanSource::StaticConfig
                    && slot.created_unix_ms < oldest_ts
                {
                    oldest_ts = slot.created_unix_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        shard[target] = IpBanSlot {
            active: true,
            ip,
            source,
            created_unix_ms: created_ms,
            expires_unix_ms: expires_ms,
            dropped_packets: 0,
            reason_len: rlen as u8,
            reason_bytes: rbuf,
        };
        true
    }

    fn insert_cidr_slot(
        &self,
        net: IpNet,
        source: BanSource,
        reason: &[u8],
        created_ms: u64,
        expires_ms: u64,
        only_if_absent: bool,
    ) -> bool {
        let mut rbuf = [0u8; 64];
        let rlen = reason.len().min(64);
        rbuf[..rlen].copy_from_slice(&reason[..rlen]);

        let mut cidrs = self.cidr_bans.lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, slot) in cidrs.iter_mut().enumerate() {
            if slot.active && slot.expires_unix_ms > 0 && slot.expires_unix_ms <= created_ms {
                slot.active = false;
                self.cidr_active_count.fetch_sub(1, Ordering::Relaxed);
            }
            if slot.active {
                if slot.net == net {
                    if only_if_absent {
                        return false;
                    }
                    slot.source = source;
                    slot.created_unix_ms = created_ms;
                    slot.expires_unix_ms = expires_ms;
                    slot.reason_len = rlen as u8;
                    slot.reason_bytes = rbuf;
                    return true;
                }
                if slot.created_unix_ms < oldest_ts {
                    oldest_ts = slot.created_unix_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        let target = free_idx.unwrap_or(oldest_idx);
        let was_active = cidrs[target].active;
        cidrs[target] = CidrBanSlot {
            active: true,
            net,
            source,
            created_unix_ms: created_ms,
            expires_unix_ms: expires_ms,
            dropped_packets: 0,
            reason_len: rlen as u8,
            reason_bytes: rbuf,
        };
        if !was_active {
            self.cidr_active_count.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    #[inline]
    fn notify_nft(&self, cmd: NftSyncCmd) {
        if let Ok(guard) = self.nft_tx.try_lock()
            && let Some(ref tx) = *guard
        {
            let _ = tx.try_send(cmd);
        }
    }

    pub fn active_ban_count(&self, now_ms: u64) -> usize {
        let mut total = 0usize;
        for shard_lock in self.ip_shards.iter() {
            let shard = shard_lock.lock().unwrap();
            for slot in shard.iter() {
                if slot.active && (slot.expires_unix_ms == 0 || slot.expires_unix_ms > now_ms) {
                    total += 1;
                }
            }
        }
        let cidrs = self.cidr_bans.lock().unwrap();
        for slot in cidrs.iter() {
            if slot.active && (slot.expires_unix_ms == 0 || slot.expires_unix_ms > now_ms) {
                total += 1;
            }
        }
        total
    }

    pub fn snapshot(&self, cfg: &BanConfig, ban_drops_kernel: u64, now_ms: u64) -> BansSnapshot {
        let mut active_bans = Vec::new();
        for shard_lock in self.ip_shards.iter() {
            let shard = shard_lock.lock().unwrap();
            for slot in shard.iter() {
                if !slot.active || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now_ms) {
                    continue;
                }
                let rem = if slot.expires_unix_ms == 0 {
                    None
                } else {
                    Some(slot.expires_unix_ms.saturating_sub(now_ms) / 1000)
                };
                active_bans.push(BanEntryView {
                    target: slot.ip.to_string(),
                    is_cidr: false,
                    source: slot.source.as_str(),
                    is_auto: slot.source.is_auto(),
                    reason: String::from_utf8_lossy(&slot.reason_bytes[..slot.reason_len as usize])
                        .into_owned(),
                    created_unix_ms: slot.created_unix_ms,
                    expires_unix_ms: slot.expires_unix_ms,
                    remaining_secs: rem,
                    dropped_packets: slot.dropped_packets,
                });
            }
        }

        {
            let cidrs = self.cidr_bans.lock().unwrap();
            for slot in cidrs.iter() {
                if !slot.active || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now_ms) {
                    continue;
                }
                let rem = if slot.expires_unix_ms == 0 {
                    None
                } else {
                    Some(slot.expires_unix_ms.saturating_sub(now_ms) / 1000)
                };
                active_bans.push(BanEntryView {
                    target: slot.net.to_string(),
                    is_cidr: true,
                    source: slot.source.as_str(),
                    is_auto: slot.source.is_auto(),
                    reason: String::from_utf8_lossy(&slot.reason_bytes[..slot.reason_len as usize])
                        .into_owned(),
                    created_unix_ms: slot.created_unix_ms,
                    expires_unix_ms: slot.expires_unix_ms,
                    remaining_secs: rem,
                    dropped_packets: slot.dropped_packets,
                });
            }
        }
        active_bans.sort_by_key(|a| std::cmp::Reverse(a.created_unix_ms));

        let mut suspects = Vec::new();
        for susp_lock in self.suspects.iter() {
            let shard = susp_lock.lock().unwrap();
            for slot in shard.iter() {
                if !slot.active {
                    continue;
                }
                suspects.push(SuspectView {
                    ip: slot.ip.to_string(),
                    kind: slot.kind.as_str(),
                    strikes: slot.strikes,
                    threshold: slot.kind.threshold(cfg),
                    sample: String::from_utf8_lossy(&slot.sample_bytes[..slot.sample_len as usize])
                        .into_owned(),
                    last_seen_unix_ms: slot.last_seen_ms,
                    is_banned: self.is_banned_readonly(slot.ip, now_ms),
                    is_immune: cfg.cgnat_immunity_enabled
                        && self.has_human_immunity(slot.ip, now_ms),
                });
            }
        }
        suspects.sort_by_key(|a| std::cmp::Reverse(a.last_seen_unix_ms));
        suspects.truncate(120);

        let mut human_immune_count = 0usize;
        for imm_lock in self.human_immunity.iter() {
            let shard = imm_lock.lock().unwrap();
            for slot in shard.iter() {
                if slot.is_confirmed_cgnat(now_ms) {
                    human_immune_count += 1;
                }
            }
        }

        let mut sni_domains = Vec::new();
        {
            let table = self.sni_stats.lock().unwrap();
            for slot in table.iter() {
                if !slot.active {
                    continue;
                }
                sni_domains.push(SniDomainStatView {
                    domain: String::from_utf8_lossy(&slot.domain_bytes[..slot.domain_len as usize])
                        .into_owned(),
                    mode: slot.mode.as_str(),
                    handshakes: slot.handshakes,
                    h2_count: slot.h2_count,
                    last_seen_unix_ms: slot.last_seen_unix_ms,
                });
            }
        }
        sni_domains.sort_by_key(|a| std::cmp::Reverse(a.handshakes));

        BansSnapshot {
            enabled: self.enabled.load(Ordering::Relaxed),
            auto_ban_enabled: cfg.auto_ban_enabled,
            active_count: active_bans.len(),
            human_immune_count,
            auto_bans_total: self.auto_bans_total.load(Ordering::Relaxed),
            ban_drops_engine: self.ban_drops_engine.load(Ordering::Relaxed),
            ban_drops_kernel,
            active_bans,
            suspects,
            sni_domains,
        }
    }

    fn write_persistence_file(&self, persist_path: Option<&str>) {
        let Some(path_str) = persist_path else {
            return;
        };
        let now = now_unix_ms();
        let mut out = Vec::new();
        for shard_lock in self.ip_shards.iter() {
            let shard = shard_lock.lock().unwrap();
            for slot in shard.iter() {
                if !slot.active
                    || slot.source == BanSource::StaticConfig
                    || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now)
                {
                    continue;
                }
                out.push(PersistedBanRecord {
                    target: slot.ip.to_string(),
                    source: slot.source,
                    reason: String::from_utf8_lossy(&slot.reason_bytes[..slot.reason_len as usize])
                        .into_owned(),
                    created_unix_ms: slot.created_unix_ms,
                    expires_unix_ms: slot.expires_unix_ms,
                });
            }
        }
        {
            let cidrs = self.cidr_bans.lock().unwrap();
            for slot in cidrs.iter() {
                if !slot.active
                    || slot.source == BanSource::StaticConfig
                    || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now)
                {
                    continue;
                }
                out.push(PersistedBanRecord {
                    target: slot.net.to_string(),
                    source: slot.source,
                    reason: String::from_utf8_lossy(&slot.reason_bytes[..slot.reason_len as usize])
                        .into_owned(),
                    created_unix_ms: slot.created_unix_ms,
                    expires_unix_ms: slot.expires_unix_ms,
                });
            }
        }

        let p = Path::new(path_str);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = format!("{path_str}.tmp");
        if let Ok(json) = serde_json::to_vec_pretty(&out)
            && fs::write(&tmp, json).is_ok()
        {
            let _ = fs::rename(&tmp, p);
        }
    }

    fn rehydrate_nft_sets(&self, nft_bin: &str, table: &str, has_v4: bool, has_v6: bool) {
        if has_v4 {
            let _ = Command::new(nft_bin)
                .args(["flush", "set", "ip", table, "ban_ips"])
                .output();
            let _ = Command::new(nft_bin)
                .args(["flush", "set", "ip", table, "ban_cidrs"])
                .output();
        }
        if has_v6 {
            let _ = Command::new(nft_bin)
                .args(["flush", "set", "ip6", table, "ban_ips"])
                .output();
            let _ = Command::new(nft_bin)
                .args(["flush", "set", "ip6", table, "ban_cidrs"])
                .output();
        }

        let now = now_unix_ms();
        for shard_lock in self.ip_shards.iter() {
            let shard = shard_lock.lock().unwrap();
            for slot in shard.iter() {
                if !slot.active
                    || slot.source == BanSource::StaticConfig
                    || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now)
                {
                    continue;
                }
                let ttl_secs = if slot.expires_unix_ms == 0 {
                    0
                } else {
                    (slot.expires_unix_ms.saturating_sub(now) / 1000).max(1)
                };
                apply_nft_add_ip(nft_bin, table, slot.ip, ttl_secs, has_v4, has_v6);
            }
        }

        let cidrs = self.cidr_bans.lock().unwrap();
        for slot in cidrs.iter() {
            if !slot.active
                || slot.source == BanSource::StaticConfig
                || (slot.expires_unix_ms > 0 && slot.expires_unix_ms <= now)
            {
                continue;
            }
            apply_nft_add_cidr(nft_bin, table, slot.net, has_v4, has_v6);
        }
    }

    /// Spawns the background worker that syncs bans into kernel `nftables` sets (`@ban_ips`, `@ban_cidrs`)
    /// and atomically persists `bans.json` off the zero-allocation packet thread.
    pub fn spawn_sync_worker(
        self: &Arc<Self>,
        cfg: &AppConfig,
        enable_nft: bool,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        self.spawn_sync_worker_with_bin(cfg, enable_nft, "nft".to_string(), shutdown)
    }

    /// Variant of [`Self::spawn_sync_worker`] accepting an injectable `nft` binary path for unprivileged integration tests.
    pub fn spawn_sync_worker_with_bin(
        self: &Arc<Self>,
        cfg: &AppConfig,
        enable_nft: bool,
        nft_bin: String,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<()> {
        let (tx, rx) = sync_channel::<NftSyncCmd>(1024);
        *self.nft_tx.lock().unwrap() = Some(tx);

        let mgr = Arc::clone(self);
        let table = cfg.nfqueue.table_name.clone();
        let has_v4 = enable_nft && !cfg.targets.ips.is_empty();
        let has_v6 = enable_nft && !cfg.targets.ipv6_ips.is_empty();
        let persist_path = cfg.ban.persist_path.clone();

        thread::Builder::new()
            .name("frontier-ban-sync".into())
            .spawn(move || {
                if enable_nft {
                    mgr.rehydrate_nft_sets(&nft_bin, &table, has_v4, has_v6);
                }
                let mut dirty_persist = false;
                while !shutdown.load(Ordering::Relaxed) {
                    match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(cmd) => {
                            mgr.handle_sync_cmd(
                                cmd,
                                &nft_bin,
                                &table,
                                has_v4,
                                has_v6,
                                &mut dirty_persist,
                            );
                            while let Ok(next_cmd) = rx.try_recv() {
                                mgr.handle_sync_cmd(
                                    next_cmd,
                                    &nft_bin,
                                    &table,
                                    has_v4,
                                    has_v6,
                                    &mut dirty_persist,
                                );
                            }
                            if dirty_persist {
                                mgr.write_persistence_file(persist_path.as_deref());
                                dirty_persist = false;
                            }
                        }
                        Err(_) => {
                            if dirty_persist {
                                mgr.write_persistence_file(persist_path.as_deref());
                                dirty_persist = false;
                            }
                        }
                    }
                }
                if dirty_persist {
                    mgr.write_persistence_file(persist_path.as_deref());
                }
            })
            .expect("spawn frontier-ban-sync thread")
    }

    fn handle_sync_cmd(
        &self,
        cmd: NftSyncCmd,
        nft_bin: &str,
        table: &str,
        has_v4: bool,
        has_v6: bool,
        dirty_persist: &mut bool,
    ) {
        match cmd {
            NftSyncCmd::AddIp { ip, ttl_secs } => {
                apply_nft_add_ip(nft_bin, table, ip, ttl_secs, has_v4, has_v6);
            }
            NftSyncCmd::DelIp { ip } => {
                apply_nft_del_ip(nft_bin, table, ip, has_v4, has_v6);
            }
            NftSyncCmd::AddCidr { net } => {
                apply_nft_add_cidr(nft_bin, table, net, has_v4, has_v6);
            }
            NftSyncCmd::DelCidr { net } => {
                apply_nft_del_cidr(nft_bin, table, net, has_v4, has_v6);
            }
            NftSyncCmd::RehydrateAll => {
                self.rehydrate_nft_sets(nft_bin, table, has_v4, has_v6);
            }
            NftSyncCmd::PersistOnly => {
                *dirty_persist = true;
            }
        }
    }
}

fn apply_nft_add_ip(
    nft_bin: &str,
    table: &str,
    ip: IpAddr,
    ttl_secs: u64,
    has_v4: bool,
    has_v6: bool,
) {
    let fam = match ip {
        IpAddr::V4(_) if has_v4 => "ip",
        IpAddr::V6(_) if has_v6 => "ip6",
        _ => return,
    };
    let elem = if ttl_secs > 0 {
        format!("{{ {ip} timeout {ttl_secs}s }}")
    } else {
        format!("{{ {ip} }}")
    };
    let _ = Command::new(nft_bin)
        .args(["add", "element", fam, table, "ban_ips", &elem])
        .output();
}

fn apply_nft_del_ip(nft_bin: &str, table: &str, ip: IpAddr, has_v4: bool, has_v6: bool) {
    let fam = match ip {
        IpAddr::V4(_) if has_v4 => "ip",
        IpAddr::V6(_) if has_v6 => "ip6",
        _ => return,
    };
    let elem = format!("{{ {ip} }}");
    let _ = Command::new(nft_bin)
        .args(["delete", "element", fam, table, "ban_ips", &elem])
        .output();
}

fn apply_nft_add_cidr(nft_bin: &str, table: &str, net: IpNet, has_v4: bool, has_v6: bool) {
    let fam = if net.is_ipv6() {
        if !has_v6 {
            return;
        }
        "ip6"
    } else {
        if !has_v4 {
            return;
        }
        "ip"
    };
    let elem = format!("{{ {net} }}");
    let _ = Command::new(nft_bin)
        .args(["add", "element", fam, table, "ban_cidrs", &elem])
        .output();
}

fn apply_nft_del_cidr(nft_bin: &str, table: &str, net: IpNet, has_v4: bool, has_v6: bool) {
    let fam = if net.is_ipv6() {
        if !has_v6 {
            return;
        }
        "ip6"
    } else {
        if !has_v4 {
            return;
        }
        "ip"
    };
    let elem = format!("{{ {net} }}");
    let _ = Command::new(nft_bin)
        .args(["delete", "element", fam, table, "ban_cidrs", &elem])
        .output();
}

/// Formats up to 48 bytes of printable ASCII or `0x...` hex preview into `out` with `0` heap allocations.
fn format_payload_preview_noalloc(src: &[u8], out: &mut [u8; 48]) -> u8 {
    if src.is_empty() {
        return 0;
    }
    let inspect_len = src.len().min(32);
    let printable_count = src[..inspect_len]
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || b == b'\r' || b == b'\n' || b == b'\t')
        .count();

    if printable_count * 4 >= inspect_len * 3 {
        let mut w = 0usize;
        for &b in &src[..src.len().min(48)] {
            if b == b'\r' || b == b'\n' || b == b'\t' {
                if w > 0 && out[w - 1] != b' ' && w < 48 {
                    out[w] = b' ';
                    w += 1;
                }
            } else if (0x20..=0x7e).contains(&b) {
                if w < 48 {
                    out[w] = b;
                    w += 1;
                }
            } else if w < 48 {
                out[w] = b'.';
                w += 1;
            }
            if w >= 48 {
                break;
            }
        }
        w as u8
    } else {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out[0] = b'0';
        out[1] = b'x';
        let mut w = 2usize;
        for &b in &src[..src.len().min(22)] {
            if w + 2 > 48 {
                break;
            }
            out[w] = HEX[(b >> 4) as usize];
            out[w + 1] = HEX[(b & 0x0f) as usize];
            w += 2;
        }
        w as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manual_ban_cidr_whitelist_guard_auto_ban_and_purge() {
        let mut cfg = AppConfig::default();
        cfg.ban.non_tls_strikes = 2;
        cfg.ban.missing_sni_strikes = 2;
        cfg.ban.foreign_sni_strikes = 2;
        let mgr = BanManager::new(&cfg);
        let now = 1_700_000_000_000u64;

        // 1. Whitelisted VPN / internal IPs can NEVER be banned manually or automatically
        assert!(mgr.ban_manual("10.0.0.2", 3600, "accidental", now).is_err());
        assert!(
            mgr.ban_manual("172.28.0.0/16", 3600, "accidental docker", now)
                .is_err()
        );
        assert!(
            mgr.record_suspect_strike(
                "10.0.0.5".parse().unwrap(),
                SuspectKind::NonTlsPayload,
                b"GET / HTTP/1.1",
                &cfg,
                now
            )
            .is_none()
        );

        // 2. Auto-ban on 2nd non-TLS garbage strike
        let scanner_ip: IpAddr = "45.155.205.99".parse().unwrap();
        assert!(!mgr.is_banned_and_count(scanner_ip, now));
        assert!(
            mgr.record_suspect_strike(
                scanner_ip,
                SuspectKind::NonTlsPayload,
                b"GET /env HTTP/1.1\r\nHost: 1.2.3.4",
                &cfg,
                now
            )
            .is_none()
        );
        assert!(!mgr.is_banned_and_count(scanner_ip, now));

        let trig = mgr.record_suspect_strike(
            scanner_ip,
            SuspectKind::NonTlsPayload,
            b"GET /.git/config HTTP/1.1",
            &cfg,
            now + 500,
        );
        assert_eq!(trig, Some(BanSource::AutoNonTls));
        assert!(mgr.is_banned_and_count(scanner_ip, now + 600));
        assert_eq!(mgr.ban_drops_engine.load(Ordering::Relaxed), 1);

        // 3. Manual CIDR ban matches any host in subnet
        mgr.ban_manual("185.220.101.0/24", 0, "Tor/Scanner range", now)
            .unwrap();
        assert!(mgr.is_banned_and_count("185.220.101.44".parse().unwrap(), now));
        assert!(!mgr.is_banned_and_count("185.220.102.1".parse().unwrap(), now));

        // 4. Recognized vs foreign SNI check
        assert!(BanManager::is_recognized_sni("example.com", &cfg));
        assert!(BanManager::is_recognized_sni("ws.example.com", &cfg));
        assert!(BanManager::is_recognized_sni("sub.example.com", &cfg));
        assert!(!BanManager::is_recognized_sni("censys-probe.invalid", &cfg));

        // 5. Purge auto-bans removes auto IP ban but preserves manual CIDR ban
        let purged = mgr.purge_auto_bans();
        assert_eq!(purged, 1);
        assert!(!mgr.is_banned_and_count(scanner_ip, now + 700));
        assert!(mgr.is_banned_and_count("185.220.101.44".parse().unwrap(), now));

        // 6. Unban manual CIDR
        assert!(mgr.unban("185.220.101.0/24").unwrap());
        assert!(!mgr.is_banned_and_count("185.220.101.44".parse().unwrap(), now));
    }
}
