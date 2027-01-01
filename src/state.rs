use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::config::QuicProfile;
use crate::packet::TcpOsClass;
use crate::polymorph::{ConcreteStrategy, HybridProfile, MicroKnobs};
use crate::tls::{Ja4Anatomy, MAX_TLS_TAIL_STITCH};

pub const NUM_SHARDS: usize = 16;
pub const PREFIX_BUF_CAP: usize = 256;
pub const SNI_BUF_CAP: usize = 48;

// Pre-3WHS `TCP SYN` zero-FP scanner anomaly flags (`H19`, `H20`, `H22`, `H23`)
pub const SYN_ANOM_OPTIONS: u8 = 1 << 0;
pub const SYN_ANOM_HARD_OPTIONS: u8 = 1 << 1;
pub const SYN_ANOM_WINDOW: u8 = 1 << 2;
pub const SYN_ANOM_IMPOSSIBLE_STACK: u8 = 1 << 3;
pub const SYN_ANOM_METRONOME: u8 = 1 << 4;

/// Fixed 38-byte dual-stack (IPv4 & IPv6) 4-tuple session key (`0` heap allocations on hot path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FlowKey {
    pub client_ip: [u8; 16],
    pub target_ip: [u8; 16],
    pub client_port: u16,
    pub target_port: u16,
    pub is_ipv6: bool,
}

impl FlowKey {
    #[inline]
    pub const fn new(
        client_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
        client_port: u16,
        target_port: u16,
    ) -> Self {
        let c = client_ip.octets();
        let t = target_ip.octets();
        Self {
            client_ip: [c[0], c[1], c[2], c[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            target_ip: [t[0], t[1], t[2], t[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            client_port,
            target_port,
            is_ipv6: false,
        }
    }

    #[inline]
    pub const fn from_ip(
        client_ip: IpAddr,
        target_ip: IpAddr,
        client_port: u16,
        target_port: u16,
    ) -> Self {
        match (client_ip, target_ip) {
            (IpAddr::V4(c), IpAddr::V4(t)) => Self::new(c, t, client_port, target_port),
            (IpAddr::V6(c), IpAddr::V6(t)) => Self {
                client_ip: c.octets(),
                target_ip: t.octets(),
                client_port,
                target_port,
                is_ipv6: true,
            },
            (IpAddr::V4(c), IpAddr::V6(t)) => Self {
                client_ip: c.to_ipv6_mapped().octets(),
                target_ip: t.octets(),
                client_port,
                target_port,
                is_ipv6: true,
            },
            (IpAddr::V6(c), IpAddr::V4(t)) => Self {
                client_ip: c.octets(),
                target_ip: t.to_ipv6_mapped().octets(),
                client_port,
                target_port,
                is_ipv6: true,
            },
        }
    }

    #[inline]
    pub const fn client_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.client_ip[0],
            self.client_ip[1],
            self.client_ip[2],
            self.client_ip[3],
        )
    }

    #[inline]
    pub const fn client_ip_addr(&self) -> IpAddr {
        if self.is_ipv6 {
            IpAddr::V6(Ipv6Addr::from_bits(u128::from_be_bytes(self.client_ip)))
        } else {
            IpAddr::V4(self.client_ipv4())
        }
    }

    /// Fast avalanche hash to select shard `0..16`.
    #[inline]
    pub const fn shard_index(&self) -> usize {
        let a0 = u32::from_ne_bytes([
            self.client_ip[0],
            self.client_ip[1],
            self.client_ip[2],
            self.client_ip[3],
        ]);
        let a3 = u32::from_ne_bytes([
            self.client_ip[12],
            self.client_ip[13],
            self.client_ip[14],
            self.client_ip[15],
        ]);
        let b0 = u32::from_ne_bytes([
            self.target_ip[0],
            self.target_ip[1],
            self.target_ip[2],
            self.target_ip[3],
        ]);
        let ports = ((self.client_port as u32) << 16) | (self.target_port as u32);
        let mut h = (a0 ^ a3.rotate_left(7)) ^ b0.rotate_left(13) ^ ports.wrapping_mul(0x9E37_79B9);
        h ^= h >> 16;
        (h as usize) & (NUM_SHARDS - 1)
    }
}

/// Compact per-handshake state stored only for the handshake phase of a connection.
#[derive(Debug, Clone, Copy)]
pub struct FlowState {
    /// Initial client sequence number (`ntohl(SYN+ACK.Ack)`).
    pub ack0: u32,
    /// Server's TCP Window Scale (`WSopt`) observed in `SYN+ACK` (unmodified on wire).
    pub wscale: u8,
    /// Client's TCP Window Scale (`WSopt`) observed in inbound `SYN` (H15 rwnd throttle detector).
    pub client_syn_wscale: u8,
    /// Client's IP TTL / IPv6 Hop Limit observed on `SYN` or first packet.
    pub client_ttl: u8,
    /// Passive L3/L4 OS fingerprint extracted from `TCP SYN` (H9).
    pub client_os: TcpOsClass,
    /// Bitmask of pre-3WHS `SYN` scanner signals (`SYN_ANOM_*`, `H19/H20/H22/H23`) evaluated at `ClientHello`.
    pub syn_anomaly_flags: u8,
    /// Compact 5-bit TLS JA4 / protocol bucket (`1..=16` TLS, `17` QUIC) for multi-subscriber CGNAT verification.
    pub ja4_bucket: u8,
    /// True if client's `TCP SYN` carried RFC 7323 Timestamps `TSopt` (H6).
    pub client_has_tsopt: bool,
    /// True if client's `TCP SYN` advertised `SACK_PERM` (H12).
    pub client_has_sack_perm: bool,
    /// Monotonic timestamp (`ms`) when server `SYN+ACK` was sent (H10).
    pub synack_sent_ms: u64,
    /// Measured L4 `SYN+ACK -> Client ACK` RTT in `ms` (`0` if unmeasured, H10).
    pub syn_rtt_ms: u16,
    /// Unscaled `SYN+ACK` TCP window advertised to client.
    pub synack_win: u16,
    /// Number of client bytes after `ack0` required before releasing ClientHello phase.
    pub release_offset: u32,
    /// Selected polymorphic slicing strategy for this handshake.
    pub strategy: ConcreteStrategy,
    /// Active 4-phase composable hybrid profile (`Inbound`, `ServerHello`, `Decoy`, `Post-HS`).
    pub hybrid: HybridProfile,
    /// Active dynamic micro-parameters (`SYN+ACK win`, RTT pace scale, shaping budget, decoy margin, frame profile).
    pub knobs: MicroKnobs,
    /// Start offset of excised hole (for stall detection).
    pub hole_start_offset: u16,
    /// True once the initial `ClientHello` matched a target SNI and entered desync.
    pub desynced: bool,
    /// True once any packet from client after `SYN+ACK` was observed.
    pub client_ack_seen: bool,
    /// True once Stage-2 scaled `ACK` window stepping across SNI was emitted.
    pub two_stage_done: bool,
    /// Multi-stage inbound client window cascade counter (`0 -> 1 -> 2`) for `WindowCascade`.
    pub cascade_stage: u8,
    /// True when `ClientHello` was fully ACKed and we await outbound `ServerHello` to desync it.
    pub awaiting_server_hello: bool,
    /// True after `ServerHello` while shaping the initial `Server -> Client` downstream WebSocket/TLS burst.
    pub shaping_outbound: bool,
    /// Cumulative post-handshake outbound bytes shaped on this connection.
    pub shaped_outbound_bytes: u32,
    /// Cumulative post-handshake outbound data packets observed on this connection.
    pub shaped_outbound_pkts: u16,
    /// Highest outbound server TCP sequence number seen during `shaping_outbound` (H7).
    pub out_max_seq_end: u32,
    /// True once `out_max_seq_end` has been initialized during `shaping_outbound` (H7).
    pub out_seq_base_set: bool,
    /// Consecutive unacknowledged server TCP retransmissions during `shaping_outbound` (H7).
    pub shaping_retransmits: u8,
    /// Count of identical sequence retransmissions at `hole_start_offset`.
    pub hole_retransmits: u8,
    /// Number of clamped empty ACKs emitted on this handshake (safety valve against infinite clamp).
    pub clamped_acks: u8,
    /// Consecutive suspiciously clamped inbound client receive windows when `client_syn_wscale >= 6` (H15).
    pub rwnd_clamp_hits: u8,
    /// Highest outbound server TCP sequence byte transmitted on this flow (`SND.NXT`, H16).
    pub server_max_snd_nxt: u32,
    /// True once `server_max_snd_nxt` is initialized from server `SYN+ACK` (H16).
    pub server_seq_tracked: bool,
    /// True once `H16` (`ack_ahead_of_snd_nxt`) has already been reported on this flow.
    pub ack_ahead_flagged: bool,
    /// Monotonic timestamp (`ms`) when our last TTL/PAWS decoy was injected on this flow (H14).
    pub last_decoy_sent_ms: u64,
    /// IP TTL used on the last injected decoy segment (H14).
    pub decoy_ttl_sent: u8,
    /// Real client IP (may come from inbound PROXY v1/v2 header if behind an upstream relay).
    pub real_client_ip: IpAddr,
    /// Creation timestamp in monotonic milliseconds.
    pub created_ms: u64,
    /// Monotonic timestamp (`ms`) when the TLS handshake completed (`0` while pre-ServerHello).
    pub hs_completed_ms: u64,
    /// Declared full TLS record size (`5 + record_len`) when known across split segments.
    pub tls_total_hint: u16,
    /// Stream offset where the next TLS extension begins (allows skipping 1216B PQ `key_share` across segments).
    pub tls_next_ext_offset: u16,
    /// Stream offset where the TLS extensions block ends.
    pub tls_ext_end_offset: u16,
    /// Partial JA4 TLS anatomy accumulated across multi-segment `ClientHello` fragments (`0` heap allocations).
    pub partial_ja4: Ja4Anatomy,
    /// Trailing `1..=31` bytes of a split extension header or compact metadata extension (`ALPN`) at the end of Segment 1.
    pub tail_ext_hdr: [u8; MAX_TLS_TAIL_STITCH],
    /// Length (`0..=31`) of `tail_ext_hdr`.
    pub tail_ext_hdr_len: u8,
    /// True when a recognized `FastPath` (`bypass_sni_domains`) truncated PQ `ClientHello` awaits Segment 2 for `ALPN h2`.
    pub fastpath_awaiting_tail: bool,
    /// True when a long-lived (`10+ min`) session finished its current morphed burst and coasts zero-copy (`Accept`).
    pub coasting_after_burst: bool,
    /// Current dynamic non-stationary profile/PSD drift epoch index (`0, 1, 2, ...`).
    pub drift_epoch: u16,
    /// Number of dynamic long-session re-morph pulses triggered after initial post-handshake burst.
    pub remorph_pulses: u16,
    /// Aperiodic idle quiet-gap threshold (`ms`, `1500..=5200`) before an `Idle -> Burst` transition triggers a morphed pulse.
    pub idle_remorph_gap_ms: u16,
    /// Cumulative `shaped_outbound_bytes` threshold at which the next aperiodic intra-flow epoch shift fires.
    pub next_epoch_at_bytes: u32,
    /// Monotonic timestamp (`ms`) at which the next time-driven aperiodic epoch shift fires.
    pub next_epoch_at_ms: u64,
    /// Remaining zero-copy coasting byte allowance (`278..=933 KiB`) before a stochastic morphed volume pulse fires.
    pub coast_bytes_remaining: u32,
    /// Byte budget (`18..=45 KiB`) of the currently active re-morph pulse (`remorph_pulses > 0`).
    pub active_pulse_budget_bytes: u32,
    /// Packet budget (`14..=32`) of the currently active re-morph pulse (`remorph_pulses > 0`).
    pub active_pulse_budget_pkts: u16,
    /// Monotonic timestamp (`ms`) of the most recent outbound data packet on this session.
    pub last_outbound_data_ms: u64,
    /// Outbound bytes shaped within the current re-morph pulse.
    pub pulse_shaped_bytes: u32,
    /// Outbound packets shaped within the current re-morph pulse.
    pub pulse_shaped_pkts: u16,
    /// Number of initial TLS/PROXY prefix bytes buffered from multi-stage window splits (`<= 256B`).
    pub prefix_len: u16,
    /// Inline zero-allocation prefix buffer for reassembling client-split TLS headers & SNI across segments.
    pub prefix_buf: [u8; PREFIX_BUF_CAP],
    /// True if TLS ClientHello advertised `h2` ALPN.
    pub has_h2_alpn: bool,
    /// True if TLS ClientHello advertised Encrypted Client Hello (`ECH`).
    pub has_ech: bool,
    /// Length of inline UTF-8 SNI hostname stored in `sni_buf` (`<= 48B`).
    pub sni_len: u8,
    /// Inline zero-allocation SNI hostname buffer for post-ClientHello forensic attribution.
    pub sni_buf: [u8; SNI_BUF_CAP],
}

impl FlowState {
    #[inline]
    pub fn set_sni(&mut self, sni: Option<&str>, has_h2_alpn: bool, has_ech: bool) {
        self.has_h2_alpn = has_h2_alpn;
        self.has_ech = has_ech;
        if let Some(host) = sni {
            let n = host.len().min(SNI_BUF_CAP);
            self.sni_buf[..n].copy_from_slice(&host.as_bytes()[..n]);
            self.sni_len = n as u8;
        }
    }

    #[inline]
    pub fn sni_str(&self) -> Option<&str> {
        if self.sni_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.sni_buf[..self.sni_len as usize]).ok()
        }
    }
}

/// Compact post-handshake tamper guard retained after `ct_bypass_mark` so forged DPI `TCP RST`
/// and forged `TCP FIN` (`H6`) packets arriving during the tunnel lifetime continue to be dropped!
#[derive(Debug, Clone, Copy)]
pub struct RstGuardEntry {
    pub client_ttl: u8,
    pub client_os: TcpOsClass,
    pub client_has_tsopt: bool,
    pub client_has_sack_perm: bool,
    pub has_h2_alpn: bool,
    pub has_ech: bool,
    pub desynced: bool,
    pub escalated: bool,
    pub ja4_bucket: u8,
    pub sni_len: u8,
    pub sni_buf: [u8; SNI_BUF_CAP],
    pub strategy: ConcreteStrategy,
    pub hybrid: HybridProfile,
    pub knobs_digest: u32,
    pub real_client_ip: IpAddr,
    pub syn_rtt_ms: u16,
    pub last_decoy_sent_ms: u64,
    pub decoy_ttl_sent: u8,
    pub hs_completed_ms: u64,
    pub updated_ms: u64,
}

impl RstGuardEntry {
    #[inline]
    pub fn sni_str(&self) -> Option<&str> {
        if self.sni_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.sni_buf[..self.sni_len as usize]).ok()
        }
    }
}

struct Shard<V> {
    map: HashMap<FlowKey, V>,
    cap: usize,
}

/// 16-way sharded concurrent session table with bounded memory and oldest-entry eviction.
pub struct ShardedFlowTable {
    shards: [Mutex<Shard<FlowState>>; NUM_SHARDS],
}

impl ShardedFlowTable {
    pub fn new(max_flows: usize) -> Self {
        let per_shard = (max_flows / NUM_SHARDS).max(1);
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(Shard {
                    map: HashMap::with_capacity(per_shard.min(4096)),
                    cap: per_shard,
                })
            }),
        }
    }

    #[inline]
    pub fn get(&self, key: &FlowKey) -> Option<FlowState> {
        let guard = self.shards[key.shard_index()].lock().unwrap();
        guard.map.get(key).copied()
    }

    /// Mutates a flow entry in-place under its shard lock; if the closure returns `false`,
    /// the entry is atomically removed from the shard.
    #[inline]
    pub fn update_or_remove<F, R>(&self, key: &FlowKey, f: F) -> Option<R>
    where
        F: FnOnce(&mut FlowState) -> (bool, R),
    {
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        let (keep, out) = {
            let state = guard.map.get_mut(key)?;
            f(state)
        };
        if !keep {
            guard.map.remove(key);
        }
        Some(out)
    }

    pub fn insert(&self, key: FlowKey, state: FlowState) {
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        if !guard.map.contains_key(&key)
            && guard.map.len() >= guard.cap
            && let Some(oldest_key) = guard
                .map
                .iter()
                .min_by_key(|(_, s)| s.created_ms)
                .map(|(k, _)| *k)
        {
            guard.map.remove(&oldest_key);
        }
        guard.map.insert(key, state);
    }

    #[inline]
    pub fn remove(&self, key: &FlowKey) -> Option<FlowState> {
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        guard.map.remove(key)
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().map.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().unwrap().map.clear();
        }
    }

    /// Sweeps expired entries older than `ttl_ms` and invokes `on_expired` for each evicted flow
    /// so DPI heuristics can detect handshake blackholes / stalls.
    pub fn sweep_expired<F>(&self, now_ms: u64, ttl_ms: u64, on_expired: F) -> usize
    where
        F: FnMut(FlowKey, FlowState),
    {
        self.sweep_expired_with_shaping_ttl(now_ms, ttl_ms, ttl_ms, on_expired)
    }

    /// Sweeps expired handshake entries (`!shaping_outbound`, using `handshake_ttl_ms`)
    /// and idle post-handshake burst-shaping entries (`shaping_outbound`, using `shaping_ttl_ms`).
    pub fn sweep_expired_with_shaping_ttl<F>(
        &self,
        now_ms: u64,
        handshake_ttl_ms: u64,
        shaping_ttl_ms: u64,
        on_expired: F,
    ) -> usize
    where
        F: FnMut(FlowKey, FlowState),
    {
        self.sweep_expired_with_long_session_ttl(
            now_ms,
            handshake_ttl_ms,
            shaping_ttl_ms,
            shaping_ttl_ms,
            false,
            on_expired,
        )
    }

    /// Sweeps expired handshake entries (`!shaping_outbound`), transient shaping flows (`shaping_ttl_ms`),
    /// and long-lived (`10+ min`) drift-supervised tunnels (`long_session_ttl_ms`, e.g. `1h`).
    pub fn sweep_expired_with_long_session_ttl<F>(
        &self,
        now_ms: u64,
        handshake_ttl_ms: u64,
        shaping_ttl_ms: u64,
        long_session_ttl_ms: u64,
        long_session_drift_enabled: bool,
        mut on_expired: F,
    ) -> usize
    where
        F: FnMut(FlowKey, FlowState),
    {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut expired_batch = Vec::new();
            {
                let mut guard = shard.lock().unwrap();
                guard.map.retain(|k, v| {
                    let eff_ttl = if v.shaping_outbound {
                        if v.coasting_after_burst
                            || (long_session_drift_enabled && v.shaped_outbound_bytes > 0)
                        {
                            long_session_ttl_ms
                        } else {
                            shaping_ttl_ms
                        }
                    } else {
                        handshake_ttl_ms
                    };
                    if now_ms.saturating_sub(v.created_ms) >= eff_ttl {
                        expired_batch.push((*k, *v));
                        false
                    } else {
                        true
                    }
                });
            }
            removed += expired_batch.len();
            for (k, v) in expired_batch {
                on_expired(k, v);
            }
        }
        removed
    }
}

/// 16-way sharded zero-allocation post-handshake TTL table protecting established fast-path
/// connections against late forged middlebox `TCP RST` injections.
pub struct ShardedRstGuardTable {
    shards: [Mutex<Shard<RstGuardEntry>>; NUM_SHARDS],
}

impl ShardedRstGuardTable {
    pub fn new(max_entries: usize) -> Self {
        let per_shard = (max_entries / NUM_SHARDS).max(1);
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(Shard {
                    map: HashMap::with_capacity(per_shard.min(4096)),
                    cap: per_shard,
                })
            }),
        }
    }

    #[inline]
    pub fn get(&self, key: &FlowKey) -> Option<RstGuardEntry> {
        let guard = self.shards[key.shard_index()].lock().unwrap();
        guard.map.get(key).copied()
    }

    pub fn insert(&self, key: FlowKey, entry: RstGuardEntry) {
        if entry.client_ttl == 0 {
            return;
        }
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        if !guard.map.contains_key(&key)
            && guard.map.len() >= guard.cap
            && let Some(oldest_key) = guard
                .map
                .iter()
                .min_by_key(|(_, e)| e.updated_ms)
                .map(|(k, _)| *k)
        {
            guard.map.remove(&oldest_key);
        }
        guard.map.insert(key, entry);
    }

    #[inline]
    pub fn remove(&self, key: &FlowKey) -> Option<RstGuardEntry> {
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        guard.map.remove(key)
    }

    #[inline]
    pub fn update_in_place<F>(&self, key: &FlowKey, f: F)
    where
        F: FnOnce(&mut RstGuardEntry),
    {
        let mut guard = self.shards[key.shard_index()].lock().unwrap();
        if let Some(entry) = guard.map.get_mut(key) {
            f(entry);
        }
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap().map.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().unwrap().map.clear();
        }
    }

    pub fn sweep_expired(&self, now_ms: u64, ttl_ms: u64) -> usize {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut guard = shard.lock().unwrap();
            let before = guard.map.len();
            guard
                .map
                .retain(|_, v| now_ms.saturating_sub(v.updated_ms) < ttl_ms);
            removed += before - guard.map.len();
        }
        removed
    }
}

const UDP_SLOTS_PER_SHARD: usize = 32;

#[derive(Debug, Clone, Copy, Default)]
pub struct UdpFlowState {
    pub active: bool,
    pub key: FlowKey,
    pub client_ttl: u8,
    pub quic_profile: QuicProfile,
    pub decoy_sent: bool,
    pub vn_decoy_sent: bool,
    pub in_initials: u8,
    pub saw_short_hdr: bool,
    pub out_pkts: u8,
    pub updated_ms: u64,
}

/// 16-shard fixed-capacity zero-allocation UDP QUIC handshake tracker (`0` heap allocations).
pub struct ShardedUdpFlowTable {
    shards: Box<[Mutex<[UdpFlowState; UDP_SLOTS_PER_SHARD]>; NUM_SHARDS]>,
}

impl Default for ShardedUdpFlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedUdpFlowTable {
    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                Mutex::new([UdpFlowState::default(); UDP_SLOTS_PER_SHARD])
            })),
        }
    }

    pub fn upsert_inbound(
        &self,
        key: FlowKey,
        client_ttl: u8,
        is_long_hdr: bool,
        is_short_hdr: bool,
        now_ms: u64,
    ) -> bool {
        self.upsert_inbound_stratified(
            key,
            client_ttl,
            QuicProfile::StandardDecoy,
            is_long_hdr,
            is_short_hdr,
            now_ms,
        )
        .0
    }

    pub fn upsert_inbound_stratified(
        &self,
        key: FlowKey,
        client_ttl: u8,
        quic_profile: QuicProfile,
        is_long_hdr: bool,
        is_short_hdr: bool,
        now_ms: u64,
    ) -> (bool, QuicProfile) {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, slot) in shard.iter_mut().enumerate() {
            if slot.active {
                if slot.key == key {
                    if slot.client_ttl == 0 && client_ttl > 0 {
                        slot.client_ttl = client_ttl;
                    }
                    if is_long_hdr {
                        slot.in_initials = slot.in_initials.saturating_add(1);
                    }
                    // Require an authenticated bidirectional handshake (`in_initials >= 1 && out_pkts >= 1`)
                    // before treating a `1-RTT Short Header` packet as a verified QUIC completion.
                    // Prevents unauthenticated single-packet Short Header spoofing from resetting H11 breaker
                    // or poisoning subnet QUIC stratification to `Passthrough`.
                    let verified_short =
                        is_short_hdr && slot.in_initials >= 1 && slot.out_pkts >= 1;
                    let newly_short = verified_short && !slot.saw_short_hdr;
                    if verified_short {
                        slot.saw_short_hdr = true;
                    }
                    slot.updated_ms = now_ms;
                    return (newly_short, slot.quic_profile);
                }
                if slot.updated_ms < oldest_ts {
                    oldest_ts = slot.updated_ms;
                    oldest_idx = idx;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        // Do not allocate/evict UDP flow state slots for uninitiated mid-stream or spoofed Short Header packets.
        if !is_long_hdr {
            return (false, quic_profile);
        }

        let target = free_idx.unwrap_or(oldest_idx);
        shard[target] = UdpFlowState {
            active: true,
            key,
            client_ttl,
            quic_profile,
            decoy_sent: false,
            vn_decoy_sent: false,
            in_initials: 1,
            saw_short_hdr: false,
            out_pkts: 0,
            updated_ms: now_ms,
        };
        (false, quic_profile)
    }

    pub fn update_outbound<F, R>(&self, key: &FlowKey, f: F) -> Option<R>
    where
        F: FnOnce(&mut UdpFlowState) -> (bool, R),
    {
        let mut shard = self.shards[key.shard_index()].lock().unwrap();
        for slot in shard.iter_mut() {
            if slot.active && &slot.key == key {
                let (keep, out) = f(slot);
                if !keep {
                    slot.active = false;
                }
                return Some(out);
            }
        }
        None
    }

    pub fn clear(&self) {
        for shard in self.shards.iter() {
            *shard.lock().unwrap() = [UdpFlowState::default(); UDP_SLOTS_PER_SHARD];
        }
    }

    pub fn sweep_expired_with<F>(&self, now_ms: u64, ttl_ms: u64, mut on_evict: F)
    where
        F: FnMut(UdpFlowState),
    {
        for shard in self.shards.iter() {
            let mut g = shard.lock().unwrap();
            for slot in g.iter_mut() {
                if slot.active && now_ms.saturating_sub(slot.updated_ms) >= ttl_ms {
                    let evicted = *slot;
                    slot.active = false;
                    on_evict(evicted);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_state(created_ms: u64) -> FlowState {
        FlowState {
            ack0: 1000,
            wscale: 7,
            client_syn_wscale: 7,
            client_ttl: 56,
            client_os: TcpOsClass::LinuxAndroid,
            syn_anomaly_flags: 0,
            ja4_bucket: 3,
            client_has_tsopt: true,
            client_has_sack_perm: true,
            synack_sent_ms: created_ms,
            syn_rtt_ms: 14,
            synack_win: 24,
            release_offset: 1200,
            strategy: ConcreteStrategy::SingleHole,
            hybrid: HybridProfile::uniform(ConcreteStrategy::SingleHole),
            knobs: MicroKnobs::default(),
            hole_start_offset: 100,
            desynced: false,
            client_ack_seen: false,
            two_stage_done: false,
            cascade_stage: 0,
            awaiting_server_hello: false,
            shaping_outbound: false,
            shaped_outbound_bytes: 0,
            shaped_outbound_pkts: 0,
            out_max_seq_end: 0,
            out_seq_base_set: false,
            shaping_retransmits: 0,
            hole_retransmits: 0,
            clamped_acks: 0,
            rwnd_clamp_hits: 0,
            server_max_snd_nxt: 0,
            server_seq_tracked: false,
            ack_ahead_flagged: false,
            last_decoy_sent_ms: 0,
            decoy_ttl_sent: 0,
            real_client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            created_ms,
            hs_completed_ms: 0,
            tls_total_hint: 0,
            tls_next_ext_offset: 0,
            tls_ext_end_offset: 0,
            partial_ja4: Ja4Anatomy::default(),
            tail_ext_hdr: [0u8; MAX_TLS_TAIL_STITCH],
            tail_ext_hdr_len: 0,
            fastpath_awaiting_tail: false,
            coasting_after_burst: false,
            drift_epoch: 0,
            remorph_pulses: 0,
            idle_remorph_gap_ms: 0,
            next_epoch_at_bytes: 0,
            next_epoch_at_ms: 0,
            coast_bytes_remaining: 0,
            active_pulse_budget_bytes: 0,
            active_pulse_budget_pkts: 0,
            last_outbound_data_ms: 0,
            pulse_shaped_bytes: 0,
            pulse_shaped_pkts: 0,
            prefix_len: 0,
            prefix_buf: [0u8; PREFIX_BUF_CAP],
            has_h2_alpn: false,
            has_ech: false,
            sni_len: 0,
            sni_buf: [0u8; SNI_BUF_CAP],
        }
    }

    #[test]
    fn test_sharded_table_capacity_eviction_and_ttl_sweep() {
        let table = ShardedFlowTable::new(32);
        assert!(table.is_empty());

        let t_ip = Ipv4Addr::new(172, 28, 0, 10);
        for i in 0u16..80 {
            let c_ip = Ipv4Addr::new(203, 0, 113, (i & 0xFF) as u8);
            let k = FlowKey::new(c_ip, t_ip, 40_000 + i, 443);
            table.insert(k, dummy_state(100 + i as u64));
        }
        assert!(table.len() <= 32);

        let mut expired_count = 0;
        let swept = table.sweep_expired(10_000, 50, |_, _| expired_count += 1);
        assert_eq!(swept, expired_count);
        assert!(table.is_empty());

        // Verify RstGuardTable dual-stack key & TTL sweep
        let guards = ShardedRstGuardTable::new(32);
        let k6 = FlowKey::from_ip(
            "2a02:6b8::1".parse().unwrap(),
            "2001:db8::20".parse().unwrap(),
            55000,
            443,
        );
        assert_eq!(
            k6.client_ip_addr(),
            "2a02:6b8::1".parse::<IpAddr>().unwrap()
        );
        guards.insert(
            k6,
            RstGuardEntry {
                client_ttl: 53,
                client_os: TcpOsClass::LinuxAndroid,
                client_has_tsopt: true,
                client_has_sack_perm: true,
                has_h2_alpn: true,
                has_ech: false,
                desynced: true,
                escalated: false,
                ja4_bucket: 4,
                sni_len: 0,
                sni_buf: [0u8; SNI_BUF_CAP],
                strategy: ConcreteStrategy::MultiSlice,
                hybrid: HybridProfile::uniform(ConcreteStrategy::MultiSlice),
                knobs_digest: 0,
                real_client_ip: k6.client_ip_addr(),
                syn_rtt_ms: 12,
                last_decoy_sent_ms: 0,
                decoy_ttl_sent: 0,
                hs_completed_ms: 500,
                updated_ms: 500,
            },
        );
        assert_eq!(guards.len(), 1);
        assert_eq!(guards.sweep_expired(2000, 1000), 1);
        assert!(guards.is_empty());
    }
}
