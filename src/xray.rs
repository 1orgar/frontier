use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::packet::TcpOsClass;

const XRAY_RING_CAP: usize = 32;
pub const MAX_XRAY_SLICES: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XRayProto {
    TcpTls,
    UdpQuic,
}

impl XRayProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TcpTls => "tcp_tls",
            Self::UdpQuic => "udp_quic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XRayAction {
    Desync4Stage,
    CloakedProber,
    FastPath,
    QuicProtected,
}

impl XRayAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desync4Stage => "desync_4stage",
            Self::CloakedProber => "cloaked_prober",
            Self::FastPath => "fastpath",
            Self::QuicProtected => "quic_protected",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct XRaySliceSpec {
    pub is_outbound: bool,
    pub is_decoy: bool,
    pub offset: u16,
    pub len: u16,
    pub delay_us: u16,
}

#[derive(Clone, Copy)]
pub struct XRayRecordInput<'a> {
    pub client_ip: IpAddr,
    pub client_os: TcpOsClass,
    pub rtt_ms: u16,
    pub proto: XRayProto,
    pub action: XRayAction,
    pub sni: Option<&'a str>,
    pub ja4_tag: &'a [u8],
    pub strategy_name: &'a [u8],
    pub client_ttl: u8,
    pub estimated_hops: u8,
    pub decoy_ttl: u8,
    pub paws_shifted: bool,
    pub synack_win: u16,
    pub stage2_split_byte: u16,
    pub sni_span: Option<(u16, u16)>,
    pub total_wire_len: u16,
    pub slice_count: usize,
    pub slices: [XRaySliceSpec; MAX_XRAY_SLICES],
}

#[derive(Clone, Copy)]
struct XRaySlot {
    active: bool,
    id: u64,
    unix_ms: u64,
    client_ip: IpAddr,
    client_os: TcpOsClass,
    rtt_ms: u16,
    proto: XRayProto,
    action: XRayAction,
    sni_len: u8,
    sni_bytes: [u8; 48],
    ja4_len: u8,
    ja4_bytes: [u8; 24],
    strat_len: u8,
    strat_bytes: [u8; 32],
    client_ttl: u8,
    estimated_hops: u8,
    decoy_ttl: u8,
    paws_shifted: bool,
    spoofed_rst_ttl: u8,
    synack_win: u16,
    stage2_split_byte: u16,
    has_sni_span: bool,
    sni_start: u16,
    sni_end: u16,
    total_wire_len: u16,
    slice_count: u8,
    slices: [XRaySliceSpec; MAX_XRAY_SLICES],
}

impl Default for XRaySlot {
    fn default() -> Self {
        Self {
            active: false,
            id: 0,
            unix_ms: 0,
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            client_os: TcpOsClass::Unknown,
            rtt_ms: 0,
            proto: XRayProto::TcpTls,
            action: XRayAction::Desync4Stage,
            sni_len: 0,
            sni_bytes: [0u8; 48],
            ja4_len: 0,
            ja4_bytes: [0u8; 24],
            strat_len: 0,
            strat_bytes: [0u8; 32],
            client_ttl: 0,
            estimated_hops: 0,
            decoy_ttl: 0,
            paws_shifted: false,
            spoofed_rst_ttl: 0,
            synack_win: 0,
            stage2_split_byte: 0,
            has_sni_span: false,
            sni_start: 0,
            sni_end: 0,
            total_wire_len: 0,
            slice_count: 0,
            slices: [XRaySliceSpec::default(); MAX_XRAY_SLICES],
        }
    }
}

struct XRayRingInner {
    slots: [XRaySlot; XRAY_RING_CAP],
    head: usize,
    next_id: u64,
}

impl Default for XRayRingInner {
    fn default() -> Self {
        Self {
            slots: [XRaySlot::default(); XRAY_RING_CAP],
            head: 0,
            next_id: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct XRaySliceView {
    pub direction: &'static str,
    pub is_decoy: bool,
    pub offset: u16,
    pub len: u16,
    pub delay_us: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct XRayEntryView {
    pub id: u64,
    pub unix_ms: u64,
    pub client_subnet: String,
    pub client_ip: String,
    pub client_os: &'static str,
    pub rtt_ms: Option<u16>,
    pub proto: &'static str,
    pub action: &'static str,
    pub sni: String,
    pub ja4: String,
    pub strategy: String,
    pub client_ttl: u8,
    pub estimated_hops: u8,
    pub decoy_ttl: u8,
    pub paws_shifted: bool,
    pub spoofed_rst_ttl: Option<u8>,
    pub synack_win: u16,
    pub stage2_split_byte: u16,
    pub sni_start: Option<u16>,
    pub sni_end: Option<u16>,
    pub total_wire_len: u16,
    pub slices: Vec<XRaySliceView>,
}

/// Zero-allocation circular Packet X-Ray recorder capturing wire-level handshake anatomy.
#[derive(Default)]
pub struct PacketXRayRegistry {
    ring: Mutex<XRayRingInner>,
}

impl PacketXRayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a handshake X-Ray trace (`0` heap allocations).
    pub fn record(&self, inp: XRayRecordInput<'_>) {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let mut sni_bytes = [0u8; 48];
        let mut sni_len = 0u8;
        if let Some(s) = inp.sni {
            let b = s.as_bytes();
            let l = b.len().min(48);
            sni_bytes[..l].copy_from_slice(&b[..l]);
            sni_len = l as u8;
        }

        let mut ja4_bytes = [0u8; 24];
        let jl = inp.ja4_tag.len().min(24);
        ja4_bytes[..jl].copy_from_slice(&inp.ja4_tag[..jl]);

        let mut strat_bytes = [0u8; 32];
        let sl = inp.strategy_name.len().min(32);
        strat_bytes[..sl].copy_from_slice(&inp.strategy_name[..sl]);

        let (has_sni_span, sni_start, sni_end) = match inp.sni_span {
            Some((s, e)) => (true, s, e),
            None => (false, 0, 0),
        };

        let mut g = self.ring.lock().unwrap();
        let id = g.next_id;
        g.next_id = g.next_id.wrapping_add(1);
        let idx = g.head;
        g.slots[idx] = XRaySlot {
            active: true,
            id,
            unix_ms,
            client_ip: inp.client_ip,
            client_os: inp.client_os,
            rtt_ms: inp.rtt_ms,
            proto: inp.proto,
            action: inp.action,
            sni_len,
            sni_bytes,
            ja4_len: jl as u8,
            ja4_bytes,
            strat_len: sl as u8,
            strat_bytes,
            client_ttl: inp.client_ttl,
            estimated_hops: inp.estimated_hops,
            decoy_ttl: inp.decoy_ttl,
            paws_shifted: inp.paws_shifted,
            spoofed_rst_ttl: 0,
            synack_win: inp.synack_win,
            stage2_split_byte: inp.stage2_split_byte,
            has_sni_span,
            sni_start,
            sni_end,
            total_wire_len: inp.total_wire_len,
            slice_count: inp.slice_count.min(MAX_XRAY_SLICES) as u8,
            slices: inp.slices,
        };
        g.head = (idx + 1) % XRAY_RING_CAP;
    }

    /// Appends outbound `ServerHello` / `TTL+PAWS Decoy` / `Micro-Pacing` slices onto the latest
    /// X-Ray record for `client_ip` (`0` heap allocations).
    pub fn attach_outbound_slices(
        &self,
        client_ip: IpAddr,
        decoy_ttl: u8,
        paws_shifted: bool,
        extra_slices: &[XRaySliceSpec],
    ) {
        let mut g = self.ring.lock().unwrap();
        let mut best_idx: Option<usize> = None;
        let mut best_id = 0u64;
        for (i, slot) in g.slots.iter().enumerate() {
            if slot.active && slot.client_ip == client_ip && slot.id >= best_id {
                best_id = slot.id;
                best_idx = Some(i);
            }
        }
        if let Some(i) = best_idx {
            let slot = &mut g.slots[i];
            if decoy_ttl > 0 {
                slot.decoy_ttl = decoy_ttl;
                slot.paws_shifted = paws_shifted;
            }
            for &sp in extra_slices {
                let c = slot.slice_count as usize;
                if c >= MAX_XRAY_SLICES {
                    break;
                }
                slot.slices[c] = sp;
                slot.slice_count += 1;
            }
        }
    }

    /// Annotates the most recent X-Ray trace for `client_ip` when a forged DPI `TCP RST` is intercepted (`0` heap allocs).
    pub fn annotate_spoofed_rst(&self, client_ip: IpAddr, rst_ttl: u8) {
        let mut g = self.ring.lock().unwrap();
        let mut best_idx: Option<usize> = None;
        let mut best_id = 0u64;
        for (i, slot) in g.slots.iter().enumerate() {
            if slot.active && slot.client_ip == client_ip && slot.id >= best_id {
                best_id = slot.id;
                best_idx = Some(i);
            }
        }
        if let Some(i) = best_idx {
            g.slots[i].spoofed_rst_ttl = rst_ttl;
        }
    }

    pub fn clear(&self) {
        *self.ring.lock().unwrap() = XRayRingInner::default();
    }

    pub fn snapshot(&self) -> Vec<XRayEntryView> {
        let g = self.ring.lock().unwrap();
        let mut active: Vec<XRaySlot> = g.slots.iter().copied().filter(|s| s.active).collect();
        active.sort_by_key(|s| std::cmp::Reverse(s.id));

        active
            .into_iter()
            .map(|s| {
                let client_subnet = match s.client_ip {
                    IpAddr::V4(v4) => {
                        let o = v4.octets();
                        format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                    }
                    IpAddr::V6(v6) => {
                        if let Some(m) = v6.to_ipv4_mapped() {
                            let o = m.octets();
                            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
                        } else {
                            let o = v6.octets();
                            let p = Ipv6Addr::new(
                                u16::from_be_bytes([o[0], o[1]]),
                                u16::from_be_bytes([o[2], o[3]]),
                                u16::from_be_bytes([o[4], o[5]]),
                                0,
                                0,
                                0,
                                0,
                                0,
                            );
                            format!("{p}/48")
                        }
                    }
                };

                let sni = if s.sni_len == 0 {
                    "<no-sni>".to_string()
                } else {
                    String::from_utf8_lossy(&s.sni_bytes[..s.sni_len as usize]).into_owned()
                };
                let ja4 = String::from_utf8_lossy(&s.ja4_bytes[..s.ja4_len as usize]).into_owned();
                let strategy =
                    String::from_utf8_lossy(&s.strat_bytes[..s.strat_len as usize]).into_owned();

                let mut slices = Vec::with_capacity(s.slice_count as usize);
                for sp in &s.slices[..s.slice_count as usize] {
                    slices.push(XRaySliceView {
                        direction: if sp.is_outbound { "out" } else { "in" },
                        is_decoy: sp.is_decoy,
                        offset: sp.offset,
                        len: sp.len,
                        delay_us: sp.delay_us,
                    });
                }

                let client_ip = match s.client_ip {
                    IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map_or(IpAddr::V6(v6), IpAddr::V4)
                        .to_string(),
                    IpAddr::V4(v4) => v4.to_string(),
                };

                XRayEntryView {
                    id: s.id,
                    unix_ms: s.unix_ms,
                    client_subnet,
                    client_ip,
                    client_os: s.client_os.as_str(),
                    rtt_ms: (s.rtt_ms > 0).then_some(s.rtt_ms),
                    proto: s.proto.as_str(),
                    action: s.action.as_str(),
                    sni,
                    ja4,
                    strategy,
                    client_ttl: s.client_ttl,
                    estimated_hops: s.estimated_hops,
                    decoy_ttl: s.decoy_ttl,
                    paws_shifted: s.paws_shifted,
                    spoofed_rst_ttl: (s.spoofed_rst_ttl > 0).then_some(s.spoofed_rst_ttl),
                    synack_win: s.synack_win,
                    stage2_split_byte: s.stage2_split_byte,
                    sni_start: s.has_sni_span.then_some(s.sni_start),
                    sni_end: s.has_sni_span.then_some(s.sni_end),
                    total_wire_len: s.total_wire_len,
                    slices,
                }
            })
            .collect()
    }
}
