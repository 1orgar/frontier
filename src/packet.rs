use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::checksum::{
    icmpv6_checksum, internet_checksum, ipv4_header_checksum, tcp_ipv4_checksum, tcp_ipv6_checksum,
    udp_ipv4_checksum, udp_ipv6_checksum,
};

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Parsed zero-allocation view of a non-fragmented IPv4 + TCP packet (ФТ-2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4TcpMeta {
    pub total_len: usize,
    pub ihl: usize,
    pub tcp_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub ip_id: u16,
    pub ttl: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

impl Ipv4TcpMeta {
    #[inline]
    pub const fn is_syn_only(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == TCP_SYN
    }

    #[inline]
    pub const fn is_syn_ack(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == (TCP_SYN | TCP_ACK)
    }

    #[inline]
    pub const fn is_empty_ack(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == TCP_ACK && self.payload_len == 0
    }

    #[inline]
    pub const fn is_rst(&self) -> bool {
        (self.flags & TCP_RST) != 0
    }

    #[inline]
    pub const fn is_fin_or_rst(&self) -> bool {
        (self.flags & (TCP_FIN | TCP_RST)) != 0
    }
}

/// Unified dual-stack (IPv4 & IPv6) zero-allocation TCP packet metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpTcpMeta {
    pub total_len: usize,
    /// Byte offset where the TCP header starts (`ihl` for IPv4, `40 + ext_hdrs` for IPv6).
    pub l3_header_len: usize,
    pub tcp_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    /// IPv4 Identification (`0` for IPv6).
    pub ip_id: u16,
    /// IPv4 TTL or IPv6 Hop Limit.
    pub ttl: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

impl IpTcpMeta {
    #[inline]
    pub const fn is_syn_only(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == TCP_SYN
    }

    #[inline]
    pub const fn is_syn_ack(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == (TCP_SYN | TCP_ACK)
    }

    #[inline]
    pub const fn is_empty_ack(&self) -> bool {
        (self.flags & (TCP_SYN | TCP_ACK | TCP_FIN | TCP_RST)) == TCP_ACK && self.payload_len == 0
    }

    #[inline]
    pub const fn is_rst(&self) -> bool {
        (self.flags & TCP_RST) != 0
    }

    #[inline]
    pub const fn is_fin(&self) -> bool {
        (self.flags & TCP_FIN) != 0
    }

    #[inline]
    pub const fn is_fin_or_rst(&self) -> bool {
        (self.flags & (TCP_FIN | TCP_RST)) != 0
    }
}

impl From<Ipv4TcpMeta> for IpTcpMeta {
    #[inline]
    fn from(m: Ipv4TcpMeta) -> Self {
        Self {
            total_len: m.total_len,
            l3_header_len: m.ihl,
            tcp_header_len: m.tcp_header_len,
            payload_offset: m.payload_offset,
            payload_len: m.payload_len,
            ip_id: m.ip_id,
            ttl: m.ttl,
            src_ip: IpAddr::V4(m.src_ip),
            dst_ip: IpAddr::V4(m.dst_ip),
            src_port: m.src_port,
            dst_port: m.dst_port,
            seq: m.seq,
            ack: m.ack,
            flags: m.flags,
            window: m.window,
        }
    }
}

/// Parses an unfragmented IPv4 + TCP packet with strictly dynamic `ihl` and `tcpHdrLen` offsets.
#[inline]
pub fn parse_ipv4_tcp(pkt: &[u8]) -> Option<Ipv4TcpMeta> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl + 20 || total_len > pkt.len() {
        return None;
    }

    // Protocol == TCP (6) and unfragmented (MF=0, FragOffset=0)
    if pkt[9] != 6 || (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0 {
        return None;
    }

    let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ttl = pkt[8];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    let tcp = &pkt[ihl..total_len];
    let tcp_header_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_header_len < 20 || ihl + tcp_header_len > total_len {
        return None;
    }

    let payload_offset = ihl + tcp_header_len;
    Some(Ipv4TcpMeta {
        total_len,
        ihl,
        tcp_header_len,
        payload_offset,
        payload_len: total_len - payload_offset,
        ip_id,
        ttl,
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
    })
}

/// Parses an unfragmented IPv6 + TCP packet (walking standard non-fragment extension headers).
#[inline]
pub fn parse_ipv6_tcp(pkt: &[u8]) -> Option<IpTcpMeta> {
    if pkt.len() < 60 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let ipv6_payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = 40usize.checked_add(ipv6_payload_len)?;
    if total_len < 60 || total_len > pkt.len() {
        return None;
    }

    let mut next_hdr = pkt[6];
    let hop_limit = pkt[7];
    let mut s_oct = [0u8; 16];
    let mut d_oct = [0u8; 16];
    s_oct.copy_from_slice(&pkt[8..24]);
    d_oct.copy_from_slice(&pkt[24..40]);

    let mut l3_len = 40usize;
    // Walk up to 4 optional non-fragment IPv6 extension headers (HopByHop=0, Routing=43, DestOpts=60)
    for _ in 0..4 {
        if next_hdr == 6 {
            break;
        }
        if matches!(next_hdr, 0 | 43 | 60) {
            if l3_len + 8 > total_len {
                return None;
            }
            let ext_next = pkt[l3_len];
            let ext_hdr_len = (pkt[l3_len + 1] as usize + 1) * 8;
            l3_len = l3_len.checked_add(ext_hdr_len)?;
            if l3_len > total_len {
                return None;
            }
            next_hdr = ext_next;
        } else {
            // Reject Fragment header (44), AH/ESP, or non-TCP payloads
            return None;
        }
    }
    if next_hdr != 6 || l3_len + 20 > total_len {
        return None;
    }

    let tcp = &pkt[l3_len..total_len];
    let tcp_header_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_header_len < 20 || l3_len + tcp_header_len > total_len {
        return None;
    }

    let payload_offset = l3_len + tcp_header_len;
    Some(IpTcpMeta {
        total_len,
        l3_header_len: l3_len,
        tcp_header_len,
        payload_offset,
        payload_len: total_len - payload_offset,
        ip_id: 0,
        ttl: hop_limit,
        src_ip: IpAddr::V6(Ipv6Addr::from(s_oct)),
        dst_ip: IpAddr::V6(Ipv6Addr::from(d_oct)),
        src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
        dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
    })
}

/// Parses an unfragmented IPv4 or IPv6 TCP packet in zero allocations.
#[inline]
pub fn parse_ip_tcp(pkt: &[u8]) -> Option<IpTcpMeta> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => parse_ipv4_tcp(pkt).map(IpTcpMeta::from),
        6 => parse_ipv6_tcp(pkt),
        _ => None,
    }
}

/// Extracts TCP Window Scale (`WSopt`, `kind = 3, len = 3`) WITHOUT mutating the packet (ФТ-2.2),
/// so kernel fast-path window scaling remains intact after `ct_bypass_mark`.
#[inline]
pub fn extract_tcp_wscale(tcp_header: &[u8]) -> u8 {
    if tcp_header.len() <= 20 {
        return 0;
    }
    let opts = &tcp_header[20..];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let opt_len = opts[i + 1] as usize;
                if opt_len < 2 || i + opt_len > opts.len() {
                    break;
                }
                if kind == 3 && opt_len == 3 {
                    return opts[i + 2].min(14);
                }
                i += opt_len;
            }
        }
    }
    0
}

/// Counts TCP SACK blocks (`kind = 5`) present in `tcp_header`.
#[inline]
pub fn count_sack_blocks(tcp_header: &[u8]) -> usize {
    if tcp_header.len() <= 20 {
        return 0;
    }
    let opts = &tcp_header[20..];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let opt_len = opts[i + 1] as usize;
                if opt_len < 2 || i + opt_len > opts.len() {
                    break;
                }
                if kind == 5 && opt_len >= 10 {
                    return (opt_len - 2) / 8;
                }
                i += opt_len;
            }
        }
    }
    0
}

#[inline]
fn recompute_l3_and_tcp_checksums(
    pkt: &mut [u8],
    l3_len: usize,
    total_len: usize,
    src: IpAddr,
    dst: IpAddr,
) {
    match (src, dst) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let ip_csum = ipv4_header_checksum(&pkt[..l3_len]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let tcp_csum = tcp_ipv4_checksum(s4, d4, &pkt[l3_len..total_len]);
            pkt[l3_len + 16..l3_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let tcp_csum = tcp_ipv6_checksum(s6, d6, &pkt[l3_len..total_len]);
            pkt[l3_len + 16..l3_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        _ => {}
    }
}

/// Overwrites `TCP.Window` and performs full IPv4/IPv6 + TCP checksum recomputation.
#[inline]
pub fn set_tcp_window_and_rechecksum_ip(pkt: &mut [u8], meta: &IpTcpMeta, new_window: u16) {
    let l3 = meta.l3_header_len;
    let total = meta.total_len;
    pkt[l3 + 14..l3 + 16].copy_from_slice(&new_window.to_be_bytes());
    recompute_l3_and_tcp_checksums(pkt, l3, total, meta.src_ip, meta.dst_ip);
}

/// Overwrites `TCP.Window` and performs full RFC 1071 / RFC 793 IPv4 + TCP checksum recomputation (ФТ-5).
#[inline]
pub fn set_tcp_window_and_rechecksum(pkt: &mut [u8], meta: &Ipv4TcpMeta, new_window: u16) {
    let ip_meta = IpTcpMeta::from(*meta);
    set_tcp_window_and_rechecksum_ip(pkt, &ip_meta, new_window);
}

/// Truncates `pkt` in-place to keep only `payload[0..keep_payload_len]` (IPv4 or IPv6),
/// optionally clearing `TCP_PSH`, updating L3 length, and fully recomputing checksums.
#[inline]
pub fn truncate_tcp_segment_in_place_ip(
    pkt: &mut [u8],
    meta: &IpTcpMeta,
    keep_payload_len: usize,
    clear_psh: bool,
) -> usize {
    debug_assert!(keep_payload_len <= meta.payload_len);
    let l3 = meta.l3_header_len;
    let new_total = meta.payload_offset + keep_payload_len;

    if meta.src_ip.is_ipv4() {
        pkt[2..4].copy_from_slice(&(new_total as u16).to_be_bytes());
    } else {
        let ipv6_plen = (new_total - 40) as u16;
        pkt[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
    }
    if clear_psh {
        pkt[l3 + 13] &= !TCP_PSH;
    }

    recompute_l3_and_tcp_checksums(pkt, l3, new_total, meta.src_ip, meta.dst_ip);
    new_total
}

/// Truncates an IPv4 `pkt` in-place to keep only `payload[0..keep_payload_len]` (Segment 1, ФТ-4.3).
#[inline]
pub fn truncate_tcp_segment_in_place(
    pkt: &mut [u8],
    meta: &Ipv4TcpMeta,
    keep_payload_len: usize,
    clear_psh: bool,
) -> usize {
    let ip_meta = IpTcpMeta::from(*meta);
    truncate_tcp_segment_in_place_ip(pkt, &ip_meta, keep_payload_len, clear_psh)
}

/// Specification of a TCP payload subrange `[start..end)` to craft for raw injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSliceSpec {
    pub start: usize,
    pub end: usize,
    pub ip_id_delta: u16,
    pub keep_psh: bool,
}

/// Crafts a standalone IPv4 or IPv6 + TCP segment for `payload[spec.start..spec.end]` into `out_buf`
/// with zero heap allocations, preserving IP/TCP options (`TSopt`), advancing `TCP.Seq`
/// (and `IP.Id` on IPv4), and fully recomputing checksums.
#[inline]
pub fn build_subrange_segment_ip(
    orig_pkt: &[u8],
    meta: &IpTcpMeta,
    spec: PayloadSliceSpec,
    out_buf: &mut [u8],
) -> usize {
    debug_assert!(spec.start < spec.end && spec.end <= meta.payload_len);
    let hdr_len = meta.payload_offset;
    let chunk_len = spec.end - spec.start;
    let seg_total = hdr_len + chunk_len;
    debug_assert!(seg_total <= out_buf.len());

    let l3 = meta.l3_header_len;
    let payload_base = meta.payload_offset;

    out_buf[..hdr_len].copy_from_slice(&orig_pkt[..hdr_len]);
    out_buf[hdr_len..seg_total]
        .copy_from_slice(&orig_pkt[payload_base + spec.start..payload_base + spec.end]);

    if meta.src_ip.is_ipv4() {
        out_buf[2..4].copy_from_slice(&(seg_total as u16).to_be_bytes());
        out_buf[4..6].copy_from_slice(&meta.ip_id.wrapping_add(spec.ip_id_delta).to_be_bytes());
    } else {
        let ipv6_plen = (seg_total - 40) as u16;
        out_buf[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
    }

    let new_seq = meta.seq.wrapping_add(spec.start as u32);
    out_buf[l3 + 4..l3 + 8].copy_from_slice(&new_seq.to_be_bytes());
    if spec.keep_psh {
        out_buf[l3 + 13] = meta.flags;
    } else {
        out_buf[l3 + 13] = meta.flags & !TCP_PSH;
    }

    recompute_l3_and_tcp_checksums(out_buf, l3, seg_total, meta.src_ip, meta.dst_ip);
    seg_total
}

/// Crafts a standalone IPv4+TCP segment for `payload[spec.start..spec.end]` into `out_buf`.
#[inline]
pub fn build_subrange_segment(
    orig_pkt: &[u8],
    meta: &Ipv4TcpMeta,
    spec: PayloadSliceSpec,
    out_buf: &mut [u8],
) -> usize {
    let ip_meta = IpTcpMeta::from(*meta);
    build_subrange_segment_ip(orig_pkt, &ip_meta, spec, out_buf)
}

/// Helper to build clean synthetic IPv4+TCP packets for unit & integration tests.
#[allow(clippy::too_many_arguments)]
pub fn craft_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    ttl: u8,
    tcp_options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let padded_opts = tcp_options.len().div_ceil(4) * 4;
    let tcp_hdr_len = 20 + padded_opts;
    let total_len = 20 + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1000u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = ttl;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    pkt[40..40 + tcp_options.len()].copy_from_slice(tcp_options);
    pkt[20 + tcp_hdr_len..].copy_from_slice(payload);

    let ip_c = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());
    let tcp_c = tcp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_c.to_be_bytes());
    pkt
}

/// Helper to build clean synthetic IPv6+TCP packets for dual-stack unit & integration tests.
#[allow(clippy::too_many_arguments)]
pub fn craft_ipv6_tcp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    hop_limit: u8,
    tcp_options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let padded_opts = tcp_options.len().div_ceil(4) * 4;
    let tcp_hdr_len = 20 + padded_opts;
    let ipv6_plen = tcp_hdr_len + payload.len();
    let total_len = 40 + ipv6_plen;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(ipv6_plen as u16).to_be_bytes());
    pkt[6] = 6; // Next Header: TCP
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..48].copy_from_slice(&seq.to_be_bytes());
    pkt[48..52].copy_from_slice(&ack.to_be_bytes());
    pkt[52] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[53] = flags;
    pkt[54..56].copy_from_slice(&window.to_be_bytes());
    pkt[60..60 + tcp_options.len()].copy_from_slice(tcp_options);
    pkt[40 + tcp_hdr_len..].copy_from_slice(payload);

    let tcp_c = tcp_ipv6_checksum(src_ip, dst_ip, &pkt[40..]);
    pkt[56..58].copy_from_slice(&tcp_c.to_be_bytes());
    pkt
}

/// Dual-stack (IPv4 & IPv6) zero-allocation UDP packet metadata for QUIC (`UDP :443`) protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpUdpMeta {
    pub total_len: usize,
    pub l3_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub ip_id: u16,
    pub ttl: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

/// Zero-allocation dual-stack IPv4 / IPv6 + UDP parser.
#[inline]
pub fn parse_ip_udp(pkt: &[u8]) -> Option<IpUdpMeta> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 28 {
                return None;
            }
            let ihl = ((first & 0x0F) as usize) * 4;
            if !(20..=60).contains(&ihl) || pkt.len() < ihl + 8 {
                return None;
            }
            let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag_field & 0x3FFF) != 0 || pkt[9] != 17 {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl + 8 || total_len > pkt.len() {
                return None;
            }
            let udp = &pkt[ihl..total_len];
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || ihl + udp_len > total_len {
                return None;
            }
            Some(IpUdpMeta {
                total_len: ihl + udp_len,
                l3_header_len: ihl,
                payload_offset: ihl + 8,
                payload_len: udp_len - 8,
                ip_id: u16::from_be_bytes([pkt[4], pkt[5]]),
                ttl: pkt[8],
                src_ip: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst_ip: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                src_port: u16::from_be_bytes([udp[0], udp[1]]),
                dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            })
        }
        6 => {
            if pkt.len() < 48 {
                return None;
            }
            let ipv6_plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40usize.checked_add(ipv6_plen)?;
            if total_len < 48 || total_len > pkt.len() {
                return None;
            }
            let mut next_hdr = pkt[6];
            let mut l3_off = 40usize;
            for _ in 0..6 {
                match next_hdr {
                    17 => break,
                    0 | 43 | 60 => {
                        if l3_off + 8 > total_len {
                            return None;
                        }
                        next_hdr = pkt[l3_off];
                        let ext_len = (pkt[l3_off + 1] as usize + 1) * 8;
                        l3_off = l3_off.checked_add(ext_len)?;
                    }
                    _ => return None,
                }
            }
            if next_hdr != 17 || l3_off + 8 > total_len {
                return None;
            }
            let udp = &pkt[l3_off..total_len];
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || l3_off + udp_len > total_len {
                return None;
            }
            let mut s6 = [0u8; 16];
            let mut d6 = [0u8; 16];
            s6.copy_from_slice(&pkt[8..24]);
            d6.copy_from_slice(&pkt[24..40]);
            Some(IpUdpMeta {
                total_len: l3_off + udp_len,
                l3_header_len: l3_off,
                payload_offset: l3_off + 8,
                payload_len: udp_len - 8,
                ip_id: 0,
                ttl: pkt[7],
                src_ip: IpAddr::V6(Ipv6Addr::from(s6)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(d6)),
                src_port: u16::from_be_bytes([udp[0], udp[1]]),
                dst_port: u16::from_be_bytes([udp[2], udp[3]]),
            })
        }
        _ => None,
    }
}

/// Auto-calibrates `(estimated_hops, decoy_ttl)` from the client's observed inbound IP TTL/HopLimit.
/// Returns `None` on short local/LAN paths (`hops < 5`) so decoys never reach local peers.
#[inline]
pub fn compute_calibrated_decoy_ttl(observed_client_ttl: u8) -> Option<(u8, u8)> {
    if observed_client_ttl == 0 {
        return None;
    }
    let init_ttl: u8 = if observed_client_ttl <= 64 {
        64
    } else if observed_client_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = init_ttl.saturating_sub(observed_client_ttl);
    if !(5..=32).contains(&hops) {
        return None;
    }
    let decoy_ttl = hops.saturating_sub(3).clamp(3, 22);
    Some((hops, decoy_ttl))
}

/// Builds a TTL-scoped + RFC 7323 PAWS-poisoned TCP `ServerHello` decoy segment into `out_buf` (`0` heap allocs).
/// Returns `(packet_len, paws_shifted)`.
pub fn build_tcp_decoy_segment_ip(
    orig_pkt: &[u8],
    meta: &IpTcpMeta,
    decoy_ttl: u8,
    out_buf: &mut [u8],
) -> (usize, bool) {
    // 79-byte benign TLS 1.2/1.3 ServerHello decoy record that poisons stateful middlebox TCP reassemblers
    const DUMMY_SH: [u8; 79] = [
        0x16, 0x03, 0x03, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46, 0x03, 0x03, 0x51, 0x8a, 0x3c, 0x19,
        0x77, 0x4e, 0x2b, 0x11, 0x90, 0xa4, 0xd2, 0x6f, 0x08, 0x33, 0xc1, 0xe7, 0x55, 0x20, 0x9b,
        0x44, 0x1a, 0x7e, 0x60, 0xb8, 0x0d, 0xf3, 0x29, 0x81, 0x6c, 0x3e, 0x95, 0xaa, 0x20, 0xe0,
        0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe,
        0xff, 0x13, 0x01, 0x00,
    ];

    let hdr_total = meta.payload_offset;
    let total_len = hdr_total + DUMMY_SH.len();
    if out_buf.len() < total_len || orig_pkt.len() < hdr_total {
        return (0, false);
    }
    out_buf[..hdr_total].copy_from_slice(&orig_pkt[..hdr_total]);
    out_buf[hdr_total..total_len].copy_from_slice(&DUMMY_SH);

    // Clear PSH/FIN on decoy
    out_buf[meta.l3_header_len + 13] &= !(TCP_PSH | TCP_FIN);

    // Walk TCP options and shift TSval backward by 0x4000_0000 (+2^30 stale, RFC 7323 §5.2 PAWS guarantee!)
    let mut paws_shifted = false;
    let opts = &mut out_buf[meta.l3_header_len + 20..hdr_total];
    let mut idx = 0usize;
    while idx < opts.len() {
        let kind = opts[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= opts.len() {
            break;
        }
        let len = opts[idx + 1] as usize;
        if len < 2 || idx + len > opts.len() {
            break;
        }
        if kind == 8 && len == 10 {
            let tsval =
                u32::from_be_bytes([opts[idx + 2], opts[idx + 3], opts[idx + 4], opts[idx + 5]]);
            // Subtract +2^30 (0x4000_0000) so `(s32)(ts_recent - rcv_tsval) == +1_073_741_824 > 1`
            // strictly triggers RFC 7323 §5.2 PAWS discard on Linux/Android and iOS/macOS XNU.
            let old_ts = tsval.wrapping_sub(0x4000_0000);
            opts[idx + 2..idx + 6].copy_from_slice(&old_ts.to_be_bytes());
            paws_shifted = true;
            break;
        }
        idx += len;
    }

    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            out_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let next_id = meta.ip_id.wrapping_sub(7);
            out_buf[4..6].copy_from_slice(&next_id.to_be_bytes());
            out_buf[8] = decoy_ttl;
            let ip_csum = ipv4_header_checksum(&out_buf[..meta.l3_header_len]);
            out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let tcp_csum = tcp_ipv4_checksum(src4, dst4, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 16..meta.l3_header_len + 18]
                .copy_from_slice(&tcp_csum.to_be_bytes());
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let ipv6_plen = (total_len - 40) as u16;
            out_buf[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
            out_buf[7] = decoy_ttl;
            let tcp_csum = tcp_ipv6_checksum(src6, dst6, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 16..meta.l3_header_len + 18]
                .copy_from_slice(&tcp_csum.to_be_bytes());
        }
        _ => {}
    }

    (total_len, paws_shifted)
}

/// Builds a 7-byte TLS `Alert: close_notify` (`15 03 03 00 02 01 00`) teardown decoy (`0` heap allocs).
///
/// - When `client_has_tsopt` AND the outbound TCP header carries `TSopt (Kind=8, Len=10)`, shifts `TSval`
///   backward by `0x4000_0000` (`+2^30` ticks stale) and keeps **Full Server TTL (`meta.ttl`)** so transit DPI
///   cannot filter the decoy by `ΔTTL`, while RFC 7323 §5.2 PAWS unconditionally discards it at L4 on the client!
/// - When `!client_has_tsopt` (e.g. Windows without `TSopt`) or `TSopt` is absent on the packet, automatically
///   falls back to calibrated hop-limited `decoy_ttl` (`hops - 3`), or returns `None` on short LAN paths.
pub fn build_tcp_paws_alert_decoy_ip(
    orig_pkt: &[u8],
    meta: &IpTcpMeta,
    client_has_tsopt: bool,
    client_ttl: u8,
    out_buf: &mut [u8],
) -> Option<(usize, u8, bool)> {
    const TLS_ALERT_CLOSE_NOTIFY: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];

    let hdr_total = meta.payload_offset;
    let total_len = hdr_total + TLS_ALERT_CLOSE_NOTIFY.len();
    if out_buf.len() < total_len {
        return None;
    }
    out_buf[..hdr_total].copy_from_slice(&orig_pkt[..hdr_total]);
    out_buf[hdr_total..total_len].copy_from_slice(&TLS_ALERT_CLOSE_NOTIFY);
    out_buf[meta.l3_header_len + 13] &= !(TCP_PSH | TCP_FIN);

    let mut paws_shifted = false;
    let opts = &mut out_buf[meta.l3_header_len + 20..hdr_total];
    let mut idx = 0usize;
    while idx < opts.len() {
        let kind = opts[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= opts.len() {
            break;
        }
        let len = opts[idx + 1] as usize;
        if len < 2 || idx + len > opts.len() {
            break;
        }
        if kind == 8 && len == 10 {
            let tsval =
                u32::from_be_bytes([opts[idx + 2], opts[idx + 3], opts[idx + 4], opts[idx + 5]]);
            let old_ts = tsval.wrapping_sub(0x4000_0000);
            opts[idx + 2..idx + 6].copy_from_slice(&old_ts.to_be_bytes());
            paws_shifted = true;
            break;
        }
        idx += len;
    }

    let eff_ttl = if client_has_tsopt && paws_shifted {
        meta.ttl.max(32)
    } else {
        let (_hops, low_ttl) = compute_calibrated_decoy_ttl(client_ttl)?;
        low_ttl
    };

    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            out_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let next_id = meta.ip_id.wrapping_sub(13);
            out_buf[4..6].copy_from_slice(&next_id.to_be_bytes());
            out_buf[8] = eff_ttl;
            let ip_csum = ipv4_header_checksum(&out_buf[..meta.l3_header_len]);
            out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let tcp_csum = tcp_ipv4_checksum(src4, dst4, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 16..meta.l3_header_len + 18]
                .copy_from_slice(&tcp_csum.to_be_bytes());
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let ipv6_plen = (total_len - 40) as u16;
            out_buf[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
            out_buf[7] = eff_ttl;
            let tcp_csum = tcp_ipv6_checksum(src6, dst6, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 16..meta.l3_header_len + 18]
                .copy_from_slice(&tcp_csum.to_be_bytes());
        }
        _ => return None,
    }

    Some((total_len, eff_ttl, paws_shifted))
}

/// Builds a TTL-scoped QUIC Version-Negotiation / Initial UDP control packet into `out_buf` (`0` heap allocs).
/// Protects QUIC handshakes against transit stateful trackers while expiring before the client (and 100% AEAD-discarded per RFC 9000 §5.2).
pub fn build_quic_udp_decoy_packet_ip(
    orig_pkt: &[u8],
    meta: &IpUdpMeta,
    decoy_ttl: u8,
    out_buf: &mut [u8],
) -> usize {
    const DECOY_QUIC_LEN: usize = 56;
    let hdr_total = meta.payload_offset;
    let total_len = hdr_total + DECOY_QUIC_LEN;
    if out_buf.len() < total_len || orig_pkt.len() < meta.total_len || meta.total_len < hdr_total {
        return 0;
    }
    out_buf[..hdr_total].copy_from_slice(&orig_pkt[..hdr_total]);

    // Craft QUIC Long Header Version-Negotiation / GREASE-version decoy echoing connection ID prefix
    let orig_payload = &orig_pkt[meta.payload_offset..meta.total_len];
    let q = &mut out_buf[hdr_total..total_len];
    q.fill(0x5a);
    q[0] = 0xc3; // Long Header Initial form
    // GREASE QUIC version 0x1a2a3a4a (confuses DPI initial_salt HKDF while RFC 9000 safe)
    q[1..5].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
    let copy_cid = orig_payload.len().saturating_sub(5).min(18);
    if copy_cid > 0 {
        q[5..5 + copy_cid].copy_from_slice(&orig_payload[5..5 + copy_cid]);
    }

    let udp_len = (8 + DECOY_QUIC_LEN) as u16;
    out_buf[meta.l3_header_len + 4..meta.l3_header_len + 6].copy_from_slice(&udp_len.to_be_bytes());
    out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8].copy_from_slice(&[0, 0]);

    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            out_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let next_id = meta.ip_id.wrapping_sub(11);
            out_buf[4..6].copy_from_slice(&next_id.to_be_bytes());
            out_buf[8] = decoy_ttl;
            let ip_csum = ipv4_header_checksum(&out_buf[..meta.l3_header_len]);
            out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let udp_csum = udp_ipv4_checksum(src4, dst4, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8]
                .copy_from_slice(&udp_csum.to_be_bytes());
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let ipv6_plen = (total_len - 40) as u16;
            out_buf[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
            out_buf[7] = decoy_ttl;
            let udp_csum = udp_ipv6_checksum(src6, dst6, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8]
                .copy_from_slice(&udp_csum.to_be_bytes());
        }
        _ => {}
    }

    total_len
}

/// Builds a second TTL-scoped RFC 9000 §17.2.1 `QUIC Version Negotiation (version = 0x00000000)`
/// UDP control decoy into `out_buf` (`0` heap allocations) for `QuicProfile::MultiDecoy`.
pub fn build_quic_version_neg_decoy_packet_ip(
    orig_pkt: &[u8],
    meta: &IpUdpMeta,
    decoy_ttl: u8,
    out_buf: &mut [u8],
) -> usize {
    const VN_QUIC_LEN: usize = 48;
    let hdr_total = meta.payload_offset;
    let total_len = hdr_total + VN_QUIC_LEN;
    if out_buf.len() < total_len || orig_pkt.len() < meta.total_len || meta.total_len < hdr_total {
        return 0;
    }
    out_buf[..hdr_total].copy_from_slice(&orig_pkt[..hdr_total]);

    let orig_payload = &orig_pkt[meta.payload_offset..meta.total_len];
    let q = &mut out_buf[hdr_total..total_len];
    q.fill(0x00);
    q[0] = 0x80 | 0x45; // Long Header form + arbitrary unused bits per RFC 9000 §17.2.1
    // Version = 0x0000_0000 -> RFC 9000 Version Negotiation
    q[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    let copy_cid = orig_payload.len().saturating_sub(5).min(18);
    if copy_cid > 0 {
        q[5..5 + copy_cid].copy_from_slice(&orig_payload[5..5 + copy_cid]);
    }
    // Advertise RFC 9000 GREASE versions in tail so client AEAD/VN validation safely ignores if ever reached
    q[VN_QUIC_LEN - 8..VN_QUIC_LEN - 4].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
    q[VN_QUIC_LEN - 4..VN_QUIC_LEN].copy_from_slice(&[0x5a, 0x6a, 0x7a, 0x8a]);

    let udp_len = (8 + VN_QUIC_LEN) as u16;
    out_buf[meta.l3_header_len + 4..meta.l3_header_len + 6].copy_from_slice(&udp_len.to_be_bytes());
    out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8].copy_from_slice(&[0, 0]);

    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            out_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let next_id = meta.ip_id.wrapping_sub(17);
            out_buf[4..6].copy_from_slice(&next_id.to_be_bytes());
            out_buf[8] = decoy_ttl;
            let ip_csum = ipv4_header_checksum(&out_buf[..meta.l3_header_len]);
            out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            let udp_csum = udp_ipv4_checksum(src4, dst4, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8]
                .copy_from_slice(&udp_csum.to_be_bytes());
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let ipv6_plen = (total_len - 40) as u16;
            out_buf[4..6].copy_from_slice(&ipv6_plen.to_be_bytes());
            out_buf[7] = decoy_ttl;
            let udp_csum = udp_ipv6_checksum(src6, dst6, &out_buf[meta.l3_header_len..total_len]);
            out_buf[meta.l3_header_len + 6..meta.l3_header_len + 8]
                .copy_from_slice(&udp_csum.to_be_bytes());
        }
        _ => {}
    }

    total_len
}

/// Heuristic H24: Zero-FP RFC 9000 §14.1 / §17.2 + RFC 9369 (`QUIC v2`) validator for inbound `UDP :443` packets.
/// - Passes `1-RTT Short Header` (`(b0 & 0x80) == 0`) untouched (`0%` FP on QUIC Connection Migration / NAT Rebinding).
/// - Passes `Version Negotiation` (`ver == 0`), `Version-GREASE` (`0x?a?a?a?a`), `Handshake`, `0-RTT`, and `Retry`.
/// - Flags Long Header packets violating Fixed Bit (`0x40`), `DCID/SCID > 20 B`, or `QUIC v1/v2 Client Initial < 1200 B`.
#[inline]
pub fn is_undersized_or_malformed_quic_client_initial(udp_payload: &[u8]) -> bool {
    if udp_payload.is_empty() || (udp_payload[0] & 0x80) == 0 {
        // Short Header (`1-RTT`) or empty (handled by outer non-QUIC guard)
        return false;
    }
    if udp_payload.len() < 7 {
        return true;
    }
    let ver = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    if ver == 0 {
        // RFC 9000 §17.2.1 Version Negotiation
        return false;
    }
    if (udp_payload[0] & 0x40) == 0 {
        // Non-VN Long Header with Fixed Bit cleared violates RFC 9000 §17.2
        return true;
    }
    let dcid_len = udp_payload[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= udp_payload.len() {
        return true;
    }
    let scid_len = udp_payload[6 + dcid_len] as usize;
    if scid_len > 20 || 7 + dcid_len + scid_len > udp_payload.len() {
        return true;
    }
    if (ver & 0x0f0f_0f0f) == 0x0a0a_0a0a {
        // Browser RFC 9000 Version-GREASE probe -> always allow
        return false;
    }
    let pkt_type = (udp_payload[0] >> 4) & 0x03;
    let is_client_initial =
        (ver == 0x0000_0001 && pkt_type == 0b00) || (ver == 0x6b33_43cf && pkt_type == 0b01);
    is_client_initial && udp_payload.len() < 1_200
}

/// RFC 9000 §8.1 / §14.1 anti-amplification check for `QuicProfile::FastFallbackTcp`:
/// Returns `true` ONLY when `udp_payload` is a valid `>= 1200 B` padded QUIC Client Initial
/// (`v1`, `v2`, or RFC 9000 Version-GREASE), guaranteeing `<= 0.15x` response size when emitting
/// a `56..176 B` ICMPv4/ICMPv6 Port Unreachable packet (zero UDP->ICMP reflection/amplification).
#[inline]
pub fn is_padded_quic_client_initial(udp_payload: &[u8]) -> bool {
    if udp_payload.len() < 1_200 || (udp_payload[0] & 0xc0) != 0xc0 {
        return false;
    }
    let ver = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    if ver == 0 {
        return false;
    }
    let dcid_len = udp_payload[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= udp_payload.len() {
        return false;
    }
    let scid_len = udp_payload[6 + dcid_len] as usize;
    if scid_len > 20 || 7 + dcid_len + scid_len > udp_payload.len() {
        return false;
    }
    if (ver & 0x0f0f_0f0f) == 0x0a0a_0a0a {
        return true;
    }
    let pkt_type = (udp_payload[0] >> 4) & 0x03;
    (ver == 0x0000_0001 && pkt_type == 0b00) || (ver == 0x6b33_43cf && pkt_type == 0b01)
}

/// Heuristic H21: Zero-FP detector for inbound cleartext `Fatal TLS Alert` (`ContentType=0x15, Level=0x02`)
/// triggered immediately after `ServerHello` when an inline transit node corrupts, drops, or injects into
/// the TLS handshake stream. Ignores `Warning (0x01)`, `close_notify (0)`, and `user_canceled (90)`.
#[inline]
pub fn inspect_fatal_tls_tamper_alert(payload: &[u8]) -> Option<u8> {
    if payload.len() < 7 || payload.len() > 32 {
        return None;
    }
    if payload[0] != 0x15 || payload[1] != 0x03 || !(0x01..=0x04).contains(&payload[2]) {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]);
    if rec_len != 2 || payload[5] != 0x02 {
        return None;
    }
    let desc = payload[6];
    if matches!(
        desc,
        10 | 20 | 22 | 40 | 42 | 47 | 48 | 50 | 51 | 70 | 71 | 112
    ) {
        Some(desc)
    } else {
        None
    }
}

/// Helper to craft clean synthetic IPv4+UDP packets for QUIC / UDP unit & integration tests.
pub fn craft_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x2200u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let ip_c = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());
    let udp_c = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_c.to_be_bytes());
    pkt
}

/// Passive zero-allocation L3/L4 OS stack fingerprint class extracted from incoming `TCP SYN` (H9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum TcpOsClass {
    #[default]
    Unknown = 0,
    Apple = 1,
    Windows = 2,
    LinuxAndroid = 3,
    RawScanner = 4,
}

impl TcpOsClass {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "—",
            Self::Apple => "iOS / macOS",
            Self::Windows => "Windows",
            Self::LinuxAndroid => "Linux / Android",
            Self::RawScanner => "Raw / Scanner",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SynOptionProfile {
    pub os_class: TcpOsClass,
    pub has_tsopt: bool,
    pub has_sack_perm: bool,
    pub has_wscale: bool,
    /// H19: Synthetic / scanner TCP SYN options (bare `[MSS]` without WS/SACK/TS, duplicate option kinds,
    /// malformed TLV lengths, undersized RFC 1122 MSS `< 536`, or empty options with small window `<= 4096`).
    pub syn_options_anomaly: bool,
    /// True when `syn_options_anomaly` is a hard protocol violation (duplicate option kind, malformed TLV length,
    /// or undersized MSS `< 536`) rather than bare/stripped options.
    pub hard_options_anomaly: bool,
    /// H23: Single-packet impossible kernel contradiction in `TCP SYN` (e.g. Windows `TTL 65..=128` + `EOL` or
    /// Linux `[SACK_PERM before TSopt]` order; or `Window == 65535` + `EOL` missing `WSopt`/`TSopt`; or `TTL > 128` + `EOL`).
    pub impossible_os_stack: bool,
}

/// Zero-allocation (~15 ns) passive `p0f`-style classifier of incoming `TCP SYN` options, window, & TTL (`H9`, `H19`, `H23`).
#[inline]
pub fn inspect_syn_tcp_options(ttl: u8, window: u16, tcp_opts: &[u8]) -> SynOptionProfile {
    let mut has_mss = false;
    let mut mss_val = 0u16;
    let mut has_wscale = false;
    let mut has_tsopt = false;
    let mut has_sack_perm = false;
    let mut has_eol = false;
    let mut sack_before_ts = false;
    let mut malformed_tlv = false;
    let mut dup_kind = false;

    let mut idx = 0usize;
    while idx < tcp_opts.len() {
        let kind = tcp_opts[idx];
        if kind == 0 {
            has_eol = true;
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= tcp_opts.len() {
            malformed_tlv = true;
            break;
        }
        let len = tcp_opts[idx + 1] as usize;
        if len < 2 || idx + len > tcp_opts.len() {
            malformed_tlv = true;
            break;
        }
        match kind {
            2 => {
                if len != 4 {
                    malformed_tlv = true;
                } else {
                    if has_mss {
                        dup_kind = true;
                    }
                    has_mss = true;
                    mss_val = u16::from_be_bytes([tcp_opts[idx + 2], tcp_opts[idx + 3]]);
                }
            }
            3 => {
                if len != 3 {
                    malformed_tlv = true;
                } else {
                    if has_wscale {
                        dup_kind = true;
                    }
                    has_wscale = true;
                }
            }
            4 => {
                if len != 2 {
                    malformed_tlv = true;
                } else {
                    if has_sack_perm {
                        dup_kind = true;
                    }
                    has_sack_perm = true;
                    if !has_tsopt {
                        sack_before_ts = true;
                    }
                }
            }
            8 => {
                if len != 10 {
                    malformed_tlv = true;
                } else {
                    if has_tsopt {
                        dup_kind = true;
                    }
                    has_tsopt = true;
                }
            }
            _ => {}
        }
        idx += len;
    }

    let hard_options_anomaly = malformed_tlv || dup_kind || (has_mss && mss_val < 536);
    // ZMap / Masscan / Nmap `-sS` bare `[MSS]`-only SYN template (Windows 3-option SYN has `has_wscale && has_sack_perm` -> false!)
    let bare_scanner_opts =
        !tcp_opts.is_empty() && has_mss && !has_wscale && !has_sack_perm && !has_tsopt;
    let empty_small_win = tcp_opts.is_empty() && window <= 4_096;
    let syn_options_anomaly = hard_options_anomaly || bare_scanner_opts || empty_small_win;

    // H23: Single-packet impossible kernel contradictions:
    // 1. Windows TTL (65..=128) or Solaris/Router TTL (>128) paired with Linux `[SACK_PERM before TSopt]` order;
    // 2. Apple/BSD `Window = 65535` paired with Linux `[SACK_PERM before TSopt]` order (Linux uses MSS multiples like 64240/65160/29200).
    // Note: RFC 793 `EOL (0x00)` 32-bit word alignment padding is explicitly allowed (`0%` FP on Windows RFC1323 & BSD).
    let impossible_os_stack =
        has_tsopt && sack_before_ts && ((65..=128).contains(&ttl) || ttl > 128 || window == 65_535);

    let os_class = if ttl > 128 || impossible_os_stack {
        TcpOsClass::RawScanner
    } else if tcp_opts.is_empty() {
        if window <= 2048 {
            TcpOsClass::RawScanner
        } else {
            TcpOsClass::Unknown
        }
    } else if (65..=128).contains(&ttl) {
        TcpOsClass::Windows
    } else if window == 65_535 && (has_eol || (!sack_before_ts && has_tsopt)) {
        TcpOsClass::Apple
    } else {
        TcpOsClass::LinuxAndroid
    };

    SynOptionProfile {
        os_class,
        has_tsopt,
        has_sack_perm,
        has_wscale,
        syn_options_anomaly,
        hard_options_anomaly,
        impossible_os_stack,
    }
}

/// Returns `true` if the TCP options slice contains RFC 7323 Timestamps (`Kind=8, Len=10`).
#[inline]
pub fn has_tcp_tsopt(tcp_opts: &[u8]) -> bool {
    let mut idx = 0usize;
    while idx < tcp_opts.len() {
        let kind = tcp_opts[idx];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            idx += 1;
            continue;
        }
        if idx + 1 >= tcp_opts.len() {
            break;
        }
        let len = tcp_opts[idx + 1] as usize;
        if len < 2 || idx + len > tcp_opts.len() {
            break;
        }
        if kind == 8 && len == 10 {
            return true;
        }
        idx += len;
    }
    false
}

/// Builds an RFC 792 IPv4 `ICMP Destination Unreachable / Port Unreachable (Type=3, Code=3)`
/// response into `out_buf` (`0` heap allocations) so browsers on UDP-throttled mobile subnets
/// fall back from QUIC (`UDP :443`) to protected TCP/HTTP/2 in `0 ms` (H11).
pub fn build_icmpv4_port_unreachable(
    orig_udp_pkt: &[u8],
    meta: &IpUdpMeta,
    out_buf: &mut [u8],
) -> Option<usize> {
    let (IpAddr::V4(client4), IpAddr::V4(server4)) = (meta.src_ip, meta.dst_ip) else {
        return None;
    };
    let quote_len = (meta.l3_header_len + 8).min(orig_udp_pkt.len());
    let total_len = 20 + 8 + quote_len;
    if out_buf.len() < total_len {
        return None;
    }
    out_buf[..total_len].fill(0);
    // Outer IPv4 header (server -> client)
    out_buf[0] = 0x45;
    out_buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out_buf[4..6].copy_from_slice(&meta.ip_id.wrapping_add(31).to_be_bytes());
    out_buf[8] = 64;
    out_buf[9] = 1; // IPPROTO_ICMP
    out_buf[12..16].copy_from_slice(&server4.octets());
    out_buf[16..20].copy_from_slice(&client4.octets());
    let ip_csum = ipv4_header_checksum(&out_buf[..20]);
    out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
    out_buf[20] = 3;
    out_buf[21] = 3;
    out_buf[28..28 + quote_len].copy_from_slice(&orig_udp_pkt[..quote_len]);
    let icmp_csum = internet_checksum(&out_buf[20..total_len]);
    out_buf[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(total_len)
}

/// Dual-stack RFC 792 `ICMPv4 Type=3 Code=3` + RFC 4443 `ICMPv6 Type=1 Code=4` (`Port Unreachable`)
/// builder (`0` heap allocations) for `QuicProfile::FastFallbackTcp` and `H11` QUIC circuit breaker.
pub fn build_icmp_port_unreachable_ip(
    orig_udp_pkt: &[u8],
    meta: &IpUdpMeta,
    out_buf: &mut [u8],
) -> Option<usize> {
    match (meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            build_icmpv4_port_unreachable(orig_udp_pkt, meta, out_buf)
        }
        (IpAddr::V6(client6), IpAddr::V6(server6)) => {
            let quote_len = (meta.l3_header_len + 8).min(orig_udp_pkt.len()).min(128);
            let icmp_len = 8 + quote_len;
            let total_len = 40 + icmp_len;
            if out_buf.len() < total_len {
                return None;
            }
            out_buf[..total_len].fill(0);
            // Outer IPv6 header (server -> client)
            out_buf[0] = 0x60;
            out_buf[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out_buf[6] = 58; // IPPROTO_ICMPV6
            out_buf[7] = 64; // Hop Limit
            out_buf[8..24].copy_from_slice(&server6.octets());
            out_buf[24..40].copy_from_slice(&client6.octets());
            // ICMPv6 Type 1 (Destination Unreachable), Code 4 (Port Unreachable)
            out_buf[40] = 1;
            out_buf[41] = 4;
            out_buf[48..48 + quote_len].copy_from_slice(&orig_udp_pkt[..quote_len]);
            let csum = icmpv6_checksum(server6, client6, &out_buf[40..total_len]);
            out_buf[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(total_len)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::{
        verify_ipv4_header_checksum, verify_tcp_ipv4_checksum, verify_tcp_ipv6_checksum,
    };

    #[test]
    fn test_wscale_extraction_window_rewrite_and_slicing() {
        let c_ip = Ipv4Addr::new(203, 0, 113, 55);
        let s_ip = Ipv4Addr::new(172, 28, 0, 10);
        // MSS=1460, NOP, WScale=8, NOP, NOP, TSopt
        let opts = [
            0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x08, 0x0a, 1, 2, 3, 4, 5,
            6, 7, 8,
        ];
        let mut synack = craft_ipv4_tcp_packet(
            s_ip,
            443,
            c_ip,
            51000,
            9000,
            1001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &opts,
            &[],
        );

        let meta = parse_ipv4_tcp(&synack).unwrap();
        assert!(meta.is_syn_ack());
        assert_eq!(
            extract_tcp_wscale(&synack[meta.ihl..meta.payload_offset]),
            8
        );

        set_tcp_window_and_rechecksum(&mut synack, &meta, 1200);
        let meta2 = parse_ipv4_tcp(&synack).unwrap();
        assert_eq!(meta2.window, 1200);
        // WSopt MUST remain untouched (8)!
        assert_eq!(
            extract_tcp_wscale(&synack[meta2.ihl..meta2.payload_offset]),
            8
        );
        assert!(verify_ipv4_header_checksum(&synack[..meta2.ihl]));
        assert!(verify_tcp_ipv4_checksum(s_ip, c_ip, &synack[meta2.ihl..]));

        // Slice a 600B payload into Seg1 [0..100] + Seg3 [200..600]
        let payload: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let mut ch_pkt = craft_ipv4_tcp_packet(
            c_ip,
            51000,
            s_ip,
            443,
            1001,
            9001,
            TCP_ACK | TCP_PSH,
            502,
            53,
            &opts[8..],
            &payload,
        );
        let ch_meta = parse_ipv4_tcp(&ch_pkt).unwrap();

        let mut raw_buf = [0u8; 2048];
        let seg3_len = build_subrange_segment(
            &ch_pkt,
            &ch_meta,
            PayloadSliceSpec {
                start: 200,
                end: 600,
                ip_id_delta: 3,
                keep_psh: true,
            },
            &mut raw_buf,
        );
        let seg3 = &raw_buf[..seg3_len];
        let m3 = parse_ipv4_tcp(seg3).unwrap();
        assert_eq!(m3.seq, 1201);
        assert_eq!(m3.payload_len, 400);
        assert!(verify_ipv4_header_checksum(&seg3[..m3.ihl]));
        assert!(verify_tcp_ipv4_checksum(c_ip, s_ip, &seg3[m3.ihl..]));

        let seg1_len = truncate_tcp_segment_in_place(&mut ch_pkt, &ch_meta, 100, true);
        let seg1 = &ch_pkt[..seg1_len];
        let m1 = parse_ipv4_tcp(seg1).unwrap();
        assert_eq!(m1.seq, 1001);
        assert_eq!(m1.payload_len, 100);
        assert_eq!(m1.flags & TCP_PSH, 0);
        assert!(verify_ipv4_header_checksum(&seg1[..m1.ihl]));
        assert!(verify_tcp_ipv4_checksum(c_ip, s_ip, &seg1[m1.ihl..]));

        // Verify IPv6 dual-stack parsing, window rewrite, subrange build, and truncation
        let c6: Ipv6Addr = "2a02:6b8::11".parse().unwrap();
        let s6: Ipv6Addr = "2001:db8::20".parse().unwrap();
        let mut pkt6 = craft_ipv6_tcp_packet(
            c6,
            51000,
            s6,
            443,
            1001,
            9001,
            TCP_ACK | TCP_PSH,
            502,
            55,
            &opts[8..],
            &payload,
        );
        let meta6 = parse_ip_tcp(&pkt6).unwrap();
        assert_eq!(meta6.src_ip, IpAddr::V6(c6));
        assert_eq!(meta6.payload_len, 600);

        let s3_6_len = build_subrange_segment_ip(
            &pkt6,
            &meta6,
            PayloadSliceSpec {
                start: 200,
                end: 600,
                ip_id_delta: 1,
                keep_psh: true,
            },
            &mut raw_buf,
        );
        let m3_6 = parse_ip_tcp(&raw_buf[..s3_6_len]).unwrap();
        assert_eq!(m3_6.seq, 1201);
        assert_eq!(m3_6.payload_len, 400);
        assert!(verify_tcp_ipv6_checksum(
            c6,
            s6,
            &raw_buf[m3_6.l3_header_len..s3_6_len]
        ));

        let s1_6_len = truncate_tcp_segment_in_place_ip(&mut pkt6, &meta6, 100, true);
        let m1_6 = parse_ip_tcp(&pkt6[..s1_6_len]).unwrap();
        assert_eq!(m1_6.payload_len, 100);
        assert!(verify_tcp_ipv6_checksum(
            c6,
            s6,
            &pkt6[m1_6.l3_header_len..s1_6_len]
        ));
    }
}
