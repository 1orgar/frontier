use std::net::{Ipv4Addr, Ipv6Addr};

#[inline]
fn fold_u32(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

#[inline]
fn sum_slice(bytes: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &pair in chunks {
        acc += u16::from_be_bytes(pair) as u64;
    }
    if let &[last] = remainder {
        acc += u16::from_be_bytes([last, 0]) as u64;
    }
    acc
}

/// Computes generic RFC 1071 16-bit ones-complement Internet checksum (e.g. for ICMPv4).
#[inline]
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    !fold_u32(sum_slice(bytes))
}

/// Computes the full RFC 1071 IPv4 header checksum from scratch (ignoring `header[10..12]`).
#[inline]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    debug_assert!(header.len() >= 20 && header.len().is_multiple_of(4));
    let acc = sum_slice(&header[..10]) + sum_slice(&header[12..]);
    !fold_u32(acc)
}

/// Verifies an IPv4 header checksum over the full IHL header slice.
#[inline]
pub fn verify_ipv4_header_checksum(header: &[u8]) -> bool {
    header.len() >= 20 && fold_u32(sum_slice(header)) == 0xFFFF
}

/// Computes the full RFC 793 TCP over IPv4 checksum from scratch (ignoring `tcp_segment[16..18]`).
/// Required by ФТ-5 to handle Docker `veth` `CHECKSUM_PARTIAL` offloads safely.
#[inline]
pub fn tcp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    debug_assert!(tcp_segment.len() >= 20);
    let s = src.octets();
    let d = dst.octets();

    let mut acc: u64 = 0;
    acc += u16::from_be_bytes([s[0], s[1]]) as u64;
    acc += u16::from_be_bytes([s[2], s[3]]) as u64;
    acc += u16::from_be_bytes([d[0], d[1]]) as u64;
    acc += u16::from_be_bytes([d[2], d[3]]) as u64;
    acc += 6u64; // IPPROTO_TCP
    acc += tcp_segment.len() as u64;
    acc += sum_slice(&tcp_segment[..16]);
    acc += sum_slice(&tcp_segment[18..]);

    !fold_u32(acc)
}

/// Verifies the TCP over IPv4 checksum across pseudo-header + segment.
#[inline]
pub fn verify_tcp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> bool {
    if tcp_segment.len() < 20 {
        return false;
    }
    let s = src.octets();
    let d = dst.octets();
    let mut acc: u64 = 0;
    acc += u16::from_be_bytes([s[0], s[1]]) as u64;
    acc += u16::from_be_bytes([s[2], s[3]]) as u64;
    acc += u16::from_be_bytes([d[0], d[1]]) as u64;
    acc += u16::from_be_bytes([d[2], d[3]]) as u64;
    acc += 6u64;
    acc += tcp_segment.len() as u64;
    acc += sum_slice(tcp_segment);
    fold_u32(acc) == 0xFFFF
}

/// Computes the full RFC 8200 TCP over IPv6 checksum from scratch (ignoring `tcp_segment[16..18]`).
#[inline]
pub fn tcp_ipv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, tcp_segment: &[u8]) -> u16 {
    debug_assert!(tcp_segment.len() >= 20);
    let len = tcp_segment.len() as u32;
    let mut acc: u64 = 0;
    acc += sum_slice(&src.octets());
    acc += sum_slice(&dst.octets());
    acc += (len >> 16) as u64;
    acc += (len & 0xFFFF) as u64;
    acc += 6u64; // Next Header = TCP (6)
    acc += sum_slice(&tcp_segment[..16]);
    acc += sum_slice(&tcp_segment[18..]);
    !fold_u32(acc)
}

/// Verifies the TCP over IPv6 checksum across RFC 8200 pseudo-header + segment.
#[inline]
pub fn verify_tcp_ipv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, tcp_segment: &[u8]) -> bool {
    if tcp_segment.len() < 20 {
        return false;
    }
    let len = tcp_segment.len() as u32;
    let mut acc: u64 = 0;
    acc += sum_slice(&src.octets());
    acc += sum_slice(&dst.octets());
    acc += (len >> 16) as u64;
    acc += (len & 0xFFFF) as u64;
    acc += 6u64;
    acc += sum_slice(tcp_segment);
    fold_u32(acc) == 0xFFFF
}

/// Computes RFC 768 UDP over IPv4 checksum (ignoring `udp_packet[6..8]`; maps `0x0000 -> 0xFFFF`).
#[inline]
pub fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_packet: &[u8]) -> u16 {
    debug_assert!(udp_packet.len() >= 8);
    let s = src.octets();
    let d = dst.octets();
    let mut acc: u64 = 0;
    acc += u16::from_be_bytes([s[0], s[1]]) as u64;
    acc += u16::from_be_bytes([s[2], s[3]]) as u64;
    acc += u16::from_be_bytes([d[0], d[1]]) as u64;
    acc += u16::from_be_bytes([d[2], d[3]]) as u64;
    acc += 17u64; // IPPROTO_UDP
    acc += udp_packet.len() as u64;
    acc += sum_slice(&udp_packet[..6]);
    acc += sum_slice(&udp_packet[8..]);
    let csum = !fold_u32(acc);
    if csum == 0 { 0xFFFF } else { csum }
}

/// Computes RFC 8200 UDP over IPv6 checksum (ignoring `udp_packet[6..8]`; maps `0x0000 -> 0xFFFF`).
#[inline]
pub fn udp_ipv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_packet: &[u8]) -> u16 {
    debug_assert!(udp_packet.len() >= 8);
    let len = udp_packet.len() as u32;
    let mut acc: u64 = 0;
    acc += sum_slice(&src.octets());
    acc += sum_slice(&dst.octets());
    acc += (len >> 16) as u64;
    acc += (len & 0xFFFF) as u64;
    acc += 17u64; // Next Header = UDP (17)
    acc += sum_slice(&udp_packet[..6]);
    acc += sum_slice(&udp_packet[8..]);
    let csum = !fold_u32(acc);
    if csum == 0 { 0xFFFF } else { csum }
}

/// Computes RFC 4443 ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message (ignoring `icmp_packet[2..4]`).
#[inline]
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp_packet: &[u8]) -> u16 {
    debug_assert!(icmp_packet.len() >= 8);
    let len = icmp_packet.len() as u32;
    let mut acc: u64 = 0;
    acc += sum_slice(&src.octets());
    acc += sum_slice(&dst.octets());
    acc += (len >> 16) as u64;
    acc += (len & 0xFFFF) as u64;
    acc += 58u64; // Next Header = IPPROTO_ICMPV6 (58)
    acc += sum_slice(&icmp_packet[..2]);
    acc += sum_slice(&icmp_packet[4..]);
    !fold_u32(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_even_and_odd_payload_with_tsopt_and_sack() {
        let src = Ipv4Addr::new(203, 0, 113, 15);
        let dst = Ipv4Addr::new(172, 28, 0, 10);
        let src6: Ipv6Addr = "2001:db8:1::ab".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8:2::443".parse().unwrap();

        for payload_len in [0usize, 1, 5, 64, 99, 100, 1200] {
            let opts = [
                0x01, 0x01, 0x08, 0x0a, 0x00, 0x01, 0x02, 0x03, 0x00, 0x04, 0x05,
                0x06, // TSopt
                0x01, 0x01, 0x05, 0x0a, 0x00, 0x00, 0x00, 0xc8, 0x00, 0x00, 0x04,
                0xb0, // SACK
            ];
            let tcp_len = 20 + opts.len() + payload_len;
            let total_len = 20 + tcp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 54;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());

            pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
            pkt[32] = (((20 + opts.len()) / 4) as u8) << 4;
            pkt[33] = 0x10;
            pkt[40..40 + opts.len()].copy_from_slice(&opts);
            for (i, b) in pkt[40 + opts.len()..].iter_mut().enumerate() {
                *b = ((i * 31 + 7) & 0xFF) as u8;
            }
            // Simulate broken veth CHECKSUM_PARTIAL garbage in checksum fields before full recompute
            pkt[10..12].copy_from_slice(&[0xDE, 0xAD]);
            pkt[36..38].copy_from_slice(&[0xBE, 0xEF]);

            let ip_c = ipv4_header_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_c.to_be_bytes());
            let tcp_c = tcp_ipv4_checksum(src, dst, &pkt[20..]);
            pkt[36..38].copy_from_slice(&tcp_c.to_be_bytes());

            assert!(verify_ipv4_header_checksum(&pkt[..20]));
            assert!(verify_tcp_ipv4_checksum(src, dst, &pkt[20..]));

            // Also verify IPv6 TCP pseudo-header checksum over identical TCP segment
            pkt[36..38].copy_from_slice(&[0xCA, 0xFE]);
            let tcp6_c = tcp_ipv6_checksum(src6, dst6, &pkt[20..]);
            pkt[36..38].copy_from_slice(&tcp6_c.to_be_bytes());
            assert!(verify_tcp_ipv6_checksum(src6, dst6, &pkt[20..]));
        }
    }
}
