use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const PP2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeaderInfo {
    /// Total byte length of the PROXY v1/v2 header at the beginning of the payload.
    pub header_len: usize,
    /// Protocol version (`1` or `2`).
    pub version: u8,
    /// Original client source address extracted from the PROXY header, if present.
    pub client_addr: Option<SocketAddr>,
    /// Original server destination address extracted from the PROXY header, if present.
    pub server_addr: Option<SocketAddr>,
}

/// Zero-allocation parser for HAProxy PROXY protocol v1 and v2 headers at the start of `buf`.
pub fn parse_proxy_protocol(buf: &[u8]) -> Option<ProxyHeaderInfo> {
    if buf.len() >= 16 && buf[..12] == PP2_SIGNATURE {
        return parse_v2(buf);
    }
    if buf.starts_with(b"PROXY ") {
        return parse_v1(buf);
    }
    None
}

fn parse_v2(buf: &[u8]) -> Option<ProxyHeaderInfo> {
    let ver_cmd = buf[12];
    if (ver_cmd >> 4) != 0x02 {
        return None;
    }
    let cmd = ver_cmd & 0x0F;
    if cmd > 0x01 {
        return None;
    }
    let fam_proto = buf[13];
    let payload_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total_len = 16usize.checked_add(payload_len)?;
    if buf.len() < total_len {
        return None;
    }

    if cmd == 0x00 {
        // LOCAL command (health check / self connection)
        return Some(ProxyHeaderInfo {
            header_len: total_len,
            version: 2,
            client_addr: None,
            server_addr: None,
        });
    }

    match fam_proto >> 4 {
        0x01 if payload_len >= 12 => {
            let src_ip = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
            let dst_ip = Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]);
            let src_port = u16::from_be_bytes([buf[24], buf[25]]);
            let dst_port = u16::from_be_bytes([buf[26], buf[27]]);
            Some(ProxyHeaderInfo {
                header_len: total_len,
                version: 2,
                client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                server_addr: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
            })
        }
        0x02 if payload_len >= 36 => {
            let mut s_oct = [0u8; 16];
            let mut d_oct = [0u8; 16];
            s_oct.copy_from_slice(&buf[16..32]);
            d_oct.copy_from_slice(&buf[32..48]);
            let src_port = u16::from_be_bytes([buf[48], buf[49]]);
            let dst_port = u16::from_be_bytes([buf[50], buf[51]]);
            Some(ProxyHeaderInfo {
                header_len: total_len,
                version: 2,
                client_addr: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(s_oct)), src_port)),
                server_addr: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(d_oct)), dst_port)),
            })
        }
        _ => Some(ProxyHeaderInfo {
            header_len: total_len,
            version: 2,
            client_addr: None,
            server_addr: None,
        }),
    }
}

fn parse_v1(buf: &[u8]) -> Option<ProxyHeaderInfo> {
    // Max PROXY v1 line length per spec is 107 bytes including \r\n
    let scan_limit = buf.len().min(108);
    let window = &buf[..scan_limit];
    let crlf_pos = window.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&window[6..crlf_pos]).ok()?;
    let header_len = crlf_pos + 2;

    if line.starts_with("UNKNOWN") {
        return Some(ProxyHeaderInfo {
            header_len,
            version: 1,
            client_addr: None,
            server_addr: None,
        });
    }

    let mut parts = line.split(' ');
    let proto = parts.next()?;
    let src_ip_s = parts.next()?;
    let dst_ip_s = parts.next()?;
    let src_port_s = parts.next()?;
    let dst_port_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let src_port: u16 = src_port_s.parse().ok()?;
    let dst_port: u16 = dst_port_s.parse().ok()?;

    match proto {
        "TCP4" => {
            let src_ip: Ipv4Addr = src_ip_s.parse().ok()?;
            let dst_ip: Ipv4Addr = dst_ip_s.parse().ok()?;
            Some(ProxyHeaderInfo {
                header_len,
                version: 1,
                client_addr: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                server_addr: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
            })
        }
        "TCP6" => {
            let src_ip: Ipv6Addr = src_ip_s.parse().ok()?;
            let dst_ip: Ipv6Addr = dst_ip_s.parse().ok()?;
            Some(ProxyHeaderInfo {
                header_len,
                version: 1,
                client_addr: Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)),
                server_addr: Some(SocketAddr::new(IpAddr::V6(dst_ip), dst_port)),
            })
        }
        _ => None,
    }
}

/// Encodes a PROXY protocol v1 header into `out`.
pub fn encode_proxy_v1(client: SocketAddr, server: SocketAddr, out: &mut Vec<u8>) {
    use std::io::Write;
    match (client, server) {
        (SocketAddr::V4(c), SocketAddr::V4(s)) => {
            let _ = write!(
                out,
                "PROXY TCP4 {} {} {} {}\r\n",
                c.ip(),
                s.ip(),
                c.port(),
                s.port()
            );
        }
        (SocketAddr::V6(c), SocketAddr::V6(s)) => {
            let _ = write!(
                out,
                "PROXY TCP6 {} {} {} {}\r\n",
                c.ip(),
                s.ip(),
                c.port(),
                s.port()
            );
        }
        _ => {
            out.extend_from_slice(b"PROXY UNKNOWN\r\n");
        }
    }
}

/// Encodes a binary PROXY protocol v2 header into `out`.
pub fn encode_proxy_v2(client: SocketAddr, server: SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&PP2_SIGNATURE);
    match (client, server) {
        (SocketAddr::V4(c), SocketAddr::V4(s)) => {
            out.push(0x21); // version 2, PROXY command
            out.push(0x11); // AF_INET + STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&c.ip().octets());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&c.port().to_be_bytes());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
        (SocketAddr::V6(c), SocketAddr::V6(s)) => {
            out.push(0x21);
            out.push(0x21); // AF_INET6 + STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&c.ip().octets());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&c.port().to_be_bytes());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
        _ => {
            out.push(0x20); // LOCAL / UNSPEC
            out.push(0x00);
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_v1_v4_v6_unknown_roundtrip() {
        let c4: SocketAddr = "203.0.113.7:54321".parse().unwrap();
        let s4: SocketAddr = "172.28.0.10:443".parse().unwrap();
        let mut buf = Vec::new();
        encode_proxy_v1(c4, s4, &mut buf);
        buf.extend_from_slice(b"\x16\x03\x01");
        let parsed = parse_proxy_protocol(&buf).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.client_addr, Some(c4));
        assert_eq!(parsed.server_addr, Some(s4));
        assert_eq!(&buf[parsed.header_len..], b"\x16\x03\x01");

        let c6: SocketAddr = "[2001:db8::1]:44000".parse().unwrap();
        let s6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mut buf6 = Vec::new();
        encode_proxy_v1(c6, s6, &mut buf6);
        let p6 = parse_proxy_protocol(&buf6).unwrap();
        assert_eq!(p6.client_addr, Some(c6));

        let mut unk = Vec::new();
        encode_proxy_v1(c4, s6, &mut unk);
        let pu = parse_proxy_protocol(&unk).unwrap();
        assert_eq!(pu.client_addr, None);
    }

    #[test]
    fn test_proxy_v2_v4_v6_local_and_tlv_roundtrip() {
        let c4: SocketAddr = "198.51.100.42:60123".parse().unwrap();
        let s4: SocketAddr = "172.28.0.10:443".parse().unwrap();
        let mut buf = Vec::new();
        encode_proxy_v2(c4, s4, &mut buf);
        // Append a 6-byte TLV (e.g. PP2_TYPE_ALPN = 0x01, len=3, "h2!") and adjust payload_len
        buf.extend_from_slice(&[0x01, 0x00, 0x03, b'h', b'2', b'!']);
        buf[14..16].copy_from_slice(&18u16.to_be_bytes());
        buf.extend_from_slice(b"TLS_PAYLOAD");

        let parsed = parse_proxy_protocol(&buf).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.header_len, 16 + 18);
        assert_eq!(parsed.client_addr, Some(c4));
        assert_eq!(&buf[parsed.header_len..], b"TLS_PAYLOAD");

        let c6: SocketAddr = "[2001:db8::9]:51000".parse().unwrap();
        let s6: SocketAddr = "[2001:db8::8]:443".parse().unwrap();
        let mut buf6 = Vec::new();
        encode_proxy_v2(c6, s6, &mut buf6);
        let p6 = parse_proxy_protocol(&buf6).unwrap();
        assert_eq!(p6.client_addr, Some(c6));

        // Mixed families -> LOCAL
        let mut loc = Vec::new();
        encode_proxy_v2(c4, s6, &mut loc);
        let pl = parse_proxy_protocol(&loc).unwrap();
        assert_eq!(pl.version, 2);
        assert_eq!(pl.client_addr, None);

        // Plain TLS must return None
        assert!(parse_proxy_protocol(b"\x16\x03\x01\x02\x00").is_none());
    }
}
