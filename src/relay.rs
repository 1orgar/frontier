use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tracing::{debug, info, warn};

use crate::config::ProxyProtoOut;
use crate::engine::FrontierEngine;
use crate::polymorph::FastRng;
use crate::proxy_proto::{PP2_SIGNATURE, encode_proxy_v1, encode_proxy_v2, parse_proxy_protocol};
use crate::tls::{TlsStreamOutcome, parse_tls_client_hello_streaming, should_desync_sni};

const MAX_CONCURRENT_RELAY_CONNS: usize = 4096;

struct RelaySlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for RelaySlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // RFC 6598 CGNAT / Tailscale
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || (v6.octets()[0] & 0xFE) == 0xFC // ULA fc00::/7
                || v6.to_ipv4_mapped().is_some_and(|v4| is_private_or_loopback(IpAddr::V4(v4)))
        }
    }
}

/// Spawns the optional L4 TCP Relay listener (`proxy_protocol.relay`), supporting:
/// - Inbound PROXY v1/v2 parsing (chaining relays while preserving real client IP),
/// - Outbound PROXY v1/v2 header emission to internal HAProxy (`accept-proxy`),
/// - Multi-read fragmented `ClientHello` reassembly + randomized `TCP_NODELAY` micro-chunking across `SNI`
///   (ideal when deployed on an entry perimeter relay node with `outbound_version: none`!),
/// - Zero-touch full-duplex streaming for WebSocket (`ws`/`wss`) and HTTP/2 (`h2`) traffic.
pub fn spawn_l4_relay(
    listen_addr: SocketAddr,
    upstream_addr: SocketAddr,
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(listen_addr)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;

    let init_out_ver = engine
        .config
        .read()
        .unwrap()
        .proxy_protocol
        .relay
        .outbound_version;
    if init_out_ver != ProxyProtoOut::None && !is_private_or_loopback(upstream_addr.ip()) {
        warn!(
            upstream = %upstream_addr,
            ?init_out_ver,
            "outbound PROXY protocol is enabled towards a public IP; plaintext PROXY headers across a DPI border expose :443 traffic (use `outbound_version: none` across external links)"
        );
    }

    info!(listen = %bound, upstream = %upstream_addr, "L4 TCP relay started");

    let active_conns = Arc::new(AtomicUsize::new(0));

    let handle = thread::Builder::new()
        .name("frontier-l4-relay".into())
        .spawn(move || {
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };

            while !shutdown.load(Ordering::Relaxed) {
                let rc = unsafe { libc::poll(&raw mut pfd, 1, 200) };
                if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                    continue;
                }

                while !shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client_stream, peer_addr)) => {
                            let prev = active_conns.fetch_add(1, Ordering::Relaxed);
                            if prev >= MAX_CONCURRENT_RELAY_CONNS {
                                active_conns.fetch_sub(1, Ordering::Relaxed);
                                continue;
                            }
                            let slot = RelaySlotGuard {
                                counter: Arc::clone(&active_conns),
                            };
                            let _ = client_stream.set_nonblocking(false);
                            let eng = Arc::clone(&engine);
                            thread::spawn(move || {
                                let _guard = slot;
                                if let Err(e) =
                                    handle_relay_conn(client_stream, peer_addr, upstream_addr, eng)
                                {
                                    debug!(peer = %peer_addr, "L4 relay connection closed: {e}");
                                }
                            });
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            warn!("L4 relay accept error: {e}");
                            break;
                        }
                    }
                }
            }
        })?;

    Ok((bound, handle))
}

fn read_initial_flight(
    client: &mut TcpStream,
    buf: &mut [u8; 4096],
    parse_in: bool,
) -> io::Result<usize> {
    let n0 = client.read(buf)?;
    if n0 == 0 {
        return Ok(0);
    }
    let mut filled = n0;
    let _ = client.set_read_timeout(Some(Duration::from_millis(40)));

    while filled < buf.len() {
        let mut tls_off = 0usize;
        if parse_in {
            if let Some(pp) = parse_proxy_protocol(&buf[..filled]) {
                tls_off = pp.header_len;
            } else if is_partial_proxy(&buf[..filled]) {
                match client.read(&mut buf[filled..]) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        filled += k;
                        continue;
                    }
                }
            }
        }

        match parse_tls_client_hello_streaming(&buf[tls_off..filled]) {
            TlsStreamOutcome::NeedMoreBytes { .. } => match client.read(&mut buf[filled..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => filled += k,
            },
            TlsStreamOutcome::Complete(_) | TlsStreamOutcome::NotTlsClientHello => break,
        }
    }

    let _ = client.set_read_timeout(None);
    Ok(filled)
}

fn is_partial_proxy(buf: &[u8]) -> bool {
    if (buf.len() < 6 && b"PROXY ".starts_with(buf))
        || (buf.starts_with(b"PROXY ") && buf.len() < 108 && !buf.windows(2).any(|w| w == b"\r\n"))
    {
        return true;
    }
    if buf.len() < 12 && PP2_SIGNATURE.starts_with(buf) {
        return true;
    }
    if buf.len() >= 12 && buf[..12] == PP2_SIGNATURE {
        if buf.len() < 16 {
            return true;
        }
        let plen = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        if buf.len() < 16 + plen {
            return true;
        }
    }
    false
}

fn handle_relay_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    upstream_addr: SocketAddr,
    engine: Arc<FrontierEngine>,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let local_dst = client.local_addr()?;

    let mut upstream = TcpStream::connect_timeout(&upstream_addr, Duration::from_secs(10))?;
    let _ = upstream.set_nodelay(true);

    engine
        .metrics
        .l4_relay_connections
        .fetch_add(1, Ordering::Relaxed);

    let (outbound_mode, parse_in, randomize_writes, chunk_min, chunk_max, bypass_snis, target_snis) = {
        let cfg = engine.config.read().unwrap();
        (
            cfg.proxy_protocol.relay.outbound_version,
            cfg.proxy_protocol.parse_inbound,
            cfg.proxy_protocol.relay.randomize_initial_writes,
            cfg.proxy_protocol.relay.chunk_min,
            cfg.proxy_protocol.relay.chunk_max,
            cfg.desync.bypass_sni_domains.clone(),
            cfg.desync.sni_domains.clone(),
        )
    };

    let mut init_buf = [0u8; 4096];
    let n = read_initial_flight(&mut client, &mut init_buf, parse_in)?;
    if n == 0 {
        return Ok(());
    }
    let first_chunk = &init_buf[..n];

    let mut effective_client = peer_addr;
    let mut effective_dst = local_dst;
    let mut payload = first_chunk;
    if parse_in && let Some(pp) = parse_proxy_protocol(first_chunk) {
        if let Some(ca) = pp.client_addr {
            effective_client = ca;
        }
        if let Some(sa) = pp.server_addr {
            effective_dst = sa;
        }
        payload = &first_chunk[pp.header_len..];
    }

    match outbound_mode {
        ProxyProtoOut::None => {}
        ProxyProtoOut::V1 => {
            let mut hdr = Vec::with_capacity(64);
            encode_proxy_v1(effective_client, effective_dst, &mut hdr);
            upstream.write_all(&hdr)?;
            engine
                .metrics
                .proxy_proto_v1
                .fetch_add(1, Ordering::Relaxed);
        }
        ProxyProtoOut::V2 => {
            let mut hdr = Vec::with_capacity(32);
            encode_proxy_v2(effective_client, effective_dst, &mut hdr);
            upstream.write_all(&hdr)?;
            engine
                .metrics
                .proxy_proto_v2
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    let ch = match parse_tls_client_hello_streaming(payload) {
        TlsStreamOutcome::Complete(info) => Some(info),
        _ => None,
    };
    if let Some(info) = ch
        && info.has_h2_alpn
    {
        engine.metrics.h2_alpn_seen.fetch_add(1, Ordering::Relaxed);
    }

    let do_split = ch
        .as_ref()
        .is_some_and(|info| should_desync_sni(info.sni, &bypass_snis, &target_snis));

    if do_split && payload.len() >= 48 {
        let rng = FastRng::new();
        // Split 1: TLS record header (`2..5B`) + Split 2: right through SNI hostname!
        let rec_cut = if randomize_writes {
            rng.range_usize(2, 5)
        } else {
            3
        };
        upstream.write_all(&payload[..rec_cut])?;
        upstream.flush()?;

        let sni_cut = if randomize_writes {
            if let Some((sni_s, sni_e)) = ch.and_then(|c| c.sni_span) {
                let mid = sni_s + ((sni_e - sni_s) / 2).max(1);
                mid.clamp(rec_cut + 4, payload.len() - 16)
            } else {
                rng.range_usize(16, 48)
                    .clamp(rec_cut + 4, payload.len() - 16)
            }
        } else {
            24.clamp(rec_cut + 4, payload.len() - 16)
        };

        upstream.write_all(&payload[rec_cut..sni_cut])?;
        upstream.flush()?;

        let mut cursor = sni_cut;
        let cmin = chunk_min.max(8);
        let cmax = chunk_max.max(cmin);
        while cursor < payload.len() {
            let rem = payload.len() - cursor;
            let take = if randomize_writes && rem > cmin {
                rng.range_usize(cmin, cmax).min(rem)
            } else {
                rem
            };
            upstream.write_all(&payload[cursor..cursor + take])?;
            upstream.flush()?;
            cursor += take;
        }
        engine.metrics.sni_desync.fetch_add(1, Ordering::Relaxed);
    } else if !payload.is_empty() {
        upstream.write_all(payload)?;
        upstream.flush()?;
        if ch.is_some() {
            engine
                .metrics
                .sni_fastpath_bypass
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    let mut client_reader = client.try_clone()?;
    let mut upstream_writer = upstream.try_clone()?;

    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = c2u.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::tls::build_client_hello_fixture;

    #[test]
    fn test_l4_relay_proxy_v1_v2_tls_ws_and_http2_bidirectional() {
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend.local_addr().unwrap();

        let backend_thread = thread::spawn(move || {
            for idx in 0..3 {
                let (mut sock, _) = backend.accept().unwrap();
                let mut buf = [0u8; 4096];
                let mut collected = Vec::new();
                while collected.len() < 64 {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    collected.extend_from_slice(&buf[..n]);
                }
                let pp = parse_proxy_protocol(&collected).expect("valid PROXY header");
                let tls_off = pp.header_len;
                while collected.len() < tls_off + 5 {
                    let n = sock.read(&mut buf).unwrap();
                    collected.extend_from_slice(&buf[..n]);
                }
                let tls_rec_len =
                    u16::from_be_bytes([collected[tls_off + 3], collected[tls_off + 4]]) as usize;
                let full_expected = tls_off + 5 + tls_rec_len;
                while collected.len() < full_expected {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    collected.extend_from_slice(&buf[..n]);
                }
                if idx < 2 {
                    assert_eq!(pp.version, 2);
                } else {
                    assert_eq!(pp.version, 1);
                    assert_eq!(
                        pp.client_addr,
                        Some("198.51.100.99:55111".parse().unwrap()),
                        "inbound PROXY header client IP must be preserved across relay chain"
                    );
                }
                sock.write_all(&collected[pp.header_len..]).unwrap();

                let n2 = sock.read(&mut buf).unwrap();
                if n2 > 0 {
                    sock.write_all(&buf[..n2]).unwrap();
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.proxy_protocol.relay.outbound_version = ProxyProtoOut::V2;
        let engine = FrontierEngine::new(cfg);

        let shutdown = Arc::new(AtomicBool::new(false));
        let (relay_addr, relay_handle) = spawn_l4_relay(
            "127.0.0.1:0".parse().unwrap(),
            backend_addr,
            Arc::clone(&engine),
            Arc::clone(&shutdown),
        )
        .unwrap();

        // 1. Target TLS domain (`example.com`) sent in 2 fragmented writes -> coalesced & split across SNI!
        {
            let mut c1 = TcpStream::connect(relay_addr).unwrap();
            let _ = c1.set_nodelay(true);
            let ch_target = build_client_hello_fixture("example.com", false, 500);
            c1.write_all(&ch_target[..11]).unwrap();
            thread::sleep(Duration::from_millis(5));
            c1.write_all(&ch_target[11..]).unwrap();
            let mut echo1 = vec![0u8; ch_target.len()];
            c1.read_exact(&mut echo1).unwrap();
            assert_eq!(echo1, ch_target);

            c1.write_all(b"\x81\x05hello").unwrap();
            let mut ws_reply = [0u8; 7];
            c1.read_exact(&mut ws_reply).unwrap();
            assert_eq!(&ws_reply, b"\x81\x05hello");
        }

        // 2. Web/HTTP2/WS domain (`ws.example.com`) -> zero-split pass-through + PROXY v2 + H2 preface
        {
            let mut c2 = TcpStream::connect(relay_addr).unwrap();
            let ch_web = build_client_hello_fixture("ws.example.com", true, 400);
            c2.write_all(&ch_web).unwrap();
            let mut echo2 = vec![0u8; ch_web.len()];
            c2.read_exact(&mut echo2).unwrap();
            assert_eq!(echo2, ch_web);

            c2.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
            let mut h2_reply = [0u8; 24];
            c2.read_exact(&mut h2_reply).unwrap();
            assert_eq!(&h2_reply, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        }

        // 3. Switch runtime config to outbound PROXY v1 and send chained inbound PROXY v2
        {
            engine
                .config
                .write()
                .unwrap()
                .proxy_protocol
                .relay
                .outbound_version = ProxyProtoOut::V1;
            let mut c3 = TcpStream::connect(relay_addr).unwrap();
            let mut chained = Vec::new();
            encode_proxy_v2(
                "198.51.100.99:55111".parse().unwrap(),
                "172.28.0.10:443".parse().unwrap(),
                &mut chained,
            );
            let ch_web = build_client_hello_fixture("id.example.com", false, 350);
            chained.extend_from_slice(&ch_web);
            c3.write_all(&chained).unwrap();

            let mut echo3 = vec![0u8; ch_web.len()];
            c3.read_exact(&mut echo3).unwrap();
            assert_eq!(echo3, ch_web);
            c3.write_all(b"PING").unwrap();
            let mut pong = [0u8; 4];
            c3.read_exact(&mut pong).unwrap();
            assert_eq!(&pong, b"PING");
        }

        backend_thread.join().unwrap();
        shutdown.store(true, Ordering::Relaxed);
        relay_handle.join().unwrap();

        assert_eq!(engine.metrics.proxy_proto_v2.load(Ordering::Relaxed), 2);
        assert_eq!(engine.metrics.proxy_proto_v1.load(Ordering::Relaxed), 1);
        assert_eq!(engine.metrics.sni_desync.load(Ordering::Relaxed), 1);
        assert_eq!(
            engine.metrics.sni_fastpath_bypass.load(Ordering::Relaxed),
            2
        );
        assert_eq!(engine.metrics.h2_alpn_seen.load(Ordering::Relaxed), 1);
    }
}
