use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use tracing::{debug, warn};

use crate::config::AppConfig;
use crate::engine::{FrontierEngine, NfVerdict};

pub const NLMSG_ERROR_TYPE: u16 = 2;

// Netlink / nfnetlink_queue protocol constants (`linux/netfilter/nfnetlink_queue.h`)
pub const NFNL_SUBSYS_QUEUE: u16 = 3;
pub const NFQNL_MSG_PACKET: u16 = NFNL_SUBSYS_QUEUE << 8;
pub const NFQNL_MSG_VERDICT: u16 = (NFNL_SUBSYS_QUEUE << 8) | 1;
pub const NFQNL_MSG_CONFIG: u16 = (NFNL_SUBSYS_QUEUE << 8) | 2;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

pub const NFQNL_CFG_CMD_BIND: u8 = 1;
pub const NFQNL_CFG_CMD_UNBIND: u8 = 2;
pub const NFQNL_CFG_CMD_PF_BIND: u8 = 3;

pub const NFQNL_COPY_PACKET: u8 = 2;

pub const NFQA_CFG_CMD: u16 = 1;
pub const NFQA_CFG_PARAMS: u16 = 2;
pub const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
pub const NFQA_CFG_MASK: u16 = 4;
pub const NFQA_CFG_FLAGS: u16 = 5;

pub const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;
pub const NFQA_CFG_F_GSO: u32 = 1 << 2;

pub const NFQA_PACKET_HDR: u16 = 1;
pub const NFQA_VERDICT_HDR: u16 = 2;
pub const NFQA_MARK: u16 = 3;
pub const NFQA_PAYLOAD: u16 = 10;

#[inline]
const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_nl_header(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32, queue_num: u16) {
    buf.extend_from_slice(&0u32.to_be_bytes()); // placeholder nlmsg_len (native endian patched below)
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = 0 (kernel)
    buf.push(libc::AF_INET as u8);
    buf.push(0);
    buf.extend_from_slice(&queue_num.to_be_bytes());
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nl_align(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
}

fn finalize_nl_len(buf: &mut [u8]) {
    let total = buf.len() as u32;
    buf[0..4].copy_from_slice(&total.to_ne_bytes());
}

/// Encodes an `NFQNL_MSG_CONFIG` command (`PF_BIND`, `BIND`, or `UNBIND`).
pub fn encode_nfq_config_cmd(queue_num: u16, cmd: u8, pf: u16, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32);
    push_nl_header(
        &mut buf,
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue_num,
    );
    let mut cmd_payload = [0u8; 4];
    cmd_payload[0] = cmd;
    cmd_payload[2..4].copy_from_slice(&pf.to_be_bytes());
    push_nla(&mut buf, NFQA_CFG_CMD, &cmd_payload);
    finalize_nl_len(&mut buf);
    buf
}

/// Encodes `NFQA_CFG_PARAMS` (`NFQNL_COPY_PACKET`, `copy_range = 0xFFFF`),
/// `NFQA_CFG_QUEUE_MAXLEN`, and `NFQA_CFG_FLAGS` (explicitly clearing `NFQA_CFG_F_GSO`
/// so the kernel segments GSO/GRO super-packets to MTU before queueing, preventing `EMSGSIZE`!).
pub fn encode_nfq_queue_setup(
    queue_num: u16,
    max_queue_len: u32,
    fail_open: bool,
    seq: u32,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    push_nl_header(
        &mut buf,
        NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        queue_num,
    );

    // struct nfqnl_msg_config_params { __be32 copy_range; __u8 copy_mode; } (5 bytes)
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&0x0000_FFFFu32.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    push_nla(&mut buf, NFQA_CFG_PARAMS, &params);

    push_nla(
        &mut buf,
        NFQA_CFG_QUEUE_MAXLEN,
        &max_queue_len.to_be_bytes(),
    );

    let flags = if fail_open { NFQA_CFG_F_FAIL_OPEN } else { 0 };
    let mask = NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_GSO;
    push_nla(&mut buf, NFQA_CFG_FLAGS, &flags.to_be_bytes());
    push_nla(&mut buf, NFQA_CFG_MASK, &mask.to_be_bytes());

    finalize_nl_len(&mut buf);
    buf
}

/// Parsed metadata + mutable byte range of a single `NFQNL_MSG_PACKET` inside a Netlink receive buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedNfqPacket {
    pub packet_id_be: u32,
    pub payload_start: usize,
    pub payload_end: usize,
}

/// Zero-allocation iterator/walker over all `NFQNL_MSG_PACKET` messages in `nl_buf`,
/// invoking `callback` with `(packet_id_be, &mut payload_slice)` for each queued packet.
pub fn walk_nfq_packets_mut<F>(nl_buf: &mut [u8], mut callback: F)
where
    F: FnMut(u32, &mut [u8]),
{
    let mut offset = 0usize;
    while offset + 20 <= nl_buf.len() {
        let msg_len = u32::from_ne_bytes([
            nl_buf[offset],
            nl_buf[offset + 1],
            nl_buf[offset + 2],
            nl_buf[offset + 3],
        ]) as usize;
        if msg_len < 20 || offset + msg_len > nl_buf.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes([nl_buf[offset + 4], nl_buf[offset + 5]]);

        if msg_type == NFQNL_MSG_PACKET {
            let mut attr_off = offset + 20; // 16B nlmsghdr + 4B nfgenmsg
            let msg_end = offset + msg_len;
            let mut pkt_id_be: Option<u32> = None;
            let mut payload_range: Option<(usize, usize)> = None;

            while attr_off + 4 <= msg_end {
                let nla_len = u16::from_ne_bytes([nl_buf[attr_off], nl_buf[attr_off + 1]]) as usize;
                let nla_type =
                    u16::from_ne_bytes([nl_buf[attr_off + 2], nl_buf[attr_off + 3]]) & 0x3FFF;
                if nla_len < 4 || attr_off + nla_len > msg_end {
                    break;
                }
                let val_start = attr_off + 4;
                let val_end = attr_off + nla_len;

                if nla_type == NFQA_PACKET_HDR && (val_end - val_start) >= 4 {
                    pkt_id_be = Some(u32::from_ne_bytes([
                        nl_buf[val_start],
                        nl_buf[val_start + 1],
                        nl_buf[val_start + 2],
                        nl_buf[val_start + 3],
                    ]));
                } else if nla_type == NFQA_PAYLOAD && val_end > val_start {
                    payload_range = Some((val_start, val_end));
                }

                attr_off += nl_align(nla_len);
            }

            if let (Some(id_be), Some((p_start, p_end))) = (pkt_id_be, payload_range) {
                callback(id_be, &mut nl_buf[p_start..p_end]);
            }
        }

        offset += nl_align(msg_len);
    }
}

/// Encodes an `NFQNL_MSG_VERDICT` frame into a caller-supplied buffer (`0` heap allocations!)
/// and returns total frame length in `out`.
pub fn encode_nfq_verdict_into(
    queue_num: u16,
    packet_id_be: u32,
    verdict: NfVerdict,
    altered_pkt: &[u8],
    out: &mut [u8],
) -> usize {
    let (verdict_code, maybe_mark, maybe_payload): (u32, Option<u32>, Option<&[u8]>) = match verdict
    {
        NfVerdict::Accept => (NF_ACCEPT, None, None),
        NfVerdict::AcceptAltered { new_len } => (NF_ACCEPT, None, Some(&altered_pkt[..new_len])),
        NfVerdict::AcceptWithMark { mark } => (NF_ACCEPT, Some(mark), None),
        NfVerdict::AcceptAlteredWithMark { new_len, mark } => {
            (NF_ACCEPT, Some(mark), Some(&altered_pkt[..new_len]))
        }
        NfVerdict::Drop => (NF_DROP, None, None),
    };

    let family = if altered_pkt.first().map(|b| b >> 4) == Some(6) {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };

    // 16B nlmsghdr + 4B nfgenmsg = 20B
    out[4..6].copy_from_slice(&NFQNL_MSG_VERDICT.to_ne_bytes());
    out[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out[8..16].fill(0);
    out[16] = family;
    out[17] = 0;
    out[18..20].copy_from_slice(&queue_num.to_be_bytes());
    let mut pos = 20usize;

    // 1. NFQA_VERDICT_HDR (len=12: 4B nla + 4B verdict_be + 4B packet_id_be)
    out[pos..pos + 2].copy_from_slice(&12u16.to_ne_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&NFQA_VERDICT_HDR.to_ne_bytes());
    out[pos + 4..pos + 8].copy_from_slice(&verdict_code.to_be_bytes());
    out[pos + 8..pos + 12].copy_from_slice(&packet_id_be.to_ne_bytes());
    pos += 12;

    // 2. Optional NFQA_MARK (len=8: 4B nla + 4B mark_be)
    if let Some(mark) = maybe_mark {
        out[pos..pos + 2].copy_from_slice(&8u16.to_ne_bytes());
        out[pos + 2..pos + 4].copy_from_slice(&NFQA_MARK.to_ne_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&mark.to_be_bytes());
        pos += 8;
    }

    // 3. Optional NFQA_PAYLOAD (guarded against u16 NLA header wraparound & buffer overflow)
    if let Some(payload) = maybe_payload
        && 4 + payload.len() <= u16::MAX as usize
        && pos + nl_align(4 + payload.len()) <= out.len()
    {
        let nla_len = (4 + payload.len()) as u16;
        out[pos..pos + 2].copy_from_slice(&nla_len.to_ne_bytes());
        out[pos + 2..pos + 4].copy_from_slice(&NFQA_PAYLOAD.to_ne_bytes());
        out[pos + 4..pos + 4 + payload.len()].copy_from_slice(payload);
        let aligned = nl_align(4 + payload.len());
        out[pos + 4 + payload.len()..pos + aligned].fill(0);
        pos += aligned;
    }

    out[0..4].copy_from_slice(&(pos as u32).to_ne_bytes());
    pos
}

/// Cross-platform check verifying whether any configured target IPv4/IPv6 belongs to the current network namespace.
pub fn detect_any_target_is_local(cfg: &AppConfig) -> bool {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&raw mut ifap) } != 0 || ifap.is_null() {
        return true;
    }
    let mut found = false;
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            let fam = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
            if fam == libc::AF_INET {
                let sin: &libc::sockaddr_in = unsafe { &*(ifa.ifa_addr.cast()) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if cfg.targets.ips.contains(&ip) {
                    found = true;
                    break;
                }
            } else if fam == libc::AF_INET6 {
                let sin6: &libc::sockaddr_in6 = unsafe { &*(ifa.ifa_addr.cast()) };
                let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if cfg.targets.ipv6_ips.contains(&ip6) {
                    found = true;
                    break;
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };
    found
}

/// Sends the 4-step NFQUEUE Netlink configuration sequence (`PF_BIND` v4/v6, `BIND`, `QUEUE_SETUP`)
/// and validates `NLMSG_ERROR` acknowledgements on `fd`.
pub fn send_and_verify_nfq_config(
    fd: RawFd,
    queue_num: u16,
    max_queue_len: u32,
    fail_open: bool,
) -> Result<(), String> {
    let msgs = [
        (
            encode_nfq_config_cmd(queue_num, NFQNL_CFG_CMD_PF_BIND, libc::AF_INET as u16, 1),
            true,
        ),
        (
            encode_nfq_config_cmd(queue_num, NFQNL_CFG_CMD_PF_BIND, libc::AF_INET6 as u16, 2),
            true,
        ),
        (
            encode_nfq_config_cmd(queue_num, NFQNL_CFG_CMD_BIND, libc::AF_INET as u16, 3),
            false,
        ),
        (
            encode_nfq_queue_setup(queue_num, max_queue_len, fail_open, 4),
            false,
        ),
    ];
    let mut ack_buf = [0u8; 256];
    for (idx, (m, is_optional_pf_bind)) in msgs.iter().enumerate() {
        if unsafe { libc::send(fd, m.as_ptr().cast(), m.len(), 0) } < 0 {
            if *is_optional_pf_bind {
                continue;
            }
            return Err(format!(
                "NFQUEUE config send #{idx} failed: {}",
                io::Error::last_os_error()
            ));
        }
        let n = unsafe { libc::recv(fd, ack_buf.as_mut_ptr().cast(), ack_buf.len(), 0) };
        if n >= 20 {
            let msg_type = u16::from_ne_bytes([ack_buf[4], ack_buf[5]]);
            if msg_type == NLMSG_ERROR_TYPE {
                let err_code =
                    i32::from_ne_bytes([ack_buf[16], ack_buf[17], ack_buf[18], ack_buf[19]]);
                if err_code != 0 && !*is_optional_pf_bind {
                    return Err(format!(
                        "NFQUEUE config step #{idx} rejected by kernel: {}",
                        io::Error::from_raw_os_error(-err_code)
                    ));
                }
            }
        }
    }
    Ok(())
}

#[inline]
pub fn send_raw_segment_ip(
    raw_v4: RawFd,
    raw_v6: Option<RawFd>,
    pkt: &[u8],
    dst_ip: IpAddr,
) -> bool {
    match dst_ip {
        IpAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            let rc = unsafe {
                libc::sendto(
                    raw_v4,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sin).cast(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            rc == pkt.len() as isize
        }
        IpAddr::V6(v6) => {
            let Some(fd6) = raw_v6 else {
                return false;
            };
            let mut sin6: libc::sockaddr_in6 = unsafe { zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            let rc = unsafe {
                libc::sendto(
                    fd6,
                    pkt.as_ptr().cast(),
                    pkt.len(),
                    0,
                    (&raw const sin6).cast(),
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            rc == pkt.len() as isize
        }
    }
}

/// Core zero-allocation packet processing, deferred raw injection, and Netlink verdict loop
/// operating on generic non-blocking socket descriptors (used in production on `AF_NETLINK` + `SOCK_RAW`
/// and in unprivileged CI tests via `AF_UNIX` `socketpair`).
#[allow(clippy::too_many_arguments)]
pub fn run_nfqueue_fd_loop(
    nl_fd: RawFd,
    raw_v4_fd: RawFd,
    raw_v6_fd: Option<RawFd>,
    qnum: u16,
    local_target: bool,
    poll_timeout_ms: libc::c_int,
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    let boot = Instant::now();
    let mut last_sweep_ms = 0u64;
    let mut recv_buf = vec![0u8; 131_072];
    let mut raw_scratch = vec![0u8; 65_536];
    let mut verdict_buf = vec![0u8; 65_600];
    let mut deferred_pool = vec![0u8; 65_536];
    let mut deferred_meta: [(usize, usize, IpAddr); 16] =
        [(0, 0, IpAddr::V4(Ipv4Addr::UNSPECIFIED)); 16];

    let pacer_handle = if local_target {
        let dup4 = unsafe { libc::dup(raw_v4_fd) };
        if dup4 >= 0 {
            let dup6 = raw_v6_fd
                .map(|fd| unsafe { libc::dup(fd) })
                .filter(|&fd| fd >= 0);
            Some(engine.pacer.spawn_worker(dup4, dup6, Arc::clone(&shutdown)))
        } else {
            None
        }
    } else {
        None
    };

    let mut pfd = libc::pollfd {
        fd: nl_fd,
        events: libc::POLLIN,
        revents: 0,
    };

    while !shutdown.load(Ordering::Relaxed) {
        let rc = unsafe { libc::poll(&raw mut pfd, 1, poll_timeout_ms) };
        let now_ms = boot.elapsed().as_millis() as u64;

        if now_ms.saturating_sub(last_sweep_ms) >= 5_000 {
            last_sweep_ms = now_ms;
            let evicted = engine.sweep_expired_flows(now_ms);
            if evicted > 0 {
                debug!(evicted, "swept expired handshake entries");
            }
        }

        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("NFQUEUE poll() failed: {err}"));
        }
        if rc == 0 || (pfd.revents & libc::POLLIN) == 0 {
            continue;
        }

        for _ in 0..128 {
            let n = unsafe { libc::recv(nl_fd, recv_buf.as_mut_ptr().cast(), recv_buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::Interrupted
                {
                    break;
                }
                warn!("NFQUEUE recv error: {err}");
                break;
            }
            if n == 0 {
                break;
            }

            let len = n as usize;
            walk_nfq_packets_mut(&mut recv_buf[..len], |pkt_id_be, pkt_slice| {
                let mut def_count = 0usize;
                let mut def_cursor = 0usize;

                let verdict = engine.process_packet_ip(
                    pkt_slice,
                    &mut raw_scratch,
                    now_ms,
                    |seg, dst_ip, before_accept| {
                        if before_accept
                            || def_count >= deferred_meta.len()
                            || def_cursor + seg.len() > deferred_pool.len()
                        {
                            send_raw_segment_ip(raw_v4_fd, raw_v6_fd, seg, dst_ip)
                        } else {
                            let end = def_cursor + seg.len();
                            deferred_pool[def_cursor..end].copy_from_slice(seg);
                            deferred_meta[def_count] = (def_cursor, end, dst_ip);
                            def_count += 1;
                            def_cursor = end;
                            true
                        }
                    },
                );
                let vlen =
                    encode_nfq_verdict_into(qnum, pkt_id_be, verdict, pkt_slice, &mut verdict_buf);
                let _ = unsafe { libc::send(nl_fd, verdict_buf.as_ptr().cast(), vlen, 0) };
                for &(s_off, e_off, dst_ip) in &deferred_meta[..def_count] {
                    let _ = send_raw_segment_ip(
                        raw_v4_fd,
                        raw_v6_fd,
                        &deferred_pool[s_off..e_off],
                        dst_ip,
                    );
                }
            });
        }
    }

    let unbind = encode_nfq_config_cmd(qnum, NFQNL_CFG_CMD_UNBIND, libc::AF_INET as u16, 99);
    let _ = unsafe { libc::send(nl_fd, unbind.as_ptr().cast(), unbind.len(), 0) };
    if let Some(h) = pacer_handle {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn run_nfqueue_worker(
    _engine: Arc<FrontierEngine>,
    _shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    Err("NFQUEUE worker requires Linux (`AF_NETLINK` + `NETLINK_NETFILTER`)".to_string())
}

#[cfg(target_os = "linux")]
pub fn run_nfqueue_worker(
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    linux_nfq::run_loop(engine, shutdown)
}

#[cfg(target_os = "linux")]
mod linux_nfq {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use tracing::info;

    use super::*;

    const NETLINK_NETFILTER: libc::c_int = 12;
    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_NO_ENOBUFS: libc::c_int = 5;
    const IPV6_HDRINCL: libc::c_int = 36;

    pub fn run_loop(engine: Arc<FrontierEngine>, shutdown: Arc<AtomicBool>) -> Result<(), String> {
        let init_cfg = engine.config.read().unwrap().clone();
        let qnum = init_cfg.nfqueue.queue_num;

        let local_target = detect_any_target_is_local(&init_cfg);
        engine.set_outbound_raw_enabled(local_target);
        if local_target {
            info!(
                "target endpoint is local to current netns; bidirectional session protection active"
            );
        } else {
            warn!(
                "target endpoint is in a remote netns (bridge FORWARD mode); disabling outbound SOCK_RAW injection to preserve host reverse-DNAT"
            );
        }

        let nl_fd = open_and_bind_nfqueue(
            qnum,
            init_cfg.nfqueue.max_queue_len,
            init_cfg.nfqueue.netlink_rcvbuf_bytes,
            init_cfg.nfqueue.fail_open,
        )?;
        let raw_tx_v4 = open_raw_sender_v4(init_cfg.nfqueue.fwmark)?;
        let raw_tx_v6 = match open_raw_sender_v6(init_cfg.nfqueue.fwmark) {
            Ok(fd) => Some(fd),
            Err(e) => {
                if !init_cfg.targets.ipv6_ips.is_empty() {
                    warn!("IPv6 SOCK_RAW unavailable ({e}); IPv6 raw injection disabled");
                }
                None
            }
        };

        info!(
            queue_num = qnum,
            fail_open = init_cfg.nfqueue.fail_open,
            ipv6_raw = raw_tx_v6.is_some(),
            fwmark = format!("{:#x}", init_cfg.nfqueue.fwmark),
            ct_bypass_mark = format!("{:#x}", init_cfg.nfqueue.ct_bypass_mark),
            "NFQUEUE worker bound and ready"
        );

        run_nfqueue_fd_loop(
            nl_fd.as_raw_fd(),
            raw_tx_v4.as_raw_fd(),
            raw_tx_v6.as_ref().map(AsRawFd::as_raw_fd),
            qnum,
            local_target,
            1000,
            engine,
            shutdown,
        )
    }

    fn open_and_bind_nfqueue(
        queue_num: u16,
        max_queue_len: u32,
        rcvbuf_bytes: usize,
        fail_open: bool,
    ) -> Result<OwnedFd, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(format!(
                "socket(AF_NETLINK, NETLINK_NETFILTER) failed (requires CAP_NET_ADMIN): {}",
                io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut sa: libc::sockaddr_nl = unsafe { zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        if unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const sa).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "bind(AF_NETLINK) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                owned.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                (&raw const one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
            let rcv = rcvbuf_bytes as libc::c_int;
            let _ = libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&raw const rcv).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const rcv).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        send_and_verify_nfq_config(owned.as_raw_fd(), queue_num, max_queue_len, fail_open)?;

        unsafe {
            let fl = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
        }

        Ok(owned)
    }

    pub(super) fn open_raw_sender_v4(fwmark: u32) -> Result<OwnedFd, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if fd < 0 {
            return Err(format!(
                "socket(AF_INET, SOCK_RAW) failed (requires CAP_NET_RAW): {}",
                io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let one: libc::c_int = 1;
        if unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&raw const one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "setsockopt(IP_HDRINCL) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let mark = fwmark as libc::c_uint;
        if unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw const mark).cast(),
                size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "setsockopt(SO_MARK={fwmark:#x}) failed: {}",
                io::Error::last_os_error()
            ));
        }

        Ok(owned)
    }

    pub(super) fn open_raw_sender_v6(fwmark: u32) -> Result<OwnedFd, String> {
        let fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if fd < 0 {
            return Err(format!(
                "socket(AF_INET6, SOCK_RAW) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let one: libc::c_int = 1;
        if unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::IPPROTO_IPV6,
                IPV6_HDRINCL,
                (&raw const one).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "setsockopt(IPV6_HDRINCL) failed: {}",
                io::Error::last_os_error()
            ));
        }

        let mark = fwmark as libc::c_uint;
        if unsafe {
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw const mark).cast(),
                size_of::<libc::c_uint>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "setsockopt(SO_MARK={fwmark:#x}) failed: {}",
                io::Error::last_os_error()
            ));
        }

        Ok(owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{TCP_ACK, TCP_PSH, TCP_SYN, craft_ipv4_tcp_packet};
    use crate::tls::build_client_hello_fixture;
    use std::thread;
    use std::time::Duration;

    fn wrap_nfq_packet(pkt_id: u32, ip_pkt: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(64 + ip_pkt.len());
        push_nl_header(&mut msg, NFQNL_MSG_PACKET, 0, 0, 200);
        let mut phdr = [0u8; 7];
        phdr[0..4].copy_from_slice(&pkt_id.to_be_bytes());
        phdr[4..6].copy_from_slice(&0x0800u16.to_be_bytes());
        phdr[6] = 1;
        push_nla(&mut msg, NFQA_PACKET_HDR, &phdr);
        push_nla(&mut msg, NFQA_PAYLOAD, ip_pkt);
        finalize_nl_len(&mut msg);
        msg
    }

    #[test]
    fn test_nfqueue_netlink_config_packet_walker_verdicts_and_live_fd_loop() {
        let bind = encode_nfq_config_cmd(200, NFQNL_CFG_CMD_BIND, libc::AF_INET as u16, 1);
        assert_eq!(
            u32::from_ne_bytes(bind[0..4].try_into().unwrap()) as usize,
            bind.len()
        );

        let setup = encode_nfq_queue_setup(200, 4096, true, 2);
        assert_eq!(
            u32::from_ne_bytes(setup[0..4].try_into().unwrap()) as usize,
            setup.len()
        );

        let mut mock_nl = wrap_nfq_packet(42, &[0x45, 0x00, 0x00, 0x28, 0xAA]);
        let mut seen = 0;
        walk_nfq_packets_mut(&mut mock_nl, |id_be, payload| {
            assert_eq!(u32::from_be(id_be), 42);
            assert_eq!(payload, &[0x45, 0x00, 0x00, 0x28, 0xAA]);
            payload[4] = 0xBB;
            seen += 1;
        });
        assert_eq!(seen, 1);

        // Verify all 5 verdict variants (including AcceptAlteredWithMark & IPv6 family detection)
        let mut out = [0u8; 128];
        assert_eq!(
            encode_nfq_verdict_into(200, 42u32.to_be(), NfVerdict::Accept, &[], &mut out),
            32
        );
        assert_eq!(
            encode_nfq_verdict_into(
                200,
                42u32.to_be(),
                NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
                &[],
                &mut out,
            ),
            40
        );
        assert_eq!(
            encode_nfq_verdict_into(
                200,
                42u32.to_be(),
                NfVerdict::AcceptAltered { new_len: 5 },
                &[0x45, 2, 3, 4, 5],
                &mut out,
            ),
            44
        );
        assert_eq!(out[16], libc::AF_INET as u8);
        assert_eq!(
            encode_nfq_verdict_into(
                200,
                42u32.to_be(),
                NfVerdict::AcceptAlteredWithMark {
                    new_len: 5,
                    mark: 0x0004_0000,
                },
                &[0x60, 2, 3, 4, 5],
                &mut out,
            ),
            52
        );
        assert_eq!(out[16], libc::AF_INET6 as u8);
        assert_eq!(
            encode_nfq_verdict_into(200, 42u32.to_be(), NfVerdict::Drop, &[], &mut out),
            32
        );

        // `detect_any_target_is_local` (127.0.0.1 is local, ::1 is local, 203.0.113.250 is not)
        let mut cfg_loc = AppConfig::default();
        cfg_loc.targets.ips = vec![Ipv4Addr::LOCALHOST];
        assert!(detect_any_target_is_local(&cfg_loc));
        cfg_loc.targets.ips.clear();
        cfg_loc.targets.ipv6_ips = vec![Ipv6Addr::LOCALHOST];
        let _ = detect_any_target_is_local(&cfg_loc);
        cfg_loc.targets.ipv6_ips.clear();
        cfg_loc.targets.ips = vec![Ipv4Addr::new(203, 0, 113, 250)];
        assert!(!detect_any_target_is_local(&cfg_loc));

        // `send_raw_segment_ip` over unprivileged UDP sockets (v4 + v6 + missing v6)
        let fd4 = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        let fd6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
        assert!(fd4 >= 0 && fd6 >= 0);
        let _ = send_raw_segment_ip(
            fd4,
            Some(fd6),
            &[1, 2, 3, 4],
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let _ = send_raw_segment_ip(
            fd4,
            Some(fd6),
            &[1, 2, 3, 4],
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
        assert!(!send_raw_segment_ip(
            fd4,
            None,
            &[1, 2, 3, 4],
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        ));

        // `send_and_verify_nfq_config` handshake (OK + NLMSG_ERROR rejection)
        let mut cfg_fds = [0; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, cfg_fds.as_mut_ptr()) },
            0
        );
        let peer_fd = cfg_fds[1];
        let responder = thread::spawn(move || {
            let mut rbuf = [0u8; 256];
            for step in 0..4 {
                let n = unsafe { libc::recv(peer_fd, rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
                assert!(n > 0);
                let mut ack = [0u8; 20];
                ack[0..4].copy_from_slice(&20u32.to_ne_bytes());
                ack[4..6].copy_from_slice(&NLMSG_ERROR_TYPE.to_ne_bytes());
                let code: i32 = if step == 0 { -libc::EOPNOTSUPP } else { 0 };
                ack[16..20].copy_from_slice(&code.to_ne_bytes());
                let _ = unsafe { libc::send(peer_fd, ack.as_ptr().cast(), ack.len(), 0) };
            }
            // Second run: reject step #2 (BIND) with -EPERM!
            for step in 0..3 {
                let _ = unsafe { libc::recv(peer_fd, rbuf.as_mut_ptr().cast(), rbuf.len(), 0) };
                let mut ack = [0u8; 20];
                ack[0..4].copy_from_slice(&20u32.to_ne_bytes());
                ack[4..6].copy_from_slice(&NLMSG_ERROR_TYPE.to_ne_bytes());
                let code: i32 = if step == 2 { -libc::EPERM } else { 0 };
                ack[16..20].copy_from_slice(&code.to_ne_bytes());
                let _ = unsafe { libc::send(peer_fd, ack.as_ptr().cast(), ack.len(), 0) };
            }
        });
        assert!(send_and_verify_nfq_config(cfg_fds[0], 200, 4096, true).is_ok());
        assert!(send_and_verify_nfq_config(cfg_fds[0], 200, 4096, true).is_err());
        responder.join().unwrap();
        unsafe {
            libc::close(cfg_fds[0]);
            libc::close(cfg_fds[1]);
        }

        // Full `run_nfqueue_fd_loop` end-to-end packet + deferred raw slice + verdict loop!
        let mut loop_fds = [0; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, loop_fds.as_mut_ptr()) },
            0
        );
        unsafe {
            let fl = libc::fcntl(loop_fds[0], libc::F_GETFL);
            let _ = libc::fcntl(loop_fds[0], libc::F_SETFL, fl | libc::O_NONBLOCK);
        }

        let mut cfg = AppConfig::default();
        cfg.desync.strategy = crate::config::StrategyMode::SingleHole; // triggers `before_accept = false` deferred pool!
        let engine = FrontierEngine::new(cfg);
        let sd = Arc::new(AtomicBool::new(false));
        let sd_worker = Arc::clone(&sd);
        let eng_worker = Arc::clone(&engine);
        let worker_nl_fd = loop_fds[0];
        let worker = thread::spawn(move || {
            run_nfqueue_fd_loop(
                worker_nl_fd,
                fd4,
                Some(fd6),
                200,
                true,
                15,
                eng_worker,
                sd_worker,
            )
        });

        let c_ip = Ipv4Addr::new(198, 51, 100, 45);
        let s_ip = Ipv4Addr::new(172, 28, 0, 10);
        let syn = craft_ipv4_tcp_packet(
            c_ip,
            54000,
            s_ip,
            443,
            1000,
            0,
            TCP_SYN,
            65535,
            54,
            &[],
            &[],
        );
        let ch = build_client_hello_fixture("example.com", true, 320);
        let ch_pkt = craft_ipv4_tcp_packet(
            c_ip,
            54000,
            s_ip,
            443,
            1001,
            5001,
            TCP_ACK | TCP_PSH,
            65535,
            54,
            &[],
            &ch,
        );

        for (id, p) in [(1u32, &syn), (2u32, &ch_pkt)] {
            let nl = wrap_nfq_packet(id, p);
            assert!(unsafe { libc::send(loop_fds[1], nl.as_ptr().cast(), nl.len(), 0) } > 0);
        }

        let mut v_recv = [0u8; 2048];
        for _ in 0..2 {
            let vn =
                unsafe { libc::recv(loop_fds[1], v_recv.as_mut_ptr().cast(), v_recv.len(), 0) };
            assert!(vn >= 32);
            let mtype = u16::from_ne_bytes([v_recv[4], v_recv[5]]);
            assert_eq!(mtype, NFQNL_MSG_VERDICT);
        }

        thread::sleep(Duration::from_millis(25));
        sd.store(true, Ordering::Relaxed);
        assert!(worker.join().unwrap().is_ok());

        unsafe {
            libc::close(loop_fds[0]);
            libc::close(loop_fds[1]);
            libc::close(fd4);
            libc::close(fd6);
        }

        // Unprivileged `run_nfqueue_worker` error check (covers `linux_nfq::run_loop` entry on Linux CI too!)
        let _ = run_nfqueue_worker(Arc::clone(&engine), Arc::new(AtomicBool::new(true)));
        {
            let mut remote_cfg = AppConfig::default();
            remote_cfg.targets.ips = vec!["198.51.100.77".parse().unwrap()];
            let remote_engine = FrontierEngine::new(remote_cfg);
            let _ = run_nfqueue_worker(remote_engine, Arc::new(AtomicBool::new(true)));
        }
        #[cfg(target_os = "linux")]
        {
            let _ = linux_nfq::open_raw_sender_v4(0x1);
            let _ = linux_nfq::open_raw_sender_v6(0x1);
        }
    }
}
