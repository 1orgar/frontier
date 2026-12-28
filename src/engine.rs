use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::ban::{BanManager, SniRouteMode, SuspectKind, now_unix_ms};
use crate::config::{AppConfig, QuicMode};
use crate::forensics::{
    FFLAG_ANOMALY_TSOPT, FFLAG_ECH, FFLAG_H2, FFLAG_POST_HS, FFLAG_SACK, FFLAG_TSOPT, ForensicKind,
    ForensicRecorder,
};
use crate::heuristics::{DpiAnomalyKind, HeuristicsEngine, is_carrier_syn_proxy_splice};
use crate::metrics::{MetricsRegistry, TrafficLogKind};
use crate::pacer::MicroPacer;
use crate::packet::{
    IpTcpMeta, IpUdpMeta, TCP_ACK, TcpOsClass, build_icmpv4_port_unreachable,
    build_quic_udp_decoy_packet_ip, build_subrange_segment_ip, build_tcp_decoy_segment_ip,
    build_tcp_paws_alert_decoy_ip, compute_calibrated_decoy_ttl, extract_tcp_wscale, has_tcp_tsopt,
    inspect_syn_tcp_options, parse_ip_tcp, parse_ip_udp, set_tcp_window_and_rechecksum_ip,
    truncate_tcp_segment_in_place_ip,
};
use crate::polymorph::{
    ConcreteStrategy, FastRng, choose_cascade_ack_window, choose_clamped_ack_window,
    choose_stage2_ack_window, choose_synack_window_for_strategy, plan_client_hello_slicing,
    plan_outbound_burst_shaping_payload, plan_server_hello_slicing_payload, resolve_strategy,
};
use crate::proxy_proto::{PP2_SIGNATURE, parse_proxy_protocol};
use crate::state::{
    FlowKey, FlowState, PREFIX_BUF_CAP, RstGuardEntry, SNI_BUF_CAP, ShardedFlowTable,
    ShardedRstGuardTable, ShardedUdpFlowTable,
};
use crate::tls::{
    Ja4Anatomy, TlsStreamOutcome, inspect_tls_server_hello, parse_tls_client_hello_streaming,
    resume_tls_extensions_streaming, should_desync_sni,
};
use crate::xray::{
    MAX_XRAY_SLICES, PacketXRayRegistry, XRayAction, XRayProto, XRayRecordInput, XRaySliceSpec,
};

/// Verdict returned by `FrontierEngine` for `NFQUEUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfVerdict {
    /// `NF_ACCEPT` without modifying packet or mark.
    Accept,
    /// `NF_ACCEPT` with altered packet slice `pkt[..new_len]`.
    AcceptAltered { new_len: usize },
    /// `NF_ACCEPT` setting `NFQA_MARK = mark` (transitions conntrack flow to kernel fast-path).
    AcceptWithMark { mark: u32 },
    /// `NF_ACCEPT` with altered packet slice `pkt[..new_len]` AND `NFQA_MARK = mark`
    /// (used when slicing outbound `ServerHello` and atomically releasing flow to fast-path).
    AcceptAlteredWithMark { new_len: usize, mark: u32 },
    /// `NF_DROP` (used when proactively dropping a forged middlebox `TCP RST`).
    Drop,
}

pub struct FrontierEngine {
    pub config: RwLock<AppConfig>,
    pub flows: ShardedFlowTable,
    pub udp_flows: ShardedUdpFlowTable,
    pub rst_guards: ShardedRstGuardTable,
    pub bans: Arc<BanManager>,
    pub pacer: Arc<MicroPacer>,
    pub xray: PacketXRayRegistry,
    pub heuristics: HeuristicsEngine,
    pub forensics: Arc<ForensicRecorder>,
    pub metrics: MetricsRegistry,
    pub ram_patches_count: std::sync::atomic::AtomicU64,
    outbound_raw_enabled: AtomicBool,
    rng: FastRng,
}

impl FrontierEngine {
    pub fn new(cfg: AppConfig) -> Arc<Self> {
        let max_flows = cfg.desync.max_flows;
        let bans = Arc::new(BanManager::new(&cfg));
        Arc::new(Self {
            config: RwLock::new(cfg),
            flows: ShardedFlowTable::new(max_flows),
            udp_flows: ShardedUdpFlowTable::new(),
            rst_guards: ShardedRstGuardTable::new(max_flows),
            bans,
            pacer: Arc::new(MicroPacer::new()),
            xray: PacketXRayRegistry::new(),
            heuristics: HeuristicsEngine::new(),
            forensics: Arc::new(ForensicRecorder::new()),
            metrics: MetricsRegistry::new(),
            ram_patches_count: std::sync::atomic::AtomicU64::new(0),
            outbound_raw_enabled: AtomicBool::new(true),
            rng: FastRng::new(),
        })
    }

    #[inline]
    fn flow_forensic_flags(st: &FlowState) -> u8 {
        let mut f = 0u8;
        if st.client_has_tsopt {
            f |= FFLAG_TSOPT;
        }
        if st.client_has_sack_perm {
            f |= FFLAG_SACK;
        }
        if st.has_h2_alpn {
            f |= FFLAG_H2;
        }
        if st.has_ech {
            f |= FFLAG_ECH;
        }
        f
    }

    #[inline]
    fn guard_forensic_flags(g: &RstGuardEntry) -> u8 {
        let mut f = FFLAG_POST_HS;
        if g.client_has_tsopt {
            f |= FFLAG_TSOPT;
        }
        if g.client_has_sack_perm {
            f |= FFLAG_SACK;
        }
        if g.has_h2_alpn {
            f |= FFLAG_H2;
        }
        if g.has_ech {
            f |= FFLAG_ECH;
        }
        f
    }

    /// Enables or disables outbound `SOCK_RAW` `ServerHello` injection (automatically disabled
    /// only when running in external router `FORWARD` mode ahead of Docker reverse-DNAT).
    #[inline]
    pub fn set_outbound_raw_enabled(&self, enabled: bool) {
        self.outbound_raw_enabled.store(enabled, Ordering::Relaxed);
    }

    #[inline]
    pub fn outbound_raw_enabled(&self) -> bool {
        self.outbound_raw_enabled.load(Ordering::Relaxed)
    }

    #[inline]
    fn is_target_endpoint(ip: IpAddr, port: u16, cfg: &AppConfig) -> bool {
        if !cfg.targets.ports.contains(&port) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => cfg.targets.ips.contains(&v4),
            IpAddr::V6(v6) => cfg.targets.ipv6_ips.contains(&v6),
        }
    }

    /// Sweeps expired handshake entries, promotes idle post-handshake burst-shaping flows
    /// into `RstGuardTable`, prunes stale RST guards, and decays idle subnet anomaly scores.
    pub fn sweep_expired_flows(&self, now_ms: u64) -> usize {
        let cfg = self.config.read().unwrap().clone();
        let ttl_ms = cfg.flow_ttl_duration().as_millis() as u64;
        let shaping_ttl_ms = cfg.outbound_shaping_ttl_duration().as_millis() as u64;
        let guard_ttl_ms = cfg.rst_guard_ttl_duration().as_millis() as u64;

        let unix_ms = now_unix_ms();
        let swept =
            self.flows
                .sweep_expired_with_shaping_ttl(now_ms, ttl_ms, shaping_ttl_ms, |key, st| {
                    if st.shaping_outbound {
                        // Handshake already succeeded; preserve post-handshake RST guard without blackhole penalty
                        self.promote_to_rst_guard(key, &st, now_ms);
                    } else if !self.bans.is_banned_readonly(st.real_client_ip, unix_ms) {
                        // Heuristic H18: incomplete TLS ClientHello drip scanner (sent partial bytes < synack_win or stalled after Stage-2)
                        let is_drip_scanner = !st.desynced
                            && st.client_ack_seen
                            && st.prefix_len > 0
                            && st.tls_next_ext_offset == 0
                            && (st.prefix_len < st.synack_win
                                || (st.two_stage_done && st.prefix_len <= 96));
                        if is_drip_scanner {
                            let sample_end = (st.prefix_len as usize).min(32);
                            if self.heuristics.observe_incomplete_ch_drip(
                                st.real_client_ip,
                                st.prefix_len,
                                st.synack_win,
                                &cfg.heuristics,
                                now_ms,
                            ) {
                                self.metrics
                                    .inc_anomaly(DpiAnomalyKind::IncompleteChDripScanner);
                            }
                            self.forensics.record_hot(
                                &cfg.forensics,
                                ForensicKind::IncompleteChDrip,
                                st.real_client_ip,
                                st.client_os,
                                None,
                                st.client_ttl,
                                0,
                                st.syn_rtt_ms,
                                st.synack_win,
                                st.prefix_len as u32,
                                0,
                                0,
                                Self::flow_forensic_flags(&st),
                                None,
                                &st.prefix_buf[..sample_end],
                            );
                            self.metrics.record_log(
                                TrafficLogKind::IncompleteChDripDetected,
                                st.real_client_ip,
                                None,
                                None,
                                st.prefix_len,
                                st.synack_win,
                            );
                            if let Some(ban_src) = self.bans.record_suspect_strike(
                                st.real_client_ip,
                                SuspectKind::IncompleteTlsDrip,
                                &st.prefix_buf[..sample_end],
                                &cfg,
                                unix_ms,
                            ) {
                                self.metrics.record_log(
                                    TrafficLogKind::IpBanned,
                                    st.real_client_ip,
                                    Some(ban_src.as_str()),
                                    None,
                                    0,
                                    0,
                                );
                            }
                        } else {
                            let kind = self.heuristics.observe_expired_handshake(
                                st.real_client_ip,
                                st.client_ack_seen,
                                st.desynced,
                                st.strategy,
                                &cfg.heuristics,
                                now_ms,
                            );
                            if st.desynced {
                                self.heuristics.record_anomaly_sni_trace(
                                    st.real_client_ip,
                                    st.sni_str(),
                                    now_ms,
                                );
                            }
                            self.metrics.inc_anomaly(kind);
                            let f_kind = match kind {
                                DpiAnomalyKind::PostClientHelloBlackhole => {
                                    ForensicKind::PostChBlackhole
                                }
                                _ => ForensicKind::SynAckBlackhole,
                            };
                            self.forensics.record_hot(
                                &cfg.forensics,
                                f_kind,
                                st.real_client_ip,
                                st.client_os,
                                st.desynced.then_some(st.strategy),
                                st.client_ttl,
                                0,
                                st.syn_rtt_ms,
                                st.synack_win,
                                st.shaped_outbound_bytes,
                                st.hole_retransmits,
                                st.ja4_bucket,
                                Self::flow_forensic_flags(&st),
                                st.sni_str(),
                                &[],
                            );
                        }
                    }
                });
        let _ = self.rst_guards.sweep_expired(now_ms, guard_ttl_ms);
        self.udp_flows.sweep_expired_with(now_ms, ttl_ms, |st| {
            if !st.saw_short_hdr
                && st.out_pkts < 6
                && st.in_initials >= 2
                && self.heuristics.observe_quic_stall(
                    st.key.client_ip_addr(),
                    &cfg.heuristics,
                    now_ms,
                )
            {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::QuicCircuitBreakerOpen);
            }
        });
        self.heuristics.decay_idle_scores(now_ms);
        swept
    }

    #[inline]
    fn promote_to_rst_guard(&self, key: FlowKey, state: &FlowState, now_ms: u64) {
        if state.client_ttl > 0 {
            self.rst_guards.insert(
                key,
                RstGuardEntry {
                    client_ttl: state.client_ttl,
                    client_os: state.client_os,
                    client_has_tsopt: state.client_has_tsopt,
                    client_has_sack_perm: state.client_has_sack_perm,
                    has_h2_alpn: state.has_h2_alpn,
                    has_ech: state.has_ech,
                    desynced: state.desynced,
                    escalated: false,
                    ja4_bucket: state.ja4_bucket,
                    sni_len: state.sni_len,
                    sni_buf: state.sni_buf,
                    strategy: state.strategy,
                    real_client_ip: state.real_client_ip,
                    syn_rtt_ms: state.syn_rtt_ms,
                    last_decoy_sent_ms: state.last_decoy_sent_ms,
                    decoy_ttl_sent: state.decoy_ttl_sent,
                    updated_ms: now_ms,
                },
            );
        }
    }

    /// Processes a single IPv4 packet from `NFQUEUE` in-place (`0` heap allocations on hot path).
    pub fn process_packet<F>(
        &self,
        pkt: &mut [u8],
        raw_buf: &mut [u8],
        now_ms: u64,
        mut inject_raw: F,
    ) -> NfVerdict
    where
        F: FnMut(&[u8], Ipv4Addr) -> bool,
    {
        self.process_packet_ip(
            pkt,
            raw_buf,
            now_ms,
            |seg, dst_ip, _before_accept| match dst_ip {
                IpAddr::V4(v4) => inject_raw(seg, v4),
                IpAddr::V6(_) => false,
            },
        )
    }

    /// Extended IPv4 zero-allocation packet processor informing caller whether crafted `SOCK_RAW`
    /// slices should be emitted before (`true`) or after (`false`) the Netlink verdict.
    pub fn process_packet_ex<F>(
        &self,
        pkt: &mut [u8],
        raw_buf: &mut [u8],
        now_ms: u64,
        mut inject_raw: F,
    ) -> NfVerdict
    where
        F: FnMut(&[u8], Ipv4Addr, bool) -> bool,
    {
        self.process_packet_ip(
            pkt,
            raw_buf,
            now_ms,
            |seg, dst_ip, before_accept| match dst_ip {
                IpAddr::V4(v4) => inject_raw(seg, v4, before_accept),
                IpAddr::V6(_) => false,
            },
        )
    }

    /// Dual-stack (IPv4 & IPv6) zero-allocation packet processor (`0` heap allocations on hot path).
    pub fn process_packet_ip<F>(
        &self,
        pkt: &mut [u8],
        raw_buf: &mut [u8],
        now_ms: u64,
        mut inject_raw: F,
    ) -> NfVerdict
    where
        F: FnMut(&[u8], IpAddr, bool) -> bool,
    {
        self.process_packet_dyn(pkt, raw_buf, now_ms, &mut inject_raw)
    }

    fn process_packet_dyn(
        &self,
        pkt: &mut [u8],
        raw_buf: &mut [u8],
        now_ms: u64,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        if let Some(meta) = parse_ip_tcp(pkt) {
            let cfg_guard = self.config.read().unwrap();
            let cfg = &*cfg_guard;

            let outbound_from_server = Self::is_target_endpoint(meta.src_ip, meta.src_port, cfg);
            let inbound_to_server = Self::is_target_endpoint(meta.dst_ip, meta.dst_port, cfg);

            if outbound_from_server {
                return self.handle_outbound_packet(pkt, &meta, raw_buf, cfg, now_ms, inject_raw);
            }
            if inbound_to_server {
                return self.handle_inbound_packet(pkt, &meta, raw_buf, cfg, now_ms, inject_raw);
            }
            return NfVerdict::Accept;
        }

        if let Some(udp_meta) = parse_ip_udp(pkt) {
            let cfg_guard = self.config.read().unwrap();
            let cfg = &*cfg_guard;
            if cfg.quic.mode != QuicMode::Protect {
                return NfVerdict::Accept;
            }
            let outbound_from_server =
                Self::is_target_endpoint(udp_meta.src_ip, udp_meta.src_port, cfg);
            let inbound_to_server =
                Self::is_target_endpoint(udp_meta.dst_ip, udp_meta.dst_port, cfg);

            if outbound_from_server {
                return self
                    .handle_outbound_udp_packet(pkt, &udp_meta, raw_buf, cfg, now_ms, inject_raw);
            }
            if inbound_to_server {
                return self
                    .handle_inbound_udp_packet(pkt, &udp_meta, raw_buf, cfg, now_ms, inject_raw);
            }
        }

        NfVerdict::Accept
    }

    fn handle_inbound_udp_packet(
        &self,
        pkt: &[u8],
        meta: &IpUdpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        let unix_ms = now_unix_ms();
        if self.bans.is_banned_and_count(meta.src_ip, unix_ms) {
            self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Drop;
        }

        let udp_payload = &pkt[meta.payload_offset..meta.total_len];
        // RFC 9000: valid QUIC v1/v2 packets carry Fixed Bit (0x40) or Long Header bit (0x80) and >= 21B
        let looks_like_quic = udp_payload.len() >= 21 && (udp_payload[0] & 0xc0) != 0;

        if !looks_like_quic {
            self.forensics.record_hot(
                &cfg.forensics,
                ForensicKind::ScannerPayload,
                meta.src_ip,
                TcpOsClass::Unknown,
                None,
                meta.ttl,
                0,
                0,
                0,
                udp_payload.len() as u32,
                0,
                0,
                0,
                None,
                udp_payload,
            );
            if let Some(ban_src) = self.bans.record_suspect_strike(
                meta.src_ip,
                SuspectKind::NonTlsPayload,
                udp_payload,
                cfg,
                unix_ms,
            ) {
                self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                self.metrics.record_log(
                    TrafficLogKind::IpBanned,
                    meta.src_ip,
                    Some(ban_src.as_str()),
                    None,
                    0,
                    0,
                );
                return NfVerdict::Drop;
            }
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        let is_long_hdr = (udp_payload[0] & 0x80) != 0;
        let is_short_hdr = !is_long_hdr && (udp_payload[0] & 0x40) != 0;

        // Heuristic H11: if this subnet's QUIC circuit breaker is open, emit instant ICMP Port Unreachable
        // so Chrome/Safari/Cronet fall back to protected TCP/HTTP/2 in 0 ms instead of hanging 3-5 seconds!
        if is_long_hdr
            && self
                .heuristics
                .is_quic_circuit_open(meta.src_ip, &cfg.heuristics, now_ms)
        {
            if self.outbound_raw_enabled()
                && let Some(icmp_len) = build_icmpv4_port_unreachable(pkt, meta, raw_buf)
            {
                if inject_raw(&raw_buf[..icmp_len], meta.src_ip, true) {
                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                }
            }
            return NfVerdict::Drop;
        }

        let key = FlowKey::from_ip(meta.src_ip, meta.dst_ip, meta.src_port, meta.dst_port);
        if self
            .udp_flows
            .upsert_inbound(key, meta.ttl, is_long_hdr, is_short_hdr, now_ms)
        {
            self.heuristics.record_quic_success(meta.src_ip, now_ms);
        }
        self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
        NfVerdict::Accept
    }

    fn handle_outbound_udp_packet(
        &self,
        pkt: &[u8],
        meta: &IpUdpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        let key = FlowKey::from_ip(meta.dst_ip, meta.src_ip, meta.dst_port, meta.src_port);
        let udp_payload = &pkt[meta.payload_offset..meta.total_len];
        let is_quic_long = udp_payload.len() >= 36 && (udp_payload[0] & 0x80) != 0;

        let Some((client_ttl, do_decoy, handoff_fastpath)) =
            self.udp_flows.update_outbound(&key, |slot| {
                slot.out_pkts = slot.out_pkts.saturating_add(1);
                slot.updated_ms = now_ms;
                let want_decoy = is_quic_long && !slot.decoy_sent;
                if want_decoy {
                    slot.decoy_sent = true;
                }
                let done = slot.out_pkts >= 6;
                (!done, (slot.client_ttl, want_decoy, done))
            })
        else {
            self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        };

        if do_decoy {
            let mut sent_decoy_ttl = 0u8;
            let est_hops = compute_calibrated_decoy_ttl(client_ttl)
                .map(|(h, _)| h)
                .unwrap_or(0);
            if cfg.quic.decoy_enabled
                && self.outbound_raw_enabled()
                && let Some((_hops, d_ttl)) = compute_calibrated_decoy_ttl(client_ttl)
            {
                let decoy_len = build_quic_udp_decoy_packet_ip(pkt, meta, d_ttl, raw_buf);
                if inject_raw(&raw_buf[..decoy_len], meta.dst_ip, true) {
                    sent_decoy_ttl = d_ttl;
                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                    self.metrics.decoys_injected.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                }
            }

            let unix_ms = now_unix_ms();
            if cfg.ban.cgnat_immunity_enabled {
                self.bans.record_verified_handshake(
                    meta.dst_ip,
                    TcpOsClass::Unknown,
                    client_ttl,
                    17,
                    cfg.cgnat_immunity_ttl_ms(),
                    unix_ms,
                );
            }
            self.metrics
                .quic_protected_flows
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.record_log(
                TrafficLogKind::QuicProtected,
                meta.dst_ip,
                Some("QUIC/HTTP3"),
                None,
                client_ttl as u16,
                sent_decoy_ttl as u16,
            );

            let mut slices = [XRaySliceSpec::default(); MAX_XRAY_SLICES];
            let mut sc = 0usize;
            if sent_decoy_ttl > 0 {
                slices[0] = XRaySliceSpec {
                    is_outbound: true,
                    is_decoy: true,
                    offset: 0,
                    len: 56,
                    delay_us: 0,
                };
                sc += 1;
            }
            slices[sc] = XRaySliceSpec {
                is_outbound: true,
                is_decoy: false,
                offset: 0,
                len: meta.payload_len.min(u16::MAX as usize) as u16,
                delay_us: 0,
            };
            sc += 1;
            self.xray.record(XRayRecordInput {
                client_ip: meta.dst_ip,
                client_os: TcpOsClass::Unknown,
                rtt_ms: 0,
                proto: XRayProto::UdpQuic,
                action: XRayAction::QuicProtected,
                sni: Some("QUIC / HTTP/3 :443"),
                ja4_tag: b"q13d_h3_aead",
                strategy_name: b"quic_ttl_decoy",
                client_ttl,
                estimated_hops: est_hops,
                decoy_ttl: sent_decoy_ttl,
                paws_shifted: false,
                synack_win: 0,
                stage2_split_byte: 0,
                sni_span: None,
                total_wire_len: meta.payload_len.min(u16::MAX as usize) as u16,
                slice_count: sc,
                slices,
            });
        }

        if handoff_fastpath {
            self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        }

        self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
        NfVerdict::Accept
    }

    fn handle_outbound_packet(
        &self,
        pkt: &mut [u8],
        meta: &IpTcpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        let key = FlowKey::from_ip(meta.dst_ip, meta.src_ip, meta.dst_port, meta.src_port);

        // Server FIN or RST tears down both handshake state and post-handshake RST guard
        if meta.is_fin_or_rst() {
            self.flows.remove(&key);
            self.rst_guards.remove(&key);
            self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        // Server SYN+ACK -> extract WSopt (unmodified!), store ack0, clamp unscaled TCP.Window
        if meta.is_syn_ack() {
            let wscale = extract_tcp_wscale(&pkt[meta.l3_header_len..meta.payload_offset]);
            let threat = self.heuristics.threat_level();
            let strat_mask = cfg.desync.enabled_strategy_mask();
            let bandit_strat = self.heuristics.recommend_strategy_masked(
                meta.dst_ip,
                &cfg.heuristics,
                strat_mask,
                now_ms,
            );
            let mut strategy = resolve_strategy(cfg.desync.strategy, bandit_strat);
            if matches!(
                strategy,
                ConcreteStrategy::SingleHole | ConcreteStrategy::DualHole
            ) {
                if self.heuristics.has_pep_mode(meta.dst_ip) {
                    strategy = ConcreteStrategy::InorderRecordStep;
                } else if self.heuristics.has_byte_freeze_boost(meta.dst_ip) {
                    strategy = ConcreteStrategy::JitterFrameMorph;
                }
            }
            let min_win_floor = self.heuristics.min_synack_window_floor(meta.dst_ip);
            let synack_win =
                choose_synack_window_for_strategy(&cfg.desync, threat, strategy, &self.rng)
                    .max(min_win_floor);

            let prev = self.flows.get(&key);
            let prev_ttl = prev.map(|s| s.client_ttl).unwrap_or(0);
            let prev_client_wscale = prev.map(|s| s.client_syn_wscale).unwrap_or(0);
            let prev_os = prev.map(|s| s.client_os).unwrap_or(TcpOsClass::Unknown);
            let prev_tsopt = prev.is_some_and(|s| s.client_has_tsopt);
            let prev_sack = prev.is_some_and(|s| s.client_has_sack_perm);
            let init_release = if synack_win < 64 {
                1200
            } else {
                synack_win as u32
            };
            self.flows.insert(
                key,
                FlowState {
                    ack0: meta.ack,
                    wscale,
                    client_syn_wscale: prev_client_wscale,
                    client_ttl: prev_ttl,
                    client_os: prev_os,
                    ja4_bucket: 0,
                    client_has_tsopt: prev_tsopt,
                    client_has_sack_perm: prev_sack,
                    synack_sent_ms: now_ms,
                    syn_rtt_ms: 0,
                    synack_win,
                    release_offset: init_release,
                    strategy,
                    hole_start_offset: cfg.desync.hole_start as u16,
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
                    server_max_snd_nxt: meta.seq.wrapping_add(1),
                    server_seq_tracked: true,
                    ack_ahead_flagged: false,
                    last_decoy_sent_ms: 0,
                    decoy_ttl_sent: 0,
                    real_client_ip: meta.dst_ip,
                    created_ms: now_ms,
                    tls_total_hint: 0,
                    tls_next_ext_offset: 0,
                    tls_ext_end_offset: 0,
                    prefix_len: 0,
                    prefix_buf: [0u8; PREFIX_BUF_CAP],
                    has_h2_alpn: false,
                    has_ech: false,
                    sni_len: 0,
                    sni_buf: [0u8; SNI_BUF_CAP],
                },
            );

            set_tcp_window_and_rechecksum_ip(pkt, meta, synack_win);
            self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::AcceptAltered {
                new_len: meta.total_len,
            };
        }

        // Pure empty ACK from server
        if meta.is_empty_ack() {
            let Some(state) = self.flows.get(&key) else {
                self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            };

            if state.awaiting_server_hello || state.shaping_outbound {
                self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }

            let acked = meta.ack.wrapping_sub(state.ack0);
            if acked >= state.release_offset || state.clamped_acks >= 28 {
                if state.desynced
                    && acked >= state.release_offset
                    && cfg.desync.desync_server_hello
                    && self.outbound_raw_enabled()
                {
                    // Keep flow intercepted for 1 more outbound data packet so we can slice ServerHello!
                    self.flows.update_or_remove(&key, |s| {
                        s.awaiting_server_hello = true;
                        (true, ())
                    });
                    self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::Accept;
                }

                self.flows.remove(&key);
                self.promote_to_rst_guard(key, &state, now_ms);
                if state.desynced && acked >= state.release_offset {
                    if cfg.ban.cgnat_immunity_enabled {
                        self.bans.record_verified_handshake(
                            state.real_client_ip,
                            state.client_os,
                            state.client_ttl,
                            state.ja4_bucket,
                            cfg.cgnat_immunity_ttl_ms(),
                            now_unix_ms(),
                        );
                    }
                    self.heuristics.record_handshake_success(
                        state.real_client_ip,
                        state.strategy,
                        now_ms,
                    );
                    self.metrics.inc_strategy_completed(state.strategy);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::HandshakeOk,
                        state.real_client_ip,
                        state.client_os,
                        Some(state.strategy),
                        state.client_ttl,
                        0,
                        state.syn_rtt_ms,
                        state.synack_win,
                        acked,
                        state.hole_retransmits,
                        state.ja4_bucket,
                        Self::flow_forensic_flags(&state),
                        state.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::HandshakeCompleted,
                        state.real_client_ip,
                        state.sni_str(),
                        Some(state.strategy),
                        acked.min(u16::MAX as u32) as u16,
                        0,
                    );
                }
                self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::AcceptWithMark {
                    mark: cfg.nfqueue.ct_bypass_mark,
                };
            }

            // Multi-segment ClientHello collection phase (before target SNI decision)
            if !state.desynced && (state.prefix_len > 0 || state.tls_next_ext_offset > 0) {
                if state.strategy == ConcreteStrategy::WindowCascade
                    && state.prefix_len > 0
                    && acked <= state.prefix_len as u32
                    && let Some((cascade_win, next_stage)) = choose_cascade_ack_window(
                        acked,
                        state.cascade_stage,
                        state.wscale,
                        &cfg.desync,
                        &self.rng,
                    )
                {
                    self.flows.update_or_remove(&key, |s| {
                        s.cascade_stage = next_stage;
                        s.two_stage_done = next_stage >= 2;
                        (true, ())
                    });
                    self.metrics
                        .client_two_stage_splits
                        .fetch_add(1, Ordering::Relaxed);
                    set_tcp_window_and_rechecksum_ip(pkt, meta, cascade_win);
                    self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::AcceptAltered {
                        new_len: meta.total_len,
                    };
                }

                // Optional Stage-2 scaled ACK window stepping to cut Client's Segment 2 right inside SNI!
                if !state.two_stage_done
                    && state.prefix_len > 0
                    && acked <= state.prefix_len as u32
                    && let Some(stage2_win) =
                        choose_stage2_ack_window(acked, state.wscale, &cfg.desync, &self.rng)
                {
                    self.flows.update_or_remove(&key, |s| {
                        s.two_stage_done = true;
                        (true, ())
                    });
                    self.metrics
                        .client_two_stage_splits
                        .fetch_add(1, Ordering::Relaxed);
                    set_tcp_window_and_rechecksum_ip(pkt, meta, stage2_win);
                    self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::AcceptAltered {
                        new_len: meta.total_len,
                    };
                }

                // Pass kernel's native scaled ACK window untouched so client sends remaining ClientHello bytes
                self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }

            self.flows.update_or_remove(&key, |s| {
                s.clamped_acks = s.clamped_acks.saturating_add(1);
                (true, ())
            });
            let clamped =
                choose_clamped_ack_window(&cfg.desync, self.heuristics.threat_level(), &self.rng);
            // Preserve advertised TCP receive window right edge on DupACK+SACK (RFC 7323 §2.4)
            let out_win = if state.desynced {
                let target_edge = (state.synack_win as u32).max(state.release_offset);
                let rem_bytes = target_edge.saturating_sub(acked);
                let shift = state.wscale.min(14);
                let min_non_shrinking =
                    rem_bytes.div_ceil(1u32 << shift).clamp(1, u16::MAX as u32) as u16;
                clamped.max(min_non_shrinking)
            } else {
                clamped
            };
            set_tcp_window_and_rechecksum_ip(pkt, meta, out_win);
            self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::AcceptAltered {
                new_len: meta.total_len,
            };
        }

        // Outbound Server payload (`ServerHello` OR post-handshake `Server -> Client` WebSocket burst)
        if meta.payload_len > 0
            && let Some(state) = self.flows.get(&key)
        {
            if state.shaping_outbound {
                return self.handle_outbound_burst_shaping(
                    pkt, meta, raw_buf, cfg, now_ms, key, &state, inject_raw,
                );
            }

            let arm_burst_shaping = state.desynced
                && self.outbound_raw_enabled()
                && cfg.desync.outbound_shaping_bytes > 0
                && cfg.desync.outbound_shaping_packets > 0;

            let sh_seq_end = meta.seq.wrapping_add(meta.payload_len as u32);
            if arm_burst_shaping {
                self.flows.update_or_remove(&key, |s| {
                    s.awaiting_server_hello = false;
                    s.shaping_outbound = true;
                    s.shaped_outbound_bytes = 0;
                    s.shaped_outbound_pkts = 0;
                    if !s.server_seq_tracked
                        || (sh_seq_end.wrapping_sub(s.server_max_snd_nxt) as i32) > 0
                    {
                        s.server_max_snd_nxt = sh_seq_end;
                    }
                    s.server_seq_tracked = true;
                    s.created_ms = now_ms;
                    (true, ())
                });
            } else {
                self.flows.remove(&key);
                self.promote_to_rst_guard(key, &state, now_ms);
            }

            if state.desynced {
                if cfg.ban.cgnat_immunity_enabled {
                    self.bans.record_verified_handshake(
                        state.real_client_ip,
                        state.client_os,
                        state.client_ttl,
                        state.ja4_bucket,
                        cfg.cgnat_immunity_ttl_ms(),
                        now_unix_ms(),
                    );
                }
                self.heuristics.record_handshake_success(
                    state.real_client_ip,
                    state.strategy,
                    now_ms,
                );
                self.metrics.inc_strategy_completed(state.strategy);
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::HandshakeOk,
                    state.real_client_ip,
                    state.client_os,
                    Some(state.strategy),
                    state.client_ttl,
                    0,
                    state.syn_rtt_ms,
                    state.synack_win,
                    meta.payload_len as u32,
                    state.hole_retransmits,
                    state.ja4_bucket,
                    Self::flow_forensic_flags(&state),
                    state.sni_str(),
                    &[],
                );

                // Polymorphic zero-RTO outbound ServerHello slicing + Auto-Calibrated / Full-TTL PAWS Decoy + Micro-Pacing!
                let sh_slice_len = meta.total_len.saturating_sub(meta.payload_offset);
                if cfg.desync.desync_server_hello
                    && self.outbound_raw_enabled()
                    && sh_slice_len >= 48
                    && pkt[meta.payload_offset] == 0x16
                {
                    let rec1_len =
                        inspect_tls_server_hello(&pkt[meta.payload_offset..meta.total_len]);
                    let maybe_plan = plan_server_hello_slicing_payload(
                        &pkt[meta.payload_offset..meta.total_len],
                        rec1_len,
                        &cfg.desync,
                        state.strategy,
                        &self.rng,
                    );
                    if let Some(plan) = maybe_plan {
                        let mut xray_out = [XRaySliceSpec::default(); 4];
                        let mut xray_out_cnt = 0usize;
                        let mut used_decoy_ttl = 0u8;
                        let mut used_paws = false;

                        let decoy_suppressed =
                            self.heuristics.is_decoy_suppressed(state.real_client_ip);

                        if plan.emit_paws_alert && !decoy_suppressed {
                            if let Some((decoy_len, eff_ttl, paws_ok)) =
                                build_tcp_paws_alert_decoy_ip(
                                    pkt,
                                    meta,
                                    state.client_has_tsopt,
                                    state.client_ttl,
                                    raw_buf,
                                )
                            {
                                if inject_raw(&raw_buf[..decoy_len], meta.dst_ip, true) {
                                    used_decoy_ttl = eff_ttl;
                                    used_paws = paws_ok;
                                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                                    self.metrics.decoys_injected.fetch_add(1, Ordering::Relaxed);
                                    xray_out[xray_out_cnt] = XRaySliceSpec {
                                        is_outbound: true,
                                        is_decoy: true,
                                        offset: 0,
                                        len: 7,
                                        delay_us: 0,
                                    };
                                    xray_out_cnt += 1;
                                } else {
                                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else if cfg.desync.ttl_paws_decoy
                            && state.strategy.uses_decoys()
                            && !decoy_suppressed
                            && let Some((_hops, d_ttl)) =
                                compute_calibrated_decoy_ttl(state.client_ttl)
                        {
                            let (decoy_len, paws_ok) =
                                build_tcp_decoy_segment_ip(pkt, meta, d_ttl, raw_buf);
                            if paws_ok {
                                if inject_raw(&raw_buf[..decoy_len], meta.dst_ip, true) {
                                    used_decoy_ttl = d_ttl;
                                    used_paws = true;
                                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                                    self.metrics.decoys_injected.fetch_add(1, Ordering::Relaxed);
                                    xray_out[xray_out_cnt] = XRaySliceSpec {
                                        is_outbound: true,
                                        is_decoy: true,
                                        offset: 0,
                                        len: 79,
                                        delay_us: 0,
                                    };
                                    xray_out_cnt += 1;
                                } else {
                                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }

                        if used_decoy_ttl > 0 {
                            if arm_burst_shaping {
                                self.flows.update_or_remove(&key, |s| {
                                    s.last_decoy_sent_ms = now_ms;
                                    s.decoy_ttl_sent = used_decoy_ttl;
                                    (true, ())
                                });
                            } else {
                                self.rst_guards.update_in_place(&key, |g| {
                                    g.last_decoy_sent_ms = now_ms;
                                    g.decoy_ttl_sent = used_decoy_ttl;
                                });
                            }
                        }

                        let mut all_ok = true;
                        for (idx, spec) in
                            plan.raw_slices[..plan.raw_slice_count].iter().enumerate()
                        {
                            let seg_len = build_subrange_segment_ip(pkt, meta, *spec, raw_buf);
                            let mut paced_delay = 0u16;
                            let is_gated_slice =
                                plan.gate_after_slice > 0 && idx >= plan.gate_after_slice as usize;
                            if (idx > 0 || is_gated_slice)
                                && (cfg.desync.micro_pacing_enabled || plan.pace_slices)
                                && self.pacer.is_attached()
                            {
                                let d_us = if is_gated_slice {
                                    let gate_base = ((state.syn_rtt_ms as u64).saturating_mul(650))
                                        .clamp(4_500, 18_000);
                                    gate_base.saturating_add((idx as u64) * 550)
                                } else if plan.strategy == ConcreteStrategy::JitterFrameMorph {
                                    (self.rng.range_usize(420, 1_950) as u64)
                                        .saturating_add((idx.min(4) as u64) * 310)
                                } else if plan.pace_slices {
                                    (idx.min(4) as u64)
                                        .saturating_mul(self.rng.range_usize(380, 900) as u64)
                                } else {
                                    let (pace_min, pace_max) = adaptive_micro_pace_bounds_us(
                                        state.syn_rtt_ms,
                                        cfg.desync.micro_pace_min_us,
                                        cfg.desync.micro_pace_max_us,
                                    );
                                    self.rng.range_usize(pace_min, pace_max) as u64
                                };
                                if self
                                    .pacer
                                    .try_enqueue(&raw_buf[..seg_len], meta.dst_ip, d_us)
                                {
                                    paced_delay = d_us.min(u16::MAX as u64) as u16;
                                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                                    self.metrics
                                        .micro_paced_slices
                                        .fetch_add(1, Ordering::Relaxed);
                                } else if inject_raw(
                                    &raw_buf[..seg_len],
                                    meta.dst_ip,
                                    plan.inject_before_accept,
                                ) {
                                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                                    all_ok = false;
                                }
                            } else if inject_raw(
                                &raw_buf[..seg_len],
                                meta.dst_ip,
                                plan.inject_before_accept,
                            ) {
                                self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                            } else {
                                self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                                all_ok = false;
                            }

                            if xray_out_cnt < xray_out.len() {
                                xray_out[xray_out_cnt] = XRaySliceSpec {
                                    is_outbound: true,
                                    is_decoy: false,
                                    offset: spec.start.min(u16::MAX as usize) as u16,
                                    len: spec.end.saturating_sub(spec.start).min(u16::MAX as usize)
                                        as u16,
                                    delay_us: paced_delay,
                                };
                                xray_out_cnt += 1;
                            }
                        }

                        if all_ok {
                            if xray_out_cnt < xray_out.len() {
                                xray_out[xray_out_cnt] = XRaySliceSpec {
                                    is_outbound: true,
                                    is_decoy: false,
                                    offset: 0,
                                    len: plan.seg1_len.min(u16::MAX as usize) as u16,
                                    delay_us: 0,
                                };
                                xray_out_cnt += 1;
                            }
                            self.xray.attach_outbound_slices(
                                state.real_client_ip,
                                used_decoy_ttl,
                                used_paws,
                                &xray_out[..xray_out_cnt],
                            );

                            let new_len = truncate_tcp_segment_in_place_ip(
                                pkt,
                                meta,
                                plan.seg1_len,
                                plan.seg1_clear_psh,
                            );
                            self.metrics
                                .server_hello_desync
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);
                            self.metrics.record_log(
                                TrafficLogKind::ServerHelloDesynced,
                                state.real_client_ip,
                                None,
                                Some(plan.strategy),
                                plan.seg1_len as u16,
                                plan.raw_slice_count as u16,
                            );
                            if arm_burst_shaping {
                                return NfVerdict::AcceptAltered { new_len };
                            }
                            self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
                            return NfVerdict::AcceptAlteredWithMark {
                                new_len,
                                mark: cfg.nfqueue.ct_bypass_mark,
                            };
                        }
                    }
                }

                self.metrics.record_log(
                    TrafficLogKind::HandshakeCompleted,
                    state.real_client_ip,
                    None,
                    Some(state.strategy),
                    meta.payload_len.min(u16::MAX as usize) as u16,
                    0,
                );
            }

            if arm_burst_shaping {
                self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }
            self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        }

        self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
        NfVerdict::Accept
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_outbound_burst_shaping(
        &self,
        pkt: &mut [u8],
        meta: &IpTcpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        key: FlowKey,
        state: &FlowState,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        let boost = self.heuristics.has_byte_freeze_boost(state.real_client_ip);
        let eff_budget_bytes = if boost && cfg.desync.outbound_shaping_bytes > 0 {
            cfg.desync.outbound_shaping_bytes.max(131_072)
        } else {
            cfg.desync.outbound_shaping_bytes
        };
        let eff_budget_pkts = if boost && cfg.desync.outbound_shaping_packets > 0 {
            cfg.desync.outbound_shaping_packets.max(96)
        } else {
            cfg.desync.outbound_shaping_packets
        };
        let eff_strategy = if (boost || self.heuristics.has_pep_mode(state.real_client_ip))
            && !state.strategy.is_anti_freeze()
        {
            ConcreteStrategy::JitterFrameMorph
        } else {
            state.strategy
        };

        let seq_end = meta.seq.wrapping_add(meta.payload_len as u32);
        let is_retransmit =
            state.out_seq_base_set && (seq_end.wrapping_sub(state.out_max_seq_end) as i32) <= 0;
        let (new_bytes, next_max_seq, next_retrans) = if is_retransmit {
            let r = state.shaping_retransmits.saturating_add(1);
            if !boost
                && r == 3
                && state.shaped_outbound_bytes >= 2_048
                && self.heuristics.observe_byte_budget_freeze(
                    state.real_client_ip,
                    state.strategy,
                    state.shaped_outbound_bytes,
                    &cfg.heuristics,
                    now_ms,
                )
            {
                self.heuristics.record_anomaly_sni_trace(
                    state.real_client_ip,
                    state.sni_str(),
                    now_ms,
                );
                self.metrics.inc_anomaly(DpiAnomalyKind::ByteBudgetFreeze);
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::ByteBudgetFreeze,
                    state.real_client_ip,
                    state.client_os,
                    Some(state.strategy),
                    state.client_ttl,
                    0,
                    state.syn_rtt_ms,
                    state.synack_win,
                    state.shaped_outbound_bytes,
                    r,
                    state.ja4_bucket,
                    Self::flow_forensic_flags(state) | FFLAG_POST_HS,
                    state.sni_str(),
                    &[],
                );
            }
            (state.shaped_outbound_bytes, state.out_max_seq_end, r)
        } else {
            (
                state
                    .shaped_outbound_bytes
                    .saturating_add(meta.payload_len as u32),
                seq_end,
                0,
            )
        };
        let new_pkts = if is_retransmit {
            state.shaped_outbound_pkts as u32
        } else {
            (state.shaped_outbound_pkts as u32).saturating_add(1)
        };
        let budget_done = !self.outbound_raw_enabled()
            || eff_budget_bytes == 0
            || eff_budget_pkts == 0
            || new_bytes >= eff_budget_bytes
            || new_pkts >= eff_budget_pkts;

        if self.outbound_raw_enabled()
            && meta.payload_len >= cfg.desync.outbound_split_min_payload
            && let Some(plan) = plan_outbound_burst_shaping_payload(
                &pkt[meta.payload_offset..meta.total_len],
                &cfg.desync,
                eff_strategy,
                &self.rng,
            )
        {
            // Periodic 4 KiB Full-TTL PAWS TLS-Alert (`close_notify`) decoy resets middlebox byte-freeze trackers
            if plan.emit_paws_alert
                && !is_retransmit
                && !self.heuristics.is_decoy_suppressed(state.real_client_ip)
                && (state.shaped_outbound_bytes / 4_096) != (new_bytes / 4_096)
                && let Some((decoy_len, eff_ttl, _paws_ok)) = build_tcp_paws_alert_decoy_ip(
                    pkt,
                    meta,
                    state.client_has_tsopt,
                    state.client_ttl,
                    raw_buf,
                )
            {
                if inject_raw(&raw_buf[..decoy_len], meta.dst_ip, true) {
                    self.flows.update_or_remove(&key, |s| {
                        s.last_decoy_sent_ms = now_ms;
                        s.decoy_ttl_sent = eff_ttl;
                        (true, ())
                    });
                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                    self.metrics.decoys_injected.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                }
            }

            let mut all_ok = true;
            let pace_burst = (plan.pace_slices || boost)
                && cfg.desync.micro_pacing_enabled
                && self.pacer.is_attached();
            for (idx, spec) in plan.raw_slices[..plan.raw_slice_count].iter().enumerate() {
                let seg_len = build_subrange_segment_ip(pkt, meta, *spec, raw_buf);
                if idx > 0 && pace_burst {
                    let d_us =
                        (idx.min(4) as u64).saturating_mul(self.rng.range_usize(350, 850) as u64);
                    if self
                        .pacer
                        .try_enqueue(&raw_buf[..seg_len], meta.dst_ip, d_us)
                    {
                        self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .micro_paced_slices
                            .fetch_add(1, Ordering::Relaxed);
                    } else if inject_raw(
                        &raw_buf[..seg_len],
                        meta.dst_ip,
                        plan.inject_before_accept,
                    ) {
                        self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                        all_ok = false;
                    }
                } else if inject_raw(&raw_buf[..seg_len], meta.dst_ip, plan.inject_before_accept) {
                    self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
                    all_ok = false;
                }
            }

            if all_ok {
                let new_len =
                    truncate_tcp_segment_in_place_ip(pkt, meta, plan.seg1_len, plan.seg1_clear_psh);
                self.metrics
                    .outbound_burst_shaped_packets
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .outbound_burst_shaped_bytes
                    .fetch_add(meta.payload_len as u64, Ordering::Relaxed);
                self.metrics.out_altered.fetch_add(1, Ordering::Relaxed);

                if budget_done {
                    self.flows.remove(&key);
                    self.promote_to_rst_guard(key, state, now_ms);
                    self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_log(
                        TrafficLogKind::OutboundBurstShaped,
                        state.real_client_ip,
                        None,
                        Some(eff_strategy),
                        new_pkts.min(u16::MAX as u32) as u16,
                        (new_bytes / 1024).max(1).min(u16::MAX as u32) as u16,
                    );
                    return NfVerdict::AcceptAlteredWithMark {
                        new_len,
                        mark: cfg.nfqueue.ct_bypass_mark,
                    };
                }

                self.flows.update_or_remove(&key, |s| {
                    s.shaped_outbound_bytes = new_bytes;
                    s.shaped_outbound_pkts = new_pkts.min(u16::MAX as u32) as u16;
                    s.out_max_seq_end = next_max_seq;
                    s.out_seq_base_set = true;
                    if !s.server_seq_tracked
                        || (next_max_seq.wrapping_sub(s.server_max_snd_nxt) as i32) > 0
                    {
                        s.server_max_snd_nxt = next_max_seq;
                    }
                    s.server_seq_tracked = true;
                    s.shaping_retransmits = next_retrans;
                    s.created_ms = now_ms;
                    (true, ())
                });
                return NfVerdict::AcceptAltered { new_len };
            }
        }

        if budget_done {
            self.flows.remove(&key);
            self.promote_to_rst_guard(key, state, now_ms);
            self.metrics.out_bypass_mark.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_log(
                TrafficLogKind::OutboundBurstShaped,
                state.real_client_ip,
                None,
                Some(eff_strategy),
                new_pkts.min(u16::MAX as u32) as u16,
                (new_bytes / 1024).max(1).min(u16::MAX as u32) as u16,
            );
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        }

        self.flows.update_or_remove(&key, |s| {
            s.shaped_outbound_bytes = new_bytes;
            s.shaped_outbound_pkts = new_pkts.min(u16::MAX as u32) as u16;
            s.out_max_seq_end = next_max_seq;
            s.out_seq_base_set = true;
            if !s.server_seq_tracked || (next_max_seq.wrapping_sub(s.server_max_snd_nxt) as i32) > 0
            {
                s.server_max_snd_nxt = next_max_seq;
            }
            s.server_seq_tracked = true;
            s.shaping_retransmits = next_retrans;
            s.created_ms = now_ms;
            (true, ())
        });
        self.metrics.out_accept.fetch_add(1, Ordering::Relaxed);
        NfVerdict::Accept
    }

    fn handle_inbound_packet(
        &self,
        pkt: &mut [u8],
        meta: &IpTcpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        let unix_ms = now_unix_ms();
        if self.bans.is_banned_and_count(meta.src_ip, unix_ms) {
            self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Drop;
        }

        let key = FlowKey::from_ip(meta.src_ip, meta.dst_ip, meta.src_port, meta.dst_port);

        // Observe inbound SYN to capture authentic client hop-count TTL, passive OS fingerprint (H9), & burst rate
        if meta.is_syn_only() {
            if self
                .heuristics
                .observe_client_syn(meta.src_ip, &cfg.heuristics, now_ms)
            {
                self.metrics.inc_anomaly(DpiAnomalyKind::SynBurstFanout);
                if let Some(ban_src) = self.bans.record_suspect_strike(
                    meta.src_ip,
                    SuspectKind::SynFlood,
                    b"rapid TCP SYN burst",
                    cfg,
                    unix_ms,
                ) {
                    self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_log(
                        TrafficLogKind::IpBanned,
                        meta.src_ip,
                        Some(ban_src.as_str()),
                        None,
                        0,
                        0,
                    );
                    return NfVerdict::Drop;
                }
            }
            let syn_prof = inspect_syn_tcp_options(
                meta.ttl,
                meta.window,
                &pkt[meta.l3_header_len + 20..meta.payload_offset],
            );
            let client_syn_wscale =
                extract_tcp_wscale(&pkt[meta.l3_header_len..meta.payload_offset]);
            self.rst_guards.remove(&key);
            self.flows.insert(
                key,
                FlowState {
                    ack0: meta.seq.wrapping_add(1),
                    wscale: 0,
                    client_syn_wscale,
                    client_ttl: meta.ttl,
                    client_os: syn_prof.os_class,
                    ja4_bucket: 0,
                    client_has_tsopt: syn_prof.has_tsopt,
                    client_has_sack_perm: syn_prof.has_sack_perm,
                    synack_sent_ms: 0,
                    syn_rtt_ms: 0,
                    synack_win: cfg.desync.synack_window,
                    release_offset: cfg.desync.synack_window as u32,
                    strategy: ConcreteStrategy::SingleHole,
                    hole_start_offset: cfg.desync.hole_start as u16,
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
                    real_client_ip: meta.src_ip,
                    created_ms: now_ms,
                    tls_total_hint: 0,
                    tls_next_ext_offset: 0,
                    tls_ext_end_offset: 0,
                    prefix_len: 0,
                    prefix_buf: [0u8; PREFIX_BUF_CAP],
                    has_h2_alpn: false,
                    has_ech: false,
                    sni_len: 0,
                    sni_buf: [0u8; SNI_BUF_CAP],
                },
            );
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        // Heuristic H13 & H2: Check inbound RST for stateless raw-SYN scanners (masscan/zmap)
        // on pre-ACK flows first, then spoofed middlebox TTL jump BOTH during AND after handshake!
        if meta.is_rst() {
            if let Some(state) = self.flows.get(&key) {
                if !state.client_ack_seen
                    && !state.desynced
                    && self.heuristics.check_stateless_syn_scanner(
                        state.real_client_ip,
                        state.client_ttl,
                        meta.ttl,
                        &cfg.heuristics,
                        now_ms,
                    )
                {
                    self.metrics
                        .inc_anomaly(DpiAnomalyKind::StatelessSynScanner);
                    self.metrics.record_log(
                        TrafficLogKind::StatelessSynScanner,
                        state.real_client_ip,
                        None,
                        None,
                        state.client_ttl as u16,
                        meta.ttl as u16,
                    );
                    let mut sample_buf = [0u8; 48];
                    let sample_len = {
                        use std::io::Write as _;
                        let mut cur = &mut sample_buf[..];
                        let diff = state.client_ttl.saturating_sub(meta.ttl);
                        let _ = write!(
                            cur,
                            "SYN_TTL={} RST_TTL={} d={}",
                            state.client_ttl, meta.ttl, diff
                        );
                        let rem = cur.len();
                        sample_buf.len() - rem
                    };
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::StatelessSynScanner,
                        state.real_client_ip,
                        state.client_os,
                        None,
                        state.client_ttl,
                        meta.ttl,
                        state.syn_rtt_ms,
                        state.synack_win,
                        0,
                        0,
                        0,
                        Self::flow_forensic_flags(&state),
                        None,
                        &sample_buf[..sample_len],
                    );
                    if let Some(ban_src) = self.bans.record_suspect_strike(
                        state.real_client_ip,
                        SuspectKind::StatelessSynScanner,
                        &sample_buf[..sample_len],
                        cfg,
                        unix_ms,
                    ) {
                        self.metrics.record_log(
                            TrafficLogKind::IpBanned,
                            state.real_client_ip,
                            Some(ban_src.as_str()),
                            None,
                            0,
                            0,
                        );
                    }
                    // Clean up flow and pass the scanner's OS RST through once so HAProxy
                    // immediately closes the half-open SYN_RECV socket while @ban_ips drops future scans.
                    self.flows.remove(&key);
                    self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::Accept;
                }

                if self.heuristics.check_spoofed_rst(
                    state.real_client_ip,
                    state.client_ttl,
                    meta.ttl,
                    state.strategy,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.heuristics.record_anomaly_sni_trace(
                        state.real_client_ip,
                        state.sni_str(),
                        now_ms,
                    );
                    self.xray
                        .annotate_spoofed_rst(state.real_client_ip, meta.ttl);
                    self.metrics.inc_anomaly(DpiAnomalyKind::SpoofedRstDropped);
                    self.metrics.in_drop_rst.fetch_add(1, Ordering::Relaxed);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::SpoofedRst,
                        state.real_client_ip,
                        state.client_os,
                        Some(state.strategy),
                        state.client_ttl,
                        meta.ttl,
                        state.syn_rtt_ms,
                        state.synack_win,
                        state.shaped_outbound_bytes,
                        state.hole_retransmits,
                        state.ja4_bucket,
                        Self::flow_forensic_flags(&state),
                        state.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::SpoofedRstDropped,
                        state.real_client_ip,
                        state.sni_str(),
                        Some(state.strategy),
                        state.client_ttl as u16,
                        meta.ttl as u16,
                    );
                    return NfVerdict::Drop;
                }
            } else if let Some(guard_entry) = self.rst_guards.get(&key) {
                let penalize = guard_entry.desynced && !guard_entry.escalated;
                if self.heuristics.check_spoofed_rst_ex(
                    guard_entry.real_client_ip,
                    guard_entry.client_ttl,
                    meta.ttl,
                    guard_entry.strategy,
                    penalize,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    if penalize {
                        self.rst_guards.update_in_place(&key, |g| {
                            g.escalated = true;
                        });
                    }
                    self.heuristics.record_anomaly_sni_trace(
                        guard_entry.real_client_ip,
                        guard_entry.sni_str(),
                        now_ms,
                    );
                    self.xray
                        .annotate_spoofed_rst(guard_entry.real_client_ip, meta.ttl);
                    self.metrics.inc_anomaly(DpiAnomalyKind::SpoofedRstDropped);
                    self.metrics
                        .anomaly_post_handshake_rst
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics.in_drop_rst.fetch_add(1, Ordering::Relaxed);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::SpoofedRst,
                        guard_entry.real_client_ip,
                        guard_entry.client_os,
                        guard_entry.desynced.then_some(guard_entry.strategy),
                        guard_entry.client_ttl,
                        meta.ttl,
                        0,
                        0,
                        0,
                        0,
                        guard_entry.ja4_bucket,
                        Self::guard_forensic_flags(&guard_entry),
                        guard_entry.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::SpoofedRstDropped,
                        guard_entry.real_client_ip,
                        guard_entry.sni_str(),
                        guard_entry.desynced.then_some(guard_entry.strategy),
                        guard_entry.client_ttl as u16,
                        meta.ttl as u16,
                    );
                    return NfVerdict::Drop;
                }
            }

            // Authentic client RST -> inspect H14 (decoy TTL overreach), H16 (ACK ahead of SND.NXT), & H18 (incomplete TLS drip) before teardown!
            if let Some(state) = self.flows.remove(&key) {
                self.inspect_authentic_teardown(&state, meta, cfg, now_ms, unix_ms, true);
            } else if let Some(guard_entry) = self.rst_guards.remove(&key)
                && guard_entry.last_decoy_sent_ms > 0
            {
                let elapsed = now_ms.saturating_sub(guard_entry.last_decoy_sent_ms);
                if self.heuristics.observe_decoy_overreach(
                    guard_entry.real_client_ip,
                    guard_entry.strategy,
                    guard_entry.decoy_ttl_sent,
                    elapsed,
                    guard_entry.syn_rtt_ms,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.metrics.inc_anomaly(DpiAnomalyKind::DecoyTtlOverreach);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::DecoyOverreach,
                        guard_entry.real_client_ip,
                        guard_entry.client_os,
                        Some(guard_entry.strategy),
                        guard_entry.client_ttl,
                        guard_entry.decoy_ttl_sent,
                        guard_entry.syn_rtt_ms,
                        0,
                        0,
                        0,
                        guard_entry.ja4_bucket,
                        Self::guard_forensic_flags(&guard_entry),
                        guard_entry.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::DecoyOverreachDetected,
                        guard_entry.real_client_ip,
                        guard_entry.sni_str(),
                        Some(guard_entry.strategy),
                        guard_entry.decoy_ttl_sent as u16,
                        guard_entry.syn_rtt_ms,
                    );
                }
            }
            self.rst_guards.remove(&key);
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        // Heuristic H6: Check inbound FIN / FIN+ACK for spoofed middlebox TTL jump or stripped TSopt!
        if meta.is_fin() {
            let fin_has_ts = has_tcp_tsopt(&pkt[meta.l3_header_len + 20..meta.payload_offset]);
            if let Some(state) = self.flows.get(&key) {
                if self.heuristics.check_spoofed_fin(
                    state.real_client_ip,
                    state.client_ttl,
                    meta.ttl,
                    state.client_has_tsopt,
                    fin_has_ts,
                    state.strategy,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.heuristics.record_anomaly_sni_trace(
                        state.real_client_ip,
                        state.sni_str(),
                        now_ms,
                    );
                    self.xray
                        .annotate_spoofed_rst(state.real_client_ip, meta.ttl);
                    self.metrics.inc_anomaly(DpiAnomalyKind::SpoofedFinDropped);
                    self.metrics.in_drop_rst.fetch_add(1, Ordering::Relaxed);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::SpoofedFin,
                        state.real_client_ip,
                        state.client_os,
                        Some(state.strategy),
                        state.client_ttl,
                        meta.ttl,
                        state.syn_rtt_ms,
                        state.synack_win,
                        state.shaped_outbound_bytes,
                        0,
                        state.ja4_bucket,
                        Self::flow_forensic_flags(&state)
                            | if fin_has_ts { FFLAG_ANOMALY_TSOPT } else { 0 },
                        state.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::SpoofedFinDropped,
                        state.real_client_ip,
                        state.sni_str(),
                        Some(state.strategy),
                        state.client_ttl as u16,
                        meta.ttl as u16,
                    );
                    return NfVerdict::Drop;
                }
            } else if let Some(guard_entry) = self.rst_guards.get(&key) {
                let penalize = guard_entry.desynced && !guard_entry.escalated;
                if self.heuristics.check_spoofed_fin_ex(
                    guard_entry.real_client_ip,
                    guard_entry.client_ttl,
                    meta.ttl,
                    guard_entry.client_has_tsopt,
                    fin_has_ts,
                    guard_entry.strategy,
                    penalize,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    if penalize {
                        self.rst_guards.update_in_place(&key, |g| {
                            g.escalated = true;
                        });
                    }
                    self.heuristics.record_anomaly_sni_trace(
                        guard_entry.real_client_ip,
                        guard_entry.sni_str(),
                        now_ms,
                    );
                    self.xray
                        .annotate_spoofed_rst(guard_entry.real_client_ip, meta.ttl);
                    self.metrics.inc_anomaly(DpiAnomalyKind::SpoofedFinDropped);
                    self.metrics.in_drop_rst.fetch_add(1, Ordering::Relaxed);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::SpoofedFin,
                        guard_entry.real_client_ip,
                        guard_entry.client_os,
                        guard_entry.desynced.then_some(guard_entry.strategy),
                        guard_entry.client_ttl,
                        meta.ttl,
                        0,
                        0,
                        0,
                        0,
                        guard_entry.ja4_bucket,
                        Self::guard_forensic_flags(&guard_entry)
                            | if fin_has_ts { FFLAG_ANOMALY_TSOPT } else { 0 },
                        guard_entry.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::SpoofedFinDropped,
                        guard_entry.real_client_ip,
                        guard_entry.sni_str(),
                        guard_entry.desynced.then_some(guard_entry.strategy),
                        guard_entry.client_ttl as u16,
                        meta.ttl as u16,
                    );
                    return NfVerdict::Drop;
                }
            }
        }

        if meta.is_fin_or_rst() {
            if let Some(state) = self.flows.remove(&key) {
                self.inspect_authentic_teardown(&state, meta, cfg, now_ms, unix_ms, false);
            }
            self.rst_guards.remove(&key);
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        let Some(mut state) = self.flows.get(&key) else {
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        };

        // Heuristics H15 (middlebox rwnd clamp) & H16 (client ACK ahead of server SND.NXT) on active desynced flows
        if (state.desynced || state.shaping_outbound) && (meta.flags & TCP_ACK) != 0 {
            self.inspect_active_flow_ack(&key, &mut state, meta, cfg, now_ms);
        }

        // Post-handshake client requests pass straight through with zero overhead while burst-shaping
        if state.shaping_outbound {
            if state.shaping_retransmits > 0
                && state.out_seq_base_set
                && (meta.flags & TCP_ACK) != 0
                && (meta.ack.wrapping_sub(state.out_max_seq_end) as i32) >= 0
            {
                self.flows.update_or_remove(&key, |s| {
                    s.shaping_retransmits = 0;
                    (true, ())
                });
            }
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        // Heuristic H10: measure passive L4 SYN+ACK -> Client ACK RTT on first client response
        if !state.client_ack_seen && state.synack_sent_ms > 0 {
            let rtt = now_ms.saturating_sub(state.synack_sent_ms).clamp(1, 2_000) as u16;
            state.client_ack_seen = true;
            state.syn_rtt_ms = rtt;
            if state.client_ttl == 0 {
                state.client_ttl = meta.ttl;
            }
            self.flows.update_or_remove(&key, |s| {
                s.client_ack_seen = true;
                s.syn_rtt_ms = rtt;
                if s.client_ttl == 0 {
                    s.client_ttl = meta.ttl;
                }
                (true, ())
            });
            self.heuristics
                .record_rtt_sample(state.real_client_ip, rtt, now_ms);
        }

        // Record client ACK / TTL if not yet recorded
        if meta.payload_len == 0 {
            if !state.client_ack_seen || state.client_ttl == 0 {
                self.flows.update_or_remove(&key, |s| {
                    s.client_ack_seen = true;
                    if s.client_ttl == 0 {
                        s.client_ttl = meta.ttl;
                    }
                    (true, ())
                });
            }
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        let seq_offset = meta.seq.wrapping_sub(state.ack0);

        // Track hole retransmission progress / stall on already-desynced connections
        if state.desynced {
            if seq_offset == state.hole_start_offset as u32 {
                let mut retrans = 0u8;
                self.flows.update_or_remove(&key, |s| {
                    s.hole_retransmits = s.hole_retransmits.saturating_add(1);
                    retrans = s.hole_retransmits;
                    (true, ())
                });
                if self.heuristics.observe_hole_stall(
                    state.real_client_ip,
                    state.strategy,
                    retrans,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.heuristics.record_anomaly_sni_trace(
                        state.real_client_ip,
                        state.sni_str(),
                        now_ms,
                    );
                    self.metrics
                        .inc_anomaly(DpiAnomalyKind::HoleRetransmitStall);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::HoleStall,
                        state.real_client_ip,
                        state.client_os,
                        Some(state.strategy),
                        state.client_ttl,
                        0,
                        state.syn_rtt_ms,
                        state.synack_win,
                        state.hole_start_offset as u32,
                        retrans,
                        state.ja4_bucket,
                        Self::flow_forensic_flags(&state),
                        state.sni_str(),
                        &[],
                    );
                    // Heuristic H12: SACK-capable client stalled on out-of-order hole -> carrier Split-TCP / LTE-PEP!
                    if state.client_has_sack_perm
                        && matches!(
                            state.strategy,
                            ConcreteStrategy::SingleHole | ConcreteStrategy::DualHole
                        )
                        && self.heuristics.observe_pep_coalescing(
                            state.real_client_ip,
                            &cfg.heuristics,
                            now_ms,
                        )
                    {
                        self.metrics.inc_anomaly(DpiAnomalyKind::PepProxyDetected);
                    }
                }
            }
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        }

        // Fast extension-skipping resumption when Segment 1 skipped a large PQ key_share (`>256B`)
        if state.tls_next_ext_offset > 0 {
            let next_ext = state.tls_next_ext_offset as usize;
            let ext_end = state.tls_ext_end_offset as usize;
            let seg_start = seq_offset as usize;
            let pkt_payload = &pkt[meta.payload_offset..meta.total_len];
            if next_ext >= seg_start {
                let rel_start = next_ext - seg_start;
                if rel_start >= pkt_payload.len() {
                    self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::Accept;
                }
                let rel_end = ext_end.saturating_sub(seg_start);
                match resume_tls_extensions_streaming(
                    pkt_payload,
                    rel_start,
                    rel_end,
                    state.tls_total_hint as u32,
                ) {
                    TlsStreamOutcome::Complete(ch_info) => {
                        let tls_total_len = ch_info.tls_total_len;
                        let sni_span = ch_info.sni_span;
                        let has_h2_alpn = ch_info.has_h2_alpn;
                        let ja4 = ch_info.ja4;
                        let pkt_len = pkt_payload.len();
                        let mut sni_buf = [0u8; 256];
                        let sni_copy_len = ch_info.sni.map(|h| {
                            let l = h.len().min(256);
                            sni_buf[..l].copy_from_slice(&h.as_bytes()[..l]);
                            l
                        });
                        let sni_ref =
                            sni_copy_len.and_then(|l| std::str::from_utf8(&sni_buf[..l]).ok());
                        let mut tls_hdr = [0u8; 48];
                        tls_hdr.copy_from_slice(&state.prefix_buf[..48]);
                        return self.finalize_parsed_client_hello(
                            pkt,
                            meta,
                            raw_buf,
                            cfg,
                            now_ms,
                            key,
                            &state,
                            state.real_client_ip,
                            seg_start,
                            0,
                            pkt_len,
                            &tls_hdr,
                            tls_total_len,
                            sni_ref,
                            sni_span,
                            has_h2_alpn,
                            ja4,
                            inject_raw,
                        );
                    }
                    TlsStreamOutcome::NeedMoreBytes {
                        next_ext_bounds: Some((n_off, n_end)),
                        ..
                    } => {
                        self.flows.update_or_remove(&key, |s| {
                            s.tls_next_ext_offset =
                                (seg_start + n_off).min(u16::MAX as usize) as u16;
                            s.tls_ext_end_offset =
                                (seg_start + n_end).min(u16::MAX as usize) as u16;
                            (true, ())
                        });
                        self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                        return NfVerdict::Accept;
                    }
                    _ => {
                        self.flows.remove(&key);
                        self.promote_to_rst_guard(key, &state, now_ms);
                        self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
                        return NfVerdict::AcceptWithMark {
                            mark: cfg.nfqueue.ct_bypass_mark,
                        };
                    }
                }
            }
        }

        // Prefix reassembly across multi-stage client TCP window splits (`1..256B`)
        let stored_prefix = state.prefix_len as usize;
        let effective_prefix = if stored_prefix == 0 {
            if seq_offset != 0 {
                self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }
            0usize
        } else if seq_offset == 0 && meta.payload_len > stored_prefix {
            // Client retransmitted a larger coalesced segment starting from seq_offset == 0
            0usize
        } else if seq_offset == stored_prefix as u32 {
            stored_prefix
        } else {
            self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::Accept;
        };

        let pkt_payload = &pkt[meta.payload_offset..meta.total_len];
        let copy_pkt_len = pkt_payload
            .len()
            .min(raw_buf.len().saturating_sub(effective_prefix));
        let reass_len = effective_prefix + copy_pkt_len;
        if effective_prefix > 0 {
            raw_buf[..effective_prefix].copy_from_slice(&state.prefix_buf[..effective_prefix]);
        }
        raw_buf[effective_prefix..reass_len].copy_from_slice(&pkt_payload[..copy_pkt_len]);
        let full_payload = &raw_buf[..reass_len];

        // Optional inbound PROXY protocol v1/v2 header ahead of TLS ClientHello
        let mut tls_offset = 0usize;
        let mut effective_client_ip = meta.src_ip;
        if cfg.proxy_protocol.parse_inbound {
            if let Some(pp) = parse_proxy_protocol(full_payload) {
                tls_offset = pp.header_len;
                match pp.version {
                    1 => {
                        self.metrics.proxy_proto_v1.fetch_add(1, Ordering::Relaxed);
                    }
                    2 => {
                        self.metrics.proxy_proto_v2.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                if let Some(real_addr) = pp.client_addr {
                    effective_client_ip = real_addr.ip();
                    if effective_client_ip != meta.src_ip
                        && self.bans.is_banned_and_count(effective_client_ip, unix_ms)
                    {
                        self.flows.remove(&key);
                        self.rst_guards.remove(&key);
                        self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                        return NfVerdict::Drop;
                    }
                }
            } else if is_incomplete_proxy_header(full_payload) && reass_len <= PREFIX_BUF_CAP {
                self.flows.update_or_remove(&key, |s| {
                    s.client_ack_seen = true;
                    if s.client_ttl == 0 {
                        s.client_ttl = meta.ttl;
                    }
                    s.prefix_buf[..reass_len].copy_from_slice(full_payload);
                    s.prefix_len = reass_len as u16;
                    (true, ())
                });
                self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }
        }

        let tls_slice = &full_payload[tls_offset..];
        match parse_tls_client_hello_streaming(tls_slice) {
            TlsStreamOutcome::NeedMoreBytes {
                tls_total_len,
                next_ext_bounds,
            } => {
                if reass_len <= PREFIX_BUF_CAP {
                    self.flows.update_or_remove(&key, |s| {
                        s.client_ack_seen = true;
                        if s.client_ttl == 0 {
                            s.client_ttl = meta.ttl;
                        }
                        s.real_client_ip = effective_client_ip;
                        s.tls_total_hint = tls_total_len.min(u16::MAX as u32) as u16;
                        s.prefix_buf[..reass_len].copy_from_slice(full_payload);
                        s.prefix_len = reass_len as u16;
                        (true, ())
                    });
                    self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::Accept;
                }
                if let Some((next_ext_rel, ext_end_rel)) = next_ext_bounds {
                    let hdr_save = tls_slice.len().min(48);
                    self.flows.update_or_remove(&key, |s| {
                        s.client_ack_seen = true;
                        if s.client_ttl == 0 {
                            s.client_ttl = meta.ttl;
                        }
                        s.real_client_ip = effective_client_ip;
                        s.tls_total_hint = tls_total_len.min(u16::MAX as u32) as u16;
                        s.tls_next_ext_offset =
                            (tls_offset + next_ext_rel).min(u16::MAX as usize) as u16;
                        s.tls_ext_end_offset =
                            (tls_offset + ext_end_rel).min(u16::MAX as usize) as u16;
                        s.prefix_buf[..hdr_save].copy_from_slice(&tls_slice[..hdr_save]);
                        (true, ())
                    });
                    self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                    return NfVerdict::Accept;
                }

                // Oversized unskippable handshake header -> release cleanly without false prober flag
                self.flows.remove(&key);
                self.promote_to_rst_guard(key, &state, now_ms);
                self.metrics
                    .sni_fastpath_bypass
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
                NfVerdict::AcceptWithMark {
                    mark: cfg.nfqueue.ct_bypass_mark,
                }
            }
            TlsStreamOutcome::NotTlsClientHello => {
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::ScannerPayload,
                    effective_client_ip,
                    state.client_os,
                    None,
                    if state.client_ttl > 0 {
                        state.client_ttl
                    } else {
                        meta.ttl
                    },
                    0,
                    state.syn_rtt_ms,
                    state.synack_win,
                    tls_slice.len() as u32,
                    0,
                    0,
                    Self::flow_forensic_flags(&state),
                    None,
                    tls_slice,
                );
                if self.heuristics.observe_suspected_prober(
                    effective_client_ip,
                    "non-TLS initial payload",
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.metrics
                        .inc_anomaly(DpiAnomalyKind::ActiveProbeSuspected);
                }
                if self.heuristics.check_coordinated_followup_probe(
                    effective_client_ip,
                    None,
                    true,
                    &cfg.heuristics,
                    now_ms,
                ) {
                    self.metrics
                        .inc_anomaly(DpiAnomalyKind::CoordinatedFollowupProbe);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::CorrelatedProbe,
                        effective_client_ip,
                        state.client_os,
                        None,
                        if state.client_ttl > 0 {
                            state.client_ttl
                        } else {
                            meta.ttl
                        },
                        0,
                        state.syn_rtt_ms,
                        state.synack_win,
                        tls_slice.len() as u32,
                        0,
                        0,
                        Self::flow_forensic_flags(&state),
                        None,
                        tls_slice,
                    );
                }
                if let Some(ban_src) = self.bans.record_suspect_strike(
                    effective_client_ip,
                    SuspectKind::NonTlsPayload,
                    tls_slice,
                    cfg,
                    unix_ms,
                ) {
                    self.flows.remove(&key);
                    self.rst_guards.remove(&key);
                    self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_log(
                        TrafficLogKind::IpBanned,
                        effective_client_ip,
                        Some(ban_src.as_str()),
                        None,
                        0,
                        0,
                    );
                    return NfVerdict::Drop;
                }
                self.flows.remove(&key);
                self.promote_to_rst_guard(key, &state, now_ms);
                self.metrics
                    .sni_fastpath_bypass
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
                NfVerdict::AcceptWithMark {
                    mark: cfg.nfqueue.ct_bypass_mark,
                }
            }
            TlsStreamOutcome::Complete(ch_info) => {
                let tls_total_len = ch_info.tls_total_len;
                let sni_span = ch_info.sni_span;
                let has_h2_alpn = ch_info.has_h2_alpn;
                let ja4 = ch_info.ja4;
                let mut tls_hdr = [0u8; 48];
                let hdr_n = tls_slice.len().min(48);
                tls_hdr[..hdr_n].copy_from_slice(&tls_slice[..hdr_n]);
                let mut sni_buf = [0u8; 256];
                let sni_copy_len = ch_info.sni.map(|h| {
                    let l = h.len().min(256);
                    sni_buf[..l].copy_from_slice(&h.as_bytes()[..l]);
                    l
                });
                let sni_ref = sni_copy_len.and_then(|l| std::str::from_utf8(&sni_buf[..l]).ok());
                self.finalize_parsed_client_hello(
                    pkt,
                    meta,
                    raw_buf,
                    cfg,
                    now_ms,
                    key,
                    &state,
                    effective_client_ip,
                    effective_prefix,
                    tls_offset,
                    reass_len,
                    &tls_hdr[..hdr_n],
                    tls_total_len,
                    sni_ref,
                    sni_span,
                    has_h2_alpn,
                    ja4,
                    inject_raw,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_parsed_client_hello(
        &self,
        pkt: &mut [u8],
        meta: &IpTcpMeta,
        raw_buf: &mut [u8],
        cfg: &AppConfig,
        now_ms: u64,
        key: FlowKey,
        state: &FlowState,
        effective_client_ip: IpAddr,
        effective_prefix: usize,
        tls_offset: usize,
        reass_len: usize,
        tls_hdr: &[u8],
        tls_total_len: u32,
        sni: Option<&str>,
        sni_span: Option<(usize, usize)>,
        has_h2_alpn: bool,
        ja4: Ja4Anatomy,
        inject_raw: &mut dyn FnMut(&[u8], IpAddr, bool) -> bool,
    ) -> NfVerdict {
        if has_h2_alpn {
            self.metrics.h2_alpn_seen.fetch_add(1, Ordering::Relaxed);
        }
        if ja4.has_ech {
            self.metrics.ech_handshakes.fetch_add(1, Ordering::Relaxed);
        }

        let mut ja4_buf = [0u8; 24];
        let ja4_len = ja4.format_tag(sni.is_some(), &mut ja4_buf) as usize;
        let ja4_tag = &ja4_buf[..ja4_len];
        let mut ja4_h = 0xcbf2_9ce4_8422_2325u64;
        for &b in ja4_tag {
            ja4_h ^= b as u64;
            ja4_h = ja4_h.wrapping_mul(0x0100_0000_01b3);
        }
        let ja4_b = 1 + ((ja4_h as u8) & 15);
        let syn_proxy_spliced = is_carrier_syn_proxy_splice(state.client_ttl, meta.ttl);
        let eff_ttl = if state.client_ttl == 0 || syn_proxy_spliced {
            meta.ttl
        } else {
            state.client_ttl
        };
        let est_hops = compute_calibrated_decoy_ttl(eff_ttl)
            .map(|(h, _)| h)
            .unwrap_or(0);
        let xray_sni_span = sni_span.map(|(s, e)| {
            (
                s.min(u16::MAX as usize) as u16,
                e.min(u16::MAX as usize) as u16,
            )
        });

        let unix_ms = now_unix_ms();
        let prober_reason = match sni {
            None => Some("TLS ClientHello missing SNI extension"),
            Some(host) if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() => {
                Some("IP-literal SNI in ClientHello")
            }
            _ => None,
        };
        if let Some(reason) = prober_reason {
            self.forensics.record_hot(
                &cfg.forensics,
                ForensicKind::ScannerPayload,
                effective_client_ip,
                state.client_os,
                None,
                eff_ttl,
                0,
                state.syn_rtt_ms,
                state.synack_win,
                tls_total_len,
                0,
                ja4_b,
                Self::flow_forensic_flags(state)
                    | if has_h2_alpn { FFLAG_H2 } else { 0 }
                    | if ja4.has_ech { FFLAG_ECH } else { 0 },
                sni,
                sni.unwrap_or("<no-sni>").as_bytes(),
            );
            if self.heuristics.observe_suspected_prober(
                effective_client_ip,
                reason,
                &cfg.heuristics,
                now_ms,
            ) {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::ActiveProbeSuspected);
            }
            if self.heuristics.check_coordinated_followup_probe(
                effective_client_ip,
                sni,
                true,
                &cfg.heuristics,
                now_ms,
            ) {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::CoordinatedFollowupProbe);
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::CorrelatedProbe,
                    effective_client_ip,
                    state.client_os,
                    None,
                    eff_ttl,
                    0,
                    state.syn_rtt_ms,
                    state.synack_win,
                    tls_total_len,
                    0,
                    ja4_b,
                    Self::flow_forensic_flags(state)
                        | if has_h2_alpn { FFLAG_H2 } else { 0 }
                        | if ja4.has_ech { FFLAG_ECH } else { 0 },
                    sni,
                    b"correlated_no_sni_probe",
                );
            }
            self.bans
                .record_sni_hit(sni, SniRouteMode::Foreign, has_h2_alpn, unix_ms);
            if let Some(ban_src) = self.bans.record_suspect_strike(
                effective_client_ip,
                SuspectKind::MissingOrIpSni,
                sni.unwrap_or("<no-sni>").as_bytes(),
                cfg,
                unix_ms,
            ) {
                self.flows.remove(&key);
                self.rst_guards.remove(&key);
                self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                self.metrics.record_log(
                    TrafficLogKind::IpBanned,
                    effective_client_ip,
                    Some(ban_src.as_str()),
                    None,
                    0,
                    0,
                );
                return NfVerdict::Drop;
            }
        }

        // SNI routing check (web/WS/HTTP2 domains go straight to kernel fast-path!)
        if !should_desync_sni(sni, &cfg.desync.bypass_sni_domains, &cfg.desync.sni_domains) {
            if prober_reason.is_none()
                && let Some(host) = sni
            {
                let recognized = BanManager::is_recognized_sni(host, cfg);
                self.bans.record_sni_hit(
                    Some(host),
                    if recognized {
                        SniRouteMode::FastPath
                    } else {
                        SniRouteMode::Foreign
                    },
                    has_h2_alpn,
                    unix_ms,
                );
                if recognized {
                    if cfg.ban.cgnat_immunity_enabled {
                        self.bans.record_verified_handshake(
                            effective_client_ip,
                            state.client_os,
                            eff_ttl,
                            ja4_b,
                            cfg.cgnat_immunity_ttl_ms(),
                            unix_ms,
                        );
                    }
                    let mut slices = [XRaySliceSpec::default(); MAX_XRAY_SLICES];
                    slices[0] = XRaySliceSpec {
                        is_outbound: false,
                        is_decoy: false,
                        offset: 0,
                        len: tls_total_len.min(u16::MAX as u32) as u16,
                        delay_us: 0,
                    };
                    self.xray.record(XRayRecordInput {
                        client_ip: effective_client_ip,
                        client_os: state.client_os,
                        rtt_ms: state.syn_rtt_ms,
                        proto: XRayProto::TcpTls,
                        action: XRayAction::FastPath,
                        sni,
                        ja4_tag,
                        strategy_name: b"kernel_fastpath",
                        client_ttl: eff_ttl,
                        estimated_hops: est_hops,
                        decoy_ttl: 0,
                        paws_shifted: false,
                        synack_win: state.synack_win,
                        stage2_split_byte: effective_prefix.min(u16::MAX as usize) as u16,
                        sni_span: xray_sni_span,
                        total_wire_len: tls_total_len.min(u16::MAX as u32) as u16,
                        slice_count: 1,
                        slices,
                    });
                } else if let Some(ban_src) = self.bans.record_suspect_strike(
                    effective_client_ip,
                    SuspectKind::ForeignSni,
                    host.as_bytes(),
                    cfg,
                    unix_ms,
                ) {
                    self.flows.remove(&key);
                    self.rst_guards.remove(&key);
                    self.metrics.in_drop_banned.fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_log(
                        TrafficLogKind::IpBanned,
                        effective_client_ip,
                        Some(ban_src.as_str()),
                        None,
                        0,
                        0,
                    );
                    return NfVerdict::Drop;
                }
            }
            let mut promoted = *state;
            promoted.real_client_ip = effective_client_ip;
            promoted.ja4_bucket = ja4_b;
            promoted.set_sni(sni, has_h2_alpn, ja4.has_ech);
            promoted.client_ttl = eff_ttl;
            self.flows.remove(&key);
            self.promote_to_rst_guard(key, &promoted, now_ms);
            self.metrics
                .sni_fastpath_bypass
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_log(
                TrafficLogKind::FastpathBypass,
                effective_client_ip,
                sni,
                None,
                u16::from(has_h2_alpn),
                0,
            );
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        }

        // Stealth Anti-Prober Cloaking (H8 Replay Trap + H9 OS/SYN!=JA4 Cross-Validator + JA4 Synthetic Prober):
        // Active replay probes, spoofed-TTL/raw-socket uTLS scanners, and minimal JA4 probers
        // targeting a protected SNI (`example.com`) are silently handed to vanilla HAProxy HTTPS cover site
        // without exposing protected session profiles!
        let is_replay_probe = prober_reason.is_none()
            && self.heuristics.check_tls_random_replay(
                effective_client_ip,
                meta.src_port,
                tls_hdr,
                &cfg.heuristics,
                now_ms,
            );
        let is_carrier_syn_proxy = state.client_ttl > 200
            && !ja4.is_synthetic_prober(tls_total_len)
            && (syn_proxy_spliced
                || (cfg.ban.cgnat_immunity_enabled
                    && self.bans.has_human_immunity(effective_client_ip, unix_ms))
                || self
                    .heuristics
                    .subnet_has_verified_clients(effective_client_ip));
        let is_os_mismatch = prober_reason.is_none()
            && !is_replay_probe
            && !is_carrier_syn_proxy
            && self.heuristics.observe_os_tls_mismatch(
                effective_client_ip,
                state.client_os,
                &cfg.heuristics,
                now_ms,
            );
        let is_ja4_prober = prober_reason.is_none()
            && !is_replay_probe
            && !is_os_mismatch
            && cfg.desync.anti_prober_cloaking
            && ja4.is_synthetic_prober(tls_total_len);
        let suspicious_followup_anatomy = prober_reason.is_none()
            && (is_replay_probe
                || is_os_mismatch
                || is_ja4_prober
                || (state.client_os == TcpOsClass::RawScanner && !is_carrier_syn_proxy));
        let is_correlated_probe = suspicious_followup_anatomy
            && self.heuristics.check_coordinated_followup_probe(
                effective_client_ip,
                sni,
                true,
                &cfg.heuristics,
                now_ms,
            );

        if is_replay_probe || is_os_mismatch || is_ja4_prober || is_correlated_probe {
            if is_replay_probe {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::CensorReplayDetected);
            } else if is_os_mismatch {
                self.metrics.inc_anomaly(DpiAnomalyKind::OsTlsMismatch);
            }
            if is_correlated_probe {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::CoordinatedFollowupProbe);
            }
            let cloak_strat: &[u8] = if is_correlated_probe {
                b"correlated_probe_cloak"
            } else if is_replay_probe {
                b"replay_cloak"
            } else if is_os_mismatch {
                b"os_mismatch_cloak"
            } else {
                b"stealth_cloak"
            };
            self.forensics.record_hot(
                &cfg.forensics,
                if is_correlated_probe {
                    ForensicKind::CorrelatedProbe
                } else {
                    ForensicKind::CloakedProbe
                },
                effective_client_ip,
                state.client_os,
                None,
                eff_ttl,
                0,
                state.syn_rtt_ms,
                state.synack_win,
                tls_total_len,
                0,
                ja4_b,
                Self::flow_forensic_flags(state)
                    | if has_h2_alpn { FFLAG_H2 } else { 0 }
                    | if ja4.has_ech { FFLAG_ECH } else { 0 },
                sni,
                cloak_strat,
            );
            self.bans
                .record_sni_hit(sni, SniRouteMode::FastPath, has_h2_alpn, unix_ms);
            let mut promoted = *state;
            promoted.real_client_ip = effective_client_ip;
            promoted.ja4_bucket = ja4_b;
            promoted.set_sni(sni, has_h2_alpn, ja4.has_ech);
            promoted.client_ttl = eff_ttl;
            self.flows.remove(&key);
            self.promote_to_rst_guard(key, &promoted, now_ms);
            self.metrics.cloaked_probes.fetch_add(1, Ordering::Relaxed);
            self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
            self.metrics.record_log(
                if is_correlated_probe {
                    TrafficLogKind::CorrelatedProbeCloaked
                } else if is_replay_probe || is_os_mismatch {
                    TrafficLogKind::ReplayProbeCloaked
                } else {
                    TrafficLogKind::ProberCloaked
                },
                effective_client_ip,
                sni,
                None,
                ja4.cipher_count as u16,
                ja4.ext_count as u16,
            );
            let mut slices = [XRaySliceSpec::default(); MAX_XRAY_SLICES];
            slices[0] = XRaySliceSpec {
                is_outbound: false,
                is_decoy: false,
                offset: 0,
                len: tls_total_len.min(u16::MAX as u32) as u16,
                delay_us: 0,
            };
            self.xray.record(XRayRecordInput {
                client_ip: effective_client_ip,
                client_os: state.client_os,
                rtt_ms: state.syn_rtt_ms,
                proto: XRayProto::TcpTls,
                action: XRayAction::CloakedProber,
                sni,
                ja4_tag,
                strategy_name: cloak_strat,
                client_ttl: eff_ttl,
                estimated_hops: est_hops,
                decoy_ttl: 0,
                paws_shifted: false,
                synack_win: state.synack_win,
                stage2_split_byte: effective_prefix.min(u16::MAX as usize) as u16,
                sni_span: xray_sni_span,
                total_wire_len: tls_total_len.min(u16::MAX as u32) as u16,
                slice_count: 1,
                slices,
            });
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        }

        // Target SNI matched (`example.com`, `ws.example.com`, `www.example.com`, etc.)
        self.bans
            .record_sni_hit(sni, SniRouteMode::Desync, has_h2_alpn, unix_ms);
        let total_stream_len = (tls_offset as u32).saturating_add(tls_total_len);
        let mut chosen_strategy = if state.synack_sent_ms > 0
            && cfg.desync.strategy == crate::config::StrategyMode::Polymorphic
        {
            state.strategy
        } else {
            let bandit_strat = self.heuristics.recommend_strategy_masked(
                effective_client_ip,
                &cfg.heuristics,
                cfg.desync.enabled_strategy_mask(),
                now_ms,
            );
            resolve_strategy(cfg.desync.strategy, bandit_strat)
        };
        if matches!(
            chosen_strategy,
            ConcreteStrategy::SingleHole | ConcreteStrategy::DualHole
        ) {
            if self.heuristics.has_pep_mode(effective_client_ip) {
                chosen_strategy = ConcreteStrategy::InorderRecordStep;
            } else if self.heuristics.has_byte_freeze_boost(effective_client_ip) {
                chosen_strategy = ConcreteStrategy::JitterFrameMorph;
            }
        }

        let pkt_tls_offset = tls_offset.saturating_sub(effective_prefix);
        let pkt_sni_span = sni_span.and_then(|(s, e)| {
            let abs_s = tls_offset + s;
            let abs_e = tls_offset + e;
            let base = effective_prefix + pkt_tls_offset;
            if abs_s >= base && abs_e <= reass_len {
                Some((abs_s - base, abs_e - base))
            } else {
                None
            }
        });

        // Client-split ClientHello already segmented by SYN+ACK / Stage-2 / Cascade window clamp:
        // Zero inbound SACK holes -> zero dropped bytes -> zero client retransmissions across Split-TCP/PEP!
        let already_cleanly_split = effective_prefix > 0
            && cfg.desync.desync_server_hello
            && self.outbound_raw_enabled()
            && ((chosen_strategy == ConcreteStrategy::WindowCascade
                && state.synack_win <= 9
                && state.cascade_stage >= 2)
                || (chosen_strategy == ConcreteStrategy::InorderRecordStep
                    && state.synack_win <= 9)
                || (chosen_strategy == ConcreteStrategy::DecoyFreeMicroslice
                    && state.synack_win <= 12
                    && state.two_stage_done));

        let maybe_plan = if already_cleanly_split {
            None
        } else {
            plan_client_hello_slicing(
                meta.payload_len,
                pkt_tls_offset,
                pkt_sni_span,
                &cfg.desync,
                chosen_strategy,
                &self.rng,
            )
        };

        let Some(plan) = maybe_plan else {
            // If ClientHello was ALREADY split across segments by our SYN+ACK / Stage-2 / Cascade window clamp,
            // keep the flow armed for outbound ServerHello polymorphic desync!
            if effective_prefix > 0 && cfg.desync.desync_server_hello && self.outbound_raw_enabled()
            {
                self.flows.update_or_remove(&key, |s| {
                    s.client_ack_seen = true;
                    s.client_ttl = eff_ttl;
                    s.ja4_bucket = ja4_b;
                    s.set_sni(sni, has_h2_alpn, ja4.has_ech);
                    s.real_client_ip = effective_client_ip;
                    s.strategy = chosen_strategy;
                    s.release_offset = s.release_offset.min(total_stream_len);
                    s.desynced = true;
                    s.awaiting_server_hello = true;
                    (true, ())
                });
                let mut xray_slices = [XRaySliceSpec::default(); MAX_XRAY_SLICES];
                xray_slices[0] = XRaySliceSpec {
                    is_outbound: false,
                    is_decoy: false,
                    offset: 0,
                    len: effective_prefix.min(u16::MAX as usize) as u16,
                    delay_us: 0,
                };
                xray_slices[1] = XRaySliceSpec {
                    is_outbound: false,
                    is_decoy: false,
                    offset: effective_prefix.min(u16::MAX as usize) as u16,
                    len: meta.payload_len.min(u16::MAX as usize) as u16,
                    delay_us: 0,
                };
                self.xray.record(XRayRecordInput {
                    client_ip: effective_client_ip,
                    client_os: state.client_os,
                    rtt_ms: state.syn_rtt_ms,
                    proto: XRayProto::TcpTls,
                    action: XRayAction::Desync4Stage,
                    sni,
                    ja4_tag,
                    strategy_name: chosen_strategy.as_str().as_bytes(),
                    client_ttl: eff_ttl,
                    estimated_hops: est_hops,
                    decoy_ttl: 0,
                    paws_shifted: false,
                    synack_win: state.synack_win,
                    stage2_split_byte: effective_prefix.min(u16::MAX as usize) as u16,
                    sni_span: xray_sni_span,
                    total_wire_len: tls_total_len.min(u16::MAX as u32) as u16,
                    slice_count: 2,
                    slices: xray_slices,
                });
                self.metrics.sni_desync.fetch_add(1, Ordering::Relaxed);
                self.metrics.inc_strategy_selected(chosen_strategy);
                self.metrics.record_log(
                    TrafficLogKind::DesyncApplied,
                    effective_client_ip,
                    sni,
                    Some(chosen_strategy),
                    effective_prefix.min(u16::MAX as usize) as u16,
                    0,
                );
                self.metrics.in_accept.fetch_add(1, Ordering::Relaxed);
                return NfVerdict::Accept;
            }

            // Tiny unsplit single-packet payload (<80B) -> safe fallback to fast-path
            let mut promoted = *state;
            promoted.real_client_ip = effective_client_ip;
            promoted.ja4_bucket = ja4_b;
            promoted.set_sni(sni, has_h2_alpn, ja4.has_ech);
            promoted.client_ttl = eff_ttl;
            self.flows.remove(&key);
            self.promote_to_rst_guard(key, &promoted, now_ms);
            self.metrics.in_bypass_mark.fetch_add(1, Ordering::Relaxed);
            return NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark,
            };
        };

        self.flows.update_or_remove(&key, |s| {
            s.client_ack_seen = true;
            s.client_ttl = eff_ttl;
            s.ja4_bucket = ja4_b;
            s.set_sni(sni, has_h2_alpn, ja4.has_ech);
            s.real_client_ip = effective_client_ip;
            s.strategy = plan.strategy;
            s.hole_start_offset = (effective_prefix as u16).saturating_add(plan.primary_hole_start);
            s.release_offset = s.release_offset.min(total_stream_len);
            s.desynced = true;
            (true, ())
        });

        let mut xray_slices = [XRaySliceSpec::default(); MAX_XRAY_SLICES];
        let mut xsc = 0usize;
        if effective_prefix > 0 {
            xray_slices[xsc] = XRaySliceSpec {
                is_outbound: false,
                is_decoy: false,
                offset: 0,
                len: effective_prefix.min(u16::MAX as usize) as u16,
                delay_us: 0,
            };
            xsc += 1;
        }
        xray_slices[xsc] = XRaySliceSpec {
            is_outbound: false,
            is_decoy: false,
            offset: effective_prefix.min(u16::MAX as usize) as u16,
            len: plan.seg1_len.min(u16::MAX as usize) as u16,
            delay_us: 0,
        };
        xsc += 1;
        for spec in &plan.raw_slices[..plan.raw_slice_count] {
            if xsc >= 3 {
                break;
            }
            xray_slices[xsc] = XRaySliceSpec {
                is_outbound: false,
                is_decoy: false,
                offset: (effective_prefix + spec.start).min(u16::MAX as usize) as u16,
                len: spec.end.saturating_sub(spec.start).min(u16::MAX as usize) as u16,
                delay_us: 0,
            };
            xsc += 1;
        }
        self.xray.record(XRayRecordInput {
            client_ip: effective_client_ip,
            client_os: state.client_os,
            rtt_ms: state.syn_rtt_ms,
            proto: XRayProto::TcpTls,
            action: XRayAction::Desync4Stage,
            sni,
            ja4_tag,
            strategy_name: plan.strategy.as_str().as_bytes(),
            client_ttl: eff_ttl,
            estimated_hops: est_hops,
            decoy_ttl: 0,
            paws_shifted: false,
            synack_win: state.synack_win,
            stage2_split_byte: effective_prefix.min(u16::MAX as usize) as u16,
            sni_span: xray_sni_span,
            total_wire_len: tls_total_len.min(u16::MAX as u32) as u16,
            slice_count: xsc,
            slices: xray_slices,
        });

        self.metrics.sni_desync.fetch_add(1, Ordering::Relaxed);
        self.metrics.inc_strategy_selected(plan.strategy);
        self.metrics.record_log(
            TrafficLogKind::DesyncApplied,
            effective_client_ip,
            sni,
            Some(plan.strategy),
            plan.seg1_len.min(u16::MAX as usize) as u16,
            plan.raw_slice_count as u16,
        );

        for spec in &plan.raw_slices[..plan.raw_slice_count] {
            let seg_len = build_subrange_segment_ip(pkt, meta, *spec, raw_buf);
            if inject_raw(&raw_buf[..seg_len], meta.dst_ip, plan.inject_before_accept) {
                self.metrics.raw_inject_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics.raw_inject_err.fetch_add(1, Ordering::Relaxed);
            }
        }

        let new_len =
            truncate_tcp_segment_in_place_ip(pkt, meta, plan.seg1_len, plan.seg1_clear_psh);
        self.metrics.in_altered.fetch_add(1, Ordering::Relaxed);
        NfVerdict::AcceptAltered { new_len }
    }

    /// Zero-allocation inspection of authentic client `ACK`s on active desynced/shaping flows for:
    /// - `H16` (`SpoofedPayloadAckDesync` / `ack_ahead_of_snd_nxt`: transit HTTP 302 / TLS Alert injection),
    /// - `H14` (`DecoyTtlOverreach`: client ACKed exact decoy payload length right after decoy emission),
    /// - `H15` (`MiddleboxRwndThrottle`: middlebox clamped client `TCP.Window <= 256 B` despite `SYN wscale >= 6`).
    #[inline]
    fn inspect_active_flow_ack(
        &self,
        key: &FlowKey,
        state: &mut FlowState,
        meta: &IpTcpMeta,
        cfg: &AppConfig,
        now_ms: u64,
    ) {
        if state.server_seq_tracked && !state.ack_ahead_flagged {
            let ahead = meta.ack.wrapping_sub(state.server_max_snd_nxt) as i32;
            let is_decoy_len_ack = state.last_decoy_sent_ms > 0 && matches!(ahead, 7 | 79);
            let is_handshake_phase =
                state.shaped_outbound_bytes == 0 && state.shaped_outbound_pkts == 0;
            if ahead > 0 && ahead <= 32_768 && (is_decoy_len_ack || is_handshake_phase) {
                state.ack_ahead_flagged = true;
                self.flows.update_or_remove(key, |s| {
                    s.ack_ahead_flagged = true;
                    (true, ())
                });
                if is_decoy_len_ack {
                    let elapsed = now_ms.saturating_sub(state.last_decoy_sent_ms);
                    if self.heuristics.observe_decoy_overreach(
                        state.real_client_ip,
                        state.strategy,
                        state.decoy_ttl_sent,
                        elapsed,
                        state.syn_rtt_ms,
                        &cfg.heuristics,
                        now_ms,
                    ) {
                        self.metrics.inc_anomaly(DpiAnomalyKind::DecoyTtlOverreach);
                        self.forensics.record_hot(
                            &cfg.forensics,
                            ForensicKind::DecoyOverreach,
                            state.real_client_ip,
                            state.client_os,
                            Some(state.strategy),
                            state.client_ttl,
                            state.decoy_ttl_sent,
                            state.syn_rtt_ms,
                            state.synack_win,
                            ahead as u32,
                            0,
                            state.ja4_bucket,
                            Self::flow_forensic_flags(state),
                            state.sni_str(),
                            &[],
                        );
                        self.metrics.record_log(
                            TrafficLogKind::DecoyOverreachDetected,
                            state.real_client_ip,
                            state.sni_str(),
                            Some(state.strategy),
                            state.decoy_ttl_sent as u16,
                            state.syn_rtt_ms,
                        );
                    }
                } else if is_handshake_phase
                    && self.heuristics.observe_ack_ahead_injection(
                        state.real_client_ip,
                        state.strategy,
                        ahead as u32,
                        &cfg.heuristics,
                        now_ms,
                    )
                {
                    self.heuristics.record_anomaly_sni_trace(
                        state.real_client_ip,
                        state.sni_str(),
                        now_ms,
                    );
                    self.metrics
                        .inc_anomaly(DpiAnomalyKind::SpoofedPayloadAckDesync);
                    self.forensics.record_hot(
                        &cfg.forensics,
                        ForensicKind::AckAheadInjection,
                        state.real_client_ip,
                        state.client_os,
                        Some(state.strategy),
                        state.client_ttl,
                        meta.ttl,
                        state.syn_rtt_ms,
                        state.synack_win,
                        ahead as u32,
                        0,
                        state.ja4_bucket,
                        Self::flow_forensic_flags(state),
                        state.sni_str(),
                        &[],
                    );
                    self.metrics.record_log(
                        TrafficLogKind::AckAheadInjectionDetected,
                        state.real_client_ip,
                        state.sni_str(),
                        Some(state.strategy),
                        (ahead as u32).min(u16::MAX as u32) as u16,
                        0,
                    );
                }
            }
        }

        if state.client_syn_wscale >= 6 && state.hole_retransmits == 0 {
            let eff_rwnd = (meta.window as u32) << state.client_syn_wscale.min(14);
            if meta.window == 0 || eff_rwnd <= 256 {
                if state.rwnd_clamp_hits < 3 {
                    let next_hits = state.rwnd_clamp_hits.saturating_add(1);
                    state.rwnd_clamp_hits = next_hits;
                    self.flows.update_or_remove(key, |s| {
                        s.rwnd_clamp_hits = next_hits;
                        (true, ())
                    });
                    if next_hits == 2
                        && self.heuristics.observe_rwnd_throttle(
                            state.real_client_ip,
                            state.strategy,
                            eff_rwnd,
                            state.client_syn_wscale,
                            &cfg.heuristics,
                            now_ms,
                        )
                    {
                        self.metrics
                            .inc_anomaly(DpiAnomalyKind::MiddleboxRwndThrottle);
                        self.forensics.record_hot(
                            &cfg.forensics,
                            ForensicKind::RwndThrottle,
                            state.real_client_ip,
                            state.client_os,
                            Some(state.strategy),
                            state.client_ttl,
                            meta.ttl,
                            state.syn_rtt_ms,
                            meta.window,
                            eff_rwnd,
                            0,
                            state.ja4_bucket,
                            Self::flow_forensic_flags(state),
                            state.sni_str(),
                            &[],
                        );
                        self.metrics.record_log(
                            TrafficLogKind::RwndThrottleDetected,
                            state.real_client_ip,
                            state.sni_str(),
                            Some(state.strategy),
                            eff_rwnd.min(u16::MAX as u32) as u16,
                            state.client_syn_wscale as u16,
                        );
                    }
                }
            } else if state.rwnd_clamp_hits == 1 {
                state.rwnd_clamp_hits = 0;
                self.flows.update_or_remove(key, |s| {
                    s.rwnd_clamp_hits = 0;
                    (true, ())
                });
            }
        }
    }

    /// Inspects an authentic client `RST` or `FIN` teardown packet for:
    /// - `H16` (`ack_ahead_of_snd_nxt` when client closes socket after receiving an injected rogue redirect / MITM payload),
    /// - `H14` (`decoy_ttl_overreach` when authentic client `RST` arrives right after decoy emission),
    /// - `H18` (`incomplete_ch_drip` when scanner drips `< synack_win` partial TLS bytes and closes).
    #[inline]
    fn inspect_authentic_teardown(
        &self,
        state: &FlowState,
        meta: &IpTcpMeta,
        cfg: &AppConfig,
        now_ms: u64,
        unix_ms: u64,
        is_rst: bool,
    ) {
        if state.desynced
            && state.shaped_outbound_bytes == 0
            && state.shaped_outbound_pkts == 0
            && state.server_seq_tracked
            && !state.ack_ahead_flagged
            && (meta.flags & TCP_ACK) != 0
        {
            let ahead = meta.ack.wrapping_sub(state.server_max_snd_nxt) as i32;
            if ahead > 0
                && ahead <= 32_768
                && !(state.last_decoy_sent_ms > 0 && matches!(ahead, 7 | 79))
                && self.heuristics.observe_ack_ahead_injection(
                    state.real_client_ip,
                    state.strategy,
                    ahead as u32,
                    &cfg.heuristics,
                    now_ms,
                )
            {
                self.heuristics.record_anomaly_sni_trace(
                    state.real_client_ip,
                    state.sni_str(),
                    now_ms,
                );
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::SpoofedPayloadAckDesync);
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::AckAheadInjection,
                    state.real_client_ip,
                    state.client_os,
                    Some(state.strategy),
                    state.client_ttl,
                    meta.ttl,
                    state.syn_rtt_ms,
                    state.synack_win,
                    ahead as u32,
                    0,
                    state.ja4_bucket,
                    Self::flow_forensic_flags(state),
                    state.sni_str(),
                    &[],
                );
                self.metrics.record_log(
                    TrafficLogKind::AckAheadInjectionDetected,
                    state.real_client_ip,
                    state.sni_str(),
                    Some(state.strategy),
                    (ahead as u32).min(u16::MAX as u32) as u16,
                    0,
                );
                return;
            }
        }

        if is_rst && state.last_decoy_sent_ms > 0 {
            let elapsed = now_ms.saturating_sub(state.last_decoy_sent_ms);
            if self.heuristics.observe_decoy_overreach(
                state.real_client_ip,
                state.strategy,
                state.decoy_ttl_sent,
                elapsed,
                state.syn_rtt_ms,
                &cfg.heuristics,
                now_ms,
            ) {
                self.metrics.inc_anomaly(DpiAnomalyKind::DecoyTtlOverreach);
                self.forensics.record_hot(
                    &cfg.forensics,
                    ForensicKind::DecoyOverreach,
                    state.real_client_ip,
                    state.client_os,
                    Some(state.strategy),
                    state.client_ttl,
                    state.decoy_ttl_sent,
                    state.syn_rtt_ms,
                    state.synack_win,
                    0,
                    0,
                    state.ja4_bucket,
                    Self::flow_forensic_flags(state),
                    state.sni_str(),
                    &[],
                );
                self.metrics.record_log(
                    TrafficLogKind::DecoyOverreachDetected,
                    state.real_client_ip,
                    state.sni_str(),
                    Some(state.strategy),
                    state.decoy_ttl_sent as u16,
                    state.syn_rtt_ms,
                );
                return;
            }
        }

        if !state.desynced
            && state.prefix_len > 0
            && state.tls_next_ext_offset == 0
            && state.prefix_len < state.synack_win
        {
            let sample_end = (state.prefix_len as usize).min(32);
            if self.heuristics.observe_incomplete_ch_drip(
                state.real_client_ip,
                state.prefix_len,
                state.synack_win,
                &cfg.heuristics,
                now_ms,
            ) {
                self.metrics
                    .inc_anomaly(DpiAnomalyKind::IncompleteChDripScanner);
            }
            self.forensics.record_hot(
                &cfg.forensics,
                ForensicKind::IncompleteChDrip,
                state.real_client_ip,
                state.client_os,
                None,
                state.client_ttl,
                meta.ttl,
                state.syn_rtt_ms,
                state.synack_win,
                state.prefix_len as u32,
                0,
                0,
                Self::flow_forensic_flags(state),
                None,
                &state.prefix_buf[..sample_end],
            );
            self.metrics.record_log(
                TrafficLogKind::IncompleteChDripDetected,
                state.real_client_ip,
                None,
                None,
                state.prefix_len,
                state.synack_win,
            );
            if let Some(ban_src) = self.bans.record_suspect_strike(
                state.real_client_ip,
                SuspectKind::IncompleteTlsDrip,
                &state.prefix_buf[..sample_end],
                cfg,
                unix_ms,
            ) {
                self.metrics.record_log(
                    TrafficLogKind::IpBanned,
                    state.real_client_ip,
                    Some(ban_src.as_str()),
                    None,
                    0,
                    0,
                );
            }
        }
    }
}

#[inline]
fn adaptive_micro_pace_bounds_us(rtt_ms: u16, cfg_min_us: u32, cfg_max_us: u32) -> (usize, usize) {
    let base_min = cfg_min_us as usize;
    let base_max = cfg_max_us.max(cfg_min_us) as usize;
    if rtt_ms == 0 {
        (base_min, base_max)
    } else if rtt_ms <= 15 {
        let fast_min = base_min.min(600);
        let fast_max = base_max.min(1_400).max(fast_min);
        (fast_min, fast_max)
    } else if rtt_ms >= 65 {
        let lte_min = base_min.max(1_600);
        let lte_max = base_max.max(3_400).max(lte_min);
        (lte_min, lte_max)
    } else {
        (base_min, base_max)
    }
}

#[inline]
fn is_incomplete_proxy_header(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    // Partial PROXY v1 prefix (max 107 bytes ending with \r\n)
    if (buf.len() < 6 && b"PROXY ".starts_with(buf))
        || (buf.starts_with(b"PROXY ") && buf.len() < 108 && !buf.windows(2).any(|w| w == b"\r\n"))
    {
        return true;
    }
    // Partial PROXY v2 binary header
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv6Addr;

    use super::*;
    use crate::checksum::{
        verify_ipv4_header_checksum, verify_tcp_ipv4_checksum, verify_tcp_ipv6_checksum,
    };
    use crate::config::StrategyMode;
    use crate::packet::{
        TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, craft_ipv4_tcp_packet, craft_ipv6_tcp_packet,
        parse_ipv4_tcp,
    };
    use crate::proxy_proto::encode_proxy_v2;
    use crate::tls::{
        build_client_hello_fixture, build_permuted_pq_client_hello_fixture,
        build_server_hello_flight_fixture,
    };

    #[test]
    fn test_web_ws_h2_fastpath_vs_tls_desync_serverhello_and_post_handshake_rst_drop() {
        let mut cfg = AppConfig::default();
        cfg.desync.randomize = false;
        cfg.desync.strategy = StrategyMode::MultiSlice;
        cfg.desync.synack_window = 1200;
        let engine = FrontierEngine::new(cfg);

        let target_ip = Ipv4Addr::new(172, 28, 0, 10);
        let client_ip = Ipv4Addr::new(91, 108, 56, 10);
        let mut scratch = vec![0u8; 4096];

        // --- Case A: Web/WebSocket/HTTP2 domain (`ws.example.com`) -> immediate fastpath_bypass! ---
        let mut syn_web = craft_ipv4_tcp_packet(
            client_ip,
            50001,
            target_ip,
            443,
            100,
            0,
            TCP_SYN,
            64240,
            54,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut syn_web, &mut scratch, 10, |_, _| true),
            NfVerdict::Accept
        );

        let mut synack_web = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            50001,
            9000,
            101,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x03, 0x03, 0x07],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut synack_web, &mut scratch, 12, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(parse_ipv4_tcp(&synack_web).unwrap().window, 1200);

        let web_ch = build_client_hello_fixture("ws.example.com", true, 600);
        let mut web_pkt = craft_ipv4_tcp_packet(
            client_ip,
            50001,
            target_ip,
            443,
            101,
            9001,
            TCP_ACK | TCP_PSH,
            502,
            54,
            &[],
            &web_ch,
        );
        let mut injected = Vec::new();
        let verdict = engine.process_packet(&mut web_pkt, &mut scratch, 15, |seg, _| {
            injected.push(seg.to_vec());
            true
        });
        assert_eq!(
            verdict,
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 },
            "ws.example.com must get immediate ct_bypass_mark with zero slicing!"
        );
        assert!(injected.is_empty());

        // --- Case B: Protected TLS SNI (`example.com`) + Outbound ServerHello MultiSlice + Post-Handshake RST Guard! ---
        let mut syn_tg = craft_ipv4_tcp_packet(
            client_ip,
            50002,
            target_ip,
            443,
            5000,
            0,
            TCP_SYN,
            64240,
            51,
            &[],
            &[],
        );
        engine.process_packet(&mut syn_tg, &mut scratch, 20, |_, _| true);

        let mut synack_tg = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            50002,
            8000,
            5001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x03, 0x03, 0x07],
            &[],
        );
        engine.process_packet(&mut synack_tg, &mut scratch, 22, |_, _| true);

        let pq_ch = build_client_hello_fixture("example.com", false, 1534);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            client_ip,
            50002,
            target_ip,
            443,
            5001,
            8001,
            TCP_ACK | TCP_PSH,
            502,
            51,
            &[],
            &pq_ch[..1200],
        );
        let v_ch = engine.process_packet(&mut ch_pkt, &mut scratch, 25, |seg, _| {
            injected.push(seg.to_vec());
            true
        });
        let NfVerdict::AcceptAltered { new_len } = v_ch else {
            panic!("expected AcceptAltered for Seg1");
        };
        let seg1 = &ch_pkt[..new_len];
        let m1 = parse_ipv4_tcp(seg1).unwrap();
        assert_eq!(m1.payload_len, 100);
        assert!(verify_ipv4_header_checksum(&seg1[..m1.ihl]));
        assert!(verify_tcp_ipv4_checksum(
            client_ip,
            target_ip,
            &seg1[m1.ihl..]
        ));

        // Forged middlebox RST during handshake (TTL=119 vs client TTL=51) -> Drop!
        let mut forged_rst = craft_ipv4_tcp_packet(
            client_ip,
            50002,
            target_ip,
            443,
            6201,
            8001,
            TCP_RST,
            0,
            119,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut forged_rst, &mut scratch, 26, |_, _| true),
            NfVerdict::Drop
        );

        // Server DupACK at ack=5101 -> preserves window right edge (9 * 128 = 1152)
        let mut dup_ack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            50002,
            8001,
            5101,
            TCP_ACK,
            1024,
            64,
            &[],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut dup_ack, &mut scratch, 27, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(parse_ipv4_tcp(&dup_ack).unwrap().window, 9);

        // Server ACKs full ClientHello (6201) -> stays armed (`Accept`) for outbound ServerHello desync!
        let mut full_ack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            50002,
            8001,
            6201,
            TCP_ACK,
            1024,
            64,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut full_ack, &mut scratch, 30, |_, _| true),
            NfVerdict::Accept
        );

        // Server emits coalesced `ServerHello + CCS + AppData` (360B) -> sliced across middlebox
        // AND atomically marked `ct_bypass_mark = 0x40000`!
        let sh_flight = build_server_hello_flight_fixture(360);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            50002,
            8001,
            6535,
            TCP_ACK | TCP_PSH,
            1024,
            64,
            &[],
            &sh_flight,
        );
        let mut sh_wire: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let v_sh = engine.process_packet_ex(&mut sh_pkt, &mut scratch, 32, |seg, dst, before| {
            assert_eq!(
                dst, client_ip,
                "ServerHello slices must target external client across DPI!"
            );
            assert!(
                before,
                "MultiSlice must inject reverse tail slices BEFORE Seg1"
            );
            let m = parse_ipv4_tcp(seg).unwrap();
            assert!(verify_ipv4_header_checksum(&seg[..m.ihl]));
            assert!(verify_tcp_ipv4_checksum(
                target_ip,
                client_ip,
                &seg[m.ihl..]
            ));
            sh_wire.insert(m.seq, seg[m.payload_offset..m.total_len].to_vec());
            true
        });
        let NfVerdict::AcceptAlteredWithMark {
            new_len: sh_seg1_len,
            mark,
        } = v_sh
        else {
            panic!("expected AcceptAlteredWithMark on ServerHello, got {v_sh:?}");
        };
        assert_eq!(mark, 0x0004_0000);
        let m_sh1 = parse_ipv4_tcp(&sh_pkt[..sh_seg1_len]).unwrap();
        sh_wire.insert(
            m_sh1.seq,
            sh_pkt[m_sh1.payload_offset..sh_seg1_len].to_vec(),
        );

        // Reassemble outbound ServerHello on client: 100% lossless with 0 missing bytes!
        let mut sh_reassembled = Vec::new();
        for (_seq, chunk) in sh_wire {
            sh_reassembled.extend_from_slice(&chunk);
        }
        assert_eq!(sh_reassembled, sh_flight);

        // Now flow is in fast-path (`active_flows == 0`), and a middlebox sends a late burst of 2 forged RSTs
        // on the 64-byte frame -> RstGuardTable MUST STILL DROP BOTH!
        assert_eq!(engine.flows.len(), 0);
        assert!(!engine.rst_guards.is_empty());
        for t in [50u64, 52u64] {
            let mut late_forged_rst = craft_ipv4_tcp_packet(
                client_ip,
                50002,
                target_ip,
                443,
                6600,
                8361,
                TCP_RST,
                0,
                121,
                &[],
                &[],
            );
            assert_eq!(
                engine.process_packet(&mut late_forged_rst, &mut scratch, t, |_, _| true),
                NfVerdict::Drop,
                "post-handshake forged DPI RST must be dropped by RstGuardTable!"
            );
        }
        assert_eq!(
            engine
                .metrics
                .anomaly_post_handshake_rst
                .load(Ordering::Relaxed),
            2
        );

        // Authentic client FIN cleans up RstGuardTable entry
        let mut client_fin = craft_ipv4_tcp_packet(
            client_ip,
            50002,
            target_ip,
            443,
            6600,
            8361,
            TCP_FIN | TCP_ACK,
            502,
            51,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut client_fin, &mut scratch, 100, |_, _| true),
            NfVerdict::Accept
        );
    }

    #[test]
    fn test_two_stage_client_sni_split_permuted_pq_and_ipv6_dual_stack() {
        // 1. Two-stage client-side split (`SYN+ACK win = 16` + `ACK1 win = 1 * 128 = 128` -> split at byte 144 inside SNI!)
        let mut cfg = AppConfig::default();
        cfg.desync.randomize = false;
        cfg.desync.synack_window = 16;
        cfg.desync.two_stage_split = true;
        let client6: Ipv6Addr = "2a02:6b8:b010::77".parse().unwrap();
        let target6: Ipv6Addr = "2001:db8::20".parse().unwrap();
        cfg.targets.ipv6_ips.push(target6);

        let engine = FrontierEngine::new(cfg);
        let mut scratch = vec![0u8; 4096];

        // Test over IPv6!
        let mut syn6 = craft_ipv6_tcp_packet(
            client6,
            52000,
            target6,
            443,
            1000,
            0,
            TCP_SYN,
            64240,
            56,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet_ip(&mut syn6, &mut scratch, 1, |_, _, _| true),
            NfVerdict::Accept
        );

        let mut synack6 = craft_ipv6_tcp_packet(
            target6,
            443,
            client6,
            52000,
            4000,
            1001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[0x03, 0x03, 0x07], // wscale = 7 (128B unit)
            &[],
        );
        assert!(matches!(
            engine.process_packet_ip(&mut synack6, &mut scratch, 2, |_, _, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(parse_ip_tcp(&synack6).unwrap().window, 16);
        assert!(verify_tcp_ipv6_checksum(target6, client6, &synack6[40..]));

        let ch = build_client_hello_fixture("example.com", false, 517);
        // Client sends Segment 1 [0..16]
        let mut c_seg1 = craft_ipv6_tcp_packet(
            client6,
            52000,
            target6,
            443,
            1001,
            4001,
            TCP_ACK | TCP_PSH,
            502,
            56,
            &[],
            &ch[..16],
        );
        assert_eq!(
            engine.process_packet_ip(&mut c_seg1, &mut scratch, 3, |_, _, _| true),
            NfVerdict::Accept
        );

        // Server ACKs 1017 (`acked = 16`) -> Stage-2 clamps scaled window to `1` (`128B` -> client stops at 16+128=144!)
        let mut s_ack1 = craft_ipv6_tcp_packet(
            target6,
            443,
            client6,
            52000,
            4001,
            1017,
            TCP_ACK,
            512,
            64,
            &[],
            &[],
        );
        assert!(matches!(
            engine.process_packet_ip(&mut s_ack1, &mut scratch, 4, |_, _, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(parse_ip_tcp(&s_ack1).unwrap().window, 1);

        // Client sends Segment 2 [16..136] (cutting right across SNI "example.com" at 130..141!)
        let mut c_seg2 = craft_ipv6_tcp_packet(
            client6,
            52000,
            target6,
            443,
            1017,
            4001,
            TCP_ACK | TCP_PSH,
            502,
            56,
            &[],
            &ch[16..136],
        );
        assert_eq!(
            engine.process_packet_ip(&mut c_seg2, &mut scratch, 5, |_, _, _| true),
            NfVerdict::Accept
        );
        assert_eq!(
            engine.metrics.anomaly_active_probe.load(Ordering::Relaxed),
            0,
            "truncated SNI split must NEVER trigger false ActiveProbeSuspected!"
        );

        // Next Server ACK opens full native window (`two_stage_done == true`)
        let mut s_ack2 = craft_ipv6_tcp_packet(
            target6,
            443,
            client6,
            52000,
            4001,
            1137,
            TCP_ACK,
            512,
            64,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet_ip(&mut s_ack2, &mut scratch, 6, |_, _, _| true),
            NfVerdict::Accept
        );

        // Client sends Segment 3 [136..517] -> Frontier completes SNI parse & slices over IPv6!
        let mut c_seg3 = craft_ipv6_tcp_packet(
            client6,
            52000,
            target6,
            443,
            1137,
            4001,
            TCP_ACK | TCP_PSH,
            502,
            56,
            &[],
            &ch[136..],
        );
        let mut v6_injected = 0usize;
        let v3 = engine.process_packet_ip(&mut c_seg3, &mut scratch, 7, |seg, dst, _| {
            assert_eq!(dst, IpAddr::V6(target6));
            let m = parse_ip_tcp(seg).unwrap();
            assert!(verify_tcp_ipv6_checksum(
                client6,
                target6,
                &seg[m.l3_header_len..m.total_len]
            ));
            v6_injected += 1;
            true
        });
        assert!(matches!(v3, NfVerdict::AcceptAltered { .. }));
        assert!(v6_injected >= 1);

        // 2. Permuted Chrome PQ ClientHello (`1216B` key_share BEFORE `SNI`) across 2 MSS segments (`1200B` + `400B`):
        let permuted_web = build_permuted_pq_client_hello_fixture("ws.example.com", true, 1600);
        let mut synack_pq = craft_ipv6_tcp_packet(
            target6,
            443,
            client6,
            52001,
            7000,
            3000,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[],
            &[],
        );
        engine.process_packet_ip(&mut synack_pq, &mut scratch, 10, |_, _, _| true);

        let mut pq_seg1 = craft_ipv6_tcp_packet(
            client6,
            52001,
            target6,
            443,
            3000,
            7001,
            TCP_ACK,
            502,
            56,
            &[],
            &permuted_web[..1200],
        );
        assert_eq!(
            engine.process_packet_ip(&mut pq_seg1, &mut scratch, 11, |_, _, _| true),
            NfVerdict::Accept
        );
        assert_eq!(
            engine.metrics.anomaly_active_probe.load(Ordering::Relaxed),
            0,
            "2-segment Chrome PQ ClientHello with key_share before SNI must not trigger prober alert!"
        );

        let mut pq_seg2 = craft_ipv6_tcp_packet(
            client6,
            52001,
            target6,
            443,
            4200,
            7001,
            TCP_ACK | TCP_PSH,
            502,
            56,
            &[],
            &permuted_web[1200..],
        );
        assert_eq!(
            engine.process_packet_ip(&mut pq_seg2, &mut scratch, 12, |_, _, _| true),
            NfVerdict::AcceptWithMark { mark: 0x0004_0000 }
        );
    }

    #[test]
    fn test_polymorphic_strategies_with_inbound_proxy_protocol_v2_reassembly() {
        for mode in [
            StrategyMode::SingleHole,
            StrategyMode::DisorderReverse,
            StrategyMode::DualHole,
            StrategyMode::MultiSlice,
        ] {
            let mut cfg = AppConfig::default();
            cfg.desync.randomize = true;
            cfg.desync.strategy = mode;
            let engine = FrontierEngine::new(cfg);

            let relay_ip = Ipv4Addr::new(10, 0, 0, 5);
            let real_client = "85.26.160.77:49152".parse().unwrap();
            let target_addr = "172.28.0.10:443".parse().unwrap();
            let target_ip = Ipv4Addr::new(172, 28, 0, 10);
            let mut scratch = vec![0u8; 4096];

            let mut combined = Vec::new();
            encode_proxy_v2(real_client, target_addr, &mut combined);
            let pp_len = combined.len();
            let ch = build_client_hello_fixture("example.com", true, 900);
            combined.extend_from_slice(&ch);

            let mut synack = craft_ipv4_tcp_packet(
                target_ip,
                443,
                relay_ip,
                40000,
                7000,
                1000,
                TCP_SYN | TCP_ACK,
                65160,
                64,
                &[],
                &[],
            );
            engine.process_packet(&mut synack, &mut scratch, 1, |_, _| true);

            let mut pkt = craft_ipv4_tcp_packet(
                relay_ip,
                40000,
                target_ip,
                443,
                1000,
                7001,
                TCP_ACK | TCP_PSH,
                502,
                60,
                &[],
                &combined,
            );
            let mut wire_segments: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let v = engine.process_packet(&mut pkt, &mut scratch, 2, |raw_seg, _| {
                let m = parse_ipv4_tcp(raw_seg).unwrap();
                wire_segments.insert(m.seq, raw_seg[m.payload_offset..m.total_len].to_vec());
                true
            });
            let NfVerdict::AcceptAltered { new_len } = v else {
                panic!("expected altered Seg1 for {mode:?}");
            };
            let m1 = parse_ipv4_tcp(&pkt[..new_len]).unwrap();
            assert!(
                m1.payload_len >= pp_len + 16,
                "PROXY v2 header must stay intact inside Seg1"
            );
            wire_segments.insert(m1.seq, pkt[m1.payload_offset..new_len].to_vec());

            let mut assembled = vec![0u8; combined.len()];
            let mut present = vec![false; combined.len()];
            for (seq, bytes) in &wire_segments {
                let off = (seq - 1000) as usize;
                assembled[off..off + bytes.len()].copy_from_slice(bytes);
                present[off..off + bytes.len()].fill(true);
            }
            let missing_count = present.iter().filter(|&&b| !b).count();
            assert!(
                missing_count >= 24,
                "at least 24 bytes across SNI must be excised"
            );

            for i in 0..combined.len() {
                if !present[i] {
                    assembled[i] = combined[i];
                }
            }
            assert_eq!(assembled, combined);

            let mut fin = craft_ipv4_tcp_packet(
                relay_ip,
                40000,
                target_ip,
                443,
                2000,
                7001,
                TCP_FIN | TCP_ACK,
                502,
                60,
                &[],
                &[],
            );
            engine.process_packet(&mut fin, &mut scratch, 3, |_, _| true);
        }
    }

    #[test]
    fn test_subheader_synack_window_2_split_reassembly_fastpath_and_desync() {
        let mut cfg = AppConfig::default();
        cfg.desync.randomize = false;
        cfg.desync.synack_window = 2;
        cfg.desync.synack_window_min = 2;
        cfg.desync.synack_window_max = 4;
        cfg.desync.strategy = StrategyMode::SingleHole;
        cfg.validate().expect("synack_window=2 must validate");

        let engine = FrontierEngine::new(cfg.clone());
        let mut scratch = vec![0u8; 65536];
        let client_ip = Ipv4Addr::new(198, 51, 100, 222);
        let target_ip = Ipv4Addr::new(172, 28, 0, 10);

        let ch_ha = build_client_hello_fixture("ws.example.com", true, 600);
        let mut synack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            51000,
            8000,
            2000,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[3, 3, 11, 0],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut synack, &mut scratch, 10, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(parse_ipv4_tcp(&synack).unwrap().window, 2);

        let mut seg1 = craft_ipv4_tcp_packet(
            client_ip,
            51000,
            target_ip,
            443,
            2000,
            8001,
            TCP_ACK | TCP_PSH,
            1024,
            55,
            &[],
            &ch_ha[..2],
        );
        assert_eq!(
            engine.process_packet(&mut seg1, &mut scratch, 11, |_, _| true),
            NfVerdict::Accept
        );

        let mut srv_ack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            51000,
            8001,
            2002,
            TCP_ACK,
            64,
            64,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut srv_ack, &mut scratch, 12, |_, _| true),
            NfVerdict::Accept
        );
        assert_eq!(parse_ipv4_tcp(&srv_ack).unwrap().window, 64);

        let mut seg2 = craft_ipv4_tcp_packet(
            client_ip,
            51000,
            target_ip,
            443,
            2002,
            8001,
            TCP_ACK | TCP_PSH,
            1024,
            55,
            &[],
            &ch_ha[2..],
        );
        assert_eq!(
            engine.process_packet(&mut seg2, &mut scratch, 13, |_, _| true),
            NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark
            }
        );

        let ch_tg = build_client_hello_fixture("example.com", false, 600);
        let mut synack2 = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            51001,
            9000,
            3000,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[3, 3, 11, 0],
            &[],
        );
        engine.process_packet(&mut synack2, &mut scratch, 20, |_, _| true);

        let mut tg_seg1 = craft_ipv4_tcp_packet(
            client_ip,
            51001,
            target_ip,
            443,
            3000,
            9001,
            TCP_ACK | TCP_PSH,
            1024,
            55,
            &[],
            &ch_tg[..2],
        );
        assert_eq!(
            engine.process_packet(&mut tg_seg1, &mut scratch, 21, |_, _| true),
            NfVerdict::Accept
        );

        let mut tg_seg2 = craft_ipv4_tcp_packet(
            client_ip,
            51001,
            target_ip,
            443,
            3002,
            9001,
            TCP_ACK | TCP_PSH,
            1024,
            55,
            &[],
            &ch_tg[2..],
        );
        let mut injected = 0usize;
        let v_tg = engine.process_packet(&mut tg_seg2, &mut scratch, 22, |_, _| {
            injected += 1;
            true
        });
        assert!(matches!(v_tg, NfVerdict::AcceptAltered { .. }));
        assert_eq!(injected, 1);
    }

    #[test]
    fn test_post_handshake_outbound_websocket_burst_shaping_and_fastpath_handoff() {
        let mut cfg = AppConfig::default();
        cfg.desync.sni_domains.push("ws.example.com".to_string());
        cfg.desync
            .bypass_sni_domains
            .retain(|d| d != "ws.example.com");
        cfg.desync.strategy = StrategyMode::MultiSlice;
        // Shape the first 4,000 bytes (3 full-MSS 1448B WebSocket frames) after ServerHello
        cfg.desync.outbound_shaping_bytes = 4_000;
        cfg.desync.outbound_shaping_packets = 10;
        cfg.desync.outbound_split_min_payload = 160;
        cfg.validate().unwrap();

        let engine = FrontierEngine::new(cfg);
        let mut scratch = vec![0u8; 8192];
        let client_ip = Ipv4Addr::new(95, 165, 33, 10);
        let target_ip = Ipv4Addr::new(172, 28, 0, 10);

        // 1. Handshake for `ws.example.com` (ALPN h2 / wss)
        let mut syn = craft_ipv4_tcp_packet(
            client_ip,
            54100,
            target_ip,
            443,
            1000,
            0,
            TCP_SYN,
            64240,
            52,
            &[],
            &[],
        );
        engine.process_packet(&mut syn, &mut scratch, 1, |_, _| true);

        let mut synack = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            54100,
            9000,
            1001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[3, 3, 7],
            &[],
        );
        engine.process_packet(&mut synack, &mut scratch, 2, |_, _| true);

        let ch = build_client_hello_fixture("ws.example.com", false, 517);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            client_ip,
            54100,
            target_ip,
            443,
            1001,
            9001,
            TCP_ACK | TCP_PSH,
            502,
            52,
            &[],
            &ch,
        );
        assert!(matches!(
            engine.process_packet(&mut ch_pkt, &mut scratch, 3, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        // 2. ServerHello arrives -> sliced, WITHOUT setting ct_bypass_mark yet (stays armed for WS burst!)
        let sh = build_server_hello_flight_fixture(320);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            target_ip,
            443,
            client_ip,
            54100,
            9001,
            1518,
            TCP_ACK | TCP_PSH,
            4096,
            64,
            &[],
            &sh,
        );
        assert!(matches!(
            engine.process_packet(&mut sh_pkt, &mut scratch, 4, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));
        assert_eq!(
            engine.flows.len(),
            1,
            "flow must remain active for post-handshake WS burst shaping"
        );

        // 3. Client sends HTTP Upgrade / WS `get_states` commands -> zero-overhead Accept
        let mut cli_ws_req = craft_ipv4_tcp_packet(
            client_ip,
            54100,
            target_ip,
            443,
            1518,
            9321,
            TCP_ACK | TCP_PSH,
            502,
            52,
            &[],
            b"\x17\x03\x03\x00\x30ws_get_states_request_frame_payload_123456789012",
        );
        assert_eq!(
            engine.process_packet(&mut cli_ws_req, &mut scratch, 5, |_, _| true),
            NfVerdict::Accept
        );

        // 4. Server sends 3 full-MSS (1448B) TLS ApplicationData WebSocket frames (total 4344B >= 4000B budget)
        let mut srv_seq = 9321u32;
        for frame_idx in 0..3 {
            let mut ws_tls_frame = vec![0x17, 0x03, 0x03, 0x05, 0xA3];
            ws_tls_frame.extend((0..1443).map(|i| ((i * 41 + frame_idx * 17) & 0xFF) as u8));
            assert_eq!(ws_tls_frame.len(), 1448);

            let mut out_pkt = craft_ipv4_tcp_packet(
                target_ip,
                443,
                client_ip,
                54100,
                srv_seq,
                1571,
                TCP_ACK | TCP_PSH,
                4096,
                64,
                &[],
                &ws_tls_frame,
            );
            let mut wire_chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let verdict = engine.process_packet_ex(
                &mut out_pkt,
                &mut scratch,
                10 + frame_idx as u64,
                |seg, dst, before| {
                    assert_eq!(dst, client_ip);
                    assert!(before, "WS burst slices must emit out-of-order BEFORE Seg1");
                    let m = parse_ipv4_tcp(seg).unwrap();
                    assert!(
                        m.payload_len < 600,
                        "no full-MSS segment may cross perimeter during shaped burst!"
                    );
                    assert!(verify_ipv4_header_checksum(&seg[..m.ihl]));
                    assert!(verify_tcp_ipv4_checksum(
                        target_ip,
                        client_ip,
                        &seg[m.ihl..]
                    ));
                    wire_chunks.insert(m.seq, seg[m.payload_offset..m.total_len].to_vec());
                    true
                },
            );

            if frame_idx < 2 {
                let NfVerdict::AcceptAltered { new_len } = verdict else {
                    panic!(
                        "expected AcceptAltered on WS burst frame #{frame_idx}, got {verdict:?}"
                    );
                };
                let m1 = parse_ipv4_tcp(&out_pkt[..new_len]).unwrap();
                wire_chunks.insert(m1.seq, out_pkt[m1.payload_offset..new_len].to_vec());
            } else {
                // Frame #3 crosses 4,000B budget -> atomically sets ct_bypass_mark!
                let NfVerdict::AcceptAlteredWithMark { new_len, mark } = verdict else {
                    panic!(
                        "expected AcceptAlteredWithMark on final WS burst frame, got {verdict:?}"
                    );
                };
                assert_eq!(mark, 0x0004_0000);
                let m1 = parse_ipv4_tcp(&out_pkt[..new_len]).unwrap();
                wire_chunks.insert(m1.seq, out_pkt[m1.payload_offset..new_len].to_vec());
            }

            // Verify 100% byte-exact zero-RTO reassembly of each 1448B WebSocket frame!
            let mut reassembled = Vec::with_capacity(1448);
            for (_s, bytes) in wire_chunks {
                reassembled.extend_from_slice(&bytes);
            }
            assert_eq!(reassembled, ws_tls_frame);
            srv_seq = srv_seq.wrapping_add(1448);
        }

        // Flow has now transitioned to kernel fast-path (`active_flows == 0`) AND is protected by `RstGuardTable`!
        assert_eq!(engine.flows.len(), 0);
        assert!(!engine.rst_guards.is_empty());
        assert_eq!(
            engine
                .metrics
                .outbound_burst_shaped_packets
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            engine
                .metrics
                .outbound_burst_shaped_bytes
                .load(Ordering::Relaxed),
            3 * 1448
        );
    }

    #[test]
    fn test_carrier_gilan_syn_proxy_handoff_and_fastpath_rst_guard_isolation() {
        let mut cfg = AppConfig::default();
        cfg.desync.sni_domains = vec!["example.com".to_string()];
        cfg.desync.bypass_sni_domains = vec!["bypass.example.com".to_string()];
        cfg.desync.strategy = StrategyMode::MultiSlice;
        cfg.desync.outbound_shaping_bytes = 0;

        let engine = FrontierEngine::new(cfg.clone());
        let mut scratch = vec![0u8; 65536];
        let target_ip = Ipv4Addr::new(172, 28, 0, 10);

        // Part A: Carrier Gi-LAN SYN-Proxy / Split-TCP LTE-PEP flow
        // 1. Carrier gateway proxies TCP SYN with Initial TTL = 255 (`TTL = 246`, empty options)
        let lte_ip = Ipv4Addr::new(203, 0, 113, 55);
        let mut syn_pep = craft_ipv4_tcp_packet(
            lte_ip,
            44100,
            target_ip,
            443,
            10_000,
            0,
            TCP_SYN,
            65535,
            246,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut syn_pep, &mut scratch, 10, |_, _| true),
            NfVerdict::Accept
        );

        let mut synack_pep = craft_ipv4_tcp_packet(
            target_ip,
            443,
            lte_ip,
            44100,
            50_000,
            10_001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[3, 3, 7, 0],
            &[],
        );
        assert!(matches!(
            engine.process_packet(&mut synack_pep, &mut scratch, 12, |_, _| true),
            NfVerdict::AcceptAltered { .. }
        ));

        // 2. Subscriber TLS ClientHello arrives with subscriber TTL = 52 (`Initial TTL = 64`, 3 hops behind gateway)
        // Must NOT be falsely cloaked by H9 (`cloaked_probes == 0`) and MUST be desynced!
        let ch_lte = build_client_hello_fixture("example.com", false, 517);
        let mut ch_pkt = craft_ipv4_tcp_packet(
            lte_ip,
            44100,
            target_ip,
            443,
            10_001,
            50_001,
            TCP_ACK | TCP_PSH,
            2048,
            52,
            &[],
            &ch_lte,
        );
        let mut injected = 0usize;
        let v_ch = engine.process_packet(&mut ch_pkt, &mut scratch, 15, |_, _| {
            injected += 1;
            true
        });
        assert!(
            matches!(v_ch, NfVerdict::AcceptAltered { .. }),
            "Carrier Gi-LAN SYN-Proxy subscriber ClientHello must be desynced, got {v_ch:?}"
        );
        assert!(injected >= 1);
        assert_eq!(engine.metrics.cloaked_probes.load(Ordering::Relaxed), 0);

        // 3. Outbound ServerHello promotes flow to RstGuardTable with recalibrated `client_ttl = 52` & `desynced = true`
        let sh_flight = build_server_hello_flight_fixture(360);
        let mut sh_pkt = craft_ipv4_tcp_packet(
            target_ip,
            443,
            lte_ip,
            44100,
            50_001,
            10_001 + ch_lte.len() as u32,
            TCP_ACK | TCP_PSH,
            2048,
            64,
            &[],
            &sh_flight,
        );
        assert!(matches!(
            engine.process_packet(&mut sh_pkt, &mut scratch, 20, |_, _| true),
            NfVerdict::AcceptAlteredWithMark { .. } | NfVerdict::AcceptWithMark { .. }
        ));

        // 4. Genuinely forged transit FIN (`TTL = 63`, ΔTTL = -11 vs recalibrated 52) repeated 3x while socket is open:
        // ALL 3 packets MUST be dropped, while strategy escalation runs ONLY ONCE (`g.escalated = true`)!
        let seq_before_fin = engine.heuristics.current_dec_seq();
        for t in [25u64, 26, 27] {
            let mut forged_fin = craft_ipv4_tcp_packet(
                lte_ip,
                44100,
                target_ip,
                443,
                10_001 + ch_lte.len() as u32,
                50_361,
                TCP_FIN | TCP_ACK,
                0,
                63,
                &[],
                &[],
            );
            assert_eq!(
                engine.process_packet(&mut forged_fin, &mut scratch, t, |_, _| true),
                NfVerdict::Drop
            );
        }
        assert_eq!(
            engine.metrics.anomaly_spoofed_fin.load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            engine.heuristics.current_dec_seq(),
            seq_before_fin + 1,
            "repeated forged FINs on the same 4-tuple must escalate strategy at most once"
        );

        // 5. Legitimate post-handshake subscriber FIN (`TTL = 52`) MUST pass cleanly without FIN-storm drops!
        let mut sub_fin = craft_ipv4_tcp_packet(
            lte_ip,
            44100,
            target_ip,
            443,
            10_001 + ch_lte.len() as u32,
            50_361,
            TCP_FIN | TCP_ACK,
            2048,
            52,
            &[],
            &[],
        );
        assert_eq!(
            engine.process_packet(&mut sub_fin, &mut scratch, 30, |_, _| true),
            NfVerdict::Accept,
            "legitimate post-handshake subscriber FIN after SYN-Proxy splice must pass"
        );
        assert_eq!(
            engine.metrics.anomaly_spoofed_fin.load(Ordering::Relaxed),
            3
        );
        assert_eq!(engine.heuristics.current_dec_seq(), seq_before_fin + 1);

        // Part B: FastPath (`bypass_sni_domains`, `desynced = false`) post-handshake forged FIN/RST isolation
        let fp_ip = Ipv4Addr::new(198, 51, 100, 88);
        let mut syn_fp = craft_ipv4_tcp_packet(
            fp_ip,
            45200,
            target_ip,
            443,
            20_000,
            0,
            TCP_SYN,
            65535,
            54,
            &[],
            &[],
        );
        engine.process_packet(&mut syn_fp, &mut scratch, 100, |_, _| true);
        let mut synack_fp = craft_ipv4_tcp_packet(
            target_ip,
            443,
            fp_ip,
            45200,
            60_000,
            20_001,
            TCP_SYN | TCP_ACK,
            65160,
            64,
            &[3, 3, 7, 0],
            &[],
        );
        engine.process_packet(&mut synack_fp, &mut scratch, 102, |_, _| true);

        let ch_fp = build_client_hello_fixture("bypass.example.com", true, 517);
        let mut ch_fp_pkt = craft_ipv4_tcp_packet(
            fp_ip,
            45200,
            target_ip,
            443,
            20_001,
            60_001,
            TCP_ACK | TCP_PSH,
            2048,
            54,
            &[],
            &ch_fp,
        );
        assert_eq!(
            engine.process_packet(&mut ch_fp_pkt, &mut scratch, 105, |_, _| true),
            NfVerdict::AcceptWithMark {
                mark: cfg.nfqueue.ct_bypass_mark
            }
        );

        let seq_fp_before = engine.heuristics.current_dec_seq();
        for t in [110u64, 112] {
            let mut forged_fp_fin = craft_ipv4_tcp_packet(
                fp_ip,
                45200,
                target_ip,
                443,
                20_001 + ch_fp.len() as u32,
                60_001,
                TCP_FIN | TCP_ACK,
                0,
                63,
                &[],
                &[],
            );
            assert_eq!(
                engine.process_packet(&mut forged_fp_fin, &mut scratch, t, |_, _| true),
                NfVerdict::Drop,
                "RstGuard must still protect FastPath flow from forged FIN"
            );
        }
        assert_eq!(
            engine.heuristics.current_dec_seq(),
            seq_fp_before,
            "FastPath flow (where no L3/L4 shaping profile was used) must never penalize bandit arms"
        );
    }
}
