use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ban::now_unix_ms;
use crate::config::ForensicsConfig;
use crate::engine::FrontierEngine;
use crate::heuristics::{HeuristicsEngine, StrategyDecisionRecord, SubnetKey};
use crate::packet::TcpOsClass;
use crate::polymorph::{ALL_PROFILE_NAMES, ConcreteStrategy, HybridProfile, NUM_PROFILES};

const FORENSIC_RING_CAP: usize = 4096;
const IN_MEM_EXPORT_TAIL_CAP: usize = 512;
const DECISIONS_MAX_SEGMENT_MB: u64 = 4;

// Flag bits packed into `CompactForensicSlot.flags` (`0` heap allocations)
pub const FFLAG_TSOPT: u8 = 1 << 0;
pub const FFLAG_SACK: u8 = 1 << 1;
pub const FFLAG_ECH: u8 = 1 << 2;
pub const FFLAG_H2: u8 = 1 << 3;
pub const FFLAG_POST_HS: u8 = 1 << 4;
pub const FFLAG_ANOMALY_TSOPT: u8 = 1 << 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ForensicKind {
    #[default]
    Empty,
    HandshakeOk,
    BurstShapedOk,
    QuicProtected,
    SynAckBlackhole,
    PostChBlackhole,
    HoleStall,
    ByteBudgetFreeze,
    SpoofedRst,
    SpoofedFin,
    StatelessSynScanner,
    CloakedProbe,
    ScannerPayload,
    DecoyOverreach,
    RwndThrottle,
    AckAheadInjection,
    CorrelatedProbe,
    IncompleteChDrip,
    TransitTlsAlert,
    UndersizedQuicInitial,
}

impl ForensicKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::HandshakeOk => "handshake_ok",
            Self::BurstShapedOk => "burst_shaped_ok",
            Self::QuicProtected => "quic_protected",
            Self::SynAckBlackhole => "synack_blackhole",
            Self::PostChBlackhole => "post_ch_blackhole",
            Self::HoleStall => "hole_stall",
            Self::ByteBudgetFreeze => "byte_budget_freeze",
            Self::SpoofedRst => "spoofed_rst",
            Self::SpoofedFin => "spoofed_fin",
            Self::StatelessSynScanner => "stateless_syn_scanner",
            Self::CloakedProbe => "cloaked_probe",
            Self::ScannerPayload => "scanner_payload",
            Self::DecoyOverreach => "decoy_ttl_overreach",
            Self::RwndThrottle => "rwnd_zero_clamp",
            Self::AckAheadInjection => "ack_ahead_of_snd_nxt",
            Self::CorrelatedProbe => "correlated_followup_probe",
            Self::IncompleteChDrip => "incomplete_ch_drip",
            Self::TransitTlsAlert => "transit_tls_alert_tamper",
            Self::UndersizedQuicInitial => "undersized_quic_initial",
        }
    }

    pub const fn is_anomaly(self) -> bool {
        !matches!(
            self,
            Self::Empty | Self::HandshakeOk | Self::BurstShapedOk | Self::QuicProtected
        )
    }

    pub const fn is_scanner(self) -> bool {
        matches!(
            self,
            Self::StatelessSynScanner
                | Self::CloakedProbe
                | Self::ScannerPayload
                | Self::CorrelatedProbe
                | Self::IncompleteChDrip
                | Self::UndersizedQuicInitial
        )
    }

    pub const fn is_handshake_failure(self) -> bool {
        matches!(
            self,
            Self::SynAckBlackhole
                | Self::PostChBlackhole
                | Self::HoleStall
                | Self::ByteBudgetFreeze
                | Self::SpoofedRst
                | Self::SpoofedFin
                | Self::DecoyOverreach
                | Self::RwndThrottle
                | Self::AckAheadInjection
                | Self::TransitTlsAlert
        )
    }
}

/// Zero-allocation hot-path forensic slot (`Copy`, fixed-size stack arrays, `0 B` heap allocs).
#[derive(Clone, Copy)]
pub struct CompactForensicSlot {
    pub unix_ms: u64,
    pub kind: ForensicKind,
    pub client_ip: IpAddr,
    pub os_class: TcpOsClass,
    pub strategy_idx: u8, // 0..18 = ALL_PROFILE_NAMES, 254 = custom generative/repair, 255 = None
    pub hybrid_raw: u32,  // Packed 4-phase HybridProfile(u32), u32::MAX = None
    pub knobs_digest: u32,
    pub syn_ttl: u8,
    pub anomaly_ttl: u8,
    pub syn_rtt_ms: u16,
    pub synack_win: u16,
    pub shaped_bytes: u32,
    pub retransmits: u8,
    pub ja4_bucket: u8,
    pub flags: u8,
    pub sni_len: u8,
    pub sni_bytes: [u8; 40],
    pub sample_len: u8,
    pub sample_bytes: [u8; 32],
}

impl Default for CompactForensicSlot {
    fn default() -> Self {
        Self {
            unix_ms: 0,
            kind: ForensicKind::Empty,
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            os_class: TcpOsClass::Unknown,
            strategy_idx: 255,
            hybrid_raw: u32::MAX,
            knobs_digest: 0,
            syn_ttl: 0,
            anomaly_ttl: 0,
            syn_rtt_ms: 0,
            synack_win: 0,
            shaped_bytes: 0,
            retransmits: 0,
            ja4_bucket: 0,
            flags: 0,
            sni_len: 0,
            sni_bytes: [0u8; 40],
            sample_len: 0,
            sample_bytes: [0u8; 32],
        }
    }
}

/// Rich 20-key JSONL forensic passport written to `forensics/active.jsonl` -> `seg-<ts>.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicRecord {
    pub id: u64,
    pub ts_ms: u64,
    pub kind: String,
    pub is_anomaly: bool,
    pub client_ip: String,
    pub subnet: String,
    pub os: String,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub strategy: Option<String>,
    pub syn_ttl: u8,
    pub anomaly_ttl: u8,
    pub delta_ttl: i16,
    pub syn_rtt_ms: u16,
    pub synack_win: u16,
    pub shaped_bytes: u32,
    pub retransmits: u8,
    pub ja4_bucket: u8,
    #[serde(default)]
    pub knobs_digest: u32,
    #[serde(default)]
    pub flags: Vec<String>,
    #[serde(default)]
    pub proto_sig: String,
    #[serde(default)]
    pub sample: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicsSpoolStatus {
    pub enabled: bool,
    pub forensics_dir: String,
    pub decisions_dir: String,
    pub sealed_forensic_segments: usize,
    pub sealed_decision_segments: usize,
    pub active_forensic_bytes: u64,
    pub active_decision_bytes: u64,
    pub archive_bytes: u64,
    pub max_disk_mb: u64,
    pub segment_rotate_secs: u64,
    pub segment_max_mb: u64,
    pub total_recorded: u64,
    pub total_anomalies: u64,
    pub decisions_recorded: u64,
    pub ring_dropped: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SealReport {
    pub flushed_forensics: usize,
    pub flushed_decisions: usize,
    pub sealed_forensic_segment: Option<String>,
    pub sealed_decision_segment: Option<String>,
}

struct RingQueue {
    head: usize,
    tail: usize,
    len: usize,
    slots: Box<[CompactForensicSlot; FORENSIC_RING_CAP]>,
}

impl Default for RingQueue {
    fn default() -> Self {
        Self {
            head: 0,
            tail: 0,
            len: 0,
            slots: Box::new([CompactForensicSlot::default(); FORENSIC_RING_CAP]),
        }
    }
}

#[derive(Default)]
struct StreamCursor {
    opened_ms: u64,
    active_bytes: u64,
    last_seal_key: u64,
}

#[derive(Default)]
struct SpoolInner {
    forensics_cursor: StreamCursor,
    decisions_cursor: StreamCursor,
    export_tail: VecDeque<String>,
}

pub struct ForensicRecorder {
    ring: Mutex<RingQueue>,
    spool: Mutex<SpoolInner>,
    next_id: AtomicU64,
    sample_seq: AtomicU64,
    pub total_recorded: AtomicU64,
    pub total_anomalies: AtomicU64,
    pub decisions_recorded: AtomicU64,
    pub ring_dropped: AtomicU64,
    pub archive_bytes_metric: AtomicU64,
}

impl Default for ForensicRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl ForensicRecorder {
    pub fn new() -> Self {
        Self {
            ring: Mutex::new(RingQueue::default()),
            spool: Mutex::new(SpoolInner::default()),
            next_id: AtomicU64::new(0),
            sample_seq: AtomicU64::new(0),
            total_recorded: AtomicU64::new(0),
            total_anomalies: AtomicU64::new(0),
            decisions_recorded: AtomicU64::new(0),
            ring_dropped: AtomicU64::new(0),
            archive_bytes_metric: AtomicU64::new(0),
        }
    }

    /// Hot-path zero-allocation forensic event emitter (`0` heap allocations).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn record_hot(
        &self,
        cfg: &ForensicsConfig,
        kind: ForensicKind,
        client_ip: IpAddr,
        os_class: TcpOsClass,
        strategy: Option<ConcreteStrategy>,
        syn_ttl: u8,
        anomaly_ttl: u8,
        syn_rtt_ms: u16,
        synack_win: u16,
        shaped_bytes: u32,
        retransmits: u8,
        ja4_bucket: u8,
        flags: u8,
        sni: Option<&str>,
        raw_sample: &[u8],
    ) {
        self.record_hot_hybrid(
            cfg,
            kind,
            client_ip,
            os_class,
            strategy.map(HybridProfile::uniform),
            0,
            syn_ttl,
            anomaly_ttl,
            syn_rtt_ms,
            synack_win,
            shaped_bytes,
            retransmits,
            ja4_bucket,
            flags,
            sni,
            raw_sample,
        );
    }

    /// Hot-path zero-allocation forensic event emitter carrying full 4-phase `HybridProfile` & `knobs_digest`.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn record_hot_hybrid(
        &self,
        cfg: &ForensicsConfig,
        kind: ForensicKind,
        client_ip: IpAddr,
        os_class: TcpOsClass,
        hybrid: Option<HybridProfile>,
        knobs_digest: u32,
        syn_ttl: u8,
        anomaly_ttl: u8,
        syn_rtt_ms: u16,
        synack_win: u16,
        shaped_bytes: u32,
        retransmits: u8,
        ja4_bucket: u8,
        flags: u8,
        sni: Option<&str>,
        raw_sample: &[u8],
    ) {
        if !cfg.enabled || kind == ForensicKind::Empty {
            return;
        }
        // Always capture 100% of anomalies & scanners; apply sampling rate only to normal OK events.
        if !kind.is_anomaly() {
            let rate = cfg.ok_sample_rate.max(1) as u64;
            if rate > 1
                && !self
                    .sample_seq
                    .fetch_add(1, Ordering::Relaxed)
                    .is_multiple_of(rate)
            {
                return;
            }
        }

        let strategy_idx = match hybrid {
            Some(hp) => {
                let pid = hp.preset_id();
                if (pid as usize) < NUM_PROFILES {
                    pid
                } else {
                    254
                }
            }
            None => 255,
        };

        let mut slot = CompactForensicSlot {
            unix_ms: now_unix_ms(),
            kind,
            client_ip,
            os_class,
            strategy_idx,
            hybrid_raw: hybrid.map(|h| h.0).unwrap_or(u32::MAX),
            knobs_digest,
            syn_ttl,
            anomaly_ttl,
            syn_rtt_ms,
            synack_win,
            shaped_bytes,
            retransmits,
            ja4_bucket,
            flags,
            sni_len: 0,
            sni_bytes: [0u8; 40],
            sample_len: 0,
            sample_bytes: [0u8; 32],
        };

        if let Some(s) = sni {
            let b = s.as_bytes();
            let n = b.len().min(slot.sni_bytes.len());
            slot.sni_bytes[..n].copy_from_slice(&b[..n]);
            slot.sni_len = n as u8;
        }
        if !raw_sample.is_empty() {
            let n = raw_sample.len().min(slot.sample_bytes.len());
            slot.sample_bytes[..n].copy_from_slice(&raw_sample[..n]);
            slot.sample_len = n as u8;
        }

        let mut q = self.ring.lock().unwrap();
        if q.len >= FORENSIC_RING_CAP {
            let tail_idx = q.tail;
            q.slots[tail_idx] = slot;
            q.tail = (tail_idx + 1) & (FORENSIC_RING_CAP - 1);
            q.head = q.tail;
            self.ring_dropped.fetch_add(1, Ordering::Relaxed);
        } else {
            let head_idx = q.head;
            q.slots[head_idx] = slot;
            q.head = (head_idx + 1) & (FORENSIC_RING_CAP - 1);
            q.len += 1;
        }
    }

    /// Initializes the local segmented spool on startup:
    /// 1. Atomically migrates any legacy `forensics-YYYY-MM-DD.jsonl` files into immutable `seg-<ts_16d>.jsonl`
    ///    so zero historical records are lost;
    /// 2. Seals any leftover `active.jsonl` from a prior run into `seg-<ts_16d>.jsonl` / `dec-<ts_16d>.jsonl`.
    pub fn bootstrap_spool(&self, cfg: &ForensicsConfig) {
        // Seed monotonic record ID above any prior segment IDs while staying well within JS MAX_SAFE_INTEGER
        let epoch_seed = now_unix_ms()
            .saturating_sub(1_700_000_000_000)
            .saturating_mul(1_000);
        let prev = self.next_id.load(Ordering::Relaxed);
        if epoch_seed > prev {
            self.next_id.store(epoch_seed, Ordering::Relaxed);
        }
        if !cfg.enabled || cfg.dir.trim().is_empty() {
            return;
        }
        let f_dir = Path::new(cfg.dir.trim());
        let d_dir = cfg.resolved_decisions_dir();
        let mut guard = self.spool.lock().unwrap();
        migrate_legacy_daily_files(f_dir, &mut guard.forensics_cursor);
        let _ = seal_active_file(f_dir, "seg", &mut guard.forensics_cursor);
        let _ = seal_active_file(&d_dir, "dec", &mut guard.decisions_cursor);
        let (_, f_bytes) = enforce_disk_quota(f_dir, "seg-", cfg.max_disk_mb, cfg.max_files.max(1));
        let (_, d_bytes) = enforce_disk_quota(&d_dir, "dec-", 64, cfg.max_files.max(1));
        self.archive_bytes_metric
            .store(f_bytes.saturating_add(d_bytes), Ordering::Relaxed);
    }

    /// Drains queued forensic slots and writes them to `forensics/active.jsonl` (rotating to `seg-*.jsonl`
    /// if `segment_rotate_secs` or `segment_max_mb` threshold is reached).
    pub fn flush_pending(&self, cfg: &ForensicsConfig) -> usize {
        self.flush_with_decisions(cfg, None, false)
            .flushed_forensics
    }

    /// Drains both forensic slots and operational reflex `StrategyDecisionRecord`s, sealing active segments
    /// immediately when `force_seal` is `true` (used on `SIGTERM` and `POST /api/v1/forensics/seal`).
    pub fn flush_with_decisions(
        &self,
        cfg: &ForensicsConfig,
        heuristics: Option<&HeuristicsEngine>,
        force_seal: bool,
    ) -> SealReport {
        let drained = {
            let mut q = self.ring.lock().unwrap();
            if q.len == 0 {
                Vec::new()
            } else {
                let mut out = Vec::with_capacity(q.len);
                while q.len > 0 {
                    let idx = q.tail;
                    out.push(q.slots[idx]);
                    q.tail = (idx + 1) & (FORENSIC_RING_CAP - 1);
                    q.len -= 1;
                }
                out
            }
        };

        let decisions: Vec<StrategyDecisionRecord> = heuristics
            .map(HeuristicsEngine::drain_pending_decisions)
            .unwrap_or_default();

        let mut report = SealReport {
            flushed_forensics: drained.len(),
            flushed_decisions: decisions.len(),
            sealed_forensic_segment: None,
            sealed_decision_segment: None,
        };

        let mut f_lines = Vec::with_capacity(drained.len());
        let mut anom_added = 0u64;
        for slot in &drained {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
            let rec = expand_slot_to_record(id, slot);
            if rec.is_anomaly {
                anom_added += 1;
            }
            if let Ok(line) = serde_json::to_string(&rec) {
                f_lines.push(line);
            }
        }
        if !f_lines.is_empty() {
            self.total_recorded
                .fetch_add(f_lines.len() as u64, Ordering::Relaxed);
        }
        if anom_added > 0 {
            self.total_anomalies
                .fetch_add(anom_added, Ordering::Relaxed);
        }

        let mut d_lines = Vec::with_capacity(decisions.len());
        for dec in &decisions {
            if let Ok(line) = serde_json::to_string(dec) {
                d_lines.push(line);
            }
        }
        if !d_lines.is_empty() {
            self.decisions_recorded
                .fetch_add(d_lines.len() as u64, Ordering::Relaxed);
        }

        let now_ms = now_unix_ms();
        let rotate_ms = cfg.segment_rotate_secs.max(5).saturating_mul(1_000);
        let max_f_bytes = cfg.segment_max_mb.max(1).saturating_mul(1024 * 1024);
        let max_d_bytes = DECISIONS_MAX_SEGMENT_MB * 1024 * 1024;

        let mut guard = self.spool.lock().unwrap();
        for line in &f_lines {
            if guard.export_tail.len() >= IN_MEM_EXPORT_TAIL_CAP {
                guard.export_tail.pop_front();
            }
            guard.export_tail.push_back(line.clone());
        }

        if cfg.enabled && !cfg.dir.trim().is_empty() {
            let f_dir = Path::new(cfg.dir.trim());
            let d_dir = cfg.resolved_decisions_dir();

            if !f_lines.is_empty() {
                let _ = append_active_batch(f_dir, &f_lines, now_ms, &mut guard.forensics_cursor);
            }
            let should_seal_f = guard.forensics_cursor.active_bytes > 0
                && (force_seal
                    || guard.forensics_cursor.active_bytes >= max_f_bytes
                    || (guard.forensics_cursor.opened_ms > 0
                        && now_ms.saturating_sub(guard.forensics_cursor.opened_ms) >= rotate_ms));
            if should_seal_f {
                report.sealed_forensic_segment =
                    seal_active_file(f_dir, "seg", &mut guard.forensics_cursor);
            }

            if !d_lines.is_empty() {
                let _ = append_active_batch(&d_dir, &d_lines, now_ms, &mut guard.decisions_cursor);
            }
            let should_seal_d = guard.decisions_cursor.active_bytes > 0
                && (force_seal
                    || guard.decisions_cursor.active_bytes >= max_d_bytes
                    || (guard.decisions_cursor.opened_ms > 0
                        && now_ms.saturating_sub(guard.decisions_cursor.opened_ms) >= rotate_ms));
            if should_seal_d {
                report.sealed_decision_segment =
                    seal_active_file(&d_dir, "dec", &mut guard.decisions_cursor);
            }

            if !f_lines.is_empty()
                || !d_lines.is_empty()
                || report.sealed_forensic_segment.is_some()
                || report.sealed_decision_segment.is_some()
            {
                let (_, f_bytes) =
                    enforce_disk_quota(f_dir, "seg-", cfg.max_disk_mb, cfg.max_files.max(1));
                let (_, d_bytes) = enforce_disk_quota(&d_dir, "dec-", 64, cfg.max_files.max(1));
                self.archive_bytes_metric.store(
                    f_bytes
                        .saturating_add(d_bytes)
                        .saturating_add(guard.forensics_cursor.active_bytes)
                        .saturating_add(guard.decisions_cursor.active_bytes),
                    Ordering::Relaxed,
                );
            }
        }

        report
    }

    pub fn status(&self, cfg: &ForensicsConfig) -> ForensicsSpoolStatus {
        let f_dir = Path::new(cfg.dir.trim());
        let d_dir = cfg.resolved_decisions_dir();
        let (f_cnt, f_bytes) = measure_sealed_segments(f_dir, "seg-");
        let (d_cnt, d_bytes) = measure_sealed_segments(&d_dir, "dec-");
        let guard = self.spool.lock().unwrap();
        let active_f = guard.forensics_cursor.active_bytes;
        let active_d = guard.decisions_cursor.active_bytes;
        let archive_bytes = f_bytes
            .saturating_add(d_bytes)
            .saturating_add(active_f)
            .saturating_add(active_d);
        self.archive_bytes_metric
            .store(archive_bytes, Ordering::Relaxed);

        ForensicsSpoolStatus {
            enabled: cfg.enabled,
            forensics_dir: cfg.dir.clone(),
            decisions_dir: d_dir.to_string_lossy().into_owned(),
            sealed_forensic_segments: f_cnt,
            sealed_decision_segments: d_cnt,
            active_forensic_bytes: active_f,
            active_decision_bytes: active_d,
            archive_bytes,
            max_disk_mb: cfg.max_disk_mb,
            segment_rotate_secs: cfg.segment_rotate_secs,
            segment_max_mb: cfg.segment_max_mb,
            total_recorded: self.total_recorded.load(Ordering::Relaxed),
            total_anomalies: self.total_anomalies.load(Ordering::Relaxed),
            decisions_recorded: self.decisions_recorded.load(Ordering::Relaxed),
            ring_dropped: self.ring_dropped.load(Ordering::Relaxed),
        }
    }

    /// Exports up to `limit` most recent JSONL forensic records across sealed `seg-*.jsonl` and `active.jsonl`.
    pub fn export_jsonl(
        &self,
        cfg: &ForensicsConfig,
        limit: usize,
        anomalies_only: bool,
    ) -> Vec<u8> {
        let cap = limit.clamp(1, 20_000);
        let dir_path = Path::new(cfg.dir.trim());
        let mut collected: VecDeque<String> = VecDeque::with_capacity(cap.min(2048));

        if let Ok(entries) = fs::read_dir(dir_path) {
            let mut files: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| is_sealed_segment(p, "seg-"))
                .collect();
            files.sort();
            let active = dir_path.join("active.jsonl");
            if active.is_file() {
                files.push(active);
            }
            for path in files {
                if let Ok(f) = File::open(&path) {
                    let reader = BufReader::new(f);
                    for line in reader.lines().map_while(Result::ok) {
                        let t = line.trim();
                        if t.is_empty() {
                            continue;
                        }
                        if anomalies_only && !t.contains("\"is_anomaly\":true") {
                            continue;
                        }
                        if collected.len() >= cap {
                            collected.pop_front();
                        }
                        collected.push_back(t.to_string());
                    }
                }
            }
        }

        if collected.is_empty() {
            let guard = self.spool.lock().unwrap();
            for line in &guard.export_tail {
                if anomalies_only && !line.contains("\"is_anomaly\":true") {
                    continue;
                }
                if collected.len() >= cap {
                    collected.pop_front();
                }
                collected.push_back(line.clone());
            }
        }

        let mut out = Vec::with_capacity(collected.len() * 280);
        for line in collected {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }
}

pub fn spawn_forensics_worker(
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    {
        let (fcfg, hcfg) = {
            let g = engine.config.read().unwrap();
            (g.forensics.clone(), g.heuristics.clone())
        };
        if let Some(pb_path) = hcfg
            .playbook_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pb = Path::new(pb_path);
            let _ = engine.heuristics.load_playbook(pb);
            let neural_path = pb.with_file_name("neural-model.json");
            if engine.neural.load_from_path(&neural_path) {
                engine
                    .metrics
                    .sync_generative_slots(&engine.neural.generative_slots_raw());
            }
        }
        if let Some(rf_path) = hcfg
            .persist_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = engine.heuristics.load_reflex_state(Path::new(rf_path));
        }
        engine.forensics.bootstrap_spool(&fcfg);
    }

    thread::Builder::new()
        .name("frontier-forensics".into())
        .spawn(move || {
            let mut last_reflex_save_ms = now_unix_ms();
            while !shutdown.load(Ordering::Relaxed) {
                let (fcfg, persist_path) = {
                    let g = engine.config.read().unwrap();
                    (g.forensics.clone(), g.heuristics.persist_path.clone())
                };
                let _ =
                    engine
                        .forensics
                        .flush_with_decisions(&fcfg, Some(&engine.heuristics), false);

                let now = now_unix_ms();
                if now.saturating_sub(last_reflex_save_ms) >= 60_000 {
                    last_reflex_save_ms = now;
                    if let Some(p) = persist_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let _ = engine
                            .heuristics
                            .save_reflex_state_if_dirty(Path::new(p), false);
                    }
                }

                let interval_ms = fcfg.flush_interval_ms.clamp(250, 30_000);
                let steps = (interval_ms / 100).max(1);
                for _ in 0..steps {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }

            // Final graceful SIGTERM drain + immediate segment seal + reflex-state flush
            let (fcfg, persist_path) = {
                let g = engine.config.read().unwrap();
                (g.forensics.clone(), g.heuristics.persist_path.clone())
            };
            let _ = engine
                .forensics
                .flush_with_decisions(&fcfg, Some(&engine.heuristics), true);
            if let Some(p) = persist_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let _ = engine
                    .heuristics
                    .save_reflex_state_if_dirty(Path::new(p), true);
            }
        })
        .expect("spawn frontier-forensics worker")
}

fn expand_slot_to_record(id: u64, slot: &CompactForensicSlot) -> ForensicRecord {
    let subnet = SubnetKey::from_ip(slot.client_ip).format_cidr();
    let sni = std::str::from_utf8(&slot.sni_bytes[..slot.sni_len as usize])
        .unwrap_or("")
        .to_string();
    let strategy = if slot.hybrid_raw != u32::MAX {
        Some(HybridProfile(slot.hybrid_raw).to_slug_string())
    } else if (slot.strategy_idx as usize) < NUM_PROFILES {
        Some(ALL_PROFILE_NAMES[slot.strategy_idx as usize].to_string())
    } else if slot.strategy_idx == 254 {
        Some("gen_custom".to_string())
    } else {
        None
    };
    let delta_ttl = if slot.syn_ttl > 0 && slot.anomaly_ttl > 0 {
        (slot.syn_ttl as i16) - (slot.anomaly_ttl as i16)
    } else {
        0
    };

    let mut flags = Vec::with_capacity(6);
    if (slot.flags & FFLAG_TSOPT) != 0 {
        flags.push("tsopt".to_string());
    }
    if (slot.flags & FFLAG_SACK) != 0 {
        flags.push("sack".to_string());
    }
    if (slot.flags & FFLAG_ECH) != 0 {
        flags.push("ech".to_string());
    }
    if (slot.flags & FFLAG_H2) != 0 {
        flags.push("h2".to_string());
    }
    if (slot.flags & FFLAG_POST_HS) != 0 {
        flags.push("post_hs".to_string());
    }
    if (slot.flags & FFLAG_ANOMALY_TSOPT) != 0 {
        flags.push("anom_tsopt".to_string());
    }

    let raw = &slot.sample_bytes[..slot.sample_len as usize];
    let (proto_sig, sample) = classify_and_format_sample(slot.kind, &sni, raw);

    ForensicRecord {
        id,
        ts_ms: slot.unix_ms,
        kind: slot.kind.as_str().to_string(),
        is_anomaly: slot.kind.is_anomaly(),
        client_ip: slot.client_ip.to_string(),
        subnet,
        os: slot.os_class.as_str().to_string(),
        sni,
        strategy,
        syn_ttl: slot.syn_ttl,
        anomaly_ttl: slot.anomaly_ttl,
        delta_ttl,
        syn_rtt_ms: slot.syn_rtt_ms,
        synack_win: slot.synack_win,
        shaped_bytes: slot.shaped_bytes,
        retransmits: slot.retransmits,
        ja4_bucket: slot.ja4_bucket,
        knobs_digest: slot.knobs_digest,
        flags,
        proto_sig,
        sample,
    }
}

fn classify_and_format_sample(kind: ForensicKind, sni: &str, raw: &[u8]) -> (String, String) {
    if raw.is_empty() {
        if kind == ForensicKind::ScannerPayload && sni.is_empty() {
            return ("tls_no_sni".into(), "<no-sni>".into());
        }
        return (String::new(), String::new());
    }

    let ascii_clean = raw
        .iter()
        .take(24)
        .all(|&b| (0x20..=0x7e).contains(&b) || b == b'\r' || b == b'\n' || b == b'\t');

    let sample = if ascii_clean {
        String::from_utf8_lossy(raw)
            .replace('\r', "\\r")
            .replace('\n', "\\n")
    } else {
        let mut s = String::with_capacity(2 + raw.len() * 2);
        s.push_str("0x");
        for &b in raw.iter().take(20) {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    };

    let sig = if raw.starts_with(b"SSH-2.0") || raw.starts_with(b"SSH-1.") {
        "ssh_banner".to_string()
    } else if raw.len() >= 8 && raw[4..8] == [0x21, 0x12, 0xa4, 0x42] {
        "stun_rfc5389".to_string()
    } else if raw.starts_with(b"GET ")
        || raw.starts_with(b"POST ")
        || raw.starts_with(b"HEAD ")
        || raw.starts_with(b"CONNECT ")
        || raw.starts_with(b"PRI * HTTP/2")
    {
        "http_plain".to_string()
    } else if raw.starts_with(&[0x05, 0x01])
        || raw.starts_with(&[0x05, 0x02])
        || raw.starts_with(&[0x04, 0x01])
    {
        "socks_proxy".to_string()
    } else if raw.starts_with(b"<no-sni>") || raw.starts_with(&[0x16, 0x03]) {
        "tls_direct_ip".to_string()
    } else if raw.starts_with(b"SYN_TTL=") {
        "raw_syn_ttl".to_string()
    } else if ascii_clean {
        let prefix: String = sample.chars().take(10).collect();
        format!("ascii:{prefix}")
    } else {
        let mut p = String::from("bin:0x");
        for &b in raw.iter().take(4) {
            use std::fmt::Write as _;
            let _ = write!(p, "{b:02x}");
        }
        p
    };

    (sig, sample)
}

/// Converts Unix epoch milliseconds to civil UTC date string `YYYY-MM-DD` (Howard Hinnant algorithm).
pub fn unix_ms_to_ymd(unix_ms: u64) -> String {
    let days = (unix_ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn is_legacy_daily_jsonl(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("forensics-") && n.ends_with(".jsonl"))
}

fn is_sealed_segment(path: &Path, prefix: &str) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".jsonl"))
}

fn parse_segment_key(path: &Path, prefix: &str) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let body = name.strip_prefix(prefix)?.strip_suffix(".jsonl")?;
    body.parse::<u64>().ok()
}

fn refresh_max_seal_key(dir: &Path, prefix: &str, cur: &mut StreamCursor) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.filter_map(Result::ok) {
        if let Some(k) = parse_segment_key(&e.path(), prefix)
            && k > cur.last_seal_key
        {
            cur.last_seal_key = k;
        }
    }
}

/// Atomically renames legacy `forensics-YYYY-MM-DD.jsonl` archives into monotonic `seg-<16d>.jsonl`
/// segments ordered strictly before new segments so `frontier-analytics` ingests all historical records.
fn migrate_legacy_daily_files(dir: &Path, cur: &mut StreamCursor) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    refresh_max_seal_key(dir, "seg-", cur);
    let mut legacy: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| is_legacy_daily_jsonl(p))
        .collect();
    legacy.sort();

    for (idx, old_path) in legacy.into_iter().enumerate() {
        // Extract last ts_ms from file if available, otherwise order sequentially ahead of `now_unix_ms()`
        let mut max_ts = 0u64;
        if let Ok(f) = File::open(&old_path) {
            for line in BufReader::new(f).lines().map_while(Result::ok) {
                if let Some(pos) = line.find("\"ts_ms\":") {
                    let rest = &line[pos + 8..];
                    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(ts) = digits.parse::<u64>()
                        && ts > max_ts
                    {
                        max_ts = ts;
                    }
                }
            }
        }
        let base_key = if max_ts > 0 {
            max_ts
        } else {
            1_000_000 + idx as u64
        };
        let key = base_key.max(cur.last_seal_key.saturating_add(1));
        cur.last_seal_key = key;
        let sealed_name = format!("seg-{key:016}.jsonl");
        let _ = fs::rename(&old_path, dir.join(sealed_name));
    }
}

fn append_active_batch(
    dir: &Path,
    lines: &[String],
    now_ms: u64,
    cur: &mut StreamCursor,
) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let active_path = dir.join("active.jsonl");
    let existed_len = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active_path)?;
    if existed_len == 0 || cur.opened_ms == 0 {
        cur.opened_ms = now_ms;
        cur.active_bytes = existed_len;
    }
    let mut written = 0u64;
    for line in lines {
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        written = written.saturating_add(line.len() as u64 + 1);
    }
    file.flush()?;
    cur.active_bytes = existed_len.saturating_add(written);
    Ok(())
}

fn seal_active_file(dir: &Path, prefix_stem: &str, cur: &mut StreamCursor) -> Option<String> {
    let active_path = dir.join("active.jsonl");
    let len = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        let _ = fs::remove_file(&active_path);
        cur.active_bytes = 0;
        cur.opened_ms = 0;
        return None;
    }
    let prefix_dash = format!("{prefix_stem}-");
    refresh_max_seal_key(dir, &prefix_dash, cur);
    let key = now_unix_ms().max(cur.last_seal_key.saturating_add(1));
    cur.last_seal_key = key;
    let sealed_name = format!("{prefix_stem}-{key:016}.jsonl");
    let sealed_path = dir.join(&sealed_name);
    if fs::rename(&active_path, &sealed_path).is_ok() {
        cur.active_bytes = 0;
        cur.opened_ms = 0;
        Some(sealed_name)
    } else {
        None
    }
}

fn measure_sealed_segments(dir: &Path, prefix: &str) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if is_sealed_segment(&p, prefix)
            && let Ok(meta) = entry.metadata()
        {
            count += 1;
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    (count, total_bytes)
}

fn enforce_disk_quota(
    dir: &Path,
    prefix: &str,
    max_disk_mb: u64,
    max_files: usize,
) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut files: Vec<(PathBuf, u64)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let p = e.path();
            if is_sealed_segment(&p, prefix) {
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                Some((p, len))
            } else {
                None
            }
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let max_bytes = max_disk_mb.max(4) * 1024 * 1024;
    let mut total_bytes: u64 = files.iter().map(|(_, sz)| *sz).sum();

    while files.len() > 1 && (files.len() > max_files || total_bytes > max_bytes) {
        let (oldest_path, oldest_sz) = files.remove(0);
        if fs::remove_file(&oldest_path).is_ok() {
            total_bytes = total_bytes.saturating_sub(oldest_sz);
        }
    }
    (files.len(), total_bytes)
}
