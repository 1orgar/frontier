use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{info, warn};

use crate::adversarial::run_adversarial_simulation;
use crate::backend::AnalyticsBackend;
use crate::correlation::{
    detect_cross_asn_correlations, immunize_playbook_with_correlations_and_slots,
};
use crate::ml::{MlStatusReport, QuantizedModelBundle, train_quantized_neural_model};
use crate::mmdb::MmdbEnricher;
use crate::models::{
    ALL_PROFILES, AdversarialSimulationReport, CrossAsnCorrelationReport, DecisionChRow,
    FIRST_GEN_SLOT, ForensicChRow, HwmChRow, HwmState, NUM_GEN_SLOTS, NUM_PROFILES, PlaybookConfig,
    RawDecisionRecord, RawForensicRecord, StrategyPlaybook, now_unix_ms,
};
use crate::viterbi::decode_carrier_regimes;

const CHUNK_ROWS: usize = 4_000;

#[derive(Debug, Clone, Serialize)]
pub struct HealthSnapshot {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
    pub backend: &'static str,
    pub clickhouse_connected: bool,
    pub schema_ready: bool,
    pub mmdb_asn_loaded: bool,
    pub mmdb_country_loaded: bool,
    pub hwm: HwmState,
    pub pending_forensic_segments: usize,
    pub pending_decision_segments: usize,
    pub lag_bytes: u64,
    pub auto_sync_enabled: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IngestReport {
    pub forensic_segments_ingested: usize,
    pub forensic_rows_ingested: u64,
    pub decision_segments_ingested: usize,
    pub decision_rows_ingested: u64,
    pub pruned_segments: usize,
}

pub struct AnalyticsEngine {
    pub backend: Arc<dyn AnalyticsBackend>,
    pub mmdb: Arc<MmdbEnricher>,
    pub data_dir: PathBuf,
    pub forensics_retention_hours: u64,
    pub decisions_retention_hours: u64,
    pub frontier_api_url: Option<String>,
    pub frontier_api_token: Option<String>,
    hwm: Mutex<HwmState>,
    playbook_cfg: Mutex<PlaybookConfig>,
    ml_status: Mutex<MlStatusReport>,
    last_error: Mutex<Option<String>>,
    ingest_gate: tokio::sync::Mutex<()>,
    init_gate: tokio::sync::Mutex<()>,
    ch_healthy: AtomicBool,
    schema_ready: AtomicBool,
}

impl AnalyticsEngine {
    pub fn new(
        backend: Arc<dyn AnalyticsBackend>,
        mmdb: Arc<MmdbEnricher>,
        data_dir: PathBuf,
        forensics_retention_hours: u64,
        decisions_retention_hours: u64,
        frontier_api_url: Option<String>,
        frontier_api_token: Option<String>,
    ) -> Arc<Self> {
        let hwm_path = data_dir.join("analytics-hwm.json");
        let local_hwm = fs::read(&hwm_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<HwmState>(&b).ok())
            .unwrap_or_default();

        let cfg_path = data_dir.join("analytics-config.json");
        let local_cfg = fs::read(&cfg_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<PlaybookConfig>(&b).ok())
            .unwrap_or_default();

        let ml_path = data_dir.join("analytics-ml-status.json");
        let local_ml = fs::read(&ml_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<MlStatusReport>(&b).ok())
            .unwrap_or_else(|| MlStatusReport {
                model_version: 1,
                source: "physics_prior".to_string(),
                etc_mimicry_score_pct: 94,
                ..Default::default()
            });

        Arc::new(Self {
            backend,
            mmdb,
            data_dir,
            forensics_retention_hours,
            decisions_retention_hours,
            frontier_api_url: frontier_api_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            frontier_api_token: frontier_api_token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            hwm: Mutex::new(local_hwm),
            playbook_cfg: Mutex::new(local_cfg),
            ml_status: Mutex::new(local_ml),
            last_error: Mutex::new(None),
            ingest_gate: tokio::sync::Mutex::new(()),
            init_gate: tokio::sync::Mutex::new(()),
            ch_healthy: AtomicBool::new(false),
            schema_ready: AtomicBool::new(false),
        })
    }

    pub async fn ensure_ready(&self) -> Result<(), String> {
        if self.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let _init_guard = self.init_gate.lock().await;
        if self.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }

        if let Err(e) = self.backend.init_schema().await {
            self.ch_healthy.store(false, Ordering::Relaxed);
            *self.last_error.lock().unwrap() = Some(e.clone());
            return Err(e);
        }

        // Recover/merge HWM from ClickHouse monotonically BEFORE publishing `schema_ready = true`
        let needs_remote = {
            let g = self.hwm.lock().unwrap();
            g.forensics_segment.is_empty() && g.decisions_segment.is_empty()
        };
        if needs_remote && let Ok(Some(remote)) = self.backend.load_remote_hwm().await {
            let merged = {
                let mut g = self.hwm.lock().unwrap();
                if remote.forensics_segment > g.forensics_segment {
                    g.forensics_segment = remote.forensics_segment;
                }
                if remote.decisions_segment > g.decisions_segment {
                    g.decisions_segment = remote.decisions_segment;
                }
                g.updated_ms = g.updated_ms.max(remote.updated_ms);
                g.clone()
            };
            self.persist_local_hwm(&merged);
        }

        self.ch_healthy.store(true, Ordering::Relaxed);
        *self.last_error.lock().unwrap() = None;
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn ingest_once(&self) -> Result<IngestReport, String> {
        let _ingest_lock = self.ingest_gate.lock().await;
        self.mmdb.maybe_reload();
        self.ensure_ready().await?;

        if let Err(e) = self.backend.ping().await {
            self.ch_healthy.store(false, Ordering::Relaxed);
            *self.last_error.lock().unwrap() = Some(e.clone());
            return Err(e);
        }
        self.ch_healthy.store(true, Ordering::Relaxed);

        let mut report = IngestReport::default();

        // 1. Ingest sealed `forensics/seg-*.jsonl > hwm.forensics_segment`
        let f_dir = self.data_dir.join("forensics");
        let cur_f_hwm = self.hwm.lock().unwrap().forensics_segment.clone();
        let pending_f = list_sealed_segments_after(&f_dir, "seg-", &cur_f_hwm);

        for seg_path in pending_f {
            let Some(seg_name) = seg_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
            else {
                continue;
            };
            let (rows_cnt, max_id) = self.ingest_forensic_file(&seg_path, &seg_name).await?;
            let now = now_unix_ms();
            let (total_rows, hwm_snap) = {
                let mut g = self.hwm.lock().unwrap();
                g.forensics_segment = seg_name.clone();
                if max_id > g.forensics_seq {
                    g.forensics_seq = max_id;
                }
                g.forensics_rows = g.forensics_rows.saturating_add(rows_cnt);
                g.updated_ms = now;
                (g.forensics_rows, g.clone())
            };
            self.persist_local_hwm(&hwm_snap);
            let _ = self
                .backend
                .save_remote_hwm(HwmChRow {
                    stream: "forensics".into(),
                    last_segment: seg_name,
                    last_seq: hwm_snap.forensics_seq,
                    rows_ingested: total_rows,
                    updated_ms: now,
                })
                .await;
            report.forensic_segments_ingested += 1;
            report.forensic_rows_ingested += rows_cnt;
        }

        // 2. Ingest sealed `decisions/dec-*.jsonl > hwm.decisions_segment`
        let d_dir = self.data_dir.join("decisions");
        let cur_d_hwm = self.hwm.lock().unwrap().decisions_segment.clone();
        let pending_d = list_sealed_segments_after(&d_dir, "dec-", &cur_d_hwm);

        for dec_path in pending_d {
            let Some(seg_name) = dec_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
            else {
                continue;
            };
            let (rows_cnt, max_seq) = self.ingest_decision_file(&dec_path, &seg_name).await?;
            let now = now_unix_ms();
            let (total_rows, hwm_snap) = {
                let mut g = self.hwm.lock().unwrap();
                g.decisions_segment = seg_name.clone();
                if max_seq > g.decisions_seq {
                    g.decisions_seq = max_seq;
                }
                g.decisions_rows = g.decisions_rows.saturating_add(rows_cnt);
                g.updated_ms = now;
                (g.decisions_rows, g.clone())
            };
            self.persist_local_hwm(&hwm_snap);
            let _ = self
                .backend
                .save_remote_hwm(HwmChRow {
                    stream: "decisions".into(),
                    last_segment: seg_name,
                    last_seq: hwm_snap.decisions_seq,
                    rows_ingested: total_rows,
                    updated_ms: now,
                })
                .await;
            report.decision_segments_ingested += 1;
            report.decision_rows_ingested += rows_cnt;
        }

        // 3. Post-upload retention cleanup (`<= HWM` and older than configured hours)
        let hwm_now = self.hwm.lock().unwrap().clone();
        report.pruned_segments += prune_uploaded_segments(
            &f_dir,
            "seg-",
            &hwm_now.forensics_segment,
            self.forensics_retention_hours,
        );
        report.pruned_segments += prune_uploaded_segments(
            &d_dir,
            "dec-",
            &hwm_now.decisions_segment,
            self.decisions_retention_hours,
        );

        *self.last_error.lock().unwrap() = None;
        Ok(report)
    }

    async fn ingest_forensic_file(
        &self,
        path: &Path,
        seg_name: &str,
    ) -> Result<(u64, u64), String> {
        let f = File::open(path)
            .map_err(|e| format!("open forensic segment `{}` failed: {e}", path.display()))?;
        let reader = BufReader::new(f);
        let mut batch = Vec::with_capacity(CHUNK_ROWS.min(1024));
        let mut total = 0u64;
        let mut max_id = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(raw) = serde_json::from_str::<RawForensicRecord>(trimmed) else {
                continue;
            };
            if raw.id > max_id {
                max_id = raw.id;
            }
            let (asn, as_org, country) = self.mmdb.lookup_ip_str(&raw.client_ip);
            batch.push(ForensicChRow::from_raw(
                raw,
                asn,
                as_org,
                country,
                seg_name.to_string(),
            ));
            if batch.len() >= CHUNK_ROWS {
                let to_send = std::mem::take(&mut batch);
                let cnt = to_send.len() as u64;
                self.backend.insert_forensics(to_send).await?;
                total += cnt;
            }
        }
        if !batch.is_empty() {
            let cnt = batch.len() as u64;
            self.backend.insert_forensics(batch).await?;
            total += cnt;
        }
        Ok((total, max_id))
    }

    async fn ingest_decision_file(
        &self,
        path: &Path,
        seg_name: &str,
    ) -> Result<(u64, u64), String> {
        let f = File::open(path)
            .map_err(|e| format!("open decision segment `{}` failed: {e}", path.display()))?;
        let reader = BufReader::new(f);
        let mut batch = Vec::with_capacity(512);
        let mut total = 0u64;
        let mut max_seq = 0u64;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(raw) = serde_json::from_str::<RawDecisionRecord>(trimmed) else {
                continue;
            };
            if raw.dec_seq > max_seq {
                max_seq = raw.dec_seq;
            }
            let (asn, as_org, country) = self.mmdb.lookup_ip_str(&raw.client_ip);
            batch.push(DecisionChRow::from_raw(
                raw,
                asn,
                as_org,
                country,
                seg_name.to_string(),
            ));
            if batch.len() >= CHUNK_ROWS {
                let to_send = std::mem::take(&mut batch);
                let cnt = to_send.len() as u64;
                self.backend.insert_decisions(to_send).await?;
                total += cnt;
            }
        }
        if !batch.is_empty() {
            let cnt = batch.len() as u64;
            self.backend.insert_decisions(batch).await?;
            total += cnt;
        }
        Ok((total, max_seq))
    }

    fn persist_local_hwm(&self, hwm: &HwmState) {
        let _ = fs::create_dir_all(&self.data_dir);
        let path = self.data_dir.join("analytics-hwm.json");
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(hwm)
            && fs::write(&tmp, &bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub fn playbook_config(&self) -> PlaybookConfig {
        self.playbook_cfg.lock().unwrap().clone()
    }

    pub fn update_playbook_config(&self, next: PlaybookConfig) -> PlaybookConfig {
        let mut cur = self.playbook_cfg.lock().unwrap();
        cur.auto_sync_enabled = next.auto_sync_enabled;
        cur.sync_interval_secs = next.sync_interval_secs.clamp(30, 86_400);
        cur.min_samples = next.min_samples.clamp(1, 100_000);
        cur.lookback_hours = next.lookback_hours.clamp(1, 720);
        let snap = cur.clone();
        drop(cur);
        self.persist_playbook_config(&snap);
        snap
    }

    fn persist_playbook_config(&self, cfg: &PlaybookConfig) {
        let _ = fs::create_dir_all(&self.data_dir);
        let path = self.data_dir.join("analytics-config.json");
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(cfg)
            && fs::write(&tmp, &bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub async fn recommend_playbook(
        &self,
        min_samples_override: Option<u64>,
    ) -> Result<StrategyPlaybook, String> {
        self.ensure_ready().await?;
        let mut cfg = self.playbook_config();
        if let Some(ms) = min_samples_override {
            cfg.min_samples = ms.max(1);
        }
        let dec_hwm = self.hwm.lock().unwrap().decisions_seq;
        let mut inputs = self
            .backend
            .fetch_playbook_inputs(cfg.lookback_hours)
            .await?;
        for st in &mut inputs {
            let (asn, org, cc, bgp) = self.mmdb.lookup_cidr_or_ip(&st.subnet);
            if st.asn == 0 && asn > 0 {
                st.asn = asn;
            }
            if st.as_org.is_empty() && !org.is_empty() {
                st.as_org = org;
            }
            if st.country.is_empty() && !cc.is_empty() {
                st.country = cc;
            }
            if st.bgp_prefix.is_empty() && !bgp.is_empty() {
                st.bgp_prefix = bgp;
            }
        }
        let mut pb = crate::backend::build_playbook_from_stats(
            &inputs,
            cfg.min_samples,
            dec_hwm,
            now_unix_ms(),
        );
        self.mmdb.enrich_playbook(&mut pb);
        let active_gen = self.ml_status.lock().unwrap().generative_hybrids.clone();
        if let Ok(regimes) = self.backend.fetch_viterbi_regimes(cfg.lookback_hours).await
            && !regimes.is_empty()
        {
            crate::backend::enrich_playbook_with_viterbi_regimes_and_slots(
                &mut pb,
                &regimes,
                &active_gen,
            );
        }
        if let Ok(corr_rep) = self.cross_asn_correlations(Some(cfg.lookback_hours)).await
            && !corr_rep.waves.is_empty()
        {
            immunize_playbook_with_correlations_and_slots(&mut pb, &corr_rep, &active_gen);
        }
        Ok(pb)
    }

    pub async fn cross_asn_correlations(
        &self,
        lookback_hours: Option<u64>,
    ) -> Result<CrossAsnCorrelationReport, String> {
        self.ensure_ready().await?;
        let hrs = lookback_hours
            .unwrap_or_else(|| self.playbook_config().lookback_hours)
            .clamp(1, 720);
        let events = self.backend.fetch_recent_events(hrs, 20_000).await?;
        let mut bgp_map = std::collections::HashMap::new();
        for ev in &events {
            if !ev.subnet.is_empty() && !bgp_map.contains_key(&ev.subnet) {
                let bgp = self.mmdb.lookup_cidr_or_ip(&ev.subnet).3;
                if !bgp.is_empty() {
                    bgp_map.insert(ev.subnet.clone(), bgp);
                }
            }
        }
        Ok(detect_cross_asn_correlations(&events, &bgp_map, hrs))
    }

    pub async fn adversarial_simulation_snapshot(
        &self,
        lookback_hours: Option<u64>,
    ) -> Result<AdversarialSimulationReport, String> {
        self.ensure_ready().await?;
        let hrs = lookback_hours
            .unwrap_or_else(|| self.playbook_config().lookback_hours)
            .clamp(1, 720);
        let events = self.backend.fetch_recent_events(hrs, 20_000).await?;
        let active_gen = self.ml_status.lock().unwrap().generative_hybrids.clone();
        let mut slot_names: [String; NUM_PROFILES] =
            std::array::from_fn(|i| ALL_PROFILES[i].to_string());
        for (i, g) in active_gen.iter().take(NUM_GEN_SLOTS).enumerate() {
            if !g.is_empty() {
                slot_names[FIRST_GEN_SLOT + i] = g.clone();
            }
        }
        let (rep, _) = run_adversarial_simulation(&events, Some(&slot_names));
        Ok(rep)
    }

    pub async fn ml_status_snapshot(&self) -> Result<MlStatusReport, String> {
        self.ensure_ready().await?;
        let now = now_unix_ms();
        let cur = self.ml_status.lock().unwrap().clone();
        if cur.trained_samples > 0 && now.saturating_sub(cur.generated_unix_ms) < 30_000 {
            return Ok(cur);
        }
        let cfg = self.playbook_config();
        let recent = self
            .backend
            .fetch_recent_events(cfg.lookback_hours, 10_000)
            .await?;
        if recent.is_empty() {
            return Ok(cur);
        }
        let regimes = self
            .backend
            .fetch_viterbi_regimes(cfg.lookback_hours)
            .await
            .unwrap_or_else(|_| decode_carrier_regimes(&recent));
        let (_, mut fresh) = train_quantized_neural_model(
            &recent,
            &regimes,
            cur.model_version.saturating_sub(1),
            now,
        );
        fresh.model_version = cur.model_version;
        fresh.last_push_ms = cur.last_push_ms;
        fresh.last_push_error = cur.last_push_error;
        *self.ml_status.lock().unwrap() = fresh.clone();
        Ok(fresh)
    }

    /// Trains an L2-regularized post-change-point `Int8 Residual MLP` from ClickHouse telemetry
    /// and hot-pushes `PUT /api/v1/neural-model` to `frontier`.
    pub async fn train_and_push_neural_model(&self) -> Result<MlStatusReport, String> {
        let Some(ref api_url) = self.frontier_api_url else {
            return Err("FRONTIER_API_URL is not configured on frontier-analytics".into());
        };
        self.ensure_ready().await?;
        let cfg = self.playbook_config();
        let events = self
            .backend
            .fetch_recent_events(cfg.lookback_hours, 20_000)
            .await?;
        let regimes = self
            .backend
            .fetch_viterbi_regimes(cfg.lookback_hours)
            .await
            .unwrap_or_else(|_| decode_carrier_regimes(&events));
        let prev_ver = self.ml_status.lock().unwrap().model_version;
        let now = now_unix_ms();
        let (bundle, mut report) = train_quantized_neural_model(&events, &regimes, prev_ver, now);

        let push_res =
            put_neural_model_http(api_url, self.frontier_api_token.as_deref(), &bundle).await;
        report.last_push_ms = now;
        match push_res {
            Ok(applied) => {
                report.model_version = applied.version;
                report.last_push_error = None;
                *self.ml_status.lock().unwrap() = report.clone();
                self.persist_ml_status(&report);
                Ok(report)
            }
            Err(err) => {
                report.last_push_error = Some(err.clone());
                *self.ml_status.lock().unwrap() = report.clone();
                self.persist_ml_status(&report);
                Err(err)
            }
        }
    }

    fn persist_ml_status(&self, report: &MlStatusReport) {
        let _ = fs::create_dir_all(&self.data_dir);
        let path = self.data_dir.join("analytics-ml-status.json");
        let tmp = path.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(report)
            && fs::write(&tmp, &bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        }
    }

    /// Synthesizes (or enriches) Playbook and pushes `PUT /api/v1/playbook` directly to `frontier`.
    pub async fn push_playbook_to_frontier(
        &self,
        override_pb: Option<StrategyPlaybook>,
        preserve_pins: bool,
    ) -> Result<StrategyPlaybook, String> {
        let Some(ref api_url) = self.frontier_api_url else {
            return Err("FRONTIER_API_URL is not configured on frontier-analytics".into());
        };
        let mut pb = match override_pb {
            Some(p) => p,
            None => self.recommend_playbook(None).await?,
        };
        self.mmdb.enrich_playbook(&mut pb);
        let applied = put_playbook_http(
            api_url,
            self.frontier_api_token.as_deref(),
            &pb,
            preserve_pins,
        )
        .await;
        let now = now_unix_ms();
        let snap = {
            let mut g = self.playbook_cfg.lock().unwrap();
            g.last_sync_ms = now;
            match &applied {
                Ok(res) => {
                    g.last_sync_rules = res.rules.len();
                    g.last_sync_error = None;
                }
                Err(err) => {
                    g.last_sync_error = Some(err.clone());
                }
            }
            g.clone()
        };
        self.persist_playbook_config(&snap);
        applied
    }

    /// Lightweight local-only `/healthz` snapshot (`0` ClickHouse `SELECT` queries!).
    pub fn health_snapshot(&self) -> HealthSnapshot {
        let hwm = self.hwm.lock().unwrap().clone();
        let pending_f = list_sealed_segments_after(
            &self.data_dir.join("forensics"),
            "seg-",
            &hwm.forensics_segment,
        );
        let pending_d = list_sealed_segments_after(
            &self.data_dir.join("decisions"),
            "dec-",
            &hwm.decisions_segment,
        );
        let mut lag_bytes = 0u64;
        for p in pending_f.iter().chain(pending_d.iter()) {
            if let Ok(m) = fs::metadata(p) {
                lag_bytes = lag_bytes.saturating_add(m.len());
            }
        }
        let (asn_ok, cc_ok) = self.mmdb.status();
        let ch_ok = self.ch_healthy.load(Ordering::Relaxed);
        let auto_sync = self.playbook_cfg.lock().unwrap().auto_sync_enabled;
        let last_error = self.last_error.lock().unwrap().clone();

        HealthSnapshot {
            status: if ch_ok { "ok" } else { "degraded" },
            service: "frontier-analytics",
            version: env!("CARGO_PKG_VERSION"),
            backend: self.backend.backend_kind(),
            clickhouse_connected: ch_ok,
            schema_ready: self.schema_ready.load(Ordering::Relaxed),
            mmdb_asn_loaded: asn_ok,
            mmdb_country_loaded: cc_ok,
            hwm,
            pending_forensic_segments: pending_f.len(),
            pending_decision_segments: pending_d.len(),
            lag_bytes,
            auto_sync_enabled: auto_sync,
            last_error,
        }
    }

    pub fn spawn_background_loop(
        self: &Arc<Self>,
        ingest_interval: Duration,
        shutdown: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let eng = Arc::clone(self);
        tokio::spawn(async move {
            let mut last_autosync_ms = now_unix_ms();
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                match eng.ingest_once().await {
                    Ok(rep) => {
                        if rep.forensic_rows_ingested > 0 || rep.decision_rows_ingested > 0 {
                            info!(
                                forensic_segs = rep.forensic_segments_ingested,
                                forensic_rows = rep.forensic_rows_ingested,
                                decision_segs = rep.decision_segments_ingested,
                                decision_rows = rep.decision_rows_ingested,
                                "ingested sealed segments into ClickHouse"
                            );
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "scheduled HWM segment ingest failed");
                    }
                }

                let pb_cfg = eng.playbook_config();
                let now = now_unix_ms();
                if pb_cfg.auto_sync_enabled
                    && eng.frontier_api_url.is_some()
                    && now.saturating_sub(last_autosync_ms)
                        >= pb_cfg.sync_interval_secs.max(30) * 1_000
                {
                    last_autosync_ms = now;
                    match eng.push_playbook_to_frontier(None, true).await {
                        Ok(pb) => info!(
                            version = pb.version,
                            rules = pb.rules.len(),
                            "auto-synced StrategyPlaybook to frontier"
                        ),
                        Err(e) => warn!(error = %e, "auto-sync StrategyPlaybook failed"),
                    }
                    if let Err(e) = eng.train_and_push_neural_model().await {
                        warn!(error = %e, "auto-sync Int8 NeuralEngine failed");
                    }
                }

                let steps = (ingest_interval.as_millis() / 100).max(1);
                for _ in 0..steps {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
    }
}

fn list_sealed_segments_after(dir: &Path, prefix: &str, hwm_name: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".jsonl") && n > hwm_name)
        })
        .collect();
    files.sort();
    files
}

fn prune_uploaded_segments(
    dir: &Path,
    prefix: &str,
    hwm_name: &str,
    retention_hours: u64,
) -> usize {
    if hwm_name.is_empty() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let max_age = Duration::from_secs(retention_hours.max(1) * 3600);
    let now = SystemTime::now();
    let mut pruned = 0usize;

    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with(prefix) || !name.ends_with(".jsonl") || name > hwm_name {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
            && let Ok(age) = now.duration_since(mtime)
            && age >= max_age
            && fs::remove_file(&p).is_ok()
        {
            pruned += 1;
        }
    }
    pruned
}

async fn put_playbook_http(
    base_url: &str,
    token: Option<&str>,
    pb: &StrategyPlaybook,
    preserve_pins: bool,
) -> Result<StrategyPlaybook, String> {
    let stripped = base_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let host_port = if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:9104")
    };

    let body =
        serde_json::to_vec(pb).map_err(|e| format!("serialize playbook payload failed: {e}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&host_port))
        .await
        .map_err(|_| format!("connect `{host_port}` timed out"))?
        .map_err(|e| format!("connect `{host_port}` failed: {e}"))?;

    let mut req = format!(
        "PUT /api/v1/playbook?preserve_pins={preserve_pins} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token.filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    let resp = tokio::time::timeout(Duration::from_secs(6), async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write header to frontier failed: {e}"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| format!("write body to frontier failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read response from frontier failed: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("HTTP exchange with `{host_port}` timed out"))??;

    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from frontier".into());
    };
    let head = std::str::from_utf8(&resp[..sep]).unwrap_or("");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let resp_body = &resp[sep + 4..];
    if (200..300).contains(&status) {
        serde_json::from_slice::<StrategyPlaybook>(resp_body)
            .map_err(|e| format!("invalid playbook JSON from frontier: {e}"))
    } else {
        Err(format!(
            "frontier rejected playbook (HTTP {status}): {}",
            String::from_utf8_lossy(resp_body)
        ))
    }
}

async fn put_neural_model_http(
    base_url: &str,
    token: Option<&str>,
    bundle: &QuantizedModelBundle,
) -> Result<QuantizedModelBundle, String> {
    let stripped = base_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let host_port = if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:9104")
    };

    let body = serde_json::to_vec(bundle)
        .map_err(|e| format!("serialize neural model payload failed: {e}"))?;
    let mut stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&host_port))
        .await
        .map_err(|_| format!("connect `{host_port}` timed out"))?
        .map_err(|e| format!("connect `{host_port}` failed: {e}"))?;

    let mut req = format!(
        "PUT /api/v1/neural-model HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token.filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    let resp = tokio::time::timeout(Duration::from_secs(6), async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write header to frontier failed: {e}"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| format!("write body to frontier failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read response from frontier failed: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("HTTP exchange with `{host_port}` timed out"))??;

    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("malformed HTTP response from frontier".into());
    };
    let head = std::str::from_utf8(&resp[..sep]).unwrap_or("");
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let resp_body = &resp[sep + 4..];
    if (200..300).contains(&status) {
        serde_json::from_slice::<QuantizedModelBundle>(resp_body)
            .map_err(|e| format!("invalid neural model JSON from frontier: {e}"))
    } else {
        Err(format!(
            "frontier rejected neural model (HTTP {status}): {}",
            String::from_utf8_lossy(resp_body)
        ))
    }
}
