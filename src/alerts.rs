use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::{info, warn};

use crate::config::AlertsConfig;
use crate::engine::FrontierEngine;

/// Sends a single notification message to Telegram Bot API (`sendMessage`) and/or a custom JSON Webhook URL.
/// Passes target URL via `curl --config -` stdin so `telegram_bot_token` is never exposed in `/proc/<pid>/cmdline`.
pub fn dispatch_alert_message(cfg: &AlertsConfig, title: &str, body: &str) -> Result<(), String> {
    dispatch_alert_message_with_base(cfg, title, body, "https://api.telegram.org")
}

pub fn dispatch_alert_message_with_base(
    cfg: &AlertsConfig,
    title: &str,
    body: &str,
    tg_base_url: &str,
) -> Result<(), String> {
    let mut sent_any = false;

    if let (Some(tok), Some(chat_id)) = (
        cfg.telegram_bot_token
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "***"),
        cfg.telegram_chat_id.as_deref().filter(|s| !s.is_empty()),
    ) {
        let base = tg_base_url.trim_end_matches('/');
        let url = format!("{base}/bot{tok}/sendMessage");
        let text = format!("🛡 *FRONTIER ALERT*\n*{title}*\n{body}");
        let payload = serde_json::json!({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "Markdown",
            "disable_web_page_preview": true
        })
        .to_string();

        invoke_curl_json_post(&url, &payload).map_err(|e| format!("Telegram API error: {e}"))?;
        sent_any = true;
    }

    if let Some(webhook) = cfg.webhook_url.as_deref().filter(|s| !s.is_empty()) {
        let payload = serde_json::json!({
            "service": "frontier",
            "title": title,
            "message": body
        })
        .to_string();

        invoke_curl_json_post(webhook, &payload).map_err(|e| format!("Webhook HTTP error: {e}"))?;
        sent_any = true;
    }

    if !sent_any {
        return Err("Telegram bot_token/chat_id or webhook_url is not configured".into());
    }
    Ok(())
}

fn escape_curl_config_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 8);
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn invoke_curl_json_post(url: &str, json_payload: &str) -> Result<(), String> {
    crate::config::validate_alert_target_url(url)?;
    let escaped_url = escape_curl_config_value(url);
    let curl_cfg = format!("url = \"{escaped_url}\"\n");
    let mut child = Command::new("curl")
        .args([
            "-fsSL",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "3",
            "--max-time",
            "6",
            "-H",
            "Content-Type: application/json",
            "-d",
            json_payload,
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn curl: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(curl_cfg.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl wait failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Spawns a lightweight background watcher that alerts the operator on DPI escalation, spoofed RST/FIN waves,
/// or scanner auto-ban surges while respecting `cooldown_secs`.
pub fn spawn_alert_watcher(
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    spawn_alert_watcher_with_interval(engine, shutdown, Duration::from_secs(5))
}

pub fn spawn_alert_watcher_with_interval(
    engine: Arc<FrontierEngine>,
    shutdown: Arc<AtomicBool>,
    poll_interval: Duration,
) -> JoinHandle<()> {
    thread::Builder::new()
        .name("frontier-alerter".into())
        .spawn(move || {
            let mut last_sent: Option<Instant> = None;
            let mut prev_rst = engine.metrics.anomaly_spoofed_rst.load(Ordering::Relaxed)
                + engine.metrics.anomaly_spoofed_fin.load(Ordering::Relaxed);
            let mut prev_bans = engine.bans.auto_bans_total.load(Ordering::Relaxed);
            let mut prev_threat = 0u8;
            let step_ms = (poll_interval.as_millis() as u64 / 10).clamp(5, 100);

            while !shutdown.load(Ordering::Relaxed) {
                let mut slept = Duration::ZERO;
                while slept < poll_interval {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    let chunk = Duration::from_millis(step_ms).min(poll_interval - slept);
                    thread::sleep(chunk);
                    slept += chunk;
                }

                let cfg = engine.config.read().unwrap().alerts.clone();
                let cur_rst = engine.metrics.anomaly_spoofed_rst.load(Ordering::Relaxed)
                    + engine.metrics.anomaly_spoofed_fin.load(Ordering::Relaxed);
                let cur_bans = engine.bans.auto_bans_total.load(Ordering::Relaxed);
                let cur_threat = engine.heuristics.threat_level();

                if !cfg.enabled {
                    prev_rst = cur_rst;
                    prev_bans = cur_bans;
                    prev_threat = cur_threat;
                    continue;
                }

                let cooldown = Duration::from_secs(cfg.cooldown_secs.max(1));
                if last_sent.is_some_and(|t| t.elapsed() < cooldown) {
                    continue;
                }

                let mut alert_msg: Option<(&str, String)> = None;
                if cfg.alert_on_threat && cur_threat >= 2 && prev_threat < 2 {
                    alert_msg = Some((
                        "Индекс угрозы периметра: 2 (Активное вмешательство)",
                        format!(
                            "Зафиксирована попытка перехвата управления трафиком. Подсетей в трекере: {}",
                            engine.heuristics.tracked_subnets()
                        ),
                    ));
                } else if cfg.alert_on_rst_wave && cur_rst.saturating_sub(prev_rst) >= 5 {
                    let delta = cur_rst.saturating_sub(prev_rst);
                    alert_msg = Some((
                        "Волна инжектов поддельных TCP RST/FIN",
                        format!(
                            "Отброшено {delta} новых поддельных TCP RST/FIN пакетов (всего: {cur_rst}). Сессии защищены."
                        ),
                    ));
                } else if cfg.alert_on_autoban && cur_bans.saturating_sub(prev_bans) >= 3 {
                    let delta = cur_bans.saturating_sub(prev_bans);
                    alert_msg = Some((
                        "Авто-бан сканеров на :443",
                        format!(
                            "Ядерный щит автоматически заблокировал {delta} новых сканеров (всего авто-банов: {cur_bans})."
                        ),
                    ));
                }

                prev_rst = cur_rst;
                prev_bans = cur_bans;
                prev_threat = cur_threat;

                if let Some((title, detail)) = alert_msg {
                    match dispatch_alert_message(&cfg, title, &detail) {
                        Ok(()) => {
                            info!(title, "dispatched Frontier alert notification");
                            last_sent = Some(Instant::now());
                        }
                        Err(e) => {
                            warn!(error = %e, "failed to dispatch Frontier alert");
                            last_sent = Some(Instant::now());
                        }
                    }
                }
            }
        })
        .expect("spawn frontier-alerter")
}
