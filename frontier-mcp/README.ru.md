# `frontier-mcp` — Read-Only MCP-сервер телеметрии и аналитики (`v1.3.2`)

[English](README.md) | **Русский**

`frontier-mcp` — изолированный, архитектурно **Read-Only** сервис Model Context Protocol на Rust (`Streamable HTTP` `POST /mcp` на `:9920` и режим `--stdio`), позволяющий снимать сводную аналитику с `frontier` (`:9104`) и `frontier-analytics` (`:9910`) напрямую из LLM-клиентов (Antigravity, Claude Desktop / Claude Code, Cursor, MCP Inspector, LiteLLM) без SSH-доступа к серверу и без риска изменения боевой конфигурации.

## Ключевые особенности
- **Строгий Read-Only на уровне кода:** выполняет только `GET`-запросы к `frontier:9104` и читающие срезы `GET` / `POST /api/v1/query` / `POST /api/v1/export` (`jsonl`) к `frontier-analytics:9910`. Все 9 инструментов помечены `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`.
- **Разделение абонентских операторов и внешних сканеров:** автоматически отделяет фоновый шум облачных сканеров (`Azure`, `AWS`, `DigitalOcean`, `Censys`, `Shodan`) от реального `Win-Rate` клиентских сетей.
- **Авто-расчёт дельты между проверками:** при повторных вызовах `frontier_status_briefing` показывает прирост рукопожатий, `SOCK_RAW`, ядерных банов, версии `Int8 NeuralEngine` и динамику индекса монокультуры `HHI`.
- **Два транспорта и защита от брутфорса токена:** `Streamable HTTP` (`POST /mcp`, `GET /mcp`, `DELETE /mcp`, `GET /healthz`) с поддержкой `MCP-Session-Id`, защитой `Origin`, constant-time проверкой `Bearer` / `X-API-Key` и автоматической **блокировкой IP при подборе токена** (`HTTP 429` + `Retry-After`, по умолчанию `5` ошибок за `60 с` -> бан на `900 с` с прогрессивным `2x` удвоением до `24 ч` и защитой от спуфинга `X-Forwarded-For`), а также локальный режим `--stdio`.

## Инструменты, промпты и ресурсы
- **Инструменты (`readOnlyHint: true`):**
  1. `frontier_status_briefing(window_minutes=60)` — полная оперативная сводка по серверу, 24 профилям/гибридам, операторам, `Int8 ML`, `Viterbi` и дельте с прошлой проверки.
  2. `frontier_carrier_sla(hours=6, country?, include_scanners=false, limit=25)` — матрица SLA по `ASN` с декодированными режимами `HMM + Viterbi` и `change-points`.
  3. `frontier_investigate_target(target, hours=24, only_failures=true, limit=20)` — глубокое форензик-расследование по бренду оператора (`"Т2"`, `"Tele2"`, `"Ростелеком"`, `"МТС"`), `ASN`, подсети `/24`/`/48`, `IP` или домену `SNI` с расшифровкой битовых масок `local_veto_mask`.
  4. `frontier_ml_and_playbook()` — состояние `Int8 Residual NeuralEngine` (`HHI`, `ETC mimicry`, доли 24 профилей) и сверка расхождений `Playbook` (`Ядро vs ClickHouse`).
  5. `frontier_perimeter_shield(hours=6, limit=20)` — аудит ядерного щита `prerouting_raw`, `CGNAT`-иммунитета, детекторов `H1–H24` и сканящих `ASN`.
  6. `frontier_packet_xray(only_anomalies=false, target_filter?, limit=10)` — побайтовая анатомия рукопожатий из `Packet X-Ray`.
  7. `frontier_root_cause_diagnosis(target, hours=24, episode_gap_secs=60, max_events=2500)` — автоматический root-cause анализ инцидентов по оператору/ASN/подсети/SNI: разделение потерь до `ClientHello` (`Pre-SNI` / радиоканал / `3WHS`) и сбоев TLS-шейпинга (`Target-SNI`), локализация радиуса поражения (`single_ip` / `/24` / региональный `BGP`-супернет), кластеризация эпизодов деградации по времени (всплески `RTT` и `ΔTTL`-сигнатуры инжекторов), аудит каскадов `dec_seq` / `local_veto_mask` и ранжированный диагноз.
  8. `frontier_timeline_anomalies(target?, hours=24, bucket_minutes=60)` — почасовой / интервальный таймлайн деградаций и всплесков `SYN RTT` (`med` / `p95`) с автоматическими метками `[DEGRADATION SPIKE]`.
  9. `frontier_compare_profiles(target?, hours=24, os_filter?)` — сравнение всех 24 профилей в разрезе клиентских ОС и `TSopt` (`Windows no-TSopt` против `iOS`/`Android`), ширины стартового окна `SYN+ACK`, доли ретрансмитов, `RTT` и флагов `TLS ECH`.
- **Промпты:** `server-health`, `investigate-carrier`, `perimeter-security-digest`, `diagnose-carrier-incident`.
- **Ресурсы:** `frontier://status/live`, `frontier://ml/status`, `frontier://playbook/live`.
