# `frontier-mcp` — Read-Only MCP-сервер телеметрии и аналитики (`v1.2.1`)

[English](README.md) | **Русский**

`frontier-mcp` — изолированный, архитектурно **Read-Only** сервис Model Context Protocol на Rust (`Streamable HTTP` `POST /mcp` на `:9920` и режим `--stdio`), позволяющий снимать сводную аналитику с `frontier` (`:9104`) и `frontier-analytics` (`:9910`) напрямую из LLM-клиентов (Antigravity, Claude Desktop / Claude Code, Cursor, MCP Inspector, LiteLLM) без SSH-доступа к серверу и без риска изменения боевой конфигурации.

## Ключевые особенности
- **Строгий Read-Only на уровне кода:** выполняет только `GET`-запросы к `frontier:9104` и читающие срезы `GET` / `POST /api/v1/query` к `frontier-analytics:9910`. Все 6 инструментов помечены `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`.
- **Разделение абонентских операторов и внешних сканеров:** автоматически отделяет фоновый шум облачных сканеров (`Azure`, `AWS`, `DigitalOcean`, `Censys`, `Shodan`) от реального `Win-Rate` клиентских сетей.
- **Авто-расчёт дельты между проверками:** при повторных вызовах `frontier_status_briefing` показывает прирост рукопожатий, `SOCK_RAW`, ядерных банов, версии `Int8 NeuralEngine` и динамику индекса монокультуры `HHI`.
- **Два транспорта и защита от брутфорса токена:** `Streamable HTTP` (`POST /mcp`, `GET /mcp`, `DELETE /mcp`, `GET /healthz`) с поддержкой `MCP-Session-Id`, защитой `Origin`, constant-time проверкой `Bearer` / `X-API-Key` и автоматической **блокировкой IP при подборе токена** (`HTTP 429` + `Retry-After`, по умолчанию `5` ошибок за `60 с` -> бан на `900 с` с прогрессивным `2x` удвоением до `24 ч` и защитой от спуфинга `X-Forwarded-For`), а также локальный режим `--stdio`.

## Инструменты, промпты и ресурсы
- **Инструменты (`readOnlyHint: true`):**
  1. `frontier_status_briefing(window_minutes=60)` — полная оперативная сводка по серверу, 18 профилям/гибридам, операторам, `Int8 ML`, `Viterbi` и дельте с прошлой проверки.
  2. `frontier_carrier_sla(hours=6, country?, include_scanners=false, limit=25)` — матрица SLA по `ASN` с декодированными режимами `HMM + Viterbi` и `change-points`.
  3. `frontier_investigate_target(target, hours=24, limit=20)` — глубокое форензик-расследование по `ASN`, подсети `/24`/`/48`, `IP` или домену `SNI`.
  4. `frontier_ml_and_playbook()` — состояние `Int8 Residual NeuralEngine` (`HHI`, `ETC mimicry`, доли 18 профилей) и сверка расхождений `Playbook` (`Ядро vs ClickHouse`).
  5. `frontier_perimeter_shield(hours=6, limit=20)` — аудит ядерного щита `prerouting_raw`, `CGNAT`-иммунитета, детекторов `H1–H24` и сканящих `ASN`.
  6. `frontier_packet_xray(only_anomalies=false, target_filter?, limit=10)` — побайтовая анатомия рукопожатий из `Packet X-Ray`.
- **Промпты:** `server-health`, `investigate-carrier`, `perimeter-security-digest`.
- **Ресурсы:** `frontier://status/live`, `frontier://ml/status`.
