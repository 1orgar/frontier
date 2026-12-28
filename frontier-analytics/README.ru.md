# Frontier Analytics v1.1.2 (`frontier-analytics`)

> **Язык:** [English](README.md) · **Русский**

Автономный headless-сервис ретроспективной аналитики на **Rust**: загружает запечатанные сегменты форензики (`seg-*.jsonl`) и решений оперативного рефлекса (`dec-*.jsonl`) по `High-Water Mark (HWM)` в **ClickHouse по бинарному протоколу Native TCP (`:9000`)**, обогащает IP-адреса оффлайн-базами MaxMind `.mmdb` (`ASN`, организация, страна и реальный родительский `BGP`-префикс), предоставляет Query-Driven API для веб-консоли и синтезирует **3-уровневый Cross-ASN `StrategyPlaybook`**.

| Срез и дашборд ClickHouse (AS с флагами, BGP-префиксы, паттерны `H14–H18`) | 3-уровневый Cross-ASN Warm-Start Playbook (`Global` + `BGP Umbrella` + `/24`) |
| :---: | :---: |
| ![ClickHouse Analytics](../docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](../docs/assets/ui-playbook.png) |

---

## Ключевые архитектурные принципы

1. **Zero-Impact HWM загрузка по бинарному Native TCP (`:9000`, `klickhouse`)**:
   - Читает только атомарно закрытые сегменты `seg-*.jsonl` и `dec-*.jsonl` из общего тома `/var/lib/frontier` (никогда не конкурируя с ядром `frontier` за `active.jsonl`).
   - При старте автоматически выполняет идемпотентные DDL-миграции таблиц `forensic_events` и `strategy_decisions` (`MergeTree`, партиционирование `toYYYYMM(ts)`, TTL хранения и онлайн-расширение `local_veto_mask UInt16` под 12 профилей).
   - Персистентный курсор `analytics-hwm.json` гарантирует отсутствие дублей при рестартах и автоочистку старых локальных сегментов после подтверждённой записи блока в ClickHouse.
2. **Оффлайн `.mmdb` обогащение с извлечением реального BGP-префикса (`src/mmdb.rs`)**:
   - Использует локальные базы `GeoLite2-ASN.mmdb` / `dbip-asn-lite.mmdb` и `GeoLite2-Country.mmdb` (`0` внешних сетевых запросов).
   - Извлекает длину маски дерева MaxMind (`LookupResult::network()`), восстанавливая реальный операторский маршрут (`BGP /12..23`), что позволяет объединять разрозненные мобильные `/24` подсети CGNAT одного оператора.
3. **Query-Driven аналитика без фоновой нагрузки на БД**:
   - Эндпоинт `GET /healthz` проверяет состояние без `SELECT`-запросов к ClickHouse; тяжёлые агрегации выполняются строго по запросу оператора (`POST /api/v1/query`, `POST /api/v1/export`).
4. **Синтез 3-уровневого Cross-ASN Playbook (`src/backend.rs`)**:
   - Экспоненциальное затухание `exp(-age_hours / 6.0)` отдаёт приоритет свежей телеметрии.
   - Генерирует правила трёх уровней: **`subnet_24`** (точные `/24` и `/48`), **`bgp_umbrella`** (родительский BGP-супернет оператора для мгновенного прогрева новых `/24`) и **`global_preferred_strategy` + `global_allowed_mask`** (Cross-ASN консенсус для ранее не встречавшихся `AS`).
   - Поддерживает как ручной режим **Advisory** (просмотр диффа и применение по кнопке в UI), так и автопилот **Auto-Sync** с сохранением ручных пинов оператора (`preserve_pins=true`) и остаточного TTL неизменившихся правил.

---

## Переменные окружения

| Переменная | По умолчанию | Описание |
| :--- | :--- | :--- |
| `FRONTIER_ANALYTICS_LISTEN` | `0.0.0.0:9910` | Адрес и порт внутреннего HTTP API аналитики |
| `FRONTIER_ANALYTICS_TOKEN` | — | Секретный Bearer-токен для запросов от `frontier-web` |
| `FRONTIER_DATA_DIR` | `/var/lib/frontier` | Каталог с подпапками `forensics/`, `decisions/` и `analytics-hwm.json` |
| `CLICKHOUSE_ADDR` | `127.0.0.1:9000` | Адрес ClickHouse Native TCP (`host:9000`, либо `memory` для тестов) |
| `CLICKHOUSE_DB` | `frontier` | Имя базы данных в ClickHouse |
| `CLICKHOUSE_USER` | `default` | Пользователь ClickHouse |
| `CLICKHOUSE_PASSWORD` | `""` | Пароль пользователя ClickHouse |
| `GEOIP_ASN_MMDB_PATH` | `/var/lib/frontier/geoip/asn.mmdb` | Путь к оффлайн базе ASN `.mmdb` |
| `GEOIP_COUNTRY_MMDB_PATH` | `/var/lib/frontier/geoip/country.mmdb` | Путь к оффлайн базе стран `.mmdb` |
| `INGEST_INTERVAL_SECS` | `15` | Интервал проверки и загрузки новых сегментов по HWM (сек) |
| `FORENSICS_RETENTION_HOURS` | `24` | Время хранения локальных `seg-*.jsonl` после загрузки в CH (часов) |
| `DECISIONS_RETENTION_HOURS` | `72` | Время хранения локальных `dec-*.jsonl` после загрузки в CH (часов) |
| `FRONTIER_API_URL` | — | Внутренний URL ядра `frontier` (`http://172.28.0.10:9104`) для пуша Playbook |
| `FRONTIER_API_TOKEN` | — | Bearer-токен для `PUT /api/v1/playbook` в ядро `frontier` |

---

## Проверка качества и покрытия тестами (`>= 91%`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo llvm-cov --summary-only --fail-under-lines 90
```
