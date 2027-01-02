# Frontier Analytics v1.4.0 (`frontier-analytics`)

> **Язык:** [English](README.md) · **Русский**

Автономный headless-сервис ретроспективной аналитики, **декодер транзитных режимов `HMM + Viterbi`** и **онлайн-тренер `Int8 Residual NeuralEngine`** на **Rust**: загружает запечатанные сегменты форензики (`seg-*.jsonl`) и решений оперативного рефлекса (`dec-*.jsonl`) по `High-Water Mark (HWM)` в **ClickHouse по бинарному протоколу Native TCP (`:9000`)**, обогащает IP-адреса оффлайн-базами MaxMind `.mmdb` (`ASN`, организация, страна и реальный родительский `BGP`-префикс), предоставляет Query-Driven API (`hourly_strategy_rollup` `< 5 мс`) для веб-консоли и синтезирует **3-уровневый ансамблевый `StrategyPlaybook`**.

| Срез ClickHouse, режимы `HMM + Viterbi` и паттерны `H1–H24` | 3-уровневый ансамблевый Playbook и онлайн-тренер `Int8 NeuralEngine` |
| :---: | :---: |
| ![ClickHouse Analytics](../docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](../docs/assets/ui-playbook.png) |

---

## Ключевые архитектурные принципы

![Онлайн-нейросеть Int8 NeuralEngine и синтез 16 гибридов](../docs/assets/arch-02-ml-neural-engine.ru.png)

![Региональный декодер режимов операторов HMM + Viterbi](../docs/assets/arch-03-hmm-viterbi.ru.png)

![Конвейер аналитики, Кросс-ASN волн и 3-уровневого Playbook](../docs/assets/arch-04-analytics-playbook.ru.png)

1. **Zero-Impact HWM загрузка по бинарному Native TCP (`:9000`, `klickhouse`) + `hourly_strategy_rollup`**:
   - Читает только атомарно закрытые сегменты `seg-*.jsonl` и `dec-*.jsonl` из общего тома `/var/lib/frontier` (никогда не конкурируя с ядром `frontier` за `active.jsonl`).
   - При старте автоматически выполняет идемпотентные DDL-миграции таблиц `forensic_events`, `strategy_decisions`, `hourly_strategy_rollup` (`SummingMergeTree`) и `hourly_strategy_mv` (`MergeTree`, партиционирование `toYYYYMM(ts)`, TTL хранения, `knobs_digest UInt32` и все 32 профиля).
   - Персистентный курсор `analytics-hwm.json` гарантирует отсутствие дублей при рестартах и автоочистку старых локальных сегментов после подтверждённой записи блока в ClickHouse.
2. **Оффлайн `.mmdb` обогащение с извлечением реального BGP-префикса (`src/mmdb.rs`)**:
   - Использует локальные базы `GeoLite2-ASN.mmdb` / `dbip-asn-lite.mmdb` и `GeoLite2-Country.mmdb` (`0` внешних сетевых запросов).
   - Извлекает длину маски дерева MaxMind (`LookupResult::network()`), восстанавливая реальный операторский маршрут (`BGP /12..23`), что позволяет объединять разрозненные мобильные `/24` подсети CGNAT одного оператора.
3. **Query-Driven аналитика без фоновой нагрузки на БД и декодер `HMM + Viterbi` (`src/viterbi.rs`)**:
   - Эндпоинт `GET /healthz` проверяет состояние без `SELECT`-запросов к ClickHouse; тяжёлые агрегации выполняются строго по запросу оператора (`POST /api/v1/query`, `POST /api/v1/export`).
   - Лог-Витерби декодирует 6 скрытых транзитных режимов провайдеров (`transparent`, `tls_record_parser`, `active_injector`, `post_hs_etc_shaper`, `split_tcp_pep`, `short_ix_no_decoy`), поглощая одиночные радиопотери LTE и находя точные точки смены политики (`change_point_ms`).
4. **Синтез 3-уровневого ансамблевого Playbook и автопереобучение `Int8 ML` (`src/backend.rs`, `src/ml.rs`)**:
   - Генерирует правила трёх уровней (`subnet_24`, `bgp_umbrella` и 32-профильный Cross-ASN `global_preferred_strategy` с подавлением эхо-камеры микро-ASN `< min_samples` + `ANTI_FREEZE_MASK = 0x0FF8`) со взвешенными ансамблями `Top-5 + Canary` по пулу из 32 профилей (`12` базовых + `4` якоря + `16` генеративных 4-фазных гибридов), 4 уровнями стратификации QUIC (`passthrough`, `standard_decoy`, `multi_decoy`) и динамическими `MicroKnobs`.
   - При регламентном `Auto-Sync` (или по кнопке `POST /api/v1/ml/train-push`) отсекает устаревшую историю до `change_point_ms`, обучает `L2`-регуляризованную `Int8 Residual MLP` под контролем Adversarial `ETC` Mimicry Discriminator (индекс дисперсии `HHI`) и атомарно заливает веса в ядро `frontier` (`PUT /api/v1/neural-model`).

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
