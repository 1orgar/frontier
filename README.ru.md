<p align="center">
  <img src="docs/assets/social-preview.png" alt="Frontier v1.4.0 — Система активной защиты сетевого периметра L3/L4, 32 профилей генеративных 4-фазных гибридов, динамического дрейфа длинных сессий, PSD-шейпинга и целостности транспортных сессий" width="100%" />
</p>

<h1 align="center">Frontier v1.4.0</h1>

<p align="center">
  <b>Система активной защиты сетевого периметра L3/L4, 32-профильной гибридной устойчивости к транзитным middlebox-узлам (Middlebox Resilience), динамического дрейфа длинных сессий, Zero-Alloc Int8 ML, Read-Only MCP-аналитики и целостности транспортных сессий для HAProxy (<code>NFQUEUE</code> + <code>SOCK_RAW</code> + <code>nftables</code> + <code>QUIC / HTTP/3</code> + <code>ClickHouse Native TCP</code> + <code>MCP</code>)</b>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Русский</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024_Edition-C8A468?style=flat-square&logo=rust" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/Hot--Path_Allocs-0_B_%2F_pkt-82C49C?style=flat-square" alt="Zero Alloc" />
  <img src="https://img.shields.io/badge/Profiles-32_(12_Base_%2B_4_Anchors_%2B_16_Generative)-E5CA97?style=flat-square" alt="32 Profiles" />
  <img src="https://img.shields.io/badge/ML_Engine-Int8_Residual_MLP_(%3C140_ns)-C8A468?style=flat-square" alt="Int8 ML" />
  <img src="https://img.shields.io/badge/MCP-Read--Only_Streamable_HTTP_%2B_stdio-E5CA97?style=flat-square" alt="MCP Server" />
  <img src="https://img.shields.io/badge/Coverage_(llvm--cov)-90%25%2B_(4_crates)-82C49C?style=flat-square" alt="Coverage 90%+" />
  <img src="https://img.shields.io/badge/Dual--Stack-IPv4_%2B_IPv6_%2B_QUIC-A7B0C0?style=flat-square" alt="Dual Stack" />
</p>

---

**Frontier** — высокопроизводительная серверная система активной защиты сетевого периметра, **устойчивости к транзитным middlebox-узлам (L3/L4 Middlebox Resilience)** и целостности транспортных сессий на **Rust**, работающая прозрачно перед балансировщиком **HAProxy** (TLS 1.2/1.3, постквантовый `X25519MLKEM768`, `TLS ECH 0xfe0d`, WebSocket поверх RFC 8441 HTTP/2, сквозные TLS-потоки и QUIC/HTTP/3) на едином порту `:443` (`TCP` + `UDP`) без установки клиентских агентов на устройства пользователей.

Система состоит из четырёх изолированных микросервисов на чистом Rust:
1. **`frontier` (ядро обработки трафика, `:9104`)** — отсекает сканеры и невалидные зонды на уровне ядра Linux **до создания записей `conntrack`**, управляет **32 адаптивными профилями L3/L4-шейпинга (`S1–S12` + 4 топологических якоря + 16 генеративных 4-фазных гибридов)** с каузальным графом эскалации, **апериодическим дрейфом `ActiveMorph <-> Coasting` на длинных (`10+ мин`) сессиях**, **потоковым дочитыванием хвоста многосегментных постквантовых `ClientHello` (`ALPN h2` / `ECH`)**, **4-уровневой стратификацией QUIC**, **Zero-Alloc `Int8 Residual NeuralEngine`** и **24 детекторами транспортных аномалий (`H1–H24`)** (**`0` аллокаций в куче** на горячем пути, `p50 ~ 417 нс`, `p99 ~ 2.4 мкс`), переводит fast-path соединения в прямой ядерный **fast-path** (`ct_bypass_mark = 0x40000`), сохраняя пожизненный страж от спуфинга `TCP RST / FIN`, и записывает ротируемые сегменты форензики (`seg-*.jsonl`) и решений рефлекса (`dec-*.jsonl`).
2. **[`frontier-analytics`](frontier-analytics/README.ru.md) (опциональный сервис ретроспективной аналитики, `:9910`)** — регламентно загружает запечатанные сегменты `seg` / `dec` по `High-Water Mark (HWM)` в **ClickHouse по бинарному Native TCP (`:9000`)** с оффлайн-обогащением `ASN`, `Country` и реального родительского `BGP`-префикса из локальных `.mmdb`, предоставляет Query-Driven API расследований (`0` фоновых `SELECT`-запросов), декодирует транзитные режимы `HMM + Viterbi`, обучает `Int8`-нейросеть и синтезирует **3-уровневый Cross-ASN Playbook ансамблей**.
3. **[`frontier-web`](frontier-web/README.ru.md) (веб-консоль управления и BFF, `:9900`)** — адаптивная десктопная и мобильная PWA-консоль с поддержкой **OIDC / SSO (`Authorization Code + PKCE S256`)**, `HS256 JWT`, **4-уровневого RBAC (`admin` / `editor` / `viewer` / заглушка «Нет доступа» для пользователей без роли)**, автоопределением языка по региону браузера (`EN` по умолчанию + `RU`), осциллограммами реального времени через `SSE`, побайтовым рентгеном рукопожатий (`Packet X-Ray`), управлением ядерным щитом и условным разделом «Аналитика».
4. **[`frontier-mcp`](frontier-mcp/README.ru.md) (опциональный Read-Only MCP-сервер телеметрии, `:9920` / `--stdio`)** — предоставляет агрегированную оперативную аналитику через **9 `readOnlyHint: true` MCP-инструментов**, 4 промпта и 3 ресурса по протоколу **`Streamable HTTP` (`POST /mcp` + `MCP-Session-Id`)** и `--stdio` для LLM-ассистентов (Antigravity, Claude Desktop / Claude Code, Cursor, MCP Inspector) с авторазделением абонентского `Win-Rate` и шума сканеров, автоматическим root-cause разбором инцидентов и таймлайном деградаций, расчётом дельт между проверками, constant-time авторизацией и прогрессивной блокировкой IP при подборе токена (`AuthBruteForceGuard`, `HTTP 429` + `Retry-After`).

---

## Архитектура системы и контуров интеллекта (`v1.4.0`)

### 1. Общая топология компонентов и горячий пакетный тракт
![Общая топология компонентов и пакетный тракт Frontier](docs/assets/arch-01-system-topology.ru.png)

### 2. Онлайн-нейросеть `Int8 Residual NeuralEngine` и синтез 16 гибридов
![Онлайн-нейросеть Int8 NeuralEngine и синтез гибридов](docs/assets/arch-02-ml-neural-engine.ru.png)

### 3. Региональный декодер режимов операторов (`HMM + Viterbi`)
![Региональный декодер режимов операторов HMM + Viterbi](docs/assets/arch-03-hmm-viterbi.ru.png)

### 4. Конвейер аналитики ClickHouse, Кросс-ASN волн и 3-уровневого `StrategyPlaybook`
![Конвейер аналитики, Кросс-ASN волн и 3-уровневого Playbook](docs/assets/arch-04-analytics-playbook.ru.png)

---

## Веб-консоль управления `frontier-web` (`v1.4.0`)

| Обзор трафика, осциллограммы, 32 профиля (`S1–S12 + 20 гибридов`) и 24 детектора (`H1–H24`) | Побайтовый рентген рукопожатий (`Packet X-Ray`) |
| :---: | :---: |
| ![Overview](docs/assets/ui-overview.png) | ![Packet X-Ray](docs/assets/ui-xray.png) |

| Ретроспективная аналитика ClickHouse, режимы `HMM + Viterbi` и паттерны `H14–H18` | 3-уровневый Playbook, ансамбли `Top-5` и управление `Int8 NeuralEngine` |
| :---: | :---: |
| ![ClickHouse Analytics](docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](docs/assets/ui-playbook.png) |

| Ядерный щит фильтрации (`@ban_ips` / `@ban_cidrs`, `H13` / `H18`) и радар сканеров | Горячая калибровка тракта (`PATCH /api/v1/config`) и пул 12 профилей |
| :---: | :---: |
| ![Active Shield](docs/assets/ui-shield.png) | ![Runtime Tuning](docs/assets/ui-settings.png) |

---

## Ключевые подсистемы безопасности и транспорта (`v1.4.0`)

### 0. Новое в `v1.4.0`: 32-профильный пул (`16` генеративных слотов) + взвешенные `Top-5` ансамбли, динамический апериодический дрейф на длинных (`10+ мин`) сессиях и потоковое дочитывание многосегментных Post-Quantum `ClientHello`

- **`v1.4.0` Пул из 32 профилей (`12` базовых + `4` топологических якоря + `16` генеративных слотов), ансамбли `Top-5 + Canary` и 32-профильный холодный старт Level-3**: пул live-слотов `Int8 NeuralEngine` удвоен с `8` (`16..24`) до `16` (`16..32`, `NEURAL_TOTAL_OUTPUTS = 38`, бесшовный апгрейд сохранённых `18`- и `24`-профильных `neural-model.json`), ансамбли `StrategyPlaybook`, специализации `HMM + Viterbi` и кросс-иммунизация волн расширены с `Top-3` до **`Top-5` взвешенных ансамблей**, а выбор Level-3 `global_preferred_strategy` переведён на все `32` профиля (с подавлением эхо-камеры микро-ASN `< min_samples`, автоприменением `ANTI_FREEZE_MASK = 0x0FF8` при межсетевых заморозках и полным 4-фазным `HybridProfile` для новых `AS`), снижая индекс монокультуры `HHI < 10%` и удерживая `ETC Mimicry >= 95%`.
- **`v1.4.0` Динамический апериодический дрейф профиля и эпох на длинных (`10+ мин`) сессиях (`desync.long_session_drift_enabled: true`)**: заменяет фиксированный шаг `16 КиБ` нестационарной последовательностью Вейля + `splitmix32` по байтам (`9..42 КиБ`) и времени (`4.2..26.8 с`), динамически вращающей персоны `PSD` (`PostHsMode`) и `MicroKnobs` (`frame_profile`, `pace_scale_pct`, `sni_cut_offset`). Установленные туннели `sni_domains` на всём горизонте `10–60+ мин` обслуживаются двухфазным автоматом `ActiveMorph <-> Coasting` (`278..933 КиБ` zero-copy `Accept` на полной скорости с автоматическим включением коротких `18..45 КиБ` импульсов ре-морфинга после тихой паузы `1.5..5.2 с`, исчерпания окна coasting либо при `>= 2` ретрансмитах сервера / зажатии окна `H15`), при этом поздние (`> 10 с`) периодические keepalive-инжекции `RST`/`FIN` продолжают отбрасываться без ложного штрафования успешной стратегии рукопожатия.
- **`v1.4.0` Потоковое дочитывание хвоста многосегментных (`2+` пакета) Post-Quantum `ClientHello` (`ALPN h2` / `ECH` / `JA4`)**: zero-alloc (`32 Б` стековый буфер склейки) продолжение разбора расширений TLS через произвольные границы TCP-сегментов (`1500..2200 Б` `X25519MLKEM768`, где `SNI` приходит в Сегменте 1, а `ALPN h2` и `TLS ECH 0xfe0d` — в Сегменте 2+), обеспечивающее 100% учёт `h2_alpn_seen`, `ech_handshakes`, `SniStatSlot::h2_count`, `JA4` и дообновление `MicroKnobs` как на `Desync`, так и на `FastPath` потоках.

- **Расширенный пул из 24 профилей (`v1.3.2`: `4` топологических якоря + `8` ортогональных генеративных слотов)**: добавлены два всепогодных бездекойных `PSD`-якоря — **`hybrid_bng_wide_psd`** (`cg + rg + nd + psd`: широкое окно `32..64 Б` `CcsAckGate` + `RecordGuillotine` + `0` обманок + `PsdHistogramMorph`, 100% совместимый с узкими фильтрами BNG, Windows `No-TSopt` и короткими стыками `H14 Short-IX`) и **`hybrid_pep_psd`** (`ir + ir + nd + psd`: строгий in-order `InorderRecordStep` для `Split-TCP / LTE-PEP` + `PsdHistogramMorph`) в дополнение к `hybrid_pep_morph` и `hybrid_ix_guillotine` — а пул онлайн-синтезируемых слотов `Int8 NeuralEngine` удвоен с `4` до `8` (`16..24`: `2` Wide PAWS+PSD, `2` Windows No-TSopt+PSD, `1` Zero-Decoy Wide+PSD, `2` Active-Injector/High-Entropy Morph, `1` PEP In-Order PAWS) с **Champion/Challenger Wilson-LCB элитизмом** (защита проверенных живых формул `>= 10 ok / 0 fail` от холостой перезаписи каждые 15 минут).
- **Калибровка эвристик и Playbook по живой форензике (`v1.3.1`)**: идемпотентная обработка повторных `SYN+ACK` сохраняет буфер `Stage-1 ClientHello`, `RTT`-якорь и стартовое окно `synack_win`; zero-alloc фильтр `is_stalled_browser_client_hello_stage` защищает браузерные `TLS 1.3 / X25519MLKEM768` (`480..=4096 Б`) и верифицированные абонентские IP от ложных срабатываний `H18 IncompleteChDrip`; pre-3WHS `spoofed_rst`/`spoofed_fin` исключены из штрафов TLS-стратегий; ансамбли `Playbook` соблюдают `180 с` анти-откат отказавшей фазы и точный баланс `78% / 22%` при кросс-иммунизации волн по live-слотам `NeuralEngine`; `frontier-mcp` агрегирует региональные `(ASN, BGP)` режимы Витерби по наивысшей критичности и строго отделяет `scanners_only` внешние сканеры от абонентских ISP.
- **Генеративные 4-фазные гибриды (`gen_<p1>_<p2>_<d>_<p4>`, `32` активных профиля)**: объединяет `12` базовых стратегий и `4` топологических якоря (`hybrid_pep_morph`, `hybrid_ix_guillotine`, `hybrid_bng_wide_psd`, `hybrid_pep_psd`) с `16` динамически синтезируемыми 4-фазными комбинациями на основе пофазных остатков (residuals), дисперсии `HHI` и Adversarial-симуляции (`0 Б` аллокаций в пакетном тракте через стековый `HybridProfile::write_slug` и динамическую физическую маску `TSopt`/`PEP`/`H14` в `Int8 NeuralEngine`).
- **Lossless L3/L4 Byte Budget / Packet Size Distribution (`PSD`) Shaping (`PostHsMode::PsdHistogramMorph`, `psd`)**: неинвазивно проецирует границы исходящих TCP-сегментов на тримодальную эмпирическую гистограмму современного CDN / HTTP-2 трафика (`[61..137 Б]` управляющие кадры, `[223..509 Б]` API/заголовки, `[643..1187 Б]` медиа-блоки) с `0` модификаций TLS AEAD шифротекста.
- **Двухконтурный `Temporal Drift` и замкнутый `Adversarial Statistical Simulator` (`/api/v1/ml/adversarial`)**: сочетает межсессионный дрейф Вейля (золотое сечение) по `MicroKnobs` и ротации близких профилей ансамбля с апериодическими эпохами `9..42 КиБ` / `4.2..26.8 с` и автоматом `ActiveMorph <-> Coasting` на длинных сессиях, под непрерывным контролем 4-детекторного статистического аудитора (`PSD` KL-дивергенция, автокорреляция lag-1 / `HHI`, ретрансмиты на узком окне `SYN+ACK <= 12 Б` и `H14/H21` утечка TTL), подающего штрафной градиент напрямую в `train_quantized_neural_model`.
- **`Cross-ASN & Per-BGP Signature Correlation` (`/api/v1/correlations`) и региональный `(ASN, BGP)` `HMM + Viterbi`**: выявляет синхронные транзитные волны (`ΔTTL` кластеры инжекторов, пороги `byte_budget_freeze`, `H14` перелёт обманок, деградация `TLS ECH`, дроп `SYN+ACK <= 12 Б`) в `>= 2` операторах или `>= 2` BGP-суперсетях для упреждающей кросс-иммунизации `StrategyPlaybook`, изолирует региональные декодеры Витерби по паре `(ASN, BGP Supernet)`, защищает от каскадных ротаций при всплеске параллельных сокетов одного IP (`250 мс` дедупликация) и явно разделяет **Pre-SNI потери радиоканала/3WHS** и **Target-SNI TLS Win-Rate**.
- **9-инструментальный Read-Only сервис `frontier-mcp` (`:9920` Streamable HTTP и `--stdio`) + защита от брутфорса (`HTTP 429`)**: изолированный Rust-микросервис без Linux capabilities с 9 инструментами глубокой форензики (`frontier_status_briefing`, `frontier_carrier_sla`, `frontier_investigate_target`, `frontier_ml_and_playbook`, `frontier_perimeter_shield`, `frontier_packet_xray`, `frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, `frontier_compare_profiles`), 4 промптами и 3 ресурсами.
- **Взвешенные ансамбли стратегий (`Top-5 + Canary`) и динамические `MicroKnobs(u64)`**: замена монокультуры одного профиля в `PlaybookRule` на ко-оптимальный `Top-5` ансамбль с мгновенным Soft-Failover при локальном 6ч карантине и динамической калибровкой микро-параметров (`SYN+ACK` окно, RTT-масштаб `MicroPacer`, бюджет `32/64/128 КиБ`, отступ TTL, сдвиг разреза SNI) с аудитом `knobs_digest` в ClickHouse.
- **`Zero-Alloc Int8 Residual NeuralEngine` (`< 140 нс`, `2.0 КиБ` / `257 × u64` в L1-кэше, `38` выходов)**: квантованная residual-нейросеть (`0` аллокаций в пакетном тракте) для контекстной оценки сокета, обучаемая онлайн по ClickHouse с L2-регуляризацией к физическому приору и проверкой через Adversarial `Encrypted Traffic Classification (ETC)` Mimicry Discriminator (дисперсия `HHI` + энтропия ретрансмитов).
- **Декодер транзитных режимов и точек смены политики `HMM + Viterbi`**: 6-состояний лог-Витерби по каждому `ASN` / `BGP`, поглощающий одиночные радиопотери LTE и определяющий точный `change-point` для отсечения устаревшей истории при синтезе Playbook и обучении ML.
- **Иммунитет к pre-3WHS сканерам, 100% оффлайн `.mmdb` в `frontier-web`, `hourly_strategy_rollup` (`< 5 мс`) и `SSE`**: незавершённые до `3WHS` зонды ботов не вращают стратегии подсети; `frontier-web` определяет GeoIP/ASN на 100% оффлайн по локальным `.mmdb` с `mtime` hot-reload (`0` внешних HTTP-запросов) и пушит живую телеметрию через `Server-Sent Events` (`GET /api/events/stream`) и ограниченный пул воркеров.

### 1. 12 базовых профилей адаптивного L3/L4-шейпинга (`S1–S12`) и граф каузальной эскалации (`Causal DAG`)

Вместо случайного перебора при сбое доставки `HeuristicsEngine` определяет первопричину деградации по детекторам `H1–H24` и переключает подсеть по детерминированному графу контрмер с наложением 6-часового локального карантина (`local_veto_mask: u16`) на несовместимый класс профилей:

| № | Профиль (`StrategyMode`) | Механика на уровне L3/L4 и TLS Record | Целевая топология / каузальный переход |
| :--- | :--- | :--- | :--- |
| **`S1`** | `single_hole` | Вырез одного SNI-якорного SACK-блока + обратная отправка | Базовая сегментация для stateful-реассемблеров |
| **`S2`** | `disorder_reverse` | Полный обратный порядок сегментов (`0` вырезанных SACK-дыр) | Транзитные тракты с отбросом изолированных SACK-дыр |
| **`S3`** | `dual_hole` | Два независимых SACK-блока по краям `TLS SNI` | Глубокие буферы реассемблирования `ClientHello` |
| **`S4`** | `multi_slice` | Многосегментная реверс-нарезка (`41..113 Б`) + контрольный сегмент `TTL+PAWS` | Универсальное многосегментное профилирование |
| **`S5`** | `record_guillotine` | Разрез строго по `5 Б` заголовкам всех коалесцированных записей TLS + чередование | Парсеры `ServerHello + Certificate` и `H2/H6/H16` инжекции |
| **`S6`** | `paced_checkerboard` | Чёт/нечет чередование + RTT-адаптивный `MicroPacer` в пост-хендшейке | Длительные мультиплексированные потоки `HTTP/2` и `WebSocket` |
| **`S7`** | `paws_teardown` | Периодический Full-TTL `RFC 7323 PAWS` (`TSval - 2^30`) TLS-Alert `close_notify` каждые `4 КиБ` | Сброс байтовых счётчиков (`H7`) и активных инжекторов (`H2/H6/H16`) |
| **`S8`** | `window_cascade` | 3-ступенчатый каскад TCP-окна (`0` потерь) + идемпотентное перекрытие `TCP SEQ` | Сети с фильтрацией узких стартовых окон и ретрансмитов |
| **`S9`** | `decoy_free_microslice` | **`0` контрольных TTL/PAWS-сегментов**, окно `6..12 Б`, восходящая микро-нарезка | Короткие IX/ECMP-маршруты с перелётом TTL-сегмента до клиента (`H14`) |
| **`S10`** | `ccs_ack_gate` | Широкое окно `32..64 Б`, мгновенная отдача `ServerHello` и RTT-барьер (`4.5..18 мс`) перед `CCS + Cert` | CPE/BNG-маршрутизаторы с фильтрацией узких `SYN+ACK` окон (`H3`) |
| **`S11`** | `jitter_frame_morph` | Апериодическая нарезка по простым длинам (`83..521 ± 7 Б`) с микро-джиттером | Пост-хендшейк пороги `16–128 КиБ` (`H7`), зажатие `rwnd` (`H15`) и классификаторы длин |
| **`S12`** | `inorder_record_step` | **100% строгий In-Order** (`0` SACK-дыр, `0` out-of-order, `0` контрольных сегментов) по `5 Б` TLS Record | Операторские `Split-TCP / Gi-LAN LTE-PEP` прокси (`H12`) и дроп out-of-order сегментов (`H4`) |

---

### 2. Трёхуровневый Cross-ASN Warm-Start Playbook и бесконфликтная иерархия с оперативным рефлексом

Сервис `frontier-analytics` синтезирует из ClickHouse и оффлайн-баз `.mmdb` иерархический `playbook.json`, исключающий «холодный старт» новых подсетей и мобильных CGNAT-пулов с сохранением оставшегося TTL действующих правил:
- **Уровень 1 (`subnet_24` / `operator_pin`)**: точные правила для активных `/24`, `/48` и ручных `/32` пинов оператора.
- **Уровень 2 (`bgp_umbrella`)**: агрегация всех `/24` оператора в реальный родительский BGP-супернет (`/12..23` из `asn.mmdb`) до отсечки `min_samples` — любая новая `/24` внутри известного оператора мгновенно наследует проверенный профиль своей AS по Longest Prefix Match.
- **Уровень 3 (`global_preferred_strategy` + `global_allowed_mask`)**: межпровайдерский консенсус по всем `32` профилям (с подавлением эхо-камеры микро-ASN `< min_samples`, применением `ANTI_FREEZE_MASK = 0x0FF8` при межсетевых заморозках и полным 4-фазным `HybridProfile` в `frontier`) — ещё не встречавшаяся `AS` с первого пакета стартует с `Phase IV PSD`-защитой.

Внутри ядра `frontier` оперативный рефлекс (`reflex-state.json`) и аналитический `playbook.json` работают без конфликтов по 4-уровневому приоритету:
**`1. Ручной пин оператора` > `2. Локальный 6ч карантин рефлекса (local_veto_mask)` > `3. LPM-правило Playbook (/24 → BGP Umbrella → Global Consensus)` > `4. 12-рукий UCB1 бандит`**.

---

### 3. 24 проактивных детектора транспортных аномалий, спуфинга и сканеров (`H1–H24`)

| Код | Детектор | Реакция системы защиты |
| :--- | :--- | :--- |
| **`H1`** | Всплеск полуоткрытых `SYN` без `ACK` (`unacked_syns_in_window`) | Изолирует SYN-сканеры от индекса вмешательства и активирует авто-бан `SynFlood` |
| **`H2`** | Инжекция поддельных `TCP RST` по скачку `IP.TTL` / `HopLimit` (`RstGuardTable` `1h`) | `NF_DROP` спуфнутых пакетов разрыва + каузальный переход `S7 → S5 → S10` |
| **`H3`** | Потеря связности на этапе `SYN+ACK` / `Post-ClientHello` | Подъём пола `SYN+ACK win >= 24..64 Б` и каузальный переход на `S10: ccs_ack_gate` / `S9` |
| **`H4`** | Стагнация ретрансляций TCP SACK-блока | Вето на SACK-профили и каузальный переход на `S12: inorder_record_step` → `S8` |
| **`H5`** | Активный сканер без TLS/SNI или с синтетическим отпечатком `JA4` | Прозрачная изоляция зонда на стандартный HTTPS cover-бэкенд (`ja4_cloak`) и авто-бан |
| **`H6`** | Инжекция поддельных `TCP FIN / FIN+ACK` и нарушение согласованного `TSopt` | `NF_DROP` спуфнутых попыток закрытия сессии + каузальный переход `S7 → S5 → S10` |
| **`H7`** | Детектор пороговой заморозки потока в окне `16–24 КиБ` | Включение `128K BOOST` (`448 ct packets`) и переход на `S11: jitter_frame_morph` |
| **`H8`** | Кольцевой фильтр Replay-зондов по 32-байтовому `ClientHello.Random` | Обнаружение повторного воспроизведения перехваченного рукопожатия (`replay_cloak`) |
| **`H9`** | Пассивная кросс-валидация стека ОС `L3/L4 SYN` против `TLS JA4` (с учётом Gi-LAN SYN-Proxy) | Изоляция raw-socket и синтетических `uTLS`-сканеров (`os_mismatch_cloak`) |
| **`H10`** | Пассивное измерение `SYN RTT` (`SYN+ACK -> Client ACK`) | Адаптация таймингов `MicroPacer` и RTT-барьера `S10` под оптику и мобильные LTE-каналы |
| **`H11`** | Детектор деградации `QUIC Initial` на клиентской подсети | Мгновенный откат браузера с `QUIC` на `TCP/H2` за `0 мс` (`ICMP Unreachable`) |
| **`H12`** | Детектор операторских `Split-TCP / Gi-LAN PEP` прокси-узлов | Вето на out-of-order профили, перекалибровка TTL и переход на `S12` (`PEP MODE`) |
| **`H13`** | Детектор stateless raw-SYN сканеров `masscan` / `zmap` и облачных ботов (`ΔTTL == +191 / +127 / -63`) | Авто-бан сканера с 1-го пакета до `conntrack` (`auto_stateless_syn`) без ложной эскалации `H2` |
| **`H14`** | Перелёт контрольного TTL-сегмента до клиента на коротком IX/ECMP маршруте (`decoy_ttl_overreach`) | Отключение TTL/PAWS-сегментов на 24ч для `/24` (`NO-DECOY`) и переход на `S9: decoy_free_microslice` |
| **`H15`** | Скрытое зажатие TCP Window транзитным узлом (`rwnd <= 256 Б` при `SYN wscale >= 6`, без `RST`) | Включение `128K BOOST` и переход на `S11: jitter_frame_morph` |
| **`H16`** | Скрытая транзитная инъекция поддельного редиректа / MITM-ответа (`client ACK > server_max_snd_nxt`) | Детекция сторонней инъекции (`HTTP 302` / `TLS Alert`) и каузальный переход на `S7: paws_teardown` |
| **`H17`** | Координированный доразведывательный зонд из чужой подсети (`<= 15 с` после аномалии на том же `SNI`) | Zero-alloc корреляция и прозрачная изоляция зонда в `Stealth Cloak` (`correlated_followup_cloak`) |
| **`H18`** | Капельный (drip / slowloris) TLS-сканер с недосланным `ClientHello` (`incomplete_ch_drip`) | Начисление страйков `IncompleteTlsDrip` (`incomplete_ch_strikes`, с CGNAT-иммунитетом абонентов) |
| **`H19`** | Синтетическая / битая анатомия опций `TCP SYN` (`synthetic_syn_options`, голый `[MSS]` / дубли TLV / `MSS < 536`) | Zero-FP спасение браузеров по `JA4` и изоляция сканеров в `Stealth Cloak` (`syn_anatomy_cloak`) |
| **`H20`** | Нулевое или нешкалированное узкое окно `TCP SYN` (`syn_window_anomaly`, `Win == 0` / `1..2048` без `WSopt`) | Мгновенный `NF_DROP` при `Win == 0`; `Stealth Cloak` для синтетических узких окон |
| **`H21`** | Транзитное повреждение `ServerHello` с открытым `Fatal TLS Alert` (`transit_tls_alert_tamper`, `0x15, Level=2`) | Игнорирует `close_notify`/`user_canceled`; 2-хитовая каузальная эскалация на `S5: record_guillotine` / `S10` |
| **`H22`** | Split-stack передача сокета `SYN -> ClientHello` и метроном `SYN` (`split_scan_and_metronome`) | Изолирует split-сканеры (`\|ΔTTL\| >= 5`) и периодических ботов (`>= 7` эквидистантных `SYN`) в `Stealth Cloak` |
| **`H23`** | Однопакетное противоречие стека ядра ОС (`impossible_os_stack`, `Win 65535` или `TTL > 64` + `SACK < TSopt`) | Разрешает RFC 793 `EOL`-паддинг и Windows `TTL=64` тетеринг; изолирует поддельные стеки (`impossible_stack_cloak`) |
| **`H24`** | Укороченный / некорректный `QUIC Client Initial` (`undersized_quic_initial`, RFC 9000 §14.1 `< 1200 Б` / `CID > 20`) | Пропускает `QUIC v2`, `1-RTT` миграцию и Version-GREASE; `NF_DROP` зондов без ложного открытия `H11` |

---

### 4. 4-уровневая стратификация `QUIC / HTTP/3`, ядерная фильтрация `nftables` и двухфакторный CGNAT-иммунитет
- **4-уровневая стратификация `UDP :443` (`HAProxy QUIC`)**: маршрутизация по ASN / BGP / `/24` через профили `passthrough` (`0` обманок + быстрый `ct_bypass` на чистых IX/оптике и маршрутах `H14`), `standard_decoy` (калиброванная TTL GREASE-обманка), `multi_decoy` (каскад `Version Negotiation` + `GREASE Initial` на маршрутах со stateful-трекингом) и `fast_fallback_tcp` (`0 мс` dual-stack `ICMPv4 / ICMPv6 Port Unreachable` при деградации `H11`).
- **Фильтрация до `conntrack` (`prerouting_raw`)**: сеты `@ban_ips` (`flags timeout`) и `@ban_cidrs` (`flags interval; auto-merge`), персистентность `bans.json` и загрузка **23 CIDR глобальных сканеров** в 1 клик.
- **Двухфакторный CGNAT-иммунитет**: защищает многоабонентские мобильные NAT-шлюзы (разнообразие `OS` / `TTL` / `JA4` + флаг `mobile: true`) и автоматически исключает облачные хостинги (`hosting: true`).

---

## Быстрый старт: Установка с HAProxy 3.2, ClickHouse и Docker Compose

> Подробная пошаговая инструкция по подготовке ядра Linux, TLS-сертификатов, настройке `haproxy.cfg`, подключению ClickHouse + `.mmdb`, OIDC SSO и диагностике: **[`docs/INSTALL_HAPROXY_DOCKER.ru.md`](docs/INSTALL_HAPROXY_DOCKER.ru.md)** ([English](docs/INSTALL_HAPROXY_DOCKER.md)).

```bash
# 1. Загрузите ядерные модули Netfilter (Linux 5.10+)
sudo modprobe nf_tables nf_conntrack nfnetlink_queue

# 2. Подготовьте каталоги сертификатов, данных и оффлайн GeoIP (.mmdb)
cd deploy
mkdir -p certs frontier-data/geoip
cat /etc/letsencrypt/live/example.com/fullchain.pem \
    /etc/letsencrypt/live/example.com/privkey.pem > certs/site.pem
chmod 600 certs/site.pem

# 3. Сгенерируйте секреты (.env) и скопируйте шаблон frontier.yaml
cp .env.example .env
API_TOK="$(openssl rand -hex 32)"
JWT_SEC="$(openssl rand -hex 32)"
sed -i "s|change_me_generate_with_openssl_rand_hex_32|${API_TOK}|" .env
sed -i "0,/change_me_generate_with_openssl_rand_hex_32/! s|change_me_generate_with_openssl_rand_hex_32|${JWT_SEC}|" .env

cp ../config.example.yaml ./frontier.yaml
# Укажите ваши домены в sni_domains / bypass_sni_domains и api_token = ${API_TOK} в frontier.yaml,
# параметры ClickHouse (и при необходимости OIDC SSO) в .env, а апстримы — в haproxy.cfg.

# 4. Соберите и запустите стек
docker compose up -d --build

# 5. Проверьте статус сервисов и изолированную таблицу nftables
curl -fsS http://127.0.0.1:9104/healthz
docker exec frontier nft list table ip frontier
```

Все четыре контейнера (`frontier`, `frontier-analytics`, `frontier-web`, `frontier-mcp`) работают на базе `alpine:3.21` с `read_only: true`, `no-new-privileges:true` и `cap_drop: [ALL]` (только `frontier` получает минимальные `NET_ADMIN` и `NET_RAW`).

---

## Внутренние REST и MCP API (`:9104`, `:9910` и `:9920`)

### Ядро `frontier` (`:9104`)
| Метод и путь | Описание |
| :--- | :--- |
| `GET /healthz` | Статус демона, версия `1.4.0`, `active_flows`, `rst_guards_active`, `active_bans`, `ram_patched` и `nft_table_present` |
| `GET /metrics` | Метрики Prometheus (`frontier_*`, включая 12 базовых + 20 гибридных профилей, `long_session_drift_pulses_total`, 4 уровня QUIC и 24 детектора `H1–H24`) |
| `GET /api/v1/stats` | Полный JSON-срез пакетов, всех 32 профилей (`S1–S12` + 4 якоря + 16 генеративных гибридов), `MicroPacer`, 4-уровневого `QUIC` и 24 счётчиков аномалий |
| `GET /api/v1/heuristics` | Индекс вмешательства (`0..2`), версия/число правил Playbook, топ `/24` & `/48` подсетей (`active_hybrid`, IP/ОС/RTT), статистика `NeuralEngine` и лента событий |
| `GET / PUT /api/v1/neural-model` | Чтение и атомарная горячая замена квантованных весов `Int8 Residual NeuralEngine` (`neural-model.json`) в 4-банковом seqlock |
| `GET /api/v1/decisions` | Кольцевой журнал каузальных переключений профилей оперативным рефлексом (`dec_seq`, `local_veto_mask`) |
| `GET / PUT /api/v1/playbook` | Чтение и атомарное горячее применение 3-уровневого ансамблевого `StrategyPlaybook` (`?preserve_pins=true`) |
| `GET /api/v1/forensics/status` | Состояние локального сегментированного спула `seg-*.jsonl` / `dec-*.jsonl` |
| `POST /api/v1/forensics/seal` | Принудительное запечатывание текущих `active.jsonl` сегментов для немедленной загрузки по HWM |
| `GET /api/v1/xray` | Побайтовая анатомия последних 32 рукопожатий (`Packet X-Ray`) |
| `GET / POST /api/v1/bans` | Срез ядерного щита, ручная/пакетная фильтрация, `unban`, `purge-auto`, `load-scanners`, `cgnat-hint` |
| `GET / PATCH /api/v1/config` | Чтение и горячая RAM-калибровка параметров тракта, пула 12 профилей, авто-бана, QUIC и форензики |

### Аналитический сервис `frontier-analytics` (`:9910`)
| Метод и путь | Описание |
| :--- | :--- |
| `GET /healthz` | Статус Native TCP коннекта к ClickHouse (`:9000`), `HWM` загруженных сегментов, `.mmdb` и `lag_bytes` (`0` запросов к БД) |
| `GET /api/v1/facets` | Справочники уникальных `ASN`, стран, `SNI` и клиентских ОС из ClickHouse для конструктора фильтров |
| `POST /api/v1/query` | Ретроспективный аналитический срез: таймлайн, группировка по `ASN`/`BGP`/подсетям/профилям, режимы `HMM + Viterbi`, паттерны `H1–H24`, `dec` и паспорта |
| `POST /api/v1/export` | Потоковая выгрузка отфильтрованного среза из ClickHouse в форматах `CSV` или `NDJSON` (`.jsonl`) |
| `POST /api/v1/ingest/trigger` | Внеочередной запуск HWM-загрузки запечатанных сегментов `seg` и `dec` в ClickHouse |
| `GET /api/v1/playbook/recommendations` | Расчёт 3-уровневого ансамблевого `StrategyPlaybook` (`subnet_24` + `bgp_umbrella` + `global_preferred_strategy`) |
| `POST /api/v1/playbook/push` | Обогащение режимами Витерби и прямая отправка рассчитанного Playbook в ядро `frontier` (`?preserve_pins=true`) |
| `GET / PUT /api/v1/playbook/config` | Управление режимом автопилота `Auto-Sync` / `Advisory`, порогом `min_samples` и интервалом синхронизации/дообучения |
| `GET /api/v1/ml/status` | Статус онлайн-модели `Int8 Residual NeuralEngine`, оценка `ETC`-мимикрии, индекс `HHI` и доли всех 32 профилей |
| `POST /api/v1/ml/train-push` | Обучение `L2`-регуляризованной `Int8`-модели с отсечкой `change-point` из ClickHouse и горячая заливка во `frontier` |

### Read-Only MCP-сервер `frontier-mcp` (`:9920` и `--stdio`)
| Транспорт / эндпоинт | Описание |
| :--- | :--- |
| `POST /mcp` (`DELETE /mcp`) | MCP `Streamable HTTP` JSON-RPC 2.0 (`MCP-Session-Id`, constant-time `Bearer` / `X-API-Key`, защита `Origin` и `HTTP 429` `AuthBruteForceGuard`): 9 `readOnlyHint: true` инструментов (`frontier_status_briefing`, `frontier_carrier_sla`, `frontier_investigate_target`, `frontier_ml_and_playbook`, `frontier_perimeter_shield`, `frontier_packet_xray`, `frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, `frontier_compare_profiles`), 4 промпта и 3 ресурса |
| `GET /healthz` | Готовность сервиса, число активных MCP-сессий и счётчики блокировок брутфорса `auth_guard` |
| `frontier-mcp --stdio` | Построчный JSON-RPC 2.0 транспорт `stdio` для локальных IDE / CLI MCP-клиентов |

---

## Сборка, CI и проверка покрытия тестами (`>= 90%+` во всех 4 крейтах)

GitHub Actions пайплайн [`.github/workflows/ci.yml`](.github/workflows/ci.yml) проверяет все четыре сервиса (`frontier`, `frontier-analytics`, `frontier-web`, `frontier-mcp`): `rustfmt`, `clippy -D warnings`, синтаксис `app.js` и схемы Grafana, `cargo test --release` (включая гейт `0` heap-аллокаций на горячем пути), покрытие `cargo llvm-cov --fail-under-lines 90` для каждого крейта и сборку всех четырёх multi-stage Alpine Docker-образов.

```bash
# 1. Форматирование и строгий линтинг Clippy (0 предупреждений во всех 4 крейтах)
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
cargo fmt --manifest-path frontier-analytics/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-analytics/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path frontier-web/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-web/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path frontier-mcp/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-mcp/Cargo.toml --all-targets -- -D warnings

# 2. Релизные тесты + проверка 0 heap-аллокаций на горячем пакетном пути
cargo test --release
cargo test --manifest-path frontier-analytics/Cargo.toml --release
cargo test --manifest-path frontier-web/Cargo.toml --release
cargo test --manifest-path frontier-mcp/Cargo.toml --release

# 3. Жёсткий гейт покрытия llvm-cov (>= 90% Lines для каждого сервиса)
cargo llvm-cov --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-analytics/Cargo.toml --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-web/Cargo.toml --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-mcp/Cargo.toml --summary-only --fail-under-lines 90
```

Подробный архитектурный доклад по всем подсистемам: **[`FRONTIER_REPORT.ru.md`](FRONTIER_REPORT.ru.md)** ([English](FRONTIER_REPORT.md)).
