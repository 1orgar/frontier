# Технический доклад: Архитектура защиты периметра, 32-профильной генеративной 4-фазной гибридной устойчивости, динамического дрейфа длинных сессий, Lossless PSD-шейпинга, Zero-Alloc Int8 ML, Read-Only MCP-аналитики и ClickHouse — Frontier v1.4.0

> **Язык:** [English](FRONTIER_REPORT.md) · **Русский**

**Frontier** — высокопроизводительная серверная система активной защиты сетевого периметра, устойчивости к транзитным middlebox-узлам (**L3/L4 Middlebox Resilience**) и обеспечения целостности транспортных сессий на Rust (Dual-Stack IPv4/IPv6), работающая прозрачно перед балансировщиком **HAProxy** без установки клиентских агентов на устройства пользователей.

Система решает три взаимосвязанные задачи сетевой безопасности и адаптивной доставки трафика:
1. **Защита периметра, 32-профильное 4-фазное гибридное управление трафиком L3/L4 (`S1–S12` + 4 якоря + 16 генеративных гибридов), динамический дрейф длинных сессий и 4-уровневая стратификация QUIC** (TLS 1.2/1.3, многопакетная склейка хвоста постквантового `X25519MLKEM768 ClientHello` для `ALPN h2` / `TLS ECH 0xfe0d`, сквозные TLS-потоки и QUIC/HTTP/3) с направленным **каузальным графом эскалации (Causal DAG)**, точечным фазовым ремонтом, взвешенными ансамблями `Top-5 + Canary`, апериодическим автоматом `ActiveMorph <-> Coasting` на `10+ мин` туннелях, динамическими `MicroKnobs(u64)` и **Zero-Alloc `Int8 Residual NeuralEngine` (`< 140 нс`)**.
2. **Противодействие перехвату управления трафиком, спуфингу и сканерам (`H1–H24`)**, включая фильтрацию поддельных `TCP RST` / `TCP FIN`, транзитного повреждения `ServerHello` с `Fatal TLS Alert` (`H21`), скрытой инъекции поддельного редиректа (`ACK > SND.NXT`, `H16`), зажатия `TCP Window` (`H15`), перелёта TTL-обманок (`H14`), stateless raw-SYN сканеров (`masscan`/`zmap` и `64->128` облачных ботов, `H13`), синтетических аномалий `SYN` и невозможных стеков ОС (`H19`, `H20`, `H22`, `H23`), а также укороченных зондов `QUIC Initial` (`H24`).
3. **Двухконтурное самообучение и онлайн-переобучение `Int8 ML`**: мгновенный автономный рефлекс ядра (`reflex-state.json`) на уровне `/24` & `/48` в сочетании с **ClickHouse Native TCP (`:9000`)** (`hourly_strategy_rollup`), декодером режимов **`HMM + Viterbi`** (`change-point`), **3-уровневым Cross-ASN Playbook ансамблей** и автоматическим 15-минутным дообучением `Int8`-модели под контролем Adversarial `ETC` Mimicry Discriminator.

> [!IMPORTANT]
> **Ключевые инженерные показатели (`src/engine.rs` — `FrontierEngine`):**
> - **`0` аллокаций в куче (Zero-Alloc)** на горячем пакетном пути в установившемся режиме.
> - **Задержка обработки пакета:** медиана `p50 ~ 417 нс`, хвост `p99 ~ 2.46 мкс` (при бюджете `< 50 мкс`).
> - **Ядерный Fail-Open:** при остановке, рестарте или перегрузке демона ядро Linux автоматически пропускает трафик `:443` напрямую в HAProxy без разрыва активных TCP-сессий (`queue flags bypass`).

---

## 1. Четырёхсервисная топология и перехват в ядре Linux

Стек разделён на четыре изолированных контейнера с минимальными привилегиями (`read_only: true`, `no-new-privileges:true`, `cap_drop: ALL`):
- **`frontier`** работает в едином сетевом неймспейсе с HAProxy (`network_mode: "service:haproxy"`, только `CAP_NET_ADMIN` и `CAP_NET_RAW`), управляет собственной таблицей `table ip/ip6 frontier` (никогда не вызывая `flush ruleset`) и пишет атомарно ротируемые сегменты `seg-*.jsonl` / `dec-*.jsonl`.
- **`frontier-analytics`** (`0` Linux capabilities) по `High-Water Mark` читает только запечатанные сегменты, обогащает IP через локальные базы MaxMind `.mmdb` (`ASN`, `Country`, родительский `BGP`-супернет), загружает блоки в **ClickHouse (`:9000` Native TCP)**, декодирует режимы провайдеров `HMM + Viterbi`, формирует 3-уровневый ансамблевый `playbook.json` (с FNV-1a ротацией гибридных компаньонов по независимым `ASN` и обязательной инъекцией профильного гибрида режима Витерби) и регламентно переобучает антимонокультурно регуляризованную `Int8`-нейросеть (`neural-model.json`).
- **`frontier-web`** (`0` Linux capabilities) выступает защищённым **OIDC (PKCE S256) / HS256 JWT + 4-уровневым RBAC (`admin` / `editor` / `viewer` / `none`)** BFF-контроллером со 100% оффлайн `.mmdb` GeoIP (`mtime` hot-reload), `SSE`-стримом и автовыбором локали `EN` / `RU` по региону браузера (`EN` по умолчанию).
- **`frontier-mcp`** (`0` Linux capabilities) предоставляет строго **Read-Only** сервис Model Context Protocol (`Streamable HTTP` `POST /mcp` на `:9920` + `--stdio`): 9 `readOnlyHint: true` инструментов (включая автоматический root-cause анализ инцидентов и таймлайн деградаций), 4 промпта, 3 ресурса, автоотделение абонентского `Win-Rate` от шума сканеров, расчёт дельт между проверками и прогрессивная блокировка IP при подборе токена (`AuthBruteForceGuard`, `HTTP 429` + `Retry-After`).

![Общая топология компонентов и пакетный тракт Frontier v1.4.0](docs/assets/arch-01-system-topology.ru.png)

```mermaid
flowchart LR
    Client["Клиент (Браузер / iOS / Android / Desktop)"]
    Transit["Публичный транзитный канал (Middlebox / PEP / Сканеры)"]
    Nft["nftables: table ip/ip6 frontier"]
    FastPath["Ядерный Fast-Path (ct mark 0x40000)"]
    NFQ["Frontier Engine (NFQUEUE 200 + SOCK_RAW · 32 профиля + Int8 ML)"]
    HAP["HAProxy 3.2 (L4 SNI + L7 SSL H2 / RFC 8441 + QUIC)"]
    Spool["Сегменты seg-*.jsonl & dec-*.jsonl"]
    Analytics["frontier-analytics (:9910 · HWM + Viterbi + Int8 Trainer)"]
    CH["ClickHouse (:9000 Native TCP + Hourly Rollup)"]
    Web["frontier-web (:9900 · OIDC PKCE + 4-Tier RBAC + SSE · EN/RU)"]
    MCP["frontier-mcp (:9920 Streamable HTTP + stdio · Read-Only + 429 Guard)"]

    Client <-->|"TLS 1.3 / H2 / QUIC"| Transit
    Transit <--> Nft
    Nft <-->|"Верифицированные потоки"| FastPath
    FastPath <--> HAP
    Nft <-->|"Рукопожатия + первые 64/128 КиБ + FIN/SYN/RST"| NFQ
    NFQ <--> HAP
    NFQ -->|"Zero-Alloc Spool"| Spool
    Spool -->|"Только закрытые сегменты"| Analytics
    Analytics <-->|"Native Block TCP"| CH
    Analytics -->|"PUT /playbook & /neural-model (Ансамбли + Int8 Seqlock)"| NFQ
    Web <-->|":9104"| NFQ
    Web <-->|":9910 (Query-Driven)"| Analytics
    MCP -->|"GET :9104 (Read-Only)"| NFQ
    MCP -->|"GET + POST /query :9910 (Read-Only)"| Analytics
```

### Конвейер цепочек `nftables` (`src/nft.rs`)

| Цепочка и хук | Приоритет | Назначение |
| :--- | :--- | :--- |
| `prerouting_raw` (`prerouting`) | `raw (-300)` | До создания записи `conntrack` отбрасывает заблокированные хосты/подсети (`@ban_ips`, `@ban_cidrs`) и ограничивает `SYN`-флуд (`@syn_meter`: `300/min`, `burst 60`). |
| `output_predefrag` (`output`) | `-401` | Перехватывает исходящие сегменты `SOCK_RAW` с меткой `fwmark = 0x40000000` **до ядерной дефрагментации IP** и ставит им `notrack`, исключая петли и конфликты с `conntrack`. |
| `input_mangle` / `output_mangle` / `forward_mangle` | `mangle (-150)` | Пропускает напрямую VPN-трафик (`wg*`, `tailscale*`, `10.0.0.0/8`, `100.64.0.0/10`, `172.28.0.0/16`) и чистые `ACK`-пакеты fast-path потоков (`ct mark & 0x40000 != 0`), при `long_session_drift_enabled: true` сохраняет супервизию длинных (`10+ мин`) сессий через zero-copy coasting + динамические импульсы ре-морфинга (либо отсечку `ct packets >= 448`), а фазу рукопожатия и **все пакеты с флагами `FIN/SYN/RST`** направляет в `NFQUEUE 200`. |
| `*_post` (`input` / `output` / `forward`) | `-149` | Побитово сохраняет метку быстрого пути в `conntrack` (`ct mark set ct mark \| 0x40000`), не затирая соседние биты `fwmark` маршрутизации хоста. |

---

## 2. 32 профиля шейпинга L3/L4 (`S1–S12` + 4 якоря + 16 генеративных 4-фазных гибридов), динамический дрейф длинных сессий, `Int8 ML` и граф каузальной эскалации

![Онлайн-нейросеть Int8 NeuralEngine и синтез гибридов](docs/assets/arch-02-ml-neural-engine.ru.png)

В `src/polymorph.rs` реализовано 12 ортогональных базовых профилей (`S1–S12`) и 4-фазная композитная декомпозиция тракта (`HybridProfile(u32)`: `Фаза I Inbound SYN+ACK/ClientHello`, `Фаза II ServerHello + CCS`, `Фаза III Decoy/Control`, `Фаза IV Post-Handshake Burst & Dynamic Drift`), объединяющая `4` топологических статических якоря (`hybrid_pep_morph`, `hybrid_ix_guillotine`, `hybrid_bng_wide_psd`, `hybrid_pep_psd`) и `16` динамически порождаемых **генеративных 4-фазных гибридов (`gen_<p1>_<p2>_<d>_<p4>`)** с Champion/Challenger Wilson-LCB элитизмом, режим **`PsdHistogramMorph` (`psd`)** тримодального CDN/HTTP-2 шейпинга распределения размеров пакетов (`0` изменений AEAD-шифротекста), режим **`InorderJitterMorph` (`ijm`)** строго восходящего `TCP SEQ` для `Split-TCP PEP`, **динамический апериодический дрейф длинных (`10+ мин`) сессий** (межсессионный дрейф Вейля + нестационарные эпохи `9..42 КиБ` / `4.2..26.8 с` + двухфазный автомат `ActiveMorph <-> Coasting`), потоковое дочитывание многосегментных постквантовых `ClientHello` (`32 Б` стековая склейка `ALPN h2` / `TLS ECH` / `JA4`) и динамические `MicroKnobs(u64)`, оцениваемые за `< 140 нс` в `src/neural.rs` (`Int8 Residual MLP`, `38` выходов, 4-банковый lock-free `seqlock`, `0` `unsafe`, `0` аллокаций в куче):
- **Базовые out-of-order и SACK-профили (`S1–S4`)**: `single_hole`, `disorder_reverse`, `dual_hole`, `multi_slice`.
- **Структурные TLS- и тайминг-профили (`S5–S8`)**:
  - `S5: record_guillotine` — нарезает коалесцированный полёт `ServerHello + CCS + EncryptedExtensions + Certificate` строго по `5 Б` заголовкам каждой TLS-записи в шахматном порядке;
  - `S6: paced_checkerboard` — чёт/нечет чередование с RTT-адаптивным `MicroPacer` на фазе пост-хендшейка;
  - `S7: paws_teardown` — каждые `4 КиБ` инжектирует Full-TTL `RFC 7323 PAWS` (`TSval - 2^30`) TLS-Alert `close_notify`, сбрасывающий внешние stateful-трекеры сессии и безопасно игнорируемый ядром клиента как устаревший по timestamp;
  - `S8: window_cascade` — 3-ступенчатый каскад TCP-окна с нулевыми потерями.
- **Специализированные профили под пограничные топологии (`S9–S12`)**:
  - `S9: decoy_free_microslice` — `0` контрольных TTL/PAWS-приманок (`uses_decoys() == false`), узкое окно `6..12 Б` и восходящая микро-нарезка для коротких IX/ECMP-маршрутов;
  - `S10: ccs_ack_gate` — широкое CPE-совместимое окно `32..64 Б`, немедленная отправка `ServerHello` с `PSH` и удержание хвоста `CCS + Certificate` за RTT-барьером (`4.5..18 мс`) в `MicroPacer`;
  - `S11: jitter_frame_morph` — апериодическая нарезка по простым числам (`83, 251, 139, 397, 193, 521, 317, 109 ± 7 Б`) с джиттером против пост-хендшейк ограничений и статистических классификаторов длин кадров;
  - `S12: inorder_record_step` — **100% строгий In-Order** (`0` SACK-дыр, `0` реверса, `0` обманок) по `5 Б` заголовкам TLS Record для операторских `Gi-LAN SYN-Proxy / Split-TCP / LTE-PEP` прокси.

### Каузальный граф эскалации (`causal_fallback_chain` / `escalate_causally`)
При срабатывании детектора сбоя ядро не выбирает следующий профиль наугад, а накладывает 6-часовой битовый карантин `u16` на весь несовместимый класс и переходит по цепочке контрмер:
- **Стагнация SACK (`H4`) / операторский Split-TCP PEP (`H12`)** -> вето на SACK-дыры / out-of-order -> переход `S12: inorder_record_step -> S8: window_cascade -> S9: decoy_free_microslice` (с прозрачной поддержкой легитимной передачи сокета `TTL 255 -> 64` на мобильных Gi-LAN SYN-Proxy).
- **Перелёт контрольного TTL-сегмента до клиента (`H14`)** -> флаг `decoy_suppressed` (24ч) + вето на приманочные профили -> переход `S9: decoy_free_microslice -> S12: inorder_record_step -> S8: window_cascade`.
- **Инжекции `RST` (`H2`), `FIN` (`H6`) или скрытая транзитная инъекция поддельного редиректа / MITM-ответа `ACK > SND.NXT` (`H16`)** -> переход `S7: paws_teardown -> S5: record_guillotine -> S10: ccs_ack_gate -> S6: paced_checkerboard`.
- **Байтовый порог заморозки потока `16–24 КиБ` (`H7`) или зажатие `TCP Window rwnd` (`H15`)** -> активация `128K Boost` -> переход `S11: jitter_frame_morph -> S6: paced_checkerboard -> S7: paws_teardown`.
- **Фильтрация узкого окна `SYN+ACK` (`H3`)** -> подъём минимального пола `SYN+ACK win >= 64 Б` -> переход `S10: ccs_ack_gate -> S8: window_cascade`.

---

## 3. Двухконтурное обучение: оперативный рефлекс (`dec`) и 3-уровневый Cross-ASN Playbook

![Региональный декодер режимов операторов HMM + Viterbi](docs/assets/arch-03-hmm-viterbi.ru.png)

![Конвейер аналитики, Кросс-ASN волн и 3-уровневого Playbook](docs/assets/arch-04-analytics-playbook.ru.png)

Архитектура разделяет быстрый локальный контур в ядре и длинный межоператорский контур в ClickHouse:

1. **Контур 1 — Автономный рефлекс ядра (`reflex-state.json`, миллисекунды, работает даже без аналитики)**:
   - Хранит профили `/24` IPv4 и `/48` IPv6 (`72ч` retention, `12ч` период полураспада весов UCB1, `6ч` локальный карантин `local_veto_mask`, `24ч` флаги `128K Boost` / `PEP` / `NO-DECOY`), дедуплицирует параллельные всплески сокетов браузера (`250 мс` защита каузального перехода) и журналирует каждое переключение в `dec-*.jsonl`.
2. **Контур 2 — 3-уровневый Cross-ASN Playbook (`playbook.json`, синтезируется `frontier-analytics`)**:
   - **Уровень 1 (`subnet_24` / `operator_pin`)**: точные правила `/24`, `/48` и бессрочные ручные `/32` пины.
   - **Уровень 2 (`bgp_umbrella`)**: родительский BGP-префикс оператора (`/12..23` из `asn.mmdb`), объединяющий статистику разрозненных мобильных `/24` CGNAT-пулов — новая `/24` известного оператора сразу наследует рабочий профиль своей AS через Longest Prefix Match.
   - **Уровень 3 (`global_preferred_strategy` + `global_allowed_mask`)**: Cross-ASN консенсус по всем `32` профилям (с подавлением эхо-камеры микро-ASN `< min_samples`, автоприменением `ANTI_FREEZE_MASK = 0x0FF8` при межсетевых заморозках и полным 4-фазным `HybridProfile` во `frontier`) для прогрева ранее не встречавшихся `AS` с `Phase IV PSD`-защитой с первого пакета.
   - **Сохранение остаточного TTL правил**: при регламентном `Auto-Sync` неизменившиеся правила сохраняют исходный `expires_unix_ms` и корректно истекают через `48ч` без бесконечного продления неактивных подсетей.
3. **Бесконфликтный 4-уровневый приоритет в `HeuristicsEngine`**:
   $$\text{Operator Pin} \succ \text{Local 6h Veto / Causal Override (Reflex)} \succ \text{Playbook LPM (/24} \to \text{BGP} \to \text{Global)} \succ \text{12-Arm UCB1}$$

---

## 4. 24 детектора аномалий, спуфинга и сканеров (`H1–H24`), 4-уровневая стратификация QUIC и ядерный щит `nftables`

- **Целостность рукопожатий и активных туннелей (`H2`, `H3`, `H4`, `H6`, `H7`, `H10`, `H11`, `H12`, `H14`, `H15`, `H16`, `H21`)**:
  - `ShardedRstGuardTable` (`1ч`) отбрасывает спуфнутые `RST` и `FIN/TSopt` на всём протяжении жизни fast-path сессии, разделяя ранние пост-хендшейк срывы (`<= 10 с`) и поздние спасения живых туннелей (`> 10 с`) без ложного штрафования успешного профиля, а также исключая пустые 0-байтовые `TCP Preconnect` сокеты браузеров.
  - `H14` фиксирует валидный клиентский `RST` в окне `(3 * RTT).clamp(45, 550) мс` после отправки контрольного TTL-сегмента и отключает обманки на коротком маршруте; **`H21`** детектирует транзитное повреждение `ServerHello` с открытым `Fatal TLS Alert` (`0x15, Level=2`), игнорируя штатные `close_notify` / `user_canceled`.
  - `H15` выявляет скрытое зажатие приёмного окна `eff_rwnd <= 256 Б` на двух подряд `ACK` при согласованном `SYN wscale >= 6`.
  - `H16` на фазе рукопожатия фиксирует `client ACK` строго впереди монотонного `server_max_snd_nxt` (`1..=32768 Б`), детектируя скрытую транзитную инъекцию поддельного редиректа / MITM-ответа (`HTTP 302` / `TLS Alert`) даже без единого `RST`.
  - **4-уровневая стратификация `QUIC / UDP :443`**: маршрутизирует `QUIC` по ASN/BGP/`/24` через `passthrough` (`0` обманок на чистой оптике/IX и маршрутах `H14`), `standard_decoy`, `multi_decoy` (`Version Negotiation` + `GREASE Initial`) и `fast_fallback_tcp` (`0 мс` `ICMP Port Unreachable` с RFC 9000 §8.1 `>= 1200 Б` анти-амплификацией и lock-free token bucket).
- **Анти-сканерный радар и Zero-FP изоляция зондов (`H1`, `H5`, `H8`, `H9`, `H13`, `H17`, `H18`, `H19`, `H20`, `H22`, `H23`, `H24`)**:
  - `H8` (16-шардовый фильтр `ClientHello.Random`), `H9` (`SYN OS != TLS JA4`), **`H17`** (коррелятор доразведки `<= 15 с`), **`H19`** (синтетические TLV-опции `SYN` со спасением браузеров по `JA4`), **`H20`** (`SYN Win == 0` / узкое окно без `WSopt`), **`H22`** (32-шардовый трекер split-stack передачи сокета `SYN -> ClientHello` и метронома `SYN`) и **`H23`** (однопакетное противоречие стека ядра ОС) бесшумно изолируют зонды с `0%` ложных срабатываний на абонентах.
  - `H13` с первого пакета банит stateless raw-SYN сканеры (`masscan` / `zmap` и облачных Windows-ботов по `ΔTTL = +191 / +127 / -63`), **`H18`** изолирует капельные (drip/slowloris) TLS-сканеры под защитой двухфакторного **CGNAT-иммунитета**, а **`H24`** отсекает укороченные зонды `QUIC Client Initial` (`< 1200 Б` / `CID > 20`) без ложного открытия `H11`.

---

## 5. Итоговый аудит качества, безопасности и покрытия (`v1.4.0`)

- **Форматирование и строгий Clippy (`-D warnings`)**: **`0` предупреждений** во всех четырёх крейтах (`frontier`, `frontier-analytics`, `frontier-web`, `frontier-mcp`), проверены `node --check static/app.js`, 100% полнота словарей локализации `EN`/`RU`, 4-уровневый RBAC (`admin` / `editor` / `viewer` / `none`), защита от SSRF/PROXY/OIDC-спуфинга, прогрессивная блокировка брутфорса MCP (`HTTP 429` + `Retry-After`) + 9 форензик-инструментов, генеративные 4-фазные гибриды + Lossless `PSD`-шейпинг + Cross-ASN корреляция + Adversarial Simulation и JSON-схема дашборда Grafana.
- **Hot-Path Zero-Alloc бенчмарк (`tests/zero_alloc_and_perf.rs`, `--release`)**: строго **`0` аллокаций в куче** на пакетном тракте.
- **Покрытие кода тестами (`cargo llvm-cov --summary-only --fail-under-lines 90`)**:
  - **`frontier`**: **`>= 91.3%` Lines**
  - **`frontier-analytics`**: **`>= 90.7%` Lines**
  - **`frontier-mcp`**: **`>= 90.7%` Lines**
  - **`frontier-web`**: **`>= 90.5%` Lines**
