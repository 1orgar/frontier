# Пошаговое руководство: Установка Frontier v1.4.0 в связке с HAProxy 3.2, ClickHouse, MCP и Docker Compose

> **Язык:** [English](INSTALL_HAPROXY_DOCKER.md) · **Русский**

Это руководство описывает развёртывание полного стека **Frontier + HAProxy 3.2 + Frontier Analytics + Frontier Web + Frontier MCP** для активной защиты сетевого периметра, **32-профильной гибридной устойчивости к транзитным middlebox-узлам (L3/L4 Middlebox Resilience)** и обеспечения целостности транспортных сессий на едином публичном порту `:443` (`TCP` + `UDP/QUIC`).

В этой архитектуре:
- **`haproxy`** (`172.28.0.10`) принимает внешний трафик `:443/tcp` и `:443/udp`:
  - на уровне **L4 (`mode tcp`)** маршрутизирует по `TLS SNI` сквозные TLS-потоки (`example.com -> tls-service:443`) и внешние веб-шлюзы;
  - на уровне **L7 (`mode http` через внутренний Linux abstract socket `abns@haproxy-h2-ws` + `quic4@*:443`)** терминирует TLS 1.3, мультиплексирует WebSocket внутри **HTTP/2 (`RFC 8441 Extended CONNECT`)** и обслуживает **HTTP/3 (QUIC)**.
- **`frontier`** запускается в общем сетевом неймспейсе с HAProxy (`network_mode: "service:haproxy"`), управляет изолированной таблицей `nftables` (`table ip frontier`, **не затрагивая глобальный `ruleset` хоста**), отсекает сканеры до `conntrack`, управляет **32 профилями шейпинга трафика L3/L4 (`S1–S12` + 4 якоря + 16 генеративных 4-фазных гибридов)** с каузальным графом эскалации, **динамическим дрейфом длинных (`10+ мин`) сессий (`ActiveMorph <-> Coasting`)**, **потоковым дочитыванием многосегментных постквантовых `ClientHello`**, **4-уровневой стратификацией QUIC**, **Zero-Alloc `Int8 Residual NeuralEngine`** и **24 детекторами (`H1–H24`)**, переводит проверенные потоки в прямой ядерный fast-path (`ct mark |= 0x40000`) и пишет сегментированные логи `seg-*.jsonl` / `dec-*.jsonl`.
- **`frontier-analytics`** (`172.28.0.13:9910`, опционально) регламентно загружает запечатанные сегменты по `HWM` в **ClickHouse Native TCP (`:9000`)**, обогащает IP оффлайн-базами `.mmdb` (`ASN`, страна, родительский `BGP`-префикс), декодирует транзитные режимы **`HMM + Viterbi`**, синтезирует **3-уровневый ансамблевый Playbook** и автоматически дообучает `Int8`-нейросеть.
- **`frontier-web`** (`172.28.0.12`, порт `127.0.0.1:9900`) предоставляет защищённую **OIDC (PKCE S256) / HS256 JWT + 4-уровневый RBAC (`admin` / `editor` / `viewer` / `none`)** веб-консоль (осциллограммы через `SSE`, Packet X-Ray, ретроспективный раздел «Аналитика» + Playbook + ML, управление ядерным щитом и горячую RAM-калибровку) со 100% оффлайн `.mmdb` GeoIP и автовыбором локали **`EN` / `RU`** по региону браузера (`EN` по умолчанию).
- **`frontier-mcp`** (`172.28.0.14`, порт `127.0.0.1:9920`, опционально) предоставляет **Read-Only сервер Model Context Protocol (`Streamable HTTP` `POST /mcp` + `--stdio`)** для LLM-клиентов (9 `readOnlyHint: true` инструментов, 4 промпта, 3 ресурса) с автоотделением абонентского `Win-Rate` от сканеров, автоматическим root-cause разбором инцидентов, расчётом дельт между проверками и прогрессивной блокировкой IP при подборе токена (`HTTP 429` + `Retry-After`).

---

## 1. Требования к хосту

1. **ОС и ядро Linux**: `Linux 5.10+` (`Ubuntu 22.04/24.04`, `Debian 12+`, `Rocky/Alma 9+`) с активными модулями Netfilter:
   ```bash
   sudo modprobe nf_tables nf_conntrack nfnetlink_queue
   ```
   Автозагрузка модулей при старте системы:
   ```bash
   cat <<'EOF' | sudo tee /etc/modules-load.d/frontier.conf
   nf_tables
   nf_conntrack
   nfnetlink_queue
   EOF
   ```
2. **Docker Engine 24+ и Docker Compose v2**:
   ```bash
   docker --version && docker compose version
   ```
3. **TLS-сертификат и каталоги данных**:
   HAProxy использует совмещённый PEM-файл (`fullchain.pem + privkey.pem` в `deploy/certs/site.pem`), а оффлайн базы MaxMind/DB-IP `.mmdb` (`asn.mmdb` и `country.mmdb`) размещаются в `deploy/frontier-data/geoip/`:
   ```bash
   mkdir -p deploy/certs deploy/frontier-data/geoip
   cat /etc/letsencrypt/live/example.com/fullchain.pem \
       /etc/letsencrypt/live/example.com/privkey.pem \
       > deploy/certs/site.pem
   chmod 600 deploy/certs/site.pem
   ```

---

## 2. Подготовка базы ClickHouse (для `frontier-analytics`)

Если вы используете ретроспективную аналитику и 3-уровневый Cross-ASN Playbook, создайте на сервере ClickHouse базу и выделенного пользователя (схему таблиц `forensic_events` и `strategy_decisions` сервис `frontier-analytics` создаст и мигрирует автоматически при старте):

```sql
CREATE DATABASE IF NOT EXISTS frontier;
CREATE USER IF NOT EXISTS frontier_app IDENTIFIED WITH sha256_password BY 'ChangeMe_ClickHouse_Password!';
GRANT SHOW TABLES, CREATE TABLE, ALTER TABLE, INSERT, SELECT, OPTIMIZE ON frontier.* TO frontier_app;
```

> Если ClickHouse пока не используется, достаточно оставить `FRONTIER_ANALYTICS_URL=` пустым в `.env` и запускать только `haproxy`, `frontier` и `frontier-web` — вкладка «Аналитика» автоматически скроется, а оперативный рефлекс ядра (`reflex-state.json`) продолжит работать автономно.

---

## 3. Генерация секретов и настройка OIDC SSO (`deploy/.env`)

Перейдите в каталог `deploy/` и создайте `.env`:

```bash
cd deploy
cp .env.example .env

API_TOK="$(openssl rand -hex 32)"
JWT_SEC="$(openssl rand -hex 32)"

cat > .env <<EOF
FRONTIER_API_TOKEN=${API_TOK}
FRONTIER_WEB_JWT_SECRET=${JWT_SEC}
FRONTIER_WEB_USER=admin
FRONTIER_WEB_PASSWORD=ChangeMe_StrongPassword_2026!
FRONTIER_WEB_LOCAL_AUTH=true

# Опционально: OIDC SSO (Zitadel / Keycloak / Authentik — Authorization Code + PKCE S256)
# При переходе полностью на SSO установите FRONTIER_WEB_LOCAL_AUTH=false
FRONTIER_WEB_OIDC_ISSUER=
FRONTIER_WEB_OIDC_CLIENT_ID=
FRONTIER_WEB_OIDC_CLIENT_SECRET=
FRONTIER_WEB_OIDC_REDIRECT_URI=https://frontier.example.com/api/auth/oidc/callback

# Ретроспективная аналитика ClickHouse Native TCP (:9000)
FRONTIER_ANALYTICS_URL=http://172.28.0.13:9910
CLICKHOUSE_ADDR=clickhouse.internal:9000
CLICKHOUSE_DB=frontier
CLICKHOUSE_USER=frontier_app
CLICKHOUSE_PASSWORD=ChangeMe_ClickHouse_Password!
EOF
chmod 600 .env
```

---

## 4. Настройка `deploy/frontier.yaml`

Скопируйте эталонный шаблон конфигурации из корня репозитория в `deploy/frontier.yaml`:

```bash
cp ../config.example.yaml ./frontier.yaml
```

Проверьте три основных раздела в `deploy/frontier.yaml`:
1. **`targets.ips`** — внутренний IPv4 контейнера `haproxy` (по умолчанию `"172.28.0.10"`).
2. **`desync.sni_domains`, `bypass_sni_domains`, `enabled_strategies` (все 12 профилей `single_hole .. inorder_record_step`) и `ban.allowed_sni_suffixes`** — укажите ваши домены.
3. **`observability.api_token`** — подставьте значение `FRONTIER_API_TOKEN` из `deploy/.env`.

---

## 5. Настройка `deploy/haproxy.cfg` (критичные параметры совместимости)

При адаптации [`deploy/haproxy.cfg`](../deploy/haproxy.cfg) под свои апстримы сохраните 4 обязательных параметра:
1. **`no option tcp-smart-accept`** на входном фронтенде `:443` — отключает задержку `TCP_DEFER_ACCEPT` для мгновенной обработки `ACK / SACK`.
2. **`tune.ssl.hard-maxrecord 2859`** в секции `global` — ограничивает размер исходящих TLS-записей (~2 TCP MSS вместо `16 KiB`).
3. **Мультиплексирование WebSocket внутри `HTTP/2` (`RFC 8441 Extended CONNECT`)** — `alpn h2,http/1.1`, `no option splice-auto` и `proto h1 ws h1` на апстриме.
4. **Нативный `QUIC / HTTP/3` на `UDP :443`** — `bind quic4@*:443 ssl crt /usr/local/etc/haproxy/certs/ alpn h3 allow-0rtt`.

---

## 6. Сборка, запуск и диагностика

```bash
docker compose up -d --build
```

### Чек-лист проверки после старта
1. **Статус всех контейнеров (`healthy`)**:
   ```bash
   docker compose ps
   ```
2. **Проверка живости ядра `frontier`, аналитики `frontier-analytics` и `frontier-mcp`**:
   ```bash
   curl -fsS http://127.0.0.1:9104/healthz | jq .
   docker exec frontier-analytics curl -fsS http://127.0.0.1:9910/healthz | jq .
   curl -fsS http://127.0.0.1:9920/healthz | jq .
   ```
3. **Проверка изолированной таблицы `table ip frontier` внутри netns HAProxy**:
   ```bash
   docker exec frontier nft list table ip frontier
   ```
   Убедитесь в наличии цепочек `prerouting_raw` (`@ban_ips`, `@ban_cidrs`, `@syn_meter`), `output_predefrag` (`fwmark 0x40000000 -> notrack`) и `input_mangle` / `output_mangle` (`ct packets >= 448 accept`, `NFQUEUE num 200 bypass`).
4. **Доступ к веб-консоли `frontier-web`**:
   Пробросьте `127.0.0.1:9900` по SSH (или проксируйте через выделенный `bypass_sni_domains` домен в HAProxy с OIDC SSO):
   ```bash
   ssh -L 9900:127.0.0.1:9900 user@your-server-ip
   ```

---

## 7. Бесшовное обновление и подключение Prometheus / Grafana

- **Hitless reload `haproxy.cfg` без разрыва активных сессий**:
  ```bash
  docker exec haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg && \
  docker kill -s USR2 haproxy
  ```
- **Prometheus & Grafana**: добавьте scrape-таргет `:9104/metrics` с `Authorization: Bearer <FRONTIER_API_TOKEN>` и импортируйте дашборд [`deploy/grafana/frontier-dashboard.json`](../deploy/grafana/frontier-dashboard.json) (`v1.4.0`, все 32 профиля `S1–S12 + 4 якоря + 16 генеративных гибридов`, динамический дрейф длинных сессий, 4 уровня QUIC и 24 детектора `H1–H24`).
