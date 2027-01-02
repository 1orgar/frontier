# Step-by-Step Deployment Guide: Frontier v1.4.0 with HAProxy 3.2, ClickHouse, MCP & Docker Compose

> **Language:** **English** · [Русский](INSTALL_HAPROXY_DOCKER.ru.md)

This guide walks through deploying the full **Frontier + HAProxy 3.2 + Frontier Analytics + Frontier Web + Frontier MCP** stack for active L3/L4 network perimeter defense, **32-profile hybrid ensemble middlebox resilience**, and transport session integrity on a single public `:443` endpoint (`TCP` + `UDP/QUIC`).

Architecture overview:
- **`haproxy`** (`172.28.0.10`) terminates or routes external `:443/tcp` and `:443/udp` traffic:
  - **L4 (`mode tcp`)**: inspects `TLS SNI` without decrypting raw TLS passthrough services (`example.com -> tls-service:443`) and external web gateways;
  - **L7 (`mode http` over internal Linux abstract socket `abns@haproxy-h2-ws` + `quic4@*:443`)**: terminates TLS 1.3, multiplexes WebSockets inside **HTTP/2 (`RFC 8441 Extended CONNECT`)**, and serves **HTTP/3 (QUIC)**.
- **`frontier`** shares HAProxy's network namespace (`network_mode: "service:haproxy"`), manages an isolated `nftables` table (`table ip frontier` **without touching the host's global ruleset**), drops scanners pre-`conntrack`, orchestrates **32 L3/L4 traffic shaping profiles (`S1–S12` + 4 anchors + 16 generative 4-phase hybrids)** with a Causal Escalation DAG, **dynamic `10+ min` long-session drift (`ActiveMorph <-> Coasting`)**, **multi-segment post-quantum `ClientHello` tail continuation**, **4-tier QUIC stratification**, **Zero-Alloc `Int8 Residual NeuralEngine`**, and **24 transport anomaly detectors (`H1–H24`)**, offloads verified streams to the kernel fast-path (`ct mark |= 0x40000`), and spools forensic segments `seg-*.jsonl` / `dec-*.jsonl`.
- **`frontier-analytics`** (`172.28.0.13:9910`, optional) ingests sealed segments by `HWM` into **ClickHouse Native TCP (`:9000`)**, enriches IPs offline via `.mmdb` databases (`ASN`, country, parent `BGP` prefix), decodes **`HMM + Viterbi`** carrier regimes, synthesizes the **3-Level Weighted Ensemble Strategy Playbook**, and automatically retrains/pushes `Int8` neural weights.
- **`frontier-web`** (`172.28.0.12`, bound to `127.0.0.1:9900`) provides the **OIDC (PKCE S256) / HS256 JWT + 4-Tier RBAC (`admin` / `editor` / `viewer` / `none`)** operator console (Retina oscilloscopes over `SSE`, Packet X-Ray, ClickHouse Analytics + Playbook + ML, Kernel Shield, and hot RAM calibration) with 100% offline `.mmdb` GeoIP and automatic browser-region **`EN` / `RU` localization (`EN` default)**.
- **`frontier-mcp`** (`172.28.0.14`, bound to `127.0.0.1:9920`, optional) provides the **Read-Only Model Context Protocol (`Streamable HTTP` `POST /mcp` + `--stdio`)** server for AI assistants (9 `readOnlyHint: true` tools, 4 prompts, 3 resources) with automatic Subscriber-vs-Scanner Win-Rate separation, automated carrier root-cause diagnosis, check-to-check telemetry deltas, and progressive IP brute-force lockout (`HTTP 429` + `Retry-After`).

---

## 1. Host Prerequisites

1. **Linux Kernel & Netfilter Modules**: `Linux 5.10+` (`Ubuntu 22.04/24.04`, `Debian 12+`, `Rocky/Alma 9+`) with Netfilter modules loaded:
   ```bash
   sudo modprobe nf_tables nf_conntrack nfnetlink_queue
   ```
   Persist module loading across reboots:
   ```bash
   cat <<'EOF' | sudo tee /etc/modules-load.d/frontier.conf
   nf_tables
   nf_conntrack
   nfnetlink_queue
   EOF
   ```
2. **Docker Engine 24+ & Docker Compose v2**:
   ```bash
   docker --version && docker compose version
   ```
3. **TLS Certificate Bundle & Data Directories**:
   HAProxy expects a combined PEM file (`fullchain.pem + privkey.pem` at `deploy/certs/site.pem`), while offline MaxMind/DB-IP `.mmdb` databases (`asn.mmdb` and `country.mmdb`) reside in `deploy/frontier-data/geoip/`:
   ```bash
   mkdir -p deploy/certs deploy/frontier-data/geoip
   cat /etc/letsencrypt/live/example.com/fullchain.pem \
       /etc/letsencrypt/live/example.com/privkey.pem \
       > deploy/certs/site.pem
   chmod 600 deploy/certs/site.pem
   ```

---

## 2. ClickHouse Database Setup (for `frontier-analytics`)

If you enable retrospective analytics and the 3-Level Cross-ASN Playbook, create a dedicated database and user on your ClickHouse server (`frontier-analytics` runs idempotent DDL migrations for `forensic_events` and `strategy_decisions` automatically on startup):

```sql
CREATE DATABASE IF NOT EXISTS frontier;
CREATE USER IF NOT EXISTS frontier_app IDENTIFIED WITH sha256_password BY 'ChangeMe_ClickHouse_Password!';
GRANT SHOW TABLES, CREATE TABLE, ALTER TABLE, INSERT, SELECT, OPTIMIZE ON frontier.* TO frontier_app;
```

> If you do not use ClickHouse yet, leave `FRONTIER_ANALYTICS_URL=` empty in `.env` and start only `haproxy`, `frontier`, and `frontier-web` — the **Analytics** tab hides automatically while kernel reflex learning (`reflex-state.json`) continues operating autonomously.

---

## 3. Secrets & OIDC SSO Configuration (`deploy/.env`)

Enter `deploy/` and generate `.env`:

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

# Optional: OIDC SSO (Zitadel / Keycloak / Authentik — Authorization Code + PKCE S256)
# Set FRONTIER_WEB_LOCAL_AUTH=false to enforce SSO exclusively
FRONTIER_WEB_OIDC_ISSUER=
FRONTIER_WEB_OIDC_CLIENT_ID=
FRONTIER_WEB_OIDC_CLIENT_SECRET=
FRONTIER_WEB_OIDC_REDIRECT_URI=https://frontier.example.com/api/auth/oidc/callback

# ClickHouse Native TCP (:9000) Retrospective Analytics
FRONTIER_ANALYTICS_URL=http://172.28.0.13:9910
CLICKHOUSE_ADDR=clickhouse.internal:9000
CLICKHOUSE_DB=frontier
CLICKHOUSE_USER=frontier_app
CLICKHOUSE_PASSWORD=ChangeMe_ClickHouse_Password!
EOF
chmod 600 .env
```

---

## 4. Configure `deploy/frontier.yaml`

Copy the reference configuration template from the repository root into `deploy/frontier.yaml`:

```bash
cp ../config.example.yaml ./frontier.yaml
```

Verify three essential sections in `deploy/frontier.yaml`:
1. **`targets.ips`** — internal IPv4 address of the `haproxy` container (`"172.28.0.10"` by default).
2. **`desync.sni_domains`, `bypass_sni_domains`, `enabled_strategies` (all 12 profiles `single_hole .. inorder_record_step`), and `ban.allowed_sni_suffixes`** — set your production domain names.
3. **`observability.api_token`** — set the `FRONTIER_API_TOKEN` value generated in `deploy/.env`.

---

## 5. Configure `deploy/haproxy.cfg` (Critical Compatibility Settings)

When adapting [`deploy/haproxy.cfg`](../deploy/haproxy.cfg) to your upstreams, preserve four required settings:
1. **`no option tcp-smart-accept`** on the public `:443` frontend — disables `TCP_DEFER_ACCEPT` so handshake `ACK / SACK` segments are processed without kernel delay.
2. **`tune.ssl.hard-maxrecord 2859`** in `global` — caps outbound TLS record sizes (~2 TCP MSS instead of `16 KiB`) for sub-MSS shaping compatibility.
3. **WebSocket Multiplexing over `HTTP/2` (`RFC 8441 Extended CONNECT`)** — keep `alpn h2,http/1.1`, `no option splice-auto`, and `proto h1 ws h1` on the application backend.
4. **Native `QUIC / HTTP/3` on `UDP :443`** — `bind quic4@*:443 ssl crt /usr/local/etc/haproxy/certs/ alpn h3 allow-0rtt`.

---

## 6. Build, Launch & Verify

```bash
docker compose up -d --build
```

### Post-Launch Verification Checklist
1. **All containers report `healthy`**:
   ```bash
   docker compose ps
   ```
2. **Health checks for `frontier`, `frontier-analytics`, and `frontier-mcp`**:
   ```bash
   curl -fsS http://127.0.0.1:9104/healthz | jq .
   docker exec frontier-analytics curl -fsS http://127.0.0.1:9910/healthz | jq .
   curl -fsS http://127.0.0.1:9920/healthz | jq .
   ```
3. **Verify isolated `table ip frontier` inside HAProxy's network namespace**:
   ```bash
   docker exec frontier nft list table ip frontier
   ```
   Confirm `prerouting_raw` (`@ban_ips`, `@ban_cidrs`, `@syn_meter`), `output_predefrag` (`fwmark 0x40000000 -> notrack`), and `input_mangle` / `output_mangle` (`ct packets >= 448 accept`, `NFQUEUE num 200 bypass`).
4. **Access the `frontier-web` Console**:
   Forward `127.0.0.1:9900` over SSH (or expose via a dedicated `bypass_sni_domains` vhost in HAProxy protected by OIDC SSO):
   ```bash
   ssh -L 9900:127.0.0.1:9900 user@your-server-ip
   ```

---

## 7. Hitless Reloads & Prometheus / Grafana Integration

- **Hitless `haproxy.cfg` reload with zero dropped connections**:
  ```bash
  docker exec haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg && \
  docker kill -s USR2 haproxy
  ```
- **Prometheus & Grafana**: scrape `:9104/metrics` with `Authorization: Bearer <FRONTIER_API_TOKEN>` and import [`deploy/grafana/frontier-dashboard.json`](../deploy/grafana/frontier-dashboard.json) (`v1.4.0`, covering all 32 profiles `S1–S12 + 4 anchors + 16 generative hybrids`, dynamic long-session drift, 4-tier QUIC, and 24 detectors `H1–H24`).
