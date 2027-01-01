# Frontier Web v1.4.0 (`frontier-web`)

> **Language:** **English** · [Русский](README.ru.md)

Responsive desktop & mobile (PWA) L3/L4 perimeter defense and middlebox resilience console, time-series telemetry collector, 100% offline `.mmdb` GeoIP/ASN resolver, live `SSE` stream, and **OIDC (PKCE S256) / HS256 JWT + 4-Tier RBAC (`admin` / `editor` / `viewer` / `none`)** BFF controller for **Frontier** and **Frontier Analytics**, written in pure **Rust** (`0` external crypto crates, `0` npm/frontend build dependencies).

| OIDC / SSO Login (`Authorization Code + PKCE S256`) | Overview Dashboard (`32` Profiles, `24` Detectors, Oscilloscopes) |
| :---: | :---: |
| ![OIDC SSO Login](../docs/assets/ui-login.png) | ![Overview](../docs/assets/ui-overview.png) |

---

## Key Capabilities (`v1.4.0`)

- **Browser-Region Aware `EN` / `RU` Localization (`EN` Default)**:
  - Defaults to **English (`EN`)** globally and automatically activates **Russian (`RU`)** when the browser's primary locale/region is Russian (`ru`, `ru-RU`, `-RU`), with an instant `EN` / `RU` toggle pill persisted in `localStorage`.
- **OIDC / SSO (`Authorization Code + PKCE S256`), 4-Tier RBAC & Zero-Dependency Cryptography (`src/oidc.rs`, `src/crypto.rs`, `src/auth.rs`)**:
  - Native OpenID Connect Discovery (`.well-known/openid-configuration`), `PKCE S256`, `state` / `nonce` verification, `client_secret_basic` / `post` / `none`, role/user allowlists (`FRONTIER_WEB_OIDC_ALLOWED_ROLES` / `ALLOWED_USERS`), RP-Initiated Logout, and SSO-only enforcement (`FRONTIER_WEB_LOCAL_AUTH=false`).
  - **4-Tier Role-Based Access Control (`admin` / `editor` / `viewer` / `none`)**: maps IdP role claims (`admin`/`frontier-admin`, `editor`/`frontier-editor`, `viewer`/`frontier-viewer`), shows an Access Restricted (`HTTP 403`) screen with Sign-Out for unroled SSO accounts, enforces route-level & field-level `PATCH /api/config` permissions, and reactively hides/disables mutation controls in the UI.
  - Built-in `SHA-256`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256`, and **RFC 7519 HS256 JWT** with server-side `jti` revocation, CSRF header verification (`X-Frontier-Web`), trusted reverse-proxy `X-Forwarded-*` validation (`FRONTIER_WEB_TRUSTED_PROXIES`), and bounded brute-force rate limiting.
- **100% Offline `.mmdb` GeoIP (`mtime` Hot-Reload) & Live `SSE` Telemetry (`src/geoip.rs`, `src/server.rs`, `src/collector.rs`)**:
  - Resolves `ASN`, carrier `BGP` prefix, and country 100% offline from local MaxMind/DB-IP `.mmdb` files (`0` external internet calls) and streams live snapshots over non-blocking `Server-Sent Events` (`GET /api/events/stream`).
  - 1-hour ring buffer (`1800` samples at `2 s` resolution, optional `FRONTIER_WEB_TIMESERIES_PATH` persistence) with Grafana-style legend series filtering (`solo` click and `Cmd/Ctrl + Click`) and `Live 2s` freeze toggle.
- **6 Operator Workspaces**:
  1. **Overview**: 6 KPI cards, dual-channel oscilloscopes, `TLS SNI` routing matrix, **32 L3/L4 shaping profiles (`S1–S12` + 4 anchors + 16 generative 4-phase hybrids with phase formulas)**, **24 transport anomaly detectors (`H1–H24`)**, and `/24 & /48` subnet tables (`active_hybrid` badges, client IPs, GeoIP flags, carrier ASNs, and 1-click Analytics / Playbook pin shortcuts).
  2. **Packet X-Ray**: byte-level handshake slice timeline for the latest 32 TCP/TLS and UDP/QUIC handshakes (`SYN+ACK win`, `SNI`, bounded-`TTL+PAWS` decoys, `MicroPacer`, `JA4`, `ECH`).
  3. **Analytics (conditional when `frontier-analytics` is configured)**: three architectural sub-views (`📊 Slice & Dashboard` with **`HMM + Viterbi` carrier transit regimes**, `🧠 Strategy Playbook` with Weighted `Top-5 + Canary` Ensembles, 4-Tier QUIC, `MicroKnobs` & **Online `Int8 Residual NeuralEngine`** training/push, `🔬 Passports & dec Journal`), `0` background ClickHouse queries, CSV/JSONL export.
  4. **Shield**: manual & batch IP/CIDR enforcement into `@ban_ips` / `@ban_cidrs` (with two-step confirmation for destructive actions), 23-CIDR global scanner preset, configurable auto-ban strike thresholds (`H13`, `H18`), and scanner radar.
  5. **Tuning**: hot RAM calibration (`⚡ RAM OVERRIDE ACTIVE` badge + unsaved-changes sticky bar), 12-profile pool toggles, dynamic `10+ min` long-session drift toggle (`long_session_drift_enabled`), QUIC shield settings, forensic spool rotation, incident webhooks, and `frontier.yaml` export.
  6. **Event Log**: unified perimeter, transport interference, and audit stream with 1-click IP/CIDR copy and JSON export.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FRONTIER_WEB_LISTEN` | `0.0.0.0:9900` | Listen address and port for the Web UI |
| `FRONTIER_API_URL` | `http://172.28.0.10:9104` | Internal control-plane URL of `frontier` |
| `FRONTIER_API_TOKEN` | — | Shared Bearer token for BFF -> `frontier` requests |
| `FRONTIER_ANALYTICS_URL` | — | Optional URL of `frontier-analytics` (`http://172.28.0.13:9910`); hides **Analytics** tab when empty |
| `FRONTIER_ANALYTICS_TOKEN` | — | Shared Bearer token for BFF -> `frontier-analytics` requests |
| `FRONTIER_WEB_LOCAL_AUTH` | `true` | Enable local username/password sign-in (`false` = OIDC SSO only) |
| `FRONTIER_WEB_USER` | `admin` | Local administrator username |
| `FRONTIER_WEB_PASSWORD` | `frontier-admin` | Local administrator password |
| `FRONTIER_WEB_JWT_SECRET` | random 256-bit key | `HS256` JWT signing secret (`>= 32` characters recommended) |
| `FRONTIER_WEB_JWT_TTL_SECS` | `43200` (`12 h`) | JWT session lifetime in seconds |
| `FRONTIER_WEB_OIDC_ISSUER` | — | OIDC Issuer URL (e.g. `https://auth.example.com`) |
| `FRONTIER_WEB_OIDC_CLIENT_ID` | — | OIDC application `client_id` |
| `FRONTIER_WEB_OIDC_CLIENT_SECRET` | — | Optional `client_secret` (omitted for public PKCE clients) |
| `FRONTIER_WEB_OIDC_REDIRECT_URI` | derived from `Host` | Explicit Redirect URI (`/api/auth/oidc/callback`) |
| `FRONTIER_WEB_OIDC_POST_LOGOUT_REDIRECT_URI` | — | Post-logout redirect URI after RP-Initiated Logout |
| `FRONTIER_WEB_OIDC_ALLOWED_ROLES` | — | Comma-separated allowed OIDC roles (empty = any authenticated IdP user) |
| `FRONTIER_WEB_OIDC_ALLOWED_USERS` | — | Comma-separated allowed email / username / `sub` identifiers |
| `FRONTIER_WEB_TRUSTED_PROXIES` | loopback + `172.16.0.0/12` | Comma-separated reverse-proxy CIDRs trusted for `X-Forwarded-For` / `X-Forwarded-Proto` |
| `GEOIP_ASN_MMDB_PATH` | `/var/lib/frontier/geoip/asn.mmdb` | Offline ASN `.mmdb` path (auto hot-reloaded on `mtime` change) |
| `GEOIP_COUNTRY_MMDB_PATH` | `/var/lib/frontier/geoip/country.mmdb` | Offline Country `.mmdb` path (auto hot-reloaded on `mtime` change) |
| `FRONTIER_WEB_TIMESERIES_PATH` | — | Optional JSON path to persist 1-hour oscilloscope history across restarts |
| `FRONTIER_WEB_POLL_MS` | `2000` | Upstream telemetry polling interval in ms (minimum `250`) |
| `FRONTIER_WEB_LOG_LEVEL` | `info` | Tracing log level (`trace`, `debug`, `info`, `warn`, `error`) |

---

## Quality & Coverage Gates (`>= 90%`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
node --check static/app.js
cargo llvm-cov --summary-only --fail-under-lines 90
```
