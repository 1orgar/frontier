# Frontier Web v1.4.0 (`frontier-web`)

> **Язык:** [English](README.md) · **Русский**

Адаптивная десктопная и мобильная (PWA) веб-консоль мониторинга сетевого периметра и устойчивости к транзитным middlebox-узлам, сборщик временных рядов телеметрии, 100% оффлайн `.mmdb` GeoIP/ASN-обогатитель, `SSE`-поток и **OIDC (PKCE S256) / HS256 JWT + 4-уровневый RBAC (`admin` / `editor` / `viewer` / `none`)** BFF-контроллер для **Frontier** и **Frontier Analytics** на чистом **Rust** (`0` внешних крипто-зависимостей, `0` npm/frontend-фреймворков).

| Вход по OIDC / SSO (`Authorization Code + PKCE S256`) | Главная панель (`32` профиля, `24` детектора, осциллограммы) |
| :---: | :---: |
| ![OIDC SSO Login](../docs/assets/ui-login.png) | ![Overview](../docs/assets/ui-overview.png) |

---

## Ключевые возможности (`v1.4.0`)

- **Двуязычная локализация `EN` / `RU` по региону браузера (`EN` по умолчанию)**:
  - По умолчанию интерфейс открывается на английском языке (`EN`) и автоматически включает русский язык (`RU`), если основная локаль или регион браузера — русский (`ru`, `ru-RU`, `-RU`), с мгновенным переключателем `EN` / `RU` в шапке и сохранением выбора в `localStorage`.
- **OIDC / SSO (`Authorization Code + PKCE S256`), 4-уровневый RBAC и собственная криптография (`src/oidc.rs`, `src/crypto.rs`, `src/auth.rs`)**:
  - Нативная поддержка OpenID Connect Discovery (`.well-known/openid-configuration`), `PKCE S256`, проверки `state` / `nonce`, `client_secret_basic` / `post` / `none`, фильтрации по ролям/пользователям (`FRONTIER_WEB_OIDC_ALLOWED_ROLES` / `ALLOWED_USERS`), RP-Initiated Logout и отключения локального пароля (`FRONTIER_WEB_LOCAL_AUTH=false`).
  - **4-уровневый RBAC (`admin` / `editor` / `viewer` / `none`)**: маппинг ролей IdP (`admin`/`frontier-admin`, `editor`/`frontier-editor`, `viewer`/`frontier-viewer`), заглушка «Нет доступа» (`HTTP 403`) с выходом из SSO для аккаунтов без роли, проверка прав на уровне маршрутов и отдельных полей `PATCH /api/config`, реактивное скрытие/блокировка кнопок управления в UI.
  - Zero-dependency реализация `SHA-256`, `HMAC-SHA256`, `PBKDF2-HMAC-SHA256` и **RFC 7519 HS256 JWT** с серверным отзывом `jti`, CSRF-защитой (`X-Frontier-Web`), проверкой доверенных реверс-прокси (`FRONTIER_WEB_TRUSTED_PROXIES`) и защитой от брутфорса.
- **100% оффлайн `.mmdb` GeoIP (`mtime` Hot-Reload) и `SSE`-поток (`src/geoip.rs`, `src/server.rs`, `src/collector.rs`)**:
  - Определяет `ASN`, родительский `BGP`-префикс и страну на 100% оффлайн из локальных `.mmdb` (`0` внешних HTTP-запросов) и пушит живую телеметрию по неблокирующему `Server-Sent Events` (`GET /api/events/stream`).
  - Часовой кольцевой буфер (`1800` точек с шагом `2 с`, опциональное сохранение на диск `FRONTIER_WEB_TIMESERIES_PATH`) с фильтрацией серий по клику на легенду в стиле Grafana (`solo` и `Cmd/Ctrl + Click`) и кнопкой живой паузы `Live 2s`.
- **6 рабочих разделов оператора**:
  1. **Обзор**: 6 KPI-карточек, двухканальные осциллограммы, матрица `SNI`, распределение **32 профилей шейпинга (`S1–S12` + 4 якоря + 16 генеративных 4-фазных гибридов с формулами фаз)**, все **24 детектора (`H1–H24`)** и таблица подсетей `/24 & /48` с бейджами `active_hybrid`, раскрытием в реальные IP, страну/флаг, провайдера и быстрым переходом в Playbook / Аналитику.
  2. **Рентген (`Packet X-Ray`)**: побайтовая шкала нарезки последних 32 TCP/TLS и UDP/QUIC рукопожатий (`SYN+ACK win`, `SNI`, контрольные `TTL+PAWS` сегменты, `MicroPacer`, `JA4`, `ECH`).
  3. **Аналитика (условный раздел при подключённом `frontier-analytics`)**: три архитектурные вкладки (`📊 Срез и Дашборд` с режимами **`HMM + Viterbi`**, `🧠 Playbook стратегий` с ансамблями `Top-5 + Canary`, 4 уровнями QUIC, `MicroKnobs` и управлением **онлайн-моделью `Int8 Residual NeuralEngine`**, `🔬 Паспорта и журнал dec`), `0` фоновых запросов к ClickHouse, экспорт CSV/JSONL.
  4. **Защита**: ручная и пакетная блокировка IP/CIDR в `@ban_ips` / `@ban_cidrs` (с двухшаговым подтверждением опасных действий), пресет 23 CIDR глобальных сканеров, настройка страйков (включая `H13` и `H18`) и радар сканеров.
  5. **Параметры**: горячая RAM-калибровка (`⚡ RAM-ПАТЧ АКТИВЕН` + нижняя панель несохранённых изменений), управление пулом 12 профилей, динамическим дрейфом длинных (`10+ мин`) сессий (`long_session_drift_enabled`), QUIC, форензикой, алертами и экспорт готового `frontier.yaml`.
  6. **Журнал**: объединённый поток событий периметра, аномалий и аудита с копированием IP/CIDR в 1 клик и экспортом JSON.

---

## Переменные окружения

| Переменная | По умолчанию | Описание |
| :--- | :--- | :--- |
| `FRONTIER_WEB_LISTEN` | `0.0.0.0:9900` | Адрес и порт веб-интерфейса |
| `FRONTIER_API_URL` | `http://172.28.0.10:9104` | Внутренний URL API ядра `frontier` |
| `FRONTIER_API_TOKEN` | — | Секретный Bearer-токен для запросов BFF -> `frontier` |
| `FRONTIER_ANALYTICS_URL` | — | Опциональный URL `frontier-analytics` (`http://172.28.0.13:9910`); если пусто — раздел «Аналитика» скрыт |
| `FRONTIER_ANALYTICS_TOKEN` | — | Bearer-токен для запросов BFF -> `frontier-analytics` |
| `FRONTIER_WEB_LOCAL_AUTH` | `true` | Разрешить локальный вход по логину/паролю (`false` = только OIDC SSO) |
| `FRONTIER_WEB_USER` | `admin` | Логин локального администратора |
| `FRONTIER_WEB_PASSWORD` | `frontier-admin` | Пароль локального администратора |
| `FRONTIER_WEB_JWT_SECRET` | случайный 256-бит ключ | Секрет подписи JWT (`HS256`, рекомендуется `>= 32` символов) |
| `FRONTIER_WEB_JWT_TTL_SECS` | `43200` (`12 ч`) | Срок действия JWT-сессии |
| `FRONTIER_WEB_OIDC_ISSUER` | — | URL OIDC Issuer (напр. `https://auth.example.com`) |
| `FRONTIER_WEB_OIDC_CLIENT_ID` | — | `client_id` OIDC-приложения |
| `FRONTIER_WEB_OIDC_CLIENT_SECRET` | — | Опциональный `client_secret` (не требуется для Public PKCE клиента) |
| `FRONTIER_WEB_OIDC_REDIRECT_URI` | авто из `Host` | Явный Redirect URI (`/api/auth/oidc/callback`) |
| `FRONTIER_WEB_OIDC_POST_LOGOUT_REDIRECT_URI` | — | URL возврата после RP-Initiated Logout |
| `FRONTIER_WEB_OIDC_ALLOWED_ROLES` | — | CSV-список разрешённых ролей OIDC (пусто = любой аутентифицированный пользователь IdP) |
| `FRONTIER_WEB_OIDC_ALLOWED_USERS` | — | CSV-список разрешённых email / username / `sub` |
| `FRONTIER_WEB_TRUSTED_PROXIES` | loopback + `172.16.0.0/12` | CSV-список CIDR доверенных реверс-прокси для `X-Forwarded-For` / `X-Forwarded-Proto` |
| `GEOIP_ASN_MMDB_PATH` | `/var/lib/frontier/geoip/asn.mmdb` | Путь к оффлайн базе ASN `.mmdb` (авто-перезагрузка по `mtime`) |
| `GEOIP_COUNTRY_MMDB_PATH` | `/var/lib/frontier/geoip/country.mmdb` | Путь к оффлайн базе стран `.mmdb` (авто-перезагрузка по `mtime`) |
| `FRONTIER_WEB_TIMESERIES_PATH` | — | Опциональный путь JSON-файла для сохранения часовой осциллограммы между рестартами |
| `FRONTIER_WEB_POLL_MS` | `2000` | Интервал опроса `frontier` (мс, минимум `250`) |
| `FRONTIER_WEB_LOG_LEVEL` | `info` | Уровень логирования (`trace`, `debug`, `info`, `warn`, `error`) |

---

## Проверка качества и покрытия тестами (`>= 90%`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
node --check static/app.js
cargo llvm-cov --summary-only --fail-under-lines 90
```
