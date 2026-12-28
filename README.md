<p align="center">
  <img src="docs/assets/social-preview.png" alt="Frontier v1.1.2 — Active L3/L4 Network Perimeter Defense, Middlebox Resilience & Transport Session Integrity Engine" width="100%" />
</p>

<h1 align="center">Frontier v1.1.2</h1>

<p align="center">
  <b>Active L3/L4 Network Perimeter Defense, 12-Profile Middlebox Resilience &amp; Transport Session Integrity Engine for HAProxy (<code>NFQUEUE</code> + <code>SOCK_RAW</code> + <code>nftables</code> + <code>QUIC / HTTP/3</code> + <code>ClickHouse Native TCP</code>)</b>
</p>

<p align="center">
  <b>English</b> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024_Edition-C8A468?style=flat-square&logo=rust" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/Hot--Path_Allocs-0_B_%2F_pkt-82C49C?style=flat-square" alt="Zero Alloc" />
  <img src="https://img.shields.io/badge/Shaping_Profiles-12_(UCB1_%2B_Causal_DAG)-E5CA97?style=flat-square" alt="12 Profiles" />
  <img src="https://img.shields.io/badge/Heuristics-H1..H18-C8A468?style=flat-square" alt="18 Heuristics" />
  <img src="https://img.shields.io/badge/Coverage_(llvm--cov)-92%25%2B_(3_crates)-82C49C?style=flat-square" alt="Coverage 92%+" />
  <img src="https://img.shields.io/badge/Dual--Stack-IPv4_%2B_IPv6_%2B_QUIC-A7B0C0?style=flat-square" alt="Dual Stack" />
</p>

---

**Frontier** is a high-performance server-side **L3/L4 network perimeter defense**, **middlebox resilience**, and **transport session integrity** engine written in **Rust**. It operates transparently in front of **HAProxy** (TLS 1.2/1.3, post-quantum `X25519MLKEM768`, `TLS ECH 0xfe0d`, WebSocket over RFC 8441 HTTP/2, pass-through TLS streams, and QUIC/HTTP/3) on a unified public port `:443` (`TCP` + `UDP`) without requiring client-side agents.

The stack is composed of three isolated pure-Rust microservices:
1. **`frontier` (data-plane engine, `:9104`)** — drops scanners and malformed probes in the Linux kernel **prior to `conntrack` state allocation**, orchestrates **12 adaptive L3/L4 shaping profiles (`S1–S12`)** with a deterministic Causal Escalation DAG and **18 transport anomaly detectors (`H1–H18`)** (**`0` heap allocations** on the hot packet path, `p50 ~ 417 ns`, `p99 ~ 2.4 µs`), hands verified connections over to the direct kernel **fast-path** (`ct_bypass_mark = 0x40000`) while maintaining a lifetime guard against forged `TCP RST / FIN` teardown packets, and writes segmented forensic passports (`seg-*.jsonl`) and reflex decisions (`dec-*.jsonl`).
2. **[`frontier-analytics`](frontier-analytics/) (optional retrospective analytics daemon, `:9910`)** — ingests sealed `seg` / `dec` segments by `High-Water Mark (HWM)` into **ClickHouse over binary Native TCP (`:9000`)** with offline MaxMind `.mmdb` enrichment (`ASN`, `Country`, and parent `BGP` supernet prefix), serves a Query-Driven investigation API (`0` background `SELECT` polling), and synthesizes a **3-Level Cross-ASN Strategy Playbook**.
3. **[`frontier-web`](frontier-web/) (control plane & BFF console, `:9900`)** — responsive desktop and mobile PWA console with **OIDC / SSO (`Authorization Code + PKCE S256`)** and `HS256 JWT`, automatic browser-locale detection (**`EN` default** + `RU`), real-time Retina oscillograms, byte-level `Packet X-Ray`, kernel firewall control, and conditional ClickHouse Analytics & Playbook views.

---

## Management Console `frontier-web` (`v1.1.2`)

| Node Overview, Real-Time Oscilloscope, 12 Profiles (`S1–S12`) & 18 Detectors (`H1–H18`) | Live Byte-Level Handshake Segmentation (`Packet X-Ray`) |
| :---: | :---: |
| ![Overview](docs/assets/ui-overview.png) | ![Packet X-Ray](docs/assets/ui-xray.png) |

| ClickHouse Retrospective Analytics, Carrier ASNs/BGP & `H14–H18` Patterns | 3-Level Cross-ASN Warm-Start Playbook (`Global Consensus` + `BGP Umbrella` + `/24`) |
| :---: | :---: |
| ![ClickHouse Analytics](docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](docs/assets/ui-playbook.png) |

| Pre-Conntrack Kernel Firewall (`@ban_ips` / `@ban_cidrs`, `H13` / `H18`) & Scanner Radar | Live RAM Pipeline Tuning (`PATCH /api/v1/config`) & 12-Profile Pool |
| :---: | :---: |
| ![Active Shield](docs/assets/ui-shield.png) | ![Runtime Tuning](docs/assets/ui-settings.png) |

---

## Core Security & Transport Subsystems (`v1.1.2`)

### 1. 12 Adaptive L3/L4 Shaping Profiles (`S1–S12`) & Directed Causal Escalation DAG

Instead of blind trial-and-error on delivery failures, `HeuristicsEngine` diagnoses the root transport impairment via detectors `H1–H18` and transitions the affected subnet along a deterministic countermeasure graph while placing incompatible profile classes under a 6-hour bitmask quarantine (`local_veto_mask: u16`):

| # | Profile (`StrategyMode`) | L3/L4 & TLS Record Mechanics | Target Network Topology / Causal Transition |
| :--- | :--- | :--- | :--- |
| **`S1`** | `single_hole` | Single SNI-anchored SACK hole excision + reverse emission | Baseline reassembler desynchronization |
| **`S2`** | `disorder_reverse` | Full reverse segment emission (`0` excised SACK holes) | Transit paths dropping isolated SACK holes |
| **`S3`** | `dual_hole` | Two independent SACK holes flanking `TLS SNI` | Deep `ClientHello` reassembly buffers |
| **`S4`** | `multi_slice` | Multi-segment reverse slicing (`41..113 B`) + `TTL+PAWS` control decoy | General-purpose multi-segment shaping |
| **`S5`** | `record_guillotine` | Exact cuts along `5 B` headers of every coalesced TLS record + checkerboard | Stateful `ServerHello + Certificate` parsers & `H2/H6/H16` injections |
| **`S6`** | `paced_checkerboard` | Even/odd checkerboard ordering + RTT-adaptive post-handshake `MicroPacer` | Long-lived multiplexed `HTTP/2` and `WebSocket` streams |
| **`S7`** | `paws_teardown` | Periodic Full-TTL `RFC 7323 PAWS` (`TSval - 2^30`) TLS `close_notify` every `4 KiB` | Resets middlebox byte-budget counters (`H7`) & active teardown injectors (`H2/H6/H16`) |
| **`S8`** | `window_cascade` | 3-step zero-loss TCP window cascade + idempotent `TCP SEQ` overlap | Networks filtering narrow initial windows and retransmissions |
| **`S9`** | `decoy_free_microslice` | **`0` bounded-TTL/PAWS decoys**, `6..12 B` window, ascending paced micro-slices | Short IX/ECMP routes with decoy TTL overreach (`H14`) |
| **`S10`** | `ccs_ack_gate` | Wide `32..64 B` window, immediate `ServerHello` + RTT barrier (`4.5..18 ms`) before `CCS + Cert` | CPE/BNG routers filtering tiny `SYN+ACK` windows (`H3`) & certificate inspection races |
| **`S11`** | `jitter_frame_morph` | Aperiodic prime-length frame slicing (`83..521 ± 7 B`) with micro-jitter | Post-handshake `16–128 KiB` freezes (`H7`), `rwnd` throttling (`H15`) & frame-size classifiers |
| **`S12`** | `inorder_record_step` | **100% strict In-Order** (`0` SACK holes, `0` out-of-order, `0` decoys) along `5 B` TLS record headers | Carrier `Split-TCP / Gi-LAN LTE-PEP` proxies (`H12`) & out-of-order segment drops (`H4`) |

---

### 2. Three-Level Cross-ASN Warm-Start Playbook & Conflict-Free Reflex Hierarchy

`frontier-analytics` synthesizes a hierarchical `playbook.json` from ClickHouse and offline `.mmdb` databases, eliminating cold-start penalties on new subnets and mobile CGNAT pools while preserving remaining rule TTLs across periodic syncs:
- **Tier 1 (`subnet_24` / `operator_pin`)**: Exact policies for active `/24`, `/48` subnets and manual `/32` operator pins.
- **Tier 2 (`bgp_umbrella`)**: Aggregates all `/24` pools of a carrier into its parent BGP supernet (`/12..23` from `asn.mmdb`) prior to `min_samples` filtering — any newly seen `/24` inside a known ISP immediately inherits its ASN's proven profile via Longest Prefix Match.
- **Tier 3 (`global_preferred_strategy` + `global_allowed_mask`)**: Cross-carrier consensus across independent `ASN`s so even an unseen `AS` warm-starts on the highest-scoring global profile.

Inside `frontier`, real-time kernel reflex (`reflex-state.json`) and analytical `playbook.json` compose without conflict under a 4-tier precedence order:
**`1. Operator Pin` > `2. Local 6h Reflex Quarantine (local_veto_mask)` > `3. Playbook LPM (/24 → BGP Umbrella → Global Consensus)` > `4. 12-Arm UCB1 Bandit`**.

---

### 3. 18 Proactive Transport Anomaly, Spoofing & Scanner Detectors (`H1–H18`)

| Code | Detector | Automated Defense Action |
| :--- | :--- | :--- |
| **`H1`** | Half-open unacknowledged `SYN` burst (`unacked_syns_in_window`) | Isolates SYN scanners from threat index & enforces `SynFlood` auto-ban |
| **`H2`** | Forged `TCP RST` injection via `IP.TTL` / `HopLimit` jump (`RstGuardTable` `1h`) | `NF_DROP` forged teardown packets + causal transition `S7 → S5 → S10` |
| **`H3`** | `SYN+ACK` / `Post-ClientHello` connectivity blackhole | Raises `SYN+ACK win >= 24..64 B` floor & transitions to `S10: ccs_ack_gate` / `S9` |
| **`H4`** | TCP SACK-hole retransmission stall | Vetoes SACK-hole profiles & transitions to `S12: inorder_record_step` → `S8` |
| **`H5`** | Active non-TLS / missing-SNI scanner or synthetic `JA4` signature | Transparently routes probe to standard HTTPS cover backend (`ja4_cloak`) + auto-ban |
| **`H6`** | Forged `TCP FIN / FIN+ACK` injection & negotiated `TSopt` stripping | `NF_DROP` spoofed teardown attempts + causal transition `S7 → S5 → S10` |
| **`H7`** | Mid-stream `16–24 KiB` byte-budget flow freeze detector | Enables `128K BOOST` (`448 ct packets`) & transitions to `S11: jitter_frame_morph` |
| **`H8`** | 32-byte `ClientHello.Random` replay-probe ring trap | Detects replayed captured handshakes & isolates prober (`replay_cloak`) |
| **`H9`** | Passive `L3/L4 SYN` OS fingerprint vs `TLS JA4` cross-validator (Gi-LAN SYN-Proxy aware) | Isolates raw-socket and synthetic `uTLS` scanners (`os_mismatch_cloak`) |
| **`H10`** | Passive `SYN RTT` estimator (`SYN+ACK -> Client ACK`) | Adapts `MicroPacer` delays and `S10` RTT gate to fiber and mobile LTE links |
| **`H11`** | Subnet `QUIC Initial` blackhole circuit breaker | Triggers `0 ms` browser fallback from degraded `QUIC` to `TCP/H2` (`ICMP Unreachable`) |
| **`H12`** | Carrier `Split-TCP / Gi-LAN PEP` proxy detector | Vetoes out-of-order profiles, recalibrates spliced TTL & transitions to `S12` (`PEP MODE`) |
| **`H13`** | Stateless raw-SYN scanner detector (`masscan` / `zmap`, `SYN_TTL - RST_TTL == 191 / 127`) | First-packet pre-conntrack ban (`auto_stateless_syn`) without false `H2` escalation |
| **`H14`** | Bounded-TTL decoy overreach on short IX/ECMP routes (`decoy_ttl_overreach`) | Suppresses decoys for 24h on `/24` (`NO-DECOY`) & transitions to `S9: decoy_free_microslice` |
| **`H15`** | Silent middlebox TCP Window clamping (`rwnd <= 256 B` at `SYN wscale >= 6`, no `RST`) | Enables `128K BOOST` & transitions to `S11: jitter_frame_morph` |
| **`H16`** | Silent rogue redirect / MITM payload injection (`client ACK > server_max_snd_nxt`) | Detects third-party `HTTP 302` / `TLS Alert` injection & transitions to `S7: paws_teardown` |
| **`H17`** | Coordinated cross-subnet follow-up probe (`<= 15 s` after anomaly on same `SNI`) | Zero-alloc correlation & transparent isolation to `Stealth Cloak` (`correlated_followup_cloak`) |
| **`H18`** | Incomplete drip / slowloris TLS scanner (`incomplete_ch_drip`) | Accrues `IncompleteTlsDrip` strikes (`incomplete_ch_strikes`, with CGNAT subscriber immunity) |

---

### 4. Active `QUIC / HTTP/3` Shield, Pre-Conntrack `nftables` Blocklist & Two-Factor CGNAT Immunity
- **`UDP :443` Protection (`HAProxy QUIC`)**: UDP scanner filtering, bounded-TTL `QUIC Long-Header` control datagrams (RFC 9000 §5.2 AEAD safe), and `H11` circuit breaker (`QUIC -> TCP 0 ms`).
- **Pre-`conntrack` Filtering (`prerouting_raw`)**: `@ban_ips` (`flags timeout`) and `@ban_cidrs` (`flags interval; auto-merge`), persistent `bans.json`, and 1-click import of **23 known Internet scanner CIDRs**.
- **Two-Factor CGNAT Immunity**: Protects multi-subscriber mobile carrier NAT gateways (`OS` / `TTL` / `JA4` diversity + `mobile: true` flag) while automatically disqualifying cloud hosting ranges (`hosting: true`).

---

## Quick Start: HAProxy 3.2, ClickHouse & Docker Compose

> Full step-by-step deployment guide covering Linux kernel modules, TLS certificates, `haproxy.cfg`, ClickHouse + `.mmdb`, OIDC SSO, and verification: **[`docs/INSTALL_HAPROXY_DOCKER.md`](docs/INSTALL_HAPROXY_DOCKER.md)** ([Русский](docs/INSTALL_HAPROXY_DOCKER.ru.md)).

```bash
# 1. Load Linux Netfilter kernel modules (Linux 5.10+)
sudo modprobe nf_tables nf_conntrack nfnetlink_queue

# 2. Prepare certificate, state, and offline GeoIP (.mmdb) directories
cd deploy
mkdir -p certs frontier-data/geoip
cat /etc/letsencrypt/live/example.com/fullchain.pem \
    /etc/letsencrypt/live/example.com/privkey.pem > certs/site.pem
chmod 600 certs/site.pem

# 3. Generate secrets (.env) and copy the frontier.yaml template
cp .env.example .env
API_TOK="$(openssl rand -hex 32)"
JWT_SEC="$(openssl rand -hex 32)"
sed -i "s|change_me_generate_with_openssl_rand_hex_32|${API_TOK}|" .env
sed -i "0,/change_me_generate_with_openssl_rand_hex_32/! s|change_me_generate_with_openssl_rand_hex_32|${JWT_SEC}|" .env

cp ../config.example.yaml ./frontier.yaml
# Set your domains in sni_domains / bypass_sni_domains and api_token = ${API_TOK} in frontier.yaml,
# configure ClickHouse (and optional OIDC SSO) in .env, and configure upstreams in haproxy.cfg.

# 4. Build and launch the stack
docker compose up -d --build

# 5. Verify service health and isolated nftables table
curl -fsS http://127.0.0.1:9104/healthz
docker exec frontier nft list table ip frontier
```

All three containers (`frontier`, `frontier-analytics`, `frontier-web`) run on `alpine:3.21` with `read_only: true`, `no-new-privileges:true`, and `cap_drop: [ALL]` (only `frontier` receives `NET_ADMIN` and `NET_RAW`).

---

## Internal REST APIs (`:9104` & `:9910`)

### Core Data-Plane `frontier` (`:9104`)
| Method & Path | Description |
| :--- | :--- |
| `GET /healthz` | Daemon status, version `1.1.2`, `active_flows`, `rst_guards_active`, `active_bans`, `ram_patched`, and `nft_table_present` |
| `GET /metrics` | Prometheus metrics (`frontier_*`, covering all 12 profiles and 18 `H1–H18` detectors) |
| `GET /api/v1/stats` | Full JSON snapshot of packet counters, 12 profiles, `MicroPacer`, `QUIC`, and anomaly counters |
| `GET /api/v1/heuristics` | Interference index (`0..2`), Playbook version/rule count, top `/24` & `/48` subnets with IP/OS/RTT, and event feed |
| `GET /api/v1/decisions` | Ring journal of causal reflex profile transitions (`dec_seq`, `local_veto_mask`) |
| `GET / PUT /api/v1/playbook` | Read and atomically hot-apply the 3-Level `StrategyPlaybook` (`?preserve_pins=true`) |
| `GET /api/v1/forensics/status` | Local segmented spool status (`seg-*.jsonl` / `dec-*.jsonl`) |
| `POST /api/v1/forensics/seal` | Force-seal active `.jsonl` segments for immediate HWM ingestion |
| `GET /api/v1/xray` | Byte-level segmentation anatomy of the latest 32 handshakes (`Packet X-Ray`) |
| `GET / POST /api/v1/bans` | Kernel firewall snapshot, manual/batch ban, `unban`, `purge-auto`, `load-scanners`, `cgnat-hint` |
| `GET / PATCH /api/v1/config` | Read and hot-reload runtime pipeline parameters, 12-profile pool, auto-ban, QUIC, and forensics in RAM |

### Analytics Engine `frontier-analytics` (`:9910`)
| Method & Path | Description |
| :--- | :--- |
| `GET /healthz` | ClickHouse Native TCP (`:9000`) state, `HWM` cursors, `.mmdb` readiness, and `lag_bytes` (`0` DB queries) |
| `GET /api/v1/facets` | Distinct `ASN`, country, `SNI`, and client OS facets from ClickHouse |
| `POST /api/v1/query` | Retrospective slice query: timeline, `ASN`/`BGP`/subnet/profile breakdown, `H1–H18` patterns, `dec`, and passports |
| `POST /api/v1/export` | Streaming export of the filtered ClickHouse slice as `CSV` or `NDJSON` (`.jsonl`) |
| `POST /api/v1/ingest/trigger` | On-demand HWM ingestion of sealed `seg` and `dec` segments into ClickHouse |
| `GET /api/v1/playbook/recommendations` | Compute 3-Level Cross-ASN `StrategyPlaybook` (`subnet_24` + `bgp_umbrella` + `global_preferred_strategy`) |
| `POST /api/v1/playbook/push` | Enrich and push synthesized Playbook to `frontier` (`?preserve_pins=true`) |
| `GET / PUT /api/v1/playbook/config` | Configure `Auto-Sync` / `Advisory` mode, `min_samples` threshold, and sync interval |

---

## Build, CI & Test Coverage (`>= 90%+` Across All 3 Crates)

The GitHub Actions pipeline [`.github/workflows/ci.yml`](.github/workflows/ci.yml) validates all three crates (`frontier`, `frontier-analytics`, `frontier-web`): `rustfmt`, `clippy -D warnings`, `app.js` syntax and Grafana dashboard JSON schema, `cargo test --release` (including the `0` hot-path heap allocation gate), `cargo llvm-cov --fail-under-lines 90` per crate, and multi-stage Alpine Docker builds.

```bash
# 1. Formatting and strict Clippy linting (0 warnings across all 3 crates)
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
cargo fmt --manifest-path frontier-analytics/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-analytics/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path frontier-web/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-web/Cargo.toml --all-targets -- -D warnings

# 2. Release test suites + 0 hot-path heap allocation benchmark
cargo test --release
cargo test --manifest-path frontier-analytics/Cargo.toml --release
cargo test --manifest-path frontier-web/Cargo.toml --release

# 3. Strict llvm-cov line coverage gate (>= 90% Lines per service)
cargo llvm-cov --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-analytics/Cargo.toml --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-web/Cargo.toml --summary-only --fail-under-lines 90
```

In-depth architectural whitepaper: **[`FRONTIER_REPORT.md`](FRONTIER_REPORT.md)** ([Русский](FRONTIER_REPORT.ru.md)).
