# Frontier Analytics v1.1.2 (`frontier-analytics`)

> **Language:** **English** · [Русский](README.ru.md)

Standalone headless retrospective analytics engine in **Rust**: ingests sealed forensic passport segments (`seg-*.jsonl`) and kernel reflex decision journals (`dec-*.jsonl`) via `High-Water Mark (HWM)` into **ClickHouse over binary Native TCP (`:9000`)**, enriches client IPs offline against MaxMind `.mmdb` databases (`ASN`, organization, country, and parent `BGP` supernet), exposes a Query-Driven API for `frontier-web`, and synthesizes the **3-Level Cross-ASN `StrategyPlaybook`**.

| ClickHouse Slice & Dashboard (Carrier ASNs, BGP Prefixes, `H14–H18` Patterns) | 3-Level Cross-ASN Warm-Start Playbook (`Global` + `BGP Umbrella` + `/24`) |
| :---: | :---: |
| ![ClickHouse Analytics](../docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](../docs/assets/ui-playbook.png) |

---

## Core Architectural Principles

1. **Zero-Impact HWM Ingestion over Binary Native TCP (`:9000`, `klickhouse`)**:
   - Reads only atomically sealed `seg-*.jsonl` and `dec-*.jsonl` files from the shared `/var/lib/frontier` spool volume (never contending with the `frontier` packet daemon over `active.jsonl`).
   - Runs idempotent DDL schema migrations for `forensic_events` and `strategy_decisions` on startup (`MergeTree`, `toYYYYMM(ts)` partitioning, retention TTLs, and `local_veto_mask UInt16` support across all 12 profiles).
   - Persists its `analytics-hwm.json` cursor for duplicate-free restarts and automatically prunes aged local spool segments once ClickHouse block commits succeed.
2. **Offline `.mmdb` Enrichment with Parent BGP Supernet Extraction (`src/mmdb.rs`)**:
   - Queries local `GeoLite2-ASN.mmdb` / `dbip-asn-lite.mmdb` and `GeoLite2-Country.mmdb` files (`0` external network requests).
   - Extracts the MaxMind prefix tree mask length (`LookupResult::network()`) to reconstruct the real carrier BGP route (`BGP /12..23`), pooling sparse telemetry across fragmented mobile `/24` CGNAT subnets belonging to the same ISP.
3. **Query-Driven Analytics (`0` Background Database Queries)**:
   - `GET /healthz` reports liveness without executing `SELECT` queries on ClickHouse; analytical aggregations run strictly on operator request (`POST /api/v1/query`, `POST /api/v1/export`).
4. **3-Level Cross-ASN Playbook Synthesis (`src/backend.rs`)**:
   - Applies exponential time-decay `exp(-age_hours / 6.0)` to prioritize fresh network conditions.
   - Generates three hierarchical rule tiers: **`subnet_24`** (exact `/24` and `/48` subnets), **`bgp_umbrella`** (parent carrier BGP supernet for zero-penalty warm-start on new `/24` pools), and **`global_preferred_strategy` + `global_allowed_mask`** (Cross-ASN consensus for unseen ASNs).
   - Supports both **Advisory** mode (preview diff and apply manually in `frontier-web`) and **Auto-Sync** mode while preserving manual operator pins (`preserve_pins=true`) and remaining TTLs on unchanged rules.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FRONTIER_ANALYTICS_LISTEN` | `0.0.0.0:9910` | Listen address and port for the internal analytics HTTP API |
| `FRONTIER_ANALYTICS_TOKEN` | — | Shared Bearer token authenticating requests from `frontier-web` |
| `FRONTIER_DATA_DIR` | `/var/lib/frontier` | Shared spool root containing `forensics/`, `decisions/`, and `analytics-hwm.json` |
| `CLICKHOUSE_ADDR` | `127.0.0.1:9000` | ClickHouse Native TCP endpoint (`host:9000`, or `memory` for unit/E2E tests) |
| `CLICKHOUSE_DB` | `frontier` | Target ClickHouse database name |
| `CLICKHOUSE_USER` | `default` | ClickHouse username |
| `CLICKHOUSE_PASSWORD` | `""` | ClickHouse password |
| `GEOIP_ASN_MMDB_PATH` | `/var/lib/frontier/geoip/asn.mmdb` | Path to offline ASN `.mmdb` database |
| `GEOIP_COUNTRY_MMDB_PATH` | `/var/lib/frontier/geoip/country.mmdb` | Path to offline Country `.mmdb` database |
| `INGEST_INTERVAL_SECS` | `15` | Poll interval in seconds for HWM segment ingestion |
| `FORENSICS_RETENTION_HOURS` | `24` | Local retention window (hours) for ingested `seg-*.jsonl` files |
| `DECISIONS_RETENTION_HOURS` | `72` | Local retention window (hours) for ingested `dec-*.jsonl` files |
| `FRONTIER_API_URL` | — | Internal `frontier` API URL (`http://172.28.0.10:9104`) for pushing Playbooks |
| `FRONTIER_API_TOKEN` | — | Shared Bearer token for `PUT /api/v1/playbook` requests to `frontier` |

---

## Quality & Coverage Gates (`>= 91%`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo llvm-cov --summary-only --fail-under-lines 90
```
