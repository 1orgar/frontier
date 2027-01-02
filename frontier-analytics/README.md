# Frontier Analytics v1.4.0 (`frontier-analytics`)

> **Language:** **English** · [Русский](README.ru.md)

Standalone headless retrospective analytics, **`HMM + Viterbi` regime decoder**, and **online `Int8 Residual NeuralEngine` trainer** in **Rust**: ingests sealed forensic passport segments (`seg-*.jsonl`) and kernel reflex decision journals (`dec-*.jsonl`) via `High-Water Mark (HWM)` into **ClickHouse over binary Native TCP (`:9000`)**, enriches client IPs offline against MaxMind `.mmdb` databases (`ASN`, organization, country, and parent `BGP` supernet), exposes a Query-Driven API (`hourly_strategy_rollup` `< 5 ms`) for `frontier-web`, and synthesizes the **3-Level Weighted Ensemble `StrategyPlaybook`**.

| ClickHouse Slice, `HMM + Viterbi` Regimes & `H1–H24` Patterns | 3-Level Weighted Ensemble Playbook & Online `Int8 NeuralEngine` |
| :---: | :---: |
| ![ClickHouse Analytics](../docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](../docs/assets/ui-playbook.png) |

---

## Core Architectural Principles

![Frontier v1.4.0 Online Int8 NeuralEngine & 16-Slot Hybrid Synthesis](../docs/assets/arch-02-ml-neural-engine.png)

![Frontier v1.4.0 Regional Carrier Regime Decoder (HMM + Viterbi)](../docs/assets/arch-03-hmm-viterbi.png)

![Frontier v1.4.0 Analytics, Cross-ASN Waves & 3-Level Playbook](../docs/assets/arch-04-analytics-playbook.png)

1. **Zero-Impact HWM Ingestion over Binary Native TCP (`:9000`, `klickhouse`) + `hourly_strategy_rollup`**:
   - Reads only atomically sealed `seg-*.jsonl` and `dec-*.jsonl` files from the shared `/var/lib/frontier` spool volume (never contending with the `frontier` packet daemon over `active.jsonl`).
   - Runs idempotent DDL schema migrations for `forensic_events`, `strategy_decisions`, `hourly_strategy_rollup` (`SummingMergeTree`), and `hourly_strategy_mv` on startup (`MergeTree`, `toYYYYMM(ts)` partitioning, retention TTLs, `knobs_digest UInt32`, and all 32 profiles).
   - Persists its `analytics-hwm.json` cursor for duplicate-free restarts and automatically prunes aged local spool segments once ClickHouse block commits succeed.
2. **Offline `.mmdb` Enrichment with Parent BGP Supernet Extraction (`src/mmdb.rs`)**:
   - Queries local `GeoLite2-ASN.mmdb` / `dbip-asn-lite.mmdb` and `GeoLite2-Country.mmdb` files (`0` external network requests).
   - Extracts the MaxMind prefix tree mask length (`LookupResult::network()`) to reconstruct the real carrier BGP route (`BGP /12..23`), pooling sparse telemetry across fragmented mobile `/24` CGNAT subnets belonging to the same ISP.
3. **Query-Driven Analytics (`0` Background Database Queries) & `HMM + Viterbi` Regime Decoding (`src/viterbi.rs`)**:
   - `GET /healthz` reports liveness without executing `SELECT` queries on ClickHouse; analytical aggregations run strictly on operator request (`POST /api/v1/query`, `POST /api/v1/export`).
   - Decodes 6 hidden carrier transit regimes (`transparent`, `tls_record_parser`, `active_injector`, `post_hs_etc_shaper`, `split_tcp_pep`, `short_ix_no_decoy`) via a log-space Viterbi trellis, absorbing single LTE radio drops while pinpointing exact policy `change_point_ms` timestamps.
4. **3-Level Weighted Ensemble Playbook & Scheduled Online `Int8` Retraining (`src/backend.rs`, `src/ml.rs`)**:
   - Generates three hierarchical rule tiers (`subnet_24`, `bgp_umbrella`, and 32-profile Cross-ASN `global_preferred_strategy` with `< min_samples` echo suppression + `ANTI_FREEZE_MASK = 0x0FF8`) equipped with Weighted `Top-5 + Canary` strategy/hybrid ensembles across the 32-profile pool (`12` base + `4` anchors + `16` generative hybrids), 4-Tier QUIC stratification (`passthrough`, `standard_decoy`, `multi_decoy`), and dynamic `MicroKnobs` hints.
   - During scheduled `Auto-Sync` (or on-demand `POST /api/v1/ml/train-push`), truncates pre-`change_point_ms` stale rows, trains an `L2`-regularized `Int8 Residual MLP` audited by an Adversarial `ETC` Mimicry Discriminator (`HHI` dispersion), and hot-pushes weights to `frontier` (`PUT /api/v1/neural-model`).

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
