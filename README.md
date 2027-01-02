<p align="center">
  <img src="docs/assets/social-preview.png" alt="Frontier v1.4.0 — Active L3/L4 Network Perimeter Defense, 32-Profile Generative 4-Phase Hybrids, Dynamic Long-Session Drift, Lossless PSD Shaping & Transport Session Integrity Engine" width="100%" />
</p>

<h1 align="center">Frontier v1.4.0</h1>

<p align="center">
  <b>Active L3/L4 Network Perimeter Defense, 32-Profile Hybrid Ensemble Middlebox Resilience, Dynamic Long-Session Drift, Zero-Alloc Int8 ML, Read-Only MCP Telemetry &amp; Transport Session Integrity Engine for HAProxy (<code>NFQUEUE</code> + <code>SOCK_RAW</code> + <code>nftables</code> + <code>QUIC / HTTP/3</code> + <code>ClickHouse Native TCP</code> + <code>MCP</code>)</b>
</p>

<p align="center">
  <b>English</b> · <a href="README.ru.md">Русский</a>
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

**Frontier** is a high-performance server-side **L3/L4 network perimeter defense**, **middlebox resilience**, and **transport session integrity** engine written in **Rust**. It operates transparently in front of **HAProxy** (TLS 1.2/1.3, post-quantum `X25519MLKEM768`, `TLS ECH 0xfe0d`, WebSocket over RFC 8441 HTTP/2, pass-through TLS streams, and QUIC/HTTP/3) on a unified public port `:443` (`TCP` + `UDP`) without requiring client-side agents.

The stack is composed of four isolated pure-Rust microservices:
1. **`frontier` (data-plane engine, `:9104`)** — drops scanners and malformed probes in the Linux kernel **prior to `conntrack` state allocation**, orchestrates **32 adaptive L3/L4 shaping profiles (`S1–S12` + 4 topological anchors + 16 generative 4-phase hybrids)** with a deterministic Causal Escalation DAG, **aperiodic `ActiveMorph <-> Coasting` drift across `10+ min` sessions**, **multi-segment post-quantum `ClientHello` tail continuation (`ALPN h2` / `ECH`)**, **4-tier QUIC stratification**, **Zero-Alloc `Int8 Residual NeuralEngine`**, and **24 transport anomaly detectors (`H1–H24`)** (**`0` heap allocations** on the hot packet path, `p50 ~ 417 ns`, `p99 ~ 2.4 µs`), hands verified fast-path connections over to the direct kernel **fast-path** (`ct_bypass_mark = 0x40000`) while maintaining a lifetime guard against forged `TCP RST / FIN` teardown packets, and writes segmented forensic passports (`seg-*.jsonl`) and reflex decisions (`dec-*.jsonl`).
2. **[`frontier-analytics`](frontier-analytics/) (optional retrospective analytics daemon, `:9910`)** — ingests sealed `seg` / `dec` segments by `High-Water Mark (HWM)` into **ClickHouse over binary Native TCP (`:9000`)** with offline MaxMind `.mmdb` enrichment (`ASN`, `Country`, and parent `BGP` supernet prefix), serves a Query-Driven investigation API (`0` background `SELECT` polling), decodes carrier `HMM + Viterbi` transit regimes, trains `Int8` weights online, and synthesizes a **3-Level Cross-ASN Weighted Ensemble Playbook**.
3. **[`frontier-web`](frontier-web/) (control plane & BFF console, `:9900`)** — responsive desktop and mobile PWA console with **OIDC / SSO (`Authorization Code + PKCE S256`)**, `HS256 JWT`, **4-tier RBAC (`admin` / `editor` / `viewer` / `none` Access-Restricted overlay)**, automatic browser-locale detection (**`EN` default** + `RU`), real-time Retina oscillograms over `SSE`, byte-level `Packet X-Ray`, kernel firewall control, and conditional ClickHouse Analytics & Playbook views.
4. **[`frontier-mcp`](frontier-mcp/) (optional Read-Only Model Context Protocol server, `:9920` / `--stdio`)** — exposes pre-aggregated operational intelligence across **9 `readOnlyHint: true` MCP tools**, 4 prompts, and 3 resources over MCP **`Streamable HTTP` (`POST /mcp` + `MCP-Session-Id`)** and `--stdio` to AI assistants (Antigravity, Claude Desktop / Claude Code, Cursor, MCP Inspector) with automatic Subscriber-vs-Scanner Win-Rate separation, carrier root-cause diagnosis & timeline spike detection, check-to-check telemetry deltas, constant-time Bearer/`X-API-Key` auth, and progressive IP brute-force lockout (`AuthBruteForceGuard`, `HTTP 429` + `Retry-After`).

---

## System Architecture & Intelligence Pipelines (`v1.4.0`)

### 1. Component Topology & Hot Packet Data-Plane
![Frontier System Component Topology & Hot Packet Pipeline](docs/assets/arch-01-system-topology.png)

### 2. Online `Int8 Residual NeuralEngine` & 16-Slot Generative Hybrid Loop
![Frontier Online Int8 NeuralEngine & Generative Hybrid Synthesis](docs/assets/arch-02-ml-neural-engine.png)

### 3. Regional Carrier Transit Regime Decoder (`HMM + Viterbi`)
![Frontier Regional Carrier Regime Decoder (HMM + Viterbi)](docs/assets/arch-03-hmm-viterbi.png)

### 4. ClickHouse Analytics, Cross-ASN Waves & 3-Level `StrategyPlaybook`
![Frontier Analytics, Cross-ASN Waves & 3-Level Playbook](docs/assets/arch-04-analytics-playbook.png)

---

## Management Console `frontier-web` (`v1.4.0`)

| Node Overview, Real-Time Oscilloscope, 32 Profiles (`S1–S12 + 20 Hybrids`) & 24 Detectors (`H1–H24`) | Live Byte-Level Handshake Segmentation (`Packet X-Ray`) |
| :---: | :---: |
| ![Overview](docs/assets/ui-overview.png) | ![Packet X-Ray](docs/assets/ui-xray.png) |

| ClickHouse Retrospective Analytics, `HMM + Viterbi` Regimes & `H14–H18` Patterns | 3-Level Playbook, Weighted `Top-5` Ensembles & `Int8 NeuralEngine` Control |
| :---: | :---: |
| ![ClickHouse Analytics](docs/assets/ui-analytics.png) | ![Cross-ASN Playbook](docs/assets/ui-playbook.png) |

| Pre-Conntrack Kernel Firewall (`@ban_ips` / `@ban_cidrs`, `H13` / `H18`) & Scanner Radar | Live RAM Pipeline Tuning (`PATCH /api/v1/config`) & 12-Profile Pool |
| :---: | :---: |
| ![Active Shield](docs/assets/ui-shield.png) | ![Runtime Tuning](docs/assets/ui-settings.png) |

---

## Core Security & Transport Subsystems (`v1.4.0`)

### 0. `v1.4.0` Highlights: 32-Profile Pool (`16` Generative Slots) + Weighted `Top-5` Ensembles, Dynamic Aperiodic Profile & Epoch Drift on `10+ min` Sessions, and Multi-Segment Post-Quantum `ClientHello` Tail Continuation

- **`v1.4.0` 32-Profile Hybrid Pool (`12` Base + `4` Topological Anchors + `16` Generative Slots), Weighted `Top-5 + Canary` Ensembles & 32-Pool Level-3 Cold-Start Consensus**: Doubles live `Int8 NeuralEngine` generative slots from `8` (`16..24`) to `16` (`16..32`, `NEURAL_TOTAL_OUTPUTS = 38`, lossless upgrade of legacy `18`- and `24`-profile `neural-model.json` bundles), upgrades `StrategyPlaybook`, `HMM + Viterbi` specialist overlays, and Cross-ASN wave immunization from `Top-3` to **`Top-5` weighted ensembles**, and elects Level-3 `global_preferred_strategy` across all `32` profiles (suppressing `< min_samples` micro-ASN cold-start echo, applying `ANTI_FREEZE_MASK = 0x0FF8` on cross-carrier freezes, and resolving the full 4-phase `HybridProfile` on unseen ASNs), cutting statistical monoculture `HHI` below `10%` while maintaining `>= 95%` `ETC` mimicry.
- **`v1.4.0` Dynamic Aperiodic Profile & Epoch Drift Across Long-Lived (`10+ min`) Sessions (`desync.long_session_drift_enabled: true`)**: Replaces fixed `16 KiB` intra-flow stepping with non-stationary Weyl + `splitmix32` byte (`9..42 KiB`) and temporal (`4.2..26.8 s`) epoch shifts rotating multimodal `PSD` personas (`PostHsMode`) and `MicroKnobs` (`frame_profile`, `pace_scale_pct`, `sni_cut_offset`). Keeps established `sni_domains` tunnels supervised across `10–60+ min` via a zero-copy `ActiveMorph <-> Coasting` automaton (`278..933 KiB` wire-speed `Accept` coasting, waking into compact `18..45 KiB` morphed pulses on `1.5..5.2 s` idle-to-burst transitions, coasting volume exhaustion, or `>= 2` server retransmissions / `H15` `rwnd` clamps) while isolating late (`> 10 s`) periodic middlebox keepalive `RST`/`FIN` drops from false strategy penalties.
- **`v1.4.0` Lossless Multi-Segment (`2+` Packet) Post-Quantum `ClientHello` Tail Continuation (`ALPN h2` / `ECH` / `JA4`)**: Zero-allocation (`32 B` stack stitch) extension continuation across arbitrary TCP segment splits (`1500..2200 B` `X25519MLKEM768` handshakes where `SNI` lands in Segment 1 and `ALPN h2` / `TLS ECH 0xfe0d` land in Segment 2+), accurately updating `h2_alpn_seen`, `ech_handshakes`, `SniStatSlot::h2_count`, `JA4`, and `NeuralEngine` `MicroKnobs` on both `Desync` and `FastPath` flows.

- **`v1.3.2` Expanded 24-Profile Pool (`4` Topological Anchors + `8` Orthogonal Generative Slots)**: Adds two all-weather zero-decoy `PSD` topological anchors — **`hybrid_bng_wide_psd`** (`cg + rg + nd + psd`: wide `32..64 B` `CcsAckGate` + `RecordGuillotine` + `0` decoys + `PsdHistogramMorph`, 100% compatible with narrow-window BNGs, Windows `No-TSopt`, and `H14 Short-IX`) and **`hybrid_pep_psd`** (`ir + ir + nd + psd`: strict `Split-TCP / LTE-PEP` in-order `InorderRecordStep` + `PsdHistogramMorph`) alongside `hybrid_pep_morph` and `hybrid_ix_guillotine` — and doubles the live `Int8 NeuralEngine` generative slots from `4` to `8` (`16..24`: `2` Wide PAWS+PSD, `2` Windows No-TSopt+PSD, `1` Zero-Decoy Wide+PSD, `2` Active-Injector/High-Entropy Morph, `1` PEP In-Order PAWS) governed by **Champion/Challenger Wilson-LCB Elitism** (`>= 10 ok / 0 fail` incumbents preserved against thrashing).
- **`v1.3.1` Live Forensics Hardening (`SYN+ACK` Idempotency, Post-Quantum `H18` Guard & `78%/22%` Wave Balance)**: Idempotent `SYN+ACK` retransmission handling preserves buffered `Stage-1 ClientHello` bytes and `RTT` anchors; zero-alloc `is_stalled_browser_client_hello_stage` protects modern `TLS 1.3 / X25519MLKEM768` (`480..=4096 B`) and verified subscriber IPs against false `H18 IncompleteChDrip` strikes; pre-3WHS `spoofed_rst`/`spoofed_fin` events no longer pollute TLS strategy matrices; Playbook ensembles enforce a `180 s` failed-phase cooldown and exact `78% / 22%` live-slot Cross-ASN wave immunization; and `frontier-mcp` aggregates regional `(ASN, BGP)` Viterbi states by highest severity while strictly isolating `scanners_only` perimeter ASNs.
- **Generative 4-Phase Hybrids (`gen_<p1>_<p2>_<d>_<p4>`, `32` Active Profiles)**: Combines `12` base strategies and `4` topological static anchors (`hybrid_pep_morph`, `hybrid_ix_guillotine`, `hybrid_bng_wide_psd`, `hybrid_pep_psd`) with `16` dynamically evolved 4-phase generative profiles synthesized from per-phase residuals, `HHI` diversity, and Adversarial Simulation (`0 B` hot-path heap allocations via stack-encoded `HybridProfile::write_slug` and dynamic `Int8` physical masking).
- **Lossless L3/L4 Byte Budget / Packet Size Distribution (`PSD`) Shaping (`PostHsMode::PsdHistogramMorph`, `psd`)**: Non-invasively projects outbound post-handshake TCP segment boundaries onto a trimodal empirical CDN/HTTP-2 packet-size histogram (`[61..137 B]` control frames, `[223..509 B]` header/API blocks, `[643..1187 B]` media chunks) with `0` TLS AEAD payload modifications.
- **Dual-Plane `Temporal Drift` & Closed-Loop `Adversarial Statistical Simulator` (`/api/v1/ml/adversarial`)**: Combines inter-flow golden-ratio Weyl drift on `MicroKnobs` & co-optimal ensemble rotation with non-stationary `9..42 KiB` / `4.2..26.8 s` epoch shifts and `ActiveMorph <-> Coasting` long-session supervision, audited continuously by an internal 4-detector statistical traffic simulator (`PSD` KL-divergence, lag-1 autocorrelation / `HHI`, narrow-window retransmission side-channels, and `H14/H21` TTL leakage) feeding direct penalty gradients into `train_quantized_neural_model`.
- **`Cross-ASN & Per-BGP Signature Correlation` (`/api/v1/correlations`) & Regional `(ASN, BGP)` `HMM + Viterbi`**: Detects synchronized middlebox waves (`ΔTTL` injector clusters, `byte_budget_freeze` thresholds, `H14` decoy overreach, `TLS ECH` interference, narrow `SYN+ACK <= 12 B` drops) across `>= 2` carriers or `>= 2` BGP supernets for proactive Playbook cross-immunization, while isolating regional `(ASN, BGP Supernet)` Viterbi trellises, capping single-IP parallel browser socket burst cascades (`250 ms` dedup), and explicitly separating **Pre-SNI Transport Loss** from **Target-SNI TLS Win-Rate**.
- **9-Tool Read-Only `frontier-mcp` Server (`:9920` Streamable HTTP & `--stdio`) + Brute-Force Lockout (`HTTP 429`)**: Standalone zero-capability Rust microservice exposing 9 forensic & SLA tools (`frontier_status_briefing`, `frontier_carrier_sla`, `frontier_investigate_target`, `frontier_ml_and_playbook`, `frontier_perimeter_shield`, `frontier_packet_xray`, `frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, `frontier_compare_profiles`), 4 prompts, and 3 resources, hardened with progressive IP lockout (`5` auth failures in `60s` -> `900s` `2x` backoff up to `24h`).
- **Weighted Strategy Ensembles (`Top-5 + Canary`) & Dynamic `MicroKnobs(u64)`**: Replaces single-profile monoculture in `PlaybookRule` with weighted `Top-5` co-optimal ensembles, instant soft-failover against 6-hour local vetoes, and per-socket micro-parameter calibration (`SYN+ACK` window, RTT-scaled `MicroPacer`, `32/64/128 KiB` budget, decoy TTL margin, SNI offset) audited via `knobs_digest` in ClickHouse.
- **Zero-Alloc `Int8 Residual NeuralEngine` (`< 140 ns`, `2.0 KiB` / `257 × u64` in L1 Cache, `38` Outputs)**: Quantized residual MLP (`0` heap allocations on the packet path) scored per socket context, trained online from ClickHouse with L2 shrinkage toward domain physics and audited by an Adversarial `Encrypted Traffic Classification (ETC)` Mimicry Discriminator (`HHI` dispersion + retransmission entropy).
- **`HMM + Viterbi` Carrier Transit Regime & Change-Point Decoder**: 6-state log-space Viterbi trellis per `ASN` / `BGP` supernet that absorbs isolated LTE radio drops while pinpointing exact policy `change-point` timestamps to truncate stale history during Playbook and ML synthesis.
- **Pre-3WHS Scanner Immunity, 100% Offline `.mmdb` in `frontier-web`, `hourly_strategy_rollup` (`< 5 ms`) & Live `SSE`**: Unestablished pre-3WHS bot teardown probes never rotate subnet strategies; `frontier-web` resolves GeoIP/ASN 100% offline from local `.mmdb` files with `mtime` hot-reload (`0` external network calls) and streams live telemetry via bounded `Server-Sent Events` (`GET /api/events/stream`).

### 1. 12 Base L3/L4 Shaping Profiles (`S1–S12`) & Directed Causal Escalation DAG

Instead of blind trial-and-error on delivery failures, `HeuristicsEngine` diagnoses the root transport impairment via detectors `H1–H24` and transitions the affected subnet along a deterministic countermeasure graph while placing incompatible profile classes under a 6-hour bitmask quarantine (`local_veto_mask: u16`):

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
- **Tier 3 (`global_preferred_strategy` + `global_allowed_mask`)**: Cross-carrier consensus across all `32` profiles (suppressing `< min_samples` micro-ASN cold-start echo, enforcing `ANTI_FREEZE_MASK = 0x0FF8` when cross-carrier post-handshake freezes exist, and resolving the full 4-phase `HybridProfile` in `frontier`) so even an unseen `AS` warm-starts with Phase IV `PSD` protection on packet #1.

Inside `frontier`, real-time kernel reflex (`reflex-state.json`) and analytical `playbook.json` compose without conflict under a 4-tier precedence order:
**`1. Operator Pin` > `2. Local 6h Reflex Quarantine (local_veto_mask)` > `3. Playbook LPM (/24 → BGP Umbrella → Global Consensus)` > `4. 12-Arm UCB1 Bandit`**.

---

### 3. 24 Proactive Transport Anomaly, Spoofing & Scanner Detectors (`H1–H24`)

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
| **`H13`** | Stateless raw-SYN scanner detector (`masscan` / `zmap` & cloud bots, `ΔTTL == +191 / +127 / -63`) | First-packet pre-conntrack ban (`auto_stateless_syn`) without false `H2` escalation |
| **`H14`** | Bounded-TTL decoy overreach on short IX/ECMP routes (`decoy_ttl_overreach`) | Suppresses decoys for 24h on `/24` (`NO-DECOY`) & transitions to `S9: decoy_free_microslice` |
| **`H15`** | Silent middlebox TCP Window clamping (`rwnd <= 256 B` at `SYN wscale >= 6`, no `RST`) | Enables `128K BOOST` & transitions to `S11: jitter_frame_morph` |
| **`H16`** | Silent rogue redirect / MITM payload injection (`client ACK > server_max_snd_nxt`) | Detects third-party `HTTP 302` / `TLS Alert` injection & transitions to `S7: paws_teardown` |
| **`H17`** | Coordinated cross-subnet follow-up probe (`<= 15 s` after anomaly on same `SNI`) | Zero-alloc correlation & transparent isolation to `Stealth Cloak` (`correlated_followup_cloak`) |
| **`H18`** | Incomplete drip / slowloris TLS scanner (`incomplete_ch_drip`) | Accrues `IncompleteTlsDrip` strikes (`incomplete_ch_strikes`, with CGNAT subscriber immunity) |
| **`H19`** | Synthetic / malformed `TCP SYN` option anatomy (`synthetic_syn_options`, bare `[MSS]` / dup TLV / `MSS < 536`) | Zero-FP browser `JA4` rescue + transparent isolation to `Stealth Cloak` (`syn_anatomy_cloak`) |
| **`H20`** | `TCP SYN` zero-window & unscaled tiny-window probe (`syn_window_anomaly`, `Win == 0` / `1..2048` no `WSopt`) | Immediate `NF_DROP` on `Win == 0`; `Stealth Cloak` on unscaled tiny-window scanners |
| **`H21`** | Post-`ServerHello` cleartext `Fatal TLS Alert` transit tamper (`transit_tls_alert_tamper`, `0x15, Level=2`) | Ignores `close_notify`/`user_canceled`; 2-hit causal escalation to `S5: record_guillotine` / `S10` |
| **`H22`** | Split-stack `SYN -> ClientHello` TTL handoff & metronomic `SYN` cadence (`split_scan_and_metronome`) | Isolates split-daemon scanners (`\|ΔTTL\| >= 5`) & periodic bots (`>= 7` equidistant `SYN`s) via `Stealth Cloak` |
| **`H23`** | Single-packet impossible OS kernel contradiction (`impossible_os_stack`, `Win 65535` or `TTL > 64` + `SACK < TSopt`) | Allows RFC 793 `EOL` padding & Windows `TTL=64` tethering; isolates forged stacks (`impossible_stack_cloak`) |
| **`H24`** | Undersized / malformed `QUIC Client Initial` (`undersized_quic_initial`, RFC 9000 §14.1 `< 1200 B` / `CID > 20`) | Passes `QUIC v2`, `1-RTT` Migration & Version-GREASE; `NF_DROP`s probes without tripping `H11` breaker |

---

### 4. 4-Tier `QUIC / HTTP/3` Stratification, Pre-Conntrack `nftables` Blocklist & Two-Factor CGNAT Immunity
- **4-Tier Stratified `UDP :443` Shield (`HAProxy QUIC`)**: Per-ASN / BGP / `/24` routing across `passthrough` (`0` decoys + instant `ct_bypass` on clean IX/fiber & `H14` routes), `standard_decoy` (calibrated TTL GREASE-Version decoy), `multi_decoy` (staggered `Version Negotiation` + `GREASE Initial` decoy flight on stateful transit routes), and `fast_fallback_tcp` (`0 ms` dual-stack `ICMPv4 / ICMPv6 Port Unreachable` on blackholed `H11` routes).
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

All four containers (`frontier`, `frontier-analytics`, `frontier-web`, `frontier-mcp`) run on `alpine:3.21` with `read_only: true`, `no-new-privileges:true`, and `cap_drop: [ALL]` (only `frontier` receives `NET_ADMIN` and `NET_RAW`).

---

## Internal REST & MCP APIs (`:9104`, `:9910` & `:9920`)

### Core Data-Plane `frontier` (`:9104`)
| Method & Path | Description |
| :--- | :--- |
| `GET /healthz` | Daemon status, version `1.4.0`, `active_flows`, `rst_guards_active`, `active_bans`, `ram_patched`, and `nft_table_present` |
| `GET /metrics` | Prometheus metrics (`frontier_*`, covering all 12 base + 20 hybrid profiles, `long_session_drift_pulses_total`, 4 QUIC strata, and 24 `H1–H24` detectors) |
| `GET /api/v1/stats` | Full JSON snapshot of packet counters, all 32 profiles (`S1–S12` + 4 anchors + 16 generative hybrids), `MicroPacer`, 4-tier `QUIC`, and 24 anomaly counters |
| `GET /api/v1/heuristics` | Interference index (`0..2`), Playbook version/rule count, top `/24` & `/48` subnets (`active_hybrid`, IP/OS/RTT), `NeuralEngine` stats, and event feed |
| `GET / PUT /api/v1/neural-model` | Read and atomically hot-swap quantized `Int8 Residual NeuralEngine` weights (`neural-model.json`) into the 4-bank seqlock |
| `GET /api/v1/decisions` | Ring journal of causal reflex profile transitions (`dec_seq`, `local_veto_mask`) |
| `GET / PUT /api/v1/playbook` | Read and atomically hot-apply the 3-Level Weighted Ensemble `StrategyPlaybook` (`?preserve_pins=true`) |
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
| `POST /api/v1/query` | Retrospective slice query: timeline, `ASN`/`BGP`/subnet/profile breakdown, `HMM + Viterbi` regimes, `H1–H24` patterns, `dec`, and passports |
| `POST /api/v1/export` | Streaming export of the filtered ClickHouse slice as `CSV` or `NDJSON` (`.jsonl`) |
| `POST /api/v1/ingest/trigger` | On-demand HWM ingestion of sealed `seg` and `dec` segments into ClickHouse |
| `GET /api/v1/playbook/recommendations` | Compute 3-Level Weighted Ensemble `StrategyPlaybook` (`subnet_24` + `bgp_umbrella` + `global_preferred_strategy`) |
| `POST /api/v1/playbook/push` | Enrich with Viterbi regimes & push synthesized Playbook to `frontier` (`?preserve_pins=true`) |
| `GET / PUT /api/v1/playbook/config` | Configure `Auto-Sync` / `Advisory` mode, `min_samples` threshold, and sync/retraining interval |
| `GET /api/v1/ml/status` | Inspect online `Int8 Residual NeuralEngine` model version, `ETC` mimicry score, `HHI` dispersion, and per-profile shares |
| `POST /api/v1/ml/train-push` | Train post-change-point `L2`-regularized `Int8` weights from ClickHouse and hot-push to `frontier` |

### Read-Only MCP Telemetry Server `frontier-mcp` (`:9920` & `--stdio`)
| Transport / Endpoint | Description |
| :--- | :--- |
| `POST /mcp` (`DELETE /mcp`) | MCP `Streamable HTTP` JSON-RPC 2.0 endpoint (`MCP-Session-Id`, constant-time `Bearer` / `X-API-Key`, `Origin` guard, and `HTTP 429` `AuthBruteForceGuard`) exposing 9 `readOnlyHint: true` tools (`frontier_status_briefing`, `frontier_carrier_sla`, `frontier_investigate_target`, `frontier_ml_and_playbook`, `frontier_perimeter_shield`, `frontier_packet_xray`, `frontier_root_cause_diagnosis`, `frontier_timeline_anomalies`, `frontier_compare_profiles`), 4 prompts, and 3 resources |
| `GET /healthz` | Daemon readiness, active MCP session count, and `auth_guard` brute-force lockout counters |
| `frontier-mcp --stdio` | Line-delimited JSON-RPC 2.0 stdio transport for local IDE / CLI MCP hosts |

---

## Build, CI & Test Coverage (`>= 90%+` Across All 4 Crates)

The GitHub Actions pipeline [`.github/workflows/ci.yml`](.github/workflows/ci.yml) validates all four crates (`frontier`, `frontier-analytics`, `frontier-web`, `frontier-mcp`): `rustfmt`, `clippy -D warnings`, `app.js` syntax and Grafana dashboard JSON schema, `cargo test --release` (including the `0` hot-path heap allocation gate), `cargo llvm-cov --fail-under-lines 90` per crate, and multi-stage Alpine Docker builds.

```bash
# 1. Formatting and strict Clippy linting (0 warnings across all 4 crates)
cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings
cargo fmt --manifest-path frontier-analytics/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-analytics/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path frontier-web/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-web/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path frontier-mcp/Cargo.toml --all -- --check && cargo clippy --manifest-path frontier-mcp/Cargo.toml --all-targets -- -D warnings

# 2. Release test suites + 0 hot-path heap allocation benchmark
cargo test --release
cargo test --manifest-path frontier-analytics/Cargo.toml --release
cargo test --manifest-path frontier-web/Cargo.toml --release
cargo test --manifest-path frontier-mcp/Cargo.toml --release

# 3. Strict llvm-cov line coverage gate (>= 90% Lines per service)
cargo llvm-cov --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-analytics/Cargo.toml --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-web/Cargo.toml --summary-only --fail-under-lines 90
cargo llvm-cov --manifest-path frontier-mcp/Cargo.toml --summary-only --fail-under-lines 90
```

In-depth architectural whitepaper: **[`FRONTIER_REPORT.md`](FRONTIER_REPORT.md)** ([Русский](FRONTIER_REPORT.ru.md)).
