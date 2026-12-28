# Technical Report: Perimeter Defense, 12-Profile Middlebox Resilience & Retrospective Analytics Architecture — Frontier v1.1.2

> **Language:** **English** · [Русский](FRONTIER_REPORT.ru.md)

**Frontier** is a high-performance server-side **L3/L4 Network Perimeter Defense, Middlebox Resilience & Transport Session Integrity Engine** written in Rust (Dual-Stack IPv4/IPv6). It operates transparently in front of **HAProxy** with zero client-side agents required on end-user devices.

The engine addresses three interconnected challenges in enterprise edge networking and adaptive transport delivery:
1. **Perimeter Defense & 12-Profile Adaptive L3/L4 Traffic Shaping (`S1–S12`)** (TLS 1.2/1.3, post-quantum `X25519MLKEM768`, `TLS ECH 0xfe0d`, raw TLS passthrough, and QUIC/HTTP/3) driven by a directed **Causal Escalation DAG** to maintain session continuity across heterogeneous transit middleboxes, Split-TCP PEPs, and asymmetric ECMP routes.
2. **Active Transport Hijack & Spoofing Mitigation (`H1–H18`)**, neutralizing forged control segments (`TCP RST`, `TCP FIN`), silent transit rogue redirects / MITM payload injections (`ACK > SND.NXT`), artificial `TCP Window` throttling, bounded-TTL decoy overreach on short IX/ECMP hops, coordinated follow-up probing, and drip/slowloris TLS scanners.
3. **Conflict-Free Dual-Loop Self-Learning**: sub-millisecond autonomous kernel reflex (`reflex-state.json`) across `/24` & `/48` subnets paired with retrospective **ClickHouse Native TCP (`:9000`)** analytics and a **3-Level Cross-ASN Warm-Start Playbook** (`subnet_24` -> `bgp_umbrella` -> `global_preferred_strategy`).

> [!IMPORTANT]
> **Core Engineering Metrics (`src/engine.rs` — `FrontierEngine`):**
> - **`0` Heap Allocations (Zero-Alloc)** on the steady-state hot packet path.
> - **Per-Packet Latency:** median `p50 ~ 417 ns`, tail `p99 ~ 2.46 µs` (well inside a `< 50 µs` budget).
> - **Kernel Fail-Open:** if the daemon stops, restarts, or saturates its queue, the Linux kernel transparently bypasses `:443` traffic straight to HAProxy without dropping active TCP sessions (`queue flags bypass`).

---

## 1. Three-Service Topology & Linux Kernel Interception

The stack runs as three isolated least-privilege containers (`read_only: true`, `no-new-privileges:true`, `cap_drop: ALL`):
- **`frontier`** shares HAProxy's network namespace (`network_mode: "service:haproxy"`, holding only `CAP_NET_ADMIN` and `CAP_NET_RAW`), manages its isolated `table ip/ip6 frontier` (never invoking `flush ruleset`), and writes atomically rotated forensic segments `seg-*.jsonl` / `dec-*.jsonl`.
- **`frontier-analytics`** (`0` Linux capabilities) consumes only sealed segments via a persistent `High-Water Mark`, enriches client IPs offline against MaxMind `.mmdb` databases (`ASN`, `Country`, parent `BGP` supernet), streams native binary blocks into **ClickHouse (`:9000` Native TCP)**, and synthesizes the 3-level `playbook.json`.
- **`frontier-web`** (`0` Linux capabilities) serves as an **OIDC (PKCE S256) / HS256 JWT** BFF control console with automatic browser-region `EN`/`RU` localization (`EN` default).

```mermaid
flowchart LR
    Client["Client (Browser / iOS / Android / Desktop)"]
    Transit["Public Transit Path (Middleboxes / PEPs / Scanners)"]
    Nft["nftables: table ip/ip6 frontier"]
    FastPath["Kernel Fast-Path (ct mark 0x40000)"]
    NFQ["Frontier Engine (NFQUEUE 200 + SOCK_RAW · 12 Profiles)"]
    HAP["HAProxy 3.2 (L4 SNI + L7 SSL H2 / RFC 8441 + QUIC)"]
    Spool["Sealed Spool seg-*.jsonl & dec-*.jsonl"]
    Analytics["frontier-analytics (:9910 · HWM + .MMDB)"]
    CH["ClickHouse (:9000 Native TCP)"]
    Web["frontier-web (:9900 · OIDC PKCE & JWT BFF · EN/RU)"]

    Client <-->|"TLS 1.3 / H2 / QUIC"| Transit
    Transit <--> Nft
    Nft <-->|"Verified Data Flows"| FastPath
    FastPath <--> HAP
    Nft <-->|"Handshakes + First 64/128 KiB + FIN/SYN/RST"| NFQ
    NFQ <--> HAP
    NFQ -->|"Zero-Alloc Spool"| Spool
    Spool -->|"Sealed Segments Only"| Analytics
    Analytics <-->|"Native Block TCP"| CH
    Analytics -->|"PUT /api/v1/playbook (3-Level Warm-Start)"| NFQ
    Web <-->|":9104"| NFQ
    Web <-->|":9910 (Query-Driven)"| Analytics
```

### `nftables` Chain Pipeline (`src/nft.rs`)

| Chain & Hook | Priority | Responsibility |
| :--- | :--- | :--- |
| `prerouting_raw` (`prerouting`) | `raw (-300)` | Drops blocked hosts/subnets (`@ban_ips`, `@ban_cidrs`) and rate-limits `SYN` bursts (`@syn_meter`: `300/min`, `burst 60`) **before** `conntrack` state allocation. |
| `output_predefrag` (`output`) | `-401` | Matches outbound `SOCK_RAW` segments carrying `fwmark = 0x40000000` **before kernel IP defragmentation** and marks them `notrack` to prevent re-entry loops and `conntrack` collisions. |
| `input_mangle` / `output_mangle` / `forward_mangle` | `mangle (-150)` | Bypasses trusted VPN tunnels (`wg*`, `tailscale*`, `10.0.0.0/8`, `100.64.0.0/10`, `172.28.0.0/16`) and pure `ACK` packets of verified flows (`ct mark & 0x40000 != 0`), enforces the `ct packets >= 448` ceiling for `128K Boost`, and steers handshakes plus **all `FIN/SYN/RST` control packets** into `NFQUEUE 200`. |
| `*_post` (`input` / `output` / `forward`) | `-149` | Persists the fast-path bit in `conntrack` via bitwise OR (`ct mark set ct mark \| 0x40000`) without clobbering adjacent host routing marks. |

---

## 2. 12 L3/L4 Traffic Shaping Profiles (`S1–S12`) & Causal Escalation DAG

`src/polymorph.rs` implements 12 orthogonal segmentation and pacing profiles across `ClientHello`, `ServerHello`, and the initial post-handshake stream (`64 -> 128 KiB`):
- **Foundational Out-of-Order & SACK Profiles (`S1–S4`)**: `single_hole`, `disorder_reverse`, `dual_hole`, `multi_slice`.
- **Structural TLS Record & Timing Profiles (`S5–S8`)**:
  - `S5: record_guillotine` — splits coalesced `ServerHello + CCS + EncryptedExtensions + Certificate` flights strictly along every `5 B` TLS Record header in an interleaved order;
  - `S6: paced_checkerboard` — even/odd record interleaving paired with RTT-adaptive `MicroPacer` delays during post-handshake shaping;
  - `S7: paws_teardown` — injects a full-TTL `RFC 7323 PAWS` (`TSval - 2^30`) TLS `close_notify` control segment every `4 KiB`, resetting stateful middlebox trackers while being discarded by the client's RFC-compliant TCP stack as a stale timestamp;
  - `S8: window_cascade` — lossless 3-stage `TCP Window` progression.
- **Specialized Edge-Topology Profiles (`S9–S12`)**:
  - `S9: decoy_free_microslice` — `0` bounded-TTL/PAWS decoys (`uses_decoys() == false`), tight `6..12 B` window clamp, and ascending micro-slices for short IX/ECMP routes;
  - `S10: ccs_ack_gate` — wide CPE-friendly `32..64 B` window, immediate `ServerHello` emission with `PSH`, and RTT-gated release (`4.5..18 ms`) of `CCS + Certificate` via `MicroPacer`;
  - `S11: jitter_frame_morph` — aperiodic prime-length record slicing (`83, 251, 139, 397, 193, 521, 317, 109 ± 7 B`) with timing jitter against byte-budget classifiers and window throttlers;
  - `S12: inorder_record_step` — **100% strict In-Order** segmentation (`0` SACK holes, `0` reverse segments, `0` decoys) along `5 B` TLS Record boundaries for carrier `Gi-LAN SYN-Proxy / Split-TCP / LTE-PEP` middleboxes.

### Causal Escalation DAG (`causal_fallback_chain` / `escalate_causally`)
When a transport failure detector fires, the engine applies a 6-hour `u16` bitmask quarantine to the entire incompatible profile class and transitions deterministically along a causal countermeasure chain:
- **SACK Hole Stagnation (`H4`) / Carrier Split-TCP PEP (`H12`)** -> vetoes SACK-hole & out-of-order profiles -> transitions `S12: inorder_record_step -> S8: window_cascade -> S9: decoy_free_microslice` (with automatic compatibility for legitimate carrier Gi-LAN SYN-Proxy `TTL 255 -> 64` handoffs).
- **Bounded-TTL Decoy Overreach (`H14`)** -> sets `decoy_suppressed` (24h) + vetoes decoy profiles -> transitions `S9: decoy_free_microslice -> S12: inorder_record_step -> S8: window_cascade`.
- **Forged `RST` (`H2`), `FIN` (`H6`), or Silent Rogue Redirect / MITM Injection `ACK > SND.NXT` (`H16`)** -> transitions `S7: paws_teardown -> S5: record_guillotine -> S10: ccs_ack_gate -> S6: paced_checkerboard`.
- **Post-Handshake `16–24 KiB` Stream Freeze (`H7`) or `TCP Window rwnd` Throttling (`H15`)** -> enables `128K Boost` -> transitions `S11: jitter_frame_morph -> S6: paced_checkerboard -> S7: paws_teardown`.
- **Narrow `SYN+ACK` Window Blackhole (`H3`)** -> raises the subnet `SYN+ACK` floor (`>= 64 B`) -> transitions `S10: ccs_ack_gate -> S8: window_cascade`.

---

## 3. Dual-Loop Self-Learning: Kernel Reflex (`dec`) & 3-Level Cross-ASN Playbook

Frontier cleanly separates fast local subnet reflex from long-horizon cross-carrier ClickHouse synthesis:

1. **Loop 1 — Autonomous Kernel Reflex (`reflex-state.json`, sub-millisecond, standalone-capable)**:
   - Tracks `/24` IPv4 and `/48` IPv6 state (`72h` retention, `12h` UCB1 weight half-life, `6h` `local_veto_mask` quarantine, `24h` `128K Boost` / `PEP` / `NO-DECOY` flags), deduplicates parallel browser socket bursts (`250 ms` causal transition guard), and logs every escalation into `dec-*.jsonl`.
2. **Loop 2 — 3-Level Cross-ASN Playbook (`playbook.json`, synthesized by `frontier-analytics`)**:
   - **Tier 1 (`subnet_24` / `operator_pin`)**: exact `/24`, `/48`, and permanent `/32` operator pins.
   - **Tier 2 (`bgp_umbrella`)**: parent carrier BGP supernet (`/12..23` extracted from `asn.mmdb`), pooling telemetry across fragmented mobile `/24` CGNAT pools so unseen `/24` subnets inside a known ISP immediately inherit a proven profile via Longest Prefix Match.
   - **Tier 3 (`global_preferred_strategy` + `global_allowed_mask`)**: Cross-ASN consensus across independent networks for zero-penalty warm-start on previously unseen ASNs.
   - **Monotonic Rule TTL Preservation**: scheduled `Auto-Sync` updates preserve remaining rule expiration timestamps (`expires_unix_ms`) for unchanged rules so stale policies naturally age out after `48h`.
3. **Conflict-Free 4-Tier Precedence in `HeuristicsEngine`**:
   $$\text{Operator Pin} \succ \text{Local 6h Veto / Causal Override (Reflex)} \succ \text{Playbook LPM (/24} \to \text{BGP} \to \text{Global)} \succ \text{12-Arm UCB1}$$

---

## 4. 18 Transport Anomaly, Spoofing & Scanner Detectors (`H1–H18`) + `nftables` Shield

- **Handshake & Active Session Integrity (`H2`, `H3`, `H4`, `H6`, `H7`, `H10`, `H11`, `H12`, `H14`, `H15`, `H16`)**:
  - `ShardedRstGuardTable` (`1h`) drops forged transit `RST` and `FIN/TSopt` segments across the entire lifetime of fast-path tunnels while isolating post-handshake transit drops from penalizing healthy handshake profiles.
  - `H14` correlates authentic client `RST` packets arriving within `(3 * RTT).clamp(45, 550) ms` of a bounded-TTL decoy emission and automatically disables decoys on short routes.
  - `H15` detects silent middlebox receive-window clamping (`eff_rwnd <= 256 B` across consecutive `ACK`s despite negotiated `SYN wscale >= 6`).
  - `H16` detects handshake `client ACK` numbers strictly ahead of monotonic `server_max_snd_nxt` (`1..=32768 B`), catching silent transit rogue redirects and MITM payload injections (`HTTP 302` / `TLS Alert`) even when no `RST` is sent.
- **Anti-Scanner Radar & Active Probe Cloaking (`H1`, `H5`, `H8`, `H9`, `H13`, `H17`, `H18`)**:
  - `H8` (16-shard `ClientHello.Random` replay trap), `H9` (passive `SYN OS != TLS JA4` cross-validation), and **`H17`** (cross-subnet follow-up probe correlator within `<= 15 s` of an `SNI` disruption) silently divert active probers to a `Stealth Cloak` cover backend.
  - `H13` blocks stateless raw-SYN scanners (`masscan` / `zmap` via `ΔTTL = 191 / 127`) on the very first packet, while **`H18`** isolates drip/slowloris incomplete-`ClientHello` scanners while protecting real mobile subscribers through two-factor **CGNAT Human Immunity**.

---

## 5. Quality, Security & Test Coverage Audit (`v1.1.2`)

- **Formatting & Strict Clippy (`-D warnings`)**: **`0` warnings** across all three Rust crates (`frontier`, `frontier-analytics`, `frontier-web`), validated `node --check static/app.js`, 100% `EN`/`RU` i18n key parity (`370/370` DOM keys), and valid Grafana dashboard JSON schema.
- **Hot-Path Zero-Alloc Benchmark (`tests/zero_alloc_and_perf.rs`, `--release`)**: strictly **`0` heap allocations** on the packet processing path.
- **Automated Line Coverage (`cargo llvm-cov --summary-only --fail-under-lines 90`)**:
  - **`frontier`**: **`>= 92.4%` Lines**
  - **`frontier-analytics`**: **`>= 91.0%` Lines**
  - **`frontier-web`**: **`>= 90.5%` Lines**
