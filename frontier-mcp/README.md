# `frontier-mcp` — Read-Only Model Context Protocol Server (`v1.3.1`)

**English** | [Русский](README.ru.md)

`frontier-mcp` is a standalone, strictly **Read-Only** Rust MCP server (`Streamable HTTP` `POST /mcp` on `:9920` + `--stdio`) that exposes pre-aggregated operational intelligence from `frontier` (`:9104`) and `frontier-analytics` (`:9910`) to LLM clients (Antigravity, Claude Desktop / Claude Code, Cursor, MCP Inspector, LiteLLM) without requiring SSH host access or risking any state mutation.

## Key Capabilities
- **Architecturally Read-Only:** permits only `GET` calls to `frontier:9104` and read-only `GET` / `POST /api/v1/query` / `POST /api/v1/export` (`jsonl`) slice reads on `frontier-analytics:9910`. All 9 tools publish `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`.
- **Subscriber vs. Scanner Separation:** automatically excludes zero-handshake external cloud/scanner probes (Azure, AWS, DigitalOcean, Shodan, Censys) from subscriber carrier Win-Rate calculations.
- **Automatic Check-to-Check Deltas:** tracks handshakes, `SOCK_RAW` counters, kernel ban drops, `Int8 NeuralEngine` model version, and `HHI` dispersion deltas across consecutive `frontier_status_briefing` invocations.
- **Dual Transport & Brute-Force Lockout Guard:** MCP `Streamable HTTP` (`POST /mcp`, `GET /mcp`, `DELETE /mcp`, `GET /healthz`) with `MCP-Session-Id`, `Origin` DNS-rebinding protection, constant-time Bearer / `X-API-Key` auth, and automatic **IP brute-force lockout** (`HTTP 429` + `Retry-After`, default `5` failed attempts in `60s` -> `900s` ban with `2x` progressive backoff up to `24h` and anti-spoofing `X-Forwarded-For` proxy trust), plus local `--stdio` JSON-RPC 2.0 mode.

## Tools, Prompts & Resources
- **Tools (`readOnlyHint: true`):**
  1. `frontier_status_briefing(window_minutes=60)` — executive server & carrier health snapshot with check-to-check deltas.
  2. `frontier_carrier_sla(hours=6, country?, include_scanners=false, limit=25)` — per-carrier `ASN` SLA & `HMM + Viterbi` regime matrix.
  3. `frontier_investigate_target(target, hours=24, only_failures=true, limit=20)` — deep forensic drill-down for a carrier brand (`"Т2"`, `"Tele2"`, `"Ростелеком"`, `"МТС"`), `ASN`, `/24` or `/48` CIDR, IP, or `SNI`, including decoded `local_veto_mask` names.
  4. `frontier_ml_and_playbook()` — `Int8 Residual NeuralEngine` dispersion (`HHI`, `ETC mimicry`) & live kernel vs. ClickHouse `StrategyPlaybook` diff.
  5. `frontier_perimeter_shield(hours=6, limit=20)` — `nftables` `prerouting_raw` bans, 2FA `CGNAT` immune gateways, `H1–H24` counters, and top external scanner `ASN`s.
  6. `frontier_packet_xray(only_anomalies=false, target_filter?, limit=10)` — byte-level TCP/TLS & UDP/QUIC handshake anatomy.
  7. `frontier_root_cause_diagnosis(target, hours=24, episode_gap_secs=60, max_events=2500)` — automated carrier/subnet root-cause diagnosis separating Pre-SNI radio/3WHS packet loss from Target-SNI TLS shaping failures, isolating BGP vs `/24` vs single-IP blast radius, clustering chronological failure episodes (RTT spikes & `ΔTTL` middlebox signatures), decoding `local_veto_mask` cascades, and ranking diagnostic findings.
  8. `frontier_timeline_anomalies(target?, hours=24, bucket_minutes=60)` — bucketed chronological timeline contrasting Pre-SNI loss vs Target-SNI TLS Win-Rate, median/p95 `SYN RTT`, winning vs failing profiles, and `[DEGRADATION SPIKE]` flags.
  9. `frontier_compare_profiles(target?, hours=24, os_filter?)` — 18-profile physics cross-tabulation against client OS/`TSopt` (`Windows no-TSopt` vs `iOS`/`Android`), `SYN+ACK` window width, TCP retransmission rate, RTT, and `TLS ECH` flags.
- **Prompts:** `server-health`, `investigate-carrier`, `perimeter-security-digest`, `diagnose-carrier-incident`.
- **Resources:** `frontier://status/live`, `frontier://ml/status`, `frontier://playbook/live`.
