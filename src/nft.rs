use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

use tracing::{info, warn};

use crate::config::{AppConfig, QuicMode};

/// Renders the isolated `nftables` table script (ФТ-1) for IPv4 (`table ip <name>`)
/// and, when `targets.ipv6_ips` is configured, IPv6 (`table ip6 <name>`).
/// Never issues `flush ruleset` — strictly manages Frontier's own isolated table(s).
pub fn render_nft_table(cfg: &AppConfig) -> String {
    let mut s = String::with_capacity(4096);

    if !cfg.targets.ips.is_empty() {
        let ips_set = cfg
            .targets
            .ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        render_family_table(
            &mut s,
            cfg,
            "ip",
            "ipv4_addr",
            "ip",
            &ips_set,
            &cfg.targets.internal_bypass_cidrs,
            &cfg.syn_limiter.exclude_cidrs,
            &cfg.syn_limiter.block_cidrs,
        );
    }

    if !cfg.targets.ipv6_ips.is_empty() {
        if !s.is_empty() {
            let _ = writeln!(s);
        }
        let ips6_set = cfg
            .targets
            .ipv6_ips
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        render_family_table(
            &mut s,
            cfg,
            "ip6",
            "ipv6_addr",
            "ip6",
            &ips6_set,
            &cfg.targets.internal_bypass_ipv6_cidrs,
            &cfg.syn_limiter.exclude_ipv6_cidrs,
            &cfg.syn_limiter.block_ipv6_cidrs,
        );
    }

    s
}

#[allow(clippy::too_many_arguments)]
fn render_family_table(
    s: &mut String,
    cfg: &AppConfig,
    family: &str,
    addr_type: &str,
    addr_kw: &str,
    ips_set: &str,
    internal_bypass_cidrs: &[String],
    syn_exclude_cidrs: &[String],
    syn_block_cidrs: &[String],
) {
    let table = &cfg.nfqueue.table_name;
    let qnum = cfg.nfqueue.queue_num;
    let bypass_flag = if cfg.nfqueue.fail_open { " bypass" } else { "" };
    let fwmark = cfg.nfqueue.fwmark;
    let ct_mark = cfg.nfqueue.ct_bypass_mark;
    let keep_long_session_queue = cfg.desync.long_session_drift_enabled
        && cfg.desync.outbound_shaping_bytes > 0
        && cfg.desync.outbound_shaping_packets > 0;
    let min_shaping_ceiling =
        if cfg.desync.outbound_shaping_bytes > 0 && cfg.desync.outbound_shaping_packets > 0 {
            // Account for 128 KiB boost (`96` outbound packets) + bidirectional H2/WS ACKs
            cfg.desync
                .outbound_shaping_packets
                .max(96)
                .saturating_mul(4)
                .saturating_add(64)
        } else {
            0
        };
    let ceiling = cfg.nfqueue.packet_ceiling.max(min_shaping_ceiling);

    let ports_set = cfg
        .targets
        .ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");

    let ifaces_quoted = (!cfg.targets.exclude_ifaces.is_empty()).then(|| {
        cfg.targets
            .exclude_ifaces
            .iter()
            .map(|i| format!("\"{i}\""))
            .collect::<Vec<_>>()
            .join(", ")
    });
    let internal_cidrs_joined =
        (!internal_bypass_cidrs.is_empty()).then(|| internal_bypass_cidrs.join(", "));

    let _ = writeln!(s, "table {family} {table} {{");
    let _ = writeln!(s, "    counter syn_drops {{}}");
    let _ = writeln!(s, "    counter ban_drops {{}}");

    let _ = writeln!(
        s,
        "    set ban_ips {{\n\
         \x20       type {addr_type}\n\
         \x20       size 65535\n\
         \x20       flags timeout\n\
         \x20   }}\n\
         \x20   set ban_cidrs {{\n\
         \x20       type {addr_type}\n\
         \x20       flags interval\n\
         \x20       auto-merge\n\
         \x20   }}"
    );

    if cfg.syn_limiter.enabled {
        let _ = writeln!(
            s,
            "    set syn_meter {{\n\
             \x20       type {addr_type}\n\
             \x20       size 65535\n\
             \x20       flags dynamic,timeout\n\
             \x20       timeout {}\n\
             \x20   }}",
            cfg.syn_limiter.entry_timeout
        );
    }

    // 1. prerouting_raw: kernel IP/CIDR ban shield & SYN rate-limiter before conntrack (ФТ-1.2)
    let _ = writeln!(
        s,
        "    chain prerouting_raw {{\n\
         \x20       type filter hook prerouting priority raw; policy accept;\n\
         \x20       iifname \"lo\" accept\n\
         \x20       fib daddr type != local accept"
    );
    if !syn_block_cidrs.is_empty() {
        let blocked = syn_block_cidrs.join(", ");
        let _ = writeln!(
            s,
            "        {addr_kw} saddr {{ {blocked} }} tcp dport {{ {ports_set} }} counter name \"syn_drops\" drop"
        );
    }
    if !syn_exclude_cidrs.is_empty() {
        let cidrs = syn_exclude_cidrs.join(", ");
        let _ = writeln!(s, "        {addr_kw} saddr {{ {cidrs} }} accept");
    }
    let _ = writeln!(
        s,
        "        {addr_kw} saddr @ban_ips meta l4proto {{ tcp, udp }} th dport {{ {ports_set} }} counter name \"ban_drops\" drop\n\
         \x20       {addr_kw} saddr @ban_cidrs meta l4proto {{ tcp, udp }} th dport {{ {ports_set} }} counter name \"ban_drops\" drop"
    );
    if cfg.syn_limiter.enabled {
        let _ = writeln!(
            s,
            "        tcp dport {{ {ports_set} }} tcp flags & (syn | ack | fin | rst) == syn \\\n\
             \x20           update @syn_meter {{ {addr_kw} saddr limit rate over {}/minute burst {} packets }} \\\n\
             \x20           counter name \"syn_drops\" drop",
            cfg.syn_limiter.rate_per_minute, cfg.syn_limiter.burst
        );
    }
    let _ = writeln!(s, "    }}");

    // 2. output_predefrag (priority -401): mark SOCK_RAW segments as `notrack`
    let _ = writeln!(
        s,
        "    chain output_predefrag {{\n\
         \x20       type filter hook output priority -401; policy accept;\n\
         \x20       meta mark & {fwmark:#x} != 0 notrack\n\
         \x20   }}"
    );

    // 3. forward_mangle (Docker bridge / router FORWARD path)
    let _ = writeln!(
        s,
        "    chain forward_mangle {{\n\
         \x20       type filter hook forward priority mangle; policy accept;\n\
         \x20       ct state invalid drop"
    );
    if let Some(ref ifaces) = ifaces_quoted {
        let _ = writeln!(s, "        iifname {{ {ifaces} }} accept");
        let _ = writeln!(s, "        oifname {{ {ifaces} }} accept");
    }
    if let Some(ref int_cidrs) = internal_cidrs_joined {
        let _ = writeln!(
            s,
            "        {addr_kw} saddr {{ {int_cidrs} }} {addr_kw} daddr {{ {int_cidrs} }} accept"
        );
    }
    let udp_ceiling = cfg.quic.packet_ceiling.max(8);
    let _ = writeln!(
        s,
        "        tcp flags & (fin | syn | rst | ack) == ack ct mark & {ct_mark:#x} != 0 accept"
    );
    if !keep_long_session_queue {
        let _ = writeln!(
            s,
            "        tcp flags & (fin | syn | rst) == 0 ct packets >= {ceiling} accept"
        );
    }
    let _ = writeln!(
        s,
        "        meta mark & {fwmark:#x} == 0 {addr_kw} daddr {{ {ips_set} }} tcp dport {{ {ports_set} }} queue num {qnum}{bypass_flag}\n\
         \x20       meta mark & {fwmark:#x} == 0 {addr_kw} saddr {{ {ips_set} }} tcp sport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
    );
    match cfg.quic.mode {
        QuicMode::Protect => {
            let _ = writeln!(
                s,
                "        meta l4proto udp ct mark & {ct_mark:#x} != 0 accept\n\
                 \x20       meta l4proto udp ct packets >= {udp_ceiling} accept\n\
                 \x20       meta mark & {fwmark:#x} == 0 {addr_kw} daddr {{ {ips_set} }} udp dport {{ {ports_set} }} queue num {qnum}{bypass_flag}\n\
                 \x20       meta mark & {fwmark:#x} == 0 {addr_kw} saddr {{ {ips_set} }} udp sport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
            );
        }
        QuicMode::FastFallbackTcp => {
            let _ = writeln!(
                s,
                "        {addr_kw} daddr {{ {ips_set} }} udp dport {{ {ports_set} }} reject"
            );
        }
        QuicMode::Passthrough => {}
    }
    let _ = writeln!(s, "    }}");

    // 4. forward_post (priority -149): persist `ct_bypass_mark` bit into `ct mark` without clobbering other bits
    let _ = writeln!(
        s,
        "    chain forward_post {{\n\
         \x20       type filter hook forward priority -149; policy accept;\n\
         \x20       meta mark & {ct_mark:#x} != 0 ct mark set ct mark | {ct_mark:#x}\n\
         \x20   }}"
    );

    // 5. Local INPUT/OUTPUT hooks (active for `network_mode: "service:haproxy"` and host-network HAProxy)
    if cfg.targets.include_local_hooks {
        let _ = writeln!(
            s,
            "    chain input_mangle {{\n\
             \x20       type filter hook input priority mangle; policy accept;\n\
             \x20       iifname \"lo\" accept\n\
             \x20       ct state invalid drop"
        );
        if let Some(ref ifaces) = ifaces_quoted {
            let _ = writeln!(s, "        iifname {{ {ifaces} }} accept");
        }
        if let Some(ref int_cidrs) = internal_cidrs_joined {
            let _ = writeln!(
                s,
                "        {addr_kw} saddr {{ {int_cidrs} }} {addr_kw} daddr {{ {int_cidrs} }} accept"
            );
        }
        let _ = writeln!(
            s,
            "        tcp flags & (fin | syn | rst | ack) == ack ct mark & {ct_mark:#x} != 0 accept"
        );
        if !keep_long_session_queue {
            let _ = writeln!(
                s,
                "        tcp flags & (fin | syn | rst) == 0 ct packets >= {ceiling} accept"
            );
        }
        let _ = writeln!(
            s,
            "        meta mark & {fwmark:#x} == 0 {addr_kw} daddr {{ {ips_set} }} tcp dport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
        );
        match cfg.quic.mode {
            QuicMode::Protect => {
                let _ = writeln!(
                    s,
                    "        meta l4proto udp ct mark & {ct_mark:#x} != 0 accept\n\
                     \x20       meta l4proto udp ct packets >= {udp_ceiling} accept\n\
                     \x20       meta mark & {fwmark:#x} == 0 {addr_kw} daddr {{ {ips_set} }} udp dport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
                );
            }
            QuicMode::FastFallbackTcp => {
                let _ = writeln!(
                    s,
                    "        {addr_kw} daddr {{ {ips_set} }} udp dport {{ {ports_set} }} reject"
                );
            }
            QuicMode::Passthrough => {}
        }
        let _ = writeln!(
            s,
            "    }}\n\
             \x20   chain input_post {{\n\
             \x20       type filter hook input priority -149; policy accept;\n\
             \x20       meta mark & {ct_mark:#x} != 0 ct mark set ct mark | {ct_mark:#x}\n\
             \x20   }}\n\
             \x20   chain output_mangle {{\n\
             \x20       type filter hook output priority mangle; policy accept;\n\
             \x20       oifname \"lo\" accept"
        );
        if let Some(ref ifaces) = ifaces_quoted {
            let _ = writeln!(s, "        oifname {{ {ifaces} }} accept");
        }
        if let Some(ref int_cidrs) = internal_cidrs_joined {
            let _ = writeln!(
                s,
                "        {addr_kw} saddr {{ {int_cidrs} }} {addr_kw} daddr {{ {int_cidrs} }} accept"
            );
        }
        let _ = writeln!(
            s,
            "        tcp flags & (fin | syn | rst | ack) == ack ct mark & {ct_mark:#x} != 0 accept"
        );
        if !keep_long_session_queue {
            let _ = writeln!(
                s,
                "        tcp flags & (fin | syn | rst) == 0 ct packets >= {ceiling} accept"
            );
        }
        let _ = writeln!(
            s,
            "        meta mark & {fwmark:#x} == 0 {addr_kw} saddr {{ {ips_set} }} tcp sport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
        );
        if cfg.quic.mode == QuicMode::Protect {
            let _ = writeln!(
                s,
                "        meta l4proto udp ct mark & {ct_mark:#x} != 0 accept\n\
                 \x20       meta l4proto udp ct packets >= {udp_ceiling} accept\n\
                 \x20       meta mark & {fwmark:#x} == 0 {addr_kw} saddr {{ {ips_set} }} udp sport {{ {ports_set} }} queue num {qnum}{bypass_flag}"
            );
        }
        let _ = writeln!(
            s,
            "    }}\n\
             \x20   chain output_post {{\n\
             \x20       type filter hook output priority -149; policy accept;\n\
             \x20       meta mark & {ct_mark:#x} != 0 ct mark set ct mark | {ct_mark:#x}\n\
             \x20   }}"
        );
    }

    let _ = writeln!(s, "}}");
}

/// Parses `packets <N>` from `nft list counter ip/ip6 <table> syn_drops` output.
pub fn parse_nft_counter_packets(output: &str) -> u64 {
    let tokens: Vec<&str> = output.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "packets"
            && let Ok(n) = pair[1].parse::<u64>()
        {
            return n;
        }
    }
    0
}

pub struct NftTableGuard {
    table_name: String,
    nft_bin: String,
    has_v4: bool,
    has_v6: bool,
    active: bool,
}

impl NftTableGuard {
    pub fn apply(cfg: &AppConfig) -> Result<Self, String> {
        Self::apply_with_bin(cfg, "nft")
    }

    pub fn apply_with_bin(cfg: &AppConfig, nft_bin: &str) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            ensure_sysctl_value("/proc/sys/net/netfilter/nf_conntrack_acct", "1");
            if cfg.targets.include_local_hooks {
                // Ensure loopback SOCK_RAW packets with external client source IPs are not dropped by rp_filter
                ensure_sysctl_value("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
                ensure_sysctl_value("/proc/sys/net/ipv4/conf/lo/rp_filter", "0");
            }
        }
        #[cfg(not(target_os = "linux"))]
        warn!("skipping /proc/sys/net/* sysctl verification on non-Linux");

        let table = cfg.nfqueue.table_name.clone();
        let has_v4 = !cfg.targets.ips.is_empty();
        let has_v6 = !cfg.targets.ipv6_ips.is_empty();

        // Remove stale isolated tables if present (never `flush ruleset`!)
        if has_v4 {
            let _ = Command::new(nft_bin)
                .args(["delete", "table", "ip", &table])
                .output();
        }
        if has_v6 {
            let _ = Command::new(nft_bin)
                .args(["delete", "table", "ip6", &table])
                .output();
        }

        let script = render_nft_table(cfg);
        let mut child = Command::new(nft_bin)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to execute `{nft_bin} -f -`: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| format!("failed writing ruleset to `{nft_bin}`: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on `{nft_bin}`: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "`{nft_bin} -f -` failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        info!(
            table = %table,
            ipv4 = has_v4,
            ipv6 = has_v6,
            queue = cfg.nfqueue.queue_num,
            "applied isolated nftables table(s)"
        );
        Ok(Self {
            table_name: table,
            nft_bin: nft_bin.to_string(),
            has_v4,
            has_v6,
            active: true,
        })
    }

    pub fn is_table_present(&self) -> bool {
        let v4_ok = !self.has_v4 || self.check_family_table("ip");
        let v6_ok = !self.has_v6 || self.check_family_table("ip6");
        v4_ok && v6_ok
    }

    fn check_family_table(&self, family: &str) -> bool {
        Command::new(&self.nft_bin)
            .args(["list", "table", family, &self.table_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn read_syn_drops(&self) -> u64 {
        let mut total = 0u64;
        if self.has_v4 {
            total = total.saturating_add(self.read_family_syn_drops("ip"));
        }
        if self.has_v6 {
            total = total.saturating_add(self.read_family_syn_drops("ip6"));
        }
        total
    }

    fn read_family_syn_drops(&self, family: &str) -> u64 {
        let Ok(out) = Command::new(&self.nft_bin)
            .args(["list", "counter", family, &self.table_name, "syn_drops"])
            .output()
        else {
            return 0;
        };
        if !out.status.success() {
            return 0;
        }
        parse_nft_counter_packets(&String::from_utf8_lossy(&out.stdout))
    }

    pub fn teardown(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if self.has_v4 {
            let _ = Command::new(&self.nft_bin)
                .args(["delete", "table", "ip", &self.table_name])
                .output();
        }
        if self.has_v6 {
            let _ = Command::new(&self.nft_bin)
                .args(["delete", "table", "ip6", &self.table_name])
                .output();
        }
        info!(table = %self.table_name, "deleted isolated nftables table(s)");
    }
}

#[cfg(target_os = "linux")]
fn ensure_sysctl_value(path: &str, desired: &str) {
    let already_ok = std::fs::read_to_string(path)
        .map(|v| v.trim() == desired)
        .unwrap_or(false);
    if !already_ok && let Err(e) = std::fs::write(path, format!("{desired}\n")) {
        warn!("{path} is not `{desired}` and could not be updated automatically: {e}");
    }
}

impl Drop for NftTableGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn test_render_nft_table_never_flushes_global_ruleset_and_includes_v4_v6_chains() {
        let mut cfg = AppConfig::default();
        cfg.targets.include_local_hooks = true;
        cfg.targets.ipv6_ips.push("2001:db8::20".parse().unwrap());
        let script = render_nft_table(&cfg);

        assert!(!script.contains("flush ruleset"));
        assert!(script.contains("table ip frontier {"));
        assert!(script.contains("table ip6 frontier {"));
        assert!(script.contains("type ipv6_addr"));
        assert!(script.contains("chain prerouting_raw"));
        assert!(script.contains(
            "update @syn_meter { ip saddr limit rate over 300/minute burst 60 packets }"
        ));
        assert!(script.contains(
            "update @syn_meter { ip6 saddr limit rate over 300/minute burst 60 packets }"
        ));
        assert!(script.contains("chain output_predefrag"));
        assert!(script.contains("priority -401"));
        assert!(script.contains("notrack"));
        assert!(script.contains("chain forward_mangle"));
        assert!(script.contains("queue num 200 bypass"));
        assert!(script.contains("chain forward_post"));
        assert!(script.contains("ct mark set ct mark | 0x40000"));
        assert!(script.contains("chain input_mangle"));

        cfg.nfqueue.fail_open = false;
        cfg.syn_limiter.enabled = false;
        cfg.syn_limiter.block_cidrs = vec!["1.1.1.28/32".to_string()];
        let strict_script = render_nft_table(&cfg);
        assert!(strict_script.contains("queue num 200\n"));
        assert!(!strict_script.contains("syn_meter"));
        assert!(strict_script.contains(
            "ip saddr { 1.1.1.28/32 } tcp dport { 443 } counter name \"syn_drops\" drop"
        ));

        let sample_counter =
            "table ip frontier {\n\tcounter syn_drops {\n\t\tpackets 42 bytes 2520\n\t}\n}";
        assert_eq!(parse_nft_counter_packets(sample_counter), 42);
        assert_eq!(parse_nft_counter_packets("no counter here"), 0);
    }

    #[test]
    fn test_nft_table_guard_lifecycle_with_mock_nft_binary() {
        let tmp_dir =
            std::env::temp_dir().join(format!("frontier_nft_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let mock_nft = tmp_dir.join("mock_nft.sh");
        let log_file = tmp_dir.join("nft_calls.log");

        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> \"{}\"\n\
             if [ \"$1\" = \"-f\" ]; then\n\
               cat >/dev/null\n\
               exit 0\n\
             fi\n\
             if [ \"$1\" = \"list\" ] && [ \"$2\" = \"counter\" ]; then\n\
               echo \"packets 77 bytes 4620\"\n\
               exit 0\n\
             fi\n\
             exit 0\n",
            log_file.display()
        );
        std::fs::write(&mock_nft, script).unwrap();
        std::fs::set_permissions(&mock_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));

        let cfg = AppConfig::default();
        {
            let mut guard = NftTableGuard::apply_with_bin(&cfg, mock_nft.to_str().unwrap())
                .expect("mock nft apply must succeed");
            assert!(guard.is_table_present());
            assert_eq!(guard.read_syn_drops(), 77);
            guard.teardown();
        }

        let calls = std::fs::read_to_string(&log_file).unwrap();
        assert!(calls.contains("delete table ip frontier"));
        assert!(calls.contains("-f -"));
        assert!(calls.contains("list table ip frontier"));
        assert!(calls.contains("list counter ip frontier syn_drops"));

        assert!(NftTableGuard::apply_with_bin(&cfg, "/nonexistent/nft_bin").is_err());
        let fail_nft = tmp_dir.join("fail_nft.sh");
        std::fs::write(
            &fail_nft,
            "#!/bin/sh\ncat >/dev/null\necho 'syntax error' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let err = NftTableGuard::apply_with_bin(&cfg, fail_nft.to_str().unwrap())
            .err()
            .expect("must fail on exit 1");
        assert!(err.contains("syntax error"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
