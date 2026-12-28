use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::debug;

const MAX_GEO_CACHE: usize = 4096;
const HIT_TTL: Duration = Duration::from_secs(86_400);
const MISS_TTL: Duration = Duration::from_secs(600);
const PENDING_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoIpInfo {
    pub country_code: String,
    pub country: String,
    pub region: String,
    pub provider: String,
    #[serde(default)]
    pub mobile: bool,
    #[serde(default)]
    pub hosting: bool,
}

#[derive(Clone)]
enum CacheEntry {
    Ready { info: GeoIpInfo, at: Instant },
    Pending { at: Instant },
    Failed { at: Instant },
}

pub struct GeoIpResolver {
    cache: Mutex<HashMap<IpAddr, CacheEntry>>,
    tx: Mutex<Option<SyncSender<IpAddr>>>,
    upstream_override: Option<SocketAddr>,
    rate_limit_ms: u64,
}

impl GeoIpResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            cache: Mutex::new(HashMap::with_capacity(512)),
            tx: Mutex::new(None),
            upstream_override: None,
            rate_limit_ms: 1_500,
        })
    }

    pub fn with_upstream(addr: SocketAddr, rate_limit_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            cache: Mutex::new(HashMap::with_capacity(512)),
            tx: Mutex::new(None),
            upstream_override: Some(addr),
            rate_limit_ms,
        })
    }

    /// Spawns the background batch GeoIP & ASN resolver thread (`ip-api.com/batch`, English default locale).
    pub fn spawn_worker<F>(
        self: &Arc<Self>,
        shutdown: Arc<AtomicBool>,
        on_cgnat_hints: F,
    ) -> JoinHandle<()>
    where
        F: Fn(Vec<String>, Vec<String>) + Send + 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<IpAddr>(512);
        *self.tx.lock().unwrap() = Some(tx);
        let resolver = Arc::clone(self);
        thread::Builder::new()
            .name("frontier-geoip".into())
            .spawn(move || resolver.worker_loop(rx, shutdown, on_cgnat_hints))
            .expect("spawn frontier-geoip thread")
    }

    /// Registers target strings (exact IPs or CIDRs) seen in the latest dashboard poll,
    /// enqueuing any unknown public IPs for asynchronous batch resolution and returning
    /// all currently cached `target -> GeoIpInfo` mappings (`0` blocking I/O).
    pub fn resolve_cached_and_enqueue<'a, I>(&self, targets: I) -> HashMap<String, GeoIpInfo>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let now = Instant::now();
        let mut out = HashMap::new();
        let mut to_enqueue = Vec::new();
        let tx_opt = self.tx.lock().unwrap().clone();
        let mut guard = self.cache.lock().unwrap();

        for raw in targets {
            let trimmed = raw.trim();
            if trimmed.is_empty() || out.contains_key(trimmed) {
                continue;
            }
            let Some(ip) = normalize_target_to_ip(trimmed) else {
                continue;
            };
            if let Some(local) = classify_special_ip(ip) {
                out.insert(trimmed.to_string(), local);
                continue;
            }

            match guard.get(&ip) {
                Some(CacheEntry::Ready { info, at }) if now.duration_since(*at) < HIT_TTL => {
                    out.insert(trimmed.to_string(), info.clone());
                }
                Some(CacheEntry::Pending { at }) if now.duration_since(*at) < PENDING_TTL => {}
                Some(CacheEntry::Failed { at }) if now.duration_since(*at) < MISS_TTL => {}
                _ => {
                    if tx_opt.is_some() {
                        if guard.len() >= MAX_GEO_CACHE {
                            guard.retain(|_, v| match v {
                                CacheEntry::Ready { at, .. } => now.duration_since(*at) < HIT_TTL,
                                _ => false,
                            });
                        }
                        guard.insert(ip, CacheEntry::Pending { at: now });
                        to_enqueue.push(ip);
                    }
                }
            }
        }
        drop(guard);

        if let Some(tx) = tx_opt {
            for ip in to_enqueue {
                let _ = tx.try_send(ip);
            }
        }
        out
    }

    fn worker_loop<F>(&self, rx: Receiver<IpAddr>, shutdown: Arc<AtomicBool>, on_cgnat_hints: F)
    where
        F: Fn(Vec<String>, Vec<String>),
    {
        let mut batch = Vec::with_capacity(64);
        let mut dedup = HashSet::with_capacity(64);

        while !shutdown.load(Ordering::Relaxed) {
            batch.clear();
            dedup.clear();

            match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(first) => {
                    dedup.insert(first);
                    batch.push(first);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }

            // Brief 5ms coalescing window so bursts of targets enqueued by a single poll cycle
            // batch into one HTTP request instead of splitting across SMP wakeups.
            thread::sleep(Duration::from_millis(5));

            while batch.len() < 64 {
                match rx.try_recv() {
                    Ok(ip) => {
                        if dedup.insert(ip) {
                            batch.push(ip);
                        }
                    }
                    Err(_) => break,
                }
            }

            let resolved = fetch_ip_api_batch(&batch, self.upstream_override);
            let now = Instant::now();
            let mut hosting_ips = Vec::new();
            let mut mobile_ips = Vec::new();
            {
                let mut guard = self.cache.lock().unwrap();
                for &ip in &batch {
                    if let Some(info) = resolved.get(&ip) {
                        if info.hosting {
                            hosting_ips.push(ip.to_string());
                        } else if info.mobile {
                            mobile_ips.push(ip.to_string());
                        }
                        guard.insert(
                            ip,
                            CacheEntry::Ready {
                                info: info.clone(),
                                at: now,
                            },
                        );
                    } else {
                        guard.insert(ip, CacheEntry::Failed { at: now });
                    }
                }
            }
            if !hosting_ips.is_empty() || !mobile_ips.is_empty() {
                on_cgnat_hints(hosting_ips, mobile_ips);
            }

            // Respect upstream batch rate limit (max 15 batch calls / min in production)
            let steps = self.rate_limit_ms / 100;
            for _ in 0..steps {
                if shutdown.load(Ordering::Relaxed) {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Converts an IP string (`"1.1.1.25"`) or CIDR string (`"1.1.1.0/24"`, `"2a02:6b8::/48"`)
/// into a canonical representative `IpAddr` suitable for GeoIP/ASN lookup.
pub fn normalize_target_to_ip(s: &str) -> Option<IpAddr> {
    let base = match s.split_once('/') {
        Some((addr_part, _prefix)) => addr_part.trim(),
        None => s.trim(),
    };
    let parsed: IpAddr = base.parse().ok()?;
    let canon = match parsed {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match canon {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return None;
            }
            let mut o = v4.octets();
            if s.contains('/') && o[3] == 0 {
                o[3] = 1;
            }
            Some(IpAddr::V4(Ipv4Addr::from(o)))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return None;
            }
            let mut segs = v6.segments();
            if s.contains('/') && segs[7] == 0 {
                segs[7] = 1;
            }
            Some(IpAddr::V6(Ipv6Addr::from(segs)))
        }
    }
}

pub fn classify_special_ip(ip: IpAddr) -> Option<GeoIpInfo> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 10 {
                return Some(GeoIpInfo {
                    country_code: "VPN".into(),
                    country: "WireGuard VPN".into(),
                    region: "Internal Tunnel".into(),
                    provider: "wg_* · 10.0.0.0/8".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            if o[0] == 100 && (o[1] & 0xc0) == 64 {
                return Some(GeoIpInfo {
                    country_code: "VPN".into(),
                    country: "Tailscale / Headscale".into(),
                    region: "Mesh VPN".into(),
                    provider: "100.64.0.0/10".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return Some(GeoIpInfo {
                    country_code: "LAN".into(),
                    country: "Docker Bridge".into(),
                    region: "Container Network".into(),
                    provider: "172.16.0.0/12".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            if o[0] == 192 && o[1] == 168 {
                return Some(GeoIpInfo {
                    country_code: "LAN".into(),
                    country: "Local Network".into(),
                    region: "RFC 1918".into(),
                    provider: "192.168.0.0/16".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            if v4.is_loopback() {
                return Some(GeoIpInfo {
                    country_code: "LO".into(),
                    country: "Loopback".into(),
                    region: "Localhost".into(),
                    provider: "127.0.0.0/8".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            if v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_documentation() {
                return Some(GeoIpInfo {
                    country_code: "LAN".into(),
                    country: "Reserved Subnet".into(),
                    region: "IANA Reserved".into(),
                    provider: "Local / Test-Net".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            None
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Some(GeoIpInfo {
                    country_code: "LO".into(),
                    country: "Loopback".into(),
                    region: "Localhost".into(),
                    provider: "::1/128".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            let s0 = v6.segments()[0];
            if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 {
                return Some(GeoIpInfo {
                    country_code: "LAN".into(),
                    country: "Local IPv6".into(),
                    region: "ULA / Link-Local".into(),
                    provider: "fc00::/7".into(),
                    mobile: false,
                    hosting: false,
                });
            }
            None
        }
    }
}

#[derive(Deserialize)]
struct IpApiBatchRow {
    #[serde(default)]
    status: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    country: String,
    #[serde(rename = "countryCode", default)]
    country_code: String,
    #[serde(rename = "regionName", default)]
    region_name: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    isp: String,
    #[serde(default)]
    org: String,
    #[serde(rename = "as", default)]
    as_field: String,
    #[serde(default)]
    mobile: bool,
    #[serde(default)]
    hosting: bool,
}

fn fetch_ip_api_batch(
    ips: &[IpAddr],
    upstream_override: Option<SocketAddr>,
) -> HashMap<IpAddr, GeoIpInfo> {
    let mut out = HashMap::new();
    if ips.is_empty() {
        return out;
    }

    let queries: Vec<String> = ips.iter().map(ToString::to_string).collect();
    let Ok(body_bytes) = serde_json::to_vec(&queries) else {
        return out;
    };

    let addr = if let Some(ov) = upstream_override {
        ov
    } else {
        let Ok(mut addrs) = ("ip-api.com", 80u16).to_socket_addrs() else {
            return out;
        };
        let Some(resolved) = addrs.next() else {
            return out;
        };
        resolved
    };

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return out;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let req_head = format!(
        "POST /batch?fields=status,query,country,countryCode,regionName,city,isp,org,as,mobile,hosting&lang=en HTTP/1.1\r\n\
         Host: ip-api.com\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let mut wire = Vec::with_capacity(req_head.len() + body_bytes.len());
    wire.extend_from_slice(req_head.as_bytes());
    wire.extend_from_slice(&body_bytes);
    if stream.write_all(&wire).is_err() {
        return out;
    }

    let mut resp = Vec::with_capacity(8192);
    if stream.read_to_end(&mut resp).is_err() {
        return out;
    }
    let Some(sep) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return out;
    };
    let head = String::from_utf8_lossy(&resp[..sep]);
    let raw_body = &resp[sep + 4..];
    let decoded_body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    let Ok(rows) = serde_json::from_slice::<Vec<IpApiBatchRow>>(&decoded_body) else {
        return out;
    };

    for row in rows {
        if row.status != "success" {
            continue;
        }
        let Ok(ip) = row.query.parse::<IpAddr>() else {
            continue;
        };
        let region = match (row.region_name.trim(), row.city.trim()) {
            ("", "") => String::new(),
            (r, "") => r.to_string(),
            ("", c) => c.to_string(),
            (r, c) if r.eq_ignore_ascii_case(c) => r.to_string(),
            (r, c) => format!("{r}, {c}"),
        };

        let asn_code = row
            .as_field
            .split_whitespace()
            .next()
            .filter(|s| s.starts_with("AS"))
            .unwrap_or("");
        let base_isp = if !row.isp.trim().is_empty() {
            row.isp.trim()
        } else if !row.org.trim().is_empty() {
            row.org.trim()
        } else {
            row.as_field.trim()
        };
        let provider = if !asn_code.is_empty() && !base_isp.contains(asn_code) {
            format!("{base_isp} ({asn_code})")
        } else {
            base_isp.to_string()
        };

        debug!(%ip, cc = %row.country_code, %provider, "resolved GeoIP & ISP");
        out.insert(
            ip,
            GeoIpInfo {
                country_code: row.country_code,
                country: row.country,
                region,
                provider,
                mobile: row.mobile,
                hosting: row.hosting,
            },
        );
    }
    out
}

fn decode_chunked(mut src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    while let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
        let size_str = String::from_utf8_lossy(&src[..pos]);
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        src = &src[pos + 2..];
        if chunk_len == 0 || src.len() < chunk_len {
            break;
        }
        out.extend_from_slice(&src[..chunk_len]);
        src = &src[chunk_len..];
        if src.starts_with(b"\r\n") {
            src = &src[2..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_target_and_special_ip_classification() {
        assert_eq!(
            normalize_target_to_ip("1.1.1.0/24"),
            Some("1.1.1.1".parse().unwrap())
        );
        assert_eq!(
            normalize_target_to_ip("1.1.1.25"),
            Some("1.1.1.25".parse().unwrap())
        );
        let wg = classify_special_ip("10.0.0.5".parse().unwrap()).unwrap();
        assert_eq!(wg.country_code, "VPN");
        let ts = classify_special_ip("100.64.1.9".parse().unwrap()).unwrap();
        assert_eq!(ts.country_code, "VPN");
        assert!(classify_special_ip("1.1.1.28".parse().unwrap()).is_none());
    }
}
