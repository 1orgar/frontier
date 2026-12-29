use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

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

#[derive(Deserialize)]
struct AsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<&'a str>,
}

#[derive(Deserialize)]
struct CountrySub<'a> {
    iso_code: Option<&'a str>,
}

#[derive(Deserialize)]
struct CountryRecord<'a> {
    #[serde(borrow)]
    country: Option<CountrySub<'a>>,
    #[serde(borrow)]
    registered_country: Option<CountrySub<'a>>,
}

struct MmdbHolder {
    reader: Option<Reader<Vec<u8>>>,
    mtime: Option<SystemTime>,
}

pub struct GeoIpResolver {
    asn_path: Option<PathBuf>,
    country_path: Option<PathBuf>,
    asn_db: RwLock<MmdbHolder>,
    country_db: RwLock<MmdbHolder>,
    last_reload_unix_ms: AtomicU64,
    has_any_mmdb: AtomicBool,
    cache: Mutex<HashMap<IpAddr, CacheEntry>>,
    tx: Mutex<Option<SyncSender<IpAddr>>>,
    hinted_ips: Mutex<HashSet<IpAddr>>,
    upstream_override: Option<SocketAddr>,
    rate_limit_ms: u64,
}

#[inline]
fn geo_now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl GeoIpResolver {
    /// Creates an offline `.mmdb` GeoIP/ASN resolver (`0` external internet calls!).
    /// Automatically reads `GEOIP_ASN_MMDB_PATH` (`/var/lib/frontier/geoip/asn.mmdb`) and
    /// `GEOIP_COUNTRY_MMDB_PATH` (`/var/lib/frontier/geoip/country.mmdb`) with `mtime` hot-reload.
    pub fn new() -> Arc<Self> {
        let asn_path = std::env::var("GEOIP_ASN_MMDB_PATH")
            .ok()
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from("/var/lib/frontier/geoip/asn.mmdb")));
        let country_path = std::env::var("GEOIP_COUNTRY_MMDB_PATH")
            .ok()
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from("/var/lib/frontier/geoip/country.mmdb")));
        Self::with_mmdb(asn_path, country_path)
    }

    pub fn with_mmdb(asn_path: Option<PathBuf>, country_path: Option<PathBuf>) -> Arc<Self> {
        let resolver = Arc::new(Self {
            asn_path,
            country_path,
            asn_db: RwLock::new(MmdbHolder {
                reader: None,
                mtime: None,
            }),
            country_db: RwLock::new(MmdbHolder {
                reader: None,
                mtime: None,
            }),
            last_reload_unix_ms: AtomicU64::new(0),
            has_any_mmdb: AtomicBool::new(false),
            cache: Mutex::new(HashMap::with_capacity(512)),
            tx: Mutex::new(None),
            hinted_ips: Mutex::new(HashSet::with_capacity(256)),
            upstream_override: None,
            rate_limit_ms: 100,
        });
        resolver.maybe_reload_mmdb();
        resolver
    }

    /// Creates a resolver bound to a local mock HTTP endpoint for deterministic batch unit tests.
    pub fn with_upstream(addr: SocketAddr, rate_limit_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            asn_path: None,
            country_path: None,
            asn_db: RwLock::new(MmdbHolder {
                reader: None,
                mtime: None,
            }),
            country_db: RwLock::new(MmdbHolder {
                reader: None,
                mtime: None,
            }),
            last_reload_unix_ms: AtomicU64::new(geo_now_unix_ms()),
            has_any_mmdb: AtomicBool::new(false),
            cache: Mutex::new(HashMap::with_capacity(512)),
            tx: Mutex::new(None),
            hinted_ips: Mutex::new(HashSet::new()),
            upstream_override: Some(addr),
            rate_limit_ms,
        })
    }

    pub fn mmdb_status(&self) -> (bool, bool) {
        (
            self.asn_db.read().unwrap().reader.is_some(),
            self.country_db.read().unwrap().reader.is_some(),
        )
    }

    /// Lock-free rate-limited `.mmdb` `mtime` hot-reload (checked at most every 5s in background).
    pub fn maybe_reload_mmdb(&self) {
        if self.asn_path.is_none() && self.country_path.is_none() {
            return;
        }
        let now_ms = geo_now_unix_ms();
        let prev_ms = self.last_reload_unix_ms.load(Ordering::Relaxed);
        if prev_ms > 0
            && now_ms.saturating_sub(prev_ms) < 5_000
            && self.has_any_mmdb.load(Ordering::Relaxed)
        {
            return;
        }
        if self
            .last_reload_unix_ms
            .compare_exchange(prev_ms, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let mut reloaded = false;
        if let Some(ref p) = self.asn_path
            && reload_holder(p, &self.asn_db, "ASN")
        {
            reloaded = true;
        }
        if let Some(ref p) = self.country_path
            && reload_holder(p, &self.country_db, "Country")
        {
            reloaded = true;
        }
        let (has_asn, has_cc) = self.mmdb_status();
        self.has_any_mmdb
            .store(has_asn || has_cc, Ordering::Relaxed);
        if reloaded {
            self.cache.lock().unwrap().clear();
        }
    }

    fn lookup_offline_mmdb(&self, ip: IpAddr) -> Option<GeoIpInfo> {
        let mut asn_num = 0u32;
        let mut as_org = String::new();
        let mut bgp_prefix = String::new();
        let mut cc = String::new();

        if let Some(ref r) = self.asn_db.read().unwrap().reader
            && let Ok(res) = r.lookup(ip)
        {
            if let Ok(net) = res.network() {
                bgp_prefix = net.to_string();
            }
            if let Ok(Some(rec)) = res.decode::<AsnRecord<'_>>() {
                asn_num = rec.autonomous_system_number.unwrap_or(0);
                as_org = rec
                    .autonomous_system_organization
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
        }

        if let Some(ref r) = self.country_db.read().unwrap().reader
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(rec)) = res.decode::<CountryRecord<'_>>()
            && let Some(code) = rec
                .country
                .and_then(|c| c.iso_code)
                .or_else(|| rec.registered_country.and_then(|c| c.iso_code))
        {
            cc = code.trim().to_ascii_uppercase();
        }

        if asn_num == 0 && as_org.is_empty() && cc.is_empty() {
            return None;
        }

        let (hosting, mobile) = classify_asn_org_hosting_mobile(&as_org);
        let provider = match (as_org.as_str(), asn_num) {
            ("", 0) => String::new(),
            ("", n) => format!("AS{n}"),
            (org, 0) => org.to_string(),
            (org, n) => format!("{org} (AS{n})"),
        };
        let country = if cc.is_empty() {
            String::new()
        } else {
            iso_country_name_en(&cc).to_string()
        };

        Some(GeoIpInfo {
            country_code: cc,
            country,
            region: bgp_prefix,
            provider,
            mobile,
            hosting,
        })
    }

    /// Spawns the background CGNAT-hint & GeoIP worker thread (`0` external network calls in production).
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

    /// Resolves target strings (exact IPs or CIDRs) synchronously from local RAM `.mmdb` databases
    /// (`0` blocking network I/O), and dispatches CGNAT hosting/mobile hints asynchronously.
    pub fn resolve_cached_and_enqueue<'a, I>(&self, targets: I) -> HashMap<String, GeoIpInfo>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let now = Instant::now();
        let mut out = HashMap::new();
        let mut to_enqueue = Vec::new();
        let tx_opt = self.tx.lock().unwrap().clone();
        if !self.has_any_mmdb.load(Ordering::Relaxed) {
            self.maybe_reload_mmdb();
        }
        let has_mmdb = self.has_any_mmdb.load(Ordering::Relaxed);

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

            let cached = {
                let guard = self.cache.lock().unwrap();
                guard.get(&ip).cloned()
            };
            match cached {
                Some(CacheEntry::Ready { info, at }) if now.duration_since(at) < HIT_TTL => {
                    out.insert(trimmed.to_string(), info);
                    continue;
                }
                Some(CacheEntry::Pending { at }) if now.duration_since(at) < PENDING_TTL => {
                    continue;
                }
                Some(CacheEntry::Failed { at }) if now.duration_since(at) < MISS_TTL => {
                    continue;
                }
                _ => {}
            }

            // Fast synchronous offline `.mmdb` resolution (~2 microseconds, 0 network calls!)
            if has_mmdb {
                if let Some(info) = self.lookup_offline_mmdb(ip) {
                    {
                        let mut guard = self.cache.lock().unwrap();
                        if guard.len() >= MAX_GEO_CACHE {
                            guard.retain(|_, v| {
                                matches!(v, CacheEntry::Ready { at, .. } if now.duration_since(*at) < HIT_TTL)
                            });
                        }
                        guard.insert(
                            ip,
                            CacheEntry::Ready {
                                info: info.clone(),
                                at: now,
                            },
                        );
                    }
                    if (info.hosting || info.mobile)
                        && tx_opt.is_some()
                        && self.hinted_ips.lock().unwrap().insert(ip)
                    {
                        to_enqueue.push(ip);
                    }
                    out.insert(trimmed.to_string(), info);
                    continue;
                } else if self.upstream_override.is_none() {
                    self.cache
                        .lock()
                        .unwrap()
                        .insert(ip, CacheEntry::Failed { at: now });
                    continue;
                }
            }

            if self.upstream_override.is_some() && tx_opt.is_some() {
                let mut guard = self.cache.lock().unwrap();
                if guard.len() >= MAX_GEO_CACHE {
                    guard.retain(|_, v| {
                        matches!(v, CacheEntry::Ready { at, .. } if now.duration_since(*at) < HIT_TTL)
                    });
                }
                guard.insert(ip, CacheEntry::Pending { at: now });
                to_enqueue.push(ip);
            }
        }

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
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    self.maybe_reload_mmdb();
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            self.maybe_reload_mmdb();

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

            let mut hosting_ips = Vec::new();
            let mut mobile_ips = Vec::new();

            if let Some(mock_upstream) = self.upstream_override {
                let resolved = fetch_mock_upstream_batch(&batch, mock_upstream);
                let now = Instant::now();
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
            } else {
                // Offline `.mmdb` CGNAT hint dispatch
                let guard = self.cache.lock().unwrap();
                for &ip in &batch {
                    if let Some(CacheEntry::Ready { info, .. }) = guard.get(&ip) {
                        if info.hosting {
                            hosting_ips.push(ip.to_string());
                        } else if info.mobile {
                            mobile_ips.push(ip.to_string());
                        }
                    }
                }
            }

            if !hosting_ips.is_empty() || !mobile_ips.is_empty() {
                on_cgnat_hints(hosting_ips, mobile_ips);
            }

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

fn reload_holder(path: &Path, lock: &RwLock<MmdbHolder>, label: &str) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let mtime = meta.modified().ok();
    {
        let cur = lock.read().unwrap();
        if cur.reader.is_some() && cur.mtime == mtime {
            return false;
        }
    }
    if let Ok(reader) = Reader::open_readfile(path) {
        info!(db = label, path = %path.display(), "loaded offline GeoIP2/GeoLite2 MMDB in frontier-web");
        let mut w = lock.write().unwrap();
        w.reader = Some(reader);
        w.mtime = mtime;
        true
    } else {
        false
    }
}

/// Classifies ASN organization strings into `(is_hosting_cloud, is_mobile_carrier)` offline for CGNAT hints.
pub fn classify_asn_org_hosting_mobile(as_org: &str) -> (bool, bool) {
    let low = as_org.to_ascii_lowercase();
    if low.is_empty() {
        return (false, false);
    }
    let hosting_kw = [
        "hosting",
        "cloud",
        "datacenter",
        "data center",
        "vps",
        "server",
        "colocation",
        "digitalocean",
        "hetzner",
        "ovh",
        "linode",
        "akamai connected",
        "amazon",
        "aws",
        "google llc",
        "microsoft",
        "choopa",
        "vultr",
        "contabo",
        "leaseweb",
        "m247",
        "hostkey",
        "scaleway",
    ];
    if hosting_kw.iter().any(|k| low.contains(k)) {
        return (true, false);
    }
    let mobile_kw = [
        "mobile",
        "wireless",
        "cellular",
        "gsm",
        "lte",
        "5g",
        "4g",
        "3g",
        "telefonica",
        "vodafone",
        "t-mobile",
    ];
    if mobile_kw.iter().any(|k| low.contains(k)) {
        return (false, true);
    }
    (false, false)
}

pub fn iso_country_name_en(cc: &str) -> &str {
    match cc {
        "AE" => "United Arab Emirates",
        "AM" => "Armenia",
        "AT" => "Austria",
        "AU" => "Australia",
        "AZ" => "Azerbaijan",
        "BE" => "Belgium",
        "BG" => "Bulgaria",
        "BR" => "Brazil",
        "BY" => "Belarus",
        "CA" => "Canada",
        "CH" => "Switzerland",
        "CN" => "China",
        "CY" => "Cyprus",
        "CZ" => "Czechia",
        "DE" => "Germany",
        "DK" => "Denmark",
        "EE" => "Estonia",
        "ES" => "Spain",
        "FI" => "Finland",
        "FR" => "France",
        "GB" => "United Kingdom",
        "GE" => "Georgia",
        "GR" => "Greece",
        "HK" => "Hong Kong",
        "HU" => "Hungary",
        "ID" => "Indonesia",
        "IE" => "Ireland",
        "IL" => "Israel",
        "IN" => "India",
        "IR" => "Iran",
        "IS" => "Iceland",
        "IT" => "Italy",
        "JP" => "Japan",
        "KG" => "Kyrgyzstan",
        "KR" => "South Korea",
        "KZ" => "Kazakhstan",
        "LT" => "Lithuania",
        "LU" => "Luxembourg",
        "LV" => "Latvia",
        "MD" => "Moldova",
        "NL" => "Netherlands",
        "NO" => "Norway",
        "PL" => "Poland",
        "PT" => "Portugal",
        "RO" => "Romania",
        "RS" => "Serbia",
        "RU" => "Russia",
        "SE" => "Sweden",
        "SG" => "Singapore",
        "SK" => "Slovakia",
        "TJ" => "Tajikistan",
        "TM" => "Turkmenistan",
        "TR" => "Turkey",
        "UA" => "Ukraine",
        "US" => "United States",
        "UZ" => "Uzbekistan",
        "VN" => "Vietnam",
        "ZA" => "South Africa",
        other => other,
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

/// Executes a batch GeoIP HTTP query ONLY against an explicitly configured local mock socket (`0` external internet leaks).
fn fetch_mock_upstream_batch(ips: &[IpAddr], addr: SocketAddr) -> HashMap<IpAddr, GeoIpInfo> {
    let mut out = HashMap::new();
    if ips.is_empty() {
        return out;
    }

    let queries: Vec<String> = ips.iter().map(ToString::to_string).collect();
    let Ok(body_bytes) = serde_json::to_vec(&queries) else {
        return out;
    };

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return out;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let req_head = format!(
        "POST /batch?fields=status,query,country,countryCode,regionName,city,isp,org,as,mobile,hosting&lang=en HTTP/1.1\r\n\
         Host: localhost\r\n\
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
        assert_eq!(
            classify_asn_org_hosting_mobile("Nordic Cloud Hosting Ltd"),
            (true, false)
        );
        assert_eq!(
            classify_asn_org_hosting_mobile("Nordic Mobile LTE Carrier"),
            (false, true)
        );
        assert_eq!(iso_country_name_en("FI"), "Finland");
    }
}
