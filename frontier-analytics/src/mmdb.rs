use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

use maxminddb::Reader;
use serde::Deserialize;

use crate::models::{QueryResponse, StrategyPlaybook};

#[derive(Deserialize)]
struct FlexibleAsnRecord<'a> {
    autonomous_system_number: Option<u32>,
    #[serde(borrow)]
    autonomous_system_organization: Option<&'a str>,
}

#[derive(Deserialize)]
struct FlexibleCountrySub<'a> {
    #[serde(borrow)]
    iso_code: Option<&'a str>,
}

#[derive(Deserialize)]
struct FlexibleCountryRecord<'a> {
    #[serde(borrow)]
    country: Option<FlexibleCountrySub<'a>>,
    #[serde(borrow)]
    registered_country: Option<FlexibleCountrySub<'a>>,
    #[serde(borrow)]
    country_code: Option<&'a str>,
}

struct LoadedReader {
    reader: Reader<Vec<u8>>,
    mtime: Option<SystemTime>,
}

/// Offline `.mmdb` GeoIP & ASN enricher (`~300 ns/IP` in RAM, zero external network requests).
/// Supports both MaxMind GeoLite2 (`GeoLite2-ASN.mmdb` / `GeoLite2-Country.mmdb`) and DB-IP Lite `.mmdb` files,
/// and automatically hot-reloads if `.mmdb` files appear or update on disk.
pub struct MmdbEnricher {
    asn_path: Option<PathBuf>,
    country_path: Option<PathBuf>,
    asn_reader: RwLock<Option<LoadedReader>>,
    country_reader: RwLock<Option<LoadedReader>>,
}

impl MmdbEnricher {
    pub fn new(asn_path: Option<PathBuf>, country_path: Option<PathBuf>) -> Self {
        let s = Self {
            asn_path,
            country_path,
            asn_reader: RwLock::new(None),
            country_reader: RwLock::new(None),
        };
        s.maybe_reload();
        s
    }

    pub fn status(&self) -> (bool, bool) {
        let a = self.asn_reader.read().unwrap().is_some();
        let c = self.country_reader.read().unwrap().is_some();
        (a, c)
    }

    pub fn maybe_reload(&self) {
        if let Some(p) = &self.asn_path {
            reload_slot(p, &self.asn_reader);
        }
        if let Some(p) = &self.country_path {
            reload_slot(p, &self.country_reader);
        }
    }

    pub fn lookup_ip_str(&self, raw_ip: &str) -> (u32, String, String) {
        let (asn, org, cc, _) = self.lookup_cidr_or_ip(raw_ip);
        (asn, org, cc)
    }

    pub fn lookup_cidr_or_ip(&self, raw: &str) -> (u32, String, String, String) {
        let host = raw
            .trim()
            .split_once('/')
            .map_or_else(|| raw.trim(), |(ip_part, _)| ip_part.trim());
        let Ok(ip) = host.parse::<IpAddr>() else {
            return (0, String::new(), String::new(), String::new());
        };
        let canon = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 => v4,
        };
        self.lookup_full(canon)
    }

    pub fn lookup(&self, ip: IpAddr) -> (u32, String, String) {
        let (asn, org, cc, _) = self.lookup_full(ip);
        (asn, org, cc)
    }

    pub fn lookup_full(&self, ip: IpAddr) -> (u32, String, String, String) {
        let mut asn_num = 0u32;
        let mut asn_org = String::new();
        let mut country_iso = String::new();
        let mut bgp_prefix = String::new();

        if let Some(loaded) = self.asn_reader.read().unwrap().as_ref()
            && let Ok(res) = loaded.reader.lookup(ip)
        {
            if res.has_data()
                && let Ok(net) = res.network()
            {
                bgp_prefix = net.to_string();
            }
            if let Ok(Some(rec)) = res.decode::<FlexibleAsnRecord<'_>>() {
                asn_num = rec.autonomous_system_number.unwrap_or(0);
                if let Some(org) = rec.autonomous_system_organization {
                    asn_org = org.trim().to_string();
                }
            }
        }

        if let Some(loaded) = self.country_reader.read().unwrap().as_ref()
            && let Ok(res) = loaded.reader.lookup(ip)
            && let Ok(Some(rec)) = res.decode::<FlexibleCountryRecord<'_>>()
        {
            let code = rec
                .country
                .and_then(|c| c.iso_code)
                .or_else(|| rec.registered_country.and_then(|c| c.iso_code))
                .or(rec.country_code);
            if let Some(iso) = code {
                country_iso = iso.trim().to_ascii_uppercase();
            }
        }

        (asn_num, asn_org, country_iso, bgp_prefix)
    }

    pub fn enrich_query_response(&self, resp: &mut QueryResponse) {
        for row in &mut resp.grouped_rows {
            row.subnets.sort();
            row.subnets.dedup();
            let mut bgp_list: Vec<String> = Vec::new();
            for sub in &row.subnets {
                let (asn, _, cc, bgp) = self.lookup_cidr_or_ip(sub);
                if row.country.is_empty() && !cc.is_empty() {
                    row.country = cc;
                }
                if row.asn == 0 && asn > 0 {
                    row.asn = asn;
                }
                if !bgp.is_empty() && !bgp_list.contains(&bgp) {
                    bgp_list.push(bgp);
                }
            }
            row.bgp_prefixes = bgp_list;
        }
    }

    pub fn enrich_playbook(&self, pb: &mut StrategyPlaybook) {
        for rule in &mut pb.rules {
            let (asn, org, cc, bgp) = self.lookup_cidr_or_ip(&rule.cidr);
            if rule.asn == 0 && asn > 0 {
                rule.asn = asn;
            }
            if rule.as_org.is_empty() && !org.is_empty() {
                rule.as_org = org;
            }
            if rule.country.is_empty() && !cc.is_empty() {
                rule.country = cc;
            }
            if rule.bgp_prefix.is_empty() && !bgp.is_empty() {
                rule.bgp_prefix = bgp;
            }
        }
    }
}

fn reload_slot(path: &Path, slot: &RwLock<Option<LoadedReader>>) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let mtime = meta.modified().ok();
    {
        let guard = slot.read().unwrap();
        if let Some(existing) = guard.as_ref()
            && existing.mtime == mtime
        {
            return;
        }
    }
    if let Ok(reader) = Reader::open_readfile(path) {
        *slot.write().unwrap() = Some(LoadedReader { reader, mtime });
    }
}
