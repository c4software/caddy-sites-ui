//! IP geolocation with the free DB-IP "IP to City Lite" database (CC BY 4.0),
//! downloaded at startup and refreshed each month.

use crate::sync::ReadWrite;
use flate2::read::GzDecoder;
use maxminddb::{geoip2, Mmap, Reader};
use serde::Serialize;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Place {
    pub cc: String,
    pub country: String,
    pub city: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

pub struct Geo {
    dir: Option<PathBuf>,
    reader: RwLock<Option<Reader<Mmap>>>,
}

const FILE: &str = "dbip-city-lite.mmdb";
const MAX_AGE: Duration = Duration::from_secs(33 * 86400);

/// Largest database accepted (the City Lite one is ~130 MB)
const MAX_DB: u64 = 400 << 20;

/// (year, month) of a Unix timestamp
fn year_month(secs: u64) -> (i64, u32) {
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm)
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m)
}

impl Geo {
    pub fn new(dir: Option<PathBuf>) -> Geo {
        let geo = Geo { dir, reader: RwLock::new(None) };
        geo.open();
        geo
    }

    pub fn ready(&self) -> bool {
        self.reader.read().map(|r| r.is_some()).unwrap_or(false)
    }

    fn path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(FILE))
    }

    fn open(&self) {
        let Some(path) = self.path() else { return };
        match Reader::open_mmap(&path) {
            Ok(r) => *self.reader.writing() = Some(r),
            Err(e) if path.exists() => eprintln!("geo: cannot open {}: {e}", path.display()),
            Err(_) => {}
        }
    }

    fn stale(&self) -> bool {
        let Some(path) = self.path() else { return false };
        match std::fs::metadata(&path).and_then(|m| m.modified()) {
            Ok(t) => SystemTime::now().duration_since(t).unwrap_or_default() > MAX_AGE,
            Err(_) => true,
        }
    }

    fn download(&self) -> anyhow::Result<()> {
        let path = self.path().ok_or_else(|| anyhow::anyhow!("geolocation off"))?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        // This month's file appears in the first days of the month: fall back
        // to the previous one
        let mut last_err = None;
        let (y0, m0) = year_month(now);
        for back in 0..3i64 {
            // This month, then the two before (calendar months, not 20-day steps)
            let months = y0 * 12 + (m0 as i64 - 1) - back;
            let (y, m) = (months.div_euclid(12), months.rem_euclid(12) + 1);
            let url = format!("https://download.db-ip.com/free/dbip-city-lite-{y}-{m:02}.mmdb.gz");
            let tmp = path.with_extension("download");
            let got = (|| -> anyhow::Result<()> {
                let resp = ureq::get(&url).timeout(Duration::from_secs(600)).call()?;
                let mut out = std::fs::File::create(&tmp)?;
                // The database is ~130 MB: refuse anything far larger
                let copied = std::io::copy(&mut std::io::Read::take(GzDecoder::new(resp.into_reader()), MAX_DB + 1), &mut out)?;
                anyhow::ensure!(copied <= MAX_DB, "base trop grande");
                out.sync_all()?;
                drop(out);
                // Check before replacing the database in use
                Reader::open_mmap(&tmp)?;
                std::fs::rename(&tmp, &path)?;
                Ok(())
            })();
            match got {
                Ok(()) => {
                    eprintln!("geo: {url} downloaded");
                    return Ok(());
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    last_err = Some(e);
                }
            }
        }
        Err(anyhow::anyhow!("download failed: {}", last_err.map_or_else(|| "no file".to_string(), |e| e.to_string())))
    }

    /// Downloads the database when missing or older than a month, then every 12 h
    pub fn refresh_loop(&self) {
        if self.dir.is_none() {
            return;
        }
        loop {
            if self.stale() || !self.ready() {
                match self.download() {
                    Ok(()) => self.open(),
                    Err(e) => eprintln!("geo: {e}"),
                }
            }
            std::thread::sleep(Duration::from_secs(12 * 3600));
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Place> {
        let guard = self.reader.read().ok()?;
        let reader = guard.as_ref()?;
        let city: geoip2::City = reader.lookup(ip).ok()?;
        let en = |names: Option<std::collections::BTreeMap<&str, &str>>| {
            names.and_then(|n| n.get("fr").or_else(|| n.get("en")).map(|s| s.to_string())).unwrap_or_default()
        };
        let location = city.location.as_ref();
        Some(Place {
            cc: city.country.as_ref().and_then(|c| c.iso_code).unwrap_or_default().to_string(),
            country: en(city.country.and_then(|c| c.names)),
            city: en(city.city.and_then(|c| c.names)),
            lat: location.and_then(|l| l.latitude),
            lon: location.and_then(|l| l.longitude),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn year_month() {
        assert_eq!(super::year_month(0), (1970, 1));
        assert_eq!(super::year_month(1796637245), (2026, 12));
        assert_eq!(super::year_month(951782400), (2000, 2)); // 2000-02-29
    }
}
