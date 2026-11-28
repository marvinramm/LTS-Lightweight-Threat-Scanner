//! IP → country lookup for the world map ("where does my data go").
//!
//! Data: DB-IP "IP to Country Lite" (CC BY 4.0, <https://db-ip.com>), refreshed monthly by the
//! update and converted to a compact sorted range table (`geo.bin`):
//!
//! ```text
//! "LTSGEO1\0" | u32 n4 | u32 n6 | n4 × (u32 start, u32 end, [u8;2] cc) | n6 × (u64 start, u64 end, [u8;2] cc)
//! ```
//! IPv6 ranges are stored by their upper 64 bits (allocations are never smaller than a /64).

use std::io::{self, BufRead, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

const MAGIC: &[u8; 8] = b"LTSGEO1\0";
pub const FILE: &str = "geo.bin";
pub const ATTRIBUTION: &str = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0";

#[derive(Debug, Default, Clone)]
pub struct GeoDb {
    v4: Vec<(u32, u32, [u8; 2])>,
    v6: Vec<(u64, u64, [u8; 2])>,
}

pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

fn cc(s: &str) -> Option<[u8; 2]> {
    let b = s.trim().as_bytes();
    (b.len() == 2 && b.iter().all(u8::is_ascii_alphabetic)).then(|| [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
}

impl GeoDb {
    /// Parse DB-IP CSV lines `start,end,CC` (IPv4 and/or IPv6 in any of the readers).
    pub fn from_csv<R: BufRead>(readers: impl IntoIterator<Item = R>) -> Self {
        let mut db = GeoDb::default();
        for r in readers {
            for line in r.lines().map_while(Result::ok) {
                let mut f = line.split(',');
                let (Some(a), Some(b), Some(c)) = (f.next(), f.next(), f.next().and_then(cc)) else { continue };
                match (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
                    (Ok(IpAddr::V4(s)), Ok(IpAddr::V4(e))) => db.v4.push((s.into(), e.into(), c)),
                    (Ok(IpAddr::V6(s)), Ok(IpAddr::V6(e))) => db.v6.push(((u128::from(s) >> 64) as u64, (u128::from(e) >> 64) as u64, c)),
                    _ => {}
                }
            }
        }
        db.normalize();
        db
    }

    /// Sort and merge adjacent ranges of the same country (shrinks the table considerably).
    fn normalize(&mut self) {
        fn merge<T: Copy + Ord + std::ops::Add<Output = T> + From<u8>>(v: &mut Vec<(T, T, [u8; 2])>) {
            v.sort_unstable_by_key(|r| r.0);
            let mut out: Vec<(T, T, [u8; 2])> = Vec::with_capacity(v.len());
            for r in v.drain(..) {
                if let Some(last) = out.last_mut() {
                    if last.2 == r.2 && r.0 <= last.1 + T::from(1) {
                        last.1 = last.1.max(r.1);
                        continue;
                    }
                }
                out.push(r);
            }
            *v = out;
        }
        merge(&mut self.v4);
        merge(&mut self.v6);
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// ISO 3166-1 alpha-2 country code of an address, e.g. `"DE"`.
    pub fn lookup(&self, ip: &IpAddr) -> Option<String> {
        let code = match ip {
            IpAddr::V4(v) => find(&self.v4, u32::from(*v)),
            IpAddr::V6(v) => match v.to_ipv4_mapped() {
                Some(m) => find(&self.v4, u32::from(m)),
                None => find(&self.v6, (u128::from(*v) >> 64) as u64),
            },
        }?;
        // DB-IP marks some ranges as "ZZ" (unknown)
        (code != *b"ZZ").then(|| String::from_utf8_lossy(&code).into_owned())
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut w = io::BufWriter::new(std::fs::File::create(&tmp)?);
        w.write_all(MAGIC)?;
        w.write_all(&(self.v4.len() as u32).to_le_bytes())?;
        w.write_all(&(self.v6.len() as u32).to_le_bytes())?;
        for (s, e, c) in &self.v4 {
            w.write_all(&s.to_le_bytes())?;
            w.write_all(&e.to_le_bytes())?;
            w.write_all(c)?;
        }
        for (s, e, c) in &self.v6 {
            w.write_all(&s.to_le_bytes())?;
            w.write_all(&e.to_le_bytes())?;
            w.write_all(c)?;
        }
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let mut data = Vec::new();
        std::fs::File::open(path)?.read_to_end(&mut data)?;
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "not an LTS geo database");
        if data.len() < 16 || &data[..8] != MAGIC {
            return Err(bad());
        }
        let n4 = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        let n6 = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
        if data.len() != 16 + n4 * 10 + n6 * 18 {
            return Err(bad());
        }
        let mut db = GeoDb { v4: Vec::with_capacity(n4), v6: Vec::with_capacity(n6) };
        let mut p = 16;
        for _ in 0..n4 {
            let d = &data[p..p + 10];
            db.v4.push((u32::from_le_bytes(d[0..4].try_into().unwrap()), u32::from_le_bytes(d[4..8].try_into().unwrap()), [d[8], d[9]]));
            p += 10;
        }
        for _ in 0..n6 {
            let d = &data[p..p + 18];
            db.v6.push((u64::from_le_bytes(d[0..8].try_into().unwrap()), u64::from_le_bytes(d[8..16].try_into().unwrap()), [d[16], d[17]]));
            p += 18;
        }
        Ok(db)
    }
}

fn find<T: Copy + Ord>(v: &[(T, T, [u8; 2])], x: T) -> Option<[u8; 2]> {
    let i = v.partition_point(|r| r.0 <= x);
    let r = v.get(i.checked_sub(1)?)?;
    (x <= r.1).then_some(r.2)
}

/// The geo database of `data_dir`, loaded once and reloaded when the file changes.
pub fn shared(data_dir: &Path) -> Option<Arc<GeoDb>> {
    static CACHE: Mutex<Option<(PathBuf, SystemTime, Arc<GeoDb>)>> = Mutex::new(None);
    let p = path(data_dir);
    let mtime = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
    let mut g = CACHE.lock().ok()?;
    if let Some((cp, ct, db)) = g.as_ref() {
        if *cp == p && *ct == mtime {
            return Some(db.clone());
        }
    }
    let db = Arc::new(GeoDb::load(&p).ok()?);
    *g = Some((p, mtime, db.clone()));
    Some(db)
}

/// Country of this computer's user, from the system locale (`de-DE` → `DE`).
pub fn home_country() -> Option<String> {
    let loc = sys_locale::get_locale()?;
    loc.split(['-', '_']).skip(1).find_map(|p| cc(p).map(|c| String::from_utf8_lossy(&c).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV4: &str = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n1.0.4.0,1.0.7.255,CN\n8.8.8.0,8.8.8.255,US\n10.0.0.0,10.255.255.255,ZZ\nbroken line\n";
    const CSV6: &str = "2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,IE\n2003::,2003:ff:ffff:ffff:ffff:ffff:ffff:ffff,de\n";

    #[test]
    fn parse_merge_lookup_roundtrip() {
        let db = GeoDb::from_csv([CSV4.as_bytes(), CSV6.as_bytes()]);
        // 1.0.1.0–1.0.3.255 and 1.0.4.0–1.0.7.255 (both CN) are merged
        assert_eq!(db.v4.len(), 4);
        assert_eq!(db.lookup(&"1.0.5.9".parse().unwrap()).as_deref(), Some("CN"));
        assert_eq!(db.lookup(&"8.8.8.8".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(db.lookup(&"9.9.9.9".parse().unwrap()), None);
        assert_eq!(db.lookup(&"10.1.2.3".parse().unwrap()), None, "ZZ = unknown");
        assert_eq!(db.lookup(&"2a00:1450:4001:82b::200e".parse().unwrap()).as_deref(), Some("IE"));
        assert_eq!(db.lookup(&"2003:e5:1234::1".parse().unwrap()).as_deref(), Some("DE"));
        assert_eq!(db.lookup(&"::ffff:8.8.8.8".parse().unwrap()).as_deref(), Some("US"));

        let d = tempfile::tempdir().unwrap();
        db.save(&path(d.path())).unwrap();
        let back = shared(d.path()).unwrap();
        assert_eq!(back.len(), db.len());
        assert_eq!(back.lookup(&"1.0.0.1".parse().unwrap()).as_deref(), Some("AU"));
        assert!(GeoDb::load(&d.path().join("missing")).is_err());
    }
}
