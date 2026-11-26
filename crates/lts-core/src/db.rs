//! Kompakte Signaturdatenbank (`*.ltsdb`).
//!
//! Die Datei wird per Memory-Mapping geöffnet: Das Betriebssystem lädt nur die
//! Seiten in den RAM, die bei der binären Suche tatsächlich berührt werden.
//! Selbst mehrere Millionen Signaturen belegen dadurch kaum Arbeitsspeicher und
//! das Öffnen dauert nur Mikrosekunden.
//!
//! ## Format (Little Endian)
//! ```text
//! Header (64 Byte)
//!   0  magic        b"LTSSIG01"
//!   8  u32 version  = 1
//!  12  u32 flags    (reserviert)
//!  16  u64 created  Unix-Zeit
//!  24  u64 sha256_count
//!  32  u64 md5_count
//!  40  u64 names_count
//!  48  u64 names_offset
//!  56  u64 bloom_offset (0 = kein Bloom-Filter)
//! SHA-256-Einträge: [32 Byte Hash][u32 Namens-ID], aufsteigend sortiert
//! MD5-Einträge:     [16 Byte Hash][u32 Namens-ID], aufsteigend sortiert
//! Namenstabelle:    u32 offsets[names_count + 1], danach UTF-8-Bytes
//! Bloom-Filter:     u64 bit_count, u32 k, u32 reserviert, danach Bits (u64-Wörter)
//! ```
//!
//! ## Bloom-Filter
//! Fast alle gescannten Dateien sind sauber. Der Bloom-Filter (12 Bit pro
//! Signatur, ≈0,3 % Fehlalarmrate) beantwortet diese Anfragen, ohne die großen
//! Hash-Tabellen anzufassen – so bleibt auch bei Millionen Signaturen nur gut
//! 1 MB pro Million Einträge im Arbeitsspeicher. Die Bitpositionen werden direkt
//! aus den (ohnehin zufällig verteilten) Hash-Bytes abgeleitet: keine Zusatzkosten.

use memmap2::Mmap;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"LTSSIG01";
pub const FORMAT_VERSION: u32 = 1;
const HEADER_LEN: usize = 64;
const SHA_REC: usize = 32 + 4;
const MD5_REC: usize = 16 + 4;
const BLOOM_BITS_PER_ENTRY: u64 = 12;
const BLOOM_K: u32 = 8;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("E/A-Fehler: {0}")]
    Io(#[from] io::Error),
    #[error("ungültige Signaturdatenbank: {0}")]
    Format(&'static str),
}

/// Metadaten einer geladenen Datenbank.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DbInfo {
    pub sha256_count: u64,
    pub md5_count: u64,
    pub names_count: u64,
    pub created_unix: u64,
    pub file_size: u64,
}

impl DbInfo {
    pub fn total(&self) -> u64 {
        self.sha256_count + self.md5_count
    }
}

/// Schreibgeschützte, speicherabgebildete Signaturdatenbank.
pub struct SignatureDb {
    map: Option<Mmap>,
    info: DbInfo,
    sha_off: usize,
    md5_off: usize,
    names_off: usize,
    /// (Byte-Offset der Bits, Anzahl Bits, k)
    bloom: Option<(usize, u64, u32)>,
}

impl SignatureDb {
    /// Leere Datenbank (nur eingebaute Signaturen wie EICAR greifen).
    pub fn empty() -> Self {
        SignatureDb { map: None, info: DbInfo::default(), sha_off: 0, md5_off: 0, names_off: 0, bloom: None }
    }

    /// Datenbank öffnen und Struktur validieren.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let file = File::open(path)?;
        // SAFETY: Die Datei wird nur lesend abgebildet. Updates schreiben in eine
        // neue Datei und benennen sie erst um, nachdem diese Instanz geschlossen wurde.
        let map = unsafe { Mmap::map(&file)? };
        #[cfg(unix)]
        {
            // Zufälliger Zugriff (binäre Suche) – kein Read-Ahead verschwenden.
            let _ = map.advise(memmap2::Advice::Random);
        }
        Self::from_map(map)
    }

    fn from_map(map: Mmap) -> Result<Self, DbError> {
        let b = &map[..];
        if b.len() < HEADER_LEN || &b[0..8] != MAGIC {
            return Err(DbError::Format("falsche Signatur im Dateikopf"));
        }
        if rd_u32(b, 8) != FORMAT_VERSION {
            return Err(DbError::Format("nicht unterstützte Formatversion"));
        }
        let created = rd_u64(b, 16);
        let sha_n = rd_u64(b, 24);
        let md5_n = rd_u64(b, 32);
        let names_n = rd_u64(b, 40);
        let names_off = rd_u64(b, 48);

        let len = b.len() as u64;
        let sha_off = HEADER_LEN as u64;
        let md5_off = sha_n
            .checked_mul(SHA_REC as u64)
            .and_then(|x| x.checked_add(sha_off))
            .ok_or(DbError::Format("Überlauf"))?;
        let md5_end = md5_n
            .checked_mul(MD5_REC as u64)
            .and_then(|x| x.checked_add(md5_off))
            .ok_or(DbError::Format("Überlauf"))?;
        if md5_end != names_off {
            return Err(DbError::Format("inkonsistente Abschnittsgrößen"));
        }
        let table_len = names_n
            .checked_add(1)
            .and_then(|x| x.checked_mul(4))
            .ok_or(DbError::Format("Überlauf"))?;
        let strings_start = names_off.checked_add(table_len).ok_or(DbError::Format("Überlauf"))?;
        if strings_start > len {
            return Err(DbError::Format("Namenstabelle abgeschnitten"));
        }
        let last_off = rd_u32(b, (names_off + names_n * 4) as usize) as u64;
        if strings_start + last_off > len {
            return Err(DbError::Format("Namensdaten abgeschnitten"));
        }

        let bloom_off = rd_u64(b, 56);
        let bloom = if bloom_off == 0 {
            None
        } else {
            if bloom_off < strings_start + last_off || bloom_off.checked_add(16).is_none_or(|e| e > len) {
                return Err(DbError::Format("Bloom-Filter außerhalb der Datei"));
            }
            let bits = rd_u64(b, bloom_off as usize);
            let k = rd_u32(b, bloom_off as usize + 8);
            let bytes = bits.div_ceil(64).checked_mul(8).ok_or(DbError::Format("Überlauf"))?;
            if bits == 0 || k == 0 || k > 32 || bloom_off + 16 + bytes > len {
                return Err(DbError::Format("ungültiger Bloom-Filter"));
            }
            Some((bloom_off as usize + 16, bits, k))
        };

        let info = DbInfo { sha256_count: sha_n, md5_count: md5_n, names_count: names_n, created_unix: created, file_size: len };
        Ok(SignatureDb {
            info,
            bloom,
            sha_off: sha_off as usize,
            md5_off: md5_off as usize,
            names_off: names_off as usize,
            map: Some(map),
        })
    }

    pub fn info(&self) -> &DbInfo {
        &self.info
    }

    /// Muss beim Scannen zusätzlich MD5 berechnet werden?
    pub fn needs_md5(&self) -> bool {
        self.info.md5_count > 0
    }

    pub fn lookup_sha256(&self, hash: &[u8; 32]) -> Option<&str> {
        if !self.bloom_may_contain(hash) {
            return None;
        }
        let n = self.info.sha256_count as usize;
        self.lookup(self.sha_off, n, SHA_REC, hash)
    }

    pub fn lookup_md5(&self, hash: &[u8; 16]) -> Option<&str> {
        if !self.bloom_may_contain(hash) {
            return None;
        }
        let n = self.info.md5_count as usize;
        self.lookup(self.md5_off, n, MD5_REC, hash)
    }

    fn bloom_may_contain(&self, key: &[u8]) -> bool {
        let (Some(b), Some((off, bits, k))) = (self.map.as_deref(), self.bloom) else {
            return true;
        };
        bloom_positions(key, bits, k).all(|bit| {
            let word = rd_u64(b, off + (bit / 64) as usize * 8);
            word & (1 << (bit % 64)) != 0
        })
    }

    /// Interpolationssuche + binäre Suche zum Abschluss.
    ///
    /// Kryptografische Hashes sind gleichverteilt, daher lässt sich die Position
    /// eines Schlüssels aus seinen ersten 8 Bytes schätzen. Nach 1–2 Schritten ist
    /// der Suchbereich winzig: Statt ~20 über die ganze Datei verstreuter Zugriffe
    /// (binäre Suche) werden nur 1–2 Speicherseiten berührt – das hält den
    /// eingeblendeten Anteil der Datenbank klein.
    fn lookup(&self, off: usize, n: usize, rec: usize, key: &[u8]) -> Option<&str> {
        let b = self.map.as_deref()?;
        let recs = &b[off..off + n * rec];
        let klen = key.len();
        let at = |i: usize| &recs[i * rec..i * rec + klen];
        let prefix = |k: &[u8]| u64::from_be_bytes(k[..8].try_into().unwrap());
        let target = prefix(key);
        let (mut lo, mut hi) = (0usize, n);
        let (mut lo_key, mut hi_key) = (0u64, u64::MAX);
        for _ in 0..4 {
            if hi - lo < 16 {
                break;
            }
            let span = (hi_key - lo_key) as u128 + 1;
            let est = (target.saturating_sub(lo_key) as u128 * (hi - lo) as u128 / span) as usize;
            let mid = (lo + est).min(hi - 1);
            let k = at(mid);
            match k.cmp(key) {
                std::cmp::Ordering::Less => {
                    lo = mid + 1;
                    lo_key = prefix(k);
                }
                std::cmp::Ordering::Greater => {
                    hi = mid;
                    hi_key = prefix(k);
                }
                std::cmp::Ordering::Equal => return Some(self.name(rd_u32(recs, mid * rec + klen))),
            }
            if hi_key < lo_key {
                break; // kann nur bei beschädigter Sortierung passieren
            }
        }
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match at(mid).cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(self.name(rd_u32(recs, mid * rec + klen))),
            }
        }
        None
    }

    fn name(&self, id: u32) -> &str {
        const UNKNOWN: &str = "Malware.Unbekannt";
        let Some(b) = self.map.as_deref() else { return UNKNOWN };
        let n = self.info.names_count as usize;
        let id = id as usize;
        if id >= n {
            return UNKNOWN;
        }
        let table = self.names_off;
        let base = table + (n + 1) * 4;
        let start = base + rd_u32(b, table + id * 4) as usize;
        let end = base + rd_u32(b, table + (id + 1) * 4) as usize;
        if start > end || end > b.len() {
            return UNKNOWN;
        }
        std::str::from_utf8(&b[start..end]).unwrap_or(UNKNOWN)
    }
}

/// Bitpositionen per Double Hashing aus den ersten 16 Hash-Bytes.
fn bloom_positions(key: &[u8], bits: u64, k: u32) -> impl Iterator<Item = u64> {
    let h1 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let h2 = u64::from_le_bytes(key[8..16].try_into().unwrap()) | 1;
    (0..k as u64).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % bits)
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Baut eine neue Datenbank im Speicher auf und schreibt sie sortiert auf die Platte.
#[derive(Default)]
pub struct DbBuilder {
    sha: Vec<([u8; 32], u32)>,
    md5: Vec<([u8; 16], u32)>,
    names: Vec<String>,
    name_ids: HashMap<String, u32>,
}

impl DbBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Namen deduplizieren – Millionen Einträge teilen sich wenige Familiennamen.
    pub fn intern(&mut self, name: &str) -> u32 {
        if let Some(&id) = self.name_ids.get(name) {
            return id;
        }
        let id = self.names.len() as u32;
        self.names.push(name.to_owned());
        self.name_ids.insert(name.to_owned(), id);
        id
    }

    pub fn add_sha256(&mut self, hash: [u8; 32], name_id: u32) {
        self.sha.push((hash, name_id));
    }

    pub fn add_md5(&mut self, hash: [u8; 16], name_id: u32) {
        self.md5.push((hash, name_id));
    }

    pub fn len(&self) -> usize {
        self.sha.len() + self.md5.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sortieren, Duplikate entfernen und atomar nach `path` schreiben.
    pub fn write(mut self, path: &Path, created_unix: u64) -> Result<DbInfo, DbError> {
        self.sha.sort_unstable_by_key(|e| e.0);
        self.sha.dedup_by(|a, b| a.0 == b.0);
        self.md5.sort_unstable_by_key(|e| e.0);
        self.md5.dedup_by(|a, b| a.0 == b.0);

        let sha_n = self.sha.len() as u64;
        let md5_n = self.md5.len() as u64;
        let names_n = self.names.len() as u64;
        let names_off = HEADER_LEN as u64 + sha_n * SHA_REC as u64 + md5_n * MD5_REC as u64;
        let names_bytes: u64 = self.names.iter().map(|n| n.len() as u64).sum();
        let bloom_off = if sha_n + md5_n > 0 { names_off + (names_n + 1) * 4 + names_bytes } else { 0 };

        let tmp = path.with_extension("ltsdb.tmp");
        {
            let mut w = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
            let mut h = [0u8; HEADER_LEN];
            h[0..8].copy_from_slice(MAGIC);
            h[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            h[16..24].copy_from_slice(&created_unix.to_le_bytes());
            h[24..32].copy_from_slice(&sha_n.to_le_bytes());
            h[32..40].copy_from_slice(&md5_n.to_le_bytes());
            h[40..48].copy_from_slice(&names_n.to_le_bytes());
            h[48..56].copy_from_slice(&names_off.to_le_bytes());
            h[56..64].copy_from_slice(&bloom_off.to_le_bytes());
            w.write_all(&h)?;
            for (hash, id) in &self.sha {
                w.write_all(hash)?;
                w.write_all(&id.to_le_bytes())?;
            }
            for (hash, id) in &self.md5 {
                w.write_all(hash)?;
                w.write_all(&id.to_le_bytes())?;
            }
            let mut off = 0u32;
            w.write_all(&off.to_le_bytes())?;
            for n in &self.names {
                off = off
                    .checked_add(n.len() as u32)
                    .ok_or(DbError::Format("Namenstabelle zu groß"))?;
                w.write_all(&off.to_le_bytes())?;
            }
            for n in &self.names {
                w.write_all(n.as_bytes())?;
            }

            // Bloom-Filter über alle SHA-256- und MD5-Schlüssel
            let entries = sha_n + md5_n;
            if entries > 0 {
                let bits = (entries * BLOOM_BITS_PER_ENTRY).div_ceil(64) * 64;
                let mut words = vec![0u64; (bits / 64) as usize];
                let keys = self.sha.iter().map(|e| &e.0[..]).chain(self.md5.iter().map(|e| &e.0[..]));
                for key in keys {
                    for bit in bloom_positions(key, bits, BLOOM_K) {
                        words[(bit / 64) as usize] |= 1 << (bit % 64);
                    }
                }
                w.write_all(&bits.to_le_bytes())?;
                w.write_all(&BLOOM_K.to_le_bytes())?;
                w.write_all(&0u32.to_le_bytes())?;
                for word in &words {
                    w.write_all(&word.to_le_bytes())?;
                }
            }
            let f = w.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        let file_size = std::fs::metadata(path)?.len();
        Ok(DbInfo { sha256_count: sha_n, md5_count: md5_n, names_count: names_n, created_unix, file_size })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_open_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.ltsdb");
        let mut b = DbBuilder::new();
        let fam = b.intern("Win.Trojan.Test");
        let other = b.intern("Andere.Familie");
        for i in 0..10_000u32 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
            h[31] = 7;
            b.add_sha256(h, if i % 2 == 0 { fam } else { other });
        }
        let mut dup = [0u8; 32];
        dup[0] = 0xff;
        b.add_sha256(dup, fam);
        b.add_sha256(dup, fam); // Duplikat
        b.add_md5([0xab; 16], other);
        let info = b.write(&path, 1234).unwrap();
        assert_eq!(info.sha256_count, 10_001);
        assert_eq!(info.md5_count, 1);

        let db = SignatureDb::open(&path).unwrap();
        assert_eq!(db.info().created_unix, 1234);
        assert!(db.needs_md5());
        for i in [0u32, 1, 4999, 9999] {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
            h[31] = 7;
            let want = if i % 2 == 0 { "Win.Trojan.Test" } else { "Andere.Familie" };
            assert_eq!(db.lookup_sha256(&h), Some(want));
        }
        assert_eq!(db.lookup_sha256(&dup), Some("Win.Trojan.Test"));
        assert_eq!(db.lookup_sha256(&[1u8; 32]), None);
        assert_eq!(db.lookup_md5(&[0xab; 16]), Some("Andere.Familie"));
        assert_eq!(db.lookup_md5(&[0xac; 16]), None);
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad.ltsdb");
        std::fs::write(&p, b"kein gueltiges format, aber lang genug fuer einen header ......").unwrap();
        assert!(SignatureDb::open(&p).is_err());

        let good = dir.path().join("good.ltsdb");
        let mut b = DbBuilder::new();
        let id = b.intern("X");
        b.add_sha256([3; 32], id);
        b.write(&good, 1).unwrap();
        let mut bytes = std::fs::read(&good).unwrap();
        bytes.truncate(bytes.len() - 1);
        std::fs::write(&p, &bytes).unwrap();
        assert!(SignatureDb::open(&p).is_err());
    }

    #[test]
    fn bloom_filters_almost_all_misses() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.ltsdb");
        let mut b = DbBuilder::new();
        let id = b.intern("X");
        for i in 0..20_000u32 {
            b.add_sha256(Sha256::digest(i.to_le_bytes()).into(), id);
        }
        b.write(&path, 0).unwrap();
        let db = SignatureDb::open(&path).unwrap();
        assert!(db.bloom.is_some());
        // keine falschen Negative
        for i in 0..20_000u32 {
            assert!(db.lookup_sha256(&Sha256::digest(i.to_le_bytes()).into()).is_some());
        }
        // Fehlalarmrate des Filters < 1 %
        let fp = (100_000u32..200_000)
            .filter(|i| db.bloom_may_contain(&Sha256::digest(i.to_le_bytes())))
            .count();
        assert!(fp < 1_000, "Bloom-Fehlalarme: {fp}");
    }

    #[test]
    fn interpolation_handles_skewed_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.ltsdb");
        let mut b = DbBuilder::new();
        let id = b.intern("S");
        // stark geclusterte Schlüssel (Worst Case für Interpolation)
        let keys: Vec<[u8; 32]> = (0..5000u32)
            .map(|i| {
                let mut h = [0u8; 32];
                if i % 100 == 0 { h[0] = 0xff; }
                h[28..].copy_from_slice(&i.to_be_bytes());
                h
            })
            .collect();
        for k in &keys {
            b.add_sha256(*k, id);
        }
        b.write(&path, 0).unwrap();
        let mut db = SignatureDb::open(&path).unwrap();
        db.bloom = None;
        for k in &keys {
            assert!(db.lookup_sha256(k).is_some());
        }
        let mut miss = keys[17];
        miss[31] ^= 0x80;
        miss[27] = 1;
        assert!(db.lookup_sha256(&miss).is_none());
    }

    #[test]
    fn empty_db_finds_nothing() {
        let db = SignatureDb::empty();
        assert_eq!(db.lookup_sha256(&[0; 32]), None);
        assert!(!db.needs_md5());
    }
}
