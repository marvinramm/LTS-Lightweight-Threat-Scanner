//! Persistent hash cache for incremental scans.
//!
//! For unchanged files (same size + modification time) the stored hash is reused
//! instead of reading the file again. Because the *hash* rather than the *verdict*
//! is stored, the cache stays valid across database updates: new signatures are
//! still detected immediately.
//!
//! Only files of at least [`MIN_CACHED_SIZE`] are cached – reading a small file
//! costs about as much as a cache entry, while large files make up most of the
//! bytes read.

use crate::util::fnv1a64;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"LTSCACH2";
const REC_LEN: usize = 8 + 8 + 8 + 1 + 32 + 16 + 8;
/// Files below this size are not cached.
pub const MIN_CACHED_SIZE: u64 = 128 * 1024;
/// Upper bound so the cache does not grow forever (~80 MB on disk).
pub const MAX_ENTRIES: usize = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheEntry {
    pub size: u64,
    pub mtime: i64,
    pub sha256: [u8; 32],
    pub md5: Option<[u8; 16]>,
    /// Stamp of the YARA rule set the file was found clean with (0 = not checked).
    pub yara: u64,
}

#[derive(Default)]
pub struct HashCache {
    map: HashMap<u64, CacheEntry>,
}

pub fn key_for(path: &Path) -> u64 {
    fnv1a64(path.as_os_str().as_encoded_bytes())
}

impl HashCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load the cache; start empty if the file is missing or corrupt.
    pub fn load(path: &Path) -> Self {
        Self::try_load(path).unwrap_or_default()
    }

    fn try_load(path: &Path) -> io::Result<Self> {
        let mut r = BufReader::with_capacity(1 << 16, File::open(path)?);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut n = [0u8; 8];
        r.read_exact(&mut n)?;
        let n = (u64::from_le_bytes(n) as usize).min(MAX_ENTRIES);
        let mut map = HashMap::with_capacity(n);
        let mut rec = [0u8; REC_LEN];
        for _ in 0..n {
            r.read_exact(&mut rec)?;
            let key = u64::from_le_bytes(rec[0..8].try_into().unwrap());
            let size = u64::from_le_bytes(rec[8..16].try_into().unwrap());
            let mtime = i64::from_le_bytes(rec[16..24].try_into().unwrap());
            let has_md5 = rec[24] & 1 == 1;
            let sha256: [u8; 32] = rec[25..57].try_into().unwrap();
            let md5: [u8; 16] = rec[57..73].try_into().unwrap();
            let yara = u64::from_le_bytes(rec[73..81].try_into().unwrap());
            map.insert(key, CacheEntry { size, mtime, sha256, md5: has_md5.then_some(md5), yara });
        }
        Ok(HashCache { map })
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Return the entry if size and modification time match.
    pub fn get(&self, key: u64, size: u64, mtime: i64) -> Option<&CacheEntry> {
        self.map.get(&key).filter(|e| e.size == size && e.mtime == mtime)
    }

    pub fn insert(&mut self, key: u64, e: CacheEntry) {
        self.map.insert(key, e);
    }

    pub fn extend(&mut self, it: impl IntoIterator<Item = (u64, CacheEntry)>) {
        self.map.extend(it);
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        {
            let mut w = BufWriter::with_capacity(1 << 16, File::create(&tmp)?);
            w.write_all(MAGIC)?;
            let n = self.map.len().min(MAX_ENTRIES);
            w.write_all(&(n as u64).to_le_bytes())?;
            for (k, e) in self.map.iter().take(n) {
                w.write_all(&k.to_le_bytes())?;
                w.write_all(&e.size.to_le_bytes())?;
                w.write_all(&e.mtime.to_le_bytes())?;
                w.write_all(&[e.md5.is_some() as u8])?;
                w.write_all(&e.sha256)?;
                w.write_all(&e.md5.unwrap_or([0; 16]))?;
                w.write_all(&e.yara.to_le_bytes())?;
            }
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        }
        std::fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_invalidation() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("hash.cache");
        let mut c = HashCache::new();
        let k = key_for(Path::new("/x/y.bin"));
        let e = CacheEntry { size: 10, mtime: 99, sha256: [7; 32], md5: Some([1; 16]), yara: 42 };
        c.insert(k, e);
        c.insert(1, CacheEntry { size: 1, mtime: 1, sha256: [2; 32], md5: None, yara: 0 });
        c.save(&p).unwrap();

        let c2 = HashCache::load(&p);
        assert_eq!(c2.len(), 2);
        assert_eq!(c2.get(k, 10, 99), Some(&e));
        assert_eq!(c2.get(k, 11, 99), None, "size changed");
        assert_eq!(c2.get(k, 10, 100), None, "timestamp changed");
        assert_eq!(c2.get(1, 1, 1).unwrap().md5, None);

        std::fs::write(&p, b"broken").unwrap();
        assert!(HashCache::load(&p).is_empty());
    }
}
