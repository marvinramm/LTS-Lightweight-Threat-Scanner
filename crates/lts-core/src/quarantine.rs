//! Quarantine: detected files are defused (XOR-obfuscated) and moved into a
//! dedicated folder. They can no longer be executed by accident and other
//! antivirus products won't flag them again. Restoring is always possible.

use crate::util::{now_unix, to_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const KEY: &[u8] = b"LTS-Quarantine-v1/defused-files!";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: PathBuf,
    pub detection: String,
    pub quarantined_unix: u64,
    pub size: u64,
    pub sha256: String,
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Quarantine { dir: dir.into() }
    }

    /// Move a file into quarantine.
    pub fn add(&self, path: &Path, detection: &str) -> io::Result<QuarantineItem> {
        fs::create_dir_all(&self.dir)?;
        let original_path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let tmp_id = format!("{}-{}", now_unix(), std::process::id());
        let tmp = self.dir.join(format!("{tmp_id}.part"));

        let mut hasher = Sha256::new();
        let size = {
            let mut r = BufReader::with_capacity(1 << 16, File::open(path)?);
            let mut w = BufWriter::with_capacity(1 << 16, File::create(&tmp)?);
            let mut buf = vec![0u8; 1 << 16];
            let mut pos = 0u64;
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                xor(&mut buf[..n], pos);
                w.write_all(&buf[..n])?;
                pos += n as u64;
            }
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            pos
        };
        let sha = to_hex(&hasher.finalize());
        let id = format!("{}-{}", &sha[..16], now_unix());
        fs::rename(&tmp, self.blob(&id))?;
        let item = QuarantineItem {
            id: id.clone(),
            original_path,
            detection: detection.to_owned(),
            quarantined_unix: now_unix(),
            size,
            sha256: sha,
        };
        crate::util::write_atomic(&self.meta(&id), &serde_json::to_vec_pretty(&item).map_err(io::Error::other)?)?;
        // Only delete the original once the copy is safely on disk.
        if let Err(e) = fs::remove_file(path) {
            let _ = fs::remove_file(self.blob(&id));
            let _ = fs::remove_file(self.meta(&id));
            return Err(e);
        }
        Ok(item)
    }

    pub fn list(&self) -> Vec<QuarantineItem> {
        let mut v: Vec<QuarantineItem> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
            .collect();
        v.sort_by_key(|i| std::cmp::Reverse(i.quarantined_unix));
        v
    }

    /// Write the file back to its original location (never overwrites).
    pub fn restore(&self, id: &str) -> io::Result<PathBuf> {
        let item = self.get(id)?;
        if item.original_path.exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "A file already exists at the original location"));
        }
        if let Some(parent) = item.original_path.parent() {
            fs::create_dir_all(parent)?;
        }
        {
            let mut r = BufReader::new(File::open(self.blob(id))?);
            let mut w = BufWriter::new(File::create_new(&item.original_path)?);
            let mut buf = vec![0u8; 1 << 16];
            let mut pos = 0u64;
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                xor(&mut buf[..n], pos);
                w.write_all(&buf[..n])?;
                pos += n as u64;
            }
            w.flush()?;
        }
        self.delete(id)?;
        Ok(item.original_path)
    }

    /// Delete permanently.
    pub fn delete(&self, id: &str) -> io::Result<()> {
        validate_id(id)?;
        let _ = fs::remove_file(self.blob(id));
        fs::remove_file(self.meta(id))
    }

    fn get(&self, id: &str) -> io::Result<QuarantineItem> {
        validate_id(id)?;
        serde_json::from_slice(&fs::read(self.meta(id))?).map_err(io::Error::other)
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.lts"))
    }
    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }
}

/// IDs come from the UI – rule out path traversal.
fn validate_id(id: &str) -> io::Result<()> {
    if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid quarantine id"))
    }
}

fn xor(buf: &mut [u8], start: u64) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= KEY[((start + i as u64) % KEY.len() as u64) as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_list_restore() {
        let d = tempfile::tempdir().unwrap();
        let q = Quarantine::new(d.path().join("q"));
        let f = d.path().join("evil.exe");
        let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&f, &content).unwrap();

        let item = q.add(&f, "Test.Malware").unwrap();
        assert!(!f.exists());
        let stored = fs::read(d.path().join("q").join(format!("{}.lts", item.id))).unwrap();
        assert_ne!(stored, content, "must be stored defused");
        assert_eq!(q.list().len(), 1);

        let restored = q.restore(&item.id).unwrap();
        assert_eq!(fs::read(restored).unwrap(), content);
        assert!(q.list().is_empty());
    }

    #[test]
    fn rejects_path_traversal() {
        let d = tempfile::tempdir().unwrap();
        let q = Quarantine::new(d.path());
        assert!(q.delete("../../etc/passwd").is_err());
        assert!(q.restore("..\\x").is_err());
    }
}
