//! Updating the signature databases.
//!
//! Steps:
//! 1. Download feeds into `<data>/feeds/` (atomic; the old file is kept on errors)
//! 2. Import every file in `feeds/` (including ClamAV/hash files placed there by the user)
//! 3. Write a new `signatures.ltsdb`
//!
//! Sources:
//! - **MalwareBazaar** (abuse.ch): full dump (weekly; TXT, falling back to the CSV dump
//!   which also carries family names) + export of the last 48 hours (on every update).
//!   The 48-hour exports are accumulated locally, so the database keeps growing even
//!   if abuse.ch withdraws the full dumps (as happened with the TXT dump: HTTP 410).
//!   A free Auth-Key from
//!   <https://auth.abuse.ch> is sent along if configured.
//! - **ClamAV** (optional): `main.cvd`/`daily.cvd` from a *private* mirror
//!   (e.g. `cvdupdate serve`). The official ClamAV servers do not allow
//!   third-party clients, so there is no default download.

use crate::db::{DbBuilder, DbInfo};
use crate::import::{self, ImportStats};
use crate::util::now_unix;
use serde::Serialize;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const USER_AGENT: &str = concat!("LTS-Lightweight-Threat-Scanner/", env!("CARGO_PKG_VERSION"));
const BAZAAR_FULL_TXT: &str = "https://bazaar.abuse.ch/export/txt/sha256/full/";
const BAZAAR_FULL_CSV: &str = "https://bazaar.abuse.ch/export/csv/full/";
/// File names in the feed folder.
const FULL_TXT_FILE: &str = "bazaar_full_sha256.zip";
const FULL_CSV_FILE: &str = "bazaar_full_csv.zip";
const RECENT_FILE: &str = "bazaar_recent_sha256.txt";
const ACCUMULATED_FILE: &str = "bazaar_accumulated.sha256";
/// Compact the accumulated file (remove duplicates) once it exceeds this size.
const ACCUMULATED_COMPACT_AT: u64 = 32 * 1024 * 1024;
const BAZAAR_RECENT: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";
const FULL_REFRESH_SECS: u64 = 7 * 24 * 3600;
/// Protection against unexpectedly huge responses.
const MAX_DOWNLOAD: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub data_dir: PathBuf,
    pub abuse_ch_auth_key: Option<String>,
    pub clamav_mirror: Option<String>,
    /// Force downloading the full MalwareBazaar export.
    pub force_full: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "phase", rename_all = "lowercase")]
pub enum UpdateEvent {
    Download { source: String, bytes: u64 },
    Build,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateReport {
    pub info: DbInfo,
    pub sources: Vec<ImportStats>,
    pub errors: Vec<String>,
}

pub fn feeds_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("feeds")
}

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("signatures.ltsdb")
}

/// Download feeds and rebuild the database.
///
/// **Important (Windows):** an open [`crate::SignatureDb`] on `db_path` must be
/// closed first, otherwise replacing the file fails. Use [`download_feeds`] +
/// [`rebuild_to`] to separate the two steps.
pub fn update(cfg: &UpdateConfig, on_event: &dyn Fn(UpdateEvent)) -> io::Result<UpdateReport> {
    let errors = download_feeds(cfg, on_event);
    on_event(UpdateEvent::Build);
    let (info, sources) = rebuild(&cfg.data_dir)?;
    Ok(UpdateReport { info, sources, errors })
}

/// Download only. Returns an error message per failed source (non-fatal).
pub fn download_feeds(cfg: &UpdateConfig, on_event: &dyn Fn(UpdateEvent)) -> Vec<String> {
    let feeds = feeds_dir(&cfg.data_dir);
    let mut errors = Vec::new();
    if let Err(e) = fs::create_dir_all(&feeds) {
        errors.push(format!("Feed folder: {e}"));
        return errors;
    }
    let agent = ureq::AgentBuilder::new()
        // honour HTTPS_PROXY / HTTP_PROXY (corporate networks)
        .try_proxy_from_env(true)
        .user_agent(USER_AGENT)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();
    let key = cfg.abuse_ch_auth_key.as_deref().filter(|k| !k.trim().is_empty());

    // Full dump: weekly. TXT first, CSV as fallback (abuse.ch retired the TXT dump with HTTP 410).
    let full_age = [FULL_TXT_FILE, FULL_CSV_FILE]
        .iter()
        .filter_map(|f| fs::metadata(feeds.join(f)).and_then(|m| m.modified()).ok())
        .max()
        .and_then(|t| t.elapsed().ok());
    if cfg.force_full || full_age.is_none_or(|a| a.as_secs() > FULL_REFRESH_SECS) {
        let txt = download(&agent, BAZAAR_FULL_TXT, key, &feeds.join(FULL_TXT_FILE), "MalwareBazaar (full)", on_event);
        if let Err(txt_err) = txt {
            if let Err(csv_err) = download(&agent, BAZAAR_FULL_CSV, key, &feeds.join(FULL_CSV_FILE), "MalwareBazaar (full CSV)", on_event) {
                // Not fatal: the accumulated 48-hour exports keep the database useful.
                errors.push(format!(
                    "MalwareBazaar full dump unavailable (TXT: {txt_err}; CSV: {csv_err}) – using the existing data plus the 48-hour exports"
                ));
            } else {
                // The TXT dump is gone for good; don't keep importing a stale copy twice.
                let _ = fs::remove_file(feeds.join(FULL_TXT_FILE));
            }
        }
    }
    let recent = feeds.join(RECENT_FILE);
    match download(&agent, BAZAAR_RECENT, key, &recent, "MalwareBazaar (48 h)", on_event) {
        Ok(()) => {
            if let Err(e) = accumulate(&recent, &feeds.join(ACCUMULATED_FILE)) {
                errors.push(format!("Accumulating MalwareBazaar hashes: {e}"));
            }
        }
        Err(e) => errors.push(format!("MalwareBazaar (48 h): {e}")),
    }

    if let Some(mirror) = cfg.clamav_mirror.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        let base = mirror.trim_end_matches('/');
        for name in ["main.cvd", "daily.cvd"] {
            if let Err(e) = download(&agent, &format!("{base}/{name}"), None, &feeds.join(name), &format!("ClamAV {name}"), on_event) {
                errors.push(format!("ClamAV {name}: {e}"));
            }
        }
    }
    errors
}

/// Append the hashes of a 48-hour export to the local, ever-growing archive.
/// Duplicates are removed when the database is built; the file itself is
/// compacted once it grows beyond [`ACCUMULATED_COMPACT_AT`].
fn accumulate(recent: &Path, archive: &Path) -> io::Result<()> {
    use std::io::{BufRead, BufReader, BufWriter};
    let hashes: Vec<String> = BufReader::new(File::open(recent)?)
        .lines()
        .map_while(Result::ok)
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| l.len() == 64 && l.bytes().all(|c| c.is_ascii_hexdigit()))
        .collect();
    {
        let mut w = BufWriter::new(fs::OpenOptions::new().create(true).append(true).open(archive)?);
        for h in &hashes {
            writeln!(w, "{h}")?;
        }
        w.flush()?;
    }
    if fs::metadata(archive)?.len() > ACCUMULATED_COMPACT_AT {
        let mut all: Vec<[u8; 32]> = BufReader::new(File::open(archive)?)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| crate::util::parse_hex::<32>(l.trim()))
            .collect();
        all.sort_unstable();
        all.dedup();
        let mut out = String::with_capacity(all.len() * 65);
        for h in &all {
            out.push_str(&crate::util::to_hex(h));
            out.push('\n');
        }
        crate::util::write_atomic(archive, out.as_bytes())?;
    }
    Ok(())
}

fn download(agent: &ureq::Agent, url: &str, auth_key: Option<&str>, dest: &Path, label: &str, on_event: &dyn Fn(UpdateEvent)) -> io::Result<()> {
    let mut req = agent.get(url);
    if let Some(k) = auth_key {
        req = req.set("Auth-Key", k);
    }
    let resp = req.call().map_err(|e| match e {
        ureq::Error::Status(401 | 403, _) => io::Error::new(io::ErrorKind::PermissionDenied, "Access denied – add your abuse.ch Auth-Key in the settings"),
        ureq::Error::Status(404 | 410, _) => io::Error::new(io::ErrorKind::NotFound, "no longer offered by the provider (HTTP 404/410)"),
        other => io::Error::other(other.to_string()),
    })?;
    let part = dest.with_extension("part");
    let mut reader = resp.into_reader().take(MAX_DOWNLOAD);
    let mut file = File::create(&part)?;
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    let mut last_report = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        total += n as u64;
        if total - last_report >= 1 << 20 {
            on_event(UpdateEvent::Download { source: label.to_owned(), bytes: total });
            last_report = total;
        }
    }
    file.sync_all()?;
    drop(file);
    if total < 64 {
        let _ = fs::remove_file(&part);
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty response"));
    }
    on_event(UpdateEvent::Download { source: label.to_owned(), bytes: total });
    fs::rename(&part, dest)
}

/// Import every supported file in `feeds/` and rewrite the database.
pub fn rebuild(data_dir: &Path) -> io::Result<(DbInfo, Vec<ImportStats>)> {
    rebuild_to(data_dir, &db_path(data_dir))
}

pub fn rebuild_to(data_dir: &Path, out: &Path) -> io::Result<(DbInfo, Vec<ImportStats>)> {
    let feeds = feeds_dir(data_dir);
    fs::create_dir_all(&feeds)?;
    let mut files: Vec<PathBuf> = fs::read_dir(&feeds)?.flatten().map(|e| e.path()).filter(|p| p.is_file() && import::is_supported(p)).collect();
    files.sort();
    let mut b = DbBuilder::new();
    let mut stats = Vec::new();
    for f in files {
        match import::import_file(&f, &mut b) {
            Ok(s) => stats.push(s),
            Err(e) => stats.push(ImportStats { source: format!("{} (error: {e})", f.display()), ..Default::default() }),
        }
    }
    let info = b.write(out, now_unix()).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((info, stats))
}

/// Copy a custom signature file into the feed folder.
pub fn add_custom_source(data_dir: &Path, file: &Path) -> io::Result<PathBuf> {
    if !import::is_supported(file) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Unsupported format (allowed: txt, sha256, md5, hdb, hsb, cvd, cld, zip)"));
    }
    let feeds = feeds_dir(data_dir);
    fs::create_dir_all(&feeds)?;
    let name = file.file_name().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let dest = feeds.join(format!("custom_{}", name.to_string_lossy()));
    fs::copy(file, &dest)?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignatureDb;

    #[test]
    fn accumulate_appends_and_compacts() {
        let d = tempfile::tempdir().unwrap();
        let recent = d.path().join("r.txt");
        let arch = d.path().join("a.sha256");
        fs::write(&recent, format!("# comment\n{}\n{}\nnot-a-hash\n", "AB".repeat(32), "cd".repeat(32))).unwrap();
        accumulate(&recent, &arch).unwrap();
        accumulate(&recent, &arch).unwrap();
        let text = fs::read_to_string(&arch).unwrap();
        assert_eq!(text.lines().count(), 4, "appended twice, deduplicated only when large");
        assert!(text.lines().all(|l| l.len() == 64 && l == l.to_lowercase()));
        // the DB build removes the duplicates
        let mut b = crate::db::DbBuilder::new();
        crate::import::import_file(&arch, &mut b).unwrap();
        let info = b.write(&d.path().join("x.ltsdb"), 0).unwrap();
        assert_eq!(info.sha256_count, 2);
    }

    #[test]
    fn rebuild_from_local_feeds() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("my_list.sha256");
        fs::write(&src, format!("{}\n", "ab".repeat(32))).unwrap();
        add_custom_source(d.path(), &src).unwrap();
        fs::write(feeds_dir(d.path()).join("ignored.exe"), b"x").unwrap();
        let (info, stats) = rebuild(d.path()).unwrap();
        assert_eq!(info.sha256_count, 1);
        assert_eq!(stats.len(), 1);
        let db = SignatureDb::open(&db_path(d.path())).unwrap();
        assert!(db.lookup_sha256(&[0xab; 32]).is_some());
        assert!(add_custom_source(d.path(), Path::new("x.exe")).is_err());
    }
}
