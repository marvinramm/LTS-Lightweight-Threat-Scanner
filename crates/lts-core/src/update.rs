//! Updating the signature databases.
//!
//! Steps:
//! 1. Download feeds into `<data>/feeds/` (atomic; the old file is kept on errors)
//! 2. Import every file in `feeds/` (including ClamAV/hash files placed there by the user)
//! 3. Write a new `signatures.ltsdb`
//!
//! Sources:
//! - **MalwareBazaar** (abuse.ch): full SHA-256 dump (weekly) + the CSV export of the last
//!   48 hours with malware family names (on every update). Since October 2026 abuse.ch
//!   only serves exports with a free Auth-Key from <https://auth.abuse.ch>, which is part
//!   of the URL (`mb-api.abuse.ch/v2/files/exports/<key>/…`); the old keyless URLs answer
//!   HTTP 410. The 48-hour exports are accumulated locally, so the database keeps growing
//!   even if the full dump is temporarily unavailable.
//! - **YARA Forge** (weekly): curated, low-false-positive YARA rules ("core" package).
//! - **CISA KEV** (daily): known exploited vulnerabilities, matched against installed software.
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
/// abuse.ch export API (v2) – the Auth-Key is inserted as a path segment.
const BAZAAR_EXPORTS: &str = "https://mb-api.abuse.ch/v2/files/exports";
const YARA_FORGE: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const CISA_KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const YARA_FILE: &str = "yara-forge-core.zip";
const KEV_FILE: &str = "kev.json";
/// DB-IP "IP to Country Lite" (CC BY 4.0) via the ip-location-db mirror – for the world map.
#[cfg(not(target_os = "android"))]
const GEO_V4: &str = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv";
#[cfg(not(target_os = "android"))]
const GEO_V6: &str = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv6.csv";
#[cfg(not(target_os = "android"))]
const MONTH_SECS: u64 = 30 * 24 * 3600;
const DAY_SECS: u64 = 24 * 3600;
/// File names in the feed folder.
const FULL_FILE: &str = "bazaar_full_sha256.zip";
const RECENT_FILE: &str = "bazaar_recent.csv";
const ACCUMULATED_FILE: &str = "bazaar_accumulated.csv";
/// Files of older LTS versions (from the retired keyless exports) – still imported.
const LEGACY_FILES: &[&str] = &["bazaar_full_csv.zip"];
const ACCUMULATED_COMPACT_AT: u64 = 32 * 1024 * 1024;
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
    /// Download YARA rules (YARA Forge).
    pub yara: bool,
    /// Maximum number of ClamAV pattern signatures translated to YARA.
    pub clamav_pattern_limit: usize,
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
    /// Usable YARA rules after the update (0 = none / disabled).
    pub yara_rules: usize,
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
    let yara_rules = if cfg.yara { record_yara_status(&cfg.data_dir, cfg.clamav_pattern_limit).rules } else { 0 };
    Ok(UpdateReport { info, yara_rules, sources, errors })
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
    match cfg.abuse_ch_auth_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        None => errors.push(
            "MalwareBazaar: abuse.ch requires a free Auth-Key for downloads since October 2026 – \
             get one at auth.abuse.ch and add it in the settings"
                .into(),
        ),
        Some(key) if !valid_key(key) => errors.push("MalwareBazaar: the Auth-Key contains invalid characters".into()),
        Some(key) => bazaar(&agent, key, cfg.force_full, &feeds, on_event, &mut errors),
    }

    let older_than = |file: &str, secs: u64| {
        fs::metadata(feeds.join(file)).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|a| a.as_secs() > secs)
    };
    if cfg.yara && (cfg.force_full || older_than(YARA_FILE, FULL_REFRESH_SECS)) {
        if let Err(e) = download(&agent, YARA_FORGE, None, &feeds.join(YARA_FILE), "YARA Forge", on_event) {
            errors.push(format!("YARA Forge rules: {e}"));
        }
    }
    if older_than(KEV_FILE, DAY_SECS) {
        if let Err(e) = download(&agent, CISA_KEV, None, &feeds.join(KEV_FILE), "CISA KEV", on_event) {
            errors.push(format!("CISA KEV list: {e}"));
        }
    }

    // location data for the world map (desktop/server only – Android can't see other apps' connections)
    #[cfg(not(target_os = "android"))]
    {
        let geo = crate::geo::path(&cfg.data_dir);
        let stale = fs::metadata(&geo).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|a| a.as_secs() > MONTH_SECS);
        if stale {
            if let Err(e) = update_geo(&agent, &cfg.data_dir, on_event) {
                errors.push(format!("World map location data: {e}"));
            }
        }
    }

    if let Some(mirror) = cfg.clamav_mirror.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        let base = mirror.trim_end_matches('/');
        // a private mirror usually lives in the LAN – honour NO_PROXY
        let agent = if crate::util::bypass_proxy(base) {
            ureq::AgentBuilder::new().user_agent(USER_AGENT).timeout_connect(Duration::from_secs(15)).timeout_read(Duration::from_secs(60)).build()
        } else {
            agent.clone()
        };
        for name in ["main.cvd", "daily.cvd"] {
            if let Err(e) = download(&agent, &format!("{base}/{name}"), None, &feeds.join(name), &format!("ClamAV {name}"), on_event) {
                errors.push(format!("ClamAV {name}: {e}"));
            }
        }
    }
    errors
}

/// abuse.ch keys are alphanumeric; anything else must not end up in a URL path.
fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn bazaar(agent: &ureq::Agent, key: &str, force_full: bool, feeds: &Path, on_event: &dyn Fn(UpdateEvent), errors: &mut Vec<String>) {
    let url = |file: &str| format!("{BAZAAR_EXPORTS}/{key}/{file}");

    // Full dump: weekly (it is regenerated hourly by abuse.ch – no need to fetch it more often).
    let full = feeds.join(FULL_FILE);
    let age = fs::metadata(&full).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    if force_full || age.is_none_or(|a| a.as_secs() > FULL_REFRESH_SECS) {
        match download(agent, &url("sha256_full.txt.zip"), Some(key), &full, "MalwareBazaar (full)", on_event) {
            Ok(()) => {
                for f in LEGACY_FILES {
                    let _ = fs::remove_file(feeds.join(f));
                }
            }
            Err(e) => errors.push(format!(
                "MalwareBazaar full dump: {e} – using the existing data plus the 48-hour exports"
            )),
        }
    }

    // Last 48 hours as CSV (includes the malware family), accumulated locally.
    let recent = feeds.join(RECENT_FILE);
    match download(agent, &url("recent.csv"), Some(key), &recent, "MalwareBazaar (48 h)", on_event) {
        Ok(()) => {
            if let Err(e) = accumulate(&recent, &feeds.join(ACCUMULATED_FILE)) {
                errors.push(format!("Accumulating MalwareBazaar hashes: {e}"));
            }
        }
        Err(e) => errors.push(format!("MalwareBazaar (48 h): {e}")),
    }
}

/// Append the rows of a 48-hour export to the local, ever-growing archive.
/// Duplicates are removed when the database is built; the file itself is
/// compacted (identical rows removed) once it grows beyond [`ACCUMULATED_COMPACT_AT`].
fn accumulate(recent: &Path, archive: &Path) -> io::Result<()> {
    use std::io::{BufRead, BufReader, BufWriter};
    let rows: Vec<String> = BufReader::new(File::open(recent)?)
        .lines()
        .map_while(Result::ok)
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    {
        let mut w = BufWriter::new(fs::OpenOptions::new().create(true).append(true).open(archive)?);
        for r in &rows {
            writeln!(w, "{r}")?;
        }
        w.flush()?;
    }
    if fs::metadata(archive)?.len() > ACCUMULATED_COMPACT_AT {
        let mut seen = std::collections::HashSet::new();
        let mut out = String::new();
        for line in BufReader::new(File::open(archive)?).lines().map_while(Result::ok) {
            if seen.insert(line.clone()) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        crate::util::write_atomic(archive, out.as_bytes())?;
    }
    Ok(())
}

/// Download `url` to `dest` atomically. `secret` (part of the URL) is redacted
/// from every error message so the Auth-Key never shows up in the UI or logs.
fn download(agent: &ureq::Agent, url: &str, secret: Option<&str>, dest: &Path, label: &str, on_event: &dyn Fn(UpdateEvent)) -> io::Result<()> {
    let redact = |msg: String| match secret {
        Some(s) if !s.is_empty() => msg.replace(s, "***"),
        _ => msg,
    };
    let resp = agent.get(url).call().map_err(|e| match e {
        ureq::Error::Status(401 | 403, _) => io::Error::new(io::ErrorKind::PermissionDenied, "access denied – check your abuse.ch Auth-Key"),
        ureq::Error::Status(404, _) if secret.is_some() => {
            io::Error::new(io::ErrorKind::NotFound, "not found (HTTP 404) – check your abuse.ch Auth-Key")
        }
        ureq::Error::Status(404 | 410, _) => io::Error::new(io::ErrorKind::NotFound, "no longer offered by the provider (HTTP 404/410)"),
        ureq::Error::Status(code, _) => io::Error::other(format!("HTTP {code}")),
        other => io::Error::other(redact(other.to_string())),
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

/// Download the DB-IP country ranges and convert them to `geo.bin` (the CSVs are removed again,
/// they must not end up in `feeds/`, where every CSV is imported as a hash list).
#[cfg(not(target_os = "android"))]
fn update_geo(agent: &ureq::Agent, data_dir: &Path, on_event: &dyn Fn(UpdateEvent)) -> io::Result<()> {
    let tmp = data_dir.join("geo-download");
    fs::create_dir_all(&tmp)?;
    let result = (|| {
        let (v4, v6) = (tmp.join("v4.csv"), tmp.join("v6.csv"));
        download(agent, GEO_V4, None, &v4, "DB-IP (IPv4)", on_event)?;
        download(agent, GEO_V6, None, &v6, "DB-IP (IPv6)", on_event)?;
        let open = |p: &Path| File::open(p).map(io::BufReader::new);
        let db = crate::geo::GeoDb::from_csv([open(&v4)?, open(&v6)?]);
        if db.len() < 10_000 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpectedly small location table"));
        }
        db.save(&crate::geo::path(data_dir))
    })();
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// Import every supported file in `feeds/` and rewrite the database.
pub fn rebuild(data_dir: &Path) -> io::Result<(DbInfo, Vec<ImportStats>)> {
    rebuild_to(data_dir, &db_path(data_dir))
}

pub fn rebuild_to(data_dir: &Path, out: &Path) -> io::Result<(DbInfo, Vec<ImportStats>)> {
    let feeds = feeds_dir(data_dir);
    fs::create_dir_all(&feeds)?;
    // YARA archives are rule files, not hash lists
    let is_yara = |p: &Path| p.file_name().is_some_and(|n| n.to_string_lossy().to_ascii_lowercase().starts_with("yara"));
    let mut files: Vec<PathBuf> = fs::read_dir(&feeds)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && import::is_supported(p) && !is_yara(p))
        .collect();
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

/// Result of compiling the YARA rules, stored in `yara.json` for status displays.
#[derive(Debug, Clone, Default, Serialize, serde::Deserialize)]
pub struct YaraStatus {
    pub rules: usize,
    pub skipped: usize,
    pub compiled_unix: u64,
}

pub fn yara_status(data_dir: &Path) -> YaraStatus {
    fs::read(data_dir.join("yara.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Compile the rules once to count them (and drop them again).
pub fn record_yara_status(data_dir: &Path, clamav_limit: usize) -> YaraStatus {
    let st = match crate::yara::YaraRules::load(data_dir, clamav_limit) {
        Some(y) => YaraStatus { rules: y.rule_count, skipped: y.skipped, compiled_unix: now_unix() },
        None => YaraStatus { compiled_unix: now_unix(), ..Default::default() },
    };
    if let Ok(json) = serde_json::to_vec(&st) {
        let _ = crate::util::write_atomic(&data_dir.join("yara.json"), &json);
    }
    st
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
        let arch = d.path().join("a.csv");
        fs::write(&recent, format!("# comment\n{}\n{}\nnot-a-hash\n", "AB".repeat(32), "cd".repeat(32))).unwrap();
        accumulate(&recent, &arch).unwrap();
        accumulate(&recent, &arch).unwrap();
        let text = fs::read_to_string(&arch).unwrap();
        assert_eq!(text.lines().count(), 6, "appended twice, deduplicated only when large");
        assert!(!text.contains("# comment"));
        // the DB build removes the duplicates
        let mut b = crate::db::DbBuilder::new();
        crate::import::import_file(&arch, &mut b).unwrap();
        let info = b.write(&d.path().join("x.ltsdb"), 0).unwrap();
        assert_eq!(info.sha256_count, 2);
    }

    #[test]
    fn key_validation() {
        assert!(valid_key("a1B2c3D4e5"));
        assert!(!valid_key("../x"));
        assert!(!valid_key("key with space"));
        assert!(!valid_key(""));
    }

    #[test]
    fn missing_key_is_reported_without_network() {
        let d = tempfile::tempdir().unwrap();
        let cfg = UpdateConfig { data_dir: d.path().into(), abuse_ch_auth_key: None, clamav_mirror: None, force_full: false, yara: false, clamav_pattern_limit: 0 };
        // a fresh KEV list → no network access in this test
        fs::create_dir_all(feeds_dir(d.path())).unwrap();
        fs::write(feeds_dir(d.path()).join(KEV_FILE), b"{}").unwrap();
        crate::geo::GeoDb::default().save(&crate::geo::path(d.path())).unwrap();
        // no key → MalwareBazaar is skipped without any request (KEV may fail offline)
        let errors = download_feeds(&cfg, &|_| {});
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("Auth-Key"));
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
