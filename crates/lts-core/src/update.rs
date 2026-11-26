//! Aktualisierung der Signaturdatenbanken.
//!
//! Ablauf:
//! 1. Feeds herunterladen nach `<daten>/feeds/` (atomar, alte Datei bleibt bei Fehlern erhalten)
//! 2. Alle Dateien in `feeds/` (inkl. vom Nutzer abgelegter ClamAV-/Hashdateien) importieren
//! 3. Neue `signatures.ltsdb` schreiben
//!
//! Quellen:
//! - **MalwareBazaar** (abuse.ch): vollständiger SHA-256-Export (wöchentlich) + Export der
//!   letzten 48 Stunden (bei jedem Update). Ein kostenloser Auth-Key von
//!   <https://auth.abuse.ch> wird mitgeschickt, falls konfiguriert.
//! - **ClamAV** (optional): `main.cvd`/`daily.cvd` von einem *eigenen* Mirror
//!   (z. B. `cvdupdate serve`). Die offiziellen ClamAV-Server erlauben keine
//!   Fremd-Clients, daher kein Standard-Download.

use crate::db::{DbBuilder, DbInfo};
use crate::import::{self, ImportStats};
use crate::util::now_unix;
use serde::Serialize;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const USER_AGENT: &str = concat!("LTS-Lightweight-Threat-Scanner/", env!("CARGO_PKG_VERSION"));
const BAZAAR_FULL: &str = "https://bazaar.abuse.ch/export/txt/sha256/full/";
const BAZAAR_RECENT: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";
const FULL_REFRESH_SECS: u64 = 7 * 24 * 3600;
/// Schutz vor unerwartet riesigen Antworten.
const MAX_DOWNLOAD: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub data_dir: PathBuf,
    pub abuse_ch_auth_key: Option<String>,
    pub clamav_mirror: Option<String>,
    /// Vollständigen MalwareBazaar-Export erzwingen.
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

/// Feeds laden und Datenbank neu bauen.
///
/// **Wichtig (Windows):** Eine geöffnete [`crate::SignatureDb`] auf `db_path` muss
/// vorher geschlossen werden, sonst schlägt das Ersetzen der Datei fehl.
/// Mit [`download_feeds`] + [`rebuild_to`] lässt sich das trennen.
pub fn update(cfg: &UpdateConfig, on_event: &dyn Fn(UpdateEvent)) -> io::Result<UpdateReport> {
    let errors = download_feeds(cfg, on_event);
    on_event(UpdateEvent::Build);
    let (info, sources) = rebuild(&cfg.data_dir)?;
    Ok(UpdateReport { info, sources, errors })
}

/// Nur herunterladen. Liefert Fehlermeldungen je Quelle (nicht fatal).
pub fn download_feeds(cfg: &UpdateConfig, on_event: &dyn Fn(UpdateEvent)) -> Vec<String> {
    let feeds = feeds_dir(&cfg.data_dir);
    let mut errors = Vec::new();
    if let Err(e) = fs::create_dir_all(&feeds) {
        errors.push(format!("Feed-Ordner: {e}"));
        return errors;
    }
    let agent = ureq::AgentBuilder::new()
        .user_agent(USER_AGENT)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .build();
    let key = cfg.abuse_ch_auth_key.as_deref().filter(|k| !k.trim().is_empty());

    let full = feeds.join("bazaar_full_sha256.zip");
    let full_age = fs::metadata(&full).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    if cfg.force_full || full_age.is_none_or(|a| a.as_secs() > FULL_REFRESH_SECS) {
        if let Err(e) = download(&agent, BAZAAR_FULL, key, &full, "MalwareBazaar (vollständig)", on_event) {
            errors.push(format!("MalwareBazaar (vollständig): {e}"));
        }
    }
    if let Err(e) = download(&agent, BAZAAR_RECENT, key, &feeds.join("bazaar_recent_sha256.txt"), "MalwareBazaar (48 h)", on_event) {
        errors.push(format!("MalwareBazaar (48 h): {e}"));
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

fn download(agent: &ureq::Agent, url: &str, auth_key: Option<&str>, dest: &Path, label: &str, on_event: &dyn Fn(UpdateEvent)) -> io::Result<()> {
    let mut req = agent.get(url);
    if let Some(k) = auth_key {
        req = req.set("Auth-Key", k);
    }
    let resp = req.call().map_err(|e| match e {
        ureq::Error::Status(401 | 403, _) => io::Error::new(io::ErrorKind::PermissionDenied, "Zugriff verweigert – abuse.ch Auth-Key in den Einstellungen hinterlegen"),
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
        return Err(io::Error::new(io::ErrorKind::InvalidData, "leere Antwort"));
    }
    on_event(UpdateEvent::Download { source: label.to_owned(), bytes: total });
    fs::rename(&part, dest)
}

/// Alle unterstützten Dateien in `feeds/` importieren und die Datenbank neu schreiben.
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
            Err(e) => stats.push(ImportStats { source: format!("{} (Fehler: {e})", f.display()), ..Default::default() }),
        }
    }
    let info = b.write(out, now_unix()).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((info, stats))
}

/// Eigene Signaturdatei in den Feed-Ordner übernehmen.
pub fn add_custom_source(data_dir: &Path, file: &Path) -> io::Result<PathBuf> {
    if !import::is_supported(file) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Nicht unterstütztes Format (erlaubt: txt, sha256, md5, hdb, hsb, cvd, cld, zip)"));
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
    fn rebuild_from_local_feeds() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("meine_liste.sha256");
        fs::write(&src, format!("{}\n", "ab".repeat(32))).unwrap();
        add_custom_source(d.path(), &src).unwrap();
        fs::write(feeds_dir(d.path()).join("ignoriert.exe"), b"x").unwrap();
        let (info, stats) = rebuild(d.path()).unwrap();
        assert_eq!(info.sha256_count, 1);
        assert_eq!(stats.len(), 1);
        let db = SignatureDb::open(&db_path(d.path())).unwrap();
        assert!(db.lookup_sha256(&[0xab; 32]).is_some());
        assert!(add_custom_source(d.path(), Path::new("x.exe")).is_err());
    }
}
