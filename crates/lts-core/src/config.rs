//! Gemeinsame Einstellungen für CLI und Desktop-App (`config.json`).

use crate::scanner::ScanProfile;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Standard-Scanprofil.
    pub profile: ScanProfile,
    /// Dateien über dieser Größe werden übersprungen (MB).
    pub max_file_size_mb: u64,
    /// Namens-Heuristiken aktivieren.
    pub heuristics: bool,
    /// Zusätzliche, vom Nutzer gewählte Ausnahmen.
    pub excludes: Vec<PathBuf>,
    /// Optionaler abuse.ch Auth-Key (kostenlos unter auth.abuse.ch).
    pub abuse_ch_auth_key: Option<String>,
    /// Optionaler eigener ClamAV-Mirror (z. B. via `cvdupdate serve`).
    pub clamav_mirror: Option<String>,
    /// Beim Start der App Datenbanken aktualisieren, wenn älter als 24 h.
    pub auto_update: bool,
    /// UI-Animationen (werden zusätzlich durch „Bewegung reduzieren“ des OS gedämpft).
    pub animations: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            profile: ScanProfile::Balanced,
            max_file_size_mb: 512,
            heuristics: true,
            excludes: Vec::new(),
            abuse_ch_auth_key: None,
            clamav_mirror: None,
            auto_update: true,
            animations: true,
        }
    }
}

impl Settings {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    pub fn load(data_dir: &Path) -> Self {
        std::fs::read(Self::path(data_dir))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        crate::util::write_atomic(&Self::path(data_dir), &json)
    }
}
