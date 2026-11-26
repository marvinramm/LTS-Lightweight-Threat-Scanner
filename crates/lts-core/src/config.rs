//! Settings shared by the CLI and the desktop app (`config.json`).

use crate::scanner::ScanProfile;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Default scan profile.
    pub profile: ScanProfile,
    /// Files larger than this are skipped (MB).
    pub max_file_size_mb: u64,
    /// Enable file-name heuristics.
    pub heuristics: bool,
    /// Additional user-defined exclusions.
    pub excludes: Vec<PathBuf>,
    /// Optional abuse.ch Auth-Key (free at auth.abuse.ch).
    pub abuse_ch_auth_key: Option<String>,
    /// Optional private ClamAV mirror (e.g. via `cvdupdate serve`).
    pub clamav_mirror: Option<String>,
    /// Update the databases on app start if they are older than 24 h.
    pub auto_update: bool,
    /// UI animations (additionally suppressed by the OS "reduce motion" setting).
    pub animations: bool,
    /// Desktop app: install new LTS releases automatically.
    pub auto_install_updates: bool,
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
            auto_install_updates: true,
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
