//! Settings shared by the CLI and the desktop app (`config.json`).

use crate::lang::LangPref;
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
    /// UI language (`auto` follows the system).
    pub language: LangPref,
    /// Deep scan: look inside ZIP-based archives (zip, jar, apk, docx, …).
    pub scan_archives: bool,
    /// Deep scan: also check the executables of running programs.
    pub scan_processes: bool,
    /// Deep scan: also check programs started automatically (autostart, services, tasks).
    pub scan_autostart: bool,
    /// Desktop app: start with the system, minimized to the tray.
    pub start_with_system: bool,
    /// Desktop app: closing the window keeps LTS running in the tray.
    pub close_to_tray: bool,
    /// Desktop app: show a notification when a background scan finds something.
    pub notifications: bool,
    /// Desktop app: scheduled background scan.
    pub schedule: Schedule,
    /// Pattern matching with YARA rules (YARA Forge, own rules, ClamAV patterns).
    pub yara: bool,
    /// Maximum number of ClamAV pattern signatures translated to YARA (0 = none).
    pub clamav_pattern_limit: usize,
    /// The welcome screen has been completed.
    pub onboarded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleInterval {
    #[default]
    Off,
    Daily,
    Weekly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduledKind {
    #[default]
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    pub interval: ScheduleInterval,
    pub kind: ScheduledKind,
    /// Local hour (0–23) from which the scan may start.
    pub hour: u8,
}

impl Default for Schedule {
    fn default() -> Self {
        Schedule { interval: ScheduleInterval::Weekly, kind: ScheduledKind::Quick, hour: 12 }
    }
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
            language: LangPref::Auto,
            scan_archives: true,
            scan_processes: true,
            scan_autostart: true,
            start_with_system: false,
            close_to_tray: true,
            notifications: true,
            schedule: Schedule::default(),
            yara: true,
            clamav_pattern_limit: 10_000,
            onboarded: false,
        }
    }
}

impl Settings {
    pub fn lang(&self) -> crate::lang::Lang {
        self.language.resolve()
    }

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
