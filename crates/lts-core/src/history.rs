//! Scan history (`history.json`), shared by the CLI and the desktop app.

use crate::scanner::ScanSummary;
use std::path::{Path, PathBuf};

const HISTORY_LEN: usize = 25;
/// Detections stored per scan (keeps the file small even after a bad day).
const MAX_DETECTIONS: usize = 500;

pub fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("history.json")
}

/// Most recent scan first.
pub fn load(data_dir: &Path) -> Vec<ScanSummary> {
    std::fs::read(path(data_dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save(data_dir: &Path, s: &ScanSummary) {
    let mut h = load(data_dir);
    let mut s = s.clone();
    s.detections.truncate(MAX_DETECTIONS);
    h.insert(0, s);
    h.truncate(HISTORY_LEN);
    if let Ok(json) = serde_json::to_vec(&h) {
        let _ = std::fs::create_dir_all(data_dir);
        let _ = crate::util::write_atomic(&path(data_dir), &json);
    }
}
