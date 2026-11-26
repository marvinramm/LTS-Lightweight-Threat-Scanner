//! Standardpfade: Datenverzeichnis, Schnellscan-Ziele, Laufwerke, Ausnahmen.

use std::path::PathBuf;

/// Datenverzeichnis der Anwendung (überschreibbar mit `LTS_DATA_DIR`).
/// - Windows: `%LOCALAPPDATA%\LTS`
/// - Linux: `~/.local/share/LTS`
/// - macOS: `~/Library/Application Support/LTS`
pub fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("LTS_DATA_DIR") {
        return PathBuf::from(p);
    }
    dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("LTS")
}

/// Typische Orte, an denen Schadsoftware landet oder sich einnistet.
pub fn quick_scan_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(d) = dirs::download_dir() {
        v.push(d);
    }
    if let Some(d) = dirs::desktop_dir() {
        v.push(d);
    }
    v.push(std::env::temp_dir());

    #[cfg(windows)]
    {
        if let Some(d) = dirs::data_dir() {
            // %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
            v.push(d.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            v.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
        }
        if let Some(d) = dirs::data_local_dir() {
            v.push(d.join("Temp"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(h) = dirs::home_dir() {
            v.push(h.join(".config/autostart"));
        }
        v.push(PathBuf::from("/etc/xdg/autostart"));
        v.push(PathBuf::from("/var/tmp"));
        v.push(PathBuf::from("/dev/shm"));
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(h) = dirs::home_dir() {
            v.push(h.join("Library/LaunchAgents"));
        }
        v.push(PathBuf::from("/Library/LaunchAgents"));
        v.push(PathBuf::from("/Library/LaunchDaemons"));
    }
    v.retain(|p| p.exists());
    v.sort();
    v.dedup();
    v
}

/// Wurzeln für einen vollständigen Systemscan (unter Windows: alle lokalen Festplatten).
pub fn full_scan_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        const DRIVE_FIXED: u32 = 3;
        // SAFETY: einfache Win32-Abfragen ohne Zeiger außer dem nullterminierten Pfad.
        let mask = unsafe { GetLogicalDrives() };
        let mut v = Vec::new();
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let letter = (b'A' + i as u8) as char;
            let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain(Some(0)).collect();
            if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED {
                v.push(PathBuf::from(format!("{letter}:\\")));
            }
        }
        v
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

/// Verzeichnisse, die beim Scannen grundsätzlich übersprungen werden
/// (virtuelle Dateisysteme, Auslagerungsdateien, eigene Quarantäne).
pub fn default_excludes() -> Vec<PathBuf> {
    let mut v = vec![data_dir().join("quarantine")];
    #[cfg(target_os = "linux")]
    v.extend(["/proc", "/sys", "/dev", "/run", "/snap"].map(PathBuf::from));
    #[cfg(target_os = "macos")]
    v.extend(["/System/Volumes/VM", "/private/var/vm", "/dev", "/Volumes"].map(PathBuf::from));
    #[cfg(windows)]
    {
        for r in full_scan_roots() {
            v.push(r.join("System Volume Information"));
        }
    }
    v
}

/// Dateien, die nie gelesen werden sollen (gesperrt/riesig, ohne Nutzen).
pub fn is_skipped_file_name(name: &str) -> bool {
    #[cfg(windows)]
    {
        let n = name.to_ascii_lowercase();
        matches!(n.as_str(), "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "dumpstack.log.tmp")
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        false
    }
}
