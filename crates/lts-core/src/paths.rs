//! Default paths: data directory, quick-scan targets, drives, exclusions.

use std::path::PathBuf;

/// Application data directory (can be overridden with `LTS_DATA_DIR`).
/// - Windows: `%LOCALAPPDATA%\LTS`
/// - Linux: `~/.local/share/LTS`
/// - macOS: `~/Library/Application Support/LTS`
pub fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("LTS_DATA_DIR") {
        return PathBuf::from(p);
    }
    dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("LTS")
}

/// Typical places where malware lands or persists.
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

/// Roots for a full system scan (on Windows: all local fixed drives).
pub fn full_scan_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        const DRIVE_FIXED: u32 = 3;
        // SAFETY: simple Win32 queries; the only pointer is a NUL-terminated path.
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

/// Directories that are always skipped while scanning
/// (virtual file systems, swap, our own quarantine).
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

/// Files that should never be read (locked/huge, no value).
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

/// Extra scan targets for the deep scan: executables of running programs and
/// files started automatically (autostart, services, scheduled tasks).
pub fn deep_targets(processes: bool, autostart: bool) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if processes {
        v.extend(crate::processes::running_executables());
    }
    if autostart {
        v.extend(crate::autostart::files());
    }
    v.sort();
    v.dedup();
    v
}
