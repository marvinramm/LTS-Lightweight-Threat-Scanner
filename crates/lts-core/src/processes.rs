//! Executables of currently running processes (for the deep scan).

use std::path::PathBuf;

/// Deduplicated list of executable files of running processes.
/// Processes we are not allowed to inspect are skipped silently.
pub fn running_executables() -> Vec<PathBuf> {
    let mut v = imp::list();
    v.retain(|p| p.is_file());
    v.sort();
    v.dedup();
    v
}

/// Process id → program name (e.g. `chrome.exe`, `firefox`). Missing entries are skipped.
pub fn names() -> std::collections::HashMap<u32, String> {
    imp::names()
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    pub fn names() -> std::collections::HashMap<u32, String> {
        let mut out = std::collections::HashMap::new();
        // SAFETY: plain Win32 calls; the snapshot handle is closed.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                out.insert(e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..len]));
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
        out
    }

    pub fn list() -> Vec<PathBuf> {
        let mut out = Vec::new();
        // SAFETY: plain Win32 calls; every handle is closed and buffers are sized explicitly.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e) != 0;
            while ok {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
                if !h.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        out.push(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize])));
                    }
                    CloseHandle(h);
                }
                ok = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
        }
        out
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::PathBuf;

    pub fn names() -> std::collections::HashMap<u32, String> {
        let Ok(rd) = std::fs::read_dir("/proc") else { return Default::default() };
        rd.flatten()
            .filter_map(|e| {
                let pid: u32 = e.file_name().to_str()?.parse().ok()?;
                let comm = std::fs::read_to_string(e.path().join("comm")).ok()?;
                Some((pid, comm.trim().to_owned()))
            })
            .collect()
    }

    pub fn list() -> Vec<PathBuf> {
        let Ok(rd) = std::fs::read_dir("/proc") else { return Vec::new() };
        rd.flatten()
            .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
            .filter_map(|e| std::fs::read_link(e.path().join("exe")).ok())
            .filter(|p| !p.to_string_lossy().ends_with(" (deleted)"))
            .collect()
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    pub fn names() -> std::collections::HashMap<u32, String> {
        Default::default()
    }
    pub fn list() -> Vec<std::path::PathBuf> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_own_process() {
        let me = std::env::current_exe().unwrap();
        let list = super::running_executables();
        if cfg!(any(windows, target_os = "linux")) {
            assert!(list.iter().any(|p| p == &me), "own executable not listed");
        }
    }
}
