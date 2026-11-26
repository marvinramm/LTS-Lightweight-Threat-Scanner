//! Prioritätssteuerung: Scan-Threads laufen im Hintergrundmodus des
//! Betriebssystems und geben CPU **und** Festplatte sofort frei, sobald andere
//! Programme sie brauchen.

/// Aktuellen Thread auf niedrige CPU- und E/A-Priorität setzen.
/// Fehler werden ignoriert – im schlimmsten Fall läuft der Scan normal weiter.
pub fn enter_background_mode() {
    #[cfg(windows)]
    // SAFETY: Reine Win32-Aufrufe auf den eigenen Thread-Pseudohandle.
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
        // Senkt CPU-, E/A- und Speicherpriorität des Threads.
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }

    #[cfg(target_os = "linux")]
    // SAFETY: Syscalls betreffen nur den eigenen Thread (TID).
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        // Unter Linux wirkt setpriority mit einer TID nur auf diesen Thread.
        libc::setpriority(libc::PRIO_PROCESS, tid, 19);
        const IOPRIO_WHO_PROCESS: libc::c_long = 1;
        const IOPRIO_CLASS_IDLE: libc::c_long = 3;
        const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
        libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, tid as libc::c_long, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT);
    }

    #[cfg(target_os = "macos")]
    // SAFETY: Setzt die Darwin-Hintergrundklasse nur für den aktuellen Thread.
    unsafe {
        libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG);
    }
}
