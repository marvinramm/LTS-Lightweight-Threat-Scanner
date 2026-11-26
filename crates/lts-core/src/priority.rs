//! Priority control: scan threads run in the operating system's background mode
//! and immediately yield CPU **and** disk as soon as other programs need them.

/// Lower the current thread's CPU and I/O priority.
/// Errors are ignored – at worst the scan simply runs at normal priority.
pub fn enter_background_mode() {
    #[cfg(windows)]
    // SAFETY: Plain Win32 calls on the current thread's pseudo handle.
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
        // Lowers the thread's CPU, I/O and memory priority.
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    }

    #[cfg(target_os = "linux")]
    // SAFETY: The syscalls only affect the current thread (TID).
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        // On Linux, setpriority with a TID only affects that thread.
        libc::setpriority(libc::PRIO_PROCESS, tid, 19);
        const IOPRIO_WHO_PROCESS: libc::c_long = 1;
        const IOPRIO_CLASS_IDLE: libc::c_long = 3;
        const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
        libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, tid as libc::c_long, IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT);
    }

    #[cfg(target_os = "macos")]
    // SAFETY: Sets the Darwin background class for the current thread only.
    unsafe {
        libc::setpriority(libc::PRIO_DARWIN_THREAD, 0, libc::PRIO_DARWIN_BG);
    }
}
