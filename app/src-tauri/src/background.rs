//! Background jobs: app self-update, scheduled scans and notifications.

//! (Self-update and the scheduler exist on the desktop only: Android updates come
//! as a new APK, and Android does not allow apps to run permanently in the background.)

use crate::{window, AppState, CmdResult};
#[cfg(desktop)]
use crate::{launch_scan, ScanKind};
#[cfg(desktop)]
use lts_core::config::ScheduledKind;
use lts_core::config::ScheduleInterval;
#[cfg(desktop)]
use lts_core::scanner::ScanProfile;
use lts_core::scanner::{DetectionKind, ScanSummary};
use lts_core::tr;
use serde::{Deserialize, Serialize};
#[cfg(desktop)]
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(desktop)]
use tauri::Emitter;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_notification::NotificationExt;
#[cfg(desktop)]
use tauri_plugin_updater::UpdaterExt;

/// How often the running app looks for a new LTS release.
#[cfg(desktop)]
const APP_UPDATE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
/// How often the scheduler checks whether a scan is due.
#[cfg_attr(mobile, allow(dead_code))]
const SCHEDULER_TICK: Duration = Duration::from_secs(5 * 60);

#[cfg_attr(mobile, allow(dead_code))]
fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ───────────────────────────── Notifications ─────────────────────────────

#[cfg_attr(target_os = "android", allow(dead_code))] // Android: status notification in android.rs
fn notify(app: &AppHandle, title: &str, body: &str) {
    if app.state::<AppState>().settings().notifications {
        let _ = app.notification().builder().title(title).body(body).show();
    }
}

/// Tell the user about the result if they can't see the window (or the scan was scheduled).
#[cfg_attr(target_os = "android", allow(dead_code))]
pub fn notify_scan_result(app: &AppHandle, s: &ScanSummary, scheduled: bool) {
    let l = app.state::<AppState>().lang();
    let threats = s.detections.iter().filter(|d| d.kind == DetectionKind::Signature).count();
    let suspicious = s.detections.len() - threats;
    if window::is_visible(app) && !scheduled {
        return;
    }
    if threats > 0 {
        notify(app, &tr!(l, format!("LTS: {threats} threat(s) found"), format!("LTS: {threats} Bedrohung(en) gefunden")),
            tr!(l, "Open LTS to move the files to quarantine.", "LTS öffnen, um die Dateien in Quarantäne zu verschieben."));
    } else if suspicious > 0 {
        notify(app, &tr!(l, format!("LTS: {suspicious} suspicious file(s)"), format!("LTS: {suspicious} verdächtige Datei(en)")),
            tr!(l, "Open LTS to review the results.", "LTS öffnen, um die Ergebnisse zu prüfen."));
    } else if scheduled && !s.cancelled {
        notify(app, tr!(l, "LTS: scheduled scan finished", "LTS: geplanter Scan beendet"),
            &tr!(l, format!("{} files checked – no threats found.", s.files_scanned), format!("{} Dateien geprüft – keine Bedrohungen gefunden.", s.files_scanned)));
    }
}

// ───────────────────────────── Scheduled scans ─────────────────────────────

#[derive(Serialize, Deserialize, Default)]
#[cfg_attr(mobile, allow(dead_code))]
struct ScheduleState {
    last_unix: u64,
}

/// Is a scheduled scan due? Runs once per interval after the configured hour;
/// if the PC was never on at that hour, it runs anyway one day late.
#[cfg_attr(mobile, allow(dead_code))]
pub fn is_due(interval: ScheduleInterval, hour: u8, last: u64, now: u64, local_hour: u32) -> bool {
    let gap = match interval {
        ScheduleInterval::Off => return false,
        ScheduleInterval::Daily => 20 * 3600,
        ScheduleInterval::Weekly => 6 * 86400 + 12 * 3600,
    };
    let elapsed = now.saturating_sub(last);
    (elapsed >= gap && local_hour >= u32::from(hour)) || elapsed >= gap + 86400
}

#[cfg(desktop)]
pub fn spawn_scheduler(app: &AppHandle) {
    let app = app.clone();
    std::thread::Builder::new()
        .name("lts-scheduler".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(120));
            loop {
                scheduler_tick(&app);
                std::thread::sleep(SCHEDULER_TICK);
            }
        })
        .ok();
}

#[cfg(desktop)]
fn scheduler_tick(app: &AppHandle) {
    use chrono::Timelike;
    let state = app.state::<AppState>();
    let sched = state.settings().schedule;
    if sched.interval == ScheduleInterval::Off {
        return;
    }
    let path = state.data_dir.join("schedule.json");
    let now = lts_core::util::now_unix();
    let mut st: ScheduleState = match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
        Some(s) => s,
        None => {
            // first run: start counting from now instead of scanning right away
            let s = ScheduleState { last_unix: now };
            let _ = lts_core::util::write_atomic(&path, &serde_json::to_vec(&s).unwrap_or_default());
            s
        }
    };
    let busy = state.is_scanning() || state.updating.load(Ordering::Relaxed);
    if busy || !is_due(sched.interval, sched.hour, st.last_unix, now, chrono::Local::now().hour()) {
        return;
    }
    let kind = match sched.kind {
        ScheduledKind::Quick => ScanKind::Quick,
        ScheduledKind::Full => ScanKind::Full,
    };
    // scheduled scans always use the gentle Eco profile
    if launch_scan(app, kind, Vec::new(), Some(ScanProfile::Eco), true).is_ok() {
        st.last_unix = now;
        let _ = lts_core::util::write_atomic(&path, &serde_json::to_vec(&st).unwrap_or_default());
        let _ = app.emit("scan-started", kind);
    }
}

// ───────────────────────────── App updates ─────────────────────────────

#[derive(Serialize, Clone)]
pub struct AppUpdate {
    version: String,
    current_version: String,
    notes: Option<String>,
    date: Option<String>,
}

#[derive(Serialize, Clone)]
#[cfg(desktop)]
struct AppUpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}

/// Can LTS replace itself? Not when it comes from the read-only Nix store: there the
/// system configuration decides which version is installed.
pub fn can_self_update() -> bool {
    std::env::current_exe().map_or(true, |exe| !in_nix_store(&exe))
}

fn in_nix_store(exe: &std::path::Path) -> bool {
    exe.starts_with("/nix/store")
}

/// Ask GitHub Releases (`latest.json`) whether a newer, signed version exists.
#[cfg(desktop)]
async fn find_app_update(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    if !can_self_update() {
        return Ok(None);
    }
    app.updater().map_err(err)?.check().await.map_err(err)
}

#[tauri::command]
pub async fn check_app_update(app: AppHandle) -> CmdResult<Option<AppUpdate>> {
    #[cfg(mobile)]
    #[allow(clippy::needless_return)] // the desktop code follows below
    {
        let _ = app;
        return Ok(None);
    }
    #[cfg(desktop)]
    let found = find_app_update(&app).await?.map(|u| AppUpdate {
        version: u.version.clone(),
        current_version: u.current_version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
    });
    #[cfg(desktop)]
    {
        let state = app.state::<AppState>();
        *state.app_update.lock().map_err(err)? = found.clone();
        if let Some(u) = &found {
            let _ = app.emit("app-update-available", u);
        }
        Ok(found)
    }
}

/// Download, verify (signature) and install the update, then restart.
#[tauri::command]
#[cfg(mobile)]
pub async fn install_app_update(app: AppHandle) -> CmdResult<()> {
    let _ = app;
    Err("Updates come as a new APK on Android.".into())
}

#[tauri::command]
#[cfg(desktop)]
pub async fn install_app_update(app: AppHandle) -> CmdResult<()> {
    let state = app.state::<AppState>();
    let l = state.lang();
    if state.is_scanning() || state.updating.load(Ordering::Relaxed) {
        return Err(tr!(l, "Please wait until the running scan or database update has finished.",
            "Bitte warten, bis der laufende Scan bzw. die Datenbank-Aktualisierung beendet ist.").into());
    }
    if state.installing.swap(true, Ordering::SeqCst) {
        return Err(tr!(l, "The update is already being installed.", "Das Update wird bereits installiert.").into());
    }
    let result = async {
        let update = find_app_update(&app).await?.ok_or_else(|| tr!(l, "No update available.", "Kein Update verfügbar.").to_owned())?;
        let _ = app.emit("app-update-installing", &update.version);
        let mut downloaded = 0u64;
        let mut last_emit = 0u64;
        let progress_app = app.clone();
        update
            .download_and_install(
                move |chunk, total| {
                    downloaded += chunk as u64;
                    // at most ~every 512 KB, not per chunk
                    if downloaded - last_emit >= 512 * 1024 || Some(downloaded) == total {
                        last_emit = downloaded;
                        let _ = progress_app.emit("app-update-progress", AppUpdateProgress { downloaded, total });
                    }
                },
                || {},
            )
            .await
            .map_err(err)
    }
    .await;
    match result {
        // On Windows the installer has already taken over and closes the app;
        // on other platforms restart into the new version.
        Ok(()) => app.restart(),
        Err(e) => {
            state.installing.store(false, Ordering::SeqCst);
            let _ = app.emit("app-update-error", &e);
            Err(e)
        }
    }
}

#[tauri::command]
pub fn get_app_update(state: State<'_, AppState>) -> Option<AppUpdate> {
    state.app_update.lock().ok().and_then(|g| g.clone())
}

/// Background check: shortly after start, then every few hours. Installs
/// automatically if enabled – but never in the middle of a scan or DB update.
#[cfg(desktop)]
pub fn spawn_app_update_loop(app: &AppHandle) {
    if !can_self_update() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        loop {
            if let Ok(Some(_)) = check_app_update(app.clone()).await {
                if app.state::<AppState>().settings().auto_install_updates {
                    // wait for a quiet moment
                    loop {
                        let state = app.state::<AppState>();
                        if !state.is_scanning() && !state.updating.load(Ordering::Relaxed) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    let _ = install_app_update(app.clone()).await;
                }
            }
            tokio::time::sleep(APP_UPDATE_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_store_is_read_only() {
        assert!(in_nix_store("/nix/store/abc-lts-0.6.5/bin/.lts-app-wrapped".as_ref()));
        assert!(!in_nix_store("/usr/bin/lts-app".as_ref()));
        assert!(!in_nix_store("/home/max/nix/store/LTS.AppImage".as_ref()));
    }

    #[test]
    fn schedule_due() {
        let day = 86_400;
        let w = ScheduleInterval::Weekly;
        assert!(!is_due(ScheduleInterval::Off, 0, 0, 10 * day, 23));
        assert!(!is_due(w, 12, 0, 3 * day, 13), "too early");
        assert!(!is_due(w, 12, 0, 7 * day, 9), "before the hour");
        assert!(is_due(w, 12, 0, 7 * day, 12));
        assert!(is_due(w, 12, 0, 8 * day, 9), "overdue → run anyway");
        assert!(is_due(ScheduleInterval::Daily, 18, 0, day, 19));
        assert!(!is_due(ScheduleInterval::Daily, 18, 0, 10 * 3600, 19));
    }
}
