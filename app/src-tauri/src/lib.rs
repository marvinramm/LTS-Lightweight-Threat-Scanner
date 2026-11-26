//! Tauri backend: connects the UI with `lts-core`.
//!
//! Resource principles:
//! - Long-running tasks (scan, update, audit) run on their own threads, never on the UI thread.
//! - Progress is already throttled to 4 events/s by the engine.
//! - No background work at all while idle.

use lts_core::audit::{self, AuditReport};
use lts_core::config::Settings;
use lts_core::quarantine::{Quarantine, QuarantineItem};
use lts_core::scanner::{self, ScanControl, ScanEvent, ScanOptions, ScanProfile, ScanSummary};
use lts_core::update::{self, UpdateConfig, UpdateEvent};
use lts_core::{paths, DbInfo, SignatureDb};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::UpdaterExt;

const HISTORY_LEN: usize = 25;
/// How often the running app looks for a new LTS release.
const APP_UPDATE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

struct AppState {
    data_dir: PathBuf,
    db: RwLock<Arc<SignatureDb>>,
    scan: Mutex<Option<Arc<ScanControl>>>,
    updating: AtomicBool,
    settings: Mutex<Settings>,
    last_audit: Mutex<Option<AuditReport>>,
    app_update: Mutex<Option<AppUpdate>>,
    installing: AtomicBool,
}

impl AppState {
    fn db_path(&self) -> PathBuf {
        update::db_path(&self.data_dir)
    }
    fn quarantine(&self) -> Quarantine {
        Quarantine::new(self.data_dir.join("quarantine"))
    }
    fn history_path(&self) -> PathBuf {
        self.data_dir.join("history.json")
    }
    fn is_scanning(&self) -> bool {
        self.scan.lock().map(|g| g.is_some()).unwrap_or(false)
    }
}

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn open_db(path: &Path) -> SignatureDb {
    // Adopt a database from the last update that could not be swapped in at the time
    let pending = path.with_extension("ltsdb.new");
    if pending.exists() {
        let _ = std::fs::rename(&pending, path);
    }
    SignatureDb::open(path).unwrap_or_else(|_| SignatureDb::empty())
}

// ───────────────────────────── Overview ─────────────────────────────

#[derive(Serialize)]
struct Overview {
    version: &'static str,
    platform: String,
    db: DbInfo,
    last_scan: Option<ScanSummary>,
    audit_score: Option<u8>,
    audit_issues: Option<usize>,
    quarantine_count: usize,
    scanning: bool,
    updating: bool,
}

#[tauri::command]
fn get_overview(state: State<'_, AppState>) -> Overview {
    let audit = state.last_audit.lock().ok().and_then(|g| g.clone());
    Overview {
        version: lts_core::VERSION,
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        db: state.db.read().map(|d| d.info().clone()).unwrap_or_default(),
        last_scan: load_history(&state.history_path()).into_iter().next(),
        audit_score: audit.as_ref().map(|a| a.score),
        audit_issues: audit.as_ref().map(|a| {
            a.findings.iter().filter(|f| matches!(f.status, audit::Status::Fail | audit::Status::Warn)).count()
        }),
        quarantine_count: state.quarantine().list().len(),
        scanning: state.is_scanning(),
        updating: state.updating.load(Ordering::Relaxed),
    }
}

// ───────────────────────────── Scan ─────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ScanKind {
    Quick,
    Full,
    Custom,
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    kind: ScanKind,
    paths: Option<Vec<PathBuf>>,
    profile: Option<ScanProfile>,
) -> CmdResult<()> {
    let mut slot = state.scan.lock().map_err(err)?;
    if slot.is_some() {
        return Err("A scan is already running.".into());
    }
    let roots = match kind {
        ScanKind::Quick => paths::quick_scan_paths(),
        ScanKind::Full => paths::full_scan_roots(),
        ScanKind::Custom => paths.unwrap_or_default(),
    };
    if roots.is_empty() {
        return Err("No paths selected for scanning.".into());
    }
    let settings = state.settings.lock().map_err(err)?.clone();
    let mut opts = ScanOptions::new(roots);
    opts.profile = profile.unwrap_or(settings.profile);
    opts.heuristics = settings.heuristics;
    opts.max_file_size = settings.max_file_size_mb.saturating_mul(1024 * 1024);
    opts.excludes.extend(settings.excludes.iter().cloned());
    opts.cache_path = Some(state.data_dir.join("hash.cache"));

    let control = Arc::new(ScanControl::new());
    *slot = Some(control.clone());
    drop(slot);
    let db = state.db.read().map_err(err)?.clone();

    std::thread::Builder::new()
        .name("lts-scan".into())
        .spawn(move || {
            let emitter = app.clone();
            let summary = scanner::scan(&opts, &db, &control, &move |ev| match ev {
                ScanEvent::Progress(p) => {
                    let _ = emitter.emit("scan-progress", p);
                }
                ScanEvent::Threat(d) => {
                    let _ = emitter.emit("scan-threat", d);
                }
            });
            drop(db);
            let state = app.state::<AppState>();
            save_history(&state.history_path(), &summary);
            if let Ok(mut g) = state.scan.lock() {
                *g = None;
            }
            let _ = app.emit("scan-done", &summary);
        })
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn control_scan(state: State<'_, AppState>, action: String) -> CmdResult<()> {
    let g = state.scan.lock().map_err(err)?;
    let Some(c) = g.as_ref() else { return Ok(()) };
    match action.as_str() {
        "pause" => c.pause(),
        "resume" => c.resume(),
        "cancel" => {
            c.resume();
            c.cancel()
        }
        _ => return Err("Unknown action".into()),
    }
    Ok(())
}

#[tauri::command]
fn get_history(state: State<'_, AppState>) -> Vec<ScanSummary> {
    load_history(&state.history_path())
}

fn load_history(p: &Path) -> Vec<ScanSummary> {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_history(p: &Path, s: &ScanSummary) {
    let mut h = load_history(p);
    let mut s = s.clone();
    s.detections.truncate(500);
    h.insert(0, s);
    h.truncate(HISTORY_LEN);
    if let Ok(json) = serde_json::to_vec(&h) {
        let _ = lts_core::util::write_atomic(p, &json);
    }
}

// ───────────────────────────── Audit ─────────────────────────────

#[tauri::command]
async fn run_audit(app: AppHandle) -> CmdResult<AuditReport> {
    let report = tauri::async_runtime::spawn_blocking(audit::run).await.map_err(err)?;
    let state = app.state::<AppState>();
    if let Ok(mut g) = state.last_audit.lock() {
        *g = Some(report.clone());
    }
    Ok(report)
}

#[tauri::command]
fn get_last_audit(state: State<'_, AppState>) -> Option<AuditReport> {
    state.last_audit.lock().ok().and_then(|g| g.clone())
}

// ───────────────────────────── Database ─────────────────────────────

#[derive(Serialize, Clone)]
struct UpdateDone {
    info: DbInfo,
    errors: Vec<String>,
    sources: Vec<lts_core::import::ImportStats>,
}

#[tauri::command]
fn update_db(app: AppHandle, state: State<'_, AppState>, import: Option<PathBuf>) -> CmdResult<()> {
    if state.is_scanning() {
        return Err("The database cannot be updated while a scan is running.".into());
    }
    if state.updating.swap(true, Ordering::SeqCst) {
        return Err("An update is already running.".into());
    }
    let s = state.settings.lock().map_err(err)?.clone();
    let cfg = UpdateConfig {
        data_dir: state.data_dir.clone(),
        abuse_ch_auth_key: s.abuse_ch_auth_key,
        clamav_mirror: s.clamav_mirror,
        force_full: false,
    };
    std::thread::Builder::new()
        .name("lts-update".into())
        .spawn(move || {
            let res = run_update(&app, &cfg, import.as_deref());
            let state = app.state::<AppState>();
            state.updating.store(false, Ordering::SeqCst);
            match res {
                Ok(done) => {
                    let _ = app.emit("update-done", done);
                }
                Err(e) => {
                    let _ = app.emit("update-error", e);
                }
            }
        })
        .map_err(err)?;
    Ok(())
}

fn run_update(app: &AppHandle, cfg: &UpdateConfig, import: Option<&Path>) -> Result<UpdateDone, String> {
    let state = app.state::<AppState>();
    let mut errors = Vec::new();
    if let Some(file) = import {
        update::add_custom_source(&cfg.data_dir, file).map_err(err)?;
    } else {
        errors = update::download_feeds(cfg, &|ev| {
            let _ = app.emit("update-progress", ev);
        });
    }
    let _ = app.emit("update-progress", UpdateEvent::Build);
    let final_path = state.db_path();
    let pending = final_path.with_extension("ltsdb.new");
    let (info, sources) = update::rebuild_to(&cfg.data_dir, &pending).map_err(err)?;

    // Close the old database (Windows locks mapped files), replace it, reopen.
    let mut guard = state.db.write().map_err(err)?;
    *guard = Arc::new(SignatureDb::empty());
    let replaced = std::fs::rename(&pending, &final_path).is_ok();
    let path = if replaced { &final_path } else { &pending };
    *guard = Arc::new(SignatureDb::open(path).map_err(err)?);
    drop(guard);
    if !replaced {
        errors.push("The new database will be used after the next restart.".into());
    }
    Ok(UpdateDone { info, errors, sources })
}

/// Update automatically on start if the database is missing or older than 24 h.
fn maybe_auto_update(app: &AppHandle) {
    let state = app.state::<AppState>();
    let auto = state.settings.lock().map(|s| s.auto_update).unwrap_or(false);
    let created = state.db.read().map(|d| d.info().created_unix).unwrap_or(0);
    if !auto || lts_core::util::now_unix().saturating_sub(created) < 24 * 3600 {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        // don't slow down the UI start-up
        std::thread::sleep(std::time::Duration::from_secs(8));
        let state = app.state::<AppState>();
        if update_db(app.clone(), state, None).is_ok() {
            let _ = app.emit("update-started", ());
        }
    });
}

// ───────────────────────────── Quarantine ─────────────────────────────

#[derive(Deserialize)]
struct QuarantineRequest {
    path: PathBuf,
    name: String,
}

#[derive(Serialize)]
struct QuarantineResult {
    moved: Vec<QuarantineItem>,
    failed: Vec<String>,
}

#[tauri::command]
fn quarantine_files(state: State<'_, AppState>, items: Vec<QuarantineRequest>) -> QuarantineResult {
    let q = state.quarantine();
    let mut res = QuarantineResult { moved: Vec::new(), failed: Vec::new() };
    for it in items {
        match q.add(&it.path, &it.name) {
            Ok(i) => res.moved.push(i),
            Err(e) => res.failed.push(format!("{}: {e}", it.path.display())),
        }
    }
    res
}

#[tauri::command]
fn list_quarantine(state: State<'_, AppState>) -> Vec<QuarantineItem> {
    state.quarantine().list()
}

#[tauri::command]
fn restore_quarantine(state: State<'_, AppState>, id: String) -> CmdResult<PathBuf> {
    state.quarantine().restore(&id).map_err(err)
}

#[tauri::command]
fn delete_quarantine(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.quarantine().delete(&id).map_err(err)
}

// ───────────────────────────── App updates ─────────────────────────────

#[derive(Serialize, Clone)]
struct AppUpdate {
    version: String,
    current_version: String,
    notes: Option<String>,
    date: Option<String>,
}

#[derive(Serialize, Clone)]
struct AppUpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}

/// Ask GitHub Releases (`latest.json`) whether a newer, signed version exists.
async fn find_app_update(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    app.updater().map_err(err)?.check().await.map_err(err)
}

#[tauri::command]
async fn check_app_update(app: AppHandle) -> CmdResult<Option<AppUpdate>> {
    let found = find_app_update(&app).await?.map(|u| AppUpdate {
        version: u.version.clone(),
        current_version: u.current_version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
    });
    let state = app.state::<AppState>();
    *state.app_update.lock().map_err(err)? = found.clone();
    if let Some(u) = &found {
        let _ = app.emit("app-update-available", u);
    }
    Ok(found)
}

/// Download, verify (signature) and install the update, then restart.
#[tauri::command]
async fn install_app_update(app: AppHandle) -> CmdResult<()> {
    let state = app.state::<AppState>();
    if state.is_scanning() || state.updating.load(Ordering::Relaxed) {
        return Err("Please wait until the running scan or database update has finished.".into());
    }
    if state.installing.swap(true, Ordering::SeqCst) {
        return Err("The update is already being installed.".into());
    }
    let result = async {
        let update = find_app_update(&app).await?.ok_or("No update available.")?;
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
fn get_app_update(state: State<'_, AppState>) -> Option<AppUpdate> {
    state.app_update.lock().ok().and_then(|g| g.clone())
}

/// Background check: shortly after start, then every few hours. Installs
/// automatically if enabled – but never in the middle of a scan or DB update.
fn spawn_app_update_loop(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        loop {
            if let Ok(Some(_)) = check_app_update(app.clone()).await {
                let auto = app.state::<AppState>().settings.lock().map(|s| s.auto_install_updates).unwrap_or(false);
                if auto {
                    // wait for a quiet moment
                    loop {
                        let state = app.state::<AppState>();
                        if !state.is_scanning() && !state.updating.load(Ordering::Relaxed) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    }
                    let _ = install_app_update(app.clone()).await;
                }
            }
            tokio::time::sleep(APP_UPDATE_INTERVAL).await;
        }
    });
}

// ───────────────────────────── Settings ─────────────────────────────

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> CmdResult<Settings> {
    Ok(state.settings.lock().map_err(err)?.clone())
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    settings.save(&state.data_dir).map_err(err)?;
    *state.settings.lock().map_err(err)? = settings;
    Ok(())
}

#[tauri::command]
fn get_paths(state: State<'_, AppState>) -> serde_json::Value {
    serde_json::json!({
        "data_dir": state.data_dir,
        "feeds_dir": update::feeds_dir(&state.data_dir),
        "quick_scan": paths::quick_scan_paths(),
        "full_scan": paths::full_scan_roots(),
    })
}

pub fn run() {
    let data_dir = paths::data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let settings = Settings::load(&data_dir);
    let db = open_db(&update::db_path(&data_dir));

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState {
            data_dir,
            db: RwLock::new(Arc::new(db)),
            scan: Mutex::new(None),
            updating: AtomicBool::new(false),
            settings: Mutex::new(settings),
            last_audit: Mutex::new(None),
            app_update: Mutex::new(None),
            installing: AtomicBool::new(false),
        })
        .setup(|app| {
            maybe_auto_update(app.handle());
            spawn_app_update_loop(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_overview,
            start_scan,
            control_scan,
            get_history,
            run_audit,
            get_last_audit,
            update_db,
            quarantine_files,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            get_settings,
            save_settings,
            get_paths,
            check_app_update,
            install_app_update,
            get_app_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while starting LTS");
}
