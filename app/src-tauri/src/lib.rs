//! Tauri-Backend: verbindet die Oberfläche mit `lts-core`.
//!
//! Ressourcen-Prinzipien:
//! - Lange Aufgaben (Scan, Update, Audit) laufen in eigenen Threads, nie im UI-Thread.
//! - Fortschritt wird von der Engine bereits auf 4 Events/s gedrosselt.
//! - Im Leerlauf läuft keinerlei Hintergrundarbeit.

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

const HISTORY_LEN: usize = 25;

struct AppState {
    data_dir: PathBuf,
    db: RwLock<Arc<SignatureDb>>,
    scan: Mutex<Option<Arc<ScanControl>>>,
    updating: AtomicBool,
    settings: Mutex<Settings>,
    last_audit: Mutex<Option<AuditReport>>,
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
    // Ein beim letzten Update nicht mehr ersetzbares Zwischenergebnis übernehmen
    let pending = path.with_extension("ltsdb.new");
    if pending.exists() {
        let _ = std::fs::rename(&pending, path);
    }
    SignatureDb::open(path).unwrap_or_else(|_| SignatureDb::empty())
}

// ───────────────────────────── Übersicht ─────────────────────────────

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
        return Err("Es läuft bereits ein Scan.".into());
    }
    let roots = match kind {
        ScanKind::Quick => paths::quick_scan_paths(),
        ScanKind::Full => paths::full_scan_roots(),
        ScanKind::Custom => paths.unwrap_or_default(),
    };
    if roots.is_empty() {
        return Err("Keine Pfade zum Scannen ausgewählt.".into());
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
        _ => return Err("Unbekannte Aktion".into()),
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

// ───────────────────────────── Datenbank ─────────────────────────────

#[derive(Serialize, Clone)]
struct UpdateDone {
    info: DbInfo,
    errors: Vec<String>,
    sources: Vec<lts_core::import::ImportStats>,
}

#[tauri::command]
fn update_db(app: AppHandle, state: State<'_, AppState>, import: Option<PathBuf>) -> CmdResult<()> {
    if state.is_scanning() {
        return Err("Während eines Scans kann die Datenbank nicht aktualisiert werden.".into());
    }
    if state.updating.swap(true, Ordering::SeqCst) {
        return Err("Die Aktualisierung läuft bereits.".into());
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

    // Alte Datenbank schließen (Windows sperrt gemappte Dateien), ersetzen, neu öffnen.
    let mut guard = state.db.write().map_err(err)?;
    *guard = Arc::new(SignatureDb::empty());
    let replaced = std::fs::rename(&pending, &final_path).is_ok();
    let path = if replaced { &final_path } else { &pending };
    *guard = Arc::new(SignatureDb::open(path).map_err(err)?);
    drop(guard);
    if !replaced {
        errors.push("Datenbank wird nach dem nächsten Neustart übernommen.".into());
    }
    Ok(UpdateDone { info, errors, sources })
}

/// Beim Start automatisch aktualisieren, wenn die Datenbank fehlt oder > 24 h alt ist.
fn maybe_auto_update(app: &AppHandle) {
    let state = app.state::<AppState>();
    let auto = state.settings.lock().map(|s| s.auto_update).unwrap_or(false);
    let created = state.db.read().map(|d| d.info().created_unix).unwrap_or(0);
    if !auto || lts_core::util::now_unix().saturating_sub(created) < 24 * 3600 {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        // Start der Oberfläche nicht ausbremsen
        std::thread::sleep(std::time::Duration::from_secs(8));
        let state = app.state::<AppState>();
        if update_db(app.clone(), state, None).is_ok() {
            let _ = app.emit("update-started", ());
        }
    });
}

// ───────────────────────────── Quarantäne ─────────────────────────────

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

// ───────────────────────────── Einstellungen ─────────────────────────────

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
        .manage(AppState {
            data_dir,
            db: RwLock::new(Arc::new(db)),
            scan: Mutex::new(None),
            updating: AtomicBool::new(false),
            settings: Mutex::new(settings),
            last_audit: Mutex::new(None),
        })
        .setup(|app| {
            maybe_auto_update(app.handle());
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
        ])
        .run(tauri::generate_context!())
        .expect("Fehler beim Starten von LTS");
}
