//! Tauri backend: connects the UI with `lts-core`.
//!
//! Resource principles:
//! - Long-running tasks (scan, update, audit) run on their own threads, never on the UI thread.
//! - Progress is already throttled to 4 events/s by the engine.
//! - Closing the window destroys the WebView; in the tray only this small Rust
//!   process keeps running (a few MB), and the UI is recreated on demand.

#[cfg(target_os = "android")]
mod android;
mod background;
mod window;

use lts_core::audit::{self, AuditReport};
use lts_core::autostart::AutostartEntry;
use lts_core::config::Settings;
use lts_core::netscan::{self, NetReport};
use lts_core::quarantine::{Quarantine, QuarantineItem};
use lts_core::scanner::{self, Detection, ScanControl, ScanEvent, ScanOptions, ScanProfile, ScanProgress, ScanSummary};
use lts_core::update::{self, UpdateConfig, UpdateEvent};
use lts_core::yara::YaraRules;
use lts_core::{history, paths, tr, DbInfo, Lang, SignatureDb};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
#[cfg(desktop)]
use tauri_plugin_autostart::ManagerExt as _;

/// Command-line flag used by the autostart entry.
pub const MINIMIZED_FLAG: &str = "--minimized";

pub struct AppState {
    data_dir: PathBuf,
    db: RwLock<Arc<SignatureDb>>,
    scan: Mutex<Option<RunningScan>>,
    updating: AtomicBool,
    settings: Mutex<Settings>,
    last_audit: Mutex<Option<AuditReport>>,
    netscan: Mutex<Option<Arc<ScanControl>>>,
    last_netscan: Mutex<Option<NetReport>>,
    app_update: Mutex<Option<background::AppUpdate>>,
    #[cfg_attr(mobile, allow(dead_code))] // self-update is desktop-only
    installing: AtomicBool,
}

/// A scan in progress – kept in the backend so a recreated window can catch up.
struct RunningScan {
    control: Arc<ScanControl>,
    kind: ScanKind,
    scheduled: bool,
    progress: Option<ScanProgress>,
    detections: Vec<Detection>,
}

impl AppState {
    fn db_path(&self) -> PathBuf {
        update::db_path(&self.data_dir)
    }
    fn quarantine(&self) -> Quarantine {
        Quarantine::new(self.data_dir.join("quarantine"))
    }
    fn is_scanning(&self) -> bool {
        self.scan.lock().map(|g| g.is_some()).unwrap_or(false)
    }
    fn settings(&self) -> Settings {
        self.settings.lock().map(|s| s.clone()).unwrap_or_default()
    }
    fn lang(&self) -> Lang {
        self.settings().lang()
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
    yara: update::YaraStatus,
    last_scan: Option<ScanSummary>,
    audit_score: Option<u8>,
    audit_issues: Option<usize>,
    quarantine_count: usize,
    scanning: bool,
    updating: bool,
    self_update: bool,
}

#[tauri::command]
fn get_overview(state: State<'_, AppState>) -> Overview {
    let audit = state.last_audit.lock().ok().and_then(|g| g.clone());
    Overview {
        version: lts_core::VERSION,
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        db: state.db.read().map(|d| d.info().clone()).unwrap_or_default(),
        yara: update::yara_status(&state.data_dir),
        last_scan: history::load(&state.data_dir).into_iter().next(),
        audit_score: audit.as_ref().map(|a| a.score),
        audit_issues: audit.as_ref().map(|a| {
            a.findings.iter().filter(|f| matches!(f.status, audit::Status::Fail | audit::Status::Warn)).count()
        }),
        quarantine_count: state.quarantine().list().len(),
        scanning: state.is_scanning(),
        updating: state.updating.load(Ordering::Relaxed),
        self_update: background::can_self_update(),
    }
}

// ───────────────────────────── Scan ─────────────────────────────

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanKind {
    Quick,
    Full,
    Custom,
}

#[derive(Serialize)]
struct CurrentScan {
    kind: ScanKind,
    scheduled: bool,
    progress: Option<ScanProgress>,
    detections: Vec<Detection>,
}

#[tauri::command]
fn get_current_scan(state: State<'_, AppState>) -> Option<CurrentScan> {
    let g = state.scan.lock().ok()?;
    g.as_ref().map(|s| CurrentScan { kind: s.kind, scheduled: s.scheduled, progress: s.progress.clone(), detections: s.detections.clone() })
}

#[tauri::command]
fn start_scan(app: AppHandle, kind: ScanKind, paths: Option<Vec<PathBuf>>, profile: Option<ScanProfile>) -> CmdResult<()> {
    launch_scan(&app, kind, paths.unwrap_or_default(), profile, false)
}

/// Start a scan in the background (manual or scheduled).
pub fn launch_scan(app: &AppHandle, kind: ScanKind, custom: Vec<PathBuf>, profile: Option<ScanProfile>, scheduled: bool) -> CmdResult<()> {
    let state = app.state::<AppState>();
    let l = state.lang();
    let settings = state.settings();
    let mut slot = state.scan.lock().map_err(err)?;
    if slot.is_some() {
        return Err(tr!(l, "A scan is already running.", "Es läuft bereits ein Scan.").into());
    }
    // Android: the installed apps are listed in the scan thread below – plugin calls
    // must never block the main thread (the Kotlin side answers on it → deadlock).
    #[cfg(target_os = "android")]
    let mut roots = match kind {
        ScanKind::Custom => custom,
        _ => Vec::new(),
    };
    #[cfg(not(target_os = "android"))]
    let mut roots = match kind {
        ScanKind::Quick => paths::quick_scan_paths(),
        ScanKind::Full => paths::full_scan_roots(),
        ScanKind::Custom => custom,
    };
    if roots.is_empty() && (kind == ScanKind::Custom || cfg!(not(target_os = "android"))) {
        return Err(tr!(l, "No paths selected for scanning.", "Keine Pfade zum Scannen ausgewählt.").into());
    }
    if kind != ScanKind::Custom && cfg!(not(target_os = "android")) {
        roots.extend(paths::deep_targets(settings.scan_processes, settings.scan_autostart));
    }
    let mut opts = ScanOptions::new(roots);
    opts.profile = profile.unwrap_or(settings.profile);
    opts.heuristics = settings.heuristics;
    opts.archives = settings.scan_archives;
    opts.max_file_size = settings.max_file_size_mb.saturating_mul(1024 * 1024);
    opts.excludes.extend(settings.excludes.iter().cloned());
    opts.cache_path = Some(state.data_dir.join("hash.cache"));
    let (yara_on, clamav_limit) = (settings.yara, settings.clamav_pattern_limit);
    let data_dir = state.data_dir.clone();

    let control = Arc::new(ScanControl::new());
    *slot = Some(RunningScan { control: control.clone(), kind, scheduled, progress: None, detections: Vec::new() });
    drop(slot);
    let db = state.db.read().map_err(err)?.clone();
    let app = app.clone();
    window::refresh_tray(&app);

    std::thread::Builder::new()
        .name("lts-scan".into())
        .spawn(move || {
            // YARA rules are compiled per scan and dropped afterwards: no memory use while idle
            let mut opts = opts;
            if yara_on {
                opts.yara = YaraRules::load(&data_dir, clamav_limit).map(Arc::new);
            }
            let emitter = app.clone();
            #[cfg(target_os = "android")]
            let notifier = {
                let st = app.state::<AppState>();
                let l = st.lang();
                let title = match kind {
                    ScanKind::Quick => tr!(l, "LTS: quick scan", "LTS: Schnellscan"),
                    ScanKind::Full => tr!(l, "LTS: full scan", "LTS: Komplettscan"),
                    ScanKind::Custom => tr!(l, "LTS: scan", "LTS: Scan"),
                };
                android::ScanNotifier::new(&app, l, title.to_owned(), st.settings().notifications)
            };
            #[cfg(target_os = "android")]
            let owners = if kind == ScanKind::Custom {
                std::collections::HashMap::new()
            } else {
                // APKs of the installed apps (+ Downloads for the full scan)
                let (targets, owners) = android::scan_targets(&app, kind == ScanKind::Full);
                opts.roots = targets;
                owners
            };
            // Android: attribute APK hits to their app (label + package for "uninstall")
            #[cfg(target_os = "android")]
            let tag = move |d: &mut Detection| {
                if let Some((label, pkg)) = owners.get(&d.path) {
                    d.app = Some(pkg.clone());
                    d.reason.get_or_insert_with(|| format!("App: {label}"));
                }
            };
            #[cfg(not(target_os = "android"))]
            let tag = |_: &mut Detection| {};
            let summary = scanner::scan(&opts, &db, &control, &|ev| {
                let state = emitter.state::<AppState>();
                match ev {
                    ScanEvent::Progress(p) => {
                        #[cfg(target_os = "android")]
                        notifier.progress(&p);
                        if let Ok(mut g) = state.scan.lock() {
                            if let Some(s) = g.as_mut() {
                                s.progress = Some(p.clone());
                            }
                        }
                        let _ = emitter.emit("scan-progress", p);
                    }
                    ScanEvent::Threat(mut d) => {
                        tag(&mut d);
                        if let Ok(mut g) = state.scan.lock() {
                            if let Some(s) = g.as_mut() {
                                s.detections.push(d.clone());
                            }
                        }
                        let _ = emitter.emit("scan-threat", d);
                    }
                }
            });
            drop(db);
            let mut summary = summary;
            summary.detections.iter_mut().for_each(tag);
            let state = app.state::<AppState>();
            history::save(&state.data_dir, &summary);
            if let Ok(mut g) = state.scan.lock() {
                *g = None;
            }
            // Android: the status notification turns into the result
            #[cfg(target_os = "android")]
            notifier.finish(&summary);
            #[cfg(not(target_os = "android"))]
            background::notify_scan_result(&app, &summary, scheduled);
            window::refresh_tray(&app);
            let _ = app.emit("scan-done", &summary);
        })
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn control_scan(state: State<'_, AppState>, action: String) -> CmdResult<()> {
    let g = state.scan.lock().map_err(err)?;
    let Some(s) = g.as_ref() else { return Ok(()) };
    match action.as_str() {
        "pause" => s.control.pause(),
        "resume" => s.control.resume(),
        "cancel" => {
            s.control.resume();
            s.control.cancel()
        }
        _ => return Err("Unknown action".into()),
    }
    Ok(())
}

#[tauri::command]
fn get_history(state: State<'_, AppState>) -> Vec<ScanSummary> {
    history::load(&state.data_dir)
}

// ───────────────────────────── Audit ─────────────────────────────

#[tauri::command]
async fn run_audit(app: AppHandle) -> CmdResult<AuditReport> {
    let (l, data_dir) = {
        let st = app.state::<AppState>();
        (st.lang(), st.data_dir.clone())
    };
    #[allow(unused_mut)]
    let mut report = tauri::async_runtime::spawn_blocking(move || audit::run(l, &data_dir)).await.map_err(err)?;
    #[cfg(target_os = "android")]
    {
        report.findings.extend(android::audit(l, &app));
        let rank = |f: &audit::Finding| match f.status {
            audit::Status::Fail => 0,
            audit::Status::Warn => 1,
            audit::Status::Info => 2,
            audit::Status::Pass => 3,
        };
        report.findings.sort_by(|a, b| rank(a).cmp(&rank(b)).then(b.severity.cmp(&a.severity)));
        report.score = audit::score(&report.findings);
    }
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

// ───────────────────────────── Network check ─────────────────────────────

#[tauri::command]
async fn run_netscan(app: AppHandle) -> CmdResult<NetReport> {
    let control = Arc::new(ScanControl::new());
    {
        let st = app.state::<AppState>();
        let mut g = st.netscan.lock().map_err(err)?;
        if g.is_some() {
            return Err(tr!(st.lang(), "A network check is already running", "Eine Netzwerkprüfung läuft bereits").into());
        }
        *g = Some(control.clone());
    }
    let l = app.state::<AppState>().lang();
    let handle = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "android")]
        let (lan, wifi) = android::network(&handle, l);
        #[cfg(not(target_os = "android"))]
        let (lan, wifi) = (netscan::local_net(), netscan::wifi_info());
        let last = Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(1));
        let progress = |p: netscan::NetProgress| {
            // at most 5 events per second
            if let Ok(mut t) = last.lock() {
                if t.elapsed().as_millis() >= 200 || p.done == p.total {
                    *t = std::time::Instant::now();
                    let _ = handle.emit("netscan-progress", &p);
                }
            }
        };
        netscan::scan(l, lan, wifi, &control, &progress)
    })
    .await;
    let st = app.state::<AppState>();
    if let Ok(mut g) = st.netscan.lock() {
        *g = None;
    }
    let report = result.map_err(err)?;
    if let Ok(mut g) = st.last_netscan.lock() {
        *g = Some(report.clone());
    }
    Ok(report)
}

/// Desktop: current connections per program ("where does my data go").
#[tauri::command]
async fn list_connections(app: AppHandle) -> CmdResult<lts_core::connections::ConnectionReport> {
    let data_dir = app.state::<AppState>().data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || lts_core::connections::list(Some(&data_dir))).await.map_err(err)
}

/// Android: data usage per app (the connection table isn't readable for apps there).
#[tauri::command(async)]
#[allow(unused_variables)]
fn app_traffic(app: AppHandle) -> CmdResult<Option<serde_json::Value>> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_android_guard::AndroidGuardExt;
        let t = app.android_guard().traffic().map_err(err)?;
        serde_json::to_value(t).map(Some).map_err(err)
    }
    #[cfg(not(target_os = "android"))]
    Ok(None)
}

#[tauri::command]
fn cancel_netscan(state: State<'_, AppState>) {
    if let Some(c) = state.netscan.lock().ok().and_then(|g| g.clone()) {
        c.cancel();
    }
}

#[tauri::command]
fn get_last_netscan(state: State<'_, AppState>) -> Option<NetReport> {
    state.last_netscan.lock().ok().and_then(|g| g.clone())
}

#[derive(Serialize)]
struct AutostartView {
    #[serde(flatten)]
    entry: AutostartEntry,
    suspicious: Vec<&'static str>,
}

#[tauri::command]
async fn list_autostart() -> CmdResult<Vec<AutostartView>> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut v: Vec<AutostartView> = lts_core::autostart::entries()
            .into_iter()
            .map(|e| AutostartView { suspicious: lts_core::autostart::suspicious_reasons(&e.command), entry: e })
            .collect();
        v.sort_by(|a, b| b.suspicious.len().cmp(&a.suspicious.len()).then(a.entry.location.cmp(&b.entry.location)));
        v
    })
    .await
    .map_err(err)
}

// ───────────────────────────── Database ─────────────────────────────

#[derive(Serialize, Clone)]
struct UpdateDone {
    info: DbInfo,
    yara_rules: usize,
    errors: Vec<String>,
    sources: Vec<lts_core::import::ImportStats>,
}

#[tauri::command]
fn update_db(app: AppHandle, state: State<'_, AppState>, import: Option<PathBuf>) -> CmdResult<()> {
    let l = state.lang();
    if state.is_scanning() {
        return Err(tr!(l, "The database cannot be updated while a scan is running.", "Während eines Scans kann die Datenbank nicht aktualisiert werden.").into());
    }
    if state.updating.swap(true, Ordering::SeqCst) {
        return Err(tr!(l, "An update is already running.", "Die Aktualisierung läuft bereits.").into());
    }
    let s = state.settings();
    let cfg = UpdateConfig {
        data_dir: state.data_dir.clone(),
        abuse_ch_auth_key: s.abuse_ch_auth_key,
        clamav_mirror: s.clamav_mirror,
        force_full: false,
        yara: s.yara,
        clamav_pattern_limit: s.clamav_pattern_limit,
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
        let l = state.lang();
        errors.push(tr!(l, "The new database will be used after the next restart.", "Die neue Datenbank wird nach dem nächsten Neustart verwendet.").into());
    }
    let yara_rules = if cfg.yara { update::record_yara_status(&cfg.data_dir, cfg.clamav_pattern_limit).rules } else { 0 };
    Ok(UpdateDone { info, yara_rules, errors, sources })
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

/// Android: which optional permissions are granted (`null` on desktop).
// (async: runs off the main thread – a blocking plugin call there would deadlock on Android)
#[tauri::command(async)]
fn android_permissions(app: AppHandle) -> CmdResult<Option<serde_json::Value>> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_android_guard::AndroidGuardExt;
        let p = app.android_guard().permissions().map_err(err)?;
        Ok(Some(serde_json::to_value(p).map_err(err)?))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(None)
    }
}

/// Android: ask for `notifications`, `allFiles` or `battery`.
// (async: runs off the main thread – a blocking plugin call there would deadlock on Android)
#[tauri::command(async)]
fn request_permission(app: AppHandle, name: String) -> CmdResult<()> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_android_guard::AndroidGuardExt;
        app.android_guard().request_permission(&name).map_err(err)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, name);
        Ok(())
    }
}

/// Android: open the system dialog to uninstall a detected app.
// (async: runs off the main thread – a blocking plugin call there would deadlock on Android)
#[tauri::command(async)]
fn uninstall_app(app: AppHandle, package: String) -> CmdResult<()> {
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_android_guard::AndroidGuardExt;
        app.android_guard().uninstall(&package).map_err(err)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, package);
        Err("Only available on Android.".into())
    }
}

// ───────────────────────────── Settings ─────────────────────────────

#[tauri::command]
fn get_settings(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Settings> {
    #[allow(unused_mut)]
    let mut s = state.settings();
    // the OS autostart entry is the source of truth
    #[cfg(desktop)]
    if let Ok(enabled) = app.autolaunch().is_enabled() {
        s.start_with_system = enabled;
    }
    #[cfg(mobile)]
    let _ = app;
    Ok(s)
}

#[tauri::command]
fn save_settings(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> CmdResult<()> {
    #[cfg(desktop)]
    {
        let autolaunch = app.autolaunch();
        if autolaunch.is_enabled().unwrap_or(false) != settings.start_with_system {
            let res = if settings.start_with_system { autolaunch.enable() } else { autolaunch.disable() };
            res.map_err(err)?;
        }
    }
    settings.save(&state.data_dir).map_err(err)?;
    #[cfg(target_os = "android")]
    {
        // plugin call → background thread (see launch_scan)
        let (app, settings, dir) = (app.clone(), settings.clone(), state.data_dir.clone());
        std::thread::spawn(move || android::apply_auto_scan(&app, &settings, &dir));
    }
    *state.settings.lock().map_err(err)? = settings;
    window::refresh_tray(&app);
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

/// Maybe update the signature database on start (missing or older than 24 h).
fn maybe_auto_update(app: &AppHandle) {
    let state = app.state::<AppState>();
    let auto = state.settings().auto_update;
    let created = state.db.read().map(|d| d.info().created_unix).unwrap_or(0);
    if !auto || lts_core::util::now_unix().saturating_sub(created) < 24 * 3600 {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        // don't slow down the start-up
        std::thread::sleep(std::time::Duration::from_secs(8));
        let state = app.state::<AppState>();
        if update_db(app.clone(), state, None).is_ok() {
            let _ = app.emit("update-started", ());
        }
    });
}

fn create_state(data_dir: PathBuf) -> AppState {
    let _ = std::fs::create_dir_all(&data_dir);
    let settings = Settings::load(&data_dir);
    let db = open_db(&update::db_path(&data_dir));
    AppState {
        data_dir,
        db: RwLock::new(Arc::new(db)),
        scan: Mutex::new(None),
        updating: AtomicBool::new(false),
        settings: Mutex::new(settings),
        last_audit: Mutex::new(None),
        netscan: Mutex::new(None),
        last_netscan: Mutex::new(None),
        app_update: Mutex::new(None),
        installing: AtomicBool::new(false),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(desktop)]
    let builder = builder
        // must be first: a second launch just shows the running instance
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| window::show(app)))
        .plugin(tauri_plugin_updater::Builder::new().build())
        // (the launcher argument is required by the API but only used on macOS, which LTS does not target)
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec![MINIMIZED_FLAG])));
    #[cfg(target_os = "android")]
    let builder = builder.plugin(tauri_plugin_android_guard::init());

    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            // desktop: shared data folder with the CLI; Android: the app's private storage
            #[cfg(desktop)]
            let data_dir = paths::data_dir();
            #[cfg(mobile)]
            let data_dir = {
                let d = app.path().app_local_data_dir()?;
                // make lts-core's default paths (quarantine exclusion, …) agree
                std::env::set_var("LTS_DATA_DIR", &d);
                d
            };
            app.manage(create_state(data_dir));
            #[cfg(target_os = "android")]
            {
                // setup runs on the main thread: the plugin call must happen elsewhere
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    let st = handle.state::<AppState>();
                    android::apply_auto_scan(&handle, &st.settings(), &st.data_dir);
                });
            }

            #[cfg(desktop)]
            {
                window::create_tray(app.handle())?;
                if !std::env::args().any(|a| a == MINIMIZED_FLAG) {
                    window::show(app.handle());
                }
                background::spawn_app_update_loop(app.handle());
                background::spawn_scheduler(app.handle());
            }
            #[cfg(mobile)]
            window::show(app.handle());
            maybe_auto_update(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_overview,
            start_scan,
            control_scan,
            get_current_scan,
            get_history,
            run_audit,
            get_last_audit,
            run_netscan,
            cancel_netscan,
            list_connections,
            app_traffic,
            get_last_netscan,
            list_autostart,
            update_db,
            quarantine_files,
            list_quarantine,
            restore_quarantine,
            delete_quarantine,
            uninstall_app,
            android_permissions,
            request_permission,
            get_settings,
            save_settings,
            get_paths,
            background::check_app_update,
            background::install_app_update,
            background::get_app_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building LTS");

    app.run(|app, event| {
        if let RunEvent::ExitRequested { api, code, .. } = event {
            // The last window was closed (code = None): keep running in the tray.
            // An explicit "Quit" from the tray menu passes an exit code.
            if code.is_none() && app.state::<AppState>().settings().close_to_tray {
                api.prevent_exit();
            }
        }
    });
}
