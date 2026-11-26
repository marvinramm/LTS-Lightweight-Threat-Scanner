//! Paralleler, ressourcenschonender Datei-Scanner.
//!
//! Aufbau:
//! ```text
//!  Walker-Thread ──(begrenzte Queue, 2048 Jobs)──▶ N Worker-Threads ──▶ Treffer/Ereignisse
//!        │                                              │
//!        └── Metadaten aus dem Verzeichniseintrag        └── 256-KiB-Puffer pro Thread,
//!            (unter Windows ohne Extra-Syscall)               SHA-256 (+ MD5 nur bei Bedarf)
//! ```
//! - Speicherbedarf ist konstant: begrenzte Queue + ein Lesepuffer pro Worker.
//! - Threads laufen (außer im Turbo-Profil) mit Hintergrund-Priorität für CPU und E/A.
//! - Fortschritt wird höchstens alle 250 ms gemeldet, nicht pro Datei.
//! - Unveränderte große Dateien werden über den Hash-Cache gar nicht erst gelesen.

use crate::cache::{self, CacheEntry, HashCache};
use crate::db::SignatureDb;
use crate::util::{hex32, now_unix, to_hex};
use crate::{heuristics, paths, priority};
use crossbeam_channel::{bounded, Receiver, Sender};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};
use walkdir::WalkDir;

const READ_BUF: usize = 256 * 1024;
const QUEUE_LEN: usize = 2048;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// SHA-256 der offiziellen EICAR-Testdatei (68 Byte). Damit lässt sich die
/// Erkennung gefahrlos testen – auch ohne geladene Datenbank.
const EICAR_SHA256: [u8; 32] = hex32("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");

/// Leistungsprofil eines Scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    /// 1 Thread, Hintergrund-Priorität – praktisch unbemerkbar.
    Eco,
    /// Halbe Kernzahl (max. 4), Hintergrund-Priorität.
    #[default]
    Balanced,
    /// Alle Kerne, normale Priorität.
    Turbo,
}

impl ScanProfile {
    pub fn threads(self) -> usize {
        let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
        match self {
            ScanProfile::Eco => 1,
            ScanProfile::Balanced => (n / 2).clamp(1, 4),
            ScanProfile::Turbo => n.max(1),
        }
    }

    pub fn background(self) -> bool {
        self != ScanProfile::Turbo
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    pub profile: ScanProfile,
    /// Überschreibt die Thread-Zahl des Profils.
    pub threads: Option<usize>,
    pub max_file_size: u64,
    pub excludes: Vec<PathBuf>,
    pub heuristics: bool,
    /// Pfad zum persistenten Hash-Cache (`None` = kein Cache).
    pub cache_path: Option<PathBuf>,
}

impl ScanOptions {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        ScanOptions {
            roots,
            profile: ScanProfile::default(),
            threads: None,
            max_file_size: 512 * 1024 * 1024,
            excludes: paths::default_excludes(),
            heuristics: true,
            cache_path: None,
        }
    }
}

/// Steuerung eines laufenden Scans (thread-sicher, z. B. in einem `Arc`).
#[derive(Debug, Default)]
pub struct ScanControl {
    cancelled: AtomicBool,
    paused: AtomicBool,
}

impl ScanControl {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Relaxed);
    }
    pub fn pause(&self) {
        self.paused.store(true, Relaxed);
    }
    pub fn resume(&self) {
        self.paused.store(false, Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Relaxed)
    }
    pub fn is_paused(&self) -> bool {
        self.paused.load(Relaxed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionKind {
    /// Treffer in einer Signaturdatenbank.
    Signature,
    /// Verdächtig laut Heuristik.
    Heuristic,
    /// Harmlose Testdatei (EICAR).
    Test,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub kind: DetectionKind,
    pub sha256: Option<String>,
    pub size: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanProgress {
    pub files_discovered: u64,
    pub files_scanned: u64,
    pub files_from_cache: u64,
    pub files_skipped: u64,
    pub bytes_read: u64,
    pub threats: u64,
    pub elapsed_ms: u64,
    pub walking_done: bool,
    pub paused: bool,
    pub current_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub started_unix: u64,
    pub duration_ms: u64,
    pub roots: Vec<PathBuf>,
    pub profile: ScanProfile,
    pub threads: usize,
    pub files_scanned: u64,
    pub files_from_cache: u64,
    pub files_skipped: u64,
    pub bytes_read: u64,
    pub detections: Vec<Detection>,
    pub cancelled: bool,
}

pub enum ScanEvent {
    Progress(ScanProgress),
    Threat(Detection),
}

#[derive(Default)]
struct Counters {
    discovered: AtomicU64,
    scanned: AtomicU64,
    cached: AtomicU64,
    skipped: AtomicU64,
    bytes: AtomicU64,
    threats: AtomicU64,
}

struct Job {
    path: PathBuf,
    size: u64,
    mtime: i64,
}

struct Ctx<'a> {
    opts: &'a ScanOptions,
    db: &'a SignatureDb,
    control: &'a ScanControl,
    cache: &'a HashCache,
    need_md5: bool,
    background: bool,
    excludes: Vec<String>,
    c: Counters,
    walking_done: AtomicBool,
    current: Mutex<String>,
    detections: Mutex<Vec<Detection>>,
    on_event: &'a (dyn Fn(ScanEvent) + Sync),
}

/// Scan ausführen (blockiert bis zum Ende). Ereignisse werden über `on_event`
/// gemeldet – aus verschiedenen Threads, daher `Sync`.
pub fn scan(
    opts: &ScanOptions,
    db: &SignatureDb,
    control: &ScanControl,
    on_event: &(dyn Fn(ScanEvent) + Sync),
) -> ScanSummary {
    let start = Instant::now();
    let started_unix = now_unix();
    let threads = opts.threads.unwrap_or_else(|| opts.profile.threads()).max(1);
    let mut cache = opts.cache_path.as_deref().map(HashCache::load).unwrap_or_default();

    let ctx = Ctx {
        opts,
        db,
        control,
        cache: &cache,
        need_md5: db.needs_md5(),
        background: opts.profile.background(),
        excludes: opts.excludes.iter().map(|p| norm_path(p)).filter(|s| !s.is_empty()).collect(),
        c: Counters::default(),
        walking_done: AtomicBool::new(false),
        current: Mutex::new(String::new()),
        detections: Mutex::new(Vec::new()),
        on_event,
    };

    let (tx, rx) = bounded::<Job>(QUEUE_LEN);
    let fresh: Vec<(u64, CacheEntry)> = std::thread::scope(|s| {
        let ctx = &ctx;
        let walker = s.spawn(move || {
            if ctx.background {
                priority::enter_background_mode();
            }
            walk(ctx, tx);
            ctx.walking_done.store(true, Relaxed);
        });
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                let rx = rx.clone();
                s.spawn(move || worker(ctx, rx))
            })
            .collect();
        drop(rx);

        let mut last = Instant::now();
        loop {
            let done = workers.iter().all(|w| w.is_finished());
            if done || last.elapsed() >= PROGRESS_INTERVAL {
                (ctx.on_event)(ScanEvent::Progress(progress(ctx, start)));
                last = Instant::now();
            }
            if done {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = walker.join();
        workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect()
    });

    let cancelled = control.is_cancelled();
    let Ctx { c, detections, .. } = ctx;
    if let Some(p) = &opts.cache_path {
        if !fresh.is_empty() {
            cache.extend(fresh);
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = cache.save(p);
        }
    }

    ScanSummary {
        started_unix,
        duration_ms: start.elapsed().as_millis() as u64,
        roots: opts.roots.clone(),
        profile: opts.profile,
        threads,
        files_scanned: c.scanned.load(Relaxed),
        files_from_cache: c.cached.load(Relaxed),
        files_skipped: c.skipped.load(Relaxed),
        bytes_read: c.bytes.load(Relaxed),
        detections: detections.into_inner().unwrap_or_default(),
        cancelled,
    }
}

fn progress(ctx: &Ctx, start: Instant) -> ScanProgress {
    ScanProgress {
        files_discovered: ctx.c.discovered.load(Relaxed),
        files_scanned: ctx.c.scanned.load(Relaxed),
        files_from_cache: ctx.c.cached.load(Relaxed),
        files_skipped: ctx.c.skipped.load(Relaxed),
        bytes_read: ctx.c.bytes.load(Relaxed),
        threats: ctx.c.threats.load(Relaxed),
        elapsed_ms: start.elapsed().as_millis() as u64,
        walking_done: ctx.walking_done.load(Relaxed),
        paused: ctx.control.is_paused(),
        current_path: ctx.current.lock().map(|g| g.clone()).unwrap_or_default(),
    }
}

fn norm_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let s = if cfg!(windows) { s.to_lowercase().replace('/', "\\") } else { s.into_owned() };
    let sep = std::path::MAIN_SEPARATOR;
    let trimmed = s.trim_end_matches(sep);
    if trimmed.is_empty() { s } else { trimmed.to_owned() }
}

fn is_excluded(p: &Path, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let s = norm_path(p);
    excludes.iter().any(|e| {
        s.len() >= e.len()
            && s.starts_with(e.as_str())
            && (s.len() == e.len() || s[e.len()..].starts_with(std::path::MAIN_SEPARATOR))
    })
}

fn walk(ctx: &Ctx, tx: Sender<Job>) {
    for root in &ctx.opts.roots {
        let it = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !(e.file_type().is_dir() && is_excluded(e.path(), &ctx.excludes)));
        for entry in it {
            if ctx.control.is_cancelled() {
                return;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    ctx.c.skipped.fetch_add(1, Relaxed);
                    continue;
                }
            };
            if !entry.file_type().is_file() || paths::is_skipped_file_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            let Ok(md) = entry.metadata() else {
                ctx.c.skipped.fetch_add(1, Relaxed);
                continue;
            };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            ctx.c.discovered.fetch_add(1, Relaxed);
            if tx.send(Job { path: entry.into_path(), size: md.len(), mtime }).is_err() {
                return;
            }
        }
    }
}

fn worker(ctx: &Ctx, rx: Receiver<Job>) -> Vec<(u64, CacheEntry)> {
    if ctx.background {
        priority::enter_background_mode();
    }
    let mut buf = vec![0u8; READ_BUF];
    let mut fresh = Vec::new();
    let mut n = 0u64;
    for job in rx.iter() {
        wait_while_paused(ctx.control);
        if ctx.control.is_cancelled() {
            break;
        }
        n += 1;
        if n % 16 == 1 || job.size > 8 * 1024 * 1024 {
            if let Ok(mut g) = ctx.current.try_lock() {
                g.clear();
                g.push_str(&job.path.to_string_lossy());
            }
        }
        process(ctx, &job, &mut buf, &mut fresh);
    }
    fresh
}

fn wait_while_paused(control: &ScanControl) {
    while control.is_paused() && !control.is_cancelled() {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn process(ctx: &Ctx, job: &Job, buf: &mut [u8], fresh: &mut Vec<(u64, CacheEntry)>) {
    if ctx.opts.heuristics {
        if let Some(h) = heuristics::check_name(&job.path) {
            report(ctx, Detection {
                path: job.path.clone(),
                name: h.name.to_owned(),
                kind: DetectionKind::Heuristic,
                sha256: None,
                size: job.size,
                reason: Some(h.reason.to_owned()),
            });
        }
    }
    if job.size > ctx.opts.max_file_size {
        ctx.c.skipped.fetch_add(1, Relaxed);
        return;
    }

    let cacheable = job.size >= cache::MIN_CACHED_SIZE;
    let key = cache::key_for(&job.path);
    let cached = if cacheable {
        ctx.cache.get(key, job.size, job.mtime).filter(|e| !ctx.need_md5 || e.md5.is_some()).copied()
    } else {
        None
    };

    let (sha, md5) = match cached {
        Some(e) => {
            ctx.c.cached.fetch_add(1, Relaxed);
            (e.sha256, e.md5)
        }
        None => match hash_file(&job.path, buf, ctx.need_md5, ctx) {
            Ok((sha, md5)) => {
                if cacheable {
                    fresh.push((key, CacheEntry { size: job.size, mtime: job.mtime, sha256: sha, md5 }));
                }
                (sha, md5)
            }
            Err(_) => {
                ctx.c.skipped.fetch_add(1, Relaxed);
                return;
            }
        },
    };
    ctx.c.scanned.fetch_add(1, Relaxed);

    let hit = if sha == EICAR_SHA256 {
        Some(("EICAR-Testdatei (harmlos)", DetectionKind::Test))
    } else if let Some(n) = ctx.db.lookup_sha256(&sha) {
        Some((n, DetectionKind::Signature))
    } else {
        md5.and_then(|m| ctx.db.lookup_md5(&m)).map(|n| (n, DetectionKind::Signature))
    };
    if let Some((name, kind)) = hit {
        report(ctx, Detection {
            path: job.path.clone(),
            name: name.to_owned(),
            kind,
            sha256: Some(to_hex(&sha)),
            size: job.size,
            reason: None,
        });
    }
}

fn hash_file(path: &Path, buf: &mut [u8], need_md5: bool, ctx: &Ctx) -> io::Result<([u8; 32], Option<[u8; 16]>)> {
    let mut f = File::open(path)?;
    let mut sha = Sha256::new();
    let mut md5 = need_md5.then(Md5::new);
    let mut chunks = 0u32;
    loop {
        let n = match f.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        sha.update(&buf[..n]);
        if let Some(m) = md5.as_mut() {
            m.update(&buf[..n]);
        }
        ctx.c.bytes.fetch_add(n as u64, Relaxed);
        chunks = chunks.wrapping_add(1);
        if chunks % 16 == 0 {
            // große Dateien: Pause/Abbruch auch mitten in der Datei respektieren
            wait_while_paused(ctx.control);
            if ctx.control.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
    }
    Ok((sha.finalize().into(), md5.map(|m| m.finalize().into())))
}

fn report(ctx: &Ctx, d: Detection) {
    ctx.c.threats.fetch_add(1, Relaxed);
    if let Ok(mut v) = ctx.detections.lock() {
        v.push(d.clone());
    }
    (ctx.on_event)(ScanEvent::Threat(d));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DbBuilder;
    use std::fs;

    /// EICAR wird zur Laufzeit zusammengesetzt, damit dieses Repository selbst
    /// nicht von Virenscannern gemeldet wird.
    fn eicar() -> Vec<u8> {
        let parts = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"];
        parts.concat().into_bytes()
    }

    fn opts(root: &Path) -> ScanOptions {
        let mut o = ScanOptions::new(vec![root.to_path_buf()]);
        o.excludes.clear();
        o
    }

    #[test]
    fn eicar_constant_matches() {
        let h: [u8; 32] = Sha256::digest(eicar()).into();
        assert_eq!(h, EICAR_SHA256);
    }

    #[test]
    fn finds_eicar_signature_and_heuristic() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("scan");
        fs::create_dir_all(root.join("unter/ordner")).unwrap();
        fs::write(root.join("unter/ordner/eicar.com"), eicar()).unwrap();
        fs::write(root.join("harmlos.txt"), b"hallo welt").unwrap();
        fs::write(root.join("Rechnung.pdf.exe"), b"MZ...").unwrap();
        let bad = b"dies ist ein simuliertes schadprogramm".to_vec();
        fs::write(root.join("trojaner.bin"), &bad).unwrap();
        fs::write(root.join("md5treffer.dll"), b"md5-only").unwrap();

        let mut b = DbBuilder::new();
        let id = b.intern("Win.Trojan.Simuliert");
        b.add_sha256(Sha256::digest(&bad).into(), id);
        let id2 = b.intern("ClamAV.Md5.Test");
        b.add_md5(Md5::digest(b"md5-only").into(), id2);
        let dbp = d.path().join("s.ltsdb");
        b.write(&dbp, 0).unwrap();
        let db = SignatureDb::open(&dbp).unwrap();

        let events = Mutex::new(0usize);
        let sum = scan(&opts(&root), &db, &ScanControl::new(), &|e| {
            if let ScanEvent::Threat(_) = e {
                *events.lock().unwrap() += 1;
            }
        });
        assert_eq!(sum.files_scanned, 5);
        let mut names: Vec<_> = sum.detections.iter().map(|d| d.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            ["ClamAV.Md5.Test", "EICAR-Testdatei (harmlos)", "Heuristik.Tarnung.DoppelteEndung", "Win.Trojan.Simuliert"]
        );
        assert_eq!(*events.lock().unwrap(), 4);
    }

    #[test]
    fn excludes_and_size_limit() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("skip")).unwrap();
        fs::write(d.path().join("skip/eicar.com"), eicar()).unwrap();
        fs::write(d.path().join("gross.bin"), vec![0u8; 4096]).unwrap();
        let mut o = opts(d.path());
        o.excludes = vec![d.path().join("skip")];
        o.max_file_size = 1024;
        let sum = scan(&o, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert!(sum.detections.is_empty());
        assert_eq!(sum.files_scanned, 0);
        assert_eq!(sum.files_skipped, 1);
    }

    #[test]
    fn cache_skips_rereading_but_still_detects_new_signatures() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let big: Vec<u8> = (0..(cache::MIN_CACHED_SIZE as usize + 10)).map(|i| (i * 7) as u8).collect();
        fs::write(root.join("gross.iso"), &big).unwrap();
        let mut o = opts(&root);
        o.cache_path = Some(d.path().join("hash.cache"));

        let s1 = scan(&o, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert_eq!((s1.files_from_cache, s1.bytes_read), (0, big.len() as u64));

        // Neue Signatur für die (unveränderte) Datei – ohne erneutes Lesen erkannt
        let mut b = DbBuilder::new();
        let id = b.intern("Neu.Erkannt");
        b.add_sha256(Sha256::digest(&big).into(), id);
        let dbp = d.path().join("n.ltsdb");
        b.write(&dbp, 0).unwrap();
        let db = SignatureDb::open(&dbp).unwrap();
        let s2 = scan(&o, &db, &ScanControl::new(), &|_| {});
        assert_eq!((s2.files_from_cache, s2.bytes_read), (1, 0));
        assert_eq!(s2.detections[0].name, "Neu.Erkannt");
    }

    #[test]
    fn cancel_stops_scan() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..50 {
            fs::write(d.path().join(format!("{i}.txt")), b"x").unwrap();
        }
        let c = ScanControl::new();
        c.cancel();
        let s = scan(&opts(d.path()), &SignatureDb::empty(), &c, &|_| {});
        assert!(s.cancelled);
        assert!(s.files_scanned < 50);
    }

    #[test]
    fn exclusion_matching_is_component_based() {
        let ex = vec![norm_path(Path::new("/a/skip"))];
        assert!(is_excluded(Path::new("/a/skip"), &ex));
        assert!(is_excluded(Path::new("/a/skip/x"), &ex));
        assert!(!is_excluded(Path::new("/a/skipper"), &ex));
    }
}
