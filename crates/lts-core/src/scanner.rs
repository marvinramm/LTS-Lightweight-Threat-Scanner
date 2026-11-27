//! Parallel, resource-efficient file scanner.
//!
//! Layout:
//! ```text
//!  walker thread ──(bounded queue, 2048 jobs)──▶ N worker threads ──▶ hits/events
//!        │                                              │
//!        └── metadata from the directory entry         └── 256 KiB buffer per thread,
//!            (no extra syscall on Windows)                  SHA-256 (+ MD5 only if needed)
//! ```
//! - Memory use is constant: bounded queue + one read buffer per worker.
//! - Threads run with background CPU and I/O priority (except in the Turbo profile).
//! - Progress is reported at most every 250 ms, never per file.
//! - Unchanged large files are not read at all thanks to the hash cache.

use crate::cache::{self, CacheEntry, HashCache};
use crate::db::SignatureDb;
use crate::util::{hex32, now_unix, to_hex};
use crate::yara::YaraRules;
use std::sync::Arc;
use crate::{heuristics, paths, priority};
use crossbeam_channel::{bounded, Receiver, Sender};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};
use walkdir::WalkDir;

const READ_BUF: usize = 256 * 1024;
const QUEUE_LEN: usize = 2048;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// ZIP-based formats that the deep scan looks into.
const ARCHIVE_EXT: &[&str] = &[
    "zip", "jar", "war", "apk", "xpi", "nupkg", "vsix", "appx", "msix", "whl", "epub", "docx", "docm", "xlsx", "xlsm",
    "pptx", "pptm", "odt", "ods", "odp",
];
/// Archives larger than this are hashed as a whole but not opened.
const ARCHIVE_MAX_SIZE: u64 = 256 * 1024 * 1024;
/// Zip-bomb protection.
const ARCHIVE_MAX_ENTRIES: usize = 10_000;
const ARCHIVE_MAX_RATIO: u64 = 200;
/// Files larger than this are not checked with YARA (they are still hashed).
const YARA_MAX_SIZE: u64 = 32 * 1024 * 1024;

/// SHA-256 of the official EICAR test file (68 bytes). Allows safely testing
/// detection – even without a loaded database.
const EICAR_SHA256: [u8; 32] = hex32("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");

/// Performance profile of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    /// 1 thread, background priority – practically unnoticeable.
    Eco,
    /// Half the cores (max. 4), background priority.
    #[default]
    Balanced,
    /// All cores, normal priority.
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
    /// Overrides the profile's thread count.
    pub threads: Option<usize>,
    pub max_file_size: u64,
    pub excludes: Vec<PathBuf>,
    pub heuristics: bool,
    /// Path of the persistent hash cache (`None` = no cache).
    pub cache_path: Option<PathBuf>,
    /// Deep scan: also check files inside ZIP-based archives.
    pub archives: bool,
    /// Compiled YARA rules (`None` = pattern matching off).
    pub yara: Option<Arc<YaraRules>>,
    /// Don't descend into other file systems (network shares, container mounts, …).
    pub one_file_system: bool,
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
            archives: false,
            yara: None,
            one_file_system: false,
        }
    }
}

/// Control handle of a running scan (thread-safe, e.g. inside an `Arc`).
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
    /// Match in a signature database.
    Signature,
    /// Suspicious according to a heuristic.
    Heuristic,
    /// Harmless test file (EICAR).
    Test,
    /// Matched a YARA rule / ClamAV pattern.
    Rule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub kind: DetectionKind,
    pub sha256: Option<String>,
    pub size: u64,
    pub reason: Option<String>,
    /// Path inside the archive `path`, if the hit was found in an archive.
    #[serde(default)]
    pub archive_entry: Option<String>,
    /// Installed app that owns the file (Android package name), set by the app.
    #[serde(default)]
    pub app: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanProgress {
    pub files_discovered: u64,
    pub files_scanned: u64,
    pub files_from_cache: u64,
    pub files_skipped: u64,
    pub bytes_read: u64,
    pub threats: u64,
    pub archive_entries: u64,
    pub yara_files: u64,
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
    #[serde(default)]
    pub archive_entries: u64,
    #[serde(default)]
    pub yara_files: u64,
    #[serde(default)]
    pub yara_rules: usize,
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
    archive_entries: AtomicU64,
    yara_files: AtomicU64,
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

/// Run a scan (blocks until finished). Events are reported via `on_event`
/// from several threads, hence `Sync`.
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
        archive_entries: c.archive_entries.load(Relaxed),
        yara_files: c.yara_files.load(Relaxed),
        yara_rules: opts.yara.as_ref().map_or(0, |y| y.rule_count),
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
        archive_entries: ctx.c.archive_entries.load(Relaxed),
        yara_files: ctx.c.yara_files.load(Relaxed),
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
            .same_file_system(ctx.opts.one_file_system)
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
    // whole-file buffer for YARA candidates, reused across files (capacity shrinks back after big files)
    let mut content = Vec::new();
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
        process(ctx, &job, &mut buf, &mut content, &mut fresh);
        if content.capacity() > 4 * READ_BUF {
            content = Vec::new();
        }
    }
    fresh
}

fn wait_while_paused(control: &ScanControl) {
    while control.is_paused() && !control.is_cancelled() {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn process(ctx: &Ctx, job: &Job, buf: &mut [u8], content: &mut Vec<u8>, fresh: &mut Vec<(u64, CacheEntry)>) {
    if ctx.opts.heuristics {
        if let Some(h) = heuristics::check_name(&job.path) {
            report(ctx, Detection {
                path: job.path.clone(),
                name: h.name.to_owned(),
                kind: DetectionKind::Heuristic,
                sha256: None,
                size: job.size,
                reason: Some(h.reason.to_owned()),
                archive_entry: None,
                app: None,
            });
        }
    }
    if job.size > ctx.opts.max_file_size {
        ctx.c.skipped.fetch_add(1, Relaxed);
        return;
    }

    let cacheable = job.size >= cache::MIN_CACHED_SIZE;
    let key = cache::key_for(&job.path);
    let yara = ctx.opts.yara.as_deref().filter(|_| job.size <= YARA_MAX_SIZE);
    let yara_stamp = yara.map_or(0, |y| y.stamp);
    // a cached hash is only enough if the file was already checked with the current YARA rules
    let cached = if cacheable {
        ctx.cache
            .get(key, job.size, job.mtime)
            .filter(|e| !ctx.need_md5 || e.md5.is_some())
            .filter(|e| yara.is_none() || e.yara == yara_stamp)
            .copied()
    } else {
        None
    };

    let mut rule_hits = Vec::new();
    let (sha, md5) = match cached {
        Some(e) => {
            ctx.c.cached.fetch_add(1, Relaxed);
            (e.sha256, e.md5)
        }
        None => match hash_file(&job.path, buf, content, ctx.need_md5, yara, ctx) {
            Ok((sha, md5, hits)) => {
                if cacheable {
                    // remember "clean for this rule set" only if no rule matched
                    let y = if hits.is_empty() { yara_stamp } else { 0 };
                    fresh.push((key, CacheEntry { size: job.size, mtime: job.mtime, sha256: sha, md5, yara: y }));
                }
                rule_hits = hits;
                (sha, md5)
            }
            Err(_) => {
                ctx.c.skipped.fetch_add(1, Relaxed);
                return;
            }
        },
    };
    ctx.c.scanned.fetch_add(1, Relaxed);

    if let Some((name, kind)) = lookup(ctx, &sha, md5.as_ref()) {
        report(ctx, Detection {
            path: job.path.clone(),
            name: name.to_owned(),
            kind,
            sha256: Some(to_hex(&sha)),
            size: job.size,
            reason: None,
            archive_entry: None,
            app: None,
        });
    }

    for rule in rule_hits {
        report(ctx, Detection {
            path: job.path.clone(),
            name: rule,
            kind: DetectionKind::Rule,
            sha256: Some(to_hex(&sha)),
            size: job.size,
            reason: None,
            archive_entry: None,
            app: None,
        });
    }

    if ctx.opts.archives && job.size <= ARCHIVE_MAX_SIZE && is_archive(&job.path) {
        scan_archive(ctx, job, buf);
    }
}

fn lookup<'a>(ctx: &'a Ctx, sha: &[u8; 32], md5: Option<&[u8; 16]>) -> Option<(&'a str, DetectionKind)> {
    if *sha == EICAR_SHA256 {
        Some(("EICAR test file (harmless)", DetectionKind::Test))
    } else if let Some(n) = ctx.db.lookup_sha256(sha) {
        Some((n, DetectionKind::Signature))
    } else {
        md5.and_then(|m| ctx.db.lookup_md5(m)).map(|n| (n, DetectionKind::Signature))
    }
}

fn is_archive(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| ARCHIVE_EXT.iter().any(|a| a.eq_ignore_ascii_case(e)))
}

/// Hash every file inside a ZIP-based archive (one level, no nesting).
fn scan_archive(ctx: &Ctx, job: &Job, buf: &mut [u8]) {
    let Ok(file) = File::open(&job.path) else { return };
    let Ok(mut ar) = zip::ZipArchive::new(BufReader::new(file)) else { return };
    for i in 0..ar.len().min(ARCHIVE_MAX_ENTRIES) {
        if ctx.control.is_cancelled() {
            return;
        }
        // encrypted entries and unsupported compression methods are skipped
        let Ok(mut entry) = ar.by_index(i) else { continue };
        if entry.is_dir() {
            continue;
        }
        let (size, packed) = (entry.size(), entry.compressed_size());
        if size > ctx.opts.max_file_size || (size > 0 && (packed == 0 || size / packed > ARCHIVE_MAX_RATIO)) {
            continue;
        }
        let name = entry.name().to_owned();
        let hit = |d_name: String, kind, sha: Option<String>, reason: Option<String>| Detection {
            path: job.path.clone(),
            name: d_name,
            kind,
            sha256: sha,
            size,
            reason,
            archive_entry: Some(name.clone()),
            app: None,
        };
        if ctx.opts.heuristics {
            if let Some(h) = heuristics::check_name(Path::new(&name)) {
                report(ctx, hit(h.name.to_owned(), DetectionKind::Heuristic, None, Some(h.reason.to_owned())));
            }
        }
        let mut sha = Sha256::new();
        let mut md5 = ctx.need_md5.then(Md5::new);
        let mut ok = true;
        loop {
            match entry.read(buf) {
                Ok(0) => break,
                Ok(n) => {
                    sha.update(&buf[..n]);
                    if let Some(m) = md5.as_mut() {
                        m.update(&buf[..n]);
                    }
                    ctx.c.bytes.fetch_add(n as u64, Relaxed);
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        ctx.c.archive_entries.fetch_add(1, Relaxed);
        let sha: [u8; 32] = sha.finalize().into();
        let md5: Option<[u8; 16]> = md5.map(|m| m.finalize().into());
        if let Some((n, kind)) = lookup(ctx, &sha, md5.as_ref()) {
            report(ctx, hit(n.to_owned(), kind, Some(to_hex(&sha)), None));
        }
    }
}

/// SHA-256, optional MD5 and the names of matching YARA rules.
type HashResult = ([u8; 32], Option<[u8; 16]>, Vec<String>);

/// Hash a file in one pass. YARA candidates are read completely into `content`
/// (once – the same bytes are hashed and matched); everything else is streamed.
fn hash_file(
    path: &Path,
    buf: &mut [u8],
    content: &mut Vec<u8>,
    need_md5: bool,
    yara: Option<&YaraRules>,
    ctx: &Ctx,
) -> io::Result<HashResult> {
    let mut f = File::open(path)?;
    let mut sha = Sha256::new();
    let mut md5 = need_md5.then(Md5::new);
    let mut chunks = 0u32;
    let mut first = true;
    let mut collect = false;
    loop {
        let n = match f.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if first {
            first = false;
            collect = yara.is_some() && crate::yara::is_candidate(path, &buf[..n]);
            content.clear();
        }
        if collect {
            content.extend_from_slice(&buf[..n]);
        }
        sha.update(&buf[..n]);
        if let Some(m) = md5.as_mut() {
            m.update(&buf[..n]);
        }
        ctx.c.bytes.fetch_add(n as u64, Relaxed);
        chunks = chunks.wrapping_add(1);
        if chunks % 16 == 0 {
            // large files: honour pause/cancel even in the middle of a file
            wait_while_paused(ctx.control);
            if ctx.control.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        if collect && content.len() as u64 > YARA_MAX_SIZE {
            collect = false; // grew while reading – just hash the rest
            content.clear();
        }
    }
    let hits = match yara {
        Some(y) if collect => {
            ctx.c.yara_files.fetch_add(1, Relaxed);
            y.scan(content)
        }
        _ => Vec::new(),
    };
    Ok((sha.finalize().into(), md5.map(|m| m.finalize().into()), hits))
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

    /// EICAR is assembled at runtime so this repository itself is not flagged
    /// by antivirus products.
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
        fs::create_dir_all(root.join("sub/dir")).unwrap();
        fs::write(root.join("sub/dir/eicar.com"), eicar()).unwrap();
        fs::write(root.join("harmless.txt"), b"hello world").unwrap();
        fs::write(root.join("Invoice.pdf.exe"), b"MZ...").unwrap();
        let bad = b"this is a simulated piece of malware".to_vec();
        fs::write(root.join("trojan.bin"), &bad).unwrap();
        fs::write(root.join("md5hit.dll"), b"md5-only").unwrap();

        let mut b = DbBuilder::new();
        let id = b.intern("Win.Trojan.Simulated");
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
            ["ClamAV.Md5.Test", "EICAR test file (harmless)", "Heuristic.Masquerade.DoubleExtension", "Win.Trojan.Simulated"]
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
        fs::write(root.join("large.iso"), &big).unwrap();
        let mut o = opts(&root);
        o.cache_path = Some(d.path().join("hash.cache"));

        let s1 = scan(&o, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert_eq!((s1.files_from_cache, s1.bytes_read), (0, big.len() as u64));

        // new signature for the (unchanged) file – detected without re-reading it
        let mut b = DbBuilder::new();
        let id = b.intern("Newly.Detected");
        b.add_sha256(Sha256::digest(&big).into(), id);
        let dbp = d.path().join("n.ltsdb");
        b.write(&dbp, 0).unwrap();
        let db = SignatureDb::open(&dbp).unwrap();
        let s2 = scan(&o, &db, &ScanControl::new(), &|_| {});
        assert_eq!((s2.files_from_cache, s2.bytes_read), (1, 0));
        assert_eq!(s2.detections[0].name, "Newly.Detected");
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
    fn deep_scan_looks_into_archives() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        let mut z = zip::ZipWriter::new(File::create(d.path().join("bundle.zip")).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        z.start_file("docs/readme.txt", o).unwrap();
        z.write_all(b"harmless").unwrap();
        z.start_file("payload/eicar.com", o).unwrap();
        z.write_all(&eicar()).unwrap();
        z.start_file("Invoice.pdf.exe", o).unwrap();
        z.write_all(b"MZ").unwrap();
        z.finish().unwrap();

        let mut opts = opts(d.path());
        let plain = scan(&opts, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert!(plain.detections.is_empty(), "archives are only opened in deep mode");

        opts.archives = true;
        let deep = scan(&opts, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert_eq!(deep.archive_entries, 3);
        let mut found: Vec<_> = deep.detections.iter().map(|d| (d.archive_entry.clone().unwrap(), d.kind)).collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(found, [("Invoice.pdf.exe".into(), DetectionKind::Heuristic), ("payload/eicar.com".into(), DetectionKind::Test)]);
        assert!(deep.detections.iter().all(|x| x.path.ends_with("bundle.zip")));
    }

    #[test]
    fn yara_rules_detect_and_clean_results_are_cached() {
        use crate::yara::RuleSource;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("data");
        fs::create_dir_all(&root).unwrap();
        let mut evil = b"MZ".to_vec();
        evil.extend(std::iter::repeat_n(0u8, 200_000));
        evil.extend(b"stealer-config-v2");
        fs::write(root.join("dropper.bin"), &evil).unwrap();
        let mut clean = b"MZ".to_vec();
        clean.extend(std::iter::repeat_n(1u8, 200_000));
        fs::write(root.join("tool.exe"), &clean).unwrap();
        fs::write(root.join("notes.txt"), b"stealer-config-v2 but not a candidate").unwrap();

        let rules = r#"rule Stealer_Config { strings: $a = "stealer-config-v2" condition: uint16(0) == 0x5A4D and $a }"#;
        let y = YaraRules::compile(&[RuleSource { origin: "t".into(), text: rules.into(), names: Default::default() }]).unwrap();
        let mut o = opts(&root);
        o.cache_path = Some(d.path().join("hash.cache"));
        o.yara = Some(Arc::new(y));

        let s1 = scan(&o, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        let hits: Vec<_> = s1.detections.iter().map(|x| (x.name.as_str(), x.kind)).collect();
        assert_eq!(hits, [("Stealer_Config", DetectionKind::Rule)]);
        assert_eq!(s1.yara_files, 2, "the .txt file is not a YARA candidate");

        // second run: the clean exe comes from the cache, the hit is checked again
        let s2 = scan(&o, &SignatureDb::empty(), &ScanControl::new(), &|_| {});
        assert_eq!(s2.files_from_cache, 1);
        assert_eq!(s2.detections.len(), 1);
    }

    #[test]
    fn exclusion_matching_is_component_based() {
        let ex = vec![norm_path(Path::new("/a/skip"))];
        assert!(is_excluded(Path::new("/a/skip"), &ex));
        assert!(is_excluded(Path::new("/a/skip/x"), &ex));
        assert!(!is_excluded(Path::new("/a/skipper"), &ex));
    }
}
