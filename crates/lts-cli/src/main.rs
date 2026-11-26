//! `lts` – command-line interface of LTS – Lightweight Threat Scanner.

use clap::{Parser, Subcommand, ValueEnum};
use lts_core::audit::{self, Status};
use lts_core::config::Settings;
use lts_core::quarantine::Quarantine;
use lts_core::{paths, DetectionKind, ScanControl, ScanEvent, ScanOptions, ScanProfile, SignatureDb};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

mod selfupdate;

#[derive(Parser)]
#[command(name = "lts", version, about = "LTS – Lightweight Threat Scanner", long_about = None)]
struct Cli {
    /// Output JSON (for scripts)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files/folders for malware
    Scan {
        /// Paths (empty = quick scan)
        paths: Vec<PathBuf>,
        /// Full system scan
        #[arg(long, conflicts_with = "paths")]
        full: bool,
        /// Performance profile
        #[arg(long, value_enum)]
        profile: Option<Profile>,
        /// Number of threads (overrides the profile)
        #[arg(long)]
        threads: Option<usize>,
        /// Move detections into quarantine automatically
        #[arg(long)]
        quarantine: bool,
        /// Don't use the hash cache
        #[arg(long)]
        no_cache: bool,
        /// Deep scan: same as --archives --processes --autostart
        #[arg(long)]
        deep: bool,
        /// Look inside ZIP-based archives (zip, jar, apk, docx, …)
        #[arg(long)]
        archives: bool,
        /// Also check the executables of running programs
        #[arg(long)]
        processes: bool,
        /// Also check programs that start automatically (autostart, services, tasks, cron)
        #[arg(long)]
        autostart: bool,
    },
    /// Check the system for vulnerabilities and insecure settings
    Audit,
    /// List programs that start automatically (autostart, services, tasks, cron)
    Autostart,
    /// Update the signature databases
    Update {
        /// Force downloading the full MalwareBazaar export
        #[arg(long)]
        full: bool,
    },
    /// Manage the signature database
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Manage the quarantine
    Quarantine {
        #[command(subcommand)]
        cmd: QCmd,
    },
    /// Update this binary to the latest GitHub release
    SelfUpdate {
        /// Only check, don't install
        #[arg(long)]
        check: bool,
    },
    /// Show or change settings (shared with the desktop app)
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the current settings and the data directory
    Show,
    /// Change a setting, e.g. `lts config set abuse-ch-auth-key <KEY>`
    Set { key: ConfigKey, value: String },
    /// Never scan this folder
    AddExclude { path: PathBuf },
    /// Remove a folder from the exclusions
    RemoveExclude { path: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum ConfigKey {
    AbuseChAuthKey,
    ClamavMirror,
    Profile,
    MaxFileSizeMb,
    Heuristics,
}

#[derive(Subcommand)]
enum DbCmd {
    /// Show information about the database
    Info,
    /// Add custom signature files (txt/sha256/md5/hdb/hsb/cvd/zip) and rebuild
    Import { files: Vec<PathBuf> },
    /// Rebuild the database from the feed folder (offline)
    Rebuild,
}

#[derive(Subcommand)]
enum QCmd {
    /// List quarantined files
    List,
    /// Restore a file to its original location
    Restore { id: String },
    /// Delete a quarantined file permanently
    Delete { id: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Profile {
    Eco,
    Balanced,
    Turbo,
}

impl From<Profile> for ScanProfile {
    fn from(p: Profile) -> Self {
        match p {
            Profile::Eco => ScanProfile::Eco,
            Profile::Balanced => ScanProfile::Balanced,
            Profile::Turbo => ScanProfile::Turbo,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let data = paths::data_dir();
    let settings = Settings::load(&data);
    let res = match cli.cmd {
        Cmd::Scan { paths: p, full, profile, threads, quarantine, no_cache, deep, archives, processes, autostart } => {
            let args = ScanArgs {
                paths: p,
                full,
                profile,
                threads,
                quarantine,
                no_cache,
                json: cli.json,
                archives: deep || archives,
                processes: deep || processes,
                autostart: deep || autostart,
            };
            cmd_scan(&data, &settings, args)
        }
        Cmd::Audit => cmd_audit(settings.lang(), cli.json),
        Cmd::Autostart => cmd_autostart(cli.json),
        Cmd::Update { full } => cmd_update(&data, &settings, full, cli.json),
        Cmd::Db { cmd } => cmd_db(&data, cmd, cli.json),
        Cmd::Quarantine { cmd } => cmd_quarantine(&data, cmd, cli.json),
        Cmd::Config { cmd } => cmd_config(&data, settings, cmd),
        Cmd::SelfUpdate { check } => selfupdate::run(check),
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(2)
        }
    }
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

fn open_db(data: &Path) -> SignatureDb {
    match SignatureDb::open(&lts_core::update::db_path(data)) {
        Ok(db) => db,
        Err(_) => {
            eprintln!("Note: no signature database found – only built-in signatures and heuristics are active. Run `lts update`.");
            SignatureDb::empty()
        }
    }
}

struct ScanArgs {
    paths: Vec<PathBuf>,
    full: bool,
    profile: Option<Profile>,
    threads: Option<usize>,
    quarantine: bool,
    no_cache: bool,
    json: bool,
    archives: bool,
    processes: bool,
    autostart: bool,
}

fn cmd_scan(data: &Path, s: &Settings, a: ScanArgs) -> Res {
    let roots = if a.full {
        paths::full_scan_roots()
    } else if a.paths.is_empty() {
        paths::quick_scan_paths()
    } else {
        a.paths
    };
    let mut roots = roots;
    roots.extend(paths::deep_targets(a.processes, a.autostart));
    let mut o = ScanOptions::new(roots);
    o.archives = a.archives;
    o.profile = a.profile.map(Into::into).unwrap_or(s.profile);
    o.threads = a.threads;
    o.heuristics = s.heuristics;
    o.max_file_size = s.max_file_size_mb.saturating_mul(1024 * 1024);
    o.excludes.extend(s.excludes.iter().cloned());
    if !a.no_cache {
        o.cache_path = Some(data.join("hash.cache"));
    }
    let db = open_db(data);
    let control = Arc::new(ScanControl::new());
    {
        // First Ctrl+C: cancel cleanly (the cache is saved), second: exit immediately
        let c = control.clone();
        let _ = ctrlc::set_handler(move || {
            if c.is_cancelled() {
                std::process::exit(130);
            }
            c.cancel();
        });
    }
    let json = a.json;
    let tty = std::io::stderr().is_terminal() && !json;
    // only overwrite the progress line on a real terminal (not in logs/cron)
    let clear = if tty { "\r\x1b[2K" } else { "" };
    if !json {
        eprintln!(
            "LTS {} – scanning {} path(s) | profile {:?} | {} signatures",
            lts_core::VERSION,
            o.roots.len(),
            o.profile,
            db.info().total()
        );
    }
    let summary = lts_core::scanner::scan(&o, &db, &control, &|ev| match ev {
        ScanEvent::Progress(pr) if tty => {
            let mut e = std::io::stderr().lock();
            let _ = write!(
                e,
                "\r\x1b[2K{} files | {} read | {} from cache | {} detections",
                pr.files_scanned,
                human_bytes(pr.bytes_read),
                pr.files_from_cache,
                pr.threats
            );
            let _ = e.flush();
        }
        ScanEvent::Threat(d) if !json => {
            let tag = match d.kind {
                DetectionKind::Signature => "MALWARE",
                DetectionKind::Heuristic => "SUSPICIOUS",
                DetectionKind::Test => "TEST",
            };
            let inner = d.archive_entry.as_deref().map(|e| format!(" ▸ {e}")).unwrap_or_default();
            eprintln!("{clear}[{tag}] {}{inner} → {}", d.path.display(), d.name);
        }
        _ => {}
    });
    if tty {
        eprintln!();
    }

    let mut quarantined = Vec::new();
    if a.quarantine {
        let q = Quarantine::new(data.join("quarantine"));
        for d in summary.detections.iter().filter(|d| d.kind != DetectionKind::Heuristic) {
            match q.add(&d.path, &d.name) {
                Ok(item) => quarantined.push(item),
                Err(e) => eprintln!("Quarantine failed for {}: {e}", d.path.display()),
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "summary": summary, "quarantined": quarantined }))?);
    } else {
        let secs = summary.duration_ms as f64 / 1000.0;
        println!(
            "Done in {secs:.1} s: {} files checked ({} from cache), {} read ({}/s), {} skipped, {} detection(s){}",
            summary.files_scanned,
            summary.files_from_cache,
            human_bytes(summary.bytes_read),
            human_bytes((summary.bytes_read as f64 / secs.max(0.001)) as u64),
            summary.files_skipped,
            summary.detections.len(),
            if summary.cancelled { " – CANCELLED" } else { "" }
        );
        if !quarantined.is_empty() {
            println!("{} file(s) moved to quarantine.", quarantined.len());
        }
    }
    Ok(if summary.detections.iter().any(|d| d.kind == DetectionKind::Signature) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn cmd_autostart(json: bool) -> Res {
    let entries = lts_core::autostart::entries();
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(ExitCode::SUCCESS);
    }
    for e in &entries {
        let flags = lts_core::autostart::suspicious_reasons(&e.command);
        let mark = if flags.is_empty() { " " } else { "!" };
        println!("{mark} {:<28} {}  [{}]", e.name, e.command, e.location);
        if !flags.is_empty() {
            println!("    suspicious: {}", flags.join(", "));
        }
    }
    println!("{} entries", entries.len());
    Ok(ExitCode::SUCCESS)
}

fn cmd_audit(lang: lts_core::Lang, json: bool) -> Res {
    let r = audit::run(lang);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Security score: {}/100  ({}, {} ms)\n", r.score, r.platform, r.duration_ms);
    for f in &r.findings {
        let icon = match f.status {
            Status::Pass => "✔",
            Status::Fail => "✖",
            Status::Warn => "!",
            Status::Info => "i",
        };
        println!("{icon} [{:?}] {} – {}", f.severity, f.category, f.title);
        if f.status != Status::Pass {
            println!("    {}", f.detail);
            if let Some(r) = &f.remediation {
                println!("    → {r}");
            }
        }
    }
    Ok(if r.findings.iter().any(|f| f.status == Status::Fail) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn cmd_update(data: &Path, s: &Settings, full: bool, json: bool) -> Res {
    let cfg = lts_core::update::UpdateConfig {
        data_dir: data.to_path_buf(),
        abuse_ch_auth_key: s.abuse_ch_auth_key.clone(),
        clamav_mirror: s.clamav_mirror.clone(),
        force_full: full,
    };
    let r = lts_core::update::update(&cfg, &|ev| {
        if !json {
            match ev {
                lts_core::update::UpdateEvent::Download { source, bytes } => eprint!("\r\x1b[2K↓ {source}: {}", human_bytes(bytes)),
                lts_core::update::UpdateEvent::Build => eprintln!("\r\x1b[2KBuilding database …"),
            }
        }
    })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        for e in &r.errors {
            eprintln!("Warning: {e}");
        }
        println!("Database: {} SHA-256 + {} MD5 signatures ({})", r.info.sha256_count, r.info.md5_count, human_bytes(r.info.file_size));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_db(data: &Path, cmd: DbCmd, json: bool) -> Res {
    match cmd {
        DbCmd::Info => {
            let db = open_db(data);
            if json {
                println!("{}", serde_json::to_string_pretty(db.info())?);
            } else {
                let i = db.info();
                println!(
                    "SHA-256:  {}\nMD5:      {}\nFamilies: {}\nSize:     {}\nCreated:  Unix {}",
                    i.sha256_count,
                    i.md5_count,
                    i.names_count,
                    human_bytes(i.file_size),
                    i.created_unix
                );
            }
        }
        DbCmd::Import { files } => {
            for f in &files {
                let dest = lts_core::update::add_custom_source(data, f)?;
                eprintln!("Added: {}", dest.display());
            }
            return cmd_db(data, DbCmd::Rebuild, json);
        }
        DbCmd::Rebuild => {
            let (info, stats) = lts_core::update::rebuild(data)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "info": info, "sources": stats }))?);
            } else {
                for s in &stats {
                    println!("  {}: {} SHA-256, {} MD5", s.source, s.sha256, s.md5);
                }
                println!("Database rebuilt: {} signatures", info.total());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_quarantine(data: &Path, cmd: QCmd, json: bool) -> Res {
    let q = Quarantine::new(data.join("quarantine"));
    match cmd {
        QCmd::List => {
            let items = q.list();
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("Quarantine is empty.");
            } else {
                for i in items {
                    println!("{}  {}  {}", i.id, i.detection, i.original_path.display());
                }
            }
        }
        QCmd::Restore { id } => println!("Restored: {}", q.restore(&id)?.display()),
        QCmd::Delete { id } => {
            q.delete(&id)?;
            println!("Deleted.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_config(data: &Path, mut s: Settings, cmd: ConfigCmd) -> Res {
    match cmd {
        ConfigCmd::Show => {
            let mut shown = s.clone();
            // never print the full key
            shown.abuse_ch_auth_key = shown.abuse_ch_auth_key.map(|k| format!("{}…", k.chars().take(4).collect::<String>()));
            println!("Data directory: {}", data.display());
            println!("{}", serde_json::to_string_pretty(&shown)?);
            return Ok(ExitCode::SUCCESS);
        }
        ConfigCmd::Set { key, value } => {
            let v = value.trim();
            let opt = |v: &str| (!v.is_empty() && v != "none").then(|| v.to_owned());
            match key {
                ConfigKey::AbuseChAuthKey => s.abuse_ch_auth_key = opt(v),
                ConfigKey::ClamavMirror => s.clamav_mirror = opt(v),
                ConfigKey::Profile => {
                    s.profile = match v {
                        "eco" => ScanProfile::Eco,
                        "balanced" => ScanProfile::Balanced,
                        "turbo" => ScanProfile::Turbo,
                        _ => return Err("profile must be eco, balanced or turbo".into()),
                    }
                }
                ConfigKey::MaxFileSizeMb => s.max_file_size_mb = v.parse().map_err(|_| "expected a number (MB)")?,
                ConfigKey::Heuristics => s.heuristics = v.parse().map_err(|_| "expected true or false")?,
            }
        }
        ConfigCmd::AddExclude { path } => {
            let p = std::path::absolute(&path).unwrap_or(path);
            if !s.excludes.contains(&p) {
                s.excludes.push(p);
            }
        }
        ConfigCmd::RemoveExclude { path } => {
            let p = std::path::absolute(&path).unwrap_or(path);
            s.excludes.retain(|e| e != &p);
        }
    }
    s.save(data)?;
    println!("Saved to {}", Settings::path(data).display());
    Ok(ExitCode::SUCCESS)
}

fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}
