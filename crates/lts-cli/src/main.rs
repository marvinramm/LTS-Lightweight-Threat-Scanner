//! `lts` – Kommandozeile für LTS – Lightweight Threat Scanner.

use clap::{Parser, Subcommand, ValueEnum};
use lts_core::audit::{self, Status};
use lts_core::config::Settings;
use lts_core::quarantine::Quarantine;
use lts_core::{paths, DetectionKind, ScanControl, ScanEvent, ScanOptions, ScanProfile, SignatureDb};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "lts", version, about = "LTS – Lightweight Threat Scanner", long_about = None)]
struct Cli {
    /// Ausgabe als JSON (für Skripte)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Dateien/Ordner nach Schadsoftware durchsuchen
    Scan {
        /// Pfade (leer = Schnellscan)
        paths: Vec<PathBuf>,
        /// Vollständiger Systemscan
        #[arg(long, conflicts_with = "paths")]
        full: bool,
        /// Leistungsprofil
        #[arg(long, value_enum)]
        profile: Option<Profile>,
        /// Anzahl Threads (überschreibt das Profil)
        #[arg(long)]
        threads: Option<usize>,
        /// Funde automatisch in Quarantäne verschieben
        #[arg(long)]
        quarantine: bool,
        /// Hash-Cache nicht verwenden
        #[arg(long)]
        no_cache: bool,
    },
    /// System auf Schwachstellen und unsichere Einstellungen prüfen
    Audit,
    /// Signaturdatenbanken aktualisieren
    Update {
        /// Vollständigen MalwareBazaar-Export erzwingen
        #[arg(long)]
        full: bool,
    },
    /// Signaturdatenbank verwalten
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Quarantäne verwalten
    Quarantine {
        #[command(subcommand)]
        cmd: QCmd,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Informationen zur geladenen Datenbank
    Info,
    /// Eigene Signaturdatei hinzufügen (txt/sha256/md5/hdb/hsb/cvd/zip) und neu bauen
    Import { files: Vec<PathBuf> },
    /// Datenbank aus dem Feed-Ordner neu bauen (offline)
    Rebuild,
}

#[derive(Subcommand)]
enum QCmd {
    List,
    Restore { id: String },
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
        Cmd::Scan { paths: p, full, profile, threads, quarantine, no_cache } => {
            cmd_scan(&data, &settings, p, full, profile, threads, quarantine, no_cache, cli.json)
        }
        Cmd::Audit => cmd_audit(cli.json),
        Cmd::Update { full } => cmd_update(&data, &settings, full, cli.json),
        Cmd::Db { cmd } => cmd_db(&data, cmd, cli.json),
        Cmd::Quarantine { cmd } => cmd_quarantine(&data, cmd, cli.json),
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Fehler: {e}");
            ExitCode::from(2)
        }
    }
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

fn open_db(data: &std::path::Path) -> SignatureDb {
    let p = lts_core::update::db_path(data);
    match SignatureDb::open(&p) {
        Ok(db) => db,
        Err(_) => {
            eprintln!("Hinweis: Keine Signaturdatenbank gefunden – nur eingebaute Signaturen und Heuristiken aktiv. `lts update` ausführen.");
            SignatureDb::empty()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_scan(
    data: &std::path::Path,
    s: &Settings,
    p: Vec<PathBuf>,
    full: bool,
    profile: Option<Profile>,
    threads: Option<usize>,
    quarantine: bool,
    no_cache: bool,
    json: bool,
) -> Res {
    let roots = if full {
        paths::full_scan_roots()
    } else if p.is_empty() {
        paths::quick_scan_paths()
    } else {
        p
    };
    let mut o = ScanOptions::new(roots);
    o.profile = profile.map(Into::into).unwrap_or(s.profile);
    o.threads = threads;
    o.heuristics = s.heuristics;
    o.max_file_size = s.max_file_size_mb * 1024 * 1024;
    o.excludes.extend(s.excludes.iter().cloned());
    if !no_cache {
        o.cache_path = Some(data.join("hash.cache"));
    }
    let db = open_db(data);
    let control = Arc::new(ScanControl::new());
    {
        // Erstes Strg+C: sauber abbrechen (Cache wird gespeichert), zweites: sofort beenden
        let c = control.clone();
        let _ = ctrlc::set_handler(move || {
            if c.is_cancelled() {
                std::process::exit(130);
            }
            c.cancel();
        });
    }
    let tty = std::io::stderr().is_terminal() && !json;
    if !json {
        eprintln!(
            "LTS {} – Scanne {} Pfad(e) | Profil {:?} | {} Signaturen",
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
                "\r\x1b[2K{} Dateien | {} gelesen | {} aus Cache | {} Funde",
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
                DetectionKind::Heuristic => "VERDÄCHTIG",
                DetectionKind::Test => "TEST",
            };
            eprintln!("\r\x1b[2K[{tag}] {} → {}", d.path.display(), d.name);
        }
        _ => {}
    });
    if tty {
        eprintln!();
    }

    let mut quarantined = Vec::new();
    if quarantine {
        let q = Quarantine::new(data.join("quarantine"));
        for d in summary.detections.iter().filter(|d| d.kind != DetectionKind::Heuristic) {
            match q.add(&d.path, &d.name) {
                Ok(item) => quarantined.push(item),
                Err(e) => eprintln!("Quarantäne fehlgeschlagen für {}: {e}", d.path.display()),
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "summary": summary, "quarantined": quarantined }))?);
    } else {
        let secs = summary.duration_ms as f64 / 1000.0;
        println!(
            "Fertig in {secs:.1} s: {} Dateien geprüft ({} aus Cache), {} gelesen ({}/s), {} übersprungen, {} Fund(e){}",
            summary.files_scanned,
            summary.files_from_cache,
            human_bytes(summary.bytes_read),
            human_bytes((summary.bytes_read as f64 / secs.max(0.001)) as u64),
            summary.files_skipped,
            summary.detections.len(),
            if summary.cancelled { " – ABGEBROCHEN" } else { "" }
        );
        if !quarantined.is_empty() {
            println!("{} Datei(en) in Quarantäne verschoben.", quarantined.len());
        }
    }
    Ok(if summary.detections.iter().any(|d| d.kind == DetectionKind::Signature) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn cmd_audit(json: bool) -> Res {
    let r = audit::run();
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Sicherheitswert: {}/100  ({}, {} ms)\n", r.score, r.platform, r.duration_ms);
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

fn cmd_update(data: &std::path::Path, s: &Settings, full: bool, json: bool) -> Res {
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
                lts_core::update::UpdateEvent::Build => eprintln!("\r\x1b[2KBaue Datenbank …"),
            }
        }
    })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        for e in &r.errors {
            eprintln!("Warnung: {e}");
        }
        println!("Datenbank: {} SHA-256 + {} MD5 Signaturen ({})", r.info.sha256_count, r.info.md5_count, human_bytes(r.info.file_size));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_db(data: &std::path::Path, cmd: DbCmd, json: bool) -> Res {
    match cmd {
        DbCmd::Info => {
            let db = open_db(data);
            if json {
                println!("{}", serde_json::to_string_pretty(db.info())?);
            } else {
                let i = db.info();
                println!("SHA-256: {}\nMD5: {}\nFamilien: {}\nGröße: {}\nErstellt: Unix {}", i.sha256_count, i.md5_count, i.names_count, human_bytes(i.file_size), i.created_unix);
            }
        }
        DbCmd::Import { files } => {
            for f in &files {
                let dest = lts_core::update::add_custom_source(data, f)?;
                eprintln!("Übernommen: {}", dest.display());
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
                println!("Datenbank neu gebaut: {} Signaturen", info.total());
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_quarantine(data: &std::path::Path, cmd: QCmd, json: bool) -> Res {
    let q = Quarantine::new(data.join("quarantine"));
    match cmd {
        QCmd::List => {
            let items = q.list();
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("Quarantäne ist leer.");
            } else {
                for i in items {
                    println!("{}  {}  {}", i.id, i.detection, i.original_path.display());
                }
            }
        }
        QCmd::Restore { id } => println!("Wiederhergestellt: {}", q.restore(&id)?.display()),
        QCmd::Delete { id } => {
            q.delete(&id)?;
            println!("Gelöscht.");
        }
    }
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
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}
