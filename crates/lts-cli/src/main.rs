//! `lts` – command-line interface of LTS – Lightweight Threat Scanner.
//!
//! Built for desktops *and* unattended servers: JSON reports, webhook
//! notifications, Prometheus metrics, systemd timers, exit codes for scripts.

use clap::{Parser, Subcommand, ValueEnum};
use lts_core::audit::{self, Status};
use lts_core::config::Settings;
use lts_core::quarantine::Quarantine;
use lts_core::yara::YaraRules;
use lts_core::{history, paths, DetectionKind, ScanControl, ScanEvent, ScanOptions, ScanProfile, SignatureDb};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod notify;
mod selfupdate;
mod systemd;

#[derive(Parser)]
#[command(
    name = "lts",
    version,
    about = "LTS – Lightweight Threat Scanner",
    long_about = None,
    after_help = "Copyright (c) 2026 Marvin Ramm · PolyForm Noncommercial 1.0.0 – free for private use, commercial use only with a license (see COMMERCIAL.md)"
)]
struct Cli {
    /// Output JSON (for scripts)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct ScanCmd {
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
    /// Don't use YARA rules (hash signatures and heuristics only)
    #[arg(long)]
    no_yara: bool,
    /// Skip this path (repeatable)
    #[arg(long, value_name = "PATH")]
    exclude: Vec<PathBuf>,
    /// Stay on the file system of each path (skip network shares, container mounts, …)
    #[arg(long, short = 'x')]
    one_file_system: bool,
    /// Skip files larger than this (MB)
    #[arg(long, value_name = "MB")]
    max_size: Option<u64>,
    /// Move detections into quarantine automatically
    #[arg(long)]
    quarantine: bool,
    /// Don't use the hash cache
    #[arg(long)]
    no_cache: bool,
    /// Only print detections and the final summary
    #[arg(long, short)]
    quiet: bool,
    /// Write the scan summary as JSON to this file
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Send a notification to this URL (ntfy, Gotify, Discord, Slack, generic JSON)
    #[arg(long, env = "LTS_WEBHOOK", value_name = "URL", hide_env_values = true)]
    webhook: Option<String>,
    /// Payload format of the webhook
    #[arg(long, env = "LTS_WEBHOOK_FORMAT", value_enum, default_value = "generic")]
    webhook_format: notify::Format,
    /// When to send the webhook
    #[arg(long, value_enum, default_value = "detections")]
    notify: notify::When,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan files/folders for malware
    Scan(Box<ScanCmd>),
    /// Check the system for vulnerabilities and insecure settings
    Audit,
    /// Check the Wi-Fi and the local network: encryption, evil twins, devices and their open services,
    /// router weaknesses (Telnet, UPnP) and ARP spoofing. Only scan networks you own or may test.
    #[command(alias = "wifi")]
    Netscan,
    /// Where does my data go? Active connections per program with host name and company
    #[command(alias = "conn")]
    Connections {
        /// Also list connections inside the local network
        #[arg(long)]
        lan: bool,
    },
    /// List programs that start automatically (autostart, services, tasks, cron)
    Autostart,
    /// Update signatures, YARA rules and the CISA KEV list
    Update {
        /// Force downloading the full dumps
        #[arg(long)]
        full: bool,
        /// Skip the update if the database is younger than this many hours (for cron/timers)
        #[arg(long, value_name = "HOURS")]
        if_older_than: Option<u64>,
    },
    /// Database, rules and last scan at a glance
    Status {
        /// Prometheus text format (node_exporter textfile collector)
        #[arg(long)]
        prometheus: bool,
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
    /// Print (or install) a systemd service + timer for scheduled scans
    Systemd {
        /// Paths to scan (default: /)
        paths: Vec<PathBuf>,
        /// systemd calendar expression, e.g. daily, weekly, "Sun 03:00"
        #[arg(long, default_value = "daily")]
        on_calendar: String,
        /// Extra arguments for `lts scan`, e.g. "--deep --webhook https://ntfy.sh/topic"
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        extra: String,
        /// Write the units to /etc/systemd/system and enable the timer (root)
        #[arg(long)]
        install: bool,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Show information about the database
    Info,
    /// Add custom signature files (txt/sha256/md5/csv/hdb/hsb/cvd/zip) and rebuild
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
    Yara,
    ClamavPatternLimit,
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
    let mut settings = Settings::load(&data);
    // containers: secrets via environment instead of the config file
    if let Ok(k) = std::env::var("LTS_ABUSE_CH_AUTH_KEY") {
        settings.abuse_ch_auth_key = Some(k);
    }
    let res = match cli.cmd {
        Cmd::Scan(a) => cmd_scan(&data, &settings, *a, cli.json),
        Cmd::Audit => cmd_audit(&data, settings.lang(), cli.json),
        Cmd::Netscan => cmd_netscan(settings.lang(), cli.json),
        Cmd::Connections { lan } => cmd_connections(&data, lan, cli.json),
        Cmd::Autostart => cmd_autostart(cli.json),
        Cmd::Update { full, if_older_than } => cmd_update(&data, &settings, full, if_older_than, cli.json),
        Cmd::Status { prometheus } => cmd_status(&data, prometheus, cli.json),
        Cmd::Db { cmd } => cmd_db(&data, cmd, cli.json),
        Cmd::Quarantine { cmd } => cmd_quarantine(&data, cmd, cli.json),
        Cmd::Config { cmd } => cmd_config(&data, Settings::load(&data), cmd),
        Cmd::SelfUpdate { check } => selfupdate::run(check),
        Cmd::Systemd { paths, on_calendar, extra, install } => cmd_systemd(&data, paths, &on_calendar, &extra, install),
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

fn open_db(data: &Path, quiet: bool) -> SignatureDb {
    match SignatureDb::open(&lts_core::update::db_path(data)) {
        Ok(db) => db,
        Err(_) => {
            if !quiet {
                eprintln!("Note: no signature database found – only built-in signatures, YARA rules and heuristics are active. Run `lts update`.");
            }
            SignatureDb::empty()
        }
    }
}

fn cmd_scan(data: &Path, s: &Settings, a: ScanCmd, json: bool) -> Res {
    let started = Instant::now();
    let mut roots = if a.full {
        paths::full_scan_roots()
    } else if a.paths.is_empty() {
        paths::quick_scan_paths()
    } else {
        a.paths.clone()
    };
    roots.extend(paths::deep_targets(a.deep || a.processes, a.deep || a.autostart));
    let mut o = ScanOptions::new(roots);
    o.profile = a.profile.map(Into::into).unwrap_or(s.profile);
    o.threads = a.threads;
    o.heuristics = s.heuristics;
    o.archives = a.deep || a.archives;
    o.one_file_system = a.one_file_system;
    o.max_file_size = a.max_size.unwrap_or(s.max_file_size_mb).saturating_mul(1024 * 1024);
    o.excludes.extend(s.excludes.iter().cloned());
    o.excludes.extend(a.exclude.iter().map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone())));
    if !a.no_cache {
        o.cache_path = Some(data.join("hash.cache"));
    }
    if s.yara && !a.no_yara {
        o.yara = YaraRules::load(data, s.clamav_pattern_limit).map(Arc::new);
    }
    let db = open_db(data, a.quiet || json);
    let control = Arc::new(ScanControl::new());
    {
        // First Ctrl+C / SIGTERM: cancel cleanly (the cache is saved), second: exit immediately
        let c = control.clone();
        let _ = ctrlc::set_handler(move || {
            if c.is_cancelled() {
                std::process::exit(130);
            }
            c.cancel();
        });
    }
    let tty = std::io::stderr().is_terminal() && !json;
    let log_progress = !tty && !json && !a.quiet;
    // only overwrite the progress line on a real terminal (not in logs/cron)
    let clear = if tty { "\r\x1b[2K" } else { "" };
    if !json && !a.quiet {
        eprintln!(
            "LTS {} – scanning {} path(s) | profile {:?} | {} signatures | {} YARA rules",
            lts_core::VERSION,
            o.roots.len(),
            o.profile,
            db.info().total(),
            o.yara.as_ref().map_or(0, |y| y.rule_count)
        );
    }
    let last_log = std::sync::Mutex::new(Instant::now());
    let summary = lts_core::scanner::scan(&o, &db, &control, &|ev| match ev {
        ScanEvent::Progress(pr) if tty && !a.quiet => {
            let mut e = std::io::stderr().lock();
            let _ = write!(
                e,
                "{clear}{} files | {} read | {} from cache | {} detections",
                pr.files_scanned,
                human_bytes(pr.bytes_read),
                pr.files_from_cache,
                pr.threats
            );
            let _ = e.flush();
        }
        ScanEvent::Progress(pr) if log_progress => {
            // in logs: one line per minute instead of a live counter
            if let Ok(mut t) = last_log.lock() {
                if t.elapsed() >= Duration::from_secs(60) {
                    *t = Instant::now();
                    eprintln!("[{:>5}s] {} files, {} read, {} detections", pr.elapsed_ms / 1000, pr.files_scanned, human_bytes(pr.bytes_read), pr.threats);
                }
            }
        }
        ScanEvent::Threat(d) if !json => {
            let tag = match d.kind {
                DetectionKind::Signature => "MALWARE",
                DetectionKind::Rule => "RULE",
                DetectionKind::Heuristic => "SUSPICIOUS",
                DetectionKind::Test => "TEST",
            };
            let inner = d.archive_entry.as_deref().map(|e| format!(" ▸ {e}")).unwrap_or_default();
            eprintln!("{clear}[{tag}] {}{inner} → {}", d.path.display(), d.name);
        }
        _ => {}
    });
    if tty && !a.quiet {
        eprintln!();
    }
    history::save(data, &summary);

    let mut quarantined = Vec::new();
    if a.quarantine {
        let q = Quarantine::new(data.join("quarantine"));
        let mut done = std::collections::HashSet::new();
        for d in summary.detections.iter().filter(|d| d.kind != DetectionKind::Heuristic) {
            if !done.insert(d.path.clone()) {
                continue; // several hits inside one archive
            }
            match q.add(&d.path, &d.name) {
                Ok(item) => quarantined.push(item),
                Err(e) => eprintln!("Quarantine failed for {}: {e}", d.path.display()),
            }
        }
    }

    let infected = summary.detections.iter().any(|d| matches!(d.kind, DetectionKind::Signature | DetectionKind::Rule));
    if let Some(url) = a.webhook.as_deref().filter(|u| !u.is_empty()) {
        if a.notify == notify::When::Always || !summary.detections.is_empty() {
            if let Err(e) = notify::send(url, a.webhook_format, &summary) {
                eprintln!("Warning: {e}");
            }
        }
    }
    if let Some(path) = &a.report {
        std::fs::write(path, serde_json::to_vec_pretty(&serde_json::json!({ "host": notify::hostname(), "summary": summary, "quarantined": quarantined }))?)?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "summary": summary, "quarantined": quarantined }))?);
    } else {
        let secs = started.elapsed().as_secs_f64();
        println!(
            "Done in {secs:.1} s: {} files checked ({} from cache, {} with YARA, {} in archives), {} read ({}/s), {} skipped, {} detection(s){}",
            summary.files_scanned,
            summary.files_from_cache,
            summary.yara_files,
            summary.archive_entries,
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
    Ok(if infected { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn cmd_audit(data: &Path, lang: lts_core::Lang, json: bool) -> Res {
    let r = audit::run(lang, data);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Security score: {}/100  ({}, {} ms)\n", r.score, r.platform, r.duration_ms);
    print_findings(&r.findings);
    Ok(if r.findings.iter().any(|f| f.status == Status::Fail) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn print_findings(findings: &[lts_core::audit::Finding]) {
    for f in findings {
        let icon = match f.status {
            Status::Pass => "✔",
            Status::Fail => "✖",
            Status::Warn => "!",
            Status::Info => "i",
        };
        println!("{icon} [{:?}] {} – {}", f.severity, f.category, f.title);
        if f.status != Status::Pass {
            for line in f.detail.lines() {
                println!("    {line}");
            }
            if let Some(r) = &f.remediation {
                println!("    → {r}");
            }
        }
    }
}

fn cmd_connections(data: &Path, lan: bool, json: bool) -> Res {
    use lts_core::connections::{self, Scope};
    let r = connections::list(Some(data));
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(n) = &r.note {
        println!("{n}");
    }
    println!("{} connection(s), {} to the internet\n", r.total, r.internet);
    for p in &r.programs {
        let remotes: Vec<_> = p.remotes.iter().filter(|x| lan || x.scope == Scope::Internet).collect();
        if remotes.is_empty() {
            continue;
        }
        println!("{} (pid {})", p.program, p.pids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "));
        for x in remotes {
            let what = [x.service, x.org, x.country.as_deref(), if x.unusual { Some("UNUSUAL PORT") } else { None }]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ");
            println!("    {:<45} {:>5}  {}", x.host.clone().unwrap_or_else(|| x.ip.to_string()), x.port, what);
        }
    }
    if !r.countries.is_empty() {
        println!("\nCountries: {}", r.countries.iter().map(|(c, n)| format!("{c} ({n})")).collect::<Vec<_>>().join(", "));
    } else if !r.geo {
        println!("\n(run `lts update` to load the location data for countries)");
    }
    if !r.orgs.is_empty() {
        println!("\nCompanies: {}", r.orgs.iter().map(|(o, n)| format!("{} ({n})", if o == "?" { "unknown" } else { o })).collect::<Vec<_>>().join(", "));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_netscan(lang: lts_core::Lang, json: bool) -> Res {
    use lts_core::netscan;
    let lan = netscan::local_net();
    if !json {
        match &lan {
            Some(n) => println!(
                "Network: {} {}/{}  gateway {}",
                n.interface,
                n.ip.map(|i| i.to_string()).unwrap_or_default(),
                n.prefix,
                n.gateway.map(|g| g.to_string()).unwrap_or_else(|| "-".into())
            ),
            None => println!("No IPv4 network connection found."),
        }
    }
    let wifi = netscan::wifi_info();
    let control = ScanControl::new();
    let progress = |p: netscan::NetProgress| {
        if !json && std::io::stderr().is_terminal() {
            eprint!("\r\x1b[2K{} {}/{} – {} device(s)", p.phase, p.done, p.total, p.devices);
        }
    };
    let r = netscan::scan(lang, lan, wifi, &control, &progress);
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(ExitCode::SUCCESS);
    }
    if std::io::stderr().is_terminal() {
        eprint!("\r\x1b[2K");
    }
    if let Some(c) = &r.wifi.connected {
        println!("Wi-Fi: \"{}\" {:?}, signal {} %", c.ssid, c.security, c.signal.map(|s| s.to_string()).unwrap_or("?".into()));
    }
    println!("\n{:<16} {:<17} {:<28} SERVICES", "IP", "MAC", "NAME");
    for d in &r.devices {
        let mut name = d.hostname.clone().unwrap_or_default();
        if d.is_gateway {
            name = format!("[router] {name}");
        } else if d.is_self {
            name = format!("[this device] {name}");
        }
        let svc = d.services.iter().map(|s| format!("{}/{}", s.port, s.name)).collect::<Vec<_>>().join(" ");
        println!("{:<16} {:<17} {:<28} {svc}", d.ip.to_string(), d.mac.as_deref().unwrap_or("-"), name.trim());
    }
    println!("\nNetwork score: {}/100  ({} hosts probed, {} ms)\n", r.score, r.hosts_probed, r.duration_ms);
    print_findings(&r.findings);
    Ok(if r.findings.iter().any(|f| f.status == Status::Fail) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn cmd_update(data: &Path, s: &Settings, full: bool, if_older_than: Option<u64>, json: bool) -> Res {
    if let Some(h) = if_older_than {
        let created = SignatureDb::open(&lts_core::update::db_path(data)).map(|d| d.info().created_unix).unwrap_or(0);
        let age = lts_core::util::now_unix().saturating_sub(created);
        if age < h * 3600 {
            if !json {
                println!("Database is {} h old – no update needed.", age / 3600);
            }
            return Ok(ExitCode::SUCCESS);
        }
    }
    let cfg = lts_core::update::UpdateConfig {
        data_dir: data.to_path_buf(),
        abuse_ch_auth_key: s.abuse_ch_auth_key.clone(),
        clamav_mirror: s.clamav_mirror.clone(),
        force_full: full,
        yara: s.yara,
        clamav_pattern_limit: s.clamav_pattern_limit,
    };
    let tty = std::io::stderr().is_terminal();
    let r = lts_core::update::update(&cfg, &|ev| {
        if !json && tty {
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
        println!(
            "Database: {} SHA-256 + {} MD5 signatures ({}), {} YARA rules",
            r.info.sha256_count,
            r.info.md5_count,
            human_bytes(r.info.file_size),
            r.yara_rules
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(data: &Path, prometheus: bool, json: bool) -> Res {
    let db = open_db(data, true);
    let info = db.info().clone();
    let yara = lts_core::update::yara_status(data);
    let last = history::load(data).into_iter().next();
    let now = lts_core::util::now_unix();
    if prometheus {
        let mut m = String::new();
        let mut metric = |name: &str, help: &str, v: f64| {
            m.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n"));
        };
        metric("lts_signatures", "Hash signatures in the database", info.total() as f64);
        if info.created_unix > 0 {
            metric("lts_database_age_seconds", "Age of the signature database", now.saturating_sub(info.created_unix) as f64);
        }
        metric("lts_yara_rules", "Compiled YARA rules", yara.rules as f64);
        if let Some(s) = &last {
            let malware = s.detections.iter().filter(|d| matches!(d.kind, DetectionKind::Signature | DetectionKind::Rule)).count();
            metric("lts_last_scan_timestamp_seconds", "Start of the last scan", s.started_unix as f64);
            metric("lts_last_scan_duration_seconds", "Duration of the last scan", s.duration_ms as f64 / 1000.0);
            metric("lts_last_scan_files", "Files checked by the last scan", s.files_scanned as f64);
            metric("lts_last_scan_detections", "Detections of the last scan (all kinds)", s.detections.len() as f64);
            metric("lts_last_scan_malware", "Malware/rule detections of the last scan", malware as f64);
        }
        print!("{m}");
        return Ok(ExitCode::SUCCESS);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "version": lts_core::VERSION, "database": info, "yara": yara, "last_scan": last }))?);
        return Ok(ExitCode::SUCCESS);
    }
    println!("LTS {}  (data: {})", lts_core::VERSION, data.display());
    if info.created_unix == 0 {
        println!("Signatures: no database – run `lts update`");
    } else {
        println!("Signatures: {} ({} h old)", info.total(), now.saturating_sub(info.created_unix) / 3600);
    }
    if yara.compiled_unix == 0 {
        println!("YARA rules: not compiled yet – run `lts update`");
    } else {
        println!("YARA rules: {} ({} skipped)", yara.rules, yara.skipped);
    }
    match last {
        Some(s) => println!(
            "Last scan:  {} h ago, {} files, {} detection(s){}",
            now.saturating_sub(s.started_unix) / 3600,
            s.files_scanned,
            s.detections.len(),
            if s.cancelled { ", cancelled" } else { "" }
        ),
        None => println!("Last scan:  never"),
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_systemd(data: &Path, paths: Vec<PathBuf>, on_calendar: &str, extra: &str, install: bool) -> Res {
    let exe = std::env::current_exe()?;
    let u = systemd::units(&exe, data, &paths, on_calendar, extra);
    if install {
        systemd::install(&u)?;
        println!("Installed and enabled lts-scan.timer ({on_calendar}). Check with: systemctl list-timers lts-scan.timer");
    } else {
        println!("# /etc/systemd/system/lts-scan.service\n{}\n# /etc/systemd/system/lts-scan.timer\n{}", u.service, u.timer);
        println!("# Install with: sudo {} systemd --install {}", exe.display(), paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(" "));
    }
    Ok(ExitCode::SUCCESS)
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
fn cmd_db(data: &Path, cmd: DbCmd, json: bool) -> Res {
    match cmd {
        DbCmd::Info => {
            let db = open_db(data, false);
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
                ConfigKey::Yara => s.yara = v.parse().map_err(|_| "expected true or false")?,
                ConfigKey::ClamavPatternLimit => s.clamav_pattern_limit = v.parse().map_err(|_| "expected a number")?,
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
