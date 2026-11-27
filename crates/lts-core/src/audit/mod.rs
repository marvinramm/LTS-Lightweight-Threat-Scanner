//! System audit: find vulnerabilities and insecure configuration.
//!
//! All checks only read configuration (registry, files, socket tables) and never
//! spawn heavy helper processes such as PowerShell – a full audit typically
//! takes well under a second. Texts are produced in English or German.

// on Android the desktop-only checks are compiled out
#![cfg_attr(target_os = "android", allow(dead_code))]

use crate::lang::Lang;
use crate::tr;
use serde::Serialize;

#[cfg(target_os = "linux")]
mod linux;
pub mod kev;
pub mod software;
#[cfg(windows)]
mod windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Securely configured.
    Pass,
    /// Vulnerability found.
    Fail,
    /// Improvement recommended.
    Warn,
    /// Information only / could not be determined.
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub category: &'static str,
    pub title: String,
    pub status: Status,
    pub severity: Severity,
    pub detail: String,
    pub remediation: Option<String>,
}

impl Finding {
    pub fn new(id: &str, category: &'static str, title: &str, status: Status, severity: Severity, detail: impl Into<String>) -> Self {
        Finding { id: id.into(), category, title: title.into(), status, severity, detail: detail.into(), remediation: None }
    }
    pub fn fix(mut self, r: impl Into<String>) -> Self {
        self.remediation = Some(r.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub platform: String,
    pub timestamp_unix: u64,
    pub duration_ms: u64,
    /// Security score 0–100.
    pub score: u8,
    pub findings: Vec<Finding>,
}

fn cat_net(l: Lang) -> &'static str {
    tr!(l, "Network", "Netzwerk")
}

/// Run the full audit for the current operating system.
/// `data_dir` provides downloaded data such as the CISA KEV list.
#[cfg_attr(not(windows), allow(unused_variables))] // KEV matching needs the Windows software list
pub fn run(l: Lang, data_dir: &std::path::Path) -> AuditReport {
    let t = std::time::Instant::now();
    let mut findings = Vec::new();

    #[cfg(windows)]
    windows::checks(l, data_dir, &mut findings);
    #[cfg(target_os = "linux")]
    linux::checks(l, &mut findings);
    // (Android findings come from the app, which can query the Android APIs)
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    findings.push(Finding::new(
        "platform",
        "System",
        tr!(l, "Platform checks in preparation", "Plattform-Prüfungen in Vorbereitung"),
        Status::Info,
        Severity::Info,
        tr!(l,
            format!("Only the cross-platform checks are available for {} so far.", std::env::consts::OS),
            format!("Für {} sind bisher nur die plattformübergreifenden Prüfungen verfügbar.", std::env::consts::OS)),
    ));

    #[cfg(not(target_os = "android"))]
    {
        findings.push(check_persistence(l, &crate::autostart::entries()));
        findings.push(check_hosts_file(l));
        findings.extend(check_listening_ports(l));
    }

    // most critical findings first
    findings.sort_by(|a, b| rank(b).cmp(&rank(a)).then(a.category.cmp(b.category)));
    AuditReport {
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        timestamp_unix: crate::util::now_unix(),
        duration_ms: t.elapsed().as_millis() as u64,
        score: score(&findings),
        findings,
    }
}

fn rank(f: &Finding) -> (u8, Severity) {
    let s = match f.status {
        Status::Fail => 3,
        Status::Warn => 2,
        Status::Info => 1,
        Status::Pass => 0,
    };
    (s, f.severity)
}

/// 100 minus weighted penalties for findings.
pub fn score(findings: &[Finding]) -> u8 {
    let penalty: u32 = findings
        .iter()
        .map(|f| {
            let base = match f.severity {
                Severity::Critical => 30,
                Severity::High => 18,
                Severity::Medium => 9,
                Severity::Low => 3,
                Severity::Info => 0,
            };
            match f.status {
                Status::Fail => base,
                Status::Warn => base / 2,
                _ => 0,
            }
        })
        .sum();
    100u32.saturating_sub(penalty) as u8
}

fn reason_text(l: Lang, r: &str) -> &'static str {
    match r {
        "encoded-powershell" => tr!(l, "encoded PowerShell command", "verschlüsselter PowerShell-Befehl"),
        "download-execute" => tr!(l, "downloads and runs code", "lädt Code herunter und führt ihn aus"),
        "hidden-window" => tr!(l, "hidden window", "verstecktes Fenster"),
        "lolbin" => tr!(l, "abuses a Windows system tool (mshta/rundll32/regsvr32)", "missbraucht ein Windows-Systemprogramm (mshta/rundll32/regsvr32)"),
        "script-userdir" => tr!(l, "script from a user folder", "Skript aus einem Benutzerordner"),
        "temp-location" => tr!(l, "starts from a temporary/download folder", "startet aus einem Temp-/Download-Ordner"),
        "encoded-shell" => tr!(l, "decodes and runs a hidden command", "entschlüsselt und startet einen versteckten Befehl"),
        _ => tr!(l, "suspicious", "verdächtig"),
    }
}

/// Autostart entries that look like typical malware persistence.
pub(crate) fn check_persistence(l: Lang, entries: &[crate::autostart::AutostartEntry]) -> Finding {
    let cat = tr!(l, "Autostart", "Autostart");
    let hits: Vec<String> = entries
        .iter()
        .filter_map(|e| {
            let reasons = crate::autostart::suspicious_reasons(&e.command);
            (!reasons.is_empty()).then(|| {
                let why = reasons.iter().map(|r| reason_text(l, r)).collect::<Vec<_>>().join(", ");
                let cmd: String = e.command.chars().take(160).collect();
                format!("{} [{}]: {cmd} – {why}", e.name, e.location)
            })
        })
        .collect();
    if hits.is_empty() {
        Finding::new("persistence", cat, tr!(l, "No suspicious autostart entries", "Keine verdächtigen Autostart-Einträge"), Status::Pass, Severity::High,
            tr!(l,
                format!("{} autostart entries checked (run keys, startup folders, services, scheduled tasks).", entries.len()),
                format!("{} Autostart-Einträge geprüft (Run-Schlüssel, Autostart-Ordner, Dienste, geplante Aufgaben).", entries.len())))
    } else {
        let shown = hits.iter().take(8).cloned().collect::<Vec<_>>().join("\n");
        Finding::new("persistence", cat, tr!(l, "Suspicious autostart entries", "Verdächtige Autostart-Einträge"), Status::Fail, Severity::High,
            tr!(l, format!("{} entr(y/ies) use typical malware techniques:\n{shown}", hits.len()),
                   format!("{} Eintrag/Einträge nutzen typische Schadsoftware-Techniken:\n{shown}", hits.len())))
            .fix(tr!(l, "Check whether you recognise these programs. Remove unknown entries (Task Manager → Startup apps, Task Scheduler, services) and run a full deep scan.",
                        "Prüfen, ob die Programme bekannt sind. Unbekannte Einträge entfernen (Task-Manager → Autostart, Aufgabenplanung, Dienste) und einen vollständigen Tiefenscan ausführen."))
    }
}

/// Tampered hosts file (redirecting update, banking or security sites).
fn check_hosts_file(l: Lang) -> Finding {
    #[cfg(windows)]
    let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join(r"System32\drivers\etc\hosts");
    #[cfg(not(windows))]
    let path = std::path::PathBuf::from("/etc/hosts");

    let Ok(text) = std::fs::read_to_string(&path) else {
        return Finding::new("hosts", cat_net(l), tr!(l, "Hosts file", "hosts-Datei"), Status::Info, Severity::Info,
            tr!(l, "Hosts file not readable.", "hosts-Datei nicht lesbar."));
    };
    let suspicious = suspicious_hosts_entries(&text);
    if suspicious.is_empty() {
        Finding::new("hosts", cat_net(l), tr!(l, "Hosts file unmodified", "hosts-Datei unverändert"), Status::Pass, Severity::High,
            tr!(l, "No redirection of important domains found.", "Keine Umleitung wichtiger Domains gefunden."))
    } else {
        Finding::new("hosts", cat_net(l), tr!(l, "Hosts file redirects important domains", "hosts-Datei leitet wichtige Domains um"), Status::Fail, Severity::High,
            tr!(l, format!("Suspicious entries: {}", suspicious.join(", ")), format!("Verdächtige Einträge: {}", suspicious.join(", "))))
            .fix(tr!(l, format!("Review the entries in {} and remove unknown redirections.", path.display()),
                        format!("Einträge in {} prüfen und unbekannte Umleitungen entfernen.", path.display())))
    }
}

/// Domains that malware typically redirects or blocks.
const PROTECTED_DOMAINS: &[&str] = &[
    "microsoft.com", "windowsupdate.com", "windows.com", "live.com", "google.com", "apple.com", "paypal.com",
    "abuse.ch", "clamav.net", "virustotal.com", "malwarebytes.com", "kaspersky.com", "eset.com", "avast.com",
    "bitdefender.com", "github.com",
];

pub(crate) fn suspicious_hosts_entries(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for host in parts {
            let h = host.to_ascii_lowercase();
            let protected = PROTECTED_DOMAINS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")));
            if protected && h != "localhost" {
                out.push(format!("{h} → {ip}"));
            }
        }
    }
    out
}

/// Ports that pose a risk when reachable from the network: (port, en, de, severity).
const RISKY_PORTS: &[(u16, &str, &str, Severity)] = &[
    (21, "FTP (unencrypted)", "FTP (unverschlüsselt)", Severity::Medium),
    (23, "Telnet (unencrypted)", "Telnet (unverschlüsselt)", Severity::High),
    (445, "SMB file sharing", "SMB-Dateifreigabe", Severity::Low),
    (3389, "Remote Desktop (RDP)", "Remotedesktop (RDP)", Severity::Medium),
    (5900, "VNC remote access", "VNC-Fernzugriff", Severity::Medium),
    (5985, "WinRM (HTTP)", "WinRM (HTTP)", Severity::Low),
    (6379, "Redis", "Redis", Severity::High),
    (9200, "Elasticsearch", "Elasticsearch", Severity::High),
    (11211, "Memcached", "Memcached", Severity::High),
    (27017, "MongoDB", "MongoDB", Severity::High),
];

fn check_listening_ports(l: Lang) -> Vec<Finding> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let Ok(sockets) = get_sockets_info(af, ProtocolFlags::TCP) else {
        return vec![Finding::new("ports", cat_net(l), tr!(l, "Open ports", "Offene Ports"), Status::Info, Severity::Info,
            tr!(l, "Socket table not readable.", "Socket-Tabelle nicht lesbar."))];
    };
    let mut exposed: Vec<u16> = sockets
        .iter()
        .filter_map(|s| match &s.protocol_socket_info {
            ProtocolSocketInfo::Tcp(t) if t.state == TcpState::Listen && t.local_addr.is_unspecified() => Some(t.local_port),
            _ => None,
        })
        .collect();
    exposed.sort_unstable();
    exposed.dedup();

    let mut out = Vec::new();
    for (port, en, de, sev) in RISKY_PORTS {
        if exposed.contains(port) {
            let name = tr!(l, *en, *de);
            out.push(
                Finding::new(
                    &format!("port-{port}"),
                    cat_net(l),
                    &tr!(l, format!("{name} on port {port} is reachable from the network"), format!("{name} auf Port {port} ist im Netzwerk erreichbar")),
                    Status::Warn,
                    *sev,
                    tr!(l, "The service listens on all network interfaces.", "Der Dienst lauscht auf allen Netzwerkschnittstellen."),
                )
                .fix(tr!(l, "Disable the service if it isn't needed, or restrict it to trusted networks with the firewall.",
                            "Dienst deaktivieren, wenn er nicht benötigt wird, oder per Firewall auf vertrauenswürdige Netze beschränken.")),
            );
        }
    }
    let list = if exposed.is_empty() {
        String::new()
    } else {
        format!(": {}", exposed.iter().take(25).map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
    };
    out.push(Finding::new("ports-summary", cat_net(l), tr!(l, "Open network ports", "Offene Netzwerk-Ports"), Status::Info, Severity::Info,
        tr!(l, format!("{} TCP port(s) open on all interfaces{list}", exposed.len()),
               format!("{} TCP-Port(s) auf allen Schnittstellen offen{list}", exposed.len()))));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::AutostartEntry;

    #[test]
    fn hosts_detection() {
        let t = "127.0.0.1 localhost\n::1 localhost\n0.0.0.0 ads.example.net\n1.2.3.4 www.paypal.com # phishing\n0.0.0.0 update.microsoft.com\n";
        let s = suspicious_hosts_entries(t);
        assert_eq!(s.len(), 2);
        assert!(s[0].starts_with("www.paypal.com"));
        assert!(suspicious_hosts_entries("# 1.2.3.4 paypal.com\n10.0.0.1 nas.local\n").is_empty());
    }

    #[test]
    fn scoring() {
        let f = |st, sev| Finding::new("x", "T", "t", st, sev, "");
        assert_eq!(score(&[]), 100);
        assert_eq!(score(&[f(Status::Fail, Severity::High), f(Status::Warn, Severity::Medium), f(Status::Pass, Severity::Critical)]), 78);
        assert_eq!(score(&vec![f(Status::Fail, Severity::Critical); 5]), 0);
    }

    #[test]
    fn persistence_finding() {
        let e = |cmd: &str| AutostartEntry { location: "HKCU\\Run".into(), name: "x".into(), command: cmd.into(), files: vec![] };
        let ok = check_persistence(Lang::En, &[e("\"C:\\Program Files\\App\\app.exe\" --tray")]);
        assert_eq!(ok.status, Status::Pass);
        let bad = check_persistence(Lang::De, &[e("powershell -w hidden -enc AAAA")]);
        assert_eq!(bad.status, Status::Fail);
        assert!(bad.detail.contains("verschlüsselter PowerShell-Befehl"));
    }

    #[test]
    fn audit_runs_in_both_languages() {
        for l in [Lang::En, Lang::De] {
            let r = run(l, std::path::Path::new("/nonexistent"));
            assert!(!r.findings.is_empty());
            assert!(r.score <= 100);
        }
        assert!(run(Lang::De, std::path::Path::new("/nonexistent")).findings.iter().any(|f| f.title.contains("Netzwerk") || f.category == "Netzwerk"));
    }
}
