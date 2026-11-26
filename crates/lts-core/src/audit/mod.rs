//! System-Audit: Schwachstellen und unsichere Konfigurationen finden.
//!
//! Alle Prüfungen lesen nur Konfiguration (Registry, Dateien, Socket-Tabellen)
//! und starten keine schweren Hilfsprozesse wie PowerShell – ein komplettes
//! Audit dauert typischerweise unter einer Sekunde.

use serde::Serialize;

#[cfg(target_os = "linux")]
mod linux;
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
    /// Sicher konfiguriert.
    Pass,
    /// Schwachstelle gefunden.
    Fail,
    /// Verbesserung empfohlen.
    Warn,
    /// Nur Information / nicht ermittelbar.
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
    /// Sicherheitswert 0–100.
    pub score: u8,
    pub findings: Vec<Finding>,
}

/// Komplettes Audit für das aktuelle Betriebssystem ausführen.
pub fn run() -> AuditReport {
    let t = std::time::Instant::now();
    let mut findings = Vec::new();

    #[cfg(windows)]
    windows::checks(&mut findings);
    #[cfg(target_os = "linux")]
    linux::checks(&mut findings);
    #[cfg(not(any(windows, target_os = "linux")))]
    findings.push(Finding::new(
        "platform",
        "System",
        "Plattform-Prüfungen in Vorbereitung",
        Status::Info,
        Severity::Info,
        format!("Für {} sind bisher nur die plattformübergreifenden Prüfungen verfügbar.", std::env::consts::OS),
    ));

    findings.push(check_hosts_file());
    findings.extend(check_listening_ports());

    // Kritischste Funde zuerst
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

/// 100 minus gewichtete Abzüge für Funde.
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

/// Manipulierte hosts-Datei (Umleitung von Update-/Banking-/Sicherheitsseiten).
fn check_hosts_file() -> Finding {
    #[cfg(windows)]
    let path = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
        .join(r"System32\drivers\etc\hosts");
    #[cfg(not(windows))]
    let path = std::path::PathBuf::from("/etc/hosts");

    let Ok(text) = std::fs::read_to_string(&path) else {
        return Finding::new("hosts", "Netzwerk", "hosts-Datei", Status::Info, Severity::Info, "hosts-Datei nicht lesbar.");
    };
    let suspicious = suspicious_hosts_entries(&text);
    if suspicious.is_empty() {
        Finding::new("hosts", "Netzwerk", "hosts-Datei unverändert", Status::Pass, Severity::High, "Keine Umleitung wichtiger Domains gefunden.")
    } else {
        Finding::new(
            "hosts",
            "Netzwerk",
            "hosts-Datei leitet wichtige Domains um",
            Status::Fail,
            Severity::High,
            format!("Verdächtige Einträge: {}", suspicious.join(", ")),
        )
        .fix(format!("Einträge in {} prüfen und unbekannte Umleitungen entfernen.", path.display()))
    }
}

/// Domains, die Schadsoftware typischerweise umleitet oder blockiert.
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

/// Ports, die aus dem Netzwerk erreichbar ein Risiko darstellen.
const RISKY_PORTS: &[(u16, &str, Severity)] = &[
    (21, "FTP (unverschlüsselt)", Severity::Medium),
    (23, "Telnet (unverschlüsselt)", Severity::High),
    (445, "SMB-Dateifreigabe", Severity::Low),
    (3389, "Remotedesktop (RDP)", Severity::Medium),
    (5900, "VNC-Fernzugriff", Severity::Medium),
    (5985, "WinRM (HTTP)", Severity::Low),
    (6379, "Redis", Severity::High),
    (9200, "Elasticsearch", Severity::High),
    (11211, "Memcached", Severity::High),
    (27017, "MongoDB", Severity::High),
];

fn check_listening_ports() -> Vec<Finding> {
    use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let Ok(sockets) = get_sockets_info(af, ProtocolFlags::TCP) else {
        return vec![Finding::new("ports", "Netzwerk", "Offene Ports", Status::Info, Severity::Info, "Socket-Tabelle nicht lesbar.")];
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
    for (port, name, sev) in RISKY_PORTS {
        if exposed.contains(port) {
            out.push(
                Finding::new(
                    &format!("port-{port}"),
                    "Netzwerk",
                    &format!("{name} auf Port {port} ist im Netzwerk erreichbar"),
                    Status::Warn,
                    *sev,
                    "Der Dienst lauscht auf allen Netzwerkschnittstellen.",
                )
                .fix("Dienst deaktivieren, wenn er nicht benötigt wird, oder per Firewall auf vertrauenswürdige Netze beschränken."),
            );
        }
    }
    out.push(Finding::new(
        "ports-summary",
        "Netzwerk",
        "Offene Netzwerk-Ports",
        Status::Info,
        Severity::Info,
        format!(
            "{} TCP-Port(s) auf allen Schnittstellen offen{}",
            exposed.len(),
            if exposed.is_empty() {
                String::new()
            } else {
                format!(": {}", exposed.iter().take(25).map(|p| p.to_string()).collect::<Vec<_>>().join(", "))
            }
        ),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn audit_runs_on_this_platform() {
        let r = run();
        assert!(!r.findings.is_empty());
        assert!(r.score <= 100);
    }
}
