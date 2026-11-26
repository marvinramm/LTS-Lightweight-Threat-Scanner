//! Linux-Härtungsprüfungen (Dateien unter /etc und /proc).

use super::{Finding, Severity, Status};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const CAT_SYS: &str = "System";
const CAT_NET: &str = "Netzwerk";
const CAT_ACC: &str = "Konten & Anmeldung";

pub fn checks(out: &mut Vec<Finding>) {
    out.push(aslr());
    out.extend(ssh());
    out.push(firewall());
    out.push(shadow_permissions());
    out.extend(path_writable());
    out.push(auto_updates());
}

fn read_trim(p: &str) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

fn aslr() -> Finding {
    match read_trim("/proc/sys/kernel/randomize_va_space").as_deref() {
        Some("2") => Finding::new("aslr", CAT_SYS, "ASLR vollständig aktiv", Status::Pass, Severity::Medium, "Speicheradressen werden vollständig randomisiert."),
        Some(v) => Finding::new("aslr", CAT_SYS, "ASLR eingeschränkt", Status::Fail, Severity::Medium, format!("randomize_va_space = {v} (empfohlen: 2)"))
            .fix("`sysctl -w kernel.randomize_va_space=2` und dauerhaft in /etc/sysctl.d/ eintragen."),
        None => Finding::new("aslr", CAT_SYS, "ASLR-Status unbekannt", Status::Info, Severity::Info, "/proc nicht lesbar."),
    }
}

/// Effektiven Wert einer sshd-Option ermitteln (erstes Vorkommen gewinnt, wie bei sshd).
pub(crate) fn sshd_option(config: &str, key: &str) -> Option<String> {
    config.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()?.eq_ignore_ascii_case(key)).then(|| it.next().unwrap_or("").to_ascii_lowercase())
    })
}

fn ssh() -> Vec<Finding> {
    let mut cfg = match fs::read_to_string("/etc/ssh/sshd_config") {
        Ok(c) => c,
        Err(_) => return vec![],
    };
    // Include-Dateien (Debian/Ubuntu) zuerst – dort gesetzte Werte haben Vorrang
    if let Ok(rd) = fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut extra: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "conf")).collect();
        extra.sort();
        let mut pre = String::new();
        for p in extra {
            pre.push_str(&fs::read_to_string(p).unwrap_or_default());
            pre.push('\n');
        }
        cfg = pre + &cfg;
    }
    let mut out = Vec::new();
    match sshd_option(&cfg, "PermitRootLogin").as_deref() {
        Some("yes") => out.push(Finding::new("ssh-root", CAT_ACC, "SSH erlaubt Root-Login mit Passwort", Status::Fail, Severity::High,
            "PermitRootLogin yes").fix("In sshd_config `PermitRootLogin no` (oder `prohibit-password`) setzen.")),
        _ => out.push(Finding::new("ssh-root", CAT_ACC, "SSH-Root-Login eingeschränkt", Status::Pass, Severity::High, "Kein Root-Login mit Passwort.")),
    }
    match sshd_option(&cfg, "PasswordAuthentication").as_deref() {
        Some("no") => out.push(Finding::new("ssh-pw", CAT_ACC, "SSH nur mit Schlüsseln", Status::Pass, Severity::Medium, "Passwort-Anmeldung deaktiviert.")),
        _ => out.push(Finding::new("ssh-pw", CAT_ACC, "SSH erlaubt Passwort-Anmeldung", Status::Warn, Severity::Medium,
            "Passwörter können per Brute-Force angegriffen werden.").fix("Schlüssel einrichten und `PasswordAuthentication no` setzen.")),
    }
    out
}

fn firewall() -> Finding {
    let ufw = read_trim("/etc/ufw/ufw.conf").is_some_and(|c| c.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")));
    let firewalld = Path::new("/etc/systemd/system/multi-user.target.wants/firewalld.service").exists();
    let nft = Path::new("/etc/systemd/system/sysinit.target.wants/nftables.service").exists()
        || Path::new("/etc/systemd/system/multi-user.target.wants/nftables.service").exists();
    if ufw || firewalld || nft {
        let which = [(ufw, "ufw"), (firewalld, "firewalld"), (nft, "nftables")].iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(", ");
        Finding::new("firewall", CAT_NET, "Firewall aktiviert", Status::Pass, Severity::Medium, format!("Aktiv: {which}"))
    } else {
        Finding::new("firewall", CAT_NET, "Keine aktive Firewall erkannt", Status::Warn, Severity::Medium,
            "Weder ufw, firewalld noch nftables sind beim Systemstart aktiviert.")
            .fix("z. B. `sudo ufw enable` (Ubuntu/Debian) oder `sudo systemctl enable --now firewalld` (Fedora).")
    }
}

fn shadow_permissions() -> Finding {
    match fs::metadata("/etc/shadow") {
        Ok(m) if m.permissions().mode() & 0o004 != 0 => Finding::new("shadow", CAT_ACC, "/etc/shadow ist für alle lesbar", Status::Fail, Severity::Critical,
            format!("Rechte: {:o}", m.permissions().mode() & 0o777)).fix("`sudo chmod 640 /etc/shadow`"),
        Ok(_) => Finding::new("shadow", CAT_ACC, "Passwort-Hashes geschützt", Status::Pass, Severity::Critical, "/etc/shadow ist nicht für alle lesbar."),
        Err(_) => Finding::new("shadow", CAT_ACC, "/etc/shadow nicht prüfbar", Status::Info, Severity::Info, "Datei nicht vorhanden."),
    }
}

fn path_writable() -> Vec<Finding> {
    let path = std::env::var("PATH").unwrap_or_default();
    let bad: Vec<String> = path
        .split(':')
        .filter(|d| !d.is_empty())
        .filter(|d| fs::metadata(d).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o002 != 0 && m.permissions().mode() & 0o1000 == 0))
        .map(str::to_owned)
        .collect();
    if bad.is_empty() {
        vec![Finding::new("path-ww", CAT_SYS, "PATH-Verzeichnisse geschützt", Status::Pass, Severity::High, "Kein PATH-Eintrag ist für alle beschreibbar.")]
    } else {
        vec![Finding::new("path-ww", CAT_SYS, "Für alle beschreibbare Verzeichnisse im PATH", Status::Fail, Severity::High, bad.join(", "))
            .fix("Schreibrechte entfernen (`chmod o-w <verzeichnis>`).")]
    }
}

fn auto_updates() -> Finding {
    let apt = read_trim("/etc/apt/apt.conf.d/20auto-upgrades").is_some_and(|c| c.contains("Unattended-Upgrade \"1\""));
    let dnf = Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic.timer").exists()
        || Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer").exists();
    if apt || dnf {
        Finding::new("auto-updates", CAT_SYS, "Automatische Sicherheitsupdates aktiv", Status::Pass, Severity::Medium, "Sicherheitsupdates werden automatisch installiert.")
    } else {
        Finding::new("auto-updates", CAT_SYS, "Keine automatischen Sicherheitsupdates erkannt", Status::Warn, Severity::Medium,
            "Updates müssen manuell eingespielt werden.")
            .fix("Debian/Ubuntu: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades`; Fedora: dnf-automatic.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_first_match_wins() {
        let c = "# PermitRootLogin yes\nPermitRootLogin no\nPermitRootLogin yes\n  passwordauthentication No\n";
        assert_eq!(sshd_option(c, "PermitRootLogin").as_deref(), Some("no"));
        assert_eq!(sshd_option(c, "PasswordAuthentication").as_deref(), Some("no"));
        assert_eq!(sshd_option(c, "X11Forwarding"), None);
    }
}
