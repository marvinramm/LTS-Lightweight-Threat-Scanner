//! Linux hardening checks (files under /etc and /proc).

use super::{Finding, Severity, Status};
use crate::lang::Lang;
use crate::tr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn cat_sys(_: Lang) -> &'static str {
    "System"
}
fn cat_net(l: Lang) -> &'static str {
    tr!(l, "Network", "Netzwerk")
}
fn cat_acc(l: Lang) -> &'static str {
    tr!(l, "Accounts & sign-in", "Konten & Anmeldung")
}

pub fn checks(l: Lang, out: &mut Vec<Finding>) {
    out.push(aslr(l));
    out.extend(ssh(l));
    out.push(firewall(l));
    out.push(shadow_permissions(l));
    out.push(path_writable(l));
    out.push(auto_updates(l));
}

fn read_trim(p: &str) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

fn aslr(l: Lang) -> Finding {
    match read_trim("/proc/sys/kernel/randomize_va_space").as_deref() {
        Some("2") => Finding::new("aslr", cat_sys(l), tr!(l, "ASLR fully enabled", "ASLR vollständig aktiv"), Status::Pass, Severity::Medium,
            tr!(l, "Memory addresses are fully randomized.", "Speicheradressen werden vollständig randomisiert.")),
        Some(v) => Finding::new("aslr", cat_sys(l), tr!(l, "ASLR restricted", "ASLR eingeschränkt"), Status::Fail, Severity::Medium,
            tr!(l, format!("randomize_va_space = {v} (recommended: 2)"), format!("randomize_va_space = {v} (empfohlen: 2)")))
            .fix(tr!(l, "`sysctl -w kernel.randomize_va_space=2` and persist it in /etc/sysctl.d/.",
                        "`sysctl -w kernel.randomize_va_space=2` und dauerhaft in /etc/sysctl.d/ eintragen.")),
        None => Finding::new("aslr", cat_sys(l), tr!(l, "ASLR status unknown", "ASLR-Status unbekannt"), Status::Info, Severity::Info,
            tr!(l, "/proc is not readable.", "/proc ist nicht lesbar.")),
    }
}

/// Effective value of an sshd option (first occurrence wins, like in sshd).
pub(crate) fn sshd_option(config: &str, key: &str) -> Option<String> {
    config.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()?.eq_ignore_ascii_case(key)).then(|| it.next().unwrap_or("").to_ascii_lowercase())
    })
}

fn ssh(l: Lang) -> Vec<Finding> {
    let mut cfg = match fs::read_to_string("/etc/ssh/sshd_config") {
        Ok(c) => c,
        Err(_) => return vec![],
    };
    // Include files (Debian/Ubuntu) first – values set there take precedence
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
        Some("yes") => out.push(
            Finding::new("ssh-root", cat_acc(l), tr!(l, "SSH allows root login with password", "SSH erlaubt Root-Login mit Passwort"), Status::Fail, Severity::High, "PermitRootLogin yes")
                .fix(tr!(l, "Set `PermitRootLogin no` (or `prohibit-password`) in sshd_config.", "In sshd_config `PermitRootLogin no` (oder `prohibit-password`) setzen.")),
        ),
        _ => out.push(Finding::new("ssh-root", cat_acc(l), tr!(l, "SSH root login restricted", "SSH-Root-Login eingeschränkt"), Status::Pass, Severity::High,
            tr!(l, "No root login with password.", "Kein Root-Login mit Passwort."))),
    }
    match sshd_option(&cfg, "PasswordAuthentication").as_deref() {
        Some("no") => out.push(Finding::new("ssh-pw", cat_acc(l), tr!(l, "SSH key authentication only", "SSH nur mit Schlüsseln"), Status::Pass, Severity::Medium,
            tr!(l, "Password login disabled.", "Passwort-Anmeldung deaktiviert."))),
        _ => out.push(
            Finding::new("ssh-pw", cat_acc(l), tr!(l, "SSH allows password login", "SSH erlaubt Passwort-Anmeldung"), Status::Warn, Severity::Medium,
                tr!(l, "Passwords can be brute-forced.", "Passwörter können per Brute-Force angegriffen werden."))
                .fix(tr!(l, "Set up keys and set `PasswordAuthentication no`.", "Schlüssel einrichten und `PasswordAuthentication no` setzen.")),
        ),
    }
    out
}

fn firewall(l: Lang) -> Finding {
    let ufw = read_trim("/etc/ufw/ufw.conf").is_some_and(|c| c.lines().any(|x| x.trim().eq_ignore_ascii_case("ENABLED=yes")));
    let firewalld = Path::new("/etc/systemd/system/multi-user.target.wants/firewalld.service").exists();
    let nft = Path::new("/etc/systemd/system/sysinit.target.wants/nftables.service").exists()
        || Path::new("/etc/systemd/system/multi-user.target.wants/nftables.service").exists();
    if ufw || firewalld || nft {
        let which = [(ufw, "ufw"), (firewalld, "firewalld"), (nft, "nftables")].iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(", ");
        Finding::new("firewall", cat_net(l), tr!(l, "Firewall enabled", "Firewall aktiviert"), Status::Pass, Severity::Medium,
            tr!(l, format!("Active: {which}"), format!("Aktiv: {which}")))
    } else {
        Finding::new("firewall", cat_net(l), tr!(l, "No active firewall detected", "Keine aktive Firewall erkannt"), Status::Warn, Severity::Medium,
            tr!(l, "Neither ufw, firewalld nor nftables is enabled at boot.", "Weder ufw, firewalld noch nftables sind beim Systemstart aktiviert."))
            .fix(tr!(l, "e.g. `sudo ufw enable` (Ubuntu/Debian) or `sudo systemctl enable --now firewalld` (Fedora).",
                        "z. B. `sudo ufw enable` (Ubuntu/Debian) oder `sudo systemctl enable --now firewalld` (Fedora)."))
    }
}

fn shadow_permissions(l: Lang) -> Finding {
    match fs::metadata("/etc/shadow") {
        Ok(m) if m.permissions().mode() & 0o004 != 0 => {
            Finding::new("shadow", cat_acc(l), tr!(l, "/etc/shadow is world-readable", "/etc/shadow ist für alle lesbar"), Status::Fail, Severity::Critical,
                tr!(l, format!("Permissions: {:o}", m.permissions().mode() & 0o777), format!("Rechte: {:o}", m.permissions().mode() & 0o777)))
                .fix("`sudo chmod 640 /etc/shadow`")
        }
        Ok(_) => Finding::new("shadow", cat_acc(l), tr!(l, "Password hashes protected", "Passwort-Hashes geschützt"), Status::Pass, Severity::Critical,
            tr!(l, "/etc/shadow is not world-readable.", "/etc/shadow ist nicht für alle lesbar.")),
        Err(_) => Finding::new("shadow", cat_acc(l), tr!(l, "/etc/shadow not checkable", "/etc/shadow nicht prüfbar"), Status::Info, Severity::Info,
            tr!(l, "File not present.", "Datei nicht vorhanden.")),
    }
}

fn path_writable(l: Lang) -> Finding {
    let path = std::env::var("PATH").unwrap_or_default();
    let bad: Vec<String> = path
        .split(':')
        .filter(|d| !d.is_empty())
        .filter(|d| fs::metadata(d).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o002 != 0 && m.permissions().mode() & 0o1000 == 0))
        .map(str::to_owned)
        .collect();
    if bad.is_empty() {
        Finding::new("path-ww", cat_sys(l), tr!(l, "PATH directories protected", "PATH-Verzeichnisse geschützt"), Status::Pass, Severity::High,
            tr!(l, "No PATH entry is world-writable.", "Kein PATH-Eintrag ist für alle beschreibbar."))
    } else {
        Finding::new("path-ww", cat_sys(l), tr!(l, "World-writable directories in PATH", "Für alle beschreibbare Verzeichnisse im PATH"), Status::Fail, Severity::High, bad.join(", "))
            .fix(tr!(l, "Remove write permissions (`chmod o-w <dir>`).", "Schreibrechte entfernen (`chmod o-w <verzeichnis>`)."))
    }
}

fn auto_updates(l: Lang) -> Finding {
    let apt = read_trim("/etc/apt/apt.conf.d/20auto-upgrades").is_some_and(|c| c.contains("Unattended-Upgrade \"1\""));
    let dnf = Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic.timer").exists()
        || Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer").exists();
    if apt || dnf {
        Finding::new("auto-updates", cat_sys(l), tr!(l, "Automatic security updates enabled", "Automatische Sicherheitsupdates aktiv"), Status::Pass, Severity::Medium,
            tr!(l, "Security updates are installed automatically.", "Sicherheitsupdates werden automatisch installiert."))
    } else {
        Finding::new("auto-updates", cat_sys(l), tr!(l, "No automatic security updates detected", "Keine automatischen Sicherheitsupdates erkannt"), Status::Warn, Severity::Medium,
            tr!(l, "Updates have to be installed manually.", "Updates müssen manuell eingespielt werden."))
            .fix(tr!(l, "Debian/Ubuntu: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades`; Fedora: dnf-automatic.",
                        "Debian/Ubuntu: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades`; Fedora: dnf-automatic."))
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
