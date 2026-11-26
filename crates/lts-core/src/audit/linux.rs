//! Linux hardening checks (files under /etc and /proc).

use super::{Finding, Severity, Status};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const CAT_SYS: &str = "System";
const CAT_NET: &str = "Network";
const CAT_ACC: &str = "Accounts & sign-in";

pub fn checks(out: &mut Vec<Finding>) {
    out.push(aslr());
    out.extend(ssh());
    out.push(firewall());
    out.push(shadow_permissions());
    out.push(path_writable());
    out.push(auto_updates());
}

fn read_trim(p: &str) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

fn aslr() -> Finding {
    match read_trim("/proc/sys/kernel/randomize_va_space").as_deref() {
        Some("2") => Finding::new("aslr", CAT_SYS, "ASLR fully enabled", Status::Pass, Severity::Medium, "Memory addresses are fully randomized."),
        Some(v) => Finding::new("aslr", CAT_SYS, "ASLR restricted", Status::Fail, Severity::Medium, format!("randomize_va_space = {v} (recommended: 2)"))
            .fix("`sysctl -w kernel.randomize_va_space=2` and persist it in /etc/sysctl.d/."),
        None => Finding::new("aslr", CAT_SYS, "ASLR status unknown", Status::Info, Severity::Info, "/proc is not readable."),
    }
}

/// Effective value of an sshd option (first occurrence wins, like in sshd).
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
        Some("yes") => out.push(Finding::new("ssh-root", CAT_ACC, "SSH allows root login with password", Status::Fail, Severity::High,
            "PermitRootLogin yes").fix("Set `PermitRootLogin no` (or `prohibit-password`) in sshd_config.")),
        _ => out.push(Finding::new("ssh-root", CAT_ACC, "SSH root login restricted", Status::Pass, Severity::High, "No root login with password.")),
    }
    match sshd_option(&cfg, "PasswordAuthentication").as_deref() {
        Some("no") => out.push(Finding::new("ssh-pw", CAT_ACC, "SSH key authentication only", Status::Pass, Severity::Medium, "Password login disabled.")),
        _ => out.push(Finding::new("ssh-pw", CAT_ACC, "SSH allows password login", Status::Warn, Severity::Medium,
            "Passwords can be brute-forced.").fix("Set up keys and set `PasswordAuthentication no`.")),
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
        Finding::new("firewall", CAT_NET, "Firewall enabled", Status::Pass, Severity::Medium, format!("Active: {which}"))
    } else {
        Finding::new("firewall", CAT_NET, "No active firewall detected", Status::Warn, Severity::Medium,
            "Neither ufw, firewalld nor nftables is enabled at boot.")
            .fix("e.g. `sudo ufw enable` (Ubuntu/Debian) or `sudo systemctl enable --now firewalld` (Fedora).")
    }
}

fn shadow_permissions() -> Finding {
    match fs::metadata("/etc/shadow") {
        Ok(m) if m.permissions().mode() & 0o004 != 0 => Finding::new("shadow", CAT_ACC, "/etc/shadow is world-readable", Status::Fail, Severity::Critical,
            format!("Permissions: {:o}", m.permissions().mode() & 0o777)).fix("`sudo chmod 640 /etc/shadow`"),
        Ok(_) => Finding::new("shadow", CAT_ACC, "Password hashes protected", Status::Pass, Severity::Critical, "/etc/shadow is not world-readable."),
        Err(_) => Finding::new("shadow", CAT_ACC, "/etc/shadow not checkable", Status::Info, Severity::Info, "File not present."),
    }
}

fn path_writable() -> Finding {
    let path = std::env::var("PATH").unwrap_or_default();
    let bad: Vec<String> = path
        .split(':')
        .filter(|d| !d.is_empty())
        .filter(|d| fs::metadata(d).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o002 != 0 && m.permissions().mode() & 0o1000 == 0))
        .map(str::to_owned)
        .collect();
    if bad.is_empty() {
        Finding::new("path-ww", CAT_SYS, "PATH directories protected", Status::Pass, Severity::High, "No PATH entry is world-writable.")
    } else {
        Finding::new("path-ww", CAT_SYS, "World-writable directories in PATH", Status::Fail, Severity::High, bad.join(", "))
            .fix("Remove write permissions (`chmod o-w <dir>`).")
    }
}

fn auto_updates() -> Finding {
    let apt = read_trim("/etc/apt/apt.conf.d/20auto-upgrades").is_some_and(|c| c.contains("Unattended-Upgrade \"1\""));
    let dnf = Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic.timer").exists()
        || Path::new("/etc/systemd/system/timers.target.wants/dnf-automatic-install.timer").exists();
    if apt || dnf {
        Finding::new("auto-updates", CAT_SYS, "Automatic security updates enabled", Status::Pass, Severity::Medium, "Security updates are installed automatically.")
    } else {
        Finding::new("auto-updates", CAT_SYS, "No automatic security updates detected", Status::Warn, Severity::Medium,
            "Updates have to be installed manually.")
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
