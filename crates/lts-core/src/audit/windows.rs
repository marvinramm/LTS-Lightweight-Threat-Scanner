//! Windows hardening checks via the registry (fast, no PowerShell/WMI).

use super::software::{self, InstalledSoftware};
use super::{Finding, Severity, Status};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

const CAT_SYS: &str = "System";
const CAT_DEF: &str = "Protection";
const CAT_NET: &str = "Network";
const CAT_ACC: &str = "Accounts & sign-in";

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

/// Always read the 64-bit view, even from a 32-bit process.
fn open(root: &RegKey, path: &str) -> Option<RegKey> {
    root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY).ok()
}

fn dword(root: &RegKey, path: &str, name: &str) -> Option<u32> {
    open(root, path)?.get_value::<u32, _>(name).ok()
}

fn string(root: &RegKey, path: &str, name: &str) -> Option<String> {
    open(root, path)?.get_value::<String, _>(name).ok()
}

pub fn checks(out: &mut Vec<Finding>) {
    out.push(os_support());
    out.push(defender_realtime());
    out.push(firewall());
    out.push(uac());
    out.push(smartscreen());
    out.push(controlled_folder_access());
    out.push(secure_boot());
    out.push(lsa_protection());
    out.push(wdigest());
    out.push(smb1());
    out.push(rdp());
    out.push(autologon());
    out.push(autorun());
    out.push(llmnr());
    out.extend(software::evaluate(&installed_software()));
}

fn os_support() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build: u32 = string(&hklm(), k, "CurrentBuild").and_then(|b| b.parse().ok()).unwrap_or(0);
    let ubr = dword(&hklm(), k, "UBR").unwrap_or(0);
    let display = string(&hklm(), k, "DisplayVersion").unwrap_or_default();
    let edition = string(&hklm(), k, "EditionID").unwrap_or_default();
    // ProductName still says "Windows 10" on Windows 11 – evaluate the build instead.
    let name = if build >= 22000 { "Windows 11" } else { "Windows 10" };
    let ver = format!("{name} {display} (build {build}.{ubr}, {edition})");

    // Support status as of late 2026 – update when new feature updates ship.
    // 26100 = 24H2 (Home/Pro until 2026-10-13), 26200 = 25H2.
    let enterprise = edition.to_lowercase().contains("enterprise") || edition.to_lowercase().contains("education");
    let (status, sev, detail) = if build == 0 {
        (Status::Info, Severity::Info, "Could not determine the Windows version.".to_owned())
    } else if build < 22000 {
        (Status::Fail, Severity::High, format!("{ver}: Windows 10 reached end of support on 2025-10-14. Without the ESU program there are no more security updates."))
    } else if build < 26100 {
        (Status::Fail, Severity::High, format!("{ver}: this Windows 11 version no longer receives security updates."))
    } else if build < 26200 && !enterprise {
        (Status::Warn, Severity::Medium, format!("{ver}: support for Home/Pro ended in October 2026."))
    } else {
        (Status::Pass, Severity::High, format!("{ver} is supported."))
    };
    Finding::new("os-support", CAT_SYS, "Windows version & security updates", status, sev, detail)
        .fix("Update to the latest Windows version via Settings → Windows Update.")
}

fn defender_realtime() -> Finding {
    let disabled = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") == Some(1);
    if disabled {
        Finding::new("defender-rtp", CAT_DEF, "Real-time protection disabled", Status::Fail, Severity::Critical,
            "Microsoft Defender real-time protection is turned off (or disabled by policy). This may be intended if another antivirus product is active.")
            .fix("Windows Security → Virus & threat protection → turn on real-time protection. LTS does not replace real-time protection!")
    } else {
        Finding::new("defender-rtp", CAT_DEF, "Real-time protection active", Status::Pass, Severity::Critical,
            "No deactivation of Defender real-time protection found.")
    }
}

fn firewall() -> Finding {
    let base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let policy = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    let mut off = Vec::new();
    for (key, pol, label) in [("DomainProfile", "DomainProfile", "Domain"), ("StandardProfile", "PrivateProfile", "Private"), ("PublicProfile", "PublicProfile", "Public")] {
        let enabled = dword(&hklm(), &format!(r"{policy}\{pol}"), "EnableFirewall")
            .or_else(|| dword(&hklm(), &format!(r"{base}\{key}"), "EnableFirewall"))
            .unwrap_or(1);
        if enabled == 0 {
            off.push(label);
        }
    }
    if off.is_empty() {
        Finding::new("firewall", CAT_NET, "Firewall active for all profiles", Status::Pass, Severity::High, "Domain, private and public profiles are enabled.")
    } else {
        let sev = if off.contains(&"Public") { Severity::High } else { Severity::Medium };
        Finding::new("firewall", CAT_NET, "Windows Firewall partially disabled", Status::Fail, sev, format!("Disabled for: {}", off.join(", ")))
            .fix("Windows Security → Firewall & network protection → turn it on for every profile.")
    }
}

fn uac() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let lua = dword(&hklm(), k, "EnableLUA").unwrap_or(1);
    let consent = dword(&hklm(), k, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    let secure_desktop = dword(&hklm(), k, "PromptOnSecureDesktop").unwrap_or(1);
    if lua == 0 {
        Finding::new("uac", CAT_ACC, "User Account Control (UAC) disabled", Status::Fail, Severity::High,
            "Every program runs with full administrator rights without asking.")
            .fix("Control Panel → User Accounts → Change User Account Control settings → choose the default level, then restart.")
    } else if consent == 0 {
        Finding::new("uac", CAT_ACC, "UAC elevates without prompting", Status::Warn, Severity::Medium,
            "Administrators get elevated rights without confirmation (ConsentPromptBehaviorAdmin = 0).")
            .fix("Set the UAC slider to the default (second-highest) level.")
    } else if secure_desktop == 0 {
        Finding::new("uac", CAT_ACC, "UAC prompt not on the secure desktop", Status::Warn, Severity::Low,
            "The UAC prompt appears on the normal desktop, where other programs can tamper with it more easily.")
            .fix("Set the UAC slider to the default level (PromptOnSecureDesktop = 1).")
    } else {
        Finding::new("uac", CAT_ACC, "User Account Control active", Status::Pass, Severity::High, "UAC asks before elevating rights.")
    }
}

fn smartscreen() -> Finding {
    let pol = dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
    let explorer = string(&hklm(), r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
    if pol == Some(0) || explorer.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        Finding::new("smartscreen", CAT_DEF, "SmartScreen disabled", Status::Fail, Severity::Medium,
            "Unknown downloaded programs are no longer checked against Microsoft's reputation service.")
            .fix("Windows Security → App & browser control → Reputation-based protection → turn it on.")
    } else {
        Finding::new("smartscreen", CAT_DEF, "SmartScreen active", Status::Pass, Severity::Medium, "Downloads are checked by SmartScreen.")
    }
}

fn controlled_folder_access() -> Finding {
    let v = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess")
        .or_else(|| dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess"));
    if v == Some(1) {
        Finding::new("cfa", CAT_DEF, "Ransomware protection active", Status::Pass, Severity::Low, "Controlled folder access is turned on.")
    } else {
        Finding::new("cfa", CAT_DEF, "Ransomware protection (controlled folder access) off", Status::Warn, Severity::Low,
            "Programs can write to Documents, Pictures etc. without restriction. A worthwhile extra layer for cautious users.")
            .fix("Windows Security → Virus & threat protection → Manage ransomware protection → Controlled folder access.")
    }
}

fn secure_boot() -> Finding {
    match dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(1) => Finding::new("secureboot", CAT_SYS, "Secure Boot active", Status::Pass, Severity::Medium, "The boot process is protected against bootkits."),
        Some(_) => Finding::new("secureboot", CAT_SYS, "Secure Boot disabled", Status::Warn, Severity::Medium,
            "Bootkits/rootkits can load before Windows starts.")
            .fix("Enable Secure Boot in the UEFI/BIOS setup."),
        None => Finding::new("secureboot", CAT_SYS, "Secure Boot not available", Status::Info, Severity::Info,
            "The system probably boots in legacy BIOS mode."),
    }
}

fn lsa_protection() -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL").is_some_and(|v| v >= 1) {
        Finding::new("lsa-ppl", CAT_ACC, "LSA protection active", Status::Pass, Severity::Low, "Credentials in memory (LSASS) are additionally protected.")
    } else {
        Finding::new("lsa-ppl", CAT_ACC, "LSA protection not enabled", Status::Warn, Severity::Low,
            "With admin rights, tools such as Mimikatz can dump credentials from LSASS.")
            .fix("Windows Security → Device security → Core isolation → turn on Local Security Authority protection.")
    }
}

fn wdigest() -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential") == Some(1) {
        Finding::new("wdigest", CAT_ACC, "WDigest stores plain-text passwords", Status::Fail, Severity::High,
            "UseLogonCredential = 1: passwords are kept in memory in plain text – a typical sign of attacker tampering.")
            .fix(r"Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0.")
    } else {
        Finding::new("wdigest", CAT_ACC, "WDigest plain-text storage off", Status::Pass, Severity::High, "No plain-text passwords in memory.")
    }
}

fn smb1() -> Finding {
    let server = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") == Some(1);
    let client = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start").is_some_and(|s| s != 4);
    if server || client {
        let which = match (server, client) {
            (true, true) => "server and client enabled",
            (true, false) => "server enabled",
            _ => "client enabled",
        };
        Finding::new("smb1", CAT_NET, "Legacy SMBv1 protocol active", Status::Fail, Severity::High,
            format!("SMBv1 {which} – WannaCry and NotPetya spread through this protocol."))
            .fix("\"Turn Windows features on or off\" → untick \"SMB 1.0/CIFS File Sharing Support\".")
    } else {
        Finding::new("smb1", CAT_NET, "SMBv1 disabled", Status::Pass, Severity::High, "The insecure SMBv1 protocol is turned off.")
    }
}

fn rdp() -> Finding {
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    if dword(&hklm(), ts, "fDenyTSConnections") != Some(0) {
        return Finding::new("rdp", CAT_NET, "Remote Desktop disabled", Status::Pass, Severity::Medium, "No incoming RDP connections allowed.");
    }
    let nla = dword(&hklm(), &format!(r"{ts}\WinStations\RDP-Tcp"), "UserAuthentication").unwrap_or(1);
    if nla == 0 {
        Finding::new("rdp", CAT_NET, "Remote Desktop without Network Level Authentication", Status::Fail, Severity::High,
            "RDP is enabled and accepts connections before authentication (NLA off) – exposed to brute force and exploits such as BlueKeep.")
            .fix("Settings → System → Remote Desktop: require NLA or turn Remote Desktop off.")
    } else {
        Finding::new("rdp", CAT_NET, "Remote Desktop is enabled", Status::Warn, Severity::Low,
            "RDP with NLA is enabled. Turn it off if not needed and never expose it directly to the internet.")
            .fix("Settings → System → Remote Desktop → turn off if not needed.")
    }
}

fn autologon() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let auto = string(&hklm(), k, "AutoAdminLogon").is_some_and(|v| v.trim() == "1");
    let pw = string(&hklm(), k, "DefaultPassword").is_some_and(|v| !v.is_empty());
    match (auto, pw) {
        (_, true) => Finding::new("autologon", CAT_ACC, "Plain-text password in the registry", Status::Fail, Severity::High,
            "A plain-text password (DefaultPassword) is stored for automatic sign-in; any program can read it.")
            .fix("Disable automatic sign-in (netplwiz) and change the password."),
        (true, false) => Finding::new("autologon", CAT_ACC, "Automatic sign-in enabled", Status::Warn, Severity::Medium,
            "Anyone with physical access is signed in immediately.")
            .fix("netplwiz → tick \"Users must enter a user name and password to use this computer\"."),
        _ => Finding::new("autologon", CAT_ACC, "No automatic sign-in", Status::Pass, Severity::Medium, "Sign-in requires a password/PIN."),
    }
}

fn autorun() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    let v = dword(&hklm(), k, "NoDriveTypeAutoRun").or_else(|| dword(&RegKey::predef(HKEY_CURRENT_USER), k, "NoDriveTypeAutoRun"));
    if v == Some(0xFF) {
        Finding::new("autorun", CAT_SYS, "AutoRun disabled for all drives", Status::Pass, Severity::Low, "Removable media cannot start programs automatically.")
    } else {
        Finding::new("autorun", CAT_SYS, "AutoRun not fully disabled", Status::Warn, Severity::Low,
            "AutoRun/AutoPlay is not blocked by policy for all drive types.")
            .fix("Set the group policy \"Turn off AutoPlay\" for all drives (NoDriveTypeAutoRun = 0xFF).")
    }
}

fn llmnr() -> Finding {
    if dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == Some(0) {
        Finding::new("llmnr", CAT_NET, "LLMNR disabled", Status::Pass, Severity::Low, "No multicast name resolution (protects against Responder attacks).")
    } else {
        Finding::new("llmnr", CAT_NET, "LLMNR active", Status::Warn, Severity::Low,
            "On untrusted networks, attackers can capture password hashes via LLMNR spoofing.")
            .fix("Enable the group policy \"Turn off multicast name resolution\".")
    }
}

/// Installed programs from the Uninstall keys (64/32-bit, machine + user).
pub fn installed_software() -> Vec<InstalledSoftware> {
    use winreg::enums::KEY_WOW64_32KEY;
    let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let mut out = Vec::new();
    let sources = [
        (RegKey::predef(HKEY_LOCAL_MACHINE), KEY_WOW64_64KEY),
        (RegKey::predef(HKEY_LOCAL_MACHINE), KEY_WOW64_32KEY),
        (RegKey::predef(HKEY_CURRENT_USER), 0),
    ];
    for (root, flag) in sources {
        let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | flag) else { continue };
        for sub in key.enum_keys().flatten() {
            let Ok(k) = key.open_subkey_with_flags(&sub, KEY_READ | flag) else { continue };
            let Ok(name) = k.get_value::<String, _>("DisplayName") else { continue };
            out.push(InstalledSoftware {
                name,
                version: k.get_value("DisplayVersion").unwrap_or_default(),
                publisher: k.get_value("Publisher").unwrap_or_default(),
            });
        }
    }
    out
}
