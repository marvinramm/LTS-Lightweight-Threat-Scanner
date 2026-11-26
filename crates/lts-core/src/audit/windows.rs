//! Windows hardening checks via the registry (fast, no PowerShell/WMI).

use super::software::{self, InstalledSoftware};
use super::{Finding, Severity, Status};
use crate::lang::Lang;
use crate::tr;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

fn cat_sys(_: Lang) -> &'static str {
    "System"
}
fn cat_def(l: Lang) -> &'static str {
    tr!(l, "Protection", "Schutz")
}
fn cat_net(l: Lang) -> &'static str {
    tr!(l, "Network", "Netzwerk")
}
fn cat_acc(l: Lang) -> &'static str {
    tr!(l, "Accounts & sign-in", "Konten & Anmeldung")
}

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

pub fn checks(l: Lang, data_dir: &std::path::Path, out: &mut Vec<Finding>) {
    out.push(os_support(l));
    out.push(defender_realtime(l));
    out.push(firewall(l));
    out.push(uac(l));
    out.push(smartscreen(l));
    out.push(controlled_folder_access(l));
    out.push(secure_boot(l));
    out.push(lsa_protection(l));
    out.push(wdigest(l));
    out.push(smb1(l));
    out.push(rdp(l));
    out.push(autologon(l));
    out.push(autorun(l));
    out.push(llmnr(l));
    out.push(winlogon(l));
    let installed = installed_software();
    out.extend(software::evaluate(l, &installed));
    let kev = super::kev::load(&data_dir.join("feeds").join("kev.json"));
    out.extend(super::kev::evaluate(l, &kev, &installed, super::kev::today_days()));
}

fn os_support(l: Lang) -> Finding {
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
        (Status::Info, Severity::Info, tr!(l, "Could not determine the Windows version.", "Windows-Version konnte nicht ermittelt werden.").to_owned())
    } else if build < 22000 {
        (Status::Fail, Severity::High, tr!(l,
            format!("{ver}: Windows 10 reached end of support on 2025-10-14. Without the ESU program there are no more security updates."),
            format!("{ver}: Der Support für Windows 10 ist am 14.10.2025 ausgelaufen. Ohne ESU-Programm gibt es keine Sicherheitsupdates mehr.")))
    } else if build < 26100 {
        (Status::Fail, Severity::High, tr!(l,
            format!("{ver}: this Windows 11 version no longer receives security updates."),
            format!("{ver}: Diese Windows-11-Version erhält keine Sicherheitsupdates mehr.")))
    } else if build < 26200 && !enterprise {
        (Status::Warn, Severity::Medium, tr!(l,
            format!("{ver}: support for Home/Pro ended in October 2026."),
            format!("{ver}: Der Support für Home/Pro endete im Oktober 2026.")))
    } else {
        (Status::Pass, Severity::High, tr!(l, format!("{ver} is supported."), format!("{ver} wird unterstützt.")))
    };
    Finding::new("os-support", cat_sys(l), tr!(l, "Windows version & security updates", "Windows-Version & Sicherheitsupdates"), status, sev, detail)
        .fix(tr!(l, "Update to the latest Windows version via Settings → Windows Update.", "Über Einstellungen → Windows Update auf die neueste Windows-Version aktualisieren."))
}

fn defender_realtime(l: Lang) -> Finding {
    let disabled = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") == Some(1);
    if disabled {
        Finding::new("defender-rtp", cat_def(l), tr!(l, "Real-time protection disabled", "Echtzeitschutz deaktiviert"), Status::Fail, Severity::Critical,
            tr!(l, "Microsoft Defender real-time protection is turned off (or disabled by policy). This may be intended if another antivirus product is active.",
                   "Der Echtzeitschutz von Microsoft Defender ist abgeschaltet (oder per Richtlinie deaktiviert). Falls ein anderer Virenscanner aktiv ist, kann das beabsichtigt sein."))
            .fix(tr!(l, "Windows Security → Virus & threat protection → turn on real-time protection. LTS does not replace real-time protection!",
                        "Windows-Sicherheit → Viren- & Bedrohungsschutz → Echtzeitschutz einschalten. LTS ersetzt keinen Echtzeitschutz!"))
    } else {
        Finding::new("defender-rtp", cat_def(l), tr!(l, "Real-time protection active", "Echtzeitschutz aktiv"), Status::Pass, Severity::Critical,
            tr!(l, "No deactivation of Defender real-time protection found.", "Keine Deaktivierung des Defender-Echtzeitschutzes gefunden."))
    }
}

fn firewall(l: Lang) -> Finding {
    let base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let policy = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    let mut off = Vec::new();
    let mut public_off = false;
    for (key, pol, en, de) in [
        ("DomainProfile", "DomainProfile", "Domain", "Domäne"),
        ("StandardProfile", "PrivateProfile", "Private", "Privat"),
        ("PublicProfile", "PublicProfile", "Public", "Öffentlich"),
    ] {
        let enabled = dword(&hklm(), &format!(r"{policy}\{pol}"), "EnableFirewall")
            .or_else(|| dword(&hklm(), &format!(r"{base}\{key}"), "EnableFirewall"))
            .unwrap_or(1);
        if enabled == 0 {
            off.push(tr!(l, en, de));
            public_off |= pol == "PublicProfile";
        }
    }
    if off.is_empty() {
        Finding::new("firewall", cat_net(l), tr!(l, "Firewall active for all profiles", "Firewall für alle Profile aktiv"), Status::Pass, Severity::High,
            tr!(l, "Domain, private and public profiles are enabled.", "Domänen-, Privat- und Öffentliches Profil sind eingeschaltet."))
    } else {
        let sev = if public_off { Severity::High } else { Severity::Medium };
        Finding::new("firewall", cat_net(l), tr!(l, "Windows Firewall partially disabled", "Windows-Firewall teilweise deaktiviert"), Status::Fail, sev,
            tr!(l, format!("Disabled for: {}", off.join(", ")), format!("Deaktiviert für: {}", off.join(", "))))
            .fix(tr!(l, "Windows Security → Firewall & network protection → turn it on for every profile.",
                        "Windows-Sicherheit → Firewall & Netzwerkschutz → für jedes Profil einschalten."))
    }
}

fn uac(l: Lang) -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let lua = dword(&hklm(), k, "EnableLUA").unwrap_or(1);
    let consent = dword(&hklm(), k, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    let secure_desktop = dword(&hklm(), k, "PromptOnSecureDesktop").unwrap_or(1);
    if lua == 0 {
        Finding::new("uac", cat_acc(l), tr!(l, "User Account Control (UAC) disabled", "Benutzerkontensteuerung (UAC) deaktiviert"), Status::Fail, Severity::High,
            tr!(l, "Every program runs with full administrator rights without asking.", "Jedes Programm läuft ohne Rückfrage mit vollen Administratorrechten."))
            .fix(tr!(l, "Control Panel → User Accounts → Change User Account Control settings → choose the default level, then restart.",
                        "Systemsteuerung → Benutzerkonten → Einstellungen der Benutzerkontensteuerung ändern → Standardstufe wählen, danach neu starten."))
    } else if consent == 0 {
        Finding::new("uac", cat_acc(l), tr!(l, "UAC elevates without prompting", "UAC erhöht Rechte ohne Nachfrage"), Status::Warn, Severity::Medium,
            tr!(l, "Administrators get elevated rights without confirmation (ConsentPromptBehaviorAdmin = 0).",
                   "Administratoren erhalten erhöhte Rechte ohne Bestätigung (ConsentPromptBehaviorAdmin = 0)."))
            .fix(tr!(l, "Set the UAC slider to the default (second-highest) level.", "UAC-Regler auf die Standardstufe (zweithöchste) stellen."))
    } else if secure_desktop == 0 {
        Finding::new("uac", cat_acc(l), tr!(l, "UAC prompt not on the secure desktop", "UAC-Abfrage nicht auf sicherem Desktop"), Status::Warn, Severity::Low,
            tr!(l, "The UAC prompt appears on the normal desktop, where other programs can tamper with it more easily.",
                   "Die UAC-Abfrage erscheint auf dem normalen Desktop und kann von Programmen leichter manipuliert werden."))
            .fix(tr!(l, "Set the UAC slider to the default level (PromptOnSecureDesktop = 1).", "UAC-Regler auf die Standardstufe stellen (PromptOnSecureDesktop = 1)."))
    } else {
        Finding::new("uac", cat_acc(l), tr!(l, "User Account Control active", "Benutzerkontensteuerung aktiv"), Status::Pass, Severity::High,
            tr!(l, "UAC asks before elevating rights.", "UAC fragt vor Rechteerhöhungen nach."))
    }
}

fn smartscreen(l: Lang) -> Finding {
    let pol = dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
    let explorer = string(&hklm(), r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
    if pol == Some(0) || explorer.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        Finding::new("smartscreen", cat_def(l), tr!(l, "SmartScreen disabled", "SmartScreen deaktiviert"), Status::Fail, Severity::Medium,
            tr!(l, "Unknown downloaded programs are no longer checked against Microsoft's reputation service.",
                   "Heruntergeladene unbekannte Programme werden nicht mehr gegen Microsofts Reputationsdienst geprüft."))
            .fix(tr!(l, "Windows Security → App & browser control → Reputation-based protection → turn it on.",
                        "Windows-Sicherheit → App- & Browsersteuerung → Zuverlässigkeitsbasierter Schutz → einschalten."))
    } else {
        Finding::new("smartscreen", cat_def(l), tr!(l, "SmartScreen active", "SmartScreen aktiv"), Status::Pass, Severity::Medium,
            tr!(l, "Downloads are checked by SmartScreen.", "Downloads werden über SmartScreen geprüft."))
    }
}

fn controlled_folder_access(l: Lang) -> Finding {
    let v = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess")
        .or_else(|| dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess"));
    if v == Some(1) {
        Finding::new("cfa", cat_def(l), tr!(l, "Ransomware protection active", "Ransomware-Schutz aktiv"), Status::Pass, Severity::Low,
            tr!(l, "Controlled folder access is turned on.", "Überwachter Ordnerzugriff ist eingeschaltet."))
    } else {
        Finding::new("cfa", cat_def(l), tr!(l, "Ransomware protection (controlled folder access) off", "Ransomware-Schutz (Überwachter Ordnerzugriff) aus"), Status::Warn, Severity::Low,
            tr!(l, "Programs can write to Documents, Pictures etc. without restriction. A worthwhile extra layer for cautious users.",
                   "Programme können ungehindert in Dokumente, Bilder usw. schreiben. Für vorsichtige Nutzer ein sinnvoller Zusatzschutz."))
            .fix(tr!(l, "Windows Security → Virus & threat protection → Manage ransomware protection → Controlled folder access.",
                        "Windows-Sicherheit → Viren- & Bedrohungsschutz → Ransomware-Schutz verwalten → Überwachter Ordnerzugriff."))
    }
}

fn secure_boot(l: Lang) -> Finding {
    match dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(1) => Finding::new("secureboot", cat_sys(l), tr!(l, "Secure Boot active", "Secure Boot aktiv"), Status::Pass, Severity::Medium,
            tr!(l, "The boot process is protected against bootkits.", "Der Bootvorgang ist gegen Bootkits geschützt.")),
        Some(_) => Finding::new("secureboot", cat_sys(l), tr!(l, "Secure Boot disabled", "Secure Boot deaktiviert"), Status::Warn, Severity::Medium,
            tr!(l, "Bootkits/rootkits can load before Windows starts.", "Bootkits/Rootkits können sich vor Windows laden."))
            .fix(tr!(l, "Enable Secure Boot in the UEFI/BIOS setup.", "Im UEFI/BIOS-Setup Secure Boot aktivieren.")),
        None => Finding::new("secureboot", cat_sys(l), tr!(l, "Secure Boot not available", "Secure Boot nicht verfügbar"), Status::Info, Severity::Info,
            tr!(l, "The system probably boots in legacy BIOS mode.", "Das System startet vermutlich im Legacy-BIOS-Modus.")),
    }
}

fn lsa_protection(l: Lang) -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL").is_some_and(|v| v >= 1) {
        Finding::new("lsa-ppl", cat_acc(l), tr!(l, "LSA protection active", "LSA-Schutz aktiv"), Status::Pass, Severity::Low,
            tr!(l, "Credentials in memory (LSASS) are additionally protected.", "Anmeldedaten im Speicher (LSASS) sind zusätzlich geschützt."))
    } else {
        Finding::new("lsa-ppl", cat_acc(l), tr!(l, "LSA protection not enabled", "LSA-Schutz nicht aktiviert"), Status::Warn, Severity::Low,
            tr!(l, "With admin rights, tools such as Mimikatz can dump credentials from LSASS.", "Tools wie Mimikatz können mit Adminrechten Anmeldedaten aus LSASS auslesen."))
            .fix(tr!(l, "Windows Security → Device security → Core isolation → turn on Local Security Authority protection.",
                        "Windows-Sicherheit → Gerätesicherheit → Kernisolierung → Schutz der lokalen Sicherheitsautorität einschalten."))
    }
}

fn wdigest(l: Lang) -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential") == Some(1) {
        Finding::new("wdigest", cat_acc(l), tr!(l, "WDigest stores plain-text passwords", "WDigest speichert Klartext-Passwörter"), Status::Fail, Severity::High,
            tr!(l, "UseLogonCredential = 1: passwords are kept in memory in plain text – a typical sign of attacker tampering.",
                   "UseLogonCredential = 1: Passwörter liegen im Klartext im Speicher – ein typisches Zeichen für Angreifer-Manipulation."))
            .fix(tr!(l, r"Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0.",
                        r"Registry-Wert HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential auf 0 setzen."))
    } else {
        Finding::new("wdigest", cat_acc(l), tr!(l, "WDigest plain-text storage off", "WDigest-Klartextspeicherung aus"), Status::Pass, Severity::High,
            tr!(l, "No plain-text passwords in memory.", "Keine Klartext-Passwörter im Speicher."))
    }
}

fn smb1(l: Lang) -> Finding {
    let server = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") == Some(1);
    let client = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start").is_some_and(|s| s != 4);
    if server || client {
        let which = match (server, client) {
            (true, true) => tr!(l, "server and client enabled", "Server und Client aktiv"),
            (true, false) => tr!(l, "server enabled", "Server aktiv"),
            _ => tr!(l, "client enabled", "Client aktiv"),
        };
        Finding::new("smb1", cat_net(l), tr!(l, "Legacy SMBv1 protocol active", "Veraltetes SMBv1-Protokoll aktiv"), Status::Fail, Severity::High,
            tr!(l, format!("SMBv1 {which} – WannaCry and NotPetya spread through this protocol."),
                   format!("SMBv1 {which} – über dieses Protokoll verbreiteten sich WannaCry und NotPetya.")))
            .fix(tr!(l, "\"Turn Windows features on or off\" → untick \"SMB 1.0/CIFS File Sharing Support\".",
                        "„Windows-Features aktivieren oder deaktivieren“ → „Unterstützung für SMB 1.0/CIFS-Dateifreigabe“ abwählen."))
    } else {
        Finding::new("smb1", cat_net(l), tr!(l, "SMBv1 disabled", "SMBv1 deaktiviert"), Status::Pass, Severity::High,
            tr!(l, "The insecure SMBv1 protocol is turned off.", "Das unsichere SMBv1-Protokoll ist abgeschaltet."))
    }
}

fn rdp(l: Lang) -> Finding {
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    if dword(&hklm(), ts, "fDenyTSConnections") != Some(0) {
        return Finding::new("rdp", cat_net(l), tr!(l, "Remote Desktop disabled", "Remotedesktop deaktiviert"), Status::Pass, Severity::Medium,
            tr!(l, "No incoming RDP connections allowed.", "Keine eingehenden RDP-Verbindungen erlaubt."));
    }
    let nla = dword(&hklm(), &format!(r"{ts}\WinStations\RDP-Tcp"), "UserAuthentication").unwrap_or(1);
    if nla == 0 {
        Finding::new("rdp", cat_net(l), tr!(l, "Remote Desktop without Network Level Authentication", "Remotedesktop ohne Netzwerkebenen-Authentifizierung"), Status::Fail, Severity::High,
            tr!(l, "RDP is enabled and accepts connections before authentication (NLA off) – exposed to brute force and exploits such as BlueKeep.",
                   "RDP ist aktiv und erlaubt Verbindungen ohne vorherige Anmeldung (NLA aus) – anfällig für Brute-Force und Exploits wie BlueKeep."))
            .fix(tr!(l, "Settings → System → Remote Desktop: require NLA or turn Remote Desktop off.",
                        "Einstellungen → System → Remotedesktop: NLA erzwingen oder Remotedesktop ausschalten."))
    } else {
        Finding::new("rdp", cat_net(l), tr!(l, "Remote Desktop is enabled", "Remotedesktop ist aktiviert"), Status::Warn, Severity::Low,
            tr!(l, "RDP with NLA is enabled. Turn it off if not needed and never expose it directly to the internet.",
                   "RDP mit NLA ist aktiv. Falls nicht benötigt, besser deaktivieren und niemals direkt ins Internet freigeben."))
            .fix(tr!(l, "Settings → System → Remote Desktop → turn off if not needed.", "Einstellungen → System → Remotedesktop → ausschalten, falls nicht benötigt."))
    }
}

fn autologon(l: Lang) -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let auto = string(&hklm(), k, "AutoAdminLogon").is_some_and(|v| v.trim() == "1");
    let pw = string(&hklm(), k, "DefaultPassword").is_some_and(|v| !v.is_empty());
    match (auto, pw) {
        (_, true) => Finding::new("autologon", cat_acc(l), tr!(l, "Plain-text password in the registry", "Passwort im Klartext in der Registry"), Status::Fail, Severity::High,
            tr!(l, "A plain-text password (DefaultPassword) is stored for automatic sign-in; any program can read it.",
                   "Für die automatische Anmeldung ist ein Klartext-Passwort (DefaultPassword) gespeichert, das jedes Programm lesen kann."))
            .fix(tr!(l, "Disable automatic sign-in (netplwiz) and change the password.", "Automatische Anmeldung deaktivieren (netplwiz) und das Passwort ändern.")),
        (true, false) => Finding::new("autologon", cat_acc(l), tr!(l, "Automatic sign-in enabled", "Automatische Anmeldung aktiv"), Status::Warn, Severity::Medium,
            tr!(l, "Anyone with physical access is signed in immediately.", "Jeder mit physischem Zugriff ist sofort angemeldet."))
            .fix(tr!(l, "netplwiz → tick \"Users must enter a user name and password to use this computer\".",
                        "netplwiz → „Benutzer müssen Benutzernamen und Kennwort eingeben“ aktivieren.")),
        _ => Finding::new("autologon", cat_acc(l), tr!(l, "No automatic sign-in", "Keine automatische Anmeldung"), Status::Pass, Severity::Medium,
            tr!(l, "Sign-in requires a password/PIN.", "Anmeldung erfordert ein Passwort/PIN.")),
    }
}

fn autorun(l: Lang) -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    let v = dword(&hklm(), k, "NoDriveTypeAutoRun").or_else(|| dword(&RegKey::predef(HKEY_CURRENT_USER), k, "NoDriveTypeAutoRun"));
    if v == Some(0xFF) {
        Finding::new("autorun", cat_sys(l), tr!(l, "AutoRun disabled for all drives", "AutoRun für alle Laufwerke deaktiviert"), Status::Pass, Severity::Low,
            tr!(l, "Removable media cannot start programs automatically.", "Wechseldatenträger starten keine Programme automatisch."))
    } else {
        Finding::new("autorun", cat_sys(l), tr!(l, "AutoRun not fully disabled", "AutoRun nicht vollständig deaktiviert"), Status::Warn, Severity::Low,
            tr!(l, "AutoRun/AutoPlay is not blocked by policy for all drive types.", "AutoRun/AutoPlay ist nicht für alle Laufwerkstypen per Richtlinie gesperrt."))
            .fix(tr!(l, "Set the group policy \"Turn off AutoPlay\" for all drives (NoDriveTypeAutoRun = 0xFF).",
                        "Gruppenrichtlinie „Autoplay deaktivieren“ für alle Laufwerke setzen (NoDriveTypeAutoRun = 0xFF)."))
    }
}

fn llmnr(l: Lang) -> Finding {
    if dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == Some(0) {
        Finding::new("llmnr", cat_net(l), tr!(l, "LLMNR disabled", "LLMNR deaktiviert"), Status::Pass, Severity::Low,
            tr!(l, "No multicast name resolution (protects against Responder attacks).", "Keine Namensauflösung per Multicast (Schutz vor Responder-Angriffen)."))
    } else {
        Finding::new("llmnr", cat_net(l), tr!(l, "LLMNR active", "LLMNR aktiv"), Status::Warn, Severity::Low,
            tr!(l, "On untrusted networks, attackers can capture password hashes via LLMNR spoofing.",
                   "In fremden Netzen können Angreifer über LLMNR-Spoofing Passwort-Hashes abgreifen."))
            .fix(tr!(l, "Enable the group policy \"Turn off multicast name resolution\".", "Gruppenrichtlinie „Multicastnamensauflösung deaktivieren“ aktivieren."))
    }
}

/// Malware likes to append itself to the Winlogon `Shell`/`Userinit` values.
fn winlogon(l: Lang) -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let shell = string(&hklm(), k, "Shell").unwrap_or_else(|| "explorer.exe".into());
    let userinit = string(&hklm(), k, "Userinit").unwrap_or_default();
    let shell_ok = shell.trim().eq_ignore_ascii_case("explorer.exe");
    let ui = userinit.trim().trim_end_matches(',').to_ascii_lowercase();
    let userinit_ok = ui.is_empty() || ui.ends_with(r"\system32\userinit.exe") || ui == "userinit.exe";
    if shell_ok && userinit_ok {
        Finding::new("winlogon", cat_sys(l), tr!(l, "Winlogon start-up unmodified", "Winlogon-Start unverändert"), Status::Pass, Severity::High,
            tr!(l, "Shell and Userinit have their default values.", "Shell und Userinit haben ihre Standardwerte."))
    } else {
        Finding::new("winlogon", cat_sys(l), tr!(l, "Winlogon start-up modified", "Winlogon-Start verändert"), Status::Fail, Severity::High,
            tr!(l, format!("Shell = \"{shell}\", Userinit = \"{userinit}\". Malware uses these values to start with every sign-in."),
                   format!("Shell = „{shell}“, Userinit = „{userinit}“. Schadsoftware nutzt diese Werte, um bei jeder Anmeldung mitzustarten.")))
            .fix(tr!(l, r"Unless you installed a shell replacement on purpose: restore Shell to explorer.exe and Userinit to C:\Windows\system32\userinit.exe, and run a full scan.",
                        r"Falls kein Shell-Ersatz bewusst installiert wurde: Shell auf explorer.exe und Userinit auf C:\Windows\system32\userinit.exe zurücksetzen und einen vollständigen Scan ausführen."))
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
