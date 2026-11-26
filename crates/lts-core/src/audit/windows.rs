//! Windows-Härtungsprüfungen über die Registry (schnell, ohne PowerShell/WMI).

use super::software::{self, InstalledSoftware};
use super::{Finding, Severity, Status};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

const CAT_SYS: &str = "System";
const CAT_DEF: &str = "Schutz";
const CAT_NET: &str = "Netzwerk";
const CAT_ACC: &str = "Konten & Anmeldung";

fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

/// Immer die 64-Bit-Ansicht lesen, auch aus einem 32-Bit-Prozess.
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
    out.extend(firewall());
    out.extend(uac());
    out.push(smartscreen());
    out.push(controlled_folder_access());
    out.push(secure_boot());
    out.push(lsa_protection());
    out.push(wdigest());
    out.extend(smb1());
    out.extend(rdp());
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
    // ProductName meldet auch unter Windows 11 „Windows 10“ – daher Build auswerten.
    let name = if build >= 22000 { "Windows 11" } else { "Windows 10" };
    let ver = format!("{name} {display} (Build {build}.{ubr}, {edition})");

    // Supportstand Ende 2026 – bei neuen Feature-Updates aktualisieren.
    // 26100 = 24H2 (Home/Pro bis 13.10.2026), 26200 = 25H2.
    let (status, sev, detail) = if build == 0 {
        (Status::Info, Severity::Info, "Windows-Version konnte nicht ermittelt werden.".to_owned())
    } else if build < 22000 {
        (Status::Fail, Severity::High, format!("{ver}: Der Support für Windows 10 ist am 14.10.2025 ausgelaufen. Ohne ESU-Programm gibt es keine Sicherheitsupdates mehr."))
    } else if build < 26100 {
        (Status::Fail, Severity::High, format!("{ver}: Diese Windows-11-Version erhält keine Sicherheitsupdates mehr."))
    } else if build < 26200 && !edition.to_lowercase().contains("enterprise") && !edition.to_lowercase().contains("education") {
        (Status::Warn, Severity::Medium, format!("{ver}: Support für Home/Pro endet bzw. endete im Oktober 2026."))
    } else {
        (Status::Pass, Severity::High, format!("{ver} wird unterstützt."))
    };
    Finding::new("os-support", CAT_SYS, "Windows-Version & Sicherheitsupdates", status, sev, detail)
        .fix("Über Einstellungen → Windows Update auf die neueste Windows-Version aktualisieren.")
}

fn defender_realtime() -> Finding {
    let disabled = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
        || dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware") == Some(1);
    if disabled {
        Finding::new("defender-rtp", CAT_DEF, "Echtzeitschutz deaktiviert", Status::Fail, Severity::Critical,
            "Der Echtzeitschutz von Microsoft Defender ist abgeschaltet (oder per Richtlinie deaktiviert). Falls ein anderer Virenscanner aktiv ist, kann das beabsichtigt sein.")
            .fix("Windows-Sicherheit → Viren- & Bedrohungsschutz → Echtzeitschutz einschalten. LTS ersetzt keinen Echtzeitschutz!")
    } else {
        Finding::new("defender-rtp", CAT_DEF, "Echtzeitschutz aktiv", Status::Pass, Severity::Critical,
            "Keine Deaktivierung des Defender-Echtzeitschutzes gefunden.")
    }
}

fn firewall() -> Vec<Finding> {
    let base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let policy = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    let mut off = Vec::new();
    for (key, pol, label) in [("DomainProfile", "DomainProfile", "Domäne"), ("StandardProfile", "PrivateProfile", "Privat"), ("PublicProfile", "PublicProfile", "Öffentlich")] {
        let enabled = dword(&hklm(), &format!(r"{policy}\{pol}"), "EnableFirewall")
            .or_else(|| dword(&hklm(), &format!(r"{base}\{key}"), "EnableFirewall"))
            .unwrap_or(1);
        if enabled == 0 {
            off.push(label);
        }
    }
    let f = if off.is_empty() {
        Finding::new("firewall", CAT_NET, "Firewall für alle Profile aktiv", Status::Pass, Severity::High, "Domänen-, Privat- und Öffentliches Profil sind eingeschaltet.")
    } else {
        let sev = if off.contains(&"Öffentlich") { Severity::High } else { Severity::Medium };
        Finding::new("firewall", CAT_NET, "Windows-Firewall teilweise deaktiviert", Status::Fail, sev, format!("Deaktiviert für: {}", off.join(", ")))
            .fix("Windows-Sicherheit → Firewall & Netzwerkschutz → für jedes Profil einschalten.")
    };
    vec![f]
}

fn uac() -> Vec<Finding> {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let lua = dword(&hklm(), k, "EnableLUA").unwrap_or(1);
    let consent = dword(&hklm(), k, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    let secure_desktop = dword(&hklm(), k, "PromptOnSecureDesktop").unwrap_or(1);
    if lua == 0 {
        return vec![Finding::new("uac", CAT_ACC, "Benutzerkontensteuerung (UAC) deaktiviert", Status::Fail, Severity::High,
            "Jedes Programm läuft ohne Rückfrage mit vollen Administratorrechten.")
            .fix("Systemsteuerung → Benutzerkonten → Einstellungen der Benutzerkontensteuerung ändern → Standardstufe wählen, danach neu starten.")];
    }
    if consent == 0 {
        return vec![Finding::new("uac", CAT_ACC, "UAC erhöht Rechte ohne Nachfrage", Status::Warn, Severity::Medium,
            "Administratoren erhalten erhöhte Rechte ohne Bestätigung (ConsentPromptBehaviorAdmin = 0).")
            .fix("UAC-Regler auf die Standardstufe (zweithöchste) stellen.")];
    }
    let mut f = Finding::new("uac", CAT_ACC, "Benutzerkontensteuerung aktiv", Status::Pass, Severity::High, "UAC fragt vor Rechteerhöhungen nach.");
    if secure_desktop == 0 {
        f = Finding::new("uac", CAT_ACC, "UAC-Abfrage nicht auf sicherem Desktop", Status::Warn, Severity::Low,
            "Die UAC-Abfrage erscheint auf dem normalen Desktop und kann von Programmen leichter manipuliert werden.")
            .fix("UAC-Regler auf die Standardstufe stellen (PromptOnSecureDesktop = 1).");
    }
    vec![f]
}

fn smartscreen() -> Finding {
    let pol = dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
    let explorer = string(&hklm(), r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
    if pol == Some(0) || explorer.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        Finding::new("smartscreen", CAT_DEF, "SmartScreen deaktiviert", Status::Fail, Severity::Medium,
            "Heruntergeladene unbekannte Programme werden nicht mehr gegen Microsofts Reputationsdienst geprüft.")
            .fix("Windows-Sicherheit → App- & Browsersteuerung → Zuverlässigkeitsbasierter Schutz → einschalten.")
    } else {
        Finding::new("smartscreen", CAT_DEF, "SmartScreen aktiv", Status::Pass, Severity::Medium, "Downloads werden über SmartScreen geprüft.")
    }
}

fn controlled_folder_access() -> Finding {
    let v = dword(&hklm(), r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess")
        .or_else(|| dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess"));
    if v == Some(1) {
        Finding::new("cfa", CAT_DEF, "Ransomware-Schutz aktiv", Status::Pass, Severity::Low, "Überwachter Ordnerzugriff ist eingeschaltet.")
    } else {
        Finding::new("cfa", CAT_DEF, "Ransomware-Schutz (Überwachter Ordnerzugriff) aus", Status::Warn, Severity::Low,
            "Programme können ungehindert in Dokumente, Bilder usw. schreiben. Für vorsichtige Nutzer ein sinnvoller Zusatzschutz.")
            .fix("Windows-Sicherheit → Viren- & Bedrohungsschutz → Ransomware-Schutz verwalten → Überwachter Ordnerzugriff.")
    }
}

fn secure_boot() -> Finding {
    match dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(1) => Finding::new("secureboot", CAT_SYS, "Secure Boot aktiv", Status::Pass, Severity::Medium, "Der Bootvorgang ist gegen Bootkits geschützt."),
        Some(_) => Finding::new("secureboot", CAT_SYS, "Secure Boot deaktiviert", Status::Warn, Severity::Medium,
            "Bootkits/Rootkits können sich vor Windows laden.")
            .fix("Im UEFI/BIOS-Setup Secure Boot aktivieren."),
        None => Finding::new("secureboot", CAT_SYS, "Secure Boot nicht verfügbar", Status::Info, Severity::Info,
            "Das System startet vermutlich im Legacy-BIOS-Modus."),
    }
}

fn lsa_protection() -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL").is_some_and(|v| v >= 1) {
        Finding::new("lsa-ppl", CAT_ACC, "LSA-Schutz aktiv", Status::Pass, Severity::Low, "Anmeldedaten im Speicher (LSASS) sind zusätzlich geschützt.")
    } else {
        Finding::new("lsa-ppl", CAT_ACC, "LSA-Schutz nicht aktiviert", Status::Warn, Severity::Low,
            "Tools wie Mimikatz können mit Adminrechten Anmeldedaten aus LSASS auslesen.")
            .fix("Windows-Sicherheit → Gerätesicherheit → Kernisolierung → Schutz der lokalen Sicherheitsautorität einschalten.")
    }
}

fn wdigest() -> Finding {
    if dword(&hklm(), r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential") == Some(1) {
        Finding::new("wdigest", CAT_ACC, "WDigest speichert Klartext-Passwörter", Status::Fail, Severity::High,
            "UseLogonCredential = 1: Passwörter liegen im Klartext im Speicher – ein typisches Zeichen für Angreifer-Manipulation.")
            .fix(r"Registry-Wert HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential auf 0 setzen.")
    } else {
        Finding::new("wdigest", CAT_ACC, "WDigest-Klartextspeicherung aus", Status::Pass, Severity::High, "Keine Klartext-Passwörter im Speicher.")
    }
}

fn smb1() -> Vec<Finding> {
    let server = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") == Some(1);
    let client = dword(&hklm(), r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start").is_some_and(|s| s != 4);
    if server || client {
        vec![Finding::new("smb1", CAT_NET, "Veraltetes SMBv1-Protokoll aktiv", Status::Fail, Severity::High,
            format!("SMBv1 {} – über dieses Protokoll verbreiteten sich WannaCry und NotPetya.",
                match (server, client) { (true, true) => "Server und Client aktiv", (true, false) => "Server aktiv", _ => "Client aktiv" }))
            .fix("„Windows-Features aktivieren oder deaktivieren“ → „Unterstützung für SMB 1.0/CIFS-Dateifreigabe“ abwählen.")]
    } else {
        vec![Finding::new("smb1", CAT_NET, "SMBv1 deaktiviert", Status::Pass, Severity::High, "Das unsichere SMBv1-Protokoll ist abgeschaltet.")]
    }
}

fn rdp() -> Vec<Finding> {
    let ts = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    let enabled = dword(&hklm(), ts, "fDenyTSConnections") == Some(0);
    if !enabled {
        return vec![Finding::new("rdp", CAT_NET, "Remotedesktop deaktiviert", Status::Pass, Severity::Medium, "Keine eingehenden RDP-Verbindungen erlaubt.")];
    }
    let nla = dword(&hklm(), &format!(r"{ts}\WinStations\RDP-Tcp"), "UserAuthentication").unwrap_or(1);
    if nla == 0 {
        vec![Finding::new("rdp", CAT_NET, "Remotedesktop ohne Netzwerkebenen-Authentifizierung", Status::Fail, Severity::High,
            "RDP ist aktiv und erlaubt Verbindungen ohne vorherige Anmeldung (NLA aus) – anfällig für Brute-Force und Exploits wie BlueKeep.")
            .fix("Einstellungen → System → Remotedesktop: NLA erzwingen oder Remotedesktop ausschalten.")]
    } else {
        vec![Finding::new("rdp", CAT_NET, "Remotedesktop ist aktiviert", Status::Warn, Severity::Low,
            "RDP mit NLA ist aktiv. Falls nicht benötigt, besser deaktivieren und niemals direkt ins Internet freigeben.")
            .fix("Einstellungen → System → Remotedesktop → ausschalten, falls nicht benötigt.")]
    }
}

fn autologon() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let auto = string(&hklm(), k, "AutoAdminLogon").is_some_and(|v| v.trim() == "1");
    let pw = string(&hklm(), k, "DefaultPassword").is_some_and(|v| !v.is_empty());
    match (auto, pw) {
        (_, true) => Finding::new("autologon", CAT_ACC, "Passwort im Klartext in der Registry", Status::Fail, Severity::High,
            "Für die automatische Anmeldung ist ein Klartext-Passwort (DefaultPassword) gespeichert, das jedes Programm lesen kann.")
            .fix("Automatische Anmeldung deaktivieren (netplwiz) und das Passwort ändern."),
        (true, false) => Finding::new("autologon", CAT_ACC, "Automatische Anmeldung aktiv", Status::Warn, Severity::Medium,
            "Jeder mit physischem Zugriff ist sofort angemeldet.")
            .fix("netplwiz → „Benutzer müssen Benutzernamen und Kennwort eingeben“ aktivieren."),
        _ => Finding::new("autologon", CAT_ACC, "Keine automatische Anmeldung", Status::Pass, Severity::Medium, "Anmeldung erfordert ein Passwort/PIN."),
    }
}

fn autorun() -> Finding {
    let k = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    let v = dword(&hklm(), k, "NoDriveTypeAutoRun").or_else(|| dword(&RegKey::predef(HKEY_CURRENT_USER), k, "NoDriveTypeAutoRun"));
    if v == Some(0xFF) {
        Finding::new("autorun", CAT_SYS, "AutoRun für alle Laufwerke deaktiviert", Status::Pass, Severity::Low, "Wechseldatenträger starten keine Programme automatisch.")
    } else {
        Finding::new("autorun", CAT_SYS, "AutoRun nicht vollständig deaktiviert", Status::Warn, Severity::Low,
            "AutoRun/AutoPlay ist nicht für alle Laufwerkstypen per Richtlinie gesperrt.")
            .fix("Gruppenrichtlinie „Autoplay deaktivieren“ für alle Laufwerke setzen (NoDriveTypeAutoRun = 0xFF).")
    }
}

fn llmnr() -> Finding {
    if dword(&hklm(), r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast") == Some(0) {
        Finding::new("llmnr", CAT_NET, "LLMNR deaktiviert", Status::Pass, Severity::Low, "Keine Namensauflösung per Multicast (Schutz vor Responder-Angriffen).")
    } else {
        Finding::new("llmnr", CAT_NET, "LLMNR aktiv", Status::Warn, Severity::Low,
            "In fremden Netzen können Angreifer über LLMNR-Spoofing Passwort-Hashes abgreifen.")
            .fix("Gruppenrichtlinie „Multicastnamensauflösung deaktivieren“ aktivieren.")
    }
}

/// Installierte Programme aus den Uninstall-Schlüsseln (64/32 Bit, Maschine + Benutzer).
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
