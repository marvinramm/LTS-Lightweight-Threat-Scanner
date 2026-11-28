//! Android: scan targets (installed apps) and security audit from the Android APIs.

use lts_core::audit::{Finding, Severity, Status};
use lts_core::{tr, Lang};
use std::collections::HashMap;
use std::path::PathBuf;
use tauri::AppHandle;
use tauri_plugin_android_guard::{AndroidGuardExt, AppInfo, DeviceInfo};

/// Installers of trusted app stores.
const STORES: &[&str] = &[
    "com.android.vending",              // Google Play
    "com.sec.android.app.samsungapps",  // Galaxy Store
    "com.huawei.appmarket",             // AppGallery
    "com.xiaomi.market",                // GetApps
    "com.amazon.venezia",               // Amazon Appstore
    "org.fdroid.fdroid",                // F-Droid
    "com.aurora.store",                 // Aurora Store (Play mirror)
];

fn sideloaded(a: &AppInfo) -> bool {
    !a.system && !STORES.contains(&a.installer.as_str())
}

/// APK files to scan and a map APK path → (label, package).
pub fn scan_targets(app: &AppHandle, full: bool) -> (Vec<PathBuf>, HashMap<PathBuf, (String, String)>) {
    let apps = app.android_guard().apps().unwrap_or_default();
    let mut paths = Vec::new();
    let mut owners = HashMap::new();
    for a in apps.iter().filter(|a| full || !a.system) {
        for apk in std::iter::once(&a.apk).chain(a.splits.iter()).filter(|p| !p.is_empty()) {
            let p = PathBuf::from(apk);
            owners.insert(p.clone(), (a.label.clone(), a.package.clone()));
            paths.push(p);
        }
    }
    if full {
        // shared storage – readable only with the storage permission, otherwise skipped
        for d in ["/storage/emulated/0/Download", "/sdcard/Download"] {
            let p = PathBuf::from(d);
            if p.is_dir() {
                paths.push(p);
                break;
            }
        }
    }
    (paths, owners)
}

fn days_since(date: &str) -> Option<i64> {
    let mut it = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    // days from civil (same algorithm as in lts-core)
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + d - 1;
    let then = era * 146_097 + doe - 719_468;
    Some((lts_core::util::now_unix() / 86_400) as i64 - then)
}

fn list(apps: &[&AppInfo]) -> String {
    let mut v: Vec<String> = apps.iter().take(10).map(|a| format!("{} ({})", a.label, a.package)).collect();
    if apps.len() > 10 {
        v.push(format!("+{}", apps.len() - 10));
    }
    v.join("\n")
}

pub fn audit(l: Lang, app: &AppHandle) -> Vec<Finding> {
    let guard = app.android_guard();
    let dev = guard.device().unwrap_or_default();
    let apps = guard.apps().unwrap_or_default();
    let mut out = device_findings(l, &dev);
    out.extend(app_findings(l, &apps));
    out
}

fn device_findings(l: Lang, d: &DeviceInfo) -> Vec<Finding> {
    let sys = "System";
    let acc = tr!(l, "Accounts & sign-in", "Konten & Anmeldung");
    let mut out = Vec::new();

    let patch_age = days_since(&d.security_patch);
    out.push(match patch_age {
        Some(a) if a > 180 => Finding::new("patch", sys, tr!(l, "Security patch is outdated", "Sicherheitspatch ist veraltet"), Status::Fail, Severity::High,
            tr!(l, format!("Security patch level {} ({a} days old). Known vulnerabilities are not fixed.", d.security_patch),
                   format!("Sicherheitspatch-Stand {} ({a} Tage alt). Bekannte Lücken sind nicht geschlossen.", d.security_patch)))
            .fix(tr!(l, "Settings → System → Software update. If the manufacturer no longer provides updates, consider a newer device.",
                        "Einstellungen → System → Softwareupdate. Liefert der Hersteller keine Updates mehr, ein neueres Gerät erwägen.")),
        Some(a) if a > 90 => Finding::new("patch", sys, tr!(l, "Security patch older than 3 months", "Sicherheitspatch älter als 3 Monate"), Status::Warn, Severity::Medium,
            tr!(l, format!("Security patch level {} ({a} days old).", d.security_patch), format!("Sicherheitspatch-Stand {} ({a} Tage alt).", d.security_patch)))
            .fix(tr!(l, "Settings → System → Software update.", "Einstellungen → System → Softwareupdate.")),
        Some(a) => Finding::new("patch", sys, tr!(l, "Security patch up to date", "Sicherheitspatch aktuell"), Status::Pass, Severity::High,
            tr!(l, format!("Security patch level {} ({a} days old).", d.security_patch), format!("Sicherheitspatch-Stand {} ({a} Tage alt).", d.security_patch))),
        None => Finding::new("patch", sys, tr!(l, "Security patch level unknown", "Sicherheitspatch-Stand unbekannt"), Status::Info, Severity::Info, d.security_patch.clone()),
    });

    let ver = format!("Android {} (API {})", d.release, d.sdk);
    out.push(if d.sdk > 0 && d.sdk < 33 {
        Finding::new("android-version", sys, tr!(l, "Android version no longer supported", "Android-Version wird nicht mehr unterstützt"), Status::Fail, Severity::High,
            tr!(l, format!("{ver} no longer receives security updates from Google."), format!("{ver} erhält von Google keine Sicherheitsupdates mehr.")))
    } else {
        Finding::new("android-version", sys, tr!(l, "Android version supported", "Android-Version unterstützt"), Status::Pass, Severity::High, ver)
    });

    out.push(if d.secure_lock {
        Finding::new("screen-lock", acc, tr!(l, "Screen lock set", "Displaysperre eingerichtet"), Status::Pass, Severity::High,
            tr!(l, "The device is protected by a PIN, pattern, password or biometrics.", "Das Gerät ist durch PIN, Muster, Passwort oder Biometrie geschützt."))
    } else {
        Finding::new("screen-lock", acc, tr!(l, "No secure screen lock", "Keine sichere Displaysperre"), Status::Fail, Severity::High,
            tr!(l, "Anyone holding the phone can access all data.", "Jeder, der das Handy in der Hand hat, kommt an alle Daten."))
            .fix(tr!(l, "Settings → Security → Screen lock: set a PIN or password.", "Einstellungen → Sicherheit → Displaysperre: PIN oder Passwort festlegen."))
    });

    if !d.encrypted {
        out.push(Finding::new("encryption", sys, tr!(l, "Storage not encrypted", "Speicher nicht verschlüsselt"), Status::Fail, Severity::High,
            tr!(l, "Data can be read if the device is lost.", "Bei Verlust des Geräts können Daten ausgelesen werden."))
            .fix(tr!(l, "Settings → Security → Encryption.", "Einstellungen → Sicherheit → Verschlüsselung.")));
    }
    if d.adb {
        out.push(Finding::new("adb", sys, tr!(l, "USB debugging enabled", "USB-Debugging aktiv"), Status::Warn, Severity::Medium,
            tr!(l, "A connected computer can install apps and read data.", "Ein angeschlossener Computer kann Apps installieren und Daten auslesen."))
            .fix(tr!(l, "Settings → Developer options → turn off USB debugging.", "Einstellungen → Entwickleroptionen → USB-Debugging ausschalten.")));
    } else if d.developer_options {
        out.push(Finding::new("devopts", sys, tr!(l, "Developer options enabled", "Entwickleroptionen aktiv"), Status::Warn, Severity::Low,
            tr!(l, "Not dangerous by itself, but rarely needed.", "Für sich nicht gefährlich, aber selten nötig."))
            .fix(tr!(l, "Settings → Developer options → turn off.", "Einstellungen → Entwickleroptionen → ausschalten.")));
    }
    if d.unknown_sources {
        out.push(Finding::new("unknown-sources", sys, tr!(l, "Installing from unknown sources allowed", "Installation aus unbekannten Quellen erlaubt"), Status::Warn, Severity::Medium,
            tr!(l, "Any app can install further apps.", "Jede App kann weitere Apps installieren.")));
    }
    if !d.root_indicators.is_empty() {
        out.push(Finding::new("root", sys, tr!(l, "Device appears to be rooted", "Gerät scheint gerootet"), Status::Warn, Severity::High,
            tr!(l, format!("Found: {}. Root access bypasses Android's app isolation.", d.root_indicators.join(", ")),
                   format!("Gefunden: {}. Root-Zugriff hebelt die App-Isolation von Android aus.", d.root_indicators.join(", ")))));
    }
    out
}

fn app_findings(l: Lang, apps: &[AppInfo]) -> Vec<Finding> {
    let cat = "Apps";
    let mut out = Vec::new();
    let user: Vec<&AppInfo> = apps.iter().filter(|a| !a.system).collect();

    let sms: Vec<&AppInfo> = user.iter().copied().filter(|a| sideloaded(a) && a.permissions.iter().any(|p| p.contains("SMS"))).collect();
    if !sms.is_empty() {
        out.push(Finding::new("sideload-sms", cat, tr!(l, "Apps from outside an app store can read SMS", "Apps außerhalb eines App-Stores können SMS lesen"), Status::Fail, Severity::High,
            tr!(l, format!("Typical for banking trojans that intercept one-time codes:\n{}", list(&sms)),
                   format!("Typisch für Banking-Trojaner, die Einmal-Codes abfangen:\n{}", list(&sms))))
            .fix(tr!(l, "Uninstall these apps unless you know exactly where they come from.", "Diese Apps deinstallieren, sofern du ihre Herkunft nicht genau kennst.")));
    }

    let a11y: Vec<&AppInfo> = user.iter().copied().filter(|a| a.accessibility).collect();
    out.push(if a11y.is_empty() {
        Finding::new("accessibility", cat, tr!(l, "No third-party accessibility services", "Keine fremden Bedienungshilfen aktiv"), Status::Pass, Severity::High,
            tr!(l, "No installed app can read or control the screen.", "Keine installierte App kann den Bildschirm auslesen oder steuern."))
    } else {
        Finding::new("accessibility", cat, tr!(l, "Apps with accessibility access", "Apps mit Zugriff über Bedienungshilfen"), Status::Warn, Severity::High,
            tr!(l, format!("These apps can read everything on screen and tap for you – often abused by malware:\n{}", list(&a11y)),
                   format!("Diese Apps können alles auf dem Bildschirm lesen und für dich tippen – wird oft von Schadsoftware missbraucht:\n{}", list(&a11y))))
            .fix(tr!(l, "Settings → Accessibility → installed apps: turn off anything you don't need.", "Einstellungen → Bedienungshilfen → installierte Apps: alles ausschalten, was nicht gebraucht wird."))
    });

    let admins: Vec<&AppInfo> = user.iter().copied().filter(|a| a.device_admin).collect();
    if !admins.is_empty() {
        out.push(Finding::new("device-admin", cat, tr!(l, "Apps with device administrator rights", "Apps mit Geräteadministrator-Rechten"), Status::Warn, Severity::Medium,
            tr!(l, format!("Device admins can lock or wipe the phone and are harder to uninstall:\n{}", list(&admins)),
                   format!("Geräteadministratoren können das Handy sperren oder löschen und sind schwerer zu deinstallieren:\n{}", list(&admins))))
            .fix(tr!(l, "Settings → Security → Device admin apps: revoke unknown entries.", "Einstellungen → Sicherheit → Geräteadministrator-Apps: unbekannte Einträge entziehen.")));
    }

    let listeners: Vec<&AppInfo> = user.iter().copied().filter(|a| a.notification_listener).collect();
    if !listeners.is_empty() {
        out.push(Finding::new("notification-access", cat, tr!(l, "Apps that read all notifications", "Apps, die alle Benachrichtigungen lesen"), Status::Info, Severity::Low,
            tr!(l, format!("Includes messages and one-time codes:\n{}", list(&listeners)), format!("Inklusive Nachrichten und Einmal-Codes:\n{}", list(&listeners)))));
    }

    let side: Vec<&AppInfo> = user.iter().copied().filter(|a| sideloaded(a)).collect();
    out.push(if side.is_empty() {
        Finding::new("sideloaded", cat, tr!(l, "All apps come from app stores", "Alle Apps stammen aus App-Stores"), Status::Pass, Severity::Medium,
            tr!(l, format!("{} user apps checked.", user.len()), format!("{} Benutzer-Apps geprüft.", user.len())))
    } else {
        Finding::new("sideloaded", cat, tr!(l, "Apps installed outside an app store", "Apps außerhalb eines App-Stores installiert"), Status::Info, Severity::Low,
            tr!(l, format!("Installed manually or by another app – make sure you trust the source:\n{}", list(&side)),
                   format!("Manuell oder von einer anderen App installiert – nur behalten, wenn die Quelle vertrauenswürdig ist:\n{}", list(&side))))
    });
    out
}

// ───────────────────────────── Background scan (WorkManager) ─────────────────────────────

/// Interval of the periodic background scan in hours (0 = off).
pub fn auto_scan_hours(s: &lts_core::config::Settings) -> u64 {
    match s.schedule.interval {
        lts_core::config::ScheduleInterval::Off => 0,
        lts_core::config::ScheduleInterval::Daily => 24,
        lts_core::config::ScheduleInterval::Weekly => 168,
    }
}

/// Schedule or cancel the WorkManager job according to the settings.
pub fn apply_auto_scan(app: &AppHandle, s: &lts_core::config::Settings, data_dir: &std::path::Path) {
    let hours = auto_scan_hours(s);
    let _ = app.android_guard().configure_auto_scan(hours > 0, hours, &data_dir.to_string_lossy());
}

/// The actual background scan, called from Kotlin without any UI. Returns the
/// scan summary as JSON.
fn background_scan(data_dir: PathBuf, paths_json: &str, allow_update: bool) -> String {
    use lts_core::config::Settings;
    use lts_core::{history, scanner, update, ScanControl, ScanOptions, ScanProfile, SignatureDb};
    std::env::set_var("LTS_DATA_DIR", &data_dir);
    let settings = Settings::load(&data_dir);

    // refresh the signatures if they are older than a day (Kotlin only allows this on Wi-Fi)
    let db_path = update::db_path(&data_dir);
    let age = SignatureDb::open(&db_path).map(|d| lts_core::util::now_unix().saturating_sub(d.info().created_unix)).unwrap_or(u64::MAX);
    if allow_update && settings.auto_update && settings.abuse_ch_auth_key.is_some() && age > 24 * 3600 {
        let cfg = update::UpdateConfig {
            data_dir: data_dir.clone(),
            abuse_ch_auth_key: settings.abuse_ch_auth_key.clone(),
            clamav_mirror: settings.clamav_mirror.clone(),
            force_full: false,
            yara: settings.yara,
            clamav_pattern_limit: settings.clamav_pattern_limit,
        };
        let _ = update::update(&cfg, &|_| {});
    }

    let paths: Vec<PathBuf> = serde_json::from_str::<Vec<String>>(paths_json).unwrap_or_default().into_iter().map(PathBuf::from).collect();
    let mut opts = ScanOptions::new(paths);
    opts.profile = ScanProfile::Eco;
    opts.heuristics = settings.heuristics;
    opts.archives = settings.scan_archives;
    opts.cache_path = Some(data_dir.join("hash.cache"));
    if settings.yara {
        opts.yara = lts_core::yara::YaraRules::load(&data_dir, settings.clamav_pattern_limit).map(std::sync::Arc::new);
    }
    let db = SignatureDb::open(&db_path).unwrap_or_else(|_| SignatureDb::empty());
    let summary = scanner::scan(&opts, &db, &ScanControl::new(), &|_| {});
    history::save(&data_dir, &summary);
    serde_json::to_string(&summary).unwrap_or_else(|_| "{}".into())
}

/// JNI entry point: `de.rammeng.lts.androidguard.LtsNative.nativeScan(dataDir, pathsJson, allowUpdate)`.
#[no_mangle]
pub extern "system" fn Java_de_rammeng_lts_androidguard_LtsNative_nativeScan<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    data_dir: jni::objects::JString<'local>,
    paths: jni::objects::JString<'local>,
    allow_update: jni::sys::jboolean,
) -> jni::sys::jstring {
    let args = match (env.get_string(&data_dir), env.get_string(&paths)) {
        (Ok(d), Ok(p)) => Some((String::from(d), String::from(p))),
        _ => None,
    };
    let json = match args {
        Some((d, p)) => background_scan(PathBuf::from(d), &p, allow_update != 0),
        None => r#"{"error":"invalid arguments"}"#.to_owned(),
    };
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Network and Wi-Fi state from the Android APIs (blocking – call off the main thread).
pub fn network(app: &AppHandle, l: Lang) -> (Option<lts_core::netscan::LocalNet>, lts_core::netscan::WifiInfo) {
    use lts_core::netscan::{security_from_caps, LocalNet, Security, WifiInfo, WifiNetwork};
    let Ok(s) = app.android_guard().wifi() else { return (None, WifiInfo::default()) };
    let lan = s.ip.as_deref().and_then(|ip| ip.parse().ok()).map(|ip| LocalNet {
        interface: s.interface.clone(),
        ip: Some(ip),
        prefix: s.prefix,
        gateway: s.gateway.as_deref().and_then(|g| g.parse().ok()),
        gateway_mac: None,
        dns: s.dns.iter().filter_map(|d| d.parse().ok()).collect(),
        wireless: s.wireless,
        blocked: !s.local_network,
    });
    // dBm → 0–100 % (as Windows does: -100 dBm = 0 %, -50 dBm = 100 %)
    let quality = |rssi: i32| ((rssi + 100) * 2).clamp(0, 100) as u8;
    let channel = |f: u32| match f {
        2412..=2472 => Some((f - 2407) / 5),
        2484 => Some(14),
        5000..=5895 => Some((f - 5000) / 5),
        5955..=7115 => Some((f - 5950) / 5),
        _ => None,
    };
    let convert = |n: &tauri_plugin_android_guard::WifiNet| {
        let from_caps = (!n.capabilities.is_empty()).then(|| security_from_caps(&n.capabilities));
        let security = match n.security_type {
            Some(0) => Security::Open,
            Some(1) => Security::Wep,
            // PSK covers WPA and WPA2 – the scan result tells them apart
            Some(2) => from_caps.filter(|s| matches!(s, Security::Wpa | Security::Wpa2 | Security::Wpa3)).unwrap_or(Security::Wpa2),
            Some(3 | 5 | 9 | 10 | 11 | 12) => Security::Enterprise,
            Some(4 | 13) => Security::Wpa3,
            Some(6) => Security::Owe,
            _ => from_caps.unwrap_or(Security::Unknown),
        };
        WifiNetwork {
            ssid: n.ssid.clone(),
            bssid: Some(n.bssid.to_lowercase()).filter(|b| !b.is_empty()),
            security,
            signal: Some(quality(n.rssi)),
            channel: channel(n.frequency),
        }
    };
    let mut wifi = WifiInfo {
        connected: s.connected.as_ref().map(convert),
        nearby: s.nearby.iter().map(convert).collect(),
        note: None,
    };
    if !s.location_permission {
        wifi.note = Some(tr!(l, "Allow location access – Android only shows Wi-Fi names and nearby networks with it.",
            "Standortzugriff erlauben – Android zeigt WLAN-Namen und Netze in der Nähe nur damit an.").into());
    } else if !s.location_enabled {
        wifi.note = Some(tr!(l, "Turn on location – Android only shows Wi-Fi details while it is on.",
            "Standort einschalten – Android zeigt WLAN-Details nur, solange er aktiv ist.").into());
    } else if !s.wireless {
        wifi.note = Some(tr!(l, "Not connected to a Wi-Fi network", "Nicht mit einem WLAN verbunden").into());
    }
    // without location the SSID is hidden – the security check would be meaningless
    if wifi.connected.as_ref().is_some_and(|c| c.ssid.is_empty() && c.security == Security::Unknown) {
        wifi.connected = None;
    }
    (lan, wifi)
}

/// Scan status in the Android notification shade (progress while running, result at the end).
pub struct ScanNotifier {
    app: AppHandle,
    l: Lang,
    title: String,
    enabled: bool,
    last: std::sync::Mutex<std::time::Instant>,
}

impl ScanNotifier {
    pub fn new(app: &AppHandle, l: Lang, title: String, enabled: bool) -> Self {
        let n = Self { app: app.clone(), l, title, enabled, last: std::sync::Mutex::new(std::time::Instant::now()) };
        n.send(tauri_plugin_android_guard::ScanStatus {
            state: "progress",
            title: n.title.clone(),
            text: tr!(l, "Starting …", "Startet …").into(),
            done: 0,
            total: 0,
            alert: false,
        });
        n
    }

    /// Plugin calls block until Kotlin answers – never on the scan thread itself.
    fn send(&self, s: tauri_plugin_android_guard::ScanStatus) {
        if !self.enabled {
            return;
        }
        let app = self.app.clone();
        std::thread::spawn(move || {
            let _ = app.android_guard().scan_status(&s);
        });
    }

    pub fn progress(&self, p: &lts_core::scanner::ScanProgress) {
        {
            let Ok(mut last) = self.last.lock() else { return };
            if last.elapsed() < std::time::Duration::from_millis(1200) {
                return;
            }
            *last = std::time::Instant::now();
        }
        let l = self.l;
        let mut text = tr!(l, format!("{} of {} files checked", p.files_scanned, p.files_discovered), format!("{} von {} Dateien geprüft", p.files_scanned, p.files_discovered));
        if p.threats > 0 {
            text += &tr!(l, format!(" · {} finding(s)", p.threats), format!(" · {} Fund(e)", p.threats));
        }
        if p.paused {
            text = tr!(l, "Paused", "Pausiert").into();
        }
        let total = if p.walking_done { p.files_discovered.min(i32::MAX as u64) } else { 0 };
        self.send(tauri_plugin_android_guard::ScanStatus {
            state: "progress",
            title: self.title.clone(),
            text,
            done: p.files_scanned.min(total),
            total,
            alert: false,
        });
    }

    pub fn finish(&self, s: &lts_core::scanner::ScanSummary) {
        let l = self.l;
        let threats = s.detections.iter().filter(|d| matches!(d.kind, lts_core::DetectionKind::Signature | lts_core::DetectionKind::Rule)).count();
        let other = s.detections.len() - threats;
        let (title, text, alert) = if s.cancelled {
            (tr!(l, "Scan cancelled", "Scan abgebrochen").to_owned(), tr!(l, format!("{} files checked.", s.files_scanned), format!("{} Dateien geprüft.", s.files_scanned)), false)
        } else if threats > 0 {
            (
                tr!(l, format!("{threats} threat(s) found"), format!("{threats} Bedrohung(en) gefunden")),
                tr!(l, "Open LTS to uninstall or quarantine them.", "LTS öffnen, um sie zu deinstallieren oder in Quarantäne zu verschieben.").to_owned(),
                true,
            )
        } else if other > 0 {
            (
                tr!(l, format!("{other} suspicious file(s)"), format!("{other} verdächtige Datei(en)")),
                tr!(l, "Open LTS to review the results.", "LTS öffnen, um die Ergebnisse zu prüfen.").to_owned(),
                true,
            )
        } else {
            (
                tr!(l, "No threats found", "Keine Bedrohungen gefunden").to_owned(),
                tr!(l, format!("{} files checked in {} s.", s.files_scanned, s.duration_ms / 1000), format!("{} Dateien in {} s geprüft.", s.files_scanned, s.duration_ms / 1000)),
                false,
            )
        };
        self.send(tauri_plugin_android_guard::ScanStatus { state: "done", title: format!("LTS: {title}"), text, done: 0, total: 0, alert });
    }
}
