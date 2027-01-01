// Minimal i18n: the English text is the key, German translations live below.
// Missing translations fall back to English. `{name}` placeholders are replaced.
import type { LangPref } from './api';

type Lang = 'en' | 'de';

export const i18n = $state({ lang: detect() as Lang });

function detect(): Lang {
  return (navigator.language || 'en').toLowerCase().startsWith('de') ? 'de' : 'en';
}

export function setLangPref(pref: LangPref | undefined) {
  i18n.lang = !pref || pref === 'auto' ? detect() : pref;
  document.documentElement.lang = i18n.lang;
}

/** Locale for numbers and dates (follows the chosen UI language). */
export const locale = () => (i18n.lang === 'de' ? 'de-DE' : undefined);

export function t(text: string, vars?: Record<string, string | number>): string {
  let s = (i18n.lang === 'de' && de[text]) || text;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v));
  return s;
}

const de: Record<string, string> = {
  // navigation & shell
  Overview: 'Übersicht',
  Scan: 'Scannen',
  Vulnerabilities: 'Schwachstellen',
  Quarantine: 'Quarantäne',
  Database: 'Datenbank',
  Settings: 'Einstellungen',
  'Scan running': 'Scan läuft',
  'Signature database': 'Signaturdatenbank',
  'Updating …': 'Aktualisiere …',
  'No database': 'Keine Datenbank',
  'Signatures {ago}': 'Signaturen {ago}',
  'Installing LTS {v} …': 'Installiere LTS {v} …',
  '{v} is available (installed: {cur}).': '{v} ist verfügbar (installiert: {cur}).',
  'Install & restart': 'Installieren & neu starten',

  // time & units
  never: 'nie',
  'just now': 'gerade eben',
  '{n} min ago': 'vor {n} min',
  '{n} h ago': 'vor {n} h',
  yesterday: 'gestern',
  '{n} days ago': 'vor {n} Tagen',
  Critical: 'Kritisch',
  High: 'Hoch',
  Medium: 'Mittel',
  Low: 'Niedrig',
  Info: 'Info',
  Eco: 'Eco',
  Balanced: 'Ausgewogen',
  Turbo: 'Turbo',

  // toasts
  'Scan cancelled.': 'Scan abgebrochen.',
  '{n} threat(s) found!': '{n} Bedrohung(en) gefunden!',
  'Scan finished – {n} warning(s).': 'Scan beendet – {n} Hinweis(e).',
  'Scan finished – no threats found.': 'Scan beendet – keine Bedrohungen gefunden.',
  '{src}: {mb} MB downloaded': '{src}: {mb} MB geladen',
  'Building database …': 'Datenbank wird gebaut …',
  'Automatic update …': 'Automatische Aktualisierung …',
  'Database updated with warnings: {w}': 'Datenbank aktualisiert, mit Hinweisen: {w}',
  'Database updated: {n} signatures.': 'Datenbank aktualisiert: {n} Signaturen.',
  'Update failed: {e}': 'Aktualisierung fehlgeschlagen: {e}',
  'Importing …': 'Importiere …',
  'Connecting …': 'Verbinde …',
  'Settings saved.': 'Einstellungen gespeichert.',
  'LTS is up to date.': 'LTS ist aktuell.',
  'App update failed: {e}': 'App-Update fehlgeschlagen: {e}',
  'Scheduled scan started.': 'Geplanter Scan gestartet.',
  '{n} file(s) moved to quarantine.': '{n} Datei(en) in Quarantäne verschoben.',
  'Failed: {e}': 'Fehlgeschlagen: {e}',
  'Restored: {p}': 'Wiederhergestellt: {p}',
  'File permanently deleted.': 'Datei endgültig gelöscht.',

  // dashboard
  'Loading …': 'Lade …',
  'Threats found': 'Bedrohungen gefunden',
  'The last scan found {n} malicious file(s). Review the detections and move them to quarantine.':
    'Der letzte Scan hat {n} schädliche Datei(en) gefunden. Prüfe die Funde und verschiebe sie in die Quarantäne.',
  'Signature database missing': 'Signaturdatenbank fehlt',
  'Without an up-to-date database LTS only detects test files and masquerading tricks. Download the latest malware signatures now.':
    'Ohne aktuelle Datenbank erkennt LTS nur Testdateien und Tarntricks. Lade jetzt die neuesten Malware-Signaturen.',
  'Not checked yet': 'Noch nicht geprüft',
  'Run a vulnerability check to find insecure settings and outdated software.':
    'Starte eine Schwachstellenprüfung, um unsichere Einstellungen und veraltete Software zu finden.',
  'Action required': 'Handlungsbedarf',
  '{n} vulnerabilities and improvements found.': '{n} Schwachstellen und Verbesserungen gefunden.',
  'Good, but could be better': 'Gut, aber verbesserbar',
  '{n} item(s) can make your system even more secure.': '{n} Punkt(e) können dein System noch sicherer machen.',
  'Your system is well protected': 'Dein System ist gut geschützt',
  'No acute problems found. Scan regularly and keep the database up to date.':
    'Keine akuten Probleme gefunden. Scanne regelmäßig und halte die Datenbank aktuell.',
  Protected: 'Geschützt',
  Notice: 'Hinweis',
  Attention: 'Achtung',
  Status: 'Status',
  'Download database': 'Datenbank laden',
  'View detections': 'Funde ansehen',
  'Quick scan': 'Schnellscan',
  'Check vulnerabilities': 'Schwachstellen prüfen',
  'Full scan': 'Vollständiger Scan',
  'Last scan': 'Letzter Scan',
  Never: 'Noch nie',
  '{files} files · {n} detection(s)': '{files} Dateien · {n} Fund(e)',
  'Run your first scan': 'Starte deinen ersten Scan',
  Signatures: 'Signaturen',
  'Updated {ago} · {size}': 'Stand {ago} · {size}',
  'Not loaded': 'Nicht geladen',
  'Security score {n}/100': 'Sicherheitswert {n}/100',
  'safely isolated files': 'sicher isolierte Dateien',
  'Security score': 'Sicherheitswert',
  'LTS complements your antivirus instead of replacing it.': 'LTS ergänzt deinen Virenschutz, statt ihn zu ersetzen.',
  "Keep Microsoft Defender (or another real-time protection) enabled. LTS is a lightweight second-opinion scanner with its own threat-intelligence feeds and shows you vulnerabilities that antivirus products don't report.":
    'Lass Microsoft Defender (oder einen anderen Echtzeitschutz) aktiv. LTS ist ein sparsamer Zweitscanner mit eigenen Threat-Intelligence-Feeds und zeigt dir Schwachstellen, die Virenscanner nicht melden.',

  // scan
  'Check files against up-to-date malware databases': 'Dateien mit aktuellen Malware-Datenbanken abgleichen',
  'New scan': 'Neuer Scan',
  'Downloads, Desktop, Temp, running programs & autostart – the most common infection spots.':
    'Downloads, Desktop, Temp, laufende Programme & Autostart – die häufigsten Infektionsorte.',
  'All local drives. Repeated scans are very fast thanks to the hash cache.':
    'Alle lokalen Laufwerke. Wiederholte Scans sind dank Hash-Cache sehr schnell.',
  Custom: 'Benutzerdefiniert',
  'Check specific folders or drives, e.g. a USB stick.': 'Bestimmte Ordner oder Laufwerke prüfen, z. B. einen USB-Stick.',
  '1 thread, lowest priority – unnoticeable in the background.': '1 Thread, niedrigste Priorität – unbemerkbar nebenbei.',
  'Half the cores, background priority – recommended.': 'Halbe Kernzahl, Hintergrundpriorität – empfohlen.',
  'All cores, normal priority – maximum speed.': 'Alle Kerne, normale Priorität – maximale Geschwindigkeit.',
  'Choose folders to scan': 'Ordner zum Scannen wählen',
  Malware: 'Malware',
  Suspicious: 'Verdächtig',
  'Test file': 'Testdatei',
  files: 'Dateien',
  'files checked': 'Dateien geprüft',
  Paused: 'Pausiert',
  'Scheduled scan running …': 'Geplanter Scan läuft …',
  '{kind} running …': '{kind} läuft …',
  'Looking for files …': 'Suche Dateien …',
  Discovered: 'Gefunden',
  Read: 'Gelesen',
  Throughput: 'Durchsatz',
  'From cache': 'Aus Cache',
  'In archives': 'In Archiven',
  Duration: 'Dauer',
  Detections: 'Funde',
  Resume: 'Fortsetzen',
  Pause: 'Pausieren',
  Cancel: 'Abbrechen',
  'Scan cancelled': 'Scan abgebrochen',
  '{n} threat(s) found': '{n} Bedrohung(en) gefunden',
  'No threats found': 'Keine Bedrohungen gefunden',
  '{files} files in {dur} · {bytes} read · {cache} from cache · {arch} in archives · {skipped} skipped · {threads} thread(s)':
    '{files} Dateien in {dur} · {bytes} gelesen · {cache} aus Cache · {arch} in Archiven · {skipped} übersprungen · {threads} Thread(s)',
  Folders: 'Ordner',
  'Add folder': 'Ordner hinzufügen',
  Remove: 'Entfernen',
  'No folders selected yet.': 'Noch keine Ordner gewählt.',
  'Performance profile': 'Leistungsprofil',
  'Deep scan': 'Tiefenscan',
  'Inside archives': 'In Archiven',
  'ZIP, JAR, APK, Office documents': 'ZIP, JAR, APK, Office-Dokumente',
  'Running programs': 'Laufende Programme',
  'Executables currently in memory': 'Aktuell geladene Programmdateien',
  'Autostart entries': 'Autostart-Einträge',
  'Run keys, services, scheduled tasks': 'Run-Schlüssel, Dienste, geplante Aufgaben',
  'Start scan': 'Scan starten',
  'Quarantine all malware': 'Alle Malware in Quarantäne',
  Quarantined: 'In Quarantäne',
  Ignored: 'Ignoriert',
  Ignore: 'Ignorieren',
  'Executable disguised as a document using a double file extension':
    'Ausführbare Datei tarnt sich mit doppelter Dateiendung als Dokument',
  'File name contains Unicode control characters that disguise the visible extension':
    'Dateiname enthält Unicode-Steuerzeichen, die die sichtbare Dateiendung verfälschen',

  // audit
  'Insecure settings, outdated software and exposed attack surface':
    'Unsichere Einstellungen, veraltete Software und offene Angriffsflächen',
  'Checking …': 'Prüfe …',
  'Check again': 'Erneut prüfen',
  'Check now': 'Jetzt prüfen',
  'System not checked yet': 'System noch nicht geprüft',
  'The check only reads settings, changes nothing and usually takes less than a second.':
    'Die Prüfung liest nur Einstellungen aus, ändert nichts und dauert meist unter einer Sekunde.',
  'Start check': 'Prüfung starten',
  Recommendations: 'Empfehlungen',
  Passed: 'Bestanden',
  'Checked {date} · {ms} ms · {platform}': 'Geprüft {date} · {ms} ms · {platform}',
  'Needs attention ({n})': 'Handlungsbedarf ({n})',
  'Passed ({n})': 'Bestanden ({n})',
  All: 'Alle',
  'Fix:': 'Behebung:',
  'Nothing to do – all good.': 'Nichts zu tun – alles in Ordnung.',
  'Programs that start automatically': 'Programme, die automatisch starten',
  'Show autostart entries': 'Autostart-Einträge anzeigen',
  '{n} entries · {s} suspicious': '{n} Einträge · {s} verdächtig',
  'encoded-powershell': 'verschlüsselte PowerShell',
  'download-execute': 'lädt Code & führt ihn aus',
  'hidden-window': 'verstecktes Fenster',
  lolbin: 'missbraucht Systemprogramm',
  'script-userdir': 'Skript aus Benutzerordner',
  'temp-location': 'startet aus Temp/Downloads',
  'encoded-shell': 'versteckter Shell-Befehl',

  // quarantine
  'Isolated files are stored defused and cannot be executed.':
    'Isolierte Dateien werden entschärft gespeichert und können nicht ausgeführt werden.',
  'Quarantine is empty': 'Quarantäne ist leer',
  'After a scan you can move detected threats here.': 'Gefundene Bedrohungen kannst du nach einem Scan hierher verschieben.',
  'Write the file back to its original location': 'An den ursprünglichen Ort zurückschreiben',
  Restore: 'Wiederherstellen',
  'Sure?': 'Sicher?',
  Delete: 'Löschen',

  // database
  'Up-to-date malware signatures from public threat-intelligence sources':
    'Aktuelle Malware-Signaturen aus öffentlichen Threat-Intelligence-Quellen',
  'Import custom file': 'Eigene Datei importieren',
  'Update now': 'Jetzt aktualisieren',
  'Please wait …': 'Bitte warten …',
  'Update failed': 'Aktualisierung fehlgeschlagen',
  'Total signatures': 'Signaturen gesamt',
  'Last update': 'Stand',
  'Size on disk': 'Größe auf der Platte',
  '≈{size} of it in RAM': '≈{size} davon im RAM',
  Sources: 'Quellen',
  Automatic: 'Automatisch',
  'Community database with more than a million confirmed malware samples. Full dump weekly, new samples from the last 48 hours on every update. Detections show the malware family.':
    'Community-Datenbank mit über einer Million bestätigter Malware-Samples. Vollständiger Export wöchentlich, neue Samples der letzten 48 Stunden bei jeder Aktualisierung. Funde zeigen die Malware-Familie.',
  'Auth-Key configured': 'Auth-Key hinterlegt',
  'Add a free Auth-Key': 'Kostenlosen Auth-Key hinterlegen',
  '– required by abuse.ch for downloads.': '– wird von abuse.ch für Downloads verlangt.',
  'Mirror active': 'Mirror aktiv',
  Optional: 'Optional',
  'Hash signatures of the open-source ClamAV engine. Via a private mirror (e.g. cvdupdate) or by importing main.cvd/daily.cvd.':
    'Hash-Signaturen der Open-Source-Engine ClamAV. Über einen eigenen Mirror (z. B. cvdupdate) oder durch Import von main.cvd/daily.cvd.',
  'Custom lists': 'Eigene Listen',
  Import: 'Import',
  'Import your own hash lists (SHA-256/MD5), MalwareBazaar CSV dumps or ClamAV files (.hdb/.hsb/.cvd).':
    'Eigene Hashlisten (SHA-256/MD5), MalwareBazaar-CSV-Dumps oder ClamAV-Dateien (.hdb/.hsb/.cvd) importieren.',
  'Last import': 'Letzter Import',
  Source: 'Quelle',
  'Import signature file': 'Signaturdatei importieren',
  'MalwareBazaar needs a free Auth-Key': 'MalwareBazaar braucht einen kostenlosen Auth-Key',
  'Since October 2026 abuse.ch only allows downloads with a personal key. Sign in at auth.abuse.ch (e.g. with GitHub), copy the key and paste it in the settings.':
    'Seit Oktober 2026 erlaubt abuse.ch Downloads nur noch mit persönlichem Schlüssel. Bei auth.abuse.ch anmelden (z. B. per GitHub), den Key kopieren und in den Einstellungen einfügen.',
  'Add key': 'Key hinterlegen',

  // settings
  'Performance, data sources, background operation and appearance':
    'Leistung, Datenquellen, Hintergrundbetrieb und Darstellung',
  Save: 'Speichern',
  Scanning: 'Scannen',
  'Default performance profile': 'Standard-Leistungsprofil',
  'Eco is practically unnoticeable, Turbo uses all cores.': 'Eco ist praktisch unbemerkbar, Turbo nutzt alle Kerne.',
  'Maximum file size': 'Maximale Dateigröße',
  'Larger files (e.g. VM images) are skipped.': 'Größere Dateien (z. B. VM-Images) werden übersprungen.',
  Heuristics: 'Heuristiken',
  'Detects masquerading tricks such as "Invoice.pdf.exe" or reversed file extensions.':
    'Erkennt Tarntricks wie „Rechnung.pdf.exe“ oder umgedrehte Dateiendungen.',
  'Look inside archives': 'In Archive hineinschauen',
  'Checks the files inside ZIP, JAR, APK and Office documents (zip-bomb protected).':
    'Prüft die Dateien in ZIP-, JAR-, APK- und Office-Dokumenten (mit Zip-Bomben-Schutz).',
  'Check running programs': 'Laufende Programme prüfen',
  'Quick and full scans also check the executables of all running programs.':
    'Schnell- und Vollscan prüfen zusätzlich die Programmdateien aller laufenden Programme.',
  'Check autostart entries': 'Autostart-Einträge prüfen',
  'Quick and full scans also check everything that starts automatically (run keys, services, tasks).':
    'Schnell- und Vollscan prüfen zusätzlich alles, was automatisch startet (Run-Schlüssel, Dienste, Aufgaben).',
  Exclusions: 'Ausnahmen',
  'These folders are never scanned.': 'Diese Ordner werden nie gescannt.',
  Folder: 'Ordner',
  'Exclude folders from scanning': 'Ordner vom Scan ausschließen',
  'Background & schedule': 'Hintergrund & Zeitplan',
  'Start with Windows': 'Mit Windows starten',
  'Starts minimized to the tray. While in the tray, LTS uses only a few MB of RAM.':
    'Startet minimiert im Infobereich. Dort belegt LTS nur wenige MB Arbeitsspeicher.',
  'Keep running in the tray when closed': 'Beim Schließen im Infobereich weiterlaufen',
  'Needed for scheduled scans and automatic updates. Quit via the tray icon.':
    'Nötig für geplante Scans und automatische Updates. Beenden über das Symbol im Infobereich.',
  'Scheduled scan': 'Geplanter Scan',
  'Runs with the gentle Eco profile; missed scans are caught up.':
    'Läuft im schonenden Eco-Profil; verpasste Scans werden nachgeholt.',
  Off: 'Aus',
  Daily: 'Täglich',
  Weekly: 'Wöchentlich',
  Quick: 'Schnell',
  Full: 'Vollständig',
  'from {h}:00': 'ab {h}:00 Uhr',
  Notifications: 'Benachrichtigungen',
  'Show a notification when a background scan finds something.':
    'Benachrichtigung, wenn ein Hintergrund-Scan etwas findet.',
  'Start automatically after login': 'Nach der Anmeldung automatisch starten',
  'Rule match': 'Regel-Treffer',
  'Installed apps': 'Installierte Apps',
  'Checks the APK of every app you installed against the malware databases and rules.':
    'Prüft die APK jeder installierten App mit den Malware-Datenbanken und Regeln.',
  'All apps & downloads': 'Alle Apps & Downloads',
  'Also system apps and the Downloads folder.': 'Auch System-Apps und den Download-Ordner.',
  Uninstall: 'Deinstallieren',
  'Welcome to LTS': 'Willkommen bei LTS',
  'A few quick steps and LTS is ready. Everything can be changed later in the settings.':
    'Ein paar kurze Schritte und LTS ist startklar. Alles lässt sich später in den Einstellungen ändern.',
  'Malware signatures': 'Malware-Signaturen',
  'LTS uses MalwareBazaar by abuse.ch – over a million known malware samples. abuse.ch requires a free personal key: sign in at auth.abuse.ch (e.g. with GitHub) and copy your Auth-Key.':
    'LTS nutzt MalwareBazaar von abuse.ch – über eine Million bekannte Schadprogramme. abuse.ch verlangt einen kostenlosen persönlichen Schlüssel: bei auth.abuse.ch anmelden (z. B. per GitHub) und den Auth-Key kopieren.',
  'Without a key LTS still works with YARA rules, heuristics and the vulnerability check.':
    'Ohne Key arbeitet LTS trotzdem mit YARA-Regeln, Heuristiken und der Schwachstellenprüfung.',
  Permissions: 'Berechtigungen',
  'So LTS can warn you when a background scan finds something.': 'Damit LTS dich warnen kann, wenn ein Hintergrund-Scan etwas findet.',
  'Background scans': 'Hintergrund-Scans',
  'Exempt LTS from battery optimisation so automatic scans run reliably.':
    'LTS von der Akku-Optimierung ausnehmen, damit automatische Scans zuverlässig laufen.',
  'All files access': 'Zugriff auf alle Dateien',
  'Only needed to also scan the Downloads folder (APK files, documents).':
    'Nur nötig, um auch den Download-Ordner zu prüfen (APK-Dateien, Dokumente).',
  optional: 'optional',
  Granted: 'Erteilt',
  Grant: 'Erteilen',
  'Automatic scans': 'Automatische Scans',
  'LTS checks your apps in the background with the gentle Eco profile and notifies you about findings.':
    'LTS prüft deine Apps im Hintergrund mit dem schonenden Eco-Profil und benachrichtigt dich bei Funden.',
  'LTS scans in the background with the gentle Eco profile and notifies you about findings.':
    'LTS scannt im Hintergrund mit dem schonenden Eco-Profil und benachrichtigt dich bei Funden.',
  'Get started': 'Los geht’s',
  'Background scan of your apps': 'Hintergrund-Scan deiner Apps',
  'Runs with the gentle Eco profile when the battery is not low; signatures are refreshed on Wi-Fi.':
    'Läuft im schonenden Eco-Profil, wenn der Akku nicht schwach ist; Signaturen werden im WLAN aktualisiert.',
  'Welcome screen': 'Begrüßungsbildschirm',
  'Language, abuse.ch key, permissions and automatic scans in one place.':
    'Sprache, abuse.ch-Key, Berechtigungen und automatische Scans an einem Ort.',
  'Show again': 'Erneut anzeigen',
  'Keep Google Play Protect enabled.': 'Lass Google Play Protect aktiv.',
  'LTS checks your apps against threat-intelligence feeds and rules and shows risky settings and permissions. Install apps only from app stores you trust.':
    'LTS prüft deine Apps mit Threat-Intelligence-Feeds und Regeln und zeigt riskante Einstellungen und Berechtigungen. Installiere Apps nur aus App-Stores, denen du vertraust.',
  'YARA checked': 'YARA geprüft',
  'YARA rules': 'YARA-Regeln',
  'patterns, not just hashes': 'Muster statt nur Hashes',
  'Curated YARA rules from many security researchers. They recognise malware families by their patterns – including modified variants that no hash list knows yet.':
    'Kuratierte YARA-Regeln vieler Sicherheitsforscher. Sie erkennen Malware-Familien an ihren Mustern – auch veränderte Varianten, die noch in keiner Hashliste stehen.',
  'List of vulnerabilities that are being actively exploited. Installed programs are checked against it in the vulnerability check.':
    'Liste der Schwachstellen, die aktiv ausgenutzt werden. Installierte Programme werden bei der Schwachstellenprüfung damit abgeglichen.',
  'Import your own hash lists (SHA-256/MD5), MalwareBazaar CSV dumps or ClamAV files (.hdb/.hsb/.cvd). Own YARA rules (.yar) go into the yara folder.':
    'Eigene Hashlisten (SHA-256/MD5), MalwareBazaar-CSV-Dumps oder ClamAV-Dateien (.hdb/.hsb/.cvd) importieren. Eigene YARA-Regeln (.yar) gehören in den Ordner yara.',
  'Recognises malware families by their patterns, also modified variants. Only programs, scripts and documents are checked.':
    'Erkennt Malware-Familien an ihren Mustern, auch veränderte Varianten. Geprüft werden nur Programme, Skripte und Dokumente.',
  'ClamAV patterns': 'ClamAV-Muster',
  'Maximum number of ClamAV pattern signatures used as rules (only with ClamAV files). 10,000 ≈ 35 MB RAM during a scan; 0 = off.':
    'Höchstzahl der ClamAV-Mustersignaturen, die als Regeln genutzt werden (nur mit ClamAV-Dateien). 10.000 ≈ 35 MB RAM während eines Scans; 0 = aus.',
  'Update automatically': 'Automatisch aktualisieren',
  'On start-up, if the signatures are older than 24 hours.': 'Beim Start, wenn die Signaturen älter als 24 Stunden sind.',
  'Free at auth.abuse.ch (e.g. sign in with GitHub). Only ever sent to abuse.ch.':
    'Kostenlos unter auth.abuse.ch (Login z. B. per GitHub). Wird nur an abuse.ch gesendet.',
  'Paste Auth-Key': 'Auth-Key einfügen',
  'ClamAV mirror (optional)': 'ClamAV-Mirror (optional)',
  'URL of a private mirror serving main.cvd and daily.cvd, e.g. from cvdupdate serve.':
    'URL eines eigenen Mirrors mit main.cvd und daily.cvd, z. B. von cvdupdate serve.',
  Updates: 'Updates',
  'Version {v} is available.': 'Version {v} ist verfügbar.',
  'Check failed: {e}': 'Prüfung fehlgeschlagen: {e}',
  "You're running the latest version.": 'Du verwendest die neueste Version.',
  'Checked automatically at start-up and every 6 hours.': 'Wird beim Start und alle 6 Stunden automatisch geprüft.',
  'Installing …': 'Installiere …',
  'Check for updates': 'Nach Updates suchen',
  'Updates come with your system (NixOS).': 'Updates kommen mit dem System (NixOS).',
  'Install updates automatically': 'Updates automatisch installieren',
  'New releases are downloaded, verified by signature and installed – never during a running scan.':
    'Neue Versionen werden heruntergeladen, per Signatur geprüft und installiert – nie während eines Scans.',
  Appearance: 'Darstellung',
  Language: 'Sprache',
  'Follows the system language by default.': 'Folgt standardmäßig der Systemsprache.',
  'System default': 'Systemsprache',
  Animations: 'Animationen',
  'GPU-accelerated and only during active operations. The system setting "reduce animations" is always respected.':
    'GPU-beschleunigt und nur während aktiver Vorgänge. Die Systemeinstellung „Animationen reduzieren“ wird immer beachtet.',
  'Database updated – {n} note(s), tap for details': 'Datenbank aktualisiert – {n} Hinweis(e), für Details tippen',
  'Notes from the last update': 'Hinweise vom letzten Update',
  'Devices in your network': 'Geräte im Netzwerk',
  'Needed for the network check: lets LTS connect to your router and devices to find open services.':
    'Für die Netzwerkprüfung: LTS darf sich mit Router und Geräten verbinden, um offene Dienste zu finden.',
  'Android blocks access to devices in your network. Allow it, then check again.':
    'Android blockiert den Zugriff auf Geräte im Netzwerk. Erlaube ihn und prüfe dann erneut.',
  'Network check': 'Netzwerk-Check',
  'Where does my data go?': 'Wohin gehen meine Daten?',
  Map: 'Karte',
  'Network map': 'Netzwerkkarte',
  Internet: 'Internet',
  'Tap a device for details. Orange = risky services open.': 'Gerät antippen für Details. Orange = riskante Dienste offen.',
  'Phone / tablet': 'Handy / Tablet',
  Printer: 'Drucker',
  Camera: 'Kamera',
  'TV / media': 'TV / Medien',
  'Smart home': 'Smart Home',
  Computer: 'Computer',
  'Server / NAS': 'Server / NAS',
  Device: 'Gerät',
  'Which apps sent and received how much data in the last 24 hours.': 'Welche Apps in den letzten 24 Stunden wie viele Daten gesendet und empfangen haben.',
  'Which programs are connected right now – and to whom.': 'Welche Programme gerade verbunden sind – und mit wem.',
  Refresh: 'Aktualisieren',
  'Usage access needed': 'Nutzungsdatenzugriff nötig',
  'Android only shares the data usage per app with apps that have usage access. Turn it on for LTS in the list that opens.':
    'Android verrät den Datenverbrauch pro App nur Apps mit Nutzungsdatenzugriff. Schalte ihn in der Liste, die sich öffnet, für LTS ein.',
  Sent: 'Gesendet',
  Received: 'Empfangen',
  Apps: 'Apps',
  'mobile data': 'mobil',
  'Mobile data': 'Mobile Daten',
  'No data usage recorded yet.': 'Noch kein Datenverbrauch erfasst.',
  'Android does not let apps see the destinations of other apps – only how much data they use.':
    'Android lässt Apps nicht sehen, wohin andere Apps Daten senden – nur wie viel.',
  Connections: 'Verbindungen',
  Programs: 'Programme',
  'Companies your data goes to': 'Firmen, zu denen deine Daten gehen',
  'Unknown / no name': 'Unbekannt / ohne Namen',
  'Include local network': 'Lokales Netzwerk einbeziehen',
  'Unknown program': 'Unbekanntes Programm',
  'unusual port': 'ungewöhnlicher Port',
  'Local network': 'Lokales Netzwerk',
  'No connections right now.': 'Gerade keine Verbindungen.',
  'Free abuse.ch key missing – only part of the database': 'Kostenloser abuse.ch-Key fehlt – nur Teil-Datenbank',
  'World map of connections': 'Weltkarte der Verbindungen',
  you: 'du',
  'The live world map is available on PC and Linux: Android hides where other apps send their data (only a VPN-based monitor could see it).':
    'Die Live-Weltkarte gibt es am PC und unter Linux: Android verbirgt, wohin andere Apps Daten senden (das könnte nur ein VPN-basierter Monitor sehen).',
  'Location data is missing – it is loaded with the next database update (≈5 MB).': 'Standortdaten fehlen – sie werden mit dem nächsten Datenbank-Update geladen (≈5 MB).',
  'Load now': 'Jetzt laden',
  'Locations: DB-IP.com (CC BY 4.0) · map: Natural Earth': 'Standorte: DB-IP.com (CC BY 4.0) · Karte: Natural Earth',
  'Countries your data goes to': 'Länder, in die deine Daten gehen',
  // about & license
  'About LTS': 'Über LTS',
  'All rights reserved.': 'Alle Rechte vorbehalten.',
  License: 'Lizenz',
  'Open-source licenses': 'Open-Source-Lizenzen',
  'free for private use; changes may be shared if the author is credited. Commercial use only with a separate license by agreement with the author.':
    'kostenlos für private Nutzung; Änderungen dürfen mit Nennung des Urhebers veröffentlicht werden. Kommerzielle Nutzung nur mit gesonderter Lizenz nach Absprache mit dem Urheber.',
  // network check
  Network: 'Netzwerk',
  'Wi-Fi security, devices in your network and their open services': 'WLAN-Sicherheit, Geräte in deinem Netzwerk und ihre offenen Dienste',
  'Looking for devices …': 'Suche Geräte …',
  'Checking services …': 'Prüfe Dienste …',
  'Resolving names …': 'Ermittle Namen …',
  'Reading Wi-Fi details …': 'Lese WLAN-Details …',
  devices: 'Geräte',
  'Only your own network is checked, with short connection attempts – nothing is changed.':
    'Geprüft wird nur das eigene Netz, mit kurzen Verbindungsversuchen – es wird nichts verändert.',
  'Network not checked yet': 'Netzwerk noch nicht geprüft',
  'LTS checks the Wi-Fi encryption, looks for fake twins of your network, lists all devices with their open services and checks the router for Telnet, UPnP and ARP spoofing. Takes about 10–30 seconds.':
    'LTS prüft die WLAN-Verschlüsselung, sucht nach gefälschten Zwillingen deines Netzes, listet alle Geräte mit ihren offenen Diensten auf und prüft den Router auf Telnet, UPnP und ARP-Spoofing. Dauert etwa 10–30 Sekunden.',
  'Only check networks you own or are allowed to test.': 'Prüfe nur Netzwerke, die dir gehören oder die du testen darfst.',
  'Wi-Fi': 'WLAN',
  Open: 'Offen',
  'Hidden network': 'Verstecktes Netz',
  'Channel {n}': 'Kanal {n}',
  'Cable / mobile data': 'Kabel / Mobilfunk',
  'No details': 'Keine Details',
  Router: 'Router',
  'Not connected': 'Nicht verbunden',
  Devices: 'Geräte',
  '{n} addresses checked · {d}': '{n} Adressen geprüft · {d}',
  Allow: 'Erlauben',
  'Findings ({n})': 'Befunde ({n})',
  'Devices ({n})': 'Geräte ({n})',
  'Wi-Fi nearby ({n})': 'WLANs in der Nähe ({n})',
  'Show passed checks': 'Bestandene Prüfungen zeigen',
  'This device': 'Dieses Gerät',
  'Unknown device': 'Unbekanntes Gerät',
  'No open services found': 'Keine offenen Dienste gefunden',
  'No networks found': 'Keine Netze gefunden',
  'A network check is already running': 'Eine Netzwerkprüfung läuft bereits',
  'Location (Wi-Fi check)': 'Standort (WLAN-Prüfung)',
  'Android only shows the Wi-Fi name, its encryption and nearby networks with location access. LTS never stores or sends your location.':
    'Android zeigt WLAN-Name, Verschlüsselung und Netze in der Nähe nur mit Standortzugriff an. LTS speichert oder sendet deinen Standort nie.',
};
