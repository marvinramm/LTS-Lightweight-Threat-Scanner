<div align="center">

<img src="app/src/assets/logo.svg" width="96" alt="LTS Logo" />

# LTS – Lightweight Threat Scanner

**Ressourcenschonender Malware- und Schwachstellenscanner für Windows**
*(Linux, macOS, Android und iOS folgen)*

</div>

<p align="center">
  <img src="docs/screenshots/uebersicht.png" width="49%" alt="Übersicht" />
  <img src="docs/screenshots/scan.png" width="49%" alt="Laufender Scan" />
</p>

## Was LTS macht

| | |
|---|---|
| 🔍 **Malware-Scan** | Gleicht Dateien per SHA-256/MD5 mit aktuellen Threat-Intelligence-Datenbanken ab (MalwareBazaar, ClamAV, eigene Listen) |
| 🛡️ **Schwachstellen-Audit** | Prüft über 15 Windows-Härtungseinstellungen, verwundbare Software (CVE-Regeln), offene Ports und die hosts-Datei |
| 🎭 **Heuristiken** | Erkennt Tarntricks wie `Rechnung.pdf.exe` oder umgedrehte Dateiendungen (RTLO) |
| 📦 **Quarantäne** | Funde werden entschärft gespeichert und lassen sich jederzeit wiederherstellen |
| 🪶 **Sparsam** | Wenige MB RAM, Hintergrund-Priorität für CPU und Festplatte, Hash-Cache für Folgescans |

> **LTS ergänzt deinen Virenschutz, statt ihn zu ersetzen.** Lass Microsoft Defender aktiv. LTS ist ein On-Demand-Zweitscanner
> mit eigenen Datenquellen und zeigt Konfigurationsschwächen, die klassische Virenscanner nicht melden.

## Ressourcenverbrauch (gemessen)

Testsystem: 4 Kerne, 86 366 Dateien / 4,8 GB, Datenbank mit **1 Mio. Signaturen**

| Szenario | Dauer | CPU | RAM |
|---|---|---|---|
| Profil *Ausgewogen*, Festplatte kalt | 49 s (I/O-gebunden) | ~20 % eines Kerns | ~2 MB Heap + ~4 MB DB |
| Profil *Ausgewogen*, Dateien im Cache | 2,4 s (2 GB/s) | 2 Kerne | ~2 MB Heap |
| Zweiter Scan (Hash-Cache) | **0,8 s** | – | ~2 MB Heap |
| Profil *Turbo* | 1,4 s (3,6 GB/s) | alle Kerne | ~2 MB Heap |
| System-Audit | 2 ms | – | < 1 MB |

Die CLI ist ~3 MB groß, das Web-Frontend der App 37 KB (gzip). Im Leerlauf laufen in der App **keine** Animationen und keine Hintergrundarbeit.

### Warum so sparsam?

- **Memory-mapped Signaturdatenbank** – die Datei wird nicht in den RAM geladen; das Betriebssystem blendet nur benötigte Seiten ein.
- **Bloom-Filter** (12 Bit/Signatur) – über 99 % der sauberen Dateien werden beantwortet, ohne die Hash-Tabellen anzufassen.
- **Interpolationssuche** – Hashes sind gleichverteilt, daher 1–2 statt ~20 Speicherzugriffe pro Lookup.
- **Hash-Cache** – unveränderte große Dateien werden nicht erneut gelesen. Gespeichert wird der *Hash*, nicht das Ergebnis – neue Signaturen greifen trotzdem sofort.
- **Hintergrund-Priorität** – Windows `THREAD_MODE_BACKGROUND_BEGIN` (CPU + I/O), Linux `nice 19` + `ioprio idle`, macOS `PRIO_DARWIN_BG`.
- **Konstanter Speicher** – begrenzte Arbeitswarteschlange und ein 256-KB-Puffer pro Thread, egal wie viele Dateien.
- **Gedrosselte UI-Events** – höchstens 4 Fortschrittsmeldungen pro Sekunde; Animationen nur über `transform`/`opacity` (GPU).

## Schwachstellen-Prüfungen (Windows)

<img src="docs/screenshots/audit.png" width="60%" align="right" alt="Audit" />

- Windows-Version & Supportende
- Defender-Echtzeitschutz, SmartScreen, Ransomware-Schutz
- Firewall (alle Profile)
- UAC-Stufe & sicherer Desktop
- Secure Boot, LSA-Schutz, WDigest
- SMBv1, Remotedesktop/NLA, LLMNR
- Auto-Login mit Klartext-Passwort
- AutoRun-Richtlinie
- Verwundbare Software (z. B. WinRAR, 7-Zip, PuTTY – [`rules/software.json`](crates/lts-core/rules/software.json))
- Offene, riskante Ports & manipulierte hosts-Datei

Alle Prüfungen lesen nur – es wird nichts verändert, keine PowerShell gestartet.

<br clear="right" />

## Datenquellen

| Quelle | Einbindung |
|---|---|
| [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch) | automatisch: Vollexport wöchentlich, neue Samples (48 h) bei jedem Update. Benötigt einen kostenlosen **Auth-Key** von [auth.abuse.ch](https://auth.abuse.ch), einzutragen unter *Einstellungen*. |
| [ClamAV](https://www.clamav.net) | Import von `main.cvd`/`daily.cvd`/`.hdb`/`.hsb` oder über einen eigenen Mirror (z. B. [`cvdupdate`](https://github.com/Cisco-Talos/cvdupdate)). Die offiziellen ClamAV-Server erlauben keine Fremd-Clients. |
| Eigene Listen | beliebige SHA-256/MD5-Hashlisten (`.txt`, `.sha256`, `.md5`, `.zip`) |

## Installation

Fertige Installer gibt es unter **Releases** (sobald ein Tag `v*` gesetzt ist, baut GitHub Actions automatisch `.msi` und `-setup.exe`).

### Selbst bauen (Windows)

Voraussetzungen: [Rust](https://rustup.rs), [Node.js 22+](https://nodejs.org), *Visual Studio Build Tools* mit „Desktopentwicklung mit C++“. WebView2 ist in Windows 10/11 bereits enthalten.

```powershell
git clone https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner
cd LTS-Lightweight-Threat-Scanner\app
npm install
npx tauri dev      # Entwicklungsmodus
npx tauri build    # Installer in target\release\bundle\
```

Oberfläche ohne Backend im Browser ansehen: `VITE_MOCK=1 npm run dev`

## Kommandozeile

```text
lts scan [PFADE] [--full] [--profile eco|balanced|turbo] [--quarantine] [--json]
lts audit [--json]
lts update [--full]
lts db info | import <DATEIEN> | rebuild
lts quarantine list | restore <ID> | delete <ID>
```

Exit-Codes: `0` sauber, `1` Malware bzw. Schwachstelle gefunden, `2` Fehler – geeignet für Skripte und geplante Aufgaben.
Testen lässt sich die Erkennung gefahrlos mit der [EICAR-Testdatei](https://www.eicar.org/download-anti-malware-testfile/).

## Architektur

```text
crates/lts-core   Scan-Engine (Rust): db · import · scanner · cache · audit · quarantine · update
crates/lts-cli    Kommandozeile `lts`
app/              Desktop-App: Tauri 2 (Rust) + Svelte 5
  src-tauri/      Commands & Events → lts-core
  src/            Oberfläche (Ansichten, Design-System, Mock-Backend)
```

Tauri nutzt die WebView des Betriebssystems statt eines mitgelieferten Chromium (Electron) – das spart typischerweise 100–200 MB RAM.

## Grenzen (ehrlich)

- **Hash-basierte Erkennung findet nur bekannte Dateien.** Schon ein verändertes Byte ergibt einen neuen Hash. Gegen neue oder polymorphe Malware schützt der Echtzeitschutz mit Verhaltensanalyse (Defender) deutlich besser.
- **Kein Echtzeitschutz** – LTS scannt auf Abruf. Das ist gewollt: zwei Echtzeit-Scanner gleichzeitig verursachen Konflikte.
- Ohne Administratorrechte werden geschützte Systemordner übersprungen.
- Der Installer ist (noch) nicht code-signiert → Windows SmartScreen warnt beim ersten Start.

## Roadmap

- [x] Windows: Scan-Engine, Audit, Quarantäne, Desktop-App
- [x] Linux-Audit (SSH, Firewall, ASLR, Updates, …) in der Engine
- [ ] YARA-Regeln (über `yara-x`) für Muster- statt nur Hash-Erkennung
- [ ] ClamAV-Mustersignaturen (`.ndb`/`.ldb`)
- [ ] Geplante Scans & Tray-Icon
- [ ] Abgleich installierter Software mit NVD / CISA KEV
- [ ] Linux- und macOS-App (Engine läuft bereits)
- [ ] Android (App-/APK-Prüfung, Berechtigungs-Audit)
- [ ] iOS (Konfigurations-Audit – Datei-Scans erlaubt iOS nicht)

## Lizenz

Noch nicht festgelegt.
