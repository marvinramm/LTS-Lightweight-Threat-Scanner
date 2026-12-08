<div align="center">

<img src="app/src/assets/logo.svg" width="96" alt="LTS logo" />

# LTS – Lightweight Threat Scanner

**Resource-efficient malware and vulnerability scanner**
Windows · Linux · Android · servers & NAS

[![CI](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/marvinramm/LTS-Lightweight-Threat-Scanner)](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest)
[![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE.md)

**[⬇ Download](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest)** · [Server & NAS](docs/SERVER.md) · [Unraid](docs/UNRAID.md) · [Security policy](SECURITY.md)

</div>

<p align="center">
  <img src="docs/screenshots/hero.png" width="100%" alt="LTS on the desktop (live world map) and on Android (network map)" />
</p>

## What LTS does

| | |
|---|---|
| 🔍 **Malware scan** | Matches files by SHA-256/MD5 against up-to-date threat-intelligence databases (MalwareBazaar, ClamAV, custom lists) |
| 🧩 **YARA rules** | Recognises malware families by their patterns – also modified variants no hash list knows yet (YARA Forge, own rules, ClamAV patterns) |
| 🛡️ **Vulnerability audit** | Checks 15+ Windows hardening settings, installed software against actively exploited vulnerabilities (CISA KEV) and CVE rules, open ports and the hosts file |
| 📶 **Network & Wi-Fi check** | Wi-Fi encryption (open/WEP/WPA/WPA2/WPA3), "evil twin" networks with your Wi-Fi's name, open networks nearby, every device in your network with its open services (Telnet, FTP, unprotected databases, VNC/RDP, cameras, MQTT), router weaknesses (Telnet, UPnP, HTTP-only admin page) and signs of ARP spoofing |
| 🗺️ **Network map & data flows** | Map of all devices in your network; *where does my data go?* – a live world map of the countries your computer talks to, connections per program with host name, company and country (desktop), data usage per app (Android) |
| 📱 **Android** | Checks the APK of every installed app, flags banking-trojan patterns (sideloaded apps reading SMS, accessibility abuse, device admins) and device security (patch level, screen lock, encryption, USB debugging) |
| 🔬 **Deep scan** | Looks inside archives (ZIP, JAR, APK, Office), checks running programs and everything that starts automatically |
| 🎭 **Heuristics** | Detects masquerading tricks such as `Invoice.pdf.exe` or reversed file extensions (RTLO) – also inside archives |
| 🧬 **Persistence check** | Flags autostart entries that use typical malware tricks (encoded PowerShell, `mshta`, programs started from Temp, tampered Winlogon) |
| 📦 **Quarantine** | Detections are stored defused and can be restored at any time |
| 🪶 **Lightweight** | A few MB of RAM, background CPU and disk priority, hash cache for repeat scans |
| 🕒 **Background mode** | Starts with Windows minimized to the tray, scheduled scans, notifications – the UI is unloaded while in the tray |
| 🌍 **English & German** | Follows the system language (switchable in the settings) |
| 🔄 **Self-updating** | The app installs new signed releases automatically; the CLI updates itself with `lts self-update` |
| 🖥️ **Servers & NAS** | Static Linux CLI and ~5 MB Docker image with webhooks (ntfy, Gotify, Discord, Slack), Prometheus metrics and systemd timers – see [docs/SERVER.md](docs/SERVER.md) and [docs/UNRAID.md](docs/UNRAID.md) |

> **LTS complements your antivirus instead of replacing it.** Keep Microsoft Defender / Google Play Protect enabled. LTS is an on-demand
> second-opinion scanner with its own data sources, and it reveals configuration weaknesses that classic antivirus products don't report.

## Screenshots

<p align="center">
  <img src="docs/screenshots/overview.png" width="49%" alt="Overview with security score" />
  <img src="docs/screenshots/scan.png" width="49%" alt="Running scan" />
</p>
<p align="center">
  <img src="docs/screenshots/network-map.png" width="49%" alt="Map of the devices in the local network" />
  <img src="docs/screenshots/world-map.png" width="49%" alt="Live world map: where does my data go?" />
</p>
<p align="center">
  <img src="docs/screenshots/android.png" width="100%" alt="Android app: overview, app scan, network map, data usage per app" />
</p>

Screenshots are generated from the real UI with demo data: `scripts/screenshots.sh`.

## Resource usage (measured)

Test system: 4 cores, 86,366 files / 4.8 GB, database with **1 million signatures**

| Scenario | Duration | CPU | RAM |
|---|---|---|---|
| *Balanced* profile, cold disk | 49 s (I/O-bound) | ~20 % of one core | ~2 MB heap + ~4 MB DB |
| *Balanced* profile, files in page cache | 2.4 s (2 GB/s) | 2 cores | ~2 MB heap |
| Second scan (hash cache) | **0.8 s** | – | ~2 MB heap |
| *Turbo* profile | 1.4 s (3.6 GB/s) | all cores | ~2 MB heap |
| System audit | 2 ms | – | < 1 MB |
| 3,000 YARA rules (compile) | 0.06 s | – | +9 MB, only during a scan |

The CLI binary is ~3 MB, the app's web frontend 37 KB (gzip). While idle, the app runs **no** animations and no background work.

### Why so lightweight?

- **Memory-mapped signature database** – the file is not loaded into RAM; the OS only maps the pages that are needed.
- **Bloom filter** (12 bits/signature) – over 99 % of clean files are answered without touching the hash tables.
- **Interpolation search** – hashes are uniformly distributed, so a lookup needs 1–2 instead of ~20 memory accesses.
- **Hash cache** – unchanged large files are not read again. The *hash* is cached, not the verdict, so new signatures still apply immediately.
- **Background priority** – Windows `THREAD_MODE_BACKGROUND_BEGIN` (CPU + I/O), Linux `nice 19` + `ioprio idle`.
- **YARA only where it matters** – programs, scripts and documents; each file is read once for hashing *and* matching, and "clean" verdicts are cached per rule set. Rules are compiled per scan and dropped afterwards.
- **Constant memory** – a bounded work queue and one 256 KB buffer per thread, no matter how many files.
- **Throttled UI events** – at most 4 progress updates per second; animations only use `transform`/`opacity` (GPU).

## Vulnerability checks (Windows)

<img src="docs/screenshots/audit.png" width="60%" align="right" alt="Audit" />

- Windows version & end of support
- Defender real-time protection, SmartScreen, ransomware protection
- Firewall (all profiles)
- UAC level & secure desktop
- Secure Boot, LSA protection, WDigest
- SMBv1, Remote Desktop/NLA, LLMNR
- Automatic sign-in with plain-text password
- AutoRun policy
- Vulnerable software (e.g. WinRAR, 7-Zip, PuTTY – [`rules/software.json`](crates/lts-core/rules/software.json))
- Risky open ports & tampered hosts file

All checks are read-only – nothing is changed, and no PowerShell is spawned.

<br clear="right" />

## Data sources

| Source | Integration |
|---|---|
| [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch) | automatic: full SHA-256 dump weekly, the last 48 hours (with malware family names) on every update, accumulated locally. **Requires a free Auth-Key** from [auth.abuse.ch](https://auth.abuse.ch) – since October 2026 abuse.ch serves exports only with a key (the old keyless URLs return HTTP 410). Enter it under *Settings* or `lts config set abuse-ch-auth-key <KEY>`. Note the abuse.ch terms of use. |
| [ClamAV](https://www.clamav.net) | import `main.cvd`/`daily.cvd`/`.hdb`/`.hsb`, or use a private mirror (e.g. [`cvdupdate`](https://github.com/Cisco-Talos/cvdupdate)). The official ClamAV servers don't allow third-party clients. |
| [YARA Forge](https://yarahq.github.io/) | automatic, weekly: the curated "core" rule package (low false-positive rate) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | automatic, daily: vulnerabilities exploited in the wild, matched against installed programs |
| ClamAV patterns | `.ndb`/`.ldb` signatures (also inside `.cvd`) are translated to YARA – capped at 10,000 by default (~35 MB RAM during a scan) |
| Custom lists & rules | SHA-256/MD5 hash lists (`.txt`, `.sha256`, `.md5`, `.csv`, `.zip`) and your own YARA rules in `<data>/yara/*.yar` |

## Installation

### Windows

Download **`LTS_<version>_x64-setup.exe`** from the [latest release](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest)
and run it (per-user install, no admin rights needed).

The app then keeps itself up to date: it checks for new releases at start-up and every 6 hours and installs
them automatically (can be turned off under *Settings → Updates*). Updates are only installed if their
signature matches the key embedded in the app.

> The installer isn't code-signed yet, so Windows SmartScreen shows a warning on first launch:
> *More info → Run anyway*.

### Linux desktop

`LTS_<version>_amd64.AppImage` (any distribution) or `LTS_<version>_amd64.deb` (Debian/Ubuntu) from the latest release –
with tray icon, autostart, scheduled scans and automatic updates (AppImage).

### Android

Install `LTS_<version>_android-arm64.apk` from the latest release (allow installing from your browser/file manager once).
LTS needs to see all installed apps to check them; nothing leaves the device except the signature downloads.
On first start a welcome screen asks for the optional permissions (notifications, background scans, Downloads access).
The automatic background scan (daily/weekly, WorkManager) checks all your apps with the Eco profile even when LTS is closed,
refreshes the signatures on Wi-Fi and notifies you about findings.

### Servers, NAS, Unraid

```bash
wget -O lts https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest/download/lts-linux-x86_64
chmod +x lts && ./lts update && ./lts scan /srv --deep
```

or `docker run --rm -v /srv:/scan:ro -v lts-data:/data ghcr.io/marvinramm/lts` – see **[docs/SERVER.md](docs/SERVER.md)** and **[docs/UNRAID.md](docs/UNRAID.md)**.

### Building it yourself (Windows)

Requirements: [Rust](https://rustup.rs), [Node.js 22+](https://nodejs.org), *Visual Studio Build Tools* with "Desktop development with C++". WebView2 ships with Windows 10/11.

```powershell
git clone https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner
cd LTS-Lightweight-Threat-Scanner\app
npm install
npx tauri dev      # development mode
npx tauri build    # installers in target\release\bundle\
```

Preview the UI in a browser without the backend: `VITE_MOCK=1 npm run dev`

## Command line

```text
lts scan [PATHS] [--full] [--deep | --archives --processes --autostart] [--no-yara]
         [--profile eco|balanced|turbo] [--one-file-system] [--exclude PATH] [--max-size MB]
         [--quarantine] [--quiet] [--report FILE] [--webhook URL --webhook-format ntfy|gotify|discord|slack|generic]
lts audit [--json]
lts netscan [--json]          # Wi-Fi & local network check (alias: lts wifi)
lts connections [--lan]       # where does my data go: connections per program, host and company
lts autostart [--json]
lts update [--full] [--if-older-than HOURS]
lts status [--json | --prometheus]
lts systemd [PATHS] [--on-calendar daily] [--install]
lts db info | import <FILES> | rebuild
lts quarantine list | restore <ID> | delete <ID>
lts config show | set <KEY> <VALUE> | add-exclude <PATH> | remove-exclude <PATH>
lts self-update [--check]
```

Settings are shared with the desktop app. Set `LTS_DATA_DIR` to store databases and settings elsewhere.
`HTTPS_PROXY`/`NO_PROXY` are honoured.

Exit codes: `0` clean, `1` malware or vulnerability found, `2` error – suitable for scripts and scheduled tasks.
Detection can be tested safely with the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).

## Architecture

```text
crates/lts-core                    scan engine (Rust): db · yara · clamav · scanner · cache · audit · quarantine · update
crates/lts-cli                     command-line tool `lts` (servers: webhooks, Prometheus, systemd)
crates/tauri-plugin-android-guard  Android APIs (Kotlin): installed apps, permissions, device state
app/                               app for Windows, Linux and Android: Tauri 2 (Rust) + Svelte 5
  src-tauri/                       commands & events → lts-core
  src/                             UI (views, design system, i18n, mock backend)
```

Tauri uses the operating system's WebView instead of bundling Chromium (Electron), which typically saves 100–200 MB of RAM.

## Limitations (honestly)

- **Signatures and rules only find what is already known.** YARA rules catch variants of known families, but genuinely new malware is better handled by real-time protection with behavioural analysis (Defender, Play Protect).
- **CISA KEV has no version ranges** – a listed program may already be patched; the audit therefore only *warns*.
- **Android:** apps can't remove other apps silently – LTS opens the system uninstall dialog. Scanning the Downloads folder needs the storage permission.
- **Network check:** only the own subnet (at most a /24) is scanned with short TCP connection attempts – no raw packets, no admin rights. Devices that block every port may only show up via the ARP table. Scan only networks you own or are allowed to test. On Android, Wi-Fi names and nearby networks need location access (Android's rule), and the ARP table is not readable there, so the ARP spoofing check is desktop-only.
- **No real-time protection** – LTS scans on demand. This is intentional: two real-time scanners at once cause conflicts.
- Without administrator rights, protected system folders are skipped.
- The installer is not code-signed (yet) → Windows SmartScreen warns on first launch.

## Roadmap

- [x] Windows: scan engine, audit, quarantine, desktop app
- [x] Linux: desktop app (AppImage/.deb) and audit (SSH, firewall, ASLR, updates, …)
- [x] Android: APK scan of installed apps, permission and device audit, background auto-scan, welcome screen
- [x] Automatic, signed app updates & CLI self-update
- [x] Server CLI: static binary, Docker image, webhooks, Prometheus, systemd timers
- [x] YARA rules (boreal) and ClamAV pattern signatures (`.ndb`/`.ldb`)
- [x] Installed software vs. CISA Known Exploited Vulnerabilities
- [x] Network & Wi-Fi check (encryption, evil twins, devices and services, router, ARP spoofing)
- [x] Scheduled scans, tray icon, start with the system
- [x] Deep scan: archives, running programs, autostart entries
- [x] English & German UI
- [ ] NVD version-range matching (needs reliable CPE mapping of installed programs)

## Releasing

See [docs/RELEASING.md](docs/RELEASING.md).

## License

LTS is **source-available** under the [PolyForm Noncommercial License 1.0.0](LICENSE.md).

| | |
|---|---|
| ✅ Private use, study and hobby projects | free |
| ✅ Modifying and redistributing it for noncommercial purposes | free, as long as the license and the `Required Notice:` lines (credit to the original author) are kept |
| ✅ Use by noncommercial organizations (schools, charities, public institutions) | free |
| 💼 **Commercial use** (use in or by companies, selling, paid services) | **only with a prior agreement**, e.g. a license fee or revenue share. See [COMMERCIAL.md](COMMERCIAL.md) |

Copyright © 2026 Marvin Ramm

Third-party data: IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0, downloaded at runtime);
world map from [Natural Earth](https://www.naturalearthdata.com) (public domain).
