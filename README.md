<div align="center">

<img src="app/src/assets/logo.svg" width="96" alt="LTS logo" />

# LTS – Lightweight Threat Scanner

**Resource-efficient malware and vulnerability scanner for Windows**
*(Linux, macOS, Android and iOS to follow)*

[![CI](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/actions/workflows/ci.yml)

</div>

<p align="center">
  <img src="docs/screenshots/overview.png" width="49%" alt="Overview" />
  <img src="docs/screenshots/scan.png" width="49%" alt="Running scan" />
</p>

## What LTS does

| | |
|---|---|
| 🔍 **Malware scan** | Matches files by SHA-256/MD5 against up-to-date threat-intelligence databases (MalwareBazaar, ClamAV, custom lists) |
| 🛡️ **Vulnerability audit** | Checks 15+ Windows hardening settings, vulnerable software (CVE rules), open ports and the hosts file |
| 🔬 **Deep scan** | Looks inside archives (ZIP, JAR, APK, Office), checks running programs and everything that starts automatically |
| 🎭 **Heuristics** | Detects masquerading tricks such as `Invoice.pdf.exe` or reversed file extensions (RTLO) – also inside archives |
| 🧬 **Persistence check** | Flags autostart entries that use typical malware tricks (encoded PowerShell, `mshta`, programs started from Temp, tampered Winlogon) |
| 📦 **Quarantine** | Detections are stored defused and can be restored at any time |
| 🪶 **Lightweight** | A few MB of RAM, background CPU and disk priority, hash cache for repeat scans |
| 🕒 **Background mode** | Starts with Windows minimized to the tray, scheduled scans, notifications – the UI is unloaded while in the tray |
| 🌍 **English & German** | Follows the system language (switchable in the settings) |
| 🔄 **Self-updating** | The app installs new signed releases automatically; the CLI updates itself with `lts self-update` |
| 🖥️ **Servers & NAS** | Static Linux CLI for Unraid and other x86_64 servers – see [docs/UNRAID.md](docs/UNRAID.md) |

> **LTS complements your antivirus instead of replacing it.** Keep Microsoft Defender enabled. LTS is an on-demand
> second-opinion scanner with its own data sources, and it reveals configuration weaknesses that classic antivirus products don't report.

## Resource usage (measured)

Test system: 4 cores, 86,366 files / 4.8 GB, database with **1 million signatures**

| Scenario | Duration | CPU | RAM |
|---|---|---|---|
| *Balanced* profile, cold disk | 49 s (I/O-bound) | ~20 % of one core | ~2 MB heap + ~4 MB DB |
| *Balanced* profile, files in page cache | 2.4 s (2 GB/s) | 2 cores | ~2 MB heap |
| Second scan (hash cache) | **0.8 s** | – | ~2 MB heap |
| *Turbo* profile | 1.4 s (3.6 GB/s) | all cores | ~2 MB heap |
| System audit | 2 ms | – | < 1 MB |

The CLI binary is ~3 MB, the app's web frontend 37 KB (gzip). While idle, the app runs **no** animations and no background work.

### Why so lightweight?

- **Memory-mapped signature database** – the file is not loaded into RAM; the OS only maps the pages that are needed.
- **Bloom filter** (12 bits/signature) – over 99 % of clean files are answered without touching the hash tables.
- **Interpolation search** – hashes are uniformly distributed, so a lookup needs 1–2 instead of ~20 memory accesses.
- **Hash cache** – unchanged large files are not read again. The *hash* is cached, not the verdict, so new signatures still apply immediately.
- **Background priority** – Windows `THREAD_MODE_BACKGROUND_BEGIN` (CPU + I/O), Linux `nice 19` + `ioprio idle`, macOS `PRIO_DARWIN_BG`.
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
| Custom lists | any SHA-256/MD5 hash lists (`.txt`, `.sha256`, `.md5`, `.zip`) |

## Installation

### Windows

Download **`LTS_<version>_x64-setup.exe`** from the [latest release](https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest)
and run it (per-user install, no admin rights needed). An `.msi` is available as well.

The app then keeps itself up to date: it checks for new releases at start-up and every 6 hours and installs
them automatically (can be turned off under *Settings → Updates*). Updates are only installed if their
signature matches the key embedded in the app.

> The installer isn't code-signed yet, so Windows SmartScreen shows a warning on first launch:
> *More info → Run anyway*.

### Unraid / Linux servers

```bash
wget -O lts https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest/download/lts-linux-x86_64
chmod +x lts && ./lts update && ./lts scan /mnt/user/downloads
```

Full guide incl. scheduled scans with notifications: **[docs/UNRAID.md](docs/UNRAID.md)**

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
lts scan [PATHS] [--full] [--deep | --archives --processes --autostart]
         [--profile eco|balanced|turbo] [--quarantine] [--json]
lts audit [--json]
lts autostart [--json]
lts update [--full]
lts db info | import <FILES> | rebuild
lts quarantine list | restore <ID> | delete <ID>
lts config show | set <KEY> <VALUE> | add-exclude <PATH> | remove-exclude <PATH>
lts self-update [--check]
```

Settings are shared with the desktop app. Set `LTS_DATA_DIR` to store databases and settings elsewhere.
`HTTPS_PROXY` is honoured for downloads.

Exit codes: `0` clean, `1` malware or vulnerability found, `2` error – suitable for scripts and scheduled tasks.
Detection can be tested safely with the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).

## Architecture

```text
crates/lts-core   scan engine (Rust): db · import · scanner · cache · audit · quarantine · update
crates/lts-cli    command-line tool `lts`
app/              desktop app: Tauri 2 (Rust) + Svelte 5
  src-tauri/      commands & events → lts-core
  src/            UI (views, design system, mock backend)
```

Tauri uses the operating system's WebView instead of bundling Chromium (Electron), which typically saves 100–200 MB of RAM.

## Limitations (honestly)

- **Hash-based detection only finds known files.** Changing a single byte produces a new hash. Real-time protection with behavioural analysis (Defender) protects much better against new or polymorphic malware.
- **No real-time protection** – LTS scans on demand. This is intentional: two real-time scanners at once cause conflicts.
- Without administrator rights, protected system folders are skipped.
- The installer is not code-signed (yet) → Windows SmartScreen warns on first launch.

## Roadmap

- [x] Windows: scan engine, audit, quarantine, desktop app
- [x] Linux audit (SSH, firewall, ASLR, updates, …) in the engine
- [x] Automatic, signed app updates & CLI self-update
- [x] Static Linux CLI (Unraid)
- [ ] YARA rules (via `yara-x`) for pattern-based instead of hash-only detection
- [ ] ClamAV pattern signatures (`.ndb`/`.ldb`)
- [x] Scheduled scans, tray icon, start with Windows
- [x] Deep scan: archives, running programs, autostart entries
- [x] English & German UI
- [ ] Matching installed software against NVD / CISA KEV
- [ ] Linux and macOS app (the engine already runs there)
- [ ] Android (app/APK checks, permission audit)
- [ ] iOS (configuration audit – iOS doesn't allow file scanning)

## Releasing

See [docs/RELEASING.md](docs/RELEASING.md).

## License

Not decided yet.
