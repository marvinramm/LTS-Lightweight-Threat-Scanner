# Running LTS on Unraid

The `lts-linux-x86_64` release binary is **statically linked** (~3 MB, no dependencies), so it runs on Unraid
(and any other x86_64 Linux) as-is – no Docker container, no plugin and no compiler needed.

> Unraid's root file system lives in RAM and `/boot` (the flash drive) doesn't allow executables.
> Keep the binary and its data on a share, e.g. `/mnt/user/appdata/lts`.

## 1. Install

Open a terminal (Unraid web UI → *Terminal* icon) and run:

```bash
mkdir -p /mnt/user/appdata/lts && cd /mnt/user/appdata/lts
wget -O lts https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest/download/lts-linux-x86_64
chmod +x lts
./lts --version
```

## 2. Configure

All settings and databases live in `LTS_DATA_DIR`. Point it at the share so they survive reboots:

```bash
export LTS_DATA_DIR=/mnt/user/appdata/lts/data
./lts config set abuse-ch-auth-key YOUR_KEY      # free at https://auth.abuse.ch
./lts config set profile eco                     # gentle on the array
./lts config add-exclude /mnt/user/appdata       # optional: skip container data
./lts config show
```

## 3. Download signatures & scan

```bash
./lts update                                    # MalwareBazaar (~1 M signatures)
./lts scan /mnt/user/downloads /mnt/user/isos   # scan specific shares
./lts scan /mnt/user --profile eco              # or everything
./lts scan /mnt/user/downloads --archives        # also look inside ZIP/JAR/APK files
./lts autostart                                 # what starts automatically (cron, systemd)
./lts audit                                     # hardening check of the host
```

Exit codes: `0` = clean, `1` = malware found, `2` = error.

**Tips**

- Scanning `/mnt/user` reads every disk and **spins up the whole array**. Prefer the shares where new files arrive
  (downloads, uploads, ISOs, SMB shares used by Windows clients).
- Files larger than 512 MB (videos, VM images) are skipped by default – change with
  `./lts config set max-file-size-mb 2048`.
- Repeat scans are fast: unchanged files ≥ 128 KB are not read again thanks to the hash cache.
- `./lts audit` uses the generic Linux checks. On Unraid some findings are expected by design
  (e.g. "no firewall detected", everything runs as root) – treat them as information, not as errors.

## 4. Automate with the *User Scripts* plugin

Install **User Scripts** (Community Applications), add a new script, paste the following and schedule it
(e.g. *Custom* → `0 3 * * 0` for Sundays at 03:00):

```bash
#!/bin/bash
LTS=/mnt/user/appdata/lts/lts
export LTS_DATA_DIR=/mnt/user/appdata/lts/data
SHARES="/mnt/user/downloads /mnt/user/isos"

$LTS self-update                 # keep the binary itself up to date
$LTS update || echo "signature update failed"

OUT=$($LTS scan $SHARES --profile eco 2>&1)
RC=$?
echo "$OUT" | tail -n 1

if [ $RC -eq 1 ]; then
  /usr/local/emhttp/webGui/scripts/notify -i alert -s "LTS: malware found" \
    -d "$(echo "$OUT" | grep '\[MALWARE\]' | head -n 5)"
elif [ $RC -ne 0 ]; then
  /usr/local/emhttp/webGui/scripts/notify -i warning -s "LTS scan failed" -d "$(echo "$OUT" | tail -n 3)"
fi
```

Add `--quarantine` to the scan command to move detections into `$LTS_DATA_DIR/quarantine` automatically
(`./lts quarantine list | restore <ID> | delete <ID>`).

## Alternative: Docker

```bash
docker run --rm -v /mnt/user/appdata/lts:/data -e LTS_ABUSE_CH_AUTH_KEY=YOUR_KEY ghcr.io/marvinramm/lts update
docker run --rm -v /mnt/user/appdata/lts:/data -v /mnt/user/downloads:/scan:ro ghcr.io/marvinramm/lts
```

Instead of the Unraid notify script you can also use the built-in webhooks, e.g.
`--webhook https://ntfy.sh/my-topic --webhook-format ntfy` – see [SERVER.md](SERVER.md).

## Updating

`./lts self-update` downloads the latest release from GitHub, verifies its SHA-256 checksum and replaces the
binary in place. `./lts self-update --check` only reports whether a newer version exists.
