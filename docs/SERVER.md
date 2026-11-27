# LTS on servers

The `lts` CLI is built for unattended use: a single static binary (Linux) or a ~5 MB Docker image,
background CPU/I/O priority, a hash cache for fast repeat scans, exit codes, JSON reports,
webhooks and Prometheus metrics.

## Install

```bash
sudo wget -O /usr/local/bin/lts https://github.com/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest/download/lts-linux-x86_64
sudo chmod +x /usr/local/bin/lts
sudo lts config set abuse-ch-auth-key YOUR_KEY   # free at auth.abuse.ch
sudo lts update                                  # MalwareBazaar, YARA Forge, CISA KEV
```

Keep it current with `lts self-update` (checksum-verified).

## Scheduled scans with systemd

```bash
sudo lts systemd /srv /home --on-calendar "Sun 03:00" --extra "--deep --webhook https://ntfy.sh/my-topic --webhook-format ntfy" --install
systemctl list-timers lts-scan.timer
```

The generated service refreshes the signatures if they are older than 12 h, scans with the Eco profile
(`nice 19`, idle I/O class), stays on one file system and runs sandboxed (`ProtectSystem=strict`).
Without `--install` the units are only printed.

## Docker

```bash
docker volume create lts-data
docker run --rm -v lts-data:/data -e LTS_ABUSE_CH_AUTH_KEY=YOUR_KEY ghcr.io/marvinramm/lts update
docker run --rm -v lts-data:/data -v /srv:/scan:ro ghcr.io/marvinramm/lts           # default: scan /scan
docker run --rm -v lts-data:/data -v /srv:/scan:ro -e LTS_WEBHOOK=https://ntfy.sh/topic -e LTS_WEBHOOK_FORMAT=ntfy \
  ghcr.io/marvinramm/lts scan /scan --deep --quiet
```

The image contains only the binary and CA certificates (no shell). Mount the data to scan **read-only**.

## Notifications

| Service | `--webhook-format` | URL |
|---|---|---|
| ntfy | `ntfy` | `https://ntfy.sh/<topic>` or your own server |
| Gotify | `gotify` | `https://gotify.example/message?token=<app token>` |
| Discord | `discord` | channel webhook URL |
| Slack / Mattermost | `slack` | incoming webhook URL |
| anything else | `generic` | receives JSON: title, message, host, alarm, full summary |

By default a message is only sent when something was found (`--notify always` for every scan).
`NO_PROXY` is honoured, so webhooks in the LAN don't go through a corporate proxy.

## Monitoring

```bash
lts status                       # human-readable
lts status --json                # for scripts
lts status --prometheus > /var/lib/node_exporter/textfile/lts.prom
```

Metrics: `lts_signatures`, `lts_database_age_seconds`, `lts_yara_rules`, `lts_last_scan_timestamp_seconds`,
`lts_last_scan_duration_seconds`, `lts_last_scan_files`, `lts_last_scan_detections`, `lts_last_scan_malware`.

## Network check

```bash
lts netscan            # Wi-Fi (nmcli), devices in the own /24 with open services, router, ARP spoofing
lts netscan --json     # for scripts; exit code 1 if something critical was found
```

Only the server's own subnet is probed (short TCP connects, no raw packets). Run it only in networks you
operate.

## Useful options

| Option | Purpose |
|---|---|
| `--one-file-system` / `-x` | don't cross into other mounts (NFS/SMB shares, container mounts) |
| `--exclude PATH` | skip a path (repeatable); Docker overlay layers are skipped by default |
| `--max-size MB` | skip big files (default 512 MB) |
| `--deep` | look into archives, check running programs and autostart targets (cron, systemd) |
| `--no-yara` | hash signatures only (lowest CPU use) |
| `--report FILE` | write the JSON summary to a file |
| `--quiet` | only detections and the final line; progress is logged once per minute otherwise |
| `--quarantine` | move detections to `$LTS_DATA_DIR/quarantine` |

Exit codes: `0` clean · `1` malware or rule match found · `2` error. Settings and secrets can come from the
environment: `LTS_DATA_DIR`, `LTS_ABUSE_CH_AUTH_KEY`, `LTS_WEBHOOK`, `LTS_WEBHOOK_FORMAT`.
