# Releasing

## One-time setup: update signing key

The desktop app only installs updates that are signed with the project's private key
(the matching public key is embedded in `app/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`).

Add two repository secrets under **Settings → Secrets and variables → Actions → New repository secret**:

| Name | Value |
|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | the full content of the private key file (one long base64 line) |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | the key's password |

Without these secrets the release workflow still works, but builds **without** updater artifacts
(`latest.json`), so installed apps won't see that release as an update.

> ⚠️ Keep a backup of the private key and password (e.g. in a password manager). If the key is lost, already
> installed apps can no longer verify updates and users must reinstall manually once with a new key.
> To generate a new key pair: `cd app && npx tauri signer generate -w lts-updater.key`, then put the new public
> key into `tauri.conf.json`.

## Publishing a release

```bash
scripts/bump-version.sh 0.2.0
git commit -am "Release v0.2.0"
git push
```

On every push to `main`, the [release workflow](../.github/workflows/release.yml) checks whether a release for the
version in `tauri.conf.json` exists. If not, it creates the tag `v0.2.0` and builds and publishes:

| Asset | Purpose |
|---|---|
| `LTS_<v>_x64-setup.exe` | Windows installer (recommended, per-user, no admin needed) |
| `LTS_<v>_x64_en-US.msi` | Windows installer for managed deployments |
| `latest.json` + `.sig` files | metadata and signatures for the in-app updater |
| `lts-windows-x86_64.exe` (+ `.sha256`) | Windows CLI |
| `lts-linux-x86_64` (+ `.sha256`) | static Linux CLI (Unraid, servers) |

## How updates reach users

- **Desktop app:** checks `releases/latest/download/latest.json` 20 s after start and every 6 hours. If
  *Install updates automatically* is on (default), it downloads the update, verifies the signature and installs it
  in passive mode – but never during a running scan or database update. Otherwise a banner offers
  *Install & restart*.
- **CLI:** `lts self-update` (checksum-verified, replaces the binary in place).
