# Releasing

## One-time setup: update signing key

The desktop app only installs updates that are signed with the project's private key
(the matching public key is embedded in `app/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`).

Add two repository secrets under **Settings → Secrets and variables → Actions → New repository secret**:

| Name | Value |
|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | the full content of the private key file (one long base64 line) |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | the key's password |
| `ANDROID_KEYSTORE` | base64 of the Android signing keystore (`base64 -w0 lts-android.jks`) |
| `ANDROID_KEYSTORE_PASSWORD` | password of the keystore (alias `lts`) |

Without the Android secrets the APK is signed with a throwaway key: it installs, but a later, officially
signed APK can't update it in place (uninstall once). Without the Tauri secrets the release workflow still works, but builds **without** updater artifacts
(`latest.json`), so installed apps won't see that release as an update.

> ⚠️ Keep a backup of the private key and password (e.g. in a password manager). If the key is lost, already
> installed apps can no longer verify updates and users must reinstall manually once with a new key.
> To generate a new key pair: `cd app && npx tauri signer generate -w lts-updater.key`, then put the new public
> key into `tauri.conf.json`.

## Publishing a release

If dependencies changed, update the license list first: `python scripts/third-party-notices.py`.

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
| `latest.json` + `.sig` files | metadata and signatures for the in-app updater |
| `lts-windows-x86_64.exe` (+ `.sha256`) | Windows CLI |
| `lts-linux-x86_64` (+ `.sha256`) | static Linux CLI (Unraid, servers) |
| `LTS_<v>_amd64.AppImage` / `.deb` | Linux desktop app |
| `LTS_<v>_android-arm64.apk` | Android app |
| `ghcr.io/<owner>/lts:<v>` / `:latest` | Docker image of the CLI |

## Android smoke test

The [Android smoke test](../.github/workflows/android-smoke.yml) builds an x86_64 APK, installs it in emulators
(Android 11 and 15), starts it twice and fails on any crash. Logcat and screenshots are uploaded as artifacts.
Check that it is green before bumping the version.

## How updates reach users

- **Desktop app:** checks `releases/latest/download/latest.json` 20 s after start and every 6 hours. If
  *Install updates automatically* is on (default), it downloads the update, verifies the signature and installs it
  in passive mode – but never during a running scan or database update. Otherwise a banner offers
  *Install & restart*.
- **CLI:** `lts self-update` (checksum-verified, replaces the binary in place).
