#!/usr/bin/env bash
# Build and sign the Android APK (used by CI and the release workflow).
#
# Needs: ANDROID_HOME, NDK_HOME, the Rust target aarch64-linux-android and the
# npm dependencies in app/. Signing: ANDROID_KEYSTORE (base64 of the .jks file)
# and ANDROID_KEYSTORE_PASSWORD; without them a throwaway key is used (such an
# APK installs fine, but can't be updated in place by an officially signed one).
set -euo pipefail
OUT="${OUT:-$PWD/lts-android.apk}"
cd "$(dirname "$0")/../app"

[ -d src-tauri/gen/android ] || npx tauri android init --ci
# LTS logo as launcher icon (the generated project starts with the Tauri default icon)
icons=$(mktemp -d)
npx tauri icon src-tauri/icons/app-icon.png -o "$icons" > /dev/null
cp -r "$icons"/android/. src-tauri/gen/android/app/src/main/res/
# dark background behind the adaptive icon (matches the logo)
cat > src-tauri/gen/android/app/src/main/res/values/ic_launcher_background.xml <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
  <color name="ic_launcher_background">#0B1324</color>
</resources>
XML
rm -rf "$icons"
npx tauri android build --apk --target aarch64 --ci

unsigned=$(find src-tauri/gen/android/app/build/outputs/apk -name '*release*.apk' | head -n 1)
[ -n "$unsigned" ] || { echo "::error::no release APK found"; exit 1; }
bt=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -n 1)

tmp=$(mktemp -d)
ks="$tmp/lts.jks"
if [ -n "${ANDROID_KEYSTORE:-}" ]; then
  echo "$ANDROID_KEYSTORE" | base64 -d > "$ks"
  pw="$ANDROID_KEYSTORE_PASSWORD"
else
  echo "::warning::ANDROID_KEYSTORE is not set – signing with a throwaway key (see docs/RELEASING.md)"
  pw="throwaway-$RANDOM$RANDOM"
  keytool -genkeypair -keystore "$ks" -alias lts -keyalg RSA -keysize 2048 -validity 365 \
    -storepass "$pw" -keypass "$pw" -dname "CN=LTS test build" > /dev/null
fi

"$bt/zipalign" -f -p 4 "$unsigned" "$tmp/aligned.apk"
"$bt/apksigner" sign --ks "$ks" --ks-pass "pass:$pw" --ks-key-alias lts --out "$OUT" "$tmp/aligned.apk"
"$bt/apksigner" verify "$OUT"
rm -rf "$tmp"
echo "APK: $OUT ($(du -h "$OUT" | cut -f1))"
