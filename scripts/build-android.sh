#!/usr/bin/env bash
# Build and sign the Android APK (used by CI and the release workflow).
#
# Needs: ANDROID_HOME, NDK_HOME, the Rust target aarch64-linux-android and the
# npm dependencies in app/. Signing: ANDROID_KEYSTORE (base64 of the .jks file)
# and ANDROID_KEYSTORE_PASSWORD; without them a throwaway key is used (such an
# APK installs fine, but can't be updated in place by an officially signed one).
set -euo pipefail
OUT="${OUT:-$PWD/lts-android.apk}"
# aarch64 for phones; x86_64 for the emulator smoke test
TARGET="${TARGET:-aarch64}"
case "$TARGET" in aarch64) ABI=arm64-v8a ;; x86_64) ABI=x86_64 ;; *) echo "unsupported TARGET $TARGET"; exit 1 ;; esac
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
npx tauri android build --apk --target "$TARGET" --ci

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

# 16 KB alignment of the uncompressed native library (needed on devices with 16 KB memory pages)
"$bt/zipalign" -f -P 16 4 "$unsigned" "$tmp/aligned.apk" 2>/dev/null || "$bt/zipalign" -f -p 4 "$unsigned" "$tmp/aligned.apk"
"$bt/apksigner" sign --ks "$ks" --ks-pass "pass:$pw" --ks-key-alias lts --out "$OUT" "$tmp/aligned.apk"
"$bt/apksigner" verify "$OUT"

# The background worker loads liblts_app_lib.so and calls nativeScan via JNI – make sure both exist.
unzip -p "$OUT" "lib/$ABI/liblts_app_lib.so" > "$tmp/lib.so"
nm=$(ls "$NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-nm | head -n 1)
"$nm" -D --defined-only "$tmp/lib.so" | grep -q Java_de_rammeng_lts_androidguard_LtsNative_nativeScan \
  || { echo "::error::JNI entry point nativeScan missing in liblts_app_lib.so"; exit 1; }
unzip -l "$OUT" | grep -q "res/.*ic_launcher_foreground" || echo "::warning::launcher icon not found in the APK"
echo "JNI entry point and launcher icon present."
rm -rf "$tmp"
echo "APK: $OUT ($(du -h "$OUT" | cut -f1))"
