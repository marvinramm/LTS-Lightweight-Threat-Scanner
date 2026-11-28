#!/usr/bin/env bash
# Start the APK in a running emulator and check that the app stays alive.
# Usage: scripts/android-smoke.sh <apk> <output dir>
set -uo pipefail
APK="$1"; OUT="$2"; PKG=de.rammeng.lts
mkdir -p "$OUT"
adb install -r -g "$APK" || { echo "::error::install failed"; exit 1; }
adb logcat -c
rc=0
for run in 1 2; do
  adb shell monkey -p "$PKG" -c android.intent.category.LAUNCHER 1 > /dev/null
  sleep 30
  adb exec-out screencap -p > "$OUT/screen-$run.png"
  if adb shell pidof "$PKG" > /dev/null; then
    echo "start $run: app is running"
  else
    echo "::error::start $run: app is NOT running (crashed or closed)"
    rc=1
  fi
  adb shell am force-stop "$PKG"
  sleep 3
done
adb logcat -d -b crash > "$OUT/crash.txt"
adb logcat -d -b all > "$OUT/logcat.txt"
adb shell dumpsys package "$PKG" | grep -E "versionName|targetSdk|minSdk" > "$OUT/package.txt" || true
echo "──── crash buffer ────"; cat "$OUT/crash.txt"
if grep -q "FATAL EXCEPTION" "$OUT/crash.txt" || grep -q "Fatal signal" "$OUT/logcat.txt"; then
  echo "::error::the app crashed (see crash buffer)"
  rc=1
fi
echo "──── app log ────"
grep -E "AndroidRuntime|FATAL|$PKG|RustStdoutStderr|Tauri|lts_app|DEBUG  |libc  " "$OUT/logcat.txt" | tail -n 150
exit $rc
