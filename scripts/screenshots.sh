#!/usr/bin/env bash
# Regenerate docs/screenshots from the real UI with the demo backend (needs Playwright + Python 3 with Pillow).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$root/app"
VITE_MOCK=1 VITE_MOCK_SHOTS=1 npx vite build --outDir "$work/desk" --emptyOutDir > /dev/null
VITE_MOCK=1 VITE_MOCK_SHOTS=1 VITE_MOCK_PLATFORM='android aarch64' npx vite build --outDir "$work/phone" --emptyOutDir > /dev/null
python3 -m http.server 5199 --directory "$work/desk" > /dev/null 2>&1 &
python3 -m http.server 5198 --directory "$work/phone" > /dev/null 2>&1 &
sleep 1
mkdir -p "$work/shots"
cp "$root/scripts/screenshots/compose.html" "$work/"
node "$root/scripts/screenshots/capture.cjs" "$work/shots"
node "$root/scripts/screenshots/compose.cjs" "$work"
for f in hero android overview scan audit network-map world-map; do
  python3 - "$work/shots/$f.png" "$root/docs/screenshots/$f.png" <<'PY'
import sys
from PIL import Image
im = Image.open(sys.argv[1]).convert("RGB")
w = 2400 if sys.argv[1].endswith(("hero.png", "android.png")) else 1800
if im.width > w:
    im = im.resize((w, round(im.height * w / im.width)), Image.LANCZOS)
im.save(sys.argv[2], optimize=True)
PY
done
echo "Screenshots written to docs/screenshots/"
