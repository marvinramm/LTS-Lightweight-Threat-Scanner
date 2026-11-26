#!/usr/bin/env bash
# Set the version everywhere it is defined, e.g. `scripts/bump-version.sh 0.2.0`.
# Then: commit, `git tag v0.2.0`, `git push --follow-tags`.
set -euo pipefail
v="${1:?usage: scripts/bump-version.sh X.Y.Z}"
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid version: $v" >&2; exit 1; }
cd "$(dirname "$0")/.."
sed -i.bak -E "0,/^version = \"[^\"]+\"/s//version = \"$v\"/" Cargo.toml && rm Cargo.toml.bak
node -e '
  const fs = require("fs");
  for (const f of ["app/package.json", "app/src-tauri/tauri.conf.json"]) {
    const j = JSON.parse(fs.readFileSync(f, "utf8"));
    j.version = process.argv[1];
    fs.writeFileSync(f, JSON.stringify(j, null, 2) + "\n");
  }
  const lock = JSON.parse(fs.readFileSync("app/package-lock.json", "utf8"));
  lock.version = lock.packages[""].version = process.argv[1];
  fs.writeFileSync("app/package-lock.json", JSON.stringify(lock, null, 2) + "\n");' "$v"
cargo update --workspace --quiet
echo "Version set to $v. Next: git commit -am \"Release v$v\" && git tag v$v && git push --follow-tags"
