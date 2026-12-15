#!/usr/bin/env python3
"""Updates the package list in app/src/assets/third-party-notices.txt from Cargo.lock.

Run it after changing dependencies (needs Python 3.11+ and internet access):
    python scripts/third-party-notices.py

License names and links come from crates.io. The license texts at the end of the file are kept as they are;
the script stops if a package uses a license whose text is missing there.
"""
import json
import re
import sys
import time
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "app/src/assets/third-party-notices.txt"
BEGIN, END = "=== Rust packages ===\n", "=== License texts ===\n"


def lookup(name: str, version: str) -> tuple[str, str]:
    request = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "license-list-generator/1.0"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        info = json.load(response)["version"]
    time.sleep(1)  # crates.io allows one request per second
    return info.get("license") or "see repository", info.get("repository") or f"https://crates.io/crates/{name}"


def main() -> None:
    cache = json.loads(Path(sys.argv[1]).read_text()) if len(sys.argv) > 1 else {}
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    lines, names = [], set()
    for p in packages:
        if "source" not in p:  # our own crates
            continue
        license_, link = cache.get(f"{p['name']} {p['version']}") or lookup(p["name"], p["version"])
        lines.append(f"{p['name']} {p['version']} - {license_}\n  {link or 'https://crates.io/crates/' + p['name']}\n")
        # For "A OR B" one known text is enough, for "A AND B" all are needed
        for part in re.split(r"\s+AND\s+", license_.replace("/", " OR ")):
            names.add(tuple(re.findall(r"[A-Za-z0-9.+-]+(?: WITH [A-Za-z-]+)?", part.replace(" OR ", " | "))))
    head, rest = OUT.read_text(encoding="utf-8").split(BEGIN)
    texts = END + rest.split(END)[1]
    missing = [n for n in names if not any(f"--- {x.split(' WITH ')[0]} ---" in texts for x in n)]
    if missing:
        sys.exit(f"License text missing for: {missing}")
    OUT.write_text(f"{head}{BEGIN}\n{''.join(lines)}\n{texts}", encoding="utf-8", newline="\n")
    print(f"{len(lines)} packages")


if __name__ == "__main__":
    main()
