"""Join archived reference lists to one staged usr/bin without assigning pass credit."""
import csv
import json
import os
from collections import Counter
from pathlib import Path
import sys

[stage] = map(Path, sys.argv[1:])
specs = Path(__file__).resolve().parents[2] / "backup/specs"
xcu = {r["name"] for r in json.loads((specs / "posix-2024/xcu.json").read_text())["utilities"]}
overlay = json.loads((specs / "overlays/gnu-bootstrap.json").read_text())
bootstrap = {name for group in overlay["required_bootstrap_applets"].values() for name in group}
installed = {p.name: p.resolve(strict=True).name for p in stage.iterdir()
             if p.is_file() and os.access(p, os.X_OK)}


def rows(folder):
    files = list((specs / folder).glob("*.uapi"))
    if not files:
        raise ValueError(folder)
    return Counter(line.split()[1] for path in files for line in path.read_text().splitlines()
                   if line and not line.startswith("#"))


sources = [rows(d) for d in ("html-uapi/posix-xcu", "html-uapi/upstream", "gnu/uapi")]
writer = csv.writer(sys.stdout)
writer.writerow("name owner bootstrap xcu xcu_html_rows upstream_html_rows gnu_rows".split())
for name in sorted(installed.keys() | bootstrap | xcu):
    writer.writerow([name, installed.get(name, ""), int(name in bootstrap), int(name in xcu),
                     *(counts[name] for counts in sources)])
