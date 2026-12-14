"""Compare staged usr/bin names with the command lists in COMMAND-FAMILIES.md."""
import argparse
import os
from pathlib import Path
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("root", type=Path, nargs="+", help="staged roots of the same profile")
parser.add_argument("--missing", action="store_true", help="also list unmatched names")
args = parser.parse_args()

installed = None
for root in args.root:
    entries = list((root / "usr/bin").iterdir())
    for path in entries:
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"unusable command: {path}")
    names = {p.name for p in entries}
    if not names or (installed is not None and names != installed):
        parser.error(f"{root}: empty or inconsistent installation: {sorted(names ^ (installed or set()))}")
    installed = names
    files = {(s.st_dev, s.st_ino) for s in map(Path.stat, entries)}
    print(root, len(names), "names,", len(files), "executables")

catalog = Path(__file__).resolve().parents[2] / "COMMAND-FAMILIES.md"
inventory = set()
for section in catalog.read_text().split("\n## ")[1:]:
    title, *lines = section.splitlines()
    names = {name for line in lines if line.startswith("`") for name in re.findall(r"`([^`]+)`", line)}
    inventory.update(names)
    print(f"{len(names & installed)}/{len(names)} {title}")
    if args.missing and names - installed:
        print("   ", " ".join(sorted(names - installed)))
print(f"{len(inventory & installed)}/{len(inventory)} distinct catalog names matched")
