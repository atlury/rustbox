"""Measure exact brief descriptions on the upstream file corpus separately."""
from pathlib import Path
import subprocess
import sys

binary = Path(sys.argv[1]).resolve()/"file"
directory = Path(sys.argv[2])
fixtures = sorted(directory.glob("*.testfile"))
if not fixtures:
    sys.exit("missing file fixtures")
matches = 0
for fixture in fixtures:
    expected = fixture.with_suffix(".result").read_bytes().rstrip(b"\n")
    p = subprocess.run([binary, "-b", fixture], capture_output=True, check=True, timeout=10)
    if p.stdout.rstrip(b"\n") == expected and not p.stderr:
        matches += 1
    else:
        print(f"{fixture.stem}: {p.stdout[:100]!r} expected {expected[:100]!r}")
print(f"file corpus: {matches}/{len(fixtures)} exact descriptions")
if matches != len(fixtures):
    sys.exit(1)
