"""Bind the Lean scan model to raw Linux guest observations from naming.py --trace."""
from pathlib import Path
import json
import sys

def observations(path):
    rows = []
    for line in path.read_text().splitlines():
        if line.startswith("LIVE "):
            fields = json.loads("[" + line[5:].replace("] [", "], [") + "]")
            if (len(fields) != 4 or any(len(xs) != len(fields[0]) for xs in fields)
                    or any(type(x) is not int or not 0 <= x < 2**32 for xs in fields for x in xs)):
                raise ValueError(line)
            rows.append(tuple(map(tuple, fields)))
    return rows

model, arm, x86 = map(Path, sys.argv[1:])
runs = observations(arm)
if runs != observations(x86) or len(runs) != 18 or len(set(runs)) != 7:
    raise ValueError("incomplete or divergent guest observations")
print(model.read_text())
print("open Checked\nset_option maxRecDepth 10000\nset_option maxHeartbeats 3000000")
for i, run in enumerate(sorted(set(runs))):
    s, raw, front, end = map(list, run)
    print(f"theorem trace{i} : runScan {s} {raw} = ({front},{end}) := by decide +kernel")
    print(f"#print axioms trace{i}")
