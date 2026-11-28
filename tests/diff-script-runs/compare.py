#!/usr/bin/env python3
"""Compile GNU Diffutils' two canonical walks and compare complete ordered edit lists."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
from build_diff_script_runs import CANONICAL, HELPER
from check_cargo_private_inlines import digest


def compare(cc):
    src = CANONICAL.read_bytes()
    start = src.index(b"static struct change *\nadd_change (")
    end = src.index(b"/* If CHANGES, briefly report", start)
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        stub = (HERE / "canonical.c.in").read_bytes()
        (d / "canonical.c").write_bytes(stub.replace(b"/* CANONICAL_GNU_FUNCTIONS */", src[start:end]))
        shutil.copyfile(HELPER, d / "script_runs.rs")
        shutil.copyfile(HERE / "compare.rs", d / "compare.rs")
        subprocess.run([cc, "-std=c11", "-O2", "-c", "canonical.c", "-o", "canonical.o"], cwd=d, check=True)
        subprocess.run(["rustc", "--edition=2021", "-O", "compare.rs", "-C", "link-arg=canonical.o", "-o", "compare"], cwd=d, check=True)
        count = int(subprocess.check_output([d / "compare"]))
    return dict(comparisons=count, max_exhaustive_lines=8, randomized_pairs=4096,
                canonical_sha256=digest(CANONICAL), helper_sha256=digest(HELPER),
                cc=subprocess.check_output([cc, "--version"], text=True).splitlines()[0])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cc", default="cc")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    output = json.dumps(compare(args.cc), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output)
    print(output, end="")
