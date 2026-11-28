#!/usr/bin/env python3
"""Relink Diffutils and compare GNU edit scripts through both multicall entry points."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from build_diff_script_runs import HELPER
from check_cargo_private_inlines import ROOT, digest
from check_unused_type_commands import run_suite
from preview_cargo_multicall import preview
from preview_diffutils_help_catalogs import namespace
from qualify_iproute2_combined_names import write_result


def commands(elf, _stage=None):
    baseline = json.loads((ROOT / "evidence/diffutils-3.12-oracle.json").read_bytes())
    oracle = ROOT / "work/analysis/diffutils-3.12/oracle"
    inputs = [
        (b"", b""), (b"", b"one\ntwo\n"), (b"only\n", b""),
        (b"a\nold\nkeep\ntail\n", b"first\na\nnew\nkeep\nlast\n"),
        (b"q\n" * 12 + b"a\nq\n", b"q\na\n" + b"q\n" * 12),
        (b"x\n", b".\n..\n.x\n"), (b"a", b"a\n"),
        (b"old\xff\n\nA\n", b"new\xfe\na\n"),
        (b"x\ny\n" * 200, b"x\ny\n" * 67 + b"\n" + b"x\ny\n" * 133),
    ]
    options = [[], ["-e"], ["-f"], ["-n"], ["-D", "FEATURE"], ["--minimal"],
               ["-u","--label","old","--label","new"], ["-e","--minimal"], ["-e","-B","-i"]]
    observations = sha256()
    cases = 0
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        local = root / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != digest(elf):
            raise ValueError("staged Linux executable differs")
        (root / "diff").symlink_to(local)
        engines = []
        for cc in ("gcc", "clang"):
            # Preserve the public program name in end-of-file diagnostics.
            folder = root / cc
            folder.mkdir()
            binary = folder / "diff"
            shutil.copy2(oracle / ("diff-" + cc), binary)
            if digest(binary) != baseline["binaries"][cc]["diff"]["sha256"]:
                raise ValueError(f"unrecognized canonical {cc} diff")
            engines.append((binary, ["diff"]))
        engines += [(root / "diff", ["diff"]), (local, ["rustbox", "diff"])]
        env = dict(os.environ, LC_ALL="C", TZ="UTC")
        for index, (left, right) in enumerate(inputs):
            (root / "a").write_bytes(left)
            (root / "b").write_bytes(right)
            for flags in options:
                results = []
                for executable, argv in engines:
                    proc = subprocess.run([*argv, *flags, "a", "b"], executable=executable, cwd=root, env=env,
                                          capture_output=True, timeout=90)
                    results.append((proc.returncode,proc.stdout,proc.stderr))
                if len(set(results)) != 1:
                    raise ValueError(f"different edit script for fixture {index}, options {flags}: {results!r}")
                code, out, err = results[0]
                observations.update(json.dumps([code,out.hex(),err.hex()]).encode() + b"\n")
                cases += 1
        suites = dict(run_suite("diffutils-3.12", cc, local, root / ("suite-" + cc)) for cc in ("gcc","clang"))
    return dict(script_cases=cases, commands_per_case=len(engines), outcome_sha256=observations.hexdigest(), suites=suites)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("baseline","control","link_log","pilot","output"):
        parser.add_argument("--" + field.replace("_","-"), type=Path)
    args = parser.parse_args()
    if args.baseline and args.output:
        write_result(args.output, commands(args.baseline))
    elif all((args.control,args.link_log,args.pilot,args.output)):
        row = json.loads((args.pilot / "pilot.json").read_bytes())
        if row.get("helper_sha256") != digest(HELPER):
            raise ValueError("unexpected Diffutils compiler receipt")
        preview(args.control,args.link_log,args.pilot.resolve(),args.output,row,namespace,commands)
    else:
        parser.error("supply the control, link log, qualified archive and output, or --baseline ELF and --output")
