#!/usr/bin/env python3
"""Check both Rustbox entry paths for GNU Inetutils usage formatting at two margins."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import os
from pathlib import Path
import runpy
import shutil
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/inetutils-2.8-oracle.json"
DRIVER = ROOT / "tests/inetutils-oracle-differential.py"
MARGINS = (36, 79)


def compare(elf, checksum, names):
    if digest(elf) != checksum:
        raise ValueError("unexpected Inetutils usage executable")
    tools = runpy.run_path(str(DRIVER))["EXECUTABLES"]
    pins = read(ORACLE)["binaries"]
    if not names or not set(names) <= tools.keys():
        raise ValueError("unknown GNU Inetutils engine")
    cases, binaries = {}, {}
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        binary = stage / "rustbox"
        shutil.copy2(elf, binary)
        if digest(binary) != checksum:
            raise ValueError("staged executable changed")
        for cc in ("gcc", "clang"):
            for name in sorted(names):
                public = "inetutils-" + name if name in ("hostname", "logger") else name
                oracle = Path("/rustbox-inetutils") / ("oracle-" + cc) / tools[name]
                key = cc + "/" + name
                binaries[key] = digest(oracle)
                if binaries[key] != pins[cc][name]["sha256"]:
                    raise ValueError(f"unexpected GNU Inetutils oracle {key}")
                dispatch = stage / public
                if not dispatch.exists():
                    dispatch.symlink_to(binary.name)
                for margin in MARGINS:
                    env = dict(os.environ, LC_ALL="C", LANG="C", TERM="dumb", ARGP_HELP_FMT=f"rmargin={margin}")
                    def run(path, args):
                        result = subprocess.run(args, executable=path, cwd=stage, env=env, stdin=subprocess.DEVNULL,
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
                        return (result.returncode, result.stdout, result.stderr)
                    expected = run(oracle, [name, "--usage"])
                    for mode, program, args in (("applet", dispatch, [public, "--usage"]),
                                                ("subcommand", binary, ["rustbox", public, "--usage"])):
                        if run(program, args) != expected:
                            raise ValueError(f"GNU usage output differs for {key}/{margin}/{mode}")
                        cases[f"{key}/{margin}/{mode}"] = dict(status=expected[0], stdout_sha256=sha256(expected[1]).hexdigest(),
                                                              stderr_sha256=sha256(expected[2]).hexdigest())
    return dict(binary_sha256=checksum, driver_sha256=digest(Path(__file__)), canonical_sha256=binaries,
                margins=list(MARGINS), comparisons=len(cases), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("elf", type=Path)
    cli.add_argument("sha256")
    cli.add_argument("output", type=Path)
    cli.add_argument("engines", nargs="*")
    a = cli.parse_args()
    write_result(a.output, compare(a.elf, a.sha256, a.engines or runpy.run_path(str(DRIVER))["EXECUTABLES"]))
