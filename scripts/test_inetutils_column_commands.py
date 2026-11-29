#!/usr/bin/env python3
"""Compare the public Inetutils formatter's six invalid columns and first-error ordering."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import runpy
from shutil import copy2
import subprocess
from tempfile import TemporaryDirectory

from test_inetutils_usage_commands import DRIVER, ORACLE
from verify_unused_type_rebase import digest, read, write_result

COLUMNS = ("short-opt-col", "long-opt-col", "doc-opt-col", "opt-doc-col", "header-col", "usage-indent")
PROFILES = {
    "defaults": ("rmargin=79", None),
    "last-valid": ("rmargin=40,usage-indent=39", None),
    "first-error": ("usage-indent=90,header-col=90,short-opt-col=40,rmargin=40", "short-opt-col"),
    **{c: (f"{c}=40,rmargin=40", c) for c in COLUMNS},
}
TOOLS = ("dnsdomainname", "ifconfig", "ping")


def compare(elf, checksum):
    if digest(elf) != checksum:
        raise ValueError("unexpected GNU format-column executable")
    pins = read(ORACLE)["binaries"]
    paths = runpy.run_path(str(DRIVER))["EXECUTABLES"]
    cases, binaries = {}, {}
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        binary = stage / "rustbox"
        copy2(elf, binary)
        if digest(binary) != checksum:
            raise ValueError("multicall checksum changed during staging")
        for name in TOOLS:
            (stage / name).symlink_to(binary.name)
            for cc in ("gcc", "clang"):
                canonical = stage / (name + "-" + cc)
                copy2(Path("/rustbox-inetutils") / ("oracle-" + cc) / paths[name], canonical)
                expected = pins[cc][name]["sha256"]
                if digest(canonical) != expected:
                    raise ValueError("canonical Inetutils command differs")
                binaries[f"{cc}/{name}"] = expected
                for profile, (fmt, culprit) in PROFILES.items():
                    env = dict(LC_ALL="C", LANG="C", TERM="dumb", ARGP_HELP_FMT=fmt)
                    def run(path, argv):
                        proc = subprocess.run(argv, executable=path, cwd=stage, env=env, timeout=45,
                                              stdin=subprocess.DEVNULL, capture_output=True)
                        return proc.returncode, proc.stdout, proc.stderr
                    oracle = run(canonical, [name, "--usage"])
                    diagnostic = b"ARGP_HELP_FMT: rmargin value is less than or equal to "
                    if (not oracle[1] or (culprit and diagnostic + culprit.encode() not in oracle[2])
                            or (not culprit and diagnostic in oracle[2])):
                        raise ValueError(f"unexpected GNU help diagnostic for {name}/{profile}: {oracle[2]!r}")
                    for mode, program, argv in (("symlink", stage / name, [name, "--usage"]),
                                                ("subcommand", binary, ["rustbox", name, "--usage"])):
                        if run(program, argv) != oracle:
                            raise ValueError(f"GNU help output differs for {name}/{cc}/{profile}/{mode}")
                        cases[f"{name}/{cc}/{profile}/{mode}"] = [oracle[0], sha256(oracle[1]).hexdigest(),
                                                                 sha256(oracle[2]).hexdigest()]
    return dict(binary_sha256=checksum, canonical_sha256=binaries, driver_sha256=digest(Path(__file__)),
                comparisons=len(cases), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("elf", type=Path)
    cli.add_argument("checksum")
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, compare(args.elf, args.checksum))
