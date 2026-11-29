#!/usr/bin/env python3
"""Compare scalar Rust case conversion to both glibc tables in concurrent thread locales."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

HELPER = ROOT / "compat/linux/ctype_case.rs"
FIXTURE = ROOT / "tests/ctype-case"


def compare():
    locales = sorted(read(ROOT / "evidence/glibc-ctype-values.json")["locales"])
    profiles = {}
    per_lane = 2 * 1282 * len(locales)
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for toolchain in ("1.99.0", "nightly-2023-04-15"):
            archive = stage / "libcase.a"
            subprocess.run(["rustc", "+" + toolchain, "--edition=2021", "--crate-type=staticlib", "-Copt-level=2",
                            "-Cpanic=abort", FIXTURE / "probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                for mode in ("dynamic", "static"):
                    exe = stage / "compare"
                    opts = ["-static"] if mode == "static" else []
                    subprocess.run([cc, *opts, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", FIXTURE / "compare.c",
                                    archive, "-pthread", "-ldl", "-lm", "-o", exe], check=True)
                    def check(prefix):
                        raw = subprocess.check_output([*prefix, exe, *locales])
                        lanes = [tuple(map(int,line.split())) for line in raw.splitlines()]
                        if len(lanes) != 4 or len(set(lanes)) != 1 or lanes[0][0] != per_lane or not lanes[0][1]:
                            raise ValueError("incomplete thread-locale corpus")
                        return lanes[0]
                    counts = check([])
                    rec = dict(executable_sha256=digest(exe), comparisons=per_lane * 4, extended_changes=counts[1] * 4)
                    if mode == "dynamic":
                        if check(["valgrind", "--quiet", "--error-exitcode=99"]) != counts:
                            raise ValueError("Memcheck changed the signed-byte results")
                        rec["memcheck"] = per_lane * 4
                    profiles["/".join((toolchain, cc, mode))] = rec
    return dict(profiles=profiles, helper_sha256=digest(HELPER), locales=locales, threads=4,
                fixtures={p.name:digest(p) for p in (FIXTURE / "probe.rs", FIXTURE / "compare.c")})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, compare())
