#!/usr/bin/env python3
"""Compare bounded table lookups to the real util-linux ul_get_longopt function."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

SOURCE = ROOT / "work/upstream/util-linux-2.42.4/include/optutils.h"
HELPER = ROOT / "compat/util-linux/long_option_name.rs"
FIXTURE = ROOT / "tests/util-linux-longopt"
CANONICAL = "fbffb5ec5309de7e49c8388100058ad0cdeb7d5423ae63c3fc260a087388f8ae"
CASES = 63888


def source():
    data = SOURCE.read_bytes()
    start = data.index(b"static inline const char *ul_get_longopt(")
    body = data[start:data.index(b"\n}", start) + 2]
    if sha256(body).hexdigest() != CANONICAL:
        raise ValueError("canonical util-linux option lookup changed")
    return body


def check():
    profiles = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "canonical.inc").write_bytes(source())
        shutil.copyfile(HELPER, folder / HELPER.name)
        shutil.copyfile(FIXTURE / "probe.rs", folder / "probe.rs")
        shutil.copyfile(FIXTURE / "compare.c", folder / "compare.c")
        for rust in ("1.99.0", "nightly-2023-04-15"):
            lib = folder / "probe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                            "-C", "panic=abort", folder / "probe.rs", "-o", lib], check=True)
            for cc in ("gcc", "clang-18"):
                exe = folder / "compare"
                subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", folder / "compare.c", lib,
                                "-lpthread", "-lm", "-ldl", "-o", exe], check=True)
                for command in ([exe], ["valgrind", "--quiet", "--error-exitcode=121", exe]):
                    if int(subprocess.check_output(command)) != CASES:
                        raise ValueError("incomplete canonical option-name lookup")
                profiles[rust + "/" + cc] = dict(compared=CASES, memcheck=CASES)
    return dict(canonical_sha256=CANONICAL, header_sha256=digest(SOURCE), helper_sha256=digest(HELPER),
                fixture_sha256={n: digest(FIXTURE / n) for n in ("probe.rs", "compare.c")}, profiles=profiles)


def checked_oracle():
    report = ROOT / "evidence/util-linux-longopt-oracle.json"
    oracle = read(report)
    source()
    profiles = {r + "/" + c: dict(compared=CASES, memcheck=CASES)
                for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    if oracle != dict(canonical_sha256=CANONICAL, header_sha256=digest(SOURCE), helper_sha256=digest(HELPER),
                      fixture_sha256={n: digest(FIXTURE / n) for n in ("probe.rs", "compare.c")}, profiles=profiles):
        raise ValueError("bounded util-linux option lookup differs from its canonical tests")
    return digest(report)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, check())
