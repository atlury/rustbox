#!/usr/bin/env python3
"""Compare the Rust byte walker directly against both canonical util-linux case comparisons."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, write_result

HEADER = ROOT / "work/upstream/util-linux-2.42.4/include/cctype.h"
HEADER_SHA256 = "9f63fd5dd0a6dcb6d5e385aa20213b5205c19475fa36e6db7f26cbe1452a963c"
HELPER = ROOT / "compat/util-linux/ascii_casecmp.rs"
FIXTURE = ROOT / "tests/util-linux-ascii-case"
NAMES = ("c_strcasecmp", "c_strncasecmp")


EXPECTED = [256 * 256 * 6 + 64 * 6 + 1, 256 * 256 + 64 * 4]


def pins():
    return dict(header_sha256=digest(HEADER), helper_sha256=digest(HELPER),
                abi_sha256={n: digest(HELPER.with_name(n + "_abi.rs")) for n in NAMES},
                fixture_sha256={n: digest(FIXTURE / n) for n in ("compare.c", "probe.rs")})


def check_oracle():
    from verify_unused_type_rebase import read
    path = ROOT / "evidence/util-linux-ascii-case-oracle.json"
    expected = dict(bounded=EXPECTED[0], unbounded=EXPECTED[1], memcheck=sum(EXPECTED))
    compilers = {r + "/" + c: expected for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    if digest(HEADER) != HEADER_SHA256 or read(path) != dict(compilers=compilers, **pins()):
        raise ValueError("util-linux byte-comparison oracle differs from its sources or coverage")
    return digest(path)


def compare():
    if digest(HEADER) != HEADER_SHA256:
        raise ValueError("unexpected canonical util-linux cctype.h")
    compilers = {}
    expected = EXPECTED
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rust in ("1.99.0", "nightly-2023-04-15"):
            lib = root / "probe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-C", "opt-level=2", "-C", "panic=abort", FIXTURE / "probe.rs", "-o", lib], check=True)
            for cc in ("gcc", "clang-18"):
                exe = root / "compare"
                subprocess.run([cc, "-O2", "-I" + str(HEADER.parent), FIXTURE / "compare.c", lib,
                                "-lpthread", "-lm", "-ldl", "-o", exe], check=True)
                raw = subprocess.check_output([exe])
                if list(map(int, raw.split())) != expected:
                    raise ValueError(f"incomplete bounded or unbounded comparison for {cc}")
                checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=121", exe])
                if checked != raw:
                    raise ValueError("Memcheck and native byte comparisons disagree")
                compilers[rust + "/" + cc] = dict(bounded=expected[0], unbounded=expected[1], memcheck=sum(expected))
    return dict(compilers=compilers, **pins())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, compare())
