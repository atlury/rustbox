#!/usr/bin/env python3
"""Verify the bounded directory walker against the original E2fsprogs C translation unit."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from verify_unused_type_rebase import write_result

SOURCE = ROOT / "work/upstream/e2fsprogs-1.47.4/lib/ext2fs/csum.c"
SOURCE_SHA256 = "ac0bce4c789ed25f380f11eef9086b9afcbb9b00b77d8fb2552da966f22fe0f1"
HELPER = ROOT / "compat/e2fsprogs/dirent_tail.rs"
ABI = ROOT / "compat/e2fsprogs/dirent_tail_abi.rs"
FIXTURE = ROOT / "tests/e2fsprogs-dirent-tail"


def compare(*, dx_countlimit=False):
    if digest(SOURCE) != SOURCE_SHA256:
        raise ValueError("unexpected canonical E2fsprogs checksum source")
    expected_cases = 4 * (1024 + 65536 + 9 * 65)
    fixture, abi, helper, categories = FIXTURE, ABI, HELPER, 4
    if dx_countlimit:
        fixture = ROOT / "tests/e2fsprogs-dx-countlimit"
        abi = ROOT / "compat/e2fsprogs/dx_countlimit_abi.rs"
        helper = ROOT / "compat/e2fsprogs/dx_countlimit.rs"
        expected_cases, categories = 7 * 2 * 8 * 5 * 5 * 2 * 4, 3
    compilers = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for rust in ("1.99.0", "nightly-2023-04-15"):
            archive = root / "probe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-C", "opt-level=2", "-C", "panic=abort", fixture / "probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                headers = Path("/oracle") / ("oracle-" + cc) / "lib"
                includes = ["-I" + str(p) for p in (headers, headers / "ext2fs", SOURCE.parents[1], SOURCE.parent)]
                exe = root / "compare"
                subprocess.run([cc, "-O2", "-ffunction-sections", "-fdata-sections", *includes,
                                fixture / "compare.c", archive, "-Wl,--gc-sections", "-ldl", "-lpthread", "-lm",
                                "-o", exe], check=True)
                output = subprocess.check_output([exe])
                totals = list(map(int, output.split()))
                if len(totals) != categories or min(totals) == 0 or sum(totals) != expected_cases:
                    raise ValueError(f"incomplete E2fsprogs status coverage: {totals}")
                checked = subprocess.check_output(["valgrind", "--quiet", "--leak-check=full",
                                                   "--error-exitcode=121", exe])
                if checked != output:
                    raise ValueError("Memcheck run disagrees with the native directory comparisons")
                compilers[rust + "/" + cc] = dict(compared=sum(totals), memcheck=sum(totals),
                                                   status_totals=totals)
    if len({tuple(r["status_totals"]) for r in compilers.values()}) != 1:
        raise ValueError("directory result categories differ between compilers")
    return dict(compilers=compilers, canonical_sha256=SOURCE_SHA256, helper_sha256=digest(helper),
                abi_sha256=digest(abi), probe_sha256=digest(fixture / "probe.rs"),
                fixture_sha256=digest(fixture / "compare.c"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--dx-countlimit", action="store_true")
    args = parser.parse_args()
    write_result(args.output, compare(dx_countlimit=args.dx_countlimit))
