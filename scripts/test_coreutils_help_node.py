#!/usr/bin/env python3
"""Compare GNU Info node bytes and fallback pointer identity with canonical Coreutils in Linux."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from coreutils_help_node import CANONICAL, HELPER, ROOT, canonical_source, digest

TEST = ROOT / "tests/coreutils-help-node"
CASES = 65536 + 6 + 256 * sum(len(s) + 1 for s in ["[", "coreutils", "sha224sum", "sha256sum", "sha384sum", "sha512sum"])


def check():
    profiles = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "canonical.inc").write_bytes(canonical_source())
        for rust in ("1.99.0", "nightly-2023-04-15"):
            archive = folder / "libprobe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-Cpanic=abort", "-Copt-level=2", "-Dunsafe-op-in-unsafe-fn", TEST/"probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                exe = folder / cc
                subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", folder, TEST/"compare.c", archive, "-ldl", "-lpthread", "-lm", "-o", exe], check=True)
                for prefix in ([], ["valgrind", "--quiet", "--error-exitcode=95"]):
                    if int(subprocess.check_output([*prefix, exe])) != CASES:
                        raise ValueError("incomplete Coreutils documentation-node comparison")
                profiles[rust + "/" + cc] = dict(comparisons=CASES, memcheck=True)
    return dict(compilers=profiles, canonical_function_sha256=CANONICAL, helper_sha256=digest(HELPER),
                driver_sha256=digest(TEST/"compare.c"), probe_sha256=digest(TEST/"probe.rs"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mounted", action="store_true")
    if cli.parse_args().mounted:
        print(json.dumps(check(), sort_keys=True, indent=2))
    else:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp", "rustbox-e2fsprogs:2026-11-24",
                        "python3", "-B", "/work/scripts/test_coreutils_help_node.py", "--mounted"], check=True)
