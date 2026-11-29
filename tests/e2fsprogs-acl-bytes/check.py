#!/usr/bin/env python3
"""Exercise the ACL byte codec with the E2fsprogs C implementation and both Rust compilers."""
# SPDX-License-Identifier: LGPL-2.0-only
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
UPSTREAM = HERE.parents[1] / "work/upstream/e2fsprogs-1.47.4/lib"
profiles = {}
with TemporaryDirectory() as temp:
    stage = Path(temp)
    for rust in ("1.99.0", "nightly-2023-04-15"):
        lib = stage / "probe.a"
        subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                        "-C", "panic=abort", HERE / "probe.rs", "-o", lib], check=True)
        for cc in ("gcc", "clang-18"):
            headers = Path("/oracle") / ("oracle-" + cc) / "lib"
            exe = stage / "compare"
            flags = ["-I" + str(p) for p in (headers, headers / "ext2fs", UPSTREAM, UPSTREAM / "ext2fs")]
            subprocess.run([cc, "-O2", "-ffunction-sections", "-fdata-sections", *flags, HERE / "compare.c",
                            lib, "-Wl,--gc-sections", "-L" + str(headers), "-lext2fs", "-lcom_err", "-ldl", "-lpthread", "-lm",
                            "-o", exe], check=True)
            result = subprocess.check_output([exe])
            checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=121", "--leak-check=full", exe])
            a, b, c = map(int, result.split())
            if checked != result or a != 9669 or b != 6691 or c != 29:
                raise ValueError(f"incomplete ACL coverage {a} {b} {c}")
            profiles[rust + "/" + cc] = dict(encode=a, decode=b, truncated_rust=c)
print(json.dumps(profiles, sort_keys=True, indent=2))
