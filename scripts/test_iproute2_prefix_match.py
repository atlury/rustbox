#!/usr/bin/env python3
"""Compare the Rustbox prefix matcher with the pinned IPRoute2 function on Linux."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

SOURCE = ROOT / "work/upstream/iproute2-7.3.0/lib/utils.c"
HEADER = SOURCE.parents[1] / "include/utils.h"
HELPER = ROOT / "compat/iproute2/prefix_match.rs"
TEST = ROOT / "tests/iproute2-prefix-match/compare.c"
CANONICAL = "d5ab95c34ce7d5447e3951ca2e83faf6af604c0e6aad23b36659473f3c388bf7"
HEADER_SHA = "16b597b9688d9d9438800262e65f8f489e318fd5e847f4d9cdc1ff2218039fd4"


def verify():
    if digest(SOURCE) != CANONICAL or digest(HEADER) != HEADER_SHA:
        raise ValueError("unexpected IPRoute2 canonical sources")
    source = SOURCE.read_text()
    start = source.index("\nint inet_addr_match(")
    stop = source.index("\nint inet_addr_match_rta(", start)
    reports = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        oracle = root / "oracle.c"
        oracle.write_text('#include <string.h>\n#include <arpa/inet.h>\n#include "utils.h"\n' + source[start:stop])
        rust = root / "probe.rs"
        rust.write_text('#![no_std]\n#[repr(C)] pub struct inet_prefix { flags:u16, bytelen:u16, bitlen:i16, family:u16, data:[u32;64] }\n'
                        + HELPER.read_text().replace("#[no_mangle]", '#[export_name = "rust_prefix_match"]'))
        for toolchain in ("1.99.0", "nightly-2023-04-15"):
            obj = root / "probe.o"
            subprocess.run(["rustc", "+" + toolchain, "--edition=2021", "--crate-type=lib", "--emit=obj",
                            "-Copt-level=2", "-Cpanic=abort", "-Dunsafe-op-in-unsafe-fn", rust, "-o", obj], check=True)
            for cc in ("gcc", "clang-18"):
                exe = root / "compare"
                subprocess.run([cc, "-O2", "-std=gnu11", "-I", HEADER.parent, "-I", HEADER.parent / "uapi",
                                oracle, TEST, obj, "-o", exe], check=True)
                observed = subprocess.check_output([exe])
                if int(observed) < 26000 or subprocess.check_output(
                        ["valgrind", "--quiet", "--error-exitcode=95", exe]) != observed:
                    raise ValueError("incomplete prefix comparisons")
                reports[toolchain + "/" + cc] = dict(comparisons=int(observed), memcheck=True)
    return dict(profiles=reports, sha256={str(p.relative_to(ROOT)): digest(p)
                for p in (SOURCE, HEADER, HELPER, TEST, Path(__file__).resolve())})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mounted", action="store_true")
    if cli.parse_args().mounted:
        print(json.dumps(verify(), indent=2, sort_keys=True))
    else:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B",
                        "/work/scripts/test_iproute2_prefix_match.py", "--mounted"], check=True)
