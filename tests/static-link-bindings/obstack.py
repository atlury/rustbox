#!/usr/bin/env python3
"""Compare application-installed obstack callbacks through both GNU and glibc APIs."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CORE = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")


def check(providers):
    results = {}
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        gnu = stage / "original.o"
        gnu.write_bytes(subprocess.check_output(["ar", "p", CORE / "lib/libcoreutils.a", "libcoreutils_a-obstack.o"]))
        for cc in ("gcc", "clang-18"):
            api_gnu, api_libc = stage / "gnu-api.o", stage / "libc-api.o"
            flags = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"]
            subprocess.run([cc, *flags, "-DGNU_OBSTACK", "-I" + str(CORE / "lib"), "-I" + str(CORE),
                            "-I/work/work/upstream/coreutils-9.12/lib", "-c", HERE / "allocator.c", "-o", api_gnu], check=True)
            subprocess.run([cc, *flags, "-c", HERE / "allocator.c", "-o", api_libc], check=True)
            for mode in ("shared", "static"):
                exe = stage / "compare"
                link = [] if mode == "shared" else ["-static", "-L" + str(providers)]
                subprocess.run([cc, *link, HERE / "obstack-main.c", api_gnu, api_libc, gnu, "-o", exe], check=True)
                needed = subprocess.check_output(["readelf", "-d", exe])
                if (b"libc.so.6" in needed) != (mode == "shared"):
                    raise ValueError("unexpected libc linkage")
                names = subprocess.check_output(["nm", "-g", "-P", exe], text=True)
                if not any(line.startswith("obstack_alloc_failed_handler D ") for line in names.splitlines()):
                    raise ValueError("application no longer owns the strong allocation callback")
                for api in ("gnu", "libc"):
                    for growth, result in ((0, 47), (1, 73)):
                        p = subprocess.run([exe, api, str(growth)], capture_output=True)
                        if (p.returncode, p.stdout, p.stderr) != (result, b"", b""):
                            raise ValueError(f"{cc} {mode} {api} allocation failure used a different callback")
                        results[f"{cc}/{mode}/{api}/{growth}"] = result
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("providers", type=Path)
    print(json.dumps(check(parser.parse_args().providers.resolve()), indent=2, sort_keys=True))
