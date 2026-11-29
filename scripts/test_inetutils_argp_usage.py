#!/usr/bin/env python3
"""Compare the bounded GNU argp option walks to the configured Inetutils C implementation."""
# SPDX-License-Identifier: LGPL-3.0-or-later
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from verify_unused_type_rebase import write_result

SOURCE = ROOT / "work/upstream/inetutils-2.8/lib/argp-help.c"
CANONICAL = "b7ca5bff33e51a89a7f4b4879b32afc47027f21914ba06052dfca00e20986ac1"
HELPER = ROOT / "compat/inetutils/argp_usage.rs"
FIXTURE = ROOT / "tests/inetutils-argp-usage"


def compare():
    if digest(SOURCE) != CANONICAL:
        raise ValueError("unexpected Inetutils argp-help.c")
    results = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for rust in ("1.99.0", "nightly-2023-04-15"):
            archive = root / "probe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-C", "opt-level=2", "-C", "panic=abort", FIXTURE / "probe.rs", "-o", archive], check=True)
            for compiler, cc in (("gcc", "gcc"), ("clang", "clang-18")):
                build = Path("/rustbox-inetutils") / ("oracle-" + compiler)
                binary = root / "compare"
                lib = build / "lib/libgnu.a"
                subprocess.run([cc, "-O2", "-DHAVE_CONFIG_H", "-ffunction-sections", "-fdata-sections",
                                "-I" + str(build / "lib"), "-I" + str(SOURCE.parent), "-I" + str(build),
                                FIXTURE / "compare.c", archive, lib, "-Wl,--gc-sections", "-ldl", "-lpthread",
                                "-lm", "-o", binary], check=True)
                raw = subprocess.check_output([binary])
                cases, entries, size = map(int, raw.split())
                if (cases, entries) != (4096, 10236) or not size:
                    raise ValueError(f"incomplete Inetutils option coverage: {raw!r}")
                checked = subprocess.check_output(["valgrind", "--quiet", "--leak-check=full", "--error-exitcode=121", binary])
                if checked != raw:
                    raise ValueError("Memcheck disagrees with native argp comparisons")
                results[rust + "/" + compiler] = dict(usage_outputs=cases, first_short=entries, first_long=entries,
                        bytes_compared=size, canonical_library_sha256=digest(lib), memcheck=True)
    if len({r["bytes_compared"] for r in results.values()}) != 1:
        raise ValueError("argp output size differs between compiler profiles")
    return dict(canonical_sha256=CANONICAL, helper_sha256=digest(HELPER), probe_sha256=digest(FIXTURE / "probe.rs"),
                fixture_sha256=digest(FIXTURE / "compare.c"), compilers=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    write_result(parser.parse_args().output, compare())
