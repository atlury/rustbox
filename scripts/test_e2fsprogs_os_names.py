#!/usr/bin/env python3
"""Compare the owned OS-name table with the canonical E2fsprogs C implementation."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from test_e2fsprogs_bitmap_bits import IMAGE, VOLUME, companion_objects

SOURCE = ROOT / "work/upstream/e2fsprogs-1.47.4/lib/e2p/ostype.c"
TEST = ROOT / "tests/e2fsprogs-os-names"
HELPER = ROOT / "compat/e2fsprogs/os_names.rs"


def verify(archive=None, control=None):
    records = {}
    companions = companion_objects(json.loads(control.read_bytes())) if archive else []
    libraries = ["-lblkid", "-luuid", "-lfuse3", "-ldl", "-lpthread", "-lm"] if archive else []
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        candidate = archive or folder / "owned.o"
        if archive is None:
            subprocess.run(["rustc", "--edition=2021", "--crate-type=lib", "--emit=obj", "-Cpanic=abort",
                            "-Copt-level=2", "-Dunsafe-op-in-unsafe-fn", TEST / "probe.rs", "-o", candidate], check=True)
        for cc in ("gcc", "clang-18"):
            lib = Path("/oracle") / ("oracle-" + cc) / "lib"
            oracle, exe = folder / (cc + ".o"), folder / cc
            subprocess.run([cc, "-O2", "-fno-builtin", "-DOMIT_COM_ERR", "-I" + str(lib),
                            "-I" + str(lib / "ext2fs"), "-I" + str(SOURCE.parents[1]),
                            "-De2p_os2string=canonical_os2string", "-De2p_string2os=canonical_string2os",
                            "-c", SOURCE, "-o", oracle], check=True)
            subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", TEST / "compare.c", oracle,
                            candidate, *companions, "-Wl,--wrap=malloc", "-Wl,--gc-sections", *libraries, "-o", exe], check=True)
            results = {}
            for locale in ("C", "C.UTF-8"):
                results[locale] = int(subprocess.check_output([exe, locale]))
            memcheck = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=97", "--leak-check=full",
                                               "--errors-for-leak-kinds=all", exe, "C"])
            if min(results.values()) <= 0 or int(memcheck) != results["C"]:
                raise ValueError("incomplete OS-name comparison")
            records[cc] = dict(cases=results, memcheck_cases=int(memcheck))
    if records["gcc"] != records["clang-18"]:
        raise ValueError("canonical compiler coverage differs")
    proof = dict(canonical_sha256=digest(SOURCE), helper_sha256=digest(HELPER), driver_sha256=digest(TEST/"compare.c"),
                 compilers=records, comparisons=sum(sum(item["cases"].values()) for item in records.values()))
    if archive:
        proof["archive_sha256"] = digest(archive)
        proof["control_sha256"] = digest(control)
        proof["companion_objects"] = {p.name: digest(p) for p in companions}
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mounted", action="store_true")
    cli.add_argument("--archive", type=Path)
    cli.add_argument("--control", type=Path, default=ROOT / "work/analysis/patch-refreshed-projection/release.json")
    args = cli.parse_args()
    if args.mounted:
        print(json.dumps(verify(args.archive, args.control), indent=2, sort_keys=True))
    else:
        flags = (["--archive", Path("/work") / args.archive.resolve().relative_to(ROOT),
                  "--control", Path("/work") / args.control.resolve().relative_to(ROOT)] if args.archive else [])
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-v", VOLUME + ":/oracle:ro",
                        "-w", "/tmp", IMAGE, "python3", "-B", "/work/scripts/test_e2fsprogs_os_names.py",
                        "--mounted", *flags], check=True)
