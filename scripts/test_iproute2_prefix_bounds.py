#!/usr/bin/env python3
"""Check machine reads of the Rustbox IPRoute2 matcher for each prefix length with Memcheck."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from test_iproute2_prefix_match import HEADER, HEADER_SHA, HELPER, ROOT, digest
from test_routing_protocol_pilot import LIBS

FIXTURE = ROOT / "tests/iproute2-prefix-match/read-bounds.c"
CASES = 2049 + 2048 + 7 * 256 + 5


def verify(archives):
    if digest(HEADER) != HEADER_SHA:
        raise ValueError("canonical IPRoute2 prefix layout changed")
    results = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        driver = root / "driver.o"
        subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", HEADER.parent,
                        "-I", HEADER.parent / "uapi", "-c", FIXTURE, "-o", driver], check=True)
        objects = {}
        for archive in archives:
            if archive.name in objects:
                raise ValueError("duplicate routing archive")
            objects[archive.name] = archive
        if not objects:
            source = root / "probe.rs"
            source.write_text("#![no_std]\n#[repr(C)] pub struct inet_prefix { flags:u16, bytelen:u16, bitlen:i16, family:u16, data:[u32;64] }\n"
                              + HELPER.read_text())
            for version in ("1.99.0", "nightly-2023-04-15"):
                obj = root / (version + ".o")
                subprocess.run(["rustc", "+" + version, "--edition=2021", "--crate-type=lib", "--emit=obj",
                                "-Copt-level=2", "-Cpanic=abort", "-Dunsafe-op-in-unsafe-fn", source, "-o", obj], check=True)
                objects[version] = obj
        for name, obj in objects.items():
            binary = root / "check"
            subprocess.run(["gcc", "-Wl,--gc-sections", driver, obj, *(LIBS if archives else ()), "-o", binary], check=True)
            observed = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=95", binary])
            if observed != f"{CASES}\n".encode():
                raise ValueError("incomplete prefix read-boundary checks")
            results[name] = dict(cases=CASES, input_sha256=digest(obj), executable_sha256=digest(binary))
    return dict(profiles=results, fixture_sha256=digest(FIXTURE), driver_sha256=digest(Path(__file__)),
                canonical_header_sha256=digest(HEADER), helper_sha256=digest(HELPER))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--archive", type=Path, action="append", default=[])
    cli.add_argument("--mounted", action="store_true")
    args = cli.parse_args()
    if args.mounted:
        print(json.dumps(verify(args.archive), indent=2, sort_keys=True))
    else:
        inputs = [arg for p in args.archive for arg in ("--archive", Path("/work") / p.resolve().relative_to(ROOT))]
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B",
                        "/work/scripts/test_iproute2_prefix_bounds.py", "--mounted", *inputs], check=True)
