#!/usr/bin/env python3
"""Compare the exact generated native-endian attribute readers with canonical IPRoute2 in Linux."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from iproute2_attr_readers import CANONICAL, HEADER, ORIGINAL, ROOT, TEMPLATE, UAPI_HEADER, UAPI_SHA256, digest, reader

TEST = ROOT / "tests/iproute2-attr-readers/compare.c"


def verify():
    if digest(HEADER) != CANONICAL or digest(UAPI_HEADER) != UAPI_SHA256:
        raise ValueError("canonical IPRoute2 header changed")
    probe = [b"""#![no_std]
#![allow(non_camel_case_types)]
#[repr(C)] pub struct rtattr { rta_len: u16, rta_type: u16 }
const RTA_ALIGNTO: u32 = 4;
"""]
    for name in ORIGINAL:
        bits = name.split("_u")[-1]
        probe.extend((f"type __u{bits} = u{bits};".encode(), reader(name),
                      f'#[no_mangle] pub unsafe extern "C" fn rustbox_u{bits}(p: *const rtattr) -> u{bits} {{ unsafe {{ {name}(p) }} }}'.encode()))
    results = {}
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source = directory / "probe.rs"
        source.write_bytes(b"\n".join(probe))
        for rust in ("1.99.0", "nightly-2023-04-15"):
            obj = directory / (rust + ".o")
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=lib", "--emit=obj", "-Cpanic=abort",
                            "-Copt-level=2", "-Dunsafe-op-in-unsafe-fn", source, "-o", obj], check=True)
            for cc in ("gcc", "clang-18"):
                exe = directory / cc
                includes = ["-I", HEADER.parent, "-I", HEADER.parent / "uapi"]
                deps = subprocess.check_output([cc, "-M", *includes, TEST], text=True).split()
                if str(HEADER) not in deps or str(UAPI_HEADER) not in deps:
                    raise ValueError("compiler did not include the pinned routing headers")
                subprocess.run([cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", *includes, TEST, obj, "-o", exe], check=True)
                raw = subprocess.check_output([exe])
                if raw != b"40960 4\n" or subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=95", exe]) != raw:
                    raise ValueError("incomplete IPRoute2 native-width comparisons")
                results[rust + "/" + cc] = dict(comparisons=40960, guard_page_comparisons=4, memcheck=True)
    return dict(profiles=results, template_sha256=digest(TEMPLATE), canonical_header_sha256=CANONICAL,
                uapi_header_sha256=UAPI_SHA256, driver_sha256=digest(TEST), probe_sha256=digest(Path(__file__)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", action="store_true")
    if parser.parse_args().mounted:
        print(json.dumps(verify(), sort_keys=True, indent=2))
    else:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "/work/scripts/test_iproute2_attr_readers.py",
                        "--mounted"], check=True)
