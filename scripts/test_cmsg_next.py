#!/usr/bin/env python3
"""Check the bounded ancillary-message iterator against native glibc in offline Linux."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

TEST = ROOT / "tests/cmsg-next"
HELPER = ROOT / "compat/linux/cmsg_next.rs"


def verify(scoped=False):
    results = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        probe = TEST / "probe.rs"
        if scoped:
            from bounded_cmsg_next import scoped_helper
            code = scoped_helper(HELPER.read_bytes().rstrip(), b"static mut current: i32 = 0;")
            fixture = probe.read_bytes().replace(b'include!("../../compat/linux/cmsg_next.rs");',
                b'mod translated { use super::{msghdr, cmsghdr}; #[allow(dead_code, non_upper_case_globals)] static mut current: i32 = 0;\n'
                + code.replace(b'unsafe extern "C" fn __cmsg_nxthdr', b'pub(super) unsafe extern "C" fn __cmsg_nxthdr')
                + b'\n} use translated::__cmsg_nxthdr;')
            probe = folder / "probe.rs"
            probe.write_bytes(fixture)
        for rust in ("1.99.0", "nightly-2023-04-15"):
            obj = folder / (rust + ".o")
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=lib", "--emit=obj",
                            "-Cpanic=abort", "-Copt-level=2", "-Dunsafe-op-in-unsafe-fn",
                            probe, "-o", obj], check=True)
            for cc in ("gcc", "clang-18"):
                exe = folder / cc
                subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                TEST/"compare.c", obj, "-o", exe], check=True)
                direct = subprocess.check_output([exe])
                checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=95", exe])
                counts = list(map(int, direct.split()))
                if checked != direct or len(counts) != 2 or counts[0] < 100000 or counts[1] != 2:
                    raise ValueError("incomplete comparison with native glibc")
                results[rust + "/" + cc] = dict(length_comparisons=counts[0], received_headers=counts[1])
    if len({tuple(v.values()) for v in results.values()}) != 1:
        raise ValueError("compiler profiles exercised different ancillary messages")
    multiarch = subprocess.check_output(["gcc", "-print-multiarch"], text=True).strip()
    report = dict(compilers=results, memcheck_runs=len(results), helper_sha256=digest(HELPER),
                driver_sha256=digest(TEST/"compare.c"), fixture_sha256=digest(TEST/"probe.rs"),
                libc=subprocess.check_output(["getconf", "GNU_LIBC_VERSION"], text=True).strip(),
                socket_header_sha256=digest(Path("/usr/include") / multiarch / "bits/socket.h"))


    if scoped:
        from hashlib import sha256
        report["scoped_helper_sha256"] = sha256(code).hexdigest()
        report["scoped_probe_sha256"] = sha256(fixture).hexdigest()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", action="store_true")
    parser.add_argument("--current-static", action="store_true")
    args = parser.parse_args()
    if args.mounted:
        print(json.dumps(verify(args.current_static), indent=2, sort_keys=True))
    else:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "/work/scripts/test_cmsg_next.py",
                        "--mounted", *(["--current-static"] if args.current_static else [])], check=True)
