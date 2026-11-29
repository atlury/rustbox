#!/usr/bin/env python3
"""Compare the bounded getopt slot rotation with the canonical GNU exchange function."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from hashlib import sha256
from math import comb
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, write_result

PACKAGES = {
    "inetutils-2.8": ("lib", "f3cc915d7d4d18e77a3889db0aa05f2d77510177a297208c3d3780d5ac540ab9",
                      "a057c2e947145db4712bc18c81d8e0340fb2978d3fb3d4379bf559c90506988c"),
    "tar-1.35": ("gnu", "406c47d13af17559a238d75577301677cd0dd7a8a4bc77116cf3a94c58ba5afa",
                 "b53eba0aceb6e46f0b39f77d47333318d09c46264ec096fa1c4e1df83f0ebfb8"),
    "gawk-5.4.0": ("support", "4a97033af3a1914c8effc3871a723c04f94b0d632a99922b89b4c0fb2a11e22a",
                   "2a6f33c53b2a2c8b017b03be0154a857bd66230d5130fb9057b272cb1160c707"),
}
HELPER = ROOT / "compat/gnulib/getopt_exchange.rs"
FIXTURE = ROOT / "tests/gnulib-getopt-exchange"


def source_path(package):
    return ROOT / "work/upstream" / package / PACKAGES[package][0] / "getopt.c"


def replacement(package):
    result = HELPER.read_bytes()
    if package == "gawk-5.4.0":
        result = result.replace(b".rpl_optind", b".optind")
    return result


def canonical(package):
    source = source_path(package)
    data = source.read_bytes()
    start = data.index(b"exchange (char **argv, struct _getopt_data *d)\n{")
    body = data[start:data.index(b"\n}", start) + 2]
    if (digest(source), sha256(body).hexdigest()) != PACKAGES[package][1:]:
        raise ValueError(f"unrecognized canonical exchange function in {source}")
    prefix = b""
    if package == "gawk-5.4.0":
        # The upstream standalone configuration compiles the non-libc SWAP_FLAGS definition.
        start = data.index(b"#ifdef _LIBC\n/* Stored original parameters.")
        prefix = data[start:data.index(b"/* Exchange two adjacent", start)]
    return prefix + b"static void\n" + body + b"\n"


def compare(package):
    source = source_path(package)
    # Four payload/base combinations, and every ordering of three cut points.
    rotations, total = 4 * comb(34, 3), 4 * 34 ** 3
    compilers = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "canonical-exchange.inc").write_bytes(canonical(package))
        (root / "exchange.rs").write_bytes(replacement(package))
        probe = (FIXTURE / "probe.rs").read_bytes().replace(b"../../compat/gnulib/getopt_exchange.rs", b"exchange.rs")
        if package == "gawk-5.4.0":
            probe = probe.replace(b"rpl_optind:", b"optind:").replace(
                b"    __first_nonopt:", b"    __posixly_correct: c_int,\n    __first_nonopt:")
        (root / "probe.rs").write_bytes(probe)
        for rust in ("1.99.0", "nightly-2023-04-15"):
            archive = root / "exchange.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-C", "opt-level=2", "-C", "panic=abort", root / "probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                exe = root / "compare"
                subprocess.run([cc, "-O2", "-I" + str(source.parent), "-I" + str(root),
                                FIXTURE / "compare.c", archive, "-lm", "-lpthread", "-ldl", "-o", exe], check=True)
                raw = subprocess.check_output([exe])
                if list(map(int, raw.split())) != [rotations, total - rotations]:
                    raise ValueError("incomplete getopt state coverage")
                checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=121", exe])
                if checked != raw:
                    raise ValueError("native and Memcheck permutation results differ")
                compilers[rust + "/" + cc] = dict(rotated=rotations, idle=total - rotations, memcheck=total)
    return dict(compilers=compilers, source_sha256=digest(source), function_sha256=PACKAGES[package][2],
                header_sha256=digest(source.with_name("getopt_int.h")), helper_sha256=sha256(replacement(package)).hexdigest(),
                fixture_sha256={n: digest(FIXTURE / n) for n in ("probe.rs", "compare.c")})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--package", choices=PACKAGES, default="inetutils-2.8")
    args = cli.parse_args()
    write_result(args.output, compare(args.package))
