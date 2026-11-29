#!/usr/bin/env python3
"""Exercise the guarded argp predicate with both GNU headers, Rust toolchains and thread locales."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

HEADERS = {
    "inetutils-2.8/lib/argp.h": "bd3c810b9b9e1908ba4d311cae12cbddf6abf3c6f8a9e2654258efb0b563b012",
    "tar-1.35/gnu/argp.h": "85c3e0548ddb31bd79e1a162162900668e0557aa7b63ef85390f42cbe41ae13a",
}
HELPER = ROOT / "compat/gnulib/argp_short.rs"
FIXTURE = ROOT / "tests/gnulib-argp-short"


def canonical(header):
    source = ROOT / "work/upstream" / header
    if digest(source) != HEADERS[header]:
        raise ValueError(f"unrecognized GNU argp header {header}")
    data = source.read_bytes()
    layout = re.search(rb"(?ms)^struct argp_option\n\{.*?^};", data)[0]
    flag = re.search(rb"(?m)^#define OPTION_DOC\s+0x8\b", data)[0]
    signature = b"__NTH (__option_is_short (const struct argp_option *__opt))"
    start = data.index(signature) + len(signature)
    body = data[start:data.index(b"\n}", start) + 2]
    return layout + b"\n" + flag + b"\nstatic int canonical(const struct argp_option *__opt)" + body + b"\n"


def compare():
    locales = sorted(read(ROOT / "evidence/glibc-ctype-values.json")["locales"])
    count = len(locales) * (32 * 770 + 16)
    tests = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for header in HEADERS:
            (folder / "canonical.inc").write_bytes(canonical(header))
            for rust in ("1.99.0", "nightly-2023-04-15"):
                archive = folder / f"lib{rust}.a"
                if not archive.exists():
                    subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                                    "-Copt-level=2", "-Cpanic=abort", FIXTURE / "probe.rs", "-o", archive], check=True)
                for cc in ("gcc", "clang-18"):
                    exe = folder / "compare"
                    subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", folder,
                                    FIXTURE / "compare.c", archive, "-lpthread", "-ldl", "-lm", "-o", exe], check=True)
                    checksum = digest(exe)
                    if checksum not in tests:
                        actual = {}
                        for mode, prefix in (("native", []), ("memcheck", ["valgrind", "--quiet", "--error-exitcode=99"])):
                            actual[mode] = int(subprocess.check_output([*prefix, exe, *locales]))
                        if actual != {"native": count, "memcheck": count}:
                            raise ValueError("GNU argp locale or boundary coverage differs")
                        tests[checksum] = dict(observations=actual, profiles=[])
                    tests[checksum]["profiles"].append([header, rust, cc])
    return dict(headers=HEADERS, locales=locales, helper_sha256=digest(HELPER), executables=tests,
                canonical_sha256={k: sha256(canonical(k)).hexdigest() for k in HEADERS},
                fixture_sha256={p.name: digest(p) for p in FIXTURE.iterdir() if p.is_file()})


def checked(path):
    proof = read(path)
    locales = sorted(read(ROOT / "evidence/glibc-ctype-values.json")["locales"])
    expected = {(h, rust, cc) for h in HEADERS for rust in ("1.99.0", "nightly-2023-04-15")
                for cc in ("gcc", "clang-18")}
    actual = [tuple(case) for row in proof["executables"].values() for case in row["profiles"]]
    count = len(locales) * (32 * 770 + 16)
    if (set(actual) != expected or len(actual) != len(expected) or proof["locales"] != locales
            or proof["headers"] != HEADERS or proof["helper_sha256"] != digest(HELPER)
            or proof["canonical_sha256"] != {p:sha256(canonical(p)).hexdigest() for p in HEADERS}
            or proof["fixture_sha256"] != {n:digest(FIXTURE / n) for n in ("compare.c", "probe.rs")}
            or any(row["observations"] != dict(native=count, memcheck=count) for row in proof["executables"].values())):
        raise ValueError("GNU argp oracle does not match the production predicate or test coverage")
    return digest(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, compare())
