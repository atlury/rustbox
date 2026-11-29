#!/usr/bin/env python3
"""Compare Linux path-component offsets and lengths against each package's pinned GNU source."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, write_result

PACKAGES = {
    "bison-3.8.2": "lib", "diffutils-3.12": "lib", "findutils-4.10.0": "gl/lib",
    "grep-3.12": "lib", "gzip-1.14": "lib", "inetutils-2.8": "lib",
    "patch-2.8": "lib", "sed-4.10": "lib", "tar-1.35": "gnu",
}
HELPER = ROOT / "compat/gnulib/basename.rs"
FIXTURE = ROOT / "tests/gnulib-basename/compare.c"
CASES = 2 * sum(6 ** n for n in range(6)) + 255 + 40


def inputs(package):
    directory = ROOT / "work/upstream" / package / PACKAGES[package]
    c_file = directory / "basename-lgpl.c"
    data = c_file.read_bytes()
    start = data.index(b"char *\nlast_component (")
    end = data.index(b"\n}", data.index(b"\nbase_len (", start)) + 2
    return directory, data[start:end], dict(source_sha256=digest(c_file), filename_header_sha256=digest(directory / "filename.h"))


def run():
    checked, packages = {}, {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        helper = HELPER.read_bytes().replace(b"fn last_component(", b"fn rust_last_component(").replace(
            b"fn base_len(", b"fn rust_base_len(")
        rust = folder / "probe.rs"
        rust.write_bytes(b"#![allow(non_camel_case_types)]\ntype size_t = usize;\n" + helper)
        for version in ("1.99.0", "nightly-2023-04-15"):
            lib = folder / "probe.a"
            subprocess.run(["rustc", "+" + version, "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                            "-C", "panic=abort", rust, "-o", lib], check=True)
            for package in PACKAGES:
                source, body, hashes = inputs(package)
                (folder / "upstream.inc").write_bytes(body)
                entry = packages.setdefault(package, dict(**hashes, profiles={}))
                for cc in ("gcc", "clang-18"):
                    exe = folder / "compare"
                    subprocess.run([cc, "-O2", "-D_GNU_SOURCE", "-DDOUBLE_SLASH_IS_DISTINCT_ROOT=0",
                                    "-I" + str(folder), "-I" + str(source), FIXTURE, lib, "-ldl", "-lpthread", "-lm",
                                    "-o", exe], check=True)
                    signature = digest(exe)
                    if signature not in checked:
                        for command in ([exe], ["valgrind", "--quiet", "--error-exitcode=121", exe]):
                            if int(subprocess.check_output(command)) != CASES:
                                raise ValueError("incomplete path component differential")
                        checked[signature] = dict(cases=CASES, memcheck=CASES)
                    entry["profiles"][version + "/" + cc] = signature
    return dict(packages=packages, executables=checked, helper_sha256=digest(HELPER), fixture_sha256=digest(FIXTURE))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    write_result(args.output, run())
