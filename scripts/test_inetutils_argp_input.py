#!/usr/bin/env python3
"""Compare GNU's parser-group input lookup and the bounded Rust implementation on the real layouts."""
# SPDX-License-Identifier: LGPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import re
from shutil import copyfile
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

SOURCE = ROOT / "work/upstream/inetutils-2.8/lib/argp-parse.c"
CANONICAL = "fb95f466bccb4bc74138f720924dd3eba950ef070ed656a149faeb0d3434ceec"
MODULE = ROOT / "work/analysis/inetutils-2.8/program-translations/ping/ping-audit/src/lib/argp_parse.rs"
LAYOUT_HASH = "b2d1481c8dd636a7f33f96e674327b4b475793062d0012493ef95205b8085af4"
HELPER = ROOT / "compat/inetutils/argp_input.rs"
FIXTURE = ROOT / "tests/inetutils-argp-input"
CASES = 64 * 17 * 17 * 9 + 2


def layout(data):
    blocks = []
    for name in (b"group", b"_getopt_data", b"argp_state", b"parser"):
        found = re.findall(rb"(?ms)^pub struct " + name + rb" \{.*?^\}", data)
        if len(found) != 1:
            raise ValueError(f"unrecognized translated {name!r} layout")
        blocks.append(b"#[repr(C)]\n" + found[0])
    parser_type = re.findall(rb"(?ms)^pub type argp_parser_t = .*?^>;", data)
    if len(parser_type) != 1:
        raise ValueError("unrecognized GNU parser callback ABI")
    return b"\n".join([*blocks, *parser_type]) + b"\n"


def compare():
    if digest(SOURCE) != CANONICAL:
        raise ValueError("unexpected native GNU parser")
    declarations = layout(MODULE.read_bytes())
    if sha256(declarations).hexdigest() != LAYOUT_HASH:
        raise ValueError("GNU group and parser ABI declarations differ")
    profiles = {}
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        (stage / "layout.rs").write_bytes(declarations)
        helper = HELPER.read_bytes().replace(b'pub unsafe extern "C" fn _argp_input(',
                                             b'#[no_mangle]\npub unsafe extern "C" fn rustbox_argp_input(')
        (stage / "lookup.rs").write_bytes(helper)
        copyfile(FIXTURE / "probe.rs", stage / "probe.rs")
        for rust in ("1.99.0", "nightly-2023-04-15"):
            lib = stage / "probe.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                            "-C", "panic=abort", stage / "probe.rs", "-o", lib], check=True)
            for compiler, cc in (("gcc", "gcc"), ("clang", "clang-18")):
                build = Path("/rustbox-inetutils") / ("oracle-" + compiler)
                native = build / "lib/libgnu.a"
                exe = stage / "compare"
                subprocess.run([cc, "-O2", "-DHAVE_CONFIG_H", "-ffunction-sections", "-fdata-sections",
                                "-I" + str(build / "lib"), "-I" + str(SOURCE.parent), "-I" + str(build),
                                FIXTURE / "compare.c", lib, native, "-Wl,--gc-sections", "-ldl", "-lpthread",
                                "-lm", "-o", exe], check=True)
                for command in ([exe], ["valgrind", "--quiet", "--error-exitcode=121", exe]):
                    if int(subprocess.check_output(command)) != CASES:
                        raise ValueError("incomplete parser group comparison")
                profiles[rust + "/" + cc] = dict(cases=CASES, memcheck=CASES, canonical_library_sha256=digest(native))
    return dict(canonical_sha256=CANONICAL, helper_sha256=digest(HELPER), layout_sha256=sha256(declarations).hexdigest(),
                fixture_sha256={f: digest(FIXTURE / f) for f in ("probe.rs", "compare.c")}, compilers=profiles)


def checked_lookup():
    path = ROOT / "evidence/inetutils-argp-input-oracle.json"
    oracle = read(path)
    profiles = {r + "/" + cc for r in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang-18")}
    if (digest(SOURCE) != CANONICAL or oracle["canonical_sha256"] != CANONICAL
            or oracle["helper_sha256"] != digest(HELPER) or oracle["layout_sha256"] != LAYOUT_HASH
            or oracle["fixture_sha256"] != {name: digest(FIXTURE / name) for name in ("probe.rs", "compare.c")}
            or set(oracle["compilers"]) != profiles
            or any(v["cases"] != CASES or v["memcheck"] != CASES for v in oracle["compilers"].values())):
        raise ValueError("parser group lookup differs from the canonical source or ABI tests")
    return digest(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, compare())
