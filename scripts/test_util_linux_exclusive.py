#!/usr/bin/env python3
"""Differentially verify bounded exclusive-option groups against the util-linux header."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

CANONICAL = "d7de4beaf0fe48eafa769d1374ec053f2832720e4050670f835205b469bae2af"
HELPER = ROOT/"compat/util-linux/exclusive_options.rs"
TEST = ROOT/"tests/util-linux-exclusive-options"
CASES = 121303


def canonical():
    data = (ROOT/"work/upstream/util-linux-2.42.4/include/optutils.h").read_bytes()
    start = data.index(b"static inline void err_exclusive_options(")
    stop = data.index(b"\n}", start) + 2
    body = data[start:stop]
    if sha256(body).hexdigest() != CANONICAL:
        raise ValueError("unexpected util-linux exclusive-option implementation")
    return body


def check(*, host=False):
    profiles = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        (root/"canonical.inc").write_bytes(canonical())
        shutil.copyfile(HELPER,root/HELPER.name)
        shutil.copyfile(TEST/"probe.rs",root/"probe.rs")
        for rust in (["host"] if host else ["1.99.0","nightly-2023-04-15"]):
            archive = root/"probe.a"
            subprocess.run(["rustc",*([] if host else ["+"+rust]),"--edition=2021","--crate-type=staticlib",
                            "-C","opt-level=2","-C","panic=abort",root/"probe.rs","-o",archive],check=True)
            for cc in (["cc"] if host else ["gcc","clang-18"]):
                exe = root/"compare"
                subprocess.run([cc,"-std=c11","-Wall","-Wextra","-Werror","-O2","-I",root,
                                TEST/"compare.c",archive,"-o",exe],check=True)
                count = int(subprocess.check_output([exe]))
                if count != CASES:
                    raise ValueError("incomplete exclusive-option comparisons")
                checked = None
                if not host:
                    checked = int(subprocess.check_output(["valgrind","--quiet","--error-exitcode=95",exe]))
                    if checked != count:
                        raise ValueError("incomplete exclusive-option Memcheck")
                profiles[rust+"/"+cc] = dict(compared=count,memcheck=checked)
    return dict(canonical_function_sha256=CANONICAL, helper_sha256=digest(HELPER),
                driver_sha256=digest(TEST/"compare.c"),probe_sha256=digest(TEST/"probe.rs"),compilers=profiles)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--host",action="store_true",help="run one native compiler pair without Memcheck")
    args = cli.parse_args()
    print(json.dumps(check(host=args.host),indent=2,sort_keys=True))
