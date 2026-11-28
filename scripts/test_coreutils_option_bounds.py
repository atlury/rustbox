#!/usr/bin/env python3
"""Compare bounded option-text traversal with the canonical oputs_ implementation on Linux."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

CANONICAL = "2b94a95115f30c30033104cced16bbe76f7709ec7e381e301bb5390eb4b02428"
HELPER = ROOT / "compat/coreutils/option_bounds.rs"
TEST = ROOT / "tests/coreutils-option-bounds"
CASES = 12 + 65536 + 12**4 + 4096


def canonical():
    source = (ROOT / "work/upstream/coreutils-9.12/src/system.h").read_bytes()
    start = source.index(b"  bool double_space = true;", source.index(b"oputs_ (MAYBE_UNUSED"))
    end = source.index(b"  /* write spaces before option text. */", start)
    body = source[start:end]
    if sha256(body).hexdigest() != CANONICAL:
        raise ValueError("canonical Coreutils option formatting algorithm changed")
    return body


def check():
    profiles = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "canonical.inc").write_bytes(canonical())
        for compiler in ("1.99.0", "nightly-2023-04-15"):
            archive = folder / "probe.a"
            subprocess.run(["rustc", "+" + compiler, "--edition=2021", "--crate-type=staticlib",
                            "-Cpanic=abort", "-Copt-level=2", "-Dunsafe-op-in-unsafe-fn",
                            TEST / "probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                exe = folder / cc
                subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I", folder,
                                TEST / "compare.c", archive, "-ldl", "-lpthread", "-lm", "-o", exe], check=True)
                locales = {}
                for locale in ("C", "C.UTF-8"):
                    if int(subprocess.check_output([exe, locale])) != CASES:
                        raise ValueError("incomplete canonical option comparisons")
                    locales[locale] = CASES
                if int(subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=95", exe, "C"])) != CASES:
                    raise ValueError("incomplete Memcheck run")
                profiles[compiler + "/" + cc] = dict(locales=locales, memcheck=CASES)
    return dict(compilers=profiles, canonical_sha256=CANONICAL, helper_sha256=digest(HELPER),
                probe_sha256=digest(TEST/"probe.rs"), driver_sha256=digest(TEST/"compare.c"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", action="store_true")
    if parser.parse_args().mounted:
        print(json.dumps(check(), sort_keys=True, indent=2))
    else:
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro", "-w", "/tmp",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B",
                        "/work/scripts/test_coreutils_option_bounds.py", "--mounted"], check=True)
