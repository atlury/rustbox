#!/usr/bin/env python3
"""Compare a typed validation of GNU help columns against the canonical function and table."""
# SPDX-License-Identifier: LGPL-3.0-or-later
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from test_inetutils_argp_usage import CANONICAL, SOURCE
from verify_unused_type_rebase import ROOT, digest, write_result

HELPER = ROOT / "compat/inetutils/help_columns.rs"
FIXTURE = ROOT / "tests/inetutils-help-columns"


def compare():
    if digest(SOURCE) != CANONICAL:
        raise ValueError("unexpected GNU argp source")
    data = SOURCE.read_bytes()
    begin = data.index(b"/* Default parameters.  */")
    end = data.index(b"/* Read user options from the environment", begin)
    results = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "canonical-columns.inc").write_bytes(data[begin:end])
        for rust in ("1.99.0", "nightly-2023-04-15"):
            lib = root / "columns.a"
            subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib",
                            "-C", "opt-level=2", "-C", "panic=abort", FIXTURE / "probe.rs", "-o", lib], check=True)
            for cc in ("gcc", "clang-18"):
                exe = root / "compare"
                subprocess.run([cc, "-O2", "-I" + str(root), FIXTURE / "compare.c", lib,
                                "-lpthread", "-ldl", "-lm", "-o", exe], check=True)
                outcome = subprocess.check_output([exe])
                passed, rejected = map(int, outcome.split())
                if passed != 10 or passed + rejected != 6 * 729 * 2:
                    raise ValueError("incomplete GNU help-column validation")
                checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=121", exe])
                if checked != outcome:
                    raise ValueError("GNU help column validation differs under Memcheck")
                results[rust + "/" + cc] = dict(accepted=passed, rejected=rejected, memcheck=passed + rejected)
    return dict(compilers=results, canonical_sha256=CANONICAL, helper_sha256=digest(HELPER),
                fixture_sha256={n: digest(FIXTURE / n) for n in ("probe.rs", "compare.c")})


def checked_columns():
    from verify_unused_type_rebase import read
    path = ROOT / "evidence/inetutils-help-columns-oracle.json"
    report = read(path)
    expected = dict(accepted=10, rejected=8738, memcheck=8748)
    if (digest(SOURCE) != CANONICAL or report["canonical_sha256"] != CANONICAL or report["helper_sha256"] != digest(HELPER)
            or report["fixture_sha256"] != {n: digest(FIXTURE / n) for n in ("probe.rs", "compare.c")}
            or report["compilers"] != {r + "/" + c: expected for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}):
        raise ValueError("typed help-column code or canonical fixtures changed")
    return digest(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    write_result(cli.parse_args().output, compare())
