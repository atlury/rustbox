#!/usr/bin/env python3
"""Compare emitted Rust classification masks and thread locales on both supported compilers."""
# SPDX-License-Identifier: 0BSD
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from glibc_ctype_values import portable_helper
from test_glibc_case_values import FIXTURE as CASE_FIXTURE, HELPER as CASE_HELPER
from rank_ctype_bytes import FLAGS
from verify_unused_type_rebase import ROOT, digest, read, write_result

FIXTURE = ROOT / "tests/ctype-values"


def compare():
    baseline = read(ROOT / "evidence/glibc-ctype-values.json")
    threads = read(ROOT / "evidence/glibc-ctype-thread-local.json")
    locales = sorted(baseline["locales"])
    expected_rows = threads["results"]["gcc/native"]
    helper = portable_helper(FLAGS)
    profiles = {}
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        (stage / "ctype.rs").write_bytes(helper)
        probe = (FIXTURE / "probe.rs").read_text().replace("../../compat/linux/ctype.rs", "ctype.rs")
        (stage / "probe.rs").write_text(probe.replace("#[unsafe(no_mangle)]", "#[no_mangle]"))
        for toolchain in ("1.99.0", "nightly-2023-04-15"):
            archive = stage / "libclassify.a"
            subprocess.run(["rustc", "+" + toolchain, "--edition=2021", "--crate-type=staticlib", "-Copt-level=2",
                            "-Cpanic=abort", stage / "probe.rs", "-o", archive], check=True)
            for cc in ("gcc", "clang-18"):
                outputs = {}
                for source in ("probe.c", "thread_local.c"):
                    exe = stage / "compare"
                    subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                                    FIXTURE / source, archive, "-ldl", "-lm", "-o", exe], check=True)
                    args = locales if source == "probe.c" else []
                    for mode in ("native", "memcheck"):
                        prefix = ["valgrind", "--quiet", "--error-exitcode=99"] if mode == "memcheck" else []
                        data = subprocess.check_output([*prefix, exe, *args], timeout=300)
                        if source == "probe.c":
                            block = 256 * len(FLAGS) * 4
                            rows = {loc: sha256(data[i*block:(i+1)*block]).hexdigest() for i, loc in enumerate(locales)}
                            if len(data) != len(locales) * block or rows != baseline["locales"]:
                                raise ValueError("classification bytes differ from the canonical glibc locale outputs")
                        elif [list(map(int, line.split())) for line in data.splitlines()] != expected_rows:
                            raise ValueError("classification changed in a concurrent thread locale")
                        outputs[source + "/" + mode] = sha256(data).hexdigest()
                profiles[toolchain + "/" + cc] = outputs
    return dict(helper_sha256=sha256(helper).hexdigest(), profiles=profiles, locales=locales,
                mask_cases_per_run=baseline["comparisons_per_run"], thread_cases_per_run=threads["comparisons_per_run"],
                fixtures={p:digest(FIXTURE / p) for p in ("probe.c", "thread_local.c", "probe.rs")})


def checked():
    classes = ROOT / "evidence/glibc-portable-classification.json"
    cases = ROOT / "evidence/glibc-case-conversion-values.json"
    a, b = read(classes), read(cases)
    locales = sorted(read(ROOT / "evidence/glibc-ctype-values.json")["locales"])
    profiles = {r + "/" + c for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    modes = {f + "/" + m for f in ("probe.c", "thread_local.c") for m in ("native", "memcheck")}
    canonical = a["profiles"].get("1.99.0/gcc", {})
    if (a["helper_sha256"] != sha256(portable_helper(FLAGS)).hexdigest() or b["helper_sha256"] != digest(CASE_HELPER)
            or a["locales"] != locales or b["locales"] != locales or set(a["profiles"]) != profiles
            or a["fixtures"] != {n:digest(FIXTURE / n) for n in ("probe.c", "thread_local.c", "probe.rs")}
            or b["fixtures"] != {n:digest(CASE_FIXTURE / n) for n in ("compare.c", "probe.rs")}
            or set(canonical) != modes or any(p != canonical for p in a["profiles"].values())
            or any(canonical[f + "/native"] != canonical[f + "/memcheck"] for f in ("probe.c", "thread_local.c"))
            or a["mask_cases_per_run"] != len(locales) * 256 * 12 or a["thread_cases_per_run"] != 4 * 32 * 256 * 12
            or set(b["profiles"]) != {p + "/" + m for p in profiles for m in ("static", "dynamic")}
            or any(v["comparisons"] != len(locales) * 1282 * 2 * 4 or not v["extended_changes"]
                   or (k.endswith("/dynamic") and v["memcheck"] != v["comparisons"]) for k,v in b["profiles"].items())):
        raise ValueError("glibc classification or case-conversion oracle differs from the selected helpers")
    return dict(classification=digest(classes), case_conversion=digest(cases))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    write_result(parser.parse_args().output, compare())
