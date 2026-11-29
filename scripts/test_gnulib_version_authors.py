#!/usr/bin/env python3
"""Compare the emitted counted and variadic author formatters with the corresponding GNU C functions."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from gnulib_version_authors import COUNTED, SOURCES, VA, replace_function
from verify_unused_type_rebase import ROOT, digest, read, write_result

FIXTURE = ROOT / "tests/gnulib-version-authors"
LOCALES = ["C", "C.utf8", "fr_FR.iso88591", "sv_SE.iso88591"]
CASES = len(LOCALES) * (14 * 2 * 2 + 13 * 2) * 4


def canonical_source(src, counted):
    original = src.read_text()
    year, = re.findall(r"enum \{ COPYRIGHT_YEAR = (\d+) \};", original)
    # Keep each package's complete C functions, its text domain, and its year.
    translate = '(s)' if 'dcgettext(' not in counted else ('dcgettext("gnulib", s, LC_MESSAGES)' if 'c"gnulib"' in counted else 'dcgettext(NULL, s, LC_MESSAGES)')
    c = ("#include <stdio.h>\n#include <stdarg.h>\n#include <libintl.h>\n#include <locale.h>\n"
         "extern const char version_etc_copyright[];\n#define _(s) " + translate +
         "\n#define COPYRIGHT_YEAR " + year + "\n#define version_etc_arn canonical_counted\n"
         "#define version_etc_va canonical_variadic\n")
    for name in ("version_etc_arn","version_etc_va"):
        start = original.index("void\n" + name + " (")
        end = original.index("\n}", original.index("\n{",start)) + 2
        c += original[start:end] + "\n"
    return c,year


def compare(inventory, bodies):
    rank = read(inventory)
    locales = LOCALES
    samples = {}
    for key, modules in rank["archives"].items():
        module, = modules.values()
        profile = module["functions"]
        hashes = profile["version_etc_arn"]["before"], profile["version_etc_va"]["before"]
        package = Path(key).parts[2]
        if package in samples and samples[package] != hashes:
            raise ValueError("conflicting author implementations within package")
        samples[package] = hashes
    if samples.keys() != SOURCES.keys():
        raise ValueError("expected the six measured GNU packages")
    results = {}
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        for package,(counted,va) in sorted(samples.items()):
            src = ROOT / "work/upstream" / package / SOURCES[package] / "version-etc.c"
            if digest(src) != rank["canonical"][package] or va != VA:
                raise ValueError("unexpected canonical version-etc source or generated ABI")
            parts = []
            for h in (counted,va):
                body = bodies / (h + ".rs")
                if digest(body) != h:
                    raise ValueError("generated compiler body differs")
                parts.append(replace_function(body.read_bytes()).decode())
            c,year = canonical_source(src, parts[0])
            rust = (FIXTURE / "abi.rs").read_text() + "\nconst COPYRIGHT_YEAR: i32 = " + year + ";\n" + "\n".join(parts)
            rust = rust.replace("version_etc_arn", "rust_counted").replace("version_etc_va", "rust_variadic")
            (d / "trial.rs").write_text(rust)
            (d/"canonical.c").write_text(c)
            archive = d/"libtrial.a"
            subprocess.run(["rustc","+1.99.0","--edition=2021","--crate-type=staticlib","-Copt-level=2","-Cpanic=abort",
                            d/"trial.rs","-o",archive], check=True, env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
            profiles = {}
            for cc in ("gcc","clang-18"):
                exe = d/"compare"
                subprocess.run([cc,"-std=c11","-O2","-Wall","-Wextra","-Werror",d/"canonical.c",FIXTURE/"compare.c",
                                archive,"-ldl","-lpthread","-lm","-o",exe],check=True)
                counts = {}
                for mode,flag in (("native",[]),("memcheck",["valgrind","--quiet","--error-exitcode=99"])):
                    count = int(subprocess.check_output([*flag,exe,*locales],timeout=600))
                    if count != CASES:
                        raise ValueError(f"incomplete GNU author corpus for {package}/{cc}")
                    counts[mode] = count
                profiles[cc] = counts
            results[package] = dict(canonical_sha256=digest(src),year=int(year),counted_source_sha256=counted,
                                    variadic_source_sha256=va, profiles=profiles)
    return dict(packages=results,locales=locales,fixtures={f:digest(FIXTURE/f) for f in ("compare.c","abi.rs")})


def checked():
    path = ROOT / "evidence/gnulib-version-authors-oracle.json"
    rank = read(ROOT / "evidence/gnulib-version-authors-source.json")
    result = read(path)
    if (set(result["packages"]) != set(SOURCES) or result["locales"] != LOCALES
            or result["fixtures"] != {name: digest(FIXTURE / name) for name in ("compare.c", "abi.rs")}):
        raise ValueError("incomplete GNU author formatter comparison")
    for package, directory in SOURCES.items():
        source = ROOT / "work/upstream" / package / directory / "version-etc.c"
        record = result["packages"][package]
        year, = re.findall(r"enum \{ COPYRIGHT_YEAR = (\d+) \};", source.read_text())
        profiles = {cc: dict(native=CASES, memcheck=CASES) for cc in ("gcc", "clang-18")}
        if (record["canonical_sha256"] != digest(source) or record["canonical_sha256"] != rank["canonical"][package]
                or record["profiles"] != profiles or record["year"] != int(year)
                or record["counted_source_sha256"] not in COUNTED or record["variadic_source_sha256"] != VA):
            raise ValueError(f"invalid author formatter or GNU coverage for {package}")
        for key, modules in rank["archives"].items():
            if Path(key).parts[2] == package:
                module, = modules.values()
                for name, field in (("version_etc_arn", "counted_source_sha256"), ("version_etc_va", "variadic_source_sha256")):
                    if module["functions"][name]["before"] != record[field]:
                        raise ValueError(f"tested function differs from the selected {key} module")
    return digest(path)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for field in ("inventory","bodies","output"):
        cli.add_argument(field,type=Path)
    a=cli.parse_args()
    write_result(a.output,compare(a.inventory,a.bodies))
