#!/usr/bin/env python3
"""Run guarded GNU author-list and stdio callback comparisons on an actual Rustbox compiler archive."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from gnulib_version_authors import SOURCES
from test_gnulib_version_authors import FIXTURE, canonical_source
from verify_unused_type_rebase import ROOT, digest, read, write_result


def compare(folder, bodies, oracle):
    pilot = read(folder / "pilot.json")
    key = pilot["archive"]
    package = Path(key).parts[2]
    archive = (folder / Path(key).name).resolve()
    reference = read(oracle)
    source = ROOT / "work/upstream" / package / SOURCES[package] / "version-etc.c"
    record = reference["packages"][package]
    counted = bodies / (record["counted_source_sha256"] + ".rs")
    stage = pilot["ffi_passes"]["gnulib-version-authors"]["facts"]
    module, = stage["modules"].values()
    if (digest(archive) != pilot["candidate_sha256"] or digest(source) != record["canonical_sha256"]
            or digest(counted) != module["version_etc_arn"]["before"] or stage["raw_pointer_types_removed"] != 3
            or module["version_etc_va"]["before"] != record["variadic_source_sha256"]):
        raise ValueError("compiler archive differs from the GNU source comparison")
    c,year = canonical_source(source, counted.read_text())
    profiles = {}
    locales = reference["locales"]
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d/"canonical.c").write_text(c)
        for cc in ("gcc","clang-18"):
            flags = [cc,"-std=c11","-O2","-Wall","-Wextra","-Werror"]
            check = d/"check.o"
            subprocess.run([*flags,"-Drust_counted=version_etc_arn","-Drust_variadic=version_etc_va",
                            "-Dversion_etc_copyright=fixture_copyright","-c",FIXTURE/"compare.c","-o",check],check=True)
            exe = d/"compare"
            trace = subprocess.run([*flags,d/"canonical.c",check,archive,"-Wl,--gc-sections",
                                    "-Wl,--trace-symbol=version_etc_arn","-Wl,--trace-symbol=version_etc_va",
                                    "-o",exe,"-ldl","-lpthread","-lm","-lrt","-lutil"],check=True,capture_output=True,text=True)
            if any(not any(str(archive)+"(" in line and "definition of "+symbol in line for line in trace.stderr.splitlines())
                   for symbol in ("version_etc_arn","version_etc_va")):
                raise ValueError("tested author formatter did not come from the measured archive")
            counts = {}
            for mode,opts in (("native",[]),("memcheck",["valgrind","--quiet","--error-exitcode=99"])):
                counts[mode] = int(subprocess.check_output([*opts, exe, *locales],timeout=600))
            if counts != record["profiles"][cc] or year != str(record["year"]):
                raise ValueError("compiled author array did not pass the full canonical corpus")
            profiles[cc] = counts
    return dict(archive=key,archive_sha256=digest(archive),pilot_sha256=digest(folder/"pilot.json"),
                oracle_sha256=digest(oracle),source_sha256=digest(source),profiles=profiles)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("folder","bodies","oracle","output"):
        parser.add_argument(name,type=Path)
    a=parser.parse_args()
    write_result(a.output,compare(a.folder,a.bodies,a.oracle))
