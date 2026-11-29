#!/usr/bin/env python3
"""Compare GNU uptime on an empty utmp file across multicall dispatch and libc link modes."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from prepare_static_glibc_sysroot import MANIFEST, prepare
from verify_unused_type_rebase import ROOT, digest, read, write_result

LOCALES = ("C", "en_US.UTF-8", "fr_FR", "tr_TR.UTF-8", "ja_JP.EUC-JP")
DISPATCH = ROOT / "work/upstream/coreutils-9.12/src/coreutils.c"


def run_cases(executable, root):
    results = {}
    for locale in LOCALES:
        proc = subprocess.run(["uptime", "empty"], executable=executable, cwd=root,
                              env=dict(os.environ, LC_ALL=locale, TZ="UTC0"), capture_output=True, timeout=20)
        if proc.returncode != 1 or not proc.stderr or not proc.stdout:
            raise ValueError(f"unexpected empty utmp result for {executable} under {locale}")
        # Mask the wall-clock time and load averages as in the public command comparison.
        output = re.sub(rb"[0-9]+(?:[.,][0-9]+)?", b"#", proc.stdout)
        results[locale] = dict(status=proc.returncode, stdout=output.hex(), stderr=proc.stderr.hex())
    return dict(binary_sha256=digest(executable), profiles=results)


def compare(build, bundle, rustbox):
    source = DISPATCH.read_text()
    start = source.index("#if HAVE_PRCTL", source.index("launch_program ("))
    prefix = source[start:source.index("  exit (prog_main", start)]
    if prefix.count("prctl (") != 2:
        raise ValueError("upstream dispatcher changed")
    objects = [build / obj for obj in ("src/libsinglebin_uptime.a", "src/libver.a", "lib/libcoreutils.a")]
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "empty").touch()
        results = {"gnu-public": run_cases(build / "src/coreutils", root)}
        flags = prepare(bundle, root / "toolchain", read(MANIFEST))
        for label, dispatch in (("direct", ""), ("dispatch", prefix)):
            main = root / "main.c"
            main.write_text("#include <config.h>\n#include <sys/prctl.h>\n"
                            "extern int single_binary_main_uptime(int,char **);\n"
                            "int main(int argc,char **prog_argv){\n" + dispatch
                            + "return single_binary_main_uptime(argc,prog_argv); }\n")
            for libc, options in (("shared", []), ("static-2.39", ["-static"]), ("static-2.44", ["-static", *flags])):
                exe = root / f"{label}-{libc}"
                subprocess.run(["clang-18", "-I" + str(build / "lib"), "-I" + str(build), "-O2", "-Wl,--gc-sections",
                                *options, main, *objects, "-lm", "-o", exe], check=True)
                results[exe.name] = run_cases(exe, root)
        # Stage the full ELF locally, as for public command verification.
        for name, path in rustbox:
            exe = root / name
            shutil.copy2(path, exe)
            results[name] = run_cases(exe, root)
            if results[name]["binary_sha256"] != digest(path):
                raise ValueError(f"staged ELF hash mismatch for {name}")
    oracle = results["gnu-public"]["profiles"]
    if results["dispatch-shared"]["profiles"] != oracle:
        raise ValueError("isolated GNU dispatch plus the shared GNU command did not reproduce the public oracle")
    return dict(driver_sha256=digest(Path(__file__)), sysroot_manifest_sha256=digest(MANIFEST),
                dispatcher_sha256=digest(DISPATCH), config_sha256=digest(build / "lib/config.h"),
                canonical_objects={str(o.relative_to(build)): digest(o) for o in objects}, results=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("build", type=Path, help="canonical GNU Coreutils build tree")
    cli.add_argument("bundle", type=Path, help="verified glibc 2.44 and binutils export")
    cli.add_argument("output", type=Path)
    cli.add_argument("--rustbox-239", type=Path)
    cli.add_argument("--rustbox-244", type=Path)
    args = cli.parse_args()
    binaries = [(name, path.resolve()) for name, path in
                (("rustbox-2.39", args.rustbox_239), ("rustbox-2.44", args.rustbox_244)) if path is not None]
    write_result(args.output, compare(args.build.resolve(), args.bundle.resolve(), binaries))
