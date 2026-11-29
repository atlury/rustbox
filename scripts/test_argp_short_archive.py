#!/usr/bin/env python3
"""Compare the cold GNU dnsdomainname archive against both canonical command binaries."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from test_gnulib_argp_short import checked
from verify_unused_type_rebase import ROOT, digest, read, write_result

CASES = ((b"-?",), (b"-V",), (b"--help",), (b"--usage",), (b"--version",), (b"-#",),
         (b"-\x80",), (b"-\xff",), (b"--nonexistent",), (b"--help=extra",))


def compare(folder):
    pilot = read(folder / "pilot.json")
    name = "dnsdomainname"
    archive = (folder / Path(pilot["archive"]).name).resolve()
    if archive.name != "libdnsdomainname_audit.a" or digest(archive) != pilot["candidate_sha256"]:
        raise ValueError("unexpected cold short-option archive")
    oracle = checked(ROOT / "evidence/gnulib-argp-short-oracle.json")
    pins = read(ROOT / "evidence/inetutils-2.8-oracle.json")["binaries"]
    programs = {cc: Path("/rustbox-inetutils") / ("oracle-" + cc) / "src" / name for cc in ("gcc", "clang")}
    if any(digest(exe) != pins[cc][name]["sha256"] for cc, exe in programs.items()):
        raise ValueError("canonical dnsdomainname executable changed")
    locales = read(ROOT / "evidence/gnulib-argp-short-oracle.json")["locales"]
    with TemporaryDirectory() as tmp:
        actual = Path(tmp) / name
        entry = "rustbox_inetutils_dnsdomainname_main"
        cmd = ["clang-18", "-O2", "-DRUSTBOX_INETUTILS_ENTRY=" + entry, ROOT / "bridges/inetutils_program_main.c",
               archive, "-Wl,--gc-sections", "-Wl,--trace-symbol=" + entry, "-ldl", "-lpthread", "-lm", "-lrt",
               "-lutil", "-o", actual]
        linked = subprocess.run(cmd, capture_output=True, text=True, check=True)
        if not any(str(archive) + "(" in line and "definition of " + entry in line for line in linked.stderr.splitlines()):
            raise ValueError("tested entry did not originate in the measured archive")
        programs["candidate"] = actual
        for locale in locales:
            env = dict(os.environ, LANG="C", LANGUAGE="C", LC_MESSAGES="C", LC_CTYPE=locale)
            env.pop("LC_ALL", None)
            for args in CASES:
                observed = {}
                for label, exe in programs.items():
                    run = subprocess.run([name.encode(), *args], executable=exe, env=env, cwd=tmp,
                                         stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
                    observed[label] = (run.returncode, run.stdout, run.stderr)
                if observed["candidate"] != observed["gcc"] or observed["candidate"] != observed["clang"]:
                    raise ValueError(f"GNU short-option output mismatch in {locale} for {args!r}")
        return dict(archive_sha256=digest(archive), pilot_sha256=digest(folder / "pilot.json"), predicate_oracle_sha256=oracle,
                    compilers={k:digest(v) for k,v in programs.items()}, locales=locales, arguments=[[a.hex() for a in case] for case in CASES],
                    comparisons=2 * len(locales) * len(CASES))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, compare(args.folder))
