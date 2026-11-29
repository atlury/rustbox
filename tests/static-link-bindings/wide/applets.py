#!/usr/bin/env python3
"""Compare util-linux text processing against the canonical applets in both multicall dispatch modes."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

INPUT = {"C": b"one two\nthree four\n", "C.UTF-8": "á 日\né 中\n".encode()}
APPLETS = {"col": ["-b"], "colcrt": [], "colrm": ["2", "3"], "column": ["-t"], "line": [],
           "rev": [], "ul": ["--terminal", "dumb"]}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def run(executable, argv, directory, stdin, locale):
    env = dict(os.environ, LC_ALL=locale, LANG=locale, TERM="dumb", TZ="UTC0", COLUMNS="80")
    proc = subprocess.run(argv, executable=executable, cwd=directory, input=stdin, capture_output=True,
                          timeout=20, env=env)
    return dict(status=proc.returncode, stdout=proc.stdout.hex(), stderr=proc.stderr.hex())


def compare(canonical, binary):
    checksum = digest(binary)
    rows = []
    oracles = {}
    with TemporaryDirectory() as tmp:
        for name, args in APPLETS.items():
            oracle = canonical / name
            oracles[name] = digest(oracle)
            for locale, payload in INPUT.items():
                expected = run(oracle, [name, *args], tmp, payload, locale)
                if expected["status"] or not expected["stdout"]:
                    raise ValueError(f"canonical {name} failed to process {locale} text: {expected}")
                for mode, argv in (("explicit", ["rustbox", name, *args]), ("alias", [name, *args])):
                    actual = run(binary, argv, tmp, payload, locale)
                    rows.append(dict(applet=name, locale=locale, dispatch=mode, passed=actual == expected,
                                     canonical=expected, actual=actual))
    if checksum != digest(binary):
        raise ValueError("multicall executable changed during the comparisons")
    return dict(binary_sha256=checksum, canonical_sha256=oracles, cases=len(rows),
                passed=sum(row["passed"] for row in rows), rows=rows)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("canonical", type=Path)
    cli.add_argument("rustbox", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    report = compare(args.canonical.resolve(), args.rustbox.resolve())
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    raise SystemExit(report["cases"] != report["passed"])
