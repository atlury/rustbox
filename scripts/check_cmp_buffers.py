#!/usr/bin/env python3
"""Exercise bounded GNU cmp buffers through both entry points and two pinned canonical compilers."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from qualify_iproute2_combined_names import write_result


def fixtures():
    yield b"", b""
    yield b"", b"x\n"
    yield b"line\n", b""
    yield b"one\ntwo\n", b"one\ntwo"
    yield b"one\ntwo\n", b"one\nTWO\n"
    yield b"\x00\xff\n\n\x80", b"\x00\xfe\n\n\xff"
    for n in (7, 8, 9, 4095, 4096, 4097, 65537):
        data = (b"\x00a\xff\n" * ((n + 3) // 4))[:n]
        yield data, data
        yield data, data[:-1] + bytes([data[-1] ^ 255])
        yield data[:-1], data


def commands(elf):
    pins = json.loads((ROOT / "evidence/diffutils-3.12-oracle.json").read_bytes())["binaries"]
    oracle = ROOT / "work/analysis/diffutils-3.12/oracle"
    flags = [
        [], ["-s"], ["-b"], ["-l"], ["-lb"], ["-n", "0"], ["-n", "8"], ["-i", "2"], ["-i", "1:3"],
    ]
    counted, statuses = 0, set()
    outcomes = sha256()
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        engines = []
        for cc in ("gcc", "clang"):
            executable = stage / cc / "cmp"
            executable.parent.mkdir()
            shutil.copy2(oracle / ("cmp-" + cc), executable)
            if digest(executable) != pins[cc]["cmp"]["sha256"]:
                raise ValueError(f"unexpected {cc} GNU cmp")
            engines.append((executable, ["cmp"]))
        local = stage / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != digest(elf):
            raise ValueError("staged multicall differs from input")
        public = stage / "cmp"
        public.symlink_to(local)
        engines.extend([(public, ["cmp"]), (local, ["rustbox", "cmp"])])
        env = dict(os.environ, LC_ALL="C", TZ="UTC")

        def compare(args, stdin=b""):
            nonlocal counted
            expected = None
            for binary, prefix in engines:
                proc = subprocess.run([*prefix, *args], executable=binary, cwd=stage, env=env,
                                      input=stdin, capture_output=True, timeout=90)
                observed = proc.returncode, sha256(proc.stdout).hexdigest(), sha256(proc.stderr).hexdigest()
                if expected is None:
                    expected = observed
                elif observed != expected:
                    raise ValueError(f"cmp fixture {counted}, {args}, {binary.name}: {observed} differs from {expected}")
            statuses.add(expected[0])
            outcomes.update(json.dumps([args, *expected]).encode() + b"\n")
            counted += 1

        for left, right in fixtures():
            (stage / "a").write_bytes(left)
            (stage / "b").write_bytes(right)
            for options in flags:
                compare([*options, "a", "b"])
            compare(["-", "b"], left)
        compare(["a", "missing"])
        if counted != 271 or statuses != {0, 1, 2}:
            raise ValueError("incomplete cmp comparison suite")
    return dict(
        cases=counted, commands_per_case=len(engines), outcome_sha256=outcomes.hexdigest(),
        canonical_sha256={cc: pins[cc]["cmp"]["sha256"] for cc in ("gcc", "clang")},
    )


def verify_baseline(observed):
    path = ROOT / "evidence/cmp-bounded-buffer-command-baseline.json"
    expected = json.loads(path.read_bytes())
    fields = ("cases", "commands_per_case", "canonical_sha256", "outcome_sha256")
    if any(observed.get(key) != expected[key] for key in fields):
        raise ValueError("bounded cmp differs from its canonical command baseline")
    return digest(path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("elf", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, dict(binary_sha256=digest(args.elf), **commands(args.elf)))
