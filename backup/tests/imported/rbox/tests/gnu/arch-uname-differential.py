#!/usr/bin/env python3
# Copyright (C) 2026 Rbox contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Seeded byte-differential argv and write-error tests for GNU arch/uname."""

import argparse
import os
import random
import subprocess
import sys


ARCH_POOL = [
    b"--help", b"--version", b"--hel", b"--ver", b"--he", b"--help=x",
    b"--version=x", b"--unknown", b"---help", b"-x", b"-xy", b"--",
    b"operand", b"second", b"-", b"", b"a\nb", b"\xff",
]
UNAME_POOL = [
    b"-a", b"-s", b"-n", b"-r", b"-v", b"-m", b"-p", b"-i", b"-o",
    b"-asnrvmpio", b"-x", b"-sx", b"--all", b"--kernel-name", b"--sysname",
    b"--nodename", b"--kernel-release", b"--release", b"--kernel-version",
    b"--machine", b"--processor", b"--hardware-platform", b"--operating-system",
    b"--sys", b"--node", b"--mach", b"--proc", b"--oper", b"--kernel", b"--k",
    b"--h", b"--all=x", b"--help", b"--version", b"--help=x", b"--version=x",
    b"--unknown", b"--", b"operand", b"second", b"-", b"", b"a\tb", b"\xff",
]
FIXED = {
    "arch": [[], [b"--"], [b"--help"], [b"--version"], [b"extra"],
             [b"extra", b"--version", b"--help"]],
    "uname": [[], [b"-a"], [b"-p"], [b"-i"], [b"-pi"], [b"--kernel"],
              [b"--k"], [b"operand", b"--help"], [b"--", b"--help"], [b"-sx"]],
}


def invoke(executable, argv, environment):
    return subprocess.run(
        argv,
        executable=executable,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def outcome(result):
    return result.returncode, result.stdout, result.stderr


def report_failure(command, posix, argv, gnu_result, rbox_result):
    print(f"FAIL {command} posix={posix} argv={argv!r}", file=sys.stderr)
    print(f"GNU : {outcome(gnu_result)!r}", file=sys.stderr)
    print(f"Rbox: {outcome(rbox_result)!r}", file=sys.stderr)


def write_error_case(command, argv, gnu_path, rbox_path, environment):
    with open("/dev/full", "wb", buffering=0) as sink:
        gnu_result = subprocess.run(
            [os.fsencode(command), *argv], executable=gnu_path, env=environment,
            stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.PIPE, check=False,
        )
    with open("/dev/full", "wb", buffering=0) as sink:
        rbox_result = subprocess.run(
            [os.fsencode(rbox_path), os.fsencode(command), *argv], env=environment,
            stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.PIPE, check=False,
        )
    return (gnu_result.returncode, gnu_result.stderr), (rbox_result.returncode, rbox_result.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rbox", default=os.environ.get("RBOX_GNU_RBOX", "target/release/rbox"))
    parser.add_argument("--gnu-prefix", default=os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11"))
    parser.add_argument("--iterations", type=int, default=int(os.environ.get("RBOX_GNU_ARCH_UNAME_FUZZ_ITERATIONS", "1000")))
    parser.add_argument("--seed", type=int, default=int(os.environ.get("RBOX_GNU_FUZZ_SEED", "20260903")))
    args = parser.parse_args()

    rbox = os.path.abspath(args.rbox)
    environment = {"HOME": "/tmp", "PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC0"}
    total = 0
    for command, pool in (("arch", ARCH_POOL), ("uname", UNAME_POOL)):
        gnu_path = os.path.join(args.gnu_prefix, "bin", command)
        if not os.access(gnu_path, os.X_OK) or not os.access(rbox, os.X_OK):
            parser.error(f"missing executable: {gnu_path} or {rbox}")
        rng = random.Random(args.seed ^ (0xA4C8 if command == "arch" else 0x55AA))
        cases = list(FIXED[command])
        cases.extend([rng.choices(pool, k=rng.randrange(10)) for _ in range(args.iterations)])
        for posix in (False, True):
            case_environment = dict(environment)
            if posix:
                case_environment["POSIXLY_CORRECT"] = "1"
            for argv in cases:
                total += 1
                gnu_result = invoke(gnu_path, [os.fsencode(command), *argv], case_environment)
                rbox_result = invoke(rbox, [os.fsencode(rbox), os.fsencode(command), *argv], case_environment)
                if outcome(gnu_result) != outcome(rbox_result):
                    report_failure(command, posix, argv, gnu_result, rbox_result)
                    return 1

    write_cases = (("arch", []), ("arch", [b"--help"]), ("arch", [b"--version"]),
                   ("uname", []), ("uname", [b"-a"]), ("uname", [b"--help"]))
    for command, argv in write_cases:
        total += 1
        gnu_path = os.path.join(args.gnu_prefix, "bin", command)
        gnu_result, rbox_result = write_error_case(command, argv, gnu_path, rbox, environment)
        if gnu_result != rbox_result:
            print(f"FAIL {command} /dev/full argv={argv!r}: GNU={gnu_result!r} Rbox={rbox_result!r}", file=sys.stderr)
            return 1

    print(f"arch/uname differential: {total}/{total} byte-identical "
          f"(seed={args.seed}, random-per-command={args.iterations}, write-errors=6)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
