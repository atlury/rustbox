#!/usr/bin/env python3
"""Compare public getopt, ACL and libbpf/xtables entry points under shared and prepared archive linkage."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
OPTIONS = [[], ["arg"], ["-v", "--output", "value", "tail"], ["arg", "-v", "tail"], ["--optional"],
           ["--optional=x"], ["--version"], ["--ver"], ["-output=x"], ["-vofile"], ["--", "-v"], ["-q"],
           ["-o"], ["--output"], ["before", "-v", "after", "-o", "arg"], ["-p", "arg"], ["-pabc"]]


ACL_TEXT = ["u::rwx,g::r-x,o::---", "u::---,g::---,o::---", "u::r--,g::---,o::---",
            "u::rw-,u:1001:r--,g::---,m::r--,o::---", "u::rw-,g::r--,g:1001:rwx,m::r-x,o::---",
            "u::rwx", "u::rwx,u::r--,g::r--,o::---", "invalid"]


def compare(api, directory):
    source = HERE / (api + ".c")
    results = {}
    outputs = sha256()
    with TemporaryDirectory() as tmp:
        for cc in ("gcc", "clang-18"):
            binaries = []
            for mode in ("canonical", "static"):
                exe = Path(tmp) / (cc + mode)
                if api == "getopt":
                    flags = [] if mode == "canonical" else ["-static", "-L" + str(directory)]
                    needed = [b"libc.so.6"]
                elif api == "acl":
                    flags = ["-lacl"] if mode == "canonical" else [directory / "libacl.a"]
                    needed = [b"libacl.so"]
                else:
                    flags = (["-lbpf", "-lxtables"] if mode == "canonical" else
                             [directory / "libbpf.a", directory / "libxtables.a", "-lelf", "-lz", "-lzstd", "-lm", "-ldl"])
                    needed = [b"libbpf.so", b"libxtables.so"]
                subprocess.run([cc, "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
                                source, *flags, "-o", exe], check=True)
                dynamic = subprocess.check_output(["readelf", "-d", exe])
                if any((lib in dynamic) != (mode == "canonical") for lib in needed):
                    raise ValueError(f"unexpected {api} dependency in {mode}")
                binaries.append(exe)
            cases = (product(range(3), ("vo:p::", "+:vo:p::", "-vo:p::"), OPTIONS, (False, True))
                     if api == "getopt" else [(0, "", [], False)])
            if api == "acl":
                cases = [(0, "", [spec], False) for spec in ACL_TEXT]
            count = 0
            for family, shorts, options, posix in cases:
                args = ["getopt-probe", str(family), shorts, *options] if api == "getopt" else [api, *options]
                env = dict(LC_ALL="C", PATH="/usr/bin:/bin")
                if posix:
                    env["POSIXLY_CORRECT"] = "1"
                a, b = [subprocess.run(args, executable=exe, env=env, check=True, capture_output=True) for exe in binaries]
                if a.stdout != b.stdout or a.stderr != b.stderr or (api == "bpf-xtables" and len(a.stdout.splitlines()) != 20):
                    raise ValueError(f"canonical {api} differs for {cc} {args}")
                count += 1
                outputs.update(a.stdout + b"\0" + a.stderr)
            results[cc] = count
    return dict(comparisons=results, output_sha256=outputs.hexdigest(), c_source_sha256=sha256(source.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", choices=("getopt", "bpf-xtables", "acl"))
    parser.add_argument("directory", type=Path)
    a = parser.parse_args()
    print(json.dumps(compare(a.api, a.directory.resolve()), indent=2, sort_keys=True))
