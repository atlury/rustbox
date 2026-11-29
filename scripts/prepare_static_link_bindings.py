#!/usr/bin/env python3
"""Prepare pinned static archives with the same private symbol boundaries as their shared libraries."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import defaultdict
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read

LIBDIR = Path("/usr/lib/x86_64-linux-gnu")
EVIDENCE = ROOT / "evidence/multicall-static-symbol-bindings.json"
GETOPT = ("_getopt_internal", "_getopt_internal_r", "_getopt_long_r", "_getopt_long_only_r")


def symbols(path):
    output = subprocess.check_output(["nm", "-P", "-g", path], text=True)
    return {fields[0]: fields[1] for line in output.splitlines() if len(fields := line.split()) >= 2}


def prepare(name, soname, renames, weak, expected, output):
    original = LIBDIR / f"lib{name}.a"
    if digest(original) != expected["original"]:
        raise ValueError(f"unexpected static input {original}")
    dynamic = subprocess.check_output(["nm", "-D", "-P", "--defined-only", LIBDIR / soname], text=True)
    public = {line.split()[0].split("@")[0] for line in dynamic.splitlines() if line.strip()}
    if set(renames) & public or (weak and weak not in public):
        raise ValueError(f"shared library symbol visibility changed in {soname}")
    output.mkdir(parents=True, exist_ok=True)
    listing = subprocess.check_output(["ar", "t", original]).decode().splitlines()
    targets = set(renames) | ({weak} if weak else set())
    rows = subprocess.check_output(["nm", "-A", "-g", "-P", original], text=True, stderr=subprocess.DEVNULL)
    affected = defaultdict(dict)
    for line in rows.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] not in targets:
            continue
        member = re.search(r"\[([^\]]+)\]:$", fields[0])
        if member is None:
            raise ValueError(f"unknown archive member syntax {fields[0]}")
        affected[member[1]][fields[1]] = fields[2]
    if affected != {m: r["changes"] for m, r in expected["members"].items()}:
        raise ValueError(f"archive definition or reference inventory changed in {name}")
    # Stage on the destination filesystem. Publish only after verifying the complete archive.
    with TemporaryDirectory(dir=output) as tmp:
        stage = Path(tmp)
        archive = stage / original.name
        shutil.copyfile(original, archive)
        objects = []
        for member, changes in sorted(affected.items()):
            if listing.count(member) != 1 or Path(member).name != member:
                raise ValueError(f"ambiguous archive member {member}")
            old, new = stage / "original.o", stage / member
            old.write_bytes(subprocess.check_output(["ar", "p", original, member]))
            pinned = expected["members"][member]
            if digest(old) != pinned["input"]:
                raise ValueError(f"unexpected original member {member}")
            bindings, flags = symbols(old), []
            for symbol, binding in changes.items():
                if symbol in renames:
                    replacement = renames[symbol]
                    if replacement in bindings:
                        raise ValueError(f"replacement already defined in {member}")
                    flags += ["--redefine-sym", f"{symbol}={replacement}"]
                    bindings[replacement] = bindings.pop(symbol)
                elif member == "obstack.o" and symbol == weak and binding == "D":
                    flags += ["--weaken-symbol", weak]
                    bindings[weak] = "V"
                else:
                    raise ValueError(f"unrecognized binding change in {member}")
            subprocess.run(["objcopy", *flags, old, new], check=True)
            if symbols(new) != bindings or digest(new) != pinned["output"]:
                raise ValueError(f"unexpected transformed object {member}")
            objects.append(new)
        subprocess.run(["ar", "rDs", archive, *objects], check=True)
        if digest(archive) != expected["changed"] or subprocess.check_output(["ar", "t", archive]).decode().splitlines() != listing:
            raise ValueError(f"modified archive differs from the audited {name} result")
        archive.replace(output / original.name)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    verified = read(EVIDENCE)["archives"]
    prepare("c", "libc.so.6", {k: "__rustbox_glibc" + k for k in GETOPT}, "obstack_alloc_failed_handler", verified["c"], args.output)
    prepare("bpf", "libbpf.so.1", {"get_kernel_version": "rustbox_libbpf_get_kernel_version"}, None, verified["bpf"], args.output)
    prepare("acl", "libacl.so.1", {"__acl_init_obj": "rustbox_sysacl_init_obj",
                                  "__acl_free_acl_obj": "rustbox_sysacl_free_acl_obj"}, None, verified["acl"], args.output)
